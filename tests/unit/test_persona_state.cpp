// The persona state that survives a restart: boot epochs that never go
// backwards, counters that only grow, and a curated memory with hard caps
// an attacker cannot stretch.
#include <arapuca/core/persona_state.hpp>
#include <arapuca/core/timing.hpp>

#include "../support/read_file.hpp"

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <memory>
#include <set>
#include <string>
#include <string_view>
#include <vector>

namespace {

using arapuca::core::PersonaClock;
using arapuca::core::PersonaState;
using arapuca::core::RememberedFile;

std::filesystem::path temp_state(const std::string& name) {
    const auto dir = std::filesystem::temp_directory_path() / ("arapuca-state-" + name);
    std::filesystem::remove_all(dir);
    std::filesystem::create_directories(dir);
    return dir / "persona-state.txt";
}

void expect_load_between(const std::array<double, 3>& loads, double low, double high) {
    for (const double load : loads) {
        EXPECT_GT(load, low);
        EXPECT_LT(load, high);
    }
}

std::size_t distinct_auth_failure_delays(std::string_view persona, long low, long high) {
    std::set<long> values;
    for (std::uint64_t entropy = 0; entropy < 500; ++entropy) {
        const auto delay = arapuca::core::auth_failure_delay(persona, entropy).count();
        EXPECT_GE(delay, low);
        EXPECT_LE(delay, high);
        values.insert(delay);
    }
    return values.size();
}

struct JitterSample {
    long maximum;
    std::size_t distinct;
};

JitterSample sample_command_jitter(std::string_view persona, long low, long high) {
    long maximum = 0;
    std::set<long> values;
    for (std::uint64_t entropy = 0; entropy < 1000; ++entropy) {
        const auto jitter = arapuca::core::command_jitter(persona, entropy).count();
        EXPECT_GE(jitter, low);
        EXPECT_LE(jitter, high);
        maximum = std::max(maximum, jitter);
        values.insert(jitter);
    }
    return {.maximum = maximum, .distinct = values.size()};
}

}  // namespace

TEST(PersonaState, BootEpochSurvivesRestartAndUptimeNeverGoesBack) {
    const auto path = temp_state("boot");
    constexpr std::int64_t kNow = 1'800'000'000;
    {
        PersonaState state(path);
        EXPECT_EQ(state.boot_epoch("ssh", 443642.0, kNow), kNow - 443642);
        state.note_uptime("ssh", 443700.0, kNow + 58);
    }
    {
        // A restart an hour later: the same boot, an hour more uptime.
        PersonaState state(path);
        EXPECT_EQ(state.boot_epoch("ssh", 443642.0, kNow + 3600), kNow - 443642);
        // The wall clock was set back a day: uptime still does not shrink
        // below what was recorded.
        const std::int64_t boot = state.boot_epoch("ssh", 443642.0, kNow - 86400);
        EXPECT_GE((kNow - 86400) - boot, 443700);
    }
    std::filesystem::remove_all(path.parent_path());
}

// The state file is staged under a unique private name: a link planted
// at the old fixed temporary must not be followed, and the result is
// private even though the planted name pointed at a readable file.
TEST(PersonaState, APlantedTemporaryLinkIsNotFollowed) {
    const auto path = temp_state("planted");
    const auto victim = path.parent_path() / "victim.txt";
    { std::ofstream(victim) << "untouched"; }
    std::filesystem::create_symlink(victim, path.string() + ".tmp");
    {
        PersonaState state(path);
        (void)state.boot_epoch("ssh", 100.0, 1'800'000'000);
    }
    EXPECT_EQ("untouched", arapuca::testing::read_whole_file(victim));
    EXPECT_TRUE(std::filesystem::exists(path));
    EXPECT_EQ(std::filesystem::perms::none,
              std::filesystem::status(path).permissions() &
                  (std::filesystem::perms::group_all | std::filesystem::perms::others_all));
    std::filesystem::remove_all(path.parent_path());
}

TEST(PersonaState, PersonasHaveSeparateBoots) {
    PersonaState state;
    constexpr std::int64_t kNow = 1'800'000'000;
    EXPECT_EQ(state.boot_epoch("ssh", 100.0, kNow), kNow - 100);
    EXPECT_EQ(state.boot_epoch("telnet", 200.0, kNow), kNow - 200);
    EXPECT_EQ(state.boot_epoch("ssh", 999.0, kNow + 10), kNow - 100);
}

TEST(PersonaState, AccessesOnlyGrow) {
    const auto path = temp_state("accesses");
    {
        PersonaState state(path);
        EXPECT_EQ(state.accesses("http"), 0U);
        state.record_accesses("http", 184300);
        state.record_accesses("http", 12);
        EXPECT_EQ(state.accesses("http"), 184300U);
    }
    {
        PersonaState state(path);
        EXPECT_EQ(state.accesses("http"), 184300U);
    }
    std::filesystem::remove_all(path.parent_path());
}

TEST(PersonaState, RememberedFilesAreCappedAgainstAFlood) {
    PersonaState state;
    std::vector<RememberedFile> flood;
    flood.reserve(202);
    for (int i = 0; i < 200; ++i) {
        flood.push_back({"file" + std::to_string(i) + ".txt",
                         std::string(static_cast<std::size_t>(100) * 1024, 'x'),
                         "root",
                         1'800'000'000 + i});
    }
    flood.push_back({"../../etc/passwd", "nope", "root", 1});
    flood.push_back({"good.txt", "hello\n", "deploy", 1'800'000'300});
    const auto kept = state.remember_files(flood);
    EXPECT_LE(kept.size(), PersonaState::kMaxRememberedFiles);
    std::size_t total = 0;
    for (const auto& file : kept) {
        EXPECT_LE(file.content.size(), PersonaState::kMaxRememberedFileBytes);
        EXPECT_EQ(file.name.find('/'), std::string::npos);
        total += file.content.size();
    }
    EXPECT_LE(total, PersonaState::kMaxRememberedTotalBytes);
    // The newest mark survives the flood.
    EXPECT_EQ(kept.back().name, "good.txt");
    EXPECT_EQ(kept.back().content, "hello\n");
}

TEST(PersonaState, RememberedFilesAndLoginsRoundTrip) {
    const auto path = temp_state("roundtrip");
    {
        PersonaState state(path);
        (void)state.remember_files({{"mark.txt", "line one\nline\ttwo\x01\n", "mdias", 12345}});
        state.append_auth_log({"Dec 18 01:00:00 srv sshd[1]: Accepted password for mdias",
                               "bad\x1b[31mline\nwith newline"});
        state.record_login("mdias", {1'800'000'000, "203.0.113.7", 40000});
        state.record_login("bad user!", {1, "203.0.113.7", 1});
    }
    {
        PersonaState state(path);
        const auto files = state.remembered_files();
        ASSERT_EQ(files.size(), 1U);
        EXPECT_EQ(files[0].name, "mark.txt");
        EXPECT_EQ(files[0].content, "line one\nline\ttwo\x01\n");
        EXPECT_EQ(files[0].owner, "mdias");
        const auto log = state.auth_log_lines();
        ASSERT_EQ(log.size(), 2U);
        EXPECT_EQ(log[1].find('\x1b'), std::string::npos);
        EXPECT_EQ(log[1].find('\n'), std::string::npos);
        const auto login = state.last_login("mdias");
        ASSERT_TRUE(login.has_value());
        const auto record = login.value_or(arapuca::core::LastLogin{});
        // The real peer is never what the next visitor reads: the
        // remembered login names the user's staged LAN workstation.
        EXPECT_TRUE(record.address.starts_with("10.0.3.")) << record.address;
        EXPECT_NE(record.address, "203.0.113.7");
        EXPECT_GE(record.port, 40000);
        EXPECT_FALSE(state.last_login("bad user!").has_value());
    }
    // The state file is private: it holds attacker content and addresses.
    const auto perms = std::filesystem::status(path).permissions();
    EXPECT_EQ(perms & std::filesystem::perms::group_all, std::filesystem::perms::none);
    EXPECT_EQ(perms & std::filesystem::perms::others_all, std::filesystem::perms::none);
    std::filesystem::remove_all(path.parent_path());
}

TEST(PersonaState, ATamperedStateFileIsCappedOnLoad) {
    const auto path = temp_state("tampered");
    {
        std::ofstream out(path);
        for (int i = 0; i < 500; ++i) {
            out << "authlog " << std::string(400, 'Q') << "\n";
        }
        out << "persona ssh notanumber -5 -9\n";
        out << "tmpfile ssh ../escape 1 root aGVsbG8=\n";
    }
    PersonaState state(path);
    EXPECT_LE(state.auth_log_lines().size(), PersonaState::kMaxAuthLogLines);
    EXPECT_TRUE(state.remembered_files().empty());
    std::filesystem::remove_all(path.parent_path());
}

TEST(PersonaClock, UptimeAdvancesWithBothClocks) {
    constexpr std::int64_t kNow = 1'800'000'000;
    auto clock = PersonaClock::fixed("ssh", 443642.0, kNow);
    const auto steady = std::chrono::steady_clock::now();
    EXPECT_NEAR(clock->uptime_seconds(kNow, steady), 443642.0, 0.01);
    EXPECT_NEAR(clock->uptime_seconds(kNow + 90, steady), 443732.0, 0.01);
    // Inside one line the wall clock has not ticked, the monotonic has.
    EXPECT_GT(clock->uptime_seconds(kNow, steady + std::chrono::milliseconds(250)), 443642.0);
    // A wall clock step backwards does not rewind the persona.
    EXPECT_GE(clock->uptime_seconds(kNow - 3600, steady), 443642.0);
}

TEST(PersonaLoad, DriftsDeterministically) {
    const auto first = arapuca::core::persona_load("ssh", 443642.0);
    const auto again = arapuca::core::persona_load("ssh", 443642.0);
    const auto later = arapuca::core::persona_load("ssh", 443642.0 + 3600.0);
    EXPECT_EQ(first, again);
    EXPECT_NE(first, later);
    expect_load_between(first, 0.0, 0.5);
    const auto camera = arapuca::core::persona_load("telnet", 445312.0);
    expect_load_between(camera, 0.5, 1.5);
}

TEST(Timing, AuthFailureDelaysMatchTheRealPrograms) {
    const auto ssh_values = distinct_auth_failure_delays("ssh", 200, 300);
    const auto telnet_values = distinct_auth_failure_delays("telnet", 900, 1400);
    // Variation, not a fixed sleep an attacker can subtract.
    EXPECT_GT(ssh_values, 50U);
    EXPECT_GT(telnet_values, 100U);
}

TEST(Timing, CommandJitterDiffersByPersonaAndStaysBounded) {
    const auto ssh = sample_command_jitter("ssh", 1, 9);
    const auto telnet = sample_command_jitter("telnet", 4, 88);
    EXPECT_GT(ssh.distinct, 5U);
    EXPECT_GT(telnet.maximum, ssh.maximum);
}

TEST(PersonaState, UpdateRememberedMergesSessionsAndHonoursDeletions) {
    PersonaState state;
    (void)state.update_remembered({{"a.txt", "one", "deploy", 10}}, {});
    // Another session leaves its own mark; the first is kept.
    const auto merged = state.update_remembered({{"b.txt", "two", "mdias", 20}}, {});
    ASSERT_EQ(merged.size(), 2U);
    // The first session deletes its mark and edits nothing else.
    const auto after = state.update_remembered({}, {"a.txt"});
    ASSERT_EQ(after.size(), 1U);
    EXPECT_EQ(after[0].name, "b.txt");
    // A flood through the merge still respects every cap.
    std::vector<RememberedFile> flood;
    flood.reserve(100);
    for (int i = 0; i < 100; ++i) {
        flood.push_back({"flood" + std::to_string(i),
                         std::string(static_cast<std::size_t>(100) * 1024, 'y'),
                         "root",
                         30 + i});
    }
    const auto capped = state.update_remembered(flood, {});
    EXPECT_LE(capped.size(), PersonaState::kMaxRememberedFiles);
    std::size_t total = 0;
    for (const auto& file : capped) {
        total += file.content.size();
    }
    EXPECT_LE(total, PersonaState::kMaxRememberedTotalBytes);
}

TEST(PersonaState, RememberedFilesStayWithTheirPersona) {
    PersonaState state;
    (void)state.update_remembered({{"mark.txt", "camera", "root", 10}}, {}, "telnet");
    EXPECT_TRUE(state.remembered_files("ssh").empty());
    ASSERT_EQ(state.remembered_files("telnet").size(), 1U);
    // The same name on the other persona is a different file, and
    // deleting one leaves the other.
    (void)state.update_remembered({{"mark.txt", "host", "deploy", 20}}, {}, "ssh");
    (void)state.update_remembered({}, {"mark.txt"}, "telnet");
    EXPECT_TRUE(state.remembered_files("telnet").empty());
    ASSERT_EQ(state.remembered_files("ssh").size(), 1U);
    EXPECT_EQ(state.remembered_files("ssh")[0].content, "host");
}

// A state file written before the staged-address rule, holding a real
// peer address in both the login record and the auth log, is scrubbed
// on load: upgrading must not keep showing the old address.
TEST(PersonaState, ARealPeerAddressInAnOldStateFileIsScrubbedOnLoad) {
    const auto path = temp_state("scrub");
    {
        std::ofstream out(path);
        out << "login mdias 1800000000 203.0.113.7 40000\n";
        out << "authlog "
               "RGVjIDE4IDAxOjAwOjAwIHNydiBzc2hkWzFdOiBBY2NlcHRlZCBwYXNzd29yZCBmb3IgbWRpYXMgZnJvbSA"
               "yMDMuMC4xMTMuNyBwb3J0IDQwMDAwIHNzaDI="
               "\n";
    }
    PersonaState state(path);
    const auto login = state.last_login("mdias");
    ASSERT_TRUE(login.has_value());
    const std::string address = login ? login->address : std::string();
    EXPECT_TRUE(address.starts_with("10.0.3.")) << address;
    const auto log = state.auth_log_lines();
    ASSERT_EQ(log.size(), 1U);
    EXPECT_EQ(log[0].find("203.0.113.7"), std::string::npos) << log[0];
    EXPECT_NE(log[0].find("from 10.0.3."), std::string::npos) << log[0];
    // The MOTD and the log name the same staged address.
    EXPECT_NE(log[0].find(address), std::string::npos) << log[0];
    std::filesystem::remove_all(path.parent_path());
}

namespace {

// A4: the /tmp cap evicts by recency, not by name, and each persona
// has its own cap: a flood on the SSH host must not expel the
// camera's marks.
TEST(PersonaState, RememberedCapEvictsOldestAndStaysPerPersona) {
    PersonaState state;
    std::vector<RememberedFile> flood;
    flood.reserve(40);
    for (int i = 0; i < 40; ++i) {
        // Names in reverse alphabetical order of age: the newest is
        // alphabetically first, so an alphabetical cap would drop it.
        flood.push_back(
            {"z" + std::to_string(100 - i) + ".txt", "x", "root", 1'800'000'000 + i, "ssh"});
    }
    const auto kept = state.update_remembered(flood, {}, "ssh");
    ASSERT_EQ(kept.size(), PersonaState::kMaxRememberedFiles);
    bool newest_kept = false;
    bool oldest_kept = false;
    for (const RememberedFile& file : kept) {
        newest_kept = newest_kept || file.name == "z61.txt";
        oldest_kept = oldest_kept || file.name == "z100.txt";
    }
    EXPECT_TRUE(newest_kept);
    EXPECT_FALSE(oldest_kept);

    (void)state.update_remembered({{"camera.txt", "c", "root", 10, "telnet"}}, {}, "telnet");
    std::vector<RememberedFile> more;
    more.reserve(40);
    for (int i = 0; i < 40; ++i) {
        more.push_back({"flood" + std::to_string(i), "y", "root", 1'800'100'000 + i, "ssh"});
    }
    (void)state.update_remembered(more, {}, "ssh");
    const auto camera = state.remembered_files("telnet");
    ASSERT_EQ(camera.size(), 1U);
    EXPECT_EQ(camera[0].name, "camera.txt");
}

// A4: a name with a space, the mode, the inode and the declared size
// of a truncated file all survive the round trip to disk.
TEST(PersonaState, RememberedFileKeepsNameModeInodeAndSize) {
    const auto path = temp_state("tmpfile2");
    {
        PersonaState state(path);
        RememberedFile file{"my mark.sh", std::string(9000, 'x'), "deploy", 1'800'000'123, "ssh"};
        file.mode = "-rwxr-xr-x";
        file.inode = 424242;
        (void)state.remember_files({file});
    }
    {
        PersonaState state(path);
        const auto files = state.remembered_files();
        ASSERT_EQ(files.size(), 1U);
        EXPECT_EQ(files[0].name, "my mark.sh");
        EXPECT_EQ(files[0].mode, "-rwxr-xr-x");
        EXPECT_EQ(files[0].inode, 424242U);
        // Truncated to the per-file cap, with the original size kept.
        EXPECT_EQ(files[0].content.size(), PersonaState::kMaxRememberedFileBytes);
        EXPECT_EQ(files[0].declared_size, 9000U);
        EXPECT_EQ(files[0].mtime_epoch, 1'800'000'123);
    }
    std::filesystem::remove_all(path.parent_path());
}

// A5: session pids only move forward, across restarts too.
TEST(PersonaState, SessionPidsOnlyMoveForwardAcrossRestarts) {
    const auto path = temp_state("pids");
    int first = 0;
    int second = 0;
    {
        PersonaState state(path);
        first = state.claim_session_pid("ssh", 100);
        second = state.claim_session_pid("ssh", 100);
        EXPECT_GT(second, first);
    }
    {
        PersonaState state(path);
        const int third = state.claim_session_pid("ssh", 100);
        EXPECT_GT(third, second);
    }
    std::filesystem::remove_all(path.parent_path());
}

// A6: the staged login address and port vary by visit, deterministically:
// the same visit always stages the same pair, later visits move.
// One staged-login scenario end to end, kept in one test.
// NOLINTNEXTLINE(readability-function-cognitive-complexity)
TEST(PersonaState, StagedLoginVariesByVisit) {
    PersonaState state;
    std::set<std::string> seen;
    for (int visit = 0; visit < 8; ++visit) {
        const std::int64_t epoch = 1'800'000'000 + visit * 3600;
        state.record_login("deploy", {epoch, "203.0.113.7", 40000});
        const auto login = state.last_login("deploy");
        ASSERT_TRUE(login.has_value());
        const auto record = login.value_or(arapuca::core::LastLogin{});
        EXPECT_TRUE(record.address.starts_with("10.0.3.")) << record.address;
        EXPECT_NE(record.address, "10.0.3.14");
        EXPECT_NE(record.address, "10.0.3.22");
        EXPECT_NE(record.address, "10.0.3.23");
        seen.insert(record.address + ":" + std::to_string(record.port));
    }
    EXPECT_GT(seen.size(), 3U);
    // Deterministic: recording the same visit again stages the same pair.
    state.record_login("deploy", {1'800'000'000, "198.51.100.1", 12345});
    const auto again = state.last_login("deploy");
    ASSERT_TRUE(again.has_value());
    const auto record = again.value_or(arapuca::core::LastLogin{});
    const std::string pair = record.address + ":" + std::to_string(record.port);
    EXPECT_TRUE(seen.contains(pair)) << pair;
    // The auth log line for a visit names the same staged pair the
    // MOTD will: scrubbing keeps an already staged address.
    state.append_auth_log({"Dec 18 01:00:00 srv sshd[1]: Accepted password for deploy from " +
                           record.address + " port " + std::to_string(record.port) + " ssh2"});
    const auto log = state.auth_log_lines();
    ASSERT_FALSE(log.empty());
    EXPECT_NE(log.back().find(record.address), std::string::npos) << log.back();
    EXPECT_NE(log.back().find("port " + std::to_string(record.port)), std::string::npos)
        << log.back();
}

TEST(PersonaState, RememberedRootsKeepSubpathsAndRefuseEscapes) {
    PersonaState state;
    const auto kept = state.update_remembered({{"tmp/sub/inner.txt", "a", "deploy", 10},
                                               {"home/deploy/.local/mark", "b", "deploy", 11},
                                               {"dev/shm/mark", "c", "deploy", 12},
                                               {"var/tmp/mark", "d", "deploy", 13},
                                               {"../escape", "x", "deploy", 14},
                                               {"/etc/passwd", "x", "deploy", 15},
                                               {"tmp/../../escape", "x", "deploy", 16},
                                               {"", "x", "deploy", 17}},
                                              {});
    EXPECT_EQ(kept.size(), 4U);
    for (const auto& file : kept) {
        EXPECT_EQ(file.name.find(".."), std::string::npos) << file.name;
        EXPECT_FALSE(file.name.starts_with("/")) << file.name;
    }
    const auto after = state.update_remembered({}, {"tmp/sub/inner.txt", "../escape"});
    EXPECT_EQ(after.size(), 3U);
}

// --- Load-path coverage: old record formats, malformed records of
// every kind, the caps on the way in, and the auth-log scrub. The
// state file is attacker-influenced input, so every rejection branch
// here is a branch a tampered file can reach.

std::string b64(std::string_view data) {
    constexpr std::string_view kAlphabet =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    for (std::size_t i = 0; i < data.size(); i += 3) {
        const std::size_t rest = std::min<std::size_t>(3, data.size() - i);
        std::uint32_t value = 0;
        for (std::size_t j = 0; j < 3; ++j) {
            value = (value << 8U) |
                    (j < rest ? static_cast<unsigned char>(data[i + j]) : std::uint32_t{0});
        }
        out += kAlphabet[(value >> 18U) & 63U];
        out += kAlphabet[(value >> 12U) & 63U];
        out += rest > 1 ? kAlphabet[(value >> 6U) & 63U] : '=';
        out += rest > 2 ? kAlphabet[value & 63U] : '=';
    }
    return out;
}

void write_state(const std::filesystem::path& path, const std::string& text) {
    std::ofstream out(path, std::ios::binary);
    out << text;
}

std::string tmpfile3_line(const std::string& persona,
                          const std::string& name,
                          std::int64_t mtime,
                          const std::string& owner,
                          const std::string& group,
                          const std::string& mode,
                          const std::string& content) {
    return "tmpfile3 " + persona + " " + b64(name) + " " + std::to_string(mtime) + " " + owner +
           " " + group + " " + (mode.empty() ? "-" : b64(mode)) + " 4242 " +
           std::to_string(content.size()) + " 7 " + (content.empty() ? "-" : b64(content)) + "\n";
}

TEST(PersonaState, OldTmpfileFormatsStillLoad) {
    const auto path = temp_state("old-formats");
    write_state(path,
                // The original format: plain name, no mode or inode.
                "tmpfile ssh old.txt 111 deploy " + b64("hello") +
                    "\n"
                    "tmpfile telnet cam.txt 112 root " +
                    b64("camera") +
                    "\n"
                    // tmpfile2: encoded name and mode, group is the owner.
                    "tmpfile2 ssh " +
                    b64("my mark") + " 222 deploy " + b64("-rw-r--r--") + " 777 5 3 " +
                    b64("world") +
                    "\n"
                    // tmpfile2 with neither mode nor content.
                    "tmpfile2 telnet " +
                    b64("tmp/sub/x") +
                    " 223 root - 0 0 0 -\n"
                    // tmpfile3 with neither mode nor content, own group.
                    "tmpfile3 ssh " +
                    b64("empty.txt") + " 224 deploy staff - 888 0 9 -\n");
    PersonaState state(path);
    const auto ssh = state.remembered_files("ssh");
    ASSERT_EQ(ssh.size(), 3U);
    EXPECT_EQ(ssh[0].name, "old.txt");
    EXPECT_EQ(ssh[0].content, "hello");
    EXPECT_EQ(ssh[0].owner, "deploy");
    EXPECT_EQ(ssh[0].mtime_epoch, 111);
    EXPECT_TRUE(ssh[0].mode.empty());
    EXPECT_EQ(ssh[1].name, "my mark");
    EXPECT_EQ(ssh[1].content, "world");
    EXPECT_EQ(ssh[1].mode, "-rw-r--r--");
    EXPECT_EQ(ssh[1].group, "deploy");
    EXPECT_EQ(ssh[1].inode, 777U);
    EXPECT_EQ(ssh[1].declared_size, 5U);
    EXPECT_EQ(ssh[1].order, 3U);
    EXPECT_EQ(ssh[2].name, "empty.txt");
    EXPECT_TRUE(ssh[2].content.empty());
    EXPECT_TRUE(ssh[2].mode.empty());
    EXPECT_EQ(ssh[2].group, "staff");
    EXPECT_EQ(ssh[2].inode, 888U);
    const auto telnet = state.remembered_files("telnet");
    ASSERT_EQ(telnet.size(), 2U);
    EXPECT_EQ(telnet[0].name, "cam.txt");
    EXPECT_EQ(telnet[0].content, "camera");
    EXPECT_EQ(telnet[1].name, "tmp/sub/x");
    EXPECT_TRUE(telnet[1].content.empty());
    EXPECT_EQ(telnet[1].group, "root");
    std::filesystem::remove_all(path.parent_path());
}

TEST(PersonaState, MalformedRecordsOfEveryKindAreSkipped) {
    const auto path = temp_state("malformed");
    const std::string long_name(65, 'a');
    const std::string long_owner(33, 'o');
    std::string text;
    text += "\n   \n# a comment\nunknownkind foo bar\n";
    // persona: missing fields, a name that is not plain, numbers that
    // do not parse, and next-pid claims outside the pid range.
    text += "persona\npersona ssh 100\npersona bad!name 1 2 3\n";
    text += "persona partial 12x 34x 56x 78x\n";
    text += "persona huge 99999999999999999999999 99999999999999999999999 1\n";
    text += "persona lowpid 1000 10 50 29999\n";
    text += "persona highpid 1000 10 50 4194304\n";
    text += "persona goodpid 1000 10 50 4194303\n";
    text += "persona sentinel 1000 42 50 40000\n";
    // tmpfile3: every rejection in turn.
    text += "tmpfile3 ssh only\n";
    text += tmpfile3_line("http", "a.txt", 1, "deploy", "deploy", "", "x");
    text += tmpfile3_line("SSH", "a.txt", 1, "deploy", "deploy", "", "x");
    text += tmpfile3_line("ssh", "a.txt", 1, "bad!", "deploy", "", "x");
    text += tmpfile3_line("ssh", "a.txt", 1, long_owner, "deploy", "", "x");
    text += tmpfile3_line("ssh", "a.txt", 1, "deploy", "bad!", "", "x");
    text += tmpfile3_line("ssh", "a.txt", 1, "deploy", long_owner, "", "x");
    text += "tmpfile3 ssh !!! 1 deploy deploy - 0 0 0 -\n";
    text += tmpfile3_line("ssh", "../escape", 1, "deploy", "deploy", "", "x");
    text += tmpfile3_line("ssh", "/etc/passwd", 1, "deploy", "deploy", "", "x");
    text += tmpfile3_line("ssh", "other/x", 1, "deploy", "deploy", "", "x");
    text += tmpfile3_line("ssh", "tmp//x", 1, "deploy", "deploy", "", "x");
    text += tmpfile3_line("ssh", "tmp/./x", 1, "deploy", "deploy", "", "x");
    text += tmpfile3_line("ssh", "tmp/../x", 1, "deploy", "deploy", "", "x");
    text += tmpfile3_line("ssh", long_name, 1, "deploy", "deploy", "", "x");
    text += tmpfile3_line("ssh", "tmp/" + long_name, 1, "deploy", "deploy", "", "x");
    text += tmpfile3_line("ssh", std::string("bad\x01name"), 1, "deploy", "deploy", "", "x");
    text += "tmpfile3 ssh " + b64("a.txt") + " 1 deploy deploy !!! 0 0 0 -\n";
    text += tmpfile3_line("ssh", "a.txt", 1, "deploy", "deploy", "short", "x");
    text += tmpfile3_line("ssh", "a.txt", 1, "deploy", "deploy", "-rwxrwxrwz", "x");
    text += tmpfile3_line("ssh", "a.txt", 1, "deploy", "deploy", "?rwxrwxrwx", "x");
    text += "tmpfile3 ssh " + b64("a.txt") + " 1 deploy deploy - 0 0 0 !!!\n";
    text += tmpfile3_line("ssh", "a.txt", 1, "deploy", "deploy", "", std::string(5000, 'x'));
    text += tmpfile3_line("ssh", "kept.txt", 10, "deploy", "staff", "-rw-------", "kept");
    // tmpfile2: the same rejections without the group field.
    text += "tmpfile2 ssh only\n";
    text += "tmpfile2 http " + b64("a.txt") + " 1 deploy - 0 0 0 -\n";
    text += "tmpfile2 ssh " + b64("a.txt") + " 1 bad! - 0 0 0 -\n";
    text += "tmpfile2 ssh !!! 1 deploy - 0 0 0 -\n";
    text += "tmpfile2 ssh " + b64("../escape") + " 1 deploy - 0 0 0 -\n";
    text += "tmpfile2 ssh " + b64("a.txt") + " 1 deploy " + b64("notamode!!") + " 0 0 0 -\n";
    text += "tmpfile2 ssh " + b64("a.txt") + " 1 deploy - 0 0 0 !!!\n";
    text +=
        "tmpfile2 telnet " + b64("b.txt") + " 1 root - 0 0 0 " + b64(std::string(5000, 'y')) + "\n";
    // tmpfile: plain-name rejections and bad content.
    text += "tmpfile ssh only\n";
    text += "tmpfile http a.txt 1 deploy " + b64("x") + "\n";
    text += "tmpfile ssh ../escape 1 deploy " + b64("x") + "\n";
    text += "tmpfile ssh . 1 deploy " + b64("x") + "\n";
    text += "tmpfile ssh .. 1 deploy " + b64("x") + "\n";
    text += "tmpfile ssh " + long_name + " 1 deploy " + b64("x") + "\n";
    text += "tmpfile ssh a.txt 1 bad! " + b64("x") + "\n";
    text += "tmpfile ssh a.txt 1 deploy !!!\n";
    text += "tmpfile ssh a.txt 1 deploy " + b64(std::string(5000, 'z')) + "\n";
    // authlog: missing, undecodable, empty once cleaned, over the cap.
    text += "authlog\nauthlog !!!\n";
    text += "authlog " + b64("   ") + "\n";
    text += "authlog " + b64("\x01\x02\x1b") + "\n";
    text += "authlog " + b64(std::string(300, 'q')) + "\n";
    text += "authlog " + b64("the one kept line") + "\n";
    // login: missing fields, bad user, bad address, garbage epoch.
    text += "login\nlogin mdias 1800000000 203.0.113.7\n";
    text += "login bad! 1800000000 203.0.113.7 40000\n";
    text += "login " + long_owner + " 1800000000 203.0.113.7 40000\n";
    text += "login mdias 1800000000 bad!addr 40000\n";
    text += "login mdias 1800000000 " + std::string(65, 'a') + " 40000\n";
    text += "login garbageepoch notanumber host-1.example 40000\n";
    text += "login v6user 1800000000 2001:db8::1 40000\n";
    text += "login sentinel 1800000000 203.0.113.7 40000\n";
    write_state(path, text);

    PersonaState state(path);
    const auto files = state.remembered_files("ssh");
    ASSERT_EQ(files.size(), 1U);
    EXPECT_EQ(files[0].name, "kept.txt");
    EXPECT_EQ(files[0].content, "kept");
    EXPECT_EQ(files[0].group, "staff");
    EXPECT_TRUE(state.remembered_files("telnet").empty());
    const auto log = state.auth_log_lines();
    ASSERT_EQ(log.size(), 1U);
    EXPECT_EQ(log[0], "the one kept line");
    EXPECT_EQ(state.accesses("sentinel"), 42U);
    EXPECT_EQ(state.accesses("partial"), 0U);
    EXPECT_EQ(state.accesses("huge"), 0U);
    // An out-of-range or unparseable pid claim restarts the counter;
    // the top of the range is kept and wraps on the next claim.
    EXPECT_EQ(state.claim_session_pid("lowpid", 1), 41122);
    EXPECT_EQ(state.claim_session_pid("highpid", 1), 41122);
    EXPECT_EQ(state.claim_session_pid("partial", 1), 41122);
    EXPECT_EQ(state.claim_session_pid("goodpid", 1), 4194303);
    EXPECT_EQ(state.claim_session_pid("goodpid", 1), 30000);
    EXPECT_TRUE(state.last_login("sentinel").has_value());
    EXPECT_TRUE(state.last_login("v6user").has_value());
    const auto garbage = state.last_login("garbageepoch");
    ASSERT_TRUE(garbage.has_value());
    EXPECT_EQ(garbage ? garbage->epoch : -1, 0);
    EXPECT_FALSE(state.last_login("bad!").has_value());
    EXPECT_FALSE(state.last_login("mdias").has_value());
    std::filesystem::remove_all(path.parent_path());
}

// Every auth-log scrub variant on load, kept in one test.
// NOLINTNEXTLINE(readability-function-cognitive-complexity)
TEST(PersonaState, AuthLogScrubVariantsOnLoad) {
    const auto path = temp_state("scrub-variants");
    const auto authlog = [](const std::string& line) { return "authlog " + b64(line) + "\n"; };
    std::string text = "login mdias 1800000000 203.0.113.7 40000\n";
    text += authlog("plain line, no peer named");
    text += authlog("sshd: Accepted password for ghost from 203.0.113.7 port 1234 ssh2");
    text += authlog("sshd: Accepted password from 203.0.113.8 port 1234 ssh2");
    text += authlog("sshd: Accepted password for mdias from 203.0.113.7 port 1234 ssh2");
    text += authlog("sshd: Accepted password for deploy from 10.0.3.9 port 40000 ssh2");
    text += authlog("sshd: Accepted password for deploy from 10.0.3.51 port 40001 ssh2");
    for (const char* staged_lookalike : {"10.0.3.14",
                                         "10.0.3.22",
                                         "10.0.3.23",
                                         "10.0.3.8",
                                         "10.0.3.52",
                                         "10.0.3.x",
                                         "10.0.3.9x",
                                         "10.0.4.9"}) {
        text += authlog(std::string("sshd: Accepted password for deploy from ") + staged_lookalike +
                        " port 40002 ssh2");
    }
    text += authlog("sshd: Accepted password for deploy from 203.0.113.9 port 1234");
    text += authlog("sshd: Accepted password for deploy from 203.0.113.9 port ssh2");
    // A login recorded after its auth line cannot lend it an epoch;
    // the line is still scrubbed, from the epoch-free pair.
    text += authlog("sshd: Accepted password for lateuser from 203.0.113.10 port 1234 ssh2");
    text += "login lateuser 1800003600 203.0.113.10 40000\n";
    // A peer named without a port is not the login line shape.
    text += authlog("sshd: session opened for deploy from 10.0.3.9");
    write_state(path, text);

    PersonaState state(path);
    const auto log = state.auth_log_lines();
    ASSERT_EQ(log.size(), 18U);
    EXPECT_EQ(log[0], "plain line, no peer named");
    // Unknown and unnamed users are scrubbed to a staged address.
    EXPECT_EQ(log[1].find("203.0.113.7"), std::string::npos) << log[1];
    EXPECT_NE(log[1].find("from 10.0.3."), std::string::npos) << log[1];
    EXPECT_NE(log[1].find(" ssh2"), std::string::npos) << log[1];
    EXPECT_EQ(log[2].find("203.0.113.8"), std::string::npos) << log[2];
    // A known user's line names the same staged pair as the MOTD.
    const auto login = state.last_login("mdias");
    ASSERT_TRUE(login.has_value());
    EXPECT_NE(log[3].find(login ? login->address : ""), std::string::npos) << log[3];
    // Already staged, at both ends of the staged range: untouched.
    EXPECT_EQ(log[4], "sshd: Accepted password for deploy from 10.0.3.9 port 40000 ssh2");
    EXPECT_EQ(log[5], "sshd: Accepted password for deploy from 10.0.3.51 port 40001 ssh2");
    // The host and its named neighbours, and anything outside the
    // staged range or not a number, are not staged addresses.
    for (std::size_t i = 6; i < 14; ++i) {
        EXPECT_NE(log[i].find("from 10.0.3."), std::string::npos) << log[i];
        EXPECT_EQ(log[i].find("port 40002"), std::string::npos) << log[i];
    }
    EXPECT_EQ(log[14].find("203.0.113.9"), std::string::npos) << log[14];
    EXPECT_EQ(log[15].find("203.0.113.9"), std::string::npos) << log[15];
    EXPECT_EQ(log[16].find("203.0.113.10"), std::string::npos) << log[16];
    EXPECT_EQ(log[17], "sshd: session opened for deploy from 10.0.3.9");
    std::filesystem::remove_all(path.parent_path());
}

// Every cap on load checked together, kept in one test.
// NOLINTNEXTLINE(readability-function-cognitive-complexity)
TEST(PersonaState, CapsHoldOnLoad) {
    const auto path = temp_state("caps-on-load");
    std::string text;
    for (int i = 0; i < 20; ++i) {
        text += tmpfile3_line(
            "ssh", "file" + std::to_string(i) + ".txt", 1000 + i, "deploy", "deploy", "", "x");
    }
    for (int i = 0; i < 3; ++i) {
        text += tmpfile3_line(
            "telnet", "cam" + std::to_string(i) + ".txt", 1000 + i, "root", "root", "", "x");
    }
    // Duplicates: the newest wins, an mtime tie goes to the later
    // order, and the same name on the other persona is separate.
    text += tmpfile3_line("ssh", "dup.txt", 2000, "deploy", "deploy", "", "old");
    text += tmpfile3_line("ssh", "dup.txt", 2001, "deploy", "deploy", "", "new");
    text += tmpfile3_line("telnet", "dup.txt", 2000, "root", "root", "", "camera");
    for (int i = 0; i < 40; ++i) {
        text += "authlog " + b64("line " + std::to_string(i)) + "\n";
    }
    for (int i = 0; i < 20; ++i) {
        text += "login user" + std::to_string(i) + " " + std::to_string(1800000000 + i) +
                " 203.0.113.7 40000\n";
    }
    write_state(path, text);

    PersonaState state(path);
    const auto ssh = state.remembered_files("ssh");
    // Sixteen of the twenty, plus dup.txt: the cap keeps the newest.
    ASSERT_EQ(ssh.size(), PersonaState::kMaxRememberedFiles);
    EXPECT_EQ(ssh.back().name, "dup.txt");
    EXPECT_EQ(ssh.back().content, "new");
    bool oldest_kept = false;
    for (const auto& file : ssh) {
        oldest_kept = oldest_kept || file.name == "file0.txt";
    }
    EXPECT_FALSE(oldest_kept);
    const auto telnet = state.remembered_files("telnet");
    ASSERT_EQ(telnet.size(), 4U);
    EXPECT_EQ(telnet.back().content, "camera");
    const auto log = state.auth_log_lines();
    ASSERT_EQ(log.size(), PersonaState::kMaxAuthLogLines);
    EXPECT_EQ(log.front(), "line 8");
    EXPECT_EQ(log.back(), "line 39");
    std::size_t logins = 0;
    for (int i = 0; i < 20; ++i) {
        logins += state.last_login("user" + std::to_string(i)).has_value() ? 1U : 0U;
    }
    EXPECT_EQ(logins, PersonaState::kMaxLastLogins);
    std::filesystem::remove_all(path.parent_path());
}

TEST(PersonaState, TotalBytesCapAndDeclaredSizeOnLoad) {
    const auto path = temp_state("total-cap");
    std::string text;
    for (int i = 0; i < 10; ++i) {
        text += tmpfile3_line("ssh",
                              "big" + std::to_string(i) + ".bin",
                              1000 + i,
                              "deploy",
                              "deploy",
                              "",
                              std::string(PersonaState::kMaxRememberedFileBytes, 'x'));
    }
    // A declared size under the content is raised to the content; a
    // larger one (a truncated file) stands.
    text +=
        "tmpfile3 ssh " + b64("small.txt") + " 3000 deploy deploy - 1 1 1 " + b64("hello") + "\n";
    text += "tmpfile3 ssh " + b64("truncated.txt") + " 3001 deploy deploy - 2 9000 2 " +
            b64("head") + "\n";
    write_state(path, text);

    PersonaState state(path);
    const auto files = state.remembered_files("ssh");
    std::size_t total = 0;
    for (const auto& file : files) {
        total += file.content.size();
    }
    EXPECT_LE(total, PersonaState::kMaxRememberedTotalBytes);
    ASSERT_GE(files.size(), 2U);
    EXPECT_EQ(files[files.size() - 2].name, "small.txt");
    EXPECT_EQ(files[files.size() - 2].declared_size, 5U);
    EXPECT_EQ(files.back().name, "truncated.txt");
    EXPECT_EQ(files.back().declared_size, 9000U);
    std::filesystem::remove_all(path.parent_path());
}

// Every sanitised record checked together, kept in one test.
// NOLINTNEXTLINE(readability-function-cognitive-complexity)
TEST(PersonaState, RememberFilesSanitisesWhatItIsHanded) {
    PersonaState state;
    const RememberedFile bad_owner{"own.txt", "x", "bad owner!", 20};
    RememberedFile bad_mode{"mode.txt", "x", "deploy", 21};
    bad_mode.mode = "not a mode";
    RememberedFile dir_mode{"dir", "", "deploy", 22};
    dir_mode.mode = "drwxr-xr-x";
    RememberedFile link_mode{"link", "", "deploy", 23};
    link_mode.mode = "lrwxrwxrwx";
    const RememberedFile bad_persona{"pers.txt", "x", "deploy", 24, "http"};
    RememberedFile small_declared{"decl.txt", "hello", "deploy", 25};
    small_declared.declared_size = 1;
    const auto kept = state.remember_files({
        {"root/mark", "a", "deploy", 10},
        {"tmp/.hidden", "b", "deploy", 11},
        {"tmp/./x", "x", "deploy", 12},
        {"tmp//x", "x", "deploy", 13},
        {"other/x", "x", "deploy", 14},
        {std::string(161, 'a'), "x", "deploy", 15},
        {std::string("bad\x01name"), "x", "deploy", 16},
        {std::string(64, 'a'), "x", "deploy", 17},
        {std::string(65, 'a'), "x", "deploy", 18},
        {"tmp/" + std::string(64, 'b'), "x", "deploy", 19},
        {"", "x", "deploy", 26},
        {".", "x", "deploy", 27},
        {"..", "x", "deploy", 28},
        bad_owner,
        bad_mode,
        dir_mode,
        link_mode,
        bad_persona,
        small_declared,
    });
    // root/mark, tmp/.hidden, the 64-byte name, tmp/<64 bytes>, and
    // the six sanitised records; the rest are refused outright.
    ASSERT_EQ(kept.size(), 10U);
    const auto by_name = [&kept](const std::string& name) {
        for (const auto& file : kept) {
            if (file.name == name) {
                return file;
            }
        }
        return RememberedFile{};
    };
    EXPECT_EQ(by_name("own.txt").owner, "root");
    EXPECT_TRUE(by_name("mode.txt").mode.empty());
    EXPECT_EQ(by_name("dir").mode, "drwxr-xr-x");
    EXPECT_EQ(by_name("link").mode, "lrwxrwxrwx");
    EXPECT_EQ(by_name("pers.txt").persona, "ssh");
    EXPECT_EQ(by_name("decl.txt").declared_size, 5U);
}

// Login and auth-log caps through the API, kept in one test.
// NOLINTNEXTLINE(readability-function-cognitive-complexity)
TEST(PersonaState, LoginCapAndAuthLogCapThroughTheApi) {
    PersonaState state;
    for (int i = 0; i < 20; ++i) {
        state.record_login("user" + std::to_string(i), {1800000000 + i, "203.0.113.7", 40000});
    }
    // The oldest logins go first.
    EXPECT_FALSE(state.last_login("user0").has_value());
    EXPECT_FALSE(state.last_login("user3").has_value());
    EXPECT_TRUE(state.last_login("user4").has_value());
    EXPECT_TRUE(state.last_login("user19").has_value());
    // Names that could not be written back to the state file are refused.
    state.record_login("", {1, "203.0.113.7", 1});
    state.record_login(std::string(33, 'u'), {1, "203.0.113.7", 1});
    state.record_login("bad!", {1, "203.0.113.7", 1});
    state.record_login(".", {1, "203.0.113.7", 1});
    state.record_login("a+b-c_d.e", {1800000100, "203.0.113.7", 1});
    EXPECT_TRUE(state.last_login("a+b-c_d.e").has_value());
    EXPECT_FALSE(state.last_login("nobody").has_value());
    // Every staged pair lands in the staged range, never on the host
    // or its named neighbours, whatever the user and epoch.
    PersonaState staged;
    for (int visit = 0; visit < 200; ++visit) {
        staged.record_login("deploy", {1800000000 + visit * 977, "203.0.113.7", 40000});
        const auto login = staged.last_login("deploy");
        ASSERT_TRUE(login.has_value());
        const std::string address = login ? login->address : "";
        ASSERT_TRUE(address.starts_with("10.0.3.")) << address;
        const int host = std::stoi(address.substr(7));
        EXPECT_GE(host, 9);
        EXPECT_LE(host, 51);
        EXPECT_NE(host, 14);
        EXPECT_NE(host, 22);
        EXPECT_NE(host, 23);
    }

    std::vector<std::string> lines;
    lines.reserve(46);
    for (int i = 0; i < 40; ++i) {
        lines.push_back("api line " + std::to_string(i));
    }
    lines.emplace_back("");
    lines.emplace_back("   ");
    lines.emplace_back("\x01\x02");
    lines.emplace_back("sshd: Accepted password for ghost from 203.0.113.7 port 1234 ssh2");
    lines.emplace_back("sshd: Accepted password from 203.0.113.8 port 1234 ssh2");
    lines.emplace_back("plain api line");
    state.append_auth_log(lines);
    const auto log = state.auth_log_lines();
    ASSERT_EQ(log.size(), PersonaState::kMaxAuthLogLines);
    EXPECT_EQ(log.back(), "plain api line");
    EXPECT_EQ(log[log.size() - 3].find("203.0.113.7"), std::string::npos);
    EXPECT_EQ(log[log.size() - 2].find("203.0.113.8"), std::string::npos);
    // One line, capped, controls replaced, trailing space trimmed.
    state.append_auth_log({std::string(400, 'a') + "   ", "tab\there\x1b[31mred"});
    const auto capped = state.auth_log_lines();
    ASSERT_EQ(capped.size(), PersonaState::kMaxAuthLogLines);
    EXPECT_EQ(capped[capped.size() - 2].size(), 256U);
    EXPECT_EQ(capped.back().find('\x1b'), std::string::npos);
    EXPECT_EQ(capped.back().find('\t'), std::string::npos);
}

TEST(PersonaState, CountersPidsAndUptimeEdges) {
    const auto path = temp_state("counters");
    constexpr std::int64_t kNow = 1'800'000'000;
    {
        PersonaState state(path);
        EXPECT_EQ(state.boot_epoch("ssh", 1000.0, kNow), kNow - 1000);
        state.record_accesses("http", 100);
        state.record_accesses("http", 100);
        state.record_accesses("http", 99);
        EXPECT_EQ(state.accesses("http"), 100U);
        // Uptime notes: a smaller value is ignored, a greater one is
        // saved at most once a minute.
        state.note_uptime("ssh", 2000.0, kNow + 10);
        state.note_uptime("ssh", 500.0, kNow + 10);
        const std::string after_first = arapuca::testing::read_whole_file(path);
        EXPECT_NE(after_first.find(" 2000 "), std::string::npos) << after_first;
        state.note_uptime("ssh", 2100.0, kNow + 40);
        EXPECT_EQ(arapuca::testing::read_whole_file(path), after_first);
        state.note_uptime("ssh", 2200.0, kNow + 71);
        EXPECT_NE(arapuca::testing::read_whole_file(path).find(" 2200 "), std::string::npos);
        // The step is clamped at both ends.
        EXPECT_EQ(state.claim_session_pid("ssh", 0), 41122);
        EXPECT_EQ(state.claim_session_pid("ssh", 5000), 41123);
        EXPECT_EQ(state.claim_session_pid("ssh", 1), 42123);
        EXPECT_TRUE(state.persistent());
    }
    {
        PersonaState state(path);
        EXPECT_EQ(state.accesses("http"), 100U);
        EXPECT_EQ(state.claim_session_pid("ssh", 1), 42124);
    }
    std::filesystem::remove_all(path.parent_path());

    // In-memory state is not persistent and never writes.
    PersonaState memory;
    EXPECT_FALSE(memory.persistent());
    (void)memory.remember_files({{"a.txt", "x", "deploy", 1}});
    memory.append_auth_log({"a line"});
    EXPECT_FALSE(memory.persistent());
}

TEST(PersonaState, ASaveThatCannotLandDegradesToMemory) {
    const auto path = temp_state("blocked");
    const auto blocker = path.parent_path() / "blocker";
    { std::ofstream(blocker) << "a file where a directory would go"; }
    PersonaState state(blocker / "persona-state.txt");
    EXPECT_EQ(state.boot_epoch("ssh", 100.0, 1'800'000'000), 1'800'000'000 - 100);
    EXPECT_FALSE(state.persistent());
    // A second failed save is the same degradation, not a crash.
    state.record_login("deploy", {1'800'000'000, "203.0.113.7", 40000});
    EXPECT_FALSE(state.persistent());
    EXPECT_TRUE(state.last_login("deploy").has_value());
    std::filesystem::remove_all(path.parent_path());

    // A nested state directory is created on the first save.
    const auto nested_base = temp_state("nested");
    const auto nested = nested_base.parent_path() / "deep" / "deeper" / "state.txt";
    {
        PersonaState fresh(nested);
        (void)fresh.boot_epoch("ssh", 100.0, 1'800'000'000);
        EXPECT_TRUE(fresh.persistent());
        EXPECT_TRUE(std::filesystem::exists(nested));
    }
    std::filesystem::remove_all(nested_base.parent_path());
}

TEST(PersonaState, AnOversizedStateFileIsReadOnlySoFar) {
    const auto path = temp_state("oversized");
    std::string text = "authlog " + b64("early line") + "\n";
    const std::string padding = "# " + std::string(120, 'p') + "\n";
    while (text.size() < std::size_t{300} * 1024) {
        text += padding;
    }
    text += "login lateuser 1800000000 203.0.113.7 40000\n";
    write_state(path, text);
    PersonaState state(path);
    const auto log = state.auth_log_lines();
    ASSERT_EQ(log.size(), 1U);
    EXPECT_EQ(log[0], "early line");
    EXPECT_FALSE(state.last_login("lateuser").has_value());
    std::filesystem::remove_all(path.parent_path());
}

TEST(PersonaState, EveryByteAndPaddingRoundTrips) {
    const auto path = temp_state("bytes");
    std::string all_bytes;
    for (int byte = 0; byte < 256; ++byte) {
        all_bytes += static_cast<char>(byte);
    }
    {
        PersonaState state(path);
        (void)state.remember_files({{"one", "a", "deploy", 1},
                                    {"two", "ab", "deploy", 2},
                                    {"three", "abc", "deploy", 3},
                                    {"four", "abcd", "deploy", 4},
                                    {"all.bin", all_bytes, "deploy", 5}});
    }
    {
        PersonaState state(path);
        const auto files = state.remembered_files();
        ASSERT_EQ(files.size(), 5U);
        EXPECT_EQ(files[0].content, "a");
        EXPECT_EQ(files[1].content, "ab");
        EXPECT_EQ(files[2].content, "abc");
        EXPECT_EQ(files[3].content, "abcd");
        EXPECT_EQ(files[4].content, all_bytes);
    }
    std::filesystem::remove_all(path.parent_path());
}

TEST(PersonaClock, AClockBackedByState) {
    const auto path = temp_state("clock-state");
    auto state = std::make_shared<PersonaState>(path);
    const arapuca::core::PersonaClock clock(state, "ssh", 1000.0);
    EXPECT_GE(clock.uptime_seconds(), 1000.0);
    EXPECT_LT(clock.uptime_seconds(), 1100.0);
    EXPECT_EQ(clock.persona(), "ssh");
    EXPECT_EQ(clock.state(), state);
    clock.note_uptime();
    // The same persona through a second clock keeps the same boot.
    const arapuca::core::PersonaClock again(state, "ssh", 9999.0);
    EXPECT_EQ(again.boot_epoch(), clock.boot_epoch());
    // A fixed clock has no state to note into.
    auto fixed = PersonaClock::fixed("telnet", 50.0, 1'800'000'000);
    fixed->note_uptime();
    EXPECT_EQ(fixed->state(), nullptr);
    std::filesystem::remove_all(path.parent_path());
}

}  // namespace
