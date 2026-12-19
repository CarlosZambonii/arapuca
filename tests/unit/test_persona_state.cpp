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
    const std::string pair = again->address + ":" + std::to_string(again->port);
    EXPECT_TRUE(seen.contains(pair)) << pair;
    // The auth log line for a visit names the same staged pair the
    // MOTD will: scrubbing keeps an already staged address.
    state.append_auth_log({"Dec 18 01:00:00 srv sshd[1]: Accepted password for deploy from " +
                           again->address + " port " + std::to_string(again->port) + " ssh2"});
    const auto log = state.auth_log_lines();
    ASSERT_FALSE(log.empty());
    EXPECT_NE(log.back().find(again->address), std::string::npos) << log.back();
    EXPECT_NE(log.back().find("port " + std::to_string(again->port)), std::string::npos)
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

}  // namespace
