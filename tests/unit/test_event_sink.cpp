#include <arapuca/core/event_sink.hpp>
#include <arapuca/core/limits.hpp>

#include <nlohmann/json.hpp>

#include <gtest/gtest.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <unistd.h>

#include <chrono>
#include <csignal>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <memory>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

namespace {

using arapuca::core::Event;
using arapuca::core::EventType;
using arapuca::core::JsonlFileSink;

class SinkTest : public ::testing::Test {
protected:
    void SetUp() override {
        dir_ =
            std::filesystem::temp_directory_path() /
            ("arapuca-sink-" + std::to_string(::testing::UnitTest::GetInstance()->random_seed()) +
             "-" + ::testing::UnitTest::GetInstance()->current_test_info()->name());
        std::filesystem::remove_all(dir_);
        path_ = dir_ / "events.jsonl";
    }

    void TearDown() override {
        std::filesystem::remove_all(dir_);
    }

    static Event make_event(const std::string& command) {
        Event event = Event::make(EventType::SshCommand, "arapuca-test");
        event.src_ip = "203.0.113.45";
        event.detail = {{"command", command}};
        return event;
    }

    [[nodiscard]] std::vector<std::string> read_lines() const {
        std::vector<std::string> lines;
        std::ifstream input(path_);
        std::string line;
        while (std::getline(input, line)) {
            lines.push_back(line);
        }
        return lines;
    }

    std::filesystem::path dir_;
    std::filesystem::path path_;
};

TEST_F(SinkTest, CreatesMissingParentDirectories) {
    const JsonlFileSink sink(path_);
    EXPECT_TRUE(std::filesystem::exists(dir_));
}

TEST_F(SinkTest, WritesOneParseableLinePerEvent) {
    {
        JsonlFileSink sink(path_);
        sink.write(make_event("whoami"));
        sink.write(make_event("uname -a"));
        sink.flush();
    }

    const auto lines = read_lines();
    ASSERT_EQ(2U, lines.size());
    EXPECT_EQ("whoami", nlohmann::json::parse(lines[0]).at("command").get<std::string>());
    EXPECT_EQ("uname -a", nlohmann::json::parse(lines[1]).at("command").get<std::string>());
}

TEST_F(SinkTest, MultilineCommandStaysOnOneLine) {
    {
        JsonlFileSink sink(path_);
        sink.write(make_event("echo a\nrm -rf /\n"));
        sink.flush();
    }
    EXPECT_EQ(1U, read_lines().size());
}

TEST_F(SinkTest, CountsWhatItWrote) {
    JsonlFileSink sink(path_);
    for (int i = 0; i < 5; ++i) {
        sink.write(make_event("ls"));
    }
    EXPECT_EQ(5U, sink.written());
}

TEST_F(SinkTest, AppendsInsteadOfTruncatingOnReopen) {
    {
        JsonlFileSink sink(path_);
        sink.write(make_event("first"));
        sink.flush();
    }
    {
        JsonlFileSink sink(path_);
        sink.write(make_event("second"));
        sink.flush();
    }
    EXPECT_EQ(2U, read_lines().size());
}

// logrotate moves the file aside and signals the process. Until reopen() is
// called the sink keeps writing to the moved file, and after it, to the new
// path. Getting this wrong silently stops all telemetry after the first
// rotation, which is a failure mode worth a test of its own.
TEST_F(SinkTest, ReopenFollowsTheRotatedPath) {
    JsonlFileSink sink(path_);
    sink.write(make_event("before rotation"));
    sink.flush();

    const auto rotated = dir_ / "events.jsonl.1";
    std::filesystem::rename(path_, rotated);

    EXPECT_TRUE(sink.reopen());
    sink.write(make_event("after rotation"));
    sink.flush();

    ASSERT_TRUE(std::filesystem::exists(rotated));
    ASSERT_TRUE(std::filesystem::exists(path_));

    const auto lines = read_lines();
    ASSERT_EQ(1U, lines.size());
    EXPECT_EQ("after rotation", nlohmann::json::parse(lines[0]).at("command").get<std::string>());
}

TEST_F(SinkTest, FailedReopenKeepsWritingToTheRotatedFile) {
    JsonlFileSink sink(path_);
    const auto rotated = dir_ / "events.jsonl.1";
    std::filesystem::rename(path_, rotated);
    ASSERT_TRUE(std::filesystem::create_directory(path_));

    EXPECT_FALSE(sink.reopen());
    sink.write(make_event("after failed rotation"));
    sink.flush();

    std::ifstream input(rotated);
    std::string line;
    ASSERT_TRUE(std::getline(input, line));
    EXPECT_EQ("after failed rotation", nlohmann::json::parse(line).at("command"));
}

// The log has a size cap of its own, because logrotate runs on a timer
// and a flood between runs must not fill the volume. Past the cap the
// sink rotates aside, keeping one rotated file, and loses nothing.

TEST_F(SinkTest, RefusesSymlinkAndFifoAndCreatesPrivate) {
    std::filesystem::create_directories(dir_);
    const auto target = dir_ / "target";
    { std::ofstream(target) << "keep\n"; }
    std::filesystem::create_symlink(target, path_);
    EXPECT_THROW(const JsonlFileSink sink(path_), std::runtime_error);
    std::filesystem::remove(path_);
    ASSERT_EQ(0, ::mkfifo(path_.c_str(), 0600));
    EXPECT_THROW(const JsonlFileSink sink(path_), std::runtime_error);
    std::filesystem::remove(path_);
    const mode_t old_umask = ::umask(0022);
    { const JsonlFileSink sink(path_); }
    ::umask(old_umask);

    struct stat info {};

    ASSERT_EQ(0, ::stat(path_.c_str(), &info));
    EXPECT_EQ(0600, info.st_mode & 0777);
}

TEST_F(SinkTest, FailedReopenIsRetriedOnTheNextWrite) {
    JsonlFileSink sink(path_);
    sink.write(make_event("before"));
    sink.flush();
    const auto rotated = dir_ / "events.jsonl.1";
    std::filesystem::rename(path_, rotated);
    ASSERT_TRUE(std::filesystem::create_directory(path_));
    EXPECT_FALSE(sink.reopen());
    std::filesystem::remove(path_);
    sink.write(make_event("after"));
    sink.flush();
    const auto lines = read_lines();
    ASSERT_EQ(1U, lines.size());
    EXPECT_EQ("after", nlohmann::json::parse(lines[0]).at("command"));
}

// One rotation scenario end to end, kept in one test.
// NOLINTNEXTLINE(readability-function-cognitive-complexity)
TEST_F(SinkTest, RotatesBySizeAndKeepsOneRotatedFile) {
    constexpr std::uint64_t kCap = 4096;
    std::uint64_t rotations = 0;
    {
        JsonlFileSink sink(path_, 1, std::chrono::milliseconds{0}, kCap);
        for (int i = 0; i < 200; ++i) {
            sink.write(make_event("command-" + std::to_string(i)));
        }
        sink.flush();
        rotations = sink.rotations();
        EXPECT_EQ(200U, sink.written());
        EXPECT_EQ(0U, sink.quota_dropped());
    }
    EXPECT_GT(rotations, 0U);
    const auto rotated = path_.string() + ".1";
    ASSERT_TRUE(std::filesystem::exists(rotated));
    // Bounded: the live file and the one rotated file, each at most the
    // cap plus one line.
    EXPECT_LE(std::filesystem::file_size(path_), kCap + 1024);
    EXPECT_LE(std::filesystem::file_size(rotated), kCap + 1024);
    // The newest event is in the live file.
    const auto lines = read_lines();
    ASSERT_FALSE(lines.empty());
    EXPECT_EQ("command-199", nlohmann::json::parse(lines.back()).at("command"));
}

// A log left oversized by a previous run rotates on the first write:
// what is already in the file counts against the cap.
TEST_F(SinkTest, AnOversizedExistingLogRotatesOnTheFirstWrite) {
    std::filesystem::create_directories(dir_);
    {
        std::ofstream existing(path_);
        existing << std::string(8192, 'x') << "\n";
    }
    JsonlFileSink sink(path_, 1, std::chrono::milliseconds{0}, 4096);
    sink.write(make_event("fresh"));
    sink.flush();
    // The new file fills to the cap again while the limit holds, so a
    // second rotation is honest; one per event would be in the tens.
    EXPECT_GE(sink.rotations(), 1U);
    EXPECT_LE(sink.rotations(), 3U);
    const auto lines = read_lines();
    ASSERT_EQ(1U, lines.size());
    EXPECT_EQ("fresh", nlohmann::json::parse(lines.front()).at("command"));
}

// When rotation cannot happen the event is dropped and counted, never
// silently, and the sink keeps trying on the next event.
TEST_F(SinkTest, FailedRotationDropsAreCounted) {
    std::filesystem::create_directories(dir_);
    // A directory where the rotated file would land: rename refuses.
    std::filesystem::create_directories(path_.string() + ".1");
    JsonlFileSink sink(path_, 1, std::chrono::milliseconds{0}, 1024);
    for (int i = 0; i < 50; ++i) {
        sink.write(make_event("command-" + std::to_string(i)));
    }
    sink.flush();
    EXPECT_GT(sink.quota_dropped(), 0U);
    EXPECT_EQ(50U, sink.written() + sink.quota_dropped());
    EXPECT_EQ(0U, sink.rotations());
}

// One line larger than the cap is written to an empty file rather than
// dropped for ever.
TEST_F(SinkTest, ASingleLineLargerThanTheCapIsStillWritten) {
    JsonlFileSink sink(path_, 1, std::chrono::milliseconds{0}, 128);
    sink.write(make_event(std::string(2000, 'a')));
    sink.flush();
    EXPECT_EQ(1U, sink.written());
    EXPECT_EQ(0U, sink.quota_dropped());
    EXPECT_EQ(1U, read_lines().size());
}

// A rotation that fails after the file was let go used to kill the
// sink for good: file_ stayed null and write() never tried to reopen,
// so one transient failure silenced the log until restart. The sink
// keeps its descriptor across a failed rotation and reopens on write
// once the path is back.
TEST_F(SinkTest, FailedRotationDoesNotKillTheSink) {
    JsonlFileSink sink(path_, 1, std::chrono::milliseconds{0}, 1024);
    for (int i = 0; i < 3; ++i) {
        sink.write(make_event("command-" + std::to_string(i)));
    }
    sink.flush();

    // The directory vanishes under the sink, replaced by a file: the
    // rotation rename and the reopen both fail.
    const auto moved = dir_.string() + "-moved";
    std::filesystem::rename(dir_, moved);
    { const std::ofstream blocker(dir_); }
    for (int i = 0; i < 30; ++i) {
        sink.write(make_event("during-outage-" + std::to_string(i)));
    }

    std::filesystem::remove(dir_);
    std::filesystem::rename(moved, dir_);
    sink.write(make_event("recovered"));
    sink.flush();

    bool found = false;
    for (const std::string& line : read_lines()) {
        if (line.find("recovered") != std::string::npos) {
            found = true;
        }
    }
    const auto rotated = path_.string() + ".1";
    if (std::filesystem::exists(rotated)) {
        std::ifstream input(rotated);
        std::string line;
        while (std::getline(input, line)) {
            if (line.find("recovered") != std::string::npos) {
                found = true;
            }
        }
    }
    EXPECT_TRUE(found) << "the sink never wrote again after the failed rotation";
}

// Rotating must not widen the log's mode: a 0600 log rotated under a
// 0022 umask used to come back 0644. What the rotation discards, the
// previous rotated file, is counted instead of vanishing silently.
TEST_F(SinkTest, RotationKeepsTheModeAndCountsWhatItDiscards) {
    const mode_t old_umask = ::umask(0022);
    std::filesystem::create_directories(dir_);
    {
        std::ofstream previous(path_.string() + ".1");
        previous << std::string(5000, 'x') << "\n";
    }
    {
        JsonlFileSink sink(path_, 1, std::chrono::milliseconds{0}, 1024);
        std::filesystem::permissions(
            path_,
            std::filesystem::perms::owner_read | std::filesystem::perms::owner_write,
            std::filesystem::perm_options::replace);
        for (int i = 0; i < 50 && sink.rotations() == 0; ++i) {
            sink.write(make_event("command-" + std::to_string(i)));
        }
        ASSERT_EQ(1U, sink.rotations());
        EXPECT_GE(sink.rotation_discarded_bytes(), 5001U);
        const auto mode = std::filesystem::status(path_).permissions();
        EXPECT_EQ(std::filesystem::perms::owner_read | std::filesystem::perms::owner_write, mode);
    }
    ::umask(old_umask);
}

// A symlink where the rotated file would land is not replaced: the
// rotation is refused and counted, the link and its target stand.
TEST_F(SinkTest, RotationRefusesToReplaceASymlink) {
    std::filesystem::create_directories(dir_);
    const auto victim = dir_ / "victim";
    {
        std::ofstream out(victim);
        out << "keep me\n";
    }
    std::filesystem::create_symlink(victim, path_.string() + ".1");
    JsonlFileSink sink(path_, 1, std::chrono::milliseconds{0}, 1024);
    for (int i = 0; i < 50; ++i) {
        sink.write(make_event("command-" + std::to_string(i)));
    }
    sink.flush();
    EXPECT_EQ(0U, sink.rotations());
    EXPECT_GT(sink.quota_dropped(), 0U);
    EXPECT_TRUE(std::filesystem::is_symlink(path_.string() + ".1"));
    std::ifstream input(victim);
    std::string kept;
    std::getline(input, kept);
    EXPECT_EQ("keep me", kept);
}

TEST_F(SinkTest, FlushesAutomaticallyAfterTheConfiguredCount) {
    JsonlFileSink sink(path_, 2, std::chrono::hours{1});
    sink.write(make_event("one"));
    sink.write(make_event("two"));
    // Two events with flush_every of two means the data is on disk already,
    // without an explicit flush call.
    EXPECT_EQ(2U, read_lines().size());
}

TEST_F(SinkTest, FlushesPendingEventAfterTheIntervalWithoutAnotherWrite) {
    constexpr auto kInterval = std::chrono::milliseconds{200};
    JsonlFileSink sink(path_, 2, kInterval);
    sink.write(make_event("one"));
    ASSERT_TRUE(read_lines().empty());

    std::this_thread::sleep_for(kInterval);
    sink.flush_if_due();

    const auto lines = read_lines();
    ASSERT_EQ(1U, lines.size());
    EXPECT_EQ("one", nlohmann::json::parse(lines[0]).at("command"));
}

TEST_F(SinkTest, ThrowsWhenThePathCannotBeOpened) {
    const auto bad = std::filesystem::path("/proc/arapuca-cannot-exist/events.jsonl");
    EXPECT_THROW({ const JsonlFileSink sink(bad); }, std::runtime_error);
}

// The log must be a regular file: /dev/full, a FIFO and a symlink
// are all refused at open instead of blocking or swallowing events.
TEST_F(SinkTest, ADeviceIsNotAnEventLog) {
    if (!std::filesystem::exists("/dev/full")) {
        GTEST_SKIP() << "no /dev/full on this system";
    }
    EXPECT_THROW({ const JsonlFileSink sink("/dev/full"); }, std::runtime_error);
}

// A short write ends mid-line; the sink truncates the torn tail so
// the next event is its own parseable line, not glued to corrupt text.
TEST_F(SinkTest, AShortWriteIsTruncatedBeforeTheNextEvent) {
    JsonlFileSink sink(path_, 1000, std::chrono::hours{1});
    sink.write(make_event("torn"));

    struct rlimit limit {};

    ASSERT_EQ(0, ::getrlimit(RLIMIT_FSIZE, &limit));
    const struct rlimit saved = limit;
    limit.rlim_cur = 10;
    (void)std::signal(SIGXFSZ, SIG_IGN);
    ASSERT_EQ(0, ::setrlimit(RLIMIT_FSIZE, &limit));
    sink.flush();
    ASSERT_EQ(0, ::setrlimit(RLIMIT_FSIZE, &saved));
    EXPECT_GE(sink.write_failures(), 1U);

    sink.write(make_event("whole"));
    sink.flush();
    const auto lines = read_lines();
    ASSERT_EQ(1U, lines.size());
    EXPECT_EQ("whole", nlohmann::json::parse(lines[0]).at("command"));
}

/// Holds the process's file size limit at `bytes` for one scope, so writes
/// past it fail as on a full disk (EFBIG, SIGXFSZ ignored).
class FileSizeLimit {
public:
    explicit FileSizeLimit(rlim_t bytes) {
        EXPECT_EQ(0, ::getrlimit(RLIMIT_FSIZE, &saved_));
        (void)std::signal(SIGXFSZ, SIG_IGN);
        struct rlimit limit = saved_;
        limit.rlim_cur = bytes;
        EXPECT_EQ(0, ::setrlimit(RLIMIT_FSIZE, &limit));
    }

    FileSizeLimit(const FileSizeLimit&) = delete;
    FileSizeLimit& operator=(const FileSizeLimit&) = delete;
    FileSizeLimit(FileSizeLimit&&) = delete;
    FileSizeLimit& operator=(FileSizeLimit&&) = delete;

    ~FileSizeLimit() {
        (void)::setrlimit(RLIMIT_FSIZE, &saved_);
    }

private:
    struct rlimit saved_ {};
};

// A disk that takes nothing must not grow the sink's memory: past its
// bound new events are dropped and counted, and what was held lands once
// the disk takes writes again.
TEST_F(SinkTest, PendingTextIsBoundedWhileTheDiskRefusesWrites) {
    JsonlFileSink sink(path_, 1, std::chrono::hours{1});
    sink.write(make_event("first"));
    sink.flush();
    const auto landed = std::filesystem::file_size(path_);
    const std::string big(4096, 'x');
    constexpr int kEvents = 4000;  // about 16 MiB of lines
    {
        const FileSizeLimit full(landed);
        for (int i = 0; i < kEvents; ++i) {
            sink.write(make_event(big));
        }
    }
    sink.write(make_event("after"));
    sink.flush();
    const auto lines = read_lines();
    const std::size_t line_size = lines.at(1).size() + 1;
    EXPECT_LT(lines.size(), static_cast<std::size_t>(kEvents));
    EXPECT_LE((lines.size() - 2) * line_size, arapuca::limits::kMaxEventSinkPendingBytes);
    EXPECT_GE(sink.write_failures(), static_cast<std::uint64_t>(kEvents) / 2);
    EXPECT_EQ("after", nlohmann::json::parse(lines.back()).at("command"));
}

// A rotation reached while a failed flush left text pending: the text goes
// to the new file, the byte count includes it, and a short write there is
// repaired at the right offset. Every line in the log still parses, and
// the sink rotates a few times, not on every event.
TEST_F(SinkTest, RotationWithPendingTextKeepsTheLogParseable) {
    JsonlFileSink sink(path_, 1, std::chrono::hours{1}, 8192);
    const std::string body(150, 'y');
    for (int i = 0; i < 10; ++i) {
        sink.write(make_event(body));
    }
    sink.flush();
    const auto landed = std::filesystem::file_size(path_);
    {
        // The old file sits exactly at the limit, so its flushes fail. The
        // lines that pile up have other lengths, so the short write in the
        // new file stops mid-line.
        const FileSizeLimit full(landed);
        for (int i = 0; i < 30; ++i) {
            sink.write(make_event(body + std::string(static_cast<std::size_t>(17 + i % 5), 'z')));
        }
    }
    sink.write(make_event("whole"));
    sink.flush();
    // The new file fills to the cap again while the limit holds, so a
    // second rotation is honest; one per event would be in the tens.
    EXPECT_GE(sink.rotations(), 1U);
    EXPECT_LE(sink.rotations(), 3U);
    // Both the live log and the rotated one: a torn tail left in place
    // moves to .1 at the next rotation.
    for (const auto& file : {path_, std::filesystem::path(path_.string() + ".1")}) {
        std::ifstream input(file);
        for (std::string line; std::getline(input, line);) {
            EXPECT_TRUE(nlohmann::json::accept(line)) << file << ": " << line;
        }
    }
    EXPECT_EQ("whole", nlohmann::json::parse(read_lines().back()).at("command"));
}

/// A sink that keeps what it was given, in order, so the fan-out can be
/// checked without a file.
class RecordingSink final : public arapuca::core::EventSink {
public:
    void write(const Event& event) override {
        events.push_back(event);
    }

    void flush() override {
        ++flushes;
    }

    std::vector<Event> events;
    int flushes = 0;
};

/// A sink that refuses everything, so the fan-out can prove the failure
/// stays with it.
class FailingSink final : public arapuca::core::EventSink {
public:
    void write(const Event& /*event*/) override {
        throw std::runtime_error("sink is down");
    }

    void flush() override {
        throw std::runtime_error("sink is down");
    }
};

/// A sink that throws something that is not a std::exception, so the fan-out
/// can prove a foreign throw is counted, not fatal.
class ForeignThrowingSink final : public arapuca::core::EventSink {
public:
    void write(const Event& /*event*/) override {
        throw 42;
    }

    void flush() override {
        throw 42;
    }
};

std::vector<std::string> commands_of(const RecordingSink& sink) {
    std::vector<std::string> commands;
    commands.reserve(sink.events.size());
    for (const Event& event : sink.events) {
        commands.push_back(event.detail.at("command").get<std::string>());
    }
    return commands;
}

TEST_F(SinkTest, FanOutDeliversEveryEventToEverySinkInOrder) {
    arapuca::core::FanOutSink fan;
    auto first = std::make_unique<RecordingSink>();
    auto second = std::make_unique<RecordingSink>();
    RecordingSink* first_ptr = first.get();
    RecordingSink* second_ptr = second.get();
    fan.add(std::move(first));
    fan.add(std::move(second));
    ASSERT_EQ(2U, fan.size());

    fan.write(make_event("whoami"));
    fan.write(make_event("uname -a"));
    fan.flush();
    fan.flush_if_due();

    EXPECT_EQ((std::vector<std::string>{"whoami", "uname -a"}), commands_of(*first_ptr));
    EXPECT_EQ((std::vector<std::string>{"whoami", "uname -a"}), commands_of(*second_ptr));
    EXPECT_EQ(2, first_ptr->flushes);
    EXPECT_EQ(2, second_ptr->flushes);
    EXPECT_EQ((std::vector<std::uint64_t>{0, 0}), fan.write_failures());
}

TEST_F(SinkTest, FanOutIsolatesAFailingSink) {
    arapuca::core::FanOutSink fan;
    auto first = std::make_unique<RecordingSink>();
    auto second = std::make_unique<RecordingSink>();
    RecordingSink* first_ptr = first.get();
    RecordingSink* second_ptr = second.get();
    fan.add(std::move(first));
    fan.add(std::make_unique<FailingSink>());
    fan.add(std::move(second));

    // A throw in the middle sink must not stop the event reaching the last
    // one, and the failures are counted against the middle sink only: two
    // writes and the flush that followed them.
    fan.write(make_event("whoami"));
    fan.write(make_event("id"));
    fan.flush();

    EXPECT_EQ((std::vector<std::string>{"whoami", "id"}), commands_of(*first_ptr));
    EXPECT_EQ((std::vector<std::string>{"whoami", "id"}), commands_of(*second_ptr));
    EXPECT_EQ(1, first_ptr->flushes);
    EXPECT_EQ(1, second_ptr->flushes);
    EXPECT_EQ((std::vector<std::uint64_t>{0, 3, 0}), fan.write_failures());
}

TEST_F(SinkTest, FanOutIsolatesANonStandardThrow) {
    arapuca::core::FanOutSink fan;
    auto first = std::make_unique<RecordingSink>();
    auto second = std::make_unique<RecordingSink>();
    RecordingSink* first_ptr = first.get();
    RecordingSink* second_ptr = second.get();
    fan.add(std::move(first));
    fan.add(std::make_unique<ForeignThrowingSink>());
    fan.add(std::move(second));

    // A foreign throw must not escape the fan-out, let alone terminate the
    // writer thread: the event still reaches the last sink and the failures
    // are counted against the middle sink only.
    EXPECT_NO_THROW({
        fan.write(make_event("whoami"));
        fan.write(make_event("id"));
        fan.flush();
    });

    EXPECT_EQ((std::vector<std::string>{"whoami", "id"}), commands_of(*first_ptr));
    EXPECT_EQ((std::vector<std::string>{"whoami", "id"}), commands_of(*second_ptr));
    EXPECT_EQ((std::vector<std::uint64_t>{0, 3, 0}), fan.write_failures());
}

TEST_F(SinkTest, FanOutWithNoSinkTakesEventsQuietly) {
    arapuca::core::FanOutSink fan;
    ASSERT_EQ(0U, fan.size());
    EXPECT_NO_THROW({
        fan.write(make_event("whoami"));
        fan.flush();
        fan.flush_if_due();
    });
    EXPECT_TRUE(fan.write_failures().empty());
}

}  // namespace
