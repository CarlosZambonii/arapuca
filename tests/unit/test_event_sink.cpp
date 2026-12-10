#include <arapuca/core/event_sink.hpp>

#include <nlohmann/json.hpp>

#include <gtest/gtest.h>

#include <chrono>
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

// /dev/full accepts the buffered write and fails the flush with ENOSPC. The
// failed flush must leave the events pending, so the next due flush tries
// again instead of treating the buffer as written.
TEST_F(SinkTest, FailedFlushStaysPendingAndIsRetried) {
    if (!std::filesystem::exists("/dev/full")) {
        GTEST_SKIP() << "no /dev/full on this system";
    }
    JsonlFileSink sink("/dev/full", 1000, std::chrono::milliseconds{0});
    sink.write(make_event("id"));
    const auto after_write = sink.write_failures();
    EXPECT_GE(after_write, 1U);

    sink.flush_if_due();
    EXPECT_GT(sink.write_failures(), after_write);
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
