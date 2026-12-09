#include <arapuca/core/event_bus.hpp>
#include <arapuca/core/limits.hpp>

#include <gtest/gtest.h>

#include <atomic>
#include <chrono>
#include <thread>
#include <vector>

namespace {

using arapuca::core::Event;
using arapuca::core::EventBus;
using arapuca::core::EventType;
using namespace std::chrono_literals;

Event make_event() {
    return Event::make(EventType::SshCommand, "arapuca-test");
}

TEST(EventBus, PublishAndConsume) {
    EventBus bus(10);
    EXPECT_TRUE(bus.publish(make_event()));
    EXPECT_EQ(1U, bus.size());

    std::vector<Event> out;
    EXPECT_EQ(1U, bus.consume(out, 10, 10ms));
    EXPECT_EQ(1U, out.size());
    EXPECT_EQ(0U, bus.size());
}

// The bound is a safety control, not a tuning knob: an unbounded queue turns a
// flood into an out of memory kill on a 1 GB machine.
TEST(EventBus, RefusesWhenFullAndCountsTheDrop) {
    EventBus bus(3);
    EXPECT_TRUE(bus.publish(make_event()));
    EXPECT_TRUE(bus.publish(make_event()));
    EXPECT_TRUE(bus.publish(make_event()));

    EXPECT_FALSE(bus.publish(make_event()));
    EXPECT_FALSE(bus.publish(make_event()));

    EXPECT_EQ(3U, bus.size());
    EXPECT_EQ(2U, bus.dropped());
}

TEST(EventBus, CaptureDisplacesHttpAtTheByteLimit) {
    EventBus bus(10);
    auto http = Event::make(EventType::HttpRequest, "arapuca-test");
    http.detail["body"] = std::string(static_cast<std::size_t>(17) * 1024U * 1024U, 'a');
    auto capture = Event::make(EventType::CaptureDownload, "arapuca-test");
    capture.detail["body"] = std::string(static_cast<std::size_t>(17) * 1024U * 1024U, 'b');
    ASSERT_TRUE(bus.publish(std::move(http)));
    ASSERT_TRUE(bus.publish(std::move(capture)));
    EXPECT_EQ(1U, bus.dropped());

    std::vector<Event> out;
    ASSERT_EQ(1U, bus.consume(out, 10, 10ms));
    EXPECT_EQ(EventType::CaptureDownload, out.front().type);
}

TEST(EventBus, LoginAttemptsAreNeverDisplacedAndWaitIsBounded) {
    EventBus bus(2);
    ASSERT_TRUE(bus.publish(Event::make(EventType::HttpLoginAttempt, "arapuca-test")));
    ASSERT_TRUE(bus.publish(Event::make(EventType::HttpRequest, "arapuca-test")));

    // A Telnet login displaces the plain request, never the HTTP login.
    ASSERT_TRUE(bus.publish(Event::make(EventType::TelnetAuthAttempt, "arapuca-test")));
    EXPECT_EQ(1U, bus.dropped());

    // With nothing left to displace and no consumer, it gives up in bounded time.
    const auto started = std::chrono::steady_clock::now();
    EXPECT_FALSE(bus.publish(Event::make(EventType::SshAuthAttempt, "arapuca-test")));
    EXPECT_LT(std::chrono::steady_clock::now() - started, 10s);
    EXPECT_EQ(2U, bus.dropped());

    std::vector<Event> out;
    ASSERT_EQ(2U, bus.consume(out, 10, 10ms));
    EXPECT_EQ(EventType::HttpLoginAttempt, out.at(0).type);
    EXPECT_EQ(EventType::TelnetAuthAttempt, out.at(1).type);
}

// An HTTP login is published from an HTTP worker, which must not be held
// for the publish wait when the bus is full of events it cannot displace.
TEST(EventBus, AnHttpLoginDoesNotWaitForRoom) {
    EventBus bus(2);
    ASSERT_TRUE(bus.publish(Event::make(EventType::SshAuthAttempt, "arapuca-test")));
    ASSERT_TRUE(bus.publish(Event::make(EventType::TelnetAuthAttempt, "arapuca-test")));
    const auto started = std::chrono::steady_clock::now();
    EXPECT_FALSE(bus.publish(Event::make(EventType::HttpLoginAttempt, "arapuca-test")));
    EXPECT_LT(std::chrono::steady_clock::now() - started,
              std::chrono::milliseconds(arapuca::limits::kEventPublishWaitMillis / 4));
    EXPECT_EQ(1U, bus.dropped());

    // It still displaces a plain request when there is one.
    EventBus other(1);
    ASSERT_TRUE(other.publish(Event::make(EventType::HttpRequest, "arapuca-test")));
    EXPECT_TRUE(other.publish(Event::make(EventType::HttpLoginAttempt, "arapuca-test")));
    EXPECT_EQ(1U, other.dropped());
}

TEST(EventBus, ZeroCapacityIsClampedNotFatal) {
    EventBus bus(0);
    EXPECT_EQ(1U, bus.capacity());
    EXPECT_TRUE(bus.publish(make_event()));
    EXPECT_FALSE(bus.publish(make_event()));
}

TEST(EventBus, ConsumeRespectsTheBatchLimit) {
    EventBus bus(10);
    for (int i = 0; i < 7; ++i) {
        EXPECT_TRUE(bus.publish(make_event()));
    }

    std::vector<Event> out;
    EXPECT_EQ(3U, bus.consume(out, 3, 10ms));
    EXPECT_EQ(4U, bus.size());
}

TEST(EventBus, ConsumeReturnsZeroOnTimeoutWhenEmpty) {
    EventBus bus(10);
    std::vector<Event> out;
    const auto started = std::chrono::steady_clock::now();
    EXPECT_EQ(0U, bus.consume(out, 10, 50ms));
    EXPECT_GE(std::chrono::steady_clock::now() - started, 40ms);
}

TEST(EventBus, CloseRefusesFurtherPublishes) {
    EventBus bus(10);
    bus.close();
    EXPECT_TRUE(bus.closed());
    EXPECT_FALSE(bus.publish(make_event()));
    EXPECT_EQ(1U, bus.dropped());
}

TEST(EventBus, CloseWakesABlockedConsumer) {
    EventBus bus(10);
    std::atomic<bool> returned{false};

    std::thread consumer([&] {
        std::vector<Event> out;
        (void)bus.consume(out, 10, 10s);
        returned = true;
    });

    std::this_thread::sleep_for(50ms);
    EXPECT_FALSE(returned.load());
    bus.close();
    consumer.join();
    EXPECT_TRUE(returned.load());
}

TEST(EventBus, ClosedBusStillDrainsWhatIsQueued) {
    EventBus bus(10);
    EXPECT_TRUE(bus.publish(make_event()));
    bus.close();

    std::vector<Event> out;
    EXPECT_EQ(1U, bus.consume(out, 10, 10ms));
}

TEST(EventBus, ManyProducersOneConsumerLoseNothing) {
    constexpr std::size_t kProducers = 8;
    constexpr std::size_t kPerProducer = 500;
    EventBus bus(kProducers * kPerProducer);

    std::vector<std::thread> producers;
    producers.reserve(kProducers);
    for (std::size_t i = 0; i < kProducers; ++i) {
        producers.emplace_back([&bus] {
            for (std::size_t n = 0; n < kPerProducer; ++n) {
                (void)bus.publish(make_event());
            }
        });
    }
    for (auto& thread : producers) {
        thread.join();
    }

    std::vector<Event> out;
    while (bus.consume(out, 128, 10ms) > 0) {
    }
    EXPECT_EQ(kProducers * kPerProducer, out.size());
    EXPECT_EQ(0U, bus.dropped());
}

// The lifecycle carries the drop counters and the stop the sensor_silent
// alert reads. It waits for room like a login does, instead of being refused
// at once and lost.
TEST(EventBus, LifecycleEventsWaitForRoomInsteadOfDropping) {
    EventBus bus(1);
    ASSERT_TRUE(bus.publish(Event::make(EventType::SshCommand, "arapuca-test")));

    std::thread consumer([&bus] {
        std::this_thread::sleep_for(50ms);
        std::vector<Event> out;
        (void)bus.consume(out, 1, 10ms);
    });
    EXPECT_TRUE(bus.publish(Event::make(EventType::HoneypotLifecycle, "arapuca-test")));
    consumer.join();
    EXPECT_EQ(0U, bus.dropped());
}

TEST(EventBus, ByteEstimateIsNeverBelowTheStringsItCarries) {
    Event event = Event::make(EventType::SshCommand, "arapuca-test");
    event.src_ip = "203.0.113.45";
    event.detail = {{"command", std::string(5000, 'x')}, {"seq", 1}, {"args", {"a", "b"}}};
    EXPECT_GE(event.approximate_bytes(), event.to_jsonl().size());
}

}  // namespace
