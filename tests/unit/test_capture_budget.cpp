#include <arapuca/capture/capture_budget.hpp>

#include <gtest/gtest.h>

#include <atomic>
#include <chrono>
#include <string>
#include <thread>
#include <vector>

namespace {

using arapuca::capture::CaptureBudget;
using Clock = CaptureBudget::Clock;

CaptureBudget make(std::size_t per_session,
                   std::size_t per_source,
                   std::size_t entries = 64,
                   std::size_t total = 1000) {
    return CaptureBudget(CaptureBudget::Limits{per_session, per_source, entries, total});
}

// The relay case: one session handing over a long list of URLs. Only the
// first few reach the capture engine.
TEST(CaptureBudget, ASessionStopsAtItsOwnLimit) {
    auto budget = make(3, 100);
    const auto now = Clock::now();
    EXPECT_TRUE(budget.admit("s1", "198.51.100.7", now));
    EXPECT_TRUE(budget.admit("s1", "198.51.100.7", now));
    EXPECT_TRUE(budget.admit("s1", "198.51.100.7", now));
    EXPECT_FALSE(budget.admit("s1", "198.51.100.7", now));
}

// A bot that reconnects gets a new session each time, so the source budget is
// what stops it.
TEST(CaptureBudget, AnAddressStopsAcrossSessions) {
    auto budget = make(100, 4);
    const auto now = Clock::now();
    for (int i = 0; i < 4; ++i) {
        EXPECT_TRUE(budget.admit("session-" + std::to_string(i), "198.51.100.7", now));
    }
    EXPECT_FALSE(budget.admit("session-new", "198.51.100.7", now));
    // Another address is untouched.
    EXPECT_TRUE(budget.admit("session-other", "203.0.113.9", now));
}

TEST(CaptureBudget, TheSourceBudgetComesBackAnHourLater) {
    auto budget = make(100, 2);
    const auto start = Clock::now();
    EXPECT_TRUE(budget.admit("a", "198.51.100.7", start));
    EXPECT_TRUE(budget.admit("b", "198.51.100.7", start));
    EXPECT_FALSE(budget.admit("c", "198.51.100.7", start + std::chrono::minutes(59)));
    EXPECT_TRUE(budget.admit("c", "198.51.100.7", start + std::chrono::hours(1)));
}

// A refused URL must not be charged, or the session would spend its budget on
// captures that never happened.
TEST(CaptureBudget, ARefusalChargesNothing) {
    auto budget = make(100, 1);
    const auto now = Clock::now();
    EXPECT_TRUE(budget.admit("a", "198.51.100.7", now));
    EXPECT_FALSE(budget.admit("b", "198.51.100.7", now));
    // The refused session still has its full budget once the address frees up.
    EXPECT_TRUE(budget.admit("b", "198.51.100.8", now));
    EXPECT_TRUE(budget.admit("c", "198.51.100.9", now));
}

// A flood of distinct addresses must not grow the table past its bound.
// Entries that have not expired are not evicted, so a new key is refused.
TEST(CaptureBudget, TheTableIsBounded) {
    auto budget = make(100, 100, 3);
    const auto now = Clock::now();
    EXPECT_TRUE(budget.admit("s", "198.51.100.1", now));
    EXPECT_TRUE(budget.admit("s", "198.51.100.2", now));
    EXPECT_TRUE(budget.admit("s", "198.51.100.3", now));
    EXPECT_FALSE(budget.admit("s", "198.51.100.4", now));
}

TEST(CaptureBudget, ExpiredEntriesMakeRoomInAFullTable) {
    auto budget = make(100, 100, 2);
    const auto start = Clock::now();
    EXPECT_TRUE(budget.admit("s1", "198.51.100.1", start));
    EXPECT_TRUE(budget.admit("s2", "198.51.100.2", start));
    EXPECT_TRUE(budget.admit("s3", "198.51.100.3", start + std::chrono::hours(2)));
}

TEST(CaptureBudget, FullSourceTableDoesNotInvalidateNewSession) {
    auto budget = make(100, 100, 2);
    const auto start = Clock::now();
    EXPECT_TRUE(budget.admit("s1", "198.51.100.1", start));
    EXPECT_TRUE(budget.admit("s1", "198.51.100.2", start));
    EXPECT_TRUE(budget.admit("s2", "198.51.100.3", start + std::chrono::hours(2)));
    EXPECT_TRUE(budget.admit("s2", "198.51.100.3", start + std::chrono::hours(2)));
}

// A botnet spreading a relay job across many addresses: each address is well
// inside its own budget, and the total is what stops it.
TEST(CaptureBudget, ManyAddressesStopAtTheTotal) {
    auto budget = make(100, 100, 64, 3);
    const auto now = Clock::now();
    EXPECT_TRUE(budget.admit("s1", "198.51.100.1", now));
    EXPECT_TRUE(budget.admit("s2", "198.51.100.2", now));
    EXPECT_TRUE(budget.admit("s3", "198.51.100.3", now));
    EXPECT_FALSE(budget.admit("s4", "198.51.100.4", now));
}

TEST(CaptureBudget, TheTotalComesBackAnHourLater) {
    auto budget = make(100, 100, 64, 2);
    const auto start = Clock::now();
    EXPECT_TRUE(budget.admit("s1", "198.51.100.1", start));
    EXPECT_TRUE(budget.admit("s2", "198.51.100.2", start + std::chrono::minutes(30)));
    EXPECT_FALSE(budget.admit("s3", "198.51.100.3", start + std::chrono::minutes(59)));
    EXPECT_TRUE(budget.admit("s3", "198.51.100.3", start + std::chrono::hours(1)));
    EXPECT_FALSE(budget.admit("s4", "198.51.100.4", start + std::chrono::hours(1)));
}

// A URL refused by the total must not charge the session or the address.
TEST(CaptureBudget, ARefusalByTheTotalChargesNothing) {
    auto budget = make(1, 1, 64, 1);
    const auto start = Clock::now();
    EXPECT_TRUE(budget.admit("s1", "198.51.100.1", start));
    EXPECT_FALSE(budget.admit("s2", "198.51.100.2", start));
    // An hour later s2 and its address still have their whole budget.
    EXPECT_TRUE(budget.admit("s2", "198.51.100.2", start + std::chrono::hours(1)));
}

// Expired entries used to linger until a table filled: a quiet sensor kept
// them for ever. admit() now sweeps at most once a minute, so a session
// idle for an hour is dropped on the next admit past the interval, even
// when nothing is full.
TEST(CaptureBudget, StaleEntriesAreSweptOnSchedule) {
    auto budget = make(100, 100, 1);
    const auto start = Clock::now();
    EXPECT_TRUE(budget.admit("s1", "198.51.100.1", start));
    // Thirty minutes on, the entry is stale but not expired: the sweep runs
    // and finds nothing to drop, so the table stays full.
    EXPECT_FALSE(budget.admit("s2", "198.51.100.2", start + std::chrono::minutes(30)));
    // Past the hour the session is expired, and the scheduled sweep drops
    // it, so the new session is admitted without the table ever filling.
    EXPECT_TRUE(budget.admit("s2", "198.51.100.2", start + std::chrono::minutes(61)));
}

TEST(CaptureBudget, ConcurrentAdmitsNeverExceedTheCaps) {
    auto budget = make(3, 4);
    const auto now = Clock::now();
    std::atomic<int> admitted{0};
    std::atomic<int> source_admitted{0};

    // Eight threads racing on one session: the per-session cap is 3, so
    // exactly three get in, however the calls interleave.
    {
        std::vector<std::thread> threads;
        threads.reserve(8);
        for (int i = 0; i < 8; ++i) {
            threads.emplace_back([&] {
                if (budget.admit("s1", "198.51.100.7", now)) {
                    ++admitted;
                }
            });
        }
        for (auto& thread : threads) {
            thread.join();
        }
    }
    EXPECT_EQ(3, admitted.load());

    // Eight threads racing on new sessions from one source: the per-source
    // cap is 4, so exactly four get in.
    {
        std::vector<std::thread> threads;
        threads.reserve(8);
        for (int i = 0; i < 8; ++i) {
            threads.emplace_back([&, i] {
                if (budget.admit("s" + std::to_string(i + 10), "198.51.100.8", now)) {
                    ++source_admitted;
                }
            });
        }
        for (auto& thread : threads) {
            thread.join();
        }
    }
    EXPECT_EQ(4, source_admitted.load());
}

}  // namespace
