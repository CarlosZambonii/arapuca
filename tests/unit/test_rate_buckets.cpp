#include <arapuca/util/rate_buckets.hpp>

#include <gtest/gtest.h>

#include <chrono>
#include <string>

namespace {

using arapuca::util::RateBuckets;
using std::chrono::seconds;

TEST(RateBuckets, AllowsAMinutesWorthThenRefuses) {
    RateBuckets buckets(3, 16);
    const auto now = RateBuckets::Clock::now();
    EXPECT_TRUE(buckets.allow("a", now));
    EXPECT_TRUE(buckets.allow("a", now));
    EXPECT_TRUE(buckets.allow("a", now));
    EXPECT_FALSE(buckets.allow("a", now));
    // Another address has its own bucket.
    EXPECT_TRUE(buckets.allow("b", now));
}

TEST(RateBuckets, RefillsOverTime) {
    RateBuckets buckets(3, 16);
    const auto now = RateBuckets::Clock::now();
    for (int i = 0; i < 3; ++i) {
        EXPECT_TRUE(buckets.allow("a", now));
    }
    EXPECT_FALSE(buckets.allow("a", now + seconds{10}));
    EXPECT_TRUE(buckets.allow("a", now + seconds{20}));
}

// Cycling through addresses cannot grow the table past its cap; the oldest
// key is pushed out and starts again with a full bucket.
TEST(RateBuckets, TheTableStaysBounded) {
    RateBuckets buckets(1, 4);
    const auto now = RateBuckets::Clock::now();
    EXPECT_TRUE(buckets.allow("first", now));
    EXPECT_FALSE(buckets.allow("first", now));
    for (int i = 0; i < 10; ++i) {
        EXPECT_TRUE(buckets.allow("k" + std::to_string(i), now + seconds{i + 1}));
    }
    EXPECT_LE(buckets.size(), 4U);
}

}  // namespace
