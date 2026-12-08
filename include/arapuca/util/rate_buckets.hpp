// A token bucket per key, for "at most N per minute from one address".
//
// Each key starts with a full minute's worth of tokens and refills
// continuously. The table is bounded: when it is full, idle keys go first and
// then the least recently used one, so an attacker cycling through addresses
// cannot grow it, only push its own older entries out.
#pragma once

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <mutex>
#include <string>
#include <unordered_map>

namespace arapuca::util {

class RateBuckets {
public:
    using Clock = std::chrono::steady_clock;

    RateBuckets(double per_minute, std::size_t max_keys)
        : per_minute_(per_minute), max_keys_(max_keys == 0 ? 1 : max_keys) {}

    /// Take one token for `key`. False when its bucket is empty.
    bool allow(const std::string& key, Clock::time_point now = Clock::now()) {
        const std::lock_guard lock(mutex_);
        auto bucket = buckets_.find(key);
        if (bucket == buckets_.end()) {
            make_room_locked(now);
            bucket = buckets_.emplace(key, Bucket{per_minute_, now}).first;
        }
        auto& state = bucket->second;
        const std::chrono::duration<double> elapsed = now - state.updated;
        state.tokens = std::min(per_minute_, state.tokens + (elapsed.count() * per_minute_ / 60.0));
        state.updated = now;
        if (state.tokens < 1.0) {
            return false;
        }
        state.tokens -= 1.0;
        return true;
    }

    [[nodiscard]] std::size_t size() const {
        const std::lock_guard lock(mutex_);
        return buckets_.size();
    }

private:
    struct Bucket {
        double tokens;
        Clock::time_point updated;
    };

    void make_room_locked(Clock::time_point now) {
        if (buckets_.size() < max_keys_) {
            return;
        }
        std::erase_if(buckets_, [now](const auto& entry) {
            return now - entry.second.updated >= std::chrono::minutes(1);
        });
        if (buckets_.size() >= max_keys_) {
            buckets_.erase(std::ranges::min_element(
                buckets_, {}, [](const auto& entry) { return entry.second.updated; }));
        }
    }

    double per_minute_;
    std::size_t max_keys_;
    mutable std::mutex mutex_;
    std::unordered_map<std::string, Bucket> buckets_;
};

}  // namespace arapuca::util
