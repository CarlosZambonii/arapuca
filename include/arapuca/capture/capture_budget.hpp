// How many URLs the capture engine will fetch on behalf of one attacker.
//
// The fake shell records every URL in a wget or curl line, and the capture
// engine fetches it. Without a budget, a single session can turn the honeypot
// into a relay: a loop of URLs fetched from this machine's address, and the
// honeypot's own outbound traffic doing the work. The address policy stops
// the honeypot reaching private and metadata addresses, but it does not stop
// it fetching the public internet on request.
//
// Three budgets apply, and a URL must fit all of them to be queued:
//
//   * per session: the URLs one connection may hand over in its lifetime;
//   * per source address: the URLs one address may hand over in any hour, so
//     a bot that reconnects in a loop does not get a fresh session each time;
//   * in total: the URLs all addresses together may hand over in any hour, so
//     a botnet that spreads the work across many addresses still cannot turn
//     the honeypot into a relay.
//
// A refused URL is still recorded in the session transcript. Only the fetch is
// skipped, and the caller logs the refusal.
//
// Both tables are bounded. When one is full and nothing in it has expired, a
// new key is refused rather than admitted, so the table cannot grow without
// limit under a flood of addresses.
#pragma once

#include <chrono>
#include <cstddef>
#include <deque>
#include <mutex>
#include <string>
#include <unordered_map>

namespace arapuca::capture {

class CaptureBudget {
public:
    using Clock = std::chrono::steady_clock;

    struct Limits {
        std::size_t per_session = 8;
        std::size_t per_source_per_hour = 20;
        std::size_t max_entries = 65536;
        std::size_t total_per_hour = 100;
    };

    explicit CaptureBudget(Limits limits);

    /// Returns true and charges every budget when the URL may be fetched.
    /// Returns false, and charges nothing, when any budget is spent.
    bool admit(const std::string& session_id, const std::string& source_ip, Clock::time_point now);

    bool admit(const std::string& session_id, const std::string& source_ip) {
        return admit(session_id, source_ip, Clock::now());
    }

private:
    struct SessionUse {
        std::size_t fetched = 0;
        Clock::time_point last_seen;
    };

    static void expire(std::deque<Clock::time_point>& hits, Clock::time_point now);
    /// Drops sessions idle for an hour and sources with no hits left in the
    /// window. Called when a table is full, and at most once a minute on
    /// admit, so stale entries do not linger until the next flood.
    void sweep(Clock::time_point now);

    Limits limits_;
    std::mutex mutex_;
    Clock::time_point last_sweep_{};
    std::unordered_map<std::string, SessionUse> per_session_;
    std::unordered_map<std::string, std::deque<Clock::time_point>> per_source_;
    /// Every admitted URL in the last hour, whatever its source. Never longer
    /// than total_per_hour, so it is bounded without a separate check.
    std::deque<Clock::time_point> total_;
};

}  // namespace arapuca::capture
