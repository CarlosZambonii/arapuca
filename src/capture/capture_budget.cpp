#include <arapuca/capture/capture_budget.hpp>

#include <algorithm>

namespace arapuca::capture {
namespace {

constexpr auto kWindow = std::chrono::hours(1);

/// How often admit() sweeps the tables even when nothing is full. Without
/// it a quiet sensor kept expired entries until a flood filled the table,
/// and the memory only ever came back under load.
constexpr auto kSweepInterval = std::chrono::minutes(1);

}  // namespace

CaptureBudget::CaptureBudget(Limits limits) : limits_(limits) {}

void CaptureBudget::expire(std::deque<Clock::time_point>& hits, Clock::time_point now) {
    while (!hits.empty() && now - hits.front() >= kWindow) {
        hits.pop_front();
    }
}

void CaptureBudget::sweep(Clock::time_point now) {
    for (auto it = per_session_.begin(); it != per_session_.end();) {
        if (now - it->second.last_seen >= kWindow) {
            it = per_session_.erase(it);
        } else {
            ++it;
        }
    }
    for (auto it = per_source_.begin(); it != per_source_.end();) {
        expire(it->second, now);
        if (it->second.empty()) {
            it = per_source_.erase(it);
        } else {
            ++it;
        }
    }
}

bool CaptureBudget::admit(const std::string& session_id,
                          const std::string& source_ip,
                          Clock::time_point now) {
    const std::lock_guard<std::mutex> lock(mutex_);

    // Swept on a schedule, not only when a table is full: expired entries
    // are dropped within a minute of expiring instead of lingering until
    // the next flood. The full-table sweep stays, for a burst that fills a
    // table inside one interval.
    if (now - last_sweep_ >= kSweepInterval ||
        ((!per_session_.contains(session_id) && per_session_.size() >= limits_.max_entries) ||
         (!per_source_.contains(source_ip) && per_source_.size() >= limits_.max_entries))) {
        sweep(now);
        last_sweep_ = now;
    }

    auto session_it = per_session_.find(session_id);
    if (session_it == per_session_.end()) {
        if (per_session_.size() >= limits_.max_entries || limits_.per_session == 0) {
            return false;
        }
    } else if (session_it->second.fetched >= limits_.per_session) {
        return false;
    }

    // The source budget: hits in the last hour only.
    // The total budget is checked before anything is inserted, so a refusal
    // here leaves both tables as they were.
    expire(total_, now);
    if (total_.size() >= limits_.total_per_hour) {
        return false;
    }

    auto source_it = per_source_.find(source_ip);
    if (source_it == per_source_.end()) {
        if (per_source_.size() >= limits_.max_entries || limits_.per_source_per_hour == 0) {
            return false;
        }
        source_it = per_source_.emplace(source_ip, std::deque<Clock::time_point>{}).first;
    }
    expire(source_it->second, now);
    if (source_it->second.size() >= limits_.per_source_per_hour) {
        return false;
    }

    // Both fit: charge both. Nothing is charged on a refusal above, so a
    // refused URL does not use up the budget of the next one.
    if (session_it == per_session_.end()) {
        session_it = per_session_.emplace(session_id, SessionUse{}).first;
    }
    ++session_it->second.fetched;
    session_it->second.last_seen = now;
    source_it->second.push_back(now);
    total_.push_back(now);
    return true;
}

}  // namespace arapuca::capture
