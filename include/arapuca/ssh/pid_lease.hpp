// Pids that live sessions hold, so two sessions open at the same time never
// show the same pid.
//
// Each device session is its own camera, but an attacker who opens two of
// them and compares $$, $! or a daemon's pid must not find one pid in both:
// on one kernel that cannot happen. One table serves the whole process; a
// session's lease adds its long lived pids to it and takes them out again
// when the session ends.
#pragma once

#include <cstddef>
#include <vector>

namespace arapuca::ssh {

class PidLease {
public:
    PidLease() = default;
    ~PidLease();
    PidLease(const PidLease&) = delete;
    PidLease& operator=(const PidLease&) = delete;
    PidLease(PidLease&&) = delete;
    PidLease& operator=(PidLease&&) = delete;

    /// Holds pid for this lease. False when another lease holds it. A lease
    /// keeps at most limits::kMaxLeasedPids; past that a claim is not kept,
    /// and still answers true.
    bool claim(int pid);
    /// True when a lease other than this one holds pid.
    [[nodiscard]] bool held_by_other(int pid) const;
    /// How many pids all leases hold together.
    [[nodiscard]] static std::size_t held_count();

private:
    std::vector<int> mine_;
};

}  // namespace arapuca::ssh
