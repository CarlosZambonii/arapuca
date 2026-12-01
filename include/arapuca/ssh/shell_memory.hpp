// A process wide budget for what fake shell sessions keep.
//
// Each session has its own limits on files written, variables and function
// bodies, but up to 512 sessions run at once in a container with 400 MiB.
// Every session's growth is therefore also charged to one shared budget,
// limits::kMaxShellMemoryProcess, through a lease the session owns and gives
// back when it ends.
//
// The lease follows what the session holds, up and down: an overwritten or
// unset variable, a redefined function or a subshell's discarded state gives
// its bytes back. A session therefore holds at most its own per session
// limits, about 2 MiB, and no single session can starve the others.
#pragma once

#include <cstddef>

namespace arapuca::ssh {

class MemoryLease {
public:
    MemoryLease() = default;
    ~MemoryLease();

    /// A copied session context starts with nothing charged: the bytes the
    /// original holds stay the original's to give back.
    MemoryLease(const MemoryLease& /*other*/) {}

    MemoryLease& operator=(const MemoryLease& other);
    MemoryLease(MemoryLease&& other) noexcept;
    MemoryLease& operator=(MemoryLease&& other) noexcept;

    /// Charge `bytes` to the shared budget. False, and nothing charged, when
    /// the budget would be exceeded.
    [[nodiscard]] bool grow(std::size_t bytes);

    /// Hold exactly `bytes`: give back what the session no longer keeps, or
    /// charge what it now keeps beyond its share. False, and nothing changed,
    /// when growing would exceed the shared budget.
    [[nodiscard]] bool resize(std::size_t bytes);

    [[nodiscard]] std::size_t held() const {
        return held_;
    }

    /// Bytes charged by all live leases together.
    [[nodiscard]] static std::size_t in_use();

private:
    void release();

    std::size_t held_ = 0;
};

}  // namespace arapuca::ssh
