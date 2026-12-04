#include <arapuca/core/limits.hpp>
#include <arapuca/ssh/shell_memory.hpp>

#include <atomic>
#include <utility>

namespace arapuca::ssh {
namespace {

std::atomic<std::size_t>& used() {
    static std::atomic<std::size_t> bytes{0};
    return bytes;
}

}  // namespace

MemoryLease::~MemoryLease() {
    release();
}

MemoryLease& MemoryLease::operator=(const MemoryLease& other) {
    if (this != &other) {
        release();
    }
    return *this;
}

MemoryLease::MemoryLease(MemoryLease&& other) noexcept : held_(std::exchange(other.held_, 0)) {}

MemoryLease& MemoryLease::operator=(MemoryLease&& other) noexcept {
    if (this != &other) {
        release();
        held_ = std::exchange(other.held_, 0);
    }
    return *this;
}

bool MemoryLease::grow(std::size_t bytes) {
    auto& total = used();
    std::size_t current = total.load(std::memory_order_relaxed);
    while (true) {
        if (bytes > limits::kMaxShellMemoryProcess ||
            current > limits::kMaxShellMemoryProcess - bytes) {
            return false;
        }
        if (total.compare_exchange_weak(current, current + bytes, std::memory_order_relaxed)) {
            break;
        }
    }
    held_ += bytes;
    return true;
}

bool MemoryLease::resize(std::size_t bytes) {
    if (bytes > held_) {
        return grow(bytes - held_);
    }
    used().fetch_sub(held_ - bytes, std::memory_order_relaxed);
    held_ = bytes;
    return true;
}

std::size_t MemoryLease::in_use() {
    return used().load(std::memory_order_relaxed);
}

void MemoryLease::release() {
    if (held_ != 0) {
        used().fetch_sub(held_, std::memory_order_relaxed);
        held_ = 0;
    }
}

}  // namespace arapuca::ssh
