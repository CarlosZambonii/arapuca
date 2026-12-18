#include <arapuca/core/timing.hpp>

#include <atomic>
#include <random>
#include <thread>

namespace arapuca::core {

namespace {

/// SplitMix64: cheap, and good enough to spread a delay. The entropy is
/// not a secret and the delay is not a security boundary.
std::uint64_t mix(std::uint64_t value) {
    value += 0x9e3779b97f4a7c15ULL;
    value = (value ^ (value >> 30U)) * 0xbf58476d1ce4e5b9ULL;
    value = (value ^ (value >> 27U)) * 0x94d049bb133111ebULL;
    return value ^ (value >> 31U);
}

std::chrono::milliseconds uniform(std::uint64_t entropy, long low, long high) {
    const auto span = static_cast<std::uint64_t>(high - low + 1);
    return std::chrono::milliseconds{low + static_cast<long>(mix(entropy) % span)};
}

std::uint64_t fresh_entropy() {
    static std::atomic<std::uint64_t> counter{[] {
        std::random_device device;
        return (static_cast<std::uint64_t>(device()) << 32U) | device();
    }()};
    const auto ticks =
        static_cast<std::uint64_t>(std::chrono::steady_clock::now().time_since_epoch().count());
    return counter.fetch_add(0x9e3779b97f4a7c15ULL) ^ ticks;
}

}  // namespace

std::chrono::milliseconds auth_failure_delay(std::string_view persona, std::uint64_t entropy) {
    if (persona == "telnet") {
        return uniform(entropy, 900, 1400);
    }
    return uniform(entropy, 200, 300);
}

std::chrono::milliseconds command_jitter(std::string_view persona, std::uint64_t entropy) {
    if (persona == "telnet") {
        std::chrono::milliseconds delay = uniform(entropy, 4, 28);
        if (mix(entropy ^ 0x51abULL) % 16U == 0U) {
            delay += uniform(entropy ^ 0x9d3fULL, 20, 60);
        }
        return delay;
    }
    return uniform(entropy, 1, 9);
}

void sleep_auth_failure(std::string_view persona) {
    std::this_thread::sleep_for(auth_failure_delay(persona, fresh_entropy()));
}

void sleep_command_jitter(std::string_view persona) {
    std::this_thread::sleep_for(command_jitter(persona, fresh_entropy()));
}

}  // namespace arapuca::core
