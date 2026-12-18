// Response timing that does not fingerprint the sensor.
//
// Measured on the live personas, a failed SSH login answered in a uniform
// ~0.10 s where OpenSSH with PAM takes ~0.24 s, a failed Telnet login in
// 0.3 ms, and commands on both personas with a fixed ~42 ms floor and no
// jitter at all: two personas, one latency signature. The delays here are
// small, bounded and different per persona, in the ranges the real
// programs show. They are spent sleeping on the session's own thread, so
// they cost the sensor nothing but that session's time, and the existing
// per-IP and session limits bound how many threads can be sleeping.
#pragma once

#include <chrono>
#include <cstdint>
#include <string_view>

namespace arapuca::core {

/// How long a failed login waits before the refusal is sent. OpenSSH
/// delays a failed password by a few hundred milliseconds; BusyBox login
/// waits about a second before "Login incorrect". `entropy` is any
/// varying value; the result is uniform in the persona's range.
[[nodiscard]] std::chrono::milliseconds auth_failure_delay(std::string_view persona,
                                                           std::uint64_t entropy);

/// The small extra wait before a command's answer is sent. The Ubuntu
/// host answers in a few milliseconds; the ARM camera takes longer and
/// occasionally stalls, as a loaded single-core device does.
[[nodiscard]] std::chrono::milliseconds command_jitter(std::string_view persona,
                                                       std::uint64_t entropy);

/// Sleep for auth_failure_delay / command_jitter with fresh entropy.
void sleep_auth_failure(std::string_view persona);
void sleep_command_jitter(std::string_view persona);

}  // namespace arapuca::core
