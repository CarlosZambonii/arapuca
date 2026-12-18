// The Telnet honeypot: a raw TCP listener that presents a BusyBox login and,
// once a weak credential is accepted, the same fake shell the SSH honeypot
// drives. There is no libssh here and no real PTY: the socket is read, the
// IAC negotiation is stripped, and every line goes to the shell that
// fabricates a response. Safety invariant S1 holds structurally, as it does
// for SSH: nothing an attacker sends reaches a process.
#pragma once

#include <arapuca/core/config.hpp>
#include <arapuca/core/event_bus.hpp>
#include <arapuca/core/persona_state.hpp>
#include <arapuca/enrich/geoip.hpp>
#include <arapuca/enrich/mitre_mapper.hpp>
#include <arapuca/ssh/auth_policy.hpp>
#include <arapuca/ssh/shell.hpp>
#include <arapuca/ssh/ssh_service.hpp>  // for ssh::CaptureRequest
#include <arapuca/ssh/vfs.hpp>

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <set>
#include <stdexcept>
#include <string>
#include <thread>
#include <unordered_map>

namespace arapuca::telnet {

/// Collaborators the service borrows. All must outlive it. The capture request
/// is the SSH one: a URL handed to the same engine is the same request whether
/// a bot typed wget over SSH or tftp over Telnet.
struct TelnetDependencies {
    const core::Config* config = nullptr;
    core::EventBus* bus = nullptr;
    const ssh::CommandRegistry* registry = nullptr;
    const ssh::AuthPolicy* auth = nullptr;
    /// Failed logins per address, shared with the SSH service. Optional.
    ssh::AttemptTracker* attempts = nullptr;
    const ssh::Vfs* filesystem = nullptr;
    const enrich::MitreMapper* mitre = nullptr;
    const enrich::GeoIp* geo = nullptr;
    std::function<void(ssh::CaptureRequest)> on_capture;
    /// The persona's persistent state, shared with SSH and HTTP.
    /// Optional: without it the service keeps an ephemeral one.
    std::shared_ptr<core::PersonaState> persona_state;
};

class TelnetError : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

class TelnetService {
public:
    explicit TelnetService(TelnetDependencies dependencies);
    TelnetService(const TelnetService&) = delete;
    TelnetService& operator=(const TelnetService&) = delete;
    TelnetService(TelnetService&&) = delete;
    TelnetService& operator=(TelnetService&&) = delete;
    ~TelnetService();

    /// Bind, listen and start accepting. Throws TelnetError when the port
    /// cannot be bound.
    void start();

    /// Stop accepting and wait for running sessions to finish.
    void stop();

    /// The port actually bound, which equals the configured one unless that
    /// was zero, when the kernel chooses and the test reads it back here.
    [[nodiscard]] std::uint16_t bound_port() const {
        return bound_port_.load();
    }

    [[nodiscard]] std::size_t active_sessions() const;

    /// Connections turned away by the rate or the session limits since
    /// start. They leave no event of their own, so the lifecycle event
    /// carries the count.
    [[nodiscard]] std::uint64_t refused() const {
        return refused_;
    }

private:
    class Session;
    friend class Session;

    bool admit(const std::string& source_ip);
    void release(const std::string& source_ip);
    void accept_loop();
    bool track_worker(int descriptor);
    void finish_worker(int descriptor);

    TelnetDependencies deps_;
    std::shared_ptr<core::PersonaClock> clock_;
    ssh::AttemptTracker tracker_;

    /// The shared tracker when one was supplied, this service's own otherwise.
    [[nodiscard]] ssh::AttemptTracker& attempts() {
        return deps_.attempts != nullptr ? *deps_.attempts : tracker_;
    }

    std::atomic<bool> running_{false};
    std::atomic<std::uint64_t> refused_{0};
    std::atomic<std::uint16_t> bound_port_{0};
    std::atomic<int> listen_fd_{-1};
    std::thread acceptor_;

    mutable std::mutex sessions_mutex_;
    std::size_t active_ = 0;
    std::unordered_map<std::string, std::size_t> per_ip_;
    util::RateBuckets connect_rate_{limits::kMaxConnectionsPerMinutePerIp,
                                    limits::kMaxConnectionRateKeys};
    std::mutex workers_mutex_;
    std::condition_variable workers_done_;
    std::set<int> workers_;
};

}  // namespace arapuca::telnet
