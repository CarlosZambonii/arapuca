// The HTTP honeypot: a generic admin panel, a set of decoy files, and a catch
// all that records everything.
//
// What it is for is different from the SSH side. SSH traffic is mostly brute
// force; HTTP traffic is mostly scanners looking for one specific file. The
// value is in which file they ask for, in what order, and with what user
// agent, so the catch all records as much as the decoys do.
#pragma once

#include <arapuca/core/config.hpp>
#include <arapuca/core/event_bus.hpp>
#include <arapuca/core/persona_state.hpp>
#include <arapuca/enrich/geoip.hpp>
#include <arapuca/enrich/mitre_mapper.hpp>
#include <arapuca/http/decoys.hpp>
#include <arapuca/http/request_record.hpp>

#include <atomic>
#include <cstdint>
#include <memory>
#include <string>
#include <thread>

namespace httplib {
class Request;
class Response;
}  // namespace httplib

namespace arapuca::http {

/// Requests and connections refused before any event could be recorded.
/// Reported in the lifecycle event so a gap in HTTP telemetry is visible.
struct HttpRejections {
    std::uint64_t rate_limited = 0;
    std::uint64_t refused_connections = 0;
    /// Connections refused by the global session cap, as opposed to the
    /// per address one above. Reported separately so a flood from many
    /// addresses does not read as one address misbehaving.
    std::uint64_t refused_sessions = 0;
};

struct HttpDependencies {
    const core::Config* config = nullptr;
    core::EventBus* bus = nullptr;
    const enrich::MitreMapper* mitre = nullptr;
    const enrich::GeoIp* geo = nullptr;
    /// The persona's persistent state: server-status reads the Ubuntu
    /// host's boot epoch and the access counter from it, so neither
    /// goes backwards across a restart. Optional.
    std::shared_ptr<core::PersonaState> persona_state;
};

class HttpError : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

/// Where the persona state keeps the server-status access total. It is
/// anchored to the persona's boot, so it only grows. The older "http"
/// entry held a total counted from a fixed start date, months of accesses
/// against days of uptime; it is left unread rather than guessed at.
inline constexpr const char* kServerStatusStateKey = "http.status";

class HttpService {
public:
    explicit HttpService(HttpDependencies dependencies);
    HttpService(const HttpService&) = delete;
    HttpService& operator=(const HttpService&) = delete;
    HttpService(HttpService&&) = delete;
    HttpService& operator=(HttpService&&) = delete;
    ~HttpService();

    void start();
    void stop();

    [[nodiscard]] HttpRejections rejections() const;

    [[nodiscard]] std::uint16_t port() const {
        return bound_port_;
    }

    [[nodiscard]] bool running() const {
        return running_;
    }

    /// True once the listener has stopped without stop() being called.
    [[nodiscard]] bool listen_failed() const {
        return listen_failed_;
    }

    [[nodiscard]] const DecoyStore& decoys() const {
        return decoys_;
    }

    /// Paths that answer with a login form. Exposed so the tests can check the
    /// list rather than restate it.
    [[nodiscard]] static const std::vector<std::string>& login_paths();

private:
    class Impl;

    /// Record one request as an event and set the common response headers.
    /// Returns the summary, so a caller that needs the user agent does not
    /// build it twice.
    RequestSummary record_request(const httplib::Request& request,
                                  httplib::Response& response,
                                  const std::string& decoy_label,
                                  int status,
                                  const std::string& server_header) const;
    /// Publish an http.login_attempt for whatever credentials the request
    /// carried: form fields, a JSON body or an Authorization header.
    void record_login(const httplib::Request& request) const;
    /// The login form for one path, and the Basic challenge for the
    /// manager path. Shared by the exact routes and by the catch all,
    /// which reaches them through a path Apache would normalise first,
    /// such as //admin.
    void serve_login(const httplib::Request& request,
                     httplib::Response& response,
                     const std::string& path,
                     const std::string& server_header) const;
    void serve_manager(const httplib::Request& request,
                       httplib::Response& response,
                       const std::string& server_header) const;
    void register_login_routes(const std::string& server_header);
    void register_catch_all(const std::string& server_header, const std::string& hostname);
    void handle_catch_all(const httplib::Request& request,
                          httplib::Response& response,
                          const std::string& server_header,
                          const std::string& hostname);
    void fix_error_response(const httplib::Request& request,
                            httplib::Response& response,
                            const std::string& server_header,
                            const std::string& hostname);
    void finish_response(const httplib::Request& request,
                         httplib::Response& response,
                         const std::string& server_header);

    /// The port the listener bound, or the configured port before listen.
    /// Events report the bound port, never a literal.
    [[nodiscard]] std::uint16_t effective_port() const;

    /// The port error pages announce: the configured external port when a
    /// host mapping hides the listener, the bound port otherwise.
    [[nodiscard]] std::uint16_t announced_port() const;

    HttpDependencies deps_;
    std::shared_ptr<core::PersonaClock> clock_;
    DecoyStore decoys_;
    std::unique_ptr<Impl> impl_;
    std::thread server_;
    std::atomic<bool> running_{false};
    std::atomic<std::uint16_t> bound_port_{0};
    std::atomic<bool> listen_failed_{false};
};

}  // namespace arapuca::http
