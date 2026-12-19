#include <arapuca/core/ids.hpp>
#include <arapuca/core/limits.hpp>
#include <arapuca/core/logging.hpp>
#include <arapuca/core/timing.hpp>
#include <arapuca/enrich/session_classifier.hpp>
#include <arapuca/ssh/line_editor.hpp>
#include <arapuca/ssh/ssh_service.hpp>
#include <arapuca/util/peer_address.hpp>
#include <arapuca/util/redaction.hpp>
#include <arapuca/util/socket_options.hpp>

#include <libssh/callbacks.h>
#include <libssh/libssh.h>
#include <libssh/server.h>

#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstring>
#include <ctime>
#include <functional>
#include <memory>
#include <random>
#include <system_error>
#include <utility>

namespace arapuca::ssh {
namespace {

using core::Event;
using core::EventType;

/// How far the session pid jumps between two logins: other processes
/// run in between. The pid itself is claimed from the persona state,
/// so it only moves forward across restarts.
int session_pid_step() {
    return 40 + static_cast<int>(std::random_device{}() % 128U);
}

/// Peer address of a libssh session, as text. Empty when it cannot be read,
/// which must not be fatal: an event with no source is still an event.
std::string peer_address(ssh_session session, std::uint16_t& port) {
    port = 0;
    const socket_t descriptor = ssh_get_fd(session);
    if (descriptor < 0) {
        return {};
    }

    sockaddr_storage address{};
    socklen_t length = sizeof(address);
    // The POSIX socket API is defined in terms of this cast: sockaddr_storage
    // exists precisely to be cast to the family specific struct.
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
    if (::getpeername(descriptor, reinterpret_cast<sockaddr*>(&address), &length) != 0) {
        return {};
    }

    std::array<char, INET6_ADDRSTRLEN> text{};
    if (address.ss_family == AF_INET) {
        // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
        const auto* in4 = reinterpret_cast<const sockaddr_in*>(&address);
        port = ntohs(in4->sin_port);
        if (::inet_ntop(AF_INET, &in4->sin_addr, text.data(), text.size()) == nullptr) {
            return {};
        }
    } else if (address.ss_family == AF_INET6) {
        // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
        const auto* in6 = reinterpret_cast<const sockaddr_in6*>(&address);
        port = ntohs(in6->sin6_port);
        if (::inet_ntop(AF_INET6, &in6->sin6_addr, text.data(), text.size()) == nullptr) {
            return {};
        }
    } else {
        return {};
    }
    return util::unmapped_address(text.data());
}

std::uint16_t bound_port_of(ssh_bind bind) {
    const socket_t descriptor = ssh_bind_get_fd(bind);
    if (descriptor < 0) {
        return 0;
    }
    sockaddr_storage address{};
    socklen_t length = sizeof(address);
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
    if (::getsockname(descriptor, reinterpret_cast<sockaddr*>(&address), &length) != 0) {
        return 0;
    }
    if (address.ss_family == AF_INET) {
        // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
        return ntohs(reinterpret_cast<const sockaddr_in*>(&address)->sin_port);
    }
    if (address.ss_family == AF_INET6) {
        // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
        return ntohs(reinterpret_cast<const sockaddr_in6*>(&address)->sin6_port);
    }
    return 0;
}

std::string safe(std::string_view value, std::size_t limit) {
    return util::sanitize(value, limit).text;
}

/// Name of a denied channel or global request, for the event.
std::string_view denied_name(int type, int subtype) {
    if (type == SSH_REQUEST_GLOBAL) {
        return subtype == SSH_GLOBAL_REQUEST_TCPIP_FORWARD ? "tcpip-forward" : "global-request";
    }
    if (type == SSH_REQUEST_CHANNEL_OPEN) {
        switch (subtype) {
            case SSH_CHANNEL_DIRECT_TCPIP:
                return "direct-tcpip";
            case SSH_CHANNEL_FORWARDED_TCPIP:
                return "forwarded-tcpip";
            case SSH_CHANNEL_X11:
                return "x11";
            default:
                return "channel-open";
        }
    }
    if (type == SSH_REQUEST_CHANNEL) {
        switch (subtype) {
            case SSH_CHANNEL_REQUEST_SUBSYSTEM:
                return "subsystem";
            case SSH_CHANNEL_REQUEST_X11:
                return "x11-req";
            default:
                return "channel-request";
        }
    }
    return "unknown";
}

/// The type and SHA256 fingerprint of the public key a client offered, as
/// ssh-keygen -l prints it. Null when the message carries no key.
nlohmann::json public_key_of(ssh_message message) {
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wdeprecated-declarations"
    ssh_key key = ssh_message_auth_pubkey(message);
#pragma GCC diagnostic pop
    if (key == nullptr) {
        return nullptr;
    }
    nlohmann::json out = nlohmann::json::object();
    const char* type = ssh_key_type_to_char(ssh_key_type(key));
    out["key_type"] = type == nullptr ? "" : type;
    unsigned char* hash = nullptr;
    std::size_t length = 0;
    if (ssh_get_publickey_hash(key, SSH_PUBLICKEY_HASH_SHA256, &hash, &length) == 0) {
        char* text = ssh_get_fingerprint_hash(SSH_PUBLICKEY_HASH_SHA256, hash, length);
        if (text != nullptr) {
            out["key_fingerprint"] = std::string(text);
            ssh_string_free_char(text);
        }
        ssh_clean_pubkey_hash(&hash);
    }
    return out;
}

/// Longest a client may stay connected without logging in. authenticate()
/// uses it as its deadline too, so a client is never cut off while it is
/// still allowed to try. A shorter configured session timeout wins: that
/// is the operator's limit for any connection.
constexpr std::chrono::seconds kPreAuthTimeout{30};

}  // namespace

// ---------------------------------------------------------------------------
// Session
// ---------------------------------------------------------------------------

/// One attacker connection, from key exchange to disconnect.
class SshService::Session {
public:
    Session(SshService& service, ssh_session session, int cancellation_fd)
        : service_(service), session_(session), cancellation_fd_(cancellation_fd) {}

    Session(const Session&) = delete;
    Session& operator=(const Session&) = delete;
    Session(Session&&) = delete;
    Session& operator=(Session&&) = delete;

    ~Session() {
        if (channel_ != nullptr) {
            ssh_channel_free(channel_);
        }
        ssh_disconnect(session_);
        ssh_free(session_);
    }

    void run();

    [[nodiscard]] const std::string& source_ip() const {
        return source_ip_;
    }

private:
    Event make_event(EventType type);
    void publish(Event event) const;
    void emit_auth(std::string_view user,
                   std::string_view password,
                   std::string_view method,
                   bool accepted,
                   std::string_view rule,
                   const nlohmann::json& key = nullptr);
    void emit_denied(std::string_view request, std::string_view target_host, int target_port);
    /// `received` is when the line reached the sensor, on the monotonic
    /// clock. The gap between two of them is the attacker's rhythm; a time
    /// taken after the shell ran would add the shell's own work and the wait
    /// for the previous command to it.
    void emit_command(const std::string& line,
                      const Shell::Result& result,
                      std::chrono::steady_clock::time_point received,
                      std::string_view stdin_data = {});
    void emit_session_end();

    [[nodiscard]] CaptureRequest capture_request(std::string url) const {
        return {
            std::move(url), id_, source_ip_, source_port_, service_.deps_.config->ssh.port, geo_};
    }

    /// What one authentication message decided: keep waiting for the next
    /// attempt, the client is in, or its attempts are spent and the
    /// connection closes.
    enum class AuthOutcome : std::uint8_t { Continue, Authenticated, Spent };

    bool authenticate();
    /// One failed authentication: the OpenSSH-style delay, the refusal,
    /// and at MaxAuthTries the disconnect message sshd sends. Returns
    /// true when the connection is spent. Frees the message.
    bool refuse_auth(ssh_message message, std::size_t& failures);
    AuthOutcome handle_password_auth(ssh_message message,
                                     const std::string& user,
                                     std::size_t& failures);
    AuthOutcome handle_publickey_auth(ssh_message message,
                                      const std::string& user,
                                      std::size_t& failures);
    AuthOutcome handle_interactive_auth(ssh_message message,
                                        const std::string& user,
                                        std::size_t& failures);
    AuthOutcome handle_unoffered_auth(ssh_message message,
                                      const std::string& user,
                                      int subtype,
                                      std::size_t& failures);
    bool open_channel();
    bool accept_session_channel();
    bool wait_for_shell_or_exec();
    void refuse_request(ssh_message message, int type, int subtype);
    void accept_pty(ssh_message message);
    void interactive();
    /// Run one editor step. Returns false when the session should end.
    bool handle_editor_step(const EditorStep& step, std::chrono::steady_clock::time_point received);
    bool handle_line(const std::string& line, std::chrono::steady_clock::time_point received);
    void run_once(const std::string& command);
    std::string read_exec_stdin();
    [[nodiscard]] ShellContext new_context() const;
    void finish_channel();
    void send(std::string_view text);

    /// Sensor name, which Session reaches through the service rather than
    /// holding a second copy of the configuration.
    [[nodiscard]] std::string sensor() const {
        return service_.deps_.config->sensor_name;
    }

    SshService& service_;
    ssh_session session_;
    int cancellation_fd_;
    ssh_channel channel_ = nullptr;
    std::string id_;
    core::TimePoint started_;
    std::chrono::steady_clock::time_point last_received_;
    std::string source_ip_;
    std::uint16_t source_port_ = 0;
    std::string username_;
    std::string client_version_;
    std::optional<core::Geo> geo_;
    /// Whether the client asked for a pty, and the width it gave.
    bool pty_ = false;
    /// How the session channel was used: "shell", "exec", or "none" when
    /// no shell or exec request ever arrived. Recorded at session end; an
    /// agent driving exec one shots and a person at a shell used to be
    /// indistinguishable in the event.
    std::string channel_mode_ = "none";
    /// Why the session ended, in the schema's words. Empty until a path
    /// knows; emit_session_end falls back to "disconnect".
    std::string end_reason_;
    std::size_t columns_ = 80;
    std::string terminal_type_;

    std::unique_ptr<Shell> shell_;
    LineEditor editor_;
    enrich::SessionSignals signals_;
    std::size_t command_count_ = 0;
    std::size_t publickey_queries_ = 0;
    /// Set when the session ended at the per session command cap.
    bool command_limit_reached_ = false;
    /// The status the channel reports when it closes: the one shot command's,
    /// or the interactive shell's last.
    int exit_status_ = -1;
};

Event SshService::Session::make_event(EventType type) {
    Event event = Event::make(type, sensor());
    event.session_id = id_;
    event.src_ip = source_ip_;
    event.src_port = source_port_;
    // The port the listener bound, not the configured one: the tests bind
    // zero and the kernel chooses, and an event naming port 0 names nothing.
    // Before listen nothing is bound yet, so the configured port stands in.
    const std::uint16_t bound = service_.port();
    event.dst_port = bound != 0 ? bound : service_.deps_.config->ssh.port;
    event.geo = geo_;
    return event;
}

void SshService::Session::publish(Event event) const {
    (void)service_.deps_.bus->publish(std::move(event));
}

void SshService::Session::emit_auth(std::string_view user,
                                    std::string_view password,
                                    std::string_view method,
                                    bool accepted,
                                    std::string_view rule,
                                    const nlohmann::json& key) {
    Event event = make_event(EventType::SshAuthAttempt);
    event.detail = {{"username", safe(user, limits::kMaxUsername)},
                    {"password", safe(password, limits::kMaxPassword)},
                    {"auth_method", std::string(method)},
                    {"accepted", accepted},
                    {"rule", std::string(rule)},
                    {"client_version", client_version_}};
    // The key a bot offers identifies the operator across addresses better
    // than anything else it sends, and it used to be dropped.
    if (key.is_object()) {
        event.detail.update(key);
    }
    event.mitre = service_.deps_.mitre->match(EventType::SshAuthAttempt, user);
    publish(std::move(event));
}

void SshService::Session::emit_denied(std::string_view request,
                                      std::string_view target_host,
                                      int target_port) {
    Event event = make_event(EventType::SshChannelDenied);
    event.detail = {{"request_type", std::string(request)}};
    if (!target_host.empty()) {
        event.detail["target_host"] = safe(target_host, 256);
        event.detail["target_port"] = target_port;
    }
    event.mitre = service_.deps_.mitre->match(EventType::SshChannelDenied, request);
    publish(std::move(event));
}

void SshService::Session::emit_command(const std::string& line,
                                       const Shell::Result& result,
                                       std::chrono::steady_clock::time_point received,
                                       std::string_view stdin_data) {
    if (result.sudo_password_input) {
        // A sudo password is not a command: it is recorded as a
        // placeholder, counts toward nothing, and carries no MITRE
        // mapping, classifier signal or transcript text.
        Event event = make_event(EventType::SshCommand);
        event.detail = {{"command", "[sudo password]"},
                        {"command_argv0", ""},
                        {"seq", command_count_},
                        {"since_prev_ms", std::int64_t{0}},
                        {"response_bytes", result.output.size()},
                        {"stderr_bytes", result.error.size()},
                        {"status", result.status},
                        {"unknown", false},
                        {"segments", std::size_t{0}},
                        {"sudo_password", true}};
        publish(std::move(event));
        return;
    }
    const auto since =
        command_count_ == 0 ? std::int64_t{0} : enrich::gap_ms(last_received_, received);
    if (command_count_ > 0) {
        signals_.record_gap(since);
    }
    last_received_ = received;
    ++command_count_;
    signals_.command_count = command_count_;
    signals_.unknown_commands += result.unknown_commands.size();
    signals_.note_command(line, result.segments.size());

    Event event = make_event(EventType::SshCommand);
    event.detail = {
        {"command", safe(util::redact_urls_in_text(line), limits::kMaxCommandLine)},
        {"command_argv0",
         result.segments.empty() || result.segments.front().argv.empty()
             ? std::string()
             : safe(util::redact_urls_in_text(result.segments.front().argv.front()), 256)},
        {"seq", command_count_},
        {"since_prev_ms", since},
        {"response_bytes", result.output.size()},
        {"stderr_bytes", result.error.size()},
        {"status", result.status},
        {"unknown", !result.unknown_commands.empty()},
        {"segments", result.segments.size()}};
    if (result.output_truncated) {
        event.detail["output_truncated"] = true;
    }
    if (result.error_truncated) {
        event.detail["error_truncated"] = true;
    }
    if (!stdin_data.empty()) {
        // `ssh host sh < script` sends the commands on standard input. They
        // are the session's real content, so they are recorded with it.
        // Redacted like the command itself: a script sent on stdin
        // carries the same download URLs with the same tokens, and the
        // event leaves for the log shipper either way.
        event.detail["stdin"] =
            safe(util::redact_urls_in_text(stdin_data), limits::kMaxCommandLine);
        event.detail["stdin_bytes"] = stdin_data.size();
    }
    event.mitre = service_.deps_.mitre->match(EventType::SshCommand, line);
    publish(std::move(event));
}

void SshService::Session::emit_session_end() {
    signals_.duration_ms =
        std::chrono::duration_cast<std::chrono::milliseconds>(core::Clock::now() - started_)
            .count();
    signals_.used_line_editing = editor_.used_line_editing();
    signals_.used_tab_completion = editor_.used_tab();

    const auto classification = enrich::classify_session(signals_);

    Event event = make_event(EventType::SshSessionEnd);
    event.detail = {
        {"duration_ms", signals_.duration_ms},
        {"command_count", command_count_},
        {"username", username_},
        {"classification", std::string(enrich::to_string(classification.verdict))},
        {"classification_score", classification.score},
        {"classification_reason", classification.reason},
        {"agent_compatible", classification.agent_compatible},
        {"agent_score", classification.agent_score},
        {"agent_reason", classification.agent_reason},
        {"channel_mode", channel_mode_},
        {"pty_requested", pty_},
        {"session_end_reason", end_reason_.empty() ? std::string("disconnect") : end_reason_}};
    if (command_limit_reached_) {
        event.detail["command_limit_reached"] = true;
    }
    publish(std::move(event));
}

void SshService::Session::send(std::string_view text) {
    if (channel_ == nullptr || text.empty()) {
        return;
    }
    // ssh_channel_write waits, with no time limit, for the peer to open its
    // window, and a peer that stops reading never does: the session thread
    // would hang until the reaper. A command's output is capped at 64 KiB
    // and clients open windows of megabytes, so only a peer that stopped
    // reading meets a short window. It gets what fits and loses the rest.
    const std::uint32_t window = ssh_channel_window_size(channel_);
    const auto size = static_cast<std::uint32_t>(std::min<std::size_t>(text.size(), window));
    if (size == 0) {
        return;
    }
    (void)ssh_channel_write(channel_, text.data(), size);
}

void SshService::Session::run() {
    id_ = core::new_id();
    started_ = core::Clock::now();
    std::uint16_t port = 0;
    source_ip_ = peer_address(session_, port);
    source_port_ = port;

    if (!service_.admit(source_ip_)) {
        // Counted, not published: the heartbeat carries the count, and an
        // event per refusal would let a connection flood make events without
        // bound, which is what the limit is there to stop.
        ++service_.refused_;
        core::log().debug("refusing connection from {}, limit reached", source_ip_);
        return;
    }

    // Scope guard: the session slot is released however this function leaves.
    // A unique_ptr with a custom deleter says that without an ad hoc class
    // that would drag in the rule of five.
    const std::unique_ptr<SshService, std::function<void(SshService*)>> release(
        &service_, [this](SshService* service) { service->release(source_ip_); });

    if (ssh_handle_key_exchange(session_) != SSH_OK) {
        core::log().debug("key exchange failed with {}: {}", source_ip_, ssh_get_error(session_));
        return;
    }

    const char* banner = ssh_get_clientbanner(session_);
    client_version_ = banner == nullptr ? std::string() : safe(banner, limits::kMaxClientVersion);

    if (service_.deps_.geo != nullptr) {
        geo_ = service_.deps_.geo->lookup(source_ip_);
    }

    Event start = make_event(EventType::SshSessionStart);
    start.detail = {{"client_version", client_version_}};
    publish(std::move(start));

    if (authenticate()) {
        // Past the login the reaper has nothing to say, and the interactive
        // loop keeps its own deadlines.
        service_.mark_authenticated(cancellation_fd_);
        if (open_channel()) {
            interactive();
        } else if (end_reason_.empty()) {
            end_reason_ = "no_channel";
        }
        finish_channel();
    } else if (end_reason_.empty()) {
        end_reason_ = "auth_failed";
    }

    emit_session_end();
}

bool SshService::Session::refuse_auth(ssh_message message, std::size_t& failures) {
    core::sleep_auth_failure("ssh");
    ssh_message_reply_default(message);
    ssh_message_free(message);
    if (++failures >= limits::kMaxAuthAttemptsPerConnection) {
        (void)ssh_session_set_disconnect_message(session_, "Too many authentication failures");
        core::log().debug("{} spent its authentication attempts", source_ip_);
        return true;
    }
    return false;
}

SshService::Session::AuthOutcome SshService::Session::handle_password_auth(ssh_message message,
                                                                           const std::string& user,
                                                                           std::size_t& failures) {
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wdeprecated-declarations"
    // Deprecated in libssh 0.10 in favour of the server callbacks API.
    // The message API is kept here on purpose: it hands over the
    // password in clear text, which is the entire product of a
    // honeypot, and the callback form offers no equivalent that is
    // simpler. Revisit if a future libssh removes it outright.
    const char* raw_password = ssh_message_auth_password(message);
#pragma GCC diagnostic pop
    const std::string password = raw_password == nullptr ? std::string() : raw_password;

    AuthDecision decision = service_.deps_.auth->evaluate(user, password);
    if (!decision.accepted && service_.attempts().record_failure_and_check(source_ip_)) {
        // The persistent brute forcer is let through, which is where
        // the interesting sessions come from.
        decision = {true, "after_failures"};
    }

    emit_auth(user, password, "password", decision.accepted, decision.rule);

    if (decision.accepted) {
        username_ = safe(user, limits::kMaxUsername);
        service_.attempts().forget(source_ip_);
        ssh_message_auth_reply_success(message, 0);
        ssh_message_free(message);
        return AuthOutcome::Authenticated;
    }
    return refuse_auth(message, failures) ? AuthOutcome::Spent : AuthOutcome::Continue;
}

SshService::Session::AuthOutcome SshService::Session::handle_publickey_auth(ssh_message message,
                                                                            const std::string& user,
                                                                            std::size_t& failures) {
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wdeprecated-declarations"
    const enum ssh_publickey_state_e state = ssh_message_auth_publickey_state(message);
#pragma GCC diagnostic pop
    if (state == SSH_PUBLICKEY_STATE_NONE) {
        // A query: "would this key do?" No key is authorised here,
        // and sshd answers a query for a key it does not know with a
        // plain auth failure, not PK_OK. Answering PK_OK to any key
        // told every key scanner the key was accepted, which no
        // OpenSSH does, and invited the signed attempt after it.
        // The query is recorded for its fingerprint and is not a
        // failure, but it is capped: MaxAuthTries never counted it,
        // so one connection could mint auth events without bound.
        ++publickey_queries_;
        emit_auth(user, "", "publickey", false, "publickey_query", public_key_of(message));
        ssh_message_reply_default(message);
        ssh_message_free(message);
        if (publickey_queries_ >= limits::kMaxPublickeyQueriesPerConnection) {
            (void)ssh_session_set_disconnect_message(session_, "Too many authentication failures");
            core::log().debug("{} spent its publickey queries", source_ip_);
            return AuthOutcome::Spent;
        }
        return AuthOutcome::Continue;
    }
    emit_auth(user, "", "publickey", false, "publickey_not_authorized", public_key_of(message));
    return refuse_auth(message, failures) ? AuthOutcome::Spent : AuthOutcome::Continue;
}

SshService::Session::AuthOutcome SshService::Session::handle_interactive_auth(
    ssh_message message, const std::string& user, std::size_t& failures) {
    if (ssh_message_auth_kbdint_is_response(message) == 0) {
        // PAM's password prompt. libssh 0.10's message API can
        // send the prompt but exposes no way to read the answer
        // back (there is no kbdint response getter, and the
        // server callbacks have no kbdint function), so the
        // answer cannot be checked against the credential list
        // or recorded. It is refused after the usual delay, as
        // a wrong PAM password is; the password method remains
        // the way in.
        std::array<const char*, 1> prompts{{"Password: "}};
        std::array<char, 1> echo{{0}};
        (void)ssh_message_auth_interactive_request(message, "", "", 1, prompts.data(), echo.data());
        ssh_message_free(message);
        return AuthOutcome::Continue;
    }
    emit_auth(user, "", "keyboard-interactive", false, "keyboard_interactive");
    return refuse_auth(message, failures) ? AuthOutcome::Spent : AuthOutcome::Continue;
}

SshService::Session::AuthOutcome SshService::Session::handle_unoffered_auth(ssh_message message,
                                                                            const std::string& user,
                                                                            int subtype,
                                                                            std::size_t& failures) {
    // None, hostbased, gssapi: recorded and refused, as a sshd that
    // does not offer them does. The none probe that asks which
    // methods exist is not a failure.
    std::string method = "none";
    if (subtype == SSH_AUTH_METHOD_HOSTBASED) {
        method = "hostbased";
    } else if (subtype == SSH_AUTH_METHOD_GSSAPI_MIC) {
        method = "gssapi-with-mic";
    }
    emit_auth(user, "", method, false, "method_not_offered", public_key_of(message));
    if (subtype == SSH_AUTH_METHOD_NONE) {
        ssh_message_reply_default(message);
        ssh_message_free(message);
        return AuthOutcome::Continue;
    }
    return refuse_auth(message, failures) ? AuthOutcome::Spent : AuthOutcome::Continue;
}

bool SshService::Session::authenticate() {
    // What Ubuntu's sshd offers with UsePAM yes. Publickey and
    // keyboard-interactive are answered the way sshd answers a key it
    // does not know and a PAM password it rejects, instead of the
    // method not being offered at all, which no stock sshd does.
    ssh_set_auth_methods(
        session_,
        SSH_AUTH_METHOD_PASSWORD | SSH_AUTH_METHOD_PUBLICKEY | SSH_AUTH_METHOD_INTERACTIVE);

    // The same limit as the pre-login watchdog, so the two cannot drift:
    // at most thirty seconds, less when the operator configured a shorter
    // session timeout. A configured 300 s used to be ignored here, so a
    // client was cut off at 30 s while the watchdog allowed it to stay.
    const auto deadline =
        core::Clock::now() +
        std::min<std::chrono::seconds>(kPreAuthTimeout, service_.deps_.config->ssh.session_timeout);
    std::size_t failures = 0;

    while (core::Clock::now() < deadline) {
        ssh_message message = ssh_message_get(session_);
        if (message == nullptr) {
            return false;
        }

        const int type = ssh_message_type(message);
        const int subtype = ssh_message_subtype(message);
        if (type != SSH_REQUEST_AUTH) {
            ssh_message_reply_default(message);
            ssh_message_free(message);
            continue;
        }

        const char* raw_user = ssh_message_auth_user(message);
        const std::string user = raw_user == nullptr ? std::string() : raw_user;

        AuthOutcome outcome = AuthOutcome::Continue;
        if (subtype == SSH_AUTH_METHOD_PASSWORD) {
            outcome = handle_password_auth(message, user, failures);
        } else if (subtype == SSH_AUTH_METHOD_PUBLICKEY) {
            outcome = handle_publickey_auth(message, user, failures);
        } else if (subtype == SSH_AUTH_METHOD_INTERACTIVE) {
            outcome = handle_interactive_auth(message, user, failures);
        } else {
            outcome = handle_unoffered_auth(message, user, subtype, failures);
        }
        if (outcome == AuthOutcome::Authenticated) {
            return true;
        }
        if (outcome == AuthOutcome::Spent) {
            return false;
        }
    }
    return false;
}

/// Wait for the attacker to open a session channel, refusing everything else.
/// This is where safety invariant S10 is enforced: a direct-tcpip request is
/// an attempt to use the honeypot as a proxy, and is worth an event of its own.
bool SshService::Session::accept_session_channel() {
    const auto deadline = core::Clock::now() + std::chrono::seconds{30};

    while (channel_ == nullptr && core::Clock::now() < deadline) {
        ssh_message message = ssh_message_get(session_);
        if (message == nullptr) {
            return false;
        }

        const int type = ssh_message_type(message);
        const int subtype = ssh_message_subtype(message);

        if (type == SSH_REQUEST_CHANNEL_OPEN && subtype == SSH_CHANNEL_SESSION) {
            channel_ = ssh_message_channel_request_open_reply_accept(message);
            ssh_message_free(message);
            continue;
        }

        if (type == SSH_REQUEST_CHANNEL_OPEN) {
            std::string host;
            int port = 0;
            if (subtype == SSH_CHANNEL_DIRECT_TCPIP) {
                const char* destination = ssh_message_channel_request_open_destination(message);
                host = destination == nullptr ? std::string() : destination;
                port = ssh_message_channel_request_open_destination_port(message);
            }
            emit_denied(denied_name(type, subtype), host, port);
        } else if (type == SSH_REQUEST_GLOBAL) {
            emit_denied(denied_name(type, subtype), "", 0);
        }

        ssh_message_reply_default(message);
        ssh_message_free(message);
    }
    return channel_ != nullptr;
}

/// Wait for a shell or an exec request on the accepted channel. Subsystems
/// and X11 are refused here, and each refusal is recorded.
///
/// Refuses a request that is not for the session channel, and frees it.
/// A forward or a second channel asked for once the session channel is
/// open is the same S10 refusal as before it, and was refused here without
/// an event until 8 December 2026.
void SshService::Session::refuse_request(ssh_message message, int type, int subtype) {
    if (type == SSH_REQUEST_CHANNEL_OPEN) {
        std::string host;
        int port = 0;
        if (subtype == SSH_CHANNEL_DIRECT_TCPIP) {
            const char* destination = ssh_message_channel_request_open_destination(message);
            host = destination == nullptr ? std::string() : destination;
            port = ssh_message_channel_request_open_destination_port(message);
        }
        emit_denied(denied_name(type, subtype), host, port);
    } else if (type == SSH_REQUEST_GLOBAL) {
        emit_denied(denied_name(type, subtype), "", 0);
    }
    ssh_message_reply_default(message);
    ssh_message_free(message);
}

/// Accepts a pty request, keeps its width, and frees it.
void SshService::Session::accept_pty(ssh_message message) {
    pty_ = true;
    // Zero means the client did not say; a real ls then uses 80. A width
    // past a few hundred columns is clamped, because ls's layout work grows
    // with it.
    // libssh deprecates the getters of its message API in favour of channel
    // callbacks, but this loop is built on that API and the getter still
    // works. Moving the loop to callbacks is a larger change than reading
    // one number.
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wdeprecated-declarations"
    const int width = ssh_message_channel_request_pty_width(message);
    const char* term = ssh_message_channel_request_pty_term(message);
    if (term != nullptr) {
        terminal_type_ = safe(term, 64);
    }
#pragma GCC diagnostic pop
    columns_ = width <= 0 ? 80 : std::min<std::size_t>(static_cast<std::size_t>(width), 512);
    ssh_message_channel_request_reply_success(message);
    ssh_message_free(message);
}

/// Returns true when an interactive shell was requested. An exec request is
/// answered inside this function and returns false, because exec is one shot
/// and the session ends with it.
bool SshService::Session::wait_for_shell_or_exec() {
    const auto deadline = core::Clock::now() + std::chrono::seconds{30};

    while (core::Clock::now() < deadline) {
        ssh_message message = ssh_message_get(session_);
        if (message == nullptr) {
            return false;
        }

        const int type = ssh_message_type(message);
        const int subtype = ssh_message_subtype(message);

        if (type != SSH_REQUEST_CHANNEL) {
            refuse_request(message, type, subtype);
            continue;
        }
        if (subtype == SSH_CHANNEL_REQUEST_PTY) {
            accept_pty(message);
            continue;
        }
        if (subtype == SSH_CHANNEL_REQUEST_ENV) {
            ssh_message_channel_request_reply_success(message);
            ssh_message_free(message);
            continue;
        }
        if (subtype == SSH_CHANNEL_REQUEST_SHELL) {
            channel_mode_ = "shell";
            ssh_message_channel_request_reply_success(message);
            ssh_message_free(message);
            return true;
        }
        if (subtype == SSH_CHANNEL_REQUEST_EXEC) {
            channel_mode_ = "exec";
            end_reason_ = "exec_complete";
            const char* command = ssh_message_channel_request_command(message);
            const std::string line = command == nullptr ? std::string() : command;
            ssh_message_channel_request_reply_success(message);
            ssh_message_free(message);
            run_once(line);
            return false;
        }

        emit_denied(denied_name(type, subtype), "", 0);
        ssh_message_reply_default(message);
        ssh_message_free(message);
    }
    return false;
}

bool SshService::Session::open_channel() {
    return accept_session_channel() && wait_for_shell_or_exec();
}

/// Standard input a one shot command was sent, read until the client closes
/// it, or until it has been idle for kExecStdinIdleMs. Bounded in time and in
/// bytes, because the client decides both.
std::string SshService::Session::read_exec_stdin() {
    std::string data;
    if (channel_ == nullptr) {
        return data;
    }
    std::array<char, 4096> buffer{};
    const auto deadline = core::Clock::now() + std::chrono::milliseconds{limits::kExecStdinTotalMs};
    while (core::Clock::now() < deadline && data.size() < limits::kMaxScriptBytes) {
        if (ssh_channel_is_open(channel_) == 0 || ssh_channel_is_eof(channel_) != 0) {
            break;
        }
        const int read = ssh_channel_read_timeout(channel_,
                                                  buffer.data(),
                                                  static_cast<std::uint32_t>(buffer.size()),
                                                  0,
                                                  static_cast<int>(limits::kExecStdinIdleMs));
        if (read <= 0) {
            break;  // an error, or idle: either way the command runs now
        }
        const std::size_t room = limits::kMaxScriptBytes - data.size();
        data.append(buffer.data(), std::min(room, static_cast<std::size_t>(read)));
    }
    return data;
}

ShellContext SshService::Session::new_context() const {
    ShellContext context;
    context.username = username_;
    // The host this sensor impersonates, from the configuration rather than
    // the struct default: the prompt, `hostname` and `uname -a` all read it.
    context.hostname = service_.deps_.config->ssh.hostname;
    context.mac_address = service_.deps_.config->persona.ssh_mac_address;
    context.cwd = context.home();
    context.vfs = *service_.deps_.filesystem;
    context.terminal_columns = columns_;
    context.terminal_type = terminal_type_;
    context.clock = service_.clock_;
    // The port the attacker dialled, as the Telnet persona announces
    // 23: the host maps public 22 onto the container's 2222, and a
    // shell reporting 2222 in SSH_CONNECTION, netstat and
    // /proc/net/tcp while sshd_config says Port 22 names the mapping,
    // not the machine. Telemetry keeps the bound port separately.
    context.local_port = 22;
    // The peer as it was read, empty when it could not be: the shell then
    // names no host, as utmp does, rather than a made up one.
    context.client_address = source_ip_;
    context.client_port = source_port_;
    assign_session_pids(context,
                        service_.clock_ != nullptr && service_.clock_->state() != nullptr
                            ? service_.clock_->state()->claim_session_pid("ssh", session_pid_step())
                            : 41122);
    return context;
}

void SshService::Session::run_once(const std::string& command) {
    ShellContext context = new_context();
    // An exec request runs `bash -c`: not interactive, so errors carry line
    // numbers and no "logout" is printed. With `ssh -t` its output is still
    // a terminal.
    context.interactive = false;
    context.exec_pty = pty_;
    shell_ = std::make_unique<Shell>(*service_.deps_.registry, std::move(context));

    const auto received = std::chrono::steady_clock::now();
    const std::string input = read_exec_stdin();
    const Shell::Result result = shell_->execute(command, input);
    emit_command(command, result, received, input);

    for (const auto& url : result.urls) {
        if (service_.deps_.on_capture) {
            service_.deps_.on_capture(capture_request(url));
        }
    }

    core::sleep_command_jitter("ssh");
    send(result.output);
    if (channel_ != nullptr) {
        if (!result.error.empty()) {
            // The same window rule as send(): never wait on a peer that stopped reading.
            const auto size = static_cast<std::uint32_t>(
                std::min<std::size_t>(result.error.size(), ssh_channel_window_size(channel_)));
            if (size > 0) {
                (void)ssh_channel_write_stderr(channel_, result.error.data(), size);
            }
        }
        // A real sshd reports how the command ended. Without it, a client such
        // as Go's x/crypto/ssh returns "exited without exit status", which no
        // real server ever causes.
        exit_status_ = result.status;
    }
}

/// End the channel the way OpenSSH's sshd does: exit status, end of file,
/// then a channel close, and let the client be the one that drops the TCP
/// connection. Cutting the connection with the channel still open makes the
/// OpenSSH client print "Connection to ... closed by remote host", which a
/// real server never causes after a command that simply finished.
void SshService::Session::finish_channel() {
    if (channel_ == nullptr || ssh_channel_is_open(channel_) == 0) {
        return;
    }
    int status = exit_status_;
    if (status < 0) {
        status = shell_ ? shell_->context().last_status : 0;
    }
    (void)ssh_channel_request_send_exit_status(channel_, status);
    (void)ssh_channel_send_eof(channel_);
    (void)ssh_channel_close(channel_);

    // Let the client answer with its own close and drop the connection
    // first, as it does with sshd. Bounded, so a client that never answers
    // cannot hold the session.
    ssh_event event = ssh_event_new();
    if (event == nullptr) {
        return;
    }
    if (ssh_event_add_session(event, session_) == SSH_OK) {
        const auto deadline =
            core::Clock::now() + std::chrono::milliseconds{limits::kExecStdinTotalMs};
        while (core::Clock::now() < deadline && ssh_is_connected(session_) != 0) {
            if (ssh_event_dopoll(event, 100) == SSH_ERROR) {
                break;
            }
        }
        (void)ssh_event_remove_session(event, session_);
    }
    ssh_event_free(event);
}

/// Handle one completed line: run it through the fake shell, record it, hand
/// any URLs to the capture engine, and write the response back.
///
/// Returns false when the session should end.
bool SshService::Session::handle_line(const std::string& line,
                                      std::chrono::steady_clock::time_point received) {
    if (command_count_ >= limits::kMaxCommandsPerSession &&
        shell_->context().pending_sudo.empty()) {
        // The session ends, as the Telnet one does, and the end event says
        // why. It used to keep answering without recording anything, so the
        // transcript stopped with no sign that the session had gone on.
        command_limit_reached_ = true;
        end_reason_ = "command_limit";
        return false;
    }

    const bool sudo_password = !shell_->context().pending_sudo.empty();
    const Shell::Result result = shell_->execute(line);
    emit_command(line, result, received);

    for (const auto& url : result.urls) {
        if (service_.deps_.on_capture) {
            service_.deps_.on_capture(capture_request(url));
        }
    }

    // Output is produced with bare newlines and the attacker's terminal is in
    // raw mode, so every newline needs a carriage return or the display
    // stairsteps and the illusion breaks.
    std::string rendered;
    rendered.reserve(result.output.size() + 16);
    if (sudo_password) {
        // The password was typed with echo off; sudo prints the newline
        // the Enter key did not.
        rendered += "\r\n";
    }
    for (const char character : result.output) {
        if (character == '\n') {
            rendered.push_back('\r');
        }
        rendered.push_back(character);
    }
    core::sleep_command_jitter("ssh");
    send(rendered);

    if (result.exit_requested) {
        end_reason_ = "shell_exit";
        return false;
    }
    send(shell_->prompt());
    return true;
}

bool SshService::Session::handle_editor_step(const EditorStep& step,
                                             std::chrono::steady_clock::time_point received) {
    // While sudo waits for its password the terminal echo is
    // off, as sudo leaves it.
    if (shell_->context().pending_sudo.empty()) {
        send(step.echo);
    }

    if (step.event == LineEvent::EndOfFile) {
        if (!shell_->context().pending_sudo.empty()) {
            // Ctrl-D at a sudo prompt is an empty password attempt,
            // not a logout: sudo counts it and asks again.
            return handle_line("", received);
        }
        end_reason_ = "shell_exit";
        send("logout\r\n");
        return false;
    }
    if (step.event == LineEvent::Interrupt) {
        const bool at_sudo_prompt = !shell_->context().pending_sudo.empty();
        shell_->cancel_pending_sudo();
        if (at_sudo_prompt) {
            // Echo was off at the prompt, so the interrupt echoed
            // nothing and the prompt line is still open: end it, as
            // sudo does, instead of gluing the shell prompt to it.
            send("\r\n");
        }
        send(shell_->prompt());
        return true;
    }
    if (step.event != LineEvent::Line) {
        return true;
    }
    return handle_line(step.line, received);
}

void SshService::Session::interactive() {
    // Read before the shell is built: building it records this login,
    // and the MOTD names the one before it.
    const auto previous_login = service_.clock_->state()->last_login(username_);
    ShellContext context = new_context();
    shell_ = std::make_unique<Shell>(*service_.deps_.registry, std::move(context));
    // However the session ends, a line held at its sudo prompt keeps
    // what ran before it: cancelling adopts the prefix state and
    // harvests its /tmp files into the persona memory. A disconnect
    // at the prompt used to drop both with the session.
    const std::unique_ptr<Shell, std::function<void(Shell*)>> abandon_held(
        shell_.get(), [](Shell* shell) {
            if (!shell->context().pending_sudo.empty()) {
                shell->cancel_pending_sudo();
            }
        });
    // The up arrow recalls what this session already ran. The history
    // lives in the shell, so the editor reads it live; the shell outlives
    // the session, and with it the pointer.
    editor_.set_history(&shell_->context().history);
    // The login shell reads /etc/profile, as the device's -sh does on
    // Telnet login. A non-interactive session (bash -c) never sees it.
    shell_->source_login_profile("/etc/profile");

    // The first login a user makes names the "Accepted publickey for
    // deploy from 10.0.3.9" line in the shipped auth.log; after that
    // the persisted last login is named, the same one auth.log gained.
    std::string last_login =
        username_ == "deploy" ? "Last login: Mon Nov  2 03:11:07 2026 from 10.0.3.9\r\n" : "";
    if (previous_login) {
        const auto when = static_cast<std::time_t>(previous_login->epoch);
        std::tm parts{};
        std::array<char, 40> stamp{};
        if (::gmtime_r(&when, &parts) != nullptr &&
            std::strftime(stamp.data(), stamp.size(), "%a %b %e %H:%M:%S %Y", &parts) > 0) {
            last_login = "Last login: " + std::string(stamp.data()) + " from " +
                         previous_login->address + "\r\n";
        }
    }
    send(
        "Welcome to Ubuntu 22.04.3 LTS (GNU/Linux 5.15.0-91-generic x86_64)\r\n"
        "\r\n"
        " * Documentation:  https://help.ubuntu.com\r\n"
        " * Management:     https://landscape.canonical.com\r\n"
        " * Support:        https://ubuntu.com/advantage\r\n"
        "\r\n" +
        last_login);
    send(shell_->prompt());

    const auto timeout = service_.deps_.config->ssh.session_timeout;
    auto deadline = core::Clock::now() + timeout;
    // The idle deadline above slides with every byte; this one does not.
    const auto hard_deadline =
        core::Clock::now() + std::chrono::seconds{limits::kMaxSshSessionSeconds};
    std::array<char, 4096> buffer{};

    while (channel_ != nullptr && ssh_channel_is_open(channel_) != 0 &&
           ssh_channel_is_eof(channel_) == 0) {
        if (core::Clock::now() > deadline) {
            end_reason_ = "idle_timeout";
            send("\r\ntimed out waiting for input\r\n");
            return;
        }
        if (core::Clock::now() > hard_deadline) {
            end_reason_ = "session_timeout";
            send("\r\nConnection to host closed.\r\n");
            return;
        }

        const int read = ssh_channel_read_timeout(
            channel_, buffer.data(), static_cast<std::uint32_t>(buffer.size()), 0, 200);
        if (read == SSH_ERROR) {
            return;
        }
        if (read <= 0) {
            continue;
        }

        deadline = core::Clock::now() + timeout;
        // Every line in this chunk reached the sensor now, however long the
        // lines before it take to run. A script pasting five lines at once
        // shows five gaps of zero, which is what it did.
        const auto received = std::chrono::steady_clock::now();

        const auto steps =
            editor_.feed(std::string_view(buffer.data(), static_cast<std::size_t>(read)));
        for (const auto& step : steps) {
            if (!handle_editor_step(step, received)) {
                return;
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Service
// ---------------------------------------------------------------------------

SshService::SshService(SshDependencies dependencies)
    : deps_(std::move(dependencies)),
      clock_(std::make_shared<core::PersonaClock>(deps_.persona_state != nullptr
                                                      ? deps_.persona_state
                                                      : std::make_shared<core::PersonaState>(),
                                                  "ssh",
                                                  443642.71)),
      tracker_(deps_.auth == nullptr ? 0 : deps_.auth->accept_after_failures(),
               AttemptTracker::kDefaultMaxTracked) {}

SshService::~SshService() {
    stop();
}

namespace {

/// The lock two starts take around ensuring and importing the host
/// keys, so they cannot generate different keys, truncate each
/// other's export, or import a half-written file. Beside the key,
/// created private and never followed through a link.
struct HostKeyLock {
    explicit HostKeyLock(const std::filesystem::path& key_path) {
        std::error_code ec;
        if (!key_path.parent_path().empty()) {
            std::filesystem::create_directories(key_path.parent_path(), ec);
        }
        const std::filesystem::path lock_path = key_path.string() + ".lock";
        // NOLINTNEXTLINE(cppcoreguidelines-pro-type-vararg,hicpp-vararg)
        descriptor_ = ::open(lock_path.c_str(), O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600);
        if (descriptor_ < 0 || ::flock(descriptor_, LOCK_EX) != 0) {
            if (descriptor_ >= 0) {
                (void)::close(descriptor_);
            }
            throw SshError("cannot lock the SSH host key at " + key_path.string());
        }
    }

    ~HostKeyLock() {
        (void)::close(descriptor_);
    }

    HostKeyLock(const HostKeyLock&) = delete;
    HostKeyLock& operator=(const HostKeyLock&) = delete;
    HostKeyLock(HostKeyLock&&) = delete;
    HostKeyLock& operator=(HostKeyLock&&) = delete;

private:
    int descriptor_ = -1;
};

void fsync_directory(const std::filesystem::path& path) {
    const std::filesystem::path parent =
        path.has_parent_path() ? path.parent_path() : std::filesystem::path(".");
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-vararg,hicpp-vararg): open(2) is variadic
    const int descriptor = ::open(parent.c_str(), O_RDONLY | O_CLOEXEC | O_DIRECTORY);
    if (descriptor >= 0) {
        (void)::fsync(descriptor);
        (void)::close(descriptor);
    }
}

/// Ensure one key file, with the host-key lock already held.
void ensure_key_file_locked(const std::filesystem::path& path, ssh_keytypes_e type, int bits) {
    std::error_code ec;
    const auto existing = std::filesystem::symlink_status(path, ec);
    if (!ec && std::filesystem::exists(existing)) {
        // Only a regular file with one name is an existing key. A
        // symlink, even to a regular file, is refused: accepting it
        // chmodded the target and served a key someone else chose.
        // A hard link is refused for the same reason: the key would
        // be readable, and replaceable, under the other name.
        if (!std::filesystem::is_regular_file(existing)) {
            throw SshError("the SSH host key at " + path.string() + " is not a regular file");
        }
        // NOLINTNEXTLINE(cppcoreguidelines-pro-type-vararg,hicpp-vararg)
        const int descriptor = ::open(path.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
        if (descriptor < 0) {
            throw SshError("cannot open the SSH host key at " + path.string());
        }

        struct stat info {};

        const bool stat_ok = ::fstat(descriptor, &info) == 0;
        if (!stat_ok || !S_ISREG(info.st_mode) || info.st_nlink != 1) {
            (void)::close(descriptor);
            throw SshError("the SSH host key at " + path.string() + " is not a regular file");
        }
        if (info.st_size > 0) {
            // A key that cannot be made private is not served
            // readable with a warning; the start fails instead.
            const bool chmod_ok = ::fchmod(descriptor, 0600) == 0;
            (void)::close(descriptor);
            if (!chmod_ok) {
                throw SshError("cannot set the SSH host key at " + path.string() + " to mode 0600");
            }
            return;
        }
        // Left empty by a crash between create and export:
        // regenerate it below, replacing it by rename.
        (void)::close(descriptor);
    }
    if (!path.parent_path().empty()) {
        std::filesystem::create_directories(path.parent_path(), ec);
    }
    ssh_key key = nullptr;
    if (ssh_pki_generate(type, bits, &key) != SSH_OK || key == nullptr) {
        throw SshError("cannot generate an SSH host key");
    }
    // Export to a private staging file in the same directory, fsync
    // it, then rename over the target: a crash or a second start
    // never sees a half-written or world-readable key at the path,
    // and the rename itself is made durable.
    std::string temporary = path.string() + ".tmp.XXXXXX";
    const int staging = ::mkostemp(temporary.data(), O_CLOEXEC);
    if (staging < 0) {
        ssh_key_free(key);
        throw SshError("cannot create the SSH host key at " + path.string());
    }
    (void)::close(staging);
    const int result =
        ssh_pki_export_privkey_file(key, nullptr, nullptr, nullptr, temporary.c_str());
    ssh_key_free(key);
    bool ok = result == SSH_OK;
    if (ok) {
        // NOLINTNEXTLINE(cppcoreguidelines-pro-type-vararg,hicpp-vararg)
        const int descriptor = ::open(temporary.c_str(), O_RDWR | O_NOFOLLOW | O_CLOEXEC);
        ok = descriptor >= 0 && ::fchmod(descriptor, 0600) == 0 && ::fsync(descriptor) == 0;
        if (descriptor >= 0) {
            ok = ::close(descriptor) == 0 && ok;
        }
    }
    if (ok) {
        std::filesystem::rename(temporary, path, ec);
        ok = !ec;
    }
    if (!ok) {
        std::filesystem::remove(temporary, ec);
        throw SshError("cannot write the SSH host key to " + path.string());
    }
    fsync_directory(path);
    core::log().info("generated a new SSH host key at {}", path.string());
}

void ensure_key_file(const std::filesystem::path& path, ssh_keytypes_e type, int bits) {
    const HostKeyLock lock(path);
    ensure_key_file_locked(path, type, bits);
}

/// Import one key through the descriptor that was just verified
/// (regular, one link, private), so the path cannot be swapped
/// between the check and the import.
ssh_key import_key_file(const std::filesystem::path& path) {
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-vararg,hicpp-vararg)
    const int descriptor = ::open(path.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (descriptor < 0) {
        return nullptr;
    }

    struct stat info {};

    if (::fstat(descriptor, &info) != 0 || !S_ISREG(info.st_mode) || info.st_nlink != 1 ||
        ::fchmod(descriptor, 0600) != 0) {
        (void)::close(descriptor);
        return nullptr;
    }
    ssh_key key = nullptr;
    const std::string fd_path = "/proc/self/fd/" + std::to_string(descriptor);
    if (ssh_pki_import_privkey_file(fd_path.c_str(), nullptr, nullptr, nullptr, &key) != SSH_OK) {
        key = nullptr;
    }
    (void)::close(descriptor);
    return key;
}

}  // namespace

void SshService::ensure_host_key(const std::filesystem::path& path) {
    ensure_key_file(path, SSH_KEYTYPE_ED25519, 0);
}

void SshService::start() {
    if (running_) {
        return;
    }
    if (deps_.config == nullptr || deps_.bus == nullptr || deps_.registry == nullptr ||
        deps_.auth == nullptr || deps_.filesystem == nullptr || deps_.mitre == nullptr) {
        throw SshError("SshService started without its dependencies");
    }

    const auto& config = deps_.config->ssh;
    // One lock across ensuring and importing all three keys: a
    // second start waits, then finds and imports the same keys.
    const HostKeyLock host_key_lock(config.host_key);
    ensure_key_file_locked(config.host_key, SSH_KEYTYPE_ED25519, 0);
    // Ubuntu's sshd has RSA and ECDSA host keys beside the ed25519 one;
    // a keyscan that finds only ed25519 fingerprints the persona before
    // anyone logs in. They live beside the configured key, in the state
    // directory, and are generated once.
    const std::filesystem::path rsa_key = config.host_key.parent_path() / "ssh_host_rsa_key";
    const std::filesystem::path ecdsa_key = config.host_key.parent_path() / "ssh_host_ecdsa_key";
    ensure_key_file_locked(rsa_key, SSH_KEYTYPE_RSA, 3072);
    ensure_key_file_locked(ecdsa_key, SSH_KEYTYPE_ECDSA_P256, 256);

    ssh_bind bind = ssh_bind_new();
    if (bind == nullptr) {
        throw SshError("cannot create the SSH listener");
    }

    const int port = config.port;
    // "::" is one dual stack socket, IPv4 peers included; a host with IPv6
    // turned off cannot bind it and gets the IPv4 listener instead.
    const std::string address = util::ipv6_available() ? "::" : "0.0.0.0";

    if (ssh_bind_options_set(bind, SSH_BIND_OPTIONS_BINDADDR, address.c_str()) != SSH_OK ||
        ssh_bind_options_set(bind, SSH_BIND_OPTIONS_BINDPORT, &port) != SSH_OK) {
        const std::string message = ssh_get_error(bind);
        ssh_bind_free(bind);
        throw SshError("cannot configure the SSH listener: " + message);
    }
    // Each key is imported on its own. The HOSTKEY/RSAKEY/ECDSAKEY file
    // options look like they should do this, but with libssh 0.10 only
    // the last file option wins and a keyscan finds one key; importing
    // the three keys is what makes all three answer.
    for (const std::filesystem::path& key_path : {config.host_key, rsa_key, ecdsa_key}) {
        ssh_key key = import_key_file(key_path);
        const std::string key_text = key_path.string();
        if (key == nullptr ||
            ssh_bind_options_set(bind, SSH_BIND_OPTIONS_IMPORT_KEY, key) != SSH_OK) {
            const std::string message = ssh_get_error(bind);
            if (key != nullptr) {
                ssh_key_free(key);
            }
            // The bind owns the keys already imported into it.
            ssh_bind_free(bind);
            std::string error = "cannot load the SSH host key ";
            error += key_text;
            error += ": ";
            error += message;
            throw SshError(error);
        }
        // The bind takes ownership of the imported key; freeing it
        // here as well is a double free when the bind is freed.
    }

    // The version string an attacker sees. A honeypot advertising libssh would
    // be recognised instantly by the scanners that fingerprint before they
    // brute force.
    if (!config.banner.empty()) {
        const std::string banner =
            config.banner.starts_with("SSH-2.0-") ? config.banner.substr(8) : config.banner;
        (void)ssh_bind_options_set(bind, SSH_BIND_OPTIONS_BANNER, banner.c_str());
    }

    // The KEXINIT lists OpenSSH 8.9 on Ubuntu 22.04 sends, in its order.
    // libssh's own defaults name it at once: a different order, ciphers
    // ending in a comma, four MACs and no sntrup. Measured against this
    // libssh (0.10.6): the ciphers go out as written, and the library
    // silently filters what it cannot do, sntrup from the kex list and
    // the umac MACs, and appends kex-strict-s-v00@openssh.com, which
    // 8.9 would not send. That residue is the library's, declared here
    // rather than hidden.
    const auto set_algorithms = [bind](ssh_bind_options_e option, const char* list) {
        if (ssh_bind_options_set(bind, option, list) != SSH_OK) {
            core::log().warn("libssh refused an algorithm list: {}", ssh_get_error(bind));
        }
    };
    set_algorithms(SSH_BIND_OPTIONS_KEY_EXCHANGE,
                   "curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256,"
                   "ecdh-sha2-nistp384,ecdh-sha2-nistp521,sntrup761x25519-sha512@openssh.com,"
                   "diffie-hellman-group-exchange-sha256,diffie-hellman-group16-sha512,"
                   "diffie-hellman-group18-sha512,diffie-hellman-group14-sha256");
    set_algorithms(SSH_BIND_OPTIONS_CIPHERS_C_S,
                   "chacha20-poly1305@openssh.com,aes128-ctr,aes192-ctr,aes256-ctr,"
                   "aes128-gcm@openssh.com,aes256-gcm@openssh.com");
    set_algorithms(SSH_BIND_OPTIONS_CIPHERS_S_C,
                   "chacha20-poly1305@openssh.com,aes128-ctr,aes192-ctr,aes256-ctr,"
                   "aes128-gcm@openssh.com,aes256-gcm@openssh.com");
    set_algorithms(SSH_BIND_OPTIONS_HMAC_C_S,
                   "umac-64-etm@openssh.com,umac-128-etm@openssh.com,"
                   "hmac-sha2-256-etm@openssh.com,hmac-sha2-512-etm@openssh.com,"
                   "hmac-sha1-etm@openssh.com,umac-64@openssh.com,umac-128@openssh.com,"
                   "hmac-sha2-256,hmac-sha2-512,hmac-sha1");
    set_algorithms(SSH_BIND_OPTIONS_HMAC_S_C,
                   "umac-64-etm@openssh.com,umac-128-etm@openssh.com,"
                   "hmac-sha2-256-etm@openssh.com,hmac-sha2-512-etm@openssh.com,"
                   "hmac-sha1-etm@openssh.com,umac-64@openssh.com,umac-128@openssh.com,"
                   "hmac-sha2-256,hmac-sha2-512,hmac-sha1");
    set_algorithms(SSH_BIND_OPTIONS_HOSTKEY_ALGORITHMS,
                   "rsa-sha2-512,rsa-sha2-256,ecdsa-sha2-nistp256,ssh-ed25519");
    set_algorithms(SSH_BIND_OPTIONS_PUBKEY_ACCEPTED_KEY_TYPES,
                   "ssh-ed25519-cert-v01@openssh.com,ecdsa-sha2-nistp256-cert-v01@openssh.com,"
                   "ecdsa-sha2-nistp384-cert-v01@openssh.com,"
                   "ecdsa-sha2-nistp521-cert-v01@openssh.com,"
                   "sk-ssh-ed25519-cert-v01@openssh.com,"
                   "sk-ecdsa-sha2-nistp256-cert-v01@openssh.com,"
                   "rsa-sha2-512-cert-v01@openssh.com,rsa-sha2-256-cert-v01@openssh.com,"
                   "ssh-ed25519,ecdsa-sha2-nistp256,ecdsa-sha2-nistp384,ecdsa-sha2-nistp521,"
                   "sk-ssh-ed25519@openssh.com,sk-ecdsa-sha2-nistp256@openssh.com,"
                   "rsa-sha2-512,rsa-sha2-256");

    if (ssh_bind_listen(bind) != SSH_OK) {
        const std::string message = ssh_get_error(bind);
        ssh_bind_free(bind);
        throw SshError("cannot listen on the SSH port: " + message);
    }

    bound_port_ = bound_port_of(bind);
    bind_ = bind;
    running_ = true;
    try {
        acceptor_ = std::thread([this] { accept_loop(); });
        reaper_ = std::thread([this] { reap_pre_auth(); });
    } catch (...) {
        // Without this running_ stayed true, the listener leaked and a
        // second start() was refused as already running.
        running_ = false;
        const socket_t descriptor = ssh_bind_get_fd(bind);
        if (descriptor >= 0) {
            ::shutdown(descriptor, SHUT_RDWR);
        }
        if (acceptor_.joinable()) {
            acceptor_.join();
        }
        ssh_bind_free(bind);
        bind_ = nullptr;
        throw;
    }

    core::log().info("SSH honeypot listening on port {}", bound_port_.load());
}

void SshService::stop() {
    if (!running_.exchange(false)) {
        return;
    }

    if (bind_ != nullptr) {
        // Closing the listening descriptor is what wakes the acceptor out of
        // ssh_bind_accept, which has no timeout of its own.
        const socket_t descriptor = ssh_bind_get_fd(static_cast<ssh_bind>(bind_));
        if (descriptor >= 0) {
            ::shutdown(descriptor, SHUT_RDWR);
        }
    }

    if (acceptor_.joinable()) {
        acceptor_.join();
    }
    if (reaper_.joinable()) {
        reaper_.join();
    }

    {
        std::unique_lock lock(pre_auth_mutex_);
        for (const auto& entry : pre_auth_) {
            (void)::shutdown(entry.first, SHUT_RDWR);
        }
        // Sessions hold a reference to this service, so stop() waits for
        // them rather than return while they are still running. The grace
        // period only makes a stuck session visible in the log. The second
        // wait has its own bound: past it stop() returns and the session is
        // left to finish on its own, because a shutdown that waits for ever
        // on one client never finishes at all.
        if (!workers_done_.wait_for(lock, std::chrono::seconds{limits::kStopGraceSeconds}, [this] {
                return pre_auth_.empty();
            })) {
            core::log().error("{} SSH sessions did not finish within {} s of stop, still waiting",
                              pre_auth_.size(),
                              limits::kStopGraceSeconds);
            if (!workers_done_.wait_for(lock,
                                        std::chrono::seconds{limits::kStopFinalWaitSeconds},
                                        [this] { return pre_auth_.empty(); })) {
                core::log().error(
                    "{} SSH sessions still did not finish {} s later, stop is returning "
                    "without them",
                    pre_auth_.size(),
                    limits::kStopFinalWaitSeconds);
            }
        }
    }
    if (bind_ != nullptr) {
        ssh_bind_free(static_cast<ssh_bind>(bind_));
        bind_ = nullptr;
    }
}

bool SshService::admit(const std::string& source_ip) {
    if (!connect_rate_.allow(source_ip)) {
        return false;
    }
    const std::lock_guard<std::mutex> lock(sessions_mutex_);
    if (active_ >= deps_.config->ssh.max_sessions) {
        return false;
    }
    auto& count = per_ip_[source_ip];
    if (count >= deps_.config->ssh.max_sessions_per_ip) {
        return false;
    }
    ++count;
    ++active_;
    return true;
}

void SshService::release(const std::string& source_ip) {
    const std::lock_guard<std::mutex> lock(sessions_mutex_);
    const auto found = per_ip_.find(source_ip);
    if (found != per_ip_.end() && --found->second == 0) {
        per_ip_.erase(found);
    }
    if (active_ > 0) {
        --active_;
    }
}

std::size_t SshService::active_sessions() const {
    const std::lock_guard<std::mutex> lock(sessions_mutex_);
    return active_;
}

bool SshService::track_worker(int descriptor) {
    const std::lock_guard<std::mutex> lock(pre_auth_mutex_);
    if (pre_auth_.size() >= deps_.config->ssh.max_sessions) {
        return false;
    }
    // Never longer than the configured session timeout, which used to be
    // ignored before login.
    const auto timeout =
        std::min<std::chrono::seconds>(kPreAuthTimeout, deps_.config->ssh.session_timeout);
    pre_auth_.emplace(descriptor, std::chrono::steady_clock::now() + timeout);
    return true;
}

void SshService::finish_worker(int descriptor) {
    const std::lock_guard<std::mutex> lock(pre_auth_mutex_);
    (void)::close(descriptor);
    pre_auth_.erase(descriptor);
    workers_done_.notify_all();
}

void SshService::mark_authenticated(int descriptor) {
    const std::lock_guard<std::mutex> lock(pre_auth_mutex_);
    // Past the login the interactive loop keeps its own deadlines. This one,
    // a minute past the session ceiling, is for a session stuck where those
    // are not checked: a blocking write to a peer that never reads. Shutting
    // the socket down is the one thing that unblocks it.
    pre_auth_.at(descriptor) =
        std::chrono::steady_clock::now() + std::chrono::seconds{limits::kMaxSshSessionSeconds + 60};
}

void SshService::reap_pre_auth() {
    while (running_) {
        {
            const std::lock_guard<std::mutex> lock(pre_auth_mutex_);
            const auto now = std::chrono::steady_clock::now();
            for (auto& [descriptor, deadline] : pre_auth_) {
                if (now >= deadline) {
                    core::log().debug("closing a connection past its deadline");
                    (void)::shutdown(descriptor, SHUT_RDWR);
                    deadline = std::chrono::steady_clock::time_point::max();
                }
            }
        }
        std::this_thread::sleep_for(std::chrono::milliseconds{250});
    }
}

void SshService::accept_loop() {
    auto* bind = static_cast<ssh_bind>(bind_);

    while (running_) {
        ssh_session session = ssh_new();
        if (session == nullptr) {
            continue;
        }

        if (ssh_bind_accept(bind, session) != SSH_OK) {
            ssh_free(session);
            if (!running_) {
                break;
            }
            continue;
        }
        // Echoes and prompts are a few bytes; Nagle held each one for
        // the peer's delayed ACK, a constant ~40 ms no real sshd shows.
        (void)util::set_tcp_nodelay(ssh_get_fd(session));

        const int cancellation_fd = ::dup(ssh_get_fd(session));
        if (cancellation_fd < 0) {
            ssh_free(session);
            continue;
        }
        if (!track_worker(cancellation_fd)) {
            (void)::close(cancellation_fd);
            ssh_free(session);
            continue;
        }
        try {
            std::thread([this, session, cancellation_fd] {
                try {
                    Session runner(*this, session, cancellation_fd);
                    runner.run();
                } catch (const std::exception& error) {
                    core::log().warn("session ended with an exception: {}", error.what());
                } catch (...) {
                    core::log().warn("session ended with an unknown exception");
                }
                finish_worker(cancellation_fd);
            }).detach();
        } catch (const std::system_error& error) {
            core::log().warn("could not start a session thread: {}", error.what());
            ssh_free(session);
            finish_worker(cancellation_fd);
        }
    }
}

}  // namespace arapuca::ssh
