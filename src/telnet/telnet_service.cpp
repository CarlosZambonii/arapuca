#include <arapuca/core/clock.hpp>
#include <arapuca/core/event.hpp>
#include <arapuca/core/ids.hpp>
#include <arapuca/core/limits.hpp>
#include <arapuca/core/logging.hpp>
#include <arapuca/core/timing.hpp>
#include <arapuca/enrich/session_classifier.hpp>
#include <arapuca/telnet/busybox.hpp>
#include <arapuca/telnet/device.hpp>
#include <arapuca/telnet/protocol.hpp>
#include <arapuca/telnet/session_registry.hpp>
#include <arapuca/telnet/telnet_service.hpp>
#include <arapuca/util/peer_address.hpp>
#include <arapuca/util/redaction.hpp>
#include <arapuca/util/socket_options.hpp>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#include <array>
#include <chrono>
#include <format>
#include <memory>
#include <optional>
#include <system_error>
#include <thread>
#include <utility>

namespace arapuca::telnet {

using core::Event;
using core::EventType;

namespace {

std::string safe(std::string_view value, std::size_t limit) {
    return util::sanitize(value, limit).text;
}

/// The peer address and port of an accepted socket.
std::string peer_address(int fd, std::uint16_t& port) {
    sockaddr_storage address{};
    socklen_t length = sizeof(address);
    // An address that cannot be read is "", as on the SSH side. It was the
    // string "unknown", which the exporters faceted as one busy attacker.
    // The POSIX API is defined in terms of this cast.
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
    if (::getpeername(fd, reinterpret_cast<sockaddr*>(&address), &length) != 0) {
        port = 0;
        return "";
    }

    std::array<char, INET6_ADDRSTRLEN> text{};
    if (address.ss_family == AF_INET) {
        // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
        auto* v4 = reinterpret_cast<sockaddr_in*>(&address);
        port = ntohs(v4->sin_port);
        ::inet_ntop(AF_INET, &v4->sin_addr, text.data(), text.size());
    } else if (address.ss_family == AF_INET6) {
        // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
        auto* v6 = reinterpret_cast<sockaddr_in6*>(&address);
        port = ntohs(v6->sin6_port);
        ::inet_ntop(AF_INET6, &v6->sin6_addr, text.data(), text.size());
    } else {
        port = 0;
        return "";
    }
    return util::unmapped_address(text.data());
}

}  // namespace

// ---------------------------------------------------------------------------
// Session
// ---------------------------------------------------------------------------

class TelnetService::Session {
public:
    Session(TelnetService& service, int fd) : service_(service), fd_(fd) {}

    Session(const Session&) = delete;
    Session& operator=(const Session&) = delete;
    Session(Session&&) = delete;
    Session& operator=(Session&&) = delete;

    ~Session() {
        if (fd_ >= 0) {
            ::close(fd_);
        }
    }

    void run();

private:
    [[nodiscard]] std::string_view sensor() const {
        return service_.deps_.config->sensor_name;
    }

    Event make_event(EventType type);
    void publish(Event event) const;
    void emit_auth(std::string_view user,
                   std::string_view password,
                   bool accepted,
                   std::string_view rule);
    void emit_command(const std::string& line,
                      const ssh::Shell::Result& result,
                      std::chrono::steady_clock::time_point received);
    void emit_session_end();

    [[nodiscard]] ssh::CaptureRequest capture_request(std::string url) const {
        return {std::move(url),
                id_,
                source_ip_,
                source_port_,
                service_.deps_.config->telnet.port,
                geo_};
    }

    void send(std::string_view text) const;
    [[nodiscard]] bool read_line(std::string& line, core::TimePoint deadline);
    /// What the buffer gives towards a line.
    enum class Take : std::uint8_t { Line, Again, Nothing };
    [[nodiscard]] Take take_line(std::string& line);
    /// Reads and decodes one chunk from the peer. False when it closed or
    /// failed.
    [[nodiscard]] bool receive_chunk();
    /// A client in character mode sends its keystrokes raw, corrections
    /// included. Backspace and DEL remove the byte before them, as the
    /// terminal on a real device does, and mark the line as edited.
    void apply_line_edits(std::string& line);

    bool authenticate(core::TimePoint deadline);
    void interactive(core::TimePoint deadline);

    TelnetService& service_;
    int fd_;
    Decoder decoder_;
    std::string buffer_;  ///< decoded bytes not yet split into a line
    /// When the newest chunk arrived, on the monotonic clock. A line split
    /// out of the buffer reached the sensor no later than this.
    std::chrono::steady_clock::time_point chunk_received_;
    /// When the line read_line returned last reached the sensor.
    std::chrono::steady_clock::time_point line_received_;
    /// Backspace or DEL seen in a line: the client sent its raw keystrokes
    /// and somebody corrected one.
    bool line_edited_ = false;
    /// The last line ended at a CR: a LF or NUL that follows belongs to it.
    bool after_cr_ = false;
    /// The last line was cut at the length limit: the rest of it, up to its
    /// end, is dropped rather than read as the next command.
    bool discarding_ = false;
    /// Echo what is typed back to a client that let the server echo (it
    /// sent DO ECHO), as the device's pty does. Off while the password is
    /// read, as login turns it off.
    bool echo_input_ = true;
    /// The last echoed byte was a CR: a LF or NUL after it is not echoed.
    bool echo_after_cr_ = false;
    /// The echo of `clean` as a terminal shows it: a line end as CR LF,
    /// backspace and DEL as a rubout, other control bytes as nothing.
    std::string echo_of(std::string_view clean);

    std::string id_;
    core::TimePoint started_;
    /// When the peer last sent anything; the idle timeout runs from here.
    core::TimePoint last_activity_;
    std::chrono::steady_clock::time_point last_received_;
    std::string source_ip_;
    std::uint16_t source_port_ = 0;
    std::string username_;
    std::optional<core::Geo> geo_;

    std::unique_ptr<ssh::Shell> shell_;
    enrich::SessionSignals signals_;
    std::size_t command_count_ = 0;
    /// Set when the session ended at the per session command cap.
    bool command_limit_reached_ = false;
    /// "shell" once a login reached the device shell, "none" before that.
    /// The same field the SSH session end carries.
    std::string channel_mode_ = "none";
    /// Why the session ended, in the schema's words.
    std::string end_reason_;
};

Event TelnetService::Session::make_event(EventType type) {
    Event event = Event::make(type, std::string(sensor()));
    event.session_id = id_;
    event.src_ip = source_ip_;
    event.src_port = source_port_;
    // The port the listener bound, not the configured one: the tests bind
    // zero and the kernel chooses, and an event naming port 0 names nothing.
    // Before listen nothing is bound yet, so the configured port stands in.
    const std::uint16_t bound = service_.bound_port();
    event.dst_port = bound != 0 ? bound : service_.deps_.config->telnet.port;
    event.geo = geo_;
    return event;
}

void TelnetService::Session::publish(Event event) const {
    (void)service_.deps_.bus->publish(std::move(event));
}

void TelnetService::Session::emit_auth(std::string_view user,
                                       std::string_view password,
                                       bool accepted,
                                       std::string_view rule) {
    Event event = make_event(EventType::TelnetAuthAttempt);
    // The password in clear text, as on the SSH side: it is the entire
    // product of a honeypot, and the public page withholds it unless several
    // addresses sent it (tools/live_export.py). Decided, not overlooked.
    event.detail = {{"username", safe(user, limits::kMaxUsername)},
                    {"password", safe(password, limits::kMaxPassword)},
                    {"auth_method", "password"},
                    {"accepted", accepted},
                    {"rule", std::string(rule)}};
    // The technique is brute force whatever the transport, so the SSH rules
    // classify a Telnet attempt without a second copy of them in the yaml.
    event.mitre = service_.deps_.mitre->match(EventType::TelnetAuthAttempt, user);
    publish(std::move(event));
}

void TelnetService::Session::emit_command(const std::string& line,
                                          const ssh::Shell::Result& result,
                                          std::chrono::steady_clock::time_point received) {
    if (result.sudo_password_input) {
        // A sudo password is not a command: it is recorded as a
        // placeholder, counts toward nothing, and carries no MITRE
        // mapping, classifier signal or transcript text.
        Event event = make_event(EventType::TelnetCommand);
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

    Event event = make_event(EventType::TelnetCommand);
    event.detail = {
        {"command", safe(util::redact_urls_in_text(line), limits::kMaxCommandLine)},
        {"command_argv0",
         result.segments.empty() || result.segments.front().argv.empty()
             ? std::string()
             : safe(util::redact_urls_in_text(result.segments.front().argv.front()), 256)},
        {"seq", command_count_},
        {"since_prev_ms", since},
        {"response_bytes", result.output.size()},
        // Always 0: a Telnet session is interactive, and its
        // error output reaches the terminal with the rest. Kept
        // so the two services' command events have one shape.
        {"stderr_bytes", result.error.size()},
        {"status", result.status},
        {"unknown", !result.unknown_commands.empty()},
        {"segments", result.segments.size()}};
    if (result.output_truncated) {
        event.detail["output_truncated"] = true;
    }
    event.mitre = service_.deps_.mitre->match(EventType::TelnetCommand, line);
    publish(std::move(event));
}

void TelnetService::Session::emit_session_end() {
    signals_.duration_ms =
        std::chrono::duration_cast<std::chrono::milliseconds>(core::Clock::now() - started_)
            .count();
    // There is no line editor and no tab completion over Telnet. A false
    // signal is no evidence either way, not a lean toward bot, so a Telnet
    // session can only reach likely_human on its rhythm, its typing mistakes
    // or a corrected line, and tends to stay unknown where SSH would decide.
    signals_.used_line_editing = line_edited_;
    const auto classification = enrich::classify_session(signals_);

    Event event = make_event(EventType::TelnetSessionEnd);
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
        {"session_end_reason", end_reason_.empty() ? std::string("disconnect") : end_reason_}};
    if (command_limit_reached_) {
        event.detail["command_limit_reached"] = true;
    }
    publish(std::move(event));
}

void TelnetService::Session::send(std::string_view text) const {
    if (fd_ < 0 || text.empty()) {
        return;
    }
    std::size_t sent = 0;
    while (sent < text.size()) {
        const ssize_t wrote = ::send(fd_, text.data() + sent, text.size() - sent, MSG_NOSIGNAL);
        if (wrote <= 0) {
            return;  // a closed peer is routine; stop writing
        }
        sent += static_cast<std::size_t>(wrote);
    }
}

void TelnetService::Session::apply_line_edits(std::string& line) {
    if (line.find_first_of("\b\x7f") == std::string::npos) {
        return;
    }
    std::string edited;
    edited.reserve(line.size());
    for (const char byte : line) {
        if (byte == '\b' || byte == '\x7f') {
            if (!edited.empty()) {
                edited.pop_back();
            }
            line_edited_ = true;
            continue;
        }
        edited.push_back(byte);
    }
    line = std::move(edited);
}

/// Read one line, stripping Telnet negotiation as it arrives. Returns false
/// when the peer closes, the deadline passes, or a line never terminates and
/// is cut at the length limit. The terminating CR, LF and NUL are removed.
TelnetService::Session::Take TelnetService::Session::take_line(std::string& line) {
    // The LF or NUL of a CR LF or CR NUL whose CR ended the last line.
    if (after_cr_ && !buffer_.empty()) {
        if (buffer_.front() == '\n' || buffer_.front() == '\0') {
            buffer_.erase(0, 1);
        }
        after_cr_ = false;
    }
    // Telnet ends a line with CR LF or CR NUL, and some clients send a bare
    // CR or a bare LF. Whichever comes first ends the line; waiting for a LF
    // after a CR would hang a client that never sends one.
    if (const auto end = buffer_.find_first_of("\r\n"); end != std::string::npos) {
        // A line longer than the limit is cut there even when its end
        // arrived in the same read; the part past the limit is dropped.
        line = buffer_.substr(0, std::min(end, limits::kMaxTelnetLine));
        after_cr_ = buffer_[end] == '\r';
        buffer_.erase(0, end + 1);
        while (!line.empty() && line.back() == '\0') {
            line.pop_back();
        }
        if (discarding_) {
            discarding_ = false;  // the tail of a line already cut
            return Take::Again;
        }
        apply_line_edits(line);
        line_received_ = chunk_received_;
        return Take::Line;
    }
    // A line that never ends is cut, so a peer that never sends a newline
    // cannot grow the buffer without bound. The rest of that line, when it
    // comes, is dropped, not run as a second command.
    if (buffer_.size() < limits::kMaxTelnetLine) {
        return Take::Nothing;
    }
    if (discarding_) {
        buffer_.clear();
        return Take::Again;
    }
    line = buffer_.substr(0, limits::kMaxTelnetLine);
    buffer_.clear();
    discarding_ = true;
    return Take::Line;
}

bool TelnetService::Session::receive_chunk() {
    std::array<char, 2048> chunk{};
    const ssize_t got = ::recv(fd_, chunk.data(), chunk.size(), 0);
    if (got == 0) {
        return false;  // orderly close
    }
    if (got < 0) {
        // A recv timeout: the caller checks the deadline and reads again.
        return errno == EAGAIN || errno == EINTR;
    }
    chunk_received_ = std::chrono::steady_clock::now();
    last_activity_ = core::Clock::now();
    const Decoder::Output decoded =
        decoder_.feed(std::string_view(chunk.data(), static_cast<std::size_t>(got)));
    if (!decoded.response.empty()) {
        send(decoded.response);
    }
    if (decoder_.echo() && echo_input_ && !decoded.clean.empty()) {
        if (const std::string echoed = echo_of(decoded.clean); !echoed.empty()) {
            send(echoed);
        }
    }
    buffer_ += decoded.clean;
    return true;
}

bool TelnetService::Session::read_line(std::string& line, core::TimePoint deadline) {
    for (;;) {
        const Take taken = take_line(line);
        if (taken == Take::Line) {
            return true;
        }
        if (taken == Take::Again) {
            continue;
        }
        // Two limits: the hard one passed in, and the idle one, which moves
        // with every byte the peer sends. A session used to end at
        // session_timeout after it started however active it was.
        const auto now = core::Clock::now();
        if (now >= deadline) {
            end_reason_ = "session_timeout";
            return false;
        }
        if (now >= last_activity_ + service_.deps_.config->telnet.session_timeout) {
            end_reason_ = "idle_timeout";
            return false;
        }
        if (!receive_chunk()) {
            end_reason_ = "disconnect";
            return false;
        }
    }
}

std::string TelnetService::Session::echo_of(std::string_view clean) {
    std::string out;
    for (const char c : clean) {
        const bool after_cr = echo_after_cr_;
        echo_after_cr_ = c == '\r';
        if (c == '\r' || (c == '\n' && !after_cr)) {
            out += "\r\n";
        } else if (c == '\n' || c == '\0') {
            // the second byte of a CR LF or CR NUL, already echoed
        } else if (c == '\b' || c == '\x7f') {
            out += "\b \b";
        } else if (c == '\t' || static_cast<unsigned char>(c) >= 0x20) {
            out += c;
        }
    }
    return out;
}

bool TelnetService::Session::authenticate(core::TimePoint deadline) {
    const auto& config = service_.deps_.config->telnet;
    if (!config.banner.empty()) {
        send(config.banner);
        send("\r\n");
    }

    // Real telnetd gives a few tries before dropping the connection.
    for (int attempt = 0; attempt < 3; ++attempt) {
        send(config.hostname + " login: ");
        std::string user;
        if (!read_line(user, deadline)) {
            return false;
        }
        send("Password: ");
        std::string password;
        echo_input_ = false;
        const bool got_password = read_line(password, deadline);
        echo_input_ = true;
        if (!got_password) {
            return false;
        }
        // login prints the line end the unechoed password did not.
        if (decoder_.echo()) {
            send("\r\n");
        }

        const ssh::AuthDecision decision = service_.deps_.auth->evaluate(user, password);
        const bool forced =
            !decision.accepted && service_.attempts().record_failure_and_check(source_ip_);
        const bool accepted = decision.accepted || forced;
        // The same rule name as SSH. It was accept_after_failures here, so a
        // query for forced logins on one service missed the other.
        emit_auth(user, password, accepted, forced ? "after_failures" : decision.rule);

        if (accepted) {
            service_.attempts().forget(source_ip_);
            username_ = safe(user, limits::kMaxUsername);
            return true;
        }
        // BusyBox login waits about a second before refusing; answering
        // in a fraction of a millisecond fingerprinted the camera.
        core::sleep_auth_failure("telnet");
        send("\r\nLogin incorrect\r\n");
    }
    return false;
}

void TelnetService::Session::interactive(core::TimePoint deadline) {
    channel_mode_ = "shell";
    ssh::ShellContext context;
    context.username = username_.empty() ? "root" : username_;
    context.hostname = service_.deps_.config->telnet.hostname;
    context.device_ip = service_.deps_.config->telnet.device_ip;
    context.mac_address = service_.deps_.config->persona.telnet_mac_address;
    context.cwd = "/";
    context.persona = ssh::Persona::Busybox;
    context.vfs = *service_.deps_.filesystem;
    // The peer as it was read, empty when it could not be: who then names
    // no host, as utmp does, rather than a made up one.
    context.client_address = source_ip_;
    context.client_port = source_port_;
    // The port the attacker dialled. The host maps public 23 onto the
    // container's 2323, so bound_port_ is the wrong answer here: a device
    // reporting 2323 in netstat would be lying about its own telnetd.
    context.local_port = 23;
    context.clock = service_.clock_;
    start_device_session(context);
    // One more login in the shared utmp, gone when the session ends: the
    // host is address:port as telnetd wrote it, or nothing when the peer
    // could not be read, as utmp leaves it.
    const TelnetSessionRegistration registration(
        telnet_sessions(),
        telnet_sessions().add(
            context.username,
            context.client_address.empty()
                ? std::string()
                : std::format("{}:{}", context.client_address, context.client_port),
            context.login_time));
    shell_ = std::make_unique<ssh::Shell>(*service_.deps_.registry, std::move(context));
    // However the session ends, a line held at its sudo prompt keeps
    // what ran before it, as on the SSH side.
    const std::unique_ptr<ssh::Shell, std::function<void(ssh::Shell*)>> abandon_held(
        shell_.get(), [](ssh::Shell* shell) {
            if (!shell->context().pending_sudo.empty()) {
                shell->cancel_pending_sudo();
            }
        });
    // The device's -sh is a login shell: /etc/profile sets its PATH and its
    // stack limit before the first prompt.
    shell_->source_login_profile("/etc/profile");

    send(busybox_shell_banner());
    send(shell_->prompt());

    std::string line;
    for (;;) {
        // Echo is off while a sudo password is typed, as sudo
        // leaves the terminal; it was echoed in clear before.
        const bool sudo_password = !shell_->context().pending_sudo.empty();
        echo_input_ = !sudo_password;
        if (!read_line(line, deadline)) {
            break;
        }
        echo_input_ = true;
        if (sudo_password && decoder_.echo()) {
            send("\r\n");
        }
        if (command_count_ >= limits::kMaxCommandsPerSession &&
            shell_->context().pending_sudo.empty()) {
            command_limit_reached_ = true;
            end_reason_ = "command_limit";
            break;
        }
        if (line.empty() && shell_->context().pending_sudo.empty()) {
            send(shell_->prompt());
            continue;
        }

        // A client may report its window again when it is resized.
        if (decoder_.columns() != 0) {
            shell_->context().terminal_columns = decoder_.columns();
        }
        const ssh::Shell::Result result = shell_->execute(line);
        emit_command(line, result, line_received_);

        for (const auto& url : result.urls) {
            if (service_.deps_.on_capture) {
                service_.deps_.on_capture(capture_request(safe(url, limits::kMaxCaptureUrl)));
            }
        }

        core::sleep_command_jitter("telnet");
        if (!result.output.empty()) {
            send(result.output);
        }
        if (result.exit_requested) {
            end_reason_ = "shell_exit";
            break;
        }
        send(shell_->prompt());
    }
}

void TelnetService::Session::run() {
    source_ip_ = peer_address(fd_, source_port_);

    if (!service_.admit(source_ip_)) {
        // Counted, not published: the 30 second lifecycle heartbeat in
        // main carries telnet_refused_connections, and that is the
        // aggregated event for refusals. An event per refusal would let a
        // connection flood make events without bound, handing the bus to
        // the flood the limit is there to stop, so there is deliberately
        // no per-refusal event.
        ++service_.refused_;
        core::log().debug("refusing Telnet connection from {}, limit reached", source_ip_);
        return;
    }
    const std::unique_ptr<TelnetService, std::function<void(TelnetService*)>> release(
        &service_, [this](TelnetService* service) { service->release(source_ip_); });

    // A per read timeout so recv returns to check the overall deadline rather
    // than blocking on a silent peer forever.
    timeval timeout{};
    timeout.tv_sec = 2;
    (void)::setsockopt(fd_, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
    // And on the way out. A peer that never reads fills its window, and a
    // blocking send would then hold this thread past every deadline.
    timeval send_timeout{};
    send_timeout.tv_sec = 10;
    (void)::setsockopt(fd_, SOL_SOCKET, SO_SNDTIMEO, &send_timeout, sizeof(send_timeout));

    // Its own id, as the SSH side has. Event::make leaves session_id empty, so
    // every Telnet event would otherwise share a blank session.
    id_ = core::new_id();
    started_ = core::Clock::now();
    last_activity_ = started_;
    // The idle timeout is checked in read_line; this is the ceiling no
    // activity extends, the same as on the SSH side.
    const auto deadline = started_ + std::chrono::seconds{limits::kMaxSshSessionSeconds};

    if (service_.deps_.geo != nullptr) {
        geo_ = service_.deps_.geo->lookup(source_ip_);
    }

    Event start = make_event(EventType::TelnetSessionStart);
    start.session_id = id_;
    publish(std::move(start));

    // BusyBox telnetd opens with its option requests; a client that
    // understands them goes to character mode and lets the device echo.
    send(Decoder::greeting());

    if (authenticate(deadline)) {
        interactive(deadline);
    } else if (end_reason_.empty()) {
        end_reason_ = "auth_failed";
    }

    emit_session_end();
}

// ---------------------------------------------------------------------------
// Service
// ---------------------------------------------------------------------------

TelnetService::TelnetService(TelnetDependencies dependencies)
    : deps_(std::move(dependencies)),
      clock_(std::make_shared<core::PersonaClock>(deps_.persona_state != nullptr
                                                      ? deps_.persona_state
                                                      : std::make_shared<core::PersonaState>(),
                                                  "telnet",
                                                  445312.54)),
      tracker_(deps_.auth == nullptr ? 0 : deps_.auth->accept_after_failures(),
               ssh::AttemptTracker::kDefaultMaxTracked) {}

TelnetService::~TelnetService() {
    stop();
}

void TelnetService::start() {
    if (running_) {
        return;
    }
    if (deps_.config == nullptr || deps_.bus == nullptr || deps_.registry == nullptr ||
        deps_.auth == nullptr || deps_.filesystem == nullptr || deps_.mitre == nullptr) {
        throw TelnetError("TelnetService started without its dependencies");
    }

    // One dual stack socket takes IPv4 and IPv6, as the SSH and HTTP
    // listeners do; a host with no IPv6 gets the IPv4 socket it had before.
    const int one = 1;
    const int zero = 0;
    int fd = ::socket(AF_INET6, SOCK_STREAM, 0);
    if (fd >= 0) {
        (void)::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
        (void)::setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &zero, sizeof(zero));
        sockaddr_in6 address{};
        address.sin6_family = AF_INET6;
        address.sin6_addr = in6addr_any;
        address.sin6_port = htons(deps_.config->telnet.port);
        // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
        if (::bind(fd, reinterpret_cast<sockaddr*>(&address), sizeof(address)) != 0) {
            ::close(fd);
            fd = -1;
        }
    }
    if (fd < 0) {
        fd = ::socket(AF_INET, SOCK_STREAM, 0);
        if (fd < 0) {
            throw TelnetError("cannot create the Telnet socket");
        }
        (void)::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
        sockaddr_in address{};
        address.sin_family = AF_INET;
        address.sin_addr.s_addr = htonl(INADDR_ANY);
        address.sin_port = htons(deps_.config->telnet.port);
        // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
        if (::bind(fd, reinterpret_cast<sockaddr*>(&address), sizeof(address)) != 0) {
            ::close(fd);
            throw TelnetError("cannot bind the Telnet port");
        }
    }
    if (::listen(fd, 64) != 0) {
        ::close(fd);
        throw TelnetError("cannot listen on the Telnet port");
    }

    // Read the port actually bound, so a configured port of zero still tells
    // a test where to connect.
    sockaddr_storage bound{};
    socklen_t length = sizeof(bound);
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
    if (::getsockname(fd, reinterpret_cast<sockaddr*>(&bound), &length) == 0) {
        // sin_port and sin6_port sit at the same offset, after the family.
        // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
        bound_port_ = ntohs(reinterpret_cast<sockaddr_in*>(&bound)->sin_port);
    } else {
        bound_port_ = deps_.config->telnet.port;
    }

    listen_fd_ = fd;
    running_ = true;
    try {
        acceptor_ = std::thread([this] { accept_loop(); });
    } catch (...) {
        // Without this running_ stayed true, the listener leaked and a
        // second start() was refused as already running.
        running_ = false;
        listen_fd_ = -1;
        ::close(fd);
        throw;
    }

    core::log().info("Telnet honeypot listening on port {}", bound_port_.load());
}

void TelnetService::stop() {
    if (!running_.exchange(false)) {
        return;
    }

    const int fd = listen_fd_.exchange(-1);
    if (fd >= 0) {
        // Wake accept() before closing the descriptor it is using.
        ::shutdown(fd, SHUT_RDWR);
    }

    if (acceptor_.joinable()) {
        acceptor_.join();
    }
    if (fd >= 0) {
        ::close(fd);
    }

    std::unique_lock lock(workers_mutex_);
    for (const int descriptor : workers_) {
        (void)::shutdown(descriptor, SHUT_RDWR);
    }
    // Sessions hold a reference to this service, so stop() waits for them
    // rather than return while they are still running. The grace period
    // only makes a stuck session visible in the log; the second wait has
    // its own bound, past which stop() returns and the session is left to
    // finish on its own, because a shutdown that waits for ever on one
    // client never finishes at all.
    if (!workers_done_.wait_for(lock, std::chrono::seconds{limits::kStopGraceSeconds}, [this] {
            return workers_.empty();
        })) {
        core::log().error("{} Telnet sessions did not finish within {} s of stop, still waiting",
                          workers_.size(),
                          limits::kStopGraceSeconds);
        if (!workers_done_.wait_for(lock,
                                    std::chrono::seconds{limits::kStopFinalWaitSeconds},
                                    [this] { return workers_.empty(); })) {
            core::log().error(
                "{} Telnet sessions still did not finish {} s later, stop is returning "
                "without them",
                workers_.size(),
                limits::kStopFinalWaitSeconds);
        }
    }
}

bool TelnetService::admit(const std::string& source_ip) {
    if (!connect_rate_.allow(source_ip)) {
        return false;
    }
    const std::lock_guard<std::mutex> lock(sessions_mutex_);
    if (active_ >= deps_.config->telnet.max_sessions) {
        return false;
    }
    auto& count = per_ip_[source_ip];
    if (count >= deps_.config->telnet.max_sessions_per_ip) {
        return false;
    }
    ++count;
    ++active_;
    return true;
}

void TelnetService::release(const std::string& source_ip) {
    const std::lock_guard<std::mutex> lock(sessions_mutex_);
    const auto found = per_ip_.find(source_ip);
    if (found != per_ip_.end() && --found->second == 0) {
        per_ip_.erase(found);
    }
    if (active_ > 0) {
        --active_;
    }
}

std::size_t TelnetService::active_sessions() const {
    const std::lock_guard<std::mutex> lock(sessions_mutex_);
    return active_;
}

bool TelnetService::track_worker(int descriptor) {
    const std::lock_guard<std::mutex> lock(workers_mutex_);
    if (workers_.size() >= deps_.config->telnet.max_sessions) {
        return false;
    }
    workers_.insert(descriptor);
    return true;
}

void TelnetService::finish_worker(int descriptor) {
    const std::lock_guard<std::mutex> lock(workers_mutex_);
    (void)::close(descriptor);
    workers_.erase(descriptor);
    workers_done_.notify_all();
}

void TelnetService::accept_loop() {
    const int listener = listen_fd_.load();
    while (running_) {
        const int fd = ::accept(listener, nullptr, nullptr);
        if (fd < 0) {
            if (!running_) {
                break;
            }
            continue;
        }
        // Character echo is a byte at a time; Nagle held each one for
        // the peer's delayed ACK, a constant plateau no telnetd shows.
        (void)util::set_tcp_nodelay(fd);

        const int cancellation_fd = ::dup(fd);
        if (cancellation_fd < 0) {
            (void)::close(fd);
            continue;
        }
        if (!track_worker(cancellation_fd)) {
            (void)::close(cancellation_fd);
            (void)::close(fd);
            continue;
        }
        try {
            std::thread([this, fd, cancellation_fd] {
                try {
                    Session runner(*this, fd);
                    runner.run();
                } catch (const std::exception& error) {
                    core::log().warn("Telnet session ended with an exception: {}", error.what());
                } catch (...) {
                    core::log().warn("Telnet session ended with an unknown exception");
                }
                finish_worker(cancellation_fd);
            }).detach();
        } catch (const std::system_error& error) {
            core::log().warn("could not start a Telnet session thread: {}", error.what());
            ::close(fd);
            finish_worker(cancellation_fd);
        }
    }
}

}  // namespace arapuca::telnet
