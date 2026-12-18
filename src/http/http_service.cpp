#include <arapuca/core/clock.hpp>
#include <arapuca/core/ids.hpp>
#include <arapuca/core/limits.hpp>
#include <arapuca/core/logging.hpp>
#include <arapuca/enrich/session_classifier.hpp>
#include <arapuca/http/http_service.hpp>
#include <arapuca/http/request_record.hpp>
#include <arapuca/util/peer_address.hpp>
#include <arapuca/util/redaction.hpp>

#include <httplib.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cctype>
#include <chrono>
#include <mutex>
#include <optional>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <utility>

namespace arapuca::http {
namespace {

using core::Event;
using core::EventType;

/// A generic panel, on purpose. Anything branded would either impersonate a
/// real product or look wrong to a scanner that knows that product.
constexpr std::string_view kLoginPage = R"HTML(<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Administration</title>
<style>
body{font-family:-apple-system,Segoe UI,Roboto,sans-serif;background:#f4f5f7;margin:0;
display:flex;min-height:100vh;align-items:center;justify-content:center}
.card{background:#fff;padding:32px;border-radius:6px;box-shadow:0 1px 3px rgba(0,0,0,.12);
width:320px}
h1{font-size:18px;margin:0 0 20px;color:#333}
label{display:block;font-size:13px;color:#555;margin-bottom:4px}
input{width:100%;padding:8px;margin-bottom:14px;border:1px solid #ccc;border-radius:3px;
box-sizing:border-box}
button{width:100%;padding:9px;background:#1b74c4;color:#fff;border:0;border-radius:3px;
cursor:pointer}
.err{background:#fdecea;color:#b3261e;padding:9px;border-radius:3px;font-size:13px;
margin-bottom:14px}
</style>
</head>
<body>
<div class="card">
<h1>Administration</h1>
__ERROR__
<form method="post">
<label for="username">Username</label>
<input id="username" name="username" autocomplete="username" autofocus>
<label for="password">Password</label>
<input id="password" name="password" type="password" autocomplete="current-password">
<button type="submit">Sign in</button>
</form>
</div>
</body>
</html>
)HTML";

constexpr std::string_view kMethodNotAllowed =
    R"HTML(<!DOCTYPE HTML PUBLIC "-//IETF//DTD HTML 2.0//EN">
<html><head>
<title>405 Method Not Allowed</title>
</head><body>
<h1>Method Not Allowed</h1>
<p>The requested method is not allowed for this URL.</p>
<hr>
<address>__SERVER__ Server at __HOST__ Port __PORT__</address>
</body></html>
)HTML";

constexpr std::string_view kNotFound = R"HTML(<!DOCTYPE HTML PUBLIC "-//IETF//DTD HTML 2.0//EN">
<html><head>
<title>404 Not Found</title>
</head><body>
<h1>Not Found</h1>
<p>The requested URL was not found on this server.</p>
<hr>
<address>__SERVER__ Server at __HOST__ Port __PORT__</address>
</body></html>
)HTML";

std::string login_page(bool with_error) {
    std::string page(kLoginPage);
    const std::string marker = "__ERROR__";
    const auto position = page.find(marker);
    if (position != std::string::npos) {
        page.replace(position,
                     marker.size(),
                     with_error ? "<div class=\"err\">Invalid username or password.</div>" : "");
    }
    return page;
}

/// The Host header as Apache prints it in its error pages: only the
/// characters a host name and port can hold. The header is attacker text,
/// and interpolated raw it made the 404 page a reflection point for markup.
std::string printable_host(const std::string& host) {
    std::string out;
    for (const char c : host.substr(0, 255)) {
        const auto byte = static_cast<unsigned char>(c);
        if (std::isalnum(byte) != 0 || c == '.' || c == '-' || c == ':' || c == '[' || c == ']') {
            out.push_back(c);
        }
    }
    return out;
}

/// The Host header with any :port removed, so the error page can print the
/// port it actually bound separately. Apache prints "Server at <host> Port
/// <port>"; a Host header of "example:8080" printed whole would read as
/// "Server at example:8080 Port 8080".
std::string host_without_port(const std::string& host) {
    if (host.starts_with("[")) {
        const auto close = host.find(']');
        return close == std::string::npos ? host : host.substr(0, close + 1);
    }
    const auto colon = host.rfind(':');
    if (colon == std::string::npos) {
        return host;
    }
    const std::string_view view(host);
    const std::string_view before = view.substr(0, colon);
    const std::string_view after = view.substr(colon + 1);
    // Only strip when the tail is a port number and what precedes it is a
    // name or an IPv4 address. A bare IPv6 address has more colons and no
    // dots, so its last group is not a port.
    const bool tail_is_port = !after.empty() && std::ranges::all_of(after, [](unsigned char c) {
        return std::isdigit(c) != 0;
    });
    if (tail_is_port && (before.find('.') != std::string_view::npos ||
                         before.find(':') == std::string_view::npos)) {
        return std::string(before);
    }
    return host;
}

/// Fill an Apache style error template: the configured server header, the
/// Host header with its port stripped, and the port the listener bound.
/// The version and the port used to be literals in the templates, which is
/// how a service listening on 8080 answered "Port 80". A request with no
/// Host header at all falls back to `hostname`: the host this sensor
/// impersonates, so the page does not name a host the sensor is not.
std::string error_page(std::string_view page_template,
                       const std::string& host,
                       std::uint16_t port,
                       const std::string& server_header,
                       const std::string& hostname) {
    std::string page(page_template);
    const auto fill = [&page](std::string_view marker, const std::string& value) {
        const auto position = page.find(marker);
        if (position != std::string::npos) {
            page.replace(position, marker.size(), value);
        }
    };
    fill("__SERVER__", server_header);
    const std::string shown = host_without_port(printable_host(host));
    fill("__HOST__", shown.empty() ? hostname : shown);
    fill("__PORT__", std::to_string(port));
    return page;
}

std::string not_found_page(const std::string& host,
                           std::uint16_t port,
                           const std::string& server_header,
                           const std::string& hostname) {
    return error_page(kNotFound, host, port, server_header, hostname);
}

std::string method_not_allowed_page(const std::string& host,
                                    std::uint16_t port,
                                    const std::string& server_header,
                                    const std::string& hostname) {
    return error_page(kMethodNotAllowed, host, port, server_header, hostname);
}

/// The methods the catch all answers. Anything else is a 405, as Apache
/// gives for TRACE with TraceEnable off and for WebDAV methods without
/// mod_dav, instead of the library's 400.
constexpr std::string_view kAllow = "GET,POST,OPTIONS,HEAD";

bool is_method_token(const std::string& method) {
    return !method.empty() && method.size() <= 32 &&
           std::all_of(method.begin(), method.end(), [](char c) { return c >= 'A' && c <= 'Z'; });
}

std::optional<std::string> base64_decode(std::string_view text) {
    std::string out;
    std::uint32_t buffer = 0;
    int bits = 0;
    for (const char c : text) {
        int value = 0;
        if (c >= 'A' && c <= 'Z') {
            value = c - 'A';
        } else if (c >= 'a' && c <= 'z') {
            value = c - 'a' + 26;
        } else if (c >= '0' && c <= '9') {
            value = c - '0' + 52;
        } else if (c == '+') {
            value = 62;
        } else if (c == '/') {
            value = 63;
        } else if (c == '=') {
            break;
        } else {
            return std::nullopt;
        }
        buffer = (buffer << 6U) | static_cast<std::uint32_t>(value);
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out.push_back(static_cast<char>((buffer >> static_cast<unsigned>(bits)) & 0xFFU));
        }
    }
    return out;
}

/// What a login request carried, wherever it carried it.
struct Credentials {
    std::string username;
    bool password_supplied = false;
    /// `form`, `json`, `basic` or `none`.
    std::string source = "none";
};

// The field names real login forms use. A scanner aiming at WordPress posts
// log and pwd, one aiming at phpMyAdmin posts pma_username and pma_password,
// and Tomcat's form posts j_username. Reading only username and user missed
// all of them.
constexpr std::array<std::string_view, 9> kUserFields = {"username",
                                                         "user",
                                                         "log",
                                                         "login",
                                                         "pma_username",
                                                         "email",
                                                         "uname",
                                                         "user_login",
                                                         "j_username"};
constexpr std::array<std::string_view, 7> kPasswordFields = {
    "password", "pass", "pwd", "passwd", "pma_password", "user_password", "j_password"};

Credentials credentials_of(const httplib::Request& request) {
    Credentials found;
    const std::string authorization = request.get_header_value("Authorization");
    if (authorization.size() > 6 && authorization.compare(0, 6, "Basic ") == 0) {
        if (const auto decoded = base64_decode(std::string_view(authorization).substr(6))) {
            const auto colon = decoded->find(':');
            found.username = decoded->substr(0, colon);
            found.password_supplied = colon != std::string::npos;
            found.source = "basic";
            return found;
        }
    }
    for (const auto field : kUserFields) {
        const std::string name(field);
        if (request.has_param(name)) {
            found.username = request.get_param_value(name);
            found.source = "form";
            break;
        }
    }
    for (const auto field : kPasswordFields) {
        if (request.has_param(std::string(field))) {
            found.password_supplied = true;
            found.source = "form";
            break;
        }
    }
    if (found.source != "none") {
        return found;
    }
    // A JSON login, as single page panels send it. Only the top level keys
    // are read, and only when the whole body parses.
    if (request.get_header_value("Content-Type").find("json") != std::string::npos) {
        const auto body = nlohmann::json::parse(request.body, nullptr, false);
        if (body.is_object()) {
            for (const auto field : kUserFields) {
                const auto value = body.find(std::string(field));
                if (value != body.end() && value->is_string()) {
                    found.username = value->get<std::string>();
                    found.source = "json";
                    break;
                }
            }
            for (const auto field : kPasswordFields) {
                if (body.contains(std::string(field))) {
                    found.password_supplied = true;
                    found.source = "json";
                    break;
                }
            }
        }
    }
    return found;
}

/// The query string as sent, from the request target. It used to be rebuilt
/// from the parsed parameters, which mix in the fields of a url-encoded
/// POST body, so a form post looked like a GET with a query.
std::string query_of(const httplib::Request& request) {
    const auto mark = request.target.find('?');
    if (mark == std::string::npos) {
        return {};
    }
    std::string out;
    std::string_view rest = std::string_view(request.target).substr(mark + 1);
    const auto hash = rest.find('#');
    rest = rest.substr(0, hash);
    while (!rest.empty()) {
        const auto amp = rest.find('&');
        const std::string_view pair = rest.substr(0, amp);
        rest = amp == std::string_view::npos ? std::string_view{} : rest.substr(amp + 1);
        if (pair.empty()) {
            continue;
        }
        const auto eq = pair.find('=');
        const std::string key(pair.substr(0, eq));
        if (!out.empty()) {
            out += "&";
        }
        out += key;
        if (eq != std::string_view::npos) {
            out += "=";
            out += util::sensitive_key(key) ? std::string("[redacted]")
                                            : std::string(pair.substr(eq + 1));
        }
    }
    return out;
}

Headers headers_of(const httplib::Request& request) {
    Headers out;
    out.reserve(request.headers.size());
    for (const auto& [name, value] : request.headers) {
        out.emplace_back(name, value);
    }
    return out;
}

// Set when a route recorded the request being answered on this thread, and
// cleared once its response is written. The error handler uses it to record
// only what no route saw: CONNECT, TRACE, unknown methods and the 4xx that
// cpp-httplib answers itself, without counting a routed 404 twice.
// NOLINTNEXTLINE(cppcoreguidelines-avoid-non-const-global-variables): per-thread request state
thread_local bool t_recorded = false;

// Set when the pre-routing rate limiter saw the request being answered on this
// thread, and cleared once its response is written. cpp-httplib answers a bad
// request line, bad headers or a 414 before pre-routing runs, so the error
// handler has to charge those requests to the limiter itself.
// NOLINTNEXTLINE(cppcoreguidelines-avoid-non-const-global-variables): per-thread request state
thread_local bool t_screened = false;

}  // namespace

const std::vector<std::string>& HttpService::login_paths() {
    // The paths scanners actually ask for. Answering all of them with the same
    // form means whichever product the scanner was looking for, it finds
    // something that behaves like a login.
    static const std::vector<std::string> kPaths = {
        "/",
        "/admin",
        "/admin/",
        "/administrator",
        "/login",
        "/login.php",
        "/admin.php",
        "/wp-login.php",
        "/wp-admin",
        "/wp-admin/",
        "/administrator/",
        "/admin/login",
        "/phpmyadmin",
        "/phpmyadmin/",
        "/cpanel",
        "/webadmin",
        "/user/login",
    };
    return kPaths;
}

class HttpService::Impl {
public:
    class LimitedServer final : public httplib::Server {
    public:
        LimitedServer() {
            acquire_connection = [this](const std::string& address) {
                auto release = [this, address](void*) {
                    const std::lock_guard lock(mutex_);
                    if (total_connections_ > 0) {
                        --total_connections_;
                    }
                    const auto current = connections_.find(address);
                    if (current == connections_.end() || current->second == 0) {
                        return;
                    }
                    if (--current->second == 0) {
                        connections_.erase(current);
                    }
                };
                {
                    const std::lock_guard lock(mutex_);
                    // The global cap, behind the per address one: one address
                    // holding eight connections is a scanner; every address
                    // holding some is a botnet. A refusal is counted and
                    // logged at debug, like the SSH service does it, so a
                    // flood cannot fill the log with one line per connection.
                    if (total_connections_ >= max_sessions_.load()) {
                        ++refused_sessions_;
                        core::log().debug("refusing HTTP connection from {}, session cap reached",
                                          address);
                        return std::shared_ptr<void>{};
                    }
                    auto& active = connections_[address];
                    if (active >= limits::kMaxHttpConnectionsPerIp) {
                        ++refused_connections_;
                        return std::shared_ptr<void>{};
                    }
                    ++active;
                    ++total_connections_;
                }
                return std::shared_ptr<void>(this, std::move(release));
            };
            set_pre_routing_handler(
                [this](const httplib::Request& request, httplib::Response& response) {
                    t_screened = true;
                    if (allow_request(util::unmapped_address(request.remote_addr))) {
                        return HandlerResponse::Unhandled;
                    }
                    ++rate_limited_;
                    response.status = 429;
                    response.set_header("Connection", "close");
                    return HandlerResponse::Handled;
                });
            set_error_logger([this](const httplib::Error& error, const httplib::Request*) {
                if (error == httplib::Error::ResourceExhaustion) {
                    ++refused_connections_;
                }
            });
        }

        /// Charges a request that never reached pre-routing to its source's
        /// bucket. False means the source is over its rate and the request
        /// must not be recorded.
        bool admit_unscreened(const std::string& address) {
            if (allow_request(address)) {
                return true;
            }
            ++rate_limited_;
            return false;
        }

        [[nodiscard]] HttpRejections rejections() const {
            return {rate_limited_.load(), refused_connections_.load(), refused_sessions_.load()};
        }

        /// The configured global cap. The service sets it at start; the
        /// compile time ceiling is the default until then.
        void set_max_sessions(std::size_t max) {
            max_sessions_.store(max);
        }

    private:
        using Clock = std::chrono::steady_clock;

        struct Bucket {
            double tokens = limits::kHttpRequestsPerMinutePerIp;
            Clock::time_point updated;
        };

        bool allow_request(const std::string& address) {
            const auto now = Clock::now();
            const std::lock_guard lock(mutex_);
            auto bucket = buckets_.find(address);
            if (bucket == buckets_.end()) {
                if (buckets_.size() >= limits::kMaxHttpRateBuckets) {
                    std::erase_if(buckets_, [now](const auto& entry) {
                        return now - entry.second.updated >= std::chrono::minutes(1);
                    });
                }
                if (buckets_.size() >= limits::kMaxHttpRateBuckets) {
                    buckets_.erase(std::ranges::min_element(
                        buckets_, {}, [](const auto& entry) { return entry.second.updated; }));
                }
                bucket = buckets_.emplace(address, Bucket{limits::kHttpRequestsPerMinutePerIp, now})
                             .first;
            }
            auto& state = bucket->second;
            const std::chrono::duration<double> elapsed = now - state.updated;
            constexpr double kPerSecond = limits::kHttpRequestsPerMinutePerIp / 60.0;
            state.tokens = std::min(limits::kHttpRequestsPerMinutePerIp,
                                    state.tokens + (elapsed.count() * kPerSecond));
            state.updated = now;
            if (state.tokens < 1) {
                return false;
            }
            --state.tokens;
            return true;
        }

        std::atomic<std::uint64_t> rate_limited_{0};
        std::atomic<std::uint64_t> refused_connections_{0};
        std::atomic<std::uint64_t> refused_sessions_{0};
        std::atomic<std::size_t> max_sessions_{limits::kMaxHttpSessions};
        std::mutex mutex_;
        std::unordered_map<std::string, Bucket> buckets_;
        std::unordered_map<std::string, std::size_t> connections_;
        /// Live connections across all addresses, under mutex_. The per
        /// address map above cannot say when the process as a whole is full.
        std::size_t total_connections_ = 0;
    };

    LimitedServer server;

    /// One session id per TCP connection, keyed by the peer's address and
    /// port, so the requests of one keep-alive connection and the login
    /// they carry share an id. An entry idle for longer than the keep-alive
    /// timeout belongs to a closed connection and is replaced.
    std::string session_for(const std::string& address, int port) {
        const std::lock_guard lock(sessions_mutex_);
        return connection_for(address, port).id;
    }

    /// One request on a connection, folded into its running totals. The
    /// totals are what the request event carries: HTTP has no session end,
    /// so the classification has to ride on the requests themselves, and a
    /// reader who wants the connection's final word takes its last event.
    struct Observed {
        std::string id;
        enrich::HttpSignals signals;
    };

    Observed observe(const std::string& address,
                     int port,
                     const std::string& user_agent,
                     const std::string& path) {
        const std::lock_guard lock(sessions_mutex_);
        Connection& connection = connection_for(address, port, false);
        const auto now = std::chrono::steady_clock::now();
        if (connection.requests > 0 && connection.gaps.size() < 16) {
            connection.gaps.push_back(enrich::gap_ms(connection.last_seen, now));
        }
        connection.last_seen = now;
        ++connection.requests;
        // Hashes, capped: the counts are the signal, and an attacker
        // minting user agents must not mint memory with them.
        if (connection.user_agents.size() < 16) {
            connection.user_agents.insert(std::hash<std::string>{}(user_agent));
        }
        if (connection.paths.size() < 64) {
            connection.paths.insert(std::hash<std::string>{}(path));
        }
        connection.tool_user_agent = connection.tool_user_agent || is_tool_user_agent(user_agent);
        connection.browser_user_agent =
            connection.browser_user_agent || user_agent.starts_with("Mozilla/");
        enrich::HttpSignals signals;
        signals.requests = connection.requests;
        signals.distinct_user_agents = connection.user_agents.size();
        signals.distinct_paths = connection.paths.size();
        signals.tool_and_browser_user_agent =
            connection.tool_user_agent && connection.browser_user_agent;
        signals.inter_request_gaps_ms = connection.gaps;
        return {connection.id, signals};
    }

    /// Requests answered since start, for the server-status page.
    std::atomic<std::uint64_t> served{0};
    std::chrono::steady_clock::time_point started = std::chrono::steady_clock::now();

private:
    struct Connection {
        std::string id;
        std::chrono::steady_clock::time_point last_seen;
        std::size_t requests = 0;
        std::unordered_set<std::size_t> user_agents;
        std::unordered_set<std::size_t> paths;
        std::vector<std::int64_t> gaps;
        bool tool_user_agent = false;
        bool browser_user_agent = false;
    };

    static bool is_tool_user_agent(const std::string& user_agent) {
        for (const std::string_view tool : {"curl/",
                                            "wget/",
                                            "python-requests/",
                                            "python-urllib/",
                                            "Go-http-client/",
                                            "okhttp/",
                                            "libwww-perl/"}) {
            if (user_agent.starts_with(tool)) {
                return true;
            }
        }
        return false;
    }

    /// The live connection for this peer, or a fresh one when the last
    /// entry went idle. Caller holds sessions_mutex_. Touching updates
    /// last_seen; observe does not, because it needs the previous value
    /// to measure the gap since the last request.
    Connection& connection_for(const std::string& address, int port, bool touch = true) {
        using std::chrono::steady_clock;
        const auto idle = std::chrono::seconds{30};
        const auto now = steady_clock::now();
        const std::string key = address + "|" + std::to_string(port);
        auto found = sessions_.find(key);
        if (found != sessions_.end() && now - found->second.last_seen < idle) {
            if (touch) {
                found->second.last_seen = now;
            }
            return found->second;
        }
        if (sessions_.size() >= limits::kMaxConnectionRateKeys) {
            std::erase_if(sessions_, [now, idle](const auto& entry) {
                return now - entry.second.last_seen >= idle;
            });
            if (sessions_.size() >= limits::kMaxConnectionRateKeys) {
                sessions_.erase(sessions_.begin());
            }
        }
        Connection fresh;
        fresh.id = core::new_id();
        fresh.last_seen = now;
        return sessions_.insert_or_assign(key, std::move(fresh)).first->second;
    }

    std::mutex sessions_mutex_;
    std::unordered_map<std::string, Connection> sessions_;
};

namespace {

/// Tuning that bounds what one connection can ask of the process. Applied
/// before any handler is registered, so it covers every route.
void apply_transport_limits(httplib::Server& server) {
    server.new_task_queue = [] {
        return new httplib::ThreadPool(
            limits::kHttpWorkers, limits::kHttpWorkers, limits::kHttpQueuedConnections);
    };
    server.set_payload_max_length(limits::kMaxHttpBodyRead);
    server.set_read_timeout(10, 0);
    server.set_write_timeout(10, 0);
    server.set_keep_alive_max_count(16);
}

}  // namespace

HttpService::HttpService(HttpDependencies dependencies)
    : deps_(dependencies), impl_(std::make_unique<Impl>()) {}

HttpService::~HttpService() {
    stop();
}

/// Build the event for one request and set the common response headers.
/// A member function rather than a lambda inside start(), because start() was
/// doing too much to read in one go.
RequestSummary HttpService::record_request(const httplib::Request& request,
                                           httplib::Response& response,
                                           const std::string& decoy_label,
                                           int status,
                                           const std::string& server_header) const {
    RawRequest raw;
    raw.method = request.method;
    raw.path = request.path;
    raw.body = request.body;
    raw.remote_address = util::unmapped_address(request.remote_addr);
    raw.remote_port = static_cast<std::uint16_t>(request.remote_port);
    raw.headers = headers_of(request);

    raw.query = query_of(request);

    RequestSummary summary = summarize(raw, deps_.config->http.max_body_recorded);
    t_recorded = true;
    ++impl_->served;

    Event event = Event::make(EventType::HttpRequest, deps_.config->sensor_name);
    const auto observed = impl_->observe(util::unmapped_address(request.remote_addr),
                                         request.remote_port,
                                         summary.user_agent,
                                         request.path);
    event.session_id = observed.id;
    event.src_ip = raw.remote_address;
    event.src_port = raw.remote_port;
    event.dst_port = effective_port();
    event.detail = summary.detail;
    event.detail["status"] = status;
    const auto agent = enrich::http_agent_compatibility(observed.signals);
    event.detail["session_request_count"] = observed.signals.requests;
    event.detail["session_distinct_user_agents"] = observed.signals.distinct_user_agents;
    event.detail["session_distinct_paths"] = observed.signals.distinct_paths;
    event.detail["agent_compatible"] = agent.compatible;
    event.detail["agent_score"] = agent.score;
    event.detail["agent_reason"] = agent.reason;
    if (!decoy_label.empty()) {
        event.detail["decoy"] = decoy_label;
    }
    if (deps_.geo != nullptr) {
        event.geo = deps_.geo->lookup(raw.remote_address);
    }
    // The path first, then what else the client controls: the query, the
    // body as sent, the user agent. The first subject a rule matches wins.
    // The body is matched before redaction, so a JSON exploit is classified
    // although its text is never stored; only the technique leaves here.
    for (const std::string_view subject : {std::string_view(request.path),
                                           std::string_view(raw.query),
                                           std::string_view(request.body),
                                           std::string_view(summary.user_agent)}) {
        if (subject.empty()) {
            continue;
        }
        event.mitre = deps_.mitre->match(EventType::HttpRequest, subject);
        if (event.mitre) {
            break;
        }
    }
    (void)deps_.bus->publish(std::move(event));

    response.set_header("Server", server_header);
    return summary;
}

void HttpService::record_login(const httplib::Request& request) const {
    const Credentials credentials = credentials_of(request);

    Event event = Event::make(EventType::HttpLoginAttempt, deps_.config->sensor_name);
    event.session_id =
        impl_->session_for(util::unmapped_address(request.remote_addr), request.remote_port);
    event.src_ip = util::unmapped_address(request.remote_addr);
    event.src_port = static_cast<std::uint16_t>(request.remote_port);
    event.dst_port = effective_port();
    event.detail = {{"username", util::sanitize(credentials.username, limits::kMaxUsername).text},
                    {"password", credentials.password_supplied ? "[redacted]" : ""},
                    {"credential_source", credentials.source},
                    {"path", util::sanitize(request.path, limits::kMaxHttpUrl).text},
                    {"accepted", false}};
    if (deps_.geo != nullptr) {
        event.geo = deps_.geo->lookup(util::unmapped_address(request.remote_addr));
    }
    event.mitre = deps_.mitre->match(EventType::HttpLoginAttempt, credentials.username);
    (void)deps_.bus->publish(std::move(event));
}

std::uint16_t HttpService::effective_port() const {
    const std::uint16_t bound = bound_port_.load();
    if (bound != 0) {
        return bound;
    }
    return deps_.config != nullptr ? deps_.config->http.port : 0;
}

void HttpService::register_login_routes(const std::string& server_header) {
    auto& server = impl_->server;

    // Tomcat's manager asks for HTTP Basic credentials instead of showing a
    // form, and scanners for it send an Authorization header straight away.
    const auto manager = [this, server_header](const httplib::Request& request,
                                               httplib::Response& response) {
        (void)record_request(request, response, "tomcat-manager", 401, server_header);
        if (request.has_header("Authorization")) {
            record_login(request);
        }
        response.status = 401;
        response.set_header("WWW-Authenticate", "Basic realm=\"Tomcat Manager Application\"");
        response.set_content(
            "<html><head><title>401 Unauthorized</title></head><body>"
            "<h1>401 Unauthorized</h1></body></html>\n",
            "text/html; charset=UTF-8");
    };
    server.Get("/manager/html", manager);
    server.Post("/manager/html", manager);

    for (const auto& path : login_paths()) {
        server.Get(
            path,
            [this, server_header](const httplib::Request& request, httplib::Response& response) {
                (void)record_request(request, response, "login-form", 200, server_header);
                response.set_content(login_page(false), "text/html; charset=UTF-8");
            });

        server.Post(
            path,
            [this, server_header](const httplib::Request& request, httplib::Response& response) {
                (void)record_request(request, response, "login-form", 200, server_header);
                record_login(request);

                // Always a failure. Letting an attacker through would mean
                // building a second fake application behind the form.
                response.status = 200;
                response.set_content(login_page(true), "text/html; charset=UTF-8");
            });
    }
}

void HttpService::register_catch_all(const std::string& server_header,
                                     const std::string& hostname) {
    auto& server = impl_->server;

    // Real catch all routes rather than the error handler. cpp-httplib does
    // not read a request body for a route it has no handler for, and the body
    // of a POST to an unknown path is exactly the kind of thing worth
    // recording.
    const auto handler = [this, server_header, hostname](const httplib::Request& request,
                                                         httplib::Response& response) {
        const auto& logins = login_paths();
        if (std::find(logins.begin(), logins.end(), request.path) != logins.end() ||
            request.path == "/manager/html") {
            // A login page answers GET and POST only; PUT and the rest used
            // to fall through to a 404 that said the page did not exist.
            (void)record_request(request, response, "", 405, server_header);
            response.status = 405;
            response.set_header("Allow", "GET,POST,HEAD");
            response.set_content(
                method_not_allowed_page(
                    request.get_header_value("Host"), effective_port(), server_header, hostname),
                "text/html; charset=iso-8859-1");
            return;
        }
        const Decoy* decoy = decoys_.find(request.path);
        if (decoy != nullptr) {
            (void)record_request(request, response, decoy->label, 200, server_header);
            response.status = 200;
            if (decoy->label == "server-status") {
                const auto uptime = std::chrono::duration_cast<std::chrono::seconds>(
                                        std::chrono::steady_clock::now() - impl_->started)
                                        .count();
                const std::uint64_t accesses = 184221 + impl_->served.load();
                response.set_content(
                    decoy->body + "Server Version: " + server_header + "\nCurrent Time: " +
                        core::to_rfc3339_millis(std::chrono::system_clock::now()) +
                        "\nServer uptime: " + std::to_string(uptime) +
                        " seconds\nTotal accesses: " + std::to_string(accesses) +
                        " - Total Traffic: " + std::to_string(accesses / 64) + " kB\n",
                    decoy->content_type);
            } else {
                response.set_content(decoy->body, decoy->content_type);
            }
            return;
        }

        (void)record_request(request, response, "", 404, server_header);
        response.status = 404;
        response.set_content(
            not_found_page(
                request.get_header_value("Host"), effective_port(), server_header, hostname),
            "text/html; charset=iso-8859-1");
    };

    server.Get(".*", handler);
    server.Post(".*", handler);
    server.Put(".*", handler);
    server.Patch(".*", handler);
    server.Delete(".*", handler);
    server.Options(".*", handler);

    server.set_error_handler([this, server_header, hostname](const httplib::Request& request,
                                                             httplib::Response& response) {
        // A 429 is the rate limiter's answer, already counted. Recording it
        // would hand the flood the bus it was refused.
        const bool admitted = t_screened || impl_->server.admit_unscreened(
                                                util::unmapped_address(request.remote_addr));
        // The library answers a method it has no route table for with a
        // 400. A well formed method token is a method this server does not
        // allow, which Apache reports as a 405.
        if (response.status == 400 && is_method_token(request.method) && !t_recorded) {
            response.status = 405;
            response.set_header("Allow", std::string(kAllow));
            response.set_content(
                method_not_allowed_page(
                    request.get_header_value("Host"), effective_port(), server_header, hostname),
                "text/html; charset=iso-8859-1");
        }
        if (!t_recorded && response.status != 429 && admitted) {
            (void)record_request(request, response, "", response.status, server_header);
        }
        if (response.status == 404 && response.body.empty()) {
            response.set_content(
                not_found_page(
                    request.get_header_value("Host"), effective_port(), server_header, hostname),
                "text/html; charset=iso-8859-1");
        }
        return httplib::Server::HandlerResponse::Handled;
    });
    server.set_post_routing_handler([](const httplib::Request&, httplib::Response&) {
        t_recorded = false;
        t_screened = false;
    });
}

HttpRejections HttpService::rejections() const {
    return impl_->server.rejections();
}

void HttpService::start() {
    if (running_) {
        return;
    }
    if (deps_.config == nullptr || deps_.bus == nullptr || deps_.mitre == nullptr) {
        throw HttpError("HttpService started without its dependencies");
    }

    impl_->server.set_max_sessions(deps_.config->http.max_sessions);
    decoys_ = DecoyStore::from_directory(deps_.config->http.decoy_dir, deps_.config->ssh.hostname);

    auto& server = impl_->server;
    const auto& config = deps_.config->http;

    // Read bound, enforced by the library before a byte reaches a handler.
    apply_transport_limits(server);

    const std::string server_header =
        config.server_header.empty() ? std::string("Apache/2.4.52 (Ubuntu)") : config.server_header;

    register_login_routes(server_header);
    // The error pages fall back to the SSH host's name when a request
    // carries no Host header: the HTTP trap is that same host's Apache.
    register_catch_all(server_header, deps_.config->ssh.hostname);

    // "::" is one dual stack socket, IPv4 peers included; a host with IPv6
    // turned off cannot bind it and gets the IPv4 listener instead.
    const std::string address = util::ipv6_available() ? "::" : "0.0.0.0";
    const int requested = config.port;

    // Port zero means "any free port", which the tests use so parallel runs
    // do not collide. bind_to_port cannot report which port it chose, so the
    // two cases have to be separated.
    if (requested == 0) {
        const int chosen = server.bind_to_any_port(address);
        if (chosen <= 0) {
            throw HttpError("cannot bind an ephemeral HTTP port");
        }
        bound_port_ = static_cast<std::uint16_t>(chosen);
    } else {
        if (!server.bind_to_port(address, requested)) {
            throw HttpError("cannot bind HTTP port " + std::to_string(requested));
        }
        bound_port_ = static_cast<std::uint16_t>(requested);
    }

    running_ = true;
    try {
        server_ = std::thread([this] {
            if (!impl_->server.listen_after_bind() && running_) {
                // Not a stop() we asked for: the listener failed on its own.
                // running_ and the port are cleared so health and the
                // lifecycle events stop reporting a listener that is gone.
                core::log().error("HTTP honeypot stopped listening on port {}", bound_port_.load());
                listen_failed_ = true;
                running_ = false;
                bound_port_ = 0;
            }
        });
    } catch (...) {
        running_ = false;
        bound_port_ = 0;
        impl_->server.stop();
        throw;
    }

    core::log().info("HTTP honeypot listening on port {}", bound_port_.load());
}

void HttpService::stop() {
    const bool was_running = running_.exchange(false);
    if (was_running) {
        impl_->server.stop();
    }
    // Joined even when the listener already failed on its own and cleared
    // running_, so the thread is never left joinable.
    if (server_.joinable()) {
        server_.join();
    }
    bound_port_ = 0;
}

}  // namespace arapuca::http
