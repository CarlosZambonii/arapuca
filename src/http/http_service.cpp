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
#include <cmath>
#include <ctime>
#include <format>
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
/// real product or look wrong to a scanner that knows that product. The
/// wording varies a little by the path asked for, and the form posts back
/// to that path, because one byte identical page on every login path is
/// itself a fingerprint: a scanner that fetched two of them knew.
constexpr std::string_view kLoginPage = R"HTML(<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>__TITLE__</title>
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
<h1>__HEADING__</h1>
__ERROR__
<form action="__ACTION__" method="post">
<label for="username">Username</label>
<input id="username" name="username" autocomplete="username" autofocus>
<label for="password">Password</label>
<input id="password" name="password" type="password" autocomplete="current-password">
<button type="submit">__BUTTON__</button>
</form>
</div>
</body>
</html>
)HTML";

struct LoginWording {
    std::string_view title;
    std::string_view heading;
    std::string_view button;
};

/// The wording for one login path. Generic words only: the paths name
/// products, and the page must not. What changes is which generic panel
/// this looks like, so the bodies differ the way separate panels would.
LoginWording login_wording(const std::string& path) {
    if (path == "/wp-login.php" || path == "/wp-admin" || path == "/wp-admin/") {
        return {"Log in", "Log in", "Log in"};
    }
    if (path == "/phpmyadmin" || path == "/phpmyadmin/") {
        return {"Sign in", "Welcome", "Sign in"};
    }
    if (path == "/cpanel") {
        return {"Login", "Login", "Log in"};
    }
    if (path == "/administrator" || path == "/administrator/") {
        return {"Admin Login", "Admin Login", "Log in"};
    }
    if (path == "/admin" || path == "/admin/" || path == "/admin.php" || path == "/admin/login" ||
        path == "/webadmin") {
        return {"Admin", "Admin", "Sign in"};
    }
    if (path == "/login" || path == "/login.php" || path == "/user/login") {
        return {"Sign in", "Sign in", "Sign in"};
    }
    return {"Administration", "Administration", "Sign in"};
}

std::string login_page(const std::string& path, bool with_error) {
    std::string page(kLoginPage);
    const LoginWording wording = login_wording(path);
    const auto fill = [&page](std::string_view marker, std::string_view value) {
        const auto position = page.find(marker);
        if (position != std::string::npos) {
            page.replace(position, marker.size(), value);
        }
    };
    fill("__TITLE__", wording.title);
    fill("__HEADING__", wording.heading);
    fill("__BUTTON__", wording.button);
    // The path comes from the fixed login list, never from the request as
    // sent, so it needs no escaping here.
    fill("__ACTION__", path);
    fill("__ERROR__", with_error ? "<div class=\"err\">Invalid username or password.</div>" : "");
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

/// The sentence Apache puts under the heading of each error page. Only the
/// statuses this service can produce are named; anything else gets the
/// generic line rather than an invented one.
std::string_view error_detail(int status) {
    switch (status) {
        case 400:
            return "Your browser sent a request that this server could not understand.";
        case 401:
            return "This server could not verify that you are authorized to access the "
                   "document requested.";
        case 403:
            return "You don't have permission to access this resource.";
        case 404:
            return "The requested URL was not found on this server.";
        case 405:
            return "The requested method is not allowed for this URL.";
        case 408:
            return "Server timeout waiting for the HTTP request from the client.";
        case 413:
            return "The requested resource does not allow request data, or the amount of "
                   "data provided in the request exceeds the capacity limit.";
        case 414:
            return "The requested URL's length exceeds the capacity limit for this server.";
        case 416:
            return "The requested range is not satisfiable.";
        case 429:
            return "The user has sent too many requests in a given amount of time.";
        case 431:
            return "The server refused this request because the header fields are too large.";
        case 501:
            return "The requested method is not implemented by this server.";
        default:
            return "The server encountered an internal error and was unable to complete "
                   "your request.";
    }
}

/// An Apache style error page: the configured server header, the Host
/// header with its port stripped, and the port the outside world dials.
/// The version and the port used to be literals in the templates, which is
/// how a service listening on 8080 answered "Port 80" for the wrong
/// reason. A request with no Host header at all falls back to `hostname`:
/// the host this sensor impersonates, as Apache falls back to its
/// ServerName, so the page does not name a host the sensor is not.
std::string error_page(int status,
                       const std::string& host,
                       std::uint16_t port,
                       const std::string& server_header,
                       const std::string& hostname) {
    const std::string shown = host_without_port(printable_host(host));
    const std::string title = std::to_string(status) + " " + httplib::status_message(status);
    return "<!DOCTYPE HTML PUBLIC \"-//IETF//DTD HTML 2.0//EN\">\n"
           "<html><head>\n<title>" +
           title + "</title>\n</head><body>\n<h1>" + title + "</h1>\n<p>" +
           std::string(error_detail(status)) + "</p>\n<hr>\n<address>" + server_header +
           " Server at " + (shown.empty() ? hostname : shown) + " Port " + std::to_string(port) +
           "</address>\n</body></html>\n";
}

/// The methods the catch all answers, as Apache lists them for a resource
/// it serves. TRACE is absent: TraceEnable is off on the impersonated
/// server, and Apache does not list a method it refuses.
constexpr std::string_view kAllow = "GET,POST,OPTIONS,HEAD";

/// A method this server routes. HEAD rides on the GET routes, as the
/// library answers it from the GET handler without a body.
bool is_routed_method(const std::string& method) {
    return method == "GET" || method == "POST" || method == "HEAD" || method == "PUT" ||
           method == "PATCH" || method == "DELETE" || method == "OPTIONS";
}

/// A method Apache knows but this server has no handler for: TRACE with
/// TraceEnable off, and the WebDAV methods without mod_dav. Apache answers
/// those 405, where a method it does not know at all is a 501.
bool is_known_unrouted_method(const std::string& method) {
    constexpr std::array<std::string_view, 12> kKnown = {"TRACE",
                                                         "CONNECT",
                                                         "PROPFIND",
                                                         "PROPPATCH",
                                                         "MKCOL",
                                                         "COPY",
                                                         "MOVE",
                                                         "LOCK",
                                                         "UNLOCK",
                                                         "MKACTIVITY",
                                                         "CHECKOUT",
                                                         "REPORT"};
    return std::find(kKnown.begin(), kKnown.end(), method) != kKnown.end();
}

/// A method token made of letters, in any case. A lower case "get" is not
/// GET, and Apache answers it 501 like any other method it does not know,
/// where the library answered an empty 400.
bool is_alpha_method(const std::string& method) {
    return !method.empty() && method.size() <= 32 &&
           std::all_of(method.begin(), method.end(), [](char c) {
               return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
           });
}

/// The path Apache maps the request to: empty segments and "." segments
/// collapse, and ".." climbs without leaving the root, so //.env, /./.env
/// and /admin/../.env are the .env decoy, as they are on a real server.
/// A trailing slash survives, because /.env/ is a directory that does not
/// exist and Apache 404s it where /.env answers. The request as sent is
/// still what the event records; only routing reads this.
std::string normalize_path(const std::string& path) {
    if (path == "*") {
        return path;
    }
    std::vector<std::string> segments;
    std::size_t at = 0;
    while (at <= path.size()) {
        const std::size_t slash = path.find('/', at);
        const std::string segment =
            path.substr(at, slash == std::string::npos ? std::string::npos : slash - at);
        if (segment == "..") {
            if (!segments.empty()) {
                segments.pop_back();
            }
        } else if (!segment.empty() && segment != ".") {
            segments.push_back(segment);
        }
        if (slash == std::string::npos) {
            break;
        }
        at = slash + 1;
    }
    std::string out = "/";
    for (std::size_t i = 0; i < segments.size(); ++i) {
        if (i > 0) {
            out += "/";
        }
        out += segments[i];
    }
    const bool trailing = path.ends_with('/') || path.ends_with("/.") || path.ends_with("/..");
    if (trailing && out != "/") {
        out += "/";
    }
    return out;
}

/// One Connection header token, case insensitively, as the client sent it.
bool has_connection_token(const httplib::Request& request, std::string_view wanted) {
    for (const auto& [name, value] : request.headers) {
        if (name.size() != 10) {
            continue;
        }
        std::string lowered_name;
        for (const char c : name) {
            lowered_name.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
        }
        if (lowered_name != "connection") {
            continue;
        }
        std::size_t at = 0;
        while (at <= value.size()) {
            const std::size_t comma = value.find(',', at);
            std::string token =
                value.substr(at, comma == std::string::npos ? std::string::npos : comma - at);
            const std::size_t first = token.find_first_not_of(" \t");
            const std::size_t last = token.find_last_not_of(" \t");
            token = first == std::string::npos ? "" : token.substr(first, last - first + 1);
            for (char& c : token) {
                c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
            }
            if (token == wanted) {
                return true;
            }
            if (comma == std::string::npos) {
                break;
            }
            at = comma + 1;
        }
    }
    return false;
}

std::tm utc_parts(std::time_t when) {
    std::tm parts{};
    // gmtime_r is the thread safe form; the process never sets a locale,
    // and the names below are written out rather than read from one.
    (void)::gmtime_r(&when, &parts);
    return parts;
}

/// The Date header, in the IMF-fixdate form every Apache response carries
/// first. Written out by hand so a locale cannot rename the day.
std::string http_date(std::time_t when) {
    constexpr std::array<std::string_view, 7> kDays = {
        "Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"};
    constexpr std::array<std::string_view, 12> kMonths = {
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"};
    const std::tm parts = utc_parts(when);
    return std::format("{}, {:02d} {} {} {:02d}:{:02d}:{:02d} GMT",
                       kDays.at(static_cast<std::size_t>(parts.tm_wday)),
                       parts.tm_mday,
                       kMonths.at(static_cast<std::size_t>(parts.tm_mon)),
                       parts.tm_year + 1900,
                       parts.tm_hour,
                       parts.tm_min,
                       parts.tm_sec);
}

/// The time as mod_status prints it: "Friday, 18-Dec-2026 04:35:18 UTC".
std::string apache_time(std::time_t when) {
    constexpr std::array<std::string_view, 7> kDays = {
        "Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"};
    constexpr std::array<std::string_view, 12> kMonths = {
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"};
    const std::tm parts = utc_parts(when);
    return std::format("{}, {:02d}-{}-{} {:02d}:{:02d}:{:02d} UTC",
                       kDays.at(static_cast<std::size_t>(parts.tm_wday)),
                       parts.tm_mday,
                       kMonths.at(static_cast<std::size_t>(parts.tm_mon)),
                       parts.tm_year + 1900,
                       parts.tm_hour,
                       parts.tm_min,
                       parts.tm_sec);
}

/// Write the response headers in the order Apache writes them: Date,
/// Server, the rest, Content-Length, Keep-Alive, Connection, and
/// Content-Type last. The library writes them in the order handlers set
/// them, which is its own fingerprint, and it appends a second Connection
/// header where a handler set one, which no Apache does. One of each
/// framing header survives here, the first, so a duplicate set upstream
/// cannot reach the wire.
ssize_t write_apache_headers(httplib::Stream& stream, httplib::Headers& headers) {
    const auto rank = [](const std::string& name) {
        std::string lowered;
        for (const char c : name) {
            lowered.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
        }
        if (lowered == "date") {
            return 0;
        }
        if (lowered == "server") {
            return 1;
        }
        if (lowered == "content-length" || lowered == "transfer-encoding") {
            return 3;
        }
        if (lowered == "keep-alive") {
            return 4;
        }
        if (lowered == "connection") {
            return 5;
        }
        if (lowered == "content-type") {
            return 6;
        }
        return 2;
    };
    std::vector<std::pair<std::string, std::string>> ordered(headers.begin(), headers.end());
    std::stable_sort(ordered.begin(), ordered.end(), [&rank](const auto& a, const auto& b) {
        return rank(a.first) < rank(b.first);
    });
    ssize_t written = 0;
    std::vector<std::string> seen_single;
    for (const auto& [name, value] : ordered) {
        std::string lowered;
        for (const char c : name) {
            lowered.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
        }
        const bool single = lowered == "date" || lowered == "server" || lowered == "connection" ||
                            lowered == "keep-alive" || lowered == "content-length" ||
                            lowered == "content-type";
        if (single &&
            std::find(seen_single.begin(), seen_single.end(), lowered) != seen_single.end()) {
            continue;
        }
        seen_single.push_back(lowered);
        std::string line = name;
        line += ": ";
        line += value;
        line += "\r\n";
        const ssize_t sent = stream.write(line.data(), line.size());
        if (sent < 0) {
            return sent;
        }
        written += sent;
    }
    const ssize_t sent = stream.write("\r\n", 2);
    return sent < 0 ? sent : written + sent;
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

// Set by the rate limiter when it refuses the request being answered on
// this thread: how long until the bucket holds a token again, for the
// Retry-After header. The refill is continuous, so the honest answer is
// a second or so, not the minute the limit is named after.
// NOLINTNEXTLINE(cppcoreguidelines-avoid-non-const-global-variables): per-thread request state
thread_local int t_retry_after = 0;

/// The counters a server-status page reports, derived from the persona's
/// claimed start and the clock rather than kept in memory. Counters in
/// memory went backwards across a restart, accesses and traffic both,
/// which is a signature no Apache has: its counters only grow, and a
/// restart zeroes them with the uptime. Here the claimed start is in the
/// past, so a restart of the honeypot changes nothing on the page, and
/// the rates below are the counters divided by the uptime, so the page
/// agrees with itself however it is audited.
struct StatusCounters {
    std::uint64_t accesses = 0;
    std::uint64_t kbytes = 0;
    std::int64_t uptime = 0;
};

/// When Apache started on this host: shortly after the host booted, on
/// the same persisted boot epoch the SSH persona's uptime answers
/// from. A fixed calendar date here put the restart months before
/// the boot the shell reported, two machines in one persona.
std::int64_t apache_started_at(std::int64_t boot_epoch) {
    return boot_epoch + 47;
}

StatusCounters status_counters(const core::PersonaConfig& persona,
                               std::uint64_t served,
                               std::int64_t now,
                               std::int64_t boot_epoch) {
    // A quiet site: about eighteen hundred accesses a day, ten kilobytes
    // each. The served count rides on top, so the page moves by at least
    // one access for every request this process answers, its own included.
    constexpr double kAccessesPerSecond = 0.021;
    constexpr double kKbytesPerSecond = 0.2207;
    constexpr std::uint64_t kKbytesPerServed = 8;
    const std::int64_t elapsed = std::max<std::int64_t>(0, now - apache_started_at(boot_epoch));
    StatusCounters counters;
    counters.uptime = elapsed;
    counters.accesses =
        persona.server_status_base_accesses +
        static_cast<std::uint64_t>(static_cast<double>(elapsed) * kAccessesPerSecond) + served;
    counters.kbytes = persona.server_status_base_kbytes +
                      static_cast<std::uint64_t>(static_cast<double>(elapsed) * kKbytesPerSecond) +
                      (served * kKbytesPerServed);
    return counters;
}

std::string traffic_text(std::uint64_t kbytes) {
    if (kbytes < 1024) {
        return std::format("{} kB", kbytes);
    }
    if (kbytes < 1024ULL * 1024ULL) {
        return std::format("{:.1f} MB", static_cast<double>(kbytes) / 1024.0);
    }
    return std::format("{:.1f} GB", static_cast<double>(kbytes) / (1024.0 * 1024.0));
}

std::string uptime_text(std::int64_t seconds) {
    const std::int64_t days = seconds / 86400;
    const std::int64_t hours = (seconds % 86400) / 3600;
    const std::int64_t minutes = (seconds % 3600) / 60;
    const std::int64_t rest = seconds % 60;
    return std::format("{} day{} {} hour{} {} minute{} {} second{}",
                       days,
                       days == 1 ? "" : "s",
                       hours,
                       hours == 1 ? "" : "s",
                       minutes,
                       minutes == 1 ? "" : "s",
                       rest,
                       rest == 1 ? "" : "s");
}

/// The server-status page in its two forms: the HTML page a browser gets,
/// and the plain fields ?auto asks for. They used to be one invented text
/// for both, with an ISO clock and traffic that was accesses divided by
/// sixty four exactly.
std::string server_status_page(const std::string& hostname,
                               const std::string& server_header,
                               const core::PersonaConfig& persona,
                               std::uint64_t served,
                               bool automatic,
                               std::int64_t boot_epoch,
                               std::uint64_t accesses_floor = 0) {
    const std::int64_t now = std::time(nullptr);
    StatusCounters counters = status_counters(persona, served, now, boot_epoch);
    // The persisted total wins over this run's arithmetic, so a restart
    // never reports fewer accesses than the last visitor saw. A floor
    // far beyond what this uptime could have served is a leftover of
    // the old fixed start date, months of accesses against days of
    // uptime; keeping it would print a request rate no quiet site has.
    if (accesses_floor >
        counters.accesses + std::max<std::uint64_t>(1000, counters.accesses / 10)) {
        accesses_floor = 0;
    }
    if (counters.accesses < accesses_floor) {
        counters.kbytes += (accesses_floor - counters.accesses) * 8;
        counters.accesses = accesses_floor;
    }
    const double uptime = static_cast<double>(std::max<std::int64_t>(counters.uptime, 1));
    const double accesses = static_cast<double>(std::max<std::uint64_t>(counters.accesses, 1));
    const double bytes = static_cast<double>(counters.kbytes) * 1024.0;
    const double requests_per_second = accesses / uptime;
    const double bytes_per_second = bytes / uptime;
    const double bytes_per_request = bytes / accesses;
    // A little CPU for every access, split the way mod_status splits it.
    const double cpu = accesses * 0.0004;
    if (automatic) {
        return std::format(
            "Total Accesses: {}\n"
            "Total kBytes: {}\n"
            "CPULoad: {:.4f}\n"
            "Uptime: {}\n"
            "ReqPerSec: {:.4f}\n"
            "BytesPerSec: {:.1f}\n"
            "BytesPerReq: {:.1f}\n"
            "BusyWorkers: 1\n"
            "IdleWorkers: 49\n"
            "Scoreboard: W{}.\n",
            counters.accesses,
            counters.kbytes,
            cpu / uptime,
            counters.uptime,
            requests_per_second,
            bytes_per_second,
            bytes_per_request,
            std::string(48, '_'));
    }
    return std::format(
        "<!DOCTYPE HTML PUBLIC \"-//W3C//DTD HTML 3.2 Final//EN\">\n"
        "<html><head>\n<title>Apache Status</title>\n</head><body>\n"
        "<h1>Apache Server Status for {}</h1>\n"
        "<dl><dt>Server Version: {}</dt>\n"
        "<dt>Server MPM: event</dt>\n"
        "<dt>Server Built: {}</dt>\n"
        "<dt>Current Time: {}</dt>\n"
        "<dt>Restart Time: {}</dt>\n"
        "<dt>Parent Server Config. Generation: 1</dt>\n"
        "<dt>Parent Server MPM Generation: 0</dt>\n"
        "<dt>Server uptime: {}</dt>\n"
        "<dt>Total accesses: {} - Total Traffic: {}</dt>\n"
        "<dt>CPU Usage: u{:.2f} s{:.2f} cu0 cs0 - {:.3f}% CPU load</dt>\n"
        "<dt>{:.4f} requests/sec - {:.0f} B/second - {:.1f} kB/request</dt>\n"
        "<dt>1 requests currently being processed, 49 idle workers</dt></dl>\n"
        "<pre>W{}....</pre>\n"
        "</body></html>\n",
        hostname,
        server_header,
        apache_time(static_cast<std::time_t>(
            std::min(persona.server_status_started_at, apache_started_at(boot_epoch) - 2592000))),
        apache_time(static_cast<std::time_t>(now)),
        apache_time(apache_started_at(boot_epoch)),
        uptime_text(counters.uptime),
        counters.accesses,
        traffic_text(counters.kbytes),
        cpu * 0.7,
        cpu * 0.3,
        (cpu / uptime) * 100.0,
        requests_per_second,
        bytes_per_second,
        bytes_per_request / 1024.0,
        std::string(45, '_'));
}

}  // namespace

const std::vector<std::string>& HttpService::login_paths() {
    // The paths scanners actually ask for. Answering all of them with the same
    // form means whichever product the scanner was looking for, it finds
    // something that behaves like a login.
    static const std::vector<std::string> kPaths = {
        "/",
        // The directory index of the same panel: / answering 200 while
        // /index.html 404s is a shape no Apache with a DirectoryIndex has.
        "/index.html",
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
                    int retry_after = 0;
                    if (allow_request(util::unmapped_address(request.remote_addr), &retry_after)) {
                        return HandlerResponse::Unhandled;
                    }
                    ++rate_limited_;
                    t_retry_after = retry_after;
                    // The body and the headers are the error handler's to
                    // fill, so the 429 wears the same Apache page as every
                    // other error. Setting Connection here as well is how
                    // the wire got it twice, once from each layer.
                    response.status = 429;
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
            int retry_after = 0;
            if (allow_request(address, &retry_after)) {
                return true;
            }
            ++rate_limited_;
            t_retry_after = retry_after;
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

        bool allow_request(const std::string& address, int* retry_after) {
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
                // How long until one token has refilled, rounded up, so
                // a client that waits the Retry-After it was given is
                // admitted when it comes back.
                *retry_after =
                    std::max(1, static_cast<int>(std::ceil((1 - state.tokens) / kPerSecond)));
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

    /// Count one response on this connection and say which number it is,
    /// from one. The Keep-Alive header Apache sends counts down from its
    /// MaxKeepAliveRequests, so the wire needs the count the library
    /// keeps to itself. An entry idle past the session window is a new
    /// connection that happens to share the address and port.
    std::size_t note_response(const std::string& address, int port) {
        using std::chrono::steady_clock;
        const auto idle = std::chrono::seconds{30};
        const auto now = steady_clock::now();
        const std::string key = address + "|" + std::to_string(port);
        const std::lock_guard lock(sessions_mutex_);
        auto found = sessions_.find(key);
        if (found == sessions_.end() || now - found->second.last_seen >= idle) {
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
            found = sessions_.insert_or_assign(key, std::move(fresh)).first;
        }
        found->second.last_seen = now;
        return ++found->second.responses;
    }

    /// Requests answered since start, for the server-status page.
    std::atomic<std::uint64_t> served{0};

private:
    struct Connection {
        std::string id;
        std::chrono::steady_clock::time_point last_seen;
        std::size_t responses = 0;
        std::size_t requests = 0;
        std::unordered_set<std::size_t> user_agents;
        std::unordered_set<std::size_t> paths;
        std::vector<std::int64_t> gaps;
        bool tool_user_agent = false;
        bool browser_user_agent = false;
    };

    static bool is_tool_user_agent(const std::string& user_agent) {
        constexpr std::array<std::string_view, 7> kTools = {"curl/",
                                                            "wget/",
                                                            "python-requests/",
                                                            "python-urllib/",
                                                            "Go-http-client/",
                                                            "okhttp/",
                                                            "libwww-perl/"};
        return std::ranges::any_of(
            kTools, [&user_agent](std::string_view tool) { return user_agent.starts_with(tool); });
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
    // Apache's defaults, MaxKeepAliveRequests and KeepAliveTimeout. The
    // count used to be sixteen, announced fixed on every response, which
    // no Apache configuration produces.
    server.set_keep_alive_max_count(limits::kHttpKeepAliveMaxRequests);
    server.set_keep_alive_timeout(static_cast<time_t>(limits::kHttpKeepAliveTimeoutSeconds));
}

}  // namespace

HttpService::HttpService(HttpDependencies dependencies)
    : deps_(std::move(dependencies)),
      // The Apache on the Ubuntu host: its uptime is that host's, from
      // the same persisted boot epoch the SSH persona answers with.
      clock_(std::make_shared<core::PersonaClock>(deps_.persona_state != nullptr
                                                      ? deps_.persona_state
                                                      : std::make_shared<core::PersonaState>(),
                                                  "ssh",
                                                  443642.71)),
      impl_(std::make_unique<Impl>()) {}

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

    response.set_header("Date", http_date(std::time(nullptr)));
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

std::uint16_t HttpService::announced_port() const {
    if (deps_.config != nullptr && deps_.config->http.external_port != 0) {
        return deps_.config->http.external_port;
    }
    return effective_port();
}

void HttpService::serve_manager(const httplib::Request& request,
                                httplib::Response& response,
                                const std::string& server_header) const {
    // Tomcat's manager asks for HTTP Basic credentials instead of showing a
    // form, and scanners for it send an Authorization header straight away.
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
}

void HttpService::serve_login(const httplib::Request& request,
                              httplib::Response& response,
                              const std::string& path,
                              const std::string& server_header) const {
    (void)record_request(request, response, "login-form", 200, server_header);
    if (request.method == "POST") {
        record_login(request);
    }
    // Always a failure. Letting an attacker through would mean building a
    // second fake application behind the form.
    response.status = 200;
    response.set_content(login_page(path, request.method == "POST"), "text/html; charset=UTF-8");
}

void HttpService::register_login_routes(const std::string& server_header) {
    auto& server = impl_->server;

    const auto manager = [this, server_header](const httplib::Request& request,
                                               httplib::Response& response) {
        serve_manager(request, response, server_header);
    };
    server.Get("/manager/html", manager);
    server.Post("/manager/html", manager);

    for (const auto& path : login_paths()) {
        const auto login = [this, server_header, path](const httplib::Request& request,
                                                       httplib::Response& response) {
            serve_login(request, response, path, server_header);
        };
        server.Get(path, login);
        server.Post(path, login);
    }
}

/// The last word on the wire shape, after the library has set its own
/// headers and before they are written.
void HttpService::finish_response(const httplib::Request& request,
                                  httplib::Response& response,
                                  const std::string& server_header) {
    // The last word on the wire shape, after the library has set
    // its own headers and before they are written. Apache sends
    // Date and Server on every response, errors included; the
    // library sent neither Date nor, on the answers it makes
    // itself, Server.
    if (!response.has_header("Date")) {
        response.set_header("Date", http_date(std::time(nullptr)));
    }
    if (!response.has_header("Server")) {
        response.set_header("Server", server_header);
    }
    // The library adds Accept-Ranges to a HEAD answer that the
    // GET of the same resource does not carry. A dynamic page
    // has no ranges to accept, so neither answer names them,
    // except a partial one, which is the proof they work.
    if (response.status != 206) {
        response.headers.erase("Accept-Ranges");
    }
    const std::size_t count =
        impl_->note_response(util::unmapped_address(request.remote_addr), request.remote_port);
    // The library closes the connection after every error and
    // announces Keep-Alive on every success. Apache does neither:
    // an error keeps the connection, and the Keep-Alive header
    // appears only when the client asked for one, counting down
    // from MaxKeepAliveRequests. What still closes is what
    // Apache closes: the client asked, HTTP/1.0 without a
    // keep-alive request, the last answer the count allows, and
    // a request too malformed to reuse the connection after.
    const bool malformed = response.status == 400 || response.status == 408 ||
                           response.status == 413 || response.status == 414 ||
                           response.status == 416 || response.status == 431;
    // A 429 is answered before routing, its body unread: keeping the
    // connection would let a rate-limited client go on flooding the
    // same socket, and the unread body would be parsed as the next
    // request. The same holds for a body the client is still
    // withholding behind Expect: 100-continue, and for framing the
    // library already decided to close over (an invalid or faulty
    // Transfer-Encoding): erasing its Connection: close there left
    // the client believing in a keep-alive the server then dropped.
    const bool faulty_framing =
        request.has_header("Transfer-Encoding") &&
        (response.status == 400 || response.status == 501 || request.has_header("Content-Length") ||
         request.version == "HTTP/1.0");
    const bool close =
        malformed || response.status == 429 || faulty_framing ||
        count >= limits::kHttpKeepAliveMaxRequests || has_connection_token(request, "close") ||
        (request.version == "HTTP/1.0" && !has_connection_token(request, "keep-alive"));
    response.headers.erase("Connection");
    response.headers.erase("Keep-Alive");
    if (close) {
        response.set_header("Connection", "close");
    } else if (has_connection_token(request, "keep-alive")) {
        response.set_header("Keep-Alive",
                            std::format("timeout={}, max={}",
                                        limits::kHttpKeepAliveTimeoutSeconds,
                                        limits::kHttpKeepAliveMaxRequests - count + 1));
        response.set_header("Connection", "Keep-Alive");
    }
    t_recorded = false;
    t_screened = false;
    t_retry_after = 0;
}

void HttpService::handle_catch_all(const httplib::Request& request,
                                   httplib::Response& response,
                                   const std::string& server_header,
                                   const std::string& hostname) {
    // Routing reads the normalised path, as Apache maps it; the event
    // keeps the path as sent, because which spelling a scanner chose
    // is part of the signal.
    const std::string path = normalize_path(request.path);
    const auto& logins = login_paths();
    const bool login = std::find(logins.begin(), logins.end(), path) != logins.end();
    const Decoy* decoy = decoys_.find(path);

    const auto refuse = [this, &request, &response, &server_header, &hostname](
                            const std::string& label) {
        (void)record_request(request, response, label, 405, server_header);
        response.status = 405;
        response.set_header("Allow", std::string(kAllow));
        response.set_content(
            error_page(
                405, request.get_header_value("Host"), announced_port(), server_header, hostname),
            "text/html; charset=iso-8859-1");
    };

    if (request.method == "OPTIONS") {
        // Apache answers OPTIONS for the server and for a resource
        // alike, with the methods the resource allows and no body.
        (void)record_request(
            request, response, decoy != nullptr ? decoy->label : "", 200, server_header);
        response.status = 200;
        response.set_header("Allow", std::string(kAllow));
        response.set_content("", "text/html; charset=iso-8859-1");
        return;
    }
    if (login || path == "/manager/html") {
        if (request.method == "GET" || request.method == "HEAD" || request.method == "POST") {
            // Reached through a spelling the exact routes do not
            // match, such as //admin, which Apache normalises onto
            // the same resource.
            if (path == "/manager/html") {
                serve_manager(request, response, server_header);
            } else {
                serve_login(request, response, path, server_header);
            }
        } else {
            // A login page answers GET and POST only; PUT and the
            // rest used to fall through to a 404 that said the page
            // did not exist.
            refuse("");
        }
        return;
    }
    if (decoy != nullptr) {
        if (request.method != "GET" && request.method != "HEAD") {
            // A decoy is a file the server serves, not one it lets a
            // scanner delete: Apache answers a write method on a
            // static file 405, and serving the file to DELETE told
            // every scanner that checked.
            refuse(decoy->label);
            return;
        }
        (void)record_request(request, response, decoy->label, 200, server_header);
        response.status = 200;
        if (decoy->dynamic_status) {
            // The persisted counter only grows: a restart never
            // reports fewer accesses than the last visitor saw, and
            // the persona clock keeps the uptime monotonic too.
            const std::uint64_t accesses_floor = clock_->state()->accesses("http") + 1;
            const std::uint64_t computed = status_counters(deps_.config->persona,
                                                           impl_->served.load(),
                                                           std::time(nullptr),
                                                           clock_->boot_epoch())
                                               .accesses;
            // A legacy floor from the fixed-date era is not recorded
            // back, or it would outlive the fix in the state file.
            const bool legacy_floor =
                accesses_floor > computed + std::max<std::uint64_t>(1000, computed / 10);
            clock_->state()->record_accesses(
                "http", legacy_floor ? computed : std::max(accesses_floor, computed));
            clock_->note_uptime();
            const bool automatic = request.target.find("?auto") != std::string::npos ||
                                   request.target.find("&auto") != std::string::npos;
            response.set_content(
                server_status_page(hostname,
                                   server_header,
                                   deps_.config->persona,
                                   impl_->served.load(),
                                   automatic,
                                   clock_->boot_epoch(),
                                   accesses_floor),
                automatic ? "text/plain; charset=iso-8859-1" : "text/html; charset=iso-8859-1");
        } else {
            response.set_content(decoy->body, decoy->content_type);
        }
        return;
    }
    if (request.method == "PUT" || request.method == "PATCH" || request.method == "DELETE") {
        // A write method on a resource that does not exist is still
        // a method this server does not allow there, as Apache
        // answers it, rather than a 404.
        refuse("");
        return;
    }

    (void)record_request(request, response, "", 404, server_header);
    response.status = 404;
    response.set_content(
        error_page(
            404, request.get_header_value("Host"), announced_port(), server_header, hostname),
        "text/html; charset=iso-8859-1");
}

void HttpService::fix_error_response(const httplib::Request& request,
                                     httplib::Response& response,
                                     const std::string& server_header,
                                     const std::string& hostname) {
    // A 429 is the rate limiter's answer, already counted. Recording it
    // would hand the flood the bus it was refused. It still gets the
    // Apache page, the Server header and a Retry-After: the answer
    // used to be an empty body with Connection: close twice and
    // nothing else, which named the library at once.
    if (response.status == 429) {
        response.set_header("Retry-After", std::to_string(t_retry_after > 0 ? t_retry_after : 1));
        response.set_content(
            error_page(
                429, request.get_header_value("Host"), announced_port(), server_header, hostname),
            "text/html; charset=iso-8859-1");
        return;
    }
    const bool admitted =
        t_screened || impl_->server.admit_unscreened(util::unmapped_address(request.remote_addr));
    if (!t_recorded && response.status == 400) {
        // The library answers 400 for several different refusals, and
        // Apache tells them apart. A method it does not know is a
        // 501, a method it knows without a handler is a 405, and a
        // request it cannot understand, such as HTTP/1.1 with no
        // Host, stays a 400. Converting every 400 with a method
        // token to 405 is how a missing Host used to be answered.
        const bool missing_host = request.version == "HTTP/1.1" && !request.has_header("Host");
        if (!missing_host && is_alpha_method(request.method) && !is_routed_method(request.method) &&
            !is_known_unrouted_method(request.method)) {
            response.status = 501;
        } else if (is_known_unrouted_method(request.method)) {
            response.status = 405;
            response.set_header("Allow", std::string(kAllow));
        }
    }
    if (!t_recorded && admitted) {
        (void)record_request(request, response, "", response.status, server_header);
    }
    if (response.status >= 400 && response.body.empty()) {
        response.set_content(error_page(response.status,
                                        request.get_header_value("Host"),
                                        announced_port(),
                                        server_header,
                                        hostname),
                             "text/html; charset=iso-8859-1");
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
        handle_catch_all(request, response, server_header, hostname);
    };

    server.Get(".*", handler);
    server.Post(".*", handler);
    server.Put(".*", handler);
    server.Patch(".*", handler);
    server.Delete(".*", handler);
    server.Options(".*", handler);

    server.set_error_handler([this, server_header, hostname](const httplib::Request& request,
                                                             httplib::Response& response) {
        fix_error_response(request, response, server_header, hostname);
        return httplib::Server::HandlerResponse::Handled;
    });
    server.set_post_routing_handler(
        [this, server_header](const httplib::Request& request, httplib::Response& response) {
            finish_response(request, response, server_header);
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
    decoys_ = DecoyStore::from_directory(
        deps_.config->http.decoy_dir, deps_.config->ssh.hostname, deps_.config->persona);

    auto& server = impl_->server;
    const auto& config = deps_.config->http;

    // Read bound, enforced by the library before a byte reaches a handler.
    apply_transport_limits(server);
    // The headers leave in Apache's order, not the library's.
    server.set_header_writer(write_apache_headers);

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
