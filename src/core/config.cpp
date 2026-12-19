#include <arapuca/core/config.hpp>
#include <arapuca/core/limits.hpp>
#include <arapuca/core/persona_example_guard.hpp>

#include <yaml-cpp/yaml.h>

#include <algorithm>
#include <cstdlib>
#include <fstream>
#include <initializer_list>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <type_traits>

namespace arapuca::core {
namespace {

/// Read an optional scalar, leaving the default in place when the key is
/// absent. A missing key is never an error: a minimal config file should be
/// enough to start the honeypot.
template<typename T>
void read(const YAML::Node& node, const char* key, T& target) {
    if (!node || !node.IsMap()) {
        return;
    }
    const YAML::Node value = node[key];
    if (!value || value.IsNull()) {
        return;
    }
    try {
        target = value.as<T>();
    } catch (const YAML::Exception& error) {
        throw ConfigError(std::string("invalid value for '") + key + "': " + error.what());
    }
}

void read_path(const YAML::Node& node, const char* key, std::filesystem::path& target) {
    std::string text;
    if (!node || !node.IsMap()) {
        return;
    }
    const YAML::Node value = node[key];
    if (!value || value.IsNull()) {
        return;
    }
    read(node, key, text);
    if (!text.empty()) {
        target = text;
    }
}

void read_port(const YAML::Node& node, const char* key, std::uint16_t& target) {
    if (!node || !node.IsMap() || !node[key] || node[key].IsNull()) {
        return;
    }
    int port = 0;
    read(node, key, port);
    if (port < 1 || port > 65535) {
        throw ConfigError(std::string("port out of range for '") + key +
                          "': " + std::to_string(port));
    }
    target = static_cast<std::uint16_t>(port);
}

std::string env(const char* name) {
    // getenv races with setenv. The configuration is loaded once at startup,
    // before any service thread exists, and nothing in this process ever calls
    // setenv, so there is no race to lose.
    // NOLINTNEXTLINE(concurrency-mt-unsafe)
    const char* value = std::getenv(name);
    return value != nullptr ? std::string(value) : std::string();
}

/// Report keys a section does not know. A misspelled limit or port is
/// otherwise silently ignored and the default applies instead.
void check_keys(const YAML::Node& node,
                const std::string& section,
                std::initializer_list<std::string_view> known,
                std::vector<std::string>& warnings) {
    if (!node) {
        return;
    }
    if (!node.IsMap()) {
        throw ConfigError("'" + section + "' must be a mapping");
    }
    for (const auto& item : node) {
        const auto key = item.first.as<std::string>();
        if (std::find(known.begin(), known.end(), key) == known.end()) {
            std::string note = "unknown key '";
            if (!section.empty()) {
                note.append(section).append(".");
            }
            note.append(key).append("' ignored");
            warnings.push_back(std::move(note));
        }
    }
}

/// A count of seconds or milliseconds from the file, bounded before it is
/// cast to the signed type chrono uses: a value above LONG_MAX made the cast
/// implementation defined. The bound is above every ceiling, so the clamp
/// that follows still reports a value that was too high.
long bounded(std::size_t value, long ceiling) {
    const auto limit = static_cast<std::size_t>(ceiling) + 1;
    return static_cast<long>(std::min(value, limit));
}

template<typename T>
bool clamp_to(T& value, T ceiling, const char* label, std::vector<std::string>& clamped) {
    if (value > ceiling) {
        clamped.emplace_back(std::string(label) + " reduced from " + std::to_string(value) +
                             " to " + std::to_string(ceiling));
        value = ceiling;
        return true;
    }
    return false;
}

/// The floor twin of clamp_to, for the one limit a too-small value
/// breaks instead of tightening: events.max_bytes.
template<typename T>
bool raise_to(T& value, T floor, const char* label, std::vector<std::string>& clamped) {
    if (value < floor) {
        clamped.emplace_back(std::string(label) + " raised from " + std::to_string(value) + " to " +
                             std::to_string(floor));
        value = floor;
        return true;
    }
    return false;
}

}  // namespace

Config Config::parse(const std::string& yaml_text) {
    try {
        return parse_checked(yaml_text);
    } catch (const YAML::Exception& error) {
        // A wrong type deep in a section (a list where a mapping belongs)
        // surfaced as a raw YAML exception, which main() did not name.
        throw ConfigError(std::string("invalid configuration: ") + error.what());
    }
}

Config Config::parse_checked(const std::string& yaml_text) {
    Config config;

    YAML::Node root;
    try {
        root = YAML::Load(yaml_text);
    } catch (const YAML::Exception& error) {
        throw ConfigError(std::string("cannot parse configuration: ") + error.what());
    }

    if (!root || root.IsNull()) {
        return config;  // an empty file means "all defaults", which is valid
    }
    if (!root.IsMap()) {
        throw ConfigError("configuration root must be a mapping");
    }

    auto& warnings = config.warnings;
    check_keys(root,
               "",
               {"sensor_name",
                "events",
                "ssh",
                "telnet",
                "http",
                "persona",
                "capture",
                "geo",
                "mitre",
                "logging"},
               warnings);
    read(root, "sensor_name", config.sensor_name);

    if (const YAML::Node events = root["events"]) {
        check_keys(events,
                   "events",
                   {"path", "flush_every", "bus_capacity", "flush_interval_ms", "max_bytes"},
                   warnings);
        read_path(events, "path", config.events.path);
        read(events, "flush_every", config.events.flush_every);
        read(events, "bus_capacity", config.events.bus_capacity);
        read(events, "max_bytes", config.events.max_bytes);
        auto interval_ms = static_cast<std::size_t>(config.events.flush_interval.count());
        read(events, "flush_interval_ms", interval_ms);
        config.events.flush_interval =
            std::chrono::milliseconds(bounded(interval_ms, limits::kMaxFlushIntervalMillis));
    }

    if (const YAML::Node ssh = root["ssh"]) {
        check_keys(ssh,
                   "ssh",
                   {"enabled",
                    "port",
                    "banner",
                    "hostname",
                    "host_key",
                    "credentials_file",
                    "filesystem_file",
                    "max_sessions",
                    "max_sessions_per_ip",
                    "session_timeout_seconds"},
                   warnings);
        read(ssh, "enabled", config.ssh.enabled);
        read_port(ssh, "port", config.ssh.port);
        read(ssh, "banner", config.ssh.banner);
        read(ssh, "hostname", config.ssh.hostname);
        read_path(ssh, "host_key", config.ssh.host_key);
        read_path(ssh, "credentials_file", config.ssh.credentials_file);
        read_path(ssh, "filesystem_file", config.ssh.filesystem_file);
        read(ssh, "max_sessions", config.ssh.max_sessions);
        read(ssh, "max_sessions_per_ip", config.ssh.max_sessions_per_ip);
        auto timeout = static_cast<std::size_t>(config.ssh.session_timeout.count());
        read(ssh, "session_timeout_seconds", timeout);
        config.ssh.session_timeout =
            std::chrono::seconds(bounded(timeout, limits::kMaxConfigTimeoutSeconds));
    }

    if (const YAML::Node telnet = root["telnet"]) {
        check_keys(telnet,
                   "telnet",
                   {"enabled",
                    "port",
                    "banner",
                    "hostname",
                    "device_ip",
                    "credentials_file",
                    "filesystem_file",
                    "max_sessions",
                    "max_sessions_per_ip",
                    "session_timeout_seconds"},
                   warnings);
        read(telnet, "enabled", config.telnet.enabled);
        read_port(telnet, "port", config.telnet.port);
        read(telnet, "banner", config.telnet.banner);
        read(telnet, "hostname", config.telnet.hostname);
        read(telnet, "device_ip", config.telnet.device_ip);
        read_path(telnet, "credentials_file", config.telnet.credentials_file);
        read_path(telnet, "filesystem_file", config.telnet.filesystem_file);
        read(telnet, "max_sessions", config.telnet.max_sessions);
        read(telnet, "max_sessions_per_ip", config.telnet.max_sessions_per_ip);
        auto telnet_timeout = static_cast<std::size_t>(config.telnet.session_timeout.count());
        read(telnet, "session_timeout_seconds", telnet_timeout);
        config.telnet.session_timeout =
            std::chrono::seconds(bounded(telnet_timeout, limits::kMaxConfigTimeoutSeconds));
    }

    if (const YAML::Node http = root["http"]) {
        check_keys(http,
                   "http",
                   {"enabled",
                    "port",
                    "external_port",
                    "decoy_dir",
                    "server_header",
                    "max_body_recorded",
                    "max_sessions"},
                   warnings);
        read(http, "enabled", config.http.enabled);
        read_port(http, "port", config.http.port);
        read_port(http, "external_port", config.http.external_port);
        read_path(http, "decoy_dir", config.http.decoy_dir);
        read(http, "server_header", config.http.server_header);
        read(http, "max_body_recorded", config.http.max_body_recorded);
        read(http, "max_sessions", config.http.max_sessions);
    }

    if (const YAML::Node persona = root["persona"]) {
        check_keys(persona,
                   "persona",
                   {"machine_id",
                    "ssh_mac_address",
                    "telnet_mac_address",
                    "decoy_db_password",
                    "decoy_app_key",
                    "decoy_aws_access_key_id",
                    "decoy_aws_secret_access_key",
                    "server_status_started_at",
                    "server_status_base_accesses",
                    "server_status_base_kbytes"},
                   warnings);
        read(persona, "machine_id", config.persona.machine_id);
        read(persona, "ssh_mac_address", config.persona.ssh_mac_address);
        read(persona, "telnet_mac_address", config.persona.telnet_mac_address);
        read(persona, "decoy_db_password", config.persona.decoy_db_password);
        read(persona, "decoy_app_key", config.persona.decoy_app_key);
        read(persona, "decoy_aws_access_key_id", config.persona.decoy_aws_access_key_id);
        read(persona, "decoy_aws_secret_access_key", config.persona.decoy_aws_secret_access_key);
        read(persona, "server_status_started_at", config.persona.server_status_started_at);
        read(persona, "server_status_base_accesses", config.persona.server_status_base_accesses);
        read(persona, "server_status_base_kbytes", config.persona.server_status_base_kbytes);
    }

    if (const YAML::Node capture = root["capture"]) {
        check_keys(capture,
                   "capture",
                   {"enabled",
                    "quarantine_dir",
                    "zip_password",
                    "max_sample_bytes",
                    "quarantine_max_total_bytes",
                    "quarantine_max_files",
                    "max_captures_per_hour",
                    "virustotal"},
                   warnings);
        read(capture, "enabled", config.capture.enabled);
        read_path(capture, "quarantine_dir", config.capture.quarantine_dir);
        read(capture, "zip_password", config.capture.zip_password);
        read(capture, "max_sample_bytes", config.capture.max_sample_bytes);
        read(capture, "quarantine_max_total_bytes", config.capture.quarantine_max_total_bytes);
        read(capture, "quarantine_max_files", config.capture.quarantine_max_files);
        read(capture, "max_captures_per_hour", config.capture.max_captures_per_hour);
        if (const YAML::Node vt = capture["virustotal"]) {
            check_keys(vt,
                       "capture.virustotal",
                       {"enabled", "requests_per_minute", "requests_per_day", "api_key"},
                       warnings);
            read(vt, "enabled", config.capture.virustotal_enabled);
            read(vt, "requests_per_minute", config.capture.vt_requests_per_minute);
            read(vt, "requests_per_day", config.capture.vt_requests_per_day);
            if (vt["api_key"]) {
                // Refused rather than ignored. Silently dropping a key that an
                // operator believed was in use is worse than failing to start.
                throw ConfigError(
                    "capture.virustotal.api_key must not be in the configuration file, "
                    "set the VT_API_KEY environment variable instead");
            }
        }
    }

    if (const YAML::Node geo = root["geo"]) {
        check_keys(geo, "geo", {"city_db", "asn_db"}, warnings);
        read_path(geo, "city_db", config.geo.city_db);
        read_path(geo, "asn_db", config.geo.asn_db);
    }

    if (const YAML::Node mitre = root["mitre"]) {
        check_keys(mitre, "mitre", {"rules_file"}, warnings);
        read_path(mitre, "rules_file", config.mitre.rules_file);
    }

    if (const YAML::Node logging = root["logging"]) {
        check_keys(logging, "logging", {"level", "file"}, warnings);
        std::string level = std::string(to_string(config.logging.level));
        read(logging, "level", level);
        config.logging.level = parse_log_level(level);
        read_path(logging, "file", config.logging.file);
    }

    return config;
}

void Config::apply_environment() {
    virustotal_api_key = env("VT_API_KEY");
    if (virustotal_api_key.empty()) {
        // No key means the lookup is disabled, not that the honeypot refuses
        // to run. Capture and quarantine work without VirusTotal.
        capture.virustotal_enabled = false;
    }

    const std::string sensor = env("ARAPUCA_SENSOR_NAME");
    if (!sensor.empty()) {
        sensor_name = sensor;
    }

    // The quarantine password is a public convention, not a secret (see
    // capture/quarantine.hpp and SECURITY.md), so the file may carry it. An
    // operator who wants a private one sets it here instead, and keeps it out
    // of the file, the image and the repository.
    const std::string zip_password = env("ARAPUCA_QUARANTINE_PASSWORD");
    if (!zip_password.empty()) {
        capture.zip_password = zip_password;
    }
}

namespace {

/// The export tools splice the name into NRQL and refuse anything else, so a
/// sensor that accepted it would ship events no tool can read. A letter or
/// digit, then letters, digits, '-' and '_', at most 128 characters. ASCII
/// only, whatever the locale.
bool valid_sensor_name(const std::string& name) {
    const auto alnum = [](char c) {
        return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9');
    };
    const auto name_char = [&alnum](char c) { return alnum(c) || c == '-' || c == '_'; };
    return !name.empty() && name.size() <= 128 && alnum(name.front()) &&
           std::all_of(name.begin(), name.end(), name_char);
}

/// A host name as the shell prints it and the filesystem file carries it:
/// letters, digits, '-' and '.', at most 64 characters, starting and ending
/// in a letter or digit. The name is substituted into the fake filesystem
/// and into HTTP error pages, so a quote or a slash in it would break the
/// file that carries it or the page that prints it.
bool valid_hostname(const std::string& name) {
    const auto alnum = [](char c) {
        return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9');
    };
    const auto name_char = [&alnum](char c) { return alnum(c) || c == '-' || c == '.'; };
    return !name.empty() && name.size() <= 64 && alnum(name.front()) && alnum(name.back()) &&
           std::all_of(name.begin(), name.end(), name_char);
}

/// Four dot separated octets. The device code derives the gateway, the
/// network and the broadcast from this address, so a name or a prefix here
/// would silently build a wrong LAN.
bool valid_ipv4(const std::string& address) {
    std::size_t start = 0;
    for (int part = 0; part < 4; ++part) {
        // The last part runs to the end of the string, so a fifth part
        // lands inside it and fails the digit check below.
        const std::size_t dot = part == 3 ? address.size() : address.find('.', start);
        if (dot == std::string::npos || dot == start || dot - start > 3) {
            return false;
        }
        int value = 0;
        for (std::size_t i = start; i < dot; ++i) {
            const char c = address[i];
            if (c < '0' || c > '9') {
                return false;
            }
            value = value * 10 + (c - '0');
        }
        if (value > 255) {
            return false;
        }
        start = dot + 1;
    }
    return true;
}

/// Thirty two lowercase hex digits, the shape systemd writes.
bool valid_machine_id(const std::string& id) {
    const auto hex = [](char c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'); };
    return id.size() == 32 && std::all_of(id.begin(), id.end(), hex);
}

/// Six hex octets separated by colons, either case: ifconfig on the camera
/// prints upper case, ip prints lower, and both read the same value here.
bool valid_mac_address(const std::string& mac) {
    if (mac.size() != 17) {
        return false;
    }
    for (std::size_t i = 0; i < mac.size(); ++i) {
        const char c = mac[i];
        if (i % 3 == 2) {
            if (c != ':') {
                return false;
            }
        } else if ((c < '0' || c > '9') && (c < 'a' || c > 'f') && (c < 'A' || c > 'F')) {
            return false;
        }
    }
    return true;
}

/// A fabricated decoy secret is interpolated into an .env file, a PHP file
/// and a compose file. Printable ASCII without whitespace, quotes or a
/// backslash keeps all three shapes intact; a newline in one would let a
/// configuration mistake rewrite the decoy it was meant to fill.
bool valid_decoy_secret(const std::string& secret) {
    return secret.size() >= 8 && secret.size() <= 128 &&
           std::all_of(secret.begin(), secret.end(), [](char c) {
               return c > ' ' && c < 0x7f && c != '"' && c != '\'' && c != '\\' && c != '<' &&
                      c != '>';
           });
}

/// The AWS shapes a scanner validates: a twenty character access key id
/// and a forty character secret. A decoy that fails those checks is
/// recognised as fabricated before it is taken anywhere.
bool valid_aws_access_key_id(const std::string& id) {
    return id.size() == 20 && std::all_of(id.begin(), id.end(), [](char c) {
               return (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9');
           });
}

bool valid_aws_secret(const std::string& secret) {
    return secret.size() == 40 && std::all_of(secret.begin(), secret.end(), [](char c) {
               return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
                      c == '/' || c == '+' || c == '=';
           });
}

/// The persona a sensor presents. A malformed value here does not make the
/// honeypot stricter, it makes the impersonation contradict itself, so it
/// is refused at startup like a malformed hostname.
void validate_persona(const Config& config) {
    const PersonaConfig& persona = config.persona;
    // The collection template is not an identity. A sensor still
    // wearing any of its published example values shares its face
    // with every other copy of the file, so it is refused here, at
    // startup, rather than discovered by whoever probes it first.
    // The showcase defaults are a different set and pass.
    if (const std::string_view example = example_persona_field(config); !example.empty()) {
        throw ConfigError(std::string(example) +
                          " still holds the example value from "
                          "config/arapuca.collection.example.yaml; generate a value "
                          "for this sensor and keep it out of the repository");
    }
    if (!valid_machine_id(persona.machine_id)) {
        throw ConfigError("persona.machine_id must be 32 lowercase hex digits");
    }
    if (!valid_mac_address(persona.ssh_mac_address)) {
        throw ConfigError("persona.ssh_mac_address must be a MAC address");
    }
    if (!valid_mac_address(persona.telnet_mac_address)) {
        throw ConfigError("persona.telnet_mac_address must be a MAC address");
    }
    if (!valid_decoy_secret(persona.decoy_db_password)) {
        throw ConfigError(
            "persona.decoy_db_password must be 8 to 128 printable characters "
            "without whitespace or quotes");
    }
    if (!valid_decoy_secret(persona.decoy_app_key)) {
        throw ConfigError(
            "persona.decoy_app_key must be 8 to 128 printable characters "
            "without whitespace or quotes");
    }
    if (!valid_aws_access_key_id(persona.decoy_aws_access_key_id)) {
        throw ConfigError(
            "persona.decoy_aws_access_key_id must be 20 upper case letters or digits");
    }
    if (!valid_aws_secret(persona.decoy_aws_secret_access_key)) {
        throw ConfigError("persona.decoy_aws_secret_access_key must be 40 base64 characters");
    }
    // A start time outside this range is a typo, and the counters derived
    // from it would claim an uptime no Apache has.
    if (persona.server_status_started_at < 946684800 ||
        persona.server_status_started_at > 4102444800) {
        throw ConfigError("persona.server_status_started_at must be Unix seconds after 2000");
    }
}

/// The names a sensor presents: its own name in the events, and the host
/// name and device address its shells show. Kept out of validate_and_clamp
/// so that function stays under the cognitive complexity threshold.
void validate_identity(const Config& config) {
    if (config.sensor_name.empty()) {
        throw ConfigError("sensor_name must not be empty");
    }
    if (!valid_sensor_name(config.sensor_name)) {
        throw ConfigError(
            "sensor_name must be a letter or digit followed by letters, digits, "
            "'-' or '_', at most 128 characters");
    }
    if (!valid_hostname(config.ssh.hostname)) {
        throw ConfigError(
            "ssh.hostname must be a hostname: letters, digits, '-' and '.', "
            "at most 64 characters");
    }
    if (!valid_hostname(config.telnet.hostname)) {
        throw ConfigError(
            "telnet.hostname must be a hostname: letters, digits, '-' and '.', "
            "at most 64 characters");
    }
    if (!valid_ipv4(config.telnet.device_ip)) {
        throw ConfigError("telnet.device_ip must be an IPv4 address");
    }
}

/// The listeners and the paths they need. Kept out of
/// validate_and_clamp so that function stays under the cognitive
/// complexity threshold; the checks themselves are unchanged.
void validate_listeners(const Config& config) {
    if (config.events.path.empty()) {
        throw ConfigError("events.path must not be empty");
    }
    if (config.ssh.enabled && config.ssh.port == 0) {
        throw ConfigError("ssh.port must not be zero");
    }
    if (config.http.enabled && config.http.port == 0) {
        throw ConfigError("http.port must not be zero");
    }
    if (config.telnet.enabled && config.telnet.port == 0) {
        throw ConfigError("telnet.port must not be zero");
    }
    if (config.ssh.enabled && config.http.enabled && config.ssh.port == config.http.port) {
        throw ConfigError("ssh.port and http.port must differ");
    }
    // Every enabled listener needs its own port. The honeypot binds them in
    // one process, so a collision is a startup failure either way; caught
    // here it names which two rather than surfacing as a bind error.
    if (config.telnet.enabled) {
        if (config.ssh.enabled && config.telnet.port == config.ssh.port) {
            throw ConfigError("telnet.port and ssh.port must differ");
        }
        if (config.http.enabled && config.telnet.port == config.http.port) {
            throw ConfigError("telnet.port and http.port must differ");
        }
    }
    if (config.capture.enabled && config.capture.quarantine_dir.empty()) {
        throw ConfigError("capture.quarantine_dir must not be empty");
    }
}

}  // namespace

std::vector<std::string> Config::validate_and_clamp() {
    std::vector<std::string> clamped;

    validate_identity(*this);
    validate_persona(*this);
    validate_listeners(*this);

    // Zero is never a stricter limit here, it is a broken one: a zero timeout
    // ends every session at once, a zero sample cap refuses every download,
    // a zero quarantine cap evicts every sample on arrival, and a zero
    // VirusTotal budget refuses every lookup while looking enabled.
    const auto require_positive = [](auto value, const char* name) {
        if (value <= decltype(value){0}) {
            throw ConfigError(std::string(name) + " must be greater than zero");
        }
    };
    require_positive(events.max_bytes, "events.max_bytes");
    require_positive(ssh.session_timeout.count(), "ssh.session_timeout_seconds");
    require_positive(telnet.session_timeout.count(), "telnet.session_timeout_seconds");
    if (capture.enabled) {
        require_positive(capture.max_sample_bytes, "capture.max_sample_bytes");
        require_positive(capture.quarantine_max_total_bytes, "capture.quarantine_max_total_bytes");
        require_positive(capture.quarantine_max_files, "capture.quarantine_max_files");
        require_positive(capture.max_captures_per_hour, "capture.max_captures_per_hour");
    }
    if (capture.virustotal_enabled) {
        require_positive(capture.vt_requests_per_minute, "capture.virustotal.requests_per_minute");
        require_positive(capture.vt_requests_per_day, "capture.virustotal.requests_per_day");
    }
    // A zero session cap on a running listener refuses every connection
    // in silence, which reads as a dead sensor, not a strict one. A
    // disabled listener never reads its cap, so zero is left alone there.
    if (ssh.enabled) {
        require_positive(ssh.max_sessions, "ssh.max_sessions");
        require_positive(ssh.max_sessions_per_ip, "ssh.max_sessions_per_ip");
    }
    if (telnet.enabled) {
        require_positive(telnet.max_sessions, "telnet.max_sessions");
        require_positive(telnet.max_sessions_per_ip, "telnet.max_sessions_per_ip");
    }
    if (http.enabled) {
        require_positive(http.max_sessions, "http.max_sessions");
    }

    if (events.flush_every == 0) {
        events.flush_every = 1;
    }
    if (events.bus_capacity == 0) {
        events.bus_capacity = 1;
    }
    if (events.flush_interval.count() < 1) {
        // Zero flushed (and fdatasynced) on every event.
        events.flush_interval = std::chrono::milliseconds{1};
        clamped.emplace_back("events.flush_interval_ms raised to 1");
    }

    // Everything below is a ceiling, with one floor: events.max_bytes,
    // where a tiny cap destroys telemetry instead of tightening a
    // limit. A configuration file can ask for stricter limits than
    // the compiled ones and gets them.
    clamp_to(events.bus_capacity, limits::kEventBusCapacity, "events.bus_capacity", clamped);
    clamp_to(events.flush_every, limits::kMaxFlushEvery, "events.flush_every", clamped);
    clamp_to(events.max_bytes, limits::kMaxEventLogBytes, "events.max_bytes", clamped);
    raise_to(events.max_bytes, limits::kMinEventLogBytes, "events.max_bytes", clamped);
    // A disabled feature's ceilings are not clamped or warned
    // about: the warning named a limit nothing reads.
    if (ssh.enabled) {
        clamp_to(ssh.max_sessions, limits::kMaxSshSessions, "ssh.max_sessions", clamped);
        clamp_to(ssh.max_sessions_per_ip,
                 limits::kMaxSshSessionsPerIp,
                 "ssh.max_sessions_per_ip",
                 clamped);
    }
    if (telnet.enabled) {
        clamp_to(telnet.max_sessions, limits::kMaxTelnetSessions, "telnet.max_sessions", clamped);
        clamp_to(telnet.max_sessions_per_ip,
                 limits::kMaxTelnetSessionsPerIp,
                 "telnet.max_sessions_per_ip",
                 clamped);
    }
    if (http.enabled) {
        clamp_to(http.max_body_recorded,
                 limits::kMaxHttpBodyRecorded,
                 "http.max_body_recorded",
                 clamped);
        clamp_to(http.max_sessions, limits::kMaxHttpSessions, "http.max_sessions", clamped);
    }
    if (capture.enabled) {
        clamp_to(
            capture.max_sample_bytes, limits::kMaxSampleBytes, "capture.max_sample_bytes", clamped);
        clamp_to(capture.max_captures_per_hour,
                 limits::kMaxCapturesPerHour,
                 "capture.max_captures_per_hour",
                 clamped);
        clamp_to(capture.quarantine_max_total_bytes,
                 limits::kMaxQuarantineTotalBytes,
                 "capture.quarantine_max_total_bytes",
                 clamped);
        clamp_to(capture.quarantine_max_files,
                 limits::kMaxQuarantineFiles,
                 "capture.quarantine_max_files",
                 clamped);
        if (capture.virustotal_enabled) {
            clamp_to(capture.vt_requests_per_minute,
                     limits::kMaxVtRequestsPerMinute,
                     "capture.virustotal.requests_per_minute",
                     clamped);
            clamp_to(capture.vt_requests_per_day,
                     limits::kMaxVtRequestsPerDay,
                     "capture.virustotal.requests_per_day",
                     clamped);
        }
    }
    const auto clamp_duration = [&clamped](auto& value, long ceiling, const char* label) {
        auto count = value.count();
        if (clamp_to(count, static_cast<decltype(count)>(ceiling), label, clamped)) {
            value = std::remove_reference_t<decltype(value)>(count);
        }
    };
    if (ssh.enabled) {
        clamp_duration(
            ssh.session_timeout, limits::kMaxConfigTimeoutSeconds, "ssh.session_timeout_seconds");
    }
    if (telnet.enabled) {
        clamp_duration(telnet.session_timeout,
                       limits::kMaxConfigTimeoutSeconds,
                       "telnet.session_timeout_seconds");
    }
    clamp_duration(
        events.flush_interval, limits::kMaxFlushIntervalMillis, "events.flush_interval_ms");

    if (telnet.enabled && telnet.max_sessions_per_ip > telnet.max_sessions) {
        telnet.max_sessions_per_ip = telnet.max_sessions;
        clamped.emplace_back("telnet.max_sessions_per_ip reduced to telnet.max_sessions");
    }
    if (ssh.enabled && ssh.max_sessions_per_ip > ssh.max_sessions) {
        clamped.emplace_back("ssh.max_sessions_per_ip reduced to ssh.max_sessions");
        ssh.max_sessions_per_ip = ssh.max_sessions;
    }

    return clamped;
}

void Config::resolve_paths_against(const std::filesystem::path& base) {
    if (base.empty()) {
        return;
    }
    const auto fix = [&base](std::filesystem::path& target) {
        if (!target.empty() && target.is_relative()) {
            target = base / target;
        }
    };

    fix(events.path);
    fix(ssh.host_key);
    fix(ssh.credentials_file);
    fix(ssh.filesystem_file);
    fix(telnet.credentials_file);
    fix(telnet.filesystem_file);
    fix(http.decoy_dir);
    fix(capture.quarantine_dir);
    fix(geo.city_db);
    fix(geo.asn_db);
    fix(mitre.rules_file);
    fix(logging.file);
}

Config Config::load(const std::filesystem::path& path) {
    const std::ifstream input(path);
    if (!input) {
        throw ConfigError("cannot open configuration file: " + path.string());
    }

    std::ostringstream buffer;
    buffer << input.rdbuf();

    Config config = parse(buffer.str());
    config.resolve_paths_against(std::filesystem::absolute(path).parent_path());
    config.apply_environment();
    for (auto& note : config.validate_and_clamp()) {
        config.warnings.push_back("clamped: " + std::move(note));
    }
    return config;
}

}  // namespace arapuca::core
