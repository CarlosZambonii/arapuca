#include <arapuca/core/event.hpp>
#include <arapuca/core/ids.hpp>
#include <arapuca/version.hpp>

#include <utility>

namespace arapuca::core {

std::string_view to_string(EventType type) {
    // clang-format off
    switch (type) {
        case EventType::SshAuthAttempt:    return "ssh.auth_attempt";
        case EventType::SshSessionStart:   return "ssh.session_start";
        case EventType::SshCommand:        return "ssh.command";
        case EventType::SshChannelDenied:  return "ssh.channel_denied";
        case EventType::SshSessionEnd:     return "ssh.session_end";
        case EventType::TelnetAuthAttempt: return "telnet.auth_attempt";
        case EventType::TelnetSessionStart:return "telnet.session_start";
        case EventType::TelnetCommand:     return "telnet.command";
        case EventType::TelnetSessionEnd:  return "telnet.session_end";
        case EventType::HttpRequest:       return "http.request";
        case EventType::HttpLoginAttempt:  return "http.login_attempt";
        case EventType::CaptureDownload:   return "capture.download";
        case EventType::CaptureVtLookup:   return "capture.vt_lookup";
        case EventType::HoneypotLifecycle: return "honeypot.lifecycle";
    }
    // clang-format on
    return "unknown";
}

std::string_view service_of(EventType type) {
    switch (type) {
        case EventType::SshAuthAttempt:
        case EventType::SshSessionStart:
        case EventType::SshCommand:
        case EventType::SshChannelDenied:
        case EventType::SshSessionEnd:
            return "ssh";
        case EventType::TelnetAuthAttempt:
        case EventType::TelnetSessionStart:
        case EventType::TelnetCommand:
        case EventType::TelnetSessionEnd:
            return "telnet";
        case EventType::HttpRequest:
        case EventType::HttpLoginAttempt:
            return "http";
        case EventType::CaptureDownload:
        case EventType::CaptureVtLookup:
            return "capture";
        case EventType::HoneypotLifecycle:
            return "honeypot";
    }
    return "unknown";
}

Event Event::make(EventType type, std::string sensor) {
    Event event;
    event.type = type;
    event.timestamp = Clock::now();
    event.event_id = new_id();
    event.sensor = std::move(sensor);
    return event;
}

nlohmann::json Event::to_json() const {
    // The detail object goes in first and the envelope is written over it, so
    // a producer cannot accidentally shadow a schema field such as src_ip.
    nlohmann::json out = detail.is_object() ? detail : nlohmann::json::object();
    // geo, mitre and session_id are envelope fields as well, but only written
    // when the event has them. A producer value under those names would
    // otherwise survive unenriched and look like the sensor's own.
    out.erase("geo");
    out.erase("mitre");
    out.erase("session_id");

    out["schema_version"] = kEventSchemaVersion;
    out["event_id"] = event_id;
    out["event_type"] = to_string(type);
    out["timestamp"] = to_rfc3339_millis(timestamp);
    out["service"] = service_of(type);
    out["sensor"] = sensor;
    out["src_ip"] = src_ip;
    out["src_port"] = src_port;
    out["dst_port"] = dst_port;

    if (!session_id.empty()) {
        out["session_id"] = session_id;
    }

    if (geo.has_value()) {
        nlohmann::json geo_json = nlohmann::json::object();
        // An ASN-only hit carries no names: writing the empty strings
        // would contradict the schema, which says geo appears only with
        // a country, a city, a coordinate or an ASN entry.
        if (!geo->country_iso.empty()) {
            geo_json["country_iso"] = geo->country_iso;
        }
        if (!geo->country.empty()) {
            geo_json["country"] = geo->country;
        }
        if (!geo->city.empty()) {
            geo_json["city"] = geo->city;
        }
        if (geo->latitude.has_value()) {
            geo_json["latitude"] = *geo->latitude;
        }
        if (geo->longitude.has_value()) {
            geo_json["longitude"] = *geo->longitude;
        }
        if (geo->asn.has_value()) {
            geo_json["asn"] = *geo->asn;
        }
        if (!geo->as_org.empty()) {
            geo_json["as_org"] = geo->as_org;
        }
        out["geo"] = std::move(geo_json);
    }

    if (mitre.has_value()) {
        out["mitre"] = nlohmann::json{{"technique_id", mitre->technique_id},
                                      {"technique", mitre->technique},
                                      {"tactic", mitre->tactic}};
    }

    return out;
}

namespace {

/// Bytes a JSON value takes once dumped, near enough: exact for strings
/// without escapes, generous for numbers, never below the string content.
/// The detail is built by the sensor's own code, a few levels deep; no
/// attacker JSON is put in it whole, so the recursion is shallow.
// NOLINTNEXTLINE(misc-no-recursion)
std::size_t json_bytes(const nlohmann::json& value) {
    switch (value.type()) {
        case nlohmann::json::value_t::string:
            return value.get_ref<const std::string&>().size() + 2;
        case nlohmann::json::value_t::object: {
            std::size_t total = 2;
            for (const auto& [key, item] : value.items()) {
                total += key.size() + 4 + json_bytes(item);
            }
            return total;
        }
        case nlohmann::json::value_t::array: {
            std::size_t total = 2;
            for (const auto& item : value) {
                total += json_bytes(item) + 1;
            }
            return total;
        }
        case nlohmann::json::value_t::null:
        case nlohmann::json::value_t::boolean:
        case nlohmann::json::value_t::number_integer:
        case nlohmann::json::value_t::number_unsigned:
        case nlohmann::json::value_t::number_float:
        case nlohmann::json::value_t::binary:
        case nlohmann::json::value_t::discarded:
            break;
    }
    return 24;
}

}  // namespace

std::size_t Event::approximate_bytes() const {
    // The fixed envelope: names, the timestamp, the id and the numbers.
    std::size_t total = 256 + event_id.size() + session_id.size() + sensor.size() + src_ip.size();
    if (geo.has_value()) {
        total += 160 + geo->country_iso.size() + geo->country.size() + geo->city.size() +
                 geo->as_org.size();
    }
    if (mitre.has_value()) {
        total += 64 + mitre->technique_id.size() + mitre->technique.size() + mitre->tactic.size();
    }
    return total + json_bytes(detail);
}

std::string Event::to_jsonl() const {
    // error_handler_t::replace rather than the default throwing handler. Every
    // attacker string is sanitized before it gets here, so this should never
    // fire, but a throw on the writer thread would take the honeypot down and
    // a replaced byte would not. Defence in depth for safety invariant S2.
    std::string line = to_json().dump(-1, ' ', false, nlohmann::json::error_handler_t::replace);
    line.push_back('\n');
    return line;
}

void set_lifecycle_drop_counts(Event& event,
                               std::uint64_t dropped_events,
                               std::uint64_t dropped_capture_jobs) {
    event.detail["dropped_events"] = dropped_events;
    event.detail["dropped_capture_jobs"] = dropped_capture_jobs;
}

}  // namespace arapuca::core
