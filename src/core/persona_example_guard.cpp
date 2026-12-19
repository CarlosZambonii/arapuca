// The example persona guard. See persona_example_guard.hpp.

#include <arapuca/core/persona_example_guard.hpp>

#include <algorithm>
#include <array>
#include <cctype>
#include <string>
#include <string_view>

namespace arapuca::core {
namespace {

struct ExampleValue {
    const char* field;
    std::string_view value;
    const char* example;
};

// Every identity value in config/arapuca.collection.example.yaml: the
// persona block, and the name, hostnames, banners and device address
// around it, which are just as much the sensor's face. Keep this list
// in step with that file: a value added to the template and not here
// is a value a collection sensor can ship unchanged, and a value here
// that left the template refuses a legitimate sensor. The test suite
// loads the template and checks each field is refused, so the two
// cannot drift apart in silence. The Telnet banner is empty in the
// template and in the defaults, and an empty banner is the absence of
// an identity, not one, so it is not listed.
std::array<ExampleValue, 13> example_values(const Config& config) {
    return {{
        {"sensor_name", config.sensor_name, "arapuca-example-collection-1"},
        {"ssh.banner", config.ssh.banner, "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5"},
        {"ssh.hostname", config.ssh.hostname, "srv-web-07"},
        {"telnet.hostname", config.telnet.hostname, "IPCAM"},
        {"telnet.device_ip", config.telnet.device_ip, "192.168.0.64"},
        {"http.server_header", config.http.server_header, "Apache/2.4.58 (Ubuntu)"},
        {"persona.machine_id", config.persona.machine_id, "0123456789abcdef0123456789abcdef"},
        {"persona.ssh_mac_address", config.persona.ssh_mac_address, "02:00:4c:11:22:33"},
        {"persona.telnet_mac_address", config.persona.telnet_mac_address, "00:12:12:34:56:78"},
        {"persona.decoy_db_password", config.persona.decoy_db_password, "Example-Db-Pass-123"},
        {"persona.decoy_app_key",
         config.persona.decoy_app_key,
         "base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="},
        {"persona.decoy_aws_access_key_id",
         config.persona.decoy_aws_access_key_id,
         "AKIAEXAMPLE123456789"},
        {"persona.decoy_aws_secret_access_key",
         config.persona.decoy_aws_secret_access_key,
         "exampleSecretKey0123456789abcdefghijklmn"},
    }};
}

std::string lowered(std::string_view text) {
    std::string out(text);
    std::transform(out.begin(), out.end(), out.begin(), [](unsigned char c) {
        return static_cast<char>(std::tolower(c));
    });
    return out;
}

// The same identity in another spelling is the same identity: a MAC
// with hyphens or no separators, a machine-id with hyphens, a hostname
// padded with spaces. Compare with case, surrounding whitespace and
// (for the hex identities) separators removed.
std::string normalized(std::string_view field, std::string_view text) {
    const bool hex_identity = field.find("mac_address") != std::string_view::npos ||
                              field.find("machine_id") != std::string_view::npos;
    std::string out;
    for (const char c : lowered(text)) {
        if (c == ' ' || c == '\t') {
            continue;
        }
        if (hex_identity && (c == '-' || c == ':' || c == '.')) {
            continue;
        }
        out += c;
    }
    return out;
}

}  // namespace

std::string_view example_persona_field(const Config& config) {
    for (const auto& example : example_values(config)) {
        // Without case: a MAC address in the other case is the same
        // address, and a case variant of a published decoy secret is
        // still the published decoy.
        if (normalized(example.field, example.value) ==
            normalized(example.field, example.example)) {
            return example.field;
        }
    }
    // The numeric persona values. The template carries examples that
    // differ from the showcase defaults, so refusing them does not
    // refuse the defaults; a sensor that copied the template's
    // counters claims the same Apache history as every other copy.
    if (config.persona.server_status_started_at == 1714521600) {
        return "persona.server_status_started_at";
    }
    if (config.persona.server_status_base_accesses == 123456) {
        return "persona.server_status_base_accesses";
    }
    if (config.persona.server_status_base_kbytes == 654321) {
        return "persona.server_status_base_kbytes";
    }
    return {};
}

}  // namespace arapuca::core
