// The example persona guard. See persona_example_guard.hpp.

#include <arapuca/core/persona_example_guard.hpp>

#include <algorithm>
#include <array>
#include <cctype>
#include <string>

namespace arapuca::core {
namespace {

struct ExampleValue {
    const char* field;
    std::string PersonaConfig::*member;
    const char* value;
};

// Every persona value in config/arapuca.collection.example.yaml. Keep
// this list in step with that file: a value added to the template and
// not here is a value a collection sensor can ship unchanged, and a
// value here that left the template refuses a legitimate sensor. The
// test suite loads the template and checks each field is refused, so
// the two cannot drift apart in silence.
constexpr std::array<ExampleValue, 7> kExampleValues = {{
    {"persona.machine_id", &PersonaConfig::machine_id, "0123456789abcdef0123456789abcdef"},
    {"persona.ssh_mac_address", &PersonaConfig::ssh_mac_address, "02:00:4c:11:22:33"},
    {"persona.telnet_mac_address", &PersonaConfig::telnet_mac_address, "00:12:12:34:56:78"},
    {"persona.decoy_db_password", &PersonaConfig::decoy_db_password, "Example-Db-Pass-123"},
    {"persona.decoy_app_key",
     &PersonaConfig::decoy_app_key,
     "base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="},
    {"persona.decoy_aws_access_key_id",
     &PersonaConfig::decoy_aws_access_key_id,
     "AKIAEXAMPLE123456789"},
    {"persona.decoy_aws_secret_access_key",
     &PersonaConfig::decoy_aws_secret_access_key,
     "exampleSecretKey0123456789abcdefghijklmn"},
}};

std::string lowered(std::string_view text) {
    std::string out(text);
    std::transform(out.begin(), out.end(), out.begin(), [](unsigned char c) {
        return static_cast<char>(std::tolower(c));
    });
    return out;
}

}  // namespace

std::string_view example_persona_field(const PersonaConfig& persona) {
    for (const auto& example : kExampleValues) {
        // Without case: a MAC address in the other case is the same
        // address, and a case variant of a published decoy secret is
        // still the published decoy.
        if (lowered(persona.*(example.member)) == lowered(example.value)) {
            return example.field;
        }
    }
    return {};
}

}  // namespace arapuca::core
