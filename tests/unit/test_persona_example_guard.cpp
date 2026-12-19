// The collection template must not run as an identity. Each example
// persona value is refused on its own, so a sensor that generated
// six values and forgot the seventh is told which one, and the
// showcase defaults, a different published set, still pass.

#include <arapuca/core/config.hpp>
#include <arapuca/core/persona_example_guard.hpp>

#include <gtest/gtest.h>

#include <fstream>
#include <sstream>
#include <string>

namespace {

using arapuca::core::Config;
using arapuca::core::ConfigError;
using arapuca::core::example_persona_field;
using arapuca::core::PersonaConfig;

PersonaConfig template_persona() {
    // parse, not load: load validates, and the template is refused
    // there, which is the point. The values are read here so the
    // guard is checked against the file as shipped.
    std::ifstream input(std::string(ARAPUCA_CONFIG_DIR) + "/arapuca.collection.example.yaml");
    std::ostringstream buffer;
    buffer << input.rdbuf();
    return Config::parse(buffer.str()).persona;
}

}  // namespace

TEST(PersonaExampleGuard, TheShowcaseDefaultsPass) {
    EXPECT_TRUE(example_persona_field(PersonaConfig{}).empty());
    Config config;
    EXPECT_NO_THROW((void)config.validate_and_clamp());
}

TEST(PersonaExampleGuard, EveryTemplateValueIsRefusedOnItsOwn) {
    const PersonaConfig example = template_persona();
    const PersonaConfig own;

    struct Field {
        const char* name;
        std::string PersonaConfig::*member;
    };

    for (const Field field :
         {Field{"persona.machine_id", &PersonaConfig::machine_id},
          Field{"persona.ssh_mac_address", &PersonaConfig::ssh_mac_address},
          Field{"persona.telnet_mac_address", &PersonaConfig::telnet_mac_address},
          Field{"persona.decoy_db_password", &PersonaConfig::decoy_db_password},
          Field{"persona.decoy_app_key", &PersonaConfig::decoy_app_key},
          Field{"persona.decoy_aws_access_key_id", &PersonaConfig::decoy_aws_access_key_id},
          Field{"persona.decoy_aws_secret_access_key",
                &PersonaConfig::decoy_aws_secret_access_key}}) {
        PersonaConfig persona = own;
        persona.*(field.member) = example.*(field.member);
        EXPECT_EQ(field.name, example_persona_field(persona)) << field.name;
        Config config;
        config.persona = persona;
        EXPECT_THROW((void)config.validate_and_clamp(), ConfigError) << field.name;
    }
}

TEST(PersonaExampleGuard, TheWholeTemplateIsRefusedAndNamed) {
    Config config;
    config.persona = template_persona();
    try {
        (void)config.validate_and_clamp();
        FAIL() << "the example persona was accepted";
    } catch (const ConfigError& error) {
        EXPECT_NE(std::string::npos, std::string(error.what()).find("persona.machine_id"));
        EXPECT_NE(std::string::npos, std::string(error.what()).find("example value"));
    }
}

TEST(PersonaExampleGuard, CaseVariantsAreStillTheExample) {
    PersonaConfig persona;
    persona.telnet_mac_address = template_persona().telnet_mac_address;
    for (char& c : persona.telnet_mac_address) {
        c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
    }
    EXPECT_EQ("persona.telnet_mac_address", example_persona_field(persona));
}
