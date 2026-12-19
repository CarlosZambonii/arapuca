// The collection template must not run as an identity. Each example
// identity value is refused on its own, so a sensor that generated
// most values and forgot one is told which one, and the showcase
// defaults, a different published set, still pass.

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

Config template_config() {
    // parse, not load: load validates, and the template is refused
    // there, which is the point. The values are read here so the
    // guard is checked against the file as shipped.
    const std::ifstream input(std::string(ARAPUCA_CONFIG_DIR) + "/arapuca.collection.example.yaml");
    std::ostringstream buffer;
    buffer << input.rdbuf();
    return Config::parse(buffer.str());
}

}  // namespace

TEST(PersonaExampleGuard, TheShowcaseDefaultsPass) {
    EXPECT_TRUE(example_persona_field(Config{}).empty());
    Config config;
    EXPECT_NO_THROW((void)config.validate_and_clamp());
}

// Every template field refused on its own, kept in one test.
// NOLINTNEXTLINE(readability-function-cognitive-complexity)
TEST(PersonaExampleGuard, EveryTemplateValueIsRefusedOnItsOwn) {
    const Config example = template_config();

    struct Field {
        const char* name;
        std::string Config::*member;
    };

    struct PersonaField {
        const char* name;
        std::string arapuca::core::PersonaConfig::*member;
    };

    for (const Field field : {Field{"sensor_name", &Config::sensor_name}}) {
        Config config;
        config.*(field.member) = example.*(field.member);
        EXPECT_EQ(field.name, example_persona_field(config)) << field.name;
        EXPECT_THROW((void)config.validate_and_clamp(), ConfigError) << field.name;
    }
    // The identity around the persona block: hostnames, banners and
    // the device address are the sensor's face too, and keeping the
    // template's while generating the decoys still shipped it.
    {
        Config config;
        config.ssh.banner = example.ssh.banner;
        EXPECT_EQ("ssh.banner", example_persona_field(config));
    }
    {
        Config config;
        config.ssh.hostname = example.ssh.hostname;
        EXPECT_EQ("ssh.hostname", example_persona_field(config));
        EXPECT_THROW((void)config.validate_and_clamp(), ConfigError);
    }
    {
        Config config;
        config.telnet.hostname = example.telnet.hostname;
        EXPECT_EQ("telnet.hostname", example_persona_field(config));
    }
    {
        Config config;
        config.telnet.device_ip = example.telnet.device_ip;
        EXPECT_EQ("telnet.device_ip", example_persona_field(config));
    }
    {
        Config config;
        config.http.server_header = example.http.server_header;
        EXPECT_EQ("http.server_header", example_persona_field(config));
    }
    for (const PersonaField field :
         {PersonaField{"persona.machine_id", &arapuca::core::PersonaConfig::machine_id},
          PersonaField{"persona.ssh_mac_address", &arapuca::core::PersonaConfig::ssh_mac_address},
          PersonaField{"persona.telnet_mac_address",
                       &arapuca::core::PersonaConfig::telnet_mac_address},
          PersonaField{"persona.decoy_db_password",
                       &arapuca::core::PersonaConfig::decoy_db_password},
          PersonaField{"persona.decoy_app_key", &arapuca::core::PersonaConfig::decoy_app_key},
          PersonaField{"persona.decoy_aws_access_key_id",
                       &arapuca::core::PersonaConfig::decoy_aws_access_key_id},
          PersonaField{"persona.decoy_aws_secret_access_key",
                       &arapuca::core::PersonaConfig::decoy_aws_secret_access_key}}) {
        Config config;
        config.persona.*(field.member) = example.persona.*(field.member);
        EXPECT_EQ(field.name, example_persona_field(config)) << field.name;
        EXPECT_THROW((void)config.validate_and_clamp(), ConfigError) << field.name;
    }
    {
        Config config;
        config.persona.server_status_started_at = example.persona.server_status_started_at;
        EXPECT_EQ("persona.server_status_started_at", example_persona_field(config));
    }
    {
        Config config;
        config.persona.server_status_base_accesses = example.persona.server_status_base_accesses;
        EXPECT_EQ("persona.server_status_base_accesses", example_persona_field(config));
    }
    {
        Config config;
        config.persona.server_status_base_kbytes = example.persona.server_status_base_kbytes;
        EXPECT_EQ("persona.server_status_base_kbytes", example_persona_field(config));
    }
}

TEST(PersonaExampleGuard, TheWholeTemplateIsRefusedAndNamed) {
    Config config = template_config();
    try {
        (void)config.validate_and_clamp();
        FAIL() << "the example persona was accepted";
    } catch (const ConfigError& error) {
        EXPECT_NE(std::string::npos, std::string(error.what()).find("sensor_name"));
        EXPECT_NE(std::string::npos, std::string(error.what()).find("example value"));
    }
}

TEST(PersonaExampleGuard, CaseVariantsAreStillTheExample) {
    Config config;
    config.persona.telnet_mac_address = template_config().persona.telnet_mac_address;
    for (char& c : config.persona.telnet_mac_address) {
        c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
    }
    EXPECT_EQ("persona.telnet_mac_address", example_persona_field(config));
}

TEST(PersonaExampleGuard, SeparatorVariantsAreStillTheExample) {
    Config config;
    config.persona.ssh_mac_address = "02-00-4C-11-22-33";
    EXPECT_EQ("persona.ssh_mac_address", example_persona_field(config));
    config = Config{};
    config.persona.machine_id = "01234567-89ab-cdef-0123-456789abcdef";
    EXPECT_EQ("persona.machine_id", example_persona_field(config));
    config = Config{};
    config.ssh.hostname = " srv-web-07 ";
    EXPECT_EQ("ssh.hostname", example_persona_field(config));
}

TEST(PersonaExampleGuard, MoreSpellingsAreStillTheExample) {
    Config config;
    config.persona.telnet_mac_address = "0012.1234.5678";
    EXPECT_EQ("persona.telnet_mac_address", example_persona_field(config));
    config = Config{};
    config.persona.machine_id = "0123456789ABCDEF0123456789ABCDEF";
    EXPECT_EQ("persona.machine_id", example_persona_field(config));
    config = Config{};
    config.telnet.hostname = "\tIPCAM ";
    EXPECT_EQ("telnet.hostname", example_persona_field(config));
    config = Config{};
    config.sensor_name = "arapuca-example-collection-2";
    EXPECT_TRUE(example_persona_field(config).empty());
}
