#include <arapuca/core/config.hpp>
#include <arapuca/core/limits.hpp>

#include <gtest/gtest.h>

#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <string>

namespace {

/// Sets an environment variable for the duration of a test and restores the
/// previous state afterwards.
///
/// setenv and unsetenv are flagged as thread unsafe, and they are: they race
/// with a concurrent getenv. GoogleTest runs these cases on one thread, and
/// nothing under test spawns one, so the race cannot occur here.
class ScopedEnv {
public:
    ScopedEnv(const char* name, const char* value) : name_(name) {
        const char* previous = std::getenv(name);  // NOLINT(concurrency-mt-unsafe)
        if (previous != nullptr) {
            had_previous_ = true;
            previous_ = previous;
        }
        if (value != nullptr) {
            ::setenv(name, value, 1);  // NOLINT(concurrency-mt-unsafe)
        } else {
            ::unsetenv(name);  // NOLINT(concurrency-mt-unsafe)
        }
    }

    ScopedEnv(const ScopedEnv&) = delete;
    ScopedEnv& operator=(const ScopedEnv&) = delete;
    ScopedEnv(ScopedEnv&&) = delete;
    ScopedEnv& operator=(ScopedEnv&&) = delete;

    ~ScopedEnv() {
        if (had_previous_) {
            ::setenv(name_, previous_.c_str(), 1);  // NOLINT(concurrency-mt-unsafe)
        } else {
            ::unsetenv(name_);  // NOLINT(concurrency-mt-unsafe)
        }
    }

private:
    const char* name_;
    std::string previous_;
    bool had_previous_ = false;
};

using arapuca::core::Config;
using arapuca::core::ConfigError;
using arapuca::core::LogLevel;

TEST(ConfigParse, EmptyDocumentYieldsDefaults) {
    const Config config = Config::parse("");
    EXPECT_EQ("arapuca-sa-saopaulo-1", config.sensor_name);
    EXPECT_TRUE(config.ssh.enabled);
    EXPECT_EQ(2222, config.ssh.port);
    EXPECT_EQ(8080, config.http.port);
    EXPECT_EQ(arapuca::limits::kMaxCapturesPerHour, config.capture.max_captures_per_hour);
}

TEST(ConfigParse, PartialFileKeepsDefaultsForAbsentKeys) {
    const Config config = Config::parse("sensor_name: arapuca-sa\nssh:\n  port: 2022\n");
    EXPECT_EQ("arapuca-sa", config.sensor_name);
    EXPECT_EQ(2022, config.ssh.port);
    // Untouched keys keep their defaults rather than being zeroed.
    EXPECT_EQ(8080, config.http.port);
    EXPECT_FALSE(config.ssh.banner.empty());
    // The device identity defaults: the host the shell answers as and the
    // camera's address on its LAN.
    EXPECT_EQ("srv-web-03", config.ssh.hostname);
    EXPECT_EQ("LocalHost", config.telnet.hostname);
    EXPECT_EQ("192.168.1.10", config.telnet.device_ip);
}

TEST(ConfigParse, ReadsTheDeviceIdentity) {
    const Config config = Config::parse(
        "ssh:\n  hostname: srv-au-01\ntelnet:\n  hostname: cam-au-01\n  device_ip: "
        "10.20.30.40\n");
    EXPECT_EQ("srv-au-01", config.ssh.hostname);
    EXPECT_EQ("cam-au-01", config.telnet.hostname);
    EXPECT_EQ("10.20.30.40", config.telnet.device_ip);
}

TEST(ConfigParse, ReadsEverySection) {
    const std::string yaml = R"(
sensor_name: arapuca-test
events:
  path: /tmp/arapuca/events.jsonl
  flush_every: 4
  flush_interval_ms: 250
  bus_capacity: 1024
ssh:
  enabled: true
  port: 2222
  banner: "SSH-2.0-OpenSSH_9.6p1"
  max_sessions: 64
  max_sessions_per_ip: 4
http:
  port: 8080
  server_header: "nginx/1.24.0"
  max_body_recorded: 4096
  max_sessions: 32
capture:
  quarantine_dir: /tmp/arapuca/quarantine
  max_sample_bytes: 1048576
  quarantine_max_total_bytes: 536870912
  max_captures_per_hour: 250
  virustotal:
    enabled: true
    requests_per_minute: 4
geo:
  city_db: /tmp/GeoLite2-City.mmdb
mitre:
  rules_file: /tmp/mitre.yaml
logging:
  level: debug
)";
    const Config config = Config::parse(yaml);
    EXPECT_EQ("arapuca-test", config.sensor_name);
    EXPECT_EQ("/tmp/arapuca/events.jsonl", config.events.path);
    EXPECT_EQ(4U, config.events.flush_every);
    EXPECT_EQ(250, config.events.flush_interval.count());
    EXPECT_EQ("SSH-2.0-OpenSSH_9.6p1", config.ssh.banner);
    EXPECT_EQ(64U, config.ssh.max_sessions);
    EXPECT_EQ("nginx/1.24.0", config.http.server_header);
    EXPECT_EQ(32U, config.http.max_sessions);
    EXPECT_EQ(1048576U, config.capture.max_sample_bytes);
    EXPECT_EQ(250U, config.capture.max_captures_per_hour);
    EXPECT_EQ("/tmp/GeoLite2-City.mmdb", config.geo.city_db);
    EXPECT_EQ(LogLevel::Debug, config.logging.level);
}

TEST(ConfigParse, MalformedYamlIsRejected) {
    EXPECT_THROW({ (void)Config::parse("ssh:\n  port: [unclosed\n"); }, ConfigError);
}

TEST(ConfigParse, NonMappingRootIsRejected) {
    EXPECT_THROW({ (void)Config::parse("- a\n- b\n"); }, ConfigError);
}

TEST(ConfigParse, WrongTypeIsRejectedWithTheKeyName) {
    try {
        (void)Config::parse("ssh:\n  max_sessions: not-a-number\n");
        FAIL() << "expected ConfigError";
    } catch (const ConfigError& error) {
        EXPECT_NE(std::string::npos, std::string(error.what()).find("max_sessions"));
    }
}

TEST(ConfigParse, PortOutOfRangeIsRejected) {
    EXPECT_THROW({ (void)Config::parse("ssh:\n  port: 70000\n"); }, ConfigError);
    EXPECT_THROW({ (void)Config::parse("ssh:\n  port: 0\n"); }, ConfigError);
    EXPECT_THROW({ (void)Config::parse("http:\n  port: -1\n"); }, ConfigError);
}

// A secret in a committed configuration file is the mistake this check exists
// to prevent, and ignoring the key would be worse than refusing it: the
// operator would believe the key was in use.
TEST(ConfigParse, ApiKeyInTheFileIsRefusedNotIgnored) {
    try {
        (void)Config::parse("capture:\n  virustotal:\n    api_key: abc123\n");
        FAIL() << "expected ConfigError";
    } catch (const ConfigError& error) {
        const std::string message = error.what();
        EXPECT_NE(std::string::npos, message.find("VT_API_KEY"));
    }
}

TEST(ConfigEnvironment, VirusTotalKeyComesFromTheEnvironment) {
    const ScopedEnv key("VT_API_KEY", "deadbeef");
    Config config = Config::parse("");
    config.apply_environment();
    EXPECT_EQ("deadbeef", config.virustotal_api_key);
    EXPECT_TRUE(config.capture.virustotal_enabled);
}

TEST(ConfigEnvironment, MissingKeyDisablesVirusTotalInsteadOfFailing) {
    const ScopedEnv key("VT_API_KEY", nullptr);
    Config config = Config::parse("capture:\n  virustotal:\n    enabled: true\n");
    config.apply_environment();
    EXPECT_TRUE(config.virustotal_api_key.empty());
    EXPECT_FALSE(config.capture.virustotal_enabled);
}

TEST(ConfigEnvironment, SensorNameCanBeOverridden) {
    const ScopedEnv name("ARAPUCA_SENSOR_NAME", "arapuca-from-env");
    Config config = Config::parse("sensor_name: from-file\n");
    config.apply_environment();
    EXPECT_EQ("arapuca-from-env", config.sensor_name);
}

TEST(ConfigEnvironment, QuarantinePasswordCanComeFromTheEnvironment) {
    const ScopedEnv password("ARAPUCA_QUARANTINE_PASSWORD", "from-env");
    Config config = Config::parse("capture:\n  zip_password: from-file\n");
    config.apply_environment();
    EXPECT_EQ("from-env", config.capture.zip_password);
}

TEST(ConfigEnvironment, QuarantinePasswordKeepsTheFileValueWithoutTheVariable) {
    const ScopedEnv password("ARAPUCA_QUARANTINE_PASSWORD", nullptr);
    Config config = Config::parse("capture:\n  zip_password: from-file\n");
    config.apply_environment();
    EXPECT_EQ("from-file", config.capture.zip_password);
}

// A configuration file may ask for stricter limits and gets them. It may not
// ask for looser ones than the audited compile time bound.
TEST(ConfigClamp, CeilingIsEnforcedAndReported) {
    Config config = Config::parse("ssh:\n  max_sessions: 999999\n");
    const auto clamped = config.validate_and_clamp();
    EXPECT_EQ(arapuca::limits::kMaxSshSessions, config.ssh.max_sessions);
    ASSERT_FALSE(clamped.empty());
    EXPECT_NE(std::string::npos, clamped.front().find("ssh.max_sessions"));
}

TEST(ConfigClamp, CaptureHourlyCeilingIsEnforced) {
    Config config = Config::parse("capture:\n  max_captures_per_hour: 1000000\n");
    const auto clamped = config.validate_and_clamp();
    EXPECT_EQ(arapuca::limits::kMaxCapturesPerHour, config.capture.max_captures_per_hour);
    ASSERT_FALSE(clamped.empty());
    EXPECT_NE(std::string::npos, clamped.front().find("capture.max_captures_per_hour"));
}

TEST(ConfigClamp, StricterThanTheCeilingIsLeftAlone) {
    Config config = Config::parse("ssh:\n  max_sessions: 10\n");
    const auto clamped = config.validate_and_clamp();
    EXPECT_EQ(10U, config.ssh.max_sessions);
    EXPECT_TRUE(clamped.empty());
}

TEST(ConfigClamp, BodyAndSampleCeilingsAreEnforced) {
    Config config = Config::parse(
        "http:\n  max_body_recorded: 99999999\n  max_sessions: 999999\ncapture:\n"
        "  max_sample_bytes: 999999999999\n");
    (void)config.validate_and_clamp();
    EXPECT_EQ(arapuca::limits::kMaxHttpBodyRecorded, config.http.max_body_recorded);
    EXPECT_EQ(arapuca::limits::kMaxHttpSessions, config.http.max_sessions);
    EXPECT_EQ(arapuca::limits::kMaxSampleBytes, config.capture.max_sample_bytes);
}

// The quarantine budget, the VirusTotal allowance and the flush cadence
// are limits like the session caps: a file may tighten them, never
// loosen them past the compiled ceiling.
TEST(ConfigClamp, QuarantineVtAndFlushCeilingsAreEnforced) {
    Config config = Config::parse(
        "events:\n  flush_every: 999999999\n"
        "capture:\n  quarantine_max_total_bytes: 99999999999999\n"
        "  quarantine_max_files: 999999\n"
        "  virustotal:\n    requests_per_minute: 9999\n    requests_per_day: 999999\n");
    const auto clamped = config.validate_and_clamp();
    EXPECT_EQ(arapuca::limits::kMaxFlushEvery, config.events.flush_every);
    EXPECT_EQ(arapuca::limits::kMaxQuarantineTotalBytes, config.capture.quarantine_max_total_bytes);
    EXPECT_EQ(arapuca::limits::kMaxQuarantineFiles, config.capture.quarantine_max_files);
    EXPECT_EQ(arapuca::limits::kMaxVtRequestsPerMinute, config.capture.vt_requests_per_minute);
    EXPECT_EQ(arapuca::limits::kMaxVtRequestsPerDay, config.capture.vt_requests_per_day);
    EXPECT_EQ(5U, clamped.size());
}

// A zero session cap on a running listener would refuse every
// connection in silence. It is refused at startup instead; a disabled
// listener never reads its cap, so zero there is left alone.
// One scenario per listener kind, kept in one test.
// NOLINTNEXTLINE(readability-function-cognitive-complexity)
TEST(ConfigValidate, ZeroSessionCapsAreRefusedOnEnabledListeners) {
    for (const char* yaml : {"ssh:\n  max_sessions: 0\n",
                             "ssh:\n  max_sessions_per_ip: 0\n",
                             "http:\n  max_sessions: 0\n",
                             "telnet:\n  enabled: true\n  max_sessions: 0\n",
                             "telnet:\n  enabled: true\n  max_sessions_per_ip: 0\n"}) {
        Config config = Config::parse(yaml);
        EXPECT_THROW({ (void)config.validate_and_clamp(); }, ConfigError) << yaml;
    }
    Config disabled = Config::parse(
        "ssh:\n  enabled: false\n  max_sessions: 0\n"
        "telnet:\n  max_sessions: 0\n");
    EXPECT_NO_THROW({ (void)disabled.validate_and_clamp(); });
}

TEST(ConfigClamp, EventLogSizeCeilingIsEnforcedAndZeroRefused) {
    Config config = Config::parse("events:\n  max_bytes: 999999999999\n");
    const auto clamped = config.validate_and_clamp();
    EXPECT_EQ(arapuca::limits::kMaxEventLogBytes, config.events.max_bytes);
    ASSERT_FALSE(clamped.empty());
    EXPECT_NE(std::string::npos, clamped.front().find("events.max_bytes"));

    Config zero = Config::parse("events:\n  max_bytes: 0\n");
    EXPECT_THROW({ (void)zero.validate_and_clamp(); }, ConfigError);

    // A cap smaller than a few events is a self-inflicted denial of
    // telemetry: every event rotates and discards the last. It is
    // raised to the compiled floor, with the same warning a ceiling
    // clamp gets.
    Config tiny = Config::parse("events:\n  max_bytes: 128\n");
    const auto raised = tiny.validate_and_clamp();
    EXPECT_EQ(arapuca::limits::kMinEventLogBytes, tiny.events.max_bytes);
    ASSERT_FALSE(raised.empty());
    EXPECT_NE(std::string::npos, raised.front().find("events.max_bytes"));
}

TEST(ConfigClamp, PerIpLimitCannotExceedTheGlobalLimit) {
    Config config = Config::parse("ssh:\n  max_sessions: 4\n  max_sessions_per_ip: 8\n");
    (void)config.validate_and_clamp();
    EXPECT_EQ(4U, config.ssh.max_sessions_per_ip);
}

TEST(ConfigValidate, EmptySensorNameIsRejected) {
    Config config = Config::parse("sensor_name: \"\"\n");
    EXPECT_THROW({ (void)config.validate_and_clamp(); }, ConfigError);
}

/// Whether validate_and_clamp refuses a configuration with a ConfigError.
bool refused(Config config) {
    try {
        (void)config.validate_and_clamp();
    } catch (const ConfigError&) {
        return true;
    }
    return false;
}

// The persona defaults are the showcase sensor's face. A file that says
// nothing about the persona keeps them, which is what keeps the shipped
// configuration behaving as it always has.
TEST(ConfigParse, PersonaDefaultsAreTheShowcaseFace) {
    const Config config = Config::parse("");
    EXPECT_EQ("5f1c9a0d3e7b4c2a8d6e0f9b1a2c3d4e", config.persona.machine_id);
    EXPECT_EQ("02:00:17:09:92:67", config.persona.ssh_mac_address);
    EXPECT_EQ("00:12:12:5A:8C:4E", config.persona.telnet_mac_address);
    EXPECT_EQ(0, config.http.external_port);
    EXPECT_EQ(std::string::npos, config.persona.decoy_aws_access_key_id.find("EXAMPLE"));
    EXPECT_EQ(std::string::npos, config.persona.decoy_aws_secret_access_key.find("EXAMPLE"));
}

TEST(ConfigParse, ReadsThePersonaAndExternalPort) {
    const Config config = Config::parse(
        "http:\n"
        "  external_port: 80\n"
        "persona:\n"
        "  machine_id: \"0123456789abcdef0123456789abcdef\"\n"
        "  ssh_mac_address: \"02:00:4c:11:22:33\"\n"
        "  telnet_mac_address: \"00:12:12:34:56:78\"\n"
        "  decoy_db_password: \"Other-Db-Pass-456\"\n"
        "  server_status_started_at: 1767225600\n"
        "  server_status_base_accesses: 500000\n"
        "  server_status_base_kbytes: 6000000\n");
    EXPECT_EQ(80, config.http.external_port);
    EXPECT_EQ("0123456789abcdef0123456789abcdef", config.persona.machine_id);
    EXPECT_EQ("02:00:4c:11:22:33", config.persona.ssh_mac_address);
    EXPECT_EQ("00:12:12:34:56:78", config.persona.telnet_mac_address);
    EXPECT_EQ("Other-Db-Pass-456", config.persona.decoy_db_password);
    EXPECT_EQ(1767225600, config.persona.server_status_started_at);
    EXPECT_EQ(500000U, config.persona.server_status_base_accesses);
    EXPECT_TRUE(config.warnings.empty());
}

// A malformed persona does not make the sensor stricter, it makes the
// impersonation contradict itself, so it is refused like a bad hostname.
TEST(ConfigValidate, PersonaIsValidated) {
    for (const char* yaml : {"persona:\n  machine_id: \"xyz\"\n",
                             "persona:\n  ssh_mac_address: \"02:00:17:09:92\"\n",
                             "persona:\n  telnet_mac_address: \"not-a-mac-address\"\n",
                             "persona:\n  decoy_db_password: \"has space in it\"\n",
                             "persona:\n  decoy_aws_access_key_id: \"AKIA123\"\n",
                             "persona:\n  decoy_aws_secret_access_key: \"short\"\n",
                             "persona:\n  server_status_started_at: 12345\n"}) {
        EXPECT_TRUE(refused(Config::parse(yaml))) << yaml;
    }
    // A well formed machine_id that is the sensor's own passes. The
    // collection template's example value is refused instead, which
    // test_persona_example_guard.cpp covers field by field.
    EXPECT_FALSE(
        refused(Config::parse("persona:\n  machine_id: "
                              "\"a1b2c3d4e5f60718293a4b5c6d7e8f90\"\n")));
}

// The name reaches NRQL in the export tools and a file name in the
// quarantine manifest, so it has the tools' rule: a letter or digit, then
// letters, digits, '-' and '_', at most 128 characters.
TEST(ConfigValidate, SensorNameHasTheToolsFormat) {
    for (const char* bad : {"\"a b\"", "\"-lead\"", "\"x'y\"", "\"a/b\""}) {
        EXPECT_TRUE(refused(Config::parse(std::string("sensor_name: ") + bad + "\n"))) << bad;
    }
    EXPECT_TRUE(refused(Config::parse("sensor_name: " + std::string(129, 'a') + "\n")));
    EXPECT_FALSE(refused(Config::parse("sensor_name: arapuca-au-sydney_1\n")));
}

// The name is substituted into the fake filesystem and into HTTP error
// pages, so a quote or a slash in it would break the file that carries it
// or the page that prints it. The address is the LAN the device code
// derives a gateway, a network and a broadcast from, so a name or a prefix
// here would silently build a wrong LAN.
TEST(ConfigValidate, DeviceIdentityIsValidated) {
    for (const char* bad : {"\"bad host\"", "\"-lead\"", "\"trail.\"", "\"\""}) {
        EXPECT_TRUE(refused(Config::parse(std::string("ssh:\n  hostname: ") + bad + "\n"))) << bad;
    }
    EXPECT_FALSE(refused(Config::parse("ssh:\n  hostname: srv-au-01\n")));
    for (const char* bad :
         {"\"not-an-ip\"", "\"256.1.1.1\"", "\"1.2.3\"", "\"1.2.3.4.5\"", "\"192.168.1.10/24\""}) {
        EXPECT_TRUE(refused(Config::parse(std::string("telnet:\n  device_ip: ") + bad + "\n")))
            << bad;
    }
    EXPECT_FALSE(refused(Config::parse("telnet:\n  device_ip: 10.20.30.40\n")));
}

TEST(ConfigValidate, CollidingPortsAreRejected) {
    Config config = Config::parse("ssh:\n  port: 8080\nhttp:\n  port: 8080\n");
    EXPECT_THROW({ (void)config.validate_and_clamp(); }, ConfigError);
}

TEST(ConfigValidate, ZeroesAreClampedUpToOne) {
    Config config =
        Config::parse("events:\n  flush_every: 0\n  bus_capacity: 0\n  flush_interval_ms: 0\n");
    (void)config.validate_and_clamp();
    EXPECT_EQ(1U, config.events.flush_every);
    EXPECT_EQ(1U, config.events.bus_capacity);
    EXPECT_GE(config.events.flush_interval.count(), 1);
}

TEST(ConfigClamp, DisabledFeaturesDoNotWarnAboutTheirCeilings) {
    Config config = Config::parse(
        "ssh:\n  enabled: false\n  max_sessions: 999999\n"
        "capture:\n  enabled: false\n  max_sample_bytes: 999999999\n");
    const auto notes = config.validate_and_clamp();
    for (const std::string& note : notes) {
        EXPECT_EQ(std::string::npos, note.find("ssh.max_sessions")) << note;
        EXPECT_EQ(std::string::npos, note.find("capture.max_sample_bytes")) << note;
    }
}

TEST(ConfigLoad, MissingFileIsReported) {
    EXPECT_THROW({ (void)Config::load("/nonexistent/arapuca.yaml"); }, ConfigError);
}

TEST(ConfigLoad, ReadsFromDisk) {
    const auto path = std::filesystem::temp_directory_path() / "arapuca-config-test.yaml";
    {
        std::ofstream out(path);
        out << "sensor_name: disk-test\nssh:\n  port: 2200\n";
    }
    const Config config = Config::load(path);
    EXPECT_EQ("disk-test", config.sensor_name);
    EXPECT_EQ(2200, config.ssh.port);
    std::filesystem::remove(path);
}

// --- validation found by the 7 December 2026 audit -------------------------

TEST(ConfigKeys, AMisspelledKeyIsReportedNotSilentlyIgnored) {
    const Config config = Config::parse("ssh:\n  max_sesions: 4\n");
    ASSERT_EQ(1U, config.warnings.size());
    EXPECT_NE(std::string::npos, config.warnings.front().find("ssh.max_sesions"));
}

TEST(ConfigKeys, ASectionThatIsNotAMappingIsAnError) {
    EXPECT_THROW((void)Config::parse("ssh: 5\n"), ConfigError);
    EXPECT_THROW((void)Config::parse("capture:\n  virustotal: [1, 2]\n"), ConfigError);
}

// The files that ship are read by the real parser, so a key renamed in the
// code and not in the file shows up here instead of on the sensor.
// Every shipped file through the real parser, kept in one test.
// NOLINTNEXTLINE(readability-function-cognitive-complexity)
TEST(ConfigKeys, TheShippedFilesHaveNoUnknownKey) {
    for (const char* name : {"/arapuca.yaml", "/arapuca.dev.yaml"}) {
        const Config config = Config::load(std::string(ARAPUCA_CONFIG_DIR) + name);
        for (const auto& warning : config.warnings) {
            EXPECT_EQ(std::string::npos, warning.find("unknown key")) << name << ": " << warning;
        }
    }
    // The collection template parses with no unknown key either, and
    // then load refuses it: its persona values are the published
    // examples, and a sensor must generate its own. See
    // test_persona_example_guard.cpp.
    const std::ifstream input(std::string(ARAPUCA_CONFIG_DIR) + "/arapuca.collection.example.yaml");
    std::ostringstream buffer;
    buffer << input.rdbuf();
    const Config template_config = Config::parse(buffer.str());
    for (const auto& warning : template_config.warnings) {
        EXPECT_EQ(std::string::npos, warning.find("unknown key")) << warning;
    }
    EXPECT_THROW(
        (void)Config::load(std::string(ARAPUCA_CONFIG_DIR) + "/arapuca.collection.example.yaml"),
        ConfigError);
}

TEST(ConfigValidate, ZeroLimitsAreRefused) {
    for (const char* yaml : {"ssh:\n  session_timeout_seconds: 0\n",
                             "telnet:\n  session_timeout_seconds: 0\n",
                             "capture:\n  max_sample_bytes: 0\n",
                             "capture:\n  quarantine_max_files: 0\n",
                             "capture:\n  quarantine_max_total_bytes: 0\n"}) {
        EXPECT_TRUE(refused(Config::parse(yaml))) << yaml;
    }
    Config vt = Config::parse("capture:\n  virustotal:\n    requests_per_day: 0\n");
    vt.capture.virustotal_enabled = true;
    EXPECT_TRUE(refused(vt));
}

TEST(ConfigValidate, AnAbsurdTimeoutIsClampedAndReported) {
    Config config = Config::parse("ssh:\n  session_timeout_seconds: 9999999999999999999\n");
    const auto clamped = config.validate_and_clamp();
    EXPECT_EQ(arapuca::limits::kMaxConfigTimeoutSeconds, config.ssh.session_timeout.count());
    ASSERT_FALSE(clamped.empty());
    EXPECT_NE(std::string::npos, clamped.front().find("ssh.session_timeout_seconds"));
}

TEST(ConfigValidate, LoadKeepsWhatItClampedForTheLog) {
    const auto path = std::filesystem::temp_directory_path() / "arapuca-config-clamp.yaml";
    {
        std::ofstream out(path);
        out << "ssh:\n  max_sessions: 999999\n";
    }
    const Config config = Config::load(path);
    std::filesystem::remove(path);
    ASSERT_FALSE(config.warnings.empty());
    EXPECT_NE(std::string::npos, config.warnings.front().find("ssh.max_sessions"));
}

}  // namespace
