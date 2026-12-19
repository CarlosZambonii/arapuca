// Configuration, loaded from YAML once at startup.
//
// Two rules shape this file:
//
//   1. Secrets never appear in the YAML. They come from the environment, so a
//      configuration file can be committed to a public repository without a
//      review step, and a leaked config leaks nothing.
//
//   2. Every limit read from the file is clamped to the compile time ceiling
//      in limits.hpp. A configuration mistake can make the honeypot stricter,
//      never more permissive than the audited bound.
#pragma once

#include <arapuca/core/limits.hpp>
#include <arapuca/core/logging.hpp>

#include <chrono>
#include <cstdint>
#include <filesystem>
#include <string>
#include <vector>

namespace arapuca::core {

struct EventLogConfig {
    std::filesystem::path path = "/var/log/arapuca/events.jsonl";
    std::size_t flush_every = 16;
    std::chrono::milliseconds flush_interval{1000};
    std::size_t bus_capacity = 8192;
    /// Bytes before the sink rotates the log aside itself, keeping one
    /// rotated file. The compiled ceiling is the default.
    std::uint64_t max_bytes = limits::kMaxEventLogBytes;
};

struct SshConfig {
    bool enabled = true;
    std::uint16_t port = 2222;
    std::string banner = "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.4";
    // The host the shell answers as: the prompt, `hostname`, `uname -a`,
    // the HTTP error pages and the fake filesystem's /etc/hostname all name
    // it. A sensor that impersonates another host sets this one value
    // rather than editing the persona in several places.
    std::string hostname = "srv-web-03";
    // The state directory, not the install directory: it is the volume
    // that survives a container restart (and the one writable path in the
    // read-only container), so the key stays the same across deploys. The
    // production config sets this same path explicitly.
    std::filesystem::path host_key = "/var/lib/arapuca/state/ssh_host_ed25519_key";
    std::filesystem::path credentials_file = "config/credentials.yaml";
    std::filesystem::path filesystem_file = "config/filesystem.yaml";
    std::size_t max_sessions = 256;
    std::size_t max_sessions_per_ip = 8;
    std::chrono::seconds session_timeout{300};
};

struct TelnetConfig {
    // Off when a configuration file does not mention it. Both shipped files,
    // the deployed one and the dev one, turn it on.
    bool enabled = false;
    std::uint16_t port = 2323;
    std::string banner;  // sent before the login prompt; empty sends none
    std::string hostname = "LocalHost";
    // The camera's address on its LAN. ifconfig, `ip route`, netstat and the
    // /proc/net files all derive from it: the gateway is the .1 of its /24,
    // the network its .0. A second sensor answers as its own device.
    std::string device_ip = "192.168.1.10";
    std::filesystem::path credentials_file = "config/telnet_credentials.yaml";
    std::filesystem::path filesystem_file = "config/telnet_filesystem.yaml";
    std::size_t max_sessions = 256;
    std::size_t max_sessions_per_ip = 8;
    std::chrono::seconds session_timeout{120};
};

struct HttpConfig {
    bool enabled = true;
    std::uint16_t port = 8080;
    /// The port the outside world dials, when a host mapping hides the
    /// listener behind another number: the container listens on 8080 and
    /// the host publishes it as 80. Error pages announce this port, as the
    /// Apache they impersonate would announce its own. Zero announces the
    /// bound port, which is right when nothing maps it.
    std::uint16_t external_port = 0;
    std::filesystem::path decoy_dir = "config/http";
    std::string server_header = "Apache/2.4.52 (Ubuntu)";
    std::size_t max_body_recorded = 8192;
    std::size_t max_sessions = 256;
};

/// The face one sensor presents, as opposed to how it is limited or where
/// it writes. The defaults are the public showcase sensor's face, published
/// in this repository on purpose: the showcase is declared and testable,
/// and a bare checkout behaves as it always has. A collection sensor sets
/// every value here to its own, generated for that sensor and kept out of
/// the repository, so studying the showcase does not fingerprint it. See
/// docs/SHOWCASE-AND-COLLECTION.md.
struct PersonaConfig {
    /// /etc/machine-id on the SSH host.
    std::string machine_id = "5f1c9a0d3e7b4c2a8d6e0f9b1a2c3d4e";
    /// The SSH host's Ethernet address, as ifconfig and ip print it. The
    /// link local IPv6 address derives from it.
    std::string ssh_mac_address = "02:00:17:09:92:67";
    /// The Telnet camera's Ethernet address.
    std::string telnet_mac_address = "00:12:12:5A:8C:4E";
    /// Fabricated credentials for the decoy files. They open nothing and
    /// must never be real: whatever is written here is served to anyone
    /// who asks for /.env. The same values appear across the decoys, so
    /// the files agree with each other the way a real leak would.
    std::string decoy_db_password = "Pr0d-Db-9fK2mQ7x";
    std::string decoy_app_key = "base64:7Qx2VrNkDpLmS9fTgHjYwZ4cAeB6uI8oK1nM3bV5xC0=";
    std::string decoy_aws_access_key_id = "AKIA7QX2VRNKDPLMS9T4";
    std::string decoy_aws_secret_access_key = "kX7mQ2vN9bR4tY6wZ1cD3eF5gH8jK0mN4pQ7rS2v";
    /// When this Apache build was made, as Unix seconds, for
    /// server-status's Server Built line, and the base its counters
    /// start from. The restart time and uptime come from the persona
    /// boot epoch, not from here: a fixed start date put the restart
    /// months before the boot the shell reported.
    std::int64_t server_status_started_at =
        1689681600;  // 2023-07-18 UTC, Apache 2.4.52 as Ubuntu 22.04 ships it
    std::uint64_t server_status_base_accesses = 0;
    std::uint64_t server_status_base_kbytes = 0;
};

struct CaptureConfig {
    bool enabled = true;
    std::filesystem::path quarantine_dir = "/var/lib/arapuca/quarantine";
    std::string zip_password = "infected";
    std::size_t max_sample_bytes = 32UL * 1024 * 1024;
    /// Total quarantine budget. Oldest samples are evicted past this, so an
    /// attacker cannot fill the disk by downloading in a loop.
    std::uint64_t quarantine_max_total_bytes = 2UL * 1024 * 1024 * 1024;
    std::size_t quarantine_max_files = 5000;
    /// URLs all source addresses together may hand to the capture engine in
    /// any hour. The per address limit alone does not stop a botnet that
    /// spreads a relay job across many addresses. Was a hardcoded 100 in
    /// main.cpp; it is now a configuration value, but the compiled bound in
    /// limits.hpp is the ceiling, so an operator can only lower it, never
    /// raise it past 100.
    std::size_t max_captures_per_hour = limits::kMaxCapturesPerHour;
    bool virustotal_enabled = true;
    /// Free tier allowances. Exceeding them gets the key throttled, so the
    /// client refuses rather than discovers it the hard way.
    std::size_t vt_requests_per_minute = 4;
    std::size_t vt_requests_per_day = 500;
};

struct GeoConfig {
    std::filesystem::path city_db = "/var/lib/arapuca/geoip/dbip-city.mmdb";
    std::filesystem::path asn_db = "/var/lib/arapuca/geoip/dbip-asn.mmdb";
};

struct MitreConfig {
    std::filesystem::path rules_file = "config/mitre.yaml";
};

struct LoggingConfig {
    LogLevel level = LogLevel::Info;
    std::filesystem::path file;
};

struct Config {
    std::string sensor_name = "arapuca-sa-saopaulo-1";
    EventLogConfig events;
    SshConfig ssh;
    TelnetConfig telnet;
    HttpConfig http;
    PersonaConfig persona;
    CaptureConfig capture;
    GeoConfig geo;
    MitreConfig mitre;
    LoggingConfig logging;

    /// Secrets, never read from the YAML.
    std::string virustotal_api_key;

    /// What load() and parse() noticed and changed: unknown keys, and every
    /// value validate_and_clamp() reduced. Kept so startup can log them once
    /// logging is up; load() used to throw the list away.
    std::vector<std::string> warnings;

    /// Load from a file. Throws ConfigError on a malformed or invalid file.
    [[nodiscard]] static Config load(const std::filesystem::path& path);

    /// Parse from a string. Used by the tests and by the fuzzer.
    [[nodiscard]] static Config parse(const std::string& yaml_text);

    /// Overlay the environment. Called by load(), and separately by tests.
    void apply_environment();

    /// Resolve every relative path against `base`, which is the directory the
    /// configuration file came from. Without this, `config/mitre.yaml` means
    /// something different depending on the working directory, and in a
    /// container it means nothing at all.
    void resolve_paths_against(const std::filesystem::path& base);

    /// Clamp every limit to the ceiling in limits.hpp and reject nonsense.
    /// Throws ConfigError when a value cannot be made safe, for example a
    /// zero port. Returns the list of values that were clamped, so startup
    /// can log them instead of silently disagreeing with the file.
    std::vector<std::string> validate_and_clamp();

private:
    [[nodiscard]] static Config parse_checked(const std::string& yaml_text);
};

class ConfigError : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

}  // namespace arapuca::core
