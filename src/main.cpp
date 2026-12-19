// Arapuca honeypot daemon.
//
// Safety invariant S1: this process never executes anything an attacker sends.
// There is no call to system(), exec*(), popen() or fork() of a shell anywhere
// in this codebase, and scripts/check_no_exec.sh enforces that in CI.
//
// This file is the wiring. Everything it does is create collaborators, hand
// them to each other, and wait for a signal.

#include <arapuca/capture/capture_budget.hpp>
#include <arapuca/capture/capture_engine.hpp>
#include <arapuca/core/config.hpp>
#include <arapuca/core/event_bus.hpp>
#include <arapuca/core/event_sink.hpp>
#include <arapuca/core/limits.hpp>
#include <arapuca/core/logging.hpp>
#include <arapuca/core/persona_state.hpp>
#include <arapuca/enrich/geoip.hpp>
#include <arapuca/enrich/mitre_mapper.hpp>
#include <arapuca/http/http_service.hpp>
#include <arapuca/ssh/auth_policy.hpp>
#include <arapuca/ssh/shell.hpp>
#include <arapuca/ssh/ssh_service.hpp>
#include <arapuca/ssh/vfs.hpp>
#include <arapuca/telnet/busybox.hpp>
#include <arapuca/telnet/telnet_service.hpp>
#include <arapuca/version.hpp>

#include <atomic>
#include <chrono>
#include <csignal>
#include <filesystem>
#include <iostream>
#include <span>
#include <string>
#include <string_view>
#include <system_error>
#include <thread>
#include <utility>
#include <vector>

namespace {

// Set by the signal handlers, read by the main loop. A signal handler may
// only touch a lock free atomic of this kind, so these cannot be wrapped in
// anything nicer without breaking that rule.
// NOLINTBEGIN(cppcoreguidelines-avoid-non-const-global-variables)
std::atomic<bool> g_stop{false};
std::atomic<bool> g_reopen{false};

// NOLINTEND(cppcoreguidelines-avoid-non-const-global-variables)

extern "C" void handle_stop(int /*signal*/) {
    g_stop = true;
}

extern "C" void handle_reopen(int /*signal*/) {
    // SIGHUP after logrotate has moved the file aside. The sink reopens its
    // path on the main thread, not here.
    g_reopen = true;
}

void print_usage(std::ostream& out) {
    out << "Arapuca, a medium interaction SSH, Telnet and HTTP honeypot.\n"
           "\n"
           "Usage:\n"
           "  arapucad [options]\n"
           "\n"
           "Options:\n"
           "  -c, --config <path>   Path to arapuca.yaml (default: config/arapuca.yaml)\n"
           "  -v, --version         Print the version and exit\n"
           "      --health-check    Exit 0 if the event log was written in the last\n"
           "                        two minutes, 1 otherwise. For container health\n"
           "                        checks, which then need no shell\n"
           "  -h, --help            Print this help and exit\n"
           "\n"
           "Signals:\n"
           "  SIGHUP                Reopen the event log, for logrotate\n"
           "  SIGINT, SIGTERM       Shut down\n"
           "\n"
           "Arapuca records attacker interactions and never executes them.\n";
}

/// Drain the bus into the sink until stopped. Runs on its own thread so no
/// session thread ever waits on a disk write.
void writer_loop(arapuca::core::EventBus& bus, arapuca::core::EventSink& sink) {
    std::vector<arapuca::core::Event> batch;
    while (!bus.closed() || bus.size() > 0) {
        batch.clear();
        if (bus.consume(batch, 256, std::chrono::milliseconds{200}) == 0) {
            sink.flush_if_due();
            continue;
        }
        for (const auto& event : batch) {
            sink.write(event);
        }
    }
    sink.flush();
}

/// Build a lifecycle event from the counters as they are now. Split from
/// the publish so the stop event can be built after the writer has drained:
/// built before the drain, its written/dropped counts are a snapshot from
/// before the last events reached the disk.
arapuca::core::Event make_lifecycle_event(arapuca::core::EventBus& bus,
                                          const arapuca::core::Config& config,
                                          std::string_view phase,
                                          const arapuca::core::JsonlFileSink* sink,
                                          std::uint64_t capture_drops,
                                          const arapuca::http::HttpService* http,
                                          const arapuca::ssh::SshService* ssh = nullptr,
                                          const arapuca::telnet::TelnetService* telnet = nullptr) {
    auto event =
        arapuca::core::Event::make(arapuca::core::EventType::HoneypotLifecycle, config.sensor_name);
    event.detail = {{"phase", std::string(phase)}, {"version", std::string(arapuca::kVersion)}};
    arapuca::core::set_lifecycle_drop_counts(event, bus.dropped(), capture_drops);
    if (http != nullptr) {
        const auto rejected = http->rejections();
        event.detail["http_rate_limited"] = rejected.rate_limited;
        event.detail["http_refused_connections"] = rejected.refused_connections;
        event.detail["http_refused_sessions"] = rejected.refused_sessions;
        // Present only when the listener died on its own, so a heartbeat says
        // the HTTP trap is gone instead of the process looking healthy.
        if (http->listen_failed()) {
            event.detail["http_listen_failed"] = true;
        }
    }
    if (ssh != nullptr) {
        event.detail["ssh_refused_connections"] = ssh->refused();
    }
    if (telnet != nullptr) {
        event.detail["telnet_refused_connections"] = telnet->refused();
    }
    if (sink != nullptr) {
        event.detail["written_events"] = sink->written();
        event.detail["write_failures"] = sink->write_failures();
        event.detail["event_log_rotations"] = sink->rotations();
        event.detail["event_log_quota_dropped"] = sink->quota_dropped();
        event.detail["event_log_rotation_discarded_bytes"] = sink->rotation_discarded_bytes();
    }
    return event;
}

/// Publish a lifecycle event through the bus. Returns false when the bus
/// refused it, which the caller logs: a dropped lifecycle event used to be
/// silent, so a dead writer looked like a healthy honeypot.
bool publish_lifecycle(arapuca::core::EventBus& bus,
                       const arapuca::core::Config& config,
                       std::string_view phase,
                       const arapuca::core::JsonlFileSink* sink,
                       std::uint64_t capture_drops,
                       const arapuca::http::HttpService* http,
                       const arapuca::ssh::SshService* ssh = nullptr,
                       const arapuca::telnet::TelnetService* telnet = nullptr) {
    return bus.publish(
        make_lifecycle_event(bus, config, phase, sink, capture_drops, http, ssh, telnet));
}

void wait_for_shutdown(arapuca::core::EventBus& bus,
                       const arapuca::core::Config& config,
                       arapuca::core::JsonlFileSink& sink,
                       arapuca::capture::CaptureEngine& capture,
                       const arapuca::http::HttpService& http,
                       const arapuca::ssh::SshService& ssh,
                       const arapuca::telnet::TelnetService& telnet) {
    if (!publish_lifecycle(bus, config, "start", &sink, capture.dropped(), &http, &ssh, &telnet)) {
        arapuca::core::log().warn("lifecycle start event was dropped by the event bus");
    }
    arapuca::core::log().info("arapuca is running, send SIGTERM to stop");

    constexpr auto kHeartbeatInterval = std::chrono::seconds{30};
    auto next_heartbeat = std::chrono::steady_clock::now() + kHeartbeatInterval;
    while (!g_stop) {
        std::this_thread::sleep_for(std::chrono::milliseconds{250});
        const auto now = std::chrono::steady_clock::now();
        if (now >= next_heartbeat) {
            if (!publish_lifecycle(
                    bus, config, "heartbeat", &sink, capture.dropped(), &http, &ssh, &telnet)) {
                arapuca::core::log().warn("lifecycle heartbeat event was dropped by the event bus");
            }
            next_heartbeat = now + kHeartbeatInterval;
        }
        if (g_reopen.exchange(false)) {
            if (sink.reopen()) {
                arapuca::core::log().info("reopened the event log after rotation");
            } else {
                arapuca::core::log().error("could not reopen the event log after rotation");
            }
        }
    }
}

/// The container health check: the daemon writes a heartbeat every 30
/// seconds, so an event log untouched for two minutes means the process is
/// stuck or cannot write. Reads the configuration only to find the log; it
/// starts nothing and runs nothing.
int check_health(const std::string& config_path) {
    try {
        const auto config = arapuca::core::Config::load(config_path);
        std::error_code error;
        const auto written = std::filesystem::last_write_time(config.events.path, error);
        if (error) {
            std::cerr << "unhealthy: cannot read " << config.events.path << ": " << error.message()
                      << "\n";
            return 1;
        }
        const auto age = std::filesystem::file_time_type::clock::now() - written;
        if (age > std::chrono::minutes{2}) {
            std::cerr << "unhealthy: " << config.events.path << " not written for "
                      << std::chrono::duration_cast<std::chrono::seconds>(age).count() << " s\n";
            return 1;
        }
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "unhealthy: " << error.what() << "\n";
        return 1;
    }
}

/// The failed-login tracker for Telnet: the one SSH uses when both
/// credential files ask for the same threshold, else none, so the Telnet
/// service keeps its own. Kept out of main so that function stays under
/// the cognitive complexity threshold.
arapuca::ssh::AttemptTracker* telnet_attempts(const arapuca::ssh::AuthPolicy& ssh_credentials,
                                              const arapuca::ssh::AuthPolicy& telnet_credentials,
                                              arapuca::ssh::AttemptTracker& shared) {
    if (telnet_credentials.accept_after_failures() == ssh_credentials.accept_after_failures()) {
        return &shared;
    }
    arapuca::core::log().info(
        "SSH and Telnet use different accept_after_failures; failed logins are "
        "counted per service");
    return nullptr;
}

/// One step of the shutdown sequence: runs `stop` unless the shared
/// deadline is already spent, and logs the skip when it is. Kept out of
/// main so that function stays under the cognitive complexity threshold.
template<typename Stop>
void stop_before_deadline(std::chrono::steady_clock::time_point deadline,
                          std::string_view what,
                          Stop&& stop) {
    if (std::chrono::steady_clock::now() < deadline) {
        std::forward<Stop>(stop)();
        return;
    }
    arapuca::core::log().error("shutdown deadline of {} s spent before the {} stop, skipping it",
                               arapuca::limits::kShutdownDeadlineSeconds,
                               what);
}

}  // namespace

int main(int argc, char** argv) {
    const std::span<char*> raw(argv, static_cast<std::size_t>(argc));
    std::string config_path = "config/arapuca.yaml";
    bool health_check = false;

    for (std::size_t i = 1; i < raw.size(); ++i) {
        const std::string_view argument(raw[i]);
        if (argument == "-h" || argument == "--help") {
            print_usage(std::cout);
            return 0;
        }
        if (argument == "-v" || argument == "--version") {
            std::cout << arapuca::build_banner() << '\n';
            return 0;
        }
        if ((argument == "-c" || argument == "--config") && i + 1 < raw.size()) {
            config_path = raw[++i];
            continue;
        }
        if (argument == "--health-check") {
            health_check = true;
            continue;
        }
        std::cerr << "unknown option: " << argument << "\n";
        print_usage(std::cerr);
        return 2;
    }

    if (health_check) {
        return check_health(config_path);
    }

    try {
        // Before any service starts. Installed after them, a SIGTERM during
        // startup took the default action and killed the process with
        // sessions open and the event log unflushed. The handlers only set a
        // flag, which the wait loop reads as soon as it is reached.
        (void)std::signal(SIGINT, handle_stop);
        (void)std::signal(SIGTERM, handle_stop);
        (void)std::signal(SIGHUP, handle_reopen);
        (void)std::signal(SIGPIPE, SIG_IGN);

        auto config = arapuca::core::Config::load(config_path);
        arapuca::core::init_logging(config.logging.level, config.logging.file);
        arapuca::core::log().info("{}", arapuca::build_banner());
        arapuca::core::log().info("configuration: {}", config_path);

        // load() already validated and clamped; this is what it found, logged
        // now that logging is up. Calling validate_and_clamp() again here
        // returned nothing, because the values were already clamped.
        for (const auto& note : config.warnings) {
            arapuca::core::log().warn("configuration: {}", note);
        }

        // --- the event pipeline ------------------------------------------
        arapuca::core::EventBus bus(config.events.bus_capacity);
        // The file sink is the only sink attached. The fan-out is the
        // integration point for a second destination; nothing else is wired
        // in, and the lifecycle counters below still read the file sink
        // directly, because it is the record of truth.
        auto file_sink =
            std::make_unique<arapuca::core::JsonlFileSink>(config.events.path,
                                                           config.events.flush_every,
                                                           config.events.flush_interval,
                                                           config.events.max_bytes);
        arapuca::core::JsonlFileSink* file_sink_ptr = file_sink.get();
        arapuca::core::FanOutSink sink;
        sink.add(std::move(file_sink));
        std::thread writer([&bus, &sink] { writer_loop(bus, sink); });

        // Closes the bus and joins the writer on every path out of this
        // function, including an exception thrown by a service that fails to
        // start. A std::thread destroyed while still joinable calls
        // std::terminate, which turns a readable startup error into an abort
        // with no message, and that is exactly how this was found.
        std::unique_ptr<std::thread, std::function<void(std::thread*)>> writer_guard(
            &writer, [&bus](std::thread* thread) {
                bus.close();
                if (thread->joinable()) {
                    thread->join();
                }
            });

        // --- enrichment ---------------------------------------------------
        const auto mitre = arapuca::enrich::MitreMapper::from_file(config.mitre.rules_file);
        arapuca::core::log().info("loaded {} MITRE rules", mitre.size());

        const auto geo = arapuca::enrich::GeoIp::open(config.geo.city_db, config.geo.asn_db);

        // --- capture ------------------------------------------------------
        arapuca::capture::CaptureEngine capture(config, bus, mitre);
        // Shared by SSH and Telnet, so one address cannot get a fresh budget by
        // switching protocol. A URL refused here is still in the transcript.
        arapuca::capture::CaptureBudget capture_budget({
            arapuca::limits::kMaxCapturesPerSession,
            arapuca::limits::kMaxCapturesPerSourcePerHour,
            arapuca::limits::kMaxCaptureBudgetEntries,
            config.capture.max_captures_per_hour,
        });
        const auto admit_capture =
            [&capture, &config, &capture_budget](arapuca::ssh::CaptureRequest request) {
                if (!config.capture.enabled) {
                    return;
                }
                if (!capture_budget.admit(request.session_id, request.source_ip)) {
                    arapuca::core::log().info("capture refused for {}: budget spent",
                                              request.source_ip);
                    return;
                }
                // A refusal here is not a lost URL: the gate above admits at
                // most total_per_hour captures an hour, so a failure cannot
                // spam the log, and each one is a download the operator
                // expected to happen. Queue full means the engine is behind;
                // not running means it never started.
                const std::string source_ip = request.source_ip;
                if (!capture.submit({std::move(request.url),
                                     std::move(request.session_id),
                                     std::move(request.source_ip),
                                     request.source_port,
                                     request.local_port,
                                     std::move(request.geo)})) {
                    arapuca::core::log().warn("capture of a URL from {} was refused", source_ip);
                }
            };
        if (config.capture.enabled) {
            capture.start();
            arapuca::core::log().info("capture engine started, quarantine at {}",
                                      config.capture.quarantine_dir.string());
        }

        // --- SSH ----------------------------------------------------------
        const auto registry = arapuca::ssh::CommandRegistry::standard();
        const auto credentials = arapuca::ssh::AuthPolicy::from_file(config.ssh.credentials_file);
        auto filesystem = arapuca::ssh::Vfs::from_file(config.ssh.filesystem_file);
        // The shipped filesystem names its host srv-web-03, the default in
        // SshConfig. A sensor configured as another host renames it in
        // /etc/hostname, /etc/hosts and the fabricated logs, so `hostname`
        // and `cat /etc/hostname` agree; the Telnet tree names no host.
        filesystem.rename_host("srv-web-03", config.ssh.hostname);
        // The same for the machine-id: the shipped filesystem carries the
        // showcase sensor's, and a collection sensor presents its own.
        filesystem.replace_text(arapuca::core::PersonaConfig{}.machine_id,
                                config.persona.machine_id);
        arapuca::core::log().info("loaded {} credentials and {} filesystem nodes",
                                  credentials.size(),
                                  filesystem.node_count());

        // One count of failed logins per address for SSH and Telnet, so a
        // brute forcer alternating between the ports reaches the threshold.
        arapuca::ssh::AttemptTracker shared_attempts(
            credentials.accept_after_failures(), arapuca::ssh::AttemptTracker::kDefaultMaxTracked);

        // The personas' shared memory: boot epochs, the HTTP access
        // counter, last logins and a curated handful of /tmp files, in
        // the state directory that already holds the host key. Without
        // it a restart travelled back in time.
        auto persona_state = std::make_shared<arapuca::core::PersonaState>(
            config.ssh.host_key.parent_path() / "persona-state.txt");

        arapuca::ssh::SshDependencies ssh_deps;
        ssh_deps.attempts = &shared_attempts;
        ssh_deps.config = &config;
        ssh_deps.bus = &bus;
        ssh_deps.registry = &registry;
        ssh_deps.auth = &credentials;
        ssh_deps.filesystem = &filesystem;
        ssh_deps.mitre = &mitre;
        ssh_deps.geo = &geo;
        // Queued, never fetched here. A download that hangs must not hold a
        // session thread, because an attacker can measure that.
        ssh_deps.on_capture = admit_capture;
        ssh_deps.persona_state = persona_state;

        arapuca::ssh::SshService ssh(std::move(ssh_deps));
        if (config.ssh.enabled) {
            ssh.start();
        }

        // --- Telnet --------------------------------------------------------
        // A BusyBox persona, for the IoT botnets that only ever knock on 23.
        // It shares the capture engine with SSH: a URL is a URL, whether a bot
        // typed wget over SSH or tftp over Telnet.
        const auto telnet_registry = arapuca::telnet::busybox_registry();
        arapuca::ssh::AuthPolicy telnet_credentials = credentials;
        arapuca::ssh::Vfs telnet_filesystem = filesystem;
        if (config.telnet.enabled) {
            telnet_credentials =
                arapuca::ssh::AuthPolicy::from_file(config.telnet.credentials_file);
            telnet_filesystem = arapuca::ssh::Vfs::from_file(config.telnet.filesystem_file);
        }

        arapuca::telnet::TelnetDependencies telnet_deps;
        telnet_deps.config = &config;
        telnet_deps.bus = &bus;
        telnet_deps.registry = &telnet_registry;
        telnet_deps.auth = &telnet_credentials;
        // Shared only when both files ask for the same threshold. With two
        // different thresholds there is no single count that honours both,
        // so each service keeps its own, as before.
        telnet_deps.attempts = telnet_attempts(credentials, telnet_credentials, shared_attempts);
        telnet_deps.filesystem = &telnet_filesystem;
        telnet_deps.mitre = &mitre;
        telnet_deps.geo = &geo;
        telnet_deps.on_capture = admit_capture;
        telnet_deps.persona_state = persona_state;

        arapuca::telnet::TelnetService telnet(std::move(telnet_deps));
        if (config.telnet.enabled) {
            telnet.start();
        }

        // --- HTTP ----------------------------------------------------------
        arapuca::http::HttpDependencies http_deps;
        http_deps.config = &config;
        http_deps.bus = &bus;
        http_deps.mitre = &mitre;
        http_deps.geo = &geo;
        http_deps.persona_state = persona_state;

        arapuca::http::HttpService http(http_deps);
        if (config.http.enabled) {
            http.start();
        }

        // Waits for the shutdown signal; the handlers were installed first.
        wait_for_shutdown(bus, config, *file_sink_ptr, capture, http, ssh, telnet);

        arapuca::core::log().info("shutting down");

        // One deadline for the whole shutdown, so a stop that overruns its
        // own bound cannot stretch the teardown without limit. Each stop is
        // bounded on its own; the deadline only bites when one of them
        // spends more than its budget, and the stops it skips run again,
        // bounded, from the destructors at scope exit.
        const auto shutdown_deadline =
            std::chrono::steady_clock::now() +
            std::chrono::seconds{arapuca::limits::kShutdownDeadlineSeconds};
        stop_before_deadline(shutdown_deadline, "HTTP", [&http] { http.stop(); });
        stop_before_deadline(shutdown_deadline, "Telnet", [&telnet] { telnet.stop(); });
        stop_before_deadline(shutdown_deadline, "SSH", [&ssh] { ssh.stop(); });
        stop_before_deadline(shutdown_deadline, "capture", [&capture] { capture.stop(); });
        // Run the guard now rather than at scope exit, so everything queued
        // is on disk before the stop event is built: the stop event's
        // counters used to be read before this drain, so they were a
        // snapshot from before the last events reached the disk. Resetting
        // leaves the guard empty, so it does not run a second time.
        writer_guard.reset();

        // Written straight to the sink, not through the bus: the bus is
        // closed by the drain above, so a publish here would be refused.
        // The writer thread is joined, and JsonlFileSink::write takes its
        // own lock, so this is still the only writer.
        sink.write(make_lifecycle_event(
            bus, config, "stop", file_sink_ptr, capture.dropped(), &http, &ssh, &telnet));
        sink.flush();

        arapuca::core::log().info("wrote {} events, dropped {}, write failures {}",
                                  file_sink_ptr->written(),
                                  bus.dropped(),
                                  file_sink_ptr->write_failures());
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "arapuca failed to start: " << error.what() << "\n";
        return 1;
    }
}
