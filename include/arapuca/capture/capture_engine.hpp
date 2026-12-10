// The worker that turns "an attacker typed wget" into a quarantined sample.
//
// It runs on its own thread with a bounded queue, and that separation is a
// security property rather than a performance one: a download that hangs for
// thirty seconds must not hold a session thread, because an attacker who can
// make the fake shell stall can measure it, and a honeypot that behaves
// differently from a real machine under load is a honeypot that got noticed.
//
// The pipeline is: refuse obvious nonsense, fetch with the isolated
// downloader, hash, quarantine, then look the hash up on VirusTotal. Every
// stage can fail, and every failure is an event. The lookup runs on a
// second worker with its own bounded queue, so a VirusTotal call that takes
// its whole timeout never holds the next download.
#pragma once

#include <arapuca/capture/downloader.hpp>
#include <arapuca/capture/quarantine.hpp>
#include <arapuca/capture/virustotal.hpp>
#include <arapuca/core/config.hpp>
#include <arapuca/core/event_bus.hpp>
#include <arapuca/core/limits.hpp>
#include <arapuca/enrich/geoip.hpp>
#include <arapuca/enrich/mitre_mapper.hpp>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <deque>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <thread>

namespace arapuca::capture {

struct CaptureJob {
    std::string url;
    std::string session_id;
    std::string source_ip;
    std::uint16_t source_port = 0;
    std::uint16_t local_port = 0;
    std::optional<core::Geo> geo;
};

/// A stored sample waiting for its VirusTotal lookup, with the session it
/// came from so the lookup event carries the same envelope. `mitre` is the
/// technique of the download that produced the sample, when the download
/// event carried one; process() copies it from there.
struct VtJob {
    std::string sha256;
    CaptureJob origin;
    std::optional<core::Mitre> mitre = std::nullopt;
};

class CaptureEngine {
public:
    static constexpr std::size_t kQueueCapacity = limits::kCaptureQueueCapacity;

    CaptureEngine(const core::Config& config,
                  core::EventBus& bus,
                  const enrich::MitreMapper& mitre,
                  std::size_t queue_capacity = kQueueCapacity);
    CaptureEngine(const CaptureEngine&) = delete;
    CaptureEngine& operator=(const CaptureEngine&) = delete;
    CaptureEngine(CaptureEngine&&) = delete;
    CaptureEngine& operator=(CaptureEngine&&) = delete;
    ~CaptureEngine();

    void start();
    void stop();

    /// Queue a URL. Never blocks and never fails loudly: a full queue drops
    /// the job and counts it, the same way the event bus does.
    bool submit(CaptureJob job);

    [[nodiscard]] std::size_t queued() const;

    [[nodiscard]] std::uint64_t dropped() const {
        return dropped_;
    }

    [[nodiscard]] std::uint64_t processed() const {
        return processed_;
    }

    /// Replace the VirusTotal client, before start(). Tests use it to put in
    /// a lookup they control; null disables lookups.
    void set_hash_lookup(std::unique_ptr<HashLookup> lookup) {
        virustotal_ = std::move(lookup);
    }

    /// Hand a stored sample to the lookup worker. A full queue or a stopped
    /// engine publishes the lookup event at once with the reason. process()
    /// calls it after a sample is quarantined.
    void request_lookup(VtJob job);

    /// How long stop() lets queued jobs run. Tests shorten it.
    void set_drain_budget(std::chrono::milliseconds budget) {
        drain_budget_ = budget;
    }

    /// Longest queue. A session loop could otherwise enqueue faster than the
    /// worker drains.
private:
    void worker_loop();
    void lookup_loop();
    void process(const CaptureJob& job);
    void publish_lookup(const VtJob& job, const VtReport& report);

    const core::Config* config_;
    core::EventBus* bus_;
    const enrich::MitreMapper* mitre_;
    const std::size_t queue_capacity_;

    Downloader downloader_;
    std::unique_ptr<Quarantine> quarantine_;
    std::unique_ptr<HashLookup> virustotal_;

    mutable std::mutex mutex_;
    std::condition_variable work_;
    std::condition_variable drained_;
    bool worker_done_ = false;
    bool lookup_done_ = false;
    // True while the lookup worker takes work. Guarded by mutex_.
    bool lookup_open_ = false;
    // Lookups run on their own thread: a VirusTotal call can take its whole
    // timeout, and a download queued behind it should not wait.
    std::condition_variable lookup_work_;
    std::deque<VtJob> lookup_queue_;
    std::thread lookup_worker_;
    std::atomic<bool> cancel_{false};
    std::chrono::milliseconds drain_budget_{std::chrono::seconds(limits::kCaptureDrainSeconds)};
    std::deque<CaptureJob> queue_;
    std::thread worker_;
    std::atomic<bool> running_{false};
    std::atomic<std::uint64_t> dropped_{0};
    std::atomic<std::uint64_t> processed_{0};
};

}  // namespace arapuca::capture
