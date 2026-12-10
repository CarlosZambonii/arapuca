#include <arapuca/capture/capture_engine.hpp>
#include <arapuca/capture/hashing.hpp>
#include <arapuca/core/ids.hpp>
#include <arapuca/core/limits.hpp>
#include <arapuca/core/logging.hpp>
#include <arapuca/util/redaction.hpp>

#include <chrono>
#include <utility>

namespace arapuca::capture {
namespace {

using core::Event;
using core::EventType;

std::string name_from_url(const std::string& url) {
    const auto slash = url.find_last_of('/');
    std::string name = slash == std::string::npos ? url : url.substr(slash + 1);
    const auto query = name.find_first_of("?#");
    if (query != std::string::npos) {
        name.erase(query);
    }
    return name.empty() ? "index" : name;
}

}  // namespace

CaptureEngine::CaptureEngine(const core::Config& config,
                             core::EventBus& bus,
                             const enrich::MitreMapper& mitre,
                             std::size_t queue_capacity)
    : config_(&config),
      bus_(&bus),
      mitre_(&mitre),
      queue_capacity_(queue_capacity),
      downloader_(DownloadLimits{config.capture.max_sample_bytes,
                                 limits::kDownloadTimeoutSeconds,
                                 limits::kConnectTimeoutSeconds,
                                 limits::kMaxRedirects}) {
    if (config.capture.enabled) {
        QuarantineConfig quarantine_config;
        quarantine_config.directory = config.capture.quarantine_dir;
        quarantine_config.password = config.capture.zip_password;
        quarantine_config.max_total_bytes = config.capture.quarantine_max_total_bytes;
        quarantine_config.max_files = config.capture.quarantine_max_files;
        quarantine_ = std::make_unique<Quarantine>(std::move(quarantine_config));
        // A cap lowered in the configuration takes effect now rather than
        // waiting for the next sample to arrive.
        (void)quarantine_->enforce_limits();
    }

    if (config.capture.virustotal_enabled && !config.virustotal_api_key.empty()) {
        VirusTotalConfig vt;
        vt.api_key = config.virustotal_api_key;
        vt.requests_per_minute = config.capture.vt_requests_per_minute;
        vt.requests_per_day = config.capture.vt_requests_per_day;
        vt.state_file = config.capture.quarantine_dir / ".virustotal-budget.json";
        virustotal_ = std::make_unique<VirusTotalClient>(std::move(vt));
    }
}

CaptureEngine::~CaptureEngine() {
    stop();
}

void CaptureEngine::start() {
    if (!config_->capture.enabled || running_.exchange(true)) {
        return;
    }
    cancel_ = false;
    {
        const std::lock_guard lock(mutex_);
        worker_done_ = false;
        lookup_done_ = false;
        lookup_open_ = true;
    }
    try {
        worker_ = std::thread([this] { worker_loop(); });
    } catch (...) {
        // No thread, no worker: leave the engine stopped, so submit() refuses
        // instead of queueing for nobody and a later start() can try again.
        running_ = false;
        throw;
    }
    try {
        lookup_worker_ = std::thread([this] { lookup_loop(); });
    } catch (...) {
        // The download worker exits once it sees the engine stopped.
        {
            const std::lock_guard lock(mutex_);
            running_ = false;
        }
        work_.notify_all();
        worker_.join();
        throw;
    }
}

void CaptureEngine::stop() {
    {
        const std::lock_guard lock(mutex_);
        if (!running_.exchange(false)) {
            return;
        }
    }
    work_.notify_all();
    lookup_work_.notify_all();
    if (!worker_.joinable()) {
        return;
    }
    std::deque<VtJob> unlooked;
    {
        std::unique_lock lock(mutex_);
        if (!drained_.wait_for(
                lock, drain_budget_, [this] { return worker_done_ && lookup_done_; })) {
            const auto abandoned = queue_.size();
            core::log().warn(
                "capture drain budget spent, dropping {} queued job(s) and {} "
                "lookup(s)",
                abandoned,
                lookup_queue_.size());
            dropped_ += abandoned;
            queue_.clear();
            unlooked.swap(lookup_queue_);
            lookup_open_ = false;
            cancel_ = true;
        }
    }
    lookup_work_.notify_all();
    worker_.join();
    if (lookup_worker_.joinable()) {
        lookup_worker_.join();
    }
    // A stored sample keeps its lookup event even when shutdown cut it.
    for (const auto& job : unlooked) {
        VtReport report;
        report.status = VtStatus::Error;
        report.error = "not looked up: the honeypot was stopping";
        publish_lookup(job, report);
    }
}

bool CaptureEngine::submit(CaptureJob job) {
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        if (!running_) {
            return false;
        }
        if (queue_.size() >= queue_capacity_) {
            ++dropped_;
            return false;
        }
        queue_.push_back(std::move(job));
    }
    work_.notify_one();
    return true;
}

std::size_t CaptureEngine::queued() const {
    const std::lock_guard<std::mutex> lock(mutex_);
    return queue_.size();
}

void CaptureEngine::worker_loop() {
    for (;;) {
        CaptureJob job;
        {
            std::unique_lock<std::mutex> lock(mutex_);
            work_.wait(lock, [this] { return !queue_.empty() || !running_; });
            if (queue_.empty()) {
                worker_done_ = true;
                drained_.notify_all();
                lookup_work_.notify_all();
                return;
            }
            job = std::move(queue_.front());
            queue_.pop_front();
        }

        try {
            process(job);
        } catch (const std::exception& error) {
            core::log().warn("capture of {} failed: {}", util::redact_url(job.url), error.what());
        }
        ++processed_;
    }
}

void CaptureEngine::process(const CaptureJob& job) {
    Event event = Event::make(EventType::CaptureDownload, config_->sensor_name);
    event.session_id = job.session_id;
    event.src_ip = job.source_ip;
    event.src_port = job.source_port;
    event.dst_port = job.local_port;
    event.geo = job.geo;
    const std::string public_url =
        util::sanitize(util::redact_url(job.url), limits::kMaxCaptureUrl).text;
    event.detail["url"] = public_url;

    const DownloadResult download = downloader_.fetch(job.url, &cancel_);
    event.detail["outcome"] = std::string(to_string(download.outcome));
    event.detail["http_status"] = download.http_status;
    if (download.tls_unverified) {
        event.detail["tls_unverified"] = true;
    }
    if (!download.content_type.empty()) {
        event.detail["content_type"] =
            util::sanitize(download.content_type, limits::kMaxCaptureContentType).text;
    }
    if (!download.final_url.empty() && download.final_url != job.url) {
        event.detail["final_url"] =
            util::sanitize(util::redact_url(download.final_url), limits::kMaxCaptureUrl).text;
    }

    if (download.outcome == DownloadOutcome::BlockedAddress) {
        // The most interesting failure there is. An attacker aiming at
        // 169.254.169.254 was trying to make the honeypot fetch its own cloud
        // credentials, and that attempt is worth more than most samples.
        event.detail["blocked_range"] = std::string(to_string(download.blocked));
        event.detail["error"] = download.error;
        (void)bus_->publish(std::move(event));
        core::log().warn("refused a capture of {}: {}", util::redact_url(job.url), download.error);
        return;
    }

    // Recorded on the failure path too: a partial body is still a size, and
    // a failed download with no size at all reads as a download that never
    // started. Only the blocked address above has no body to measure.
    event.detail["size_bytes"] = download.body.size();

    if (!download.ok()) {
        if (!download.error.empty()) {
            event.detail["error"] = util::sanitize(download.error, 512).text;
        }
        (void)bus_->publish(std::move(event));
        return;
    }

    // The technique is attached only once a tool actually arrived. A
    // blocked or failed download transferred nothing, so it is not an
    // ingress tool transfer, even though the rule itself matches any URL
    // (config/mitre.yaml).
    event.mitre = mitre_->match(EventType::CaptureDownload, job.url);

    if (quarantine_ == nullptr) {
        event.detail["quarantined"] = false;
        (void)bus_->publish(std::move(event));
        return;
    }

    const StoreResult stored = quarantine_->store(download.body,
                                                  name_from_url(util::redact_url(job.url)),
                                                  SampleOrigin{config_->sensor_name,
                                                               job.session_id,
                                                               job.source_ip,
                                                               public_url,
                                                               download.tls_unverified});
    event.detail["sha256"] = stored.sha256;
    event.detail["md5"] = stored.md5;
    event.detail["quarantined"] = stored.stored;
    event.detail["duplicate"] = stored.duplicate;
    event.detail["stored_bytes"] = stored.stored_bytes;
    if (stored.evicted > 0) {
        event.detail["evicted"] = stored.evicted;
    }
    if (!stored.error.empty()) {
        event.detail["error"] = stored.error;
    }
    if (stored.stored && !stored.duplicate) {
        event.detail["quarantine_path"] = stored.path.filename().string();
    }

    const std::string sha256 = stored.sha256;
    // Captured before the publish moves the event away: the lookup names
    // what was downloaded, not just its hash.
    const std::optional<core::Mitre> download_mitre = event.mitre;
    (void)bus_->publish(std::move(event));
    if (sha256.empty()) {
        return;
    }

    // Every stored sample gets a vt_lookup event, so the two always pair up,
    // and one that was not looked up says why. A duplicate was looked up the
    // first time, and the free tier is too small to spend twice on one hash.
    VtJob lookup{sha256, job, download_mitre};
    if (virustotal_ == nullptr) {
        VtReport report;
        report.status = VtStatus::Disabled;
        publish_lookup(lookup, report);
    } else if (stored.duplicate) {
        VtReport report;
        report.status = VtStatus::Duplicate;
        publish_lookup(lookup, report);
    } else {
        request_lookup(std::move(lookup));
    }
}

void CaptureEngine::request_lookup(VtJob job) {
    VtReport report;
    {
        const std::lock_guard lock(mutex_);
        if (!lookup_open_) {
            report.status = VtStatus::Error;
            report.error = "not looked up: the honeypot was stopping";
        } else if (lookup_queue_.size() >= limits::kVtQueueCapacity) {
            report.status = VtStatus::RateLimited;
            report.error = "not looked up: the lookup queue was full";
        } else {
            lookup_queue_.push_back(std::move(job));
            lookup_work_.notify_one();
            return;
        }
    }
    publish_lookup(job, report);
}

void CaptureEngine::lookup_loop() {
    for (;;) {
        VtJob job;
        {
            std::unique_lock lock(mutex_);
            // Runs until the download worker has finished, since that worker
            // can still hand it work, and the queue is empty.
            lookup_work_.wait(lock, [this] { return !lookup_queue_.empty() || worker_done_; });
            if (lookup_queue_.empty()) {
                lookup_done_ = true;
                lookup_open_ = false;
                drained_.notify_all();
                return;
            }
            job = std::move(lookup_queue_.front());
            lookup_queue_.pop_front();
        }
        VtReport report;
        report.status = VtStatus::Disabled;
        try {
            if (virustotal_ != nullptr) {
                report = virustotal_->lookup(job.sha256, &cancel_);
            }
        } catch (const std::exception& error) {
            report.status = VtStatus::Error;
            report.error = error.what();
        }
        publish_lookup(job, report);
    }
}

void CaptureEngine::publish_lookup(const VtJob& job, const VtReport& report) {
    Event vt_event = Event::make(EventType::CaptureVtLookup, config_->sensor_name);
    vt_event.session_id = job.origin.session_id;
    vt_event.src_ip = job.origin.source_ip;
    vt_event.src_port = job.origin.source_port;
    vt_event.dst_port = job.origin.local_port;
    vt_event.geo = job.origin.geo;
    vt_event.mitre = job.mitre;
    vt_event.detail = {{"sha256", job.sha256},
                       {"vt_status", std::string(to_string(report.status))},
                       {"vt_detections", report.detections},
                       {"vt_total_engines", report.total_engines}};
    if (!report.popular_label.empty()) {
        vt_event.detail["vt_popular_label"] = report.popular_label;
    }
    if (!report.first_seen.empty()) {
        vt_event.detail["vt_first_seen"] = report.first_seen;
    }
    if (!report.error.empty()) {
        vt_event.detail["error"] = util::sanitize(report.error, 512).text;
    }
    (void)bus_->publish(std::move(vt_event));
}

}  // namespace arapuca::capture
