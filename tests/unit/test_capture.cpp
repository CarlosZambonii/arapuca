#include <arapuca/capture/capture_engine.hpp>
#include <arapuca/capture/downloader.hpp>
#include <arapuca/capture/hashing.hpp>
#include <arapuca/capture/quarantine.hpp>
#include <arapuca/capture/virustotal.hpp>

#include "../support/read_file.hpp"

#include <curl/curl.h>

#include <gtest/gtest.h>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <filesystem>
#include <fstream>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace {

using arapuca::capture::digests_of;
using arapuca::capture::Downloader;
using arapuca::capture::DownloadOutcome;
using arapuca::capture::md5_hex;
using arapuca::capture::parse_file_report;
using arapuca::capture::Quarantine;
using arapuca::capture::QuarantineConfig;
using arapuca::capture::RateLimiter;
using arapuca::capture::sha256_hex;
using arapuca::capture::VtStatus;

arapuca::capture::CaptureJob job_for(std::string url) {
    arapuca::capture::CaptureJob job;
    job.url = std::move(url);
    return job;
}

// --- hashing --------------------------------------------------------------

TEST(Hashing, KnownVectors) {
    EXPECT_EQ("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", sha256_hex(""));
    EXPECT_EQ("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
              sha256_hex("abc"));
    EXPECT_EQ("d41d8cd98f00b204e9800998ecf8427e", md5_hex(""));
    EXPECT_EQ("900150983cd24fb0d6963f7d28e17f72", md5_hex("abc"));
}

TEST(Hashing, DigestsCarryTheSize) {
    const auto digests = digests_of("hello");
    EXPECT_EQ(5U, digests.bytes);
    EXPECT_EQ(64U, digests.sha256.size());
    EXPECT_EQ(32U, digests.md5.size());
}

TEST(Hashing, HandlesBinaryAndLargeInput) {
    const std::string binary("\x00\xFF\xFE\x01", 4);
    EXPECT_EQ(64U, sha256_hex(binary).size());
    EXPECT_EQ(64U, sha256_hex(std::string(5UL * 1024 * 1024, 'A')).size());
}

// --- downloader -----------------------------------------------------------

TEST(Downloader, OnlyHttpAndHttpsAreAccepted) {
    EXPECT_TRUE(Downloader::scheme_allowed("http://example.invalid/x"));
    EXPECT_TRUE(Downloader::scheme_allowed("HTTPS://example.invalid/x"));

    for (const auto* url : {"file:///etc/passwd",
                            "ftp://host/x",
                            "gopher://host/",
                            "dict://host:11211/",
                            "ldap://host/",
                            "/etc/passwd",
                            ""}) {
        EXPECT_FALSE(Downloader::scheme_allowed(url)) << url;
    }
}

TEST(Downloader, RefusedSchemeNeverConnects) {
    const Downloader downloader;
    const auto result = downloader.fetch("file:///etc/passwd");
    EXPECT_EQ(DownloadOutcome::BadScheme, result.outcome);
    EXPECT_TRUE(result.body.empty());
}

// The control that matters. Nothing is mocked: the address really is refused
// at connect time, by the same callback the live path uses.
TEST(Downloader, CloudMetadataIsRefusedAtConnectTime) {
    const Downloader downloader;
    const auto result = downloader.fetch("http://169.254.169.254/opc/v2/instance/");
    EXPECT_EQ(DownloadOutcome::BlockedAddress, result.outcome);
    EXPECT_EQ(arapuca::capture::AddressVerdict::LinkLocal, result.blocked);
    EXPECT_TRUE(result.body.empty());
}

TEST(Downloader, LoopbackAndPrivateAreRefusedAtConnectTime) {
    const Downloader downloader;
    for (const auto* url :
         {"http://127.0.0.1/", "http://10.0.0.1/", "http://192.168.1.1/", "http://[::1]/"}) {
        const auto result = downloader.fetch(url);
        EXPECT_EQ(DownloadOutcome::BlockedAddress, result.outcome) << url;
        EXPECT_TRUE(result.body.empty()) << url;
    }
}

TEST(Downloader, OutcomeNamesAreStableForTheSchema) {
    EXPECT_EQ("ok", std::string(arapuca::capture::to_string(DownloadOutcome::Ok)));
    EXPECT_EQ("blocked_address",
              std::string(arapuca::capture::to_string(DownloadOutcome::BlockedAddress)));
    EXPECT_EQ("too_large", std::string(arapuca::capture::to_string(DownloadOutcome::TooLarge)));
}

TEST(Downloader, OnlyCertificateVerificationFailureMarksTlsRetryUnverified) {
    arapuca::capture::DownloadResult certificate_failure;
    EXPECT_TRUE(arapuca::capture::detail::mark_tls_unverified_for_retry(
        certificate_failure, CURLE_PEER_FAILED_VERIFICATION));
    EXPECT_TRUE(certificate_failure.tls_unverified);

    arapuca::capture::DownloadResult timeout;
    EXPECT_FALSE(
        arapuca::capture::detail::mark_tls_unverified_for_retry(timeout, CURLE_OPERATION_TIMEDOUT));
    EXPECT_FALSE(timeout.tls_unverified);
}

// --- quarantine -----------------------------------------------------------

class QuarantineTest : public ::testing::Test {
protected:
    void SetUp() override {
        dir_ = std::filesystem::temp_directory_path() /
               ("arapuca-quarantine-" +
                std::string(::testing::UnitTest::GetInstance()->current_test_info()->name()));
        std::filesystem::remove_all(dir_);
    }

    void TearDown() override {
        std::filesystem::remove_all(dir_);
    }

    QuarantineConfig config() {
        QuarantineConfig config;
        config.directory = dir_;
        config.password = "infected";
        return config;
    }

    std::filesystem::path dir_;
};

TEST_F(QuarantineTest, CaptureStopDrainsAcceptedJobs) {
    arapuca::core::Config settings;
    settings.capture.enabled = true;
    settings.capture.quarantine_dir = dir_;
    arapuca::core::EventBus bus(16);
    const arapuca::enrich::MitreMapper mitre;
    arapuca::capture::CaptureEngine engine(settings, bus, mitre);

    EXPECT_FALSE(engine.submit(job_for("file:///dev/null")));
    engine.start();
    for (int i = 0; i < 8; ++i) {
        ASSERT_TRUE(engine.submit(job_for("file:///dev/null")));
    }
    engine.stop();
    EXPECT_EQ(8U, engine.processed());
    EXPECT_EQ(0U, engine.queued());
    EXPECT_FALSE(engine.submit(job_for("file:///dev/null")));
}

TEST_F(QuarantineTest, CaptureStopDropsWhatTheDrainBudgetCannotCover) {
    arapuca::core::Config settings;
    settings.capture.enabled = true;
    settings.capture.quarantine_dir = dir_;
    arapuca::core::EventBus bus(512);
    const arapuca::enrich::MitreMapper mitre;
    arapuca::capture::CaptureEngine engine(settings, bus, mitre);
    engine.set_drain_budget(std::chrono::milliseconds(0));

    engine.start();
    constexpr std::uint64_t kJobs = 200;
    for (std::uint64_t i = 0; i < kJobs; ++i) {
        ASSERT_TRUE(engine.submit(job_for("file:///dev/null")));
    }
    engine.stop();
    EXPECT_EQ(0U, engine.queued());
    EXPECT_EQ(kJobs, engine.processed() + engine.dropped());
}

namespace {

/// A lookup that holds every caller until released, or until cancelled.
class GatedLookup final : public arapuca::capture::HashLookup {
public:
    arapuca::capture::VtReport lookup(const std::string& /*sha256*/,
                                      const std::atomic<bool>* cancel) override {
        std::unique_lock lock(mutex_);
        ++started_;
        changed_.notify_all();
        // Polled, as the real client's progress callback polls it: nothing
        // signals this condition variable when the engine cancels.
        while (!open_ && (cancel == nullptr || !cancel->load())) {
            changed_.wait_for(lock, std::chrono::milliseconds(5));
        }
        arapuca::capture::VtReport report;
        report.status = open_ ? VtStatus::NotFound : VtStatus::Error;
        return report;
    }

    void open() {
        const std::lock_guard lock(mutex_);
        open_ = true;
        changed_.notify_all();
    }

    bool wait_started(int count) {
        std::unique_lock lock(mutex_);
        return changed_.wait_for(lock, std::chrono::seconds(5), [&] { return started_ >= count; });
    }

private:
    std::mutex mutex_;
    std::condition_variable changed_;
    bool open_ = false;
    int started_ = 0;
};

std::vector<arapuca::core::Event> lookups_in(arapuca::core::EventBus& bus) {
    std::vector<arapuca::core::Event> all;
    std::vector<arapuca::core::Event> batch;
    while (bus.consume(batch, 1024, std::chrono::milliseconds(0)) > 0) {
        for (auto& event : batch) {
            if (event.type == arapuca::core::EventType::CaptureVtLookup) {
                all.push_back(std::move(event));
            }
        }
        batch.clear();
    }
    return all;
}

}  // namespace

// A VirusTotal call can take its whole timeout. It ran on the download
// worker, so every capture queued behind it waited too.
TEST_F(QuarantineTest, ASlowLookupDoesNotHoldTheNextDownload) {
    arapuca::core::Config settings;
    settings.capture.enabled = true;
    settings.capture.quarantine_dir = dir_;
    arapuca::core::EventBus bus(4096);
    const arapuca::enrich::MitreMapper mitre;
    arapuca::capture::CaptureEngine engine(settings, bus, mitre);
    auto gate = std::make_unique<GatedLookup>();
    auto* gated = gate.get();
    engine.set_hash_lookup(std::move(gate));
    engine.start();

    engine.request_lookup({std::string(64, 'a'), job_for("http://example.invalid/a")});
    ASSERT_TRUE(gated->wait_started(1));
    ASSERT_TRUE(engine.submit(job_for("file:///dev/null")));
    const auto until = std::chrono::steady_clock::now() + std::chrono::seconds(5);
    while (engine.processed() == 0 && std::chrono::steady_clock::now() < until) {
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    EXPECT_EQ(1U, engine.processed()) << "the download waited for the lookup";

    gated->open();
    engine.stop();
    const auto lookups = lookups_in(bus);
    ASSERT_EQ(1U, lookups.size());
    EXPECT_EQ("not_found", lookups[0].detail.at("vt_status").get<std::string>());
}

// Every stored sample keeps its lookup event: past the queue, and when the
// drain budget cuts the lookups at shutdown.
TEST_F(QuarantineTest, EveryLookupRequestGetsItsEvent) {
    arapuca::core::Config settings;
    settings.capture.enabled = true;
    settings.capture.quarantine_dir = dir_;
    arapuca::core::EventBus bus(4096);
    const arapuca::enrich::MitreMapper mitre;
    arapuca::capture::CaptureEngine engine(settings, bus, mitre);
    auto gate = std::make_unique<GatedLookup>();
    auto* gated = gate.get();
    engine.set_hash_lookup(std::move(gate));
    engine.set_drain_budget(std::chrono::milliseconds(0));
    engine.start();

    const std::size_t requests = arapuca::limits::kVtQueueCapacity + 6;
    for (std::size_t i = 0; i < requests; ++i) {
        engine.request_lookup({std::string(64, 'b'), job_for("http://example.invalid/b")});
        if (i == 0) {
            ASSERT_TRUE(gated->wait_started(1));
        }
    }
    engine.stop();
    engine.request_lookup({std::string(64, 'c'), job_for("http://example.invalid/c")});

    const auto lookups = lookups_in(bus);
    ASSERT_EQ(requests + 1, lookups.size());
    std::size_t full = 0;
    std::size_t stopping = 0;
    for (const auto& event : lookups) {
        const auto error = event.detail.value("error", std::string());
        full += error.find("queue was full") != std::string::npos ? 1U : 0U;
        stopping += error.find("was stopping") != std::string::npos ? 1U : 0U;
    }
    EXPECT_EQ(5U, full);
    EXPECT_EQ(arapuca::limits::kVtQueueCapacity + 1, stopping);
}

TEST(Downloader, CancelledFetchReturnsWithoutConnecting) {
    const Downloader downloader;
    const std::atomic<bool> cancel{true};
    const auto result = downloader.fetch("http://example.invalid/sample", &cancel);
    EXPECT_EQ(DownloadOutcome::Cancelled, result.outcome);
    EXPECT_EQ("cancelled", arapuca::capture::to_string(result.outcome));
    EXPECT_EQ("cancelled at shutdown", result.error);
}

TEST_F(QuarantineTest, CaptureQueueDropsAreCounted) {
    arapuca::core::Config settings;
    settings.capture.enabled = true;
    settings.capture.quarantine_dir = dir_;
    arapuca::core::EventBus bus(16);
    const arapuca::enrich::MitreMapper mitre;
    arapuca::capture::CaptureEngine engine(settings, bus, mitre, 0);

    engine.start();
    EXPECT_FALSE(engine.submit(job_for("http://example.invalid/sample")));
    EXPECT_EQ(1U, engine.dropped());
    engine.stop();
}

TEST_F(QuarantineTest, StoresASample) {
    Quarantine quarantine(config());
    const auto result = quarantine.store("malicious bytes", "bot.sh");

    EXPECT_TRUE(result.stored);
    EXPECT_FALSE(result.duplicate);
    EXPECT_EQ(sha256_hex("malicious bytes"), result.sha256);
    EXPECT_TRUE(std::filesystem::exists(result.path));
    EXPECT_EQ(1U, quarantine.count());
}

// The file name is the hash, which makes the quarantine content addressed and
// the dedup trivial.
TEST_F(QuarantineTest, FileIsNamedAfterTheHash) {
    Quarantine quarantine(config());
    const auto result = quarantine.store("x", "whatever.bin");
    EXPECT_EQ(result.sha256 + ".zip", result.path.filename().string());
}

// Safety invariant S3: a sample is never executable, and never writable.
TEST_F(QuarantineTest, StoredSampleIsReadOnlyAndNotExecutable) {
    Quarantine quarantine(config());
    const auto result = quarantine.store("payload", "x.elf");

    const auto permissions = std::filesystem::status(result.path).permissions();
    using std::filesystem::perms;
    EXPECT_EQ(perms::none, (permissions & perms::owner_exec));
    EXPECT_EQ(perms::none, (permissions & perms::group_exec));
    EXPECT_EQ(perms::none, (permissions & perms::others_exec));
    EXPECT_EQ(perms::none, (permissions & perms::owner_write));
}

TEST_F(QuarantineTest, ArchiveIsAZipAndIsEncrypted) {
    Quarantine quarantine(config());
    const auto result = quarantine.store("secret payload bytes", "x.bin");

    const std::string content = arapuca::testing::read_whole_file(result.path);

    ASSERT_GE(content.size(), 4U);
    EXPECT_EQ("PK\x03\x04", content.substr(0, 4));
    // The payload must not be readable in the archive. That is the whole
    // reason for the password: antivirus on an analyst's machine deletes a
    // bare sample on sight.
    EXPECT_EQ(std::string::npos, content.find("secret payload bytes"));
    EXPECT_EQ(std::string::npos, content.find("password: infected"));
}

TEST_F(QuarantineTest, SidecarMetadataIsWritten) {
    Quarantine quarantine(config());
    const auto result = quarantine.store("data", "original-name.sh");

    const auto sidecar = result.path.string() + ".json";
    ASSERT_TRUE(std::filesystem::exists(sidecar));

    std::ifstream file(sidecar);
    nlohmann::json metadata;
    file >> metadata;
    EXPECT_EQ(result.sha256, metadata.at("sha256").get<std::string>());
    EXPECT_EQ("original-name.sh", metadata.at("original_name").get<std::string>());
    EXPECT_FALSE(metadata.contains("zip_password"));
}

TEST_F(QuarantineTest, ReopeningMigratesLegacyMetadataWithoutChangingEncryptedEntries) {
    Quarantine quarantine(config());
    const auto result = quarantine.store("sample payload", "legacy.bin");
    ASSERT_TRUE(result.stored);
    const auto original = arapuca::testing::read_whole_file(result.path);
    ASSERT_GE(original.size(), 22U);
    const auto stored_at = std::filesystem::last_write_time(result.path);
    const auto sidecar = result.path.string() + ".json";
    constexpr std::string_view kLegacyComment = "captured by arapuca, password: infected";
    auto legacy = original;
    legacy[legacy.size() - 2] = static_cast<char>(kLegacyComment.size());
    legacy += kLegacyComment;
    std::filesystem::permissions(
        result.path, std::filesystem::perms::owner_write, std::filesystem::perm_options::add);
    std::ofstream(result.path, std::ios::binary) << legacy;
    std::filesystem::permissions(result.path, std::filesystem::perms::owner_read);
    std::filesystem::last_write_time(result.path, stored_at);

    nlohmann::json metadata;
    std::ifstream(sidecar) >> metadata;
    metadata["zip_password"] = "infected";
    std::ofstream(sidecar) << metadata.dump();

    const Quarantine reopened(config());
    EXPECT_EQ(original, arapuca::testing::read_whole_file(result.path));
    EXPECT_EQ(stored_at, std::filesystem::last_write_time(result.path));
    EXPECT_EQ(std::filesystem::perms::owner_read,
              std::filesystem::status(result.path).permissions());
    nlohmann::json migrated;
    std::ifstream(sidecar) >> migrated;
    metadata.erase("zip_password");
    EXPECT_EQ(metadata, migrated);

    const Quarantine reopened_again(config());
    EXPECT_EQ(original, arapuca::testing::read_whole_file(result.path));
}

// A dropper fetched by a thousand sessions is one file and a counter.
TEST_F(QuarantineTest, ReopeningRemovesStaleStagingFilesOnly) {
    const std::string digest(64, 'a');
    const auto dir = config().directory;
    std::filesystem::create_directories(dir);
    const std::vector<std::string> stale = {
        digest + ".zip.tmp.Ab12cD", digest + ".zip.json.tmp", digest + ".zip.json.tmp.x9Y8z7"};
    const std::vector<std::string> kept = {digest + ".zip.tmp.toolong1", "notes.zip.tmp.Ab12cD"};
    for (const auto& name : stale) {
        std::ofstream(dir / name) << "partial";
    }
    for (const auto& name : kept) {
        std::ofstream(dir / name) << "other";
    }

    const Quarantine quarantine(config());

    for (const auto& name : stale) {
        EXPECT_FALSE(std::filesystem::exists(dir / name)) << name;
    }
    for (const auto& name : kept) {
        EXPECT_TRUE(std::filesystem::exists(dir / name)) << name;
    }
}

TEST_F(QuarantineTest, DuplicateIsRecognised) {
    Quarantine quarantine(config());
    const auto first = quarantine.store("same bytes", "a.sh");
    const auto second = quarantine.store("same bytes", "b.sh");

    EXPECT_FALSE(first.duplicate);
    EXPECT_TRUE(second.duplicate);
    EXPECT_EQ(first.sha256, second.sha256);
    EXPECT_EQ(1U, quarantine.count());
}

TEST_F(QuarantineTest, HoldsReportsWhatIsStored) {
    Quarantine quarantine(config());
    const auto result = quarantine.store("x", "x");
    EXPECT_TRUE(quarantine.holds(result.sha256));
    EXPECT_FALSE(quarantine.holds(std::string(64, 'a')));
}

// Retention is a safety control: an attacker in a loop must not be able to
// fill a 50 GB instance and take the honeypot down.
TEST_F(QuarantineTest, FileCountCapEvictsOldestFirst) {
    auto settings = config();
    settings.max_files = 3;
    Quarantine quarantine(std::move(settings));

    std::vector<std::string> hashes;
    for (int i = 0; i < 8; ++i) {
        const auto result = quarantine.store("sample " + std::to_string(i), "x.bin");
        hashes.push_back(result.sha256);
        // Distinct modification times, so "oldest" is well defined.
        std::this_thread::sleep_for(std::chrono::milliseconds{10});
    }

    EXPECT_LE(quarantine.count(), 3U);
    EXPECT_FALSE(quarantine.holds(hashes.front()));
    EXPECT_TRUE(quarantine.holds(hashes.back()));
}

TEST_F(QuarantineTest, TotalByteCapIsEnforced) {
    auto settings = config();
    settings.max_total_bytes = 1024;
    Quarantine quarantine(std::move(settings));

    for (int i = 0; i < 12; ++i) {
        (void)quarantine.store(std::string(2000, static_cast<char>('a' + i)), "big.bin");
        std::this_thread::sleep_for(std::chrono::milliseconds{10});
    }
    EXPECT_LE(quarantine.total_bytes(), 2048U) << "the cap must bound the directory";
}

TEST_F(QuarantineTest, EmptyDirectoryConfigIsRejected) {
    const QuarantineConfig broken;
    EXPECT_THROW({ const Quarantine quarantine(broken); }, arapuca::capture::QuarantineError);
}

// --- rate limiter ---------------------------------------------------------

TEST(RateLimiter, AllowsUpToTheMinuteBudget) {
    RateLimiter limiter(4, 500);
    const auto now = arapuca::core::Clock::now();

    EXPECT_TRUE(limiter.try_acquire(now));
    EXPECT_TRUE(limiter.try_acquire(now));
    EXPECT_TRUE(limiter.try_acquire(now));
    EXPECT_TRUE(limiter.try_acquire(now));
    EXPECT_FALSE(limiter.try_acquire(now)) << "the fifth request in a minute must be refused";
    EXPECT_EQ(4U, limiter.used_this_minute());
}

TEST(RateLimiter, TheNextMinuteStartsFresh) {
    RateLimiter limiter(2, 500);
    const auto now = arapuca::core::Clock::now();

    EXPECT_TRUE(limiter.try_acquire(now));
    EXPECT_TRUE(limiter.try_acquire(now));
    EXPECT_FALSE(limiter.try_acquire(now));
    EXPECT_TRUE(limiter.try_acquire(now + std::chrono::minutes{1}));
}

TEST(RateLimiter, TheDailyBudgetAlsoBinds) {
    RateLimiter limiter(100, 3);
    auto now = arapuca::core::TimePoint{} + std::chrono::hours{12};

    EXPECT_TRUE(limiter.try_acquire(now));
    now += std::chrono::minutes{1};
    EXPECT_TRUE(limiter.try_acquire(now));
    now += std::chrono::minutes{1};
    EXPECT_TRUE(limiter.try_acquire(now));
    now += std::chrono::minutes{1};
    EXPECT_FALSE(limiter.try_acquire(now)) << "the daily cap must hold across minutes";
}

// A crash loop must not burn the daily allowance, which is the whole reason
// the budget is on disk rather than in memory.
TEST(RateLimiter, BudgetSurvivesARestart) {
    const auto state = std::filesystem::temp_directory_path() / "arapuca-vt-budget.json";
    std::filesystem::remove(state);
    const auto now = arapuca::core::Clock::now();

    {
        RateLimiter limiter(4, 500, state);
        EXPECT_TRUE(limiter.try_acquire(now));
        EXPECT_TRUE(limiter.try_acquire(now));
    }
    {
        RateLimiter restarted(4, 500, state);
        EXPECT_EQ(2U, restarted.used_this_minute());
        EXPECT_TRUE(restarted.try_acquire(now));
        EXPECT_TRUE(restarted.try_acquire(now));
        EXPECT_FALSE(restarted.try_acquire(now));
    }
    std::filesystem::remove(state);
}

TEST(RateLimiter, CorruptStateStartsFreshRatherThanFailing) {
    const auto state = std::filesystem::temp_directory_path() / "arapuca-vt-corrupt.json";
    {
        std::ofstream out(state);
        out << "this is not json";
    }
    RateLimiter limiter(4, 500, state);
    EXPECT_EQ(0U, limiter.used_today());
    EXPECT_TRUE(limiter.try_acquire(arapuca::core::Clock::now()));
    std::filesystem::remove(state);
}

// --- VirusTotal report parsing --------------------------------------------

TEST(VirusTotalParse, RealShapedResponse) {
    const auto body = nlohmann::json::parse(R"({
      "data": {
        "id": "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f",
        "attributes": {
          "last_analysis_stats": {
            "malicious": 54, "suspicious": 2, "undetected": 10,
            "harmless": 0, "timeout": 1, "type-unsupported": 3, "failure": 0
          },
          "popular_threat_classification": {
            "suggested_threat_label": "trojan.mirai/gafgyt"
          },
          "first_submission_date": 1700000000
        }
      }
    })");

    const auto report = parse_file_report(body);
    EXPECT_EQ(VtStatus::Ok, report.status);
    EXPECT_EQ(56, report.detections) << "malicious plus suspicious";
    EXPECT_EQ(70, report.total_engines);
    EXPECT_EQ("trojan.mirai/gafgyt", report.popular_label);
    EXPECT_FALSE(report.first_seen.empty());
}

TEST(VirusTotalParse, CleanFile) {
    const auto body = nlohmann::json::parse(
        R"({"data":{"attributes":{"last_analysis_stats":{"malicious":0,"undetected":72}}}})");
    const auto report = parse_file_report(body);
    EXPECT_EQ(VtStatus::Ok, report.status);
    EXPECT_EQ(0, report.detections);
    EXPECT_EQ(72, report.total_engines);
}

TEST(VirusTotalParse, MissingOrMalformedBodyIsNotFoundNotACrash) {
    EXPECT_EQ(VtStatus::NotFound, parse_file_report(nlohmann::json::object()).status);
    EXPECT_EQ(VtStatus::NotFound, parse_file_report(nlohmann::json::array()).status);
    EXPECT_EQ(VtStatus::NotFound,
              parse_file_report(nlohmann::json::parse(R"({"data":{}})")).status);
}

TEST(VirusTotalClientTest, WithoutAKeyItIsDisabledAndNeverCalls) {
    const arapuca::capture::VirusTotalConfig config;
    arapuca::capture::VirusTotalClient client(config);
    EXPECT_FALSE(client.enabled());
    EXPECT_EQ(VtStatus::Disabled, client.lookup(std::string(64, 'a'), nullptr).status);
}

TEST(VirusTotalClientTest, NonHashInputIsRefusedWithoutARequest) {
    arapuca::capture::VirusTotalConfig config;
    config.api_key = "not-a-real-key";
    arapuca::capture::VirusTotalClient client(std::move(config));

    const auto report = client.lookup("../../etc/passwd", nullptr);
    EXPECT_EQ(VtStatus::Error, report.status);
    EXPECT_NE(std::string::npos, report.error.find("sha256"));
    // Nothing was spent on a request that could not have been valid.
    EXPECT_EQ(0U, client.limiter().used_today());
}

TEST(VirusTotalStatus, NamesAreStableForTheSchema) {
    EXPECT_EQ("ok", std::string(arapuca::capture::to_string(VtStatus::Ok)));
    EXPECT_EQ("not_found", std::string(arapuca::capture::to_string(VtStatus::NotFound)));
    EXPECT_EQ("rate_limited", std::string(arapuca::capture::to_string(VtStatus::RateLimited)));
}

// --- group 4 of the 7 December 2026 audit ---------------------------------

// A duplicate keeps the time it was first stored. Refreshing it made a
// popular dropper outlive every newer sample in the eviction order.
TEST_F(QuarantineTest, DuplicateDoesNotRejuvenateTheSample) {
    Quarantine quarantine(config());
    const auto first = quarantine.store("dropper", "a.sh");
    ASSERT_TRUE(first.stored);
    const auto old_time = std::filesystem::file_time_type::clock::now() - std::chrono::hours{1};
    std::filesystem::permissions(
        first.path, std::filesystem::perms::owner_write, std::filesystem::perm_options::add);
    std::filesystem::last_write_time(first.path, old_time);

    const auto again = quarantine.store("dropper", "b.sh");
    EXPECT_TRUE(again.duplicate);
    EXPECT_EQ(old_time, std::filesystem::last_write_time(first.path));
}

// Only <sha256>.zip regular files are samples. A link, or a zip with some
// other name, is neither counted nor evicted.
TEST_F(QuarantineTest, ScanIgnoresLinksAndForeignNames) {
    Quarantine quarantine(config());
    (void)quarantine.store("real", "r.sh");
    {
        std::ofstream other(dir_ / "notes.zip");
        other << "not a sample";
    }
    const auto target = dir_ / "outside";
    {
        std::ofstream outside(target);
        outside << "x";
    }
    std::filesystem::create_symlink(target, dir_ / (std::string(64, 'a') + ".zip"));
    EXPECT_EQ(1U, quarantine.count());
}

TEST_F(QuarantineTest, SidecarSaysWhereTheSampleCameFrom) {
    Quarantine quarantine(config());
    const auto result = quarantine.store(
        "attributed",
        "x.sh",
        {"arapuca-test", "01SESSION", "203.0.113.9", "http://198.51.100.7/x.sh", true});
    std::ifstream input(result.path.string() + ".json");
    const auto sidecar = nlohmann::json::parse(input);
    EXPECT_EQ("arapuca-test", sidecar.at("sensor").get<std::string>());
    EXPECT_EQ("01SESSION", sidecar.at("session_id").get<std::string>());
    EXPECT_EQ("203.0.113.9", sidecar.at("src_ip").get<std::string>());
    EXPECT_EQ("http://198.51.100.7/x.sh", sidecar.at("url").get<std::string>());
    EXPECT_TRUE(sidecar.at("tls_unverified").get<bool>());
    EXPECT_TRUE(sidecar.contains("stored_at"));
    EXPECT_FALSE(sidecar.contains("zip_password"));
}

// A file VirusTotal knows but has not analysed has no stats. Reporting it as
// Ok with zero detections read exactly like a sample every engine passed.
TEST(VirusTotalReport, KnownButUnanalysedIsPendingNotClean) {
    const auto report =
        parse_file_report(nlohmann::json{{"data", {{"attributes", {{"type_tag", "elf"}}}}}});
    EXPECT_EQ(VtStatus::Pending, report.status);
    EXPECT_EQ("pending", std::string(arapuca::capture::to_string(VtStatus::Pending)));
    EXPECT_EQ("duplicate", std::string(arapuca::capture::to_string(VtStatus::Duplicate)));
}

// The state is replaced, never truncated in place, so no temporary is left
// behind and the file always parses.
TEST(RateLimiter, StateIsReplacedAtomically) {
    const auto dir = std::filesystem::temp_directory_path() / "arapuca-rate-atomic";
    std::filesystem::remove_all(dir);
    std::filesystem::create_directories(dir);
    const auto state = dir / "budget.json";
    {
        RateLimiter limiter(4, 500, state);
        ASSERT_TRUE(limiter.try_acquire(arapuca::core::Clock::now()));
    }
    EXPECT_FALSE(std::filesystem::exists(state.string() + ".tmp"));
    std::ifstream input(state);
    EXPECT_EQ(1U, nlohmann::json::parse(input).at("day_count").get<std::size_t>());
    std::filesystem::remove_all(dir);
}

// Every stored sample is paired with a vt_lookup event, and a capture event
// carries the session's ports and place.
TEST_F(QuarantineTest, CaptureEventsCarryPortsGeoAndAVirusTotalOutcome) {
    arapuca::core::Config settings;
    settings.capture.enabled = true;
    settings.capture.quarantine_dir = dir_;
    arapuca::core::EventBus bus(16);
    const arapuca::enrich::MitreMapper mitre;
    arapuca::capture::CaptureEngine engine(settings, bus, mitre);

    arapuca::capture::CaptureJob job = job_for("file:///dev/null");
    job.source_ip = "203.0.113.9";
    job.source_port = 40123;
    job.local_port = 2222;
    job.geo = arapuca::core::Geo{"FR", "France", "Paris", 48.85, 2.35, std::nullopt, ""};
    engine.start();
    ASSERT_TRUE(engine.submit(job));
    engine.stop();

    std::vector<arapuca::core::Event> events;
    (void)bus.consume(events, 16, std::chrono::milliseconds{50});
    ASSERT_FALSE(events.empty());
    EXPECT_EQ(40123, events.front().src_port);
    EXPECT_EQ(2222, events.front().dst_port);
    ASSERT_TRUE(events.front().geo.has_value());
    EXPECT_EQ("FR", events.front().geo.value_or(arapuca::core::Geo{}).country_iso);
}

}  // namespace
