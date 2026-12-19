#include <arapuca/capture/capture_engine.hpp>
#include <arapuca/capture/downloader.hpp>
#include <arapuca/capture/hashing.hpp>
#include <arapuca/capture/quarantine.hpp>
#include <arapuca/capture/virustotal.hpp>

#include "../support/read_file.hpp"

#include <curl/curl.h>

#include <gtest/gtest.h>
#include <mz.h>
#include <mz_strm.h>
#include <mz_zip.h>
#include <mz_zip_rw.h>

#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <memory>
#include <mutex>
#include <optional>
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

// The "capture disabled" path in main() never reaches the engine, and the
// engine itself must agree: with capture off, start() is a no-op and every
// job is refused, so nothing is fetched and nothing is counted.
TEST_F(QuarantineTest, DisabledCaptureRefusesEveryJob) {
    arapuca::core::Config settings;
    settings.capture.enabled = false;
    settings.capture.quarantine_dir = dir_;
    arapuca::core::EventBus bus(16);
    const arapuca::enrich::MitreMapper mitre;
    arapuca::capture::CaptureEngine engine(settings, bus, mitre);

    EXPECT_FALSE(engine.submit(job_for("file:///dev/null")));
    engine.start();
    EXPECT_FALSE(engine.submit(job_for("file:///dev/null")));
    engine.stop();
    EXPECT_EQ(0U, engine.processed());
    EXPECT_EQ(0U, engine.queued());
    EXPECT_EQ(0U, engine.dropped());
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

namespace {

// Read the first entry of `archive` with `password` through minizip-ng's
// reader, the same library the daemon now writes with. Empty on any failure,
// including a wrong password: closing the entry verifies the CRC, and for
// AES the authentication code, so garbage never comes back as a sample.
std::optional<std::string> read_first_zip_entry(const std::filesystem::path& archive,
                                                const std::string& password) {
    void* reader = mz_zip_reader_create();
    if (reader == nullptr) {
        return std::nullopt;
    }
    mz_zip_reader_set_password(reader, password.c_str());
    std::optional<std::string> out;
    if (mz_zip_reader_open_file(reader, archive.string().c_str()) == MZ_OK &&
        mz_zip_reader_goto_first_entry(reader) == MZ_OK &&
        mz_zip_reader_entry_open(reader) == MZ_OK) {
        std::string data;
        std::array<char, 4096> buffer{};
        std::int32_t read = 0;
        while ((read = mz_zip_reader_entry_read(
                    reader, buffer.data(), static_cast<std::int32_t>(buffer.size()))) > 0) {
            data.append(buffer.data(), static_cast<std::size_t>(read));
        }
        if (read == 0 && mz_zip_reader_entry_close(reader) == MZ_OK) {
            out = std::move(data);
        }
    }
    mz_zip_reader_close(reader);
    mz_zip_reader_delete(&reader);
    return out;
}

// What the first central directory entry of `archive` says about its
// cipher: the stored method, and, for a WinZip AES entry, the version and
// strength the AES extra field (0x9901) carries plus the real method it
// wraps. The strength is 1 for 128 bit, 2 for 192, 3 for 256. Empty when the
// archive is not parseable or the entry is not AES.
struct AesEntry {
    int method = 0;
    int version = 0;
    int strength = 0;
    int actual_method = 0;
};

std::optional<AesEntry> aes_entry_of(const std::string& archive) {
    // End of central directory record: signature, then the central directory
    // offset at +16. The record is the last 22 bytes when there is no
    // comment, and the writer never writes one.
    constexpr std::string_view kEocd = "PK\x05\x06";
    constexpr std::string_view kCentral = "PK\x01\x02";
    constexpr std::size_t kEocdBytes = 22;
    if (archive.size() < kEocdBytes ||
        std::string_view(archive).substr(archive.size() - kEocdBytes, 4) != kEocd) {
        return std::nullopt;
    }
    // One byte of the archive as an unsigned value. The callers check the
    // bounds first.
    const auto byte = [&archive](std::size_t at) {
        return static_cast<std::uint32_t>(static_cast<unsigned char>(archive[at]));
    };
    const auto u16 = [&archive, &byte](std::size_t at) -> std::optional<std::uint16_t> {
        if (at + 2 > archive.size()) {
            return std::nullopt;
        }
        return static_cast<std::uint16_t>(byte(at) | (byte(at + 1) << 8));
    };
    const auto u32 = [&archive, &byte](std::size_t at) -> std::optional<std::uint32_t> {
        if (at + 4 > archive.size()) {
            return std::nullopt;
        }
        return byte(at) | (byte(at + 1) << 8) | (byte(at + 2) << 16) | (byte(at + 3) << 24);
    };
    const auto cd_offset = u32(archive.size() - kEocdBytes + 16);
    if (!cd_offset.has_value()) {
        return std::nullopt;
    }
    const std::size_t cd = *cd_offset;
    if (cd + 46 > archive.size() || std::string_view(archive).substr(cd, 4) != kCentral) {
        return std::nullopt;
    }
    const auto method = u16(cd + 10);
    const auto name_size = u16(cd + 28);
    const auto extra_size = u16(cd + 30);
    if (!method.has_value() || !name_size.has_value() || !extra_size.has_value()) {
        return std::nullopt;
    }
    // Extra field blocks: header id and size, then the data. Scan them all:
    // the writer puts the AES block beside others (zip64, the SHA-256 it
    // records), not necessarily first.
    std::size_t at = cd + 46 + *name_size;
    const std::size_t end = at + *extra_size;
    if (end > archive.size()) {
        return std::nullopt;
    }
    while (at + 4 <= end) {
        const auto id = u16(at);
        const auto size = u16(at + 2);
        if (!id.has_value() || !size.has_value() ||
            at + 4 + static_cast<std::size_t>(*size) > end) {
            return std::nullopt;
        }
        if (*id == 0x9901 && *size == 7) {
            // AES extra field: version, vendor "AE", strength, real method.
            const auto version = u16(at + 4);
            const auto actual = u16(at + 9);
            if (!version.has_value() || !actual.has_value()) {
                return std::nullopt;
            }
            AesEntry entry;
            entry.method = *method;
            entry.version = *version;
            entry.strength = static_cast<unsigned char>(archive[at + 8]);
            entry.actual_method = *actual;
            return entry;
        }
        at += 4 + static_cast<std::size_t>(*size);
    }
    return std::nullopt;
}

}  // namespace

TEST_F(QuarantineTest, StoredSampleRoundTrips) {
    Quarantine quarantine(config());
    const auto result = quarantine.store("secret payload bytes", "x.bin");
    ASSERT_TRUE(result.stored);

    const auto read = read_first_zip_entry(result.path, config().password);
    ASSERT_TRUE(read.has_value());
    EXPECT_EQ("secret payload bytes", read.value_or(""));
}

// New samples are WinZip AES-256, not the legacy ZipCrypto the writer used
// before: the central directory records method 99, and the AES extra field
// carries version 1 with strength 3 and the real method, deflate, inside it.
TEST_F(QuarantineTest, NewArchivesUseAes256) {
    Quarantine quarantine(config());
    const auto result = quarantine.store("secret payload bytes", "x.bin");
    ASSERT_TRUE(result.stored);

    const auto aes = aes_entry_of(arapuca::testing::read_whole_file(result.path));
    ASSERT_TRUE(aes.has_value());
    const AesEntry entry = aes.value_or(AesEntry{});
    EXPECT_EQ(99, entry.method);
    EXPECT_EQ(1, entry.version);
    EXPECT_EQ(3, entry.strength);
    EXPECT_EQ(8, entry.actual_method);
}

// Samples stored before the AES switch use legacy ZipCrypto. They are still
// readable: the fixture is a ZipCrypto archive written by Info-ZIP, the
// canonical traditional-encryption writer, standing in for what the old
// minizip writer produced.
TEST_F(QuarantineTest, LegacyZipCryptoArchiveStillReads) {
    const std::filesystem::path fixture =
        std::filesystem::path(ARAPUCA_TEST_FIXTURES_DIR) / "legacy-zipcrypto.zip";
    const auto read = read_first_zip_entry(fixture, config().password);
    ASSERT_TRUE(read.has_value());
    std::string expected;
    for (int i = 0; i < 64; ++i) {
        expected += "legacy sample payload\n";
    }
    EXPECT_EQ(expected, read.value_or(""));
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

// The sidecar names where a sample came from, so it is private like the
// archive, and a link planted at the old fixed staging name is not
// followed.
TEST_F(QuarantineTest, SidecarIsPrivateAndAPlantedTemporaryIsNotFollowed) {
    Quarantine quarantine(config());
    // Plant the staging name this sample's sidecar would have used
    // under the old fixed scheme, pointing at a file that must not be
    // written through.
    const auto victim = dir_ / "victim.txt";
    std::filesystem::create_directories(dir_);
    { std::ofstream(victim) << "untouched"; }
    const std::string sample = "planted sidecar sample";
    const auto staged = dir_ / (digests_of(sample).sha256 + ".zip.json.tmp");
    std::filesystem::create_symlink(victim, staged);

    const auto result = quarantine.store(sample, "a.bin");
    ASSERT_TRUE(result.stored);
    EXPECT_EQ("untouched", arapuca::testing::read_whole_file(victim));
    EXPECT_EQ(std::filesystem::perms::owner_read | std::filesystem::perms::owner_write,
              std::filesystem::status(result.path.string() + ".json").permissions());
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

// The budget state is staged under a unique private name: a link
// planted at the old fixed temporary is not followed, and the state
// file itself is private.
TEST(RateLimiter, APlantedTemporaryLinkIsNotFollowed) {
    const auto dir = std::filesystem::temp_directory_path() / "arapuca-rate-planted";
    std::filesystem::remove_all(dir);
    std::filesystem::create_directories(dir);
    const auto state = dir / "budget.json";
    const auto victim = dir / "victim.txt";
    { std::ofstream(victim) << "untouched"; }
    std::filesystem::create_symlink(victim, state.string() + ".tmp");
    {
        RateLimiter limiter(4, 500, state);
        ASSERT_TRUE(limiter.try_acquire(arapuca::core::Clock::now()));
    }
    EXPECT_EQ("untouched", arapuca::testing::read_whole_file(victim));
    EXPECT_EQ(std::filesystem::perms::none,
              std::filesystem::status(state).permissions() &
                  (std::filesystem::perms::group_all | std::filesystem::perms::others_all));
    std::filesystem::remove_all(dir);
}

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

TEST(VirusTotalParse, OutOfRangeStatsAreClampedNotConverted) {
    // The 2026-12-19 fuzz smoke crash: 790e+10 as a stat converted to int
    // through nlohmann, which is undefined behaviour. Counts clamp, the
    // report still parses, and a non-object classification is ignored.
    const auto body = nlohmann::json::parse(
        R"({"data":{"attributes":{"last_analysis_stats":{"malicious":6,"suspicious":1,)"
        R"("undetected":5,"timeout":0,"type-unsupported":790e+10,"failure":-3},)"
        R"("popular_threat_classification":"trojan","first_submission_date":1e30}}})");
    const auto report = parse_file_report(body);
    EXPECT_EQ(VtStatus::Ok, report.status);
    EXPECT_EQ(7, report.detections);
    EXPECT_EQ(7 + 5 + 1000000, report.total_engines);
    EXPECT_TRUE(report.popular_label.empty());
    EXPECT_FALSE(report.first_seen.empty());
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

// A failed download still has a size: the partial body received before the
// failure, or zero when nothing arrived. Without it a failed download reads
// as one that never started. (ftp here: a refused scheme fails fast, past
// the blocked-address return, which has no body to measure.)
TEST_F(QuarantineTest, FailedDownloadsStillRecordTheirSize) {
    arapuca::core::Config settings;
    settings.capture.enabled = true;
    settings.capture.quarantine_dir = dir_;
    arapuca::core::EventBus bus(16);
    const arapuca::enrich::MitreMapper mitre;
    arapuca::capture::CaptureEngine engine(settings, bus, mitre);

    engine.start();
    ASSERT_TRUE(engine.submit(job_for("ftp://example.com/sample")));
    engine.stop();

    std::vector<arapuca::core::Event> events;
    (void)bus.consume(events, 16, std::chrono::milliseconds{50});
    ASSERT_EQ(1U, events.size());
    EXPECT_EQ("bad_scheme", events.front().detail.at("outcome").get<std::string>());
    EXPECT_TRUE(events.front().detail.contains("size_bytes"))
        << "size_bytes must be recorded on the failure path too";
    EXPECT_EQ(0, events.front().detail.at("size_bytes").get<int>());
}

// A blocked address is the most interesting failure there is: an attacker
// aiming at the cloud metadata service. The engine event names the range
// and carries no size, because there was no body to measure.
TEST_F(QuarantineTest, ABlockedAddressNamesItsRangeAndHasNoSize) {
    arapuca::core::Config settings;
    settings.capture.enabled = true;
    settings.capture.quarantine_dir = dir_;
    arapuca::core::EventBus bus(16);
    const arapuca::enrich::MitreMapper mitre;
    arapuca::capture::CaptureEngine engine(settings, bus, mitre);

    engine.start();
    ASSERT_TRUE(engine.submit(job_for("http://169.254.169.254/latest/meta-data/")));
    engine.stop();

    std::vector<arapuca::core::Event> events;
    (void)bus.consume(events, 16, std::chrono::milliseconds{50});
    ASSERT_EQ(1U, events.size());
    EXPECT_EQ("blocked_address", events.front().detail.at("outcome").get<std::string>());
    EXPECT_EQ("link_local", events.front().detail.at("blocked_range").get<std::string>());
    EXPECT_FALSE(events.front().detail.contains("size_bytes"))
        << "a blocked address has no body to measure";
    EXPECT_TRUE(events.front().detail.contains("error"));
}

// A blocked or refused download transferred nothing, so it is not an
// ingress tool transfer even though the capture-download rule matches any
// URL: the mapper here is the shipped one, so the rule would match if the
// engine asked. A bad scheme fails the same way.
TEST_F(QuarantineTest, FailedDownloadsCarryNoMitre) {
    const auto mitre =
        arapuca::enrich::MitreMapper::from_file(std::string(ARAPUCA_CONFIG_DIR) + "/mitre.yaml");
    ASSERT_TRUE(
        mitre.match(arapuca::core::EventType::CaptureDownload, "http://example.com/x").has_value())
        << "the shipped capture-download rule must match, or this test proves nothing";
    arapuca::core::Config settings;
    settings.capture.enabled = true;
    settings.capture.quarantine_dir = dir_;
    arapuca::core::EventBus bus(16);
    arapuca::capture::CaptureEngine engine(settings, bus, mitre);

    engine.start();
    ASSERT_TRUE(engine.submit(job_for("http://169.254.169.254/latest/meta-data/")));
    ASSERT_TRUE(engine.submit(job_for("ftp://example.com/sample")));
    engine.stop();

    std::vector<arapuca::core::Event> events;
    (void)bus.consume(events, 16, std::chrono::milliseconds{50});
    ASSERT_EQ(2U, events.size());
    for (const auto& event : events) {
        EXPECT_FALSE(event.mitre.has_value())
            << "a failed download is not an ingress tool transfer: "
            << event.detail.at("outcome").get<std::string>();
    }
}

// The lookup names what was downloaded, not just its hash: the technique
// of the download event rides along with the job to the vt_lookup event.
TEST_F(QuarantineTest, AVtLookupCarriesTheDownloadsTechnique) {
    const auto mitre =
        arapuca::enrich::MitreMapper::from_file(std::string(ARAPUCA_CONFIG_DIR) + "/mitre.yaml");
    const auto technique =
        mitre.match(arapuca::core::EventType::CaptureDownload, "http://example.com/x");
    ASSERT_TRUE(technique.has_value());
    arapuca::core::Config settings;
    settings.capture.enabled = true;
    settings.capture.quarantine_dir = dir_;
    arapuca::core::EventBus bus(16);
    arapuca::capture::CaptureEngine engine(settings, bus, mitre);

    engine.start();
    arapuca::capture::VtJob lookup{
        std::string(64, 'a'), job_for("http://example.com/x"), technique};
    engine.request_lookup(std::move(lookup));
    engine.stop();

    std::vector<arapuca::core::Event> events;
    (void)bus.consume(events, 16, std::chrono::milliseconds{50});
    ASSERT_EQ(1U, events.size());
    EXPECT_EQ(arapuca::core::EventType::CaptureVtLookup, events.front().type);
    ASSERT_TRUE(events.front().mitre.has_value());
    const auto tagged = events.front().mitre.value_or(arapuca::core::Mitre{});
    EXPECT_EQ("T1105", tagged.technique_id);
    EXPECT_EQ("Ingress Tool Transfer", tagged.technique);
    EXPECT_EQ("Command and Control", tagged.tactic);
}

// A lookup asked for after stop() still gets its event, at once, with the
// reason: a stored sample never loses its vt_lookup pairing to shutdown.
TEST_F(QuarantineTest, AlookupAfterStopIsAnsweredWithTheReason) {
    arapuca::core::Config settings;
    settings.capture.enabled = true;
    settings.capture.quarantine_dir = dir_;
    arapuca::core::EventBus bus(16);
    const arapuca::enrich::MitreMapper mitre;
    arapuca::capture::CaptureEngine engine(settings, bus, mitre);

    engine.start();
    engine.stop();
    const arapuca::capture::CaptureJob job = job_for("http://203.0.113.9/malware");
    arapuca::capture::VtJob lookup{"abc123", job};
    engine.request_lookup(std::move(lookup));

    std::vector<arapuca::core::Event> events;
    (void)bus.consume(events, 16, std::chrono::milliseconds{50});
    ASSERT_EQ(1U, events.size());
    EXPECT_EQ(arapuca::core::EventType::CaptureVtLookup, events.front().type);
    EXPECT_EQ("error", events.front().detail.at("vt_status").get<std::string>());
    EXPECT_EQ("not looked up: the honeypot was stopping",
              events.front().detail.at("error").get<std::string>());
}

// start() and stop() are idempotent: a second start is a no-op, a second
// stop does nothing, and a stopped engine still refuses jobs.
TEST_F(QuarantineTest, StartAndStopAreIdempotent) {
    arapuca::core::Config settings;
    settings.capture.enabled = true;
    settings.capture.quarantine_dir = dir_;
    arapuca::core::EventBus bus(16);
    const arapuca::enrich::MitreMapper mitre;
    arapuca::capture::CaptureEngine engine(settings, bus, mitre);

    engine.start();
    engine.start();
    ASSERT_TRUE(engine.submit(job_for("file:///dev/null")));
    engine.stop();
    engine.stop();
    EXPECT_FALSE(engine.submit(job_for("file:///dev/null")));
    EXPECT_EQ(1U, engine.processed());
    EXPECT_EQ(0U, engine.queued());
}

}  // namespace

}  // namespace
