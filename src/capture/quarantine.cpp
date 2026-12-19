#include <arapuca/capture/hashing.hpp>
#include <arapuca/capture/quarantine.hpp>
#include <arapuca/core/logging.hpp>
#include <arapuca/util/private_file.hpp>

#include <nlohmann/json.hpp>

#include <mz.h>
#include <mz_strm.h>
#include <mz_zip.h>
#include <mz_zip_rw.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <cstdio>
#include <fstream>
#include <limits>
#include <system_error>
#include <utility>

namespace arapuca::capture {
namespace {

/// Names a sample safely. The attacker chose the original name, so it is kept
/// only as metadata; the entry inside the zip is derived from the hash plus a
/// sanitized suffix, and can never contain a path separator.
std::string zip_entry_name(std::string_view sha256, std::string_view original) {
    std::string suffix;
    const auto dot = original.find_last_of('.');
    if (dot != std::string_view::npos && original.size() - dot <= 8) {
        for (const char character : original.substr(dot)) {
            if (std::isalnum(static_cast<unsigned char>(character)) != 0 || character == '.') {
                suffix.push_back(character);
            }
        }
    }
    return std::string(sha256) + suffix + ".sample";
}

// Replace a file in the same directory so readers always see a complete artifact.
template<typename Write>
bool replace_metadata(const std::filesystem::path& path, mode_t mode, Write write) {
    std::error_code error;
    const auto stored_at = std::filesystem::last_write_time(path, error);
    if (error) {
        return false;
    }
    std::string temporary = path.string() + ".tmp.XXXXXX";
    const int fd = ::mkstemp(temporary.data());
    if (fd < 0) {
        return false;
    }
    // Through the mkstemp descriptor itself, not by reopening the name:
    // the descriptor is the file that was created private, whatever the
    // name points at by the time of the write.
    std::FILE* stream = ::fdopen(fd, "wb");
    if (stream == nullptr) {
        ::close(fd);
        std::filesystem::remove(temporary, error);
        return false;
    }
    bool ok = ::fchmod(fd, mode) == 0 && write(stream);
    ok = std::fflush(stream) == 0 && ok;
    ok = ok && ::fdatasync(fd) == 0;
    ok = std::fclose(stream) == 0 && ok;
    if (ok) {
        std::filesystem::last_write_time(temporary, stored_at, error);
        if (!error) {
            std::filesystem::rename(temporary, path, error);
            if (!error) {
                return true;
            }
        }
    }
    std::filesystem::remove(temporary, error);
    return false;
}

bool scrub_sidecar(const std::filesystem::path& path) {
    std::error_code error;
    constexpr std::uintmax_t kMaxSidecarBytes = std::uintmax_t{256} * 1024;
    const auto size = std::filesystem::file_size(path, error);
    if (error || size > kMaxSidecarBytes) {
        return false;
    }
    std::ifstream input(path, std::ios::binary);
    if (!input) {
        return false;
    }
    std::string text(static_cast<std::size_t>(size), '\0');
    if (!text.empty()) {
        input.read(text.data(), static_cast<std::streamsize>(text.size()));
    }
    if (input.gcount() != static_cast<std::streamsize>(text.size()) || input.bad()) {
        return false;
    }
    auto data = nlohmann::json::parse(text, nullptr, false);
    if (!data.is_object()) {
        return false;
    }
    if (data.erase("zip_password") == 0) {
        return true;
    }
    return replace_metadata(path, S_IRUSR | S_IWUSR, [&](std::FILE* output) {
        const std::string scrubbed = data.dump(2) + "\n";
        return std::fwrite(scrubbed.data(), 1, scrubbed.size(), output) == scrubbed.size();
    });
}

bool scrub_zip_comment(const std::filesystem::path& path) {
    // Legacy Arapuca wrote this exact comment in the ZIP end-of-central-directory
    // record. Only rewrite a matching record at EOF. The central directory and
    // local entries, including every byte of encrypted data, are copied verbatim.
    constexpr std::string_view kLegacyComment = "captured by arapuca, password: infected";
    constexpr std::size_t kRecordBytes = 22;
    constexpr std::streamoff kTailBytes = kRecordBytes + kLegacyComment.size();
    std::array<char, kTailBytes> tail{};
    std::ifstream input(path, std::ios::binary | std::ios::ate);
    if (!input) {
        return false;
    }
    const std::streamoff size = input.tellg();
    if (size < kTailBytes) {
        return true;
    }
    input.seekg(size - kTailBytes);
    if (!input.read(tail.data(), kTailBytes)) {
        return false;
    }
    if (std::string_view(tail.data(), 4) != std::string_view("PK\x05\x06", 4) ||
        static_cast<unsigned char>(tail[kRecordBytes - 2]) != kLegacyComment.size() ||
        tail[kRecordBytes - 1] != '\0' ||
        std::string_view(tail.data() + kRecordBytes, kLegacyComment.size()) != kLegacyComment) {
        return true;
    }
    input.seekg(0);
    return replace_metadata(path, S_IRUSR, [&](std::FILE* output) {
        constexpr std::size_t kBufferSize = std::size_t{64} * 1024;
        std::array<char, kBufferSize> buffer{};
        auto remaining = size - kTailBytes + static_cast<std::streamoff>(kRecordBytes - 2);
        while (remaining > 0) {
            const auto count = std::min(remaining, static_cast<std::streamoff>(buffer.size()));
            if (!input.read(buffer.data(), count) ||
                std::fwrite(buffer.data(), 1, static_cast<std::size_t>(count), output) !=
                    static_cast<std::size_t>(count)) {
                return false;
            }
            remaining -= count;
        }
        return std::fwrite("\0\0", 1, 2, output) == 2;
    });
}

/// True for the names store() and replace_metadata() stage under: an
/// artifact suffix, then ".tmp", then an optional mkstemp tail of six
/// alphanumerics.
bool is_staging_suffix(std::string_view suffix) {
    for (const std::string_view artifact :
         {std::string_view(".zip.json"), std::string_view(".zip")}) {
        if (!suffix.starts_with(artifact)) {
            continue;
        }
        auto rest = suffix.substr(artifact.size());
        if (!rest.starts_with(".tmp")) {
            return false;
        }
        rest.remove_prefix(4);
        if (rest.empty()) {
            return true;
        }
        constexpr std::size_t kMkstempTail = 7;
        return rest.size() == kMkstempTail && rest.front() == '.' &&
               std::ranges::all_of(rest.substr(1), [](char character) {
                   return std::isalnum(static_cast<unsigned char>(character)) != 0;
               });
    }
    return false;
}

void migrate_legacy_metadata(const std::filesystem::path& directory) {
    std::error_code error;
    const std::filesystem::directory_iterator end;
    for (std::filesystem::directory_iterator item(directory, error); item != end && !error;
         item.increment(error)) {
        std::error_code type_error;
        if (!std::filesystem::is_regular_file(item->symlink_status(type_error))) {
            continue;
        }
        const auto name = item->path().filename().string();
        const auto digest = std::string_view(name).substr(0, 64);
        if (digest.size() != 64 ||
            digest.find_first_not_of("0123456789abcdef") != std::string_view::npos) {
            continue;
        }
        const auto suffix = std::string_view(name).substr(64);
        if (is_staging_suffix(suffix)) {
            // A crash between staging and rename leaves these behind. Nothing
            // else is writing yet, and the size cap only counts published
            // archives, so they would otherwise sit outside the budget forever.
            std::error_code remove_error;
            if (!std::filesystem::remove(item->path(), remove_error)) {
                core::log().warn("could not remove a stale quarantine file for {}", digest);
            }
            continue;
        }
        bool ok = true;
        if (suffix == ".zip") {
            ok = scrub_zip_comment(item->path());
        } else if (suffix == ".zip.json") {
            ok = scrub_sidecar(item->path());
        }
        if (!ok) {
            core::log().warn("could not migrate legacy quarantine metadata for {}", digest);
        }
    }
    if (error) {
        core::log().warn("could not scan quarantine metadata: {}", error.message());
    }
}

}  // namespace

void write_encrypted_zip(const std::filesystem::path& path,
                         std::string_view entry_name,
                         std::string_view data,
                         const std::string& password) {
    if (password.empty()) {
        throw QuarantineError("quarantine archive password must be configured");
    }
    // The writer takes the entry as one buffer with a 32 bit length. Samples
    // are capped at limits::kMaxSampleBytes (32 MiB) before they reach here,
    // so the cast cannot overflow; refuse rather than truncate regardless.
    if (data.size() > static_cast<std::size_t>(std::numeric_limits<std::int32_t>::max())) {
        throw QuarantineError("sample is too large for the quarantine archive");
    }

    void* writer = mz_zip_writer_create();
    if (writer == nullptr) {
        throw QuarantineError("cannot create the quarantine archive " + path.string());
    }
    mz_zip_writer_set_password(writer, password.c_str());
    // set_aes only affects the path based add calls; the entry below carries
    // the AES version and strength itself. Stating it here keeps the intent
    // in one place: every new sample is AES, never the legacy cipher.
    mz_zip_writer_set_aes(writer, 1);
    mz_zip_writer_set_compress_method(writer, MZ_COMPRESS_METHOD_DEFLATE);
    mz_zip_writer_set_compress_level(writer, MZ_COMPRESS_LEVEL_DEFAULT);

    if (mz_zip_writer_open_file(writer, path.string().c_str(), 0, 0) != MZ_OK) {
        mz_zip_writer_delete(&writer);
        throw QuarantineError("cannot create the quarantine archive " + path.string());
    }

    if (::chmod(path.c_str(), S_IRUSR) != 0) {
        mz_zip_writer_close(writer);
        mz_zip_writer_delete(&writer);
        throw QuarantineError("cannot restrict access to the quarantine archive");
    }

    // WinZip AES-256. The strength is set explicitly: the writer would
    // default an unset strength to 256, but the cipher of new samples is the
    // point of this function and must not depend on a library default.
    // Samples stored before the switch use legacy ZipCrypto; minizip-ng
    // reads both, so they stay openable.
    const std::string entry(entry_name);
    mz_zip_file info{};
    info.filename = entry.c_str();
    info.compression_method = MZ_COMPRESS_METHOD_DEFLATE;
    info.aes_version = MZ_AES_VERSION;
    info.aes_strength = MZ_AES_STRENGTH_256;

    const auto* bytes = data.empty() ? "" : data.data();
    const std::int32_t added =
        mz_zip_writer_add_buffer(writer, bytes, static_cast<std::int32_t>(data.size()), &info);
    if (added != MZ_OK) {
        mz_zip_writer_close(writer);
        mz_zip_writer_delete(&writer);
        throw QuarantineError("cannot write the sample into " + path.string());
    }

    const std::int32_t closed = mz_zip_writer_close(writer);
    mz_zip_writer_delete(&writer);
    if (closed != MZ_OK) {
        throw QuarantineError("cannot finalize the quarantine archive");
    }
}

Quarantine::Quarantine(QuarantineConfig config) : config_(std::move(config)) {
    if (config_.directory.empty()) {
        throw QuarantineError("quarantine directory must be configured");
    }
    std::error_code ec;
    std::filesystem::create_directories(config_.directory, ec);
    if (ec) {
        throw QuarantineError("cannot create the quarantine directory: " + ec.message());
    }
    migrate_legacy_metadata(config_.directory);
}

std::vector<QuarantineEntry> Quarantine::scan_locked() const {
    std::vector<QuarantineEntry> out;
    std::error_code ec;

    for (const auto& item : std::filesystem::directory_iterator(config_.directory, ec)) {
        // symlink_status, not is_regular_file: the latter follows a link, and
        // a link planted in the quarantine would be counted, sized and
        // evicted as if it were a sample.
        std::error_code status_error;
        if (!std::filesystem::is_regular_file(item.symlink_status(status_error)) ||
            item.path().extension() != ".zip") {
            continue;
        }
        // Only what store() itself writes: <64 hex digits>.zip. Anything else
        // in the directory is not a sample and is neither counted nor evicted.
        const std::string stem = item.path().stem().string();
        if (stem.size() != 64 || !std::all_of(stem.begin(), stem.end(), [](char c) {
                return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
            })) {
            continue;
        }
        std::error_code size_error;
        const std::uintmax_t size = item.file_size(size_error);
        std::error_code time_error;
        const auto written = item.last_write_time(time_error);
        if (size_error || time_error) {
            continue;  // gone between the listing and the stat
        }
        QuarantineEntry entry;
        entry.path = item.path();
        entry.sha256 = stem;
        entry.stored_bytes = size;
        entry.stored_at = written;
        out.push_back(std::move(entry));
    }

    std::sort(out.begin(), out.end(), [](const QuarantineEntry& a, const QuarantineEntry& b) {
        return a.stored_at < b.stored_at;
    });
    return out;
}

std::size_t Quarantine::enforce_limits() {
    const std::lock_guard<std::mutex> lock(mutex_);

    auto held = scan_locked();
    std::uint64_t total = 0;
    for (const auto& entry : held) {
        total += entry.stored_bytes;
    }

    std::size_t evicted = 0;
    std::size_t index = 0;
    // Oldest first: the list is already sorted by modification time.
    while (index < held.size() &&
           (total > config_.max_total_bytes || held.size() - index > config_.max_files)) {
        // The archive decides whether the sample is gone. A sidecar that
        // will not go is logged, but it does not make a removed sample count
        // as still held, which kept the loop evicting past the cap.
        std::error_code archive_error;
        const bool removed = std::filesystem::remove(held[index].path, archive_error);
        if (removed && !archive_error) {
            total -= std::min(total, held[index].stored_bytes);
            ++evicted;
            std::error_code sidecar_error;
            std::filesystem::remove(held[index].path.string() + ".json", sidecar_error);
            if (sidecar_error) {
                core::log().warn("evicted {} but could not remove its metadata",
                                 held[index].sha256);
            }
        }
        ++index;
    }

    if (evicted > 0) {
        core::log().info("quarantine evicted {} sample(s) to stay within its limits", evicted);
    }
    return evicted;
}

StoreResult Quarantine::store(std::string_view data,
                              std::string_view original_name,
                              const SampleOrigin& origin) {
    StoreResult result;
    const Digests digests = digests_of(data);
    result.sha256 = digests.sha256;
    result.md5 = digests.md5;
    result.original_bytes = data.size();

    if (result.sha256.empty()) {
        result.error = "hashing failed";
        return result;
    }

    const std::filesystem::path target = config_.directory / (result.sha256 + ".zip");
    result.path = target;

    {
        const std::lock_guard<std::mutex> lock(mutex_);
        std::error_code ec;
        if (std::filesystem::exists(target, ec)) {
            // Seen before. One file and a counter, rather than one file per
            // session that fetched the same dropper.
            // The modification time is left alone. It is when the sample was
            // first stored, which is the order eviction goes by; touching it
            // here made a popular dropper outlive every newer sample.
            result.duplicate = true;
            result.stored = true;
            const std::uintmax_t size = std::filesystem::file_size(target, ec);
            result.stored_bytes = ec ? 0 : size;
            return result;
        }

        std::string temporary = target.string() + ".tmp.XXXXXX";
        const int fd = ::mkstemp(temporary.data());
        if (fd < 0) {
            result.error = "cannot create a temporary quarantine archive";
            return result;
        }
        ::close(fd);
        try {
            write_encrypted_zip(
                temporary, zip_entry_name(result.sha256, original_name), data, config_.password);
        } catch (const QuarantineError& error) {
            std::filesystem::remove(temporary, ec);
            result.error = error.what();
            return result;
        }
        std::filesystem::rename(temporary, target, ec);
        if (ec) {
            result.error = "cannot publish the quarantine archive: " + ec.message();
            std::filesystem::remove(temporary, ec);
            return result;
        }
        const std::uintmax_t size = std::filesystem::file_size(target, ec);
        result.stored_bytes = ec ? 0 : size;
        result.stored = true;

        nlohmann::json metadata = {{"sha256", result.sha256},
                                   {"md5", result.md5},
                                   {"original_name", std::string(original_name)},
                                   {"original_bytes", result.original_bytes},
                                   {"stored_bytes", result.stored_bytes},
                                   {"stored_at", core::to_rfc3339_millis(core::Clock::now())}};
        const auto put = [&metadata](const char* key, const std::string& value) {
            if (!value.empty()) {
                metadata[key] = value;
            }
        };
        put("sensor", origin.sensor);
        put("session_id", origin.session_id);
        put("src_ip", origin.source_ip);
        put("url", origin.url);
        if (origin.tls_unverified) {
            metadata["tls_unverified"] = true;
        }
        // The sidecar names where the sample came from, so it is
        // private like the archive: staged under a unique 0600 name,
        // never through a fixed temporary a planted link could aim
        // somewhere else.
        const auto sidecar = target.string() + ".json";
        const std::string text =
            metadata.dump(2, ' ', false, nlohmann::json::error_handler_t::replace) + "\n";
        if (!util::write_private_file_atomically(sidecar, text)) {
            core::log().warn("could not publish quarantine metadata for {}", result.sha256);
        }
    }

    result.evicted = enforce_limits();
    return result;
}

bool Quarantine::holds(std::string_view sha256) const {
    const std::lock_guard<std::mutex> lock(mutex_);
    std::error_code ec;
    return std::filesystem::exists(config_.directory / (std::string(sha256) + ".zip"), ec);
}

std::uint64_t Quarantine::total_bytes() const {
    const std::lock_guard<std::mutex> lock(mutex_);
    std::uint64_t total = 0;
    for (const auto& entry : scan_locked()) {
        total += entry.stored_bytes;
    }
    return total;
}

std::size_t Quarantine::count() const {
    const std::lock_guard<std::mutex> lock(mutex_);
    return scan_locked().size();
}

std::vector<QuarantineEntry> Quarantine::entries() const {
    const std::lock_guard<std::mutex> lock(mutex_);
    return scan_locked();
}

}  // namespace arapuca::capture
