#include <arapuca/core/event_sink.hpp>
#include <arapuca/core/logging.hpp>

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cerrno>
#include <optional>
#include <stdexcept>
#include <string_view>
#include <system_error>
#include <utility>

namespace arapuca::core {

namespace detail {

void FileCloser::operator()(std::FILE* file) const noexcept {
    if (file == nullptr) {
        return;
    }
    if (std::fclose(file) != 0) {
        // Close is where buffered data is finally written, so a failure here
        // can mean events that were accepted never reached the disk. It cannot
        // be thrown from, but it must not be invisible either. The logger can
        // throw (a full disk, an allocation), and this is noexcept: a throw
        // here would be std::terminate inside a destructor.
        try {
            log().error("closing the event log failed, buffered events may be lost");
        } catch (...) {  // NOLINT(bugprone-empty-catch)
        }
    }
}

}  // namespace detail

JsonlFileSink::JsonlFileSink(std::filesystem::path path,
                             std::size_t flush_every,
                             std::chrono::milliseconds flush_interval,
                             std::uint64_t max_bytes)
    : path_(std::move(path)),
      flush_every_(flush_every == 0 ? 1 : flush_every),
      flush_interval_(flush_interval),
      last_flush_(Clock::now()),
      max_bytes_(max_bytes) {
    const std::lock_guard<std::mutex> lock(mutex_);
    if (!open_locked()) {
        throw std::runtime_error("cannot open event log: " + path_.string());
    }
}

JsonlFileSink::~JsonlFileSink() {
    const std::lock_guard<std::mutex> lock(mutex_);
    if (file_) {
        flush_locked();
        file_.reset();
    }
}

bool JsonlFileSink::open_locked(bool preserve_mode) {
    const std::filesystem::path parent = path_.parent_path();
    if (!parent.empty()) {
        std::error_code ec;
        std::filesystem::create_directories(parent, ec);
    }

    // The mode of the file being replaced, read from the descriptor
    // held so a path swapped under the sink cannot choose it.
    std::optional<mode_t> mode;
    if (preserve_mode && file_) {
        struct stat info {};

        if (::fstat(::fileno(file_.get()), &info) == 0) {
            mode = info.st_mode & 07777;
        }
    }

    // Append mode, so a concurrent reader such as the New Relic agent and a
    // logrotate `create` never truncate what has already been written.
    // O_NOFOLLOW refuses a symlink planted at the path, O_NONBLOCK
    // keeps a FIFO there from blocking the writer thread for ever,
    // and the file is created 0600 with the mode set on the
    // descriptor before any byte is written: no window at 0644.
    // Created here, it is 0600 from the first moment. Already
    // there (logrotate's `create`, an operator's file), its mode
    // stands unless a rotation is preserving the replaced file's.
    // open and fcntl are variadic C APIs; there is no typed spelling.
    // NOLINTBEGIN(cppcoreguidelines-pro-type-vararg,hicpp-vararg)
    int descriptor =
        ::open(path_.c_str(),
               O_WRONLY | O_APPEND | O_CREAT | O_EXCL | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC,
               0600);
    const bool created = descriptor >= 0;
    if (!created && errno == EEXIST) {
        descriptor =
            ::open(path_.c_str(), O_WRONLY | O_APPEND | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    }
    // NOLINTEND(cppcoreguidelines-pro-type-vararg,hicpp-vararg)
    if (descriptor < 0) {
        return false;
    }

    struct stat opened {};

    if (::fstat(descriptor, &opened) != 0 || !S_ISREG(opened.st_mode)) {
        (void)::close(descriptor);
        return false;
    }
    // A regular file never blocks; clear the flag so writes keep
    // their ordinary semantics.
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-vararg,hicpp-vararg)
    const int flags = ::fcntl(descriptor, F_GETFL);
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-vararg,hicpp-vararg)
    const bool cleared = flags >= 0 && ::fcntl(descriptor, F_SETFL, flags & ~O_NONBLOCK) == 0;
    if (!cleared) {
        (void)::close(descriptor);
        return false;
    }
    if ((created || mode) && ::fchmod(descriptor, mode.value_or(0600)) != 0) {
        // Keeping the old descriptor beats serving the log at a wider
        // mode than the one it had.
        log().error("setting the event log mode after rotation failed");
        (void)::close(descriptor);
        return false;
    }
    decltype(file_) next(::fdopen(descriptor, "ae"));
    if (!next) {
        (void)::close(descriptor);
        return false;
    }
    if (file_) {
        flush_locked();
    }
    file_.swap(next);
    needs_reopen_ = false;
    reopen_pending_ = false;

    // What is already in the file counts against the cap: a log left
    // oversized by a previous run rotates on the first write, not
    // after another cap's worth of events.
    struct stat info {};

    bytes_in_file_ = ::fstat(::fileno(file_.get()), &info) == 0 && info.st_size > 0
                         ? static_cast<std::uint64_t>(info.st_size)
                         : 0;
    // Text a failed flush left pending lands in this file now: it counts
    // here, so the cap and a later short write's repair see it.
    bytes_in_file_ += pending_.size();
    return true;
}

bool JsonlFileSink::rotate_locked() {
    flush_locked();
    const std::filesystem::path rotated = path_.string() + ".1";
    // What the rename would discard, and whether it may: a symlink or
    // anything else that is not a regular file where the rotated log
    // lands is not replaced. The link an operator planted, or one
    // planted for them, stands, and the caller drops and counts.
    std::uint64_t discarded = 0;
    std::error_code status_error;
    const auto rotated_status = std::filesystem::symlink_status(rotated, status_error);
    if (!status_error && std::filesystem::exists(rotated_status)) {
        if (!std::filesystem::is_regular_file(rotated_status)) {
            if (quota_dropped_ % 1000 == 0) {
                log().error("rotating the event log refused: {} is not a regular file",
                            rotated.string());
            }
            return false;
        }
        const auto size = std::filesystem::file_size(rotated, status_error);
        if (!status_error) {
            discarded = size;
        }
    }
    // The descriptor is not let go before the rename: it follows the
    // inode to the rotated name, so a rename or reopen that fails
    // leaves the sink writing to a real file instead of holding
    // nothing and dropping every event until restart.
    std::error_code error;
    std::filesystem::rename(path_, rotated, error);
    if (error) {
        // Keep writing to the log that is there rather than lose the
        // sink entirely; the caller drops this event and counts it,
        // and the next event tries the rotation again.
        if (quota_dropped_ % 1000 == 0) {
            log().error("rotating the event log failed: {}", error.message());
        }
        return false;
    }
    rotation_discarded_bytes_ += discarded;
    // The rotation happened at the rename, whether or not the
    // replacement opens yet: counting it only on open undercounted
    // a rotation whose reopen never succeeded.
    ++rotations_;
    if (!open_locked(true)) {
        if (quota_dropped_ % 1000 == 0) {
            log().error("reopening the event log after rotation failed");
        }
        // The log is renamed aside and the descriptor points at it;
        // the next write retries opening the replacement.
        needs_reopen_ = true;
        return false;
    }
    return true;
}

void JsonlFileSink::write(const Event& event) {
    const std::string line = event.to_jsonl();

    const std::lock_guard<std::mutex> lock(mutex_);
    if (reopen_pending_ && file_) {
        // A failed logrotate reopen is retried here; until it
        // succeeds the event still lands in the file already held,
        // rather than the sink staying on the rotated inode for
        // ever because SIGHUP came once.
        (void)open_locked();
    }
    if (!file_ || needs_reopen_) {
        // One failed rotation or reopen must not silence the sink
        // until restart: opening the path again is retried here, on
        // the write that needs it.
        const bool completing_rotation = needs_reopen_;
        if (!open_locked(true)) {
            if (completing_rotation) {
                ++quota_dropped_;
                if (quota_dropped_ == 1 || quota_dropped_ % 1000 == 0) {
                    log().error(
                        "event log still cannot be reopened after rotation, {} event(s) dropped",
                        quota_dropped_);
                }
            } else {
                ++write_failures_;
            }
            return;
        }
    }

    // The size cap. A single line larger than the cap is still written
    // to an empty file, or it could never be written at all; the cap
    // bounds the file to itself plus one line.
    // Only what is on disk decides whether there is a file to rotate:
    // text still pending after a failed flush follows into the new file,
    // and counting it here would rotate again on every event, each time
    // discarding the rotated file.
    const std::uint64_t on_disk =
        bytes_in_file_ > pending_.size() ? bytes_in_file_ - pending_.size() : 0;
    if (max_bytes_ > 0 && on_disk > 0 && bytes_in_file_ + line.size() > max_bytes_ &&
        !rotate_locked()) {
        ++quota_dropped_;
        if (quota_dropped_ == 1 || quota_dropped_ % 1000 == 0) {
            log().error("event log at its size cap and rotation failed, {} event(s) dropped",
                        quota_dropped_);
        }
        return;
    }
    if (!file_) {
        ++write_failures_;
        return;
    }

    // The disk refusing every flush must not turn into unbounded memory:
    // past the bound the event is dropped and counted, as stdio did.
    if (pending_.size() + line.size() > limits::kMaxEventSinkPendingBytes) {
        ++write_failures_;
        if (write_failures_ == 1 || write_failures_ % 1000 == 0) {
            log().error("event log not taking writes, {} bytes pending, {} failures so far",
                        pending_.size(),
                        write_failures_);
        }
        return;
    }

    // Buffered here, written by flush_locked: the cadence decides
    // when bytes reach the descriptor, and a short write there
    // knows exactly how much of the pending text landed.
    pending_ += line;
    bytes_in_file_ += line.size();

    ++written_;
    ++since_flush_;

    const auto now = Clock::now();
    if (since_flush_ >= flush_every_ || now - last_flush_ >= flush_interval_) {
        flush_locked();
    }
}

void JsonlFileSink::flush_locked() {
    if (!file_) {
        return;
    }
    // last_flush_ moves on either way, so a failing disk is retried once per
    // interval rather than on every event. since_flush_ is cleared only on
    // success: it is what tells flush_if_due there is still something
    // pending, and clearing it after a failure left those events
    // unwritten until another event happened to arrive.
    last_flush_ = Clock::now();
    const int descriptor = ::fileno(file_.get());
    std::size_t produced = 0;
    while (produced < pending_.size()) {
        const std::string_view rest = std::string_view(pending_).substr(produced);
        const ssize_t count = ::write(descriptor, rest.data(), rest.size());
        if (count < 0 && errno == EINTR) {
            continue;
        }
        if (count <= 0) {
            break;
        }
        produced += static_cast<std::size_t>(count);
    }
    if (produced < pending_.size()) {
        ++write_failures_;
        if (write_failures_ == 1 || write_failures_ % 1000 == 0) {
            log().error("short write to the event log ({} of {} bytes), {} failures so far",
                        produced,
                        pending_.size(),
                        write_failures_);
        }
        if (produced == 0) {
            // Nothing landed: the whole pending text stays for the
            // next flush to retry.
            std::clearerr(file_.get());
            return;
        }
        // Part landed, ending mid-line: truncate the torn tail
        // back to the last complete line, so the next event is its
        // own parseable line instead of gluing onto corrupt text.
        // Appending a newline cannot do this on a full disk.
        const std::uint64_t base =
            bytes_in_file_ > pending_.size() ? bytes_in_file_ - pending_.size() : 0;
        const std::size_t newline = pending_.rfind('\n', produced - 1);
        const std::size_t keep = newline == std::string::npos ? 0 : newline + 1;
        if (::ftruncate(descriptor, static_cast<off_t>(base + keep)) == 0) {
            bytes_in_file_ = base + keep;
        } else {
            bytes_in_file_ = base + produced;
        }
        pending_.clear();
        std::clearerr(file_.get());
        return;
    }
    pending_.clear();
    if (::fdatasync(descriptor) != 0) {
        ++write_failures_;
        std::clearerr(file_.get());
        log().error("flushing the event log failed, {} event(s) still pending", since_flush_);
        return;
    }
    since_flush_ = 0;
}

void JsonlFileSink::flush() {
    const std::lock_guard<std::mutex> lock(mutex_);
    if (file_) {
        flush_locked();
    }
}

void JsonlFileSink::flush_if_due() {
    const std::lock_guard<std::mutex> lock(mutex_);
    if (file_ && since_flush_ > 0 && Clock::now() - last_flush_ >= flush_interval_) {
        flush_locked();
    }
}

bool JsonlFileSink::reopen() {
    const std::lock_guard<std::mutex> lock(mutex_);
    const bool opened = open_locked();
    reopen_pending_ = !opened;
    return opened;
}

std::uint64_t JsonlFileSink::written() const {
    const std::lock_guard<std::mutex> lock(mutex_);
    return written_;
}

std::uint64_t JsonlFileSink::write_failures() const {
    const std::lock_guard<std::mutex> lock(mutex_);
    return write_failures_;
}

std::uint64_t JsonlFileSink::rotations() const {
    const std::lock_guard<std::mutex> lock(mutex_);
    return rotations_;
}

std::uint64_t JsonlFileSink::quota_dropped() const {
    const std::lock_guard<std::mutex> lock(mutex_);
    return quota_dropped_;
}

std::uint64_t JsonlFileSink::rotation_discarded_bytes() const {
    const std::lock_guard<std::mutex> lock(mutex_);
    return rotation_discarded_bytes_;
}

void FanOutSink::add(std::unique_ptr<EventSink> sink) {
    if (sink != nullptr) {
        sinks_.push_back(Attached{std::move(sink), 0});
    }
}

void FanOutSink::for_each(const std::function<void(EventSink&)>& call, const char* action) {
    for (std::size_t i = 0; i < sinks_.size(); ++i) {
        try {
            call(*sinks_[i].sink);
        } catch (const std::exception& error) {
            Attached& attached = sinks_[i];
            ++attached.failures;
            if (attached.failures == 1 || attached.failures % 1000 == 0) {
                log().error("event sink {} failed to {} ({} failures so far): {}",
                            i,
                            action,
                            attached.failures,
                            error.what());
            }
        } catch (...) {
            // A sink may throw something that is not a std::exception. Letting
            // it escape would unwind out of the writer thread and terminate
            // the daemon, so count it the same way, without a message to show.
            Attached& attached = sinks_[i];
            ++attached.failures;
            if (attached.failures == 1 || attached.failures % 1000 == 0) {
                log().error(
                    "event sink {} failed to {} with a non-standard exception "
                    "({} failures so far)",
                    i,
                    action,
                    attached.failures);
            }
        }
    }
}

void FanOutSink::write(const Event& event) {
    for_each([&event](EventSink& sink) { sink.write(event); }, "write an event");
}

void FanOutSink::flush() {
    for_each([](EventSink& sink) { sink.flush(); }, "flush");
}

void FanOutSink::flush_if_due() {
    for_each([](EventSink& sink) { sink.flush_if_due(); }, "flush");
}

std::vector<std::uint64_t> FanOutSink::write_failures() const {
    std::vector<std::uint64_t> failures;
    failures.reserve(sinks_.size());
    for (const Attached& attached : sinks_) {
        failures.push_back(attached.failures);
    }
    return failures;
}

}  // namespace arapuca::core
