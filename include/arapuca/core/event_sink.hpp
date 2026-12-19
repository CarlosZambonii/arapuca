// Where events end up: one JSON object per line, in a file the New Relic
// Infrastructure Agent tails.
//
// Rotation: the file is opened in append mode and can be reopened on demand.
// The sink also rotates by size itself, keeping one rotated file beside
// the log: logrotate runs on a timer, and a flood between runs must not
// fill the volume first. Events that cannot be written because rotation
// failed are dropped and counted, never silently.
// logrotate is configured with `create` plus a postrotate signal rather than
// `copytruncate`, because copytruncate races with an appending writer and can
// lose or duplicate the tail of the file. On the signal the sink calls
// reopen(), which opens the path and replaces the old descriptor on success.
#pragma once

#include <arapuca/core/event.hpp>
#include <arapuca/core/limits.hpp>

#include <cstdio>
#include <filesystem>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

namespace arapuca::core {

/// The integration point for any other destination. A new one implements
/// this interface and is fed by the writer thread in main.cpp, which is the
/// only caller of write(), flush() and flush_if_due(), so an implementation
/// needs no locking of its own against the daemon. It must not block that
/// thread for long: a slow destination queues and drops, as the bus does,
/// and reports what it dropped. The JSONL file stays the record of truth
/// that the New Relic agent tails; nothing else is wired in today.
class EventSink {
public:
    EventSink() = default;
    EventSink(const EventSink&) = delete;
    EventSink& operator=(const EventSink&) = delete;
    EventSink(EventSink&&) = delete;
    EventSink& operator=(EventSink&&) = delete;
    virtual ~EventSink() = default;

    virtual void write(const Event& event) = 0;
    virtual void flush() = 0;

    /// Flush when due, including while idle. The default flushes outright;
    /// a sink with a cadence of its own (JsonlFileSink) overrides it.
    virtual void flush_if_due() {
        flush();
    }
};

namespace detail {

/// Closes a FILE* and reports a close failure, which can mean buffered events
/// never reached the disk.
struct FileCloser {
    void operator()(std::FILE* file) const noexcept;
};

}  // namespace detail

/// Appends one line per event to a file.
class JsonlFileSink final : public EventSink {
public:
    /// `flush_every` events, or every `flush_interval`, whichever comes first.
    /// A honeypot values not losing the last events before a crash more than
    /// it values write throughput, so the defaults are deliberately eager.
    JsonlFileSink(std::filesystem::path path,
                  std::size_t flush_every = 16,
                  std::chrono::milliseconds flush_interval = std::chrono::milliseconds{1000},
                  std::uint64_t max_bytes = limits::kMaxEventLogBytes);

    JsonlFileSink(const JsonlFileSink&) = delete;
    JsonlFileSink& operator=(const JsonlFileSink&) = delete;
    JsonlFileSink(JsonlFileSink&&) = delete;
    JsonlFileSink& operator=(JsonlFileSink&&) = delete;
    ~JsonlFileSink() override;

    void write(const Event& event) override;
    void flush() override;

    /// Flush when the configured interval has elapsed, including while idle.
    void flush_if_due() override;

    /// Close and reopen the target path. Called after logrotate has moved the
    /// old file aside.
    bool reopen();

    [[nodiscard]] const std::filesystem::path& path() const {
        return path_;
    }

    [[nodiscard]] std::uint64_t written() const;

    /// Events whose line did not reach the file in full, usually a full disk.
    /// Reported in the lifecycle event, because a silent gap in the log is
    /// worse than a noisy one.
    [[nodiscard]] std::uint64_t write_failures() const;

    /// Times the sink rotated the log aside by size.
    [[nodiscard]] std::uint64_t rotations() const;

    /// Events dropped because the log was at its size cap and rotation
    /// failed. Counted and reported in the lifecycle event, so a gap
    /// made by the cap is visible rather than silent.
    [[nodiscard]] std::uint64_t quota_dropped() const;

    /// Bytes of previous rotated files a rotation overwrote. The sink
    /// keeps one rotated file, so each rotation discards the one
    /// before it; counted and reported, so that loss is visible
    /// instead of silent.
    [[nodiscard]] std::uint64_t rotation_discarded_bytes() const;

private:
    /// Open the path in append mode and swap it in on success; on
    /// failure the descriptor already held stays, so one failed
    /// reopen never silences the sink. With `preserve_mode` the new
    /// file takes the mode of the one it replaces, so rotating a
    /// 0600 log under a 0022 umask does not bring it back 0644. The
    /// logrotate reopen does not preserve: logrotate created that
    /// file with the mode the operator chose for it.
    bool open_locked(bool preserve_mode = false);
    void flush_locked();
    bool rotate_locked();

    mutable std::mutex mutex_;
    std::filesystem::path path_;
    std::unique_ptr<std::FILE, detail::FileCloser> file_;
    std::size_t flush_every_;
    std::chrono::milliseconds flush_interval_;
    std::size_t since_flush_ = 0;
    /// Lines not yet written to the descriptor: the flush cadence
    /// is the sink's, not stdio's, so a short write's stopping
    /// point is known and repairable.
    std::string pending_;
    TimePoint last_flush_;
    std::uint64_t written_ = 0;
    std::uint64_t write_failures_ = 0;
    std::uint64_t max_bytes_;
    std::uint64_t bytes_in_file_ = 0;
    std::uint64_t rotations_ = 0;
    std::uint64_t quota_dropped_ = 0;
    std::uint64_t rotation_discarded_bytes_ = 0;
    /// A rotation renamed the log aside but could not open its
    /// replacement: the descriptor held points at the rotated file,
    /// and the next write retries the open before dropping anything.
    bool needs_reopen_ = false;
    /// A logrotate reopen failed: retried on the next write, which
    /// meanwhile still lands in the file already held.
    bool reopen_pending_ = false;
};

/// Sends every event to every attached sink, in attach order, so a second
/// destination can be added without touching the writer thread. A sink that
/// throws is isolated: the failure is logged and counted, and the other
/// sinks still get the event, in the same style as JsonlFileSink's own
/// failure log (first time, then rarely, so a broken sink does not flood
/// the operator log). Nothing but the JSONL file is attached today; this is
/// the integration point, not an integration.
class FanOutSink final : public EventSink {
public:
    FanOutSink() = default;
    FanOutSink(const FanOutSink&) = delete;
    FanOutSink& operator=(const FanOutSink&) = delete;
    FanOutSink(FanOutSink&&) = delete;
    FanOutSink& operator=(FanOutSink&&) = delete;
    ~FanOutSink() override = default;

    /// Attach a sink. Sinks are called in the order they were attached.
    void add(std::unique_ptr<EventSink> sink);

    [[nodiscard]] std::size_t size() const {
        return sinks_.size();
    }

    void write(const Event& event) override;
    void flush() override;
    void flush_if_due() override;

    /// Events a sink failed to take because it threw, by sink, in attach
    /// order. A sink that counts its own failures (JsonlFileSink does)
    /// reports them itself; this counts the calls that threw instead, write
    /// and flush alike, as JsonlFileSink::write_failures does.
    [[nodiscard]] std::vector<std::uint64_t> write_failures() const;

private:
    struct Attached {
        std::unique_ptr<EventSink> sink;
        std::uint64_t failures = 0;
    };

    /// Call every attached sink. A sink that throws is isolated: logged and
    /// counted, and the rest still run.
    void for_each(const std::function<void(EventSink&)>& call, const char* action);

    std::vector<Attached> sinks_;
};

}  // namespace arapuca::core
