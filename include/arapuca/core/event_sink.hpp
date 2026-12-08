// Where events end up: one JSON object per line, in a file the New Relic
// Infrastructure Agent tails.
//
// Rotation: the file is opened in append mode and can be reopened on demand.
// logrotate is configured with `create` plus a postrotate signal rather than
// `copytruncate`, because copytruncate races with an appending writer and can
// lose or duplicate the tail of the file. On the signal the sink calls
// reopen(), which opens the path and replaces the old descriptor on success.
#pragma once

#include <arapuca/core/event.hpp>

#include <cstdio>
#include <filesystem>
#include <memory>
#include <mutex>
#include <string>

namespace arapuca::core {

/// The integration point for any other destination. A new one implements
/// this interface and is fed by the writer thread in main.cpp, which is the
/// only caller of write() and flush(), so an implementation needs no locking
/// of its own against the daemon. It must not block that thread for long:
/// a slow destination queues and drops, as the bus does, and reports what it
/// dropped. The JSONL file stays the record of truth that the New Relic agent
/// tails; nothing else is wired in today.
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
                  std::chrono::milliseconds flush_interval = std::chrono::milliseconds{1000});

    JsonlFileSink(const JsonlFileSink&) = delete;
    JsonlFileSink& operator=(const JsonlFileSink&) = delete;
    JsonlFileSink(JsonlFileSink&&) = delete;
    JsonlFileSink& operator=(JsonlFileSink&&) = delete;
    ~JsonlFileSink() override;

    void write(const Event& event) override;
    void flush() override;

    /// Flush when the configured interval has elapsed, including while idle.
    void flush_if_due();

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

private:
    bool open_locked();
    void flush_locked();

    mutable std::mutex mutex_;
    std::filesystem::path path_;
    std::unique_ptr<std::FILE, detail::FileCloser> file_;
    std::size_t flush_every_;
    std::chrono::milliseconds flush_interval_;
    std::size_t since_flush_ = 0;
    TimePoint last_flush_;
    std::uint64_t written_ = 0;
    std::uint64_t write_failures_ = 0;
};

}  // namespace arapuca::core
