#include <arapuca/core/event_bus.hpp>
#include <arapuca/core/limits.hpp>

#include <algorithm>
#include <utility>

namespace arapuca::core {

EventBus::EventBus(std::size_t capacity) : capacity_(capacity == 0 ? 1 : capacity) {}

namespace {

/// Events that wait for room instead of being dropped at once, and that are
/// never displaced: what the alerts and the capture pipeline depend on. The
/// lifecycle events are here because the sensor_silent alert and the drop
/// counters live in them: a stop lost to a full bus is a shutdown nobody can
/// tell from a crash.
bool preserved(EventType type) {
    return service_of(type) == "capture" || type == EventType::SshAuthAttempt ||
           type == EventType::TelnetAuthAttempt || type == EventType::HttpLoginAttempt ||
           type == EventType::HoneypotLifecycle;
}

/// A preserved event that waits for room. An HTTP login does not: it is
/// published from the HTTP server's worker, and a flood of login posts on a
/// full bus would hold every worker for the whole wait. It still displaces
/// plain requests and is never displaced itself.
bool waits_for_room(EventType type) {
    return preserved(type) && type != EventType::HttpLoginAttempt;
}

/// Plain HTTP requests are the first thing given up under pressure.
bool displaceable(EventType type) {
    return service_of(type) == "http" && !preserved(type);
}

}  // namespace

bool EventBus::publish(Event event) {
    constexpr std::size_t kMaxBytes = limits::kMaxEventBusBytes;
    // An estimate, not the serialized line. The writer serializes every event
    // anyway, and doing it here as well doubled the work for each event,
    // including the ones about to be dropped.
    const std::size_t bytes = sizeof(Event) + event.approximate_bytes();
    const bool wait = waits_for_room(event.type);
    const bool may_displace = !displaceable(event.type);
    const auto deadline = std::chrono::steady_clock::now() +
                          std::chrono::milliseconds(limits::kEventPublishWaitMillis);

    {
        std::unique_lock lock(mutex_);
        const auto fits = [&] {
            return queue_.size() < capacity_ && bytes <= kMaxBytes - queued_bytes_;
        };
        while (!closed_ && bytes <= kMaxBytes && !fits()) {
            if (may_displace) {
                const auto http =
                    std::find_if(queue_.begin(), queue_.end(), [](const auto& queued) {
                        return displaceable(queued.event.type);
                    });
                if (http != queue_.end()) {
                    queued_bytes_ -= http->bytes;
                    queue_.erase(http);
                    ++dropped_;
                    continue;
                }
            }
            if (!wait || not_full_.wait_until(lock, deadline) == std::cv_status::timeout) {
                break;
            }
        }
        if (closed_ || !fits()) {
            ++dropped_;
            return false;
        }
        queue_.push_back({std::move(event), bytes});
        queued_bytes_ += bytes;
    }
    not_empty_.notify_one();
    return true;
}

std::size_t EventBus::consume(std::vector<Event>& out,
                              std::size_t max_events,
                              std::chrono::milliseconds timeout) {
    std::unique_lock<std::mutex> lock(mutex_);
    if (queue_.empty() && !closed_) {
        not_empty_.wait_for(lock, timeout, [this] { return !queue_.empty() || closed_; });
    }

    std::size_t moved = 0;
    while (moved < max_events && !queue_.empty()) {
        out.push_back(std::move(queue_.front().event));
        queued_bytes_ -= queue_.front().bytes;
        queue_.pop_front();
        ++moved;
    }
    lock.unlock();
    if (moved != 0) {
        not_full_.notify_all();
    }
    return moved;
}

void EventBus::close() {
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        closed_ = true;
    }
    not_empty_.notify_all();
    not_full_.notify_all();
}

bool EventBus::closed() const {
    const std::lock_guard<std::mutex> lock(mutex_);
    return closed_;
}

std::size_t EventBus::size() const {
    const std::lock_guard<std::mutex> lock(mutex_);
    return queue_.size();
}

std::uint64_t EventBus::dropped() const {
    const std::lock_guard<std::mutex> lock(mutex_);
    return dropped_;
}

}  // namespace arapuca::core
