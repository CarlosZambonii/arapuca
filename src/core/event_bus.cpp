#include <arapuca/core/event_bus.hpp>

#include <algorithm>
#include <utility>

namespace arapuca::core {

EventBus::EventBus(std::size_t capacity) : capacity_(capacity == 0 ? 1 : capacity) {}

bool EventBus::publish(Event event) {
    constexpr std::size_t kMaxBytes = std::size_t{32} * 1024 * 1024;
    const std::size_t bytes = sizeof(Event) + event.to_jsonl().size();
    const auto service = service_of(event.type);
    const bool preserve = service == "capture" || event.type == EventType::SshAuthAttempt;

    {
        std::unique_lock lock(mutex_);
        const auto fits = [&] {
            return queue_.size() < capacity_ && bytes <= kMaxBytes - queued_bytes_;
        };
        while (!closed_ && bytes <= kMaxBytes && !fits()) {
            if (service != "http") {
                const auto http =
                    std::find_if(queue_.begin(), queue_.end(), [](const auto& queued) {
                        return service_of(queued.event.type) == "http";
                    });
                if (http != queue_.end()) {
                    queued_bytes_ -= http->bytes;
                    queue_.erase(http);
                    ++dropped_;
                    continue;
                }
            }
            if (!preserve) {
                break;
            }
            not_full_.wait(lock);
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
