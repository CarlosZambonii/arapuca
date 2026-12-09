#include <arapuca/core/limits.hpp>
#include <arapuca/ssh/pid_lease.hpp>

#include <mutex>
#include <unordered_map>

namespace arapuca::ssh {

namespace {

struct Table {
    std::mutex mutex;
    std::unordered_map<int, const PidLease*> holders;
};

Table& table() {
    static Table instance;
    return instance;
}

}  // namespace

PidLease::~PidLease() {
    Table& t = table();
    const std::scoped_lock lock(t.mutex);
    for (const int pid : mine_) {
        const auto found = t.holders.find(pid);
        if (found != t.holders.end() && found->second == this) {
            t.holders.erase(found);
        }
    }
}

bool PidLease::claim(int pid) {
    Table& t = table();
    const std::scoped_lock lock(t.mutex);
    const auto [found, inserted] = t.holders.try_emplace(pid, this);
    if (!inserted) {
        return found->second == this;
    }
    if (mine_.size() >= limits::kMaxLeasedPids) {
        t.holders.erase(found);
        return true;
    }
    mine_.push_back(pid);
    return true;
}

bool PidLease::held_by_other(int pid) const {
    Table& t = table();
    const std::scoped_lock lock(t.mutex);
    const auto found = t.holders.find(pid);
    return found != t.holders.end() && found->second != this;
}

std::size_t PidLease::held_count() {
    Table& t = table();
    const std::scoped_lock lock(t.mutex);
    return t.holders.size();
}

}  // namespace arapuca::ssh
