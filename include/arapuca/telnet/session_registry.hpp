// The logins on this camera, shared by every Telnet session: the utmp
// the fake has, so uptime counts real users and who lists every login.
//
// The SSH side has no such registry either (its w shows only its own
// entry), so this one is Telnet's for now; SSH should follow in a later
// pass rather than sharing one table across two personas' shells.
#pragma once

#include <chrono>
#include <mutex>
#include <string>
#include <utility>
#include <vector>

namespace arapuca::telnet {

/// One login: who it is, on which pty, from where, and since when. The
/// host is address:port as telnetd wrote it, or empty when the peer could
/// not be read, as utmp leaves it.
struct TelnetSessionEntry {
    std::string username;
    std::string tty;  // pts/N, handed out in order of login
    std::string host;
    std::chrono::system_clock::time_point login_time;
};

/// The shared utmp. Entries are added at login and removed at logout; a
/// session that never registers (the unit tests' shells) simply is not
/// in it, and uptime/who fall back to the one session they see.
class TelnetSessionRegistry {
public:
    /// Register a login and take the next pts/N. The returned entry is
    /// the one to remove at logout.
    TelnetSessionEntry add(std::string username,
                           std::string host,
                           std::chrono::system_clock::time_point login_time) {
        const std::lock_guard<std::mutex> lock(mutex_);
        TelnetSessionEntry entry{
            std::move(username), "pts/" + std::to_string(next_tty_++), std::move(host), login_time};
        entries_.push_back(entry);
        return entry;
    }

    /// Remove the entry add() returned. Entries are unique by tty, so
    /// that is what identifies one.
    void remove(const TelnetSessionEntry& entry) {
        const std::lock_guard<std::mutex> lock(mutex_);
        std::erase_if(entries_,
                      [&](const TelnetSessionEntry& held) { return held.tty == entry.tty; });
    }

    [[nodiscard]] std::vector<TelnetSessionEntry> list() const {
        const std::lock_guard<std::mutex> lock(mutex_);
        return entries_;
    }

private:
    mutable std::mutex mutex_;
    std::vector<TelnetSessionEntry> entries_;
    unsigned next_tty_ = 0;
};

/// The one registry every Telnet session shares.
inline TelnetSessionRegistry& telnet_sessions() {
    static TelnetSessionRegistry registry;
    return registry;
}

/// Removes the entry when the session ends, however it ends.
class TelnetSessionRegistration {
public:
    TelnetSessionRegistration(TelnetSessionRegistry& registry, TelnetSessionEntry entry)
        : registry_(registry), entry_(std::move(entry)) {}

    ~TelnetSessionRegistration() {
        registry_.remove(entry_);
    }

    TelnetSessionRegistration(const TelnetSessionRegistration&) = delete;
    TelnetSessionRegistration& operator=(const TelnetSessionRegistration&) = delete;
    TelnetSessionRegistration(TelnetSessionRegistration&&) = delete;
    TelnetSessionRegistration& operator=(TelnetSessionRegistration&&) = delete;

    [[nodiscard]] const TelnetSessionEntry& entry() const {
        return entry_;
    }

private:
    TelnetSessionRegistry& registry_;
    TelnetSessionEntry entry_;
};

}  // namespace arapuca::telnet
