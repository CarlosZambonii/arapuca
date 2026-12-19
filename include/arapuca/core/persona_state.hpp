// The small piece of persona state that survives a restart.
//
// A honeypot that restarts must not travel back in time: the boot epoch of
// each persona, the HTTP access counter, the last logins and a curated
// handful of files an attacker left in /tmp are kept in one private file in
// the state directory (the directory that already holds the SSH host key).
// Everything in it is bounded, because some of it is attacker chosen: the
// caps below are enforced when state is recorded and again when it is read
// back, so a state file an attacker somehow influenced cannot grow the
// sensor's memory or disk without limit.
//
// Nothing here is ever executed or replayed as a command. A remembered file
// is put back into the fake filesystem as data, exactly as the attacker left
// it, and the auth log lines are shown as text. Safety invariant S1 holds.
#pragma once

#include <array>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <iosfwd>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <vector>

namespace arapuca::core {

/// A file an attacker left in /tmp that the persona remembers between
/// sessions. Content is capped hard; see PersonaState.
struct RememberedFile {
    /// Base name for a top-level /tmp mark, else a relative path
    /// under a remembered root (tmp/sub/file, home/<user>/file,
    /// dev/shm/file). Never absolute, never with "..".
    std::string name;
    std::string content;
    std::string owner;
    std::int64_t mtime_epoch = 0;
    /// Which persona's /tmp it belongs to ("ssh" or "telnet"): a mark
    /// left on the camera must not appear on the Ubuntu host.
    std::string persona = "ssh";
    /// The mode `ls -l` showed, so a mark chmodded 777 is still 777 on
    /// the next visit. Empty keeps the default a new file gets.
    // NOLINTNEXTLINE(readability-redundant-member-init): aggregate callers omit it
    std::string mode{};
    /// The inode it had, so stat does not renumber a returning mark.
    /// Zero: the filesystem assigns one when it is seeded.
    std::uint64_t inode = 0;
    /// The size `ls -l` showed when the content was truncated to the
    /// per-file cap: the file comes back that size, not vanished and
    /// not shrunk. Zero means the size of the content.
    std::uint64_t declared_size = 0;
    /// Recency order within the remembered set, for files whose mtimes
    /// tie: the cap evicts by this and the mtime, never by name.
    std::uint64_t order = 0;
    /// The group ls -l showed; empty keeps the owner's name.
    // NOLINTNEXTLINE(readability-redundant-member-init): aggregate callers omit it
    std::string group{};
};

/// The last successful login of one user, for the MOTD and auth.log.
struct LastLogin {
    std::int64_t epoch = 0;
    std::string address;
    std::uint16_t port = 0;
};

class PersonaState {
public:
    /// Caps on the curated memory. Sixteen small files is a mark an
    /// attacker recognises on return; it is not a storage service.
    static constexpr std::size_t kMaxRememberedFiles = 16;
    static constexpr std::size_t kMaxRememberedFileBytes = 4096;
    static constexpr std::size_t kMaxRememberedTotalBytes = std::size_t{32} * 1024;
    static constexpr std::size_t kMaxAuthLogLines = 32;
    static constexpr std::size_t kMaxLastLogins = 16;

    /// An empty path keeps the state in memory only, for tests and for a
    /// service started without the shared store. A path that cannot be read
    /// or written degrades to in-memory state rather than refusing to
    /// start: a sensor with a frozen clock is worse than one whose clock
    /// resets, but a sensor that does not start collects nothing.
    explicit PersonaState(std::filesystem::path path = {});

    PersonaState(const PersonaState&) = delete;
    PersonaState& operator=(const PersonaState&) = delete;
    PersonaState(PersonaState&&) = delete;
    PersonaState& operator=(PersonaState&&) = delete;
    ~PersonaState() = default;

    /// The boot epoch of a persona: when the fake machine booted, in wall
    /// clock seconds. The first time a persona is seen it is
    /// `now - initial_uptime`, so a fresh sensor answers with the uptime
    /// its persona claims; after that the stored epoch wins, so uptime
    /// keeps growing across restarts and never goes backwards. A stored
    /// epoch in the future (the wall clock moved back) is pulled back to
    /// keep at least the uptime last recorded.
    [[nodiscard]] std::int64_t boot_epoch(const std::string& persona,
                                          double initial_uptime,
                                          std::int64_t now_epoch);

    /// Record that the persona has been up this long, so a later restart
    /// with a moved wall clock still does not go backwards. Saved at most
    /// once a minute per persona; the boot epoch alone carries the normal
    /// restart case.
    void note_uptime(const std::string& persona, double uptime_seconds, std::int64_t now_epoch);

    /// The persisted HTTP access counter for a persona, and recording a new
    /// total. The total only ever grows: a smaller value is ignored, so
    /// server-status never reports fewer accesses after a restart.
    [[nodiscard]] std::uint64_t accesses(const std::string& persona);
    void record_accesses(const std::string& persona, std::uint64_t total);

    /// Remembered /tmp files of one persona, oldest first.
    [[nodiscard]] std::vector<RememberedFile> remembered_files(const std::string& persona = "ssh");
    /// Replace the remembered set with `files`, applying every cap: names
    /// must be plain base names (a space in one is fine), each file is
    /// truncated to the per-file cap with its declared size kept, and
    /// files past the count or total cap are dropped oldest first, per
    /// persona. Returns what was actually kept.
    std::vector<RememberedFile> remember_files(std::vector<RememberedFile> files);

    /// Merge one session's /tmp into the remembered set of `persona`:
    /// `upserts` replace
    /// same-named files, `removals` drop names that session was handed and
    /// deleted, and files another session left are kept. Caps apply to the
    /// merged set. Returns what was kept; the state file is rewritten only
    /// when the set actually changed, so harvesting after every command
    /// does not wear the disk.
    std::vector<RememberedFile> update_remembered(std::vector<RememberedFile> upserts,
                                                  const std::set<std::string>& removals,
                                                  const std::string& persona = "ssh");

    /// Auth log lines the persona has accumulated, oldest first. Lines are
    /// sanitised to one printable line each and capped in count and size.
    [[nodiscard]] std::vector<std::string> auth_log_lines();
    void append_auth_log(const std::vector<std::string>& lines);

    [[nodiscard]] std::optional<LastLogin> last_login(const std::string& user);
    void record_login(const std::string& user, LastLogin login);

    /// The sshd pid of the next session of `persona`, claimed from the
    /// persisted counter: logins only ever move forward, across
    /// restarts too, stepping by `step` the way other processes run
    /// between two logins. The counter wraps inside the five digit
    /// range ps gives a pid.
    int claim_session_pid(const std::string& persona, int step);

    /// Whether the state file is being written. False for in-memory state
    /// and after a write failure, which is logged once.
    [[nodiscard]] bool persistent() const {
        return persistent_;
    }

private:
    struct Persona {
        std::int64_t boot_epoch = 0;
        std::uint64_t accesses = 0;
        std::int64_t last_uptime = 0;
        std::int64_t last_noted_epoch = 0;
        int next_session_pid = 0;  ///< 0: no session claimed yet
    };

    void load();
    void load_line(const std::string& line);
    // One helper per state-file record kind, each reading the fields
    // after the kind word. A malformed record is skipped, never fatal:
    // the file is a cache of a persona, not a contract.
    void load_persona_line(std::istream& fields);
    void load_tmpfile3_line(std::istream& fields);
    void load_tmpfile2_line(std::istream& fields);
    void load_tmpfile_line(std::istream& fields);
    void load_authlog_line(std::istream& fields);
    void load_login_line(std::istream& fields);
    void save_locked();
    Persona& persona_locked(const std::string& name, double initial_uptime, std::int64_t now);

    std::filesystem::path path_;
    bool persistent_ = false;
    bool save_failed_ = false;
    std::mutex mutex_;
    std::map<std::string, Persona> personas_;
    std::vector<RememberedFile> remembered_;
    std::vector<std::string> auth_log_;
    std::map<std::string, LastLogin> last_logins_;
};

/// A persona's live clock: uptime derived from the persisted boot epoch,
/// advanced by the monotonic clock within the process so it moves even
/// between two commands of one line and never steps backwards while the
/// sensor runs.
class PersonaClock {
public:
    PersonaClock(std::shared_ptr<PersonaState> state, std::string persona, double initial_uptime);

    /// A clock with no store behind it: the boot epoch is fixed at
    /// construction. Unit tests use it to pin a persona to a known boot.
    static std::shared_ptr<PersonaClock> fixed(std::string persona,
                                               double initial_uptime,
                                               std::int64_t now_epoch);

    [[nodiscard]] double uptime_seconds() const;
    [[nodiscard]] double uptime_seconds(std::int64_t now_epoch,
                                        std::chrono::steady_clock::time_point steady_now) const;

    [[nodiscard]] std::int64_t boot_epoch() const {
        return boot_epoch_;
    }

    [[nodiscard]] const std::string& persona() const {
        return persona_;
    }

    [[nodiscard]] const std::shared_ptr<PersonaState>& state() const {
        return state_;
    }

    /// Tell the store how long the persona has been up (throttled there).
    void note_uptime() const;

private:
    PersonaClock(std::shared_ptr<PersonaState> state,
                 std::string persona,
                 double initial_uptime,
                 std::int64_t boot_epoch);

    std::shared_ptr<PersonaState> state_;
    std::string persona_;
    std::int64_t boot_epoch_ = 0;
    double base_uptime_ = 0.0;
    std::chrono::steady_clock::time_point steady_start_ = std::chrono::steady_clock::now();
};

/// The load averages a persona reports at a given uptime. A deterministic
/// function of the uptime, so two sessions asking at the same moment agree
/// and the numbers drift slowly the way a real load does, instead of
/// sitting at one frozen triple forever. The camera idles near 1.0, the
/// Ubuntu host near 0.1.
[[nodiscard]] std::array<double, 3> persona_load(const std::string& persona, double uptime_seconds);

/// Wall clock seconds now, for callers that need an epoch.
[[nodiscard]] std::int64_t now_epoch_seconds();

}  // namespace arapuca::core
