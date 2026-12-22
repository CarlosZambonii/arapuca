// The fake shell.
//
// It answers commands convincingly and executes nothing. Every response is
// produced from the in memory filesystem or from a fabricated string, and
// safety invariant S1 holds structurally rather than by review: there is no
// code path from here to a process.
//
// The design goal is a machine that rewards exploration. An attacker who
// reads /etc/passwd and then tries a user they found should get somewhere; one
// who runs `wget` should see a plausible download; one who types nonsense
// should get the same error bash gives. Anything that feels like a trap ends
// the session early and teaches us nothing.
#pragma once

#include <arapuca/core/persona_state.hpp>
#include <arapuca/ssh/command_line.hpp>
#include <arapuca/ssh/pid_lease.hpp>
#include <arapuca/ssh/script.hpp>
#include <arapuca/ssh/shell_memory.hpp>
#include <arapuca/ssh/vfs.hpp>

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

namespace arapuca::ssh {

/// Which shell the session is impersonating. It changes the prompt and the
/// message an unknown command gives: an Ubuntu server runs bash, an IoT
/// device on Telnet runs BusyBox ash, and the two are told apart by exactly
/// these details by the scripts that probe them.
enum class Persona : std::uint8_t {
    Bash,
    Busybox,
};

/// Everything one session knows about itself. Each session owns its own copy,
/// so a file an attacker creates is theirs alone and is gone afterwards.
// Field order is by topic, and there is one of these per session, so the
// padding is not worth scattering related fields for.
// NOLINTNEXTLINE(clang-analyzer-optin.performance.Padding)
struct ShellContext {
    std::string username = "root";
    std::string hostname = "srv-web-03";
    /// The device's address on its LAN, for the Telnet persona's network
    /// commands and /proc files. The SSH persona leaves the default: its
    /// own address is the one in its fake /etc/hosts.
    std::string device_ip = "192.168.1.10";
    /// The Ethernet address the network commands print. The service sets
    /// it from the persona configuration, the SSH host's or the camera's,
    /// so a sensor answers with its own address rather than the showcase
    /// sensor's. Empty keeps the shipped address of the persona.
    std::string mac_address;
    std::string cwd = "/root";
    Vfs vfs;
    /// A deque, because the cap drops from the front on every new line.
    std::deque<std::string> history;
    /// Bytes held in `history`, kept beside it so the byte cap needs no scan.
    std::size_t history_bytes = 0;
    /// Exported variables: what `env` prints and what a command inherits.
    std::map<std::string, std::string> env;
    /// Shell variables that were never exported.
    std::map<std::string, std::string> vars;
    /// $1, $2 and so on.
    std::vector<std::string> positional;

    /// A bash array. An indexed one is sparse and kept in index order. An
    /// associative one lists its keys in the order bash's hash table walks
    /// them: by FNV-1 bucket of 1024, the newest key first in a bucket.
    struct Array {
        bool associative = false;
        std::map<std::int64_t, std::string> indexed;
        /// Key to value, with the order the key was first set in.
        std::map<std::string, std::pair<std::string, std::uint64_t>, std::less<>> keyed;
        std::uint64_t next_order = 0;

        [[nodiscard]] std::size_t size() const {
            return associative ? keyed.size() : indexed.size();
        }

        /// The keys, as ${!name[@]} gives them.
        [[nodiscard]] std::vector<std::string> keys() const;
        /// The values, in the order of keys().
        [[nodiscard]] std::vector<std::string> values() const;
        /// Set one element; an associative key keeps its first order.
        void set(const std::string& key, std::string value);

        /// A whole decimal integer, as an index is written; nothing for
        /// anything else.
        [[nodiscard]] static std::optional<std::int64_t> parse_index(std::string_view text);
    };

    /// Arrays by name. A name is an array or a plain variable, never both:
    /// $name reads, and name=value writes, element 0.
    std::map<std::string, Array, std::less<>> arrays;

    /// A function defined in this session: its body, and the size of that
    /// body in syntax tree nodes, which the session's limit counts.
    struct Function {
        std::shared_ptr<const script::Node> body;
        std::size_t nodes = 0;
        /// Redirections written on the definition, such as the > file in
        /// f() { ...; } > file: they apply on every call, inside any
        /// redirections the call itself carries.
        std::vector<script::Redirect> redirects;
    };

    std::map<std::string, Function> functions;
    std::map<std::string, std::string> aliases;
    std::set<std::string> readonly;
    /// What `trap` set, by signal number; 0 is EXIT. The commands are kept
    /// and listed, not run.
    std::map<int, std::string> traps;
    /// Where getopts stopped inside a word of grouped letters, such as the
    /// b of -abc, and the OPTIND it set then: an OPTIND changed since
    /// starts over.
    int getopts_offset = -1;
    std::string getopts_index;
    /// The word getopts reads next, counted from 1: OPTIND itself in ash
    /// and dash, one more than bash shows while inside a word.
    std::int64_t getopts_next = 1;
    int last_status = 0;

    /// An interactive login shell (the SSH shell request, the Telnet session)
    /// or a one shot command (the SSH exec request). Error messages and a
    /// few behaviours differ between the two, and scripts check which.
    bool interactive = true;

    /// set -e, set -u, set -f and set -x.
    bool errexit = false;
    bool nounset = false;
    bool noglob = false;
    bool xtrace = false;
    bool pipefail = false;
    /// set -C: > refuses to truncate an existing file; >| still does.
    bool noclobber = false;
    std::optional<bool> braceexpand;
    bool nullglob = false;
    /// shopt -s globstar: ** in a glob crosses directories.
    bool globstar = false;
    bool dotglob = false;
    bool failglob = false;
    Persona persona = Persona::Bash;
    /// ~/.bash_history has been read into the front of `history`, as a
    /// login bash reads it before the first prompt.
    bool history_file_loaded = false;
    bool exit_requested = false;
    /// Whether the standard output of the command now being run is the
    /// session's terminal. ls prints columns only then: into a pipe, a file
    /// or an exec channel without a pty it prints one name per line.
    bool output_is_terminal = true;
    /// An exec request that came after a pty request, as `ssh -t host cmd`
    /// sends. The command is not interactive but its output is a terminal.
    bool exec_pty = false;
    /// The other shopt options the session set or unset; an option not here
    /// has bash's default. They are listed and kept, and change nothing else.
    std::map<std::string, bool, std::less<>> shopt_set;
    /// pushd's stack, the top first, the current directory not included.
    std::vector<std::string> dir_stack;
    /// declare's attributes on a variable: i (integer), l and u (case),
    /// n (a name reference, whose value names the variable it stands for).
    std::map<std::string, char, std::less<>> var_attributes;
    /// Builtins enable -n turned off.
    std::set<std::string, std::less<>> disabled_builtins;
    std::map<char, std::string> resource_limits;

    /// $$ and $!. The pid matches the bash line `ps` shows. The shell's
    /// children take pids from first_child_pid on; next_pid is the one the
    /// command now being run has.
    int pid = 41124;
    /// $BASHPID: the pid of the (sub)shell now running, which a child
    /// shell and a subshell change while $$ stays the login shell's.
    /// Zero means the same as pid.
    int bash_pid = 0;
    /// $PPID of the SSH shell: the sshd process of the session, which
    /// `ps aux` shows as "sshd: user [priv]".
    int parent_pid = 41122;
    int last_background_pid = 0;

    struct BackgroundJob {
        int pid;
        int status;
        /// The command as jobs prints it.
        std::string command;
        /// Steady-clock millisecond when the job ends; a job whose
        /// sleep has not run out is Running until then. 0: finished.
        std::int64_t finish_at_ms = 0;
        /// Ended by a signal: status is 128+signal.
        bool terminated = false;
    };

    std::map<int, BackgroundJob> background_jobs;
    int next_job_id = 1;
    int first_child_pid = 41190;
    int next_pid = 41190;
    int command_pid = 0;

    /// Allocation wraps to the first user pid past max_pid(), the highest
    /// pid the kernel hands out, as Linux does, and skips pids in use.
    static constexpr int kFirstUserPid = 300;
    [[nodiscard]] int max_pid() const;
    /// Pids of processes the persona always runs, never handed out.
    std::vector<int> reserved_pids;
    /// The device persona's hold on its long lived pids against the other
    /// sessions; allocate_pid skips what they hold. Null for the SSH
    /// persona, whose pids are part of its fixed ps text.
    std::shared_ptr<PidLease> pid_lease;

    /// The next free pid for a child of this shell, or nothing when the
    /// pid space is exhausted: the caller reports that instead of running
    /// a child under a pid that is already taken.
    std::optional<int> allocate_pid();
    /// True when pid was handed to a child of this shell, across a wrap.
    [[nodiscard]] bool allocated_child_pid(std::int64_t candidate) const;

    /// A program the session started that keeps running after its command
    /// returned, such as a telnetd on a new port: ps lists it and its port
    /// listens.
    struct Daemon {
        int pid = 0;
        unsigned port = 0;
        std::string comm;
        std::string cmdline;  ///< arguments separated by NUL bytes
    };

    std::vector<Daemon> daemons;
    /// How far root moved the device's clock with date: what date prints
    /// is the real time plus this.
    std::chrono::seconds clock_offset{0};

    /// An interface as the session left it with ifconfig or ip. Kept only
    /// once a command changes it; the device's own values come first.
    struct InterfaceState {
        std::string address;  ///< dotted quad
        std::string netmask;  ///< dotted quad
        bool up = true;
        std::vector<std::string> extra;  ///< address/prefix added with ip
    };

    std::map<std::string, InterfaceState> interfaces;
    /// Runs before each command, to rewrite the files a host generates as
    /// time passes, such as /proc/uptime. Empty for a host whose files hold
    /// still.
    std::function<void(ShellContext&)> before_command;

    /// The persona's live clock, shared by every session of the service
    /// and backed by the persisted boot epoch. Null in a unit test shell,
    /// which then shares one process-wide ephemeral clock so its uptime
    /// still advances and agrees with /proc/uptime.
    std::shared_ptr<core::PersonaClock> clock;

    /// A sudo command waiting for its password line: the wrapped command
    /// as typed, and how many wrong passwords it has seen. The next line
    /// of an interactive session is the password, not a command.
    std::vector<std::string> pending_sudo;
    std::string pending_sudo_user = "root";
    int pending_sudo_tries = 0;

    /// What was typed after the sudo on the same line, captured as
    /// continuation frames (a list rest, or an &&/|| rest whose first
    /// child is the sudo itself) so it runs after the password, in
    /// order, instead of before the prompt. Innermost frame first.
    struct SudoFrame {
        script::NodePtr rest;
        bool and_or = false;
    };

    std::vector<SudoFrame> pending_sudo_frames;

    /// The whole line, when its sudo sat where the rest cannot be cut off
    /// and resumed (a pipeline, if, a loop, a subshell, a function, $(...)):
    /// the line is not run until the password is in, then runs whole.
    std::string pending_sudo_line;
    /// Set by such a sudo while the line unwinds; the shell then moves
    /// the line into pending_sudo_line.
    bool sudo_hold_line = false;
    /// A sudo inside a pipeline, if, loop, subshell or $(...) cannot be
    /// resumed where it stopped, so its line is replayed whole once the
    /// password is in. The replay must not repeat the line's effects or
    /// its output, and must not ask again at the sudo that already
    /// prompted (a `sudo -k` earlier in the line would clear the
    /// timestamp the password just set, for ever). Each sudo invocation
    /// in a run takes an ordinal; the ones already answered for this
    /// held line are remembered here, by ordinal, and the replay's
    /// terminal output stays muted until the answered sudo is reached,
    /// because the output before it was shown before the prompt.
    int sudo_call_count = 0;
    int pending_sudo_ordinal = 0;
    std::set<int> sudo_preapproved;
    std::set<int> sudo_refused_ordinals;
    /// The wrapped command the answered/refused ordinal named. An
    /// ordinal alone can land on a different sudo when a replay takes
    /// another path; the approval answers only for the same command.
    std::map<int, std::vector<std::string>> sudo_preapproved_commands;
    std::map<int, std::vector<std::string>> sudo_refused_commands;
    /// Set when a held line's replay reaches the sudo that prompted:
    /// only then is its prefix capture a duplicate of the prompt's.
    bool sudo_replay_reached = false;
    int sudo_mute_until = 0;
    bool sudo_muted = false;
    /// When sudo stops trusting the password typed last, as its
    /// timestamp_timeout (15 minutes on Ubuntu) has it. Until then a sudo
    /// in this session runs without asking again. Empty: never typed.
    std::optional<std::chrono::steady_clock::time_point> sudo_valid_until;
    static constexpr std::chrono::minutes kSudoTimestampTimeout{15};

    /// The /tmp files this session was handed from the persona's curated
    /// memory, so the service can tell a mark the attacker deleted from
    /// one that was never there.
    std::set<std::string> remembered_tmp;
    /// What each remembered /tmp file looked like when this session
    /// was handed it (or last harvested it): harvest only upserts a
    /// file this session actually changed, so a mark another session
    /// deleted is not resurrected by this one still holding it.
    std::map<std::string, std::string> remembered_tmp_seen;

    /// This session's share of the process wide budget for files written,
    /// variables and function bodies.
    MemoryLease memory;
    /// Bytes held by the values of `env` and `vars` together, kept as a
    /// running total because the limit is checked on every assignment.
    std::size_t variable_bytes = 0;
    /// State of the generator behind $RANDOM.
    std::uint32_t random_state = 0;
    unsigned file_mask = 0022;
    /// Interpreter time this session has spent, against
    /// limits::kMaxSessionShellMillis.
    std::chrono::nanoseconds shell_time{0};

    /// Standard input of the command now being run: the previous stage of a
    /// pipeline, a redirected file or a here document. Handlers that read
    /// stdin, such as cat and grep with no file, read it from here.
    std::string input;
    /// The width the client gave for its terminal, which ls fills.
    std::size_t terminal_columns = 80;
    /// The TERM the client asked for in its pty request, as sshd passes
    /// it through. Empty keeps the persona's default.
    std::string terminal_type;

    /// The attacker's own address and source port, as netstat, w and
    /// /proc/net/tcp show them on a real host. The defaults are a
    /// documentation address, for tests and for a session whose peer could
    /// not be read.
    std::string client_address = "198.51.100.23";
    std::uint16_t client_port = 51234;
    /// The port the attacker connected to: 22 for SSH, 23 for Telnet.
    std::uint16_t local_port = 22;
    /// The name of the command now being run, which /proc/self/comm shows.
    /// True while a background job runs: it does not hold the shell,
    /// so a sleep in one does not wait.
    bool in_background = false;
    /// Seconds of real waiting this line has already spent in sleep,
    /// against the per-line cap.
    double slept_this_line = 0.0;
    /// Wall time this line spent parked in sleep (the wait plus
    /// queueing to resume). The shell subtracts it from the session
    /// budget: waiting is not interpreter work.
    std::chrono::nanoseconds parked_this_line{0};
    /// Run a wait without holding an interpreter slot, installed by
    /// the interpreter around a handler call so a staged sleep (find
    /// -exec sh -c sleep) parks like the builtin. Empty outside one.
    std::function<std::chrono::steady_clock::duration(const std::function<void()>&)> park_hook;
    std::string current_command;
    /// The pid /proc/self/status last named: the same command run again
    /// takes a new pid, so the status is rewritten even when the name is
    /// the same.
    int current_command_pid = 0;
    /// When the session logged in, which `who` shows.
    std::chrono::system_clock::time_point login_time = std::chrono::system_clock::now();

    /// What a bare `exec` left open on one descriptor: `exec 3>&1` dups
    /// fd 3 onto stdout for every line after it, `exec 3<file` leaves fd
    /// 3 reading that file where the last read stopped. A fresh
    /// Interpreter is built for every line, so the shell itself keeps
    /// them; a command's own redirects never touch them.
    struct ExecFd {
        /// Null: open, and what is written to it reaches no file anyone
        /// can name: `exec 3>/dev/null`, or a file it wrote that was
        /// removed while open, which on Linux keeps the descriptor.
        enum class Kind : std::uint8_t { Dup, InputFile, OutputFile, Null };
        Kind kind = Kind::Dup;
        /// Dup: the descriptor it was duped from, 1 or 2.
        int target = 1;
        /// InputFile / OutputFile: the file it reads or writes.
        std::string path;
        /// InputFile: bytes already read, where the next read resumes.
        std::size_t offset = 0;
    };

    std::array<std::optional<ExecFd>, 10> exec_fds;

    /// Whether standard input and output are a terminal at all, which
    /// `[ -t 1 ]` and ls's columns ask.
    [[nodiscard]] bool has_terminal() const {
        return interactive || exec_pty;
    }

    [[nodiscard]] std::string home() const;
    /// Resolve a path argument against the working directory.
    bool create_file(std::string_view path, std::string content);
    [[nodiscard]] std::string resolve(std::string_view path) const;
    /// The node a path operand names, or null. An empty operand names
    /// nothing, and one that ends in a slash names a directory only, as the
    /// kernel resolves them: `cat ''` and `cat file/` both fail.
    [[nodiscard]] const VfsNode* find(std::string_view operand) const;
    /// Why find(operand) gave null, as the strerror text GNU tools print.
    [[nodiscard]] std::string missing_reason(std::string_view operand) const;
};

/// Gives an SSH session its own pids from `sshd_pid`, the session's sshd:
/// the shell two past it and its children 68 past it, as a login shows
/// them, and /proc/loadavg's last pid to match. Two sessions then do not
/// show one shell pid.
void assign_session_pids(ShellContext& context, int sshd_pid);

/// A program which and whereis know: its name, its path, and its manual
/// page under /usr/share/man (empty when none is installed).
struct KnownProgram {
    std::string_view name;
    std::string_view path;
    std::string_view manual;
};

/// `ls -l` lines for the given names and nodes, columns aligned across
/// them the way GNU ls aligns one listing. Each line ends in a newline.
[[nodiscard]] std::string ls_long_listing(
    const std::vector<std::pair<std::string, const VfsNode*>>& entries);

/// The programs this host has, in name order.
[[nodiscard]] const std::vector<KnownProgram>& known_programs();

/// Whether the session's user may write `path`, which must be canonical
/// (no links in it). Mode, owner and group decide as the kernel reads
/// them: an existing file needs its w bit for this user, a new entry
/// needs w and x on its directory, every directory above needs x, and
/// root writes anywhere but /proc, /sys and a read-only mount.
[[nodiscard]] bool may_write(const ShellContext& context, std::string_view path);
/// Why a write to `path` fails, as the kernel words it: "Read-only file
/// system" when the mount holding it is read only in /proc/mounts (for root
/// too), "Permission denied" for the rules above, empty when it may write.
[[nodiscard]] std::string_view write_denial(const ShellContext& context, std::string_view path);
/// Why taking the entry at `path` out of its directory fails: the
/// directory needs w and x for this user, and a sticky directory keeps
/// other users' files ("Operation not permitted"), however writable
/// it is. Removing a file is its directory's business, not the file's
/// mode: a 444 file of one's own still goes.
[[nodiscard]] std::string_view unlink_denial(const ShellContext& context, std::string_view path);
/// Whether the session's user may execute (or enter) the node at
/// canonical `path`: its x bit for this user's class, and x on every
/// directory above it.
[[nodiscard]] bool may_execute(const ShellContext& context, std::string_view path);

/// Whether the session's user is kept out of `path`, which must be
/// canonical: /root is closed to everyone but root.
[[nodiscard]] bool is_private(const ShellContext& context, std::string_view path);

/// Who the session's user is on this host: uid, primary gid and home from
/// /etc/passwd, supplementary groups from /etc/group. A login the passwd
/// file does not name (the credential list accepts a few) still gets one
/// stable identity, the same for `id`, $UID and /proc/self/status, instead
/// of each of them inventing its own.
struct Identity {
    int uid = 0;
    int gid = 0;
    std::string home;
    /// Primary group first, then supplementary groups in /etc/group order:
    /// (gid, name) pairs, as `id` prints them.
    std::vector<std::pair<int, std::string>> groups;

    [[nodiscard]] bool in_group(std::string_view name) const;
};

[[nodiscard]] Identity identity_of(const ShellContext& context);
/// The identity of a named user in this filesystem, for `stat` and the
/// process table naming owners other than the session's.
[[nodiscard]] Identity identity_for(const std::string& username, const Vfs& vfs);

/// Give a just-created node the session user as owner and their primary
/// group, as the kernel does. Without it every file an attacker made was
/// root's in `ls -l`, whoever made it.
void stamp_created_owner(ShellContext& context, std::string_view path);

/// Whether the session's user may read the file at canonical `path`:
/// the mode bits against owner, group and other, and execute permission
/// on every directory above it, as the kernel checks. Root may read
/// anything. This is what keeps /etc/shadow and /root closed to a
/// non-root login that `cat` used to hand over.
[[nodiscard]] bool may_read(const ShellContext& context, std::string_view path);
/// Whether the session's user may enter and list the directory at
/// canonical `path`.
[[nodiscard]] bool may_list(const ShellContext& context, std::string_view path);

/// A process the Ubuntu host always runs: systemd, the daemons behind the
/// listening ports netstat shows, and a few kernel threads. ps, top and
/// /proc/<pid> all read this one table, so they cannot disagree.
struct SystemProcess {
    const char* user = "";
    int pid = 0;
    const char* command = "";  ///< as ps prints it
    const char* comm = "";     ///< /proc/<pid>/comm
    std::uint64_t vsz = 0;
    std::uint64_t rss = 0;
    const char* state = "Ss";
    /// CPU seconds per second of uptime, for the TIME column.
    double cpu_rate = 0.0;
    /// The parent `ps -ef` shows: 1 for a daemon, 2 for a kernel
    /// thread, the master for a worker.
    int ppid = 1;
};

[[nodiscard]] const std::vector<SystemProcess>& host_system_processes();

/// The clock a session answers from: its own when the service gave it
/// one, the process-wide ephemeral host clock otherwise.
[[nodiscard]] std::shared_ptr<core::PersonaClock> host_clock(const ShellContext& context);

/// Rewrite the files that move with the host clock (/proc/uptime,
/// /proc/loadavg, /proc/net/dev) and stamp new files with the current
/// time. Runs before each command of an SSH session, the way the Telnet
/// device rewrites its own.
void refresh_host_clock(ShellContext& context);

/// Hand a session the persona's curated memory: the remembered /tmp
/// files go back into its filesystem as data, and on the Ubuntu persona
/// /var/log/auth.log gains the lines earlier logins left plus this
/// login's own. No-op without a shared persona state in the clock.
void seed_persona_memory(ShellContext& context);
/// Fold the session's /tmp back into the curated memory, with the caps
/// PersonaState enforces. Called after each command, so a mark survives
/// however the session ends.
void harvest_persona_memory(ShellContext& context);

/// Resolve a name the way the persona can, staged: /etc/hosts first,
/// then the public names a resolver would know, then a deterministic
/// public address for any other plausible domain. Nothing for a name
/// no resolver would answer: a bad label, a one-letter or reserved
/// TLD, a single label /etc/hosts does not name. No socket is opened;
/// wget, curl, ping and the DNS tools all read this one answer, so
/// they cannot disagree about where a host is.
[[nodiscard]] std::optional<std::string> staged_resolve(const ShellContext& context,
                                                        std::string_view name);

/// The size a staged download of `url` announces and saves: one size
/// per URL, the same through wget, curl and the camera's wget, so the
/// Length line and the file on disk always agree.
[[nodiscard]] std::size_t staged_download_size(std::string_view url);
/// The staged body of that download, exactly that size: a script for
/// a script name, an ELF header and padding for the rest. Data only;
/// nothing here is ever run (invariant S1).
[[nodiscard]] std::string staged_download_body(std::string_view url);

/// One socket the persona holds, as netstat, ss, lsof and
/// /proc/net/{tcp,tcp6,udp,unix} all read it: one table, so the four
/// cannot disagree about what listens where or who owns it.
struct StagedSocket {
    std::string proto;   ///< tcp, tcp6, udp or unix
    std::string local;   ///< 0.0.0.0:22, :::22, or a unix path
    std::string remote;  ///< 0.0.0.0:* or the peer
    std::string state;   ///< LISTEN, ESTABLISHED, or empty for udp/unix
    int pid = 0;
    std::string program;  ///< sshd, nginx, ...
    std::string user;
    std::uint64_t inode = 0;
    std::uint64_t send_queue = 0;
    bool stream = true;  ///< unix: stream or datagram
};

/// The persona's sockets: the listeners behind its daemons and this
/// session's own established connection. The Bash persona only; the
/// camera builds its own from /proc.
[[nodiscard]] std::vector<StagedSocket> staged_sockets(const ShellContext& context);

/// Major and minor numbers of a character device path, as ls -l and
/// stat %t/%T print them. {0, 0} for anything that is not one of the
/// staged devices.
[[nodiscard]] std::pair<int, int> device_numbers(std::string_view path);
/// Bytes a staged device yields when read: zeros from /dev/zero and
/// /dev/full, fresh bytes from /dev/random and /dev/urandom, at most
/// `limit` of them. Empty for any other path.
[[nodiscard]] std::string device_content(ShellContext& context,
                                         std::string_view path,
                                         std::size_t limit);
/// Which standard stream a resolved path names (/dev/stdin,
/// /dev/fd/1, /proc/self/fd/2 and their kin): 0, 1 or 2, or -1.
[[nodiscard]] int standard_stream_of(std::string_view path);

struct CommandOutcome {
    /// What the command writes to standard output.
    std::string output;
    /// What it writes to standard error. Kept apart so that 2>/dev/null and
    /// 2>&1 do what they do on a real system.
    std::string error;
    /// The error is written before the output, as a tool that warns and then
    /// prints its table does. It shows once both reach one terminal or file.
    bool error_first = false;
    int status = 0;
    /// False when no handler claimed the command, which is itself a high
    /// signal event: a command nobody has seen before is worth an alert.
    bool recognized = true;
    /// URLs the command referred to, handed to the capture engine. Extracting
    /// them here rather than re-parsing the line later keeps the knowledge of
    /// which arguments are URLs with the command that defines them.
    std::vector<std::string> urls;

    /// Files the command writes, such as tee's or sed -i's. A handler never
    /// writes the filesystem itself: the interpreter applies these with the
    /// same permission check and memory accounting a redirection gets.
    struct FileWrite {
        std::string path;  ///< absolute
        std::string content;
        bool append = false;
        /// The mode the file gets, as a hard link keeps its source's. Empty
        /// leaves the mode as it is, or the default for a new file.
        std::string mode;
        /// The size `ls -l` shows, as a copy of a program keeps its
        /// original's. Zero means the size of the content.
        std::size_t declared_size = 0;
        // Keep aggregate initializers for ordinary writes free of missing-field warnings.
        // NOLINTNEXTLINE(readability-redundant-member-init)
        std::string hardlink_source{};
    };

    std::vector<FileWrite> writes;
};

using CommandHandler =
    std::function<CommandOutcome(ShellContext&, const std::vector<std::string>&)>;

class CommandRegistry {
public:
    /// Every command the fake shell knows.
    [[nodiscard]] static CommandRegistry standard();

    /// Add the text tools: seq, wc, cut, tr, sort, uniq, sed, awk, base64,
    /// expr and the rest. Part of standard(); separate because they live in
    /// their own source file.
    void add_text_tools();
    /// ping, find, stat, file, clear and tty.
    void add_host_tools();
    /// cp, mv, tar, gcc, git, docker, nc, ssh, scp, passwd, useradd and
    /// iptables: the programs `which` finds on the host.
    void add_host_programs();

    void add(std::string name, CommandHandler handler);
    /// Take a command away, for a persona whose host does not have it.
    void remove(std::string_view name);
    [[nodiscard]] const CommandHandler* find(std::string_view name) const;
    [[nodiscard]] std::vector<std::string> names() const;

    [[nodiscard]] std::size_t size() const {
        return handlers_.size();
    }

    /// A device whose programs are the files in its $PATH: a name runs only
    /// when a file for it is there, as on the real firmware, so `which`,
    /// `command -v` and running the name always agree. Off for the Ubuntu
    /// persona, whose handlers are the programs.
    void require_files() {
        require_files_ = true;
    }

    [[nodiscard]] bool requires_files() const {
        return require_files_;
    }

    /// A name that runs with no file in $PATH, such as the words a router's
    /// menu takes to drop into its shell.
    void allow_without_file(std::string name);
    [[nodiscard]] bool runs_without_file(std::string_view name) const;

    /// The applets the device's BusyBox binary was built with. `busybox
    /// NAME` and a link to the binary run NAME only when it is one of them.
    void add_applet(std::string name);
    [[nodiscard]] bool is_applet(std::string_view name) const;

    /// The text BusyBox prints for `NAME --help`, banner included, or
    /// nothing. The device sets it; the shell asks it when one of its own
    /// builtins, such as kill or printf, runs as the applet of that name.
    using UsageLookup = std::function<std::optional<std::string>(std::string_view)>;

    void set_usage(UsageLookup lookup) {
        usage_ = std::move(lookup);
    }

    [[nodiscard]] std::optional<std::string> usage(std::string_view name) const {
        return usage_ ? usage_(name) : std::nullopt;
    }

private:
    std::unordered_map<std::string, CommandHandler> handlers_;
    std::set<std::string, std::less<>> without_file_;
    std::set<std::string, std::less<>> applets_;
    UsageLookup usage_;
    bool require_files_ = false;
};

class Shell {
public:
    Shell(const CommandRegistry& registry, ShellContext context);
    /// The shell keeps a pointer to the registry, so a temporary one would
    /// dangle after the constructor returns. Refused at compile time.
    Shell(CommandRegistry&& registry, ShellContext context) = delete;

    struct Result {
        /// Standard output, and in an interactive session standard error
        /// too, interleaved command by command as a terminal shows them.
        std::string output;
        /// Standard error of a one shot command, sent on the SSH channel's
        /// stderr stream. Empty for an interactive session.
        std::string error;
        /// True when the line opened something it did not close, such as an
        /// `if` with no `fi`: the shell is waiting for more input and shows
        /// its continuation prompt.
        bool needs_more = false;
        /// The parsed line, kept for the transcript and for MITRE mapping.
        std::vector<Segment> segments;
        bool exit_requested = false;
        /// Commands no handler claimed.
        std::vector<std::string> unknown_commands;
        /// URLs seen anywhere in the line.
        std::vector<std::string> urls;
        int status = 0;
        /// True when the output was cut at the per line cap. The attacker
        /// sees no marker, as a real pipe gives none; the event records it.
        bool output_truncated = false;
        /// The same for standard error, which is apart from the output only
        /// in a one shot command; at a terminal it joins the output first.
        bool error_truncated = false;
        /// This line was a sudo password, not a command: services
        /// record a placeholder event and do not count it.
        bool sudo_password_input = false;
        /// Unknown commands with their occurrence counts, before the
        /// distinct-name list above collapses repeats.
        std::map<std::string, std::size_t> unknown_occurrences;
    };

    /// Run one line, or one script for a one shot command. Nothing is
    /// executed: the interpreter dispatches to handlers that fabricate
    /// output. `stdin_data` is what the client sent on standard input, for
    /// `ssh host sh < script`.
    Result execute(std::string_view line, std::string_view stdin_data = {});

    /// Execute work that must not be dropped under contention: the
    /// command a sudo wrapped and the replay of a held line, run
    /// once the password is in. An ordinary line that cannot get an
    /// interpreter slot in time is dropped silently, as a slow
    /// server looks; dropping these instead lost the line, and the
    /// password typed for it was then read as a command and
    /// recorded. These wait for a slot however long the holders,
    /// themselves deadline bounded, take.
    Result execute_must_run(std::string_view line, std::string_view stdin_data = {});

    /// Replay a line held at its sudo prompt. The prefix before the
    /// sudo was captured when the prompt was shown, so what the
    /// replay records again for that prefix is removed from the
    /// result: one fetch, one capture, whichever way the prompt
    /// ends. The line is already in the history as typed, so the
    /// replay leaves no second entry there.
    Result execute_held_line(const std::string& held, std::string_view stdin_data = {});

    /// Read a login script such as /etc/profile into this session, as a
    /// login shell does before its first prompt. Nothing when it is missing.
    void source_login_profile(const std::string& path);

    [[nodiscard]] std::string prompt() const;

    /// Ctrl-C at a sudo prompt: the wrapped command never runs, the
    /// rest of the line is dropped, and what ran before the sudo
    /// stands, as it does on a real terminal.
    void cancel_pending_sudo();

    [[nodiscard]] const ShellContext& context() const {
        return context_;
    }

    [[nodiscard]] ShellContext& context() {
        return context_;
    }

    /// Longest output returned for one line. A command that would produce more
    /// is cut, because the response is written to a socket the attacker
    /// controls the read side of.
    static constexpr std::size_t kMaxOutputBytes = std::size_t{64} * 1024;

    // Sanitizer and coverage builds run the same code five to twenty times
    // slower. The interpreter's time limits are about the release build on
    // the sensor, so in those builds they are stretched to match; the work
    // budget still bounds every loop there.
    //
    // An unoptimised build, the dev preset, is stretched too. With the
    // release budget of 200 ms a line, a thousand iteration loop that takes
    // about 80 ms at -O0 on an idle machine passed its deadline under
    // `ctest -j`, and the parity tests failed now and then with empty output
    // and status 1. The work budget, which does not depend on the clock,
    // still applies unchanged.
#if defined(__SANITIZE_ADDRESS__) || defined(__SANITIZE_THREAD__) || defined(ARAPUCA_SLOW_BUILD)
    static constexpr long kTimeScale = 20;
#elif defined(__has_feature)
#if __has_feature(address_sanitizer) || __has_feature(thread_sanitizer)
    static constexpr long kTimeScale = 20;
#elif !defined(__OPTIMIZE__)
    static constexpr long kTimeScale = 10;
#else
    static constexpr long kTimeScale = 1;
#endif
#elif !defined(__OPTIMIZE__)
    static constexpr long kTimeScale = 10;
#else
    static constexpr long kTimeScale = 1;
#endif

private:
    enum class SlotPolicy : std::uint8_t { Timed, WaitForever };

    Result execute_with_policy(std::string_view line,
                               std::string_view stdin_data,
                               SlotPolicy policy);

    const CommandRegistry* registry_;
    ShellContext context_;
    /// Lines of a command still waiting for its closing keyword or quote.
    std::string pending_;
    /// The session as it stood when a held line stopped at its sudo
    /// prompt, effects before the sudo included. Kept while the prompt
    /// waits so Ctrl-C can adopt it; the password path replays the line
    /// from the pre-line context instead and discards this.
    std::optional<ShellContext> sudo_prefix_context_;
    std::size_t sudo_prefix_held_ = 0;
    /// The parked prefix context is a second copy of the session;
    /// its bytes are charged to the same lease while it waits.
    bool sudo_prefix_charged_ = false;
    /// What the prefix of the held line already reported at the
    /// prompt, so the replay does not report it a second time.
    std::vector<std::string> sudo_prefix_urls_;
    std::map<std::string, std::size_t> sudo_prefix_unknown_;
};

/// The error a real bash gives, which is what makes an unknown command look
/// like a mistake rather than a trap.
[[nodiscard]] std::string command_not_found(std::string_view name);

/// The PATH a fresh login of this persona has: the one the shell starts
/// with when the environment is empty. Used when $PATH is unset, and by
/// `command -p`.
[[nodiscard]] std::string_view default_path(Persona persona);

/// The first file for `name` in the session's $PATH that is executable (or,
/// with `executable` false, any file), written as the $PATH entry and the
/// name, as `which` and `command -v` print it. Empty when there is none, or
/// when `name` has a slash. When $PATH is unset, the persona's default PATH
/// is searched instead of finding nothing.
[[nodiscard]] std::string search_path(const ShellContext& context,
                                      std::string_view name,
                                      bool executable = true);

/// search_path over the directories given, instead of the session's $PATH.
[[nodiscard]] std::string search_path_in(const ShellContext& context,
                                         std::string_view name,
                                         bool executable,
                                         std::string_view dirs);

}  // namespace arapuca::ssh
