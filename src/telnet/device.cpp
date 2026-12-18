// The camera's processes and status programs. The formats are BusyBox
// 1.19.4's, built without DESKTOP, the way the XiongMai firmware ships it:
// ps takes no options and prints four columns, free has its
// "-/+ buffers:" line, and every number comes from the same table or the
// same /proc file another command reads.
#include <arapuca/telnet/busybox.hpp>
#include <arapuca/telnet/device.hpp>
#include <arapuca/telnet/session_registry.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <bit>
#include <charconv>
#include <chrono>
#include <cstdint>
#include <ctime>
#include <exception>
#include <format>
#include <optional>
#include <sstream>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace arapuca::telnet {

using ssh::CommandOutcome;
using ssh::CommandRegistry;
using ssh::ShellContext;
using namespace std::string_view_literals;

namespace {

// ---------------------------------------------------------------------------
// Time. The camera has been up for five days when the sensor first
// starts, and its boot epoch is persisted in the persona state, so the
// uptime keeps growing across sensor restarts and never travels back:
// two logins an hour apart, or either side of a restart, see an uptime
// an hour apart.

using SteadyClock = std::chrono::steady_clock;

constexpr double kUptimeAtStart = 445312.54;
constexpr double kIdleAtStart = 441023.18;
constexpr std::chrono::hours kZoneOffset = kDeviceZoneOffset;

double seconds_running() {
    static const SteadyClock::time_point kStart = SteadyClock::now();
    return std::chrono::duration<double>(SteadyClock::now() - kStart).count();
}

std::shared_ptr<core::PersonaClock> device_clock(const ShellContext* context) {
    if (context != nullptr && context->clock != nullptr) {
        return context->clock;
    }
    // One ephemeral clock for shells built without the service.
    static const auto kClock =
        std::make_shared<core::PersonaClock>(nullptr, "telnet", kUptimeAtStart);
    return kClock;
}

double device_uptime(const ShellContext* context = nullptr) {
    return device_clock(context)->uptime_seconds();
}

/// A broken down time, in the camera's zone or in UTC.
std::tm broken_down(std::chrono::system_clock::time_point when, bool utc) {
    const auto shifted = utc ? when : when + kZoneOffset;
    const std::time_t seconds = std::chrono::system_clock::to_time_t(shifted);
    std::tm out{};
    (void)gmtime_r(&seconds, &out);
    return out;
}

/// strftime with the zone the camera has: %Z is CST and %z is +0800.
std::string format_time(std::string_view format,
                        std::chrono::system_clock::time_point when,
                        bool utc) {
    // %Z, %z and %s are written here: the tm handed to strftime is already
    // moved to the camera's zone, so the C library would get all three
    // wrong. Flags and a width may stand between the % and the letter.
    const std::time_t epoch = std::chrono::system_clock::to_time_t(when);
    std::string pattern;
    for (std::size_t i = 0; i < format.size(); ++i) {
        if (format[i] != '%') {
            pattern += format[i];
            continue;
        }
        std::size_t j = i + 1;
        while (j < format.size() &&
               std::string_view("_-0^#EO").find(format[j]) != std::string_view::npos) {
            ++j;
        }
        while (j < format.size() && format[j] >= '0' && format[j] <= '9') {
            ++j;
        }
        if (j >= format.size()) {
            pattern += format.substr(i);
            break;
        }
        const char letter = format[j];
        if (letter == 'Z') {
            pattern += utc ? "UTC" : "CST";
        } else if (letter == 'z') {
            pattern += utc ? "+0000" : "+0800";
        } else if (letter == 's') {
            pattern += std::to_string(epoch);
        } else {
            pattern += format.substr(i, j - i + 1);
        }
        i = j;
    }
    const std::tm parts = broken_down(when, utc);
    // BusyBox date writes into COMMON_BUFSIZE, 8 KiB: a longer result
    // fails, and date prints an empty line. A short buffer is tried first.
    constexpr std::size_t kCommonBufferSize = 8192;
    for (std::size_t size = 512;; size *= 2) {
        std::string buffer(size, '\0');
        // The pattern is the attacker's `date +FORMAT`. strftime only reads
        // it and writes at most the buffer's size, so a format string from
        // outside is safe here, which is what the warning cannot know.
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wformat-nonliteral"
        const std::size_t length =
            std::strftime(buffer.data(), buffer.size(), pattern.c_str(), &parts);
#pragma GCC diagnostic pop
        if (length > 0 || size >= kCommonBufferSize) {
            buffer.resize(length);
            return buffer;
        }
    }
}

// ---------------------------------------------------------------------------
// Processes. Linux 3.4 on a uniprocessor ARM926: the kernel's threads,
// BusyBox init, telnetd, and XiongMai's dvrHelper watchdog with the Sofia
// DVR program it keeps alive. Sofia runs 23 threads, which is why
// /proc/loadavg counts 53 tasks where ps lists fewer processes.

struct Process {
    int pid = 0;
    int ppid = 0;
    /// Three characters, as BusyBox builds them: the state, W for a process
    /// with no memory of its own (a kernel thread), and < or N for its nice.
    std::string_view state;
    /// Virtual size in KiB.
    unsigned vsz = 0;
    std::string_view comm;
    /// The arguments separated by NUL bytes. Empty for a kernel thread.
    std::string_view cmdline;
    /// Where /proc/<pid>/exe points. Empty for a kernel thread.
    std::string_view exe;
    int threads = 1;
    /// Tenths of a percent of the CPU, as top shows them.
    unsigned cpu = 0;
    /// Resident size in KiB.
    unsigned rss = 0;
    /// When it started, in clock ticks after boot (HZ is 100).
    std::uint64_t start = 0;
    /// Its nice value: -20 for the kernel's high priority workers.
    int nice = 0;
    /// The session's own processes run on pts/0; the daemons have no tty.
    bool on_terminal = false;
    /// The console's shell runs on ttyAMA0, the SoC's serial port.
    bool on_console = false;
};

constexpr Process kernel_thread(int pid,
                                std::string_view comm,
                                int nice = 0,
                                std::uint64_t start = 0) {
    Process process;
    process.pid = pid;
    process.ppid = pid == 2 ? 0 : 2;
    process.state = "SW ";
    if (nice < 0) {
        process.state = "SW<";
    } else if (nice > 0) {
        process.state = "SWN";
    }
    process.comm = comm;
    process.start = start;
    process.nice = nice;
    return process;
}

constexpr Process user_process(int pid,
                               int ppid,
                               unsigned vsz,
                               std::string_view comm,
                               std::string_view cmdline,
                               std::string_view exe,
                               unsigned rss,
                               std::uint64_t start) {
    Process process;
    process.pid = pid;
    process.ppid = ppid;
    process.state = "S  ";
    process.vsz = vsz;
    process.comm = comm;
    process.cmdline = cmdline;
    process.exe = exe;
    process.rss = rss;
    process.start = start;
    return process;
}

constexpr int kTelnetdPid = 61;

/// What runs on the camera besides the attacker's own shell and command.
const std::vector<Process>& running() {
    static const std::vector<Process> kRunning = [] {
        std::vector<Process> table = {
            // BusyBox init overwrites its argv with "init".
            user_process(1, 0, 1236, "init", "init\0"sv, "/bin/busybox", 212, 1),
            kernel_thread(2, "kthreadd"),
            kernel_thread(3, "ksoftirqd/0"),
            kernel_thread(4, "kworker/0:0"),
            kernel_thread(5, "kworker/u:0"),
            kernel_thread(6, "khelper", -20),
            kernel_thread(7, "sync_supers"),
            kernel_thread(8, "bdi-default"),
            kernel_thread(9, "kblockd", -20),
            kernel_thread(10, "khubd"),
            kernel_thread(11, "rpciod", -20),
            kernel_thread(12, "kworker/0:1"),
            kernel_thread(13, "kswapd0"),
            kernel_thread(14, "fsnotify_mark"),
            kernel_thread(15, "nfsiod", -20),
            kernel_thread(16, "crypto", -20),
            kernel_thread(17, "mtdblock0", 0, 31),
            kernel_thread(18, "mtdblock1", 0, 31),
            kernel_thread(19, "mtdblock2", 0, 31),
            kernel_thread(20, "mtdblock3", 0, 31),
            kernel_thread(21, "mtdblock4", 0, 31),
            kernel_thread(22, "mtdblock5", 0, 31),
            kernel_thread(23, "kworker/u:1", 0, 33),
            kernel_thread(24, "deferwq", -20, 33),
            // The garbage collector jffs2 starts when rcS mounts /mnt/mtd.
            kernel_thread(45, "jffs2_gcd_mtd5", 10, 212),
            user_process(kTelnetdPid, 1, 1236, "telnetd", "telnetd\0"sv, "/bin/busybox", 180, 240),
            // inittab's ::respawn:-/bin/sh, on the serial console.
            user_process(63, 1, 1240, "sh", "-sh\0"sv, "/bin/busybox", 224, 241),
            user_process(409,
                         1,
                         1064,
                         "dvrHelper",
                         "dvrHelper\0/lib/modules\0/usr/bin/Sofia\000127.0.0.1\0009578\0001\0"sv,
                         "/usr/bin/dvrHelper",
                         168,
                         1104),
            user_process(
                418, 409, 38724, "Sofia", "/usr/bin/Sofia\0"sv, "/usr/bin/Sofia", 14036, 1131),
        };
        table.back().threads = 23;
        table.back().cpu = 46;
        for (auto& process : table) {
            process.on_console = process.pid == 63;
        }
        return table;
    }();
    return kRunning;
}

/// Tasks /proc/loadavg counts: every thread, the session's two included.
int task_count() {
    int tasks = 2;
    for (const auto& process : running()) {
        tasks += process.threads;
    }
    return tasks;
}

std::string basename_of(std::string_view path) {
    const auto slash = path.find_last_of('/');
    return std::string(slash == std::string_view::npos ? path : path.substr(slash + 1));
}

/// The comm the kernel keeps for a program: its file name, at most 15
/// characters.
std::string comm_of(std::string_view program) {
    std::string comm = basename_of(program);
    comm.resize(std::min<std::size_t>(comm.size(), 15));
    return comm;
}

/// The session's own processes: the login shell telnetd started, and the
/// command now running in it. The table's views of the command's name and
/// line point into the two strings here, so the caller keeps this alive
/// while it reads the table.
struct SessionProcesses {
    SessionProcesses() = default;
    SessionProcesses(const SessionProcesses&) = delete;
    SessionProcesses& operator=(const SessionProcesses&) = delete;
    SessionProcesses(SessionProcesses&&) = delete;
    SessionProcesses& operator=(SessionProcesses&&) = delete;
    ~SessionProcesses() = default;
    std::string command_comm;
    std::string command_line;
    std::vector<Process> table;
};

void with_session(SessionProcesses& out,
                  const ShellContext& context,
                  const std::vector<std::string>& argv,
                  unsigned command_vsz) {
    out.command_comm = comm_of(argv.empty() ? std::string("sh") : argv.front());
    out.command_line.clear();
    for (const auto& word : argv) {
        out.command_line += word;
        out.command_line += '\0';
    }
    out.table = running();
    const auto start = static_cast<std::uint64_t>(device_uptime(&context) * 100.0);
    Process shell =
        user_process(context.pid, kTelnetdPid, 1240, "sh", "-sh\0"sv, "/bin/busybox", 296, start);
    shell.on_terminal = true;
    out.table.push_back(shell);
    Process command =
        user_process(context.command_pid != 0 ? context.command_pid : context.next_pid,
                     context.pid,
                     command_vsz,
                     out.command_comm,
                     out.command_line,
                     "/bin/busybox",
                     220,
                     start);
    command.state = "R  ";
    command.cpu = 9;
    command.on_terminal = true;
    out.table.push_back(command);
    for (const auto& daemon : context.daemons) {
        // A daemon forks away from the shell, and init adopts it.
        out.table.push_back(user_process(
            daemon.pid, 1, 1236, daemon.comm, daemon.cmdline, "/bin/busybox", 220, start));
    }
    // procfs lists pids in order, and ps and top read them that way.
    std::ranges::sort(out.table, {}, &Process::pid);
}

std::string user_of(const ShellContext& context, const Process& process) {
    if (!process.on_terminal || context.username == "root") {
        return "root";
    }
    // BusyBox asks getpwuid(); a login /etc/passwd does not name shows as
    // its number.
    const ssh::VfsNode* passwd = context.vfs.find("/etc/passwd");
    if (passwd != nullptr && !passwd->is_directory) {
        std::istringstream in(passwd->content);
        for (std::string line; std::getline(in, line);) {
            if (line.starts_with(context.username + ":")) {
                return context.username;
            }
        }
    }
    return std::to_string(ssh::identity_of(context).uid);
}

/// What BusyBox's read_cmdline() gives for a process in `width` columns:
/// the arguments with spaces for the NULs, or the comm in brackets for a
/// kernel thread.
std::string command_text(const Process& process, int width) {
    if (width <= 1) {
        return {};
    }
    const auto room = static_cast<std::size_t>(width - 1);
    std::string text;
    if (process.cmdline.empty()) {
        text = std::format("[{}]", process.comm);
    } else {
        text = std::string(process.cmdline.substr(0, room));
        while (!text.empty() && text.back() == '\0') {
            text.pop_back();
        }
        std::ranges::replace_if(
            text, [](char c) { return static_cast<unsigned char>(c) < ' '; }, ' ');
    }
    text.resize(std::min(text.size(), room));
    return text;
}

// ---------------------------------------------------------------------------
// The /proc entries of each process, written once when the session starts.

/// tty_nr in /proc/<pid>/stat: pts/0 is 136,0 and ttyAMA0 is 204,64.
int tty_number(const Process& process) {
    if (process.on_terminal) {
        return 34816;
    }
    return process.on_console ? 52288 : 0;
}

std::string stat_line(const Process& process) {
    // The 47 fields of /proc/<pid>/stat on Linux 3.4, in order.
    const bool kernel = process.cmdline.empty();
    const auto user = [kernel](std::uint64_t value) { return kernel ? 0 : value; };
    const std::uint64_t utime = process.cpu * 37ULL;
    const std::uint64_t stime = process.cpu * 12ULL;
    const std::array<std::string, 45> fields = {
        std::string(1, process.state[0]),
        std::to_string(process.ppid),
        std::to_string(user(static_cast<std::uint64_t>(process.pid))),  // pgrp
        std::to_string(user(static_cast<std::uint64_t>(process.pid))),  // session
        std::to_string(tty_number(process)),                            // tty
        tty_number(process) != 0 ? std::to_string(process.pid) : "-1",  // tpgid
        std::to_string(kernel ? 2129984 : 4194560),                     // flags
        std::to_string(user(412)),                                      // minflt
        "0",
        std::to_string(user(3)),  // majflt
        "0",
        std::to_string(utime),
        std::to_string(stime),
        "0",
        "0",
        std::to_string(20 + process.nice),  // priority
        std::to_string(process.nice),
        std::to_string(process.threads),
        "0",
        std::to_string(process.start),
        std::to_string(static_cast<std::uint64_t>(process.vsz) * 1024),
        std::to_string(process.rss / 4),  // pages
        kernel ? "0" : "4294967295",      // rsslim
        kernel ? "0" : "32768",           // startcode
        kernel ? "0" : "884484",          // endcode
        kernel ? "0" : "3200253744",      // startstack
        "0",                              // kstkesp
        "0",                              // kstkeip
        "0",                              // signal
        "0",                              // blocked
        // The same mask status prints in hex: a kernel thread ignores
        // every signal, so stat's decimal is 2^64 - 1, not 2^31 - 1.
        kernel ? "18446744073709551615" : "0",  // sigignore
        kernel ? "0" : "16386",                 // sigcatch
        kernel ? "3221357320" : "3221357124",   // wchan
        "0",
        "0",
        "17",                     // exit_signal
        "0",                      // processor
        "0",                      // rt_priority
        "0",                      // policy
        "0",                      // delayacct_blkio_ticks
        "0",                      // guest_time
        "0",                      // cguest_time
        kernel ? "0" : "917504",  // start_data
        kernel ? "0" : "921600",  // end_data
        kernel ? "0" : "950272",  // start_brk
    };
    std::string line = std::format("{} ({})", process.pid, process.comm);
    for (const auto& field : fields) {
        line += ' ';
        line += field;
    }
    return line + "\n";
}

std::string status_text(const Process& process, std::string_view user_id) {
    const bool kernel = process.cmdline.empty();
    const char state = process.state[0];
    const std::string_view state_name = state == 'R' ? "R (running)" : "S (sleeping)";
    std::string text = std::format(
        "Name:\t{}\nState:\t{}\nTgid:\t{}\nPid:\t{}\nPPid:\t{}\nTracerPid:\t0\n"
        "Uid:\t{}\t{}\t{}\t{}\nGid:\t{}\t{}\t{}\t{}\nFDSize:\t{}\nGroups:\t\n",
        process.comm,
        state_name,
        process.pid,
        process.pid,
        process.ppid,
        user_id,
        user_id,
        user_id,
        user_id,
        user_id,
        user_id,
        user_id,
        user_id,
        kernel ? 32 : 64);
    if (!kernel) {
        text += std::format(
            "VmPeak:\t{:8} kB\nVmSize:\t{:8} kB\nVmLck:\t       0 kB\nVmPin:\t       0 kB\n"
            "VmHWM:\t{:8} kB\nVmRSS:\t{:8} kB\nVmData:\t{:8} kB\nVmStk:\t     136 kB\n"
            "VmExe:\t{:8} kB\nVmLib:\t{:8} kB\nVmPTE:\t{:8} kB\nVmSwap:\t       0 kB\n",
            process.vsz,
            process.vsz,
            process.rss,
            process.rss,
            process.vsz / 4,
            process.comm == "Sofia" ? 5484 : 832,
            process.comm == "Sofia" ? 9420 : 160,
            process.comm == "Sofia" ? 44 : 8);
    }
    const std::string_view caps = user_id == "0" ? "0000000fffffffff" : "0000000000000000";
    text += std::format(
        "Threads:\t{}\nSigQ:\t0/287\nSigPnd:\t0000000000000000\nShdPnd:\t0000000000000000\n"
        "SigBlk:\t0000000000000000\nSigIgn:\t{}\nSigCgt:\t{}\nCapInh:\t0000000000000000\n"
        "CapPrm:\t{}\nCapEff:\t{}\nCapBnd:\t0000000fffffffff\nCpus_allowed:\t1\n"
        "Cpus_allowed_list:\t0\nvoluntary_ctxt_switches:\t{}\n"
        "nonvoluntary_ctxt_switches:\t{}\n",
        process.threads,
        kernel ? "ffffffffffffffff" : "0000000000000000",
        kernel ? "0000000000000000" : "0000000000004002",
        caps,
        caps,
        1200 + process.pid * 7,
        process.pid % 97);
    return text;
}

void add_process_files(ssh::Vfs& vfs, const Process& process, std::string_view user_id) {
    const std::string dir = "/proc/" + std::to_string(process.pid);
    vfs.add_generated(dir + "/cmdline", std::string(process.cmdline));
    vfs.add_generated(dir + "/comm", std::string(process.comm) + "\n");
    vfs.add_generated(dir + "/stat", stat_line(process));
    vfs.add_generated(dir + "/status", status_text(process, user_id));
    if (!process.exe.empty()) {
        vfs.add_generated(dir + "/exe", {}, process.exe);
        vfs.add_generated(dir + "/cwd", {}, "/");
    }
}

// ---------------------------------------------------------------------------
// The network, as ifconfig, ip, netstat and /proc/net give it.

struct Interface {
    std::string_view name;
    std::uint64_t rx_packets = 0;
    std::uint64_t rx_bytes = 0;
    std::uint64_t rx_dropped = 0;
    std::uint64_t tx_packets = 0;
    std::uint64_t tx_bytes = 0;
};

constexpr std::string_view kMac = "00:12:12:5A:8C:4E";

/// The counters move as the camera streams, so two looks a minute apart
/// differ.
std::array<Interface, 2> interfaces(const ShellContext* context = nullptr) {
    // Counters run from the boot epoch, so they do not reset when the
    // sensor restarts either.
    const double since_snapshot = std::max(0.0, device_uptime(context) - kUptimeAtStart);
    const auto seconds = static_cast<std::uint64_t>(since_snapshot);
    // An unsigned long on a 32 bit ARM: the counters wrap at 4 GiB.
    const auto wrap = [](std::uint64_t value) { return value & 0xFFFFFFFFULL; };
    return {{
        {"lo",
         1834 + seconds / 60,
         139832 + (seconds / 60) * 76,
         0,
         1834 + seconds / 60,
         139832 + (seconds / 60) * 76},
        {"eth0",
         wrap(3826103 + seconds * 9),
         wrap(412839241 + seconds * 1104),
         1240,
         wrap(5128842 + seconds * 14),
         wrap(3940218823 + seconds * 17520)},
    }};
}

/// ifconfig's "(393.7 MiB)": a plain shift, the decimal truncated.
std::string bytes_scaled(std::uint64_t bytes) {
    static constexpr std::array<std::string_view, 5> kUnits = {"", "Ki", "Mi", "Gi", "Ti"};
    std::uint64_t whole = bytes;
    unsigned tenth = 0;
    std::size_t unit = 0;
    for (int i = 0; i < 4; ++i) {
        if (whole >= 1024) {
            tenth = static_cast<unsigned>(((whole & 1023U) * 10) / 1024);
            whole /= 1024;
            ++unit;
        }
    }
    return std::format("{}.{} {}B", whole, tenth, kUnits.at(unit));
}

std::string proc_net_dev(const ShellContext* context = nullptr) {
    std::string text =
        "Inter-|   Receive                                                |  Transmit\n"
        " face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets "
        "errs drop fifo colls carrier compressed\n";
    for (const auto& iface : interfaces(context)) {
        text += std::format(
            "{:>6}:{:8} {:7} {:4} {:4} {:4} {:5} {:10} {:9} {:8} {:7} {:4} {:4} {:4} {:5} {:7} "
            "{:10}\n",
            iface.name,
            iface.rx_bytes,
            iface.rx_packets,
            0,
            iface.rx_dropped,
            0,
            0,
            0,
            iface.name == "eth0" ? 21311 : 0,
            iface.tx_bytes,
            iface.tx_packets,
            0,
            0,
            0,
            0,
            0,
            0);
    }
    return text;
}

int number(std::string_view text, int fallback) {
    int value = 0;
    const auto [end, error] = std::from_chars(text.data(), text.data() + text.size(), value);
    return error == std::errc{} && end != text.data() ? value : fallback;
}

/// Dotted quad to a number and back, for masks and broadcasts.
std::optional<std::uint32_t> quad_value(std::string_view text) {
    std::uint32_t value = 0;
    std::size_t start = 0;
    for (int k = 0; k < 4; ++k) {
        const std::size_t end = k < 3 ? text.find('.', start) : text.size();
        if (end == std::string_view::npos) {
            return std::nullopt;
        }
        const std::string_view piece = text.substr(start, end - start);
        const int part = number(piece, -1);
        if (part < 0 || part > 255 || piece.empty() || piece.size() > 3) {
            return std::nullopt;
        }
        value = (value << 8U) | static_cast<std::uint32_t>(part);
        start = end + 1;
    }
    return value;
}

std::string quad_text(std::uint32_t value) {
    return std::format(
        "{}.{}.{}.{}", value >> 24U, (value >> 16U) & 0xFFU, (value >> 8U) & 0xFFU, value & 0xFFU);
}

/// The device's LAN, derived from its configured address: the gateway is the
/// .1 of its /24, the network its .0, the broadcast its .255. A malformed
/// address falls back to the shipped one: the configuration loader rejects
/// it, so this only fires for a hand built context.
struct DeviceNetwork {
    std::string address;
    std::string gateway;
    std::string network;
    std::string broadcast;
    std::string prefix;
};

DeviceNetwork device_network(std::string_view device_ip) {
    const std::uint32_t address = quad_value(device_ip).value_or(0xC0A8010AU);  // 192.168.1.10
    const std::string network = quad_text(address & 0xFFFFFF00U);
    const std::string prefix = network.substr(0, network.rfind('.') + 1);
    return {quad_text(address), prefix + "1", network, prefix + "255", prefix};
}

/// An IPv4 address as /proc/net/tcp prints it: the four bytes in network
/// order read as one little-endian word, so 192.168.1.1 is 0101A8C0.
std::string proc_hex(std::string_view dotted) {
    const std::uint32_t value = quad_value(dotted).value_or(0);
    return std::format("{:02X}{:02X}{:02X}{:02X}",
                       value & 0xFFU,
                       (value >> 8U) & 0xFFU,
                       (value >> 16U) & 0xFFU,
                       value >> 24U);
}

/// A line of /proc/net/route, udp or raw, padded to 127 columns as the
/// kernel pads it.
std::string route_line(std::string text) {
    text.resize(127, ' ');
    return text + "\n";
}

std::string unix_line(std::string_view text) {
    return std::string(text) + "\n";
}

void add_network_files(ShellContext& context) {
    ssh::Vfs& vfs = context.vfs;
    vfs.add_generated("/proc/net/dev", proc_net_dev(&context));
    const DeviceNetwork net = device_network(context.device_ip);
    vfs.add_generated(
        "/proc/net/route",
        route_line("Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\t"
                   "Window\tIRTT") +
            route_line("eth0\t00000000\t" + proc_hex(net.gateway) +
                       "\t0003\t0\t0\t0\t00000000\t0\t0\t0") +
            route_line("eth0\t" + proc_hex(net.network) +
                       "\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0"));
    // Sofia answers the XiongMai search tool on 34569 and ONVIF discovery
    // on 3702. Both socket tables list their listeners in the kernel's
    // 32 bucket listen-hash order (port & 31: 9, then 22) and number the
    // rows from 0, as set_tcp_listeners does for /proc/net/tcp; the slots
    // here used to be the ports' buckets in a 256 entry hash, which no
    // table in the kernel uses. The kernel pads every line to 127 columns.
    const std::string socket_header =
        "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  "
        "timeout inode ref pointer drops";
    vfs.add_generated(
        "/proc/net/udp",
        route_line(socket_header) +
            route_line("    0: 00000000:8709 00000000:0000 07 00000000:00000000 00:00000000 "
                       "00000000     0        0 1194 2 c2e19800 0") +
            route_line("    1: 00000000:0E76 00000000:0000 07 00000000:00000000 00:00000000 "
                       "00000000     0        0 1197 2 c2e19a00 0"));
    vfs.add_generated("/proc/net/raw", route_line(socket_header));
    // A socket with no address has no path column at all. Sofia's control
    // socket is in the abstract namespace, so no file stands for it.
    vfs.add_generated(
        "/proc/net/unix",
        unix_line("Num       RefCount Protocol Flags    Type St Inode Path") +
            unix_line("c2f0c3c0: 00000002 00000000 00010000 0001 01  1171 @sofia_ctl") +
            unix_line("c2f0c1e0: 00000003 00000000 00000000 0001 03  1176") +
            unix_line("c2f0c000: 00000003 00000000 00000000 0001 03  1175"));
}

// ---------------------------------------------------------------------------
// The files that move with the clock, rewritten before each command.

std::string load_average_text(const ShellContext& context, int frame = 0) {
    // Every daemon the session started is a task too: one started with
    // telnetd shows in ps and /proc, so it must count here as well. The
    // averages drift deterministically with the uptime (a top frame is
    // a second later), instead of sitting at one frozen triple.
    const auto loads = core::persona_load("telnet", device_uptime(&context) + frame);
    return std::format("{:.2f} {:.2f} {:.2f} 1/{} {}\n",
                       loads[0],
                       loads[1],
                       loads[2],
                       task_count() + static_cast<int>(context.daemons.size()),
                       context.command_pid != 0 ? context.command_pid : context.next_pid);
}

void refresh_clock_files(ShellContext& context) {
    const double uptime = device_uptime(&context);
    const double idle = kIdleAtStart + std::max(0.0, uptime - kUptimeAtStart) * 0.88;
    // First, so the rewrites below are stamped with this time, not the
    // previous command's: set_generated stamps what it rewrites.
    context.vfs.set_clock(format_time("%b %e %H:%M", std::chrono::system_clock::now(), false));
    context.vfs.set_generated("/proc/uptime", std::format("{:.2f} {:.2f}\n", uptime, idle));
    context.vfs.set_generated("/proc/loadavg", load_average_text(context));
    context.vfs.set_generated("/proc/net/dev", proc_net_dev(&context));
    device_clock(&context)->note_uptime();
}

// ---------------------------------------------------------------------------
// The commands.

/// A decimal number at the start of `text`, or `fallback`.

CommandOutcome ok(std::string text) {
    CommandOutcome outcome;
    outcome.output = std::move(text);
    return outcome;
}

std::string file_text(const ShellContext& context, std::string_view path) {
    const ssh::VfsNode* node = context.vfs.find(path);
    return node == nullptr || node->is_directory ? std::string() : node->content;
}

std::vector<std::string> lines_of(const std::string& text) {
    std::vector<std::string> lines;
    std::istringstream in(text);
    for (std::string line; std::getline(in, line);) {
        lines.push_back(line);
    }
    return lines;
}

/// A value from /proc/meminfo, in KiB, or 0.
std::uint64_t meminfo(const ShellContext& context, std::string_view key) {
    for (const auto& line : lines_of(file_text(context, "/proc/meminfo"))) {
        if (line.starts_with(key) && line.size() > key.size() && line[key.size()] == ':') {
            std::istringstream in(line.substr(key.size() + 1));
            std::uint64_t value = 0;
            in >> value;
            return value;
        }
    }
    return 0;
}

// ps: BusyBox without DESKTOP parses no options at all, so `ps aux` and
// `ps -ef` print the same four columns as `ps`, cut at 79 columns.
CommandOutcome cmd_ps(ShellContext& context, const std::vector<std::string>& argv) {
    SessionProcesses session;
    with_session(session, context, argv, 1236);
    std::string out = "  PID USER       VSZ STAT COMMAND\n";
    for (const auto& process : session.table) {
        const std::string user = user_of(context, process);
        const std::string lead =
            std::format("{:5} {:<8.8} {:>5} {}  ", process.pid, user, process.vsz, process.state);
        out += lead;
        out += command_text(process, 79 - static_cast<int>(lead.size()));
        out += '\n';
    }
    return ok(std::move(out));
}

// top: one screen, as the first frame BusyBox draws, then out as if q were
// pressed. Sorted by CPU, as top starts.
struct TopOptions {
    bool batch = false;
    int frames = 1;
};

/// A failure that exits with `status`, as iproute's RTNETLINK errors do.
CommandOutcome failure(std::string message, int status) {
    CommandOutcome outcome;
    outcome.error = std::move(message);
    outcome.status = status;
    return outcome;
}

CommandOutcome refusal(std::string message) {
    CommandOutcome refused;
    refused.error = std::move(message);
    refused.status = 1;
    return refused;
}

/// One argument of top's: options in a word, the first word even without
/// its dash (getopt32 with "-", so `top bn1` is `top -b -n1`). A value may
/// follow its letter or be the next word.
std::optional<CommandOutcome> top_word(const std::vector<std::string>& argv,
                                       std::size_t& i,
                                       TopOptions& options) {
    const std::string& word = argv[i];
    const std::size_t first = word.starts_with('-') ? 1 : 0;
    for (std::size_t j = first; j < word.size(); ++j) {
        const char letter = word[j];
        if (letter == 'b') {
            options.batch = true;
            continue;
        }
        if (letter != 'n' && letter != 'd') {
            return refusal(std::format("top: invalid option -- '{}'\n", letter) +
                           busybox_usage("top").value_or(""));
        }
        std::string value = word.substr(j + 1);
        if (value.empty() && i + 1 < argv.size()) {
            value = argv[++i];
        }
        const int parsed = number(value, -1);
        if (parsed < 0 || std::to_string(parsed) != value) {
            return refusal("top: invalid number '" + value + "'\n");
        }
        if (letter == 'n') {
            // Real top reads 0 as unlimited iterations; a fake shell must
            // not loop forever, so 0 stays one frame.
            options.frames = std::clamp(parsed, 1, 10);
        }
        return std::nullopt;
    }
    return std::nullopt;
}

/// top's integer steps for %VSZ: a scale and a shift kept in 32 bits,
/// which round a little differently from a plain division.
struct VszScale {
    unsigned scale = 0;
    unsigned shift = 21;
    unsigned half = 0;
};

VszScale vsz_scale(std::uint64_t total) {
    VszScale out;
    out.scale = total == 0 ? 0 : static_cast<unsigned>((1000ULL << 21U) / total);
    while (out.scale >= 512) {
        out.scale /= 4;
        out.shift -= 2;
    }
    out.half = (1U << out.shift) / 20;
    return out;
}

/// fmt_100percent_8: " N.N% " with the tens digit or a space.
std::string percent_cell(unsigned tenths) {
    const unsigned whole = tenths / 10;
    return std::format(
        " {}{}.{}% ", whole >= 10 ? std::to_string(whole / 10) : " ", whole % 10, tenths % 10);
}

std::string top_row(const ShellContext& context,
                    const Process& process,
                    const VszScale& vsz,
                    int width) {
    const unsigned share = (process.vsz * vsz.scale + vsz.half) >> vsz.shift;
    std::string line = std::format("\n{:5}{:6} {:<8.8} {}{:7}{:3}.{}{:3}.{} ",
                                   process.pid,
                                   process.ppid,
                                   user_of(context, process),
                                   process.state,
                                   process.vsz,
                                   share / 10,
                                   share % 10,
                                   process.cpu / 10,
                                   process.cpu % 10);
    line += command_text(process, width - static_cast<int>(line.size()));
    return line;
}

/// top's CPU line for one frame: Sofia holds 4.6% usr, the kernel 6.1%
/// sys and the running command 0.9% sirq, idle takes the rest. Each
/// frame is a sample one refresh later, so the split drifts a tenth or
/// two per frame: real top re-reads /proc/stat every refresh, and frames
/// that repeat verbatim would say the counters never move.
std::string cpu_line_for(int frame) {
    const unsigned usr = 46 + static_cast<unsigned>(frame);
    const unsigned sys = 61 + static_cast<unsigned>(frame / 2);
    const unsigned idle = 1000 - usr - sys - 9;
    return "CPU:" + percent_cell(usr) + "usr" + percent_cell(sys) + "sys" + percent_cell(0) +
           "nic" + percent_cell(idle) + "idle" + percent_cell(0) + "io" + percent_cell(0) + "irq" +
           percent_cell(9) + "sirq";
}

// top: the first frames BusyBox draws, then out as if q were pressed.
// Sorted by CPU, then memory, as top starts.
CommandOutcome cmd_top(ShellContext& context, const std::vector<std::string>& argv) {
    TopOptions options;
    for (std::size_t i = 1; i < argv.size(); ++i) {
        const bool has_options =
            (argv[i].size() >= 2 && argv[i][0] == '-') || (i == 1 && !argv[i].empty());
        if (!has_options) {
            continue;
        }
        if (auto refused = top_word(argv, i, options)) {
            return std::move(*refused);
        }
    }
    SessionProcesses session;
    with_session(session, context, argv, 1240);
    std::vector<Process> table = session.table;
    std::ranges::stable_sort(table, [](const Process& a, const Process& b) {
        return a.cpu != b.cpu ? a.cpu > b.cpu : a.vsz > b.vsz;
    });

    const std::uint64_t total = meminfo(context, "MemTotal");
    const std::uint64_t free_kib = meminfo(context, "MemFree");
    const VszScale vsz = vsz_scale(total);
    // A 79 column terminal, or in batch mode the whole line buffer.
    const int width = options.batch ? 1024 : 81;
    const std::string_view header = "  PID  PPID USER     STAT   VSZ %VSZ %CPU COMMAND";
    std::string screen;
    for (int frame = 0; frame < options.frames; ++frame) {
        // The CPU line and the load are re-read every frame, as top does:
        // computing them once and repeating them gave identical frames.
        const std::string cpu_line = cpu_line_for(frame);
        std::string load = load_average_text(context, frame);
        load.pop_back();
        screen += options.batch ? "" : "\033[H\033[J";
        screen += std::format("Mem: {}K used, {}K free, {}K shrd, {}K buff, {}K cached\n",
                              total - free_kib,
                              free_kib,
                              0,
                              meminfo(context, "Buffers"),
                              meminfo(context, "Cached"));
        screen += cpu_line;
        screen += "\nLoad average: ";
        screen += load;
        screen += "\n";
        screen += options.batch ? std::string(header) : "\033[7m" + std::string(header) + "\033[0m";
        // A 24 line terminal less the four header lines; batch mode shows all.
        const std::size_t shown =
            options.batch ? table.size() : std::min<std::size_t>(table.size(), 20);
        for (std::size_t i = 0; i < shown; ++i) {
            screen += top_row(context, table[i], vsz, width);
        }
        screen += options.batch ? "\n" : "\r";
    }
    screen += "\n";
    return ok(std::move(screen));
}

// free: sysinfo() in KiB, with the "-/+ buffers:" line and no cached
// column, and no options at all: `free -m` still prints KiB.
CommandOutcome cmd_free(ShellContext& context, const std::vector<std::string>& /*argv*/) {
    const std::uint64_t total = meminfo(context, "MemTotal");
    const std::uint64_t free_kib = meminfo(context, "MemFree");
    const std::uint64_t buffers = meminfo(context, "Buffers");
    const std::uint64_t swap_total = meminfo(context, "SwapTotal");
    const std::uint64_t swap_free = meminfo(context, "SwapFree");
    std::string out = std::format(
        "     {:>13}{:>13}{:>13}{:>13}{:>13}\n", "total", "used", "free", "shared", "buffers");
    out += std::format(
        "Mem: {:13}{:13}{:13}{:13}{:13}\n", total, total - free_kib, free_kib, 0, buffers);
    out += std::format(
        "-/+ buffers:      {:13}{:13}\n", total - free_kib - buffers, free_kib + buffers);
    out += std::format("Swap:{:13}{:13}{:13}\n", swap_total, swap_total - swap_free, swap_free);
    return ok(std::move(out));
}

/// What statfs() gives for each mount point, in KiB. cramfs is always
/// full; tmpfs on /dev is half the RAM, as its default size is.
/// The inodes are statfs's f_files and f_ffree: cramfs counts its files and
/// has none free, tmpfs allows half the RAM's pages, jffs2 reports none.
struct FsUsage {
    std::string_view dir;
    std::uint64_t blocks = 0;
    std::uint64_t used = 0;
    std::uint64_t available = 0;
    std::uint64_t inodes = 0;
    std::uint64_t inodes_free = 0;
};

constexpr std::array<FsUsage, 7> kUsage = {{
    {"/", 3264, 3264, 0, 412, 0},
    {"/dev", 18292, 0, 18292, 4573, 4401},
    {"/var", 8192, 1056, 7136, 4573, 4550},
    {"/mnt/mtd", 320, 236, 84, 0, 0},
    {"/usr", 8064, 6016, 2048, 320, 52},
    {"/mnt/web", 1088, 1088, 0, 96, 0},
    {"/mnt/custom", 112, 112, 0, 9, 0},
}};

FsUsage usage_of(std::string_view dir) {
    for (const auto& usage : kUsage) {
        if (usage.dir == dir) {
            return usage;
        }
    }
    return FsUsage{dir};
}

/// BusyBox's make_human_readable_str(): with a unit, the value in that
/// unit rounded; without one, scaled by 1024 with one decimal.
std::string human(std::uint64_t bytes, std::uint64_t unit, bool fraction = true) {
    if (bytes == 0) {
        return "0";
    }
    if (unit != 0) {
        return std::to_string((bytes + unit / 2) / unit);
    }
    static constexpr std::array<char, 7> kSuffix = {'\0', 'K', 'M', 'G', 'T', 'P', 'E'};
    std::size_t scale = 0;
    unsigned tenth = 0;
    std::uint64_t value = bytes;
    while (value >= 1024 && scale + 1 < kSuffix.size()) {
        tenth = static_cast<unsigned>(((value % 1024) * 10 + 512) / 1024);
        value /= 1024;
        ++scale;
    }
    if (tenth >= 10) {
        ++value;
        tenth = 0;
    }
    if (!fraction) {
        if (tenth >= 5) {
            ++value;
        }
        return std::to_string(value) +
               (scale == 0 ? std::string() : std::string(1, kSuffix.at(scale)));
    }
    if (scale == 0) {
        return std::to_string(value);
    }
    return std::format("{}.{}{}", value, tenth, kSuffix.at(scale));
}

struct Mount {
    std::string device;
    std::string dir;
    std::string type;
    std::string options;
};

/// The kernel writes a space, tab, newline or backslash in /proc/mounts as
/// a three digit octal escape; getmntent() turns it back, and so does this.
std::string unmangle(std::string_view text) {
    std::string out;
    for (std::size_t i = 0; i < text.size(); ++i) {
        const bool escape =
            text[i] == '\\' && i + 3 < text.size() &&
            text.substr(i + 1, 3).find_first_not_of("01234567") == std::string_view::npos;
        if (escape) {
            const int value =
                (text[i + 1] - '0') * 64 + (text[i + 2] - '0') * 8 + (text[i + 3] - '0');
            out += static_cast<char>(value);
            i += 3;
        } else {
            out += text[i];
        }
    }
    return out;
}

std::vector<Mount> mounts(const ShellContext& context) {
    std::vector<Mount> out;
    for (const auto& line : lines_of(file_text(context, "/proc/mounts"))) {
        std::istringstream in(line);
        Mount mount;
        if (in >> mount.device >> mount.dir) {
            in >> mount.type >> mount.options;
            mount.device = unmangle(mount.device);
            mount.dir = unmangle(mount.dir);
            out.push_back(std::move(mount));
        }
    }
    return out;
}

/// A tmpfs the session mounted has the size the kernel gives it: size= from
/// The size of a flash partition in KiB, from /proc/mtd, or nothing when
/// the device is not one of the camera's partitions: /dev/root is the
/// romfs partition, mtdblock1.
std::optional<std::uint64_t> mtd_size_kib(const ShellContext& context, std::string_view device) {
    std::string_view number;
    if (device == "/dev/root") {
        number = "1";
    } else if (device.starts_with("/dev/mtdblock")) {
        number = device.substr(std::string_view("/dev/mtdblock").size());
    } else {
        return std::nullopt;
    }
    const std::string prefix = "mtd" + std::string(number) + ":";
    for (const auto& line : lines_of(file_text(context, "/proc/mtd"))) {
        if (!line.starts_with(prefix)) {
            continue;
        }
        std::istringstream in(line.substr(prefix.size()));
        std::uint64_t size = 0;
        in >> std::hex >> size;
        return size / 1024;
    }
    return std::nullopt;
}

/// What the fake tree holds under `dir`: the KiB of its files and how
/// many there are.
struct SubtreeUsage {
    std::uint64_t kib = 0;
    std::uint64_t files = 0;
};

// NOLINTBEGIN(misc-no-recursion): one call per directory level, and the
// walk stops at Vfs::kMaxDepth levels.
void add_subtree(const ssh::VfsNode& node,
                 const std::string& path,
                 const std::vector<Mount>& mounts,
                 std::size_t depth,
                 SubtreeUsage& out) {
    if (depth > ssh::Vfs::kMaxDepth) {
        return;
    }
    for (const auto& [name, child] : node.children) {
        std::string at = path == "/" ? std::string() : path;
        at += '/';
        at += name;
        if (child.is_directory && !child.is_link()) {
            // Another filesystem's files, not this one's.
            if (std::ranges::any_of(mounts, [&](const Mount& mount) { return mount.dir == at; })) {
                continue;
            }
            add_subtree(child, at, mounts, depth + 1, out);
        } else if (!child.is_link()) {
            ++out.files;
            out.kib += (child.size() + 1023) / 1024;
        }
    }
}

// NOLINTEND(misc-no-recursion)

/// A tmpfs the session mounted has the size the kernel gives it: size= from
/// its options, or by default half the camera's 36588 KiB, which is also
/// what /dev has. Its inode count is the kernel's default either way.
/// A filesystem on a flash partition takes the partition's size from
/// /proc/mtd, with what the fake tree holds under the point as used.
/// Anything else not in the table still reports nothing, and df leaves it
/// out, as BusyBox does for a filesystem with no blocks: zero blocks is
/// their real size, not a gap. The mounts this catches are the
/// pseudo-filesystems (proc on /proc, sysfs on /sys, devpts on /dev/pts,
/// cgroup2 on /sys/fs/cgroup), whose statfs() on a real kernel reports
/// f_blocks 0; a live Linux df shows the same zeros for them by path and
/// hides them without -a, so giving them a size from the device model
/// would be the lie, not the fix.
FsUsage usage_of(const ShellContext& context, const Mount& mount) {
    FsUsage usage = usage_of(mount.dir);
    if (usage.blocks != 0) {
        return usage;
    }
    if (mount.type == "tmpfs") {
        constexpr std::uint64_t kRamKib = 36588;
        // Half the RAM in whole 4 KiB pages, as the kernel rounds it.
        std::uint64_t kib = kRamKib / 4 / 2 * 4;
        const auto at = mount.options.find("size=");
        if (at != std::string::npos) {
            const std::string_view value = std::string_view(mount.options).substr(at + 5);
            std::uint64_t number = 0;
            const auto [end, error] =
                std::from_chars(value.data(), value.data() + value.size(), number);
            if (error == std::errc{} && number > 0) {
                const char suffix = end < value.data() + value.size() ? *end : '\0';
                switch (suffix) {
                    case 'k':
                    case 'K':
                        kib = number;
                        break;
                    case 'm':
                    case 'M':
                        kib = number * 1024;
                        break;
                    case 'g':
                    case 'G':
                        kib = number * 1024 * 1024;
                        break;
                    case '%':
                        kib = kRamKib * std::min<std::uint64_t>(number, 100) / 100;
                        break;
                    default:
                        kib = (number + 1023) / 1024;
                        break;
                }
            }
        }
        usage.blocks = kib;
        usage.available = kib;
        usage.inodes = 4573;
        usage.inodes_free = 4572;
        return usage;
    }
    if (const auto size = mtd_size_kib(context, mount.device)) {
        SubtreeUsage under;
        if (const ssh::VfsNode* root = context.vfs.find(mount.dir)) {
            add_subtree(*root, mount.dir, mounts(context), 0, under);
        }
        usage.blocks = *size;
        usage.used = std::min(*size, under.kib);
        usage.available = *size - usage.used;
        // cramfs counts its files and has none free; jffs2 reports none.
        usage.inodes = mount.type == "cramfs" ? under.files : 0;
        usage.inodes_free = 0;
    }
    return usage;
}

struct DfOptions {
    std::uint64_t unit = 1024;
    bool posix = false;
    bool all = false;
    bool inodes = false;
    std::vector<std::string> operands;
    std::string bad_size;  ///< a -B value BusyBox refuses
};

/// A -B value as BusyBox reads it (xatoul_range_sfx with kmg_i_suffixes):
/// digits, then nothing, K, M, G (k, m, g and KiB, MiB, GiB too) for
/// powers of 1024, or KB, MB, GB for powers of 1000. 0 when it is none.
std::uint64_t block_size(std::string_view text) {
    std::uint64_t value = 0;
    const auto [end, error] = std::from_chars(text.data(), text.data() + text.size(), value);
    if (error != std::errc{} || end == text.data() || value == 0) {
        return 0;
    }
    const std::string_view suffix(end, static_cast<std::size_t>(text.data() + text.size() - end));
    static constexpr std::array<std::pair<std::string_view, std::uint64_t>, 16> kSuffixes = {{
        {"", 1},
        {"k", 1024},
        {"K", 1024},
        {"kiB", 1024},
        {"KiB", 1024},
        {"m", 1024 * 1024},
        {"M", 1024 * 1024},
        {"miB", 1024 * 1024},
        {"MiB", 1024 * 1024},
        {"g", 1024 * 1024 * 1024},
        {"G", 1024 * 1024 * 1024},
        {"giB", 1024 * 1024 * 1024},
        {"GiB", 1024 * 1024 * 1024},
        {"KB", 1000},
        {"MB", 1000 * 1000},
        {"GB", 1000 * 1000 * 1000},
    }};
    for (const auto& [name, scale] : kSuffixes) {
        if (suffix == name) {
            return value <= UINT32_MAX ? value * scale : 0;
        }
    }
    return 0;
}

void df_letter(DfOptions& options, char letter) {
    switch (letter) {
        case 'h':
            options.unit = 0;
            break;
        case 'm':
            options.unit = 1024ULL * 1024ULL;
            break;
        case 'k':
            options.unit = 1024;
            break;
        case 'P':
            options.posix = true;
            break;
        case 'a':
            options.all = true;
            break;
        case 'i':
            options.inodes = true;
            break;
        default:
            break;
    }
}

DfOptions df_options(const std::vector<std::string>& argv) {
    DfOptions options;
    for (std::size_t i = 1; i < argv.size(); ++i) {
        const std::string& word = argv[i];
        if (word.size() < 2 || word[0] != '-') {
            options.operands.push_back(word);
            continue;
        }
        for (std::size_t j = 1; j < word.size(); ++j) {
            if (word[j] != 'B') {
                df_letter(options, word[j]);
                continue;
            }
            std::string value = word.substr(j + 1);
            if (value.empty() && i + 1 < argv.size()) {
                value = argv[++i];
            }
            const std::uint64_t size = block_size(value);
            if (size == 0) {
                options.bad_size = value;
            } else {
                options.unit = size;
            }
            break;
        }
    }
    return options;
}

std::string df_header(DfOptions& options) {
    std::string units = options.unit == 0
                            ? std::string("     Size")
                            : human(options.unit, options.posix ? 1 : 0, false) + "-blocks";
    if (options.inodes) {
        // Counts, not bytes: a block size of 1, still scaled under -h.
        units = "   Inodes";
        options.unit = options.unit == 0 ? 0 : 1;
    }
    return std::format("Filesystem           {:<15}Used Available {} Mounted on\n",
                       units,
                       options.posix ? "Capacity" : "Use%");
}

std::string df_line(const ShellContext& context, const Mount& mount, const DfOptions& options) {
    if (mount.device == "rootfs") {
        return {};  // BusyBox skips it, as GNU df does
    }
    FsUsage usage = usage_of(context, mount);
    const std::uint64_t scale = options.inodes ? 1 : 1024;
    if (options.inodes) {
        usage.blocks = usage.inodes;
        usage.used = usage.inodes - usage.inodes_free;
        usage.available = usage.inodes_free;
    }
    const std::uint64_t whole = usage.used + usage.available;
    const std::uint64_t percent = whole == 0 ? 0 : (usage.used * 100 + whole / 2) / whole;
    std::string device = mount.device;
    if (device.size() > 20) {
        device += "\n" + std::string(20, ' ');
    } else {
        device.resize(20, ' ');
    }
    return std::format("{} {:>9} {:>9} {:>9} {:3}% {}\n",
                       device,
                       human(usage.blocks * scale, options.unit),
                       human(usage.used * scale, options.unit),
                       human(usage.available * scale, options.unit),
                       percent,
                       mount.dir);
}

/// The mount a path is on: the longest mount point that holds it.
const Mount* mount_of(const std::vector<Mount>& table, const std::string& path) {
    const Mount* best = nullptr;
    for (const auto& mount : table) {
        const bool inside =
            mount.dir == "/" || path == mount.dir || path.starts_with(mount.dir + "/");
        if (inside && (best == nullptr || mount.dir.size() >= best->dir.size())) {
            best = &mount;
        }
    }
    return best;
}

CommandOutcome cmd_df(ShellContext& context, const std::vector<std::string>& argv) {
    DfOptions options = df_options(argv);
    CommandOutcome outcome;
    if (!options.bad_size.empty()) {
        outcome.error = "df: invalid number '" + options.bad_size + "'\n";
        outcome.status = 1;
        return outcome;
    }
    outcome.output = df_header(options);
    const auto table = mounts(context);
    if (options.operands.empty()) {
        for (const auto& mount : table) {
            if (usage_of(context, mount).blocks > 0 || options.all) {
                outcome.output += df_line(context, mount, options);
            }
        }
    }
    for (const auto& operand : options.operands) {
        // statfs() follows links: df /tmp is the tmpfs on /var.
        const auto resolved = ssh::Vfs::resolve(context.cwd, operand);
        const auto path = resolved && context.vfs.find(*resolved) != nullptr
                              ? context.vfs.canonical(*resolved, true)
                              : std::nullopt;
        if (!path) {
            outcome.error += "df: " + operand + ": can't find mount point\n";
            outcome.status = 1;
            continue;
        }
        if (const Mount* mount = mount_of(table, *path)) {
            outcome.output += df_line(context, *mount, options);
        }
    }
    return outcome;
}

/// The host as telnetd writes it into utmp: address:port, or nothing
/// when the peer could not be read.
std::string utmp_host(const ShellContext& context) {
    return context.client_address.empty()
               ? std::string()
               : std::format("{}:{}", context.client_address, context.client_port);
}

/// Whether this session is one of the registered logins: same user,
/// same peer. A unit test's shell never registers, so it never matches.
bool is_registered(const ShellContext& context) {
    const std::string host = utmp_host(context);
    return std::ranges::any_of(telnet_sessions().list(), [&](const TelnetSessionEntry& entry) {
        return entry.username == context.username && entry.host == host;
    });
}

/// One utmp line, as BusyBox who prints it: user, tty, idle, login
/// time, host.
std::string who_line(std::string_view username,
                     std::string_view tty,
                     std::chrono::system_clock::time_point login_time,
                     std::string_view host) {
    const std::string when = format_time("%b %e %H:%M:%S ", login_time, false);
    return std::format(
        "{:<15} {:<15} {:<7} {:<16.16} {}\n", username.substr(0, 32), tty, "00:00", when, host);
}

/// " 22:31:02 up 5 days,  3:41,  1 users,  load average: ...", with the
/// plural BusyBox 1.19 always uses for the users.
CommandOutcome cmd_uptime(ShellContext& context, const std::vector<std::string>& /*argv*/) {
    const auto up = static_cast<unsigned>(device_uptime(&context));
    const std::tm now = broken_down(std::chrono::system_clock::now(), false);
    std::string out = std::format(" {:02}:{:02}:{:02} up ", now.tm_hour, now.tm_min, now.tm_sec);
    const unsigned days = up / 86400;
    if (days != 0) {
        out += std::format("{} day{}, ", days, days != 1 ? "s" : "");
    }
    const unsigned minutes = up / 60;
    const unsigned hours = (minutes / 60) % 24;
    out += hours != 0 ? std::format("{:2}:{:02}", hours, minutes % 60)
                      : std::format("{} min", minutes % 60);
    // The logins in the shared utmp, plus this session when it is not
    // one of them.
    const std::size_t users = telnet_sessions().list().size() + (is_registered(context) ? 0 : 1);
    const auto loads = core::persona_load("telnet", device_uptime(&context));
    out += std::format(",  {} users,  load average: {:.2f}, {:.2f}, {:.2f}\n",
                       users,
                       loads[0],
                       loads[1],
                       loads[2]);
    return ok(std::move(out));
}

/// The format `date -I[SPEC]` uses, or nothing for a SPEC BusyBox refuses.
std::optional<std::string> iso_format(std::string_view spec) {
    if (spec.empty() || spec == "date") {
        return "%Y-%m-%d";
    }
    if (spec == "hours") {
        return "%Y-%m-%dT%H%z";
    }
    if (spec == "minutes") {
        return "%Y-%m-%dT%H:%M%z";
    }
    if (spec == "seconds") {
        return "%Y-%m-%dT%H:%M:%S%z";
    }
    return std::nullopt;
}

/// Digits only, and as many as asked.
std::optional<int> digits(std::string_view text, std::size_t count) {
    if (text.size() != count ||
        !std::ranges::all_of(text, [](char c) { return c >= '0' && c <= '9'; })) {
        return std::nullopt;
    }
    return number(text, -1);
}

/// A time in the camera's zone, from its fields, if they make a date.
std::optional<std::chrono::system_clock::time_point> local_time(
    int year, int month, int day, int hour, int minute, int second) {
    const std::chrono::year_month_day date{std::chrono::year{year},
                                           std::chrono::month{static_cast<unsigned>(month)},
                                           std::chrono::day{static_cast<unsigned>(day)}};
    if (!date.ok() || hour > 23 || minute > 59 || second > 60 || year < 1970 || year > 2037) {
        return std::nullopt;
    }
    return std::chrono::sys_days{date} + std::chrono::hours{hour} + std::chrono::minutes{minute} +
           std::chrono::seconds{second} - kZoneOffset;
}

/// hh:mm or hh:mm:ss.
std::optional<std::array<int, 3>> clock_fields(std::string_view text) {
    const auto first = text.find(':');
    if (first == std::string_view::npos) {
        return std::nullopt;
    }
    const auto second = text.find(':', first + 1);
    const auto hour = digits(text.substr(0, first), 2);
    const auto minute = digits(
        text.substr(first + 1,
                    second == std::string_view::npos ? std::string_view::npos : second - first - 1),
        2);
    const auto seconds = second == std::string_view::npos ? std::optional<int>(0)
                                                          : digits(text.substr(second + 1), 2);
    if (!hour || !minute || !seconds) {
        return std::nullopt;
    }
    return std::array<int, 3>{*hour, *minute, *seconds};
}

/// @SECONDS, as date -d takes it.
std::optional<std::chrono::system_clock::time_point> epoch_date(std::string_view body) {
    const bool negative = body.starts_with('-');
    const std::string_view number_text = negative ? body.substr(1) : body;
    if (number_text.empty() || number_text.size() > 11 ||
        !std::ranges::all_of(number_text, [](char c) { return c >= '0' && c <= '9'; })) {
        return std::nullopt;
    }
    const long long value = std::stoll(std::string(number_text));
    return std::chrono::system_clock::time_point{std::chrono::seconds{negative ? -value : value}};
}

/// YYYY-MM-DD [hh:mm[:ss]] or YYYY.MM.DD-hh:mm[:ss].
std::optional<std::chrono::system_clock::time_point> calendar_date(std::string_view text) {
    const auto year = digits(text.substr(0, 4), 4);
    const auto month = digits(text.substr(5, 2), 2);
    const auto day = digits(text.substr(8, 2), 2);
    if (!year || !month || !day) {
        return std::nullopt;
    }
    if (text.size() == 10) {
        return local_time(*year, *month, *day, 0, 0, 0);
    }
    const char joint = text[10];
    if ((text[4] == '-' && joint != ' ') || (text[4] == '.' && joint != '-')) {
        return std::nullopt;
    }
    const auto fields = clock_fields(text.substr(11));
    if (!fields) {
        return std::nullopt;
    }
    return local_time(*year, *month, *day, (*fields)[0], (*fields)[1], (*fields)[2]);
}

/// The year of MMDDhhmm[[CC]YY]: this year, YY or CCYY. Nothing when the
/// digits are not a year.
std::optional<int> touch_year(std::string_view body, int this_year) {
    if (body.size() == 10) {
        const auto yy = digits(body.substr(8, 2), 2);
        if (!yy) {
            return std::nullopt;
        }
        return *yy < 70 ? 2000 + *yy : 1900 + *yy;
    }
    if (body.size() == 12) {
        return digits(body.substr(8, 4), 4);
    }
    return this_year;
}

/// MMDDhhmm[[CC]YY][.ss]
std::optional<std::chrono::system_clock::time_point> touch_date(std::string_view body,
                                                                int this_year) {
    int second = 0;
    if (const auto dot = body.find('.'); dot != std::string_view::npos) {
        const auto value = digits(body.substr(dot + 1), 2);
        if (!value) {
            return std::nullopt;
        }
        second = *value;
        body = body.substr(0, dot);
    }
    if (body.size() != 8 && body.size() != 10 && body.size() != 12) {
        return std::nullopt;
    }
    const auto month = digits(body.substr(0, 2), 2);
    const auto day = digits(body.substr(2, 2), 2);
    const auto hour = digits(body.substr(4, 2), 2);
    const auto minute = digits(body.substr(6, 2), 2);
    const auto year = touch_year(body, this_year);
    if (!month || !day || !hour || !minute || !year) {
        return std::nullopt;
    }
    return local_time(*year, *month, *day, *hour, *minute, second);
}

/// The date strings BusyBox's parse_datestr takes: @seconds,
/// YYYY-MM-DD [hh:mm[:ss]], YYYY.MM.DD-hh:mm[:ss], hh:mm[:ss] (today) and
/// MMDDhhmm[[CC]YY][.ss].
std::optional<std::chrono::system_clock::time_point> parse_device_date(
    std::string_view text, std::chrono::system_clock::time_point now) {
    if (text.starts_with('@')) {
        return epoch_date(text.substr(1));
    }
    const std::tm today = broken_down(now, false);
    if (const auto fields = clock_fields(text)) {
        return local_time(today.tm_year + 1900,
                          today.tm_mon + 1,
                          today.tm_mday,
                          (*fields)[0],
                          (*fields)[1],
                          (*fields)[2]);
    }
    if (text.size() >= 10 && (text[4] == '-' || text[4] == '.') && text[7] == text[4]) {
        return calendar_date(text);
    }
    return touch_date(text, today.tm_year + 1900);
}

CommandOutcome cmd_date(ShellContext& context, const std::vector<std::string>& argv) {
    bool utc = false;
    bool iso = false;
    std::string format = "%a %b %e %H:%M:%S %Z %Y";
    const auto now = std::chrono::system_clock::now() + context.clock_offset;
    std::optional<std::string> shown;  // -d
    std::optional<std::string> set;    // -s, or the operand
    for (std::size_t i = 1; i < argv.size(); ++i) {
        const std::string& word = argv[i];
        if (word.starts_with('+')) {
            format = word.substr(1);
        } else if (word == "-u") {
            utc = true;
        } else if (word == "-R") {
            format = "%a, %d %b %Y %H:%M:%S %z";
        } else if ((word == "-d" || word == "-s") && i + 1 < argv.size()) {
            (word == "-d" ? shown : set) = argv[++i];
        } else if (word == "-d" || word == "-s") {
            return refusal("date: option requires an argument -- '" + word.substr(1) + "'\n" +
                           busybox_usage("date").value_or(""));
        } else if (word.starts_with("-I")) {
            const auto chosen = iso_format(std::string_view(word).substr(2));
            if (!chosen) {
                return refusal(busybox_usage("date").value_or(""));
            }
            iso = true;
            format = *chosen;
        } else if (!word.starts_with('-')) {
            set = word;
        }
    }
    auto when = now;
    if (const auto& text = set ? set : shown) {
        const auto parsed = parse_device_date(*text, now);
        if (!parsed) {
            return refusal("date: invalid date '" + *text + "'\n");
        }
        when = *parsed;
        if (set) {
            // settimeofday: root only. The session's clock moves from here.
            if (context.username != "root") {
                return refusal("date: can't set date: Operation not permitted\n");
            }
            // Up, not down: the clock is at or just past the time set, never before.
            context.clock_offset += std::chrono::ceil<std::chrono::seconds>(when - now);
        }
    }
    if (iso && utc && format.ends_with("%z")) {
        format.replace(format.size() - 2, 2, "%Z");  // BusyBox names UTC by name
    }
    return ok(format_time(format, when, utc) + "\n");
}

// who: the logins in the shared utmp, and this session's own entry
// when it is not one of them; a unit test's shell never registers, so
// it still sees its own pts/0 line.
CommandOutcome cmd_who(ShellContext& context, const std::vector<std::string>& argv) {
    bool header = false;
    for (std::size_t i = 1; i < argv.size(); ++i) {
        const std::string& word = argv[i];
        CommandOutcome refused;
        refused.status = 1;
        if (word.size() < 2 || word[0] != '-') {
            refused.error = busybox_usage("who").value_or("");  // who takes no operands
            return refused;
        }
        for (const char letter : std::string_view(word).substr(1)) {
            if (letter == 'H') {
                header = true;
            } else if (letter != 'a') {
                refused.error = std::format("who: invalid option -- '{}'\n", letter) +
                                busybox_usage("who").value_or("");
                return refused;
            }
        }
    }
    std::string out;
    if (header) {
        out += "USER\t\tTTY\t\tIDLE\tTIME\t\t HOST\n";
    }
    for (const auto& entry : telnet_sessions().list()) {
        out += who_line(entry.username, entry.tty, entry.login_time, entry.host);
    }
    if (!is_registered(context)) {
        out += who_line(context.username, "pts/0", context.login_time, utmp_host(context));
    }
    return ok(std::move(out));
}

/// The state of `name` as the session sees it: what it changed, or the
/// values the firmware brings up.
ssh::ShellContext::InterfaceState interface_state(const ShellContext& context,
                                                  std::string_view name) {
    if (const auto found = context.interfaces.find(std::string(name));
        found != context.interfaces.end()) {
        return found->second;
    }
    if (name == "lo") {
        return {"127.0.0.1", "255.0.0.0", true, {}};
    }
    return {device_network(context.device_ip).address, "255.255.255.0", true, {}};
}

ssh::ShellContext::InterfaceState& changed_interface(ShellContext& context, std::string_view name) {
    const auto found = context.interfaces.find(std::string(name));
    if (found != context.interfaces.end()) {
        return found->second;
    }
    return context.interfaces.emplace(std::string(name), interface_state(context, name))
        .first->second;
}

std::string ifconfig_block(const ShellContext& context, const Interface& iface) {
    const auto state = interface_state(context, iface.name);
    const std::uint32_t address = quad_value(state.address).value_or(0);
    const std::uint32_t mask = quad_value(state.netmask).value_or(0);
    const bool loopback = iface.name == "lo";
    std::string out =
        loopback ? std::format(
                       "lo        Link encap:Local Loopback  \n"
                       "          inet addr:{}  Mask:{}\n"
                       "          {}  MTU:16436  Metric:1\n",
                       state.address,
                       state.netmask,
                       state.up ? "UP LOOPBACK RUNNING" : "LOOPBACK")
                 : std::format(
                       "eth0      Link encap:Ethernet  HWaddr {}  \n"
                       "          inet addr:{}  Bcast:{}  Mask:{}\n"
                       "          {}  MTU:1500  Metric:1\n",
                       context.mac_address.empty() ? kMac : std::string_view(context.mac_address),
                       state.address,
                       quad_text(address | ~mask),
                       state.netmask,
                       state.up ? "UP BROADCAST RUNNING MULTICAST" : "BROADCAST MULTICAST");
    out += std::format(
        "          RX packets:{} errors:0 dropped:{} overruns:0 frame:0\n"
        "          TX packets:{} errors:0 dropped:0 overruns:0 carrier:0\n"
        "          collisions:0 txqueuelen:{} \n"
        "          RX bytes:{} ({})  TX bytes:{} ({})\n",
        iface.rx_packets,
        iface.rx_dropped,
        iface.tx_packets,
        loopback ? 0 : 1000,
        iface.rx_bytes,
        bytes_scaled(iface.rx_bytes),
        iface.tx_bytes,
        bytes_scaled(iface.tx_bytes));
    out += "\n";
    return out;
}

/// The classful mask SIOCSIFADDR gives an address when none is given.
std::string classful_mask(std::uint32_t top) {
    if (top < 128) {
        return "255.0.0.0";
    }
    return top < 192 ? "255.255.0.0" : "255.255.255.0";
}

/// The settings after an interface name: up, down, netmask, broadcast and
/// an address. A refusal for a bad one.
std::optional<CommandOutcome> ifconfig_settings(const std::vector<std::string>& operands,
                                                ShellContext::InterfaceState& state) {
    for (std::size_t k = 1; k < operands.size(); ++k) {
        const std::string& word = operands[k];
        if (word == "up" || word == "down") {
            state.up = word == "up";
        } else if ((word == "netmask" || word == "broadcast") && k + 1 < operands.size()) {
            const auto value = quad_value(operands[++k]);
            if (!value) {
                return refusal("ifconfig: bad address '" + operands[k] + "'\n");
            }
            if (word == "netmask") {
                state.netmask = quad_text(*value);
            }
        } else if (const auto value = quad_value(word)) {
            // A netmask after the address on the line overrides its class's
            // mask. Class D and E are refused.
            const std::uint32_t top = *value >> 24U;
            if (top >= 224) {
                return refusal("ifconfig: SIOCSIFADDR: Invalid argument\n");
            }
            state.address = quad_text(*value);
            state.netmask = classful_mask(top);
        }
    }
    return std::nullopt;
}

CommandOutcome cmd_ifconfig(ShellContext& context, const std::vector<std::string>& argv) {
    const auto all = interfaces(&context);
    std::vector<std::string> operands;
    bool every = false;
    for (std::size_t i = 1; i < argv.size(); ++i) {
        if (argv[i] == "-a") {
            every = true;
        } else {
            operands.push_back(argv[i]);
        }
    }
    if (operands.empty()) {
        // ifconfig keeps its interfaces sorted by name: eth0, then lo. A
        // down one shows only with -a.
        std::string out;
        for (const auto* iface : {&all.at(1), &all.at(0)}) {
            if (every || interface_state(context, iface->name).up) {
                out += ifconfig_block(context, *iface);
            }
        }
        return ok(std::move(out));
    }
    const auto* const found = std::ranges::find(all, operands.front(), &Interface::name);
    if (found == all.end()) {
        CommandOutcome outcome;
        outcome.error = "ifconfig: " + operands.front() +
                        ": error fetching interface information: Device not found\n";
        outcome.status = 1;
        return outcome;
    }
    if (operands.size() == 1) {
        return ok(ifconfig_block(context, *found));
    }
    // Setting an address or a flag: root may, and nothing prints.
    if (context.username != "root") {
        CommandOutcome outcome;
        outcome.error = "ifconfig: SIOCSIFFLAGS: Operation not permitted\n";
        outcome.status = 1;
        return outcome;
    }
    auto state = interface_state(context, found->name);
    if (auto refused = ifconfig_settings(operands, state)) {
        return std::move(*refused);
    }
    changed_interface(context, found->name) = std::move(state);
    return ok({});
}

bool is_show(std::string_view word) {
    return word == "show" || word == "list" || word == "lst" || word == "sh" || word == "ls" ||
           word == "s" || word == "l";
}

struct Link {
    std::string_view name;
    std::string link;
    std::string inet;
};

std::string prefix_of(std::string_view netmask) {
    return std::to_string(std::popcount(quad_value(netmask).value_or(0)));
}

std::array<Link, 2> ip_links(const ShellContext& context) {
    const auto lo = interface_state(context, "lo");
    const auto eth0 = interface_state(context, "eth0");
    const auto inet_lines =
        [](const ssh::ShellContext::InterfaceState& state, std::string_view name, bool loopback) {
            const std::uint32_t address = quad_value(state.address).value_or(0);
            const std::uint32_t mask = quad_value(state.netmask).value_or(0);
            std::string out = loopback ? std::format("    inet {}/{} scope host lo\n",
                                                     state.address,
                                                     prefix_of(state.netmask))
                                       : std::format("    inet {}/{} brd {} scope global {}\n",
                                                     state.address,
                                                     prefix_of(state.netmask),
                                                     quad_text(address | ~mask),
                                                     name);
            for (const auto& extra : state.extra) {
                out += std::format("    inet {} scope global {}\n", extra, name);
            }
            return out;
        };
    std::string mac(context.mac_address.empty() ? kMac : std::string_view(context.mac_address));
    std::ranges::transform(mac, mac.begin(), [](char c) {
        return c >= 'A' && c <= 'F' ? static_cast<char>(c - 'A' + 'a') : c;
    });
    return {{
        {"lo",
         std::string(lo.up
                         ? "1: lo: <LOOPBACK,UP,LOWER_UP> mtu 16436 qdisc noqueue state UNKNOWN \n"
                         : "1: lo: <LOOPBACK> mtu 16436 qdisc noqueue state DOWN \n") +
             "    link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00\n",
         inet_lines(lo, "lo", true)},
        {"eth0",
         std::string(eth0.up ? "2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc "
                               "pfifo_fast state UP qlen 1000\n"
                             : "2: eth0: <BROADCAST,MULTICAST> mtu 1500 qdisc pfifo_fast state "
                               "DOWN qlen 1000\n") +
             "    link/ether " + mac + " brd ff:ff:ff:ff:ff:ff\n",
         inet_lines(eth0, "eth0", false)},
    }};
}

/// `ip addr` and `ip link`: every device, or the one `ip addr show eth0`
/// or `ip addr show dev eth0` names.
CommandOutcome ip_show_links(const ShellContext& context,
                             const std::vector<std::string>& rest,
                             bool address,
                             bool inet_only) {
    std::string device;
    for (std::size_t k = 1; k < rest.size(); ++k) {
        if (rest[k] == "dev" && k + 1 < rest.size()) {
            device = rest[++k];
        } else if (!is_show(rest[k]) && rest[k] != "up") {
            device = rest[k];
        }
    }
    const auto links = ip_links(context);
    if (!device.empty() && std::ranges::find(links, device, &Link::name) == links.end()) {
        return refusal("ip: can't find device '" + device + "'\n");
    }
    std::string out;
    for (const auto& entry : links) {
        if (!device.empty() && entry.name != device) {
            continue;
        }
        // With a family set, the link/ line goes: BusyBox prints it only
        // for no family or the link family.
        out += inet_only && address ? entry.link.substr(0, entry.link.find('\n') + 1) : entry.link;
        if (address) {
            out += entry.inet;
        }
    }
    return ok(std::move(out));
}

std::optional<std::string> dotted_quad(const std::string& text) {
    std::array<unsigned, 4> parts{};
    std::size_t start = 0;
    for (std::size_t k = 0; k < parts.size(); ++k) {
        const std::size_t end = k + 1 < parts.size() ? text.find('.', start) : text.size();
        if (end == std::string::npos) {
            return std::nullopt;
        }
        const std::string_view piece = std::string_view(text).substr(start, end - start);
        const int value = number(piece, -1);
        if (value < 0 || value > 255 || std::to_string(value) != piece) {
            return std::nullopt;
        }
        parts.at(k) = static_cast<unsigned>(value);
        start = end + 1;
    }
    return std::format("{}.{}.{}.{}", parts[0], parts[1], parts[2], parts[3]);
}

CommandOutcome ip_route(const ShellContext& context, const std::vector<std::string>& rest) {
    const std::string action = rest.empty() ? std::string("show") : rest.front();
    if (action == "get" && rest.size() >= 2) {
        const auto target = dotted_quad(rest[1]);
        if (!target) {
            return refusal("ip: an inet prefix is expected rather than \"" + rest[1] + "\"\n");
        }
        const DeviceNetwork net = device_network(context.device_ip);
        const bool local = target->starts_with(net.prefix);
        return ok(*target + (local ? std::string() : std::string(" via ") + net.gateway) +
                  " dev eth0  src " + net.address + " \n    cache \n");
    }
    if (!is_show(action)) {
        return ok({});  // add, del: root may, and nothing prints
    }
    const DeviceNetwork net = device_network(context.device_ip);
    return ok("default via " + net.gateway + " dev eth0 \n" + net.network + "/24 dev eth0  src " +
              net.address + " \n");
}

/// `ip addr add|del A/N`: the extra address list of one interface. A
/// refusal when the prefix is bad, or the change cannot be made.
std::optional<CommandOutcome> ip_address_change(const std::string& action,
                                                const std::string& prefix,
                                                ShellContext::InterfaceState& state) {
    const auto slash = prefix.find('/');
    const auto quad = quad_value(std::string_view(prefix).substr(0, slash));
    const int bits =
        slash == std::string::npos ? 32 : number(std::string_view(prefix).substr(slash + 1), -1);
    if (!quad || bits < 0 || bits > 32) {
        return refusal("ip: an inet prefix is expected rather than \"" + prefix + "\"\n");
    }
    const std::string entry = quad_text(*quad) + "/" + std::to_string(bits);
    const auto known = std::ranges::find(state.extra, entry);
    if (action == "add" || action == "a") {
        if (known != state.extra.end() || entry == state.address + "/" + prefix_of(state.netmask)) {
            return failure("ip: RTNETLINK answers: File exists\n", 2);
        }
        state.extra.push_back(entry);
    } else if (action == "del" || action == "delete" || action == "d") {
        if (known == state.extra.end()) {
            return failure("ip: RTNETLINK answers: Cannot assign requested address\n", 2);
        }
        state.extra.erase(known);
    }
    return std::nullopt;
}

/// `ip link set [dev] NAME up|down` and `ip addr add|del A/N dev NAME`.
CommandOutcome ip_change(ShellContext& context,
                         const std::vector<std::string>& rest,
                         bool address) {
    if (context.username != "root") {
        return failure("ip: RTNETLINK answers: Operation not permitted\n", 2);
    }
    const std::string& action = rest.front();
    std::string device;
    std::string prefix;
    std::optional<bool> up;
    for (std::size_t k = 1; k < rest.size(); ++k) {
        if (rest[k] == "dev" && k + 1 < rest.size()) {
            device = rest[++k];
        } else if (rest[k] == "up" || rest[k] == "down") {
            up = rest[k] == "up";
        } else if (device.empty() && !address) {
            device = rest[k];
        } else if (prefix.empty() && address) {
            prefix = rest[k];
        }
    }
    if (device != "lo" && device != "eth0") {
        return refusal("ip: can't find device '" + device + "'\n");
    }
    auto state = interface_state(context, device);
    if (!address) {
        if (action == "set" && up) {
            state.up = *up;
        }
    } else if (!prefix.empty()) {
        if (auto refused = ip_address_change(action, prefix, state)) {
            return std::move(*refused);
        }
    }
    changed_interface(context, device) = std::move(state);
    return ok({});
}

CommandOutcome cmd_ip(ShellContext& context, const std::vector<std::string>& argv) {
    bool inet_only = false;
    std::size_t i = 1;
    for (; i < argv.size() && argv[i].starts_with('-'); ++i) {
        if (argv[i] == "-4") {
            inet_only = true;
        } else if ((argv[i] == "-f" || argv[i] == "-family") && i + 1 < argv.size()) {
            inet_only = argv[++i] == "inet";
        }
    }
    if (i >= argv.size()) {
        return refusal(busybox_usage("ip").value_or(""));
    }
    const std::string& object = argv[i];
    const std::vector<std::string> rest(argv.begin() + static_cast<std::ptrdiff_t>(i) + 1,
                                        argv.end());
    const bool address = std::string_view("address").starts_with(object);
    if (address || std::string_view("link").starts_with(object)) {
        if (!rest.empty() && !is_show(rest.front())) {
            return ip_change(context, rest, address);  // add, del, set: nothing prints
        }
        return ip_show_links(context, rest, address, inet_only);
    }
    if (std::string_view("route").starts_with(object)) {
        return ip_route(context, rest);
    }
    return refusal(busybox_usage("ip").value_or(""));
}

// netstat reads the same /proc/net files a bot can cat, and prints them as
// BusyBox 1.19 does: numeric, 23 columns per address, connected sockets
// unless -l or -a, and the UNIX sockets after the Internet ones.
std::string dotted(std::string_view hex_address) {
    unsigned long value = 0;
    try {
        value = std::stoul(std::string(hex_address), nullptr, 16);
    } catch (const std::exception&) {
        return "0.0.0.0";
    }
    return std::format("{}.{}.{}.{}",
                       value & 0xFFU,
                       (value >> 8U) & 0xFFU,
                       (value >> 16U) & 0xFFU,
                       (value >> 24U) & 0xFFU);
}

unsigned long hex_value(std::string_view text) {
    try {
        return std::stoul(std::string(text), nullptr, 16);
    } catch (const std::exception&) {
        return 0;
    }
}

struct InetSocket {
    std::string local;
    std::string remote;
    unsigned long state = 0;
    unsigned long send_queue = 0;
    unsigned long receive_queue = 0;
    bool connected = false;
};

std::optional<InetSocket> parse_inet(const std::string& line, std::string_view protocol) {
    std::istringstream in(line);
    std::string slot;
    std::string local;
    std::string remote;
    std::string state;
    std::string queues;
    if (!(in >> slot >> local >> remote >> state >> queues)) {
        return std::nullopt;
    }
    const auto local_colon = local.find(':');
    const auto remote_colon = remote.find(':');
    const auto queue_colon = queues.find(':');
    if (local_colon == std::string::npos || remote_colon == std::string::npos ||
        queue_colon == std::string::npos) {
        return std::nullopt;
    }
    InetSocket socket;
    socket.local = dotted(local.substr(0, local_colon)) + ":" +
                   std::to_string(hex_value(local.substr(local_colon + 1)));
    const unsigned long remote_port = hex_value(remote.substr(remote_colon + 1));
    socket.remote = dotted(remote.substr(0, remote_colon)) + ":" +
                    (remote_port == 0 ? std::string("*") : std::to_string(remote_port));
    socket.state = hex_value(state);
    socket.send_queue = hex_value(queues.substr(0, queue_colon));
    socket.receive_queue = hex_value(queues.substr(queue_colon + 1));
    // tcp counts a socket as connected by its remote port, udp and raw by
    // its remote address.
    socket.connected =
        protocol == "tcp" ? remote_port != 0 : hex_value(remote.substr(0, remote_colon)) != 0;
    return socket;
}

struct NetstatOptions {
    bool listening = false;
    bool connected = true;
    bool route = false;
    bool numeric = false;
    std::string protocols;
};

NetstatOptions netstat_options(const std::vector<std::string>& argv) {
    NetstatOptions options;
    bool only_listening = false;
    bool all = false;
    for (std::size_t i = 1; i < argv.size(); ++i) {
        if (!argv[i].starts_with('-')) {
            continue;
        }
        for (const char letter : std::string_view(argv[i]).substr(1)) {
            switch (letter) {
                case 'l':
                    only_listening = true;
                    break;
                case 'a':
                    all = true;
                    break;
                case 'r':
                    options.route = true;
                    break;
                case 'n':
                    options.numeric = true;
                    break;
                case 't':
                case 'u':
                case 'w':
                case 'x':
                    options.protocols += letter;
                    break;
                default:
                    break;
            }
        }
    }
    options.listening = only_listening || all;
    options.connected = all || !only_listening;
    if (options.protocols.empty()) {
        options.protocols = "tuwx";
    }
    return options;
}

std::string_view netstat_scope(const NetstatOptions& options) {
    if (options.listening && options.connected) {
        return "(servers and established)";
    }
    return options.listening ? "(only servers)" : "(w/o servers)";
}

std::string inet_state(std::string_view proto, unsigned long state) {
    static constexpr std::array<std::string_view, 12> kStates = {"",
                                                                 "ESTABLISHED",
                                                                 "SYN_SENT",
                                                                 "SYN_RECV",
                                                                 "FIN_WAIT1",
                                                                 "FIN_WAIT2",
                                                                 "TIME_WAIT",
                                                                 "CLOSE",
                                                                 "CLOSE_WAIT",
                                                                 "LAST_ACK",
                                                                 "LISTEN",
                                                                 "CLOSING"};
    if (proto == "tcp") {
        return state < kStates.size() ? std::string(kStates.at(state)) : std::string();
    }
    if (proto == "udp") {
        if (state == 1) {
            return "ESTABLISHED";
        }
        return state == 7 ? "" : "UNKNOWN";
    }
    return std::to_string(state);
}

std::string inet_rows(const ShellContext& context,
                      const NetstatOptions& options,
                      std::string_view file,
                      std::string_view proto) {
    std::string out;
    const auto lines = lines_of(file_text(context, file));
    for (std::size_t i = 1; i < lines.size(); ++i) {
        const auto socket = parse_inet(lines[i], proto);
        if (!socket || (socket->connected ? !options.connected : !options.listening)) {
            continue;
        }
        out += std::format("{}   {:6} {:6} {:<23} {:<23} {:<12}\n",
                           proto,
                           socket->receive_queue,
                           socket->send_queue,
                           socket->local,
                           socket->remote,
                           inet_state(proto, socket->state));
    }
    return out;
}

std::string_view unix_type(unsigned long type) {
    if (type == 1) {
        return "STREAM";
    }
    return type == 2 ? "DGRAM" : "SEQPACKET";
}

std::string_view unix_state(unsigned long state, bool accepting) {
    if (state == 1) {
        return accepting ? "LISTENING" : "";
    }
    return state == 3 ? "CONNECTED" : "UNKNOWN";
}

/// A line of /proc/net/unix as netstat prints it, or nothing when the
/// options leave it out.
std::string unix_row(const std::string& line, const NetstatOptions& options) {
    std::istringstream in(line);
    std::string num;
    std::string refcount;
    std::string protocol;
    std::string flags;
    std::string type;
    std::string state;
    std::string inode;
    if (!(in >> num >> refcount >> protocol >> flags >> type >> state >> inode)) {
        return {};
    }
    std::string path;
    std::getline(in >> std::ws, path);
    const bool accepting = (hex_value(flags) & 0x10000U) != 0;
    const unsigned long socket_state = hex_value(state);
    const bool listening = socket_state == 1 && accepting;
    if (listening ? !options.listening : !options.connected) {
        return {};
    }
    return std::format("{:<5} {:<6} {:<11} {:<10} {:<13} {:6} {}\n",
                       "unix",
                       hex_value(refcount),
                       accepting ? "[ ACC ]" : "[ ]",
                       unix_type(hex_value(type)),
                       unix_state(socket_state, accepting),
                       number(inode, 0),
                       path);
}

std::string netstat_routes(const ShellContext& context, bool numeric) {
    const DeviceNetwork net = device_network(context.device_ip);
    return std::format(
        "Kernel IP routing table\n"
        "Destination     Gateway         Genmask         Flags   MSS Window  irtt Iface\n"
        "{:<15.15} {}     0.0.0.0         UG        0 0          0 eth0\n"
        "{}     {:<15.15} 255.255.255.0   U         0 0          0 eth0\n",
        numeric ? "0.0.0.0" : "default",
        net.gateway,
        net.network,
        numeric ? "0.0.0.0" : "*");
}

CommandOutcome cmd_netstat(ShellContext& context, const std::vector<std::string>& argv) {
    const NetstatOptions options = netstat_options(argv);
    if (options.route) {
        return ok(netstat_routes(context, options.numeric));
    }
    const std::string& protocols = options.protocols;
    std::string out;
    if (protocols.find_first_of("tuw") != std::string::npos) {
        out += std::format(
            "Active Internet connections {}\nProto Recv-Q Send-Q {:<23} {:<23} State       \n",
            netstat_scope(options),
            "Local Address",
            "Foreign Address");
    }
    if (protocols.find('t') != std::string::npos) {
        out += inet_rows(context, options, "/proc/net/tcp", "tcp");
    }
    if (protocols.find('u') != std::string::npos) {
        out += inet_rows(context, options, "/proc/net/udp", "udp");
    }
    if (protocols.find('w') != std::string::npos) {
        out += inet_rows(context, options, "/proc/net/raw", "raw");
    }
    if (protocols.find('x') != std::string::npos) {
        out += std::format(
            "Active UNIX domain sockets {}\n"
            "Proto RefCnt Flags       Type       State         I-Node Path\n",
            netstat_scope(options));
        const auto lines = lines_of(file_text(context, "/proc/net/unix"));
        for (std::size_t i = 1; i < lines.size(); ++i) {
            out += unix_row(lines[i], options);
        }
    }
    return ok(std::move(out));
}

/// The shell's pid: the camera has forked a few thousand times in its
/// five days, a few more each minute and one more for each login, and
/// wraps past 32767 as Linux does.
int shell_pid(ssh::PidLease& lease) {
    static std::atomic<unsigned> sessions{0};
    const unsigned index = sessions.fetch_add(1) % 32467U;
    const auto minutes = static_cast<unsigned>(seconds_running() / 60.0) % 32467U;
    // The shell and its first child, pid + 1, never take a daemon's pid,
    // and pid + 1 stays at or under max_pid(), 32767.
    int pid = 300 + static_cast<int>((21576U + minutes * 2U + index * 3U) % 32467U);
    // Another session's shell, daemon or job holds its pid as long as that
    // session lives.
    const auto taken = [&lease](int candidate) {
        return lease.held_by_other(candidate) ||
               std::ranges::any_of(running(), [&](const Process& p) { return p.pid == candidate; });
    };
    for (;;) {
        while (taken(pid) || taken(pid + 1)) {
            pid += 2;
            if (pid + 1 > 32767) {
                pid = 300;
            }
        }
        // Two sessions may pick the same pid at once: one claim wins.
        if (lease.claim(pid)) {
            return pid;
        }
    }
}

}  // namespace

void start_device_session(ShellContext& context) {
    // procfs shows its entries at the time they are first looked at: now.
    context.vfs.set_clock(format_time("%b %e %H:%M", std::chrono::system_clock::now(), false));
    context.pid_lease = std::make_shared<ssh::PidLease>();
    context.pid = shell_pid(*context.pid_lease);
    // The login shell is telnetd's child: $PPID names it, the same way the
    // SSH shell's parent_pid names its sshd.
    context.parent_pid = kTelnetdPid;
    context.first_child_pid = context.pid + 1;
    context.next_pid = context.pid + 1;
    context.reserved_pids.clear();
    for (const auto& process : running()) {
        context.reserved_pids.push_back(process.pid);
    }
    if (context.clock == nullptr) {
        context.clock = device_clock(nullptr);
    }
    const std::string user_id = std::to_string(ssh::identity_of(context).uid);
    for (const auto& process : running()) {
        add_process_files(context.vfs, process, "0");
    }
    Process shell = user_process(context.pid,
                                 kTelnetdPid,
                                 1240,
                                 "sh",
                                 "-sh\0"sv,
                                 "/bin/busybox",
                                 296,
                                 static_cast<std::uint64_t>(device_uptime(&context) * 100.0));
    shell.on_terminal = true;
    add_process_files(context.vfs, shell, user_id);
    point_proc_self(context, context.pid);
    add_network_files(context);
    context.before_command = refresh_clock_files;
    refresh_clock_files(context);
}

void add_device_command(ShellContext& context, const std::vector<std::string>& argv) {
    SessionProcesses session;
    with_session(session, context, argv, 1236);
    const auto command = std::ranges::find(session.table, context.command_pid, &Process::pid);
    if (command != session.table.end()) {
        add_process_files(context.vfs, *command, std::to_string(ssh::identity_of(context).uid));
        point_proc_self(context, command->pid);
    }
}

void point_proc_self(ShellContext& context, int pid) {
    // Relative, as Linux gives it: readlink /proc/self prints the bare pid.
    context.vfs.add_generated("/proc/self", {}, std::to_string(pid));
}

namespace {

void set_tcp_listeners(ShellContext& context, const std::vector<std::string>& lines) {
    std::string rebuilt = lines.front() + "\n";
    for (std::size_t i = 1; i < lines.size(); ++i) {
        std::string line = lines[i];
        const auto colon = line.find(':');
        line = std::format("{:>4}", i - 1) + line.substr(colon);
        line.resize(149, ' ');
        rebuilt += line + "\n";
    }
    context.vfs.set_generated("/proc/net/tcp", rebuilt);
}

}  // namespace

bool start_device_daemon(ShellContext& context,
                         const std::vector<std::string>& argv,
                         unsigned port) {
    constexpr std::size_t kMostDaemons = 8;
    if (context.daemons.size() >= kMostDaemons || argv.empty()) {
        return false;
    }
    // The daemon is the command's child: it forks, and the parent exits.
    // With no pid left there is no daemon to start.
    ShellContext::Daemon daemon;
    const std::optional<int> pid = context.allocate_pid();
    if (!pid) {
        return false;
    }
    daemon.pid = *pid;
    // Another session may claim the same free pid first: take the next.
    while (context.pid_lease != nullptr && !context.pid_lease->claim(daemon.pid)) {
        const std::optional<int> next = context.allocate_pid();
        if (!next) {
            return false;
        }
        daemon.pid = *next;
    }
    daemon.port = port;
    daemon.comm = comm_of(argv.front());
    for (const auto& word : argv) {
        daemon.cmdline += word;
        daemon.cmdline += '\0';
    }
    const Process process =
        user_process(daemon.pid,
                     1,
                     1236,
                     daemon.comm,
                     daemon.cmdline,
                     "/bin/busybox",
                     220,
                     static_cast<std::uint64_t>(device_uptime(&context) * 100.0));
    add_process_files(context.vfs, process, "0");
    context.daemons.push_back(std::move(daemon));

    // Its listening line goes where the kernel's hash puts it, by port & 31,
    // among the others; the slots are numbered again after it.
    const ssh::VfsNode* table = context.vfs.find("/proc/net/tcp");
    if (table == nullptr) {
        return true;
    }
    std::vector<std::string> lines;
    std::istringstream in(table->content);
    for (std::string line; std::getline(in, line);) {
        lines.push_back(std::move(line));
    }
    if (lines.empty()) {
        return true;
    }
    const auto port_of = [](const std::string& line) {
        // The second word is the local address, such as 00000000:22C3.
        std::istringstream words(line);
        std::string slot;
        std::string local;
        words >> slot >> local;
        const auto colon = local.find(':');
        return colon == std::string::npos ? 0UL : hex_value(local.substr(colon + 1));
    };
    const auto listening = [](const std::string& line) {
        return line.find(" 0A ") != std::string::npos;
    };
    std::size_t at = 1;
    while (at < lines.size() && listening(lines[at]) &&
           (port_of(lines[at]) & 31U) <= (port & 31U)) {
        ++at;
    }
    std::string added = std::format(
        "   0: 00000000:{:04X} 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0       "
        " "
        "0 {} 1 c2e1c600 100 0 0 10 -1",
        port,
        1200 + context.daemons.size());
    lines.insert(lines.begin() + static_cast<std::ptrdiff_t>(at), std::move(added));
    set_tcp_listeners(context, lines);
    return true;
}

void add_device_programs(CommandRegistry& registry) {
    registry.add("ps", cmd_ps);
    registry.add("top", cmd_top);
    registry.add("free", cmd_free);
    registry.add("df", cmd_df);
    registry.add("uptime", cmd_uptime);
    registry.add("date", cmd_date);
    registry.add("who", cmd_who);
    registry.add("ifconfig", cmd_ifconfig);
    registry.add("ip", cmd_ip);
    registry.add("netstat", cmd_netstat);
}

bool stop_device_daemon(ShellContext& context, std::int64_t pid) {
    const auto daemon = std::ranges::find(context.daemons, pid, &ShellContext::Daemon::pid);
    if (daemon == context.daemons.end()) {
        return false;
    }
    const auto listener = std::format("00000000:{:04X} 00000000:0000 0A ", daemon->port);
    context.daemons.erase(daemon);
    context.vfs.remove_generated("/proc/" + std::to_string(pid));
    if (const auto* table = context.vfs.find("/proc/net/tcp")) {
        std::istringstream input(table->content);
        std::vector<std::string> lines;
        for (std::string line; std::getline(input, line);) {
            if (line.find(listener) == std::string::npos) {
                lines.push_back(std::move(line));
            }
        }
        if (!lines.empty()) {
            set_tcp_listeners(context, lines);
        }
    }
    return true;
}

}  // namespace arapuca::telnet
