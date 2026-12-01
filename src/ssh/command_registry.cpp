// The commands the fake shell answers.
//
// Each handler fabricates output. None of them runs anything, reads a real
// file, or opens a socket. The wget and curl handlers record the URL they were
// given and hand it to the capture engine, which does the download later, in
// isolation, on another thread.
//
// Plausibility is a security property here. An attacker who senses a honeypot
// disconnects, and a session that ends at the first command is a session that
// taught us nothing.

#include <arapuca/core/limits.hpp>
#include <arapuca/ssh/regex.hpp>
#include <arapuca/ssh/shell.hpp>

#include <algorithm>
#include <array>
#include <cctype>
#include <cstdint>
#include <iomanip>
#include <memory>
#include <optional>
#include <sstream>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace arapuca::ssh {
namespace {

CommandOutcome ok(std::string output = {}) {
    CommandOutcome outcome;
    outcome.output = std::move(output);
    return outcome;
}

/// A failure: the message goes to standard error, where 2>/dev/null can
/// silence it, as on a real system.
CommandOutcome fail(std::string error, int status = 1) {
    CommandOutcome outcome;
    outcome.error = std::move(error);
    outcome.status = status;
    return outcome;
}

/// Split text into lines without their newlines. A last line with no
/// newline still counts.
std::vector<std::string> lines_of(std::string_view text) {
    std::vector<std::string> lines;
    std::size_t start = 0;
    while (start < text.size()) {
        const auto end = text.find('\n', start);
        if (end == std::string_view::npos) {
            lines.emplace_back(text.substr(start));
            break;
        }
        lines.emplace_back(text.substr(start, end - start));
        start = end + 1;
    }
    return lines;
}

/// Arguments that are not option flags.
std::vector<std::string> operands(const std::vector<std::string>& argv) {
    std::vector<std::string> out;
    for (std::size_t i = 1; i < argv.size(); ++i) {
        if (!argv[i].empty() && argv[i].front() != '-') {
            out.push_back(argv[i]);
        }
    }
    return out;
}

bool has_flag(const std::vector<std::string>& argv, char flag) {
    for (std::size_t i = 1; i < argv.size(); ++i) {
        const std::string& argument = argv[i];
        if (argument.size() >= 2 && argument[0] == '-' && argument[1] != '-' &&
            argument.find(flag) != std::string::npos) {
            return true;
        }
    }
    return false;
}

bool has_option(const std::vector<std::string>& argv, std::string_view option) {
    return std::any_of(argv.begin() + 1, argv.end(), [&](const std::string& argument) {
        return argument == option;
    });
}

bool looks_like_url(std::string_view token) {
    return token.starts_with("http://") || token.starts_with("https://") ||
           token.starts_with("ftp://") || token.starts_with("tftp://");
}

std::string basename_of(std::string_view path) {
    const auto slash = path.find_last_of('/');
    std::string name;
    if (slash == std::string_view::npos) {
        name = std::string(path);
    } else {
        name = std::string(path.substr(slash + 1));
    }
    if (name.empty()) {
        name = "index.html";
    }
    const auto query = name.find('?');
    if (query != std::string::npos) {
        name.erase(query);
    }
    return name.empty() ? "index.html" : name;
}

std::string uid_for(const std::string& username) {
    if (username == "root") {
        return "0";
    }
    if (username == "deploy") {
        return "1000";
    }
    if (username == "mdias") {
        return "1001";
    }
    return "1000";
}

/// One line of `ls -l`.
std::string long_entry(const VfsNode& node, const std::string& name) {
    std::string mode = node.mode;
    if (mode.empty()) {
        mode = node.is_directory ? "drwxr-xr-x" : "-rw-r--r--";
    }
    const std::string links =
        node.is_directory ? std::to_string(2 + node.children.size()) : std::string("1");

    std::ostringstream line;
    line << mode << " " << links << " " << node.owner << " " << node.group << " ";

    std::string size = std::to_string(node.size());
    while (size.size() < 6) {
        size.insert(size.begin(), ' ');
    }
    line << size << " " << node.mtime << " " << name;
    return line.str();
}

// --- individual commands --------------------------------------------------

/// The entries of one directory as ls shows them: . and .. first with -a,
/// hidden names only with -a or -A, each a long line with -l.
std::vector<std::string> directory_entries(const ShellContext& context,
                                           const std::string& path,
                                           const VfsNode& node,
                                           bool long_format,
                                           bool show_dots,
                                           bool show_hidden) {
    std::vector<std::string> rendered;
    if (show_dots) {
        const auto slash = path.find_last_of('/');
        const VfsNode* parent = context.vfs.find(
            slash == 0 || slash == std::string::npos ? std::string("/") : path.substr(0, slash));
        rendered.push_back(long_format ? long_entry(node, ".") : ".");
        rendered.push_back(long_format ? long_entry(parent != nullptr ? *parent : node, "..")
                                       : "..");
    }
    for (const auto& [name, child] : node.children) {
        if (!show_hidden && !name.empty() && name.front() == '.') {
            continue;
        }
        rendered.push_back(long_format ? long_entry(child, name) : name);
    }
    return rendered;
}

CommandOutcome cmd_ls(ShellContext& context, const std::vector<std::string>& argv) {
    const auto targets = operands(argv);
    const std::string path = context.resolve(targets.empty() ? "." : targets.front());

    const VfsNode* node = context.vfs.find(path);
    if (node == nullptr) {
        return fail("ls: cannot access '" + (targets.empty() ? path : targets.front()) +
                        "': No such file or directory\n",
                    2);
    }

    const bool long_format = has_flag(argv, 'l');
    // -a also lists . and .., -A only the hidden entries.
    const bool show_dots = has_flag(argv, 'a');
    const bool show_hidden = show_dots || has_flag(argv, 'A');

    if (!node->is_directory) {
        const std::string name = targets.empty() ? path : targets.front();
        return ok(long_format ? long_entry(*node, name) + "\n" : name + "\n");
    }

    std::ostringstream out;
    if (long_format) {
        std::size_t blocks = 0;
        for (const auto& [name, child] : node->children) {
            blocks += child.size() / 1024 + 1;
        }
        out << "total " << blocks << "\n";
    }

    const auto rendered =
        directory_entries(context, path, *node, long_format, show_dots, show_hidden);
    if (long_format) {
        for (const auto& line : rendered) {
            out << line << "\n";
        }
    } else if (!context.output_is_terminal || has_flag(argv, '1')) {
        for (const auto& name : rendered) {
            out << name << "\n";
        }
    } else {
        for (std::size_t i = 0; i < rendered.size(); ++i) {
            out << rendered[i] << (i + 1 == rendered.size() ? "\n" : "  ");
        }
    }
    return ok(out.str());
}

CommandOutcome cmd_cd(ShellContext& context, const std::vector<std::string>& argv) {
    const auto targets = operands(argv);
    const std::string requested = targets.empty() ? context.home() : targets.front();
    const std::string path = requested == "-" ? context.home() : context.resolve(requested);

    const VfsNode* node = context.vfs.find(path);
    if (node == nullptr) {
        return fail("bash: cd: " + requested + ": No such file or directory\n");
    }
    if (!node->is_directory) {
        return fail("bash: cd: " + requested + ": Not a directory\n");
    }
    context.cwd = path;
    return ok();
}

CommandOutcome cmd_pwd(ShellContext& context, const std::vector<std::string>& /*argv*/) {
    return ok(context.cwd + "\n");
}

CommandOutcome cmd_whoami(ShellContext& context, const std::vector<std::string>& /*argv*/) {
    return ok(context.username + "\n");
}

CommandOutcome cmd_id(ShellContext& context, const std::vector<std::string>& /*argv*/) {
    const std::string uid = uid_for(context.username);
    const std::string& user = context.username;
    if (user == "root") {
        return ok("uid=0(root) gid=0(root) groups=0(root)\n");
    }
    return ok("uid=" + uid + "(" + user + ") gid=" + uid + "(" + user + ") groups=" + uid + "(" +
              user + "),27(sudo)\n");
}

CommandOutcome cmd_uname(ShellContext& context, const std::vector<std::string>& argv) {
    // GNU uname prints the fields in this order whatever order the flags came
    // in: kernel name, node name, release, version, machine, processor,
    // hardware platform, operating system. Bots read `uname -s -v -n -r -m`
    // and compare field by field.
    constexpr std::string_view kFlags = "snrvmpio";
    const std::array<std::string, 8> values = {
        "Linux",
        context.hostname,
        "5.15.0-91-generic",
        "#101-Ubuntu SMP Tue Nov 14 13:30:08 UTC 2023",
        "x86_64",
        "x86_64",
        "x86_64",
        "GNU/Linux",
    };
    static const std::array<std::pair<std::string_view, char>, 9> kLong = {{
        {"--kernel-name", 's'},
        {"--nodename", 'n'},
        {"--kernel-release", 'r'},
        {"--kernel-version", 'v'},
        {"--machine", 'm'},
        {"--processor", 'p'},
        {"--hardware-platform", 'i'},
        {"--operating-system", 'o'},
        {"--all", 'a'},
    }};

    std::string selected;
    for (std::size_t i = 1; i < argv.size(); ++i) {
        const std::string& option = argv[i];
        if (option.starts_with("--")) {
            const auto* const found =
                std::find_if(kLong.begin(), kLong.end(), [&](const auto& entry) {
                    return entry.first == option;
                });
            if (found == kLong.end()) {
                return fail("uname: unrecognized option '" + option +
                            "'\nTry 'uname --help' for more information.\n");
            }
            selected.push_back(found->second);
            continue;
        }
        if (option.size() < 2 || option[0] != '-') {
            return fail("uname: extra operand '" + option +
                        "'\nTry 'uname --help' for more information.\n");
        }
        for (const char flag : std::string_view(option).substr(1)) {
            if (flag != 'a' && kFlags.find(flag) == std::string_view::npos) {
                return fail(std::string("uname: invalid option -- '") + flag +
                            "'\nTry 'uname --help' for more information.\n");
            }
            selected.push_back(flag);
        }
    }
    if (selected.empty()) {
        selected = "s";
    }
    const bool all = selected.find('a') != std::string::npos;

    std::string out;
    for (std::size_t i = 0; i < kFlags.size(); ++i) {
        if (!all && selected.find(kFlags[i]) == std::string::npos) {
            continue;
        }
        if (!out.empty()) {
            out += ' ';
        }
        out += values.at(i);
    }
    return ok(out + "\n");
}

CommandOutcome cmd_cat(ShellContext& context, const std::vector<std::string>& argv) {
    auto targets = operands(argv);
    if (targets.empty()) {
        targets.emplace_back("-");
    }

    // Output past what a pipe holds is never read, so it is never built: a
    // cat of the same file four thousand times stops at the cap instead of
    // assembling hundreds of megabytes first.
    CommandOutcome outcome;
    const auto append = [&](std::string_view text) {
        const std::size_t room =
            limits::kMaxPipeBytes - std::min(limits::kMaxPipeBytes, outcome.output.size());
        outcome.output.append(text.substr(0, room));
    };
    for (const auto& target : targets) {
        if (outcome.output.size() >= limits::kMaxPipeBytes) {
            break;
        }
        if (target == "-") {
            append(context.input);
            continue;
        }
        const VfsNode* node = context.vfs.find(context.resolve(target));
        if (node == nullptr) {
            outcome.error += "cat: " + target + ": No such file or directory\n";
            outcome.status = 1;
            continue;
        }
        if (node->is_directory) {
            outcome.error += "cat: " + target + ": Is a directory\n";
            outcome.status = 1;
            continue;
        }
        append(node->content);
    }
    if (has_flag(argv, 'n')) {
        std::string numbered;
        std::size_t index = 1;
        for (const auto& line : lines_of(outcome.output)) {
            const std::string number = std::to_string(index++);
            numbered.append(number.size() < 6 ? 6 - number.size() : 0, ' ');
            numbered += number;
            numbered += '\t';
            numbered += line;
            numbered += '\n';
        }
        outcome.output = std::move(numbered);
    }
    return outcome;
}

CommandOutcome cmd_echo(ShellContext& /*context*/, const std::vector<std::string>& argv) {
    std::string out;
    const bool no_newline = argv.size() > 1 && argv[1] == "-n";
    for (std::size_t i = no_newline ? 2 : 1; i < argv.size(); ++i) {
        if (!out.empty()) {
            out += " ";
        }
        out += argv[i];
    }
    if (!no_newline) {
        out += "\n";
    }
    return ok(std::move(out));
}

CommandOutcome cmd_ps(ShellContext& context, const std::vector<std::string>& argv) {
    if (has_flag(argv, 'a') || has_option(argv, "aux") || has_flag(argv, 'e')) {
        return ok(
            "USER         PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND\n"
            "root           1  0.0  0.6 168404 11820 ?        Ss   Oct28   0:24 /sbin/init\n"
            "root         412  0.0  0.4  61048  8104 ?        Ss   Oct28   0:03 "
            "/lib/systemd/systemd-journald\n"
            "root         655  0.0  0.2  15420  5332 ?        Ss   Oct28   0:01 sshd: "
            "/usr/sbin/sshd -D\n"
            "www-data    1104  0.0  1.1 214880 22440 ?        S    Oct28   0:12 nginx: worker "
            "process\n"
            "postgres    1210  0.0  2.3 398124 46512 ?        Ss   Oct28   1:47 "
            "/usr/lib/postgresql/14/bin/postgres\n"
            "deploy      2031  0.1  3.4 918244 68120 ?        Ssl  Oct28   4:02 "
            "/opt/app/bin/app --config /opt/app/.env\n"
            "root       41122  0.0  0.3  17204  6980 ?        Ss   03:11  0:00 sshd: " +
            context.username + " [priv]\n" +
            "deploy     41880  0.0  0.1   9284  3120 ?        S    06:25  0:00 "
            "/bin/sh /opt/app/scripts/sync.sh\n");
    }
    return ok(
        "    PID TTY          TIME CMD\n"
        "  41124 pts/0    00:00:00 bash\n"
        "  41190 pts/0    00:00:00 ps\n");
}

CommandOutcome cmd_top(ShellContext& /*context*/, const std::vector<std::string>& /*argv*/) {
    return ok(
        "top - 06:31:02 up 5 days,  3:14,  1 user,  load average: 0.08, 0.12, 0.09\n"
        "Tasks: 112 total,   1 running, 111 sleeping,   0 stopped,   0 zombie\n"
        "%Cpu(s):  1.3 us,  0.7 sy,  0.0 ni, 97.8 id,  0.2 wa,  0.0 hi,  0.0 si,  0.0 st\n"
        "MiB Mem :   3936.0 total,    773.9 free,   1121.9 used,   2040.1 buff/cache\n"
        "MiB Swap:      0.0 total,      0.0 free,      0.0 used.   2514.3 avail Mem\n"
        "\n"
        "    PID USER      PR  NI    VIRT    RES    SHR S  %CPU  %MEM     TIME+ COMMAND\n"
        "   2031 deploy    20   0  918244  68120  12044 S   0.7   1.7   4:02.11 app\n"
        "   1210 postgres  20   0  398124  46512  44120 S   0.3   1.2   1:47.80 postgres\n"
        "      1 root      20   0  168404  11820   8204 S   0.0   0.3   0:24.07 systemd\n");
}

CommandOutcome cmd_free(ShellContext& /*context*/, const std::vector<std::string>& argv) {
    if (has_flag(argv, 'h')) {
        return ok(
            "               total        used        free      shared  buff/cache   available\n"
            "Mem:           3.8Gi       1.1Gi       774Mi        12Mi       2.0Gi       2.5Gi\n"
            "Swap:             0B          0B          0B\n");
    }
    // The same memory as /proc/meminfo, in KiB, scaled the way procps does:
    // a plain shift, so 4030400 KiB is 3935 MiB and 3 GiB.
    static constexpr std::array<std::uint64_t, 6> kMemory = {
        4030400, 1148848, 792504, 12544, 2089048, 2574592};
    unsigned shift = 0;
    if (has_flag(argv, 'm') || has_option(argv, "--mega") || has_option(argv, "--mebi")) {
        shift = 10;
    } else if (has_flag(argv, 'g') || has_option(argv, "--giga") || has_option(argv, "--gibi")) {
        shift = 20;
    }
    std::ostringstream out;
    out << "               total        used        free      shared  buff/cache   available\n"
        << "Mem:    ";
    for (const auto kib : kMemory) {
        out << std::setw(12) << (kib >> shift);
    }
    out << "\nSwap:   " << std::setw(12) << 0 << std::setw(12) << 0 << std::setw(12) << 0 << "\n";
    return ok(out.str());
}

CommandOutcome cmd_df(ShellContext& /*context*/, const std::vector<std::string>& argv) {
    if (has_flag(argv, 'h')) {
        return ok(
            "Filesystem      Size  Used Avail Use% Mounted on\n"
            "/dev/vda1        79G   24G   52G  32% /\n"
            "tmpfs           1.9G     0  1.9G   0% /dev/shm\n"
            "tmpfs           394M  1.1M  393M   1% /run\n");
    }
    return ok(
        "Filesystem     1K-blocks     Used Available Use% Mounted on\n"
        "/dev/vda1       82437332 24518392  53728556  32% /\n"
        "tmpfs            2015200        0   2015200   0% /dev/shm\n");
}

CommandOutcome cmd_uptime(ShellContext& /*context*/, const std::vector<std::string>& /*argv*/) {
    return ok(" 06:31:02 up 5 days,  3:14,  1 user,  load average: 0.08, 0.12, 0.09\n");
}

CommandOutcome cmd_history(ShellContext& context, const std::vector<std::string>& argv) {
    if (has_option(argv, "-c")) {
        context.history.clear();
        return ok();
    }
    std::ostringstream out;
    std::size_t index = 1;
    for (const auto& entry : context.history) {
        out << "  " << index++ << "  " << entry << "\n";
    }
    return ok(out.str());
}

/// Where each program lives. Ubuntu 22.04 has a merged /usr and puts
/// /usr/bin before /bin on PATH, so which answers /usr/bin/bash, not /bin/bash.
const std::vector<std::pair<std::string_view, std::string_view>>& known_programs() {
    static const std::vector<std::pair<std::string_view, std::string_view>> kKnown = {
        {"awk", "/usr/bin/awk"},
        {"base64", "/usr/bin/base64"},
        {"bash", "/usr/bin/bash"},
        {"cat", "/usr/bin/cat"},
        {"chattr", "/usr/bin/chattr"},
        {"chmod", "/usr/bin/chmod"},
        {"chown", "/usr/bin/chown"},
        {"cp", "/usr/bin/cp"},
        {"crontab", "/usr/bin/crontab"},
        {"curl", "/usr/bin/curl"},
        {"cut", "/usr/bin/cut"},
        {"dash", "/usr/bin/dash"},
        {"dd", "/usr/bin/dd"},
        {"df", "/usr/bin/df"},
        {"docker", "/usr/bin/docker"},
        {"echo", "/usr/bin/echo"},
        {"env", "/usr/bin/env"},
        {"free", "/usr/bin/free"},
        {"gcc", "/usr/bin/gcc"},
        {"git", "/usr/bin/git"},
        {"grep", "/usr/bin/grep"},
        {"head", "/usr/bin/head"},
        {"hostname", "/usr/bin/hostname"},
        {"id", "/usr/bin/id"},
        {"ifconfig", "/usr/sbin/ifconfig"},
        {"ip", "/usr/sbin/ip"},
        {"iptables", "/usr/sbin/iptables"},
        {"kill", "/usr/bin/kill"},
        {"ls", "/usr/bin/ls"},
        {"lsattr", "/usr/bin/lsattr"},
        {"lscpu", "/usr/bin/lscpu"},
        {"md5sum", "/usr/bin/md5sum"},
        {"mkdir", "/usr/bin/mkdir"},
        {"mv", "/usr/bin/mv"},
        {"nc", "/usr/bin/nc"},
        {"netstat", "/usr/bin/netstat"},
        {"nohup", "/usr/bin/nohup"},
        {"nproc", "/usr/bin/nproc"},
        {"passwd", "/usr/bin/passwd"},
        {"perl", "/usr/bin/perl"},
        {"ps", "/usr/bin/ps"},
        {"python3", "/usr/bin/python3"},
        {"rm", "/usr/bin/rm"},
        {"scp", "/usr/bin/scp"},
        {"sed", "/usr/bin/sed"},
        {"service", "/usr/sbin/service"},
        {"sh", "/usr/bin/sh"},
        {"sleep", "/usr/bin/sleep"},
        {"sort", "/usr/bin/sort"},
        {"ss", "/usr/bin/ss"},
        {"ssh", "/usr/bin/ssh"},
        {"su", "/usr/bin/su"},
        {"sudo", "/usr/bin/sudo"},
        {"systemctl", "/usr/bin/systemctl"},
        {"tail", "/usr/bin/tail"},
        {"tar", "/usr/bin/tar"},
        {"top", "/usr/bin/top"},
        {"touch", "/usr/bin/touch"},
        {"uname", "/usr/bin/uname"},
        {"uptime", "/usr/bin/uptime"},
        {"useradd", "/usr/sbin/useradd"},
        {"w", "/usr/bin/w"},
        {"wc", "/usr/bin/wc"},
        {"wget", "/usr/bin/wget"},
        {"whoami", "/usr/bin/whoami"},
        {"xargs", "/usr/bin/xargs"},
    };
    return kKnown;
}

std::optional<std::string_view> program_path(std::string_view name) {
    const auto& known = known_programs();
    const auto found = std::find_if(
        known.begin(), known.end(), [&](const auto& entry) { return entry.first == name; });
    if (found == known.end()) {
        return std::nullopt;
    }
    return found->second;
}

/// which prints nothing for a program it cannot find and exits 1; whereis
/// prints the bare name with a colon and exits 0.
CommandOutcome cmd_which(ShellContext& /*context*/, const std::vector<std::string>& argv) {
    const bool whereis = argv.front() == "whereis";
    std::string out;
    int status = 0;
    for (const auto& target : operands(argv)) {
        const auto path = program_path(target);
        if (whereis) {
            out += target + ":";
            if (path) {
                out += " " + std::string(*path);
            }
            out += "\n";
        } else if (path) {
            out += std::string(*path) + "\n";
        } else {
            status = 1;
        }
    }
    CommandOutcome outcome;
    outcome.output = std::move(out);
    outcome.status = status;
    return outcome;
}

/// The same two vCPUs that /proc/cpuinfo and nproc report. util-linux 2.37
/// prints the indented tree only on a terminal; into a pipe it prints flat
/// "Label: value" lines, with the sections folded into the labels.
CommandOutcome cmd_lscpu(ShellContext& context, const std::vector<std::string>& /*argv*/) {
    struct Row {
        int depth;
        std::string_view tree_label;
        std::string_view flat_label;  // empty: the row is a section heading only
        std::string_view value;
    };

    static constexpr std::string_view kFlags =
        "fpu vme de pse tsc msr pae mce cx8 apic sep mtrr pge mca cmov pat pse36 clflush mmx fxsr "
        "sse sse2 ss ht syscall nx pdpe1gb rdtscp lm constant_tsc rep_good nopl xtopology "
        "nonstop_tsc cpuid tsc_known_freq pni pclmulqdq ssse3 fma cx16 pcid sse4_1 sse4_2 x2apic "
        "movbe popcnt tsc_deadline_timer aes xsave avx f16c rdrand hypervisor lahf_lm abm "
        "3dnowprefetch invpcid_single ssbd ibrs ibpb stibp ibrs_enhanced fsgsbase tsc_adjust bmi1 "
        "avx2 smep bmi2 erms invpcid mpx avx512f avx512dq rdseed adx smap clflushopt clwb avx512cd "
        "avx512bw avx512vl xsaveopt xsavec xgetbv1 xsaves ida arat pku ospke";
    static const std::vector<Row> kRows = {
        {0, "Architecture:", "Architecture:", "x86_64"},
        {1, "CPU op-mode(s):", "CPU op-mode(s):", "32-bit, 64-bit"},
        {1, "Address sizes:", "Address sizes:", "46 bits physical, 48 bits virtual"},
        {1, "Byte Order:", "Byte Order:", "Little Endian"},
        {0, "CPU(s):", "CPU(s):", "2"},
        {1, "On-line CPU(s) list:", "On-line CPU(s) list:", "0,1"},
        {0, "Vendor ID:", "Vendor ID:", "GenuineIntel"},
        {1, "Model name:", "Model name:", "Intel(R) Xeon(R) Platinum 8259CL CPU @ 2.50GHz"},
        {2, "CPU family:", "CPU family:", "6"},
        {2, "Model:", "Model:", "85"},
        {2, "Thread(s) per core:", "Thread(s) per core:", "1"},
        {2, "Core(s) per socket:", "Core(s) per socket:", "2"},
        {2, "Socket(s):", "Socket(s):", "1"},
        {2, "Stepping:", "Stepping:", "7"},
        {2, "BogoMIPS:", "BogoMIPS:", "5000.00"},
        {2, "Flags:", "Flags:", kFlags},
        {0, "Virtualization features:", "", ""},
        {1, "Hypervisor vendor:", "Hypervisor vendor:", "KVM"},
        {1, "Virtualization type:", "Virtualization type:", "full"},
        {0, "Caches (sum of all):", "", ""},
        {1, "L1d:", "L1d cache:", "64 KiB (2 instances)"},
        {1, "L1i:", "L1i cache:", "64 KiB (2 instances)"},
        {1, "L2:", "L2 cache:", "2 MiB (2 instances)"},
        {1, "L3:", "L3 cache:", "35.8 MiB (1 instance)"},
        {0, "NUMA:", "", ""},
        {1, "NUMA node(s):", "NUMA node(s):", "1"},
        {1, "NUMA node0 CPU(s):", "NUMA node0 CPU(s):", "0,1"},
        {0, "Vulnerabilities:", "", ""},
        {1,
         "Gather data sampling:",
         "Vulnerability Gather data sampling:",
         "Unknown: Dependent on hypervisor status"},
        {1, "Itlb multihit:", "Vulnerability Itlb multihit:", "KVM: Mitigation: VMX unsupported"},
        {1, "L1tf:", "Vulnerability L1tf:", "Not affected"},
        {1, "Mds:", "Vulnerability Mds:", "Not affected"},
        {1, "Meltdown:", "Vulnerability Meltdown:", "Not affected"},
        {1,
         "Mmio stale data:",
         "Vulnerability Mmio stale data:",
         "Vulnerable: Clear CPU buffers attempted, no microcode; SMT Host state unknown"},
        {1, "Retbleed:", "Vulnerability Retbleed:", "Mitigation; Enhanced IBRS"},
        {1, "Spec rstack overflow:", "Vulnerability Spec rstack overflow:", "Not affected"},
        {1,
         "Spec store bypass:",
         "Vulnerability Spec store bypass:",
         "Mitigation; Speculative Store Bypass disabled via prctl and seccomp"},
        {1,
         "Spectre v1:",
         "Vulnerability Spectre v1:",
         "Mitigation; usercopy/swapgs barriers and __user pointer sanitization"},
        {1,
         "Spectre v2:",
         "Vulnerability Spectre v2:",
         "Mitigation; Enhanced IBRS, IBPB conditional, RSB filling, PBRSB-eIBRS SW sequence"},
        {1, "Srbds:", "Vulnerability Srbds:", "Not affected"},
        {1, "Tsx async abort:", "Vulnerability Tsx async abort:", "Not affected"},
    };
    std::string out;
    if (context.output_is_terminal) {
        for (const auto& row : kRows) {
            const std::string label = std::string(static_cast<std::size_t>(row.depth) * 2, ' ') +
                                      std::string(row.tree_label);
            out += label + std::string(label.size() < 25 ? 25 - label.size() : 1, ' ') +
                   std::string(row.value) + "\n";
        }
        return ok(out);
    }
    std::size_t width = 0;
    for (const auto& row : kRows) {
        width = std::max(width, row.flat_label.size());
    }
    for (const auto& row : kRows) {
        if (!row.flat_label.empty()) {
            out += std::string(row.flat_label) +
                   std::string(width + 1 - row.flat_label.size(), ' ') + std::string(row.value) +
                   "\n";
        }
    }
    return ok(out);
}

/// chattr +i and chattr -ia are how bots pin their authorized_keys and
/// unpin someone else's. Root succeeds in silence; anyone else gets the
/// e2fsprogs refusal. Nothing is stored: lsattr always shows the extent flag.
CommandOutcome cmd_chattr(ShellContext& context, const std::vector<std::string>& argv) {
    // As in e2fsprogs: -R, -V and -f are options, -v and -p take a value,
    // any other word that starts
    // with -, + or = is a mode such as -ia or +i, and the rest are files.
    bool has_mode = false;
    std::vector<std::string> files;
    for (std::size_t i = 1; i < argv.size(); ++i) {
        const std::string& word = argv[i];
        if (word == "-v" || word == "-p") {
            ++i;  // the version or project number
            continue;
        }
        if (word.size() > 1 && word.front() == '-' &&
            word.find_first_not_of("RVf", 1) == std::string::npos) {
            continue;
        }
        if (!word.empty() && (word.front() == '-' || word.front() == '+' || word.front() == '=')) {
            has_mode = true;
            continue;
        }
        files.push_back(word);
    }
    if (!has_mode || files.empty()) {
        return fail("Usage: chattr [-pRVf] [-+=aAcCdDeijPsStTuFx] [-v version] files...\n");
    }
    CommandOutcome outcome;
    for (const auto& file : files) {
        const VfsNode* node = context.vfs.find(context.resolve(file));
        if (node == nullptr) {
            outcome.error +=
                "chattr: No such file or directory while trying to stat " + file + "\n";
            outcome.status = 1;
        } else if (context.username != "root") {
            outcome.error +=
                "chattr: Operation not permitted while setting flags on " + file + "\n";
            outcome.status = 1;
        }
    }
    return outcome;
}

CommandOutcome cmd_lsattr(ShellContext& context, const std::vector<std::string>& argv) {
    static constexpr std::string_view kFlags = "--------------e------- ";
    const bool directory_itself = has_flag(argv, 'd');
    auto files = operands(argv);
    if (files.empty()) {
        files.emplace_back(".");
    }
    CommandOutcome outcome;
    for (const auto& file : files) {
        const std::string path = context.resolve(file);
        const VfsNode* node = context.vfs.find(path);
        if (node == nullptr) {
            outcome.error +=
                "lsattr: No such file or directory while trying to stat " + file + "\n";
            outcome.status = 1;
            continue;
        }
        if (!node->is_directory || directory_itself) {
            outcome.output += std::string(kFlags) + file + "\n";
            continue;
        }
        const std::string prefix = file.ends_with('/') ? file : file + "/";
        for (const auto& name : context.vfs.list(path)) {
            if (!name.starts_with('.')) {
                outcome.output.append(kFlags).append(prefix).append(name).append("\n");
            }
        }
    }
    return outcome;
}

/// wget and curl are the reason the capture engine exists. The URL is recorded
/// and handed upward. Nothing is fetched here: the download happens later, on
/// a worker thread, with its own timeouts, size caps and address checks.
CommandOutcome cmd_wget(ShellContext& context, const std::vector<std::string>& argv) {
    CommandOutcome outcome;
    std::string url;
    std::string output_name;
    bool quiet = false;
    for (std::size_t i = 1; i < argv.size(); ++i) {
        const std::string& word = argv[i];
        if ((word == "-O" || word == "--output-document") && i + 1 < argv.size()) {
            output_name = argv[++i];
            continue;
        }
        if (word.starts_with("-O") && word.size() > 2) {
            output_name = word.substr(2);
            continue;
        }
        if (word.starts_with("--output-document=")) {
            output_name = word.substr(18);
            continue;
        }
        if (word == "-q" || word == "--quiet" || word == "-nv" || word == "--no-verbose") {
            quiet = true;
            continue;
        }
        if (looks_like_url(word)) {
            url = word;
            outcome.urls.push_back(url);
        }
    }

    if (url.empty()) {
        outcome.error =
            "wget: missing URL\nUsage: wget [OPTION]... [URL]...\n\n"
            "Try `wget --help' for more options.\n";
        outcome.status = 1;
        return outcome;
    }

    // The body is not available here: the capture engine fetches it later,
    // in isolation. The file exists, empty, so ls, chmod and ./file work.
    const bool to_stdout = output_name == "-";
    const std::string name = output_name.empty() ? basename_of(url) : output_name;
    if (!to_stdout) {
        (void)context.vfs.create_file(context.resolve(name), "");
    }

    if (quiet) {
        return outcome;
    }
    // wget writes its progress to standard error, so `wget ... 2>/dev/null`
    // is silent and `wget -O- ... | sh` pipes only the body.
    std::ostringstream out;
    out << "--2026-11-02 06:31:04--  " << url << "\n"
        << "Resolving host... 198.51.100.9\n"
        << "Connecting to host|198.51.100.9|:80... connected.\n"
        << "HTTP request sent, awaiting response... 200 OK\n"
        << "Length: 1894 (1.8K) [application/octet-stream]\n"
        << "Saving to: '" << (to_stdout ? std::string("STDOUT") : name) << "'\n\n"
        << (to_stdout ? std::string("-") : name)
        << "      100%[===================>]   1.85K  --.-KB/s    in 0s\n\n"
        << "2026-11-02 06:31:04 (112 MB/s) - '" << (to_stdout ? std::string("-") : name)
        << "' saved [1894/1894]\n\n";
    outcome.error = out.str();
    return outcome;
}

CommandOutcome cmd_curl(ShellContext& context, const std::vector<std::string>& argv) {
    CommandOutcome outcome;
    std::string url;
    for (std::size_t i = 1; i < argv.size(); ++i) {
        if (looks_like_url(argv[i])) {
            url = argv[i];
            outcome.urls.push_back(url);
        }
    }

    if (url.empty()) {
        outcome.error = "curl: try 'curl --help' for more information\n";
        outcome.status = 2;
        return outcome;
    }

    // -o and -O write a file, anything else writes to stdout, where a real
    // curl would print the body. Printing nothing is closer to a small script
    // than printing something invented.
    if (has_flag(argv, 'O') || has_flag(argv, 'o')) {
        const std::string name = basename_of(url);
        (void)context.vfs.create_file(context.resolve(name), "");
        if (!has_flag(argv, 's')) {
            outcome.error =
                "  % Total    % Received % Xferd  Average Speed   Time    Time     Time  "
                "Current\n"
                "                                 Dload  Upload   Total   Spent    Left  "
                "Speed\n"
                "100  1894  100  1894    0     0  41234      0 --:--:-- --:--:-- --:--:-- "
                "42088\n";
        }
    }
    return outcome;
}

/// chmod 755: three octal digits, or four with the special bits first.
std::string octal_mode(char type, std::string_view spec) {
    const std::string_view digits = spec.size() > 3 ? spec.substr(spec.size() - 3) : spec;
    std::string result(1, type);
    for (std::size_t pad = digits.size(); pad < 3; ++pad) {
        result += "---";
    }
    constexpr std::string_view kLetters = "rwx";
    for (const char digit : digits) {
        const int bits = digit - '0';
        for (std::size_t bit = 0; bit < 3; ++bit) {
            result.push_back((bits & (4 >> bit)) != 0 ? kLetters[bit] : '-');
        }
    }
    return result;
}

/// The u, g, o or a in front of a symbolic mode, as the set of classes it
/// names. None, or a, means all three.
std::string read_who(std::string_view spec, std::size_t& i) {
    std::string who;
    while (i < spec.size() && std::string_view("ugoa").find(spec[i]) != std::string_view::npos) {
        who.push_back(spec[i++]);
    }
    if (who.empty() || who.find('a') != std::string::npos) {
        who = "ugo";
    }
    return who;
}

/// Apply one +rwx, -x or =rw to the classes in `who`.
void apply_clause(std::string& mode, std::string_view who, char op, std::string_view perms) {
    constexpr std::string_view kLetters = "rwx";
    for (const char target : who) {
        std::size_t base = 7;
        if (target == 'u') {
            base = 1;
        } else if (target == 'g') {
            base = 4;
        }
        for (std::size_t bit = 0; bit < 3; ++bit) {
            const char letter = kLetters[bit];
            const bool named = perms.find(letter) != std::string_view::npos ||
                               (letter == 'x' && perms.find('X') != std::string_view::npos);
            if (op == '=') {
                mode[base + bit] = named ? letter : '-';
            } else if (named) {
                mode[base + bit] = op == '+' ? letter : '-';
            }
        }
    }
}

/// The permission string chmod leaves behind, for the modes bots use:
/// octal (755, 0777) and symbolic with x, r or w (+x, u+x, a+rwx, -x).
std::string apply_mode(std::string mode, std::string_view spec, bool directory) {
    if (mode.size() != 10) {
        mode = directory ? "drwxr-xr-x" : "-rw-r--r--";
    }
    const bool octal = !spec.empty() && std::all_of(spec.begin(), spec.end(), [](char c) {
        return c >= '0' && c <= '7';
    });
    if (octal) {
        return octal_mode(mode[0], spec);
    }
    std::size_t i = 0;
    std::string who = read_who(spec, i);
    while (i < spec.size()) {
        const char op = spec[i++];
        if (op != '+' && op != '-' && op != '=') {
            break;
        }
        const std::size_t start = i;
        while (i < spec.size() &&
               std::string_view("rwxXst").find(spec[i]) != std::string_view::npos) {
            ++i;
        }
        apply_clause(mode, who, op, spec.substr(start, i - start));
        if (i < spec.size() && spec[i] == ',') {
            ++i;
            who = read_who(spec, i);
        }
    }
    return mode;
}

CommandOutcome cmd_chmod(ShellContext& context, const std::vector<std::string>& argv) {
    // The mode may itself start with a dash (-x), so operands are taken
    // positionally after options like -R.
    std::vector<std::string> words;
    for (std::size_t i = 1; i < argv.size(); ++i) {
        const std::string& word = argv[i];
        if (words.empty() && (word == "-R" || word == "-f" || word == "-v" || word == "--")) {
            continue;
        }
        words.push_back(word);
    }
    if (words.empty()) {
        return fail(argv.front() + ": missing operand\nTry '" + argv.front() +
                    " --help' for more information.\n");
    }
    if (words.size() < 2) {
        return fail(argv.front() + ": missing operand after '" + words.front() + "'\nTry '" +
                    argv.front() + " --help' for more information.\n");
    }
    const bool is_chmod = argv.front() == "chmod";
    CommandOutcome outcome;
    for (std::size_t i = 1; i < words.size(); ++i) {
        const std::string path = context.resolve(words[i]);
        const VfsNode* node = context.vfs.find(path);
        if (node == nullptr) {
            outcome.error +=
                argv.front() + ": cannot access '" + words[i] + "': No such file or directory\n";
            outcome.status = 1;
            continue;
        }
        if (context.username != "root" && node->owner != context.username) {
            outcome.error += argv.front() + ": changing permissions of '" + words[i] +
                             "': Operation not permitted\n";
            outcome.status = 1;
            continue;
        }
        if (is_chmod) {
            (void)context.vfs.set_mode(path,
                                       apply_mode(node->mode, words.front(), node->is_directory));
        }
    }
    return outcome;
}

CommandOutcome cmd_rm(ShellContext& context, const std::vector<std::string>& argv) {
    const auto targets = operands(argv);
    const bool force = has_flag(argv, 'f');
    std::string out;
    int status = 0;
    for (const auto& target : targets) {
        if (!context.vfs.remove(context.resolve(target)) && !force) {
            out += "rm: cannot remove '" + target + "': No such file or directory\n";
            status = 1;
        }
    }
    return status == 0 ? ok(std::move(out)) : fail(std::move(out), status);
}

CommandOutcome cmd_mkdir(ShellContext& context, const std::vector<std::string>& argv) {
    std::string out;
    int status = 0;
    for (const auto& target : operands(argv)) {
        if (!context.vfs.create_directory(context.resolve(target))) {
            out += "mkdir: cannot create directory '" + target + "': File exists\n";
            status = 1;
        }
    }
    return status == 0 ? ok(std::move(out)) : fail(std::move(out), status);
}

CommandOutcome cmd_touch(ShellContext& context, const std::vector<std::string>& argv) {
    for (const auto& target : operands(argv)) {
        const std::string path = context.resolve(target);
        if (!context.vfs.exists(path)) {
            (void)context.vfs.create_file(path, "");
        }
    }
    return ok();
}

CommandOutcome cmd_crontab(ShellContext& context, const std::vector<std::string>& argv) {
    if (has_flag(argv, 'l')) {
        if (context.username == "root") {
            return ok("17 *    * * *   cd / && run-parts --report /etc/cron.hourly\n");
        }
        return fail("no crontab for " + context.username + "\n");
    }
    if (has_flag(argv, 'e')) {
        // A real crontab -e opens an editor. There is no terminal to hand to
        // one, and pretending otherwise would hang the session.
        return ok("crontab: installing new crontab\n");
    }
    if (has_flag(argv, 'r')) {
        return ok();
    }
    return ok("crontab: usage error: file name must be specified for replace\n");
}

CommandOutcome cmd_netstat(ShellContext& /*context*/, const std::vector<std::string>& /*argv*/) {
    return ok(
        "Active Internet connections (servers and established)\n"
        "Proto Recv-Q Send-Q Local Address           Foreign Address         State\n"
        "tcp        0      0 0.0.0.0:22              0.0.0.0:*               LISTEN\n"
        "tcp        0      0 127.0.0.1:5432          0.0.0.0:*               LISTEN\n"
        "tcp        0      0 127.0.0.1:8000          0.0.0.0:*               LISTEN\n"
        "tcp        0      0 0.0.0.0:80              0.0.0.0:*               LISTEN\n"
        "tcp        0    312 10.0.3.14:22            198.51.100.23:51234     ESTABLISHED\n"
        "tcp6       0      0 :::22                   :::*                    LISTEN\n");
}

CommandOutcome cmd_ifconfig(ShellContext& /*context*/, const std::vector<std::string>& /*argv*/) {
    return ok(
        "ens3: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500\n"
        "        inet 10.0.3.14  netmask 255.255.255.0  broadcast 10.0.3.255\n"
        "        inet6 fe80::17ff:fe09:9267  prefixlen 64  scopeid 0x20<link>\n"
        "        ether 02:00:17:09:92:67  txqueuelen 1000  (Ethernet)\n"
        "        RX packets 8824119  bytes 2914884012 (2.9 GB)\n"
        "        TX packets 7120043  bytes 1884221904 (1.8 GB)\n"
        "\n"
        "lo: flags=73<UP,LOOPBACK,RUNNING>  mtu 65536\n"
        "        inet 127.0.0.1  netmask 255.0.0.0\n"
        "        loop  txqueuelen 1000  (Local Loopback)\n");
}

CommandOutcome cmd_ip(ShellContext& /*context*/, const std::vector<std::string>& argv) {
    const bool route = std::any_of(argv.begin() + 1, argv.end(), [](const std::string& a) {
        return a == "r" || a == "route";
    });
    if (route) {
        return ok(
            "default via 10.0.3.1 dev ens3 proto dhcp src 10.0.3.14 metric 100\n"
            "10.0.3.0/24 dev ens3 proto kernel scope link src 10.0.3.14\n");
    }
    return ok(
        "1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN group default\n"
        "    inet 127.0.0.1/8 scope host lo\n"
        "2: ens3: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc fq_codel state UP\n"
        "    link/ether 02:00:17:09:92:67 brd ff:ff:ff:ff:ff:ff\n"
        "    inet 10.0.3.14/24 brd 10.0.3.255 scope global dynamic ens3\n");
}

CommandOutcome cmd_apt(ShellContext& context, const std::vector<std::string>& argv) {
    const std::string action = argv.size() > 1 ? argv[1] : std::string();
    if (context.username != "root") {
        return fail(
            "E: Could not open lock file /var/lib/dpkg/lock-frontend - open (13: Permission "
            "denied)\nE: Unable to acquire the dpkg frontend lock, are you root?\n",
            100);
    }
    if (action == "update") {
        return ok(
            "Hit:1 http://archive.ubuntu.com/ubuntu jammy InRelease\n"
            "Get:2 http://security.ubuntu.com/ubuntu jammy-security InRelease [110 kB]\n"
            "Fetched 110 kB in 1s (142 kB/s)\n"
            "Reading package lists... Done\n");
    }
    if (action == "install" || action == "-y") {
        return ok(
            "Reading package lists... Done\n"
            "Building dependency tree... Done\n"
            "Reading state information... Done\n"
            "E: Unable to locate package\n");
    }
    return ok("apt 2.4.11 (amd64)\n");
}

CommandOutcome cmd_systemctl(ShellContext& /*context*/, const std::vector<std::string>& argv) {
    const std::string action = argv.size() > 1 ? argv[1] : std::string();
    if (action == "status") {
        return ok(
            "* ssh.service - OpenBSD Secure Shell server\n"
            "     Loaded: loaded (/lib/systemd/system/ssh.service; enabled; vendor preset: "
            "enabled)\n"
            "     Active: active (running) since Sat 2026-10-28 03:02:11 UTC; 5 days ago\n"
            "   Main PID: 655 (sshd)\n"
            "      Tasks: 1 (limit: 4617)\n");
    }
    if (action == "list-units" || action == "list-unit-files") {
        return ok(
            "UNIT FILE                 STATE    VENDOR PRESET\n"
            "ssh.service               enabled  enabled\n"
            "nginx.service             enabled  enabled\n"
            "postgresql.service        enabled  enabled\n");
    }
    return ok();
}

CommandOutcome cmd_service(ShellContext& /*context*/, const std::vector<std::string>& argv) {
    if (argv.size() >= 3) {
        return ok(" * " + argv[1] + " is running\n");
    }
    return ok();
}

CommandOutcome cmd_su(ShellContext& /*context*/, const std::vector<std::string>& /*argv*/) {
    // There is no terminal to prompt on and no password to check. The failure
    // a real su gives after a wrong password is the honest answer.
    return fail("su: Authentication failure\n");
}

CommandOutcome cmd_sudo(ShellContext& context, const std::vector<std::string>& argv) {
    if (argv.size() < 2) {
        return fail("usage: sudo [-u user] command\n", 1);
    }
    if (context.username == "root") {
        return ok();
    }
    return fail(context.username +
                " is not in the sudoers file. This incident will be "
                "reported.\n");
}

CommandOutcome cmd_exit(ShellContext& context, const std::vector<std::string>& /*argv*/) {
    context.exit_requested = true;
    return ok("logout\n");
}

CommandOutcome cmd_env(ShellContext& context, const std::vector<std::string>& /*argv*/) {
    std::string out;
    for (const auto& [key, value] : context.env) {
        out += key;
        out += "=";
        out += value;
        out += "\n";
    }
    return ok(std::move(out));
}

CommandOutcome cmd_export(ShellContext& context, const std::vector<std::string>& argv) {
    for (std::size_t i = 1; i < argv.size(); ++i) {
        const auto equals = argv[i].find('=');
        if (equals != std::string::npos && equals > 0) {
            context.env[argv[i].substr(0, equals)] = argv[i].substr(equals + 1);
        }
    }
    return ok();
}

CommandOutcome cmd_hostname(ShellContext& context, const std::vector<std::string>& /*argv*/) {
    return ok(context.hostname + "\n");
}

CommandOutcome cmd_date(ShellContext& /*context*/, const std::vector<std::string>& /*argv*/) {
    return ok("Mon Nov  2 06:31:02 UTC 2026\n");
}

CommandOutcome cmd_nproc(ShellContext& /*context*/, const std::vector<std::string>& /*argv*/) {
    return ok("2\n");
}

CommandOutcome cmd_w(ShellContext& context, const std::vector<std::string>& /*argv*/) {
    return ok(
        " 06:31:02 up 5 days,  3:14,  1 user,  load average: 0.08, 0.12, 0.09\n"
        "USER     TTY      FROM             LOGIN@   IDLE   JCPU   PCPU WHAT\n" +
        context.username +
        "     pts/0    198.51.100.23    06:30    0.00s  0.03s  0.00s "
        "-bash\n");
}

struct HeadTailOptions {
    std::size_t count = 10;
    bool bytes = false;
    bool from_line = false;  ///< tail -n +N
    std::vector<std::string> files;
};

/// The N of -n N, -nN or -N; tail also takes +N. False when it is not one.
bool parse_count(std::string value, bool head, HeadTailOptions& options) {
    if (!value.empty() && value.front() == '+' && !head) {
        options.from_line = true;
        value.erase(0, 1);
    }
    if (!value.empty() && value.front() == '-') {
        value.erase(0, 1);
    }
    const bool digits = !value.empty() && std::all_of(value.begin(), value.end(), [](char c) {
        return c >= '0' && c <= '9';
    });
    if (!digits) {
        return false;
    }
    options.count = value.size() > 9 ? std::size_t{999999999} : std::stoul(value);
    return true;
}

/// Parse head and tail's options. Returns an error message when one is bad.
std::optional<std::string> parse_head_tail(const std::vector<std::string>& argv,
                                           bool head,
                                           HeadTailOptions& options) {
    const std::string name = head ? "head" : "tail";
    for (std::size_t i = 1; i < argv.size(); ++i) {
        const std::string& word = argv[i];
        const bool numeric_flag =
            word.size() > 1 && word[0] == '-' &&
            std::all_of(word.begin() + 1, word.end(), [](char c) { return c >= '0' && c <= '9'; });
        if ((word == "-n" || word == "-c") && i + 1 < argv.size()) {
            options.bytes = word == "-c";
            if (!parse_count(argv[++i], head, options)) {
                return name + ": invalid number of " + (options.bytes ? "bytes" : "lines") + ": '" +
                       argv[i] + "'\n";
            }
        } else if ((word.starts_with("-n") || word.starts_with("-c")) && word.size() > 2) {
            options.bytes = word[1] == 'c';
            if (!parse_count(word.substr(2), head, options)) {
                return name + ": invalid number of lines: '" + word.substr(2) + "'\n";
            }
        } else if (numeric_flag) {
            (void)parse_count(word.substr(1), head, options);
        } else if (word != "-f" && word != "-q" && word != "-v" && word != "-F") {
            options.files.push_back(word);
        }
    }
    return std::nullopt;
}

/// The lines or bytes head or tail keeps of `text`.
std::string select_head_tail(const std::string& text, bool head, const HeadTailOptions& options) {
    const std::size_t count = options.count;
    if (options.bytes) {
        if (head) {
            return text.substr(0, std::min(count, text.size()));
        }
        return text.size() > count ? text.substr(text.size() - count) : text;
    }
    const auto lines = lines_of(text);
    std::size_t first = 0;
    std::size_t last = lines.size();
    if (head) {
        last = std::min(count, lines.size());
    } else if (options.from_line) {
        first = count == 0 ? 0 : std::min(count - 1, lines.size());
    } else {
        first = lines.size() > count ? lines.size() - count : 0;
    }
    std::string out;
    for (std::size_t i = first; i < last; ++i) {
        out += lines[i];
        out += '\n';
    }
    return out;
}

CommandOutcome cmd_head_tail(ShellContext& context,
                             const std::vector<std::string>& argv,
                             bool from_start) {
    const std::string name = from_start ? "head" : "tail";
    HeadTailOptions options;
    if (const auto error = parse_head_tail(argv, from_start, options)) {
        return fail(*error);
    }

    std::string text;
    if (options.files.empty() || (options.files.size() == 1 && options.files.front() == "-")) {
        text = context.input;
    } else {
        const std::string& file = options.files.front();
        const VfsNode* node = context.vfs.find(context.resolve(file));
        if (node == nullptr) {
            return fail(name + ": cannot open '" + file +
                        "' for reading: No such file or directory\n");
        }
        if (node->is_directory) {
            return fail(name + ": error reading '" + file + "': Is a directory\n");
        }
        text = node->content;
    }
    return ok(select_head_tail(text, from_start, options));
}

struct GrepOptions {
    bool invert = false;
    bool ignore_case = false;
    bool count_only = false;
    bool quiet = false;
    bool numbers = false;
    bool only_matching = false;
    bool names_only = false;
    bool no_names = false;
    bool extended = false;
    bool fixed = false;
    bool word = false;
    bool whole_line = false;
    std::size_t max_count = std::string::npos;
    /// -m was given something that is not a number.
    bool bad_max_count = false;
    std::vector<std::string> patterns;
    std::vector<std::string> files;
};

void grep_flags(std::string_view flags, GrepOptions& options) {
    for (const char flag : flags) {
        switch (flag) {
            case 'v':
                options.invert = true;
                break;
            case 'i':
                options.ignore_case = true;
                break;
            case 'c':
                options.count_only = true;
                break;
            case 'q':
                options.quiet = true;
                break;
            case 'n':
                options.numbers = true;
                break;
            case 'o':
                options.only_matching = true;
                break;
            case 'l':
                options.names_only = true;
                break;
            case 'h':
                options.no_names = true;
                break;
            case 'E':
                options.extended = true;
                break;
            case 'F':
                options.fixed = true;
                break;
            case 'w':
                options.word = true;
                break;
            case 'x':
                options.whole_line = true;
                break;
            default:
                break;
        }
    }
}

/// The number after -m, or nothing when it is not one: grep then refuses
/// with "invalid max count". A very long number is no limit at all.
std::optional<std::size_t> grep_count(std::string_view value) {
    const bool digits = !value.empty() && std::all_of(value.begin(), value.end(), [](char c) {
        return c >= '0' && c <= '9';
    });
    if (!digits) {
        return std::nullopt;
    }
    return value.size() <= 9 ? std::stoul(std::string(value)) : std::string::npos;
}

void set_max_count(GrepOptions& options, std::string_view value) {
    const auto count = grep_count(value);
    options.bad_max_count = options.bad_max_count || !count;
    options.max_count = count.value_or(std::string::npos);
}

GrepOptions parse_grep(const std::vector<std::string>& argv) {
    GrepOptions options;
    options.extended = argv.front() == "egrep";
    options.fixed = argv.front() == "fgrep";
    for (std::size_t i = 1; i < argv.size(); ++i) {
        const std::string& word = argv[i];
        if (word == "-e" && i + 1 < argv.size()) {
            options.patterns.push_back(argv[++i]);
        } else if ((word == "-m" || word == "--max-count") && i + 1 < argv.size()) {
            set_max_count(options, argv[++i]);
        } else if (word.starts_with("--max-count=")) {
            set_max_count(options, std::string_view(word).substr(12));
        } else if (word.size() > 2 && word.starts_with("-m")) {
            set_max_count(options, std::string_view(word).substr(2));
        } else if (word.size() > 1 && word[0] == '-' && word != "-") {
            grep_flags(std::string_view(word).substr(1), options);
        } else if (options.patterns.empty()) {
            options.patterns.push_back(word);
        } else {
            options.files.push_back(word);
        }
    }
    return options;
}

std::string lower_case(std::string text) {
    std::transform(text.begin(), text.end(), text.begin(), [](unsigned char c) {
        return static_cast<char>(std::tolower(c));
    });
    return text;
}

/// One pattern of a grep: a fixed string with -F, otherwise a regular
/// expression through the linear time engine in regex.cpp, never a
/// backtracking one, because the pattern comes from the attacker.
struct Needle {
    std::string fixed;
    std::shared_ptr<Regex> regex;
};

/// Each pattern, split at newlines as grep does, compiled. Returns the error
/// grep would print for a malformed one.
std::optional<std::string> grep_needles(const GrepOptions& options, std::vector<Needle>& needles) {
    for (const auto& pattern : options.patterns) {
        std::vector<std::string> pieces = lines_of(pattern);
        if (pieces.empty()) {
            pieces.emplace_back();
        }
        for (auto& piece : pieces) {
            Needle needle;
            if (options.fixed) {
                needle.fixed = options.ignore_case ? lower_case(piece) : piece;
            } else {
                try {
                    needle.regex = std::make_shared<Regex>(
                        piece,
                        options.extended ? Regex::Flavor::Extended : Regex::Flavor::Basic,
                        options.ignore_case);
                } catch (const RegexError& error) {
                    return std::string("grep: ") + error.what() + "\n";
                }
            }
            needles.push_back(std::move(needle));
        }
    }
    return std::nullopt;
}

bool word_char(char c) {
    return std::isalnum(static_cast<unsigned char>(c)) != 0 || c == '_';
}

/// Whether [begin, end) of `line` satisfies -w and -x.
bool acceptable(const GrepOptions& options,
                std::string_view line,
                std::size_t begin,
                std::size_t end) {
    if (options.whole_line) {
        return begin == 0 && end == line.size();
    }
    if (options.word) {
        const bool left = begin == 0 || !word_char(line[begin - 1]);
        const bool right = end == line.size() || !word_char(line[end]);
        return left && right && end > begin;
    }
    return true;
}

/// The first match of `needle` in `line` that -w and -x accept, as a span.
std::optional<std::pair<std::size_t, std::size_t>> find_needle(const GrepOptions& options,
                                                               const Needle& needle,
                                                               const std::string& line,
                                                               const Charge& budget,
                                                               std::size_t start = 0) {
    const std::string subject = options.fixed && options.ignore_case ? lower_case(line) : line;
    for (std::size_t from = start; from <= subject.size();) {
        std::size_t begin = 0;
        std::size_t end = 0;
        if (options.fixed) {
            begin = subject.find(needle.fixed, from);
            if (begin == std::string::npos) {
                return std::nullopt;
            }
            end = begin + needle.fixed.size();
        } else {
            const auto match = needle.regex->search(subject, from, budget);
            if (!match) {
                return std::nullopt;
            }
            begin = match->begin();
            end = match->end();
        }
        if (acceptable(options, subject, begin, end)) {
            return std::make_pair(begin, end);
        }
        from = begin + 1;
    }
    return std::nullopt;
}

/// The files grep reads: views into the filesystem and the input, never
/// copies; the nodes stay put for the life of the call.
std::vector<std::pair<std::string, std::string_view>> grep_sources(const ShellContext& context,
                                                                   const GrepOptions& options,
                                                                   CommandOutcome& outcome) {
    std::vector<std::pair<std::string, std::string_view>> sources;
    if (options.files.empty()) {
        sources.emplace_back("(standard input)", context.input);
    }
    for (const auto& file : options.files) {
        if (file == "-") {
            sources.emplace_back("(standard input)", context.input);
            continue;
        }
        const VfsNode* node = context.vfs.find(context.resolve(file));
        if (node == nullptr) {
            outcome.error += "grep: " + file + ": No such file or directory\n";
            outcome.status = 2;
        } else if (node->is_directory) {
            outcome.error += "grep: " + file + ": Is a directory\n";
        } else {
            sources.emplace_back(file, node->content);
        }
    }
    return sources;
}

/// One grep run: its options and needles, what it has written so far, and
/// the work it has spent, which is bounded like any other work: each line is
/// tried against each alternative, so a grep with thousands of patterns over
/// thousands of files stops at the budget.
class GrepRun {
public:
    explicit GrepRun(GrepOptions options) : options_(std::move(options)) {}

    [[nodiscard]] const GrepOptions& options() const {
        return options_;
    }

    std::optional<std::string> compile() {
        return grep_needles(options_, needles_);
    }

    /// Search one source. Returns true when any line was selected.
    bool search(const std::string& name, std::string_view content, bool many, std::string& out) {
        const bool silent = options_.quiet || options_.count_only || options_.names_only;
        std::size_t count = 0;
        std::size_t number = 0;
        for (const auto& line : lines_of(content)) {
            ++number;
            if (!charge(1 + line.size() / 64) || count >= options_.max_count ||
                out.size() >= limits::kMaxPipeBytes) {
                break;
            }
            std::vector<std::pair<std::size_t, std::size_t>> hits;
            if (matches(line, hits) == options_.invert) {
                continue;
            }
            ++count;
            if (silent) {
                continue;
            }
            if (options_.only_matching && !options_.invert) {
                for (const auto& [begin, end] : hits) {
                    write_line(name, number, many, line.substr(begin, end - begin), out);
                }
            } else {
                write_line(name, number, many, line, out);
            }
        }
        if (options_.count_only) {
            out += (many ? name + ":" : "") + std::to_string(count) + "\n";
        }
        if (options_.names_only && count > 0) {
            out += name + "\n";
        }
        return count > 0;
    }

private:
    /// Each line is tried against each pattern; the work is bounded like any
    /// other, so thousands of patterns over thousands of files stop at the
    /// budget.
    bool charge(std::size_t units) {
        work_ += units * std::max<std::size_t>(1, needles_.size());
        return work_ <= limits::kMaxShellWork;
    }

    /// The first match of `needle` at or after `at` that is not empty. Sets
    /// `any` when there was a match at all, empty or not.
    std::optional<std::pair<std::size_t, std::size_t>> first_non_empty(const Needle& needle,
                                                                       const std::string& line,
                                                                       const Charge& budget,
                                                                       std::size_t at,
                                                                       bool& any) {
        for (std::size_t from = at; from <= line.size();) {
            const auto hit = find_needle(options_, needle, line, budget, from);
            if (!hit) {
                return std::nullopt;
            }
            any = true;
            if (hit->second > hit->first) {
                return hit;
            }
            from = hit->first + 1;
        }
        return std::nullopt;
    }

    /// Whether the line matches, and with -o every non-empty match, leftmost
    /// first across all the patterns, as GNU grep prints them.
    bool matches(const std::string& line, std::vector<std::pair<std::size_t, std::size_t>>& hits) {
        const Charge budget = [this](std::size_t units) { return charge(units); };
        if (!options_.only_matching) {
            return std::any_of(needles_.begin(), needles_.end(), [&](const Needle& needle) {
                return find_needle(options_, needle, line, budget).has_value();
            });
        }
        bool any = false;
        for (std::size_t at = 0; at <= line.size();) {
            std::optional<std::pair<std::size_t, std::size_t>> best;
            for (const auto& needle : needles_) {
                const auto span = first_non_empty(needle, line, budget, at, any);
                if (span && (!best || span->first < best->first ||
                             (span->first == best->first && span->second > best->second))) {
                    best = span;
                }
            }
            if (!best) {
                break;
            }
            hits.push_back(*best);
            at = best->second;
        }
        return any;
    }

    void write_line(const std::string& name,
                    std::size_t number,
                    bool many,
                    const std::string& text,
                    std::string& out) const {
        if (many) {
            out += name;
            out += ':';
        }
        if (options_.numbers) {
            out += std::to_string(number);
            out += ':';
        }
        out += text;
        out += '\n';
    }

    GrepOptions options_;
    std::vector<Needle> needles_;
    std::size_t work_ = 0;
};

CommandOutcome cmd_grep(ShellContext& context, const std::vector<std::string>& argv) {
    GrepRun run(parse_grep(argv));
    const GrepOptions& options = run.options();
    if (options.bad_max_count) {
        return fail("grep: invalid max count\n", 2);
    }
    if (options.patterns.empty()) {
        return fail(
            "Usage: grep [OPTION]... PATTERNS [FILE]...\nTry 'grep --help' for more information.\n",
            2);
    }
    if (const auto error = run.compile()) {
        return fail(*error, 2);
    }

    CommandOutcome outcome;
    const auto sources = grep_sources(context, options, outcome);
    const bool many = options.files.size() > 1 && !options.no_names;
    bool matched_any = false;
    for (const auto& [name, content] : sources) {
        matched_any = run.search(name, content, many, outcome.output) || matched_any;
    }
    if (options.quiet) {
        outcome.output.clear();
        if (matched_any) {
            outcome.error.clear();
        }
    }
    if (outcome.status == 0 || matched_any) {
        outcome.status = matched_any ? 0 : 1;
    }
    return outcome;
}

CommandOutcome cmd_interpreter(ShellContext& /*context*/, const std::vector<std::string>& argv) {
    // python, perl and friends. Script content is never run, and a quiet exit
    // is what a short script usually looks like from the outside.
    if (argv.size() > 1 && argv[1] == "--version") {
        return ok(argv[0] == "python3" ? "Python 3.10.12\n" : "v5.34.0\n");
    }
    return ok();
}

}  // namespace

CommandRegistry CommandRegistry::standard() {
    CommandRegistry registry;

    registry.add("ls", cmd_ls);
    registry.add("dir", cmd_ls);
    registry.add("cd", cmd_cd);
    registry.add("pwd", cmd_pwd);
    registry.add("whoami", cmd_whoami);
    registry.add("id", cmd_id);
    registry.add("uname", cmd_uname);
    registry.add("cat", cmd_cat);
    registry.add("echo", cmd_echo);
    registry.add("ps", cmd_ps);
    registry.add("top", cmd_top);
    registry.add("htop", cmd_top);
    registry.add("free", cmd_free);
    registry.add("df", cmd_df);
    registry.add("uptime", cmd_uptime);
    registry.add("history", cmd_history);
    registry.add("which", cmd_which);
    registry.add("whereis", cmd_which);
    registry.add("lscpu", cmd_lscpu);
    registry.add("chattr", cmd_chattr);
    registry.add("lsattr", cmd_lsattr);
    registry.add("wget", cmd_wget);
    registry.add("curl", cmd_curl);
    registry.add("chmod", cmd_chmod);
    registry.add("chown", cmd_chmod);
    registry.add("rm", cmd_rm);
    registry.add("mkdir", cmd_mkdir);
    registry.add("touch", cmd_touch);
    registry.add("crontab", cmd_crontab);
    registry.add("netstat", cmd_netstat);
    registry.add("ss", cmd_netstat);
    registry.add("ifconfig", cmd_ifconfig);
    registry.add("ip", cmd_ip);
    registry.add("apt", cmd_apt);
    registry.add("apt-get", cmd_apt);
    registry.add("systemctl", cmd_systemctl);
    registry.add("service", cmd_service);
    registry.add("su", cmd_su);
    registry.add("sudo", cmd_sudo);
    registry.add("exit", cmd_exit);
    registry.add("logout", cmd_exit);
    registry.add("env", cmd_env);
    registry.add("printenv", cmd_env);
    registry.add("export", cmd_export);
    registry.add("hostname", cmd_hostname);
    registry.add("date", cmd_date);
    registry.add("nproc", cmd_nproc);
    registry.add("w", cmd_w);
    registry.add("who", cmd_w);
    registry.add("grep", cmd_grep);
    registry.add("egrep", cmd_grep);
    registry.add("fgrep", cmd_grep);

    registry.add("head", [](ShellContext& context, const std::vector<std::string>& argv) {
        return cmd_head_tail(context, argv, true);
    });
    registry.add("tail", [](ShellContext& context, const std::vector<std::string>& argv) {
        return cmd_head_tail(context, argv, false);
    });

    for (const char* interpreter : {"python", "python3", "perl", "sh", "bash", "php"}) {
        registry.add(interpreter, cmd_interpreter);
    }

    registry.add_text_tools();

    return registry;
}

}  // namespace arapuca::ssh
