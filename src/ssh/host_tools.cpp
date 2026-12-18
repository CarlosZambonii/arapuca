// ping, find, stat, file, clear and tty: the small tools a probe reaches
// for in the first minute, whose absence used to answer "command not
// found" on a host that plainly would have them.
//
// ping is staged, never sent: no socket is opened (invariant S1's
// neighbour rule). The neighbours the persona's story names answer, the
// rest of its LAN does not, and a public address answers the way a host
// with working egress would. The reply times are a deterministic function
// of the target, so two sessions pinging the same neighbour see the same
// host.
#include <arapuca/core/limits.hpp>
#include <arapuca/ssh/pattern.hpp>
#include <arapuca/ssh/shell.hpp>
#include <arapuca/ssh/shell_text.hpp>

#include <algorithm>
#include <array>
#include <charconv>
#include <cmath>
#include <ctime>
#include <format>
#include <optional>
#include <sstream>
#include <utility>
#include <vector>

namespace arapuca::ssh {

namespace {

CommandOutcome ok(std::string output = {}) {
    CommandOutcome outcome;
    outcome.output = std::move(output);
    return outcome;
}

CommandOutcome fail(std::string error, int status = 1) {
    CommandOutcome outcome;
    outcome.error = std::move(error);
    outcome.status = status;
    return outcome;
}

bool readable(const ShellContext& context, const std::string& operand) {
    const auto canonical = context.vfs.canonical(context.resolve(operand), true);
    return canonical && may_read(context, *canonical);
}

// --- ping -------------------------------------------------------------------

bool parse_ipv4(std::string_view text, std::array<int, 4>& bytes) {
    std::size_t start = 0;
    for (int part = 0; part < 4; ++part) {
        const std::size_t dot = text.find('.', start);
        const std::string_view piece = text.substr(start, dot - start);
        int value = 0;
        const auto [end, error] = std::from_chars(piece.data(), piece.data() + piece.size(), value);
        if (piece.empty() || error != std::errc{} || end != piece.data() + piece.size() ||
            value > 255 || (part < 3 && dot == std::string_view::npos) ||
            (part == 3 && dot != std::string_view::npos)) {
            return false;
        }
        bytes.at(static_cast<std::size_t>(part)) = value;
        start = dot + 1;
    }
    return true;
}

/// Resolve a name the way the persona can: /etc/hosts, then a couple of
/// public names a resolver would know. Nothing leaves the process.
std::optional<std::string> resolve_name(const ShellContext& context, const std::string& name) {
    const VfsNode* hosts = context.vfs.find("/etc/hosts");
    if (hosts != nullptr && !hosts->is_directory) {
        std::istringstream in(hosts->content);
        std::string line;
        while (std::getline(in, line)) {
            std::istringstream fields(line);
            std::string address;
            if (!(fields >> address)) {
                continue;
            }
            std::string alias;
            while (fields >> alias) {
                if (alias == name) {
                    return address;
                }
            }
        }
    }
    static const std::map<std::string, std::string, std::less<>> kPublic = {
        {"example.com", "93.184.215.14"},
        {"google.com", "142.250.72.14"},
        {"cloudflare.com", "104.16.132.229"},
        {"one.one.one.one", "1.1.1.1"},
    };
    if (const auto found = kPublic.find(name); found != kPublic.end()) {
        return found->second;
    }
    return std::nullopt;
}

CommandOutcome cmd_ping(ShellContext& context, const std::vector<std::string>& argv) {
    const bool busybox = context.persona == Persona::Busybox;
    long count = 4;
    std::string target;
    for (std::size_t i = 1; i < argv.size(); ++i) {
        const std::string& word = argv[i];
        if (word == "-c" && i + 1 < argv.size()) {
            count = std::strtol(argv[++i].c_str(), nullptr, 10);
        } else if (word.starts_with("-c") && word.size() > 2) {
            count = std::strtol(word.c_str() + 2, nullptr, 10);
        } else if ((word == "-W" || word == "-w" || word == "-i" || word == "-s" || word == "-t") &&
                   i + 1 < argv.size()) {
            ++i;  // an option with a value the staging does not need
        } else if (!word.starts_with('-')) {
            target = word;
        }
    }
    if (target.empty()) {
        return busybox ? fail("Usage: ping [-c COUNT] [-s SIZE] HOST\n", 1)
                       : fail(
                             "Usage: ping [-aAbBdDfhLnOqrRUvV64] [-c count] [-i interval] "
                             "[-I interface]\n            [-m mark] [-M pmtudisc_option] "
                             "[-l preload] [-p pattern] [-Q tos]\n            [-s packetsize] "
                             "[-S sndbuf] [-t ttl] [-T timestamp_option]\n            "
                             "[-w deadline] [-W timeout] [hop1 ...] destination\n",
                             2);
    }
    count = std::clamp(count, 1L, 100L);

    std::string address = target;
    std::array<int, 4> bytes{};
    if (!parse_ipv4(target, bytes)) {
        const auto resolved = resolve_name(context, target);
        if (!resolved) {
            return busybox ? fail("ping: bad address '" + target + "'\n", 1)
                           : fail("ping: " + target + ": Name or service not known\n", 2);
        }
        address = *resolved;
        (void)parse_ipv4(address, bytes);
    }

    // Who answers: the persona's own LAN neighbours from its story, the
    // loopback, and public addresses. The rest of the LAN is silent, as
    // an empty subnet is.
    const bool camera = busybox;
    const std::string own = camera ? context.device_ip : "10.0.3.14";
    const std::string gateway = camera ? "192.168.1.1" : "10.0.3.1";
    const bool lan = camera ? (bytes[0] == 192 && bytes[1] == 168)
                            : (bytes[0] == 10 && bytes[1] == 0 && bytes[2] == 3);
    const bool neighbour =
        address == own || address == gateway || address == "127.0.0.1" ||
        (!camera && (address == "10.0.3.9" || address == "10.0.3.22" || address == "10.0.3.23"));
    const bool private_address = bytes[0] == 10 ||
                                 (bytes[0] == 172 && bytes[1] >= 16 && bytes[1] <= 31) ||
                                 (bytes[0] == 192 && bytes[1] == 168);
    const bool answers = neighbour || !private_address;

    // A stable per-target latency: sub-millisecond on the LAN, a dozen
    // milliseconds to a public address, drifting a little per packet.
    std::uint32_t hash = 2166136261U;
    for (const char c : address) {
        hash = (hash ^ static_cast<unsigned char>(c)) * 16777619U;
    }
    const double base = address == "127.0.0.1" ? 0.03
                        : lan                  ? 0.25 + (hash % 60U) / 100.0
                                               : 9.0 + (hash % 900U) / 100.0;
    const int ttl = lan || address == "127.0.0.1" ? 64 : 54;

    std::string out;
    if (busybox) {
        out += std::format("PING {} ({}): 56 data bytes\n", target, address);
    } else {
        out += std::format("PING {} ({}) 56(84) bytes of data.\n", target, address);
    }
    double total = 0.0;
    double lowest = 0.0;
    double highest = 0.0;
    long received = 0;
    for (long seq = 1; seq <= count; ++seq) {
        if (!answers) {
            if (!busybox) {
                out += std::format("From {} icmp_seq={} Destination Host Unreachable\n", own, seq);
            }
            continue;
        }
        const double drift = std::sin(static_cast<double>(seq) * 1.7 + (hash % 10U)) * base * 0.08;
        const double time = std::max(0.01, base + drift);
        total += time;
        lowest = received == 0 ? time : std::min(lowest, time);
        highest = std::max(highest, time);
        ++received;
        if (busybox) {
            out += std::format(
                "64 bytes from {}: seq={} ttl={} time={:.3f} ms\n", address, seq - 1, ttl, time);
        } else {
            out += std::format(
                "64 bytes from {}: icmp_seq={} ttl={} time={:.3f} ms\n", address, seq, ttl, time);
        }
    }
    const long loss = count == 0 ? 0 : (count - received) * 100 / count;
    if (busybox) {
        out += std::format(
            "\n--- {} ping statistics ---\n"
            "{} packets transmitted, {} packets received, {}% packet loss\n",
            target,
            count,
            received,
            loss);
        if (received > 0) {
            out += std::format("round-trip min/avg/max = {:.3f}/{:.3f}/{:.3f} ms\n",
                               lowest,
                               total / static_cast<double>(received),
                               highest);
        }
    } else {
        out += std::format(
            "\n--- {} ping statistics ---\n"
            "{} packets transmitted, {} received, {}% packet loss, time {}ms\n",
            target,
            count,
            received,
            loss,
            count * 1000 - 999);
        if (received > 0) {
            const double average = total / static_cast<double>(received);
            out += std::format("rtt min/avg/max/mdev = {:.3f}/{:.3f}/{:.3f}/{:.3f} ms\n",
                               lowest,
                               average,
                               highest,
                               std::abs(highest - lowest) / 4.0);
        }
    }
    CommandOutcome outcome = ok(std::move(out));
    outcome.status = received > 0 ? 0 : 1;
    return outcome;
}

// --- find -------------------------------------------------------------------

struct FindOptions {
    std::vector<std::string> roots;
    std::string name_pattern;
    bool iname = false;
    std::string path_pattern;
    char type = 0;  // f, d, l
    long max_depth = -1;
    long min_depth = 0;
    std::optional<long long> size_bytes;
    bool size_greater = false;
    bool size_less = false;
    bool empty_only = false;
    bool print0 = false;
};

bool name_matches(const FindOptions& options, const std::string& path, const std::string& name) {
    const Charge charge = [](std::size_t) { return true; };
    if (!options.name_pattern.empty()) {
        std::string subject = name;
        std::string pattern = options.name_pattern;
        if (options.iname) {
            std::ranges::transform(subject, subject.begin(), [](unsigned char c) {
                return static_cast<char>(std::tolower(c));
            });
            std::ranges::transform(pattern, pattern.begin(), [](unsigned char c) {
                return static_cast<char>(std::tolower(c));
            });
        }
        if (!pattern_match(Pattern::plain(pattern), subject, charge)) {
            return false;
        }
    }
    if (!options.path_pattern.empty() &&
        !pattern_match(Pattern::plain(options.path_pattern), path, charge)) {
        return false;
    }
    return true;
}

CommandOutcome cmd_find(ShellContext& context, const std::vector<std::string>& argv) {
    FindOptions options;
    for (std::size_t i = 1; i < argv.size(); ++i) {
        const std::string& word = argv[i];
        const auto value = [&]() -> std::string {
            return i + 1 < argv.size() ? argv[++i] : std::string();
        };
        if (word == "-name") {
            options.name_pattern = value();
        } else if (word == "-iname") {
            options.name_pattern = value();
            options.iname = true;
        } else if (word == "-path" || word == "-wholename") {
            options.path_pattern = value();
        } else if (word == "-type") {
            const std::string given = value();
            options.type = given.empty() ? 0 : given[0];
        } else if (word == "-maxdepth") {
            options.max_depth = std::strtol(value().c_str(), nullptr, 10);
        } else if (word == "-mindepth") {
            options.min_depth = std::strtol(value().c_str(), nullptr, 10);
        } else if (word == "-size") {
            std::string given = value();
            options.size_greater = given.starts_with('+');
            options.size_less = given.starts_with('-');
            if (options.size_greater || options.size_less) {
                given.erase(0, 1);
            }
            long long number = std::strtoll(given.c_str(), nullptr, 10);
            if (given.ends_with('k')) {
                number *= 1024;
            } else if (given.ends_with('M')) {
                number *= 1024 * 1024;
            } else if (given.ends_with('G')) {
                number *= 1024LL * 1024 * 1024;
            } else if (!given.ends_with('c')) {
                number *= 512;  // find's default unit is 512-byte blocks
            }
            options.size_bytes = number;
        } else if (word == "-empty") {
            options.empty_only = true;
        } else if (word == "-print0") {
            options.print0 = true;
        } else if (word == "-print" || word == "-ls" || word == "-depth" || word == "-xdev" ||
                   word == "-mount" || word == "-follow" || word == "-L" || word == "-H" ||
                   word == "-P") {
            // Accepted; the walk below already behaves this way.
        } else if (word.starts_with('-')) {
            return fail("find: unknown predicate `" + word + "'\n", 1);
        } else {
            options.roots.push_back(word);
        }
    }
    if (options.roots.empty()) {
        options.roots.push_back(".");
    }

    CommandOutcome outcome;
    std::size_t visited = 0;

    struct Item {
        std::string shown;  // the path as find prints it
        long depth = 0;
    };

    for (const std::string& root : options.roots) {
        if (context.find(root) == nullptr &&
            context.vfs.find_link(context.resolve(root)) == nullptr) {
            outcome.error += "find: '" + root + "': " + context.missing_reason(root) + "\n";
            outcome.status = 1;
            continue;
        }
        std::vector<Item> pending{{root, 0}};
        while (!pending.empty() && visited < 20000 &&
               outcome.output.size() < limits::kMaxPipeBytes) {
            Item item = std::move(pending.back());
            pending.pop_back();
            ++visited;
            const std::string resolved = context.resolve(item.shown);
            const VfsNode* link = context.vfs.find_link(resolved);
            const VfsNode* node = context.vfs.find(resolved);
            if (link == nullptr) {
                continue;
            }
            const bool is_link = link->is_link();
            const bool is_dir = !is_link && link->is_directory;
            const std::string name = item.shown.substr(item.shown.find_last_of('/') + 1);
            bool matches = item.depth >= options.min_depth &&
                           name_matches(options, item.shown, name.empty() ? item.shown : name);
            if (options.type == 'f') {
                matches = matches && !is_dir && !is_link;
            } else if (options.type == 'd') {
                matches = matches && is_dir;
            } else if (options.type == 'l') {
                matches = matches && is_link;
            }
            if (options.size_bytes && !is_dir) {
                const long long size = static_cast<long long>(link->size());
                matches = matches && (options.size_greater ? size > *options.size_bytes
                                      : options.size_less  ? size < *options.size_bytes
                                                           : size == *options.size_bytes);
            }
            if (options.empty_only) {
                matches = matches && (is_dir ? link->children.empty() : link->size() == 0);
            }
            if (matches) {
                outcome.output += item.shown;
                outcome.output += options.print0 ? '\0' : '\n';
            }
            if (!is_dir || node == nullptr) {
                continue;
            }
            if (options.max_depth >= 0 && item.depth >= options.max_depth) {
                continue;
            }
            const auto canonical = context.vfs.canonical(resolved, true).value_or(resolved);
            if (!may_list(context, canonical)) {
                outcome.error += "find: '" + item.shown + "': Permission denied\n";
                outcome.status = 1;
                continue;
            }
            std::vector<Item> children;
            for (const std::string& child : context.vfs.list(resolved)) {
                std::string shown = item.shown;
                if (!shown.ends_with('/')) {
                    shown += '/';
                }
                shown += child;
                children.push_back({std::move(shown), item.depth + 1});
            }
            std::ranges::reverse(children);
            pending.insert(pending.end(),
                           std::make_move_iterator(children.begin()),
                           std::make_move_iterator(children.end()));
        }
    }
    return outcome;
}

// --- stat -------------------------------------------------------------------

std::string stat_time(const VfsNode& node) {
    const std::time_t now = std::time(nullptr);
    std::tm today{};
    (void)::gmtime_r(&now, &today);
    const auto parsed =
        detail::parse_ls_mtime(node.mtime, today.tm_year + 1900, today.tm_mon + 1, today.tm_mday);
    if (!parsed) {
        return "2026-11-02 14:30:00.000000000 +0000";
    }
    const auto& [year, month, day, hour, minute] = *parsed;
    return std::format(
        "{:04d}-{:02d}-{:02d} {:02d}:{:02d}:00.000000000 +0000", year, month, day, hour, minute);
}

std::string mode_octal(const VfsNode& node) {
    std::string mode = node.mode;
    if (mode.size() < 10) {
        mode = node.is_directory ? "drwxr-xr-x" : "-rw-r--r--";
    }
    int value = 0;
    if (mode[3] == 's' || mode[3] == 'S') {
        value += 04000;
    }
    if (mode[6] == 's' || mode[6] == 'S') {
        value += 02000;
    }
    if (mode[9] == 't' || mode[9] == 'T') {
        value += 01000;
    }
    for (int i = 1; i < 10; ++i) {
        if (mode[static_cast<std::size_t>(i)] != '-') {
            value += 1 << (9 - i);
        }
    }
    return std::format("{:o}", value);
}

CommandOutcome cmd_stat(ShellContext& context, const std::vector<std::string>& argv) {
    const bool busybox = context.persona == Persona::Busybox;
    std::string format;
    std::vector<std::string> files;
    for (std::size_t i = 1; i < argv.size(); ++i) {
        if ((argv[i] == "-c" || argv[i] == "--format") && i + 1 < argv.size()) {
            format = argv[++i];
        } else if (argv[i].starts_with("--format=")) {
            format = argv[i].substr(9);
        } else if (!argv[i].starts_with('-')) {
            files.push_back(argv[i]);
        }
    }
    if (files.empty()) {
        return fail(busybox ? "Usage: stat [-lt] FILE...\n"
                            : "stat: missing operand\nTry 'stat --help' for more information.\n",
                    1);
    }
    CommandOutcome outcome;
    for (const std::string& file : files) {
        const VfsNode* link = context.vfs.find_link(context.resolve(file));
        const VfsNode* node = context.find(file);
        if (link == nullptr) {
            outcome.error +=
                "stat: cannot statx '" + file + "': " + context.missing_reason(file) + "\n";
            outcome.status = 1;
            continue;
        }
        const VfsNode& shown = *link;
        const std::string kind = shown.is_link()               ? "symbolic link"
                                 : shown.is_directory          ? "directory"
                                 : shown.mode.starts_with('c') ? "character special file"
                                 : shown.mode.starts_with('b') ? "block special file"
                                                               : "regular file";
        std::string mode = shown.mode;
        if (mode.size() < 10) {
            mode = shown.is_directory ? "drwxr-xr-x" : "-rw-r--r--";
        }
        const Identity owner = identity_for(shown.owner, context.vfs);
        const std::size_t links = shown.is_directory ? 2 + shown.children.size() : 1;
        if (!format.empty()) {
            std::string line;
            for (std::size_t i = 0; i < format.size(); ++i) {
                if (format[i] != '%' || i + 1 >= format.size()) {
                    line += format[i];
                    continue;
                }
                switch (format[++i]) {
                    case 'n':
                        line += file;
                        break;
                    case 's':
                        line += std::to_string(shown.size());
                        break;
                    case 'a':
                        line += mode_octal(shown);
                        break;
                    case 'A':
                        line += mode;
                        break;
                    case 'U':
                        line += shown.owner;
                        break;
                    case 'G':
                        line += shown.group;
                        break;
                    case 'u':
                        line += std::to_string(owner.uid);
                        break;
                    case 'g':
                        line += std::to_string(owner.gid);
                        break;
                    case 'F':
                        line += kind;
                        break;
                    case 'i':
                        line += std::to_string(shown.inode);
                        break;
                    case 'h':
                        line += std::to_string(links);
                        break;
                    case 'y':
                        line += stat_time(shown);
                        break;
                    case '%':
                        line += '%';
                        break;
                    default:
                        line += '?';
                        break;
                }
            }
            outcome.output += line + "\n";
            continue;
        }
        const std::size_t blocks = (shown.size() + 511) / 512 * 8;
        outcome.output += std::format(
            "  File: {}{}\n"
            "  Size: {:<10} Blocks: {:<10} IO Block: 4096   {}\n"
            "Device: 801h/2049d\tInode: {:<10} Links: {}\n"
            "Access: ({:>4}/{})  Uid: ({:5}/ {:>8})   Gid: ({:5}/ {:>8})\n"
            "Access: {}\nModify: {}\nChange: {}\n Birth: -\n",
            file,
            shown.is_link() ? " -> " + shown.link_target : "",
            shown.size(),
            blocks,
            kind,
            shown.inode,
            links,
            mode_octal(shown),
            mode,
            owner.uid,
            shown.owner,
            owner.gid,
            shown.group,
            stat_time(shown),
            stat_time(shown),
            stat_time(shown));
        (void)node;
    }
    return outcome;
}

// --- file -------------------------------------------------------------------

CommandOutcome cmd_file(ShellContext& context, const std::vector<std::string>& argv) {
    bool brief = false;
    bool mime = false;
    std::vector<std::string> files;
    for (std::size_t i = 1; i < argv.size(); ++i) {
        if (argv[i] == "-b" || argv[i] == "--brief") {
            brief = true;
        } else if (argv[i] == "-i" || argv[i] == "--mime") {
            mime = true;
        } else if (!argv[i].starts_with('-')) {
            files.push_back(argv[i]);
        }
    }
    if (files.empty()) {
        return fail(
            "Usage: file [-bcCdEhikLlNnprsvzZ0] [--apple] [--extension] "
            "[--mime-encoding]\n            [--mime-type] [-e <testname>] "
            "[-F <separator>]  [-f <namefile>]\n            [-m <magicfiles>] "
            "[-P <parameter=value>] [--exclude-quiet]\n            <file> ...\n",
            1);
    }
    CommandOutcome outcome;
    for (const std::string& file : files) {
        const VfsNode* link = context.vfs.find_link(context.resolve(file));
        std::string description;
        if (link == nullptr) {
            description = "cannot open `" + file + "' (" + context.missing_reason(file) + ")";
            outcome.status = 1;
        } else if (link->is_link()) {
            description = "symbolic link to " + link->link_target;
        } else if (link->is_directory) {
            description = "directory";
        } else if (!readable(context, file)) {
            description = "cannot open `" + file + "' (Permission denied)";
            outcome.status = 1;
        } else if (link->content.empty() && link->declared_size == 0) {
            description = "empty";
        } else if (link->content.starts_with("\x7f"
                                             "ELF")) {
            const bool arm =
                link->content.size() > 18 && static_cast<unsigned char>(link->content[18]) == 40;
            const bool is64 = link->content.size() > 4 && link->content[4] == 2;
            description = arm    ? "ELF 32-bit LSB executable, ARM, EABI5 version 1 (SYSV), "
                                   "dynamically linked, interpreter /lib/ld-uClibc.so.0, stripped"
                          : is64 ? "ELF 64-bit LSB pie executable, x86-64, version 1 (SYSV), "
                                   "dynamically linked, interpreter /lib64/ld-linux-x86-64.so.2, "
                                   "for GNU/Linux 3.2.0, stripped"
                                 : "ELF 32-bit LSB executable, Intel 80386, version 1 (SYSV), "
                                   "dynamically linked, stripped";
        } else if (link->content.starts_with("#!")) {
            const std::string first = link->content.substr(2, link->content.find('\n') - 2);
            description = first + " script, ASCII text executable";
        } else if (link->content.starts_with("\x1f\x8b")) {
            description = "gzip compressed data, from Unix";
        } else if (link->content.find('\0') != std::string::npos) {
            description = "data";
        } else {
            description = "ASCII text";
        }
        if (mime) {
            description = description == "directory" ? "inode/directory; charset=binary"
                          : description == "empty"   ? "inode/x-empty; charset=binary"
                          : description.starts_with("ELF")
                              ? "application/x-pie-executable; charset=binary"
                              : "text/plain; charset=us-ascii";
        }
        outcome.output += brief ? description + "\n" : file + ": " + description + "\n";
    }
    return outcome;
}

// --- clear / tty --------------------------------------------------------------

CommandOutcome cmd_clear(ShellContext& context, const std::vector<std::string>& argv) {
    (void)context;
    const bool no_scroll = std::ranges::find(argv, "-x") != argv.end();
    return ok(no_scroll ? "\x1b[H\x1b[2J" : "\x1b[H\x1b[2J\x1b[3J");
}

CommandOutcome cmd_tty(ShellContext& context, const std::vector<std::string>& argv) {
    const bool silent = std::ranges::find(argv, "-s") != argv.end() ||
                        std::ranges::find(argv, "--silent") != argv.end() ||
                        std::ranges::find(argv, "--quiet") != argv.end();
    if (context.has_terminal()) {
        return silent ? ok() : ok("/dev/pts/0\n");
    }
    return silent ? fail("", 1) : fail("not a TTY\n", 1);
}

}  // namespace

void CommandRegistry::add_host_tools() {
    add("ping", cmd_ping);
    add("find", cmd_find);
    add("stat", cmd_stat);
    add("file", cmd_file);
    add("clear", cmd_clear);
    add("tty", cmd_tty);
}

}  // namespace arapuca::ssh
