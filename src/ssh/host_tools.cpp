// ping, find, stat, file, clear and tty: the small tools a probe reaches
// for in the first minute, whose absence used to answer "command not
// found" on a host that plainly would have them.
//
// ping is staged, never sent: no socket is opened (invariant S1's
// neighbour rule). The neighbours the persona's story names answer, the
// rest of its LAN does not, and a public address answers the way a host
// with working egress would. The reply times drift with the persona's
// uptime, so two runs do not print identical times.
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
#include <map>
#include <memory>
#include <optional>
#include <set>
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

struct PingArgs {
    long count = 4;
    std::string target;
};

PingArgs parse_ping_args(const std::vector<std::string>& argv) {
    PingArgs args;
    for (std::size_t i = 1; i < argv.size(); ++i) {
        const std::string& word = argv[i];
        if (word == "-c" && i + 1 < argv.size()) {
            args.count = std::strtol(argv[++i].c_str(), nullptr, 10);
        } else if (word.starts_with("-c") && word.size() > 2) {
            args.count = std::strtol(word.substr(2).c_str(), nullptr, 10);
        } else if ((word == "-W" || word == "-w" || word == "-i" || word == "-s" || word == "-t") &&
                   i + 1 < argv.size()) {
            ++i;  // an option with a value the staging does not need
        } else if (!word.starts_with('-')) {
            args.target = word;
        }
    }
    return args;
}

CommandOutcome ping_usage(bool busybox) {
    if (busybox) {
        return fail("Usage: ping [-c COUNT] [-s SIZE] HOST\n", 1);
    }
    return fail(
        "Usage: ping [-aAbBdDfhLnOqrRUvV64] [-c count] [-i interval] "
        "[-I interface]\n            [-m mark] [-M pmtudisc_option] "
        "[-l preload] [-p pattern] [-Q tos]\n            [-s packetsize] "
        "[-S sndbuf] [-t ttl] [-T timestamp_option]\n            "
        "[-w deadline] [-W timeout] [hop1 ...] destination\n",
        2);
}

/// The staged facts about one ping target: who answers, and how fast.
struct PingStage {
    std::string address;
    std::string own;
    bool lan = false;
    bool answers = false;
    std::uint32_t hash = 0;
    double base = 0.0;
    int ttl = 64;
};

PingStage stage_ping(const ShellContext& context,
                     bool busybox,
                     const std::string& address,
                     const std::array<int, 4>& bytes) {
    // Who answers: the persona's own LAN neighbours from its story, the
    // loopback, and public addresses. The rest of the LAN is silent, as
    // an empty subnet is.
    PingStage stage;
    stage.address = address;
    const bool camera = busybox;
    stage.own = camera ? context.device_ip : "10.0.3.14";
    const std::string gateway = camera ? "192.168.1.1" : "10.0.3.1";
    stage.lan = camera ? (bytes[0] == 192 && bytes[1] == 168)
                       : (bytes[0] == 10 && bytes[1] == 0 && bytes[2] == 3);
    const bool neighbour =
        address == stage.own || address == gateway || address == "127.0.0.1" ||
        (!camera && (address == "10.0.3.9" || address == "10.0.3.22" || address == "10.0.3.23"));
    const bool private_address = bytes[0] == 10 ||
                                 (bytes[0] == 172 && bytes[1] >= 16 && bytes[1] <= 31) ||
                                 (bytes[0] == 192 && bytes[1] == 168);
    stage.answers = neighbour || !private_address;

    // A stable per-target latency: sub-millisecond on the LAN, a dozen
    // milliseconds to a public address, drifting a little per packet.
    std::uint32_t hash = 2166136261U;
    for (const char c : address) {
        hash = (hash ^ static_cast<unsigned char>(c)) * 16777619U;
    }
    // The host drifts as time passes: two runs a second apart do not
    // print the same times to the microsecond, as a real link would not.
    const auto uptime = static_cast<std::uint64_t>(host_clock(context)->uptime_seconds());
    hash ^= static_cast<std::uint32_t>(uptime * 2654435761ULL);
    hash *= 16777619U;
    stage.hash = hash;
    if (address == "127.0.0.1") {
        stage.base = 0.03;
    } else if (stage.lan) {
        stage.base = 0.25 + (hash % 60U) / 100.0;
    } else {
        stage.base = 9.0 + (hash % 900U) / 100.0;
    }
    stage.ttl = stage.lan || address == "127.0.0.1" ? 64 : 54;
    return stage;
}

struct PingTally {
    long received = 0;
    double total = 0.0;
    double lowest = 0.0;
    double highest = 0.0;
};

std::string ping_replies(bool busybox, const PingStage& stage, long count, PingTally& tally) {
    std::string out;
    for (long seq = 1; seq <= count; ++seq) {
        if (!stage.answers) {
            if (!busybox) {
                out += std::format(
                    "From {} icmp_seq={} Destination Host Unreachable\n", stage.own, seq);
            }
            continue;
        }
        const double drift =
            std::sin(static_cast<double>(seq) * 1.7 + (stage.hash % 10U)) * stage.base * 0.08;
        const double time = std::max(0.01, stage.base + drift);
        tally.total += time;
        tally.lowest = tally.received == 0 ? time : std::min(tally.lowest, time);
        tally.highest = std::max(tally.highest, time);
        ++tally.received;
        if (busybox) {
            out += std::format("64 bytes from {}: seq={} ttl={} time={:.3f} ms\n",
                               stage.address,
                               seq - 1,
                               stage.ttl,
                               time);
        } else {
            out += std::format("64 bytes from {}: icmp_seq={} ttl={} time={:.3f} ms\n",
                               stage.address,
                               seq,
                               stage.ttl,
                               time);
        }
    }
    return out;
}

std::string ping_statistics(bool busybox,
                            const std::string& target,
                            long count,
                            const PingTally& tally) {
    const long loss = count == 0 ? 0 : (count - tally.received) * 100 / count;
    std::string out;
    if (busybox) {
        out += std::format(
            "\n--- {} ping statistics ---\n"
            "{} packets transmitted, {} packets received, {}% packet loss\n",
            target,
            count,
            tally.received,
            loss);
        if (tally.received > 0) {
            out += std::format("round-trip min/avg/max = {:.3f}/{:.3f}/{:.3f} ms\n",
                               tally.lowest,
                               tally.total / static_cast<double>(tally.received),
                               tally.highest);
        }
    } else {
        out += std::format(
            "\n--- {} ping statistics ---\n"
            "{} packets transmitted, {} received, {}% packet loss, time {}ms\n",
            target,
            count,
            tally.received,
            loss,
            count * 1000 - 999);
        if (tally.received > 0) {
            const double average = tally.total / static_cast<double>(tally.received);
            out += std::format("rtt min/avg/max/mdev = {:.3f}/{:.3f}/{:.3f}/{:.3f} ms\n",
                               tally.lowest,
                               average,
                               tally.highest,
                               std::abs(tally.highest - tally.lowest) / 4.0);
        }
    }
    return out;
}

CommandOutcome cmd_ping(ShellContext& context, const std::vector<std::string>& argv) {
    const bool busybox = context.persona == Persona::Busybox;
    const PingArgs args = parse_ping_args(argv);
    if (args.target.empty()) {
        return ping_usage(busybox);
    }
    const long count = std::clamp(args.count, 1L, 100L);

    std::string address = args.target;
    std::array<int, 4> bytes{};
    if (!parse_ipv4(args.target, bytes)) {
        const auto resolved = staged_resolve(context, args.target);
        if (!resolved) {
            return busybox ? fail("ping: bad address '" + args.target + "'\n", 1)
                           : fail("ping: " + args.target + ": Name or service not known\n", 2);
        }
        address = *resolved;
        (void)parse_ipv4(address, bytes);
    }

    const PingStage stage = stage_ping(context, busybox, address, bytes);
    std::string out =
        busybox ? std::format("PING {} ({}): 56 data bytes\n", args.target, address)
                : std::format("PING {} ({}) 56(84) bytes of data.\n", args.target, address);
    PingTally tally;
    out += ping_replies(busybox, stage, count, tally);
    out += ping_statistics(busybox, args.target, count, tally);
    CommandOutcome outcome = ok(std::move(out));
    outcome.status = tally.received > 0 ? 0 : 1;
    return outcome;
}

// --- find -------------------------------------------------------------------
//
// A real expression, not a flat list of conjuncts: the classic probes
// (`find / -perm -4000`, `-name x -o -name y`, `! -name z`,
// `-exec echo {} \;`) used to die on "unknown predicate" before any
// walk. The expression evaluates over the fake filesystem only;
// -exec is staged for the handful of programs a probe actually runs
// and never executes anything real.

struct FindExpr {
    enum class Kind : std::uint8_t {
        True,
        False,
        Name,
        Path,
        Type,
        Perm,
        User,
        Group,
        Uid,
        Gid,
        Nouser,
        Nogroup,
        Size,
        Empty,
        Readable,
        Writable,
        Executable,
        Print,
        Print0,
        Ls,
        Exec,
        Prune,
        Delete,
        Not,
        And,
        Or,
    };
    Kind kind = Kind::True;
    std::string arg;
    bool iname = false;
    std::vector<std::string> exec_argv;
    bool exec_plus = false;
    bool exec_dir = false;
    std::vector<std::shared_ptr<FindExpr>> kids;
};

using FindExprPtr = std::shared_ptr<FindExpr>;

struct FindOptions {
    std::vector<std::string> roots;
    long max_depth = -1;
    long min_depth = 0;
    FindExprPtr expr;
    bool has_action = false;
    /// Paths collected for `-exec ... {} +`, run once at the end.
    std::vector<std::pair<const FindExpr*, std::vector<std::string>>> exec_plus_queue;
};

FindExprPtr find_node(FindExpr::Kind kind, std::string arg = {}) {
    auto node = std::make_shared<FindExpr>();
    node->kind = kind;
    node->arg = std::move(arg);
    return node;
}

bool find_has_action(const FindExpr& expr) {
    using Kind = FindExpr::Kind;
    std::vector<const FindExpr*> stack{&expr};
    while (!stack.empty()) {
        const FindExpr* node = stack.back();
        stack.pop_back();
        if (node->kind == Kind::Print || node->kind == Kind::Print0 || node->kind == Kind::Ls ||
            node->kind == Kind::Exec || node->kind == Kind::Delete) {
            return true;
        }
        for (const FindExprPtr& kid : node->kids) {
            stack.push_back(kid.get());
        }
    }
    return false;
}

struct FindParser {
    const std::vector<std::string>* argv;
    std::size_t at = 0;
    FindOptions* options;
    std::string error;

    [[nodiscard]] bool done() const {
        return at >= argv->size();
    }

    [[nodiscard]] const std::string& peek() const {
        static const std::string kEmpty;
        return done() ? kEmpty : (*argv)[at];
    }

    std::string take() {
        return done() ? std::string() : (*argv)[at++];
    }

    std::string value(const std::string& word) {
        if (done()) {
            error = "find: missing argument to `" + word + "'\n";
            return {};
        }
        return take();
    }

    // NOLINTBEGIN(misc-no-recursion): descent bounded by argv length
    FindExprPtr parse_or() {
        FindExprPtr left = parse_and();
        while (peek() == "-o" || peek() == "-or") {
            take();
            auto node = find_node(FindExpr::Kind::Or);
            node->kids = {left, parse_and()};
            left = node;
        }
        return left;
    }

    FindExprPtr parse_and() {
        FindExprPtr left = parse_unary();
        while (!done() && peek() != "-o" && peek() != "-or" && peek() != ")") {
            if (peek() == "-a" || peek() == "-and") {
                take();
            }
            auto node = find_node(FindExpr::Kind::And);
            node->kids = {left, parse_unary()};
            left = node;
        }
        return left;
    }

    FindExprPtr parse_unary() {
        if (peek() == "!" || peek() == "-not") {
            take();
            auto node = find_node(FindExpr::Kind::Not);
            node->kids = {parse_unary()};
            return node;
        }
        if (peek() == "(") {
            take();
            FindExprPtr inside = parse_or();
            if (peek() == ")") {
                take();
            } else if (error.empty()) {
                error =
                    "find: invalid expression; I was expecting to find a ')' somewhere "
                    "but did not see one.\n";
            }
            return inside;
        }
        return parse_primary();
    }

    FindExprPtr parse_exec(const std::string& word) {
        auto node = find_node(FindExpr::Kind::Exec);
        node->exec_dir = word.ends_with("dir");
        while (!done() && peek() != ";" && peek() != "+") {
            node->exec_argv.push_back(take());
        }
        if (done() || node->exec_argv.empty()) {
            error = "find: missing argument to `" + word + "'\n";
        } else {
            node->exec_plus = take() == "+";
        }
        return node;
    }

    FindExprPtr parse_primary() {
        using Kind = FindExpr::Kind;
        const std::string word = take();
        // Predicates that take a value, and the kind each builds.
        static const std::map<std::string, Kind, std::less<>> kValued = {
            {"-name", Kind::Name},
            {"-iname", Kind::Name},
            {"-path", Kind::Path},
            {"-wholename", Kind::Path},
            {"-ipath", Kind::Path},
            {"-type", Kind::Type},
            {"-perm", Kind::Perm},
            {"-user", Kind::User},
            {"-group", Kind::Group},
            {"-uid", Kind::Uid},
            {"-gid", Kind::Gid},
            {"-size", Kind::Size},
        };
        static const std::map<std::string, Kind, std::less<>> kPlain = {
            {"-nouser", Kind::Nouser},
            {"-nogroup", Kind::Nogroup},
            {"-empty", Kind::Empty},
            {"-readable", Kind::Readable},
            {"-writable", Kind::Writable},
            {"-executable", Kind::Executable},
            {"-print", Kind::Print},
            {"-print0", Kind::Print0},
            {"-ls", Kind::Ls},
            {"-prune", Kind::Prune},
            {"-delete", Kind::Delete},
            {"-true", Kind::True},
            {"-false", Kind::False},
        };
        if (const auto found = kValued.find(word); found != kValued.end()) {
            auto node = find_node(found->second, value(word));
            node->iname = word == "-iname" || word == "-ipath";
            return node;
        }
        if (const auto found = kPlain.find(word); found != kPlain.end()) {
            return find_node(found->second);
        }
        if (word == "-exec" || word == "-execdir" || word == "-ok" || word == "-okdir") {
            return parse_exec(word);
        }
        if (word == "-maxdepth" || word == "-mindepth") {
            const std::string given = value(word);
            if (word == "-maxdepth") {
                options->max_depth = std::strtol(given.c_str(), nullptr, 10);
            } else {
                options->min_depth = std::strtol(given.c_str(), nullptr, 10);
            }
            return find_node(Kind::True);
        }
        static const std::set<std::string, std::less<>> kAccepted = {"-depth",
                                                                     "-xdev",
                                                                     "-mount",
                                                                     "-follow",
                                                                     "-L",
                                                                     "-H",
                                                                     "-P",
                                                                     "-ignore_readdir_race",
                                                                     "-noignore_readdir_race"};
        if (kAccepted.contains(word)) {
            // Accepted; the walk already behaves this way.
            return find_node(Kind::True);
        }
        static const std::set<std::string, std::less<>> kValuedAccepted = {"-regextype",
                                                                           "-mtime",
                                                                           "-mmin",
                                                                           "-atime",
                                                                           "-amin",
                                                                           "-ctime",
                                                                           "-cmin",
                                                                           "-newer",
                                                                           "-links",
                                                                           "-regex",
                                                                           "-iregex",
                                                                           "-printf",
                                                                           "-fprintf",
                                                                           "-fprint",
                                                                           "-fprint0",
                                                                           "-fls"};
        if (kValuedAccepted.contains(word)) {
            // Time and format predicates the fake tree cannot answer
            // honestly are accepted and match, rather than killing the
            // whole probe with an unknown-predicate error.
            (void)value(word);
            if (word == "-fprintf") {
                (void)value(word);
            }
            return find_node(Kind::True);
        }
        if (error.empty()) {
            error = "find: unknown predicate `" + word + "'\n";
        }
        return find_node(Kind::False);
    }

    // NOLINTEND(misc-no-recursion)
};

/// Returns the failure outcome for a bad expression, if any.
std::optional<CommandOutcome> parse_find_args(const std::vector<std::string>& argv,
                                              FindOptions& options) {
    std::size_t at = 1;
    // Global options before the paths, as GNU find takes them.
    while (at < argv.size() && (argv[at] == "-H" || argv[at] == "-L" || argv[at] == "-P")) {
        ++at;
    }
    // Paths precede the expression.
    while (at < argv.size() && !argv[at].starts_with('-') && argv[at] != "!" && argv[at] != "(") {
        options.roots.push_back(argv[at++]);
    }
    if (options.roots.empty()) {
        options.roots.emplace_back(".");
    }
    if (at >= argv.size()) {
        options.expr = find_node(FindExpr::Kind::Print);
        options.has_action = true;
        return std::nullopt;
    }
    FindParser parser{&argv, at, &options, {}};
    options.expr = parser.parse_or();
    if (!parser.error.empty()) {
        return fail(parser.error, 1);
    }
    if (!parser.done()) {
        return fail("find: paths must precede expression: `" + parser.peek() + "'\n", 1);
    }
    options.has_action = find_has_action(*options.expr);
    return std::nullopt;
}

struct FindItem {
    std::string shown;  // the path as find prints it
    long depth = 0;
};

int find_mode_bits(const VfsNode& node) {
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
        const char c = mode[static_cast<std::size_t>(i)];
        if (c == 'r' || c == 'w' || c == 'x' || c == 's' || c == 't') {
            value += 1 << (9 - i);
        }
    }
    return value;
}

int find_rwx_bits(char perm, const std::string& who, bool all) {
    int bit = 1;
    if (perm == 'r') {
        bit = 4;
    } else if (perm == 'w') {
        bit = 2;
    }
    int wanted = 0;
    if (all || who.find('u') != std::string::npos) {
        wanted |= bit << 6;
    }
    if (all || who.find('g') != std::string::npos) {
        wanted |= bit << 3;
    }
    if (all || who.find('o') != std::string::npos) {
        wanted |= bit;
    }
    return wanted;
}

int find_symbolic_clause(const std::string& clause) {
    const std::size_t op = clause.find_first_of("+-=");
    if (op == std::string::npos || op + 1 >= clause.size()) {
        return 0;
    }
    const std::string who = clause.substr(0, op);
    const bool all = who.empty() || who.find('a') != std::string::npos;
    int wanted = 0;
    for (const char perm : clause.substr(op + 1)) {
        if (perm == 's') {
            if (all || who.find('u') != std::string::npos) {
                wanted |= 04000;
            }
            if (all || who.find('g') != std::string::npos) {
                wanted |= 02000;
            }
        } else if (perm == 't') {
            wanted |= 01000;
        } else if (perm == 'r' || perm == 'w' || perm == 'x') {
            wanted |= find_rwx_bits(perm, who, all);
        }
    }
    return wanted;
}

/// Symbolic -perm, the common shapes: u+s, g+s, a+x, +x, u+x.
int find_symbolic_perm(const std::string& given) {
    int wanted = 0;
    std::size_t start = 0;
    while (start <= given.size()) {
        const std::size_t comma = given.find(',', start);
        wanted |= find_symbolic_clause(given.substr(start, comma - start));
        if (comma == std::string::npos) {
            break;
        }
        start = comma + 1;
    }
    return wanted;
}

bool find_perm_matches(const std::string& given, int bits) {
    if (given.empty()) {
        return true;
    }
    const char lead = given[0];
    if (lead == '-' || lead == '/' || lead == '+') {
        const std::string rest = given.substr(1);
        if (rest.empty()) {
            return true;
        }
        const int wanted = rest.find_first_not_of("01234567") == std::string::npos
                               ? static_cast<int>(std::strtol(rest.c_str(), nullptr, 8))
                               : find_symbolic_perm(rest);
        if (wanted == 0) {
            // GNU find: -perm -000 and /000 match everything.
            return true;
        }
        // -mode: all of the bits; /mode (and legacy +mode): any.
        return lead == '-' ? (bits & wanted) == wanted : (bits & wanted) != 0;
    }
    if (given.find_first_not_of("01234567") == std::string::npos) {
        return bits == static_cast<int>(std::strtol(given.c_str(), nullptr, 8));
    }
    const int wanted = find_symbolic_perm(given);
    return wanted == 0 || (bits & wanted) == wanted;
}

bool find_size_matches(const std::string& given, const VfsNode& link, bool is_dir) {
    if (is_dir) {
        return true;
    }
    std::string rest = given;
    const bool greater = rest.starts_with('+');
    const bool less = rest.starts_with('-');
    if (greater || less) {
        rest.erase(0, 1);
    }
    long long number = std::strtoll(rest.c_str(), nullptr, 10);
    if (rest.ends_with('k')) {
        number *= 1024;
    } else if (rest.ends_with('M')) {
        number *= 1024LL * 1024LL;
    } else if (rest.ends_with('G')) {
        number *= 1024LL * 1024 * 1024;
    } else if (!rest.ends_with('c')) {
        number *= 512;  // find's default unit is 512-byte blocks
    }
    const auto size = static_cast<long long>(link.size());
    if (greater) {
        return size > number;
    }
    if (less) {
        return size < number;
    }
    return size == number;
}

bool find_pattern_matches(std::string pattern, std::string subject, bool iname) {
    const Charge charge = [](std::size_t) { return true; };
    if (iname) {
        std::ranges::transform(subject, subject.begin(), [](unsigned char c) {
            return static_cast<char>(std::tolower(c));
        });
        std::ranges::transform(pattern, pattern.begin(), [](unsigned char c) {
            return static_cast<char>(std::tolower(c));
        });
    }
    return pattern_match(Pattern::plain(pattern), subject, charge);
}

std::string find_ls_line(const FindItem& item, const VfsNode& node) {
    std::string mode = node.mode;
    if (mode.size() < 10) {
        mode = node.is_directory ? "drwxr-xr-x" : "-rw-r--r--";
    }
    return std::format("{:7} {:5} {} {:2} {} {} {:8} {} {}\n",
                       node.inode,
                       4,
                       mode,
                       node.is_directory ? 2 : 1,
                       node.owner,
                       node.group,
                       node.size(),
                       node.mtime,
                       item.shown);
}

bool find_exec_echo(const std::vector<std::string>& rest, CommandOutcome& outcome) {
    bool newline = true;
    std::size_t first = 0;
    if (!rest.empty() && rest[0] == "-n") {
        newline = false;
        first = 1;
    }
    for (std::size_t i = first; i < rest.size(); ++i) {
        outcome.output += (i > first ? " " : "") + rest[i];
    }
    if (newline) {
        outcome.output += '\n';
    }
    return true;
}

bool find_exec_printf(const std::vector<std::string>& rest, CommandOutcome& outcome) {
    if (rest.empty()) {
        return true;
    }
    std::string text = rest[0];
    std::size_t arg = 1;
    std::size_t at = 0;
    while ((at = text.find("%s", at)) != std::string::npos && arg < rest.size()) {
        text.replace(at, 2, rest[arg++]);
        at += rest[arg - 1].size();
    }
    std::size_t esc = 0;
    while ((esc = text.find("\\n", esc)) != std::string::npos) {
        text.replace(esc, 2, "\n");
        ++esc;
    }
    outcome.output += text;
    return true;
}

bool find_exec_test(const std::vector<std::string>& rest, const VfsNode& node) {
    for (std::size_t i = 0; i + 1 < rest.size(); ++i) {
        if (rest[i] == "-f") {
            return !node.is_directory && !node.is_link();
        }
        if (rest[i] == "-d") {
            return node.is_directory;
        }
        if (rest[i] == "-e") {
            return true;
        }
        if (rest[i] == "-x") {
            return (find_mode_bits(node) & 0111) != 0;
        }
        if (rest[i] == "-s") {
            return node.size() > 0;
        }
    }
    return true;
}

/// Why unlink would refuse `shown`, in the words the tools print, or empty
/// when it may go: the user needs write access to its directory, a sticky
/// directory keeps other users' files, and a directory goes only when
/// `directories` allows it.
std::string find_removal_denial(ShellContext& context,
                                const std::string& shown,
                                const VfsNode& node,
                                bool directories) {
    if (node.is_directory && !node.is_link() && !directories) {
        return "Is a directory";
    }
    const std::string resolved = context.resolve(shown);
    const auto slash = resolved.find_last_of('/');
    const std::string parent_path = slash == 0 ? "/" : resolved.substr(0, slash);
    const std::string parent = context.vfs.canonical(parent_path, true).value_or(parent_path);
    if (const std::string_view denial = write_denial(context, parent); !denial.empty()) {
        return std::string(denial);
    }
    const VfsNode* dir = context.vfs.find(parent);
    const bool sticky =
        dir != nullptr && dir->mode.size() >= 10 && (dir->mode[9] == 't' || dir->mode[9] == 'T');
    if (sticky && context.username != "root" && node.owner != context.username &&
        dir->owner != context.username) {
        return "Operation not permitted";
    }
    return {};
}

/// Remove `shown` the way unlink or rmdir would, reporting a refusal
/// under `tool`'s name. True when the entry is gone.
bool find_remove(ShellContext& context,
                 const std::string& shown,
                 bool directories,
                 const std::string& tool,
                 CommandOutcome& outcome) {
    const std::string resolved = context.resolve(shown);
    const VfsNode* link = context.vfs.find_link(resolved);
    if (link == nullptr) {
        outcome.error += tool + "'" + shown + "': No such file or directory\n";
        return false;
    }
    std::string denial = find_removal_denial(context, shown, *link, directories);
    if (denial.empty() && context.vfs.remove(resolved) != Vfs::RemoveResult::Ok) {
        denial = "Operation not permitted";
    }
    if (!denial.empty()) {
        outcome.error += tool + "'" + shown + "': " + denial + "\n";
        return false;
    }
    return true;
}

/// The node behind `shown` as it is now, or null with the tool's "No such
/// file" line added: a file an earlier -exec rm took is gone for the next.
const VfsNode* find_live_node(ShellContext& context,
                              const std::string& shown,
                              const std::string& tool,
                              CommandOutcome& outcome) {
    const VfsNode* node = context.vfs.find(context.resolve(shown));
    if (node == nullptr) {
        outcome.error += tool + shown + ": No such file or directory\n";
    }
    return node;
}

bool find_exec_ls(ShellContext& context,
                  const std::vector<std::string>& options,
                  const std::vector<std::string>& paths,
                  CommandOutcome& outcome) {
    const bool long_form = std::ranges::any_of(options, [](const std::string& word) {
        return word.starts_with('-') && word.find('l') != std::string::npos;
    });
    bool all_found = true;
    std::vector<std::pair<std::string, const VfsNode*>> entries;
    for (const std::string& path : paths) {
        const VfsNode* link = context.vfs.find_link(context.resolve(path));
        if (link == nullptr) {
            outcome.error += "ls: cannot access '" + path + "': No such file or directory\n";
            all_found = false;
            continue;
        }
        entries.emplace_back(path, link);
    }
    if (long_form) {
        outcome.output += ls_long_listing(entries);
    } else {
        for (const auto& [path, node] : entries) {
            outcome.output += path + "\n";
        }
    }
    return all_found;
}

bool find_exec_cat(ShellContext& context,
                   const std::vector<std::string>& paths,
                   CommandOutcome& outcome) {
    bool all_found = true;
    for (const std::string& path : paths) {
        const VfsNode* node = find_live_node(context, path, "cat: ", outcome);
        if (node == nullptr) {
            all_found = false;
            continue;
        }
        if (node->is_directory) {
            outcome.error += "cat: " + path + ": Is a directory\n";
            all_found = false;
            continue;
        }
        outcome.output += node->content.substr(0, limits::kMaxPipeBytes);
    }
    return all_found;
}

bool find_exec_grep(ShellContext& context,
                    const std::vector<std::string>& options,
                    const std::vector<std::string>& paths,
                    CommandOutcome& outcome) {
    std::string pattern;
    bool list_only = false;
    for (const std::string& word : options) {
        if (word.starts_with('-')) {
            list_only = list_only || word.find('l') != std::string::npos;
        } else if (pattern.empty()) {
            pattern = word;
        }
    }
    bool any = false;
    for (const std::string& path : paths) {
        const VfsNode* node = find_live_node(context, path, "grep: ", outcome);
        if (node == nullptr || pattern.empty() ||
            node->content.find(pattern) == std::string::npos) {
            continue;
        }
        any = true;
        if (list_only) {
            outcome.output += path + "\n";
            continue;
        }
        const std::string prefix = paths.size() > 1 ? path + ":" : "";
        std::size_t start = 0;
        while (start < node->content.size()) {
            const std::size_t end = node->content.find('\n', start);
            const std::string line = node->content.substr(start, end - start);
            if (line.find(pattern) != std::string::npos) {
                outcome.output += prefix + line + "\n";
            }
            if (end == std::string::npos) {
                break;
            }
            start = end + 1;
        }
    }
    return any;
}

bool find_exec_rm(ShellContext& context,
                  const std::vector<std::string>& options,
                  const std::vector<std::string>& paths,
                  CommandOutcome& outcome) {
    bool recursive = false;
    bool empty_dirs = false;
    for (const std::string& word : options) {
        if (word.starts_with('-') && !word.starts_with("--")) {
            recursive = recursive || word.find_first_of("rR") != std::string::npos;
            empty_dirs = empty_dirs || word.find('d') != std::string::npos;
        } else if (word == "--recursive") {
            recursive = true;
        }
    }
    bool all_removed = true;
    for (const std::string& path : paths) {
        const VfsNode* node = context.vfs.find_link(context.resolve(path));
        const bool directories =
            recursive || (empty_dirs && node != nullptr && node->children.empty());
        all_removed =
            find_remove(context, path, directories, "rm: cannot remove ", outcome) && all_removed;
    }
    return all_removed;
}

std::string mode_string(char type, int bits) {
    std::string mode(10, '-');
    mode[0] = type;
    const char* letters = "rwxrwxrwx";
    for (int i = 0; i < 9; ++i) {
        if ((bits & (1 << (8 - i))) != 0) {
            mode[static_cast<std::size_t>(i + 1)] = letters[i];
        }
    }
    if ((bits & 04000) != 0) {
        mode[3] = mode[3] == 'x' ? 's' : 'S';
    }
    if ((bits & 02000) != 0) {
        mode[6] = mode[6] == 'x' ? 's' : 'S';
    }
    if ((bits & 01000) != 0) {
        mode[9] = mode[9] == 'x' ? 't' : 'T';
    }
    return mode;
}

int chmod_bits(const std::string& spec, int current) {
    if (!spec.empty() && spec.find_first_not_of("01234567") == std::string::npos) {
        return static_cast<int>(std::strtol(spec.c_str(), nullptr, 8)) & 07777;
    }
    int bits = current;
    std::size_t start = 0;
    while (start <= spec.size()) {
        const std::size_t comma = spec.find(',', start);
        const std::string clause = spec.substr(start, comma - start);
        const std::size_t op = clause.find_first_of("+-=");
        if (op != std::string::npos) {
            const std::string who = clause.substr(0, op);
            const bool all = who.empty() || who.find('a') != std::string::npos;
            int mask = 0;
            if (all || who.find('u') != std::string::npos) {
                mask |= 04700;
            }
            if (all || who.find('g') != std::string::npos) {
                mask |= 02070;
            }
            if (all || who.find('o') != std::string::npos) {
                mask |= 01007;
            }
            const int wanted = find_symbolic_clause(clause);
            if (clause[op] == '+') {
                bits |= wanted;
            } else if (clause[op] == '-') {
                bits &= ~wanted;
            } else {
                bits = (bits & ~mask) | (wanted & mask);
            }
        }
        if (comma == std::string::npos) {
            break;
        }
        start = comma + 1;
    }
    return bits & 07777;
}

std::vector<std::string> exec_operands(const std::vector<std::string>& rest) {
    std::vector<std::string> operands;
    bool options_done = false;
    for (const std::string& word : rest) {
        if (!options_done && word == "--") {
            options_done = true;
        } else if (!options_done && word.size() > 1 && word.starts_with('-')) {
            continue;
        } else {
            operands.push_back(word);
        }
    }
    return operands;
}

bool find_exec_chmod(ShellContext& context,
                     const std::vector<std::string>& rest,
                     CommandOutcome& outcome) {
    const std::vector<std::string> operands = exec_operands(rest);
    if (operands.size() < 2) {
        outcome.error += "chmod: missing operand\n";
        return false;
    }
    bool all = true;
    for (std::size_t i = 1; i < operands.size(); ++i) {
        const VfsNode* node = context.vfs.find(context.resolve(operands[i]));
        if (node == nullptr) {
            outcome.error +=
                "chmod: cannot access '" + operands[i] + "': No such file or directory\n";
            all = false;
            continue;
        }
        const char type =
            node->mode.size() >= 10 ? node->mode[0] : (node->is_directory ? 'd' : '-');
        const int bits = chmod_bits(operands[0], find_mode_bits(*node));
        if (!context.vfs.set_mode(context.resolve(operands[i]), mode_string(type, bits))) {
            outcome.error +=
                "chmod: changing permissions of '" + operands[i] + "': Operation not permitted\n";
            all = false;
        }
    }
    return all;
}

bool find_exec_touch(ShellContext& context,
                     const std::vector<std::string>& rest,
                     CommandOutcome& outcome) {
    bool all = true;
    for (const std::string& path : exec_operands(rest)) {
        if (context.vfs.find_link(context.resolve(path)) != nullptr) {
            context.vfs.touch(context.resolve(path));
        } else if (!context.create_file(context.resolve(path), "")) {
            outcome.error += "touch: cannot touch '" + path + "': Permission denied\n";
            all = false;
        }
    }
    return all;
}

bool find_exec_copy_move(ShellContext& context,
                         const std::string& program,
                         const std::vector<std::string>& rest,
                         CommandOutcome& outcome) {
    const std::vector<std::string> operands = exec_operands(rest);
    if (operands.size() < 2) {
        outcome.error += program + ": missing destination file operand\n";
        return false;
    }
    const std::string destination = operands.back();
    const VfsNode* dest_node = context.vfs.find(context.resolve(destination));
    const bool dest_is_dir = dest_node != nullptr && dest_node->is_directory;
    if (operands.size() > 2 && !dest_is_dir) {
        outcome.error += program + ": target '" + destination + "': Not a directory\n";
        return false;
    }
    bool all = true;
    for (std::size_t i = 0; i + 1 < operands.size(); ++i) {
        const std::string& source = operands[i];
        const VfsNode* node = context.vfs.find_link(context.resolve(source));
        if (node == nullptr) {
            outcome.error +=
                program + ": cannot stat '" + source + "': No such file or directory\n";
            all = false;
            continue;
        }
        std::string target = destination;
        if (dest_is_dir) {
            target += (destination.ends_with('/') ? "" : "/") +
                      source.substr(source.find_last_of('/') + 1);
        }
        if (program == "mv") {
            if (context.vfs.rename(context.resolve(source), context.resolve(target)) !=
                Vfs::RenameResult::Ok) {
                outcome.error += "mv: cannot move '" + source + "' to '" + target +
                                 "': Operation not permitted\n";
                all = false;
            }
            continue;
        }
        if (node->is_directory) {
            outcome.error += "cp: -r not specified; omitting directory '" + source + "'\n";
            all = false;
            continue;
        }
        const std::string content = node->content;
        const std::string mode = node->mode;
        const std::size_t declared = node->declared_size;
        const VfsNode* existing = context.vfs.find(context.resolve(target));
        const bool written =
            existing != nullptr ? context.vfs.write_file(context.resolve(target), content, false) ==
                                      Vfs::WriteResult::Ok
                                : context.create_file(context.resolve(target), content);
        if (!written) {
            outcome.error += "cp: cannot create regular file '" + target + "': Permission denied\n";
            all = false;
            continue;
        }
        if (mode.size() >= 10) {
            (void)context.vfs.set_mode(context.resolve(target), mode);
        }
        if (declared != 0) {
            (void)context.vfs.set_declared_size(context.resolve(target), declared);
        }
    }
    return all;
}

bool find_exec_chown(ShellContext& context,
                     const std::vector<std::string>& rest,
                     CommandOutcome& outcome) {
    const std::vector<std::string> operands = exec_operands(rest);
    if (operands.size() < 2) {
        outcome.error += "chown: missing operand\n";
        return false;
    }
    std::string owner = operands[0];
    std::string group;
    if (const std::size_t colon = owner.find(':'); colon != std::string::npos) {
        group = owner.substr(colon + 1);
        owner = owner.substr(0, colon);
    }
    bool all = true;
    for (std::size_t i = 1; i < operands.size(); ++i) {
        const VfsNode* node = context.vfs.find(context.resolve(operands[i]));
        if (node == nullptr) {
            outcome.error +=
                "chown: cannot access '" + operands[i] + "': No such file or directory\n";
            all = false;
            continue;
        }
        (void)context.vfs.set_owner(context.resolve(operands[i]),
                                    owner.empty() ? node->owner : owner,
                                    group.empty() ? node->group : group);
    }
    return all;
}

/// The words of one simple command inside sh -c, quotes honoured and
/// $0..$9/$@/$* expanded from the arguments after the script.
std::vector<std::string> sh_words(const std::string& text,
                                  const std::vector<std::string>& positional) {
    std::vector<std::string> words;
    std::string word;
    bool in_word = false;
    char quote = 0;
    const auto expand_dollar = [&](std::size_t& at) {
        if (at + 1 >= text.size()) {
            word += '$';
            return;
        }
        const char next = text[at + 1];
        if (next >= '0' && next <= '9') {
            const std::size_t index = static_cast<std::size_t>(next - '0');
            if (index < positional.size()) {
                word += positional[index];
            }
            at += 2;
        } else if (next == '@' || next == '*') {
            for (std::size_t i = 1; i < positional.size(); ++i) {
                word += (i > 1 ? " " : "") + positional[i];
            }
            at += 2;
        } else if (next == '#') {
            word += std::to_string(positional.empty() ? 0 : positional.size() - 1);
            at += 2;
        } else {
            word += '$';
            ++at;
        }
    };
    for (std::size_t at = 0; at < text.size();) {
        const char c = text[at];
        if (quote == '\'') {
            if (c == '\'') {
                quote = 0;
            } else {
                word += c;
            }
            ++at;
            continue;
        }
        if (quote == '"') {
            if (c == '"') {
                quote = 0;
                ++at;
            } else if (c == '$') {
                expand_dollar(at);
            } else {
                word += c;
                ++at;
            }
            continue;
        }
        if (c == '\'' || c == '"') {
            quote = c;
            in_word = true;
            ++at;
        } else if (c == ' ' || c == '\t') {
            if (in_word) {
                words.push_back(word);
                word.clear();
                in_word = false;
            }
            ++at;
        } else if (c == '$') {
            in_word = true;
            expand_dollar(at);
        } else if (c == '\\' && at + 1 < text.size()) {
            word += text[at + 1];
            in_word = true;
            at += 2;
        } else {
            word += c;
            in_word = true;
            ++at;
        }
    }
    if (in_word) {
        words.push_back(word);
    }
    return words;
}

bool find_exec_sh(ShellContext& context,
                  const std::vector<std::string>& rest,
                  CommandOutcome& outcome);

bool find_exec_simple(ShellContext& context,
                      const std::vector<std::string>& argv,
                      CommandOutcome& outcome) {
    if (argv.empty()) {
        return true;
    }
    const std::string program = argv[0].substr(argv[0].find_last_of('/') + 1);
    const std::vector<std::string> rest(argv.begin() + 1, argv.end());
    if (program == "echo") {
        return find_exec_echo(rest, outcome);
    }
    if (program == "printf") {
        return find_exec_printf(rest, outcome);
    }
    if (program == "true" || program == ":") {
        return true;
    }
    if (program == "false") {
        return false;
    }
    if (program == "pwd") {
        outcome.output += context.cwd + "\n";
        return true;
    }
    if (program == "whoami") {
        outcome.output += context.username + "\n";
        return true;
    }
    if (program == "hostname") {
        outcome.output += context.hostname + "\n";
        return true;
    }
    if (program == "id") {
        const Identity identity = identity_of(context);
        outcome.output +=
            std::format("uid={}({}) gid={}({}) groups={}({})\n",
                        identity.uid,
                        context.username,
                        identity.gid,
                        identity.groups.empty() ? context.username : identity.groups[0].second,
                        identity.gid,
                        identity.groups.empty() ? context.username : identity.groups[0].second);
        return true;
    }
    if (program == "uname") {
        outcome.output += "Linux\n";
        return true;
    }
    if (program == "cat") {
        return find_exec_cat(context, exec_operands(rest), outcome);
    }
    if (program == "ls") {
        return find_exec_ls(
            context,
            rest,
            exec_operands(rest).empty() ? std::vector<std::string>{"."} : exec_operands(rest),
            outcome);
    }
    if (program == "chmod") {
        return find_exec_chmod(context, rest, outcome);
    }
    if (program == "cp" || program == "mv") {
        return find_exec_copy_move(context, program, rest, outcome);
    }
    if (program == "touch") {
        return find_exec_touch(context, rest, outcome);
    }
    if (program == "test" || program == "[") {
        std::vector<std::string> args = rest;
        if (!args.empty() && args.back() == "]") {
            args.pop_back();
        }
        if (args.size() >= 2) {
            const VfsNode* node = context.vfs.find(context.resolve(args.back()));
            if (node != nullptr) {
                return find_exec_test(args, *node);
            }
            return args[0] == "!";
        }
        return !args.empty();
    }
    if (program == "sh" || program == "bash" || program == "dash") {
        return find_exec_sh(context, rest, outcome);
    }
    outcome.error += program + ": command not found\n";
    outcome.status = 127;
    return false;
}

bool find_exec_sh(ShellContext& context,
                  const std::vector<std::string>& rest,
                  CommandOutcome& outcome) {
    std::size_t at = 0;
    while (at < rest.size() && rest[at] != "-c") {
        ++at;
    }
    if (at + 1 >= rest.size()) {
        return true;  // an interactive shell staged as silence
    }
    const std::string script = rest[at + 1];
    std::vector<std::string> positional(rest.begin() + static_cast<std::ptrdiff_t>(at + 2),
                                        rest.end());
    if (positional.empty()) {
        positional.push_back("sh");
    }
    bool status = true;
    std::size_t start = 0;
    std::string pending_op = ";";
    while (start <= script.size()) {
        std::size_t end = start;
        char quote = 0;
        std::string op = ";";
        while (end < script.size()) {
            const char c = script[end];
            if (quote != 0) {
                if (c == quote) {
                    quote = 0;
                }
                ++end;
                continue;
            }
            if (c == '\'' || c == '"') {
                quote = c;
                ++end;
                continue;
            }
            if (c == ';' || c == '\n') {
                op = ";";
                break;
            }
            if (script.compare(end, 2, "&&") == 0 || script.compare(end, 2, "||") == 0) {
                op = script.substr(end, 2);
                break;
            }
            ++end;
        }
        const std::string piece = script.substr(start, end - start);
        const bool run =
            pending_op == ";" || (pending_op == "&&" && status) || (pending_op == "||" && !status);
        if (run && !sh_words(piece, positional).empty()) {
            status = find_exec_simple(context, sh_words(piece, positional), outcome);
        }
        if (end >= script.size()) {
            break;
        }
        pending_op = op;
        start = end + op.size();
    }
    return status;
}

bool exec_program_known(const std::string& program) {
    static const std::set<std::string, std::less<>> kShell = {
        "sh", "bash", "dash", "echo", "printf", "true", "false", "test", "[", "pwd", "cd"};
    if (kShell.contains(program)) {
        return true;
    }
    for (const KnownProgram& known : known_programs()) {
        if (known.name == program) {
            return true;
        }
    }
    return false;
}

/// `{}` replaced by `path` wherever it appears, as -exec ... ; does.
std::string find_expand_braces(const std::string& word, const std::string& path) {
    std::string expanded;
    std::size_t at = 0;
    while (true) {
        const std::size_t brace = word.find("{}", at);
        if (brace == std::string::npos) {
            return expanded + word.substr(at);
        }
        expanded += word.substr(at, brace - at) + path;
        at = brace + 2;
    }
}

/// One staged -exec invocation over the fake tree, for one path (-exec
/// ... ;) or the batch -exec ... + collected. Nothing real runs: the
/// programs a probe reaches for answer from the tree as it is now, the
/// rest succeed silently the way a quiet tool would.
bool find_exec_one(ShellContext& context,
                   const std::vector<std::string>& argv,
                   const std::vector<std::string>& paths,
                   bool batch,
                   CommandOutcome& outcome) {
    if (argv.empty() || paths.empty()) {
        return false;
    }
    std::vector<std::string> args;
    std::vector<std::string> options;  // the words that are not the paths
    for (std::size_t i = 0; i < argv.size(); ++i) {
        if (batch && argv[i] == "{}") {
            args.insert(args.end(), paths.begin(), paths.end());
            continue;
        }
        std::string word = batch ? argv[i] : find_expand_braces(argv[i], paths.front());
        if (i > 0 && (batch || argv[i] != "{}")) {
            options.push_back(word);
        }
        args.push_back(std::move(word));
    }
    const std::string program = args[0].substr(args[0].find_last_of('/') + 1);
    const std::vector<std::string> rest(args.begin() + 1, args.end());
    if (program == "echo") {
        return find_exec_echo(rest, outcome);
    }
    if (program == "printf") {
        return find_exec_printf(rest, outcome);
    }
    if (program == "ls") {
        return find_exec_ls(context, options, paths, outcome);
    }
    if (program == "cat") {
        return find_exec_cat(context, paths, outcome);
    }
    if (program == "true") {
        return true;
    }
    if (program == "false") {
        return false;
    }
    if (program == "test" || program == "[") {
        const VfsNode* node = context.vfs.find(context.resolve(paths.front()));
        return node != nullptr && find_exec_test(rest, *node);
    }
    if (program == "rm") {
        return find_exec_rm(context, options, paths, outcome);
    }
    if (program == "grep") {
        return find_exec_grep(context, options, paths, outcome);
    }
    if (program == "chmod") {
        return find_exec_chmod(context, rest, outcome);
    }
    if (program == "chown") {
        return find_exec_chown(context, rest, outcome);
    }
    if (program == "touch") {
        return find_exec_touch(context, rest, outcome);
    }
    if (program == "cp" || program == "mv") {
        return find_exec_copy_move(context, program, rest, outcome);
    }
    if (program == "sh" || program == "bash" || program == "dash") {
        return find_exec_sh(context, rest, outcome);
    }
    if (exec_program_known(program) || context.vfs.find(context.resolve(args[0])) != nullptr) {
        // A program the host has, staged as the quiet success a probe
        // expects; nothing real runs.
        return true;
    }
    outcome.error += "find: '" + args[0] + "': No such file or directory\n";
    outcome.status = 127;
    return false;
}

struct FindEval {
    ShellContext* context = nullptr;
    FindOptions* options = nullptr;
    const FindItem* item = nullptr;
    const VfsNode* node = nullptr;
    bool is_dir = false;
    bool is_link = false;
    CommandOutcome* outcome = nullptr;
    bool prune = false;
    /// What the item was, once -delete or -exec rm took it: later
    /// predicates read this copy, never the freed node.
    VfsNode gone;

    static bool id_matches(int id, const std::string& arg) {
        if (arg.starts_with('+')) {
            return id > std::stoi(arg.substr(1));
        }
        if (arg.starts_with('-')) {
            return id < std::stoi(arg.substr(1));
        }
        return id == std::stoi(arg);
    }

    /// -exec ... ; for this item. Only rm can take the node away, so only
    /// then is a copy kept for the predicates after it.
    bool run_exec(const FindExpr& expr) {
        const std::string& program = expr.exec_argv.front();
        const std::string base = program.substr(program.find_last_of('/') + 1);
        const bool may_remove = base == "rm" || base == "mv";
        VfsNode before;
        if (may_remove && node != &gone) {
            before = *node;
            before.children.clear();
        }
        const bool ran = find_exec_one(*context, expr.exec_argv, {item->shown}, false, *outcome);
        if (may_remove && node != &gone &&
            context->vfs.find_link(context->resolve(item->shown)) == nullptr) {
            gone = std::move(before);
            node = &gone;
        }
        return ran;
    }

    bool run_action(const FindExpr& expr) {
        using Kind = FindExpr::Kind;
        switch (expr.kind) {
            case Kind::Print:
                outcome->output += item->shown + "\n";
                return true;
            case Kind::Print0:
                outcome->output += item->shown;
                outcome->output += '\0';
                return true;
            case Kind::Ls:
                outcome->output += find_ls_line(*item, *node);
                return true;
            case Kind::Prune:
                prune = true;
                return true;
            case Kind::Delete: {
                if (node == &gone) {
                    return true;
                }
                if (is_dir && !node->children.empty()) {
                    outcome->error +=
                        "find: cannot delete '" + item->shown + "': Directory not empty\n";
                    outcome->status = 1;
                    return false;
                }
                gone = *node;
                gone.children.clear();
                if (!find_remove(*context, item->shown, true, "find: cannot delete ", *outcome)) {
                    outcome->status = 1;
                    return false;
                }
                node = &gone;
                return true;
            }
            case Kind::Exec:
                if (expr.exec_plus) {
                    for (auto& [queued, paths] : options->exec_plus_queue) {
                        if (queued == &expr) {
                            paths.push_back(item->shown);
                            return true;
                        }
                    }
                    options->exec_plus_queue.push_back({&expr, {item->shown}});
                    return true;
                }
                return run_exec(expr);
            default:
                return true;
        }
    }

    // NOLINTNEXTLINE(misc-no-recursion): bounded by the expression tree
    bool run(const FindExpr& expr) {
        using Kind = FindExpr::Kind;
        switch (expr.kind) {
            case Kind::True:
                return true;
            case Kind::False:
                return false;
            case Kind::Not:
                return !run(*expr.kids[0]);
            case Kind::And:
                return run(*expr.kids[0]) && run(*expr.kids[1]);
            case Kind::Or:
                return run(*expr.kids[0]) || run(*expr.kids[1]);
            case Kind::Name: {
                const std::string name = item->shown.substr(item->shown.find_last_of('/') + 1);
                return find_pattern_matches(
                    expr.arg, name.empty() ? item->shown : name, expr.iname);
            }
            case Kind::Path:
                return find_pattern_matches(expr.arg, item->shown, expr.iname);
            case Kind::Type:
                if (expr.arg == "f") {
                    return !is_dir && !is_link;
                }
                if (expr.arg == "d") {
                    return is_dir;
                }
                if (expr.arg == "l") {
                    return is_link;
                }
                return false;
            case Kind::Perm:
                return find_perm_matches(expr.arg, find_mode_bits(*node));
            case Kind::User:
                return node->owner == expr.arg ||
                       std::to_string(identity_for(node->owner, context->vfs).uid) == expr.arg;
            case Kind::Group:
                return node->group == expr.arg;
            case Kind::Uid:
                return id_matches(identity_for(node->owner, context->vfs).uid, expr.arg);
            case Kind::Gid:
                return id_matches(identity_for(node->owner, context->vfs).gid, expr.arg);
            case Kind::Nouser: {
                const VfsNode* passwd = context->vfs.find("/etc/passwd");
                return passwd == nullptr ||
                       (passwd->content.find("\n" + node->owner + ":") == std::string::npos &&
                        !passwd->content.starts_with(node->owner + ":"));
            }
            case Kind::Nogroup: {
                const VfsNode* group = context->vfs.find("/etc/group");
                return group == nullptr ||
                       (group->content.find("\n" + node->group + ":") == std::string::npos &&
                        !group->content.starts_with(node->group + ":"));
            }
            case Kind::Size:
                return find_size_matches(expr.arg, *node, is_dir);
            case Kind::Empty:
                return is_dir ? node->children.empty() : node->size() == 0;
            case Kind::Readable:
                return may_read(*context, context->resolve(item->shown));
            case Kind::Writable:
                return may_write(*context, context->resolve(item->shown));
            case Kind::Executable:
                return (find_mode_bits(*node) & 0111) != 0;
            case Kind::Print:
            case Kind::Print0:
            case Kind::Ls:
            case Kind::Prune:
            case Kind::Delete:
            case Kind::Exec:
                return run_action(expr);
        }
        return true;
    }
};

void find_enqueue_children(ShellContext& context,
                           const FindItem& item,
                           const std::string& resolved,
                           std::vector<FindItem>& pending) {
    std::vector<FindItem> children;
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

void find_walk_root(ShellContext& context,
                    FindOptions& options,
                    const std::string& root,
                    CommandOutcome& outcome,
                    std::size_t& visited) {
    if (context.find(root) == nullptr && context.vfs.find_link(context.resolve(root)) == nullptr) {
        outcome.error += "find: '" + root + "': " + context.missing_reason(root) + "\n";
        outcome.status = 1;
        return;
    }
    std::vector<FindItem> pending{{root, 0}};
    while (!pending.empty() && visited < 20000 && outcome.output.size() < limits::kMaxPipeBytes) {
        const FindItem item = std::move(pending.back());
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
        bool prune = false;
        if (item.depth >= options.min_depth) {
            FindEval eval{&context, &options, &item, link, is_dir, is_link, &outcome, false, {}};
            const bool matched = eval.run(*options.expr);
            prune = eval.prune;
            if (matched && !options.has_action) {
                outcome.output += item.shown + "\n";
            }
        }
        if (!is_dir || node == nullptr || prune) {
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
        find_enqueue_children(context, item, resolved, pending);
    }
}

CommandOutcome cmd_find(ShellContext& context, const std::vector<std::string>& argv) {
    FindOptions options;
    if (const auto failure = parse_find_args(argv, options)) {
        return *failure;
    }
    CommandOutcome outcome;
    std::size_t visited = 0;
    for (const std::string& root : options.roots) {
        find_walk_root(context, options, root, outcome, visited);
    }
    for (const auto& [expr, paths] : options.exec_plus_queue) {
        // -exec ... + reports the command's failure in find's own status.
        if (!paths.empty() && !find_exec_one(context, expr->exec_argv, paths, true, outcome) &&
            outcome.status == 0) {
            outcome.status = 1;
        }
    }
    return outcome;
}

// --- stat -------------------------------------------------------------------

std::string stat_time(const ShellContext& context, const VfsNode& node) {
    const bool busybox = context.persona == Persona::Busybox;
    const std::int64_t offset = busybox ? 8 * 3600 : 0;
    const char* zone = busybox ? "+0800" : "+0000";
    std::int64_t epoch = node.mtime_epoch;
    if (epoch == 0) {
        const std::time_t local_now = std::time(nullptr) + static_cast<std::time_t>(offset);
        std::tm today{};
        (void)::gmtime_r(&local_now, &today);
        const auto parsed = detail::parse_ls_mtime(
            node.mtime, today.tm_year + 1900, today.tm_mon + 1, today.tm_mday);
        if (!parsed) {
            return busybox ? "2026-11-02 22:30:00.000000000 +0800"
                           : "2026-11-02 14:30:00.000000000 +0000";
        }
        const auto& [year, month, day, hour, minute] = *parsed;
        return std::format("{:04d}-{:02d}-{:02d} {:02d}:{:02d}:00.000000000 {}",
                           year,
                           month,
                           day,
                           hour,
                           minute,
                           zone);
    }
    const std::time_t local = epoch + offset;
    std::tm parts{};
    if (::gmtime_r(&local, &parts) == nullptr) {
        return "1970-01-01 00:00:00.000000000 +0000";
    }
    return std::format("{:04d}-{:02d}-{:02d} {:02d}:{:02d}:{:02d}.000000000 {}",
                       parts.tm_year + 1900,
                       parts.tm_mon + 1,
                       parts.tm_mday,
                       parts.tm_hour,
                       parts.tm_min,
                       parts.tm_sec,
                       zone);
}

std::string display_mode(const VfsNode& node) {
    if (node.mode.size() < 10) {
        return node.is_directory ? "drwxr-xr-x" : "-rw-r--r--";
    }
    return node.mode;
}

std::string mode_octal(const VfsNode& node) {
    const std::string mode = display_mode(node);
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

struct StatArgs {
    std::string format;
    std::vector<std::string> files;
};

StatArgs parse_stat_args(const std::vector<std::string>& argv) {
    StatArgs args;
    for (std::size_t i = 1; i < argv.size(); ++i) {
        if ((argv[i] == "-c" || argv[i] == "--format") && i + 1 < argv.size()) {
            args.format = argv[++i];
        } else if (argv[i].starts_with("--format=")) {
            args.format = argv[i].substr(9);
        } else if (!argv[i].starts_with('-')) {
            args.files.push_back(argv[i]);
        }
    }
    return args;
}

std::string stat_kind(const VfsNode& shown) {
    if (shown.is_link()) {
        return "symbolic link";
    }
    if (shown.is_directory) {
        return "directory";
    }
    if (shown.mode.starts_with('c')) {
        return "character special file";
    }
    if (shown.mode.starts_with('b')) {
        return "block special file";
    }
    return "regular file";
}

std::string stat_format_line(const ShellContext& context,
                             const std::string& format,
                             const std::string& file,
                             const VfsNode& shown,
                             const std::string& mode,
                             const std::string& kind,
                             const Identity& owner,
                             std::size_t links) {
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
                line += stat_time(context, shown);
                break;
            case '%':
                line += '%';
                break;
            default:
                line += '?';
                break;
        }
    }
    return line;
}

std::string stat_default_block(const ShellContext& context,
                               const std::string& file,
                               const VfsNode& shown,
                               const std::string& mode,
                               const std::string& kind,
                               const Identity& owner,
                               std::size_t links) {
    const std::size_t blocks = (shown.size() + 511) / 512 * 8;
    return std::format(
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
        stat_time(context, shown),
        stat_time(context, shown),
        stat_time(context, shown));
}

void stat_one(ShellContext& context,
              const std::string& file,
              const std::string& format,
              CommandOutcome& outcome) {
    const VfsNode* link = context.vfs.find_link(context.resolve(file));
    const VfsNode* node = context.find(file);
    if (link == nullptr) {
        outcome.error +=
            "stat: cannot statx '" + file + "': " + context.missing_reason(file) + "\n";
        outcome.status = 1;
        return;
    }
    const VfsNode& shown = *link;
    const std::string kind = stat_kind(shown);
    const std::string mode = display_mode(shown);
    const Identity owner = identity_for(shown.owner, context.vfs);
    const std::size_t links = shown.is_directory ? 2 + shown.children.size() : 1;
    if (!format.empty()) {
        outcome.output +=
            stat_format_line(context, format, file, shown, mode, kind, owner, links) + "\n";
    } else {
        outcome.output += stat_default_block(context, file, shown, mode, kind, owner, links);
    }
    (void)node;
}

CommandOutcome cmd_stat(ShellContext& context, const std::vector<std::string>& argv) {
    const bool busybox = context.persona == Persona::Busybox;
    const StatArgs args = parse_stat_args(argv);
    if (args.files.empty()) {
        return fail(busybox ? "Usage: stat [-lt] FILE...\n"
                            : "stat: missing operand\nTry 'stat --help' for more information.\n",
                    1);
    }
    CommandOutcome outcome;
    for (const std::string& file : args.files) {
        stat_one(context, file, args.format, outcome);
    }
    return outcome;
}

// --- file -------------------------------------------------------------------

struct FileArgs {
    bool brief = false;
    bool mime = false;
    std::vector<std::string> files;
};

FileArgs parse_file_args(const std::vector<std::string>& argv) {
    FileArgs args;
    for (std::size_t i = 1; i < argv.size(); ++i) {
        if (argv[i] == "-b" || argv[i] == "--brief") {
            args.brief = true;
        } else if (argv[i] == "-i" || argv[i] == "--mime") {
            args.mime = true;
        } else if (!argv[i].starts_with('-')) {
            args.files.push_back(argv[i]);
        }
    }
    return args;
}

std::string elf_description(const std::string& content) {
    const bool arm = content.size() > 18 && static_cast<unsigned char>(content[18]) == 40;
    const bool is64 = content.size() > 4 && content[4] == 2;
    if (arm) {
        return "ELF 32-bit LSB executable, ARM, EABI5 version 1 (SYSV), "
               "dynamically linked, interpreter /lib/ld-uClibc.so.0, stripped";
    }
    if (is64) {
        return "ELF 64-bit LSB pie executable, x86-64, version 1 (SYSV), "
               "dynamically linked, interpreter /lib64/ld-linux-x86-64.so.2, "
               "for GNU/Linux 3.2.0, stripped";
    }
    return "ELF 32-bit LSB executable, Intel 80386, version 1 (SYSV), "
           "dynamically linked, stripped";
}

struct FileDescription {
    std::string text;
    bool failed = false;
};

FileDescription describe_file(ShellContext& context, const std::string& file, const VfsNode* link) {
    if (link == nullptr) {
        return {"cannot open `" + file + "' (" + context.missing_reason(file) + ")", true};
    }
    if (link->is_link()) {
        return {"symbolic link to " + link->link_target, false};
    }
    if (link->is_directory) {
        return {"directory", false};
    }
    if (!readable(context, file)) {
        return {"cannot open `" + file + "' (Permission denied)", true};
    }
    if (link->content.empty() && link->declared_size == 0) {
        return {"empty", false};
    }
    if (link->content.starts_with("\x7f"
                                  "ELF")) {
        return {elf_description(link->content), false};
    }
    if (link->content.starts_with("#!")) {
        const std::string first = link->content.substr(2, link->content.find('\n') - 2);
        return {first + " script, ASCII text executable", false};
    }
    if (link->content.starts_with("\x1f\x8b")) {
        return {"gzip compressed data, from Unix", false};
    }
    if (link->content.find('\0') != std::string::npos) {
        return {"data", false};
    }
    return {"ASCII text", false};
}

std::string mime_description(const std::string& description) {
    if (description == "directory") {
        return "inode/directory; charset=binary";
    }
    if (description == "empty") {
        return "inode/x-empty; charset=binary";
    }
    if (description.starts_with("ELF")) {
        return "application/x-pie-executable; charset=binary";
    }
    return "text/plain; charset=us-ascii";
}

CommandOutcome cmd_file(ShellContext& context, const std::vector<std::string>& argv) {
    const FileArgs args = parse_file_args(argv);
    if (args.files.empty()) {
        return fail(
            "Usage: file [-bcCdEhikLlNnprsvzZ0] [--apple] [--extension] "
            "[--mime-encoding]\n            [--mime-type] [-e <testname>] "
            "[-F <separator>]  [-f <namefile>]\n            [-m <magicfiles>] "
            "[-P <parameter=value>] [--exclude-quiet]\n            <file> ...\n",
            1);
    }
    CommandOutcome outcome;
    for (const std::string& file : args.files) {
        const VfsNode* link = context.vfs.find_link(context.resolve(file));
        FileDescription description = describe_file(context, file, link);
        if (description.failed) {
            outcome.status = 1;
        }
        if (args.mime) {
            description.text = mime_description(description.text);
        }
        if (!args.brief) {
            outcome.output += file;
            outcome.output += ": ";
        }
        outcome.output += description.text;
        outcome.output += '\n';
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
