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
#include <arapuca/ssh/printf_format.hpp>
#include <arapuca/ssh/regex.hpp>
#include <arapuca/ssh/shell.hpp>
#include <arapuca/ssh/shell_text.hpp>

#include <algorithm>
#include <array>
#include <charconv>
#include <chrono>
#include <cmath>
#include <ctime>
#include <format>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <sstream>
#include <thread>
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

/// The gid /etc/group gives a group name, or -1 when it names none:
/// a file's group is its own, not its owner's primary group (the
/// shadow file is root:shadow, gid 42, not gid 0).
long long group_id_of(const ShellContext& context, const std::string& group) {
    const VfsNode* node = context.vfs.find("/etc/group");
    if (node == nullptr || node->is_directory) {
        return -1;
    }
    std::size_t start = 0;
    while (start < node->content.size()) {
        const std::size_t end = node->content.find('\n', start);
        const std::string_view line = std::string_view(node->content).substr(start, end - start);
        const std::size_t first = line.find(':');
        const std::size_t second =
            first == std::string_view::npos ? first : line.find(':', first + 1);
        const std::size_t third =
            second == std::string_view::npos ? second : line.find(':', second + 1);
        if (third != std::string_view::npos && line.substr(0, first) == group) {
            const std::string_view digits = line.substr(second + 1, third - second - 1);
            long long gid = -1;
            const auto [parsed_end, failure] =
                std::from_chars(digits.data(), digits.data() + digits.size(), gid);
            return failure == std::errc{} && parsed_end == digits.data() + digits.size() ? gid : -1;
        }
        if (end == std::string::npos) {
            break;
        }
        start = end + 1;
    }
    return -1;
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
    long size = 56;
    std::string target;
    std::string error;
};

PingArgs parse_ping_args(const std::vector<std::string>& argv, bool busybox) {
    PingArgs args;
    const auto number = [&](const std::string& given, long& into, const char* what) {
        long parsed = 0;
        const auto [end, failure] =
            std::from_chars(given.data(), given.data() + given.size(), parsed);
        if (failure != std::errc{} || end != given.data() + given.size() || parsed < 0) {
            args.error = busybox ? "ping: invalid number '" + given + "'\n"
                                 : "ping: " + std::string(what) + ": '" + given + "'\n";
            return;
        }
        into = parsed;
    };
    for (std::size_t i = 1; i < argv.size(); ++i) {
        const std::string& word = argv[i];
        if (word == "-c" && i + 1 < argv.size()) {
            number(argv[++i], args.count, "bad number of packets to transmit");
            if (args.count == 0 && args.error.empty()) {
                args.error = "ping: bad number of packets to transmit\n";
            }
        } else if (word.starts_with("-c") && word.size() > 2) {
            number(word.substr(2), args.count, "bad number of packets to transmit");
            if (args.count == 0 && args.error.empty()) {
                args.error = "ping: bad number of packets to transmit\n";
            }
        } else if (word == "-s" && i + 1 < argv.size()) {
            number(argv[++i], args.size, "bad packet size");
        } else if (word.starts_with("-s") && word.size() > 2) {
            number(word.substr(2), args.size, "bad packet size");
        } else if ((word == "-W" || word == "-w" || word == "-i" || word == "-t") &&
                   i + 1 < argv.size()) {
            ++i;  // an option with a value the staging does not need
        } else if (word.starts_with('-') && word.size() > 1 &&
                   word.find_first_not_of("-46nqvf") != std::string::npos) {
            if (args.error.empty()) {
                args.error = "ping: invalid option -- '" + std::string(1, word[1]) + "'\n";
            }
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
    bool unreachable = false;
    std::uint32_t hash = 0;
    double base = 0.0;
    int ttl = 64;
};

PingStage stage_ping(const ShellContext& context,
                     bool busybox,
                     const std::string& address,
                     const std::array<int, 4>& bytes,
                     bool named = false) {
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
                                 (bytes[0] == 192 && bytes[1] == 168) ||
                                 (bytes[0] == 100 && bytes[1] >= 64 && bytes[1] <= 127) ||
                                 (bytes[0] == 169 && bytes[1] == 254);
    // Reserved, documentation, benchmarking, multicast and broadcast
    // addresses have no host behind them to answer.
    const bool unanswerable =
        bytes[0] == 0 || bytes[0] >= 224 ||
        (bytes[0] == 192 && bytes[1] == 0 && (bytes[2] == 0 || bytes[2] == 2)) ||
        (bytes[0] == 198 && bytes[1] == 51 && bytes[2] == 100) ||
        (bytes[0] == 203 && bytes[1] == 0 && bytes[2] == 113) ||
        (bytes[0] == 198 && (bytes[1] == 18 || bytes[1] == 19)) ||
        (bytes[0] == 192 && bytes[1] == 88 && bytes[2] == 99);
    stage.unreachable = stage.lan && !neighbour && !named;
    // A name the resolver answered with a LAN address is a host that
    // is there; a bare numeric probe of the empty subnet is not.
    stage.answers = !unanswerable && (neighbour || !private_address || (named && stage.lan));

    // A stable per-target latency: sub-millisecond on the LAN, a dozen
    // milliseconds to a public address, drifting a little per packet.
    std::uint32_t hash = 2166136261U;
    for (const char c : address) {
        hash = (hash ^ static_cast<unsigned char>(c)) * 16777619U;
    }
    // The host drifts as time passes: two runs a second apart do not
    // print the same times to the microsecond, as a real link would not.
    const auto uptime = static_cast<std::uint64_t>(host_clock(context)->uptime_seconds());
    const auto nanos =
        static_cast<std::uint64_t>(std::chrono::steady_clock::now().time_since_epoch().count());
    hash ^= static_cast<std::uint32_t>(uptime * 2654435761ULL);
    hash ^= static_cast<std::uint32_t>(nanos >> 10U);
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

std::string ping_replies(
    bool busybox, const PingStage& stage, long count, long size, PingTally& tally) {
    std::string out;
    for (long seq = 1; seq <= count; ++seq) {
        if (!stage.answers) {
            if (!busybox && stage.unreachable) {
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
            out += std::format("{} bytes from {}: seq={} ttl={} time={:.3f} ms\n",
                               size + 8,
                               stage.address,
                               seq - 1,
                               stage.ttl,
                               time);
        } else {
            out += std::format("{} bytes from {}: icmp_seq={} ttl={} time={:.3f} ms\n",
                               size + 8,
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
    const PingArgs args = parse_ping_args(argv, busybox);
    if (!args.error.empty()) {
        return fail(args.error, 2);
    }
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

    const PingStage stage = stage_ping(context, busybox, address, bytes, address != args.target);
    std::string out =
        busybox ? std::format("PING {} ({}): {} data bytes\n", args.target, address, args.size)
                : std::format("PING {} ({}) {}({}) bytes of data.\n",
                              args.target,
                              address,
                              args.size,
                              args.size + 28);
    PingTally tally;
    out += ping_replies(busybox, stage, count, args.size, tally);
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
        Printf,
        Fprint,
        Fprint0,
        Fprintf,
        Fls,
        Time,
        Newer,
        Regex,
        Lname,
        Samefile,
        Inum,
        Links,
        Quit,
        Not,
        And,
        Or,
        Comma,
    };
    Kind kind = Kind::True;
    std::string arg;
    /// The second word: -fprintf's format, or which clock a time
    /// predicate reads (-mtime, -newermt and their kin).
    std::string arg2;
    bool iname = false;
    /// A -regex compiled once, not once per file visited.
    mutable std::shared_ptr<const Regex> compiled;
    mutable bool compile_tried = false;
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
    /// -quit was reached: the walk stops, as the real one does.
    bool quit = false;
    /// -fprint files, opened (and truncated) before the walk, with
    /// whether the write gate let them open.
    std::map<std::string, bool> print_files;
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
            node->kind == Kind::Exec || node->kind == Kind::Delete || node->kind == Kind::Printf ||
            node->kind == Kind::Fprint || node->kind == Kind::Fprint0 ||
            node->kind == Kind::Fprintf || node->kind == Kind::Fls || node->kind == Kind::Quit) {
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
    /// Open parentheses, so a line of nothing but '(' cannot recurse
    /// the parser (and later the evaluator) off the stack.
    int paren_depth = 0;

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
    FindExprPtr parse_comma() {
        FindExprPtr left = parse_or();
        while (peek() == ",") {
            take();
            auto node = find_node(FindExpr::Kind::Comma);
            node->kids = {left, parse_or()};
            left = node;
        }
        return left;
    }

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
        while (!done() && peek() != "-o" && peek() != "-or" && peek() != ")" && peek() != ",") {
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
        // A run of negations collapses by parity instead of recursing
        // once per '!': `find / ! ! ! ... -name x` is one Not node.
        bool negated = false;
        while (peek() == "!" || peek() == "-not") {
            take();
            negated = !negated;
        }
        FindExprPtr inside;
        if (peek() == "(") {
            take();
            if (++paren_depth > 128) {
                if (error.empty()) {
                    error = "find: invalid expression; parentheses nested too deeply\n";
                }
                return find_node(FindExpr::Kind::False);
            }
            inside = parse_comma();
            --paren_depth;
            if (peek() == ")") {
                take();
            } else if (error.empty()) {
                error =
                    "find: invalid expression; I was expecting to find a ')' somewhere "
                    "but did not see one.\n";
            }
        } else {
            inside = parse_primary();
        }
        if (!negated) {
            return inside;
        }
        auto node = find_node(FindExpr::Kind::Not);
        node->kids = {inside};
        return node;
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
            {"-name", Kind::Name},       {"-iname", Kind::Name},    {"-path", Kind::Path},
            {"-wholename", Kind::Path},  {"-ipath", Kind::Path},    {"-type", Kind::Type},
            {"-perm", Kind::Perm},       {"-user", Kind::User},     {"-group", Kind::Group},
            {"-uid", Kind::Uid},         {"-gid", Kind::Gid},       {"-size", Kind::Size},
            {"-lname", Kind::Lname},     {"-ilname", Kind::Lname},  {"-samefile", Kind::Samefile},
            {"-inum", Kind::Inum},       {"-links", Kind::Links},   {"-regex", Kind::Regex},
            {"-iregex", Kind::Regex},    {"-printf", Kind::Printf}, {"-fprint", Kind::Fprint},
            {"-fprint0", Kind::Fprint0}, {"-fls", Kind::Fls},       {"-mtime", Kind::Time},
            {"-mmin", Kind::Time},       {"-atime", Kind::Time},    {"-amin", Kind::Time},
            {"-ctime", Kind::Time},      {"-cmin", Kind::Time},     {"-newer", Kind::Newer},
            {"-anewer", Kind::Newer},    {"-cnewer", Kind::Newer},  {"-newermt", Kind::Newer},
            {"-newerat", Kind::Newer},   {"-newerct", Kind::Newer},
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
            {"-quit", Kind::Quit},
            {"-true", Kind::True},
            {"-false", Kind::False},
        };
        if (const auto found = kValued.find(word); found != kValued.end()) {
            auto node = find_node(found->second, value(word));
            node->iname =
                word == "-iname" || word == "-ipath" || word == "-iregex" || word == "-ilname";
            if (found->second == Kind::Time || found->second == Kind::Newer) {
                node->arg2 = word;
            }
            // A number the real find refuses is refused here, in its
            // words, instead of throwing out of the evaluator later.
            const std::string& given = node->arg;
            const auto invalid = [&] {
                if (error.empty()) {
                    error = "find: invalid argument `" + given + "' to `" + word + "'\n";
                }
            };
            if (word == "-uid" || word == "-gid") {
                const std::string_view digits = given.starts_with('+') || given.starts_with('-')
                                                    ? std::string_view(given).substr(1)
                                                    : std::string_view(given);
                unsigned long long parsed = 0;
                const auto [end, failure] =
                    std::from_chars(digits.data(), digits.data() + digits.size(), parsed);
                if (digits.empty() || failure != std::errc{} ||
                    end != digits.data() + digits.size() || parsed > 4294967295ULL) {
                    invalid();
                }
            } else if (found->second == Kind::Time || word == "-links" || word == "-inum") {
                std::string_view digits(given);
                if (digits.starts_with('+') || digits.starts_with('-')) {
                    digits.remove_prefix(1);
                }
                unsigned long long parsed = 0;
                const auto [end, failure] =
                    std::from_chars(digits.data(), digits.data() + digits.size(), parsed);
                if (digits.empty() || failure != std::errc{} ||
                    end != digits.data() + digits.size()) {
                    invalid();
                }
            } else if (word == "-size") {
                std::string_view rest(given);
                if (rest.starts_with('+') || rest.starts_with('-')) {
                    rest.remove_prefix(1);
                }
                if (!rest.empty() &&
                    std::string_view("bcwkMG").find(rest.back()) != std::string_view::npos) {
                    rest.remove_suffix(1);
                }
                unsigned long long parsed = 0;
                const auto [end, failure] =
                    std::from_chars(rest.data(), rest.data() + rest.size(), parsed);
                if (rest.empty() || failure != std::errc{} || end != rest.data() + rest.size()) {
                    invalid();
                }
            } else if (word == "-type" &&
                       (given.size() != 1 || std::string_view("bcdpflsD").find(given.front()) ==
                                                 std::string_view::npos)) {
                if (error.empty()) {
                    error = "find: Unknown argument to -type: " + given + "\n";
                }
            }
            return node;
        }
        if (const auto found = kPlain.find(word); found != kPlain.end()) {
            return find_node(found->second);
        }
        if (word == "-exec" || word == "-execdir" || word == "-ok" || word == "-okdir") {
            return parse_exec(word);
        }
        if (word == "-fprintf") {
            auto node = find_node(Kind::Fprintf, value(word));
            node->arg2 = value(word);
            return node;
        }
        if (word == "-maxdepth" || word == "-mindepth") {
            const std::string given = value(word);
            long parsed = 0;
            const auto [end, failure] =
                std::from_chars(given.data(), given.data() + given.size(), parsed);
            if (given.empty() || failure != std::errc{} || end != given.data() + given.size() ||
                parsed < 0) {
                if (error.empty()) {
                    error = "find: Expected a positive decimal integer argument to " + word +
                            ", but got '" + given + "'\n";
                }
                return find_node(Kind::False);
            }
            if (word == "-maxdepth") {
                options->max_depth = parsed;
            } else {
                options->min_depth = parsed;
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
        if (word == "-regextype") {
            // The pattern is read as an extended expression whatever
            // flavour is named; the common probes agree either way.
            (void)value(word);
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
    options.expr = parser.parse_comma();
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

/// The node's times as epochs, defined with stat below: kind 0 is
/// access, 1 modify, 2 change.
std::int64_t stat_epoch(const VfsNode& node);
std::int64_t stat_epoch_kind(const VfsNode& node, int kind);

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

bool find_size_matches(const std::string& given, const VfsNode& link) {
    std::string rest = given;
    const bool greater = rest.starts_with('+');
    const bool less = rest.starts_with('-');
    if (greater || less) {
        rest.erase(0, 1);
    }
    const long long number = std::strtoll(rest.c_str(), nullptr, 10);
    long long unit = 512;  // find's default unit is 512-byte blocks
    if (rest.ends_with('c')) {
        unit = 1;
    } else if (rest.ends_with('w')) {
        unit = 2;
    } else if (rest.ends_with('k')) {
        unit = 1024;
    } else if (rest.ends_with('M')) {
        unit = 1024LL * 1024LL;
    } else if (rest.ends_with('G')) {
        unit = 1024LL * 1024 * 1024;
    }
    // The size rounds up to whole units: a 6-byte file is one 1k
    // block, and a directory's 4096 entry counts the same way.
    const auto size = static_cast<long long>(link.size());
    const long long units = (size + unit - 1) / unit;
    if (greater) {
        return units > number;
    }
    if (less) {
        return units < number;
    }
    return units == number;
}

/// A directory's link count: itself, its parent's entry, and one ..
/// per subdirectory. Anything else has the one name it was found by.
long long find_link_count(const VfsNode& node) {
    if (!node.is_directory || node.is_link()) {
        return 1;
    }
    long long count = 2;
    for (const auto& [name, child] : node.children) {
        if (child.is_directory && !child.is_link()) {
            ++count;
        }
    }
    return count;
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
        mode = node.is_link() ? "lrwxrwxrwx" : node.is_directory ? "drwxr-xr-x" : "-rw-r--r--";
    }
    std::string shown = item.shown;
    if (node.is_link()) {
        shown += " -> " + node.link_target;
    }
    return std::format("{:7} {:5} {} {:2} {} {} {:8} {} {}\n",
                       node.inode,
                       4,
                       mode,
                       find_link_count(node),
                       node.owner,
                       node.group,
                       node.size(),
                       node.mtime,
                       shown);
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

/// The escapes a printf format carries, decoded the way the program
/// decodes them before the conversions run.
std::string decode_printf_escapes(const std::string& format) {
    std::string out;
    for (std::size_t i = 0; i < format.size(); ++i) {
        if (format[i] != '\\' || i + 1 >= format.size()) {
            out += format[i];
            continue;
        }
        const char next = format[++i];
        switch (next) {
            case 'n':
                out += '\n';
                break;
            case 't':
                out += '\t';
                break;
            case 'r':
                out += '\r';
                break;
            case '\\':
                out += '\\';
                break;
            case 'a':
                out += '\a';
                break;
            case 'b':
                out += '\b';
                break;
            case 'f':
                out += '\f';
                break;
            case 'v':
                out += '\v';
                break;
            default:
                out += '\\';
                out += next;
                break;
        }
    }
    return out;
}

bool find_exec_printf(const std::vector<std::string>& rest, CommandOutcome& outcome) {
    if (rest.empty()) {
        outcome.error += "printf: usage: printf [-v var] format [arguments]\n";
        return false;
    }
    const std::vector<std::string> args(rest.begin() + 1, rest.end());
    const Charge charge = [](std::size_t) { return true; };
    const PrintfResult printed =
        format_printf(decode_printf_escapes(rest[0]), args, charge, limits::kMaxPipeBytes);
    outcome.output += printed.text;
    for (const std::string& error : printed.errors) {
        outcome.error += "printf: " + error + "\n";
    }
    return printed.status == 0;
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
    const std::string real = context.vfs.canonical(resolved, false).value_or(resolved);
    return std::string(unlink_denial(context, real));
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
        if (!readable(context, path)) {
            outcome.error += "cat: " + path + ": Permission denied\n";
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
        if (node == nullptr || pattern.empty()) {
            continue;
        }
        if (!node->is_directory && !readable(context, path)) {
            outcome.error += "grep: " + path + ": Permission denied\n";
            continue;
        }
        if (node->content.find(pattern) == std::string::npos) {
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
        // Only the owner (or root) chmods, as the direct command has it.
        if (context.username != "root" && node->owner != context.username) {
            outcome.error +=
                "chmod: changing permissions of '" + operands[i] + "': Operation not permitted\n";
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
        const VfsNode* node = context.vfs.find(context.resolve(path));
        if (node != nullptr) {
            // Setting the times needs the file to be the user's own or
            // in a place the session may write, as touch itself asks.
            const std::string canonical =
                context.vfs.canonical(context.resolve(path), true).value_or(context.resolve(path));
            if (context.username != "root" && node->owner != context.username &&
                !may_write(context, canonical)) {
                outcome.error += "touch: setting times of '" + path + "': Permission denied\n";
                all = false;
                continue;
            }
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
            // The same gate the direct mv applies: both directories
            // writable, a sticky one keeping other users' files.
            const std::string from = context.vfs.canonical(context.resolve(source), false)
                                         .value_or(context.resolve(source));
            const std::string to = context.vfs.canonical(context.resolve(target), false)
                                       .value_or(context.resolve(target));
            const std::string_view from_denial = unlink_denial(context, from);
            const std::string_view to_denial = context.vfs.find_link(to) != nullptr
                                                   ? unlink_denial(context, to)
                                                   : write_denial(context, to);
            if (!from_denial.empty() || !to_denial.empty()) {
                const std::string_view denial = !from_denial.empty() ? from_denial : to_denial;
                outcome.error += "mv: cannot move '" + source + "' to '" + target +
                                 "': " + std::string(denial) + "\n";
                all = false;
                continue;
            }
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
        if (!readable(context, source)) {
            outcome.error += "cp: cannot open '" + source + "' for reading: Permission denied\n";
            all = false;
            continue;
        }
        {
            const std::string to = context.vfs.canonical(context.resolve(target), true)
                                       .value_or(context.resolve(target));
            if (to == "/dev/null") {
                continue;  // the sink takes the copy and keeps nothing
            }
            if (!may_write(context, to)) {
                outcome.error +=
                    "cp: cannot create regular file '" + target + "': Permission denied\n";
                all = false;
                continue;
            }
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
    // An owner or group the host does not have is refused before any
    // file is touched, in chown's words. A numeric id is taken as one.
    const auto numeric = [](const std::string& text) {
        return !text.empty() && text.find_first_not_of("0123456789") == std::string::npos;
    };
    if (!owner.empty() && !numeric(owner) && context.vfs.find("/etc/passwd") != nullptr &&
        context.vfs.find("/etc/passwd")->content.find("\n" + owner + ":") == std::string::npos &&
        !context.vfs.find("/etc/passwd")->content.starts_with(owner + ":")) {
        outcome.error += "chown: invalid user: '" + operands[0] + "'\n";
        return false;
    }
    if (!group.empty() && !numeric(group) && group_id_of(context, group) < 0) {
        outcome.error += "chown: invalid group: '" + operands[0] + "'\n";
        return false;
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
        // Only root gives a file away. An ordinary user may move its
        // own file to a group it belongs to, and nothing else.
        const std::string new_owner = owner.empty() ? node->owner : owner;
        const std::string new_group = group.empty() ? node->group : group;
        const bool allowed =
            context.username == "root" ||
            (node->owner == context.username && new_owner == node->owner &&
             (new_group == node->group || identity_of(context).in_group(new_group)));
        if (!allowed) {
            outcome.error +=
                "chown: changing ownership of '" + operands[i] + "': Operation not permitted\n";
            all = false;
            continue;
        }
        (void)context.vfs.set_owner(context.resolve(operands[i]), new_owner, new_group);
    }
    return all;
}

/// How deep -exec sh -c (and a nested find inside it) may nest before
/// the staging refuses, the way a process limit would: the script text
/// shrinks every level, but a generated line can still nest a thousand
/// deep, and each level is a stack frame here.
thread_local int exec_nesting = 0;

struct ExecNesting {
    bool allowed = false;

    ExecNesting() {
        allowed = exec_nesting < 24;
        if (allowed) {
            ++exec_nesting;
        }
    }

    ~ExecNesting() {
        if (allowed) {
            --exec_nesting;
        }
    }

    ExecNesting(const ExecNesting&) = delete;
    ExecNesting& operator=(const ExecNesting&) = delete;
};

bool find_exec_sh(ShellContext& context,
                  const std::vector<std::string>& rest,
                  CommandOutcome& outcome);

/// Run a program the registry knows (whoami, id, wget, curl, stat,
/// date, ...) exactly as the shell would, merging its output, errors,
/// captured URLs and queued writes into the find outcome. Nothing when
/// the registry has no such program, so the caller can stage the quiet
/// success (or the not-found) itself. Shell builtins that would move
/// the session (cd, export, exit, sudo) are not programs and never run
/// here.
std::optional<bool> run_registered(ShellContext& context,
                                   const std::vector<std::string>& argv,
                                   CommandOutcome& outcome) {
    if (argv.empty()) {
        return std::nullopt;
    }
    const std::string program = argv[0].substr(argv[0].find_last_of('/') + 1);
    static const std::set<std::string, std::less<>> kNotPrograms = {
        "cd",      "export", "exit",  "logout", "sudo",  "su",   "history", "source", ".",  "alias",
        "unalias", "set",    "unset", "shift",  "exec",  "eval", "umask",   "jobs",   "fg", "bg",
        "wait",    "sh",     "bash",  "dash",   "echo",  "true", "false",   "test",   "[",  "cat",
        "chmod",   "chown",  "cp",    "mv",     "touch", "rm",   "grep",    "ls",
    };
    if (kNotPrograms.contains(program)) {
        return std::nullopt;
    }
    static const CommandRegistry kRegistry = CommandRegistry::standard();
    const CommandHandler* handler = kRegistry.find(program);
    if (handler == nullptr) {
        return std::nullopt;
    }
    std::vector<std::string> args = argv;
    args[0] = program;
    CommandOutcome ran;
    try {
        ran = (*handler)(context, args);
    } catch (const std::bad_alloc&) {
        outcome.error += program + ": memory exhausted\n";
        return false;
    }
    outcome.output += ran.output;
    outcome.error += ran.error;
    outcome.urls.insert(outcome.urls.end(), ran.urls.begin(), ran.urls.end());
    bool ok = ran.status == 0;
    for (const auto& write : ran.writes) {
        const std::string target = context.vfs.canonical(write.path, true).value_or(write.path);
        if (target == "/dev/null") {
            continue;
        }
        if (!may_write(context, target) ||
            context.vfs.write_file(write.path, write.content, write.append) !=
                Vfs::WriteResult::Ok) {
            outcome.error += program + ": " + write.path + ": Permission denied\n";
            ok = false;
            continue;
        }
        if (!write.mode.empty()) {
            (void)context.vfs.set_mode(target, write.mode);
        }
        if (write.declared_size != 0) {
            (void)context.vfs.set_declared_size(target, write.declared_size);
        }
        if (!write.hardlink_source.empty()) {
            context.vfs.share_inode(write.hardlink_source, target);
        }
    }
    return ok;
}

/// One word of a sh -c script; `oper` marks a redirection or pipe
/// operator the word splitter recognised unquoted, so a quoted ">"
/// stays a word.
struct ShWord {
    std::string text;
    bool oper = false;
};

bool run_sh_script(ShellContext& context,
                   const std::string& script,
                   const std::vector<std::string>& positional,
                   CommandOutcome& outcome);

/// The words of one simple command inside sh -c: quotes honoured,
/// $0..$9/$@/$*/$VAR/${VAR}/$?/$$ expanded, $(...) and `...` run and
/// substituted, and unquoted >, >>, 2>, <, | and friends split out as
/// operators even when written against a word (echo {}>/tmp/log).
std::vector<ShWord> sh_words(ShellContext& context,
                             const std::string& text,
                             const std::vector<std::string>& positional,
                             CommandOutcome& outcome) {
    std::vector<ShWord> words;
    std::string word;
    bool in_word = false;
    char quote = 0;
    const auto flush = [&] {
        if (in_word) {
            words.push_back({word, false});
            word.clear();
            in_word = false;
        }
    };
    // An unquoted expansion splits on whitespace, as the real shell
    // splits it; a quoted one stays the one word it was written as.
    const auto append_expansion = [&](const std::string& value, bool quoted) {
        if (quoted) {
            word += value;
            in_word = true;
            return;
        }
        std::size_t at = 0;
        while (at < value.size()) {
            if (value[at] == ' ' || value[at] == '\t' || value[at] == '\n') {
                flush();
                ++at;
                continue;
            }
            const std::size_t end = value.find_first_of(" \t\n", at);
            word += value.substr(at, end - at);
            in_word = true;
            at = end == std::string::npos ? value.size() : end;
        }
    };
    const auto variable = [&](const std::string& name) -> std::string {
        if (name == "?") {
            return std::to_string(context.last_status);
        }
        if (name == "$") {
            return std::to_string(context.pid);
        }
        if (name == "#") {
            return std::to_string(positional.empty() ? 0 : positional.size() - 1);
        }
        if (name == "@" || name == "*") {
            std::string joined;
            for (std::size_t i = 1; i < positional.size(); ++i) {
                joined += (i > 1 ? " " : "") + positional[i];
            }
            return joined;
        }
        if (name.size() == 1 && name.front() >= '0' && name.front() <= '9') {
            const std::size_t index = static_cast<std::size_t>(name.front() - '0');
            return index < positional.size() ? positional[index] : std::string();
        }
        if (const auto found = context.vars.find(name); found != context.vars.end()) {
            return found->second;
        }
        if (const auto found = context.env.find(name); found != context.env.end()) {
            return found->second;
        }
        if (name == "HOME") {
            return context.home();
        }
        if (name == "PWD") {
            return context.cwd;
        }
        if (name == "USER" || name == "LOGNAME") {
            return context.username;
        }
        if (name == "HOSTNAME") {
            return context.hostname;
        }
        return {};
    };
    const auto substitute = [&](const std::string& script, bool quoted) {
        CommandOutcome inner;
        const std::string saved_input = context.input;
        context.input.clear();
        (void)run_sh_script(context, script, positional, inner);
        context.input = saved_input;
        outcome.error += inner.error;
        outcome.urls.insert(outcome.urls.end(), inner.urls.begin(), inner.urls.end());
        while (!inner.output.empty() && inner.output.back() == '\n') {
            inner.output.pop_back();
        }
        append_expansion(inner.output, quoted);
    };
    // Expand one $... at `at`, advancing past it.
    const auto expand_dollar = [&](std::size_t& at, bool quoted) {
        if (at + 1 >= text.size()) {
            word += '$';
            ++at;
            return;
        }
        const char next = text[at + 1];
        if (next == '(') {
            std::size_t depth = 1;
            std::size_t end = at + 2;
            char inner_quote = 0;
            while (end < text.size() && depth > 0) {
                const char c = text[end];
                if (inner_quote != 0) {
                    if (c == inner_quote) {
                        inner_quote = 0;
                    }
                } else if (c == '\'' || c == '"') {
                    inner_quote = c;
                } else if (c == '(') {
                    ++depth;
                } else if (c == ')') {
                    --depth;
                }
                ++end;
            }
            const std::size_t close = depth == 0 ? end - 1 : text.size();
            substitute(text.substr(at + 2, close - (at + 2)), quoted);
            at = end;
            return;
        }
        if (next == '{') {
            const std::size_t close = text.find('}', at + 2);
            if (close == std::string::npos) {
                word += '$';
                ++at;
                return;
            }
            append_expansion(variable(text.substr(at + 2, close - at - 2)), quoted);
            at = close + 1;
            return;
        }
        if (std::isalnum(static_cast<unsigned char>(next)) != 0 || next == '_') {
            std::size_t end = at + 1;
            if (std::isdigit(static_cast<unsigned char>(next)) != 0) {
                ++end;  // $1 is one digit, $10 is ${1}0
            } else {
                while (end < text.size() &&
                       (std::isalnum(static_cast<unsigned char>(text[end])) != 0 ||
                        text[end] == '_')) {
                    ++end;
                }
            }
            append_expansion(variable(text.substr(at + 1, end - at - 1)), quoted);
            at = end;
            return;
        }
        if (std::string_view("@*#?$!-_").find(next) != std::string_view::npos) {
            append_expansion(variable(std::string(1, next)), quoted);
            at += 2;
            return;
        }
        word += '$';
        ++at;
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
                expand_dollar(at, true);
            } else if (c == '`') {
                const std::size_t close = text.find('`', at + 1);
                if (close == std::string::npos) {
                    word += c;
                    ++at;
                } else {
                    substitute(text.substr(at + 1, close - at - 1), true);
                    at = close + 1;
                }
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
            flush();
            ++at;
        } else if (c == '$') {
            expand_dollar(at, false);
        } else if (c == '`') {
            const std::size_t close = text.find('`', at + 1);
            if (close == std::string::npos) {
                word += c;
                in_word = true;
                ++at;
            } else {
                substitute(text.substr(at + 1, close - at - 1), false);
                at = close + 1;
            }
        } else if (c == '\\' && at + 1 < text.size()) {
            word += text[at + 1];
            in_word = true;
            at += 2;
        } else if (c == '|' || c == '>' || c == '<' ||
                   (std::isdigit(static_cast<unsigned char>(c)) != 0 && !in_word &&
                    at + 1 < text.size() && (text[at + 1] == '>' || text[at + 1] == '<'))) {
            flush();
            std::string oper;
            if (std::isdigit(static_cast<unsigned char>(c)) != 0) {
                oper += c;
                ++at;
            }
            oper += text[at++];
            if (at < text.size() && text[at] == oper.back() && oper.back() == '>') {
                oper += text[at++];
            }
            if (at < text.size() && text[at] == '&' && at + 1 < text.size() &&
                (std::isdigit(static_cast<unsigned char>(text[at + 1])) != 0 ||
                 text[at + 1] == '-')) {
                oper += text[at];
                oper += text[at + 1];
                at += 2;
            } else if (oper == ">" && at < text.size() && text[at] == '|') {
                ++at;  // >| is > here
            }
            words.push_back({oper, true});
        } else if (c == '&' && at + 1 < text.size() && text[at + 1] == '>') {
            flush();
            std::string oper = "&>";
            at += 2;
            if (at < text.size() && text[at] == '>') {
                oper += '>';
                ++at;
            }
            words.push_back({oper, true});
        } else {
            word += c;
            in_word = true;
            ++at;
        }
    }
    flush();
    return words;
}

/// Write redirected output where the script sent it, with the same
/// gate a shell redirection gets. /dev/null keeps nothing.
bool sh_redirect_write(ShellContext& context,
                       const std::string& target,
                       const std::string& content,
                       bool append,
                       CommandOutcome& outcome) {
    const std::string resolved = context.resolve(target);
    const std::string canonical = context.vfs.canonical(resolved, true).value_or(resolved);
    if (canonical == "/dev/null") {
        return true;
    }
    const VfsNode* existing = context.vfs.find(canonical);
    if (existing != nullptr && existing->is_directory) {
        outcome.error += "sh: " + target + ": Is a directory\n";
        return false;
    }
    if (!may_write(context, canonical)) {
        outcome.error += "sh: " + target + ": Permission denied\n";
        return false;
    }
    const bool written = existing != nullptr ? context.vfs.write_file(resolved, content, append) ==
                                                   Vfs::WriteResult::Ok
                                             : context.create_file(resolved, content);
    if (!written) {
        outcome.error += "sh: " + target + ": Permission denied\n";
        return false;
    }
    return true;
}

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
    if (program == "cd") {
        if (rest.empty() || context.vfs.find(context.resolve(rest.front())) == nullptr) {
            outcome.error += "sh: cd: " + (rest.empty() ? std::string() : rest.front()) +
                             ": No such file or directory\n";
            return false;
        }
        context.cwd = context.vfs.canonical(context.resolve(rest.front()), true)
                          .value_or(context.resolve(rest.front()));
        return true;
    }
    if (program == "cat") {
        if (exec_operands(rest).empty()) {
            outcome.output += context.input;
            return true;
        }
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
    if (program == "chown") {
        return find_exec_chown(context, rest, outcome);
    }
    if (program == "cp" || program == "mv") {
        return find_exec_copy_move(context, program, rest, outcome);
    }
    if (program == "touch") {
        return find_exec_touch(context, rest, outcome);
    }
    if (program == "rm") {
        return find_exec_rm(context, rest, exec_operands(rest), outcome);
    }
    if (program == "grep") {
        if (exec_operands(rest).size() <= 1) {
            // grep pattern with the pipe as its input.
            std::string pattern;
            for (const std::string& word : rest) {
                if (!word.starts_with('-')) {
                    pattern = word;
                    break;
                }
            }
            bool any = false;
            std::size_t start = 0;
            while (start < context.input.size()) {
                const std::size_t end = context.input.find('\n', start);
                const std::string line = context.input.substr(start, end - start);
                if (!pattern.empty() && line.find(pattern) != std::string::npos) {
                    outcome.output += line + "\n";
                    any = true;
                }
                if (end == std::string::npos) {
                    break;
                }
                start = end + 1;
            }
            return any;
        }
        return find_exec_grep(context, rest, exec_operands(rest), outcome);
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
    if (program == "sleep") {
        double total = 0.0;
        for (const std::string& word : rest) {
            char* end = nullptr;
            const double value = std::strtod(word.c_str(), &end);
            if (end == word.c_str() || value < 0) {
                outcome.error += "sleep: invalid time interval '" + word + "'\n";
                return false;
            }
            total += value;
        }
        // A staged sleep waits, capped the way the shell caps its own.
        std::this_thread::sleep_for(std::chrono::duration<double>(std::min(total, 5.0)));
        return true;
    }
    if (program == "sh" || program == "bash" || program == "dash") {
        return find_exec_sh(context, rest, outcome);
    }
    if (const auto ran = run_registered(context, argv, outcome)) {
        return *ran;
    }
    outcome.error += program + ": command not found\n";
    outcome.status = 127;
    return false;
}

/// One pipeline stage: its words, its redirections, and the input the
/// previous stage (or a < file) gives it. Output goes to the pipe, a
/// file, or the find outcome, as the redirections say.
bool run_sh_stage(ShellContext& context,
                  const std::vector<ShWord>& words,
                  const std::string& pipe_input,
                  bool to_pipe,
                  std::string& pipe_output,
                  CommandOutcome& outcome) {
    std::vector<std::string> argv;
    std::string stdin_file;
    std::string stdout_file;
    std::string stderr_file;
    bool stdout_append = false;
    bool stderr_append = false;
    bool stderr_to_stdout = false;
    bool stdout_to_stderr = false;
    for (std::size_t i = 0; i < words.size(); ++i) {
        if (!words[i].oper) {
            argv.push_back(words[i].text);
            continue;
        }
        const std::string& oper = words[i].text;
        const auto target = [&]() -> std::string {
            return i + 1 < words.size() && !words[i + 1].oper ? words[++i].text : std::string();
        };
        if (oper == "<" || oper == "0<") {
            stdin_file = target();
        } else if (oper == ">" || oper == "1>" || oper == ">>" || oper == "1>>") {
            stdout_file = target();
            stdout_append = oper.ends_with(">>");
        } else if (oper == "2>" || oper == "2>>") {
            stderr_file = target();
            stderr_append = oper.ends_with(">>");
        } else if (oper == "&>" || oper == "&>>") {
            stdout_file = stderr_file = target();
            stdout_append = stderr_append = oper.ends_with(">>");
        } else if (oper == "2>&1") {
            stderr_to_stdout = true;
        } else if (oper == ">&2" || oper == "1>&2") {
            stdout_to_stderr = true;
        }
        // >&1 and 2>&- and friends change nothing the staging shows.
    }
    std::string input = pipe_input;
    if (!stdin_file.empty()) {
        const VfsNode* node = context.vfs.find(context.resolve(stdin_file));
        if (node == nullptr || node->is_directory || !readable(context, stdin_file)) {
            outcome.error += "sh: " + stdin_file + ": " +
                             (node == nullptr ? "No such file or directory" : "Permission denied") +
                             "\n";
            return false;
        }
        input = node->content;
    }
    CommandOutcome stage;
    const std::string saved_input = context.input;
    context.input = input;
    const bool status = argv.empty() ? true : find_exec_simple(context, argv, stage);
    context.input = saved_input;
    outcome.urls.insert(outcome.urls.end(), stage.urls.begin(), stage.urls.end());
    if (stderr_to_stdout) {
        stage.output += stage.error;
        stage.error.clear();
    }
    if (stdout_to_stderr) {
        stage.error += stage.output;
        stage.output.clear();
    }
    bool ok = status;
    if (!stdout_file.empty()) {
        ok = sh_redirect_write(context, stdout_file, stage.output, stdout_append, outcome) && ok;
    } else if (to_pipe) {
        pipe_output = stage.output;
    } else {
        outcome.output += stage.output;
    }
    if (!stderr_file.empty()) {
        // The same file for both streams was truncated once, by the
        // stdout write above; stderr appends to it.
        const bool append = stderr_append || stderr_file == stdout_file;
        ok = sh_redirect_write(context, stderr_file, stage.error, append, outcome) && ok;
    } else {
        outcome.error += stage.error;
    }
    if (stage.status != 0 && outcome.status == 0) {
        outcome.status = stage.status;
    }
    return ok;
}

/// One `a | b | c` piece of a sh -c script.
bool run_sh_piece(ShellContext& context,
                  const std::string& piece,
                  const std::vector<std::string>& positional,
                  CommandOutcome& outcome) {
    const std::vector<ShWord> words = sh_words(context, piece, positional, outcome);
    std::vector<std::vector<ShWord>> stages{{}};
    for (const ShWord& word : words) {
        if (word.oper && word.text == "|") {
            stages.emplace_back();
        } else {
            stages.back().push_back(word);
        }
    }
    std::string pipe_input;
    bool status = true;
    for (std::size_t i = 0; i < stages.size(); ++i) {
        std::string pipe_output;
        status = run_sh_stage(
            context, stages[i], pipe_input, i + 1 < stages.size(), pipe_output, outcome);
        pipe_input = std::move(pipe_output);
    }
    return status;
}

bool run_sh_script(ShellContext& context,
                   const std::string& script,
                   const std::vector<std::string>& positional,
                   CommandOutcome& outcome) {
    bool status = true;
    std::size_t start = 0;
    std::string pending_op = ";";
    while (start <= script.size()) {
        std::size_t end = start;
        char quote = 0;
        int parens = 0;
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
            if (c == '(') {
                ++parens;
                ++end;
                continue;
            }
            if (c == ')' && parens > 0) {
                --parens;
                ++end;
                continue;
            }
            if (parens == 0 && (c == ';' || c == '\n')) {
                op = ";";
                break;
            }
            if (parens == 0 &&
                (script.compare(end, 2, "&&") == 0 || script.compare(end, 2, "||") == 0)) {
                op = script.substr(end, 2);
                break;
            }
            ++end;
        }
        const std::string piece = script.substr(start, end - start);
        const bool run =
            pending_op == ";" || (pending_op == "&&" && status) || (pending_op == "||" && !status);
        if (run && piece.find_first_not_of(" \t") != std::string::npos) {
            status = run_sh_piece(context, piece, positional, outcome);
            context.last_status = status ? 0 : 1;
        }
        if (end >= script.size()) {
            break;
        }
        pending_op = op;
        start = end + op.size();
    }
    return status;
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
    const ExecNesting nesting;
    if (!nesting.allowed) {
        outcome.error += "sh: cannot fork: Resource temporarily unavailable\n";
        return false;
    }
    const std::string script = rest[at + 1];
    std::vector<std::string> positional(rest.begin() + static_cast<std::ptrdiff_t>(at + 2),
                                        rest.end());
    if (positional.empty()) {
        positional.push_back("sh");
    }
    // A subshell's cd does not move the session.
    const std::string saved_cwd = context.cwd;
    const bool status = run_sh_script(context, script, positional, outcome);
    context.cwd = saved_cwd;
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
    // whoami, id, wget, curl and the rest of the registry answer the
    // same through -exec as they do typed, URLs captured included.
    if (const auto ran = run_registered(context, args, outcome)) {
        return *ran;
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

/// Which clock a time predicate reads: 0 access, 1 modify, 2 change.
int find_time_kind(const std::string& word) {
    if (word == "-atime" || word == "-amin" || word == "-anewer" || word == "-newerat") {
        return 0;
    }
    if (word == "-ctime" || word == "-cmin" || word == "-cnewer" || word == "-newerct") {
        return 2;
    }
    return 1;
}

/// A -newermt date: @epoch, YYYY-MM-DD with an optional time, or the
/// words now, today, yesterday and tomorrow. Nothing when the text is
/// none of those, as GNU find refuses it.
std::optional<std::int64_t> find_parse_date(const std::string& given) {
    if (given == "now" || given == "today") {
        return std::time(nullptr);
    }
    if (given == "yesterday") {
        return std::time(nullptr) - 86400;
    }
    if (given == "tomorrow") {
        return std::time(nullptr) + 86400;
    }
    if (given.starts_with('@')) {
        long long epoch = 0;
        const std::string_view digits = std::string_view(given).substr(1);
        const auto [end, failure] =
            std::from_chars(digits.data(), digits.data() + digits.size(), epoch);
        if (!digits.empty() && failure == std::errc{} && end == digits.data() + digits.size()) {
            return epoch;
        }
        return std::nullopt;
    }
    int year = 0;
    int month = 0;
    int day = 0;
    int hour = 0;
    int minute = 0;
    int second = 0;
    const int fields = std::sscanf(
        given.c_str(), "%4d-%2d-%2d %2d:%2d:%2d", &year, &month, &day, &hour, &minute, &second);
    if (fields < 3 || month < 1 || month > 12 || day < 1 || day > 31) {
        return std::nullopt;
    }
    std::tm parts{};
    parts.tm_year = year - 1900;
    parts.tm_mon = month - 1;
    parts.tm_mday = day;
    parts.tm_hour = hour;
    parts.tm_min = minute;
    parts.tm_sec = second;
    return ::timegm(&parts);
}

/// -printf's format over one item: the directives a probe reaches
/// for, with an optional width, and the escapes decoded.
std::string find_printf_format(ShellContext& context,
                               const FindItem& item,
                               const VfsNode& node,
                               const std::string& given) {
    const std::string format = decode_printf_escapes(given);
    std::string out;
    const std::string name = item.shown.substr(item.shown.find_last_of('/') + 1);
    const std::size_t slash = item.shown.find_last_of('/');
    const std::string head = slash == std::string::npos || slash == 0 ? (slash == 0 ? "/" : ".")
                                                                      : item.shown.substr(0, slash);
    for (std::size_t i = 0; i < format.size(); ++i) {
        if (format[i] != '%' || i + 1 >= format.size()) {
            out += format[i];
            continue;
        }
        ++i;
        bool left = false;
        if (format[i] == '-') {
            left = true;
            ++i;
        }
        std::size_t width = 0;
        while (i < format.size() && format[i] >= '0' && format[i] <= '9') {
            width = width * 10 + static_cast<std::size_t>(format[i++] - '0');
        }
        if (i >= format.size()) {
            break;
        }
        const char directive = format[i];
        std::string piece;
        switch (directive) {
            case '%':
                piece = "%";
                break;
            case 'p':
                piece = item.shown;
                break;
            case 'f':
                piece = name.empty() ? item.shown : name;
                break;
            case 'h':
                piece = head;
                break;
            case 'P':
                piece = item.shown;
                break;
            case 's':
                piece = std::to_string(node.size());
                break;
            case 'm':
                piece = std::format("{:o}", find_mode_bits(node) & 07777);
                break;
            case 'M': {
                std::string mode = node.mode;
                if (mode.size() < 10) {
                    mode = node.is_link()      ? "lrwxrwxrwx"
                           : node.is_directory ? "drwxr-xr-x"
                                               : "-rw-r--r--";
                }
                piece = mode;
                break;
            }
            case 'u':
                piece = node.owner;
                break;
            case 'g':
                piece = node.group;
                break;
            case 'U':
                piece = std::to_string(identity_for(node.owner, context.vfs).uid);
                break;
            case 'G':
                piece = std::to_string(group_id_of(context, node.group));
                break;
            case 'i':
                piece = std::to_string(node.inode);
                break;
            case 'n':
                piece = std::to_string(find_link_count(node));
                break;
            case 'd':
                piece = std::to_string(item.depth);
                break;
            case 'y':
                piece = node.is_link() ? "l" : node.is_directory ? "d" : "f";
                break;
            case 'l':
                piece = node.is_link() ? node.link_target : "";
                break;
            case 'T': {
                const char sub = i + 1 < format.size() ? format[++i] : '@';
                if (sub == '@') {
                    piece = std::to_string(stat_epoch(node)) + ".0000000000";
                } else {
                    piece = node.mtime;
                }
                break;
            }
            case 't':
                piece = node.mtime;
                break;
            default:
                piece = std::string("%") + directive;
                break;
        }
        if (piece.size() < width) {
            const std::string pad(width - piece.size(), ' ');
            piece = left ? piece + pad : pad + piece;
        }
        out += piece;
    }
    return out;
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

    static bool id_matches(long long id, const std::string& arg) {
        // The parser already refused anything that is not a number in
        // range; from_chars here keeps the evaluator throw-free anyway.
        const bool greater = arg.starts_with('+');
        const bool less = arg.starts_with('-');
        const std::string_view digits =
            greater || less ? std::string_view(arg).substr(1) : std::string_view(arg);
        long long wanted = 0;
        const auto [end, failure] =
            std::from_chars(digits.data(), digits.data() + digits.size(), wanted);
        if (failure != std::errc{} || end != digits.data() + digits.size()) {
            return false;
        }
        if (greater) {
            return id > wanted;
        }
        if (less) {
            return id < wanted;
        }
        return id == wanted;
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
            case Kind::Printf:
                outcome->output += find_printf_format(*context, *item, *node, expr.arg);
                return true;
            case Kind::Fprint:
            case Kind::Fprint0:
            case Kind::Fprintf:
            case Kind::Fls: {
                const auto opened = options->print_files.find(expr.arg);
                if (opened == options->print_files.end() || !opened->second) {
                    return false;
                }
                std::string text;
                if (expr.kind == Kind::Fprint) {
                    text = item->shown + "\n";
                } else if (expr.kind == Kind::Fprint0) {
                    text = item->shown + '\0';
                } else if (expr.kind == Kind::Fprintf) {
                    text = find_printf_format(*context, *item, *node, expr.arg2);
                } else {
                    text = find_ls_line(*item, *node);
                }
                (void)context->vfs.write_file(context->resolve(expr.arg), text, true);
                return true;
            }
            case Kind::Quit:
                options->quit = true;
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
                            // A batch is flushed when it fills, as
                            // ARG_MAX flushes the real one: the queue
                            // never holds every match of a wide walk.
                            if (paths.size() >= 256) {
                                std::vector<std::string> batch = std::move(paths);
                                paths.clear();
                                if (!find_exec_one(
                                        *context, expr.exec_argv, batch, true, *outcome) &&
                                    outcome->status == 0) {
                                    outcome->status = 1;
                                }
                            }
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

    bool run_leaf(const FindExpr& expr) {
        using Kind = FindExpr::Kind;
        switch (expr.kind) {
            case Kind::True:
                return true;
            case Kind::False:
                return false;
            case Kind::Not:
            case Kind::And:
            case Kind::Or:
            case Kind::Comma:
                return true;  // combinators are run()'s, never a leaf's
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
                return id_matches(group_id_of(*context, node->group), expr.arg);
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
                return find_size_matches(expr.arg, *node);
            case Kind::Time: {
                const std::int64_t then = stat_epoch_kind(*node, find_time_kind(expr.arg2));
                const std::int64_t unit = expr.arg2.ends_with("time") ? 86400 : 60;
                const std::int64_t age = (std::time(nullptr) - then) / unit;
                return id_matches(age, expr.arg);
            }
            case Kind::Newer: {
                std::optional<std::int64_t> reference;
                if (expr.arg2.starts_with("-newer") && expr.arg2.size() > 6) {
                    reference = find_parse_date(expr.arg);
                } else if (const VfsNode* ref = context->vfs.find(context->resolve(expr.arg))) {
                    reference = stat_epoch_kind(*ref, find_time_kind(expr.arg2));
                }
                return reference && stat_epoch_kind(*node, find_time_kind(expr.arg2)) > *reference;
            }
            case Kind::Regex: {
                if (!expr.compile_tried) {
                    expr.compile_tried = true;
                    try {
                        expr.compiled = std::make_shared<const Regex>(
                            "^(" + expr.arg + ")$", Regex::Flavor::Extended, expr.iname);
                    } catch (const RegexError&) {
                        expr.compiled = nullptr;
                    }
                }
                if (expr.compiled == nullptr) {
                    return false;
                }
                const Charge charge = [](std::size_t) { return true; };
                return expr.compiled->search(item->shown, 0, charge).has_value();
            }
            case Kind::Lname:
                return is_link && find_pattern_matches(expr.arg, node->link_target, expr.iname);
            case Kind::Samefile: {
                const VfsNode* ref = context->vfs.find_link(context->resolve(expr.arg));
                return ref != nullptr && ref->inode == node->inode;
            }
            case Kind::Inum:
                return id_matches(static_cast<long long>(node->inode), expr.arg);
            case Kind::Links:
                return id_matches(find_link_count(*node), expr.arg);
            case Kind::Empty:
                return is_dir ? node->children.empty() : node->size() == 0;
            case Kind::Readable:
                return may_read(*context, context->resolve(item->shown));
            case Kind::Writable:
                return may_write(*context, context->resolve(item->shown));
            case Kind::Executable: {
                const std::string real = context->vfs.canonical(context->resolve(item->shown), true)
                                             .value_or(context->resolve(item->shown));
                return may_execute(*context, real);
            }
            case Kind::Print:
            case Kind::Print0:
            case Kind::Ls:
            case Kind::Prune:
            case Kind::Delete:
            case Kind::Exec:
            case Kind::Printf:
            case Kind::Fprint:
            case Kind::Fprint0:
            case Kind::Fprintf:
            case Kind::Fls:
            case Kind::Quit:
                return run_action(expr);
        }
        return true;
    }

    /// The expression, evaluated on an explicit stack: a chain of a
    /// thousand -a/-o predicates is a left-deep tree, and recursing it
    /// per file visited is how a crafted line used to reach for the
    /// stack. Short-circuiting matches && and || exactly, so actions
    /// run (or not) as the real find runs them.
    bool run(const FindExpr& expr) {
        using Kind = FindExpr::Kind;

        struct Frame {
            const FindExpr* node;
            int stage = 0;  // 0 enter, 1 left done
            bool left = false;
        };

        std::vector<Frame> stack{{&expr, 0, false}};
        bool result = true;
        while (!stack.empty()) {
            Frame& frame = stack.back();
            const FindExpr& current = *frame.node;
            if (current.kind != Kind::Not && current.kind != Kind::And &&
                current.kind != Kind::Or && current.kind != Kind::Comma) {
                result = run_leaf(current);
                stack.pop_back();
                continue;
            }
            if (frame.stage == 0) {
                frame.stage = 1;
                stack.push_back({current.kids[0].get(), 0, false});
                continue;
            }
            if (current.kind == Kind::Not) {
                result = !result;
                stack.pop_back();
                continue;
            }
            if (frame.stage == 1) {
                frame.left = result;
                // The comma operator always runs its right side; the
                // result is the right side's, whatever the left said.
                const bool decided = current.kind == Kind::Comma
                                         ? false
                                         : (current.kind == Kind::And ? !result : result);
                if (decided) {
                    stack.pop_back();
                    continue;
                }
                frame.stage = 2;
                stack.push_back({current.kids[1].get(), 0, false});
                continue;
            }
            stack.pop_back();  // result already holds the right side
        }
        return result;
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
    // A slash after a file names nothing: the kernel answers
    // ENOTDIR, and find prints it before walking anywhere.
    if (root.size() > 1 && root.ends_with('/')) {
        const VfsNode* node = context.vfs.find(context.resolve(root));
        if (node != nullptr && !node->is_directory) {
            outcome.error += "find: '" + root + "': Not a directory\n";
            outcome.status = 1;
            return;
        }
    }
    std::vector<FindItem> pending{{root, 0}};
    while (!pending.empty() && !options.quit && visited < 20000 &&
           outcome.output.size() < limits::kMaxPipeBytes) {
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

/// What GNU find settles before the walk: a -user or -group naming
/// nobody, a -newer reference that is not there, a date it cannot
/// read, a regular expression that does not compile, and the
/// -fprint files opened and truncated through the write gate.
/// Returns the failure outcome when the walk must not start.
std::optional<CommandOutcome> find_prepare(ShellContext& context,
                                           FindOptions& options,
                                           CommandOutcome& outcome) {
    using Kind = FindExpr::Kind;
    std::vector<const FindExpr*> stack{options.expr.get()};
    while (!stack.empty()) {
        const FindExpr* node = stack.back();
        stack.pop_back();
        for (const FindExprPtr& kid : node->kids) {
            stack.push_back(kid.get());
        }
        const bool numeric =
            !node->arg.empty() && node->arg.find_first_not_of("0123456789") == std::string::npos;
        if (node->kind == Kind::User && !numeric) {
            const VfsNode* passwd = context.vfs.find("/etc/passwd");
            const bool known = passwd != nullptr &&
                               (passwd->content.starts_with(node->arg + ":") ||
                                passwd->content.find("\n" + node->arg + ":") != std::string::npos);
            if (!known) {
                return fail("find: '" + node->arg + "' is not the name of a known user\n", 1);
            }
        }
        if (node->kind == Kind::Group && !numeric) {
            const VfsNode* group = context.vfs.find("/etc/group");
            const bool known = group != nullptr &&
                               (group->content.starts_with(node->arg + ":") ||
                                group->content.find("\n" + node->arg + ":") != std::string::npos);
            if (!known) {
                return fail("find: '" + node->arg + "' is not the name of a known group\n", 1);
            }
        }
        if (node->kind == Kind::Newer && node->arg2.starts_with("-newer") &&
            node->arg2.size() > 6 && !find_parse_date(node->arg)) {
            return fail("find: I cannot figure out how to interpret '" + node->arg +
                            "' as a date or time\n",
                        1);
        }
        if ((node->kind == Kind::Newer && node->arg2.size() <= 6) || node->kind == Kind::Samefile) {
            if (context.vfs.find(context.resolve(node->arg)) == nullptr) {
                return fail("find: '" + node->arg + "': No such file or directory\n", 1);
            }
        }
        if (node->kind == Kind::Regex && !node->compile_tried) {
            node->compile_tried = true;
            try {
                node->compiled = std::make_shared<const Regex>(
                    "^(" + node->arg + ")$", Regex::Flavor::Extended, node->iname);
            } catch (const RegexError& error) {
                return fail(std::string("find: invalid regular expression: ") + error.what() + "\n",
                            1);
            }
        }
        if (node->kind == Kind::Fprint || node->kind == Kind::Fprint0 ||
            node->kind == Kind::Fprintf || node->kind == Kind::Fls) {
            if (options.print_files.contains(node->arg)) {
                continue;
            }
            const std::string resolved = context.resolve(node->arg);
            const std::string real = context.vfs.canonical(resolved, false).value_or(resolved);
            const std::string_view denial = write_denial(context, real);
            const bool existed = context.vfs.find_link(resolved) != nullptr;
            const bool opened = denial.empty() &&
                                context.vfs.write_file(resolved, "", false) == Vfs::WriteResult::Ok;
            if (opened && !existed) {
                stamp_created_owner(context, real);
            }
            if (!opened) {
                outcome.error +=
                    "find: '" + node->arg +
                    "': " + std::string(denial.empty() ? "No such file or directory" : denial) +
                    "\n";
                outcome.status = 1;
            }
            options.print_files[node->arg] = opened;
        }
    }
    // An open failure above is reported in the outcome and the walk
    // still runs, the way GNU find runs it.
    return std::nullopt;
}

CommandOutcome cmd_find(ShellContext& context, const std::vector<std::string>& argv) {
    FindOptions options;
    if (const auto failure = parse_find_args(argv, options)) {
        return *failure;
    }
    CommandOutcome outcome;
    if (const auto failure = find_prepare(context, options, outcome)) {
        return *failure;
    }
    std::size_t visited = 0;
    for (const std::string& root : options.roots) {
        if (options.quit) {
            break;
        }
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

std::int64_t stat_epoch(const VfsNode& node) {
    if (node.mtime_epoch != 0) {
        return node.mtime_epoch;
    }
    const std::time_t now = std::time(nullptr);
    std::tm today{};
    (void)::gmtime_r(&now, &today);
    const auto parsed =
        detail::parse_ls_mtime(node.mtime, today.tm_year + 1900, today.tm_mon + 1, today.tm_mday);
    if (!parsed) {
        return 1793610600;  // 2026-11-02 14:30:00 UTC
    }
    const auto& [year, month, day, hour, minute] = *parsed;
    std::tm parts{};
    parts.tm_year = year - 1900;
    parts.tm_mon = month - 1;
    parts.tm_mday = day;
    parts.tm_hour = hour;
    parts.tm_min = minute;
    return ::timegm(&parts);
}

/// Access and change trail modify by a little, the way a file that is
/// read and chmodded after it is written does; never past now.
std::int64_t stat_epoch_kind(const VfsNode& node, int kind) {
    const std::int64_t modify = stat_epoch(node);
    if (kind == 1) {
        return modify;
    }
    const std::uint64_t hash = node.inode * 2654435761ULL;
    const std::int64_t delta = kind == 0 ? static_cast<std::int64_t>(hash % 86400U) + 3600
                                         : static_cast<std::int64_t>((hash >> 16U) % 3600U) + 60;
    const std::int64_t now = std::time(nullptr);
    return std::min(modify + delta, now);
}

std::string stat_time(const ShellContext& context, const VfsNode& node, int kind = 1) {
    const bool busybox = context.persona == Persona::Busybox;
    const std::int64_t offset = busybox ? 8 * 3600 : 0;
    const char* zone = busybox ? "+0800" : "+0000";
    const std::time_t local = stat_epoch_kind(node, kind) + offset;
    std::tm parts{};
    if (::gmtime_r(&local, &parts) == nullptr) {
        return "1970-01-01 00:00:00.000000000 +0000";
    }
    const unsigned nanos = static_cast<unsigned>(
        (node.inode * 2654435761ULL + static_cast<std::uint64_t>(kind) * 7919U) % 1000000000U);
    return std::format("{:04d}-{:02d}-{:02d} {:02d}:{:02d}:{:02d}.{:09d} {}",
                       parts.tm_year + 1900,
                       parts.tm_mon + 1,
                       parts.tm_mday,
                       parts.tm_hour,
                       parts.tm_min,
                       parts.tm_sec,
                       nanos,
                       zone);
}

std::string display_mode(const VfsNode& node) {
    if (node.mode.size() < 10) {
        return node.is_directory ? "drwxr-xr-x" : "-rw-r--r--";
    }
    return node.mode;
}

int mode_value(const VfsNode& node) {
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
    // S and T are the special bit without execute; only r, w and
    // x/s/t carry permission bits.
    for (int triplet = 0; triplet < 3; ++triplet) {
        const std::size_t at = 1 + static_cast<std::size_t>(triplet) * 3;
        int bits = 0;
        if (mode[at] == 'r') {
            bits += 4;
        }
        if (mode[at + 1] == 'w') {
            bits += 2;
        }
        if (mode[at + 2] == 'x' || mode[at + 2] == 's' || mode[at + 2] == 't') {
            bits += 1;
        }
        value += bits << (6 - triplet * 3);
    }
    return value;
}

std::string mode_octal(const VfsNode& node) {
    return std::format("{:o}", mode_value(node));
}

struct StatArgs {
    std::string format;
    std::vector<std::string> files;
    bool dereference = false;
    bool filesystem = false;
    bool terse = false;
    std::string error;
};

StatArgs parse_stat_args(const std::vector<std::string>& argv, bool busybox) {
    StatArgs args;
    for (std::size_t i = 1; i < argv.size(); ++i) {
        const std::string& word = argv[i];
        if ((word == "-c" || word == "--format") && i + 1 < argv.size()) {
            args.format = argv[++i];
        } else if (word.starts_with("--format=")) {
            args.format = word.substr(9);
        } else if (word == "-L" || word == "--dereference") {
            args.dereference = true;
        } else if (word == "-f" || word == "--file-system") {
            args.filesystem = true;
        } else if (word == "-t" || word == "--terse") {
            args.terse = true;
        } else if (word == "--help") {
            args.error = "help";
        } else if (word.size() > 1 && word[0] == '-' && word[1] != '-') {
            for (std::size_t j = 1; j < word.size(); ++j) {
                const char flag = word[j];
                if (flag == 'L') {
                    args.dereference = true;
                } else if (flag == 'f') {
                    args.filesystem = true;
                } else if (flag == 't') {
                    args.terse = true;
                } else if (flag == 'c' && j + 1 < word.size()) {
                    args.format = word.substr(j + 1);
                    break;
                } else if (flag == 'c' && i + 1 < argv.size()) {
                    args.format = argv[++i];
                    break;
                } else if (args.error.empty()) {
                    args.error = busybox ? "stat: invalid option -- '" + std::string(1, flag) +
                                               "'\nUsage: stat [-lt] FILE...\n"
                                         : "stat: invalid option -- '" + std::string(1, flag) +
                                               "'\nTry 'stat --help' for more information.\n";
                }
            }
        } else if (!word.starts_with('-')) {
            args.files.push_back(word);
        } else if (args.error.empty()) {
            args.error = "stat: unrecognized option '" + word +
                         "'\nTry 'stat --help' for more information.\n";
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
    if (shown.mode.starts_with('p')) {
        return "fifo";
    }
    if (shown.mode.starts_with('s')) {
        return "socket";
    }
    return "regular file";
}

int stat_raw_mode(const VfsNode& shown) {
    const int type = shown.is_link()               ? 0120000
                     : shown.is_directory          ? 0040000
                     : shown.mode.starts_with('c') ? 0020000
                     : shown.mode.starts_with('b') ? 0060000
                     : shown.mode.starts_with('p') ? 0010000
                     : shown.mode.starts_with('s') ? 0140000
                                                   : 0100000;
    return type + mode_value(shown);
}

std::string stat_format_line(const ShellContext& context,
                             const std::string& format,
                             const std::string& file,
                             const VfsNode& shown,
                             const std::string& mode,
                             const std::string& kind,
                             const Identity& owner,
                             long long gid,
                             std::size_t links) {
    const std::size_t blocks = (shown.size() + 511) / 512 * 8;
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
            case 'N':
                line += "'" + file + "'";
                if (shown.is_link()) {
                    line += " -> '" + shown.link_target + "'";
                }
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
                line += std::to_string(gid);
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
            case 'x':
                line += stat_time(context, shown, 0);
                break;
            case 'y':
                line += stat_time(context, shown, 1);
                break;
            case 'z':
                line += stat_time(context, shown, 2);
                break;
            case 'w':
                line += "-";
                break;
            case 'X':
                line += std::to_string(stat_epoch_kind(shown, 0));
                break;
            case 'Y':
                line += std::to_string(stat_epoch_kind(shown, 1));
                break;
            case 'Z':
                line += std::to_string(stat_epoch_kind(shown, 2));
                break;
            case 'W':
                line += "0";
                break;
            case 'b':
                line += std::to_string(blocks);
                break;
            case 'B':
                line += "512";
                break;
            case 'o':
                line += "4096";
                break;
            case 'd':
                line += "2049";
                break;
            case 'D':
                line += "801";
                break;
            case 'f':
                line += std::format("{:x}", stat_raw_mode(shown));
                break;
            case 't':
            case 'T':
                line += "0";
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
                               long long gid,
                               std::size_t links) {
    const bool busybox = context.persona == Persona::Busybox;
    const std::size_t blocks = (shown.size() + 511) / 512 * 8;
    std::string out = std::format(
        "  File: {}{}{}\n"
        "  Size: {:<10} Blocks: {:<10} IO Block: 4096   {}\n"
        "Device: 801h/2049d\tInode: {:<10} Links: {}\n"
        "Access: ({:04o}/{})  Uid: ({:5}/ {:>8})   Gid: ({:5}/ {:>8})\n"
        "Access: {}\nModify: {}\nChange: {}\n",
        busybox ? "'" : "",
        file,
        busybox ? "'" + (shown.is_link() ? " -> '" + shown.link_target + "'" : "")
                : (shown.is_link() ? " -> " + shown.link_target : ""),
        shown.size(),
        blocks,
        kind,
        shown.inode,
        links,
        mode_value(shown),
        mode,
        owner.uid,
        shown.owner,
        gid,
        shown.group,
        stat_time(context, shown, 0),
        stat_time(context, shown, 1),
        stat_time(context, shown, 2));
    if (!busybox) {
        out += " Birth: -\n";
    }
    return out;
}

void stat_one(ShellContext& context,
              const std::string& file,
              const StatArgs& args,
              CommandOutcome& outcome) {
    const bool busybox = context.persona == Persona::Busybox;
    const VfsNode* link = context.vfs.find_link(context.resolve(file));
    const VfsNode* node = context.find(file);
    if (link == nullptr || (args.dereference && node == nullptr)) {
        outcome.error += std::string(busybox ? "stat: can't stat '" : "stat: cannot statx '") +
                         file + "': " + context.missing_reason(file) + "\n";
        outcome.status = 1;
        return;
    }
    const VfsNode& shown = args.dereference && node != nullptr ? *node : *link;
    if (args.filesystem) {
        outcome.output += std::format(
            "  File: \"{}\"\n"
            "    ID: 0        Namelen: 255     Type: ext2/ext3\n"
            "Block size: 4096       Fundamental block size: 4096\n"
            "Blocks: Total: 20642048   Free: 11248320   Available: 10190848\n"
            "Inodes: Total: 5242880    Free: 4912384\n",
            file);
        return;
    }
    const std::string kind = stat_kind(shown);
    const std::string mode = display_mode(shown);
    const Identity owner = identity_for(shown.owner, context.vfs);
    const long long gid = group_id_of(context, shown.group);
    std::size_t links = 1;
    if (shown.is_directory) {
        links = 2;
        for (const auto& [name, child] : shown.children) {
            if (child.is_directory) {
                ++links;
            }
        }
    }
    if (args.terse) {
        outcome.output += stat_format_line(context,
                                           "%n %s %b %f %u %g %D %i %h %t %T %X %Y %Z %W %o",
                                           file,
                                           shown,
                                           mode,
                                           kind,
                                           owner,
                                           gid,
                                           links) +
                          "\n";
    } else if (!args.format.empty()) {
        outcome.output +=
            stat_format_line(context, args.format, file, shown, mode, kind, owner, gid, links) +
            "\n";
    } else {
        outcome.output += stat_default_block(context, file, shown, mode, kind, owner, gid, links);
    }
}

CommandOutcome cmd_stat(ShellContext& context, const std::vector<std::string>& argv) {
    const bool busybox = context.persona == Persona::Busybox;
    const StatArgs args = parse_stat_args(argv, busybox);
    if (args.error == "help" && busybox) {
        return ok("Usage: stat [-lt] FILE...\n");
    }
    if (args.error == "help") {
        return ok(
            "Usage: stat [OPTION]... FILE...\n"
            "Display file or file system status.\n\n"
            "  -L, --dereference     follow links\n"
            "  -f, --file-system     display file system status instead of file status\n"
            "  -c  --format=FORMAT   use the specified FORMAT instead of the default\n"
            "  -t, --terse           print the information in terse form\n"
            "      --help            display this help and exit\n");
    }
    if (!args.error.empty()) {
        return fail(args.error, 1);
    }
    if (args.files.empty()) {
        return fail(busybox ? "Usage: stat [-lt] FILE...\n"
                            : "stat: missing operand\nTry 'stat --help' for more information.\n",
                    1);
    }
    CommandOutcome outcome;
    for (const std::string& file : args.files) {
        stat_one(context, file, args, outcome);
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
