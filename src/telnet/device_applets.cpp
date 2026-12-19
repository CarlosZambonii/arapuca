// The camera's applets that walk its files and its mounts: rmdir, du, find
// and mount, and the two daemons rcS and inittab start, init and telnetd.
// The words are BusyBox 1.19.4's, so a bot that runs `find / -name "*.sh"`,
// `mount -o remount,rw /` or `telnetd -p 4444 -l /bin/sh` reads back what
// the firmware prints.
#include <arapuca/core/limits.hpp>
#include <arapuca/ssh/pattern.hpp>
#include <arapuca/telnet/busybox.hpp>
#include <arapuca/telnet/device.hpp>
#include <arapuca/util/scoped_counter.hpp>

#include <algorithm>
#include <array>
#include <cctype>
#include <charconv>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <format>
#include <iterator>
#include <optional>
#include <span>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace arapuca::telnet {

using ssh::CommandOutcome;
using ssh::CommandRegistry;
using ssh::ShellContext;
using ssh::VfsNode;

namespace {

/// How many files one du or find looks at, at most: the tree is a few
/// hundred, so this stops only a walk that loops through -follow.
constexpr std::size_t kMostVisits = 20000;
/// How deep ( and ! may nest in a find expression.
constexpr std::size_t kMostNesting = 256;

CommandOutcome outcome_of(std::string out, std::string err, int status) {
    CommandOutcome outcome;
    outcome.output = std::move(out);
    outcome.error = std::move(err);
    outcome.status = status;
    return outcome;
}

/// BusyBox's concat_path_file: one slash between the two, however the
/// directory ends.
std::string join_path(std::string_view dir, std::string_view name) {
    std::string out(dir);
    if (!out.ends_with('/')) {
        out += '/';
    }
    out += name;
    return out;
}

/// POSIX dirname: "a/b" gives "a", "a" gives ".", "/a" gives "/".
std::string dir_name(std::string_view path) {
    while (path.size() > 1 && path.ends_with('/')) {
        path.remove_suffix(1);
    }
    const auto slash = path.rfind('/');
    if (slash == std::string_view::npos) {
        return ".";
    }
    path = path.substr(0, slash);
    while (path.size() > 1 && path.ends_with('/')) {
        path.remove_suffix(1);
    }
    return path.empty() ? "/" : std::string(path);
}

std::string_view base_name(std::string_view path) {
    if (path.size() > 1 && path.ends_with('/')) {
        path.remove_suffix(1);
    }
    const auto slash = path.rfind('/');
    return slash == std::string_view::npos || path.size() == 1 ? path : path.substr(slash + 1);
}

std::vector<std::string_view> words_of(std::string_view line) {
    std::vector<std::string_view> out;
    std::size_t i = 0;
    while (i < line.size()) {
        while (i < line.size() && (line[i] == ' ' || line[i] == '\t')) {
            ++i;
        }
        const std::size_t start = i;
        while (i < line.size() && line[i] != ' ' && line[i] != '\t') {
            ++i;
        }
        if (i > start) {
            out.push_back(line.substr(start, i - start));
        }
    }
    return out;
}

std::vector<std::string_view> lines_of(std::string_view text) {
    std::vector<std::string_view> out;
    std::size_t start = 0;
    while (start < text.size()) {
        auto end = text.find('\n', start);
        if (end == std::string_view::npos) {
            end = text.size();
        }
        out.push_back(text.substr(start, end - start));
        start = end + 1;
    }
    return out;
}

std::string file_text(const ShellContext& context, std::string_view path) {
    const VfsNode* node = context.vfs.find(path);
    return node == nullptr ? std::string() : node->content;
}

std::string canonical(const ShellContext& context, const std::string& path) {
    return context.vfs.canonical(path, true).value_or(path);
}

/// One line of /proc/mounts.
struct MountEntry {
    std::string device;
    std::string dir;
    std::string type;
    std::string options;
};

std::string unescape_mount_name(std::string_view value) {
    std::string name;
    for (std::size_t i = 0; i < value.size(); ++i) {
        if (value[i] == '\\' && i + 3 < value.size()) {
            const auto escaped = value.substr(i + 1, 3);
            char decoded = '\0';
            if (escaped == "040") {
                decoded = ' ';
            } else if (escaped == "011") {
                decoded = '\t';
            } else if (escaped == "012") {
                decoded = '\n';
            } else if (escaped == "134") {
                decoded = '\\';
            }
            if (decoded != '\0') {
                name += decoded;
                i += 3;
                continue;
            }
        }
        name += value[i];
    }
    return name;
}

std::vector<MountEntry> mount_table(const ShellContext& context) {
    std::vector<MountEntry> out;
    const std::string text = file_text(context, "/proc/mounts");
    for (const auto line : lines_of(text)) {
        const auto words = words_of(line);
        if (words.size() >= 4) {
            out.push_back({unescape_mount_name(words[0]),
                           unescape_mount_name(words[1]),
                           std::string(words[2]),
                           std::string(words[3])});
        }
    }
    return out;
}

bool is_mount_point(const ShellContext& context, std::string_view path) {
    const auto table = mount_table(context);
    return std::ranges::any_of(table, [&](const MountEntry& entry) { return entry.dir == path; });
}

/// The file systems whose files the kernel makes up as they are read:
/// they take no blocks.
bool is_virtual(std::string_view path) {
    const auto under = [&](std::string_view dir) {
        return path == dir ||
               (path.starts_with(dir) && path.size() > dir.size() && path[dir.size()] == '/');
    };
    return under("/proc") || under("/sys");
}

std::optional<unsigned long long> parse_number(std::string_view text) {
    unsigned long long value = 0;
    const auto* end = text.data() + text.size();
    const auto [ptr, ec] = std::from_chars(text.data(), end, value);
    if (ec != std::errc() || ptr != end || text.empty()) {
        return std::nullopt;
    }
    return value;
}

/// The value of an option that takes one: the rest of the word, or the
/// next word. Empty when there is none.
std::optional<std::string> option_value(const std::vector<std::string>& argv,
                                        std::size_t& i,
                                        std::size_t& at) {
    const std::string& word = argv[i];
    if (at + 1 < word.size()) {
        std::string value = word.substr(at + 1);
        at = word.size();
        return value;
    }
    at = word.size();
    if (i + 1 < argv.size()) {
        ++i;
        return argv[i];
    }
    return std::nullopt;
}

// ---------------------------------------------------------------------------
// rmdir

/// Why rmdir(2) fails on `path`, as strerror words, or empty when it
/// removed the directory.
std::string remove_directory(ShellContext& context, std::string_view operand) {
    if (operand.empty()) {
        return "No such file or directory";
    }
    // rmdir(2) refuses a path whose last part is "."; ".." is not empty.
    std::string_view last = operand;
    while (last.size() > 1 && last.ends_with('/')) {
        last.remove_suffix(1);
    }
    last = last.substr(last.rfind('/') == std::string_view::npos ? 0 : last.rfind('/') + 1);
    if (last == ".") {
        return "Invalid argument";
    }
    if (last == "..") {
        return "Directory not empty";
    }
    const std::string path = context.resolve(operand);
    const VfsNode* node = context.vfs.find_link(path);
    if (node == nullptr) {
        return context.missing_reason(operand);
    }
    if (!node->is_directory || node->is_link()) {
        return "Not a directory";
    }
    const std::string real = canonical(context, path);
    if (real == "/" || is_mount_point(context, real)) {
        return "Device or resource busy";
    }
    if (!node->children.empty()) {
        return "Directory not empty";
    }
    const std::string parent = canonical(context, dir_name(real));
    if (const auto denial = ssh::write_denial(context, parent); !denial.empty()) {
        return std::string(denial);
    }
    if (ssh::is_private(context, parent)) {
        return "Permission denied";
    }
    if (context.vfs.remove(real) != ssh::Vfs::RemoveResult::Ok) {
        return "Operation not permitted";
    }
    return {};
}

CommandOutcome cmd_rmdir(ShellContext& context, const std::vector<std::string>& argv) {
    bool parents = false;
    std::vector<std::string> operands;
    bool only_operands = false;
    for (std::size_t i = 1; i < argv.size(); ++i) {
        if (!only_operands && argv[i] == "--") {
            only_operands = true;
        } else if (!only_operands && argv[i].size() > 1 && argv[i][0] == '-') {
            parents = true;  // -p is the only option there is
        } else {
            operands.push_back(argv[i]);
        }
    }
    std::string err;
    int status = 0;
    for (const auto& operand : operands) {
        std::string path = operand;
        while (true) {
            if (const std::string reason = remove_directory(context, path); !reason.empty()) {
                err += std::format("rmdir: '{}': {}\n", path, reason);
                status = 1;
                break;
            }
            if (!parents) {
                break;
            }
            path = dir_name(path);
            if (path == ".") {
                break;
            }
        }
    }
    return outcome_of({}, std::move(err), status);
}

// ---------------------------------------------------------------------------
// du

struct DuOptions {
    bool all = false;
    bool total = false;
    bool follow = false;
    /// 0 for -h's suffixes, else the unit in bytes.
    std::uint64_t unit = 1024;
    std::size_t max_depth = static_cast<std::size_t>(-1);
};

struct DuWalk {
    DuWalk(ShellContext& session, const DuOptions& chosen) : context(&session), options(&chosen) {}

    ShellContext* context;
    const DuOptions* options;
    std::string out;
    std::string err;
    int status = 0;
    std::size_t visited = 0;
    /// Why the walk stopped at the cap, empty when it ran to the end.
    std::string truncated;
};

/// make_human_readable_str(blocks, 512, unit).
std::string du_size(std::uint64_t blocks, std::uint64_t unit) {
    if (blocks == 0) {
        return "0";
    }
    std::uint64_t value = blocks * 512;
    if (unit != 0) {
        return std::to_string((value + unit / 2) / unit);
    }
    static constexpr std::string_view kUnits = "KMGTPE";
    std::size_t step = 0;
    unsigned fraction = 0;
    bool scaled = false;
    while (value >= 1024 && step < kUnits.size()) {
        fraction = static_cast<unsigned>(((value % 1024) * 10 + 512) / 1024);
        value /= 1024;
        ++step;
        scaled = true;
    }
    if (fraction >= 10) {
        ++value;
        fraction = 0;
    }
    if (!scaled) {
        return std::to_string(value);
    }
    return std::format("{}.{}{}", value, fraction, kUnits.at(step - 1));
}

/// st_blocks of one node: whole KiB of its bytes, none for a directory, a
/// link or a file the kernel makes up.
std::uint64_t blocks_of(const VfsNode& node, std::string_view path) {
    if (node.is_directory || node.is_link() || is_virtual(path)) {
        return 0;
    }
    return (std::uint64_t{node.size()} + 1023) / 1024 * 2;
}

// NOLINTBEGIN(misc-no-recursion): one call per directory level, and du stops
// at Vfs::kMaxDepth levels.
std::uint64_t du_walk(DuWalk& walk, const std::string& shown, std::size_t depth) {
    if (depth > ssh::Vfs::kMaxDepth) {
        return 0;
    }
    if (++walk.visited > kMostVisits || walk.out.size() > limits::kMaxPipeBytes) {
        // The cap is a limit of the fake pipe, not of du: stopping here
        // without saying so would silently undercount, so the walk
        // remembers why it stopped and cmd_du reports it.
        if (walk.truncated.empty()) {
            walk.truncated = walk.visited > kMostVisits ? "too many entries" : "too much output";
        }
        return 0;
    }
    const std::string path = walk.context->resolve(shown);
    const VfsNode* node =
        walk.options->follow ? walk.context->vfs.find(path) : walk.context->vfs.find_link(path);
    if (node == nullptr) {
        walk.err += std::format("du: {}: {}\n", shown, walk.context->missing_reason(shown));
        walk.status = 1;
        return 0;
    }
    const std::string real = canonical(*walk.context, path);
    std::uint64_t sum = blocks_of(*node, real);
    if (node->is_directory && !node->is_link()) {
        if (ssh::is_private(*walk.context, real)) {
            walk.err += std::format("du: can't open '{}': Permission denied\n", shown);
            walk.status = 1;
            return sum;
        }
        for (const auto& name : walk.context->vfs.list(real)) {
            sum += du_walk(walk, join_path(shown, name), depth + 1);
        }
    } else if (!walk.options->all && depth != 0) {
        return sum;
    }
    if (depth <= walk.options->max_depth) {
        walk.out += std::format("{}\t{}\n", du_size(sum, walk.options->unit), shown);
    }
    return sum;
}

// NOLINTEND(misc-no-recursion)

/// One letter of du's options; false when it ends the word, as -d does.
bool du_letter(DuOptions& options, char letter) {
    switch (letter) {
        case 'a':
            options.all = true;
            break;
        case 'c':
            options.total = true;
            break;
        case 'L':
        case 'H':
            options.follow = true;
            break;
        case 's':
            options.max_depth = 0;
            break;
        case 'h':
            options.unit = 0;
            break;
        case 'm':
            options.unit = std::uint64_t{1024} * 1024;
            break;
        case 'k':
            options.unit = 1024;
            break;
        default:
            break;
    }
    return letter != 'd';
}

CommandOutcome cmd_du(ShellContext& context, const std::vector<std::string>& argv) {
    DuOptions options;
    std::vector<std::string> operands;
    for (std::size_t i = 1; i < argv.size(); ++i) {
        const std::string& word = argv[i];
        if (word.size() < 2 || word[0] != '-') {
            operands.push_back(word);
            continue;
        }
        for (std::size_t at = 1; at < word.size(); ++at) {
            if (du_letter(options, word[at])) {
                continue;
            }
            const auto value = option_value(argv, i, at);
            const auto depth = value ? parse_number(*value) : std::nullopt;
            if (!depth) {
                return outcome_of(
                    {}, std::format("du: invalid number '{}'\n", value.value_or("")), 1);
            }
            options.max_depth = static_cast<std::size_t>(*depth);
            break;
        }
    }
    if (operands.empty()) {
        operands.emplace_back(".");
    }
    DuWalk walk(context, options);
    std::uint64_t total = 0;
    for (const auto& operand : operands) {
        total += du_walk(walk, operand, 0);
    }
    if (options.total) {
        walk.out += std::format("{}\ttotal\n", du_size(total, options.unit));
    }
    if (!walk.truncated.empty()) {
        walk.err += std::format("du: output truncated: {}\n", walk.truncated);
        walk.status = 1;
    }
    return outcome_of(std::move(walk.out), std::move(walk.err), walk.status);
}

// ---------------------------------------------------------------------------
// find

/// What makes find stop before it walks: its message, and whether the
/// usage follows it.
struct FindError : std::runtime_error {
    bool usage;

    FindError(const std::string& message, bool show_usage)
        : std::runtime_error(message), usage(show_usage) {}
};

enum class Primary : std::uint8_t {
    True,
    Name,
    IName,
    Path,
    IPath,
    Type,
    Perm,
    Size,
    Mtime,
    User,
    Group,
    Links,
    Print,
    Print0,
    Prune,
    Delete,
    Never,
};

struct FindExpr {
    enum class Kind : std::uint8_t { Or, And, Not, Leaf };
    Kind kind = Kind::Leaf;
    std::vector<FindExpr> parts;
    Primary primary = Primary::True;
    std::string argument;
    char sign = 0;  ///< '+', '-' or 0 for -perm, -size, -mtime, -links
    std::uint64_t number = 0;
    std::uint64_t unit = 1;
    bool minutes = false;  ///< -mmin, where -mtime counts days
};

struct FindOptions {
    bool follow = false;
    bool follow_operands = false;
    bool xdev = false;
    bool depth_first = false;
    std::size_t max_depth = static_cast<std::size_t>(-1);
    std::size_t min_depth = 0;
    /// No action was given, so every match is printed.
    bool print = true;
};

/// The primaries that take one argument, and what each becomes.
constexpr std::array<std::pair<std::string_view, Primary>, 13> kWithArgument = {{
    {"-name", Primary::Name},
    {"-iname", Primary::IName},
    {"-path", Primary::Path},
    {"-ipath", Primary::IPath},
    {"-regex", Primary::Never},
    {"-type", Primary::Type},
    {"-perm", Primary::Perm},
    {"-mtime", Primary::Mtime},
    {"-mmin", Primary::Mtime},
    {"-newer", Primary::Never},
    {"-inum", Primary::Never},
    {"-user", Primary::User},
    {"-group", Primary::Group},
}};

FindExpr branch(FindExpr::Kind kind) {
    FindExpr expr;
    expr.kind = kind;
    return expr;
}

/// The bits a run of letters from `letters` names, each letter giving the
/// bits at its place in `bits`; `at` moves past the run.
template<std::size_t N>
unsigned letter_bits(std::string_view text,
                     std::size_t& at,
                     std::string_view letters,
                     const std::array<unsigned, N>& bits) {
    unsigned out = 0;
    for (; at < text.size() && letters.find(text[at]) != std::string_view::npos; ++at) {
        out |= bits.at(letters.find(text[at]));
    }
    return out;
}

/// One clause of a symbolic mode, such as u+s or go=rx, applied to `mode`;
/// nothing when it is not one.
std::optional<unsigned> apply_clause(std::string_view text, std::size_t& at, unsigned mode) {
    static constexpr std::array<unsigned, 4> kWho = {04700, 02070, 01007, 07777};
    static constexpr std::array<unsigned, 5> kBits = {0444, 0222, 0111, 06000, 01000};
    unsigned who = letter_bits(text, at, "ugoa", kWho);
    if (who == 0) {
        who = 07777;
    }
    constexpr std::string_view kOps = "+-=";
    if (at == text.size() || kOps.find(text[at]) == std::string_view::npos) {
        return std::nullopt;
    }
    while (at < text.size() && kOps.find(text[at]) != std::string_view::npos) {
        const char op = text[at++];
        const unsigned bits = letter_bits(text, at, "rwxst", kBits) & who;
        if (op == '+') {
            mode |= bits;
        } else if (op == '-') {
            mode &= ~bits;
        } else {
            mode = (mode & ~who) | bits;
        }
    }
    return mode;
}

/// bb_parse_mode() from no bits: octal, or symbolic such as u=rwx,g+s.
std::optional<unsigned> parse_mode(std::string_view text) {
    if (text.empty()) {
        return std::nullopt;
    }
    if (std::ranges::all_of(text, [](char c) { return c >= '0' && c <= '7'; })) {
        unsigned value = 0;
        const auto [ptr, ec] = std::from_chars(text.data(), text.data() + text.size(), value, 8);
        if (ec != std::errc() || value > 07777U) {
            return std::nullopt;
        }
        return value;
    }
    unsigned mode = 0;
    std::size_t at = 0;
    while (true) {
        const auto applied = apply_clause(text, at, mode);
        if (!applied) {
            return std::nullopt;
        }
        mode = *applied;
        if (at == text.size()) {
            return mode;
        }
        if (text[at] != ',') {
            return std::nullopt;
        }
        ++at;
    }
}

class FindParser {
public:
    FindParser(const std::vector<std::string>& words, FindOptions& options)
        : words_(&words), options_(&options) {}

    FindExpr parse() {
        if (at_ == words_->size()) {
            return {};
        }
        FindExpr expr = parse_or();
        if (at_ != words_->size()) {
            throw FindError(std::format("unrecognized: {}", (*words_)[at_]), true);
        }
        return expr;
    }

private:
    const std::vector<std::string>* words_;
    FindOptions* options_;
    std::size_t at_ = 0;
    std::size_t nesting_ = 0;

    [[nodiscard]] bool next_is(std::string_view word) const {
        return at_ < words_->size() && (*words_)[at_] == word;
    }

    // NOLINTBEGIN(misc-no-recursion): each ( and ! goes one level deeper, and
    // parse_unary stops at kMostNesting levels.
    FindExpr parse_or() {
        FindExpr left = parse_and();
        while (next_is("-o") || next_is("-or")) {
            ++at_;
            FindExpr either = branch(FindExpr::Kind::Or);
            either.parts.push_back(std::move(left));
            either.parts.push_back(parse_and());
            left = std::move(either);
        }
        return left;
    }

    FindExpr parse_and() {
        FindExpr left = parse_unary();
        while (at_ < words_->size() && !next_is("-o") && !next_is("-or") && !next_is(")")) {
            if (next_is("-a") || next_is("-and")) {
                ++at_;
            }
            FindExpr both = branch(FindExpr::Kind::And);
            both.parts.push_back(std::move(left));
            both.parts.push_back(parse_unary());
            left = std::move(both);
        }
        return left;
    }

    FindExpr parse_unary() {
        const util::ScopedCounter nested(nesting_);
        if (nesting_ > kMostNesting) {
            throw FindError("expression nests too deeply", false);
        }
        if (at_ == words_->size()) {
            return {};  // a trailing ! or -o: BusyBox reads nothing as true
        }
        if (next_is("-o") || next_is("-or")) {
            return {};  // nothing before -o is true too
        }
        if (next_is("!") || next_is("-not")) {
            ++at_;
            if (at_ == words_->size()) {
                return {};  // BusyBox drops a trailing !
            }
            FindExpr negated = branch(FindExpr::Kind::Not);
            negated.parts.push_back(parse_unary());
            return negated;
        }
        if (next_is("(")) {
            ++at_;
            FindExpr inner = parse_or();
            if (!next_is(")")) {
                throw FindError("unpaired '('", false);
            }
            ++at_;
            return inner;
        }
        return parse_primary();
    }

    // NOLINTEND(misc-no-recursion)

    std::string argument_of(const std::string& word) {
        if (at_ >= words_->size()) {
            throw FindError(std::format("{} requires an argument", word), false);
        }
        return (*words_)[at_++];
    }

    std::size_t depth_argument(const std::string& word) {
        const std::string value = argument_of(word);
        const auto number = parse_number(value);
        if (!number) {
            throw FindError(std::format("invalid number '{}'", value), false);
        }
        return static_cast<std::size_t>(*number);
    }

    /// The options that are written as primaries and are always true.
    bool parse_option(const std::string& word) {
        if (word == "-follow") {
            options_->follow = true;
        } else if (word == "-xdev") {
            options_->xdev = true;
        } else if (word == "-depth") {
            options_->depth_first = true;
        } else if (word == "-maxdepth") {
            options_->max_depth = depth_argument(word);
        } else if (word == "-mindepth") {
            options_->min_depth = depth_argument(word);
        } else {
            return false;
        }
        return true;
    }

    FindExpr parse_action(const std::string& word) {
        FindExpr leaf;
        if (word == "-print" || word == "-print0") {
            leaf.primary = word == "-print" ? Primary::Print : Primary::Print0;
        } else if (word == "-delete") {
            leaf.primary = Primary::Delete;
            options_->depth_first = true;
        } else {
            throw FindError("unrecognized: " + word, false);
        }
        options_->print = false;
        return leaf;
    }

    FindExpr parse_primary() {
        const std::string word = (*words_)[at_++];
        FindExpr leaf;
        if (parse_option(word)) {
            return leaf;
        }
        if (word == "-print" || word == "-print0" || word == "-delete" || word == "-exec") {
            return parse_action(word);
        }
        if (word == "-prune") {
            leaf.primary = Primary::Prune;
            return leaf;
        }
        if (word == "-size" || word == "-links") {
            leaf.primary = word == "-size" ? Primary::Size : Primary::Links;
            set_number(leaf, argument_of(word), word == "-size");
            return leaf;
        }
        const auto* known = std::ranges::find_if(
            kWithArgument, [&](const auto& entry) { return entry.first == word; });
        if (known == kWithArgument.end()) {
            throw FindError(std::format("unrecognized: {}", word), true);
        }
        leaf.primary = known->second;
        leaf.argument = argument_of(word);
        check_argument(leaf, word);
        return leaf;
    }

    static void check_argument(FindExpr& leaf, const std::string& word) {
        if (leaf.primary == Primary::Type) {
            if (leaf.argument.size() != 1 ||
                std::string_view("bcdpfls").find(leaf.argument[0]) == std::string_view::npos) {
                throw FindError(std::format("invalid argument '{}' to '{}'", leaf.argument, word),
                                false);
            }
        } else if (leaf.primary == Primary::Mtime) {
            set_number(leaf, leaf.argument, false);
            leaf.minutes = word == "-mmin";
        } else if (leaf.primary == Primary::Perm) {
            std::string_view text = leaf.argument;
            if (!text.empty() && (text[0] == '+' || text[0] == '-')) {
                leaf.sign = text[0];
                text.remove_prefix(1);
            }
            const auto mode = parse_mode(text);
            if (!mode) {
                throw FindError(std::format("invalid mode: {}", text), false);
            }
            leaf.number = *mode;
        }
    }

    /// "+N", "-N" or "N", with -size's unit letter.
    static void set_number(FindExpr& leaf, std::string_view text, bool with_unit) {
        const std::string original(text);
        if (!text.empty() && (text[0] == '+' || text[0] == '-')) {
            leaf.sign = text[0];
            text.remove_prefix(1);
        }
        std::uint64_t unit = with_unit ? 512 : 1;
        if (with_unit && !text.empty()) {
            static constexpr std::array<std::pair<char, std::uint64_t>, 4> kUnits = {
                {{'b', 512}, {'c', 1}, {'k', 1024}, {'w', 2}}};
            const auto* suffix = std::ranges::find_if(
                kUnits, [&](const auto& entry) { return entry.first == text.back(); });
            if (suffix != kUnits.end()) {
                unit = suffix->second;
                text.remove_suffix(1);
            }
        }
        const auto number = parse_number(text);
        if (!number) {
            throw FindError(std::format("invalid number '{}'", original), false);
        }
        leaf.number = *number;
        leaf.unit = unit;
    }
};

/// The mode bits of a node, from the string `ls -l` shows.
unsigned mode_bits(const VfsNode& node) {
    std::string mode = node.mode;
    if (mode.empty()) {
        mode = node.is_directory ? "drwxr-xr-x" : "-rw-r--r--";
    }
    unsigned bits = 0;
    static constexpr std::array<unsigned, 9> kBits = {0400, 0200, 0100, 040, 020, 010, 04, 02, 01};
    for (std::size_t i = 0; i < kBits.size() && i + 1 < mode.size(); ++i) {
        const char c = mode[i + 1];
        if (c != '-' && c != 'S' && c != 'T') {
            bits |= kBits.at(i);
        }
    }
    if (mode.size() >= 10) {
        bits |= (mode[3] == 's' || mode[3] == 'S') ? 04000U : 0U;
        bits |= (mode[6] == 's' || mode[6] == 'S') ? 02000U : 0U;
        bits |= (mode[9] == 't' || mode[9] == 'T') ? 01000U : 0U;
    }
    return bits;
}

char type_letter(const VfsNode& node) {
    if (node.is_link()) {
        return 'l';
    }
    if (node.is_directory) {
        return 'd';
    }
    if (!node.mode.empty() && (node.mode[0] == 'c' || node.mode[0] == 'b')) {
        return node.mode[0];
    }
    return 'f';
}

bool compare(char sign, std::uint64_t value, std::uint64_t wanted) {
    if (sign == '+') {
        return value > wanted;
    }
    if (sign == '-') {
        return value < wanted;
    }
    return value == wanted;
}

std::string lower(std::string_view text) {
    std::string out(text);
    std::ranges::transform(
        out, out.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return out;
}

/// One file the walk reached.
struct Found {
    std::string shown;  ///< the path as find prints it
    std::string real;   ///< where it is in the tree
    const VfsNode* node = nullptr;
};

struct FindWalk {
    FindWalk(ShellContext& session, const FindOptions& chosen, const FindExpr& expression)
        : context(&session), options(&chosen), expr(&expression) {}

    ShellContext* context;
    const FindOptions* options;
    const FindExpr* expr;
    std::string out;
    std::string err;
    int status = 0;
    std::size_t visited = 0;
    std::size_t work = 0;
    bool pruned = false;
    /// Why the walk stopped at the cap, empty when it ran to the end.
    std::string truncated;
    std::vector<std::string> mounts;
    /// What -delete removes, deepest first: the path find shows, and the real one.
    std::vector<std::pair<std::string, std::string>> doomed;
};

bool matches(FindWalk& walk, const std::string& pattern, std::string_view text) {
    const ssh::Charge charge = [&walk](std::size_t n) {
        walk.work += n;
        return walk.work < limits::kMaxShellWork;
    };
    return ssh::pattern_match(ssh::Pattern::plain(pattern), text, charge);
}

bool owned_by(std::string_view owner, std::string_view wanted) {
    return owner == wanted || (owner == "root" && wanted == "0");
}

bool perm_matches(const FindExpr& leaf, unsigned bits) {
    const auto wanted = static_cast<unsigned>(leaf.number);
    bits &= 07777U;
    if (leaf.sign == '-') {
        return (bits & wanted) == wanted;
    }
    if (leaf.sign == '+') {
        return (bits & wanted) != 0;
    }
    return bits == wanted;
}

/// When `mtime`, as ls shows it, was: "Nov 15  2018" (midnight UTC, the
/// time of day is not kept) or "Dec  8 14:30" (this year, or last year
/// when that would be in the future). Nothing when it cannot be read.
std::optional<std::chrono::sys_seconds> mtime_point(std::string_view mtime,
                                                    std::chrono::sys_seconds now) {
    using namespace std::chrono;
    constexpr std::array<std::string_view, 12> kMonths = {
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"};
    std::istringstream in{std::string(mtime)};
    std::string month_name;
    unsigned day_number = 0;
    std::string last;
    if (!(in >> month_name >> day_number >> last)) {
        return std::nullopt;
    }
    const auto* month_at = std::ranges::find(kMonths, month_name);
    if (month_at == kMonths.end()) {
        return std::nullopt;
    }
    const month m{static_cast<unsigned>(month_at - kMonths.begin()) + 1};
    const day d{day_number};
    // The leading digits of a field, as atoi reads them; 0 for none.
    const auto number = [](std::string_view text) {
        int value = 0;
        const auto* end = std::span(text).subspan(text.size()).data();
        (void)std::from_chars(text.data(), end, value);
        return value;
    };
    if (const auto colon = last.find(':'); colon != std::string::npos) {
        const int hours = number(std::string_view(last).substr(0, colon));
        const int minutes = number(std::string_view(last).substr(colon + 1));
        const year this_year = year_month_day{floor<days>(now)}.year();
        auto point =
            sys_days{this_year / m / d} + std::chrono::hours{hours} + std::chrono::minutes{minutes};
        if (point > now) {
            point = sys_days{(this_year - years{1}) / m / d} + std::chrono::hours{hours} +
                    std::chrono::minutes{minutes};
        }
        return point;
    }
    const year_month_day date{year{number(last)}, m, d};
    if (!date.ok()) {
        return std::nullopt;
    }
    return sys_days{date};
}

/// Age in whole days, or minutes for -mmin, from the file's time to the
/// device's clock, as find counts it. Both are read in the camera's zone.
std::uint64_t age_of(const VfsNode& node, const FindExpr& leaf) {
    using namespace std::chrono;
    const auto now = floor<seconds>(system_clock::now() + kDeviceZoneOffset);
    const auto when = mtime_point(node.mtime, now);
    if (!when || *when >= now) {
        return 0;
    }
    const auto elapsed = now - *when;
    return leaf.minutes ? static_cast<std::uint64_t>(duration_cast<minutes>(elapsed).count())
                        : static_cast<std::uint64_t>(duration_cast<days>(elapsed).count());
}

bool test(FindWalk& walk, const FindExpr& leaf, const Found& found, bool actions);

/// Where `shown` is with its directories resolved but not its last part,
/// which may itself be a link.
std::string own_path(ShellContext& context, const std::string& shown) {
    const std::string path = context.resolve(shown);
    const std::string parent = canonical(context, dir_name(path));
    const std::string name(base_name(path));
    if (name.empty() || name == "/" || path == "/") {
        return "/";
    }
    return parent == "/" ? "/" + name : parent + "/" + name;
}

// NOLINTBEGIN(misc-no-recursion): as deep as the expression, which the
// parser limits to kMostNesting.
//
// With `actions` false the expression is only asked whether it prunes:
// -print and -delete answer true without printing or dooming anything, so
// the walk can ask before it descends. -prune still sets walk.pruned.
bool evaluate(FindWalk& walk, const FindExpr& expr, const Found& found, bool actions) {
    switch (expr.kind) {
        case FindExpr::Kind::Or:
            return evaluate(walk, expr.parts[0], found, actions) ||
                   evaluate(walk, expr.parts[1], found, actions);
        case FindExpr::Kind::And:
            return evaluate(walk, expr.parts[0], found, actions) &&
                   evaluate(walk, expr.parts[1], found, actions);
        case FindExpr::Kind::Not:
            return !evaluate(walk, expr.parts[0], found, actions);
        case FindExpr::Kind::Leaf:
            break;
    }
    return test(walk, expr, found, actions);
}

// NOLINTEND(misc-no-recursion)

bool test_name(FindWalk& walk, const FindExpr& leaf, const Found& found) {
    switch (leaf.primary) {
        case Primary::Name:
            return matches(walk, leaf.argument, base_name(found.shown));
        case Primary::IName:
            return matches(walk, lower(leaf.argument), lower(base_name(found.shown)));
        case Primary::Path:
            return matches(walk, leaf.argument, found.shown);
        default:
            return matches(walk, lower(leaf.argument), lower(found.shown));
    }
}

bool act(FindWalk& walk, const FindExpr& leaf, const Found& found) {
    switch (leaf.primary) {
        case Primary::Print:
            walk.out += found.shown + "\n";
            return true;
        case Primary::Print0:
            walk.out += found.shown;
            walk.out += '\0';
            return true;
        case Primary::Prune:
            walk.pruned = true;
            return true;
        case Primary::Delete:
            // unlink() takes a link itself away, never what it points to.
            walk.doomed.emplace_back(found.shown, own_path(*walk.context, found.shown));
            return true;
        default:
            return false;
    }
}

bool test(FindWalk& walk, const FindExpr& leaf, const Found& found, bool actions) {
    const VfsNode& node = *found.node;
    switch (leaf.primary) {
        case Primary::True:
            return true;
        case Primary::Never:
            return false;
        case Primary::Name:
        case Primary::IName:
        case Primary::Path:
        case Primary::IPath:
            return test_name(walk, leaf, found);
        case Primary::Type:
            return type_letter(node) == leaf.argument[0];
        case Primary::Perm:
            return perm_matches(leaf, mode_bits(node));
        case Primary::Size: {
            const std::uint64_t size = node.size();
            const auto rounded_blocks =
                size / leaf.unit + static_cast<std::uint64_t>(size % leaf.unit != 0);
            return compare(leaf.sign, rounded_blocks, leaf.number);
        }
        case Primary::Mtime:
            return compare(leaf.sign, age_of(node, leaf), leaf.number);
        case Primary::User:
            return owned_by(node.owner, leaf.argument);
        case Primary::Group:
            return owned_by(node.group, leaf.argument);
        case Primary::Links: {
            // A directory's link count is 2 and one more for each
            // subdirectory's "..", as ls -l shows it.
            std::uint64_t links = 1;
            if (node.is_directory && !node.is_link()) {
                links = 2;
                for (const auto& [name, child] : node.children) {
                    if (child.is_directory && !child.is_link()) {
                        ++links;
                    }
                }
            }
            return compare(leaf.sign, links, leaf.number);
        }
        default:
            if (!actions) {
                // -prune is the question being asked; the other actions
                // are true as tests but do nothing until visit() runs.
                if (leaf.primary == Primary::Prune) {
                    walk.pruned = true;
                }
                return leaf.primary == Primary::Print || leaf.primary == Primary::Print0 ||
                       leaf.primary == Primary::Prune || leaf.primary == Primary::Delete;
            }
            return act(walk, leaf, found);
    }
}

void visit(FindWalk& walk, const Found& found, std::size_t depth) {
    if (depth < walk.options->min_depth) {
        return;
    }
    if (evaluate(walk, *walk.expr, found, true) && walk.options->print) {
        walk.out += found.shown + "\n";
    }
}

bool stop_walking(const FindWalk& walk) {
    return walk.visited > kMostVisits || walk.out.size() > limits::kMaxPipeBytes;
}

// NOLINTBEGIN(misc-no-recursion): one call per directory level, and the walk
// stops at Vfs::kMaxDepth levels.
void find_walk(FindWalk& walk, const std::string& shown, std::size_t depth);

void find_children(FindWalk& walk, const Found& found, std::size_t depth) {
    if (ssh::is_private(*walk.context, found.real)) {
        walk.err += std::format("find: {}: Permission denied\n", found.shown);
        walk.status = 1;
        return;
    }
    const bool other_fs = walk.options->xdev && depth > 0 &&
                          std::ranges::find(walk.mounts, found.real) != walk.mounts.end();
    if (other_fs || depth >= walk.options->max_depth || depth > ssh::Vfs::kMaxDepth) {
        return;
    }
    for (const auto& name : walk.context->vfs.list(found.real)) {
        find_walk(walk, join_path(found.shown, name), depth + 1);
    }
}

void find_walk(FindWalk& walk, const std::string& shown, std::size_t depth) {
    if (++walk.visited; stop_walking(walk)) {
        // As in du_walk: the cap is a limit of the fake pipe, so the walk
        // remembers why it stopped and cmd_find reports it.
        if (walk.truncated.empty()) {
            walk.truncated = walk.visited > kMostVisits ? "too many entries" : "too much output";
        }
        return;
    }
    const std::string path = walk.context->resolve(shown);
    const bool follow = walk.options->follow || (depth == 0 && walk.options->follow_operands);
    const VfsNode* node = follow ? walk.context->vfs.find(path) : walk.context->vfs.find_link(path);
    if (node == nullptr) {
        walk.err += std::format("find: {}: {}\n", shown, walk.context->missing_reason(shown));
        walk.status = 1;
        return;
    }
    const Found found{shown, canonical(*walk.context, path), node};
    walk.pruned = false;
    if (!walk.options->depth_first) {
        visit(walk, found, depth);
    } else {
        // visit() runs after the children in depth-first mode, so -prune
        // would never stop the descent: ask the expression now, without
        // its side effects, whether it prunes this directory. The real
        // visit below still prints and deletes.
        (void)evaluate(walk, *walk.expr, found, false);
    }
    const bool descend = node->is_directory && (follow || !node->is_link()) && !walk.pruned;
    if (descend) {
        find_children(walk, found, depth);
    }
    if (walk.options->depth_first) {
        visit(walk, found, depth);
    }
}

// NOLINTEND(misc-no-recursion)

std::string find_usage();

/// Whether `/etc/passwd` or `/etc/group` names `wanted`, or it is a number.
bool account_known(const ShellContext& context, const char* file, const std::string& wanted) {
    if (!wanted.empty() &&
        std::ranges::all_of(wanted, [](unsigned char c) { return std::isdigit(c) != 0; })) {
        return true;
    }
    const VfsNode* table = context.vfs.find(file);
    if (table == nullptr || table->is_directory) {
        return false;
    }
    std::istringstream in(table->content);
    for (std::string line; std::getline(in, line);) {
        if (line.starts_with(wanted + ":")) {
            return true;
        }
    }
    return false;
}

/// The first -user or -group whose name no table knows, as find's error.
// NOLINTBEGIN(misc-no-recursion): as deep as the expression (kMostNesting).
std::optional<std::string> unknown_account(const ShellContext& context, const FindExpr& expr) {
    if (expr.kind != FindExpr::Kind::Leaf) {
        for (const auto& part : expr.parts) {
            if (auto found = unknown_account(context, part)) {
                return found;
            }
        }
        return std::nullopt;
    }
    if (expr.primary == Primary::User && !account_known(context, "/etc/passwd", expr.argument)) {
        return "unknown user " + expr.argument;
    }
    if (expr.primary == Primary::Group && !account_known(context, "/etc/group", expr.argument)) {
        return "unknown group " + expr.argument;
    }
    return std::nullopt;
}

// NOLINTEND(misc-no-recursion)

/// Why -delete cannot remove `real`, as strerror words, or empty when it
/// removed it.
std::string delete_failure(ShellContext& context, const std::string& real) {
    const VfsNode* node = context.vfs.find_link(real);
    if (node == nullptr) {
        return "No such file or directory";
    }
    if (real == "/" || (!node->is_link() && is_mount_point(context, real))) {
        return "Device or resource busy";
    }
    // procfs and sysfs have no unlink.
    if (is_virtual(real)) {
        return "Operation not permitted";
    }
    const std::string parent = canonical(context, dir_name(real));
    if (const auto denial = ssh::write_denial(context, parent); !denial.empty()) {
        return std::string(denial);
    }
    if (ssh::is_private(context, parent)) {
        return "Permission denied";
    }
    if (node->is_directory && !node->is_link() && !node->children.empty()) {
        return "Directory not empty";
    }
    if (context.vfs.remove(real) != ssh::Vfs::RemoveResult::Ok) {
        return "Operation not permitted";
    }
    return {};
}

CommandOutcome cmd_find(ShellContext& context, const std::vector<std::string>& argv) {
    std::vector<std::string> paths;
    std::size_t first = 1;
    FindOptions options;
    while (first < argv.size() &&
           (argv[first] == "-H" || argv[first] == "-L" || argv[first] == "-P")) {
        options.follow_operands = argv[first] == "-H";
        options.follow = argv[first] == "-L";
        ++first;
    }
    while (first < argv.size() && !argv[first].starts_with('-') && argv[first] != "!" &&
           argv[first] != "(") {
        paths.push_back(argv[first++]);
    }
    if (paths.empty()) {
        paths.emplace_back(".");
    }
    FindExpr expr;
    try {
        const std::vector<std::string> words(argv.begin() + static_cast<std::ptrdiff_t>(first),
                                             argv.end());
        expr = FindParser(words, options).parse();
    } catch (const FindError& error) {
        std::string err = std::format("find: {}\n", error.what());
        if (error.usage) {
            err += find_usage();
        }
        return outcome_of({}, std::move(err), 1);
    }
    if (const auto unknown = unknown_account(context, expr)) {
        return outcome_of({}, std::format("find: {}\n", *unknown), 1);
    }
    FindWalk walk(context, options, expr);
    for (const auto& entry : mount_table(context)) {
        walk.mounts.push_back(entry.dir);
    }
    for (const auto& path : paths) {
        find_walk(walk, path, 0);
    }
    if (!walk.truncated.empty()) {
        walk.err += std::format("find: output truncated: {}\n", walk.truncated);
        walk.status = 1;
    }
    for (const auto& [shown, real] : walk.doomed) {
        // action_delete(): rmdir or unlink, and a failure is only reported.
        if (const std::string reason = delete_failure(context, real); !reason.empty()) {
            walk.err += std::format("find: {}: {}\n", shown, reason);
        }
    }
    return outcome_of(std::move(walk.out), std::move(walk.err), walk.status);
}

std::string find_usage() {
    return busybox_usage("find").value_or("");
}

// ---------------------------------------------------------------------------
// mount

struct MountOptions {
    bool all = false;
    std::string type;
    std::string options;
    std::vector<std::string> operands;
};

/// The kernel's file systems that need no device.
bool needs_no_device(std::string_view type) {
    static constexpr std::array<std::string_view, 5> kVirtual = {
        "tmpfs", "proc", "sysfs", "devpts", "ramfs"};
    return std::ranges::find(kVirtual, type) != kVirtual.end();
}

std::optional<std::string> mount_arguments(const std::vector<std::string>& argv,
                                           MountOptions& options) {
    for (std::size_t i = 1; i < argv.size(); ++i) {
        const std::string& word = argv[i];
        if (word.size() < 2 || word[0] != '-') {
            options.operands.push_back(word);
            continue;
        }
        for (std::size_t at = 1; at < word.size(); ++at) {
            const char letter = word[at];
            if (letter == 'a') {
                options.all = true;
            } else if (letter == 't' || letter == 'o' || letter == 'O') {
                const auto value = option_value(argv, i, at);
                if (!value) {
                    return busybox_usage("mount").value_or("");
                }
                if (letter == 't') {
                    options.type = *value;
                } else if (letter == 'o') {
                    options.options += options.options.empty() ? *value : "," + *value;
                }
            }
        }
    }
    return std::nullopt;
}

std::string mount_list(const ShellContext& context, std::string_view type) {
    std::string out;
    for (const auto& entry : mount_table(context)) {
        if (type.empty() || entry.type == type) {
            out += std::format(
                "{} on {} type {} ({})\n", entry.device, entry.dir, entry.type, entry.options);
        }
    }
    return out;
}

/// Why mount(2) refuses DEVICE on DIR, or empty when it mounts.
std::string mount_failure(const ShellContext& context,
                          const MountOptions& options,
                          const std::string& device,
                          const std::string& dir) {
    const VfsNode* target = context.find(dir);
    if (target == nullptr) {
        return context.missing_reason(dir);
    }
    if (!target->is_directory) {
        return "Not a directory";
    }
    if (needs_no_device(options.type)) {
        return {};
    }
    if (!options.type.empty() && options.type != "jffs2" && options.type != "cramfs") {
        return "No such device";
    }
    const VfsNode* source = context.find(device);
    if (source == nullptr) {
        return "No such file or directory";
    }
    const std::string real = context.vfs.canonical(context.resolve(device), true).value_or(device);
    const auto table = mount_table(context);
    if (std::ranges::any_of(table, [&](const auto& entry) { return entry.device == real; })) {
        return "Device or resource busy";
    }
    return source->is_directory ? "Not a block device" : "Invalid argument";
}

/// A name as /proc/mounts writes it: space, tab, newline and backslash
/// as octal escapes, so each line keeps its six words.
std::string mangle(std::string_view text) {
    std::string out;
    for (const char c : text) {
        if (c == ' ' || c == '\t' || c == '\n' || c == '\\') {
            out += std::format("\\{:03o}", static_cast<unsigned char>(c));
        } else {
            out += c;
        }
    }
    return out;
}

/// The options as the kernel shows them: rw or ro, then relatime, then the
/// filesystem's own, with a size in KiB.
std::string kernel_options(std::string_view given) {
    bool read_only = false;
    std::string extra;
    std::size_t start = 0;
    while (start <= given.size()) {
        const auto comma = std::min(given.find(',', start), given.size());
        const std::string_view word = given.substr(start, comma - start);
        start = comma + 1;
        if (word == "ro") {
            read_only = true;
        } else if (word.starts_with("size=") && word.size() > 5) {
            std::string_view number = word.substr(5);
            std::uint64_t scale = 0;  // no letter: bytes
            static constexpr std::array<std::pair<char, std::uint64_t>, 3> kUnits = {
                {{'k', 1}, {'m', 1024}, {'g', 1024 * 1024}}};
            const auto* unit = std::ranges::find_if(kUnits, [&](const auto& entry) {
                return entry.first ==
                       static_cast<char>(std::tolower(static_cast<unsigned char>(number.back())));
            });
            if (unit != kUnits.end()) {
                scale = unit->second;
                number.remove_suffix(1);
            }
            const auto value = parse_number(number);
            const auto kib =
                scale == 0 ? (value.value_or(0) + 1023) / 1024 : value.value_or(0) * scale;
            extra += value ? std::format(",size={}k", kib) : "," + std::string(word);
        } else if (!word.empty() && word != "rw" && word != "defaults" && word != "relatime") {
            extra += "," + std::string(word);
        }
    }
    return std::string(read_only ? "ro" : "rw") + ",relatime" + extra;
}

/// The mount on `dir`, the last one: a later mount covers an earlier one
/// on the same point, as /dev/root covers rootfs on /.
std::optional<MountEntry> mounted_on(const ShellContext& context, const std::string& dir) {
    std::optional<MountEntry> found;
    for (const auto& entry : mount_table(context)) {
        if (entry.dir == dir) {
            found = entry;
        }
    }
    return found;
}

/// The words of a comma separated option string, as -o gives them.
std::vector<std::string> split_options(std::string_view options) {
    std::vector<std::string> words;
    std::size_t start = 0;
    while (start <= options.size()) {
        const auto comma = std::min(options.find(',', start), options.size());
        words.emplace_back(options.substr(start, comma - start));
        start = comma + 1;
    }
    return words;
}

/// Everything after the leading ro/rw word of a mount's options, the
/// comma included, or empty when there is nothing after it.
std::string options_tail(std::string_view options) {
    const auto comma = options.find(',');
    return comma == std::string_view::npos ? std::string() : std::string(options.substr(comma));
}

/// Remount the filesystem already on `dir`: the device and type, when
/// named, must be the ones mounted there, and a filesystem that is
/// read-only by design (cramfs) cannot be remounted read-write: the
/// kernel refuses that with EROFS instead of reporting success and
/// staying read-only. Otherwise the ro/rw in `options` is applied to
/// the /proc/mounts line and the remount succeeds; with neither, the
/// remount is a no-op success, as on real Linux.
CommandOutcome remount(ShellContext& context,
                       const MountOptions& options,
                       const std::string& device,
                       const std::string& dir) {
    const std::string real = canonical(context, context.resolve(dir));
    const std::optional<MountEntry> entry = mounted_on(context, real);
    if (!entry) {
        return outcome_of(
            {},
            std::format("mount: mounting {} on {} failed: Invalid argument\n", device, dir),
            255);
    }
    // The device as the error names it: the one given, or the mounted
    // one when the remount named only the point.
    const std::string shown = device.empty() ? entry->device : device;
    const auto fail = [&](std::string_view reason) {
        return outcome_of(
            {}, std::format("mount: mounting {} on {} failed: {}\n", shown, dir, reason), 255);
    };
    if (!device.empty()) {
        const std::string given =
            context.vfs.canonical(context.resolve(device), true).value_or(device);
        if (given != entry->device) {
            return fail("Invalid argument");
        }
    }
    if (!options.type.empty() && options.type != entry->type) {
        return fail("Invalid argument");
    }
    // The ro/rw word, if any: the last one wins, as mount reads them.
    std::optional<bool> read_only;
    for (const auto& word : split_options(options.options)) {
        if (word == "ro") {
            read_only = true;
        } else if (word == "rw") {
            read_only = false;
        }
    }
    if (read_only.has_value() && !*read_only && entry->type == "cramfs") {
        return fail("Read-only file system");
    }
    if (!read_only) {
        return outcome_of({}, {}, 0);
    }
    // Apply it: the last /proc/mounts line for this point gets the new
    // ro/rw word, keeping the rest of its options (a tmpfs keeps size=).
    const std::string wanted = *read_only ? "ro" : "rw";
    std::vector<std::string> lines;
    // The text outlives the views lines_of returns: a temporary here
    // would leave them dangling.
    const std::string text = file_text(context, "/proc/mounts");
    for (const auto& line : lines_of(text)) {
        lines.emplace_back(line);
    }
    for (std::size_t i = lines.size(); i-- > 0;) {
        const auto words = words_of(lines[i]);
        if (words.size() < 4 || unescape_mount_name(words[1]) != real) {
            continue;
        }
        std::string changed;
        for (std::size_t at = 0; at < words.size(); ++at) {
            if (at != 0) {
                changed += ' ';
            }
            changed += at == 3 ? wanted + options_tail(entry->options) : std::string(words[at]);
        }
        lines[i] = std::move(changed);
        break;
    }
    std::string mounts;
    for (const auto& line : lines) {
        mounts += line;
        mounts += '\n';
    }
    context.vfs.set_generated("/proc/mounts", std::move(mounts));
    return outcome_of({}, {}, 0);
}

CommandOutcome mount_two(ShellContext& context,
                         const MountOptions& options,
                         const std::string& device,
                         const std::string& dir) {
    if (options.options.find("remount") != std::string::npos) {
        return remount(context, options, device, dir);
    }
    if (const std::string reason = mount_failure(context, options, device, dir); !reason.empty()) {
        return outcome_of(
            {}, std::format("mount: mounting {} on {} failed: {}\n", device, dir, reason), 255);
    }
    constexpr std::size_t kMostMounts = 24;
    const auto table = mount_table(context);
    if (table.size() >= kMostMounts) {
        return outcome_of(
            {},
            std::format("mount: mounting {} on {} failed: Device or resource busy\n", device, dir),
            255);
    }
    std::string mounts = file_text(context, "/proc/mounts");
    mounts += std::format("{} {} {} {} 0 0\n",
                          mangle(device),
                          mangle(canonical(context, context.resolve(dir))),
                          mangle(options.type),
                          kernel_options(options.options));
    context.vfs.add_generated("/proc/mounts", std::move(mounts));
    return outcome_of({}, {}, 0);
}

/// `mount X`: X is looked up in /etc/fstab, or in /proc/mounts for a
/// remount.
CommandOutcome mount_one(ShellContext& context, const MountOptions& options) {
    const std::string& operand = options.operands[0];
    const bool is_remount = options.options.find("remount") != std::string::npos;
    const std::string table_name = is_remount ? "/proc/mounts" : "/etc/fstab";
    const std::string real = canonical(context, context.resolve(operand));
    if (is_remount) {
        // The mount the operand names, by device or by point, the last
        // one winning: only it is validated and changed.
        std::optional<MountEntry> entry;
        for (const auto& candidate : mount_table(context)) {
            if (candidate.dir == real || candidate.dir == operand || candidate.device == operand ||
                candidate.device == real) {
                entry = candidate;
            }
        }
        if (!entry) {
            return outcome_of(
                {}, std::format("mount: can't find {} in {}\n", operand, table_name), 1);
        }
        const bool named_device = operand == entry->device || real == entry->device;
        return remount(context, options, named_device ? operand : std::string(), entry->dir);
    }
    const std::string text = file_text(context, table_name);
    for (const auto line : lines_of(text)) {
        const auto words = words_of(line);
        if (words.size() < 3 || words[0].starts_with('#')) {
            continue;
        }
        if (words[0] == operand || words[1] == operand || words[1] == real) {
            if (words[2] == "proc" || words[2] == "sysfs") {
                return outcome_of({}, {}, 0);
            }
            return outcome_of({},
                              std::format("mount: mounting {} on {} failed: Device or resource "
                                          "busy\n",
                                          words[0],
                                          words[1]),
                              255);
        }
    }
    return outcome_of({}, std::format("mount: can't find {} in {}\n", operand, table_name), 1);
}

CommandOutcome cmd_mount(ShellContext& context, const std::vector<std::string>& argv) {
    MountOptions options;
    if (auto usage = mount_arguments(argv, options)) {
        return outcome_of({}, std::move(*usage), 1);
    }
    if (options.operands.empty() && !options.all) {
        return outcome_of(mount_list(context, options.type), {}, 0);
    }
    if (context.username != "root") {
        return outcome_of({}, "mount: you must be root\n", 1);
    }
    if (options.all) {
        return outcome_of({}, {}, 0);  // everything in fstab is mounted already
    }
    if (options.operands.size() >= 2) {
        return mount_two(context, options, options.operands[0], options.operands[1]);
    }
    return mount_one(context, options);
}

// ---------------------------------------------------------------------------
// init and telnetd

CommandOutcome cmd_init(ShellContext& context, const std::vector<std::string>& argv) {
    if (argv.size() > 1 && argv[1] == "-q") {
        // kill(1, SIGHUP): init rereads inittab, or EPERM for anyone else.
        return outcome_of({}, {}, context.username == "root" ? 0 : 255);
    }
    return outcome_of({}, "init: must be run as PID 1\n", 1);
}

/// The TCP ports something listens on, from /proc/net/tcp.
std::vector<unsigned> listening_ports(const ShellContext& context) {
    std::vector<unsigned> ports;
    const std::string text = file_text(context, "/proc/net/tcp");
    for (const auto line : lines_of(text)) {
        const auto words = words_of(line);
        if (words.size() < 4 || words[3] != "0A") {
            continue;
        }
        const auto colon = words[1].find(':');
        if (colon == std::string_view::npos) {
            continue;
        }
        const std::string_view hex = words[1].substr(colon + 1);
        unsigned port = 0;
        (void)std::from_chars(hex.data(), hex.data() + hex.size(), port, 16);
        ports.push_back(port);
    }
    return ports;
}

struct TelnetdOptions {
    bool foreground = false;
    bool inetd = false;
    std::string port = "23";
};

/// One letter of telnetd's options. Returns an outcome for a letter the
/// usage does not name, as top and who do for theirs: an unknown option is
/// an error with the usage, not a silent success. -K and -S are in the
/// usage and change only how the daemon lingers and logs, which the fake
/// does not model, so they are accepted and nothing more:
/// -K closes the connection as soon as the login exits, instead of
/// waiting for the programs on the slave pty to close it. The daemon
/// telnetd starts here is only a /proc entry and a listening line in
/// /proc/net/tcp: it never serves a login, has no pty and no connection
/// to close, so there is no login exit for -K to act on.
/// -S logs connections to syslog. The camera's tree has no syslog sink
/// (no /var/log/syslog, no logger, no syslog daemon), and the daemon
/// serves no connections, while real telnetd logs per connection, not
/// at startup; writing a line when the command runs would invent a
/// connection that never happened.
std::optional<CommandOutcome> telnetd_letter(TelnetdOptions& options,
                                             const std::vector<std::string>& argv,
                                             std::size_t& i,
                                             std::size_t& at) {
    const char letter = argv[i][at];
    if (letter == 'F' || letter == 'w') {
        options.foreground = true;
    }
    if (letter == 'i') {
        options.inetd = true;
    }
    if (letter == 'F' || letter == 'i') {
        return std::nullopt;
    }
    if (letter == 'K' || letter == 'S') {
        return std::nullopt;
    }
    if (std::string_view("flpbw").find(letter) == std::string_view::npos) {
        return outcome_of({},
                          std::format("telnetd: invalid option -- '{}'\n", letter) +
                              busybox_usage("telnetd").value_or(""),
                          1);
    }
    const std::string value = option_value(argv, i, at).value_or("");
    if (letter == 'p') {
        options.port = value;
    } else if (letter == 'b' && value.find(':') != std::string::npos) {
        options.port = value.substr(value.find(':') + 1);
    }
    return std::nullopt;
}

CommandOutcome cmd_telnetd(ShellContext& context, const std::vector<std::string>& argv) {
    TelnetdOptions options;
    for (std::size_t i = 1; i < argv.size(); ++i) {
        if (argv[i].size() < 2 || argv[i][0] != '-') {
            continue;
        }
        // option_value moves i onto the word a value came from; the letters
        // of that word are the value, not more options.
        const std::size_t word = i;
        for (std::size_t at = 1; i == word && at < argv[i].size(); ++at) {
            if (auto refused = telnetd_letter(options, argv, i, at)) {
                return std::move(*refused);
            }
        }
    }
    if (options.inetd) {
        return outcome_of({}, {}, 0);
    }
    // Without -F it becomes a daemon before it binds, and logs to syslog:
    // the shell sees no error, and a port it cannot take stays as it was.
    if (!options.foreground) {
        const auto port = parse_number(options.port);
        const auto ports = listening_ports(context);
        const bool root_or_high = context.username == "root" || (port && *port >= 1024);
        if (port && *port <= 65535 && root_or_high &&
            std::ranges::find(ports, static_cast<unsigned>(*port)) == ports.end()) {
            (void)start_device_daemon(context, argv, static_cast<unsigned>(*port));
        }
        return outcome_of({}, {}, 0);
    }
    const auto port = parse_number(options.port);
    if (!port) {
        return outcome_of({}, std::format("telnetd: invalid number '{}'\n", options.port), 1);
    }
    if (*port > 65535) {
        // xatou16(): a number, but too big for a port.
        return outcome_of(
            {}, std::format("telnetd: number {} is not in 0..65535 range\n", options.port), 1);
    }
    if (*port < 1024 && context.username != "root") {
        return outcome_of({}, "telnetd: bind: Permission denied\n", 1);
    }
    const auto ports = listening_ports(context);
    if (std::ranges::find(ports, static_cast<unsigned>(*port)) != ports.end()) {
        return outcome_of({}, "telnetd: bind: Address already in use\n", 1);
    }
    // In the foreground it would serve until killed. As with sleep, the
    // honeypot does not hold the session: it returns, and the server stays.
    // Past the device's daemon limit nothing starts, and in the foreground
    // the caller sees it, as a process out of descriptors would report it.
    if (!start_device_daemon(context, argv, static_cast<unsigned>(*port))) {
        return outcome_of({}, "telnetd: socket: Too many open files\n", 1);
    }
    return outcome_of({}, {}, 0);
}

// ---------------------------------------------------------------------------
// wget

/// Where a URL goes: its host, the port it names or its scheme's, and the
/// name wget saves it as.
struct WgetTarget {
    std::string host;
    std::string port;
    std::string name;
};

WgetTarget wget_target(const std::string& url) {
    WgetTarget target;
    // scheme://host[:port]/path, with an IPv6 literal in brackets.
    const auto start = url.find("://");
    const std::string_view rest =
        std::string_view(url).substr(start == std::string::npos ? 0 : start + 3);
    const std::string_view authority = rest.substr(0, rest.find('/'));
    if (authority.starts_with('[')) {
        const std::size_t close = authority.find(']');
        target.host = std::string(authority.substr(
            1, close == std::string_view::npos ? std::string_view::npos : close - 1));
        if (close != std::string_view::npos && close + 1 < authority.size() &&
            authority[close + 1] == ':') {
            target.port = std::string(authority.substr(close + 2));
        }
    } else {
        const auto colon = authority.rfind(':');
        target.host = std::string(authority.substr(0, colon));
        if (colon != std::string_view::npos) {
            target.port = std::string(authority.substr(colon + 1));
        }
    }
    if (target.port.empty()) {
        std::string scheme = start == std::string::npos ? "" : url.substr(0, start);
        std::ranges::transform(scheme, scheme.begin(), [](unsigned char c) {
            return static_cast<char>(std::tolower(c));
        });
        target.port = scheme == "https" ? "443" : "80";
    }
    const std::string_view path = rest.substr(authority.size());
    const auto slash = path.rfind('/');
    if (slash != std::string_view::npos) {
        target.name = std::string(path.substr(slash + 1));
    }
    // The query and the fragment address the server, not the file.
    if (const std::size_t query = target.name.find_first_of("?#"); query != std::string::npos) {
        target.name.erase(query);
    }
    if (target.name.empty()) {
        target.name = "index.html";
    }
    return target;
}

/// BusyBox 1.19's wget on the camera's terminal. The host's wget does the
/// work (the URLs the capture fetches, the files it leaves); only the words
/// on stderr are the camera's: a "Connecting to" line and a progress bar
/// 80 columns wide, with no date and no resolver.
// One BusyBox wget staging pass, kept whole.
// NOLINTNEXTLINE(readability-function-cognitive-complexity)
CommandOutcome device_wget(const ssh::CommandHandler& host_wget,
                           ShellContext& context,
                           const std::vector<std::string>& argv) {
    bool quiet = false;
    std::string output_name;
    std::vector<std::string> plain{argv.front(), "-q"};
    for (std::size_t i = 1; i < argv.size(); ++i) {
        const std::string& word = argv[i];
        if (word == "-q") {
            quiet = true;
        } else if (word == "-O" && i + 1 < argv.size()) {
            output_name = argv[i + 1];
        } else if (word.starts_with("-O") && word.size() > 2) {
            output_name = word.substr(2);
        }
        plain.push_back(word);
    }
    CommandOutcome outcome = host_wget(context, plain);
    if (outcome.status != 0) {
        if (outcome.urls.empty()) {
            outcome.error =
                "BusyBox v1.19.4 (2018-11-15 13:19:42 CST) multi-call binary.\n\n"
                "Usage: wget [-c|--continue] [-s|--spider] [-q|--quiet] "
                "[-O|--output-document FILE]\n"
                "\t[--header 'header: value'] [-Y|--proxy on/off] "
                "[-U|--user-agent AGENT] URL...\n";
            outcome.status = 1;
            return outcome;
        }
        // Only a name that does not resolve is a bad address. A file
        // that cannot be opened says so, as BusyBox's fopen failure
        // does; the URL is still captured either way.
        const WgetTarget target = wget_target(outcome.urls.front());
        const bool numeric =
            !target.host.empty() &&
            target.host.find_first_not_of("0123456789.:abcdefABCDEF") == std::string::npos;
        const bool dotted_numbers = !target.host.empty() && target.host.find_first_not_of(
                                                                "0123456789.") == std::string::npos;
        // Dotted numbers that are not an address (999.999.999.999) are
        // a bad address, never a permission problem.
        bool valid_ipv4 = dotted_numbers;
        if (dotted_numbers) {
            std::size_t start = 0;
            int parts = 0;
            while (valid_ipv4 && start <= target.host.size()) {
                const std::size_t dot = target.host.find('.', start);
                const std::string piece = target.host.substr(start, dot - start);
                int value = 0;
                const char* const piece_end =
                    std::next(piece.data(), static_cast<std::ptrdiff_t>(piece.size()));
                const auto [end, failure] = std::from_chars(piece.data(), piece_end, value);
                valid_ipv4 =
                    !piece.empty() && failure == std::errc{} && end == piece_end && value <= 255;
                ++parts;
                if (dot == std::string::npos) {
                    break;
                }
                start = dot + 1;
            }
            valid_ipv4 = valid_ipv4 && parts == 4;
        }
        if ((dotted_numbers && !valid_ipv4) ||
            (!numeric && !ssh::staged_resolve(context, target.host))) {
            outcome.error = "wget: bad address '" + target.host + "'\n";
        } else if (outcome.error.find("invalid port") != std::string::npos) {
            outcome.error = "wget: bad address '" + target.host + ":" + target.port + "'\n";
        } else {
            const std::string name = output_name.empty() ? target.name : output_name;
            const std::string resolved = context.resolve(name);
            const VfsNode* existing = context.vfs.find(resolved);
            const std::size_t slash = resolved.rfind('/');
            const std::string parent = slash == 0 ? "/" : resolved.substr(0, slash);
            std::string reason = "Permission denied";
            if (existing != nullptr && existing->is_directory) {
                reason = "Is a directory";
            } else if (context.vfs.find(parent) == nullptr) {
                reason = "No such file or directory";
            }
            outcome.error = "wget: can't open '" + name + "': " + reason + "\n";
        }
        outcome.status = 1;
        return outcome;
    }
    if (outcome.urls.empty()) {
        return outcome;
    }
    std::string err;
    for (const auto& url : outcome.urls) {
        const WgetTarget target = wget_target(url);
        const bool numeric =
            !target.host.empty() &&
            target.host.find_first_not_of("0123456789.:abcdefABCDEF") == std::string::npos;
        const std::string address =
            numeric ? target.host : ssh::staged_resolve(context, target.host).value_or(target.host);
        const std::size_t length = ssh::staged_download_size(url);
        const std::string name = output_name.empty() ? target.name : output_name;
        const std::string resolved_name = context.resolve(name);
        const std::string canonical_name =
            context.vfs.canonical(resolved_name, true).value_or(resolved_name);
        if (name != "-" && canonical_name != "/dev/null" && canonical_name != "/dev/zero") {
            (void)context.vfs.set_declared_size(resolved_name, length);
        }
        if (quiet) {
            continue;
        }
        std::string shown(base_name(name));
        if (shown.size() < 20) {
            shown.resize(20, ' ');
        }
        err += std::format("Connecting to {} ({}:{})\n", target.host, address, target.port);
        err +=
            std::format("{} 100% |{}| {:>5}   0:00:00 ETA\n", shown, std::string(31, '*'), length);
    }
    outcome.error = err;
    return outcome;
}

/// BusyBox crontab changes to its spool before anything else, and the
/// camera's firmware has none: no cron runs on it.
CommandOutcome cmd_crontab(ShellContext& /*context*/, const std::vector<std::string>& /*argv*/) {
    return outcome_of(
        {},
        "crontab: can't change directory to '/var/spool/cron/crontabs': No such file or "
        "directory\n",
        1);
}

}  // namespace

void add_device_applets(CommandRegistry& registry) {
    registry.add("rmdir", cmd_rmdir);
    registry.add("du", cmd_du);
    registry.add("find", cmd_find);
    registry.add("mount", cmd_mount);
    registry.add("init", cmd_init);
    registry.add("telnetd", cmd_telnetd);
    registry.add("crontab", cmd_crontab);
    if (const ssh::CommandHandler* host_wget = registry.find("wget")) {
        registry.add(
            "wget",
            [inner = *host_wget](ShellContext& context, const std::vector<std::string>& argv) {
                return device_wget(inner, context, argv);
            });
    }
}

}  // namespace arapuca::telnet
