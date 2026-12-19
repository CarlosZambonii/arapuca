// The shell's own commands: the ones bash and ash implement themselves rather
// than by running a program. They change the shell's state (cd, set, export,
// read, local), steer its control flow (break, return, exit, eval) or are
// simply faster built in (echo, printf, test).
//
// Each one is written against the behaviour of bash 5.1 on Ubuntu 22.04 and,
// where they differ, BusyBox ash, down to the error messages and exit
// statuses, because those are what a probing script compares.

#include <arapuca/core/limits.hpp>
#include <arapuca/ssh/interpreter.hpp>
#include <arapuca/ssh/printf_format.hpp>
#include <arapuca/ssh/regex.hpp>
#include <arapuca/ssh/shell_text.hpp>
#include <arapuca/ssh/text_input.hpp>
#include <arapuca/telnet/device.hpp>
#include <arapuca/util/scoped_counter.hpp>
#include <arapuca/util/scoped_value.hpp>

#include <algorithm>
#include <array>
#include <cctype>
#include <cerrno>
#include <charconv>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <format>
#include <functional>
#include <iterator>
#include <limits>
#include <map>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <string_view>
#include <system_error>
#include <thread>
#include <utility>
#include <vector>

namespace arapuca::ssh {
namespace {

bool is_integer(std::string_view text) {
    std::size_t i = 0;
    while (i < text.size() && (text[i] == ' ' || text[i] == '\t')) {
        ++i;
    }
    if (i < text.size() && (text[i] == '-' || text[i] == '+')) {
        ++i;
    }
    const std::size_t digits = i;
    while (i < text.size() && text[i] >= '0' && text[i] <= '9') {
        ++i;
    }
    if (i == digits) {
        return false;
    }
    while (i < text.size() && (text[i] == ' ' || text[i] == '\t')) {
        ++i;
    }
    return i == text.size();
}

std::int64_t to_integer(std::string_view text) {
    std::string trimmed(text);
    trimmed.erase(0, trimmed.find_first_not_of(" \t"));
    errno = 0;
    const long long value = std::strtoll(trimmed.c_str(), nullptr, 10);
    if (errno == ERANGE) {
        return trimmed.starts_with('-') ? std::numeric_limits<std::int64_t>::min()
                                        : std::numeric_limits<std::int64_t>::max();
    }
    return value;
}

/// The integer comparisons of test: -eq -ne -lt -le -gt -ge.
bool compare_integers(std::string_view op, std::int64_t a, std::int64_t b) {
    if (op == "-eq") {
        return a == b;
    }
    if (op == "-ne") {
        return a != b;
    }
    if (op == "-lt") {
        return a < b;
    }
    if (op == "-le") {
        return a <= b;
    }
    if (op == "-gt") {
        return a > b;
    }
    return a >= b;
}

/// The fake processes `kill` knows about, matching what `ps aux` shows:
/// the host's, then the session's sshd and shell.
bool known_pid(const ShellContext& context, std::int64_t pid) {
    static constexpr std::array<std::int64_t, 7> kPids = {1, 412, 655, 1104, 1210, 2031, 41880};
    return std::find(kPids.begin(), kPids.end(), pid) != kPids.end() || pid == context.parent_pid ||
           pid == context.pid;
}

/// Whether `kill` finds a process. The device persona has a directory in
/// /proc for each of its processes, as Linux does.
bool process_exists(const ShellContext& context, std::int64_t pid) {
    if (context.persona == Persona::Busybox) {
        return pid > 0 && context.vfs.is_directory("/proc/" + std::to_string(pid));
    }
    return known_pid(context, pid);
}

bool valid_duration(std::string_view text) {
    if (text == "infinity" || text == "inf") {
        return true;
    }
    std::string number(text);
    if (!number.empty() && std::string_view("smhd").find(number.back()) != std::string_view::npos) {
        number.pop_back();
    }
    if (number.empty()) {
        return false;
    }
    char* end = nullptr;
    errno = 0;
    const double parsed = std::strtod(number.c_str(), &end);
    return end != nullptr && *end == '\0' && errno == 0 && parsed >= 0 && std::isfinite(parsed);
}

/// A duration as seconds: 2, 0.5, 1m, inf.
double duration_seconds(std::string_view text) {
    if (text == "inf" || text == "infinity") {
        return std::numeric_limits<double>::infinity();
    }
    std::string number(text);
    double scale = 1.0;
    if (!number.empty()) {
        switch (number.back()) {
            case 'm':
                scale = 60.0;
                number.pop_back();
                break;
            case 'h':
                scale = 3600.0;
                number.pop_back();
                break;
            case 'd':
                scale = 86400.0;
                number.pop_back();
                break;
            case 's':
                number.pop_back();
                break;
            default:
                break;
        }
    }
    return std::strtod(number.c_str(), nullptr) * scale;
}

/// The value of a `set -o` option name, as `set -o` lists it and `test -o`
/// reports it: the ones this shell models, from the session; the rest,
/// bash's defaults for an interactive login or a -c text. Nothing for a
/// name bash does not know, which `test -o` reports as false.
std::optional<bool> shell_option(const ShellContext& context, std::string_view name) {
    if (name == "errexit") {
        return context.errexit;
    }
    if (name == "nounset") {
        return context.nounset;
    }
    if (name == "noglob") {
        return context.noglob;
    }
    if (name == "xtrace") {
        return context.xtrace;
    }
    if (name == "pipefail") {
        return context.pipefail;
    }
    if (name == "noclobber") {
        return context.noclobber;
    }
    if (name == "braceexpand") {
        return context.braceexpand.value_or(context.persona == Persona::Bash);
    }
    // The rest are listed with bash's defaults: a terminal makes emacs,
    // histexpand, history and monitor on.
    const bool tty = context.interactive;
    if (name == "emacs" || name == "histexpand" || name == "history" || name == "monitor") {
        return tty;
    }
    if (name == "hashall" || name == "interactive-comments") {
        return true;
    }
    static const std::set<std::string_view, std::less<>> kOff = {"allexport",
                                                                 "errtrace",
                                                                 "functrace",
                                                                 "ignoreeof",
                                                                 "keyword",
                                                                 "noexec",
                                                                 "nolog",
                                                                 "notify",
                                                                 "onecmd",
                                                                 "physical",
                                                                 "posix",
                                                                 "privileged",
                                                                 "verbose",
                                                                 "vi"};
    if (kOff.contains(name)) {
        return false;
    }
    return std::nullopt;
}

}  // namespace

const std::map<std::string, Interpreter::Builtin, std::less<>>& Interpreter::builtins() {
    static const std::map<std::string, Builtin, std::less<>> kBuiltins = {
        {":", &Interpreter::b_colon},
        {"true", &Interpreter::b_colon},
        {"false", &Interpreter::b_false},
        {"echo", &Interpreter::b_echo},
        {"printf", &Interpreter::b_printf},
        {"test", &Interpreter::b_test},
        {"[", &Interpreter::b_test},
        // Typed, [[ is parsed as a compound command; this is the BusyBox
        // applet of that name, run as busybox [[ or by its path.
        {"[[", &Interpreter::b_test},
        {"set", &Interpreter::b_set},
        {"shift", &Interpreter::b_shift},
        {"unset", &Interpreter::b_unset},
        {"export", &Interpreter::b_export},
        {"readonly", &Interpreter::b_readonly},
        {"local", &Interpreter::b_local},
        {"declare", &Interpreter::b_local},
        {"typeset", &Interpreter::b_local},
        {"read", &Interpreter::b_read},
        {"mapfile", &Interpreter::b_mapfile},
        {"readarray", &Interpreter::b_mapfile},
        {"eval", &Interpreter::b_eval},
        {"exec", &Interpreter::b_exec},
        {".", &Interpreter::b_source},
        {"source", &Interpreter::b_source},
        {"return", &Interpreter::b_return},
        {"break", &Interpreter::b_break},
        {"continue", &Interpreter::b_continue},
        {"exit", &Interpreter::b_exit},
        {"logout", &Interpreter::b_exit},
        {"cd", &Interpreter::b_cd},
        {"type", &Interpreter::b_type},
        {"command", &Interpreter::b_command},
        {"hash", &Interpreter::b_hash},
        {"alias", &Interpreter::b_alias},
        {"unalias", &Interpreter::b_unalias},
        {"ulimit", &Interpreter::b_ulimit},
        {"umask", &Interpreter::b_umask},
        {"kill", &Interpreter::b_kill},
        {"let", &Interpreter::b_let},
        {"sh", &Interpreter::b_shell},
        {"bash", &Interpreter::b_shell},
        {"dash", &Interpreter::b_shell},
        {"ash", &Interpreter::b_shell},
        {"nohup", &Interpreter::b_wrapper},
        {"timeout", &Interpreter::b_wrapper},
        {"nice", &Interpreter::b_wrapper},
        {"setsid", &Interpreter::b_wrapper},
        {"stdbuf", &Interpreter::b_wrapper},
        {"sudo", &Interpreter::b_wrapper},
        {"flock", &Interpreter::b_wrapper},
        {"script", &Interpreter::b_wrapper},
        {"env", &Interpreter::b_env},
        {"xargs", &Interpreter::b_xargs},
        {"sleep", &Interpreter::b_sleep},
        {"usleep", &Interpreter::b_sleep},
        {"time", &Interpreter::b_time},
        {"busybox", &Interpreter::b_busybox},
        {"trap", &Interpreter::b_trap},
        {"wait", &Interpreter::b_wait},
        {"jobs", &Interpreter::b_jobs},
        {"fg", &Interpreter::b_fg},
        {"bg", &Interpreter::b_fg},
        {"getopts", &Interpreter::b_getopts},
        {"disown", &Interpreter::b_disown},
        {"shopt", &Interpreter::b_shopt},
        {"times", &Interpreter::b_times},
        {"pushd", &Interpreter::b_dirstack},
        {"popd", &Interpreter::b_dirstack},
        {"dirs", &Interpreter::b_dirstack},
        {"help", &Interpreter::b_help},
        {"builtin", &Interpreter::b_builtin},
        {"enable", &Interpreter::b_enable},
        {"caller", &Interpreter::b_caller},
        {"bind", &Interpreter::b_bind},
        {"suspend", &Interpreter::b_suspend},
    };
    return kBuiltins;
}

// The builtin table holds member function pointers of one signature, so
// these two stay members although they need no state.
// NOLINTNEXTLINE(readability-convert-member-functions-to-static)
int Interpreter::b_colon(Args& /*argv*/, Io& /*io*/) {
    return 0;
}

// NOLINTNEXTLINE(readability-convert-member-functions-to-static)
int Interpreter::b_false(Args& /*argv*/, Io& /*io*/) {
    return 1;
}

// --- echo and printf -----------------------------------------------------------

int Interpreter::b_echo(Args& argv, Io& io) {
    bool newline = true;
    // dash's echo takes only an exact -n and always reads backslashes;
    // ash's echo is bash's.
    bool escapes = plain_dash();
    std::size_t i = 1;
    if (plain_dash() && i < argv.size() && argv[i] == "-n") {
        newline = false;
        ++i;
    }
    for (; !plain_dash() && i < argv.size(); ++i) {
        const std::string& option = argv[i];
        if (option.size() < 2 || option[0] != '-' ||
            option.find_first_not_of("neE", 1) != std::string::npos) {
            break;
        }
        for (const char flag : std::string_view(option).substr(1)) {
            if (flag == 'n') {
                newline = false;
            } else if (flag == 'e') {
                escapes = true;
            } else {
                escapes = false;
            }
        }
    }

    std::string text;
    for (std::size_t k = i; k < argv.size(); ++k) {
        if (k > i) {
            text += ' ';
        }
        text += argv[k];
    }
    if (escapes) {
        const Decoded decoded =
            decode_escapes(text, plain_dash() ? EscapeStyle::DashEcho : EscapeStyle::Echo);
        out(io, decoded.text);
        if (decoded.stop) {
            return 0;
        }
    } else {
        out(io, text);
    }
    if (newline) {
        out(io, "\n");
    }
    return 0;
}

int Interpreter::b_printf(Args& argv, Io& io) {
    std::size_t first = 1;
    std::string target_var;
    if (argv.size() > 2 && argv[1] == "-v") {
        target_var = argv[2];
        first = 3;
    }
    if (first < argv.size() && argv[first] == "--") {
        ++first;
    }
    if (first >= argv.size() && ash()) {
        err(io, ash_applet_prefix() + "usage: printf FORMAT [ARGUMENT...]\n");
        return 2;
    }
    if (first >= argv.size()) {
        err(io, prefix() + "printf: usage: printf [-v var] format [arguments]\n");
        return 2;
    }
    if (!target_var.empty() && !script::is_name(target_var)) {
        err(io, prefix() + "printf: `" + target_var + "': not a valid identifier\n");
        return 2;
    }

    const Charge budget = [this](std::size_t units) {
        charge(units);
        return true;
    };
    const Args arguments(argv.begin() + static_cast<std::ptrdiff_t>(first) + 1, argv.end());
    const Decoded format = decode_escapes(argv[first], EscapeStyle::Printf);
    PrintfResult result = format_printf(format.text, arguments, budget, limits::kMaxPipeBytes);
    for (const auto& message : result.errors) {
        // BusyBox: "sh: invalid number 'abc'".
        const std::string_view invalid = ": invalid number";
        if (ash() && message.ends_with(invalid)) {
            err(io,
                ash_applet_prefix() + "invalid number '" +
                    message.substr(0, message.size() - invalid.size()) + "'\n");
            continue;
        }
        err(io, prefix() + "printf: " + message + "\n");
    }
    if (!target_var.empty()) {
        return set_var(target_var, std::move(result.text), io) ? result.status : 1;
    }
    out(io, result.text);
    return result.status;
}

// --- test, [ and [[ -------------------------------------------------------------

std::optional<bool> Interpreter::test_string(std::string_view op, std::string_view operand) const {
    if (op == "-n") {
        return !operand.empty();
    }
    if (op == "-z") {
        return operand.empty();
    }
    if (op == "-t") {
        // Real test is true when the descriptor is open on a terminal.
        // This shell's descriptors 0, 1 and 2 are the terminal exactly
        // when the session has one; 3 to 9 are files a redirection opened,
        // and anything else is not open at all. All of those are false.
        return ctx_->has_terminal() && (operand == "0" || operand == "1" || operand == "2");
    }
    if (op == "-v") {
        return get_var(operand).has_value();
    }
    if (op == "-o") {
        if (ctx_->persona != Persona::Bash) {
            // dash and ash list only the four options they model; anything
            // else is false, as an unknown name is in bash.
            return (operand == "errexit" && ctx_->errexit) ||
                   (operand == "nounset" && ctx_->nounset) ||
                   (operand == "noglob" && ctx_->noglob) || (operand == "xtrace" && ctx_->xtrace);
        }
        return shell_option(*ctx_, operand).value_or(false);
    }
    return std::nullopt;
}

std::optional<bool> Interpreter::test_special_file(std::string_view op,
                                                   const std::string& path) const {
    if (op == "-L" || op == "-h") {
        // Asked of the link itself, not of what it points at.
        const VfsNode* node = ctx_->vfs.find_link(path);
        return node != nullptr && node->is_link();
    }
    if (op == "-c" || op == "-b" || op == "-p" || op == "-S") {
        const VfsNode* node = ctx_->vfs.find(path);
        if (node == nullptr || node->mode.empty()) {
            return false;
        }
        char wanted = 's';
        if (op == "-c") {
            wanted = 'c';
        } else if (op == "-b") {
            wanted = 'b';
        } else if (op == "-p") {
            wanted = 'p';
        }
        return node->mode.front() == wanted;
    }
    static const std::set<std::string, std::less<>> kNever = {"-g", "-u", "-k", "-N"};
    if (kNever.contains(op)) {
        return false;
    }
    return std::nullopt;
}

bool Interpreter::test_file(std::string_view op,
                            const VfsNode& node,
                            const std::string& path) const {
    // Asked of where the path leads: a link into /root is still /root.
    const std::string real = ctx_->vfs.canonical(path, true).value_or(path);
    const bool denied = !may_read(*ctx_, real);
    if (op == "-e" || op == "-a") {
        return true;
    }
    if (op == "-f") {
        return !node.is_directory && (node.mode.empty() || node.mode.front() == '-');
    }
    if (op == "-d") {
        return node.is_directory;
    }
    if (op == "-s") {
        // The bytes actually in the file, not the size its directory entry
        // declares: a stub with a declared size and no content is empty.
        // A directory or a link keeps its listed size.
        return node.is_directory || node.is_link() ? node.size() > 0 : !node.content.empty();
    }
    if (op == "-r") {
        return !denied;
    }
    if (op == "-w") {
        return can_write(real);
    }
    if (op == "-x") {
        return may_execute(*ctx_, real);
    }
    if (op == "-O" || op == "-G") {
        return node.owner == (ctx_->username == "root" ? std::string("root") : ctx_->username);
    }
    return false;
}

bool Interpreter::test_unary(std::string_view op, std::string_view operand) const {
    if (const auto result = test_string(op, operand)) {
        return *result;
    }
    const std::string path = ctx_->resolve(operand);
    if (const auto result = test_special_file(op, path)) {
        return *result;
    }
    const VfsNode* node = operand.empty() ? nullptr : ctx_->vfs.find(path);
    return node != nullptr && test_file(op, *node, path);
}

namespace {

bool compare_test_files(const ShellContext& context,
                        std::string_view op,
                        std::string_view left,
                        std::string_view right) {
    const auto* first = left.empty() ? nullptr : context.find(left);
    const auto* second = right.empty() ? nullptr : context.find(right);
    if (op == "-ef") {
        return first != nullptr && second != nullptr &&
               (first == second || (first->inode != 0 && first->inode == second->inode));
    }
    if (op == "-ot") {
        std::swap(first, second);
    }
    return first != nullptr && (second == nullptr || first->mtime_order > second->mtime_order);
}

}  // namespace

std::optional<bool> Interpreter::test_binary(std::string_view left,
                                             std::string_view op,
                                             std::string_view right,
                                             Io& io,
                                             bool double_bracket,
                                             int& status) {
    if (op == "=" || op == "==") {
        return left == right;
    }
    if (op == "!=") {
        return left != right;
    }
    if (op == "<") {
        return left < right;
    }
    if (op == ">") {
        return left > right;
    }
    if (op == "-nt" || op == "-ot" || op == "-ef") {
        return compare_test_files(*ctx_, op, left, right);
    }
    static const std::set<std::string, std::less<>> kNumeric = {
        "-eq", "-ne", "-lt", "-le", "-gt", "-ge"};
    if (!kNumeric.contains(op)) {
        return std::nullopt;
    }
    std::int64_t a = 0;
    std::int64_t b = 0;
    if (double_bracket) {
        // Inside [[ ]] the operands of -eq and friends are arithmetic.
        a = arithmetic(expand_arithmetic_text(left, io), io);
        b = arithmetic(expand_arithmetic_text(right, io), io);
    } else {
        for (const auto operand : {left, right}) {
            if (!is_integer(operand)) {
                const std::string where = ctx_->persona == Persona::Busybox ? "" : "[: ";
                err(io,
                    prefix() + where + std::string(operand) + ": integer expression expected\n");
                status = 2;
                return false;
            }
        }
        a = to_integer(left);
        b = to_integer(right);
    }
    return compare_integers(op, a, b);
}

namespace {

bool is_test_binary(std::string_view op) {
    static const std::set<std::string, std::less<>> kBinary = {
        "=", "==", "!=", "<", ">", "-eq", "-ne", "-lt", "-le", "-gt", "-ge", "-nt", "-ot", "-ef"};
    return kBinary.contains(op);
}

/// The grammar of test and [: -o below -a below !, with brackets. POSIX's
/// rules by argument count fall out of trying the longest reading first.
/// Recursion is bounded by kMaxTestDepth.
class TestParser {
public:
    struct Hooks {
        std::function<bool(std::string_view, std::string_view)> unary;
        std::function<std::optional<bool>(std::string_view, std::string_view, std::string_view)>
            binary;
        std::function<void(const std::string&)> error;
        std::function<void()> charge;
        /// dash's messages: the word a parse stopped at, not bash's count.
        bool dash = false;
        bool ash = false;
    };

    TestParser(const std::vector<std::string>& args,
               std::size_t begin,
               std::size_t end,
               Hooks hooks)
        : args_(&args), pos_(begin), end_(end), hooks_(std::move(hooks)) {}

    bool run(int& status) {
        if (pos_ == end_) {
            return false;
        }
        const bool value = or_expr();
        if (pos_ != end_ && status_ == 0) {
            // BusyBox's test names the first word it could not use.
            hooks_.error(hooks_.dash
                             ? at(hooks_.ash ? pos_ : last_primary_) + ": unexpected operator\n"
                             : std::string("[: too many arguments\n"));
            status_ = 2;
        }
        status = status_;
        return value;
    }

    [[nodiscard]] int status() const {
        return status_;
    }

    void set_status(int status) {
        status_ = status;
    }

private:
    static constexpr std::size_t kMaxTestDepth = 64;

    [[nodiscard]] const std::string& at(std::size_t i) const {
        return (*args_)[i];
    }

    // NOLINTBEGIN(misc-no-recursion): bounded by kMaxTestDepth
    bool or_expr() {
        bool value = and_expr();
        while (pos_ < end_ && at(pos_) == "-o" && pos_ + 1 < end_) {
            ++pos_;
            const bool right = and_expr();
            value = value || right;
        }
        return value;
    }

    bool and_expr() {
        bool value = primary();
        while (pos_ < end_ && at(pos_) == "-a" && pos_ + 1 < end_) {
            ++pos_;
            const bool right = primary();
            value = value && right;
        }
        return value;
    }

    bool primary() {
        hooks_.charge();
        if (depth_ >= kMaxTestDepth || pos_ >= end_) {
            status_ = 2;
            return false;
        }
        const util::ScopedCounter nesting(depth_);
        const std::size_t remaining = end_ - pos_;
        const std::string& first = at(pos_);
        last_primary_ = pos_;
        if (hooks_.dash && remaining == 2 && is_test_binary(at(pos_ + 1)) && at(pos_ + 1) != "==" &&
            first != "!" && first != "(" && !is_unary(first)) {
            hooks_.error(at(pos_ + 1) + ": argument expected\n");
            status_ = 2;
            pos_ = end_;
            return false;
        }
        if (first == "!" && remaining > 1) {
            ++pos_;
            return !primary();
        }
        if (first == "(" && (remaining > 2 || (hooks_.dash && remaining == 2))) {
            return bracketed();
        }
        if (remaining >= 3) {
            if (const auto value = hooks_.binary(first, at(pos_ + 1), at(pos_ + 2))) {
                pos_ += 3;
                return *value;
            }
        }
        if (remaining >= 2 && is_unary(first)) {
            const bool value = hooks_.unary(first, at(pos_ + 1));
            pos_ += 2;
            return value;
        }
        ++pos_;
        return !first.empty();
    }

    bool bracketed() {
        ++pos_;
        const bool value = or_expr();
        if (pos_ < end_ && at(pos_) == ")") {
            ++pos_;
        } else {
            if (status_ == 0) {
                hooks_.error(hooks_.dash ? "closing paren expected\n" : "[: `)' expected\n");
            }
            status_ = 2;
        }
        return value;
    }

    // NOLINTEND(misc-no-recursion)

    static bool is_unary(std::string_view op) {
        static const std::set<std::string, std::less<>> kUnary = {
            "-a", "-b", "-c", "-d", "-e", "-f", "-g", "-h", "-k", "-n", "-o", "-p", "-r",
            "-s", "-t", "-u", "-v", "-w", "-x", "-z", "-G", "-L", "-N", "-O", "-S"};
        return kUnary.contains(op);
    }

    const std::vector<std::string>* args_;
    std::size_t pos_;
    std::size_t end_;
    std::size_t depth_ = 0;
    std::size_t last_primary_ = 0;
    int status_ = 0;
    Hooks hooks_;
};

/// The grammar of [[ ]], which differs from test's: && and || instead of -a
/// and -o, pattern matching on the right of ==, and no expansion at all on
/// the side of && or || that is not evaluated, so its command substitutions
/// never run.
class ConditionalParser {
public:
    struct Hooks {
        std::function<std::string(const std::string&)> expand;
        std::function<bool(const std::string&, const std::string&)> match;
        std::function<bool(std::string_view, const std::string&)> unary;
        std::function<std::optional<bool>(const std::string&, std::string_view, const std::string&)>
            binary;
        std::function<void()> charge;
        /// [[ =~ ]]: 0 matched, 1 not, 2 a pattern that does not compile.
        std::function<int(const std::string&, const std::string&)> regex;
    };

    ConditionalParser(const std::vector<std::string>& raw, Hooks hooks)
        : raw_(&raw), end_(raw.size() - 1), hooks_(std::move(hooks)) {}

    /// 0 true, 1 false, 2 a malformed expression.
    int run() {
        const bool value = or_expr(true);
        if (pos_ != end_ || malformed_) {
            return 2;
        }
        return value ? 0 : 1;
    }

private:
    static constexpr std::size_t kMaxDepth = 64;

    [[nodiscard]] const std::string& at(std::size_t i) const {
        return (*raw_)[i];
    }

    // NOLINTBEGIN(misc-no-recursion): bounded by kMaxDepth
    bool or_expr(bool live) {
        bool value = and_expr(live);
        while (pos_ < end_ && at(pos_) == "||") {
            ++pos_;
            const bool right = and_expr(live && !value);
            value = value || right;
        }
        return value;
    }

    bool and_expr(bool live) {
        bool value = primary(live);
        while (pos_ < end_ && at(pos_) == "&&") {
            ++pos_;
            const bool right = primary(live && value);
            value = value && right;
        }
        return value;
    }

    bool primary(bool live) {
        hooks_.charge();
        if (depth_ >= kMaxDepth || pos_ >= end_) {
            malformed_ = true;
            return false;
        }
        const util::ScopedCounter nesting(depth_);
        const std::string& word = at(pos_);
        if (word == "!") {
            ++pos_;
            return !primary(live);
        }
        if (word == "(") {
            ++pos_;
            const bool value = or_expr(live);
            if (pos_ < end_ && at(pos_) == ")") {
                ++pos_;
            } else {
                malformed_ = true;
            }
            return value;
        }
        // =~ exists only inside [[, so test and [ never see it.
        if (pos_ + 2 < end_ && (is_test_binary(at(pos_ + 1)) || at(pos_ + 1) == "=~")) {
            return binary(live);
        }
        if (pos_ + 1 < end_ && is_unary(word)) {
            const std::string& operand = at(pos_ + 1);
            pos_ += 2;
            return live && hooks_.unary(word, hooks_.expand(operand));
        }
        ++pos_;
        return live && !hooks_.expand(word).empty();
    }

    // NOLINTEND(misc-no-recursion)

    bool binary(bool live) {
        const std::string& left_raw = at(pos_);
        const std::string& op = at(pos_ + 1);
        const std::string& right_raw = at(pos_ + 2);
        pos_ += 3;
        if (!live) {
            return false;
        }
        const std::string left = hooks_.expand(left_raw);
        if (op == "==" || op == "=" || op == "!=") {
            const bool matched = hooks_.match(left, right_raw);
            return op == "!=" ? !matched : matched;
        }
        if (op == "=~") {
            const int matched = hooks_.regex(left, hooks_.expand(right_raw));
            if (matched == 2) {
                malformed_ = true;
            }
            return matched == 0;
        }
        return hooks_.binary(left, op, hooks_.expand(right_raw)).value_or(false);
    }

    static bool is_unary(std::string_view op) {
        static const std::set<std::string, std::less<>> kUnary = {
            "-a", "-b", "-c", "-d", "-e", "-f", "-g", "-h", "-k", "-n", "-p", "-r", "-s",
            "-t", "-u", "-v", "-w", "-x", "-z", "-G", "-L", "-N", "-O", "-S", "-o"};
        return kUnary.contains(op);
    }

    const std::vector<std::string>* raw_;
    std::size_t pos_ = 1;  // after the [[
    std::size_t end_;      // the ]]
    std::size_t depth_ = 0;
    bool malformed_ = false;
    Hooks hooks_;
};

}  // namespace

bool Interpreter::test_expression(
    const Args& args, std::size_t begin, std::size_t end, Io& io, int& status) {
    TestParser::Hooks hooks;
    hooks.unary = [this](std::string_view op, std::string_view operand) {
        return test_unary(op, operand);
    };
    // ash's test is BusyBox's applet, which names neither [ nor the line.
    const std::string lead = ash() ? ash_applet_prefix() : prefix();
    const std::string name = dash() && !ash() ? args.front() + ": " : std::string();
    hooks.binary = [this, &io, &status, &name, &lead](
                       std::string_view left,
                       std::string_view op,
                       std::string_view right) -> std::optional<bool> {
        if (!is_test_binary(op) || (plain_dash() && op == "==")) {
            return std::nullopt;
        }
        if (dash() && status != 0) {
            return false;  // dash stops at its first error
        }
        if (dash() && op.starts_with('-') && op != "-nt" && op != "-ot" && op != "-ef") {
            for (const auto operand : {left, right}) {
                if (!is_integer(operand)) {
                    err(io,
                        lead + name +
                            (ash() ? std::string(operand) + ": bad number"
                                   : "Illegal number: " + std::string(operand)) +
                            "\n");
                    status = 2;
                    return false;
                }
            }
        }
        return test_binary(left, op, right, io, false, status).value_or(false);
    };
    hooks.error = [this, &io, &name, &lead](const std::string& message) {
        const std::string_view unexpected = ": unexpected operator\n";
        if (ash() && message.ends_with(unexpected)) {
            err(io,
                lead + message.substr(0, message.size() - unexpected.size()) +
                    ": unknown operand\n");
            return;
        }
        err(io, lead + name + message);
    };
    hooks.charge = [this] { charge(1); };
    hooks.dash = dash();
    hooks.ash = ash();
    TestParser parser(args, begin, end, std::move(hooks));
    int parsed = 0;
    const bool value = parser.run(parsed);
    if (status == 0) {
        status = parsed;
    }
    return value;
}

int Interpreter::b_test(Args& argv, Io& io) {
    std::size_t end = argv.size();
    if (argv.front() == "[[") {
        if (argv.back() != "]]" || argv.size() < 2) {
            err(io, ash_applet_prefix() + "missing ]]\n");
            return 2;
        }
        --end;
    } else if (argv.front() == "[") {
        if (argv.back() != "]") {
            if (ash()) {
                err(io, ash_applet_prefix() + "missing ]\n");
            } else {
                err(io, prefix() + (dash() ? "[: missing ]\n" : "[: missing `]'\n"));
            }
            return 2;
        }
        --end;
    }
    int status = 0;
    const bool value = test_expression(argv, 1, end, io, status);
    if (status != 0) {
        return status;
    }
    return value ? 0 : 1;
}

int Interpreter::run_double_bracket(const std::vector<std::string>& raw, Io& io) {
    // raw[0] is [[ and the last word is ]].
    if (raw.size() < 2 || raw.back() != "]]") {
        err(io, prefix() + "syntax error in conditional expression\n");
        return 2;
    }
    const Charge budget = [this](std::size_t units) {
        charge(units);
        return true;
    };
    int status = 0;
    ConditionalParser::Hooks hooks;
    hooks.expand = [this, &io](const std::string& word) { return expand_single(word, io); };
    hooks.match = [this, &io, &budget](const std::string& left, const std::string& pattern) {
        return pattern_match(expand_pattern(pattern, io), left, budget);
    };
    hooks.unary = [this](std::string_view op, const std::string& operand) {
        return test_unary(op, operand);
    };
    hooks.binary = [this, &io, &status](
                       const std::string& left, std::string_view op, const std::string& right) {
        return test_binary(left, op, right, io, true, status);
    };
    hooks.charge = [this] { charge(1); };
    // A real ERE, on the bounded Pike VM grep uses: linear in the text and
    // the pattern, and charged to the same budget. bash sets the array
    // BASH_REMATCH: the whole match, then each group, "" for a group that
    // took no part; no match leaves it empty.
    hooks.regex = [this, &budget](const std::string& left, const std::string& pattern) {
        try {
            const Regex regex(pattern, Regex::Flavor::Extended);
            const auto found = regex.search(left, 0, budget);
            if (dash()) {
                return found ? 0 : 1;
            }
            ShellContext::Array groups;
            if (found) {
                for (std::size_t group = 0; group <= regex.groups(); ++group) {
                    const std::size_t begin = found->begin(group);
                    groups.indexed[static_cast<std::int64_t>(group)] =
                        begin == std::string::npos ? std::string()
                                                   : left.substr(begin, found->end(group) - begin);
                }
            }
            ctx_->vars.erase("BASH_REMATCH");
            ctx_->arrays["BASH_REMATCH"] = std::move(groups);
            recount_variables();
            return found ? 0 : 1;
        } catch (const RegexError&) {
            return 2;
        }
    };
    ConditionalParser parser(raw, std::move(hooks));
    const int result = parser.run();
    if (result == 2 || status != 0) {
        if (status == 0) {
            err(io, prefix() + "syntax error in conditional expression\n");
        }
        return 2;
    }
    return result;
}

// --- variables and options -------------------------------------------------------

namespace {

/// Every variable, exported or not, as `set` lists them; bash lists its
/// arrays among them, in name order.
std::string list_variables(const ShellContext& context) {
    std::map<std::string, std::string> all;
    // bash's set prints a value with a control character as $'...'.
    // ash keeps single quotes.
    const bool bash = context.persona == Persona::Bash;
    const auto quote = [bash](std::string_view value) {
        return bash && has_control(value) ? ansic_quote(value) : shell_quote(value);
    };
    for (const auto& [name, value] : context.env) {
        all[name] = quote(value);
    }
    for (const auto& [name, value] : context.vars) {
        all[name] = quote(value);
    }
    for (const auto& [name, array] : context.arrays) {
        all[name] = Interpreter::array_listing(name, array).substr(name.size() + 1);
    }
    std::string listing;
    for (const auto& [name, value] : all) {
        listing += name;
        listing += '=';
        listing += value;
        listing += '\n';
    }
    return listing;
}

std::string option_table(const ShellContext& context) {
    const auto row = [](std::string_view name, bool on) {
        std::string line(name);
        line.append(15 - std::min<std::size_t>(15, name.size()), ' ');
        line += on ? "\ton\n" : "\toff\n";
        return line;
    };
    if (context.persona != Persona::Bash) {
        return row("errexit", context.errexit) + row("noglob", context.noglob) +
               row("nounset", context.nounset) + row("xtrace", context.xtrace);
    }
    // bash 5.1 lists every option, in name order; the ones this shell does
    // not model show bash's defaults for an interactive login or a -c text.
    // The values come from shell_option, the same source test -o reports,
    // so the two cannot drift apart.
    std::string out;
    for (const std::string_view name : {"allexport",
                                        "braceexpand",
                                        "emacs",
                                        "errexit",
                                        "errtrace",
                                        "functrace",
                                        "hashall",
                                        "histexpand",
                                        "history",
                                        "ignoreeof",
                                        "interactive-comments",
                                        "keyword",
                                        "monitor",
                                        "noclobber",
                                        "noexec",
                                        "noglob",
                                        "nolog",
                                        "notify",
                                        "nounset",
                                        "onecmd",
                                        "physical",
                                        "pipefail",
                                        "posix",
                                        "privileged",
                                        "verbose",
                                        "vi",
                                        "xtrace"}) {
        out += row(name, shell_option(context, name).value_or(false));
    }
    return out;
}

/// set -o name and set +o name. False for a name bash does not know.
bool set_named_option(ShellContext& context, std::string_view option, bool on) {
    if (option == "errexit") {
        context.errexit = on;
    } else if (option == "nounset") {
        context.nounset = on;
    } else if (option == "noglob") {
        context.noglob = on;
    } else if (option == "braceexpand") {
        context.braceexpand = on;
    } else if (option == "pipefail") {
        context.pipefail = on;
    } else if (option == "xtrace") {
        context.xtrace = on;
    } else if (option == "noclobber") {
        context.noclobber = on;
    } else {
        static const std::set<std::string, std::less<>> kAccepted = {"posix",
                                                                     "vi",
                                                                     "emacs",
                                                                     "monitor",
                                                                     "notify",
                                                                     "allexport",
                                                                     "noclobber",
                                                                     "noexec",
                                                                     "verbose",
                                                                     "history",
                                                                     "hashall",
                                                                     "ignoreeof",
                                                                     "interactive-comments",
                                                                     "keyword",
                                                                     "onecmd",
                                                                     "physical",
                                                                     "privileged",
                                                                     "errtrace",
                                                                     "functrace",
                                                                     "nolog"};
        return kAccepted.contains(option);
    }
    return true;
}

/// set -eux and set +e. Returns the first letter bash would refuse.
std::optional<char> set_flags(ShellContext& context, std::string_view flags, bool on) {
    for (const char flag : flags) {
        switch (flag) {
            case 'e':
                context.errexit = on;
                break;
            case 'u':
                context.nounset = on;
                break;
            case 'f':
                context.noglob = on;
                break;
            case 'x':
                context.xtrace = on;
                break;
            case 'C':
                context.noclobber = on;
                break;
            default:
                if (std::string_view("abhkmnpvtBCHPT").find(flag) == std::string_view::npos) {
                    return flag;
                }
        }
    }
    return std::nullopt;
}

struct DeclareOptions {
    bool do_export = false;
    bool do_readonly = false;
    bool print = false;
    bool list_functions = false;
    bool global = false;  ///< -g: in a function, the global variable
    char attribute = 0;   ///< i, l, u or n; the last one given wins
    char array = 0;       ///< a or A
    std::vector<std::string> names;
};

DeclareOptions parse_declare(const std::vector<std::string>& argv) {
    DeclareOptions options;
    for (std::size_t i = 1; i < argv.size(); ++i) {
        const std::string& word = argv[i];
        const bool flag_word = word.size() > 1 && (word[0] == '-' || word[0] == '+') &&
                               script::split_assignment(word).name.empty();
        if (!flag_word) {
            options.names.push_back(word);
            continue;
        }
        for (const char flag : std::string_view(word).substr(1)) {
            options.do_export = options.do_export || flag == 'x';
            options.do_readonly = options.do_readonly || flag == 'r';
            options.print = options.print || flag == 'p';
            options.list_functions = options.list_functions || flag == 'f' || flag == 'F';
            options.global = options.global || flag == 'g';
            if (word[0] == '-' && (flag == 'i' || flag == 'l' || flag == 'u' || flag == 'n')) {
                options.attribute = flag;
            }
            if (word[0] == '-' && (flag == 'a' || flag == 'A')) {
                options.array = options.array == 'A' ? 'A' : flag;
            }
        }
    }
    return options;
}

/// A value as declare -p prints it: in double quotes, with the four
/// characters special there escaped.
std::string declare_quoted(std::string_view value) {
    return declare_quote(value);
}

/// The attribute letters declare -p shows for a variable, in bash's order:
/// a or A, then i, l, n, r, u, x.
std::string declare_attributes(const ShellContext& context, const std::string& name) {
    std::string attributes;
    if (const auto array = context.arrays.find(name); array != context.arrays.end()) {
        attributes += array->second.associative ? 'A' : 'a';
    }
    const auto attribute = context.var_attributes.find(name);
    const char kind = attribute == context.var_attributes.end() ? '\0' : attribute->second;
    if (kind == 'i' || kind == 'l' || kind == 'n') {
        attributes += kind;
    }
    if (context.readonly.contains(name)) {
        attributes += 'r';
    }
    if (kind == 'u') {
        attributes += 'u';
    }
    if (context.env.contains(name)) {
        attributes += 'x';
    }
    return attributes;
}

/// declare -p, or declare with no names: every variable, or the ones named,
/// with their attributes: r for readonly, x for exported.
std::string declare_listing(const ShellContext& context,
                            const std::vector<std::string>& names,
                            char only_arrays = 0) {
    std::map<std::string, std::string> all;
    if (only_arrays == 0) {
        all = context.env;
        for (const auto& [name, value] : context.vars) {
            all[name] = value;
        }
    }
    for (const auto& [name, array] : context.arrays) {
        if (only_arrays == 0 || (only_arrays == 'A') == array.associative) {
            all[name] = Interpreter::array_listing(name, array).substr(name.size() + 1);
        }
    }
    // Outside every function bash lists FUNCNAME declared, with no value.
    const bool bare_funcname = context.persona == Persona::Bash && names.empty() &&
                               only_arrays != 'A' && !context.arrays.contains("FUNCNAME");
    if (bare_funcname) {
        all["FUNCNAME"] = "";
    }
    std::string listing;
    for (const auto& [name, value] : all) {
        if (!names.empty() && std::find(names.begin(), names.end(), name) == names.end()) {
            continue;
        }
        if (bare_funcname && name == "FUNCNAME") {
            listing += "declare -a FUNCNAME\n";
            continue;
        }
        const std::string attributes = declare_attributes(context, name);
        listing += "declare -" + (attributes.empty() ? std::string("-") : attributes) + " " + name +
                   "=" + (context.arrays.contains(name) ? value : declare_quoted(value)) + "\n";
    }
    return listing;
}

/// read's options. Returns the error to print for a bad one.
/// One read option that takes a value: -p, -t, -u, -a, -n, -N or -d.
/// False for any other word.
bool read_value_option(const std::string& word, const std::string& value, ReadOptions& options) {
    if (word == "-a") {
        options.array = value;
    } else if (word == "-t") {
        options.timeout = value;
    } else if (word == "-u") {
        options.fd = value;
    } else if (word == "-n" || word == "-N") {
        options.count = is_integer(value)
                            ? static_cast<std::size_t>(std::max<std::int64_t>(0, to_integer(value)))
                            : 0;
        // -n reads up to N chars and still stops at the delimiter; -N
        // reads exactly N, and the delimiter is just a character.
        options.exact = word == "-N";
    } else if (word == "-d") {
        options.delimiter = value.empty() ? '\0' : value.front();
    } else {
        return word == "-p";  // the prompt is not shown: there is no terminal to ask
    }
    return true;
}

std::optional<std::string> parse_read(const std::vector<std::string>& argv, ReadOptions& options) {
    for (std::size_t i = 1; i < argv.size(); ++i) {
        const std::string& word = argv[i];
        if (i + 1 < argv.size() && read_value_option(word, argv[i + 1], options)) {
            ++i;
        } else if (word == "-r") {
            options.raw = true;
        } else if (word.starts_with('-') && word.size() > 1) {
            if (word.find_first_not_of("rse", 1) != std::string::npos) {
                return "read: " + word + ": invalid option\n";
            }
            options.raw = options.raw || word.find('r') != std::string::npos;
        } else {
            options.names.push_back(word);
        }
    }
    std::vector<std::string> names = options.names;
    if (options.array) {
        names.push_back(*options.array);
    }
    for (const auto& name : names) {
        if (!script::is_name(name)) {
            return "read: `" + name + "': not a valid identifier\n";
        }
    }
    return std::nullopt;
}

/// Every field of a line, split by IFS, as read -a takes them.
std::vector<std::string> all_fields(const std::string& line, const std::string& ifs) {
    const auto is_ifs = [&](char c) { return ifs.find(c) != std::string::npos; };
    const auto is_space = [&](char c) { return (c == ' ' || c == '\t' || c == '\n') && is_ifs(c); };
    std::vector<std::string> fields;
    std::size_t at = 0;
    while (true) {
        while (at < line.size() && is_space(line[at])) {
            ++at;
        }
        if (at >= line.size()) {
            break;
        }
        std::string value;
        while (at < line.size() && !is_ifs(line[at])) {
            value.push_back(line[at++]);
        }
        if (at < line.size() && !is_space(line[at])) {
            ++at;  // one non-blank delimiter
        }
        fields.push_back(std::move(value));
    }
    return fields;
}

/// The fields read gives its names: one per name, the last taking the rest
/// of the line, split by IFS with its blanks trimmed.
std::vector<std::string> read_fields(const std::string& line,
                                     const std::string& ifs,
                                     std::size_t count) {
    const auto is_ifs = [&](char c) { return ifs.find(c) != std::string::npos; };
    const auto is_space = [&](char c) { return (c == ' ' || c == '\t' || c == '\n') && is_ifs(c); };
    std::vector<std::string> fields;
    std::size_t at = 0;
    for (std::size_t n = 0; n < count; ++n) {
        while (at < line.size() && is_space(line[at])) {
            ++at;
        }
        std::string value;
        if (n + 1 == count) {
            value = line.substr(std::min(at, line.size()));
            while (!value.empty() && is_space(value.back())) {
                value.pop_back();
            }
        } else {
            while (at < line.size() && !is_ifs(line[at])) {
                value.push_back(line[at++]);
            }
            if (at < line.size() && !is_space(line[at])) {
                ++at;  // one non-blank delimiter
            }
        }
        fields.push_back(std::move(value));
    }
    return fields;
}

}  // namespace

namespace {

/// What dash says of a set word it does not take: an option name after -o
/// or +o, or a letter. Nothing when dash takes it.
std::optional<std::string> dash_set_error(bool dash,
                                          std::string_view word,
                                          std::string_view option) {
    static const std::set<std::string, std::less<>> kDashOptions = {"allexport",
                                                                    "errexit",
                                                                    "ignoreeof",
                                                                    "interactive",
                                                                    "monitor",
                                                                    "noclobber",
                                                                    "noexec",
                                                                    "noglob",
                                                                    "nolog",
                                                                    "notify",
                                                                    "nounset",
                                                                    "verbose",
                                                                    "vi",
                                                                    "emacs",
                                                                    "xtrace",
                                                                    "privileged",
                                                                    "debug",
                                                                    "stdin"};
    if (!dash) {
        return std::nullopt;
    }
    if (word == "-o" || word == "+o") {
        if (kDashOptions.contains(option)) {
            return std::nullopt;
        }
        return "set: Illegal option -o " + std::string(option);
    }
    if (const auto at = word.find_first_not_of("abefimnpsuvxCEIV", 1); at != std::string::npos) {
        return "set: Illegal option -" + std::string(1, word[at]);
    }
    return std::nullopt;
}

/// True for a name BusyBox ash takes after set -o.
bool ash_set_option(std::string_view name) {
    static constexpr std::array<std::string_view, 15> kNames = {"allexport",
                                                                "errexit",
                                                                "noglob",
                                                                "ignoreeof",
                                                                "monitor",
                                                                "noexec",
                                                                "xtrace",
                                                                "verbose",
                                                                "noclobber",
                                                                "notify",
                                                                "nounset",
                                                                "errtrace",
                                                                "vi",
                                                                "pipefail",
                                                                "braceexpand"};
    return std::find(kNames.begin(), kNames.end(), name) != kNames.end();
}

/// The letters of a set word; in dash, less the ones that change nothing a -c text can see.
std::string set_letters(bool dash, std::string_view word) {
    std::string flags(word.substr(1));
    if (!dash) {
        return flags;
    }
    std::erase_if(flags,
                  [](char c) { return c == 'E' || c == 'I' || c == 'V' || c == 's' || c == 'i'; });
    return flags;
}

}  // namespace

std::optional<int> Interpreter::set_option_name(const std::string& word,
                                                const std::string& option,
                                                bool on,
                                                Io& io) {
    if (ash() && !ash_set_option(option)) {
        err(io, builtin_prefix("set") + "illegal option -o " + option + "\n");
        return 1;
    }
    if (const auto illegal = dash_set_error(plain_dash(), word, option)) {
        dash_fatal(io, *illegal);
    }
    // An option dash knows that changes nothing here passes quietly.
    if (!set_named_option(*ctx_, option, on) && !dash()) {
        err(io, prefix() + "set: " + option + ": invalid option name\n");
        return 1;
    }
    return std::nullopt;
}

void Interpreter::refuse_ash_set_letters(const std::string& word, Io& io) {
    // An unknown letter ends an ash script, as in dash.
    if (const auto at = word.find_first_not_of("abefmnuvxCEI", 1);
        ash() && at != std::string::npos) {
        builtin_fatal(io, "set", "illegal option -" + std::string(1, word[at]));
    }
}

std::string Interpreter::dash_variables() const {
    // dash and ash list their own variables with the environment, and
    // quote every value.
    std::map<std::string, std::string> all = ctx_->env;
    for (const auto& [name, value] : ctx_->vars) {
        all[name] = value;
    }
    std::string prompt = ctx_->username == "root" ? "# " : "$ ";
    if (ash()) {
        prompt = "\\w \\$ ";
    }
    for (const auto& [name, value] : std::initializer_list<std::pair<std::string, std::string>>{
             {"IFS", " \t\n"}, {"OPTIND", "1"}, {"PS1", prompt}, {"PS2", "> "}, {"PS4", "+ "}}) {
        all.try_emplace(name, value);
    }
    all["PPID"] = shell_variable("PPID").value_or("1");
    std::string listing;
    for (const auto& [name, value] : all) {
        std::string quoted = "'";
        for (const char c : value) {
            quoted += c == '\'' ? std::string("'\"'\"'") : std::string(1, c);
        }
        listing += name;
        listing += '=';
        listing += quoted;
        listing += "'\n";
    }
    return listing;
}

int Interpreter::b_set(Args& argv, Io& io) {
    if (argv.size() == 1) {
        out(io, dash() ? dash_variables() : list_variables(*ctx_));
        return 0;
    }
    const auto set_positional = [&](std::size_t from) {
        ctx_->positional.assign(argv.begin() + static_cast<std::ptrdiff_t>(from), argv.end());
    };
    for (std::size_t i = 1; i < argv.size(); ++i) {
        const std::string& word = argv[i];
        if (word == "--") {
            set_positional(i + 1);
            return 0;
        }
        if (word == "-") {
            ctx_->xtrace = false;
            if (i + 1 < argv.size()) {
                set_positional(i + 1);
            }
            return 0;
        }
        if (word.size() < 2 || (word[0] != '-' && word[0] != '+')) {
            set_positional(i);
            return 0;
        }
        const bool on = word[0] == '-';
        if (word == "-o" || word == "+o") {
            if (i + 1 >= argv.size()) {
                out(io, option_table(*ctx_));
                return 0;
            }
            if (const auto refused = set_option_name(word, argv[++i], on, io)) {
                return *refused;
            }
            continue;
        }
        refuse_ash_set_letters(word, io);
        if (const auto illegal = dash_set_error(plain_dash(), word, {})) {
            dash_fatal(io, *illegal);
        }
        if (const auto bad = set_flags(*ctx_, set_letters(dash(), word), on)) {
            err(io,
                prefix() + "set: " + std::string(1, word[0]) + *bad +
                    ": invalid option\nset: usage: set [-abefhkmnptuvxBCHP] [-o option-name] "
                    "[--] [arg ...]\n");
            return 2;
        }
    }
    return 0;
}

int Interpreter::b_shift(Args& argv, Io& io) {
    std::size_t count = 1;
    if (argv.size() > 1) {
        if (!is_integer(argv[1]) || to_integer(argv[1]) < 0) {
            if (dash()) {
                builtin_fatal(io, "shift", "Illegal number: " + argv[1]);
            }
            err(io, prefix() + "shift: " + argv[1] + ": numeric argument required\n");
            return 1;
        }
        count = static_cast<std::size_t>(to_integer(argv[1]));
    }
    if (count > ctx_->positional.size()) {
        if (plain_dash()) {
            dash_fatal(io, "shift: can't shift that many");
        }
        return 1;
    }
    ctx_->positional.erase(ctx_->positional.begin(),
                           ctx_->positional.begin() + static_cast<std::ptrdiff_t>(count));
    return 0;
}

int Interpreter::b_unset(Args& argv, Io& io) {
    bool functions = false;
    bool variables = false;
    int status = 0;
    for (std::size_t i = 1; i < argv.size(); ++i) {
        const std::string& name = argv[i];
        if (name == "-f") {
            functions = true;
            continue;
        }
        if (name == "-v") {
            variables = true;
            continue;
        }
        if (ash() && !script::is_name(name)) {
            builtin_fatal(io, "unset", name + ": bad variable name");
        }
        // unset 'a[i]' takes one element away.
        if (!dash() && !functions) {
            if (const auto element = split_subscript(name)) {
                if (ctx_->readonly.contains(element->first)) {
                    err(io,
                        prefix() + "unset: " + element->first +
                            ": cannot unset: readonly variable\n");
                    status = 1;
                    continue;
                }
                unset_element(element->first, element->second, io);
                continue;
            }
        }
        if (ctx_->readonly.contains(name)) {
            if (ash()) {
                builtin_fatal(io, "unset", name + ": is read only");
            }
            err(io, prefix() + "unset: " + name + ": cannot unset: readonly variable\n");
            status = 1;
            continue;
        }
        if (functions) {
            ctx_->functions.erase(name);
            continue;
        }
        if (!variables && !get_var(name) && ctx_->functions.contains(name)) {
            ctx_->functions.erase(name);
            continue;
        }
        unset_var(name);
    }
    return status;
}

void Interpreter::make_exported(const std::string& name) {
    if (const auto var = ctx_->vars.find(name); var != ctx_->vars.end()) {
        ctx_->env[name] = var->second;
        ctx_->vars.erase(var);
    }
}

bool Interpreter::export_one(const std::string& word, bool unexport, Io& io) {
    const auto assignment = script::split_assignment(word);
    const std::string name = assignment.name.empty() ? word : assignment.name;
    if (!script::is_name(name)) {
        if (ash()) {
            builtin_fatal(io, "export", word + ": bad variable name");
        }
        err(io, prefix() + "export: `" + word + "': not a valid identifier\n");
        return false;
    }
    if (unexport) {
        if (const auto env = ctx_->env.find(name); env != ctx_->env.end()) {
            ctx_->vars[name] = env->second;
            ctx_->env.erase(env);
        }
        return true;
    }
    if (!assignment.name.empty()) {
        std::string value = assignment.value;
        if (assignment.append) {
            value.insert(0, get_var(name).value_or(""));
        }
        if (!set_var(name, std::move(value), io)) {
            return false;
        }
    }
    make_exported(name);
    return true;
}

int Interpreter::b_export(Args& argv, Io& io) {
    bool unexport = false;
    std::vector<std::string> names;
    for (std::size_t i = 1; i < argv.size(); ++i) {
        const std::string& word = argv[i];
        if (word == "-n") {
            if (plain_dash()) {
                dash_fatal(io, "export: Illegal option -n");
            }
            unexport = true;
        } else if (ash() && word.size() > 1 && word[0] == '-' && word != "-p" && word != "--") {
            builtin_fatal(io, "export", "illegal option " + word.substr(0, 2));
        } else if (word != "-p" && word != "-f" && word != "--") {
            names.push_back(word);
        }
    }
    if (names.empty()) {
        std::string listing;
        for (const auto& [name, value] : ctx_->env) {
            if (ctx_->persona == Persona::Busybox || dash()) {
                listing += "export " + name + "=" + shell_quote(value) + "\n";
            } else {
                listing +=
                    std::string(ctx_->readonly.contains(name) ? "declare -rx " : "declare -x ") +
                    name + "=" + declare_quoted(value) + "\n";
            }
        }
        out(io, listing);
        return 0;
    }
    int status = 0;
    for (const auto& word : names) {
        if (!export_one(word, unexport, io)) {
            status = 1;
        }
    }
    return status;
}

bool Interpreter::readonly_one(const std::string& given, char array, Io& io) {
    // readonly a=(list), marked by the expansion as declare's are.
    const bool list = given.starts_with('\0');
    const std::string word = list ? given.substr(1) : given;
    const auto assignment = script::split_assignment(word);
    const std::string name = assignment.name.empty() ? word : assignment.name;
    if (!script::is_name(name)) {
        if (ash()) {
            builtin_fatal(io, "readonly", word + ": bad variable name");
        }
        err(io, prefix() + "readonly: `" + word + "': not a valid identifier\n");
        return false;
    }
    if (list || (array != '\0' && !dash())) {
        return declare_one(given, "readonly", false, false, true, array, io);
    }
    if (!assignment.name.empty() && !set_var(name, assignment.value, io)) {
        return false;
    }
    ctx_->readonly.insert(name);
    return true;
}

int Interpreter::b_readonly(Args& argv, Io& io) {
    int status = 0;
    bool any = false;
    char array = '\0';
    for (std::size_t i = 1; i < argv.size(); ++i) {
        const std::string& given = argv[i];
        if (given.starts_with('-')) {
            if (!dash() && given.find_first_of("aA") != std::string::npos) {
                array = given.find('A') != std::string::npos ? 'A' : 'a';
            }
            continue;
        }
        any = true;
        if (!readonly_one(given, array, io)) {
            status = 1;
        }
    }
    if (any) {
        return status;
    }
    if (!dash() && !ash()) {
        const std::vector<std::string> names(ctx_->readonly.begin(), ctx_->readonly.end());
        if (!names.empty()) {
            out(io, declare_listing(*ctx_, names));
        }
        return status;
    }
    for (const auto& name : ctx_->readonly) {
        out(io, "declare -r " + name + "=\"" + get_var(name).value_or("") + "\"\n");
    }
    return status;
}

bool Interpreter::declare_one(const std::string& given,
                              const std::string& command,
                              bool scoped,
                              bool do_export,
                              bool do_readonly,
                              char array,
                              Io& io) {
    // A word the expansion marked holds a list: name=(...).
    const bool list = given.starts_with('\0');
    const std::string word = list ? given.substr(1) : given;
    const auto assignment = script::split_assignment(word);
    const std::string name = assignment.name.empty() ? word : assignment.name;
    if (!script::is_name(name)) {
        err(io, prefix() + command + ": `" + word + "': not a valid identifier\n");
        return false;
    }
    if (const auto* existing = find_array(name);
        array == 'A' && existing != nullptr && !existing->associative) {
        err(io,
            prefix() + command + ": " + name + ": cannot convert indexed to associative array\n");
        return false;
    }
    if (scoped) {
        save_local(name);
    }
    bool stored = false;
    if (list || array != '\0' || find_array(name) != nullptr) {
        stored = declare_array(name, assignment, list, array, io);
    } else {
        std::string value = assignment.value;
        if (assignment.name.empty()) {
            // `local x` starts x empty; `declare x` outside a function keeps it.
            value = scoped ? std::string() : get_var(name).value_or("");
        }
        stored = set_var(name, std::move(value), io);
    }
    if (!stored) {
        return false;
    }
    if (do_export) {
        make_exported(name);
    }
    if (do_readonly) {
        ctx_->readonly.insert(name);
    }
    return true;
}

void Interpreter::save_local(const std::string& name) {
    // The value from outside the function, put back when it returns.
    auto& frame = locals_.back();
    const bool saved = std::any_of(
        frame.begin(), frame.end(), [&](const auto& entry) { return entry.name == name; });
    if (saved) {
        return;
    }
    const auto var = ctx_->vars.find(name);
    const auto outer = ctx_->arrays.find(name);
    frame.push_back(
        {name,
         var == ctx_->vars.end() ? std::nullopt : std::optional<std::string>(var->second),
         outer == ctx_->arrays.end() ? std::nullopt
                                     : std::optional<ShellContext::Array>(outer->second)});
    // A local starts with nothing of the outer one.
    if (outer != ctx_->arrays.end()) {
        ctx_->arrays.erase(outer);
        recount_variables();
    }
}

bool Interpreter::declare_array(
    const std::string& name, const script::Assignment& assignment, bool list, char array, Io& io) {
    if (list) {
        const std::string_view inner =
            std::string_view(assignment.value).substr(1, assignment.value.size() - 2);
        return assign_compound(name, inner, assignment.append, array == 'A', io);
    }
    ShellContext::Array* made = make_array(name, array == 'A', io);
    if (made == nullptr) {
        return false;
    }
    // declare -a x=v sets element 0.
    return assignment.name.empty() ||
           store_element(name, *made, "0", attribute_value(name, assignment.value, io), io);
}

int Interpreter::b_local(Args& argv, Io& io) {
    if (argv.front() == "local" && function_depth_ == 0) {
        if (dash()) {
            builtin_fatal(io, "local", "not in a function");
        }
        err(io, prefix() + "local: can only be used in a function\n");
        return 1;
    }
    const DeclareOptions options = parse_declare(argv);
    if (options.list_functions) {
        std::string listing;
        for (const auto& [name, function] : ctx_->functions) {
            listing += "declare -f " + name + "\n";
        }
        out(io, listing);
        return 0;
    }
    if (options.names.empty() || options.print) {
        return declare_print(argv.front(), options.names, options.array, io);
    }
    const bool scoped = function_depth_ > 0 && !locals_.empty() && !options.global;
    int status = 0;
    for (const auto& word : options.names) {
        if (options.attribute != 0 && !dash()) {
            set_attribute(word, options.attribute);
        }
        const util::ScopedValue naming(naming_reference_, options.attribute == 'n');
        if (!declare_one(word,
                         argv.front(),
                         scoped,
                         options.do_export,
                         options.do_readonly,
                         dash() ? '\0' : options.array,
                         io)) {
            status = 1;
        }
    }
    return status;
}

int Interpreter::declare_print(const std::string& command,
                               const std::vector<std::string>& names,
                               char array,
                               Io& io) {
    for (const auto& name : names) {
        (void)find_array(name);  // GROUPS and DIRSTACK take their value when named
    }
    out(io, declare_listing(*ctx_, names, names.empty() ? array : '\0'));
    int status = 0;
    for (const auto& name : names) {
        // bash declares FUNCNAME and gives it a value only in a function.
        if (name == "FUNCNAME" && ctx_->persona == Persona::Bash && !ctx_->arrays.contains(name)) {
            out(io, "declare -a FUNCNAME\n");
            continue;
        }
        if (!ctx_->vars.contains(name) && !ctx_->env.contains(name) &&
            !ctx_->arrays.contains(name)) {
            std::string message = prefix();
            message += command;
            message += ": ";
            message += name;
            message += ": not found\n";
            err(io, message);
            status = 1;
        }
    }
    return status;
}

void Interpreter::set_attribute(const std::string& word, char attribute) {
    const auto assignment =
        script::split_assignment(word.starts_with('\0') ? word.substr(1) : word);
    const std::string name = assignment.name.empty() ? word : assignment.name;
    if (script::is_name(name) && (ctx_->var_attributes.contains(name) ||
                                  ctx_->var_attributes.size() < limits::kMaxShellVariables)) {
        ctx_->var_attributes[name] = attribute;
    }
}

std::pair<std::string, bool> Interpreter::read_record(
    Input& input, bool raw, char delimiter, std::optional<std::size_t> count, bool exact) {
    std::string line;
    while (input.pos < input.data.size()) {
        charge(1);
        if (count && line.size() >= *count) {
            return {line, true};
        }
        const char c = input.data[input.pos++];
        if (!raw && c == '\\' && input.pos < input.data.size()) {
            const char next = input.data[input.pos++];
            if (next != '\n') {
                line.push_back(next);  // a backslash escapes; one before a newline joins lines
            }
            continue;
        }
        // -N reads exactly count characters: the delimiter is one of them.
        // -n still stops at it, and succeeds on it as well as on the count.
        if (!exact && c == delimiter) {
            return {line, true};
        }
        line.push_back(c);
    }
    return {line, count && line.size() >= *count};
}

std::optional<int> Interpreter::refuse_read_options(const Args& argv, Io& io) {
    // ash's read also takes -s, -n, -t, -d and -u.
    const std::string_view letters = ash() ? "prsntdu" : "pr";
    for (std::size_t i = 1; i < argv.size() && argv[i].starts_with('-') && argv[i] != "-"; ++i) {
        if (argv[i] == "--") {
            break;
        }
        if (const auto at = argv[i].find_first_not_of(letters, 1); at != std::string::npos) {
            std::string message = ash() ? builtin_prefix("read") + "illegal option -"
                                        : prefix() + "read: Illegal option -";
            message += argv[i][at];
            message += '\n';
            err(io, message);
            return 2;
        }
        if (argv[i].find_first_of(ash() ? "pntdu" : "p", 1) == argv[i].size() - 1) {
            ++i;
        }
    }
    return std::nullopt;
}

std::optional<int> Interpreter::read_source(const ReadOptions& options,
                                            std::shared_ptr<Input>& source,
                                            Io& io) {
    // Where the line comes from: standard input unless -u names another.
    source = io.input;
    if (dash() || !options.fd) {
        return std::nullopt;
    }
    const std::string& fd = *options.fd;
    if (fd.empty() || fd.find_first_not_of("0123456789") != std::string::npos) {
        err(io, prefix() + "read: " + fd + ": invalid file descriptor specification\n");
        return 1;
    }
    // Standard input, a 3<file or a coprocess: whatever is open there.
    const std::size_t number = fd.size() > 3 ? io.inputs.size() : std::stoul(fd);
    if (number == 0) {
        return std::nullopt;
    }
    source = input_for(number, io);
    if (source == nullptr) {
        err(io, prefix() + "read: " + fd + ": invalid file descriptor: Bad file descriptor\n");
        return 1;
    }
    return std::nullopt;
}

std::optional<int> Interpreter::read_timeout(const ReadOptions& options, bool no_input, Io& io) {
    if (dash() || !options.timeout) {
        return std::nullopt;
    }
    const std::string& timeout = *options.timeout;
    if (!valid_duration(timeout) || timeout.find_first_not_of("0123456789.") != std::string::npos) {
        err(io, prefix() + "read: " + timeout + ": invalid timeout specification\n");
        return 1;
    }
    if (timeout.find_first_not_of("0.") == std::string::npos) {
        return no_input ? 1 : 0;  // -t 0 only asks whether input is waiting
    }
    if (no_input && ctx_->interactive && arg0_.empty()) {
        // Nothing typed before the timeout: bash returns 128 + SIGALRM.
        for (const auto& name : options.names) {
            (void)set_var(name, "", io);
        }
        return 142;
    }
    return std::nullopt;
}

bool Interpreter::read_array(const std::string& name,
                             const std::vector<std::string>& fields,
                             Io& io) {
    // read -a puts the fields in an array, which starts empty.
    if (ctx_->readonly.contains(name)) {
        err(io, prefix() + name + ": readonly variable\n");
        return false;
    }
    unset_var(name);
    ShellContext::Array* made = make_array(name, false, io);
    if (made == nullptr) {
        return false;
    }
    for (std::size_t n = 0; n < fields.size(); ++n) {
        if (!store_element(name, *made, std::to_string(n), fields[n], io)) {
            return false;
        }
    }
    return true;
}

int Interpreter::read_names(const ReadOptions& options, Input* source, Io& io) {
    // A terminal has no queued input here: the session's next line is a new
    // command, not an answer. read behaves as at end of file.
    if (source == nullptr || source->pos >= source->data.size()) {
        for (const auto& name : options.names) {
            (void)set_var(name, "", io);
        }
        if (options.names.empty()) {
            (void)set_var("REPLY", "", io);
        }
        return 1;
    }
    auto [line, found] =
        read_record(*source, options.raw, options.delimiter, options.count, options.exact);
    if (options.names.empty()) {
        (void)set_var("REPLY", std::move(line), io);
        return found ? 0 : 1;
    }
    if (options.exact) {
        // -N reads exact characters: no IFS splitting, no trimming, the
        // whole read goes to the first name and the rest stay empty.
        for (std::size_t n = 0; n < options.names.size(); ++n) {
            (void)set_var(options.names[n], n == 0 ? line : std::string(), io);
        }
        return found ? 0 : 1;
    }
    const std::string ifs = get_var("IFS").value_or(" \t\n");
    auto fields = read_fields(line, ifs, options.names.size());
    for (std::size_t n = 0; n < options.names.size(); ++n) {
        (void)set_var(options.names[n], std::move(fields[n]), io);
    }
    return found ? 0 : 1;
}

int Interpreter::b_read(Args& argv, Io& io) {
    ReadOptions options;
    if (const auto refused = dash() ? refuse_read_options(argv, io) : std::nullopt) {
        return *refused;
    }
    if (const auto error = parse_read(argv, options)) {
        err(io, prefix() + *error);
        return error->find("invalid option") != std::string::npos ? 2 : 1;
    }
    std::shared_ptr<Input> source;
    if (const auto refused = read_source(options, source, io)) {
        return *refused;
    }
    const bool no_input = !source || source->pos >= source->data.size();
    if (const auto status = read_timeout(options, no_input, io)) {
        return *status;
    }
    if (!options.array || dash()) {
        return read_names(options, source.get(), io);
    }
    if (no_input) {
        (void)read_array(*options.array, {}, io);
        return 1;
    }
    auto [line, found] =
        read_record(*source, options.raw, options.delimiter, options.count, options.exact);
    if (options.exact) {
        // -N with -a: one element holding the exact characters, unsplit.
        if (!read_array(*options.array, {line}, io)) {
            return 1;
        }
        return found ? 0 : 1;
    }
    const std::string ifs = get_var("IFS").value_or(" \t\n");
    if (!read_array(*options.array, all_fields(line, ifs), io)) {
        return 1;
    }
    return found ? 0 : 1;
}

// --- evaluation and control flow -------------------------------------------------

int Interpreter::b_eval(Args& argv, Io& io) {
    std::string text;
    for (std::size_t i = 1; i < argv.size(); ++i) {
        if (i > 1) {
            text += ' ';
        }
        text += argv[i];
    }
    if (text.empty()) {
        return 0;
    }
    // In dash the errors of the text eval runs, other than a builtin's own,
    // name eval: "sh: 1: eval: foo: not found".
    const util::ScopedValue<std::string> command(dash_command_, dash() ? "eval" : "");
    return run_text(text, io, std::nullopt, false, "eval");
}

int Interpreter::b_exec(Args& argv, Io& io) {
    if (argv.size() == 1) {
        return 0;
    }
    if (ash() && !describe(argv[1])) {
        // ash names exec in the error, and the failed exec ends a script.
        err(io, builtin_prefix("exec") + argv[1] + ": not found\n");
        if (arg0_.empty()) {
            return 127;
        }
        throw ExitSignal{127};
    }
    Args rest(argv.begin() + 1, argv.end());
    const int status = dispatch(std::move(rest), io, line_);
    throw ExitSignal{status};
}

int Interpreter::b_source(Args& argv, Io& io) {
    if (argv.size() < 2 && ash()) {
        return 2;
    }
    if (ash()) {
        const VfsNode* node = ctx_->vfs.find(ctx_->resolve(argv[1]));
        if (node == nullptr || node->is_directory) {
            builtin_fatal(io,
                          argv.front(),
                          "can't open '" + argv[1] + "': " +
                              (node == nullptr ? "No such file or directory" : "Is a directory"));
        }
    }
    if (argv.size() < 2) {
        err(io,
            prefix() + argv.front() + ": filename argument required\n" + argv.front() +
                ": usage: " + argv.front() + " filename [arguments]\n");
        return 2;
    }
    const std::string& file = argv[1];
    const VfsNode* node = ctx_->vfs.find(ctx_->resolve(file));
    if (node == nullptr || node->is_directory) {
        err(io,
            prefix() + file + ": " +
                (node == nullptr ? "No such file or directory" : "is a directory") + "\n");
        return 1;
    }
    if (!may_read(*ctx_, ctx_->vfs.canonical(ctx_->resolve(file), true).value_or(file))) {
        err(io, prefix() + file + ": Permission denied\n");
        return 1;
    }
    const std::string content = node->content;
    std::optional<Args> positional;
    if (argv.size() > 2) {
        positional = Args(argv.begin() + 2, argv.end());
    }
    const util::ScopedCounter sourcing(source_depth_);

    return run_text(content, io, std::move(positional), false, file);
}

int Interpreter::b_return(Args& argv, Io& io) {
    if (ash() && argv.size() > 1 && !is_integer(argv[1])) {
        builtin_fatal(io, "return", "Illegal number: " + argv[1]);
    }
    if (function_depth_ == 0 && source_depth_ == 0) {
        if (ash()) {
            // ash ends a script at a return outside any function, and the
            // login shell lets it pass.
            if (arg0_.empty()) {
                return ctx_->last_status;
            }
            throw ExitSignal{argv.size() > 1 ? static_cast<int>(to_integer(argv[1]) & 0xFF)
                                             : ctx_->last_status};
        }
        err(io, prefix() + "return: can only `return' from a function or sourced script\n");
        return 1;
    }
    int status = ctx_->last_status;
    if (argv.size() > 1) {
        if (!is_integer(argv[1])) {
            err(io, prefix() + "return: " + argv[1] + ": numeric argument required\n");
            status = 2;
        } else {
            status = static_cast<int>(static_cast<std::uint64_t>(to_integer(argv[1])) & 0xFFU);
        }
    }
    throw ReturnSignal{status};
}

int Interpreter::b_break(Args& argv, Io& io) {
    std::size_t levels = 1;
    if (argv.size() > 1) {
        if (!is_integer(argv[1]) || to_integer(argv[1]) < 1) {
            if (ash()) {
                builtin_fatal(io, "break", "Illegal number: " + argv[1]);
            }
            err(io, prefix() + "break: " + argv[1] + ": loop count out of range\n");
            return 1;
        }
        levels = static_cast<std::size_t>(std::min<std::int64_t>(to_integer(argv[1]), 1024));
    }
    if (loop_depth_ == 0 && ash()) {
        return 0;
    }
    if (loop_depth_ == 0) {
        err(io, prefix() + "break: only meaningful in a `for', `while', or `until' loop\n");
        return 0;
    }
    throw BreakSignal{std::min(levels, loop_depth_)};
}

int Interpreter::b_continue(Args& argv, Io& io) {
    std::size_t levels = 1;
    if (argv.size() > 1) {
        if (!is_integer(argv[1]) || to_integer(argv[1]) < 1) {
            if (ash()) {
                builtin_fatal(io, "continue", "Illegal number: " + argv[1]);
            }
            err(io, prefix() + "continue: " + argv[1] + ": loop count out of range\n");
            return 1;
        }
        levels = static_cast<std::size_t>(std::min<std::int64_t>(to_integer(argv[1]), 1024));
    }
    if (loop_depth_ == 0 && ash()) {
        return 0;
    }
    if (loop_depth_ == 0) {
        err(io, prefix() + "continue: only meaningful in a `for', `while', or `until' loop\n");
        return 0;
    }
    throw ContinueSignal{std::min(levels, loop_depth_)};
}

int Interpreter::b_exit(Args& argv, Io& io) {
    int status = ctx_->last_status;
    if (argv.size() > 1) {
        if (!is_integer(argv[1]) ||
            (dash() &&
             argv[1].find_first_not_of("0123456789", argv[1].starts_with('+') && !ash() ? 1 : 0) !=
                 std::string::npos)) {
            if (dash()) {
                builtin_fatal(io, "exit", "Illegal number: " + argv[1]);
            }
            err(io, prefix() + "exit: " + argv[1] + ": numeric argument required\n");
            status = 2;
        } else {
            status = static_cast<int>(static_cast<std::uint64_t>(to_integer(argv[1])) & 0xFFU);
        }
    }
    if (ctx_->interactive && ctx_->persona == Persona::Bash && depth_ == 0) {
        err(io, "logout\n");
    }
    throw ExitSignal{status};
}

// --- the working directory and command lookup ----------------------------------

std::optional<int> Interpreter::cd_target(const std::vector<std::string>& operands,
                                          std::string& target,
                                          bool& print,
                                          Io& io) {
    if (!operands.empty() && operands.front() != "-") {
        target = operands.front();
        return std::nullopt;
    }
    const bool home = operands.empty();
    const auto value = get_var(home ? "HOME" : "OLDPWD");
    if (!value.has_value() || (!home && value->empty())) {
        // No home to go to, or no previous directory for `cd -`: bash
        // errors, while dash and ash fall through to ".", as their cd
        // does when the variable is unset, and to the same "." when
        // OLDPWD is empty. `cd -` prints where it landed, as a
        // successful `cd -` does; going home prints nothing.
        if (!dash()) {
            err(io, prefix() + (home ? "cd: HOME not set\n" : "cd: OLDPWD not set\n"));
            return 1;
        }
        if (home) {
            return 0;
        }
        target = ".";
        print = true;
        return std::nullopt;
    }
    target = value.value();
    print = !home;
    return std::nullopt;
}

std::optional<std::string> Interpreter::cd_search(const std::string& target, bool& print) {
    // CDPATH: a relative name that does not start with . or .. is looked
    // for under each of its directories first; one found that way is
    // printed, as the shell did not go where the name alone says.
    const std::string cdpath = get_var("CDPATH").value_or("");
    if (cdpath.empty() || target.starts_with('/') || target == "." || target == ".." ||
        target.starts_with("./") || target.starts_with("../")) {
        return std::nullopt;
    }
    std::size_t at = 0;
    for (int tries = 0; at <= cdpath.size() && tries < 64; ++tries) {
        const auto colon = cdpath.find(':', at);
        const std::string base = cdpath.substr(at, colon - at);
        at = colon == std::string::npos ? cdpath.size() + 1 : colon + 1;
        std::string relative = base.empty() ? std::string(".") : base;
        relative += "/";
        relative += target;
        std::string candidate = ctx_->resolve(relative);
        if (const VfsNode* found = ctx_->vfs.find(candidate);
            found != nullptr && found->is_directory) {
            print = print || !base.empty();
            return candidate;
        }
    }
    return std::nullopt;
}

int Interpreter::b_cd(Args& argv, Io& io) {
    std::vector<std::string> operands;
    bool physical = false;
    for (std::size_t i = 1; i < argv.size(); ++i) {
        if ((argv[i] == "-L" || argv[i] == "-P" || argv[i] == "--") && operands.empty()) {
            if (argv[i] != "--") {
                physical = argv[i] == "-P";
            }
            continue;
        }
        operands.push_back(argv[i]);
    }
    const bool ash = ctx_->persona == Persona::Busybox;
    if (operands.size() > 1 && !ash) {
        err(io, prefix() + "cd: too many arguments\n");
        return 1;
    }

    std::string target;
    bool print = false;
    if (const auto refused = cd_target(operands, target, print, io)) {
        return *refused;
    }
    if (target.empty()) {
        return 0;
    }

    std::string path = ctx_->resolve(target);
    if (auto found = cd_search(target, print)) {
        path = std::move(*found);
    }
    if (physical) {
        path = ctx_->vfs.canonical(path, true).value_or(path);
    }
    const VfsNode* node = ctx_->vfs.find(path);
    const auto fail = [&](const std::string& reason) {
        if (ash) {
            err(io, builtin_prefix("cd") + "can't cd to " + target + ": " + reason + "\n");
            return 2;
        }
        if (dash()) {
            err(io, prefix() + "cd: can't cd to " + target + "\n");
            return 2;
        }
        err(io, prefix() + "cd: " + target + ": " + reason + "\n");
        return 1;
    };
    if (node == nullptr) {
        return fail("No such file or directory");
    }
    if (!node->is_directory) {
        return fail("Not a directory");
    }
    if (!may_list(*ctx_, ctx_->vfs.canonical(path, true).value_or(path))) {
        return fail("Permission denied");
    }

    const std::string previous = ctx_->cwd;
    ctx_->cwd = path;
    (void)set_var("OLDPWD", previous, io);
    if (const auto var = ctx_->vars.find("OLDPWD"); var != ctx_->vars.end()) {
        ctx_->env["OLDPWD"] = var->second;
        ctx_->vars.erase(var);
    }
    ctx_->env["PWD"] = path;
    if (print) {
        out(io, path + "\n");
    }
    return 0;
}

std::optional<std::pair<std::string, std::string>> Interpreter::describe(
    const std::string& name) const {
    static const std::set<std::string, std::less<>> kKeywords = {
        "if",   "then", "else",     "elif", "fi", "case", "esac", "for", "while",  "until", "do",
        "done", "in",   "function", "{",    "}",  "!",    "[[",   "]]",  "select", "time"};
    // Builtins that are also programs under /usr/bin, which type still
    // reports as builtins because the shell finds those first.
    static const std::set<std::string, std::less<>> kAlsoPrograms = {
        "echo", "printf", "test", "[", "true", "false", "kill", "time"};
    if (const auto alias = ctx_->aliases.find(name); alias != ctx_->aliases.end()) {
        return std::pair<std::string, std::string>{"alias",
                                                   name + " is aliased to `" + alias->second + "'"};
    }
    if (kKeywords.contains(name) && ctx_->persona == Persona::Bash) {
        return std::pair<std::string, std::string>{"keyword", name + " is a shell keyword"};
    }
    if (ctx_->functions.contains(name)) {
        return std::pair<std::string, std::string>{"function", name + " is a function"};
    }
    if (name.find('/') != std::string::npos) {
        const std::string path = slash_path(name);
        if (path.empty()) {
            return std::nullopt;
        }
        return std::pair<std::string, std::string>{"file", name + " is " + path};
    }
    if (has_builtin(name) && (command_path(name).empty() || kAlsoPrograms.contains(name))) {
        return std::pair<std::string, std::string>{"builtin", name + " is a shell builtin"};
    }
    const std::string path = command_path(name);
    if (!path.empty()) {
        return std::pair<std::string, std::string>{"file", name + " is " + path};
    }
    return std::nullopt;
}

int Interpreter::type_not_found(const std::string& name, bool brief, Io& io) {
    if (dash()) {
        out(io, name + ": not found\n");  // on standard output, as dash does
        return 127;
    }
    if (!brief) {
        err(io, prefix() + "type: " + name + ": not found\n");
    }
    return 1;
}

int Interpreter::b_type(Args& argv, Io& io) {
    bool brief = false;
    bool path_only = false;
    bool every = false;        // -a: every way the name could run
    bool no_function = false;  // -f: functions are not looked up
    int status = 0;
    for (std::size_t i = 1; i < argv.size(); ++i) {
        const std::string& name = argv[i];
        if (!dash() && name.size() > 1 && name[0] == '-' &&
            name.find_first_not_of("aftpP", 1) == std::string::npos) {
            brief = brief || name.find('t') != std::string::npos;
            path_only = path_only || name.find_first_of("pP") != std::string::npos;
            every = every || name.find('a') != std::string::npos;
            no_function = no_function || name.find('f') != std::string::npos;
            continue;
        }
        if (every && !path_only) {
            status = type_every(name, brief, no_function, io) ? status : 1;
        } else if (name == "-t") {
            brief = true;
        } else if (name == "-p" || name == "-P") {
            path_only = true;
        } else if (name != "-a" && name != "-f") {
            if (const int result = type_one(name, brief, path_only, no_function, io); result != 0) {
                status = result;
            }
        }
    }
    return status;
}

int Interpreter::type_one(
    const std::string& name, bool brief, bool path_only, bool no_function, Io& io) {
    if (path_only && !(no_function && ctx_->functions.contains(name))) {
        const std::string path = command_path(name);
        if (path.empty()) {
            return 1;
        }
        out(io, path + "\n");
        return 0;
    }
    std::optional<std::pair<std::string, std::string>> description;
    if (no_function && ctx_->functions.contains(name)) {
        // Past the function, the name is what it would be without one.
        auto saved = ctx_->functions.extract(name);
        description = describe(name);
        ctx_->functions.insert(std::move(saved));
    } else {
        description = describe(name);
    }
    if (!description) {
        return type_not_found(name, brief, io);
    }
    out(io, (brief ? description->first : description->second) + "\n");
    return 0;
}

bool Interpreter::type_every(const std::string& name, bool brief, bool no_function, Io& io) {
    std::vector<std::pair<std::string, std::string>> found;
    if (const auto alias = ctx_->aliases.find(name); alias != ctx_->aliases.end()) {
        found.emplace_back("alias", name + " is aliased to `" + alias->second + "'");
    }
    // describe() with the alias and function out of the way gives the
    // keyword or builtin layer, if the name has one.
    auto alias = ctx_->aliases.extract(name);
    auto function = ctx_->functions.extract(name);
    const auto layer = describe(name);
    if (!alias.empty()) {
        ctx_->aliases.insert(std::move(alias));
    }
    if (!function.empty()) {
        ctx_->functions.insert(std::move(function));
    }
    if (layer && layer->first == "keyword") {
        found.push_back(*layer);
    }
    if (!no_function && ctx_->functions.contains(name)) {
        found.emplace_back("function", name + " is a function");
    }
    if (layer && layer->first == "builtin") {
        found.push_back(*layer);
    }
    // Then every directory on PATH that holds it: on a merged /usr both
    // /usr/bin and /bin do.
    if (!command_path(name).empty()) {
        const std::string path = get_var("PATH").value_or("");
        std::size_t at = 0;
        for (int dirs = 0; at <= path.size() && dirs < 64; ++dirs) {
            const auto colon = path.find(':', at);
            const std::string dir = path.substr(at, colon - at);
            at = colon == std::string::npos ? path.size() + 1 : colon + 1;
            std::string candidate = dir.empty() ? std::string(".") : dir;
            candidate += "/";
            candidate += name;
            if (const VfsNode* node = ctx_->vfs.find(ctx_->resolve(candidate));
                node != nullptr && !node->is_directory) {
                std::string line = name;
                line += " is ";
                line += candidate;
                found.emplace_back("file", std::move(line));
            }
        }
        if (found.empty() || found.back().first != "file") {
            found.emplace_back("file", name + " is " + command_path(name));
        }
    }
    if (found.empty()) {
        (void)type_not_found(name, brief, io);
        return false;
    }
    std::string text;
    for (const auto& [kind, line] : found) {
        text += (brief ? kind : line) + "\n";
    }
    out(io, text);
    return true;
}

int Interpreter::command_v(const std::string& name, Io& io, int status) {
    if (ctx_->functions.contains(name) || ctx_->aliases.contains(name)) {
        out(io, name + "\n");
        return status;
    }
    const std::string path =
        name.find('/') != std::string::npos ? slash_path(name) : command_path(name);
    if (!path.empty()) {
        out(io, path + "\n");
    } else if (has_builtin(name)) {
        out(io, name + "\n");
    } else {
        return dash() ? 127 : 1;
    }
    return status;
}

int Interpreter::b_command(Args& argv, Io& io) {
    std::size_t i = 1;
    bool describe = false;
    bool verbose = false;
    bool use_default = false;  ///< -p: search the default PATH, not $PATH
    while (i < argv.size() && argv[i].size() > 1 && argv[i][0] == '-') {
        if (argv[i] == "--") {
            ++i;
            break;
        }
        describe = describe || argv[i].find('v') != std::string::npos;
        verbose = verbose || argv[i].find('V') != std::string::npos;
        use_default = use_default || argv[i].find('p') != std::string::npos;
        ++i;
    }
    if (i >= argv.size()) {
        return 0;
    }
    if (describe || verbose) {
        if (verbose) {
            Args type_args = {"type"};
            type_args.insert(
                type_args.end(), argv.begin() + static_cast<std::ptrdiff_t>(i), argv.end());
            return b_type(type_args, io);
        }
        int status = 0;
        for (; i < argv.size(); ++i) {
            status = command_v(argv[i], io, status);
        }
        return status;
    }

    // command NAME runs NAME skipping shell functions.
    Args rest(argv.begin() + static_cast<std::ptrdiff_t>(i), argv.end());
    const std::string& name = rest.front();
    const bool missing = lacks_builtin(name);
    if (const auto builtin = builtins().find(name); builtin != builtins().end() && !missing) {
        return (this->*builtin->second)(rest, io);
    }
    if (name.find('/') != std::string::npos) {
        return run_path(name, std::move(rest), io, line_);
    }
    // A handler runs only when $PATH (or the default PATH with -p) finds
    // the file: `command` does not run what the shell would not find.
    const std::string found = use_default
                                  ? search_path_in(*ctx_, name, true, default_path(ctx_->persona))
                                  : search_path(*ctx_, name);
    if (!found.empty()) {
        if (const CommandHandler* handler = registry_->find(name); handler != nullptr && !missing) {
            return run_handler(*handler, rest, io, line_);
        }
    }
    err(io,
        prefix() + name +
            (ctx_->persona == Persona::Busybox || dash() ? ": not found\n"
                                                         : ": command not found\n"));
    return 127;
}

int Interpreter::b_hash(Args& argv, Io& io) {
    if (argv.size() == 1) {
        out(io, "hash: hash table empty\n");
        return 0;
    }
    int status = 0;
    for (std::size_t i = 1; i < argv.size(); ++i) {
        if (argv[i].starts_with('-')) {
            continue;
        }
        if (command_path(argv[i]).empty() && !is_builtin(argv[i])) {
            err(io, builtin_prefix("hash") + argv[i] + ": not found\n");
            status = 1;
        }
    }
    return status;
}

int Interpreter::b_alias(Args& argv, Io& io) {
    // dash lists name='value'; bash puts alias before each.
    const std::string lead = dash() ? "" : "alias ";
    if (argv.size() == 1) {
        std::string listing;
        for (const auto& [name, value] : ctx_->aliases) {
            listing += lead;
            listing += name;
            listing += "='";
            listing += value;
            listing += "'\n";
        }
        out(io, listing);
        return 0;
    }
    int status = 0;
    for (std::size_t i = 1; i < argv.size(); ++i) {
        const std::string& word = argv[i];
        if (word == "-p") {
            continue;
        }
        const auto equals = word.find('=');
        if (equals == std::string::npos) {
            const auto alias = ctx_->aliases.find(word);
            if (alias == ctx_->aliases.end()) {
                err(io,
                    ash() ? "alias: " + word + " not found\n"
                          : prefix() + "alias: " + word + ": not found\n");
                status = 1;
            } else {
                out(io, lead + word + "='" + alias->second + "'\n");
            }
            continue;
        }
        const std::string name = word.substr(0, equals);
        const std::string value = word.substr(equals + 1);
        if (value.size() > limits::kMaxAliasBytes ||
            (!ctx_->aliases.contains(name) && ctx_->aliases.size() >= limits::kMaxAliases)) {
            err(io, prefix() + "alias: " + name + ": cannot allocate\n");
            status = 1;
            continue;
        }
        const auto previous = ctx_->aliases.find(name);
        const std::optional<std::string> old = previous == ctx_->aliases.end()
                                                   ? std::nullopt
                                                   : std::optional<std::string>(previous->second);
        ctx_->aliases[name] = value;
        if (!account()) {
            if (old) {
                ctx_->aliases[name] = *old;
            } else {
                ctx_->aliases.erase(name);
            }
            err(io, prefix() + "alias: " + name + ": cannot allocate\n");
            status = 1;
        }
    }
    return status;
}

int Interpreter::b_unalias(Args& argv, Io& io) {
    int status = 0;
    for (std::size_t i = 1; i < argv.size(); ++i) {
        if (argv[i] == "-a") {
            ctx_->aliases.clear();
            continue;
        }
        if (ctx_->aliases.erase(argv[i]) == 0) {
            err(io,
                ash() ? "unalias: " + argv[i] + " not found\n"
                      : prefix() + "unalias: " + argv[i] + ": not found\n");
            status = 1;
        }
    }
    return status;
}

namespace {

/// A ulimit -a row's value: the limit the session set, else the default.
std::string ulimit_value(const std::map<char, std::string>& limits,
                         char letter,
                         std::string_view fallback) {
    if (const auto setting = limits.find(letter); setting != limits.end()) {
        return setting->second;
    }
    return std::string(fallback);
}

/// BusyBox 1.19's shell_common.c table, "-%c: %-30s " and the value, with
/// the camera's limits: 36 MiB of memory and 291 tasks. A limit the session
/// set replaces its row's value.
std::string ulimit_table_ash(const std::map<char, std::string>& limits) {
    const auto show = [&limits](char letter, std::string_view fallback) {
        return ulimit_value(limits, letter, fallback);
    };
    return "-f: file size (blocks)             " + show('f', "unlimited") + "\n" +
           "-t: cpu time (seconds)             " + show('t', "unlimited") + "\n" +
           "-d: data seg size (kb)             " + show('d', "unlimited") + "\n" +
           "-s: stack size (kb)                " + show('s', "8192") + "\n" +
           "-c: core file size (blocks)        " + show('c', "0") + "\n" +
           "-m: resident set size (kb)         " + show('m', "unlimited") + "\n" +
           "-l: locked memory (kb)             " + show('l', "64") + "\n" +
           "-p: processes                      " + show('p', "291") + "\n" +
           "-n: file descriptors               " + show('n', "1024") + "\n" +
           "-v: address space (kb)             " + show('v', "unlimited") + "\n" +
           "-w: locks                          " + show('w', "unlimited") + "\n";
}

/// dash's -a table.
std::string ulimit_table_dash(const std::map<char, std::string>& limits) {
    const auto show = [&limits](char letter, std::string_view fallback) {
        return ulimit_value(limits, letter, fallback);
    };
    return "time(seconds)        " + show('t', "unlimited") + "\n" + "file(blocks)         " +
           show('f', "unlimited") + "\n" + "data(kbytes)         " + show('d', "unlimited") + "\n" +
           "stack(kbytes)        " + show('s', "8192") + "\n" + "coredump(blocks)     " +
           show('c', "0") + "\n" + "memory(kbytes)       " + show('m', "unlimited") + "\n" +
           "locked memory(kbytes) " + show('l', "498572") + "\n" + "process              " +
           show('p', "15405") + "\n" + "nofiles              " + show('n', "1024") + "\n" +
           "vmemory(kbytes)      " + show('v', "unlimited") + "\n" + "locks                " +
           show('x', "unlimited") + "\n" + "rtprio               " + show('R', "0") + "\n";
}

/// bash's -a table, soft or hard: a limit the session set replaces its
/// row's value, in either table.
std::string ulimit_table_bash(const std::map<char, std::string>& limits, bool hard_table) {
    const auto show = [&limits](char letter, std::string_view fallback) {
        return ulimit_value(limits, letter, fallback);
    };
    return "real-time non-blocking time  (microseconds, -R) " + show('R', "unlimited") + "\n" +
           "core file size              (blocks, -c) " + show('c', hard_table ? "unlimited" : "0") +
           "\n" + "data seg size               (kbytes, -d) " + show('d', "unlimited") + "\n" +
           "scheduling priority                 (-e) " + show('e', "0") + "\n" +
           "file size                   (blocks, -f) " + show('f', "unlimited") + "\n" +
           "pending signals                     (-i) " + show('i', "15405") + "\n" +
           "max locked memory           (kbytes, -l) " + show('l', "498572") + "\n" +
           "max memory size             (kbytes, -m) " + show('m', "unlimited") + "\n" +
           "open files                          (-n) " + show('n', hard_table ? "524288" : "1024") +
           "\n" + "pipe size                (512 bytes, -p) " + show('p', "8") + "\n" +
           "POSIX message queues         (bytes, -q) " + show('q', "819200") + "\n" +
           "real-time priority                  (-r) " + show('r', "0") + "\n" +
           "stack size                  (kbytes, -s) " +
           show('s', hard_table ? "unlimited" : "8192") + "\n" +
           "cpu time                   (seconds, -t) " + show('t', "unlimited") + "\n" +
           "max user processes                  (-u) " + show('u', "15405") + "\n" +
           "virtual memory              (kbytes, -v) " + show('v', "unlimited") + "\n" +
           "file locks                          (-x) " + show('x', "unlimited") + "\n";
}

}  // namespace

int Interpreter::b_ulimit(Args& argv, Io& io) {
    std::string flag = "-f";
    std::string value;
    bool hard = false;  // -H; -S, the soft limit, is what is shown by default
    for (std::size_t i = 1; i < argv.size(); ++i) {
        if (argv[i].starts_with('-')) {
            hard = hard || argv[i].find('H') != std::string::npos;
            std::string letters = argv[i];
            std::erase_if(letters, [](char c) { return c == 'H' || c == 'S'; });
            if (letters.size() > 1) {
                flag = letters;
            }
        } else {
            value = argv[i];
        }
    }
    const char which = flag.size() > 1 ? flag.back() : 'f';
    // The hard limits a systemd session gets on Ubuntu 22.04 where they
    // differ from the soft ones: open files, core size and stack.
    const auto hard_value = [](char letter) -> std::optional<std::string> {
        switch (letter) {
            case 'n':
                return "524288";
            case 'c':
            case 's':
                return "unlimited";
            default:
                return std::nullopt;
        }
    };
    if (hard && value.empty() && !ash() && !dash() && flag.find('a') == std::string::npos) {
        if (const auto limit = hard_value(which)) {
            out(io, *limit + "\n");
            return 0;
        }
    }
    if (!value.empty()) {
        if (value != "unlimited" &&
            (value.find_first_not_of("0123456789") != std::string::npos || value.size() > 20)) {
            err(io, builtin_prefix("ulimit") + "invalid limit: " + value + "\n");
            return 1;
        }
        ctx_->resource_limits[which] = value;
        return 0;
    }
    if (const auto setting = ctx_->resource_limits.find(which);
        setting != ctx_->resource_limits.end()) {
        out(io, setting->second + "\n");
        return 0;
    }
    if (flag.find('a') != std::string::npos) {
        // The -a tables live in helpers, so this function stays under the
        // cognitive complexity threshold.
        const auto& limits = ctx_->resource_limits;
        if (ash()) {
            out(io, ulimit_table_ash(limits));
        } else if (dash()) {
            out(io, ulimit_table_dash(limits));
        } else {
            out(io, ulimit_table_bash(limits, hard));
        }
        return 0;
    }
    switch (which) {
        case 'n':
            out(io, "1024\n");
            break;
        case 'u':
        case 'i':
            out(io, "15405\n");
            break;
        case 'c':
            out(io, "0\n");
            break;
        case 's':
            out(io, "8192\n");
            break;
        case 'l':
            out(io, "498572\n");
            break;
        case 'p':
            out(io, "8\n");
            break;
        default:
            out(io, "unlimited\n");
    }
    return 0;
}

int Interpreter::b_umask(Args& argv, Io& io) {
    if (argv.size() == 1) {
        out(io, std::format("{:04o}\n", ctx_->file_mask));
        return 0;
    }
    if (argv[1] == "-S") {
        std::string symbolic;
        constexpr std::array kClasses = {'u', 'g', 'o'};
        constexpr std::string_view kPermissions = "rwx";
        unsigned bit = 0400;
        for (const char who : kClasses) {
            if (!symbolic.empty()) {
                symbolic += ',';
            }
            symbolic += who;
            symbolic += '=';
            for (const char permission : kPermissions) {
                if ((ctx_->file_mask & bit) == 0) {
                    symbolic += permission;
                }
                bit >>= 1U;
            }
        }
        out(io, symbolic + '\n');
        return 0;
    }
    unsigned mask = 0;
    const auto& text = argv[1];
    const auto* end = std::span(text).subspan(text.size()).data();
    const auto parsed = std::from_chars(text.data(), end, mask, 8);
    if (parsed.ec != std::errc{} || parsed.ptr != end || mask > 0777) {
        err(io, builtin_prefix("umask") + "illegal mode: " + text + "\n");
        return 2;
    }
    ctx_->file_mask = mask;
    return 0;
}

namespace {

/// The signal names BusyBox lists for kill -l, numbered from 1.
constexpr std::array<std::string_view, 31> kSignalNames = {
    "HUP",  "INT",  "QUIT", "ILL",    "TRAP",   "ABRT",  "BUS",  "FPE",  "KILL", "USR1", "SEGV",
    "USR2", "PIPE", "ALRM", "TERM",   "STKFLT", "CHLD",  "CONT", "STOP", "TSTP", "TTIN", "TTOU",
    "URG",  "XCPU", "XFSZ", "VTALRM", "PROF",   "WINCH", "POLL", "PWR",  "SYS"};

/// A signal given by number or name, with or without SIG, as BusyBox
/// reads it; nothing for one it does not know.
/// Whether a signal's default action ends the process. STOP, TSTP, TTIN and
/// TTOU only stop it, and CHLD, CONT, URG and WINCH are ignored by default,
/// so none of those removes a job or a daemon.
bool terminates(std::size_t signal) {
    switch (signal) {
        case 0:
        case 17:  // CHLD
        case 18:  // CONT
        case 19:  // STOP
        case 20:  // TSTP
        case 21:  // TTIN
        case 22:  // TTOU
        case 23:  // URG
        case 28:  // WINCH
            return false;
        default:
            return true;
    }
}

std::int64_t steady_now_ms() {
    return std::chrono::duration_cast<std::chrono::milliseconds>(
               std::chrono::steady_clock::now().time_since_epoch())
        .count();
}

bool job_running(const ShellContext::BackgroundJob& job) {
    return !job.terminated && job.finish_at_ms > steady_now_ms();
}

/// End the background job a fatal signal reached: it stays in the
/// table, terminated, so wait reports 128+signal. True when matched.
bool end_job(ShellContext& context, std::int64_t pid, std::size_t signal = 15) {
    for (auto& entry : context.background_jobs) {
        if (entry.second.pid == pid && job_running(entry.second)) {
            entry.second.terminated = true;
            entry.second.status = 128 + static_cast<int>(signal);
            entry.second.finish_at_ms = steady_now_ms();
            return true;
        }
    }
    // A job that already finished is a zombie until reported: the
    // signal reaches it and the table forgets it.
    return std::erase_if(context.background_jobs,
                         [pid](const auto& entry) { return entry.second.pid == pid; }) > 0;
}

std::optional<std::size_t> busybox_signal(std::string_view word) {
    if (!word.empty() &&
        std::all_of(word.begin(), word.end(), [](char c) { return c >= '0' && c <= '9'; })) {
        const std::size_t number = word.size() > 2 ? 99 : std::stoul(std::string(word));
        return number <= kSignalNames.size() ? std::optional<std::size_t>(number) : std::nullopt;
    }
    // BusyBox compares names without regard to case: -kill is -KILL.
    std::string name(word);
    std::transform(name.begin(), name.end(), name.begin(), [](unsigned char c) {
        return static_cast<char>(std::toupper(c));
    });
    std::string_view upper = name;
    if (upper.starts_with("SIG")) {
        upper.remove_prefix(3);
    }
    const auto* found = std::find(kSignalNames.begin(), kSignalNames.end(), upper);
    if (found == kSignalNames.end()) {
        return std::nullopt;
    }
    return static_cast<std::size_t>(found - kSignalNames.begin()) + 1;
}

}  // namespace

namespace {

/// A signal as trap reads it: EXIT or 0, a number below 65, or a name.
std::optional<int> trap_signal(std::string_view word) {
    std::string upper(word);
    std::transform(upper.begin(), upper.end(), upper.begin(), [](unsigned char c) {
        return static_cast<char>(std::toupper(c));
    });
    if (upper == "EXIT" || upper == "SIGEXIT") {
        return 0;
    }
    int number = 0;
    const auto* end = word.data() + word.size();
    if (const auto [ptr, ec] = std::from_chars(word.data(), end, number);
        !word.empty() && ec == std::errc() && ptr == end) {
        constexpr int kSignals = 65;
        return number >= 0 && number < kSignals ? std::optional<int>(number) : std::nullopt;
    }
    if (std::isdigit(static_cast<unsigned char>(word.empty() ? 'x' : word[0])) != 0) {
        return std::nullopt;
    }
    if (const auto named = busybox_signal(word)) {
        return static_cast<int>(*named);
    }
    return std::nullopt;
}

/// `trap -l` in bash: the kernel's signals, five to a line.
constexpr std::string_view kBashSignalTable =
    " 1) SIGHUP\t 2) SIGINT\t 3) SIGQUIT\t 4) SIGILL\t 5) SIGTRAP\n"
    " 6) SIGABRT\t 7) SIGBUS\t 8) SIGFPE\t 9) SIGKILL\t10) SIGUSR1\n"
    "11) SIGSEGV\t12) SIGUSR2\t13) SIGPIPE\t14) SIGALRM\t15) SIGTERM\n"
    "16) SIGSTKFLT\t17) SIGCHLD\t18) SIGCONT\t19) SIGSTOP\t20) SIGTSTP\n"
    "21) SIGTTIN\t22) SIGTTOU\t23) SIGURG\t24) SIGXCPU\t25) SIGXFSZ\n"
    "26) SIGVTALRM\t27) SIGPROF\t28) SIGWINCH\t29) SIGIO\t30) SIGPWR\n"
    "31) SIGSYS\t34) SIGRTMIN\t35) SIGRTMIN+1\t36) SIGRTMIN+2\t37) SIGRTMIN+3\n"
    "38) SIGRTMIN+4\t39) SIGRTMIN+5\t40) SIGRTMIN+6\t41) SIGRTMIN+7\t42) SIGRTMIN+8\n"
    "43) SIGRTMIN+9\t44) SIGRTMIN+10\t45) SIGRTMIN+11\t46) SIGRTMIN+12\t47) SIGRTMIN+13\n"
    "48) SIGRTMIN+14\t49) SIGRTMIN+15\t50) SIGRTMAX-14\t51) SIGRTMAX-13\t52) SIGRTMAX-12\n"
    "53) SIGRTMAX-11\t54) SIGRTMAX-10\t55) SIGRTMAX-9\t56) SIGRTMAX-8\t57) SIGRTMAX-7\n"
    "58) SIGRTMAX-6\t59) SIGRTMAX-5\t60) SIGRTMAX-4\t61) SIGRTMAX-3\t62) SIGRTMAX-2\n"
    "63) SIGRTMAX-1\t64) SIGRTMAX\t\n";

/// A trap's command in single quotes, as ash and dash write it, or bash.
std::string trap_quote(std::string_view text, bool bash) {
    std::string out = "'";
    for (const char c : text) {
        if (c == '\'') {
            out += bash ? "'\\''" : "'\"'\"'";
        } else {
            out += c;
        }
    }
    return out + "'";
}

/// Where getopts is: the next word to read, and the word and letter it
/// is inside, if any.
struct GetoptsPlace {
    std::size_t next = 0;
    std::size_t at = 0;
    const std::string* word = nullptr;
};

struct GetoptsLetter {
    enum class Problem : std::uint8_t { None, Unknown, Missing };
    bool done = false;
    char letter = '?';
    /// What the variable gets: the letter, ? or :.
    char result = '?';
    /// OPTARG's new value; nothing unsets it.
    std::optional<std::string> value;
    Problem problem = Problem::None;
};

/// Whether `letter` is in the option string, and whether it takes a value.
std::pair<bool, bool> find_letter(const std::string& letters, char letter) {
    for (std::size_t i = 0; i < letters.size(); ++i) {
        const bool takes_value = i + 1 < letters.size() && letters[i + 1] == ':';
        if (letters[i] == letter) {
            return {true, takes_value};
        }
        if (takes_value) {
            ++i;
        }
    }
    return {false, false};
}

/// ash's getopts(): the next letter, its value, and where reading goes on.
GetoptsLetter read_letter(const std::string& letters,
                          const std::vector<std::string>& words,
                          GetoptsPlace& place) {
    GetoptsLetter step;
    if (place.word == nullptr || place.at >= place.word->size()) {
        place.word = nullptr;
        const bool option = place.next < words.size() && words[place.next].size() > 1 &&
                            words[place.next][0] == '-';
        if (!option) {
            step.done = true;
            return step;
        }
        place.word = &words[place.next++];
        place.at = 1;
        if (*place.word == "--") {
            place.word = nullptr;
            step.done = true;
            return step;
        }
    }
    step.letter = (*place.word)[place.at++];
    step.result = step.letter;
    const bool silent = letters.starts_with(':');
    const auto [known, takes_value] = find_letter(letters, step.letter);
    if (!known) {
        step.result = '?';
        step.problem = silent ? GetoptsLetter::Problem::None : GetoptsLetter::Problem::Unknown;
        if (silent) {
            step.value = std::string(1, step.letter);
        }
        return step;
    }
    if (!takes_value) {
        return step;
    }
    if (place.at < place.word->size()) {
        step.value = place.word->substr(place.at);
        place.word = nullptr;
    } else if (place.next < words.size()) {
        step.value = words[place.next++];
        place.word = nullptr;
    } else if (silent) {
        step.value = std::string(1, step.letter);
        step.result = ':';
    } else {
        step.result = '?';
        step.problem = GetoptsLetter::Problem::Missing;
    }
    return step;
}

}  // namespace

std::string Interpreter::trap_listing(const std::set<int>* only) const {
    std::string out;
    for (const auto& [number, command] : ctx_->traps) {
        if (only != nullptr && !only->contains(number)) {
            continue;
        }
        std::string name = std::to_string(number);
        if (number == 0) {
            name = "EXIT";
        } else if (static_cast<std::size_t>(number) <= kSignalNames.size()) {
            name = std::string(dash() ? "" : "SIG") +
                   std::string(kSignalNames.at(static_cast<std::size_t>(number) - 1));
        }
        out += "trap -- " + trap_quote(command, !dash()) + " " + name + "\n";
    }
    return out;
}

int Interpreter::illegal_option(std::string_view name, const std::string& word, Io& io) {
    // nextopt() raises its error; a regular builtin ends with status 2.
    const std::string letter = word.substr(1, 1);
    err(io,
        builtin_prefix(name) + (ash() ? "illegal option -" : "Illegal option -") + letter + "\n");
    return 2;
}

int Interpreter::trap_print(const Args& argv, std::size_t first, Io& io) {
    // trap -p NAME...: only the traps named, in signal order.
    std::set<int> only;
    int status = 0;
    for (std::size_t i = first; i < argv.size(); ++i) {
        if (const auto number = trap_signal(argv[i])) {
            only.insert(*number);
        } else {
            err(io, builtin_prefix("trap") + argv[i] + ": invalid signal specification\n");
            status = 1;
        }
    }
    out(io, trap_listing(&only));
    return status;
}

int Interpreter::b_trap(Args& argv, Io& io) {
    std::size_t i = 1;
    bool list = false;
    for (; i < argv.size() && argv[i].size() > 1 && argv[i][0] == '-'; ++i) {
        if (argv[i] == "--") {
            ++i;
            break;
        }
        if (!dash() && argv[i] == "-p") {
            list = true;
            continue;
        }
        if (!dash() && argv[i] == "-l") {
            out(io, std::string(kBashSignalTable));
            return 0;
        }
        if (dash()) {
            // trap is a special builtin: its bad option ends a script.
            builtin_fatal(io,
                          "trap",
                          (ash() ? "illegal option -" : "Illegal option -") + argv[i].substr(1, 1));
        }
        err(io,
            builtin_prefix("trap") + argv[i] +
                ": invalid option\ntrap: usage: trap [-lp] [[arg] signal_spec ...]\n");
        return 2;
    }
    if (i == argv.size()) {
        out(io, trap_listing());
        return 0;
    }
    if (list) {
        return trap_print(argv, i, io);
    }
    // One word alone is a signal to reset; with more, the first is the command.
    std::optional<std::string> command;
    if (i + 1 < argv.size()) {
        command = argv[i++];
        if (*command == "-") {
            command.reset();
        }
    }
    int status = 0;
    for (; i < argv.size(); ++i) {
        const auto number = trap_signal(argv[i]);
        if (!number) {
            err(io,
                plain_dash()
                    ? "trap: " + argv[i] + ": bad trap\n"
                    : builtin_prefix("trap") + argv[i] + ": invalid signal specification\n");
            status = 1;
            continue;
        }
        if (command) {
            ctx_->traps[*number] = *command;
        } else {
            ctx_->traps.erase(*number);
        }
    }
    return status;
}

int Interpreter::no_such_job(std::string_view name, const std::string& spec, Io& io) {
    if (!dash()) {
        err(io, builtin_prefix(name) + spec + ": no such job\n");
        return name == "wait" ? 127 : 1;
    }
    std::string message = ash() ? spec + ": no such job" : "No such job: " + spec;
    if (spec.empty() || spec == "%" || spec == "%%" || spec == "%+") {
        message = "No current job";
    } else if (spec == "%-") {
        message = "No previous job";
    }
    err(io, builtin_prefix(name) + message + "\n");
    return 2;
}

namespace {

std::optional<std::string> shopt_flags(const std::vector<std::string>& argv, std::size_t& first) {
    std::string flags;
    for (; first < argv.size() && argv[first].starts_with('-'); ++first) {
        if (argv[first] == "--") {
            ++first;
            break;
        }
        if (argv[first].size() == 1 ||
            argv[first].find_first_not_of("psuq", 1) != std::string::npos) {
            return std::nullopt;
        }
        flags += argv[first].substr(1);
    }
    return flags;
}

}  // namespace

void Interpreter::print_shopt(
    Io& io, std::string_view flags, std::string_view name, bool enabled, bool quiet) {
    if (quiet) {
        return;
    }
    if (flags.find('p') != std::string_view::npos) {
        out(io, std::format("shopt -{} {}\n", enabled ? 's' : 'u', name));
    } else {
        out(io, std::format("{:<15}\t{}\n", name, enabled ? "on" : "off"));
    }
}

namespace {

/// bash 5.1's shopt options, in its order, with the default of an
/// interactive login shell on Ubuntu 22.04 (its .bashrc and bash-completion
/// included) and of a non-interactive one, such as bash -c.
struct ShoptDefault {
    std::string_view name;
    bool interactive;
    bool script;
};

constexpr std::array<ShoptDefault, 53> kShoptDefaults{{
    {"assoc_expand_once", false, false},
    {"autocd", false, false},
    {"cdable_vars", false, false},
    {"cdspell", false, false},
    {"checkhash", false, false},
    {"checkjobs", false, false},
    {"checkwinsize", true, true},
    {"cmdhist", true, true},
    {"compat31", false, false},
    {"compat32", false, false},
    {"compat40", false, false},
    {"compat41", false, false},
    {"compat42", false, false},
    {"compat43", false, false},
    {"compat44", false, false},
    {"complete_fullquote", true, true},
    {"direxpand", false, false},
    {"dirspell", false, false},
    {"dotglob", false, false},
    {"execfail", false, false},
    {"expand_aliases", true, false},
    {"extdebug", false, false},
    {"extglob", true, false},
    {"extquote", true, true},
    {"failglob", false, false},
    {"force_fignore", true, true},
    {"globasciiranges", true, true},
    {"globstar", false, false},
    {"gnu_errfmt", false, false},
    {"histappend", true, false},
    {"histreedit", false, false},
    {"histverify", false, false},
    {"hostcomplete", true, true},
    {"huponexit", false, false},
    {"inherit_errexit", false, false},
    {"interactive_comments", true, true},
    {"lastpipe", false, false},
    {"lithist", false, false},
    {"localvar_inherit", false, false},
    {"localvar_unset", false, false},
    {"login_shell", true, false},
    {"mailwarn", false, false},
    {"no_empty_cmd_completion", false, false},
    {"nocaseglob", false, false},
    {"nocasematch", false, false},
    {"nullglob", false, false},
    {"progcomp", true, true},
    {"progcomp_alias", false, false},
    {"promptvars", true, true},
    {"restricted_shell", false, false},
    {"shift_verbose", false, false},
    {"sourcepath", true, true},
    {"xpg_echo", false, false},
}};

}  // namespace

bool* Interpreter::shopt_glob(std::string_view name) {
    // The four globbing options live in the context, where globbing reads them.
    if (name == "dotglob") {
        return &ctx_->dotglob;
    }
    if (name == "failglob") {
        return &ctx_->failglob;
    }
    if (name == "globstar") {
        return &ctx_->globstar;
    }
    return name == "nullglob" ? &ctx_->nullglob : nullptr;
}

bool Interpreter::shopt_state(std::string_view name) {
    if (const bool* glob = shopt_glob(name)) {
        return *glob;
    }
    if (const auto set = ctx_->shopt_set.find(name); set != ctx_->shopt_set.end()) {
        return set->second;
    }
    const auto* row = std::ranges::find(kShoptDefaults, name, &ShoptDefault::name);
    if (row == kShoptDefaults.end()) {
        return false;
    }
    const bool interactive = ctx_->interactive && arg0_.empty() && subshells_ == 0;
    return interactive ? row->interactive : row->script;
}

void Interpreter::set_shopt(std::string_view name, bool value) {
    if (bool* glob = shopt_glob(name)) {
        *glob = value;
    } else if (name != "login_shell" && name != "restricted_shell") {
        ctx_->shopt_set[std::string(name)] = value;  // the read only two stay
    }
}

int Interpreter::b_shopt(Args& argv, Io& io) {
    const auto row_of = [](std::string_view name) {
        return std::ranges::find(kShoptDefaults, name, &ShoptDefault::name);
    };
    const auto state_of = [&](std::string_view name) { return shopt_state(name); };
    const auto set_state = [&](std::string_view name, bool value) { set_shopt(name, value); };
    std::size_t first = 1;
    const auto parsed_flags = shopt_flags(argv, first);
    if (!parsed_flags) {
        return illegal_option("shopt", argv[first], io);
    }
    const auto& flags = *parsed_flags;
    const bool enable = flags.find('s') != std::string::npos;
    const bool disable = flags.find('u') != std::string::npos;
    const bool quiet = flags.find('q') != std::string::npos;
    if (enable && disable) {
        err(io, builtin_prefix("shopt") + "cannot set and unset shell options simultaneously\n");
        return 2;
    }

    if (first == argv.size()) {
        for (const auto& row : kShoptDefaults) {
            const bool state = state_of(row.name);
            if ((!enable && !disable) || state == enable) {
                print_shopt(io, flags, row.name, state, quiet);
            }
        }
        return 0;
    }

    int status = 0;
    for (; first < argv.size(); ++first) {
        const std::string& name = argv[first];
        if (row_of(name) == kShoptDefaults.end()) {
            if (!quiet) {
                err(io, builtin_prefix("shopt") + name + ": invalid shell option name\n");
            }
            status = 1;
        } else if (enable || disable) {
            set_state(name, enable);
        } else {
            const bool state = state_of(name);
            if (!state) {
                status = 1;
            }
            print_shopt(io, flags, name, state, quiet);
        }
    }
    return status;
}

std::map<int, ShellContext::BackgroundJob>::iterator Interpreter::find_job(std::string_view spec) {
    auto& jobs = ctx_->background_jobs;
    if (spec == "%+" || spec == "%%" || spec == "%") {
        return jobs.empty() ? jobs.end() : std::prev(jobs.end());
    }
    if (spec == "%-") {
        return jobs.size() < 2 ? jobs.end() : std::prev(jobs.end(), 2);
    }
    const bool by_id = spec.starts_with('%');
    if (by_id) {
        spec.remove_prefix(1);
    }
    if (spec.empty()) {
        return jobs.end();
    }
    int number = 0;
    const auto [end, error] = std::from_chars(spec.data(), spec.data() + spec.size(), number);
    if (error != std::errc{} || end != spec.data() + spec.size()) {
        return jobs.end();
    }
    if (by_id) {
        return jobs.find(number);
    }
    return std::ranges::find_if(jobs,
                                [number](const auto& entry) { return entry.second.pid == number; });
}

int Interpreter::b_disown(Args& argv, Io& io) {
    auto& jobs = ctx_->background_jobs;
    std::size_t i = 1;
    bool all = false;
    bool running = false;
    bool keep = false;  // -h: the job stays, only SIGHUP passes it by
    for (; i < argv.size() && argv[i].size() > 1 && argv[i][0] == '-'; ++i) {
        if (argv[i] == "--") {
            ++i;
            break;
        }
        if (const auto bad = argv[i].find_first_not_of("ahr", 1); bad != std::string::npos) {
            err(io,
                builtin_prefix("disown") + "-" + argv[i].substr(bad, 1) +
                    ": invalid option\ndisown: usage: disown [-h] [-ar] [jobspec ... | pid "
                    "...]\n");
            return 2;
        }
        all = all || argv[i].find('a') != std::string::npos;
        running = running || argv[i].find('r') != std::string::npos;
        keep = keep || argv[i].find('h') != std::string::npos;
    }
    if (i == argv.size() && (all || running)) {
        if (!keep) {
            if (all && !running) {
                jobs.clear();
            } else {
                std::erase_if(jobs, [](const auto& entry) { return job_running(entry.second); });
            }
        }
        return 0;
    }

    const bool explicit_jobs = i < argv.size();
    int status = 0;
    for (std::size_t at = i; at < std::max<std::size_t>(i + 1, argv.size()); ++at) {
        const std::string spec = explicit_jobs ? argv[at] : "%+";
        const auto job = find_job(spec);
        if (job == jobs.end()) {
            status = no_such_job("disown", spec, io);
        } else if (!keep) {
            jobs.erase(job);
        }
    }
    return status;
}

std::optional<int> Interpreter::jobs_options(const Args& argv, std::size_t& i, Io& io) {
    const char* letters = dash() ? "lp" : "lnprs";
    for (; i < argv.size() && argv[i].size() > 1 && argv[i][0] == '-'; ++i) {
        if (argv[i] == "--") {
            ++i;
            break;
        }
        const auto bad = argv[i].find_first_not_of(letters, 1);
        if (bad == std::string::npos) {
            continue;
        }
        if (dash()) {
            return illegal_option("jobs", argv[i], io);
        }
        err(io,
            builtin_prefix("jobs") + "-" + argv[i].substr(bad, 1) +
                ": invalid option\njobs: usage: jobs [-lnprs] [jobspec ...] or jobs -x command "
                "[args]\n");
        return 2;
    }
    return std::nullopt;
}

std::string Interpreter::job_line(int id,
                                  const ShellContext::BackgroundJob& job,
                                  char mark,
                                  bool long_form) const {
    std::string state;
    if (job_running(job)) {
        state = "Running";
    } else if (job.terminated) {
        state = "Terminated";
    } else if (job.status == 0) {
        state = "Done";
    } else {
        state = std::format("Exit {}", job.status);
    }
    if (!dash()) {
        // "[%d]%c " then, with -l, "%5d", then the state in 24 columns.
        const std::string lead =
            std::format("[{}]{} {}", id, mark, long_form ? std::format("{:>5} ", job.pid) : " ");
        return std::format("{}{:<24}{}\n", lead, state, job.command);
    }
    // dash and ash pad the state so the command starts in column 34;
    // dash marks the job one column further right than ash.
    std::string lead = std::format("[{}]   ", id);
    lead[lead.size() - (plain_dash() ? 2 : 3)] = mark;
    lead += (long_form ? std::to_string(job.pid) + " " : "") + state;
    const std::size_t pad = lead.size() < 33 ? 33 - lead.size() : 1;
    return lead + std::string(pad, ' ') + job.command + "\n";
}

// NOLINTNEXTLINE(readability-function-cognitive-complexity)
int Interpreter::b_jobs(Args& argv, Io& io) {
    std::size_t i = 1;
    if (!dash() && i + 1 < argv.size() && argv[i] == "-x") {
        return jobs_x(argv, i + 1, io);
    }
    if (const auto refused = jobs_options(argv, i, io)) {
        return *refused;
    }
    const auto has_flag = [&](char letter) {
        return std::any_of(argv.begin() + 1,
                           argv.begin() + static_cast<std::ptrdiff_t>(i),
                           [letter](const auto& flag) {
                               return flag != "--" && flag.find(letter) != std::string::npos;
                           });
    };
    const bool print_pids = has_flag('p');
    const bool long_form = has_flag('l');
    if (has_flag('s')) {
        return 0;  // nothing here is stopped
    }
    const bool running_only = has_flag('r');
    auto& jobs = ctx_->background_jobs;
    const int current = jobs.empty() ? 0 : jobs.rbegin()->first;
    const int previous = jobs.size() < 2 ? 0 : std::prev(jobs.end(), 2)->first;
    const auto print_job = [&](const auto& entry) {
        const auto& [id, job] = entry;
        if (print_pids) {
            out(io, std::to_string(job.pid) + "\n");
            return;
        }
        char mark = ' ';
        if (id == current) {
            mark = '+';
        } else if (id == previous) {
            mark = '-';
        }
        out(io, job_line(id, job, mark, long_form));
    };
    std::vector<int> reported;
    if (i == argv.size()) {
        for (const auto& entry : jobs) {
            if (running_only && !job_running(entry.second)) {
                continue;
            }
            print_job(entry);
            if (!job_running(entry.second)) {
                reported.push_back(entry.first);
            }
        }
    }
    int status = 0;
    for (; i < argv.size(); ++i) {
        const auto job = find_job(argv[i]);
        if (job == jobs.end()) {
            status = no_such_job("jobs", argv[i], io);
        } else {
            print_job(*job);
            if (!job_running(job->second)) {
                reported.push_back(job->first);
            }
        }
    }
    // A finished job is dropped once it has been reported, -p aside.
    if (!print_pids) {
        for (const int id : reported) {
            jobs.erase(id);
        }
    }
    return status;
}

int Interpreter::jobs_x(const Args& argv, std::size_t from, Io& io) {
    // jobs -x: each job spec among the arguments becomes the job's pid,
    // then the command runs with them.
    Args command(argv.begin() + static_cast<std::ptrdiff_t>(from), argv.end());
    for (auto& word : command) {
        if (word.starts_with('%')) {
            const auto job = find_job(word);
            if (job == ctx_->background_jobs.end()) {
                return no_such_job("jobs", word, io);
            }
            word = std::to_string(job->second.pid);
        }
    }
    return run_program(std::move(command), io, "jobs");
}

int Interpreter::b_fg(Args& argv, Io& io) {
    const std::string& name = argv[0];
    if (!dash()) {
        if (!ctx_->interactive || !ctx_->has_terminal()) {
            err(io, builtin_prefix(name) + "no job control\n");
            return 1;
        }
        const std::string spec = argv.size() > 1 ? argv[1] : "%+";
        if (const auto job = find_job(spec); job != ctx_->background_jobs.end()) {
            if (name == "bg") {
                err(io, job_line(job->first, job->second, '+', false));
                return 0;
            }
            if (job_running(job->second)) {
                err(io, job->second.command + "\n");
                const std::int64_t remaining = job->second.finish_at_ms - steady_now_ms();
                if (remaining > 0) {
                    wait_parked(static_cast<double>(remaining) / 1000.0);
                }
                const int status = job->second.status;
                ctx_->background_jobs.erase(job);
                return status;
            }
            ctx_->background_jobs.erase(job);
            err(io, builtin_prefix(name) + "job has terminated\n");
            return 1;
        }
        return no_such_job(name, argv.size() > 1 ? argv[1] : "current", io);
    }
    std::size_t i = 1;
    if (i < argv.size() && argv[i] == "--") {
        ++i;
    } else if (i < argv.size() && argv[i].size() > 1 && argv[i][0] == '-') {
        return illegal_option(name, argv[i], io);
    }
    return no_such_job(name, i < argv.size() ? argv[i] : "", io);
}

std::optional<int> Interpreter::wait_options(
    const Args& argv, std::size_t& i, bool& any, std::string& pid_variable, Io& io) {
    if (dash() && i < argv.size() && argv[i] == "--") {
        ++i;
        return std::nullopt;
    }
    if (dash() && i < argv.size() && argv[i].size() > 1 && argv[i][0] == '-') {
        return illegal_option("wait", argv[i], io);
    }
    const std::string usage = "wait: usage: wait [-fn] [-p var] [id ...]\n";
    for (; !dash() && i < argv.size() && argv[i].size() > 1 && argv[i][0] == '-'; ++i) {
        if (argv[i] == "--") {
            ++i;
            break;
        }
        const std::string& flag = argv[i];
        if (const auto bad = flag.find_first_not_of("nfp", 1); bad != std::string::npos) {
            err(io,
                builtin_prefix("wait") + "-" + flag.substr(bad, 1) + ": invalid option\n" + usage);
            return 2;
        }
        const auto p = flag.find('p');
        if (p != std::string::npos && p + 1 == flag.size() && i + 1 == argv.size()) {
            err(io, builtin_prefix("wait") + "-p: option requires an argument\n" + usage);
            return 2;
        }
        if (p != std::string::npos) {
            pid_variable = p + 1 < flag.size() ? flag.substr(p + 1) : argv[++i];
        }
        any = any || flag.substr(0, p).find('n') != std::string::npos;
    }
    return std::nullopt;
}

int Interpreter::wait_next(const Args& argv,
                           std::size_t i,
                           const std::string& pid_variable,
                           Io& io) {
    // wait -n reports one finished job, the oldest among those named, and
    // forgets it; with none to report there is nothing to wait for.
    auto& jobs = ctx_->background_jobs;
    auto chosen = i == argv.size() ? jobs.begin() : jobs.end();
    for (; i < argv.size() && chosen == jobs.end(); ++i) {
        chosen = find_job(argv[i]);
    }
    if (chosen == jobs.end()) {
        return 127;
    }
    if (job_running(chosen->second)) {
        const std::int64_t remaining = chosen->second.finish_at_ms - steady_now_ms();
        if (remaining > 0) {
            wait_parked(static_cast<double>(remaining) / 1000.0);
        }
    }
    const int status = chosen->second.status;
    if (!pid_variable.empty()) {
        (void)set_var(pid_variable, std::to_string(chosen->second.pid), io);
    }
    jobs.erase(chosen);
    return status;
}

std::pair<int, bool> Interpreter::wait_id(const std::string& word,
                                          const std::string& pid_variable,
                                          Io& io) {
    if (const auto job = find_job(word); job != ctx_->background_jobs.end()) {
        if (!pid_variable.empty()) {
            (void)set_var(pid_variable, std::to_string(job->second.pid), io);
        }
        if (job_running(job->second)) {
            const std::int64_t remaining = job->second.finish_at_ms - steady_now_ms();
            if (remaining > 0) {
                wait_parked(static_cast<double>(remaining) / 1000.0);
            }
        }
        // Waiting reaps the job, as in bash: a second wait for the same
        // job is "no such job", not a second report of its status.
        const int status = job->second.status;
        ctx_->background_jobs.erase(job);
        return {status, false};
    }
    if (word.starts_with('%')) {
        return {no_such_job("wait", word, io), dash()};
    }
    if (!is_integer(word) || to_integer(word) < 0) {
        if (dash()) {
            err(io, builtin_prefix("wait") + "Illegal number: " + word + "\n");
            return {2, true};
        }
        err(io, builtin_prefix("wait") + "`" + word + "': not a pid or valid job spec\n");
        return {1, false};
    }
    if (!dash()) {
        err(io, builtin_prefix("wait") + "pid " + word + " is not a child of this shell\n");
    }
    return {127, false};
}

int Interpreter::b_wait(Args& argv, Io& io) {
    std::size_t i = 1;
    bool any = false;
    std::string pid_variable;  // -p: where bash puts the pid it waited for
    if (const auto refused = wait_options(argv, i, any, pid_variable, io)) {
        return *refused;
    }
    if (!pid_variable.empty()) {
        unset_var(pid_variable);
    }
    if (any) {
        return wait_next(argv, i, pid_variable, io);
    }
    if (i == argv.size() && !ctx_->background_jobs.empty()) {
        // wait with no id waits for them all, reaps them and returns 0.
        std::int64_t latest = 0;
        for (const auto& entry : ctx_->background_jobs) {
            if (job_running(entry.second)) {
                latest = std::max(latest, entry.second.finish_at_ms);
            }
        }
        const std::int64_t remaining = latest - steady_now_ms();
        if (remaining > 0) {
            wait_parked(static_cast<double>(remaining) / 1000.0);
        }
        ctx_->background_jobs.clear();
        return 0;
    }
    int status = 0;
    for (; i < argv.size(); ++i) {
        const auto [result, stop] = wait_id(argv[i], pid_variable, io);
        status = result;
        if (stop) {
            return status;
        }
    }
    return status;
}

int Interpreter::b_getopts(Args& argv, Io& io) {
    if (argv.size() < 3) {
        if (ash()) {
            err(io, builtin_prefix("getopts") + "usage: getopts optstring var [arg]\n");
        } else if (dash()) {
            err(io, builtin_prefix("getopts") + "Usage: getopts optstring var [arg...]\n");
        } else {
            err(io, "getopts: usage: getopts optstring name [arg ...]\n");
        }
        return 2;
    }
    const Args words = argv.size() > 3 ? Args(argv.begin() + 3, argv.end()) : ctx_->positional;
    return getopts_step(argv[1], argv[2], words, io);
}

void Interpreter::getopts_complain(char letter_char, bool unknown, Io& io) {
    const std::string letter(1, letter_char);
    if (dash()) {
        err(io,
            unknown ? "Illegal option -" + letter + "\n" : "No arg for -" + letter + " option\n");
    } else {
        err(io,
            shell_name() +
                (unknown ? ": illegal option -- " : ": option requires an argument -- ") + letter +
                "\n");
    }
}

int Interpreter::getopts_step(const std::string& letters,
                              const std::string& name,
                              const Args& words,
                              Io& io) {
    const std::string index_text = get_var("OPTIND").value_or("1");
    std::int64_t index = is_integer(index_text) ? to_integer(index_text) : 1;
    std::int64_t offset = -1;
    if (index_text == ctx_->getopts_index) {
        index = ctx_->getopts_next;
        offset = ctx_->getopts_offset;
    }
    if (index > static_cast<std::int64_t>(words.size()) + 1) {
        if (!dash()) {
            // bash stops at the end of the words, and OPTIND points there.
            (void)set_var("OPTIND", std::to_string(words.size() + 1), io);
            (void)set_var(name, "?", io);
            return 1;
        }
        index = 1;
        offset = -1;
    }
    if (index < 1) {
        return 1;
    }
    GetoptsPlace place{static_cast<std::size_t>(index - 1), 0, nullptr};
    if (index > 1 && offset >= 0 &&
        static_cast<std::size_t>(offset) <= words[place.next - 1].size()) {
        place.word = &words[place.next - 1];
        place.at = static_cast<std::size_t>(offset);
    }
    const GetoptsLetter step = read_letter(letters, words, place);
    // OPTERR=0 silences bash and ash; dash has no OPTERR.
    const bool quiet = !plain_dash() && get_var("OPTERR").value_or("1") == "0";
    if (step.problem != GetoptsLetter::Problem::None && !quiet) {
        getopts_complain(step.letter, step.problem == GetoptsLetter::Problem::Unknown, io);
    }
    if (!step.done) {
        if (step.value) {
            (void)set_var("OPTARG", *step.value, io);
        } else if (step.problem != GetoptsLetter::Problem::None || !dash()) {
            unset_var("OPTARG");
        } else {
            (void)set_var("OPTARG", "", io);
        }
    }
    ctx_->getopts_next = static_cast<std::int64_t>(place.next) + 1;
    ctx_->getopts_offset = place.word == nullptr ? -1 : static_cast<int>(place.at);
    // bash shows the word it is still inside; ash and dash the next one.
    const bool inside = place.word != nullptr && place.at < place.word->size();
    ctx_->getopts_index = std::to_string(ctx_->getopts_next - (inside && !dash() ? 1 : 0));
    (void)set_var("OPTIND", ctx_->getopts_index, io);
    (void)set_var(name, std::string(1, step.result), io);
    return step.done ? 1 : 0;
}

int Interpreter::ash_kill_list(const Args& argv, Io& io) {
    if (argv.size() == 2) {
        std::string listing;
        for (std::size_t n = 0; n < kSignalNames.size(); ++n) {
            if (n < 9) {
                listing += ' ';
            }
            listing += std::to_string(n + 1);
            listing += ") ";
            listing += kSignalNames.at(n);
            listing += '\n';
        }
        out(io, listing);
        return 0;
    }
    for (std::size_t i = 2; i < argv.size(); ++i) {
        const auto number = busybox_signal(argv[i]);
        if (!number || *number == 0) {
            err(io, ash_applet_prefix() + "bad signal name '" + argv[i] + "'\n");
            return 1;
        }
        // A number gives the name, a name the number.
        const bool by_number = std::isdigit(static_cast<unsigned char>(argv[i][0])) != 0;
        std::string line =
            by_number ? std::string(kSignalNames.at(*number - 1)) : std::to_string(*number);
        line += '\n';
        out(io, line);
    }
    return 0;
}

int Interpreter::ash_kill(Args& argv, Io& io) {
    const std::string lead = ash_applet_prefix();
    if (argv.size() > 1 && argv[1] == "-l") {
        return ash_kill_list(argv, io);
    }
    std::size_t signal = 15;
    std::size_t i = 1;
    if (i < argv.size() && argv[i] == "--") {
        ++i;
    } else if (i < argv.size() && argv[i].starts_with('-') && argv[i] != "-") {
        std::string_view name = std::string_view(argv[i]).substr(1);
        if (name == "s" && i + 1 < argv.size()) {
            name = argv[++i];
        }
        const auto parsed_signal = busybox_signal(name);
        if (!parsed_signal) {
            err(io, lead + "bad signal name '" + std::string(name) + "'\n");
            return 1;
        }
        signal = *parsed_signal;
        ++i;
    }
    if (i >= argv.size()) {
        err(io, lead + "you need to specify whom to kill\n");
        return 1;
    }
    int status = 0;
    for (; i < argv.size(); ++i) {
        const std::string& word = argv[i];
        if (word.starts_with('%')) {
            err(io, builtin_prefix("kill") + word + ": no such job\n");
            return 2;
        }
        if (!is_integer(word)) {
            err(io, std::string(lead).append("invalid number '").append(word).append("'\n"));
            status = 1;
            continue;
        }
        const std::int64_t pid = to_integer(word);
        if (terminates(signal) && ctx_->persona == Persona::Busybox &&
            telnet::stop_device_daemon(*ctx_, pid)) {
            continue;
        }
        if (terminates(signal) && end_job(*ctx_, pid, signal)) {
            continue;
        }
        const bool background = std::ranges::any_of(
            ctx_->background_jobs, [pid](const auto& entry) { return entry.second.pid == pid; });
        if (!process_exists(*ctx_, pid) && !background && pid != ctx_->pid) {
            err(io,
                std::string(lead)
                    .append("can't kill pid ")
                    .append(word)
                    .append(": No such process\n"));
            status = 1;
        }
    }
    return status;
}

namespace {

/// Linux's signal names, 1 to 31; 32 and 33 belong to the C library.
constexpr std::array<std::string_view, 31> kLinuxSignals = {
    "HUP",  "INT",  "QUIT", "ILL",    "TRAP",   "ABRT",  "BUS",  "FPE",  "KILL", "USR1", "SEGV",
    "USR2", "PIPE", "ALRM", "TERM",   "STKFLT", "CHLD",  "CONT", "STOP", "TSTP", "TTIN", "TTOU",
    "URG",  "XCPU", "XFSZ", "VTALRM", "PROF",   "WINCH", "IO",   "PWR",  "SYS"};

/// A signal's name as bash prints it, without SIG: 34 to 64 are the real
/// time ones, named from both ends as bash names them.
std::string linux_signal_name(int number) {
    if (number >= 1 && number <= 31) {
        return std::string(kLinuxSignals.at(static_cast<std::size_t>(number - 1)));
    }
    if (number == 34) {
        return "RTMIN";
    }
    if (number == 64) {
        return "RTMAX";
    }
    if (number > 34 && number <= 49) {
        return "RTMIN+" + std::to_string(number - 34);
    }
    if (number >= 50 && number < 64) {
        return "RTMAX-" + std::to_string(64 - number);
    }
    return {};
}

}  // namespace

namespace {

/// What kill -l prints for one word: a number's name, a name's number, or
/// nothing when it is not a signal. A number above 128 is an exit status,
/// the signal that ended a command.
std::string signal_lookup(const std::string& word) {
    if (is_integer(word)) {
        std::int64_t number = to_integer(word);
        if (number > 128) {
            number -= 128;
        }
        return number >= 1 && number <= 64 ? linux_signal_name(static_cast<int>(number)) : "";
    }
    std::string name = word;
    std::ranges::transform(
        name, name.begin(), [](unsigned char c) { return static_cast<char>(std::toupper(c)); });
    if (name.starts_with("SIG")) {
        name.erase(0, 3);
    }
    for (int number = 1; number <= 64; ++number) {
        if (linux_signal_name(number) == name) {
            return std::to_string(number);
        }
    }
    return "";
}

}  // namespace

int Interpreter::kill_list(const Args& argv, Io& io) {
    if (argv.size() > 2) {
        // kill -l NAME gives its number, kill -l NUMBER its name.
        int status = 0;
        for (std::size_t i = 2; i < argv.size(); ++i) {
            if (const std::string found = signal_lookup(argv[i]); !found.empty()) {
                out(io, found + "\n");
                continue;
            }
            err(io, prefix() + "kill: " + argv[i] + ": invalid signal specification\n");
            status = 1;
        }
        return status;
    }
    std::string text;
    if (dash()) {
        for (const auto name : kLinuxSignals) {
            text += std::string(name) + "\n";  // dash: the names, one a line
        }
        out(io, text);
        return 0;
    }
    // bash: "%2d) SIG%s", a tab after each, a new line after every fifth.
    int column = 0;
    for (int number = 1; number <= 64; ++number) {
        const std::string name = linux_signal_name(number);
        if (name.empty()) {
            continue;
        }
        text += std::format("{:>2}) SIG{}", number, name);
        if (++column < 5) {
            text += '\t';
        } else {
            text += '\n';
            column = 0;
        }
    }
    if (column != 0) {
        text += '\n';
    }
    out(io, text);
    return 0;
}

// NOLINTNEXTLINE(readability-function-cognitive-complexity)
int Interpreter::b_kill(Args& argv, Io& io) {
    if (ash()) {
        return ash_kill(argv, io);
    }
    if (argv.size() > 1 && (argv[1] == "-l" || argv[1] == "-L")) {
        return kill_list(argv, io);
    }
    int status = 0;
    bool any = false;
    std::size_t signal = 15;
    for (std::size_t i = 1; i < argv.size(); ++i) {
        const std::string& word = argv[i];
        if (word.starts_with('-')) {
            // -s NAME, -n NUMBER or -NAME. An invalid signal is an error,
            // as bash reports it, not a silent fall back to the previous
            // signal.
            const bool takes_value = word == "-s" || word == "-n";
            if (takes_value && i + 1 >= argv.size()) {
                err(io, prefix() + "kill: " + word + ": option requires an argument\n");
                return 1;
            }
            const std::string spec = takes_value ? argv[++i] : word.substr(1);
            const auto parsed = busybox_signal(spec);
            if (!parsed) {
                err(io, prefix() + "kill: " + spec + ": invalid signal specification\n");
                return 1;
            }
            signal = *parsed;
            continue;
        }
        any = true;
        if (word.starts_with('%')) {
            const auto job = find_job(word);
            if (job == ctx_->background_jobs.end()) {
                err(io, prefix() + "kill: " + word + ": no such job\n");
                status = 1;
            } else if (terminates(signal)) {
                (void)end_job(*ctx_, job->second.pid, signal);
            }
            continue;
        }
        if (!is_integer(word)) {
            err(io, prefix() + "kill: " + word + ": arguments must be process or job IDs\n");
            status = 1;
            continue;
        }
        const std::int64_t pid = to_integer(word);
        // A fatal signal to a job ends it, so `jobs` and `wait` stop
        // reporting it. kill used to validate the pid and change nothing.
        if (terminates(signal) && end_job(*ctx_, pid, signal)) {
            continue;
        }
        const bool background =
            ctx_->allocated_child_pid(pid) ||
            std::ranges::any_of(ctx_->background_jobs,
                                [pid](const auto& entry) { return entry.second.pid == pid; });
        if (!process_exists(*ctx_, pid) && !background && pid != ctx_->pid) {
            err(io, prefix() + "kill: (" + word + ") - No such process\n");
            status = 1;
        }
    }
    if (!any) {
        err(io,
            "kill: usage: kill [-s sigspec | -n signum | -sigspec] pid | jobspec ... or kill -l "
            "[sigspec]\n");
        return 2;
    }
    return status;
}

int Interpreter::b_let(Args& argv, Io& io) {
    if (argv.size() < 2) {
        if (ash()) {
            err(io, builtin_prefix("let") + "expression expected\n");
            return 2;
        }
        err(io, prefix() + "let: expression expected\n");
        return 1;
    }
    std::int64_t value = 0;
    // ash names let in an arithmetic error, which then ends only the let.
    const util::ScopedValue<std::string> command(dash_command_, ash() ? "let" : "");
    for (std::size_t i = 1; i < argv.size(); ++i) {
        try {
            value = arithmetic(argv[i], io);
        } catch (const AbortSignal& abort) {
            return ash() ? abort.status : 1;
        }
    }
    return value != 0 ? 0 : 1;
}

// --- running other shells and wrapped commands --------------------------------

namespace {

/// How sh, bash, dash or ash was asked to run: -c with a string, a script
/// file, or a script on standard input, and the words after the options.
struct ShellInvocation {
    bool command = false;
    bool from_stdin = false;
    std::vector<std::string> rest;
};

ShellInvocation parse_shell(const std::vector<std::string>& argv) {
    ShellInvocation call;
    std::size_t i = 1;
    for (; i < argv.size(); ++i) {
        const std::string& word = argv[i];
        if (word == "--") {
            ++i;
            break;
        }
        if (word == "-o" || word == "+o" || word == "--rcfile" || word == "--init-file") {
            ++i;  // the option's value
            continue;
        }
        if (word.size() < 2 || (word[0] != '-' && word[0] != '+')) {
            break;
        }
        if (!word.starts_with("--")) {
            call.command = call.command || word.find('c') != std::string::npos;
            call.from_stdin = call.from_stdin || word.find('s') != std::string::npos;
        }
    }
    call.rest.assign(argv.begin() + static_cast<std::ptrdiff_t>(std::min(i, argv.size())),
                     argv.end());
    return call;
}

}  // namespace

int Interpreter::run_shell_file(const std::string& self, const Args& rest, Io& io) {
    const std::string& file = rest.front();
    const VfsNode* node = ctx_->vfs.find(ctx_->resolve(file));
    if (node != nullptr && !node->is_directory &&
        may_read(*ctx_, ctx_->vfs.canonical(ctx_->resolve(file), true).value_or(file))) {
        const std::string content = node->content;
        return run_text(content, io, Args(rest.begin() + 1, rest.end()), true, file, file);
    }
    if (ctx_->persona == Persona::Busybox) {
        err(io, "sh: can't open '" + file + "': No such file or directory\n");
        return 2;
    }
    if (dash()) {
        // dash reads a directory as an empty script.
        if (node != nullptr) {
            return 0;
        }
        err(io, self + ": 0: cannot open " + file + ": No such file\n");
        return 2;
    }
    err(io,
        self + ": " + file + ": " +
            (node == nullptr ? "No such file or directory" : "Is a directory") + "\n");
    return node == nullptr ? 127 : 126;
}

std::string Interpreter::missing_command_message(const std::string& self, bool ash) const {
    if (ash) {
        return "sh: -c requires an argument\n";
    }
    if (dash()) {
        return self + ": 0: -c requires an argument\n";
    }
    return self + ": -c: option requires an argument\n";
}

int Interpreter::b_shell(Args& argv, Io& io) {
    const std::string& self = argv.front();
    const bool ash = ctx_->persona == Persona::Busybox;
    if (ash && self == "bash") {
        err(io, prefix() + "bash: not found\n");
        return 127;
    }
    const ShellInvocation call = parse_shell(argv);
    const Args& rest = call.rest;

    // Ubuntu's /bin/sh is dash: sh and dash speak its dialect, bash its own,
    // and the caller's comes back however the child shell ends.
    const std::string_view base = std::string_view(self).substr(self.rfind('/') + 1);
    script::Dialect dialect = dialect_;
    if (!ash) {
        dialect = base == "bash" ? script::Dialect::Bash : script::Dialect::Dash;
    }
    const util::ScopedValue<script::Dialect> scope(dialect_, dialect);
    // Aliases are not exported: a dash child starts with none, however
    // the bash session that launched it was aliased.
    const util::ScopedValue<std::map<std::string, std::string>> alias_scope(
        ctx_->aliases,
        dialect == script::Dialect::Dash ? std::map<std::string, std::string>{} : ctx_->aliases);

    if (call.command) {
        if (rest.empty()) {
            err(io, missing_command_message(self, ash));
            return 2;
        }
        Args positional;
        if (rest.size() > 2) {
            positional.assign(rest.begin() + 2, rest.end());
        }
        // sh -c 'script' name args: $0 is the name, or the shell itself.
        std::string zero = rest.size() > 1 ? rest[1] : self;
        return run_text(rest.front(), io, positional, true, "-c", std::move(zero));
    }
    if (!rest.empty() && !call.from_stdin) {
        return run_shell_file(self, rest, io);
    }

    // No command and no file: the script comes from standard input, as in
    // `curl ... | sh` or `echo id | bash`.
    if (!io.input) {
        return 0;
    }
    const std::string script(io.input->rest());
    io.input->pos = io.input->data.size();
    if (script.find_first_not_of(" \t\n") == std::string::npos) {
        return 0;
    }
    return run_text(
        script, io, rest.empty() ? std::nullopt : std::optional<Args>(rest), true, self, self);
}

namespace {

/// Where the wrapped command starts, past the wrapper's own options and,
/// for timeout, its duration.
std::size_t wrapped_command(const std::vector<std::string>& argv) {
    const std::string& self = argv.front();
    std::size_t i = 1;
    while (i < argv.size() && argv[i].starts_with('-') && argv[i] != "-") {
        const std::string& option = argv[i];
        ++i;
        if (option == "--") {
            break;
        }
        const bool takes_value =
            (self == "nice" && option == "-n") ||
            (self == "stdbuf" && (option == "-i" || option == "-o" || option == "-e")) ||
            (self == "timeout" && (option == "-s" || option == "-k" || option == "--signal" ||
                                   option == "--kill-after")) ||
            (self == "sudo" &&
             (option == "-u" || option == "-g" || option == "-C" || option == "-p"));
        if (takes_value && i < argv.size()) {
            ++i;
        }
    }
    return i;
}

}  // namespace

int Interpreter::run_nohup(Args rest, Io& io) {
    // Output that would reach the terminal goes to nohup.out instead.
    Io redirected = io;
    std::string captured;
    redirected.fds[1] = &captured;
    if (io.fds[2] == terminal_) {
        redirected.fds[2] = &captured;
    }
    err(io, "nohup: ignoring input and appending output to 'nohup.out'\n");
    const int status = dispatch(std::move(rest), redirected, line_);
    const std::string path = ctx_->resolve("nohup.out");
    if (can_write(path) && account(captured.size())) {
        const VfsNode* existing = ctx_->vfs.find(path);
        const std::string before =
            existing != nullptr && !existing->is_directory ? existing->content : std::string();
        // Through the context, so a new nohup.out belongs to the user
        // who ran nohup, not to root.
        (void)ctx_->create_file(path, before + captured);
    }
    (void)account();
    return status;
}

namespace {

/// The value of one nice or stdbuf option: --adjustment=5, -n5, -oL, the
/// old -5, or the next word. `at` moves past a value taken from there.
std::string wrapper_value(const std::vector<std::string>& argv, std::size_t& at, std::size_t end) {
    const std::string& self = argv.front();
    const std::string& option = argv[at];
    if (option.starts_with("--") && option.find('=') != std::string::npos) {
        return option.substr(option.find('=') + 1);
    }
    if (option.size() > 2 && option[1] != '-' && (self == "stdbuf" || option[1] == 'n')) {
        return option.substr(2);
    }
    if (option.size() > 1 && option[1] != '-' && self == "nice" &&
        option.find_first_not_of("0123456789", 1) == std::string::npos) {
        return option.substr(1);
    }
    return at + 1 < end ? argv[++at] : std::string();
}

/// Whether a nice adjustment is a number nice(1) takes.
bool valid_adjustment(const std::string& value) {
    const bool sign = !value.empty() && (value[0] == '-' || value[0] == '+');
    return value.size() != (sign ? 1U : 0U) && value.size() <= 6 &&
           value.find_first_not_of("0123456789", sign ? 1 : 0) == std::string::npos;
}

}  // namespace

std::optional<int> Interpreter::wrapper_options(const Args& argv,
                                                std::size_t end,
                                                int& adjustment,
                                                Io& io) {
    const std::string& self = argv.front();
    bool any_mode = false;
    for (std::size_t at = 1; at < end && argv[at] != "--"; ++at) {
        const std::string value = wrapper_value(argv, at, end);
        if (self == "nice" && !valid_adjustment(value)) {
            err(io,
                "nice: invalid adjustment '" + value +
                    "'\nTry 'nice --help' for more information.\n");
            return 125;
        }
        if (self == "nice") {
            adjustment = std::stoi(value);
            continue;
        }
        any_mode = true;
        const bool size =
            !value.empty() && value.find_first_not_of("0123456789") == std::string::npos;
        if (value != "L" && value != "0" && !size) {
            err(io,
                "stdbuf: invalid mode '" + value +
                    "'\nTry 'stdbuf --help' for more information.\n");
            return 125;
        }
    }
    if (self == "nice" && end == 1) {
        adjustment = 10;  // no option: 10, as nice(1) adds by default
    }
    if (self == "stdbuf" && !any_mode) {
        err(io,
            "stdbuf: you must specify a buffering mode option\nTry 'stdbuf --help' for more "
            "information.\n");
        return 125;
    }
    return std::nullopt;
}

int Interpreter::wrapper_missing(const std::string& self, Io& io) {
    // The wrapper was given no command to run.
    if (self == "nice") {
        out(io, std::to_string(niceness_) + "\n");  // with no command, the niceness
        return 0;
    }
    if (self == "stdbuf" || self == "timeout" || self == "nohup") {
        err(io, self + ": missing operand\nTry '" + self + " --help' for more information.\n");
        return 125;
    }
    if (self == "sudo") {
        err(io, "usage: sudo -h | -K | -k | -V\n");
        return 1;
    }
    return 0;
}

namespace {

/// sudo's identity switch: username, HOME, USER, LOGNAME and SHELL
/// all become the target's for the command, and come back after.
/// `sudo -u mdias sh -c 'echo $HOME'` used to print deploy's home.
struct SudoIdentity {
    ShellContext* ctx;
    std::string user;
    std::map<std::string, std::string> env;
    std::string cwd;
    bool moved = false;

    SudoIdentity(ShellContext* context, const std::string& target, bool login)
        : ctx(context), user(context->username), env(context->env), cwd(context->cwd) {
        ctx->username = target;
        const std::string home = target == "root" ? "/root" : "/home/" + target;
        ctx->env["HOME"] = home;
        ctx->env["USER"] = target;
        ctx->env["LOGNAME"] = target;
        ctx->env["SHELL"] = "/bin/bash";
        ctx->env["MAIL"] = "/var/mail/" + target;
        if (login) {
            ctx->cwd = home;
            moved = true;
        }
    }

    ~SudoIdentity() {
        ctx->username = user;
        ctx->env = env;
        if (moved) {
            ctx->cwd = cwd;
        }
    }

    SudoIdentity(const SudoIdentity&) = delete;
    SudoIdentity& operator=(const SudoIdentity&) = delete;
    SudoIdentity(SudoIdentity&&) = delete;
    SudoIdentity& operator=(SudoIdentity&&) = delete;
};

}  // namespace

int Interpreter::b_sudo_stdin(Args rest, const std::string& target_user, Io& io) {
    std::string password;
    if (io.input) {
        const std::string_view rest_input = io.input->rest();
        const std::size_t newline = rest_input.find('\n');
        password = std::string(rest_input.substr(0, newline));
        io.input->pos += newline == std::string_view::npos ? rest_input.size() : newline + 1;
    }
    if (password.empty()) {
        err(io, "sudo: no password was provided\n");
        return 1;
    }
    ctx_->sudo_valid_until = std::chrono::steady_clock::now() + ShellContext::kSudoTimestampTimeout;
    const SudoIdentity identity(ctx_, target_user, false);
    return dispatch(std::move(rest), io, line_);
}

// NOLINTNEXTLINE(readability-function-cognitive-complexity)
int Interpreter::b_sudo(Args& argv, Io& io) {
    // This invocation's ordinal in the run, so a held line's replay can
    // tell the sudo that already prompted from the others on the line.
    const int ordinal = ++ctx_->sudo_call_count;
    // The sudo group in /etc/group is the sudoers story: a member is
    // asked for their password and the command runs as the target
    // user, anyone else is told they are not in the sudoers file.
    // The two used to contradict each other for deploy and mdias.
    if (!identity_of(*ctx_).in_group("sudo")) {
        if (const CommandHandler* handler = registry_->find("sudo")) {
            return run_handler(*handler, argv, io, line_);
        }
        return 1;
    }
    bool list = false;
    bool login_shell = false;
    bool non_interactive = false;
    bool stdin_password = false;
    bool forget = false;
    std::string target_user = "root";
    std::size_t at = 1;
    for (; at < argv.size() && argv[at].starts_with('-') && argv[at] != "-"; ++at) {
        const std::string& option = argv[at];
        if (option == "--") {
            ++at;
            break;
        }
        if (option == "-u" && at + 1 < argv.size()) {
            target_user = argv[++at];
            continue;
        }
        if (option.starts_with("-u") && option.size() > 2) {
            target_user = option.substr(2);
            continue;
        }
        login_shell = login_shell || option == "-i" || option == "--login" || option == "-s" ||
                      option == "--shell" ||
                      (option.size() > 1 && option[1] != '-' &&
                       option.find_first_of("is") != std::string::npos &&
                       option.find_first_not_of("-isSnkK", 1) == std::string::npos);
        list = list || option.find('l') != std::string::npos;
        forget = forget || option.find_first_of("kK") != std::string::npos;
        non_interactive = non_interactive || option.find('n') != std::string::npos;
        stdin_password = stdin_password || option.find('S') != std::string::npos;
    }
    if (list) {
        out(io,
            "Matching Defaults entries for " + ctx_->username + " on " + ctx_->hostname +
                ":\n    env_reset, mail_badpass, secure_path=/usr/local/sbin\\:/usr/local/"
                "bin\\:/usr/sbin\\:/usr/bin\\:/sbin\\:/bin\\:/snap/bin, use_pty\n\n"
                "User " +
                ctx_->username + " may run the following commands on " + ctx_->hostname +
                ":\n    (ALL : ALL) ALL\n");
        return 0;
    }
    if (forget) {
        // sudo -k / -K: the next sudo asks for the password again.
        ctx_->sudo_valid_until.reset();
        if (at >= argv.size()) {
            return 0;
        }
    }
    if (at >= argv.size() && !login_shell) {
        err(io, "usage: sudo -h | -K | -k | -V\n");
        return 1;
    }
    Args rest(argv.begin() + static_cast<std::ptrdiff_t>(at), argv.end());
    if (rest.empty()) {
        // sudo -i / -s with no command: the target's shell.
        rest = {"bash"};
    }
    // This ordinal was answered for a different command: the replay
    // diverged, so neither the approval nor the timestamp the
    // password set may answer for this sudo. It prompts as itself.
    const auto preapproved = ctx_->sudo_preapproved_commands.find(ordinal);
    const auto refused = ctx_->sudo_refused_commands.find(ordinal);
    const bool divergent_ordinal =
        (preapproved != ctx_->sudo_preapproved_commands.end() && preapproved->second != rest) ||
        (refused != ctx_->sudo_refused_commands.end() && refused->second != rest);
    if (refused != ctx_->sudo_refused_commands.end() && refused->second == rest) {
        ctx_->sudo_replay_reached = true;
        // Three wrong passwords for this sudo on the held line's first
        // run: it fails without asking again, its message already
        // printed, and the replay's output is shown from here on.
        if (ctx_->sudo_mute_until == ordinal) {
            ctx_->sudo_muted = false;
        }
        return 1;
    }
    if (preapproved != ctx_->sudo_preapproved_commands.end() && preapproved->second == rest) {
        ctx_->sudo_replay_reached = true;
        // The password for this sudo was typed at the prompt the held
        // line stopped at. A `sudo -k` earlier in the replay cleared
        // the timestamp that password set, so the approval is carried
        // by ordinal, and the timestamp is set again here, where the
        // real sudo would have set it.
        if (ctx_->sudo_mute_until == ordinal) {
            ctx_->sudo_muted = false;
        }
        ctx_->sudo_valid_until =
            std::chrono::steady_clock::now() + ShellContext::kSudoTimestampTimeout;
        const SudoIdentity identity(ctx_, target_user, login_shell);
        return dispatch(std::move(rest), io, line_);
    }
    if (!divergent_ordinal && ctx_->sudo_valid_until &&
        std::chrono::steady_clock::now() < *ctx_->sudo_valid_until) {
        // The password typed a moment ago still holds: no prompt.
        const SudoIdentity identity(ctx_, target_user, login_shell);
        return dispatch(std::move(rest), io, line_);
    }
    if (non_interactive) {
        err(io, "sudo: a password is required\n");
        return 1;
    }
    if (stdin_password) {
        return b_sudo_stdin(std::move(rest), target_user, io);
    }
    if (!ctx_->interactive) {
        err(io,
            "sudo: a terminal is required to read the password; either use the -S option "
            "to read from standard input or configure an askpass helper\n");
        return 1;
    }
    ctx_->pending_sudo = std::move(rest);
    ctx_->pending_sudo_user = target_user;
    ctx_->pending_sudo_tries = 0;
    ctx_->pending_sudo_ordinal = ordinal;
    if (sudo_barrier_ > 0 || simple_depth_ > 1) {
        // Inside a pipeline, if, loop, subshell, function or $(...): the
        // rest cannot be resumed from here, so the shell holds the whole
        // line until the password is in and then replays it whole, with
        // the effects and output before this sudo shown and applied
        // exactly once. See Shell::execute.
        ctx_->sudo_hold_line = true;
        throw SudoSignal{};
    }
    err(io, "[sudo] password for " + ctx_->username + ": ");
    // The line stops at the prompt. Returning here let the rest of
    // the line run before the password was typed, and a second sudo
    // on the line overwrote the first one's pending command.
    throw SudoSignal{};
}

// NOLINTNEXTLINE(readability-function-cognitive-complexity)
int Interpreter::b_wrapper(Args& argv, Io& io) {
    const std::string self = argv.front();
    if (self == "flock") {
        std::size_t at = 1;
        std::string command;
        while (at < argv.size() && argv[at].starts_with('-') && argv[at] != "-") {
            if (argv[at] == "-c" && at + 1 < argv.size()) {
                command = argv[at + 1];
                at += 2;
                break;
            }
            if ((argv[at] == "-w" || argv[at] == "--timeout") && at + 1 < argv.size()) {
                ++at;
            }
            ++at;
        }
        if (at >= argv.size()) {
            err(io, "flock: missing operand\n");
            return 1;
        }
        const std::string lock = argv[at++];
        // The lock file is created if missing, as flock(1) opens it.
        if (lock.find_first_not_of("0123456789") != std::string::npos &&
            ctx_->vfs.find_link(ctx_->resolve(lock)) == nullptr) {
            (void)ctx_->create_file(ctx_->resolve(lock), "");
        }
        if (!command.empty()) {
            return dispatch({"sh", "-c", command}, io, line_);
        }
        if (at >= argv.size()) {
            return 0;
        }
        return dispatch(
            Args(argv.begin() + static_cast<std::ptrdiff_t>(at), argv.end()), io, line_);
    }
    if (self == "script") {
        std::string command;
        std::string typescript;
        for (std::size_t at = 1; at < argv.size(); ++at) {
            const std::string& word = argv[at];
            // -c, --command, or a bundled -qec: the c takes the next word.
            if (word == "-c" || word == "--command" ||
                (word.starts_with('-') && word.size() > 1 && word.find('c') != std::string::npos &&
                 word[1] != '-')) {
                if (at + 1 < argv.size()) {
                    command = argv[++at];
                }
            } else if (!word.starts_with('-')) {
                typescript = word;
            }
        }
        std::string captured;
        Io inner = io;
        if (!typescript.empty() && typescript != "/dev/null") {
            inner.fds[1] = &captured;
        }
        const int status = command.empty() ? dispatch({"sh"}, inner, line_)
                                           : dispatch({"sh", "-c", command}, inner, line_);
        if (!typescript.empty() && typescript != "/dev/null") {
            out(io, captured);
            (void)ctx_->create_file(ctx_->resolve(typescript),
                                    "Script started\n" + captured + "Script done\n");
        }
        return status;
    }
    if (self == "sudo" && ctx_->username != "root") {
        return b_sudo(argv, io);
    }

    std::size_t i = wrapped_command(argv);
    int adjustment = 0;
    if (self == "nice" || self == "stdbuf") {
        if (const auto refused = wrapper_options(argv, i, adjustment, io)) {
            return *refused;
        }
    }
    std::optional<double> budget;
    if (self == "timeout" && i < argv.size()) {
        if (!valid_duration(argv[i])) {
            err(io,
                "timeout: invalid time interval '" + argv[i] +
                    "'\nTry 'timeout --help' for more information.\n");
            return 125;
        }
        budget = duration_seconds(argv[i]);
        ++i;
    } else if (self == "timeout") {
        return wrapper_missing(self, io);
    }
    if (i >= argv.size()) {
        return wrapper_missing(self, io);
    }

    Args rest(argv.begin() + static_cast<std::ptrdiff_t>(i), argv.end());
    if (self == "nohup" && terminal_ != nullptr && io.fds[1] == terminal_) {
        return run_nohup(std::move(rest), io);
    }
    // The kernel keeps a niceness between -20 and 19.
    const util::ScopedValue nice_scope(niceness_, std::clamp(niceness_ + adjustment, -20, 19));
    std::optional<double> scoped_budget = timeout_budget_;
    if (budget) {
        scoped_budget = scoped_budget ? std::min(*scoped_budget, *budget) : budget;
    }
    const util::ScopedValue budget_scope(timeout_budget_, scoped_budget);
    return dispatch(std::move(rest), io, line_);
}

int Interpreter::run_program(Args argv, Io& io, const std::string& caller) {
    // env and xargs run programs, not shell builtins: `env cd` fails. These
    // builtins also exist as programs under /usr/bin, so they still run.
    static const std::set<std::string, std::less<>> kAlsoPrograms = {
        "echo", "printf", "test",    "[",     "true",   "false",  "kill", "sleep",
        "env",  "nohup",  "timeout", "nice",  "setsid", "stdbuf", "sudo", "sh",
        "bash", "dash",   "time",    "xargs", "flock",  "script"};
    const std::string name = argv.front();
    if (name.find('/') != std::string::npos) {
        return run_path(name, std::move(argv), io, line_);
    }
    if (kAlsoPrograms.contains(name) && is_builtin(name)) {
        return (this->*builtins().at(name))(argv, io);
    }
    // A handler counts only if the name is a program on disk; cd, export
    // and the other shell-only names are handlers here but not programs.
    const CommandHandler* handler = registry_->find(name);
    if (handler != nullptr && !command_path(name).empty()) {
        return run_handler(*handler, argv, io, line_);
    }
    err(io, caller + ": '" + name + "': No such file or directory\n");
    return 127;
}

namespace {

struct XargsOptions {
    std::size_t per_call = 0;  ///< -n: arguments per call; 0 means all
    std::size_t per_line = 0;  ///< -L: input lines per call; 0 means not given
    /// -L superseded by a later -n, or the other way round: GNU warns.
    std::string superseded_warning;
    std::string replace;     ///< -I
    bool delimited = false;  ///< -0 or -d: split on `delimiter` only
    char delimiter = 0;
    bool no_run_if_empty = false;
    bool trace = false;
    std::string arg_file;   ///< -a: read items from this file
    std::size_t first = 0;  ///< where the command starts in argv
};

/// -n N, -L N, -P N, -s N, also written -n2. Returns false when `word` is
/// none of them.
bool xargs_count(const std::vector<std::string>& argv, std::size_t& i, XargsOptions& options) {
    const std::string& word = argv[i];
    const bool counted = word == "-n" || word == "-L" || word == "-P" || word == "-s";
    const bool attached = word.size() > 2 && word[0] == '-' &&
                          std::string_view("nLPs").find(word[1]) != std::string_view::npos &&
                          std::isdigit(static_cast<unsigned char>(word[2])) != 0;
    const bool separate = counted && i + 1 < argv.size();
    if (!attached && !separate) {
        return false;
    }
    const std::string value = attached ? word.substr(2) : argv[++i];
    if (word[1] == 'n') {
        if (options.per_line != 0) {
            // GNU xargs: -L and -n are mutually exclusive, and the later
            // one wins. The warning names the one being dropped.
            options.superseded_warning =
                "xargs: warning: options --max-lines and --max-args/-n are mutually exclusive, "
                "ignoring previous --max-lines value\n";
            options.per_line = 0;
        }
        options.per_call = std::strtoul(value.c_str(), nullptr, 10);
    } else if (word[1] == 'L') {
        if (options.per_call != 0) {
            options.superseded_warning =
                "xargs: warning: options --max-args and -L are mutually exclusive, ignoring "
                "previous --max-args value\n";
            options.per_call = 0;
        }
        // -L counts lines, not arguments: it is a different limit from -n,
        // not a spelling of it, so it gets its own field.
        options.per_line = std::strtoul(value.c_str(), nullptr, 10);
    }
    return true;
}

/// -I R, -d C, -0, -r and -t. Returns false when `word` is none of them.
bool xargs_flag(const std::vector<std::string>& argv, std::size_t& i, XargsOptions& options) {
    const std::string& word = argv[i];
    const bool has_value = i + 1 < argv.size();
    if (word == "-I" && has_value) {
        options.replace = argv[++i];
    } else if (word.starts_with("-I") && word.size() > 2) {
        options.replace = word.substr(2);
    } else if (word == "-d" && has_value) {
        const std::string decoded = decode_escapes(argv[++i], EscapeStyle::Printf).text;
        options.delimited = true;
        options.delimiter = decoded.empty() ? '\n' : decoded.front();
    } else if (word == "-0" || word == "--null") {
        options.delimited = true;
        options.delimiter = '\0';
    } else if (word == "-r" || word == "--no-run-if-empty") {
        options.no_run_if_empty = true;
    } else if (word == "-t" || word == "--verbose") {
        options.trace = true;
    } else if ((word == "-a" || word == "--arg-file") && has_value) {
        options.arg_file = argv[++i];
    } else if (word.starts_with("--arg-file=")) {
        options.arg_file = word.substr(11);
    } else if (word.starts_with("-a") && word.size() > 2) {
        options.arg_file = word.substr(2);
    } else {
        return false;
    }
    return true;
}

XargsOptions parse_xargs(const std::vector<std::string>& argv) {
    XargsOptions options;
    std::size_t i = 1;
    for (; i < argv.size(); ++i) {
        if (argv[i] == "--") {
            ++i;
            break;
        }
        if (!argv[i].starts_with('-') || argv[i] == "-") {
            break;
        }
        if (!xargs_count(argv, i, options)) {
            (void)xargs_flag(argv, i, options);
        }
    }
    options.first = i;
    return options;
}

/// -I: one item per line, leading blanks dropped.
std::vector<std::string> xargs_lines(std::string_view input) {
    std::vector<std::string> items;
    for (auto line : split_lines(input)) {
        while (!line.empty() && (line.front() == ' ' || line.front() == '\t')) {
            line.remove_prefix(1);
        }
        if (!line.empty()) {
            items.emplace_back(line);
        }
    }
    return items;
}

/// -0 and -d: the pieces between delimiters, nothing else special.
std::vector<std::string> xargs_pieces(std::string_view input, char delimiter) {
    std::vector<std::string> items;
    std::size_t start = 0;
    while (start < input.size() && items.size() < limits::kMaxFields) {
        const auto end = input.find(delimiter, start);
        items.emplace_back(input.substr(start, end - start));
        if (end == std::string_view::npos) {
            break;
        }
        start = end + 1;
    }
    return items;
}

/// The default: blank separated words, with '' "" and backslash quoting.
std::vector<std::string> xargs_words(std::string_view input) {
    std::vector<std::string> items;
    std::string current;
    bool have = false;
    char quote = 0;
    for (std::size_t i = 0; i < input.size() && items.size() < limits::kMaxFields; ++i) {
        const char c = input[i];
        if (quote != 0) {
            if (c == quote) {
                quote = 0;
            } else {
                current.push_back(c);
            }
        } else if (c == '\'' || c == '"') {
            quote = c;
            have = true;
        } else if (c == '\\' && i + 1 < input.size()) {
            current.push_back(input[++i]);
            have = true;
        } else if (c == ' ' || c == '\t' || c == '\n') {
            if (have) {
                items.push_back(std::move(current));
                current.clear();
                have = false;
            }
        } else {
            current.push_back(c);
            have = true;
        }
    }
    if (have) {
        items.push_back(std::move(current));
    }
    return items;
}

/// Replace every `from` in `text`, in one pass, stopping at the size a word
/// may expand to.
std::string replace_all(const std::string& text, const std::string& from, const std::string& to) {
    if (from.empty()) {
        return text;
    }
    std::string out;
    std::size_t at = 0;
    while (at < text.size() && out.size() <= limits::kMaxExpandedWord) {
        const auto found = text.find(from, at);
        if (found == std::string::npos) {
            out.append(text, at);
            break;
        }
        out.append(text, at, found - at);
        out += to;
        at = found + from.size();
    }
    if (out.size() > limits::kMaxExpandedWord) {
        out.resize(limits::kMaxExpandedWord);
    }
    return out;
}

/// The command lines xargs runs: one per item with -I, one per -n items, or
/// one with them all.
std::vector<std::vector<std::string>> xargs_calls(const std::vector<std::string>& command,
                                                  const std::vector<std::string>& items,
                                                  const XargsOptions& options) {
    std::vector<std::vector<std::string>> calls;
    if (!options.replace.empty()) {
        for (const auto& item : items) {
            if (calls.size() >= limits::kMaxXargsCalls) {
                break;  // the rest would never run
            }
            std::vector<std::string> call;
            call.reserve(command.size());
            for (const auto& word : command) {
                call.push_back(replace_all(word, options.replace, item));
            }
            calls.push_back(std::move(call));
        }
        return calls;
    }
    if (items.empty()) {
        calls.push_back(command);  // GNU xargs runs the command once anyway
        return calls;
    }
    const std::size_t chunk = options.per_call == 0 ? items.size() : options.per_call;
    for (std::size_t at = 0; at < items.size() && calls.size() < limits::kMaxXargsCalls;
         at += chunk) {
        std::vector<std::string> call = command;
        call.insert(
            call.end(),
            items.begin() + static_cast<std::ptrdiff_t>(at),
            items.begin() + static_cast<std::ptrdiff_t>(std::min(items.size(), at + chunk)));
        calls.push_back(std::move(call));
    }
    return calls;
}

/// -L: the unit is the line, not the word. Whole lines go into one call,
/// up to per_line of them, so a line's words stay together where -n would
/// have split them at the argument count. Blank lines are not lines, as in
/// GNU xargs. (-n and -L are mutually exclusive in GNU xargs, so by the
/// time this runs per_call is always 0; see xargs_count.)
std::vector<std::vector<std::string>> xargs_line_calls(const std::vector<std::string>& command,
                                                       std::string_view input,
                                                       const XargsOptions& options) {
    std::vector<std::vector<std::string>> calls;
    std::vector<std::string> call = command;
    std::size_t lines_in_call = 0;
    const auto flush = [&]() {
        if (call.size() > command.size()) {
            calls.push_back(std::move(call));
            call = command;
            lines_in_call = 0;
        }
    };
    for (const auto& line : split_lines(input)) {
        const auto words = xargs_words(line);
        if (words.empty()) {
            continue;  // a blank line is not a line
        }
        if (lines_in_call >= options.per_line) {
            flush();
        }
        call.insert(call.end(), words.begin(), words.end());
        ++lines_in_call;
        if (calls.size() >= limits::kMaxXargsCalls) {
            break;
        }
    }
    flush();
    return calls;
}

}  // namespace

// NOLINTNEXTLINE(readability-function-cognitive-complexity)
int Interpreter::b_xargs(Args& argv, Io& io) {
    const XargsOptions options = parse_xargs(argv);
    if (!options.superseded_warning.empty()) {
        err(io, options.superseded_warning);
    }
    Args command(argv.begin() + static_cast<std::ptrdiff_t>(std::min(options.first, argv.size())),
                 argv.end());
    if (command.empty()) {
        command.emplace_back("echo");
    }
    std::string input;
    if (!options.arg_file.empty()) {
        const VfsNode* node = ctx_->vfs.find(ctx_->resolve(options.arg_file));
        if (node == nullptr || node->is_directory) {
            err(io, "xargs: " + options.arg_file + ": No such file or directory\n");
            return 1;
        }
        input = node->staged_content(1U << 20U);
    } else if (io.input) {
        input = std::string(io.input->rest());
        io.input->pos = io.input->data.size();
    }
    std::vector<std::string> items;
    std::vector<std::vector<std::string>> calls;
    if (!options.replace.empty()) {
        items = xargs_lines(input);
    } else if (options.delimited) {
        items = xargs_pieces(input, options.delimiter);
    } else if (options.per_line != 0) {
        calls = xargs_line_calls(command, input, options);
    } else {
        items = xargs_words(input);
    }
    if (items.empty() && calls.empty() && (options.no_run_if_empty || !options.replace.empty())) {
        return 0;
    }
    if (calls.empty()) {
        calls = xargs_calls(command, items, options);
    }

    int status = 0;
    for (std::size_t n = 0; n < calls.size() && n < limits::kMaxXargsCalls; ++n) {
        charge(1);
        if (options.trace) {
            std::string line;
            for (const auto& word : calls[n]) {
                line += line.empty() ? "" : " ";
                line += word;
            }
            err(io, line + "\n");
        }
        const int result = run_program(std::move(calls[n]), io, "xargs");
        if (result == 127 || result == 126) {
            return result;
        }
        if (result != 0) {
            status = 123;
        }
    }
    return status;
}

int Interpreter::b_env(Args& argv, Io& io) {
    std::size_t i = 1;
    bool clear = false;
    std::vector<std::pair<std::string, std::string>> settings;
    std::vector<std::string> removals;
    for (; i < argv.size(); ++i) {
        const std::string& word = argv[i];
        if (word == "-i" || word == "-" || word == "--ignore-environment") {
            clear = true;
        } else if (word == "-u" && i + 1 < argv.size()) {
            removals.push_back(argv[++i]);
        } else if (word == "--") {
            ++i;
            break;
        } else if (const auto assignment = script::split_assignment(word);
                   !assignment.name.empty()) {
            settings.emplace_back(assignment.name, assignment.value);
        } else {
            break;
        }
    }

    const auto saved = ctx_->env;
    if (clear) {
        ctx_->env.clear();
    }
    for (const auto& name : removals) {
        ctx_->env.erase(name);
    }
    for (const auto& [name, value] : settings) {
        if (ctx_->env.size() < limits::kMaxShellVariables &&
            value.size() <= limits::kMaxExpandedWord) {
            ctx_->env[name] = value;
        }
    }

    int status = 0;
    try {
        if (i >= argv.size()) {
            std::string listing;
            for (const auto& [name, value] : ctx_->env) {
                listing += name;
                listing += '=';
                listing += value;
                listing += '\n';
            }
            out(io, listing);
        } else {
            status = run_program(
                Args(argv.begin() + static_cast<std::ptrdiff_t>(i), argv.end()), io, "env");
        }
    } catch (...) {
        ctx_->env = saved;
        throw;
    }
    ctx_->env = saved;
    return status;
}

int Interpreter::b_sleep(Args& argv, Io& io) {
    if (argv.size() >= 2 && ctx_->persona != Persona::Busybox && argv[1] == "--help") {
        out(io,
            "Usage: sleep NUMBER[SUFFIX]...\n"
            "  or:  sleep OPTION\n"
            "Pause for NUMBER seconds.  SUFFIX may be 's' for seconds (the default),\n"
            "'m' for minutes, 'h' for hours or 'd' for days.  Unlike most\n"
            "implementations that require NUMBER be an integer, here NUMBER may be\n"
            "an arbitrary floating point number.  Given two or more arguments, pause\n"
            "for the amount of time specified by the sum of their values.\n\n"
            "      --help        display this help and exit\n"
            "      --version     output version information and exit\n");
        return 0;
    }
    if (argv.size() >= 2 && ctx_->persona != Persona::Busybox && argv[1] == "--version") {
        out(io, "sleep (GNU coreutils) 8.32\n");
        return 0;
    }
    if (argv.size() < 2) {
        err(io,
            argv.front() + ": missing operand\nTry '" + argv.front() +
                " --help' for more information.\n");
        return 1;
    }
    for (std::size_t i = 1; i < argv.size(); ++i) {
        if (!valid_duration(argv[i])) {
            if (ctx_->persona == Persona::Busybox) {
                err(io, "sleep: invalid number '" + argv[i] + "'\n");
            } else {
                err(io,
                    "sleep: invalid time interval '" + argv[i] +
                        "'\nTry 'sleep --help' for more information.\n");
            }
            return 1;
        }
    }
    // GNU sleep adds its operands up; usleep counts microseconds.
    const bool micros = argv.front().ends_with("usleep");
    double total = 0.0;
    for (std::size_t i = 1; i < argv.size(); ++i) {
        total +=
            micros ? std::strtod(argv[i].c_str(), nullptr) / 1000000.0 : duration_seconds(argv[i]);
    }
    const double requested_ms = std::min(total * 1000.0, 1e15);
    if (ctx_->in_background) {
        // A background job does not hold the shell; its sleep sets
        // when the job ends, and time never sees it.
        job_sleep_ms_ = std::min<std::uint64_t>(
            kMaxSleptMs, job_sleep_ms_ + static_cast<std::uint64_t>(requested_ms));
        return 0;
    }
    // The wait is real, so the clock moves inside the line, but capped:
    // 15 seconds for one sleep, 30 for the line, and a wrapping
    // timeout cuts it off sooner with status 124.
    constexpr double kMaxWaitSeconds = 15.0;
    constexpr double kMaxLineWaitSeconds = 30.0;
    double wait = std::min(
        {total, kMaxWaitSeconds, std::max(0.0, kMaxLineWaitSeconds - ctx_->slept_this_line)});
    bool cut_off = false;
    if (timeout_budget_ && total > *timeout_budget_) {
        wait = std::min(wait, *timeout_budget_);
        cut_off = true;
    }
    // time reports what was waited, capped or cut off, not the ask.
    slept_ms_ =
        std::min<std::uint64_t>(kMaxSleptMs, slept_ms_ + static_cast<std::uint64_t>(wait * 1000.0));
    park_for(wait);
    return cut_off ? 124 : 0;
}

void Interpreter::park_for(double wait) {
    if (wait <= 0.0) {
        return;
    }
    // The wait itself interprets nothing, so it parks without holding an
    // interpreter slot; rejoining the queue behind the sessions that ran
    // meanwhile is the fair order. How long parking took in all, the wait
    // plus any queueing to resume, is not shell work: the deadline and the
    // session budget both get it back.
    const auto sleep = [wait] { std::this_thread::sleep_for(std::chrono::duration<double>(wait)); };
    std::chrono::steady_clock::duration parked;
    if (park_hook_) {
        parked = park_hook_(sleep);
    } else {
        const auto began = std::chrono::steady_clock::now();
        sleep();
        parked = std::chrono::steady_clock::now() - began;
    }
    if (deadline_ != std::chrono::steady_clock::time_point::max()) {
        deadline_ += parked;
    }
    ctx_->slept_this_line += wait;
    // Returned to the session budget by the shell when it accounts the
    // line: subtracting here was undone by that accounting adding the
    // whole elapsed time back.
    ctx_->parked_this_line += std::chrono::duration_cast<std::chrono::nanoseconds>(parked);
}

void Interpreter::wait_parked(double seconds) {
    constexpr double kMaxWaitSeconds = 15.0;
    constexpr double kMaxLineWaitSeconds = 30.0;
    const double wait = std::min(
        {seconds, kMaxWaitSeconds, std::max(0.0, kMaxLineWaitSeconds - ctx_->slept_this_line)});
    if (wait <= 0.0) {
        return;
    }
    slept_ms_ =
        std::min<std::uint64_t>(kMaxSleptMs, slept_ms_ + static_cast<std::uint64_t>(wait * 1000.0));
    park_for(wait);
}

int Interpreter::b_time(Args& argv, Io& io) {
    int status = 0;
    const std::uint64_t before = slept_ms_;
    const std::size_t work_before = work_;
    // time -p is the POSIX option, not a command: only the first -p counts,
    // a second one is the command's name, as bash treats it.
    std::size_t first = 1;
    bool posix = false;
    if (first < argv.size() && argv[first] == "-p") {
        posix = true;
        ++first;
    }
    if (first < argv.size()) {
        status = dispatch(
            Args(argv.begin() + static_cast<std::ptrdiff_t>(first), argv.end()), io, line_);
    }
    // Real time is what the command slept and a little more; user time
    // grows with the work it did.
    const std::uint64_t user = 1 + (work_ - work_before) / 2000;
    const std::uint64_t real = slept_ms_ - before + 1 + user;
    if (posix) {
        const auto seconds = [](std::uint64_t ms) {
            return std::format("{:.2f}", static_cast<double>(ms) / 1000.0);
        };
        err(io, "real " + seconds(real) + "\nuser " + seconds(user) + "\nsys " + seconds(0) + "\n");
        return status;
    }
    const auto field = [](std::uint64_t ms) {
        return std::format("{}m{}.{:03}s", ms / 60000, ms / 1000 % 60, ms % 1000);
    };
    err(io, "\nreal\t" + field(real) + "\nuser\t" + field(user) + "\nsys\t" + field(0) + "\n");
    return status;
}

int Interpreter::b_busybox(Args& argv, Io& io) {
    if (ctx_->persona == Persona::Bash) {
        if (streams_->unknown.size() < limits::kMaxUrlsPerLine) {
            streams_->unknown.push_back(argv.front());
        }
        err(io, prefix() + argv.front() + ": command not found\n");
        return 127;
    }
    const CommandHandler* own = registry_->find("busybox");
    if (argv.size() < 2) {
        return own == nullptr ? 0 : run_handler(*own, argv, io, line_);
    }
    // A real BusyBox runs the applets it has. Mirai's probe, a random applet
    // name, still gets "applet not found" from the handler.
    Args rest(argv.begin() + 1, argv.end());
    const std::string& applet = rest.front();
    const bool built_with = !registry_->requires_files() || registry_->is_applet(applet);
    if (applet != "busybox" && built_with &&
        (is_builtin(applet) || registry_->find(applet) != nullptr)) {
        if (const auto builtin = builtins().find(applet); builtin != builtins().end()) {
            return run_builtin_applet(builtin->second, rest, io);
        }
        return run_handler(*registry_->find(applet), rest, io, line_);
    }
    return own == nullptr ? 127 : run_handler(*own, argv, io, line_);
}

// --- times, the directory stack and the rarer bash builtins ------------------

namespace {

/// bash 5.1's builtins, in the order enable lists them.
constexpr std::array<std::string_view, 61> kBashBuiltins = {
    ".",      ":",       "[",         "alias",    "bg",       "bind",    "break",    "builtin",
    "caller", "cd",      "command",   "compgen",  "complete", "compopt", "continue", "declare",
    "dirs",   "disown",  "echo",      "enable",   "eval",     "exec",    "exit",     "export",
    "false",  "fc",      "fg",        "getopts",  "hash",     "help",    "history",  "jobs",
    "kill",   "let",     "local",     "logout",   "mapfile",  "popd",    "printf",   "pushd",
    "pwd",    "read",    "readarray", "readonly", "return",   "set",     "shift",    "shopt",
    "source", "suspend", "test",      "times",    "trap",     "true",    "type",     "typeset",
    "ulimit", "umask",   "unalias",   "unset",    "wait"};

/// The device's ash 1.19 builtins, in its table's order, which help prints.
constexpr std::array<std::string_view, 44> kAshBuiltins = {
    ".",       ":",        "[",        "[[",      "alias", "bg",      "break",  "cd",    "chdir",
    "command", "continue", "echo",     "eval",    "exec",  "exit",    "export", "false", "fg",
    "getopts", "hash",     "help",     "history", "jobs",  "kill",    "let",    "local", "printf",
    "pwd",     "read",     "readonly", "return",  "set",   "shift",   "source", "test",  "times",
    "trap",    "true",     "type",     "ulimit",  "umask", "unalias", "unset",  "wait"};

}  // namespace

bool Interpreter::has_builtin(std::string_view name) const {
    if (lacks_builtin(name)) {
        return false;
    }
    if (is_builtin(name)) {
        return true;
    }
    if (dash() || registry_->find(name) == nullptr) {
        return false;
    }
    if (ash()) {
        return std::ranges::find(kAshBuiltins, name) != kAshBuiltins.end();
    }
    return std::ranges::find(kBashBuiltins, name) != kBashBuiltins.end();
}

int Interpreter::b_times(Args& /*argv*/, Io& io) {
    // The shell's own time grows with the work it did; its children, which
    // here are handlers inside it, take none of their own. ash counts in
    // clock ticks of 10 ms, dash prints microseconds, bash milliseconds.
    const std::size_t user_ms = 4 + work_ / 2000;
    const std::size_t system_ms = 2 + work_ / 8000;
    const auto field = [&](std::size_t ms) {
        if (plain_dash()) {
            return std::format("{}m{}.{:06}s", ms / 60000, ms / 1000 % 60, ms % 1000 * 1000);
        }
        if (ash()) {
            ms -= ms % 10;
        }
        return std::format("{}m{}.{:03}s", ms / 60000, ms / 1000 % 60, ms % 1000);
    };
    out(io, field(user_ms) + " " + field(system_ms) + "\n" + field(0) + " " + field(0) + "\n");
    return 0;
}

std::string Interpreter::dir_listing(bool full, bool lines, bool numbered) const {
    // ~ for the home directory, unless -l asks for the full name.
    const std::string home = get_var("HOME").value_or("");
    const auto shown = [&](const std::string& dir) {
        if (!full && !home.empty() && (dir == home || dir.starts_with(home + "/"))) {
            return "~" + dir.substr(home.size());
        }
        return dir;
    };
    std::vector<std::string> all{ctx_->cwd};
    all.insert(all.end(), ctx_->dir_stack.begin(), ctx_->dir_stack.end());
    std::string text;
    for (std::size_t i = 0; i < all.size(); ++i) {
        if (numbered) {
            text += std::format("{:>2}  {}\n", i, shown(all[i]));
        } else {
            text += shown(all[i]) + (lines || i + 1 == all.size() ? "\n" : " ");
        }
    }
    return text;
}

int Interpreter::dirs_builtin(const Args& argv, Io& io) {
    bool full = false;
    bool lines = false;
    bool numbered = false;
    for (std::size_t i = 1; i < argv.size(); ++i) {
        const std::string& flag = argv[i];
        if (flag == "-c") {
            ctx_->dir_stack.clear();
            return 0;
        }
        if (flag.size() < 2 || flag[0] != '-' ||
            flag.find_first_not_of("lpv", 1) != std::string::npos) {
            err(io,
                builtin_prefix("dirs") + flag +
                    ": invalid option\ndirs: usage: dirs [-clpv] [+N] [-N]\n");
            return 2;
        }
        full = full || flag.find('l') != std::string::npos;
        lines = lines || flag.find('p') != std::string::npos;
        numbered = numbered || flag.find('v') != std::string::npos;
    }
    out(io, dir_listing(full, lines, numbered));
    return 0;
}

int Interpreter::pushd_builtin(const Args& argv, Io& io) {
    auto& stack = ctx_->dir_stack;
    const std::string previous = ctx_->cwd;
    if (argv.size() < 2) {
        // pushd alone swaps the two top directories.
        if (stack.empty()) {
            err(io, builtin_prefix("pushd") + "no other directory\n");
            return 1;
        }
        Args cd{"cd", stack.front()};
        if (b_cd(cd, io) != 0) {
            return 1;
        }
        stack.front() = previous;
        out(io, dir_listing(false, false, false));
        return 0;
    }
    const std::string& dir = argv[1];
    const VfsNode* node = ctx_->vfs.find(ctx_->resolve(dir));
    if (node == nullptr || !node->is_directory) {
        err(io,
            builtin_prefix("pushd") + dir + ": " +
                (node == nullptr ? "No such file or directory" : "Not a directory") + "\n");
        return 1;
    }
    Args cd{"cd", dir};
    if (b_cd(cd, io) != 0) {
        return 1;
    }
    if (stack.size() >= limits::kMaxDirStack) {
        stack.pop_back();
    }
    stack.insert(stack.begin(), previous);
    out(io, dir_listing(false, false, false));
    return 0;
}

int Interpreter::b_dirstack(Args& argv, Io& io) {
    const std::string& name = argv.front();
    if (name == "dirs") {
        return dirs_builtin(argv, io);
    }
    if (name == "pushd") {
        return pushd_builtin(argv, io);
    }
    // popd
    auto& stack = ctx_->dir_stack;
    if (stack.empty()) {
        err(io, builtin_prefix("popd") + "directory stack empty\n");
        return 1;
    }
    Args cd{"cd", stack.front()};
    if (b_cd(cd, io) != 0) {
        return 1;
    }
    stack.erase(stack.begin());
    out(io, dir_listing(false, false, false));
    return 0;
}

int Interpreter::b_help(Args& argv, Io& io) {
    if (!ash()) {
        // bash's own help text is not kept word for word: the header is
        // its, the list gives the names without their synopses, and a
        // builtin's page is answered with nothing.
        if (argv.size() > 1) {
            const std::string& topic = argv[1];
            if (std::ranges::find(kBashBuiltins, topic) != kBashBuiltins.end()) {
                return 0;
            }
            err(io,
                builtin_prefix("help") + "no help topics match `" + topic +
                    "'.  Try `help help' or `man -k " + topic + "' or `info " + topic + "'.\n");
            return 1;
        }
        std::string text =
            "GNU bash, version 5.1.16(1)-release (x86_64-pc-linux-gnu)\n"
            "These shell commands are defined internally.  Type `help' to see this list.\n"
            "Type `help name' to find out more about the function `name'.\n"
            "Use `info bash' to find out more about the shell in general.\n"
            "Use `man -k' or `info' to find out more about commands not in this list.\n"
            "\n"
            "A star (*) next to a name means that the command is disabled.\n"
            "\n";
        for (std::size_t i = 0; i < kBashBuiltins.size(); i += 2) {
            const auto cell = [&](std::size_t at) {
                const std::string_view name = kBashBuiltins.at(at);
                return std::string(ctx_->disabled_builtins.contains(name) ? "*" : " ") +
                       std::string(name);
            };
            text += i + 1 < kBashBuiltins.size() ? std::format("{:<36}{}\n", cell(i), cell(i + 1))
                                                 : cell(i) + "\n";
        }
        out(io, text);
        return 0;
    }
    // BusyBox ash: a tab, then the names a space apart, a new line once a
    // line passes 60 columns.
    std::string text = "Built-in commands:\n------------------\n";
    std::size_t column = 0;
    for (const auto name : kAshBuiltins) {
        const std::string piece = (column == 0 ? "\t" : " ") + std::string(name);
        text += piece;
        column += piece.size();
        if (column > 60) {
            text += "\n";
            column = 0;
        }
    }
    out(io, text + "\n\n");
    return 0;
}

int Interpreter::b_builtin(Args& argv, Io& io) {
    if (argv.size() < 2) {
        return 0;
    }
    Args rest(argv.begin() + 1, argv.end());
    const std::string& name = rest.front();
    if (std::ranges::find(kBashBuiltins, name) == kBashBuiltins.end()) {
        err(io, builtin_prefix("builtin") + name + ": not a shell builtin\n");
        return 1;
    }
    if (is_builtin(name)) {
        return (this->*builtins().at(name))(rest, io);
    }
    if (const CommandHandler* handler = registry_->find(name); handler != nullptr) {
        return run_handler(*handler, rest, io, line_);
    }
    err(io, builtin_prefix("builtin") + name + ": not a shell builtin\n");
    return 1;
}

int Interpreter::b_enable(Args& argv, Io& io) {
    bool disable = false;
    bool list_all = false;
    std::size_t i = 1;
    for (; i < argv.size() && argv[i].size() > 1 && argv[i][0] == '-'; ++i) {
        const std::string& flag = argv[i];
        if (const auto bad = flag.find_first_not_of("anpsfd", 1); bad != std::string::npos) {
            err(io,
                builtin_prefix("enable") + "-" + flag.substr(bad, 1) +
                    ": invalid option\nenable: usage: enable [-a] [-dnps] [-f filename] "
                    "[name ...]\n");
            return 2;
        }
        if (flag.find_first_of("fd") != std::string::npos) {
            // Loading a builtin from a shared object: this bash has none.
            err(io,
                builtin_prefix("enable") + "cannot open shared object " +
                    (i + 1 < argv.size() ? argv[i + 1] : std::string()) +
                    ": cannot open shared object file: No such file or directory\n");
            return 1;
        }
        disable = disable || flag.find('n') != std::string::npos;
        list_all = list_all || flag.find('a') != std::string::npos;
    }
    if (i == argv.size()) {
        std::string text;
        for (const auto name : kBashBuiltins) {
            const bool off = ctx_->disabled_builtins.contains(name);
            if (list_all || off == disable) {
                text += std::string(off ? "enable -n " : "enable ") + std::string(name) + "\n";
            }
        }
        out(io, text);
        return 0;
    }
    int status = 0;
    for (; i < argv.size(); ++i) {
        if (std::ranges::find(kBashBuiltins, argv[i]) == kBashBuiltins.end()) {
            err(io, builtin_prefix("enable") + argv[i] + ": not a shell builtin\n");
            status = 1;
        } else if (disable) {
            ctx_->disabled_builtins.insert(argv[i]);
        } else {
            ctx_->disabled_builtins.erase(argv[i]);
        }
    }
    return status;
}

int Interpreter::b_caller(Args& /*argv*/, Io& io) {
    // Outside a function there is no frame to report. Inside one called
    // from the prompt, the frame is line 1 of a file with no name.
    if (function_depth_ == 0) {
        return 1;
    }
    out(io, "1 NULL\n");
    return 0;
}

int Interpreter::b_bind(Args& /*argv*/, Io& io) {
    // A shell that is not interactive has no line editor to bind; the
    // prompt's bindings are kept but not listed.
    if (!ctx_->interactive || !arg0_.empty()) {
        err(io, builtin_prefix("bind") + "warning: line editing not enabled\n");
    }
    return 0;
}

int Interpreter::b_suspend(Args& argv, Io& io) {
    const bool force = argv.size() > 1 && argv[1] == "-f";
    if (!ctx_->interactive || !arg0_.empty() || subshells_ > 0) {
        err(io, builtin_prefix("suspend") + "cannot suspend: no job control\n");
        return 1;
    }
    if (!force) {
        err(io, builtin_prefix("suspend") + "cannot suspend a login shell\n");
        return 1;
    }
    return 0;
}

}  // namespace arapuca::ssh
