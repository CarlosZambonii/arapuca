// The interpreter's walk of the syntax tree, its redirections and its word
// expansion. The builtins are in builtins.cpp.

#include <arapuca/core/limits.hpp>
#include <arapuca/ssh/arithmetic.hpp>
#include <arapuca/ssh/interpreter.hpp>
#include <arapuca/ssh/shell_text.hpp>
#include <arapuca/telnet/device.hpp>
#include <arapuca/util/scoped_counter.hpp>
#include <arapuca/util/scoped_value.hpp>

#include <algorithm>
#include <array>
#include <cctype>
#include <charconv>
#include <cstdlib>
#include <format>
#include <functional>
#include <iterator>
#include <new>
#include <optional>
#include <ranges>
#include <set>
#include <span>
#include <utility>

namespace arapuca::ssh {
namespace {

using script::Redirect;

constexpr std::string_view kDefaultIfs = " \t\n";

bool is_name_start(char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_';
}

bool is_name_char(char c) {
    return is_name_start(c) || (c >= '0' && c <= '9');
}

bool all_digits(std::string_view text) {
    return !text.empty() &&
           std::all_of(text.begin(), text.end(), [](char c) { return c >= '0' && c <= '9'; });
}

std::string_view basename_of(std::string_view path) {
    const auto slash = path.find_last_of('/');
    return slash == std::string_view::npos ? path : path.substr(slash + 1);
}

std::string_view dirname_of(std::string_view path) {
    const auto slash = path.find_last_of('/');
    if (slash == std::string_view::npos) {
        return ".";
    }
    return slash == 0 ? std::string_view("/") : path.substr(0, slash);
}

/// Nodes in a subtree. The tree is at most kMaxParseDepth deep, so the
/// recursion is bounded.
// NOLINTNEXTLINE(misc-no-recursion)
std::size_t count_nodes(const script::Node& node) {
    std::size_t total = 1;
    for (const auto& child : node.children) {
        if (child) {
            total += count_nodes(*child);
        }
    }
    if (node.body) {
        total += count_nodes(*node.body);
    }
    return total;
}

/// Past one quoted or substituted unit of a raw word, or one character, so
/// brace expansion never looks inside quotes or $(...).
std::size_t skip_brace_unit(std::string_view word, std::size_t i) {
    const char c = word[i];
    if (c == '\'' || c == '"' || c == '\\' || c == '`' || c == '$') {
        return script::skip_unit(word, i);
    }
    return i + 1;
}

struct BraceMatch {
    std::size_t close = 0;
    std::vector<std::size_t> commas;  ///< the commas at the brace's own level
};

/// The brace that closes the one at `open`, and the commas between them.
std::optional<BraceMatch> match_brace(std::string_view word, std::size_t open) {
    BraceMatch match;
    std::size_t level = 0;
    for (std::size_t j = open + 1; j < word.size();) {
        const char c = word[j];
        if (c == '}' && level == 0) {
            match.close = j;
            return match;
        }
        if (c == '{') {
            ++level;
        } else if (c == '}') {
            --level;
        } else if (c == ',' && level == 0) {
            match.commas.push_back(j);
        }
        j = (c == '{' || c == '}' || c == ',') ? j + 1 : skip_brace_unit(word, j);
    }
    return std::nullopt;
}

/// A whole number for a brace sequence: optional sign, at most 18 digits.
bool brace_integer(const std::string& text, std::int64_t& value) {
    if (text.empty() || text.size() > 18) {
        return false;
    }
    const std::size_t first = text[0] == '-' || text[0] == '+' ? 1 : 0;
    if (first == text.size() || !std::all_of(text.begin() + static_cast<std::ptrdiff_t>(first),
                                             text.end(),
                                             [](char c) { return c >= '0' && c <= '9'; })) {
        return false;
    }
    value = std::stoll(text);
    return true;
}

/// True when a bound of a sequence is written with a leading zero, which
/// pads every item to the same width, as {01..10} does.
bool zero_padded(const std::string& text) {
    const std::size_t digit = text.starts_with('-') ? 1 : 0;
    return text.size() > digit + 1 && text[digit] == '0';
}

std::vector<std::string> number_sequence(std::int64_t first,
                                         std::int64_t last,
                                         std::int64_t step,
                                         std::size_t width) {
    std::vector<std::string> items;
    const bool up = first <= last;
    for (std::int64_t v = first; up ? v <= last : v >= last; v += up ? step : -step) {
        const bool negative = v < 0;
        std::string text = std::to_string(negative ? -v : v);
        const std::size_t shown = text.size() + (negative ? 1 : 0);
        if (width > shown) {
            text.insert(0, width - shown, '0');
        }
        items.push_back(negative ? "-" + text : text);
        if (items.size() >= limits::kMaxFields) {
            break;
        }
    }
    return items;
}

/// {first..last} and {first..last..step}, in numbers or letters, or
/// nothing when the body is neither.
std::optional<std::vector<std::string>> brace_sequence(const std::string& body) {
    std::vector<std::string> parts;
    for (std::size_t start = 0;;) {
        const auto dots = body.find("..", start);
        parts.push_back(body.substr(start, dots - start));
        if (dots == std::string::npos) {
            break;
        }
        start = dots + 2;
    }
    std::int64_t step = 1;
    const bool has_step = parts.size() == 3 && brace_integer(parts[2], step);
    if (parts.size() != 2 && !has_step) {
        return std::nullopt;
    }
    step = step == 0 ? 1 : std::abs(step);

    std::int64_t first = 0;
    std::int64_t last = 0;
    if (brace_integer(parts[0], first) && brace_integer(parts[1], last)) {
        const bool pad = zero_padded(parts[0]) || zero_padded(parts[1]);
        return number_sequence(
            first, last, step, pad ? std::max(parts[0].size(), parts[1].size()) : 0);
    }
    const bool letters = parts[0].size() == 1 && parts[1].size() == 1 &&
                         std::isalpha(static_cast<unsigned char>(parts[0][0])) != 0 &&
                         std::isalpha(static_cast<unsigned char>(parts[1][0])) != 0;
    if (!letters) {
        return std::nullopt;
    }
    std::vector<std::string> items;
    const int a = static_cast<unsigned char>(parts[0][0]);
    const int b = static_cast<unsigned char>(parts[1][0]);
    const auto stride = static_cast<int>(step);
    for (int c = a; a <= b ? c <= b : c >= b; c += a <= b ? stride : -stride) {
        items.emplace_back(1, static_cast<char>(c));
    }
    return items;
}

std::string strip_marks(const std::string& text, const std::string& mask) {
    std::string out;
    out.reserve(text.size());
    for (std::size_t i = 0; i < text.size(); ++i) {
        if (mask[i] == 'Z') {
            continue;
        }
        out.push_back(mask[i] == 'B' ? ' ' : text[i]);
    }
    return out;
}

}  // namespace

// --- Builder -----------------------------------------------------------------

void Interpreter::Builder::add(std::string_view piece, char kind) {
    if (text.size() + piece.size() > limits::kMaxExpandedWord) {
        throw AbortSignal{1};
    }
    owner_->charge(1 + piece.size() / 16);
    text.append(piece);
    mask.append(piece.size(), kind);
}

void Interpreter::Builder::mark(char kind) {
    add(std::string_view("\0", 1), kind);
}

// The interpreter walks a tree and re-enters itself for functions, eval,
// sh -c, source, command substitution and nested expansions, so its
// functions call each other by design. Every path down is bounded: the tree
// walk by kMaxExecutionDepth, re-entry by kMaxCallDepth, the tree itself by
// kMaxParseDepth, and brace expansion by its own depth of 32. The bounds are
// tested in test_interpreter.cpp.
// NOLINTBEGIN(misc-no-recursion)

// --- construction and entry ------------------------------------------------

Interpreter::Interpreter(const CommandRegistry& registry, ShellContext& context, Streams& streams)
    : registry_(&registry), ctx_(&context), streams_(&streams) {
    if (ctx_->persona == Persona::Busybox) {
        dialect_ = script::Dialect::Ash;
    }
}

std::string Interpreter::ash_line() const {
    // The login shell is interactive and names no line. -c text counts
    // its lines from 0, a script file from 1.
    if (arg0_.empty()) {
        return {};
    }
    std::size_t line = line_;
    if (!ash_file_ && line > 0) {
        --line;
    }
    return "line " + std::to_string(line) + ": ";
}

std::string Interpreter::builtin_prefix(std::string_view name) const {
    if (!ash()) {
        return prefix() + std::string(name) + ": ";
    }
    std::string out = shell_name() + ": ";
    if (name != shell_name()) {
        out += std::string(name) + ": ";
    }
    return out + ash_line();
}

std::string Interpreter::prefix(std::size_t line) const {
    if (ash()) {
        // ash names the builtin whose text is running, eval, or the
        // script file, and then the line; the -c text itself it does not.
        if (!dash_command_.empty()) {
            return builtin_prefix(dash_command_);
        }
        if (ash_file_) {
            return builtin_prefix(shell_name());
        }
        return shell_name() + ": ";
    }
    if (dash()) {
        // dash names itself by $0, always gives the line, and names the
        // builtin whose text was running: "sh: 1: eval: ".
        return shell_name() + ": " + std::to_string(line == 0 ? line_ : line) + ": " +
               (dash_command_.empty() ? "" : dash_command_ + ": ");
    }
    if (ctx_->persona == Persona::Busybox) {
        return "-sh: ";
    }
    if (ctx_->interactive) {
        return "bash: ";
    }
    return "bash: line " + std::to_string(line == 0 ? line_ : line) + ": ";
}

int Interpreter::run(std::string_view source, std::string_view stdin_data) {
    if (!preserve_wait_budget_) {
        ctx_->slept_this_line = 0.0;
        ctx_->parked_this_line = std::chrono::nanoseconds{0};
    }
    const auto tree = script::parse(source, dialect_);

    Io io;
    io.input = std::make_shared<Input>();
    io.input->data = std::string(stdin_data.substr(0, limits::kMaxPipeBytes));
    io.fds[1] = &streams_->out;
    io.fds[2] = ctx_->interactive ? &streams_->out : &streams_->err;
    terminal_ = &streams_->out;
    seed_exec_fds(io);

    int status = ctx_->last_status;
    try {
        status = execute(*tree, io);
    } catch (const script::SyntaxError& error) {
        // The script parsed, but text it built at run time did not, such as
        // an unclosed quote inside (( )). That is an error now, never a
        // request for more input: re-running the line would repeat its side
        // effects.
        if (ash()) {
            err(io, prefix() + "syntax error: " + error.ash_message() + "\n");
        } else {
            err(io,
                prefix() + "syntax error near unexpected token `" +
                    (error.incomplete() ? std::string("newline") : error.token()) + "'\n");
        }
        status = 2;
    } catch (const ExitSignal& exit) {
        status = exit.status;
        ctx_->exit_requested = true;
    } catch (const ReturnSignal& returned) {
        status = returned.status;
    } catch (const BreakSignal&) {
        status = 0;
    } catch (const ContinueSignal&) {
        status = 0;
    } catch (const AbortSignal& abort) {
        status = abort.status;
    } catch (const SudoSignal&) {
        // The prompt is on the terminal and the rest of the line is
        // captured; the password line resumes it.
        status = ctx_->last_status;
    }
    // A command line run once ends its shell; a login shell ends at exit.
    if (!ctx_->interactive || ctx_->exit_requested) {
        status = run_exit_trap(io, status);
    }

    // A file a line read from leaves the offset where the next line
    // resumes it.
    for (std::size_t fd = 3; fd < ctx_->exec_fds.size(); ++fd) {
        auto& record = ctx_->exec_fds.at(fd);
        if (record.has_value() && record->kind == ShellContext::ExecFd::Kind::InputFile &&
            io.inputs.at(fd) != nullptr) {
            record->offset = io.inputs.at(fd)->pos;
        }
    }

    for (auto& [path, buffer] : persistent_) {
        // A file removed while open keeps its descriptor on Linux, and
        // what is written goes to the removed file: the path is not
        // created again.
        if (ctx_->vfs.find(path) != nullptr && account(buffer->size())) {
            (void)ctx_->vfs.write_file(path, *buffer, true);
        }
        (void)account();
    }
    persistent_.clear();
    ctx_->last_status = status;
    return status;
}

// --- helpers -----------------------------------------------------------------

void Interpreter::charge(std::size_t units) {
    work_ += units;
    if (work_ > limits::kMaxShellWork) {
        throw AbortSignal{1};
    }
    // Reading the clock on every charge would cost more than most charges
    // pay for; every 64th is often enough to stop within a millisecond.
    if ((++charges_ & 63U) == 0 && std::chrono::steady_clock::now() > deadline_) {
        throw AbortSignal{1};
    }
}

void Interpreter::write(std::string* target, std::string_view text) {
    if (target == nullptr || text.empty()) {
        return;
    }
    charge(1 + text.size() / 16);
    if (ctx_->sudo_muted && target == terminal_) {
        // A held line replaying: this output was already shown before
        // the password prompt. Only the terminal is muted; pipes, files
        // and substitutions still receive their bytes, so the rest of
        // the line computes on the same values it did the first time.
        // It is kept aside rather than dropped, bounded like the
        // terminal stream: a replay that never reaches the sudo it
        // was muted for took another path, and its output has not
        // been shown to anyone.
        const std::size_t room =
            limits::kMaxPipeBytes - std::min(limits::kMaxPipeBytes, streams_->muted.size());
        streams_->muted.append(text.substr(0, room));
        return;
    }
    const std::size_t room =
        limits::kMaxPipeBytes - std::min(limits::kMaxPipeBytes, target->size());
    if (text.size() > room && target == &streams_->out) {
        streams_->truncated = true;
    }
    if (text.size() > room && target == &streams_->err) {
        streams_->err_truncated = true;
    }
    target->append(text.substr(0, room));
}

void Interpreter::out(Io& io, std::string_view text) {
    write(io.fds[1], text);
}

void Interpreter::err(Io& io, std::string_view text) {
    write(io.fds[2], text);
}

bool Interpreter::can_write(std::string_view path) const {
    return may_write(*ctx_, path);
}

// --- execution -------------------------------------------------------------

int Interpreter::run_frame(const Node& node, bool and_or, int status) {
    Io io;
    io.input = std::make_shared<Input>();
    io.fds[1] = &streams_->out;
    io.fds[2] = ctx_->interactive ? &streams_->out : &streams_->err;
    terminal_ = &streams_->out;
    seed_exec_fds(io);
    try {
        if (and_or) {
            // The frame's first child is the sudo itself, already run:
            // its status decides the && and || that follow.
            bool ran_last = false;
            for (std::size_t i = 1; i < node.children.size(); ++i) {
                const bool is_and = node.flags[i - 1];
                if ((is_and && status != 0) || (!is_and && status == 0)) {
                    continue;
                }
                const bool last = i + 1 == node.children.size();
                status =
                    last ? execute(*node.children[i], io) : run_condition(*node.children[i], io);
                ctx_->last_status = status;
                ran_last = last;
            }
            errexit_exempt_ = !ran_last;
            return status;
        }
        return run_list(node, io);
    } catch (const SudoSignal&) {
        return ctx_->last_status;
    } catch (const ExitSignal& exit) {
        ctx_->exit_requested = true;
        return exit.status;
    } catch (const AbortSignal& abort) {
        return abort.status;
    }
}

int Interpreter::execute(const Node& node, Io& io) {
    const int status = execute_node(node, io);
    // A command that is not in a pipeline is a pipeline of one to bash:
    // PIPESTATUS holds its status.
    if (node.kind != Node::Kind::List && node.kind != Node::Kind::AndOr &&
        node.kind != Node::Kind::Pipeline) {
        pipe_status_ = {status};
        publish_pipe_status();
    }
    return status;
}

int Interpreter::execute_node(const Node& node, Io& io) {
    charge(1);
    if (frames_ >= limits::kMaxExecutionDepth) {
        err(io, prefix() + "maximum nesting level exceeded\n");
        throw AbortSignal{1};
    }
    const util::ScopedCounter leave(frames_);
    // Only a list, an &&/|| chain, a { group } and a plain pipeline of one
    // can be cut at a sudo prompt and resumed after it; anything else
    // around the sudo makes the whole line wait for the password.
    const bool transparent =
        node.kind == Node::Kind::List || node.kind == Node::Kind::AndOr ||
        node.kind == Node::Kind::Simple || node.kind == Node::Kind::Group ||
        (node.kind == Node::Kind::Pipeline && node.children.size() == 1 && !node.negate);
    std::optional<util::ScopedCounter> barrier;
    if (!transparent) {
        barrier.emplace(sudo_barrier_);
    }

    switch (node.kind) {
        case Node::Kind::List:
            return run_list(node, io);
        case Node::Kind::AndOr:
            return run_and_or(node, io);
        case Node::Kind::Pipeline:
            return run_pipeline(node, io);
        case Node::Kind::Simple:
            return run_simple(node, io);
        case Node::Kind::Coproc:
            return run_coproc(node, io);
        case Node::Kind::If:
            return with_redirects(
                node.redirects, io, [&](Io& inner) { return run_if(node, inner); }, node.line);
        case Node::Kind::While:
        case Node::Kind::Until:
            return with_redirects(
                node.redirects, io, [&](Io& inner) { return run_loop(node, inner); }, node.line);
        case Node::Kind::For:
            return with_redirects(
                node.redirects, io, [&](Io& inner) { return run_for(node, inner); }, node.line);
        case Node::Kind::ArithFor:
            return with_redirects(
                node.redirects,
                io,
                [&](Io& inner) { return run_arith_for(node, inner); },
                node.line);
        case Node::Kind::Case:
            return with_redirects(
                node.redirects, io, [&](Io& inner) { return run_case(node, inner); }, node.line);
        case Node::Kind::Group:
            return with_redirects(
                node.redirects,
                io,
                [&](Io& inner) { return run_body(*node.body, inner); },
                node.line);
        case Node::Kind::Subshell:
            return with_redirects(
                node.redirects,
                io,
                [&](Io& inner) { return run_subshell(*node.body, inner); },
                node.line);
        case Node::Kind::Function: {
            // A function body is kept for the rest of the session, so its
            // size counts against the session and the process.
            // A redefinition replaces the old body, so only the other
            // functions count against the room for this one.
            const std::size_t nodes = count_nodes(*node.body);
            std::size_t others = 0;
            for (const auto& [name, function] : ctx_->functions) {
                if (name != node.name) {
                    others += function.nodes;
                }
            }
            const auto previous = ctx_->functions.find(node.name);
            const bool is_new = previous == ctx_->functions.end();
            if ((is_new && ctx_->functions.size() >= limits::kMaxShellFunctions) ||
                others + nodes > limits::kMaxFunctionNodes) {
                err(io, prefix(node.line) + node.name + ": cannot define function\n");
                return 1;
            }
            std::optional<ShellContext::Function> replaced;
            if (!is_new) {
                replaced = previous->second;
            }
            ctx_->functions[node.name] = ShellContext::Function{node.body, nodes, node.redirects};
            if (!account()) {
                if (replaced) {
                    ctx_->functions[node.name] = *replaced;
                } else {
                    ctx_->functions.erase(node.name);
                }
                err(io, prefix(node.line) + node.name + ": cannot define function\n");
                return 1;
            }
            return 0;
        }
        case Node::Kind::Arith: {
            line_ = node.line;
            try {
                const std::string text = expand_arithmetic_text(node.name, io);
                return arithmetic(text, io) != 0 ? 0 : 1;
            } catch (const AbortSignal&) {
                return 1;
            }
        }
    }
    return 0;
}

int Interpreter::run_body(const Node& node, Io& io) {
    return execute(node, io);
}

namespace {

/// The command of a job as jobs prints it: its words as typed, a pipeline
/// joined with " | ". Anything else is shown by its first simple command.
std::string job_text(const script::Node& node) {
    using script::Node;
    if (node.kind == Node::Kind::Simple) {
        std::string text;
        for (const auto* part : {&node.assignments, &node.words}) {
            for (const auto& word : *part) {
                text += (text.empty() ? "" : " ") + word;
            }
        }
        return text.substr(0, 256);
    }
    const std::string_view joint = node.kind == Node::Kind::Pipeline ? " | " : "; ";
    std::string text;
    for (const auto& child : node.children) {
        const std::string part = job_text(*child);
        if (!part.empty()) {
            if (!text.empty()) {
                text += joint;
            }
            text += part;
        }
        if (text.size() >= 256) {
            break;
        }
    }
    return text.substr(0, 256);
}

}  // namespace

int Interpreter::run_background(const Node& job, Io& io) {
    // A background job runs to completion here; a real one would run
    // alongside. Its status is always 0 to the shell that started it.
    Snapshot saved = snapshot();
    // The shell forks first: the job's pid is taken before anything in it
    // runs, and a simple command that is the whole job runs as that very
    // process. With no pid left the fork fails, as in a real shell, and
    // the job does not run at all.
    const std::optional<int> job_pid = ctx_->allocate_pid();
    if (!job_pid) {
        err(io, prefix() + "fork: Resource temporarily unavailable\n");
        return 1;
    }
    const util::ScopedValue job_scope(job_pid_, job.kind == Node::Kind::Simple ? *job_pid : 0);
    const util::ScopedValue background_scope(ctx_->in_background, true);
    const std::uint64_t saved_job_sleep = job_sleep_ms_;
    job_sleep_ms_ = 0;
    int job_status = 0;
    try {
        job_status = execute(job, io);
    } catch (const ExitSignal& signal) {
        job_status = signal.status;
    } catch (const ReturnSignal& signal) {
        job_status = signal.status;
    } catch (const BreakSignal&) {     // NOLINT(bugprone-empty-catch)
    } catch (const ContinueSignal&) {  // NOLINT(bugprone-empty-catch)
    } catch (...) {
        restore(std::move(saved));
        throw;
    }
    restore(std::move(saved));
    const std::uint64_t job_sleep = job_sleep_ms_;
    job_sleep_ms_ = saved_job_sleep;
    ctx_->last_background_pid = *job_pid;
    if (ctx_->pid_lease != nullptr) {
        (void)ctx_->pid_lease->claim(*job_pid);
    }
    if (ctx_->background_jobs.size() >= limits::kMaxBackgroundJobs) {
        ctx_->background_jobs.erase(ctx_->background_jobs.begin());
    }
    // Job numbers start again at 1 once the table is empty, and otherwise
    // follow the highest one in use.
    const int id = ctx_->background_jobs.empty() ? 1 : ctx_->background_jobs.rbegin()->first + 1;
    ctx_->next_job_id = id + 1;
    const std::int64_t now_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                                    std::chrono::steady_clock::now().time_since_epoch())
                                    .count();
    ctx_->background_jobs.emplace(
        id,
        ShellContext::BackgroundJob{
            *job_pid,
            job_status,
            job_text(job),
            job_sleep == 0 ? 0
                           : now_ms + static_cast<std::int64_t>(
                                          std::min<std::uint64_t>(job_sleep, 3600000ULL)),
            false});
    // bash and BusyBox ash on a terminal both announce the job; a telnetd
    // login has one. dash only runs scripts here.
    if (ctx_->interactive && depth_ == 0 &&
        (ctx_->persona == Persona::Bash || ctx_->persona == Persona::Busybox)) {
        err(io, "[" + std::to_string(id) + "] " + std::to_string(*job_pid) + "\n");
    }
    return 0;
}

int Interpreter::run_list(const Node& node, Io& io) {
    int status = ctx_->last_status;
    for (std::size_t i = 0; i < node.children.size(); ++i) {
        errexit_exempt_ = false;
        const bool background = i < node.flags.size() && node.flags[i];
        try {
            if (background) {
                const util::ScopedCounter barrier(sudo_barrier_);
                status = run_background(*node.children[i], io);
            } else {
                status = execute(*node.children[i], io);
            }
        } catch (const SudoSignal&) {
            if (i + 1 < node.children.size()) {
                auto rest = std::make_shared<Node>();
                rest->kind = Node::Kind::List;
                rest->children.assign(node.children.begin() + static_cast<std::ptrdiff_t>(i + 1),
                                      node.children.end());
                if (i + 1 < node.flags.size()) {
                    rest->flags.assign(node.flags.begin() + static_cast<std::ptrdiff_t>(i + 1),
                                       node.flags.end());
                }
                ctx_->pending_sudo_frames.push_back({std::move(rest), false});
            }
            throw;
        }
        ctx_->last_status = status;
        if (ctx_->errexit && status != 0 && condition_depth_ == 0 && !errexit_exempt_ &&
            !background) {
            throw ExitSignal{status};
        }
    }
    return status;
}

int Interpreter::run_condition(const Node& node, Io& io) {
    const util::ScopedCounter leave(condition_depth_);

    return execute(node, io);
}

int Interpreter::run_and_or(const Node& node, Io& io) {
    int status = 0;
    bool ran_last = false;
    for (std::size_t i = 0; i < node.children.size(); ++i) {
        if (i > 0) {
            const bool is_and = node.flags[i - 1];
            if ((is_and && status != 0) || (!is_and && status == 0)) {
                continue;
            }
        }
        const bool last = i + 1 == node.children.size();
        try {
            status = last ? execute(*node.children[i], io) : run_condition(*node.children[i], io);
        } catch (const SudoSignal&) {
            if (!last) {
                auto rest = std::make_shared<Node>();
                rest->kind = Node::Kind::AndOr;
                rest->children.assign(node.children.begin() + static_cast<std::ptrdiff_t>(i),
                                      node.children.end());
                rest->flags.assign(node.flags.begin() + static_cast<std::ptrdiff_t>(i),
                                   node.flags.end());
                ctx_->pending_sudo_frames.push_back({std::move(rest), true});
            }
            throw;
        }
        ctx_->last_status = status;
        ran_last = last;
    }
    errexit_exempt_ = !ran_last;
    return status;
}

int Interpreter::run_pipeline(const Node& node, Io& io) {
    if (node.children.size() == 1) {
        const int status =
            node.negate ? run_condition(*node.children[0], io) : execute(*node.children[0], io);
        pipe_status_ = {status};
        publish_pipe_status();
        if (node.negate) {
            errexit_exempt_ = true;
            return status == 0 ? 1 : 0;
        }
        return status;
    }

    int status = 0;
    int failure = 0;
    std::vector<int> stages;
    std::string carry;
    for (std::size_t i = 0; i < node.children.size(); ++i) {
        Io stage = io;
        if (i > 0) {
            stage.input = std::make_shared<Input>();
            stage.input->data = std::move(carry);
        }
        std::string buffer;
        if (i + 1 < node.children.size()) {
            stage.fds[1] = &buffer;
            stage.open_null[1] = false;
        }
        // Every stage of a pipeline runs in a subshell: an assignment or a
        // cd in one does not reach the shell that started the pipeline.
        Snapshot saved = snapshot();
        try {
            status = execute(*node.children[i], stage);
        } catch (const ExitSignal& exit) {
            status = exit.status;
        } catch (const ReturnSignal& returned) {
            status = returned.status;
        } catch (const BreakSignal&) {
            status = 0;
        } catch (const ContinueSignal&) {
            status = 0;
        } catch (...) {
            restore(std::move(saved));
            throw;
        }
        restore(std::move(saved));
        stages.push_back(status);
        if (status != 0) {
            failure = status;
        }
        carry = std::move(buffer);
    }
    pipe_status_ = std::move(stages);
    publish_pipe_status();
    if (ctx_->pipefail) {
        status = failure;
    }
    if (node.negate) {
        errexit_exempt_ = true;
        return status == 0 ? 1 : 0;
    }
    return status;
}

int Interpreter::run_if(const Node& node, Io& io) {
    for (std::size_t i = 0; i + 1 < node.children.size(); i += 2) {
        if (run_condition(*node.children[i], io) == 0) {
            return execute(*node.children[i + 1], io);
        }
    }
    if (node.body) {
        return execute(*node.body, io);
    }
    return 0;
}

int Interpreter::run_loop(const Node& node, Io& io) {
    const bool until = node.kind == Node::Kind::Until;
    int status = 0;
    const util::ScopedCounter leave(loop_depth_);

    while (true) {
        charge(1);
        const int test = run_condition(*node.children[0], io);
        if ((test == 0) == until) {
            break;
        }
        try {
            status = execute(*node.body, io);
        } catch (BreakSignal& signal) {
            if (signal.levels > 1) {
                --signal.levels;
                throw;
            }
            break;
        } catch (ContinueSignal& signal) {
            if (signal.levels > 1) {
                --signal.levels;
                throw;
            }
        }
    }
    return status;
}

int Interpreter::run_for(const Node& node, Io& io) {
    const Args items = node.has_in ? expand_words(node.words, io) : ctx_->positional;
    int status = 0;
    const util::ScopedCounter leave(loop_depth_);
    if (node.select) {
        return run_select(node, items, io);
    }

    for (const auto& item : items) {
        charge(1);
        if (!set_var(node.name, item, io)) {
            return 1;
        }
        try {
            status = execute(*node.body, io);
        } catch (BreakSignal& signal) {
            if (signal.levels > 1) {
                --signal.levels;
                throw;
            }
            break;
        } catch (ContinueSignal& signal) {
            if (signal.levels > 1) {
                --signal.levels;
                throw;
            }
        }
    }
    return status;
}

std::string Interpreter::select_menu(const Args& items) const {
    // bash's layout: numbered entries down columns that fit $COLUMNS, and
    // one entry a line when they would all fit on a single row.
    if (items.empty()) {
        return {};
    }
    const std::size_t index_width = std::to_string(items.size()).size();
    std::size_t longest = 0;
    for (const auto& item : items) {
        longest = std::max(longest, item.size());
    }
    const std::size_t entry = index_width + 2 + longest;
    std::size_t columns_wide = 80;
    if (const auto columns = get_var("COLUMNS");
        columns && !columns->empty() &&
        columns->find_first_not_of("0123456789") == std::string::npos && columns->size() < 5) {
        columns_wide = std::max<std::size_t>(1, std::stoul(*columns));
    }
    std::size_t cols = std::max<std::size_t>(1, columns_wide / (entry + 2));
    std::size_t rows = (items.size() + cols - 1) / cols;
    cols = (items.size() + rows - 1) / rows;
    if (rows == 1) {
        rows = cols;
        cols = 1;
    }
    std::string text;
    for (std::size_t row = 0; row < rows; ++row) {
        std::string line;
        for (std::size_t col = 0; col < cols; ++col) {
            const std::size_t at = row + col * rows;
            if (at >= items.size()) {
                break;
            }
            std::string cell = std::format("{:>{}}) {}", at + 1, index_width, items[at]);
            if (col + 1 < cols && at + rows < items.size()) {
                cell.resize(entry + 2, ' ');
            }
            line += cell;
        }
        text += line + "\n";
    }
    return text;
}

int Interpreter::run_select(const Node& node, const Args& items, Io& io) {
    int status = 0;
    bool show_menu = true;
    for (std::size_t round = 0; round < 4096; ++round) {
        charge(1 + items.size());
        if (show_menu) {
            err(io, select_menu(items));
        }
        err(io, get_var("PS3").value_or("#? "));
        if (!io.input || io.input->pos >= io.input->data.size()) {
            // End of input: select gives up, and so does its status.
            return 1;
        }
        auto [line, found] = read_record(*io.input, false, '\n', std::nullopt);
        (void)found;
        show_menu = line.empty();
        if (line.empty()) {
            continue;  // an empty answer shows the menu again
        }
        (void)set_var("REPLY", line, io);
        std::string choice;
        if (line.find_first_not_of("0123456789") == std::string::npos && line.size() < 10) {
            const auto number = std::stoul(line);
            if (number >= 1 && number <= items.size()) {
                choice = items[number - 1];
            }
        }
        if (!set_var(node.name, choice, io)) {
            return 1;
        }
        try {
            status = execute(*node.body, io);
        } catch (BreakSignal& signal) {
            if (signal.levels > 1) {
                --signal.levels;
                throw;
            }
            return status;
        } catch (ContinueSignal& signal) {
            if (signal.levels > 1) {
                --signal.levels;
                throw;
            }
        }
    }
    return status;
}

int Interpreter::run_arith_for(const Node& node, Io& io) {
    const auto evaluate = [&](const std::string& clause, std::int64_t empty_value) {
        const std::string text = expand_arithmetic_text(clause, io);
        if (text.find_first_not_of(" \t\n") == std::string::npos) {
            return empty_value;
        }
        return arithmetic(text, io);
    };

    int status = 0;
    const util::ScopedCounter leave(loop_depth_);

    (void)evaluate(node.words.at(0), 0);
    while (true) {
        charge(1);
        if (evaluate(node.words.at(1), 1) == 0) {
            break;
        }
        try {
            status = execute(*node.body, io);
        } catch (BreakSignal& signal) {
            if (signal.levels > 1) {
                --signal.levels;
                throw;
            }
            break;
        } catch (ContinueSignal& signal) {
            if (signal.levels > 1) {
                --signal.levels;
                throw;
            }
        }
        (void)evaluate(node.words.at(2), 0);
    }
    return status;
}

int Interpreter::run_case(const Node& node, Io& io) {
    const std::string word = expand_single(node.name, io);
    const Charge budget = [this](std::size_t units) {
        charge(units);
        return true;
    };
    for (std::size_t i = 0; i < node.patterns.size(); ++i) {
        for (const auto& raw : node.patterns[i]) {
            if (pattern_match(expand_pattern(raw, io), word, budget)) {
                return execute(*node.children.at(i), io);
            }
        }
    }
    return 0;
}

int Interpreter::run_subshell(const Node& body, Io& io) {
    // A subshell's shell state never reaches its parent, however it ends:
    // exit, break, return and an abort all restore the parent's state
    // first. Its files do: the filesystem is shared, as in a real shell.
    Snapshot saved = snapshot();
    const util::ScopedCounter inside(subshells_);
    ctx_->traps.clear();  // a subshell starts with no trap of its own
    int status = 0;
    try {
        status = execute(body, io);
    } catch (const ExitSignal& exit) {
        status = exit.status;
    } catch (const ReturnSignal& returned) {
        status = returned.status;
    } catch (const BreakSignal&) {
        status = 0;
    } catch (const ContinueSignal&) {
        status = 0;
    } catch (...) {
        restore(std::move(saved));
        throw;
    }
    status = run_exit_trap(io, status);
    restore(std::move(saved));
    return status;
}

bool Interpreter::assign_word(const std::string& raw, Io& io) {
    if (!dash()) {
        if (const auto element = script::split_element_assignment(raw); !element.name.empty()) {
            return assign_element(element.name,
                                  element.subscript,
                                  expand_single(element.value, io, true),
                                  element.append,
                                  io);
        }
    }
    const auto assignment = script::split_assignment(raw);
    // name=(list): the parser kept the list, parentheses and all.
    if (!dash() && assignment.value.starts_with('(') && assignment.value.ends_with(')')) {
        const std::string_view list =
            std::string_view(assignment.value).substr(1, assignment.value.size() - 2);
        return assign_compound(assignment.name, list, assignment.append, false, io);
    }
    std::string value = expand_single(assignment.value, io, true);
    if (assignment.append) {
        value.insert(0, get_var(assignment.name).value_or(""));
    }
    return set_var(assignment.name, std::move(value), io);
}

int Interpreter::assign_only(const Node& node, Io& io) {
    int status = 0;
    for (const auto& raw : node.assignments) {
        if (!assign_word(raw, io)) {
            // An assignment error ends a script, and in an interactive shell
            // fails the command.
            if (!ctx_->interactive) {
                throw AbortSignal{1};
            }
            status = 1;
        }
    }
    const int redirected = with_redirects(node.redirects, io, [](Io&) { return 0; }, node.line);
    if (status != 0) {
        return status;
    }
    return redirected != 0 ? redirected : substitution_status_;
}

void Interpreter::trace(const Args& argv, Io& io) {
    std::string line = "+";
    for (const auto& word : argv) {
        line += ' ';
        line += word;
    }
    line += '\n';
    err(io, line);
}

Interpreter::SavedEnv Interpreter::prefix_assignments(const Node& node, bool keep, Io& io) {
    SavedEnv saved;
    for (const auto& raw : node.assignments) {
        // An array assignment before a command is made and kept, as bash
        // does for a builtin; it is not passed in the environment.
        if (!dash() && (!script::split_element_assignment(raw).name.empty() ||
                        script::split_assignment(raw).value.starts_with('('))) {
            (void)assign_word(raw, io);
            continue;
        }
        const auto assignment = script::split_assignment(raw);
        std::string value = expand_single(assignment.value, io, true);
        if (keep) {
            (void)set_var(assignment.name, std::move(value), io);
            continue;
        }
        const auto old = ctx_->env.find(assignment.name);
        saved.emplace_back(
            assignment.name,
            old == ctx_->env.end() ? std::nullopt : std::optional<std::string>(old->second));
        ctx_->env[assignment.name] = std::move(value);
    }
    return saved;
}

void Interpreter::restore_env(SavedEnv& saved) {
    for (auto& [name, value] : saved) {
        if (value) {
            ctx_->env[name] = std::move(*value);
        } else {
            ctx_->env.erase(name);
        }
    }
}

int Interpreter::run_simple(const Node& node, Io& io) {
    const util::ScopedCounter simple(simple_depth_);
    line_ = node.line;
    substitution_status_ = 0;

    // [[ ]] sees its words unsplit and unglobbed, with the quoting of the
    // right side of == still telling literal from pattern, so it works on
    // the raw words.
    if (!node.words.empty() && node.words.front() == "[[" && !plain_dash()) {
        return with_redirects(
            node.redirects,
            io,
            [&](Io& inner) { return run_double_bracket(node.words, inner); },
            node.line);
    }

    Args argv = expand_words(node.words, io);
    if (argv.empty()) {
        return assign_only(node, io);
    }
    if (ctx_->xtrace) {
        trace(argv, io);
    }

    // A special builtin keeps the assignments in front of it; any other
    // command sees them in its environment and the shell forgets them.
    static const std::set<std::string, std::less<>> kSpecial = {":",
                                                                ".",
                                                                "eval",
                                                                "exec",
                                                                "exit",
                                                                "export",
                                                                "readonly",
                                                                "return",
                                                                "set",
                                                                "shift",
                                                                "unset",
                                                                "trap",
                                                                "break",
                                                                "continue",
                                                                "source"};
    SavedEnv saved = prefix_assignments(node, kSpecial.contains(argv.front()), io);

    const bool exec_only = argv.size() == 1 && argv.front() == "exec";
    int status = 0;
    try {
        status = with_redirects(
            node.redirects,
            io,
            [&](Io& inner) { return exec_only ? 0 : dispatch(std::move(argv), inner, node.line); },
            node.line,
            exec_only);
    } catch (...) {
        restore_env(saved);
        throw;
    }
    restore_env(saved);
    return status;
}

bool Interpreter::open_failure(RedirectScope& scope,
                               const std::string& target,
                               const std::string& reason,
                               bool reading) {
    if (!ash()) {
        return redirect_failure(scope, target + ": " + reason);
    }
    // ash: "can't create /x/y: nonexistent directory", "can't open /x: no such file".
    const bool missing = reason == "No such file or directory";
    if (reading) {
        return redirect_failure(
            scope, "can't open " + target + ": " + (missing ? "no such file" : reason));
    }
    return redirect_failure(
        scope, "can't create " + target + ": " + (missing ? "nonexistent directory" : reason));
}

bool Interpreter::redirect_failure(RedirectScope& scope, const std::string& message) {
    err(*scope.outer, prefix(scope.line) + message + "\n");
    return false;
}

bool Interpreter::open_output(
    RedirectScope& scope, const std::string& target, bool append, std::string*& sink, bool force) {
    if (target == "/dev/null") {
        sink = nullptr;
        return true;
    }
    {
        const std::string resolved_stream = ctx_->resolve(target);
        const int stream = standard_stream_of(resolved_stream);
        if (stream == 1 || stream == 0) {
            sink = scope.io.fds[1];
            return true;
        }
        if (stream == 2) {
            sink = scope.io.fds[2];
            return true;
        }
        if (resolved_stream == "/dev/tty" || resolved_stream == "/dev/pts/0") {
            sink = terminal_ != nullptr ? terminal_ : scope.io.fds[1];
            return true;
        }
        if (resolved_stream == "/dev/zero" || resolved_stream == "/dev/full") {
            if (resolved_stream == "/dev/full") {
                return open_failure(scope, target, "No space left on device", false);
            }
            sink = nullptr;
            return true;
        }
    }
    if (target.starts_with("/dev/tcp/") || target.starts_with("/dev/udp/")) {
        // bash opens a socket for these. The honeypot opens nothing, and a
        // refused connection is what an egress filtered server shows.
        (void)redirect_failure(scope, "connect: Connection refused");
        return redirect_failure(scope, target + ": Connection refused");
    }
    // Through a link the file written is the link's target, so the target
    // is what the permission check and /dev/null ask about.
    const std::string resolved = ctx_->resolve(target);
    const std::string path = ctx_->vfs.canonical(resolved, true).value_or(resolved);
    if (path == "/dev/null") {
        sink = nullptr;
        return true;
    }
    if (const auto denial = write_denial(*ctx_, path); !denial.empty()) {
        return open_failure(scope, target, std::string(denial), false);
    }
    // set -C: an existing regular file is not truncated, unless by >|.
    if (ctx_->noclobber && !append && !force) {
        if (const VfsNode* node = ctx_->vfs.find(path);
            node != nullptr && !node->is_directory && !node->is_link()) {
            if (ash()) {
                return open_failure(scope, target, "File exists", false);
            }
            return redirect_failure(scope,
                                    dash() ? "cannot create " + target + ": File exists"
                                           : target + ": cannot overwrite existing file");
        }
    }
    // The file exists, empty unless appending, before the command writes
    // anything, as open(2) with O_CREAT leaves it.
    const bool existed = ctx_->vfs.find(path) != nullptr;
    switch (ctx_->vfs.write_file(path, "", append)) {
        case Vfs::WriteResult::Ok:
            if (!existed) {
                stamp_created_owner(*ctx_, path);
            }
            break;
        case Vfs::WriteResult::NoParent:
            return open_failure(scope, target, "No such file or directory", false);
        case Vfs::WriteResult::IsDirectory:
            return open_failure(scope, target, "Is a directory", false);
        case Vfs::WriteResult::Limit:
            return open_failure(scope, target, "No space left on device", false);
        case Vfs::WriteResult::NotPermitted:
            return open_failure(scope, target, "Operation not permitted", false);
        case Vfs::WriteResult::Loop:
            return open_failure(scope, target, "Too many levels of symbolic links", false);
    }
    auto buffer = std::make_unique<std::string>();
    sink = buffer.get();
    scope.files.emplace_back(path, std::move(buffer));
    return true;
}

bool Interpreter::redirect_input(const Redirect& redirect,
                                 const std::string& target,
                                 RedirectScope& scope) {
    if (target.starts_with("/dev/tcp/") || target.starts_with("/dev/udp/")) {
        (void)redirect_failure(scope, "connect: Connection refused");
        return redirect_failure(scope, target + ": Connection refused");
    }
    auto input = std::make_shared<Input>();
    const std::string resolved_input = ctx_->resolve(target);
    const std::string canonical_input =
        ctx_->vfs.canonical(resolved_input, true).value_or(resolved_input);
    if (standard_stream_of(resolved_input) == 0) {
        if (scope.io.input) {
            input = scope.io.input;
        }
        input->path = resolved_input;
    } else if (canonical_input == "/dev/null" || canonical_input == "/dev/zero" ||
               canonical_input == "/dev/full" || canonical_input == "/dev/random" ||
               canonical_input == "/dev/urandom") {
        input->path = canonical_input;
        input->data = device_content(*ctx_, canonical_input, limits::kMaxPipeBytes);
    } else {
        const std::string path = ctx_->resolve(target);
        const VfsNode* file = ctx_->vfs.find(path);
        if (file == nullptr && redirect.op == Redirect::Op::ReadWrite && can_write(path)) {
            if (ctx_->vfs.write_file(path, "", true) == Vfs::WriteResult::Ok) {
                stamp_created_owner(*ctx_, ctx_->vfs.canonical(path, true).value_or(path));
            }
            input->path = path;
        } else if (file == nullptr) {
            return open_failure(scope, target, "No such file or directory", true);
        } else if (file->is_directory) {
            return open_failure(scope, target, "Is a directory", true);
        } else if (!may_read(*ctx_, ctx_->vfs.canonical(path, true).value_or(path))) {
            return open_failure(scope, target, "Permission denied", true);
        } else {
            input->data = file->staged_content(limits::kMaxPipeBytes);
            input->path = path;
        }
    }
    if (redirect.fd <= 0) {
        scope.io.input = std::move(input);
    } else if (redirect.fd >= 3) {
        scope.io.inputs.at(static_cast<std::size_t>(redirect.fd)) = std::move(input);
    }
    return true;
}

bool Interpreter::redirect_duplicate(const Redirect& redirect,
                                     const std::string& target,
                                     std::size_t fd,
                                     RedirectScope& scope) {
    if (target == "-") {
        // Closing a descriptor closes it outright, whatever it was
        // open for.
        scope.io.fds.at(fd) = nullptr;
        scope.io.open_null.at(fd) = false;
        if (fd >= 3) {
            scope.io.inputs.at(fd) = nullptr;
        }
        return true;
    }
    if (all_digits(target)) {
        if (target.size() > 1) {
            // >&60, the input of a coprocess that has already run: what
            // is written there goes nowhere.
            if (coproc_writers_.contains(target)) {
                scope.io.fds.at(fd) = nullptr;
                scope.io.open_null.at(fd) = true;
                return true;
            }
            return redirect_failure(scope, target + ": Bad file descriptor");
        }
        const auto from = static_cast<std::size_t>(target[0] - '0');
        // Duping a descriptor that is closed is an error, as bash
        // reports it, instead of silently dropping the output. A null
        // entry is not always closed: /dev/null is a null sink, and a
        // descriptor open only for reading dups fine in bash.
        if (scope.io.fds.at(from) == nullptr && scope.io.inputs.at(from) == nullptr &&
            !scope.io.open_null.at(from)) {
            return redirect_failure(scope, target + ": Bad file descriptor");
        }
        scope.io.fds.at(fd) = scope.io.fds.at(from);
        scope.io.open_null.at(fd) =
            scope.io.open_null.at(from) || scope.io.inputs.at(from) != nullptr;
        return true;
    }
    if (redirect.fd >= 0) {
        return redirect_failure(scope, target + ": ambiguous redirect");
    }
    // >&word with a file name is &>word.
    std::string* sink = nullptr;
    if (!open_output(scope, target, false, sink)) {
        return false;
    }
    scope.io.fds[1] = sink;
    scope.io.fds[2] = sink;
    scope.io.open_null[1] = sink == nullptr;
    scope.io.open_null[2] = sink == nullptr;
    return true;
}

bool Interpreter::redirect_duplicate_input(const std::string& target,
                                           std::size_t fd,
                                           RedirectScope& scope) {
    if (target == "-" && fd >= 3) {
        // Closing a descriptor closes it outright, whatever it was.
        scope.io.fds.at(fd) = nullptr;
        scope.io.open_null.at(fd) = false;
    }
    if (fd != 0 && fd < 3) {
        return true;  // 1<&0 and the like: nothing here reads those
    }
    std::shared_ptr<Input> source;
    if (target == "-") {
        source = fd == 0 ? std::make_shared<Input>() : nullptr;
    } else if (all_digits(target) && target.size() == 1) {
        const auto from = static_cast<std::size_t>(target[0] - '0');
        if (from == 0) {
            source = scope.io.input;
        } else if (from >= 3) {
            source = scope.io.inputs.at(from);
            if (source == nullptr && scope.io.fds.at(from) == nullptr) {
                return redirect_failure(scope, target + ": Bad file descriptor");
            }
            if (source == nullptr) {
                source = std::make_shared<Input>();  // open for writing: reads nothing
            }
        } else {
            source = std::make_shared<Input>();
        }
    } else if (all_digits(target)) {
        // <&63: the output of a coprocess.
        const auto coproc = coprocs_.find(target);
        if (coproc == coprocs_.end()) {
            return redirect_failure(scope, target + ": Bad file descriptor");
        }
        source = coproc->second;
    } else {
        source = std::make_shared<Input>();
    }
    if (fd == 0) {
        scope.io.input = std::move(source);
    } else {
        scope.io.inputs.at(fd) = std::move(source);
    }
    return true;
}

bool Interpreter::apply_redirect(const Redirect& redirect, RedirectScope& scope) {
    using Op = Redirect::Op;
    const bool input_op = redirect.op == Op::Input || redirect.op == Op::DupInput ||
                          redirect.op == Op::ReadWrite || redirect.op == Op::HereDoc ||
                          redirect.op == Op::HereString;
    int number = input_op ? 0 : 1;
    if (redirect.fd >= 0) {
        number = redirect.fd;
    }
    if (number > 9) {
        return redirect_failure(scope, std::to_string(number) + ": Bad file descriptor");
    }
    const auto fd = static_cast<std::size_t>(number);

    if (redirect.op == Op::HereDoc) {
        auto input = std::make_shared<Input>();
        input->data =
            redirect.here_expand ? expand_here(redirect.here_body, scope.io) : redirect.here_body;
        if (fd == 0) {
            scope.io.input = std::move(input);
        }
        return true;
    }

    const std::string target = expand_single(redirect.target, scope.io);
    if (target.empty() && redirect.op != Op::HereString) {
        return redirect_failure(scope, redirect.target + ": ambiguous redirect");
    }

    switch (redirect.op) {
        case Op::Output:
        case Op::Append:
        case Op::OutputBoth:
        case Op::AppendBoth: {
            std::string* sink = nullptr;
            const bool append = redirect.op == Op::Append || redirect.op == Op::AppendBoth;
            if (!open_output(scope, target, append, sink, redirect.force)) {
                return false;
            }
            if (redirect.op == Op::OutputBoth || redirect.op == Op::AppendBoth) {
                scope.io.fds[1] = sink;
                scope.io.fds[2] = sink;
                scope.io.open_null[1] = sink == nullptr;
                scope.io.open_null[2] = sink == nullptr;
            } else {
                scope.io.fds.at(fd) = sink;
                scope.io.open_null.at(fd) = sink == nullptr;
            }
            return true;
        }
        case Op::DupOutput:
            return redirect_duplicate(redirect, target, fd, scope);
        case Op::DupInput:
            return redirect_duplicate_input(target, fd, scope);
        case Op::Input:
        case Op::ReadWrite:
            return (fd != 0 && fd < 3) || redirect_input(redirect, target, scope);
        case Op::HereString: {
            if (fd == 0) {
                auto input = std::make_shared<Input>();
                input->data = target + "\n";
                scope.io.input = std::move(input);
            }
            return true;
        }
        case Op::HereDoc:
            return true;
    }
    return true;
}

void Interpreter::record_exec_fds(const RedirectScope& scope) {
    // What each descriptor 3 to 9 is after this `exec`, read off the
    // scope itself: a file it writes is the buffer one of this scope's
    // files opened (checked first, because stdout duped onto a file
    // points at that buffer too), then a dup of stdout or stderr, then
    // a file it reads, with how much was already read. A descriptor
    // `exec` closed, or one this shell cannot reopen on the next line,
    // is forgotten.
    for (std::size_t fd = 3; fd < scope.io.fds.size(); ++fd) {
        if (scope.io.inputs.at(fd) != nullptr) {
            const std::string& path = scope.io.inputs.at(fd)->path;
            if (path.empty()) {
                ctx_->exec_fds.at(fd).reset();
            } else {
                ctx_->exec_fds.at(fd) = ShellContext::ExecFd{
                    ShellContext::ExecFd::Kind::InputFile, -1, path, scope.io.inputs.at(fd)->pos};
            }
        } else if (scope.io.fds.at(fd) != nullptr) {
            const auto file = std::ranges::find_if(scope.files, [&](const auto& entry) {
                return entry.second.get() == scope.io.fds.at(fd);
            });
            if (file != scope.files.end()) {
                ctx_->exec_fds.at(fd) = ShellContext::ExecFd{
                    ShellContext::ExecFd::Kind::OutputFile, -1, file->first, 0};
            } else if (scope.io.fds.at(fd) == scope.io.fds.at(1)) {
                ctx_->exec_fds.at(fd) =
                    ShellContext::ExecFd{ShellContext::ExecFd::Kind::Dup, 1, {}, 0};
            } else if (scope.io.fds.at(fd) == scope.io.fds.at(2)) {
                ctx_->exec_fds.at(fd) =
                    ShellContext::ExecFd{ShellContext::ExecFd::Kind::Dup, 2, {}, 0};
            } else {
                // A buffer this scope did not open: a coprocess, a pipe.
                ctx_->exec_fds.at(fd).reset();
            }
        } else if (scope.io.open_null.at(fd)) {
            // Open on /dev/null, or on a file removed since: writes
            // vanish, and the descriptor is still there to dup.
            ctx_->exec_fds.at(fd) =
                ShellContext::ExecFd{ShellContext::ExecFd::Kind::Null, -1, {}, 0};
        } else {
            ctx_->exec_fds.at(fd).reset();
        }
    }
}

void Interpreter::seed_exec_fds(Io& io) {
    // The descriptors a bare `exec` left open, rebuilt for this line: a
    // dup points at this line's stdout or stderr, a file it reads starts
    // where the last read stopped, and a file it writes gets a buffer
    // the end of the line flushes.
    for (std::size_t fd = 3; fd < ctx_->exec_fds.size(); ++fd) {
        const auto& record = ctx_->exec_fds.at(fd);
        if (!record.has_value()) {
            continue;
        }
        switch (record->kind) {
            case ShellContext::ExecFd::Kind::Dup:
                io.fds.at(fd) = io.fds.at(static_cast<std::size_t>(record->target));
                io.open_null.at(fd) = io.open_null.at(static_cast<std::size_t>(record->target));
                break;
            case ShellContext::ExecFd::Kind::InputFile: {
                auto input = std::make_shared<Input>();
                input->path = record->path;
                if (record->path != "/dev/null" && record->path != "/dev/zero") {
                    if (const VfsNode* file = ctx_->vfs.find(record->path);
                        file != nullptr && !file->is_directory) {
                        input->data = file->staged_content(limits::kMaxPipeBytes);
                    }
                }
                input->pos = std::min(record->offset, input->data.size());
                io.inputs.at(fd) = std::move(input);
                break;
            }
            case ShellContext::ExecFd::Kind::OutputFile: {
                if (ctx_->vfs.find(record->path) == nullptr) {
                    // Removed since `exec` opened it. The descriptor stays
                    // open, and from now on it writes to the removed file,
                    // which a later file of the same name never sees.
                    ctx_->exec_fds.at(fd) =
                        ShellContext::ExecFd{ShellContext::ExecFd::Kind::Null, -1, {}, 0};
                    io.fds.at(fd) = nullptr;
                    io.open_null.at(fd) = true;
                    break;
                }
                auto buffer = std::make_unique<std::string>();
                io.fds.at(fd) = buffer.get();
                persistent_.emplace_back(record->path, std::move(buffer));
                break;
            }
            case ShellContext::ExecFd::Kind::Null:
                io.fds.at(fd) = nullptr;
                io.open_null.at(fd) = true;
                break;
        }
    }
}

int Interpreter::with_redirects(const std::vector<Redirect>& redirects,
                                Io& io,
                                const std::function<int(Io&)>& action,
                                std::size_t line,
                                bool permanent) {
    if (redirects.empty()) {
        return action(io);
    }

    RedirectScope scope{io, {}, line, &io};
    for (const auto& redirect : redirects) {
        if (!apply_redirect(redirect, scope)) {
            return 1;
        }
    }

    if (permanent) {
        record_exec_fds(scope);
        io = scope.io;
        for (auto& file : scope.files) {
            persistent_.push_back(std::move(file));
        }
        return action(io);
    }

    const int status = action(scope.io);
    for (auto& [path, buffer] : scope.files) {
        // Removed while the command ran, as in `{ rm f; echo x; } > f`:
        // the output went to the removed file, and no path holds it.
        if (ctx_->vfs.find(path) == nullptr) {
            continue;
        }
        if (!account(buffer->size()) ||
            ctx_->vfs.write_file(path, *buffer, true) == Vfs::WriteResult::Limit) {
            err(io, prefix(line) + "write error: No space left on device\n");
        }
        (void)account();
    }
    return status;
}

int Interpreter::dispatch(Args argv, Io& io, std::size_t line) {
    charge(1);
    const std::string name = argv.front();

    if (const auto function = ctx_->functions.find(name); function != ctx_->functions.end()) {
        const auto body = function->second;  // keep it alive if it redefines itself
        return call_function(body, std::move(argv), io, line);
    }
    // dash has none of bash's own builtins, and no program of those names
    // is installed either.
    const bool missing = lacks_builtin(name);
    if (const auto builtin = builtins().find(name); builtin != builtins().end() && !missing) {
        // A builtin names itself in its own messages.
        const util::ScopedValue<std::string> command(dash_command_, std::string());
        // On the device a builtin is a BusyBox applet, a process like any
        // other command: it takes the next pid, so ps and /proc/self name
        // it while it runs, and a background job's builtin takes the
        // job's pid the same way. bash and dash run their builtins inside
        // the shell itself, with no fork: no pid, and /proc/self stays the
        // shell's own.
        int command_pid = 0;
        if (ctx_->persona == Persona::Busybox) {
            // No pid left means no /proc entry for this command; the
            // builtin still runs, as the shell has nothing else to say.
            command_pid =
                job_pid_ != 0 ? std::exchange(job_pid_, 0) : ctx_->allocate_pid().value_or(0);
        }
        const util::ScopedValue current_pid(ctx_->command_pid, command_pid);
        if (command_pid != 0) {
            telnet::add_device_command(*ctx_, argv);
        }
        const auto remove_process = [this, command_pid](const ShellContext*) {
            if (command_pid != 0) {
                ctx_->vfs.remove_generated("/proc/" + std::to_string(command_pid));
                telnet::point_proc_self(*ctx_, ctx_->pid);
            }
        };
        const std::unique_ptr<const ShellContext, decltype(remove_process)> process(ctx_,
                                                                                    remove_process);
        return (this->*builtin->second)(argv, io);
    }
    if (name.find('/') != std::string::npos) {
        return run_path(name, std::move(argv), io, line);
    }
    // A device runs the file $PATH finds, and nothing when there is none:
    // what `which` lists is exactly what runs.
    if (registry_->requires_files() && !registry_->runs_without_file(name)) {
        const std::string found = search_path(*ctx_, name);
        if (!found.empty()) {
            return run_path(found, std::move(argv), io, line);
        }
        // A file that is there but not executable fails to run.
        if (!search_path(*ctx_, name, false).empty()) {
            err(io, prefix(line) + name + ": Permission denied\n");
            return 126;
        }
    } else if (const CommandHandler* handler = registry_->find(name);
               handler != nullptr && (!missing || ash())) {
        return run_handler(*handler, argv, io, line);
    }

    // Recorded by basename, the way the shell records a program everywhere
    // else (/proc/self/comm, the pid table), so a name that reaches here
    // with a path is one unknown command under its own name, not one per
    // spelling. No lowercasing: lookup is case sensitive, so `LS` is not
    // `ls`, and folding it would claim the attacker typed a command that
    // exists. (Today a slashed name is answered by run_path before it
    // reaches here; the basename is the standing invariant, not a live
    // path.)
    if (streams_->unknown.size() < limits::kMaxUrlsPerLine) {
        streams_->unknown.emplace_back(basename_of(name));
    }
    if (ctx_->persona == Persona::Busybox || dash()) {
        err(io, prefix(line) + name + ": not found\n");
    } else {
        err(io, prefix(line) + name + ": command not found\n");
    }
    return 127;
}

bool Interpreter::lacks_builtin(std::string_view name) const {
    if (registry_->requires_files()) {
        // The device's ash 1.19 has these builtins and no others. Every
        // other name the fake shell answers itself, such as env, xargs,
        // nohup, timeout or sh, is a program there: it runs from the file
        // $PATH finds, or not at all.
        static const std::set<std::string, std::less<>> kAsh119 = {
            ".",     ":",       "[",        "[[",    "alias", "bg",       "break",  "cd",
            "chdir", "command", "continue", "echo",  "eval",  "exec",     "exit",   "export",
            "false", "fg",      "getopts",  "hash",  "help",  "history",  "jobs",   "kill",
            "let",   "local",   "printf",   "pwd",   "read",  "readonly", "return", "set",
            "shift", "source",  "test",     "times", "trap",  "true",     "type",   "ulimit",
            "umask", "unalias", "unset",    "wait"};
        return is_builtin(name) && !kAsh119.contains(name);
    }
    if (ash()) {
        // BusyBox ash has [[, source, let and help; the rest it lacks.
        static const std::set<std::string, std::less<>> kAshHas = {"[[", "source", "let", "help"};
        // Nor does the device have sudo, stdbuf or dash, which the fake
        // shell otherwise answers itself.
        static const std::set<std::string, std::less<>> kDeviceLacks = {"sudo", "stdbuf", "dash"};
        return (bash_only(name) && !kAshHas.contains(name)) || kDeviceLacks.contains(name);
    }
    return dash() && bash_only(name);
}

bool Interpreter::bash_only(std::string_view name) {
    static const std::set<std::string, std::less<>> kBashOnly = {
        "[[",     "source",  "declare", "typeset",   "let",      "shopt",   "pushd",  "popd",
        "dirs",   "history", "mapfile", "readarray", "complete", "compgen", "disown", "help",
        "enable", "caller",  "bind",    "suspend",   "logout",   "builtin", "coproc"};
    return kBashOnly.contains(name);
}

void Interpreter::dash_fatal(Io& io, const std::string& message) {
    err(io, prefix() + message + "\n");
    if (ash() && arg0_.empty() && subshells_ == 0) {
        // The login shell is interactive: it drops the line, not the session.
        throw AbortSignal{2};
    }
    throw ExitSignal{2};
}

void Interpreter::builtin_fatal(Io& io, std::string_view name, const std::string& message) {
    if (!ash()) {
        dash_fatal(io, std::string(name) + ": " + message);
    }
    err(io, builtin_prefix(name) + message + "\n");
    if (arg0_.empty() && subshells_ == 0) {
        throw AbortSignal{2};
    }
    throw ExitSignal{2};
}

/// /proc/self is the process that reads it, so its files are written for
/// each command just before it runs: `cat /proc/self/comm` answers cat.
void Interpreter::refresh_proc_self(const Args& argv) {
    if (ctx_->before_command) {
        ctx_->before_command(*ctx_);
    }
    std::string comm(basename_of(argv.front()));
    comm.resize(std::min<std::size_t>(comm.size(), 15));  // TASK_COMM_LEN less the NUL
    const int pid = ctx_->command_pid != 0 ? ctx_->command_pid : ctx_->next_pid;
    ctx_->current_command = comm;
    ctx_->current_command_pid = pid;
    // The device's /proc/self is a link to the command's own /proc/<pid>,
    // written by add_device_command; nothing to write here.
    if (ctx_->persona == Persona::Busybox) {
        return;
    }
    const std::string pid_text = std::to_string(pid);
    const std::string base = "/proc/" + pid_text;
    const Identity identity = identity_of(*ctx_);
    const std::string id = std::to_string(identity.uid);
    const std::string gid = std::to_string(identity.gid);
    std::string groups;
    for (const auto& [group_id, group_name] : identity.groups) {
        (void)group_name;
        groups += std::to_string(group_id) + " ";
    }
    ctx_->vfs.add_generated(base + "/comm", comm + "\n");
    ctx_->vfs.add_generated(
        base + "/status",
        "Name:\t" + comm + "\nUmask:\t0022\nState:\tR (running)\nTgid:\t" + pid_text +
            "\nNgid:\t0\nPid:\t" + pid_text + "\nPPid:\t" + std::to_string(ctx_->pid) +
            "\nTracerPid:\t0\nUid:\t" + id + "\t" + id + "\t" + id + "\t" + id + "\nGid:\t" + gid +
            "\t" + gid + "\t" + gid + "\t" + gid + "\nFDSize:\t64\nGroups:\t" + groups +
            "\nNStgid:\t" + pid_text + "\nNSpid:\t" + pid_text + "\nNSpgid:\t" + pid_text +
            "\nNSsid:\t" + std::to_string(ctx_->pid) +
            "\nVmPeak:\t    5812 kB\nVmSize:\t    5812 kB\nVmLck:\t       0 kB\nVmPin:\t       0 "
            "kB\n"
            "VmHWM:\t    1024 kB\nVmRSS:\t    1024 kB\nRssAnon:\t      88 kB\nRssFile:\t     936 "
            "kB\n"
            "RssShmem:\t       0 kB\nVmData:\t     360 kB\nVmStk:\t     132 kB\nVmExe:\t      24 "
            "kB\n"
            "VmLib:\t    1840 kB\nVmPTE:\t      52 kB\nVmSwap:\t       0 kB\nHugetlbPages:\t       "
            "0 kB\n"
            "CoreDumping:\t0\nTHP_enabled:\t1\nThreads:\t1\nSigQ:\t0/7645\n"
            "SigPnd:\t0000000000000000\nShdPnd:\t0000000000000000\nSigBlk:\t0000000000000000\n"
            "SigIgn:\t0000000000000000\nSigCgt:\t0000000000000000\n"
            "CapInh:\t0000000000000000\nCapPrm:\t" +
            (id == "0" ? std::string("000001ffffffffff") : std::string("0000000000000000")) +
            "\nCapEff:\t" +
            (id == "0" ? std::string("000001ffffffffff") : std::string("0000000000000000")) +
            "\nCapBnd:\t000001ffffffffff\nCapAmb:\t0000000000000000\nNoNewPrivs:\t0\n"
            "Seccomp:\t0\nSeccomp_filters:\t0\nSpeculation_Store_Bypass:\tthread vulnerable\n"
            "SpeculationIndirectBranch:\tconditional enabled\nCpus_allowed:\t3\n"
            "Cpus_allowed_list:\t0-1\nMems_allowed:\t00000000,00000001\nMems_allowed_list:\t0\n"
            "voluntary_ctxt_switches:\t0\nnonvoluntary_ctxt_switches:\t0\n");
    std::string cmdline;
    for (const std::string& word : argv) {
        cmdline += word;
        cmdline += '\0';
    }
    ctx_->vfs.add_generated(base + "/cmdline", cmdline);
    std::string environ;
    for (const auto& [name, value] : ctx_->env) {
        environ += name;
        environ += '=';
        environ += value;
        environ += '\0';
    }
    ctx_->vfs.add_generated(base + "/environ", environ);
    const std::string exe = command_path(argv.front());
    ctx_->vfs.add_generated(base + "/exe", "", exe.empty() ? "/usr/bin/" + comm : exe);
    ctx_->vfs.add_generated(base + "/cwd", "", ctx_->cwd);
    ctx_->vfs.add_generated(base + "/root", "", "/");
    ctx_->vfs.add_generated(
        base + "/stat",
        std::format("{} ({}) R {} {} {} 34816 {} 4194304 120 0 0 0 0 0 0 0 20 0 1 0 {} "
                    "5812224 262144 18446744073709551615 0 0 0 0 0 0 0 0 0 0 0 0 17 0 0 0 0 0 0\n",
                    pid,
                    comm,
                    ctx_->pid,
                    pid,
                    ctx_->pid,
                    pid,
                    pid));
    ctx_->vfs.add_generated(
        base + "/maps",
        "00400000-0040c000 r--p 00000000 08:01 262145                     " +
            (exe.empty() ? "/usr/bin/" + comm : exe) +
            "\n7f0000000000-7f0000021000 r--p 00000000 08:01 262200                     "
            "/usr/lib/x86_64-linux-gnu/libc.so.6\n"
            "7ffd00000000-7ffd00021000 rw-p 00000000 00:00 0                          [stack]\n");
    ctx_->vfs.add_generated(base + "/cgroup",
                            "0::/user.slice/user-" + id + ".slice/session-1.scope\n");
    for (int fd = 0; fd < 3; ++fd) {
        ctx_->vfs.add_generated(base + "/fd/" + std::to_string(fd), "", "/dev/pts/0");
    }
    (void)ctx_->vfs.set_owner(base, ctx_->username, ctx_->username);
    for (const char* name : {"comm", "status", "cmdline", "environ", "stat", "maps", "cgroup"}) {
        (void)ctx_->vfs.set_owner(base + "/" + name, ctx_->username, ctx_->username);
    }
    for (const char* name : {"exe", "cwd", "root"}) {
        (void)ctx_->vfs.set_link_owner(base + "/" + name, ctx_->username, ctx_->username);
    }
    ctx_->vfs.remove_generated("/proc/self");
    ctx_->vfs.add_generated("/proc/self", "", pid_text);
}

int Interpreter::run_handler(const CommandHandler& handler,
                             const Args& argv,
                             Io& io,
                             std::size_t line) {
    // A handler does its work in one call that cannot be interrupted, so
    // what it is given and what it returns are charged to the line's budget.
    // The handlers themselves stop at a pipe's worth of output.
    std::size_t argument_bytes = 0;
    for (const auto& word : argv) {
        argument_bytes += word.size();
    }
    if (io.input) {
        ctx_->input = std::string(io.input->rest());
        io.input->pos = io.input->data.size();  // a command reads all it is given
    } else {
        ctx_->input.clear();
    }
    charge(1 + argument_bytes / 16 + ctx_->input.size() / 64);
    ctx_->output_is_terminal = ctx_->has_terminal() && io.fds[1] == terminal_;
    // A program is a fork in every persona, so it takes the next pid and
    // two in a row never share one. No pid left means no /proc entry for
    // this command; the handler still runs, as the shell has nothing else
    // to say. Only the device's /proc is built per process (BusyBox
    // applets, /proc/self a link to the pid); the Ubuntu persona keeps
    // its own /proc, which refresh_proc_self rewrites below.
    const int command_pid =
        job_pid_ != 0 ? std::exchange(job_pid_, 0) : ctx_->allocate_pid().value_or(0);
    const util::ScopedValue current_pid(ctx_->command_pid, command_pid);
    const bool device = ctx_->persona == Persona::Busybox;
    if (device && command_pid != 0) {
        telnet::add_device_command(*ctx_, argv);
    }
    const auto remove_process = [this, command_pid, device](const ShellContext*) {
        if (command_pid != 0 && command_pid != ctx_->pid) {
            ctx_->vfs.remove_generated("/proc/" + std::to_string(command_pid));
            if (device) {
                telnet::point_proc_self(*ctx_, ctx_->pid);
            } else {
                ctx_->vfs.remove_generated("/proc/self");
                ctx_->vfs.add_generated("/proc/self", "", std::to_string(ctx_->pid));
            }
        }
    };
    const std::unique_ptr<const ShellContext, decltype(remove_process)> process(ctx_,
                                                                                remove_process);
    refresh_proc_self(argv);
    CommandOutcome outcome;
    // A handler that waits (find -exec sh -c sleep) parks through the
    // same hook the sleep builtin uses, and its parked time is
    // returned to the line deadline like the builtin's.
    const auto saved_park_hook = ctx_->park_hook;
    const auto parked_before = ctx_->parked_this_line;
    if (park_hook_) {
        ctx_->park_hook = park_hook_;
    }
    try {
        outcome = handler(*ctx_, argv);
    } catch (const std::bad_alloc&) {
        // Every handler is bounded, so this is a defect, not an attack that
        // works: the session gets the error a real program would print and
        // the process carries on.
        outcome = CommandOutcome{};
        outcome.error = argv.front() + ": memory exhausted\n";
        outcome.status = 1;
    }
    ctx_->park_hook = saved_park_hook;
    if (deadline_ != std::chrono::steady_clock::time_point::max()) {
        deadline_ += ctx_->parked_this_line - parked_before;
    }
    ctx_->input.clear();
    charge(1 + outcome.output.size() / 16 + outcome.error.size() / 16);

    if (!outcome.error_first) {
        out(io, outcome.output);
    }
    std::string error = std::move(outcome.error);
    if (!ctx_->interactive && ctx_->persona == Persona::Bash && error.starts_with("bash: ")) {
        // A script's errors carry the line number.
        error.replace(0, 6, prefix(line));
    }
    err(io, error);
    if (outcome.error_first) {
        out(io, outcome.output);
    }
    for (auto& url : outcome.urls) {
        if (streams_->urls.size() < limits::kMaxUrlsPerLine) {
            streams_->urls.push_back(std::move(url));
        }
    }
    return apply_writes(outcome, argv.front(), io);
}

// NOLINTNEXTLINE(readability-function-cognitive-complexity): one write-routing pass, kept whole
int Interpreter::apply_writes(const CommandOutcome& outcome, const std::string& command, Io& io) {
    int status = outcome.status;
    for (const auto& write : outcome.writes) {
        std::string problem;
        const std::string target = ctx_->vfs.canonical(write.path, true).value_or(write.path);
        const int stream = standard_stream_of(write.path);
        if (stream == 1 || stream == 0 || write.path == "/dev/tty" || write.path == "/dev/pts/0") {
            if (!account(write.content.size())) {
                err(io, command + ": " + write.path + ": No space left on device\n");
                status = 1;
            } else if (io.fds[1] != nullptr) {
                io.fds[1]->append(write.content);
            }
            (void)account();
            continue;
        }
        if (stream == 2) {
            if (io.fds[2] != nullptr) {
                io.fds[2]->append(write.content);
            }
            continue;
        }
        if (target == "/dev/null" || target == "/dev/zero") {
            continue;
        }
        if (target == "/dev/full") {
            err(io, command + ": " + write.path + ": No space left on device\n");
            status = 1;
            continue;
        }
        if (!can_write(target)) {
            problem = "Permission denied";
        } else if (!account(write.content.size())) {
            problem = "No space left on device";
        } else {
            const bool existed = ctx_->vfs.find(target) != nullptr;
            switch (ctx_->vfs.write_file(write.path, write.content, write.append)) {
                case Vfs::WriteResult::Ok:
                    if (!existed && write.hardlink_source.empty()) {
                        stamp_created_owner(*ctx_, target);
                    }
                    if (!write.mode.empty()) {
                        (void)ctx_->vfs.set_mode(target, write.mode);
                    }
                    if (!write.hardlink_source.empty()) {
                        ctx_->vfs.share_inode(write.hardlink_source, target);
                    }
                    if (write.declared_size != 0) {
                        (void)ctx_->vfs.set_declared_size(target, write.declared_size);
                    }
                    break;
                case Vfs::WriteResult::NoParent:
                    problem = "No such file or directory";
                    break;
                case Vfs::WriteResult::IsDirectory:
                    problem = "Is a directory";
                    break;
                case Vfs::WriteResult::Limit:
                    problem = "No space left on device";
                    break;
                case Vfs::WriteResult::NotPermitted:
                    problem = "Operation not permitted";
                    break;
                case Vfs::WriteResult::Loop:
                    problem = "Too many levels of symbolic links";
                    break;
            }
        }
        (void)account();
        if (!problem.empty()) {
            std::string message = command;
            message += ": ";
            message += write.path;
            message += ": ";
            message += problem;
            message += '\n';
            err(io, message);
            status = 1;
        }
    }
    return status;
}

std::string Interpreter::command_path(std::string_view name) const {
    if (name.empty()) {
        return {};
    }
    if (name.find('/') != std::string_view::npos) {
        // What type and command -v already do for a slash name: the file it
        // names, so hash works for it too. The BusyBox binary itself is not
        // a program this shell hashes, as before.
        if (name == "/bin/busybox") {
            return {};
        }
        return slash_path(std::string(name));
    }
    static const std::set<std::string, std::less<>> kShellOnly = {
        "cd",      "export",    "set",      "unset",   "shift",    "source",  ".",        "eval",
        "exec",    "exit",      "return",   "break",   "continue", "local",   "readonly", "declare",
        "typeset", "alias",     "unalias",  "hash",    "type",     "command", "ulimit",   "umask",
        "let",     "read",      "logout",   "history", "[[",       ":",       "shopt",    "pushd",
        "popd",    "dirs",      "help",     "builtin", "enable",   "caller",  "bind",     "suspend",
        "disown",  "jobs",      "wait",     "fg",      "bg",       "trap",    "getopts",  "times",
        "mapfile", "readarray", "complete", "compgen"};
    if (kShellOnly.contains(name)) {
        return {};
    }
    static const std::set<std::string, std::less<>> kSbin = {"ifconfig",
                                                             "service",
                                                             "iptables",
                                                             "iptables-legacy",
                                                             "iptables-nft",
                                                             "reboot",
                                                             "shutdown",
                                                             "sshd",
                                                             "useradd",
                                                             "usermod",
                                                             "userdel",
                                                             "chpasswd",
                                                             "route",
                                                             "modprobe",
                                                             "sysctl",
                                                             "ip",
                                                             "ip6tables"};
    if (registry_->requires_files()) {
        return search_path(*ctx_, name);
    }
    const bool known =
        !lacks_builtin(name) && (registry_->find(name) != nullptr || is_builtin(name));
    if (!known) {
        return {};
    }
    if (ctx_->persona == Persona::Busybox) {
        return (kSbin.contains(name) ? "/sbin/" : "/bin/") + std::string(name);
    }
    if (name == "busybox" || name == "/bin/busybox") {
        return {};
    }
    return (kSbin.contains(name) ? "/usr/sbin/" : "/usr/bin/") + std::string(name);
}

int Interpreter::run_builtin_applet(Builtin builtin, Args& argv, Io& io) {
    if (!registry_->requires_files()) {
        return (this->*builtin)(argv, io);
    }
    const std::string name = argv.front();
    static const std::set<std::string, std::less<>> kNeedOperand = {"kill", "printf", "sleep"};
    const bool help = argv.size() == 2 && argv[1] == "--help" && name != "test";
    if (help || (argv.size() == 1 && kNeedOperand.contains(name))) {
        if (const auto usage = registry_->usage(name)) {
            err(io, *usage);
            return 1;
        }
    }
    const util::ScopedValue<std::string> applet(applet_name_, name);
    if (name == "pwd") {
        // The applet reads no arguments; ash's builtin takes -L and -P.
        Args bare{name};
        return (this->*builtin)(bare, io);
    }
    return (this->*builtin)(argv, io);
}

const std::set<std::string, std::less<>>& Interpreter::bin_dirs() {
    static const std::set<std::string, std::less<>> kBinDirs = {
        "/bin", "/sbin", "/usr/bin", "/usr/sbin", "/usr/local/bin", "/usr/local/sbin"};
    return kBinDirs;
}

std::string Interpreter::slash_path(const std::string& name) const {
    // What run_path would run: a command named by its directory, or a file
    // that may be executed. Either way the shell names it as it was typed.
    const std::string resolved = ctx_->resolve(name);
    const VfsNode* node = ctx_->vfs.find(resolved);
    const std::string base(basename_of(resolved));
    const bool device = registry_->requires_files();
    const bool command_file =
        device ? node != nullptr && !node->is_directory : node == nullptr || !node->is_directory;
    if (bin_dirs().contains(dirname_of(resolved)) && command_file &&
        (registry_->find(base) != nullptr || is_builtin(base) ||
         registry_->find(resolved) != nullptr)) {
        return name;
    }
    if (node == nullptr || node->is_directory) {
        return {};
    }
    const std::string& mode = node->mode;
    const bool executable =
        mode.size() >= 10 && (mode[3] == 'x' || mode[6] == 'x' || mode[9] == 'x' || mode[3] == 's');
    return executable ? name : std::string();
}

bool Interpreter::is_builtin(std::string_view name) {
    return builtins().contains(name);
}

bool Interpreter::is_busybox_binary(const std::string& resolved, const VfsNode* node) const {
    if (node == nullptr || node->is_directory) {
        return false;
    }
    // A link to the binary, or a copy of it (the same bytes).
    const VfsNode* binary = ctx_->vfs.find("/bin/busybox");
    return ctx_->vfs.canonical(resolved, true) == "/bin/busybox" ||
           (binary != nullptr && !binary->content.empty() && node->content == binary->content);
}

int Interpreter::run_path(const std::string& path, Args argv, Io& io, std::size_t line) {
    const std::string resolved = ctx_->resolve(path);
    const VfsNode* node = ctx_->vfs.find(resolved);
    const std::string_view directory = dirname_of(resolved);
    const std::string base(basename_of(resolved));

    // /usr/bin/wget and /bin/./uname are the commands themselves.
    const auto& dirs = bin_dirs();
    // On a device the file must be there. A link to the BusyBox binary, in
    // any directory, runs the applet it is named after, and a name the
    // binary was not built with gets BusyBox's own answer.
    const bool device = registry_->requires_files();
    const bool applet_link = device && is_busybox_binary(resolved, node);
    if (applet_link) {
        // BusyBox takes any name that starts with "busybox" as itself.
        if (base.starts_with("busybox")) {
            argv.front() = "busybox";
            return b_busybox(argv, io);
        }
        if (!registry_->is_applet(base)) {
            err(io, base + ": applet not found\n");
            return 127;
        }
    }
    if ((dirs.contains(directory) || applet_link) &&
        (device ? node != nullptr && !node->is_directory
                : node == nullptr || !node->is_directory) &&
        (registry_->find(base) != nullptr || is_builtin(base) ||
         registry_->find(resolved) != nullptr)) {
        // dash takes $0 as typed: "/bin/sh: 1: foo: not found".
        if (base != "sh" && base != "dash") {
            argv.front() = base;
        }
        if (const auto builtin = builtins().find(base); builtin != builtins().end()) {
            const util::ScopedValue<std::string> command(dash_command_, std::string());
            return run_builtin_applet(builtin->second, argv, io);
        }
        if (const CommandHandler* handler = registry_->find(resolved)) {
            argv.front() = resolved;
            return run_handler(*handler, argv, io, line);
        }
        return run_handler(*registry_->find(base), argv, io, line);
    }

    if (node == nullptr) {
        // ash reports every path it cannot find as "not found".
        err(io, prefix(line) + path + (ash() ? ": not found\n" : ": No such file or directory\n"));
        return 127;
    }
    if (node->is_directory) {
        err(io, prefix(line) + path + ": Is a directory\n");
        return 126;
    }
    const std::string& mode = node->mode;
    const bool executable =
        mode.size() >= 10 && (mode[3] == 'x' || mode[6] == 'x' || mode[9] == 'x' || mode[3] == 's');
    if (!executable) {
        err(io, prefix(line) + path + ": Permission denied\n");
        return 126;
    }

    // A script the attacker wrote is interpreted, with its arguments as the
    // positional parameters. A binary, or the empty placeholder a fake wget
    // leaves behind, "runs" silently and succeeds, the way a dropper that
    // forks into the background looks from the terminal.
    const std::string& content = node->content;
    const bool binary = content.find('\0') != std::string::npos || content.starts_with(
                                                                       "\x7f"
                                                                       "ELF");
    const bool foreign_interpreter =
        content.starts_with("#!") &&
        content.substr(0, content.find('\n')).find("sh") == std::string::npos;
    if (content.empty() || binary || foreign_interpreter) {
        return 0;
    }
    return run_text(content, io, Args(argv.begin() + 1, argv.end()), true, path, path);
}

int Interpreter::call_function(const ShellContext::Function& function,
                               Args argv,
                               Io& io,
                               std::size_t line) {
    if (depth_ >= limits::kMaxCallDepth) {
        err(io,
            prefix() + argv.front() + ": maximum function nesting level exceeded (" +
                std::to_string(limits::kMaxCallDepth) + ")\n");
        return 1;
    }
    ++depth_;
    ++function_depth_;
    const std::size_t saved_loops = loop_depth_;
    loop_depth_ = 0;
    locals_.emplace_back();
    function_names_.push_back(argv.front());
    publish_funcname();
    Args saved_positional = std::move(ctx_->positional);
    ctx_->positional.assign(argv.begin() + 1, argv.end());

    const auto unwind = [&] {
        ctx_->positional = std::move(saved_positional);
        auto& frame = locals_.back();
        for (auto& saved : std::ranges::reverse_view(frame)) {
            if (saved.value) {
                ctx_->vars[saved.name] = *saved.value;
            } else {
                ctx_->vars.erase(saved.name);
            }
            if (saved.array) {
                ctx_->arrays[saved.name] = std::move(*saved.array);
            } else {
                ctx_->arrays.erase(saved.name);
            }
        }
        if (!frame.empty()) {
            recount_variables();
        }
        locals_.pop_back();
        function_names_.pop_back();
        publish_funcname();
        loop_depth_ = saved_loops;
        --function_depth_;
        --depth_;
    };

    int status = 0;
    try {
        // Redirections written on the definition apply on every call,
        // inside any the call itself carries: the definition's file wins
        // over the call's, as in bash.
        if (function.redirects.empty()) {
            status = execute(*function.body, io);
        } else {
            status = with_redirects(
                function.redirects,
                io,
                [&](Io& inner) { return execute(*function.body, inner); },
                line);
        }
    } catch (const ReturnSignal& returned) {
        status = returned.status;
    } catch (...) {
        unwind();
        throw;
    }
    unwind();
    return status;
}

int Interpreter::parse_failure(const script::SyntaxError& error,
                               Io& io,
                               std::string_view name,
                               const std::optional<std::string>& arg0) {
    if (ash()) {
        if (name == "eval") {
            builtin_fatal(io, "eval", "syntax error: " + error.ash_message());
        }
        const std::string self = arg0 ? *arg0 : shell_name();
        const std::string line = name == "-c" ? "" : "line " + std::to_string(error.line()) + ": ";
        err(io, self + ": " + line + "syntax error: " + error.ash_message() + "\n");
        return 2;
    }
    if (dash()) {
        // Before any of it runs, so $0 is the one this text will have.
        const std::string self = arg0 ? *arg0 : shell_name();
        err(io,
            self + ": " + std::to_string(error.line()) + ": " + (name == "eval" ? "eval: " : "") +
                "Syntax error: " + error.dash_message() + "\n");
        if (name == "eval") {
            throw ExitSignal{2};  // a syntax error ends a dash script
        }
        return 2;
    }
    std::string where = ctx_->persona == Persona::Busybox ? "-sh: " : std::string(name) + ": ";
    if (ctx_->persona == Persona::Bash) {
        where = (name == "-c" || name == "eval" ? "bash: " + std::string(name) + ": "
                                                : std::string(name) + ": ") +
                "line 1: ";
    }
    if (error.incomplete()) {
        err(io, where + "syntax error: unexpected end of file\n");
    } else {
        err(io, where + "syntax error near unexpected token `" + error.token() + "'\n");
    }
    return 2;
}

int Interpreter::run_text(std::string_view text,
                          Io& io,
                          std::optional<Args> positional,
                          bool subshell,
                          std::string_view name,
                          std::optional<std::string> arg0) {
    if (depth_ >= limits::kMaxCallDepth) {
        err(io, prefix() + std::string(name) + ": maximum nesting level exceeded\n");
        return 1;
    }

    script::NodePtr tree;
    try {
        tree = script::parse(text, dialect_);
    } catch (const script::SyntaxError& error) {
        return parse_failure(error, io, name, arg0);
    }

    ++depth_;
    std::optional<Snapshot> saved;
    const int saved_pid = ctx_->pid;
    const int saved_parent = ctx_->parent_pid;
    const int saved_bash_pid = ctx_->bash_pid;
    if (subshell) {
        saved = snapshot();
        ctx_->traps.clear();  // a new shell starts with no trap
        // A child shell is a new process: its $$ and $BASHPID are its
        // own pid, and its $PPID is the shell that started it.
        if (const auto child = ctx_->allocate_pid()) {
            ctx_->parent_pid = saved_pid;
            ctx_->pid = *child;
            ctx_->bash_pid = *child;
        }
    }
    Args saved_positional;
    if (positional) {
        saved_positional = std::move(ctx_->positional);
        ctx_->positional = std::move(*positional);
    }
    std::string saved_arg0 = arg0_;
    const bool saved_file = ash_file_;
    if (arg0) {
        arg0_ = std::move(*arg0);
        ash_file_ = name != "-c";
    }
    const auto unwind = [&] {
        arg0_ = std::move(saved_arg0);
        ash_file_ = saved_file;
        if (positional) {
            ctx_->positional = std::move(saved_positional);
        }
        if (saved) {
            restore(std::move(*saved));
        }
        ctx_->pid = saved_pid;
        ctx_->parent_pid = saved_parent;
        ctx_->bash_pid = saved_bash_pid;
        --depth_;
    };

    int status = 0;
    try {
        status = execute(*tree, io);
    } catch (const ExitSignal& exit) {
        if (!subshell) {
            unwind();
            throw;
        }
        status = exit.status;
    } catch (const ReturnSignal& returned) {
        if (!subshell && source_depth_ == 0) {
            unwind();
            throw;
        }
        status = returned.status;
    } catch (const script::SyntaxError& error) {
        // A word the parser took that the expander cannot close. It ends
        // this shell, never the one that started it.
        if (!subshell) {
            unwind();
            throw;
        }
        status = expansion_syntax_error(error, io);
    } catch (...) {
        unwind();
        throw;
    }
    if (subshell) {
        status = run_exit_trap(io, status);
    }
    unwind();
    return status;
}

int Interpreter::run_exit_trap(Io& io, int status) {
    const auto found = ctx_->traps.find(0);
    if (found == ctx_->traps.end()) {
        return status;
    }
    // The trap runs once: clearing it first stops an exit inside it from
    // running it again.
    const std::string command = found->second;
    ctx_->traps.erase(found);
    ctx_->last_status = status;
    try {
        const auto tree = script::parse(command, dialect_);
        (void)execute(*tree, io);
    } catch (const script::SyntaxError&) {  // NOLINT(bugprone-empty-catch)
    } catch (const ExitSignal& exit) {
        return exit.status;
    } catch (const ReturnSignal&) {    // NOLINT(bugprone-empty-catch)
    } catch (const BreakSignal&) {     // NOLINT(bugprone-empty-catch)
    } catch (const ContinueSignal&) {  // NOLINT(bugprone-empty-catch)
    } catch (const AbortSignal& abort) {
        return abort.status;
    } catch (const SudoSignal&) {
        // The shell is ending; there is no prompt to resume from and
        // no line to hold. Refuse as sudo does without a terminal,
        // and clear what the attempt left pending, instead of letting
        // the signal escape and abort the daemon. The rest of the
        // trap after the sudo does not run, as after a failed sudo
        // in a trap whose remaining commands a real shell would run:
        // a declared deviation, chosen over a prompt nobody can
        // answer in order.
        ctx_->pending_sudo.clear();
        ctx_->pending_sudo_frames.clear();
        ctx_->sudo_hold_line = false;
        err(io,
            "sudo: a terminal is required to read the password; either use the -S option "
            "to read from standard input or configure an askpass helper\n");
        return status == 0 ? 1 : status;
    }
    return status;
}

int Interpreter::expansion_syntax_error(const script::SyntaxError& error, Io& io) {
    if (ash()) {
        err(io, prefix() + "syntax error: " + error.ash_message() + "\n");
    } else if (dash()) {
        err(io, prefix() + "Syntax error: " + error.dash_message() + "\n");
    } else {
        err(io, prefix() + "syntax error near unexpected token `" + error.token() + "'\n");
    }
    return 2;
}

std::string Interpreter::substitute(std::string_view script_text, Io& io) {
    if (depth_ >= limits::kMaxCallDepth) {
        return {};
    }
    std::string captured;
    Io inner = io;
    inner.fds[1] = &captured;

    int status = 0;
    Snapshot saved = snapshot();
    const util::ScopedCounter inside(subshells_);
    ++depth_;
    try {
        const auto tree = script::parse(script_text, dialect_);
        status = execute(*tree, inner);
    } catch (const script::SyntaxError& error) {
        if (dash()) {
            (void)expansion_syntax_error(error, io);
        } else {
            err(io,
                prefix() + "command substitution: line 1: syntax error near unexpected token `" +
                    error.token() + "'\n");
        }
        status = 2;
    } catch (const ExitSignal& exit) {
        status = exit.status;
    } catch (const ReturnSignal& returned) {
        status = returned.status;
    } catch (const BreakSignal&) {     // NOLINT(bugprone-empty-catch)
    } catch (const ContinueSignal&) {  // NOLINT(bugprone-empty-catch)
    } catch (...) {
        --depth_;
        restore(std::move(saved));
        throw;
    }
    --depth_;
    restore(std::move(saved));

    substitution_status_ = status;
    ctx_->last_status = status;
    captured.erase(std::remove(captured.begin(), captured.end(), '\0'), captured.end());
    while (!captured.empty() && captured.back() == '\n') {
        captured.pop_back();
    }
    return captured;
}

// --- variables ---------------------------------------------------------------

std::optional<std::string> Interpreter::special(std::string_view name) const {
    if (auto value = special_parameter(name)) {
        return value;
    }
    return shell_variable(name);
}

std::string Interpreter::option_flags() const {
    if (ctx_->persona == Persona::Busybox) {
        return ctx_->interactive ? "i" : "";
    }
    // dash running a -c text has no flags of its own to show.
    std::string flags;
    if (!dash()) {
        flags = ctx_->interactive ? "himBHs" : "hB";
    }
    if (ctx_->errexit) {
        flags += 'e';
    }
    if (ctx_->nounset) {
        flags += 'u';
    }
    if (ctx_->xtrace) {
        flags += 'x';
    }
    if (ctx_->noclobber) {
        flags += 'C';
    }
    return flags;
}

std::string Interpreter::shell_name() const {
    if (!arg0_.empty()) {
        return arg0_;
    }
    if (ctx_->persona == Persona::Busybox) {
        return "-sh";
    }
    return ctx_->interactive ? "-bash" : "bash";
}

std::optional<std::string> Interpreter::special_parameter(std::string_view name) const {
    if (name == "?") {
        return std::to_string(ctx_->last_status);
    }
    if (name == "$") {
        return std::to_string(ctx_->pid);
    }
    if (name == "!") {
        return ctx_->last_background_pid > 0 ? std::to_string(ctx_->last_background_pid)
                                             : std::string();
    }
    if (name == "#") {
        return std::to_string(ctx_->positional.size());
    }
    if (name == "0") {
        return shell_name();
    }
    if (name == "-") {
        return option_flags();
    }
    if (name == "@" || name == "*") {
        std::string joined;
        for (std::size_t i = 0; i < ctx_->positional.size(); ++i) {
            if (i > 0) {
                joined += ' ';
            }
            joined += ctx_->positional[i];
        }
        return joined;
    }
    if (all_digits(name)) {
        const std::size_t index =
            name.size() > 6 ? std::size_t{1} << 30U : std::stoul(std::string(name));
        if (index >= 1 && index <= ctx_->positional.size()) {
            return ctx_->positional[index - 1];
        }
    }
    return std::nullopt;
}

std::optional<std::string> Interpreter::shell_variable(std::string_view name) const {
    if (name == "LINENO" && ash()) {  // counted as ash counts the lines of its errors
        return std::to_string(arg0_.empty() || ash_file_ || line_ == 0 ? line_ : line_ - 1);
    }
    if (name == "LINENO" && !dash()) {  // dash's -c text has none
        return std::to_string(line_);
    }
    if (name == "BASHPID" && !dash()) {
        return std::to_string(ctx_->bash_pid != 0 ? ctx_->bash_pid : ctx_->pid);
    }
    if (name == "PPID") {
        // The login shell's parent is the session's parent_pid (telnetd
        // on the camera, sshd on the host), and a child shell's parent
        // is the shell that started it: run_text sets parent_pid to
        // that shell when it allocates the child's own pid.
        return std::to_string(ctx_->parent_pid);
    }
    if (dash()) {
        return std::nullopt;  // dash sets none of bash's own variables
    }
    if (name == "UID" || name == "EUID") {
        return std::to_string(identity_of(*ctx_).uid);
    }
    if (ctx_->persona != Persona::Bash) {
        return std::nullopt;
    }
    if (name == "FUNCNAME") {
        if (function_names_.empty()) {
            return std::nullopt;
        }
        return function_names_.back();
    }
    if (name == "HOSTNAME") {
        return ctx_->hostname;
    }
    static const std::map<std::string, std::string, std::less<>> kBash = {
        {"BASH_VERSION", "5.1.16(1)-release"},
        {"BASH", "/usr/bin/bash"},
        {"SHLVL", "1"},
        {"HOSTTYPE", "x86_64"},
        {"MACHTYPE", "x86_64-pc-linux-gnu"},
        {"OSTYPE", "linux-gnu"},
    };
    if (const auto found = kBash.find(name); found != kBash.end()) {
        return found->second;
    }
    return std::nullopt;
}

std::optional<std::string> Interpreter::get_var(std::string_view name) const {
    std::string key(name);
    // A name reference reads the variable it names, one level deep.
    if (const auto attribute = ctx_->var_attributes.find(key);
        attribute != ctx_->var_attributes.end() && attribute->second == 'n') {
        if (const auto target = ctx_->vars.find(key); target != ctx_->vars.end() &&
                                                      script::is_name(target->second) &&
                                                      target->second != key) {
            key = target->second;
            name = key;
        }
    }
    if (const auto var = ctx_->vars.find(key); var != ctx_->vars.end()) {
        return var->second;
    }
    if (const auto env = ctx_->env.find(key); env != ctx_->env.end()) {
        return env->second;
    }
    // $name of an array is its element 0, or key "0" of an associative one.
    if (const auto* array = find_array(key)) {
        if (array->associative) {
            const auto found = array->keyed.find("0");
            return found == array->keyed.end() ? std::nullopt
                                               : std::optional<std::string>(found->second.first);
        }
        const auto found = array->indexed.find(0);
        return found == array->indexed.end() ? std::nullopt
                                             : std::optional<std::string>(found->second);
    }
    if (name == "RANDOM" && !plain_dash()) {
        // Every read advances the session's generator, as in bash: two
        // $RANDOM in one line give two numbers from 0 to 32767.
        ctx_->random_state = ctx_->random_state * 1103515245U + 12345U;
        return std::to_string((ctx_->random_state >> 16U) & 0x7FFFU);
    }
    return special(name);
}

bool Interpreter::set_var(const std::string& given, std::string value, Io& io) {
    // ${a[1]:=x} and ((a[2]=7)) assign one element.
    if (!dash() && given.ends_with(']')) {
        if (const auto element = split_subscript(given)) {
            return assign_element(element->first, element->second, std::move(value), false, io);
        }
    }
    std::string name = given;
    if (const auto attribute = ctx_->var_attributes.find(given);
        attribute != ctx_->var_attributes.end()) {
        switch (attribute->second) {
            case 'n':
                // Assigning through a reference assigns what it names; the
                // reference itself is set once, by declare -n.
                if (!naming_reference_) {
                    if (const auto target = ctx_->vars.find(given);
                        target != ctx_->vars.end() && script::is_name(target->second) &&
                        target->second != given) {
                        name = target->second;
                    }
                }
                break;
            case 'i':
                value = std::to_string(arithmetic(value, io));
                break;
            case 'l':
                std::ranges::transform(value, value.begin(), [](unsigned char c) {
                    return static_cast<char>(std::tolower(c));
                });
                break;
            case 'u':
                std::ranges::transform(value, value.begin(), [](unsigned char c) {
                    return static_cast<char>(std::toupper(c));
                });
                break;
            default:
                break;
        }
    }
    if (ctx_->readonly.contains(name)) {
        if (ash()) {
            dash_fatal(io, name + ": is read only");
        }
        err(io, prefix() + name + ": readonly variable\n");
        return false;
    }
    if (const auto array = ctx_->arrays.find(name); array != ctx_->arrays.end()) {
        return store_element(name, array->second, "0", std::move(value), io);
    }
    auto* table = ctx_->env.contains(name) ? &ctx_->env : &ctx_->vars;
    const auto existing = table->find(name);
    const std::size_t old_size = existing == table->end() ? 0 : existing->second.size();
    if (existing == table->end() &&
        ctx_->env.size() + ctx_->vars.size() >= limits::kMaxShellVariables) {
        err(io, prefix() + name + ": cannot create variable\n");
        return false;
    }
    const std::size_t before = ctx_->variable_bytes;
    const std::size_t after = before - std::min(before, old_size) + value.size();
    if (after > limits::kMaxVariableBytes) {
        err(io, prefix() + "xmalloc: cannot allocate " + std::to_string(value.size()) + " bytes\n");
        return false;
    }
    ctx_->variable_bytes = after;
    if (!account()) {
        ctx_->variable_bytes = before;
        err(io, prefix() + "xmalloc: cannot allocate " + std::to_string(value.size()) + " bytes\n");
        return false;
    }
    charge(1 + value.size() / 64);
    if (name == "RANDOM") {
        // Assigning RANDOM seeds the generator, as it does in bash.
        ctx_->random_state = static_cast<std::uint32_t>(std::hash<std::string>{}(value)) | 1U;
    }
    (*table)[name] = std::move(value);
    return true;
}

void Interpreter::unset_var(const std::string& name) {
    ctx_->var_attributes.erase(name);
    if (const auto var = ctx_->vars.find(name); var != ctx_->vars.end()) {
        ctx_->variable_bytes -= std::min(ctx_->variable_bytes, var->second.size());
        ctx_->vars.erase(var);
    }
    if (const auto env = ctx_->env.find(name); env != ctx_->env.end()) {
        ctx_->variable_bytes -= std::min(ctx_->variable_bytes, env->second.size());
        ctx_->env.erase(env);
    }
    if (ctx_->arrays.erase(name) != 0) {
        recount_variables();
        return;
    }
    (void)account();
}

void Interpreter::recount_variables() {
    std::size_t total = 0;
    for (const auto& [name, value] : ctx_->env) {
        total += value.size();
    }
    for (const auto& [name, value] : ctx_->vars) {
        total += value.size();
    }
    total += array_bytes();
    ctx_->variable_bytes = total;
    (void)account();
}

bool Interpreter::account(std::size_t extra) {
    std::size_t functions = 0;
    for (const auto& [name, function] : ctx_->functions) {
        functions += function.nodes;
    }
    std::size_t aliases = 0;
    for (const auto& [name, value] : ctx_->aliases) {
        aliases += name.size() + value.size();
    }
    const std::size_t target = ctx_->variable_bytes + functions * sizeof(Node) + aliases +
                               ctx_->vfs.written_bytes() + extra;
    return ctx_->memory.resize(target);
}

Interpreter::Snapshot Interpreter::snapshot() {
    // Copying the variables costs work in proportion to their size, so a
    // loop of subshells over a large environment spends the budget.
    charge(1 + ctx_->variable_bytes / 64 + ctx_->functions.size());
    Snapshot saved;
    saved.env = ctx_->env;
    saved.vars = ctx_->vars;
    saved.arrays = ctx_->arrays;
    saved.positional = ctx_->positional;
    saved.functions = ctx_->functions;
    saved.aliases = ctx_->aliases;
    saved.readonly = ctx_->readonly;
    saved.cwd = ctx_->cwd;
    saved.errexit = ctx_->errexit;
    saved.nounset = ctx_->nounset;
    saved.noglob = ctx_->noglob;
    saved.xtrace = ctx_->xtrace;
    saved.pipefail = ctx_->pipefail;
    saved.noclobber = ctx_->noclobber;
    saved.braceexpand = ctx_->braceexpand;
    saved.nullglob = ctx_->nullglob;
    saved.globstar = ctx_->globstar;
    saved.dotglob = ctx_->dotglob;
    saved.failglob = ctx_->failglob;
    saved.background_jobs = ctx_->background_jobs;
    saved.next_job_id = ctx_->next_job_id;
    saved.last_background_pid = ctx_->last_background_pid;
    saved.file_mask = ctx_->file_mask;
    saved.resource_limits = ctx_->resource_limits;
    saved.exit_requested = ctx_->exit_requested;
    saved.traps = ctx_->traps;
    saved.pipe_status = pipe_status_;
    saved.exec_fds = ctx_->exec_fds;
    return saved;
}

void Interpreter::restore(Snapshot saved) {
    pipe_status_ = std::move(saved.pipe_status);
    ctx_->env = std::move(saved.env);
    ctx_->vars = std::move(saved.vars);
    ctx_->arrays = std::move(saved.arrays);
    ctx_->positional = std::move(saved.positional);
    ctx_->functions = std::move(saved.functions);
    ctx_->aliases = std::move(saved.aliases);
    ctx_->readonly = std::move(saved.readonly);
    ctx_->cwd = std::move(saved.cwd);
    ctx_->errexit = saved.errexit;
    ctx_->nounset = saved.nounset;
    ctx_->noglob = saved.noglob;
    ctx_->xtrace = saved.xtrace;
    ctx_->pipefail = saved.pipefail;
    ctx_->noclobber = saved.noclobber;
    ctx_->braceexpand = saved.braceexpand;
    ctx_->nullglob = saved.nullglob;
    ctx_->globstar = saved.globstar;
    ctx_->dotglob = saved.dotglob;
    ctx_->failglob = saved.failglob;
    ctx_->background_jobs = std::move(saved.background_jobs);
    ctx_->next_job_id = saved.next_job_id;
    ctx_->last_background_pid = saved.last_background_pid;
    ctx_->file_mask = saved.file_mask;
    ctx_->resource_limits = saved.resource_limits;
    ctx_->exit_requested = saved.exit_requested;
    recount_variables();
    ctx_->traps = std::move(saved.traps);
    ctx_->exec_fds = std::move(saved.exec_fds);
}

// --- expansion -----------------------------------------------------------------

std::string Interpreter::ash_arithmetic_reason(std::string_view message) {
    if (message.find("division by 0") != std::string_view::npos) {
        return "divide by zero";
    }
    if (message.find("expected for conditional expression") != std::string_view::npos) {
        return "malformed ?: operator";
    }
    return "arithmetic syntax error";
}

std::int64_t Interpreter::arithmetic(std::string_view expression, Io& io) {
    ArithmeticHooks hooks;
    hooks.get = [this, &io](std::string_view name) {
        // a[i+1] in an expression reads one element.
        if (!dash() && name.ends_with(']')) {
            if (const auto element = split_subscript(name)) {
                return element_value(element->first, element->second, io).value_or("");
            }
        }
        return get_var(name).value_or("");
    };
    hooks.set = [this, &io](std::string_view name, std::string value) {
        (void)set_var(std::string(name), std::move(value), io);
    };
    hooks.charge = [this](std::size_t units) {
        charge(units);
        return true;
    };
    // ash counts the bash way, with ++, ** and the comma, and only words
    // its errors differently.
    hooks.posix = plain_dash();
    try {
        return evaluate_arithmetic(expression, hooks);
    } catch (const ArithmeticError& error) {
        if (ash()) {
            if (dash_command_ == "let") {
                err(io, prefix() + ash_arithmetic_reason(error.what()) + "\n");
                throw AbortSignal{2};
            }
            dash_fatal(io, ash_arithmetic_reason(error.what()));
        }
        if (dash() && !error.posix_reason().empty()) {
            dash_fatal(io,
                       error.whole() ? error.posix_reason()
                                     : "arithmetic expression: " + error.posix_reason() + ": \"" +
                                           error.expression() + "\"");
        }
        err(io, prefix() + error.what() + "\n");
        throw AbortSignal{1};
    }
}

std::string Interpreter::expand_arithmetic_text(std::string_view expression, Io& io) {
    Builder built(*this);
    expand_into(expression, io, built, false, false);
    return strip_marks(built.text, built.mask);
}

void Interpreter::expand_brace_word(const std::string& word,
                                    std::vector<std::string>& out,
                                    std::size_t depth) {
    charge(1);
    if (depth > 32 || out.size() >= limits::kMaxFields) {
        out.push_back(word);
        return;
    }
    for (std::size_t open = 0; open < word.size();) {
        if (word[open] != '{') {
            open = skip_brace_unit(word, open);
            continue;
        }
        const auto match = match_brace(word, open);
        if (!match) {
            break;
        }
        std::optional<std::vector<std::string>> items;
        if (!match->commas.empty()) {
            items = std::vector<std::string>();
            std::size_t start = open + 1;
            for (const std::size_t comma : match->commas) {
                items->push_back(word.substr(start, comma - start));
                start = comma + 1;
            }
            items->push_back(word.substr(start, match->close - start));
        } else {
            items = brace_sequence(word.substr(open + 1, match->close - open - 1));
        }
        if (!items) {
            ++open;  // not an expansion: the brace is a literal
            continue;
        }
        charge(items->size());
        const std::string head = word.substr(0, open);
        const std::string tail = word.substr(match->close + 1);
        for (const auto& item : *items) {
            if (out.size() >= limits::kMaxFields) {
                return;
            }
            std::string next = head;
            next += item;
            next += tail;
            expand_brace_word(next, out, depth + 1);
        }
        return;
    }
    out.push_back(word);
}

Interpreter::Args Interpreter::expand_words(const std::vector<std::string>& raw_words,
                                            Io& io,
                                            bool split_and_glob) {
    // Brace expansion comes first and works on the raw text, so a{b,c} is two
    // words before any $ is looked at.
    std::vector<std::string> raw;
    for (const auto& word : raw_words) {
        if (word.find('{') == std::string::npos || !script::split_assignment(word).name.empty() ||
            !ctx_->braceexpand.value_or(!dash())) {
            raw.push_back(word);
        } else {
            expand_brace_word(word, raw, 0);
        }
        if (raw.size() >= limits::kMaxFields) {
            break;
        }
    }
    Args fields;
    // export, local, readonly and declare take NAME=value words as
    // assignments: no field splitting, so `export X=$Y` keeps spaces in $Y.
    bool declaration = false;
    for (std::size_t i = 0; i < raw.size(); ++i) {
        const std::string& word = raw[i];
        // declare a=(list): the list goes to declare as written, marked
        // with a NUL that no expanded word can hold.
        if (declaration && !dash()) {
            if (const auto assignment = script::split_assignment(word);
                !assignment.name.empty() && assignment.value.starts_with('(') &&
                assignment.value.ends_with(')')) {
                fields.push_back(std::string(1, '\0') + word);
                continue;
            }
        }
        Builder built(*this);
        const bool assignment_word = declaration && !script::split_assignment(word).name.empty();
        expand_into(word, io, built, false, assignment_word);
        if (assignment_word || !split_and_glob) {
            fields.push_back(strip_marks(built.text, built.mask));
        } else {
            for (auto& field : split_fields(built, io)) {
                fields.push_back(std::move(field));
            }
        }
        if (fields.size() > limits::kMaxFields) {
            fields.resize(limits::kMaxFields);
            break;
        }
        if (i == 0 && !fields.empty()) {
            const std::string& name = fields.front();
            declaration = name == "export" || name == "local" || name == "readonly" ||
                          name == "declare" || name == "typeset";
        }
    }
    return fields;
}

std::string Interpreter::expand_single(std::string_view raw, Io& io, bool assignment) {
    Builder built(*this);
    expand_into(raw, io, built, false, assignment);
    return strip_marks(built.text, built.mask);
}

Pattern Interpreter::expand_pattern(std::string_view raw, Io& io) {
    Builder built(*this);
    expand_into(raw, io, built, false, false);
    Pattern pattern;
    for (std::size_t i = 0; i < built.text.size(); ++i) {
        if (built.mask[i] == 'Z' || built.mask[i] == 'B') {
            continue;
        }
        pattern.text.push_back(built.text[i]);
        pattern.literal.push_back(built.mask[i] == 'q');
    }
    pattern.multibyte = !dash();
    return pattern;
}

std::string Interpreter::expand_here(std::string_view body, Io& io) {
    Builder built(*this);
    std::size_t i = 0;
    while (i < body.size()) {
        charge(1);
        const char c = body[i];
        if (c == '\\' && i + 1 < body.size()) {
            const char next = body[i + 1];
            if (next == '\n') {
                i += 2;
                continue;
            }
            if (next == '$' || next == '`' || next == '\\') {
                built.add(std::string_view(&body[i + 1], 1), 'q');
                i += 2;
                continue;
            }
        }
        if (c == '$') {
            i = expand_dollar(body, i, io, built, true);
            continue;
        }
        if (c == '`') {
            i = expand_backtick(body, i, io, built, true);
            continue;
        }
        built.add(std::string_view(&body[i], 1), 'q');
        ++i;
    }
    return strip_marks(built.text, built.mask);
}

std::size_t Interpreter::expand_tilde(std::string_view raw,
                                      std::size_t from,
                                      Builder& out,
                                      bool assignment) {
    std::size_t end = from + 1;
    while (end < raw.size() && raw[end] != '/' && (!assignment || raw[end] != ':')) {
        const char c = raw[end];
        if (c == '\'' || c == '"' || c == '\\' || c == '$' || c == '`') {
            return from;  // a quoted tilde prefix is not expanded
        }
        ++end;
    }
    const std::string user(raw.substr(from + 1, end - from - 1));
    std::string home;
    if (user.empty()) {
        home = get_var("HOME").value_or(ctx_->home());
    } else if (user == "root") {
        home = "/root";
    } else if (ctx_->vfs.is_directory("/home/" + user)) {
        home = "/home/" + user;
    } else {
        return from;
    }
    out.add(home, 'q');
    return end;
}

std::size_t Interpreter::expand_quoted_char(std::string_view raw,
                                            std::size_t i,
                                            Io& io,
                                            Builder& out) {
    const char c = raw[i];
    if (c == '\\' && i + 1 < raw.size()) {
        // Inside double quotes a backslash escapes only $ ` " \ and newline.
        const char next = raw[i + 1];
        if (next == '\n') {
            return i + 2;
        }
        if (next == '$' || next == '`' || next == '"' || next == '\\') {
            out.add(raw.substr(i + 1, 1), 'q');
            return i + 2;
        }
        out.add("\\", 'q');
        return i + 1;
    }
    if (c == '$') {
        return expand_dollar(raw, i, io, out, true);
    }
    if (c == '`') {
        return expand_backtick(raw, i, io, out, true);
    }
    out.add(raw.substr(i, 1), 'q');
    return i + 1;
}

std::size_t Interpreter::expand_unquoted_char(
    std::string_view raw, std::size_t i, Io& io, Builder& out, bool assignment) {
    switch (raw[i]) {
        case '\\':
            if (i + 1 >= raw.size()) {
                out.add("\\", 'l');
                return i + 1;
            }
            if (raw[i + 1] != '\n') {
                out.add(raw.substr(i + 1, 1), 'q');
            }
            return i + 2;
        case '\'': {
            const auto close = raw.find('\'', i + 1);
            const std::size_t end = close == std::string_view::npos ? raw.size() : close;
            out.add(raw.substr(i + 1, end - i - 1), 'q');
            out.mark('Z');
            return end + 1;
        }
        case '"': {
            const std::size_t end = script::skip_unit(raw, i, dialect_);
            const std::string_view inner = raw.substr(i + 1, end - i - 2);
            // "$@" with no positional parameters is no field at all.
            const bool empty_at = (inner == "$@" || inner == "${@}") && ctx_->positional.empty();
            expand_into(inner, io, out, true, false);
            if (!empty_at) {
                out.mark('Z');
            }
            return end;
        }
        case '$':
            return expand_dollar(raw, i, io, out, false);
        case '`':
            return expand_backtick(raw, i, io, out, false);
        case ':':
            out.add(":", 'l');
            if (assignment && i + 1 < raw.size() && raw[i + 1] == '~') {
                return expand_tilde(raw, i + 1, out, assignment);
            }
            return i + 1;
        default:
            out.add(raw.substr(i, 1), 'l');
            return i + 1;
    }
}

void Interpreter::expand_into(
    std::string_view raw, Io& io, Builder& out, bool quoted, bool assignment) {
    std::size_t i = 0;
    if (!quoted && !raw.empty() && raw.front() == '~') {
        i = expand_tilde(raw, 0, out, assignment);
    }
    while (i < raw.size()) {
        charge(1);
        i = quoted ? expand_quoted_char(raw, i, io, out)
                   : expand_unquoted_char(raw, i, io, out, assignment);
    }
}

std::size_t Interpreter::expand_paren(
    std::string_view raw, std::size_t at, Io& io, Builder& out, char kind) {
    const std::size_t end = script::skip_unit(raw, at, dialect_);
    if (at + 2 < raw.size() && raw[at + 2] == '(' && end >= at + 5 && raw[end - 2] == ')') {
        // $((expression))
        const std::string_view expression = raw.substr(at + 3, end - 2 - (at + 3));
        out.add(std::to_string(arithmetic(expand_arithmetic_text(expression, io), io)), kind);
        return end;
    }
    out.add(substitute(raw.substr(at + 2, end - 1 - (at + 2)), io), kind);
    return end;
}

std::optional<std::size_t> Interpreter::expand_old_arithmetic(
    std::string_view raw, std::size_t at, Io& io, Builder& out, char kind) {
    // $[expression], the arithmetic form older than $((...)).
    std::size_t depth = 0;
    for (std::size_t end = at + 2; end < raw.size(); ++end) {
        if (raw[end] == '[') {
            ++depth;
        } else if (raw[end] == ']' && depth > 0) {
            --depth;
        } else if (raw[end] == ']') {
            const std::string_view expression = raw.substr(at + 2, end - at - 2);
            out.add(std::to_string(arithmetic(expand_arithmetic_text(expression, io), io)), kind);
            return end + 1;
        }
    }
    return std::nullopt;
}

std::size_t Interpreter::expand_dollar(
    std::string_view raw, std::size_t at, Io& io, Builder& out, bool quoted) {
    const char kind = quoted ? 'q' : 'e';
    if (at + 1 >= raw.size()) {
        out.add("$", quoted ? 'q' : 'l');
        return at + 1;
    }
    const char next = raw[at + 1];
    if (next == '(') {
        return expand_paren(raw, at, io, out, kind);
    }
    if (next == '[') {
        if (const auto end = expand_old_arithmetic(raw, at, io, out, kind)) {
            return *end;
        }
    }
    if (next == '{') {
        const std::size_t end = script::skip_unit(raw, at, dialect_);
        expand_braces(raw.substr(at + 2, end - 1 - (at + 2)), io, out, quoted);
        return end;
    }
    if (!quoted && ((next == '"' && dash()) || (next == '\'' && plain_dash()))) {
        // dash has neither $'...' nor $"...", ash only the first: the $ is literal.
        out.add("$", 'l');
        return at + 1;
    }
    if (next == '\'' && !quoted) {
        const std::size_t end = script::skip_unit(raw, at, dialect_);
        out.add(decode_escapes(raw.substr(at + 2, end - 1 - (at + 2)), EscapeStyle::AnsiC).text,
                'q');
        out.mark('Z');
        return end;
    }
    if (next == '"' && !quoted) {
        const std::size_t end = script::skip_unit(raw, at + 1, dialect_);
        expand_into(raw.substr(at + 2, end - at - 3), io, out, true, false);
        out.mark('Z');
        return end;
    }
    if (std::string_view("?$!#@*-0123456789").find(next) != std::string_view::npos) {
        expand_parameter(raw.substr(at + 1, 1), io, out, quoted);
        return at + 2;
    }
    if (is_name_start(next)) {
        std::size_t end = at + 1;
        while (end < raw.size() && is_name_char(raw[end])) {
            ++end;
        }
        expand_parameter(raw.substr(at + 1, end - at - 1), io, out, quoted);
        return end;
    }
    out.add("$", quoted ? 'q' : 'l');
    return at + 1;
}

std::size_t Interpreter::expand_backtick(
    std::string_view raw, std::size_t at, Io& io, Builder& out, bool quoted) {
    const std::size_t end = script::skip_unit(raw, at, dialect_);
    std::string inner;
    for (std::size_t i = at + 1; i + 1 < end; ++i) {
        if (raw[i] == '\\' && i + 2 < end &&
            (raw[i + 1] == '$' || raw[i + 1] == '`' || raw[i + 1] == '\\')) {
            inner.push_back(raw[++i]);
            continue;
        }
        inner.push_back(raw[i]);
    }
    out.add(substitute(inner, io), quoted ? 'q' : 'e');
    return end;
}

void Interpreter::expand_parameter(std::string_view name, Io& io, Builder& out, bool quoted) {
    if (name == "@" || (name == "*" && !quoted)) {
        for (std::size_t i = 0; i < ctx_->positional.size(); ++i) {
            if (i > 0) {
                out.mark('B');
            }
            out.add(ctx_->positional[i], quoted ? 'q' : 'e');
        }
        return;
    }
    if (name == "*") {
        const auto ifs = get_var("IFS");
        // The first character of IFS joins the fields; unset IFS means a
        // space, and an empty one joins them with nothing.
        std::string separator = " ";
        if (ifs) {
            separator = ifs->substr(0, 1);
        }
        std::string joined;
        for (std::size_t i = 0; i < ctx_->positional.size(); ++i) {
            if (i > 0) {
                joined += separator;
            }
            joined += ctx_->positional[i];
        }
        out.add(joined, 'q');
        return;
    }
    const auto value = get_var(name);
    if (!value && ctx_->nounset) {
        unbound(name, io);
    }
    out.add(value.value_or(""), quoted ? 'q' : 'e');
}

void Interpreter::unbound(std::string_view name, Io& io) {
    if (dash()) {
        dash_fatal(io, std::string(name) + ": parameter not set");
    }
    err(io, prefix() + std::string(name) + ": unbound variable\n");
    throw AbortSignal{expansion_failure()};
}

void Interpreter::bad_substitution(std::string_view inner, Io& io) {
    if (ash()) {
        dash_fatal(io, "syntax error: bad substitution");
    }
    if (dash()) {
        dash_fatal(io, "Bad substitution");
    }
    err(io, prefix() + "${" + std::string(inner) + "}: bad substitution\n");
    throw AbortSignal{1};
}

bool Interpreter::brace_length(std::string_view inner, Io& io, Builder& out, char kind) {
    if (inner.size() < 2 || inner.front() != '#') {
        return false;
    }
    const std::string_view name = inner.substr(1);
    if (name == "@" || name == "*") {
        out.add(std::to_string(ctx_->positional.size()), kind);
        return true;
    }
    // ${#a[@]} counts the elements, ${#a[i]} measures one.
    if (!dash()) {
        if (const auto element = split_subscript(name)) {
            if (element->second == "@" || element->second == "*") {
                out.add(std::to_string(array_values(element->first).size()), kind);
            } else {
                out.add(std::to_string(
                            element_value(element->first, element->second, io).value_or("").size()),
                        kind);
            }
            return true;
        }
    }
    if (!script::is_name(name) && !all_digits(name) &&
        std::string_view("?$!#-").find(name) == std::string_view::npos) {
        bad_substitution(inner, io);
    }
    out.add(std::to_string(get_var(name).value_or("").size()), kind);
    return true;
}

namespace {

/// Where the parameter name at the start of a ${...} body ends: a variable
/// name, a positional number or one special character. Zero when there is
/// none.
std::size_t parameter_name_end(std::string_view inner) {
    std::size_t end = 0;
    if (is_name_start(inner.front())) {
        while (end < inner.size() && is_name_char(inner[end])) {
            ++end;
        }
    } else if (inner.front() >= '0' && inner.front() <= '9') {
        while (end < inner.size() && inner[end] >= '0' && inner[end] <= '9') {
            ++end;
        }
    } else if (std::string_view("?$!#@*-").find(inner.front()) != std::string_view::npos) {
        end = 1;
    }
    return end;
}

/// ${name^^} ${name,,} ${name^} ${name,}
std::optional<std::string> change_case(const std::string& current, std::string_view rest) {
    if (rest != "^^" && rest != ",," && rest != "^" && rest != ",") {
        return std::nullopt;
    }
    std::string result = current;
    const bool upper = rest.front() == '^';
    const std::size_t count =
        rest.size() == 2 ? result.size() : std::min<std::size_t>(1, result.size());
    for (std::size_t k = 0; k < count; ++k) {
        const auto c = static_cast<unsigned char>(result[k]);
        result[k] = static_cast<char>(upper ? std::toupper(c) : std::tolower(c));
    }
    return result;
}

/// Where the pattern of ${name/pattern/string} ends: the first slash that is
/// not escaped.
std::size_t replacement_split(std::string_view spec) {
    for (std::size_t k = 0; k < spec.size(); ++k) {
        if (spec[k] == '\\') {
            ++k;
        } else if (spec[k] == '/') {
            return k;
        }
    }
    return std::string_view::npos;
}

}  // namespace

void Interpreter::brace_default(std::string_view op,
                                std::string_view word,
                                const std::string& name,
                                const std::optional<std::string>& value,
                                Io& io,
                                Builder& out,
                                bool quoted) {
    const char kind = quoted ? 'q' : 'e';
    const bool unset_or_null = op.front() == ':' ? (!value || value->empty()) : !value;
    switch (op.back()) {
        case '-':
            if (unset_or_null) {
                expand_into(word, io, out, quoted, false);
            } else {
                out.add(value.value_or(""), kind);
            }
            return;
        case '=':
            if (unset_or_null) {
                const std::string assigned = expand_single(word, io);
                (void)set_var(name, assigned, io);
                out.add(assigned, kind);
            } else {
                out.add(value.value_or(""), kind);
            }
            return;
        case '+':
            if (!unset_or_null) {
                expand_into(word, io, out, quoted, false);
            }
            return;
        default:
            if (unset_or_null) {
                const std::string message = expand_single(word, io);
                if (dash()) {
                    const std::string fallback =
                        op.front() == ':' ? "parameter not set or null" : "parameter not set";
                    dash_fatal(io, name + ": " + (message.empty() ? fallback : message));
                }
                err(io,
                    prefix() + name + ": " +
                        (message.empty() ? std::string("parameter null or not set") : message) +
                        "\n");
                throw AbortSignal{expansion_failure()};
            }
            out.add(value.value_or(""), kind);
    }
}

std::string Interpreter::trim_pattern(const std::string& current, std::string_view rest, Io& io) {
    // ${name#pattern} ${name##pattern} ${name%pattern} ${name%%pattern}
    const Charge budget = [this](std::size_t units) {
        charge(units);
        return true;
    };
    const bool longest = rest.size() > 1 && rest[1] == rest[0];
    const Pattern pattern = expand_pattern(rest.substr(longest ? 2 : 1), io);
    const bool prefix_side = rest.front() == '#';
    const std::size_t n = current.size();
    for (std::size_t k = 0; k <= n; ++k) {
        const std::size_t length = longest ? n - k : k;
        const std::string_view candidate = prefix_side
                                               ? std::string_view(current).substr(0, length)
                                               : std::string_view(current).substr(n - length);
        if (pattern_match(pattern, candidate, budget)) {
            return prefix_side ? current.substr(length) : current.substr(0, n - length);
        }
    }
    return current;
}

std::size_t Interpreter::longest_match_at(const std::string& current,
                                          std::size_t k,
                                          const Pattern& pattern,
                                          bool to_end) {
    const Charge budget = [this](std::size_t units) {
        charge(units);
        return true;
    };
    for (std::size_t length = current.size() - k + 1; length-- > 0;) {
        if (to_end && k + length != current.size()) {
            continue;
        }
        if (pattern_match(pattern, std::string_view(current).substr(k, length), budget)) {
            return length;
        }
    }
    return std::string::npos;
}

std::string Interpreter::replace_pattern(const std::string& current,
                                         std::string_view spec,
                                         Io& io) {
    // ${name/pattern/string} and its //, /# and /% forms.
    char mode = 0;
    if (!spec.empty() && (spec.front() == '/' || spec.front() == '#' || spec.front() == '%')) {
        mode = spec.front();
        spec.remove_prefix(1);
    }
    const std::size_t split = replacement_split(spec);
    const Pattern pattern = expand_pattern(spec.substr(0, split), io);
    const std::string replacement =
        split == std::string_view::npos ? std::string() : expand_single(spec.substr(split + 1), io);

    std::string result;
    bool replaced = false;
    for (std::size_t k = 0; k <= current.size();) {
        if ((replaced && mode != '/') || (mode == '#' && k > 0)) {
            result += current.substr(k);
            break;
        }
        const std::size_t length = longest_match_at(current, k, pattern, mode == '%');
        if (length != std::string::npos && (length != 0 || !pattern.text.empty())) {
            result += replacement;
            replaced = true;
            if (length == 0 && k < current.size()) {
                result.push_back(current[k]);
            }
            k += length == 0 ? 1 : length;
            continue;
        }
        if (k < current.size()) {
            result.push_back(current[k]);
        }
        ++k;
    }
    return result;
}

void Interpreter::substring(
    const std::string& current, std::string_view spec, Io& io, Builder& out, char kind) {
    // ${name:offset} and ${name:offset:length}
    const auto second = spec.find(':');
    const auto length_total = static_cast<std::int64_t>(current.size());
    std::int64_t offset = arithmetic(expand_arithmetic_text(spec.substr(0, second), io), io);
    if (offset < 0) {
        offset += length_total;  // counted from the end; past the start is nothing
        if (offset < 0) {
            return;
        }
    }
    if (offset >= length_total) {
        return;
    }
    std::int64_t length = length_total - offset;
    if (second != std::string_view::npos) {
        length = arithmetic(expand_arithmetic_text(spec.substr(second + 1), io), io);
        if (length < 0) {
            // A negative length counts back from the end.
            const std::int64_t end = length_total + length;
            if (end < offset) {
                err(io, prefix() + std::to_string(length) + ": substring expression < 0\n");
                throw AbortSignal{1};
            }
            length = end - offset;
        }
    }
    length = std::min(length, length_total - offset);
    out.add(current.substr(static_cast<std::size_t>(offset), static_cast<std::size_t>(length)),
            kind);
}

bool Interpreter::follow_indirection(std::string_view inner,
                                     std::string& name,
                                     std::optional<std::string>& value,
                                     Io& io) {
    // ${!name}: the variable whose name is the value of name.
    std::string target = value.value_or("");
    if (target.empty()) {
        return false;
    }
    // ${!ref} with ref=a[1] reads that element.
    if (!dash()) {
        if (const auto element = split_subscript(target)) {
            value = element_value(element->first, element->second, io);
            name = std::move(target);
            return true;
        }
    }
    if (!script::is_name(target) && !all_digits(target)) {
        bad_substitution(inner, io);
    }
    name = std::move(target);
    value = get_var(name);
    return true;
}

void Interpreter::expand_braces(std::string_view inner, Io& io, Builder& out, bool quoted) {
    const char kind = quoted ? 'q' : 'e';
    if (inner.empty()) {
        bad_substitution(inner, io);
    }
    if (brace_length(inner, io, out, kind)) {
        return;
    }

    // ${!name}: indirection, which dash does not have.
    const bool indirect = inner.front() == '!' && inner.size() > 1;
    const std::string_view body = indirect ? inner.substr(1) : inner;
    const std::size_t name_end = parameter_name_end(body);
    if (name_end == 0 || (indirect && dash())) {
        bad_substitution(inner, io);
    }
    std::string name(body.substr(0, name_end));
    const std::string_view rest = body.substr(name_end);

    if (!dash() && rest.starts_with('[') && script::is_name(name)) {
        expand_array(inner, name, rest, indirect, io, out, quoted);
        return;
    }
    if ((name == "@" || name == "*") && rest.empty() && !indirect) {
        expand_parameter(name, io, out, quoted);
        return;
    }
    std::optional<std::string> value = (name == "@" || name == "*") ? special(name) : get_var(name);
    if (indirect && !follow_indirection(inner, name, value, io)) {
        return;
    }

    expand_brace_rest(inner, rest, name, value, io, out, quoted, kind);
}

void Interpreter::expand_brace_rest(std::string_view inner,
                                    std::string_view rest,
                                    std::string& name,
                                    std::optional<std::string>& value,
                                    Io& io,
                                    Builder& out,
                                    bool quoted,
                                    char kind) {
    if (rest.empty()) {
        if (!value && ctx_->nounset) {
            unbound(name, io);
        }
        out.add(value.value_or(""), kind);
        return;
    }

    const bool colon = rest.front() == ':';
    const std::string_view op = colon && rest.size() > 1 ? rest.substr(0, 2) : rest.substr(0, 1);
    if (op == ":-" || op == "-" || op == ":=" || op == "=" || op == ":+" || op == "+" ||
        op == ":?" || op == "?") {
        brace_default(op, rest.substr(op.size()), name, value, io, out, quoted);
        return;
    }

    const std::string current = value.value_or("");
    if (rest.front() == '#' || rest.front() == '%') {
        out.add(trim_pattern(current, rest, io), kind);
    } else if (plain_dash() || !bash_brace_form(current, rest, io, out, kind)) {
        bad_substitution(inner, io);
    }
}

bool Interpreter::bash_brace_form(
    const std::string& current, std::string_view rest, Io& io, Builder& out, char kind) {
    if (rest.front() == '/') {
        out.add(replace_pattern(current, rest.substr(1), io), kind);
    } else if (rest.front() == ':') {
        substring(current, rest.substr(1), io, out, kind);
    } else if (const auto changed = change_case(current, rest); changed && !ash()) {
        out.add(*changed, kind);
    } else {
        return false;
    }
    return true;
}

namespace {

/// A field during splitting: its bytes and the mask that says which came
/// from quoting.
using MaskedField = std::pair<std::string, std::string>;

/// IFS splitting of an expanded word. Only bytes that came from an unquoted
/// expansion split; a quoted empty string still makes a field; "$@" breaks
/// fields where its parameters meet.
std::vector<MaskedField> split_masked(const std::string& text,
                                      const std::string& mask,
                                      const std::string& ifs) {
    const auto is_ifs = [&](char c) { return ifs.find(c) != std::string::npos; };
    std::vector<MaskedField> fields;
    MaskedField current;
    bool have = false;
    const auto push = [&]() {
        fields.push_back(std::move(current));
        current = MaskedField();
        have = false;
    };
    for (std::size_t i = 0; i < text.size(); ++i) {
        const char c = text[i];
        const char m = mask[i];
        const bool space = c == ' ' || c == '\t' || c == '\n';
        if (m == 'B') {
            push();
        } else if (m == 'Z') {
            have = true;
        } else if (m == 'e' && is_ifs(c)) {
            if (!space || have) {
                push();  // blanks in IFS collapse; any other IFS byte delimits
            }
        } else {
            current.first.push_back(c);
            current.second.push_back(m);
            have = true;
        }
    }
    if (have) {
        push();
    }
    return fields;
}

bool has_unquoted_wildcard(const MaskedField& field) {
    for (std::size_t i = 0; i < field.first.size(); ++i) {
        const char c = field.first[i];
        if (field.second[i] != 'q' && (c == '*' || c == '?' || c == '[')) {
            return true;
        }
    }
    return false;
}

/// The components of a glob between slashes, each keeping its quoting.
std::vector<Pattern> glob_components(const std::string& word, const std::string& mask) {
    std::vector<Pattern> components;
    Pattern current;
    for (std::size_t i = 0; i < word.size(); ++i) {
        if (word[i] == '/') {
            components.push_back(std::move(current));
            current = Pattern();
            continue;
        }
        current.text.push_back(word[i]);
        current.literal.push_back(mask[i] == 'q');
    }
    components.push_back(std::move(current));
    return components;
}

}  // namespace

Interpreter::Args Interpreter::split_fields(const Builder& built, Io& io) {
    charge(1 + built.text.size() / 16);
    const auto ifs_value = get_var("IFS");
    const std::string ifs = ifs_value ? *ifs_value : std::string(kDefaultIfs);

    Args result;
    for (auto& field : split_masked(built.text, built.mask, ifs)) {
        if (!ctx_->noglob && has_unquoted_wildcard(field)) {
            Args matches = glob(field.first, field.second);
            if (matches.empty() && ctx_->failglob) {
                err(io, prefix() + "no match: " + field.first + "\n");
                throw AbortSignal{1};
            }
            if (!matches.empty() || ctx_->nullglob) {
                std::move(matches.begin(), matches.end(), std::back_inserter(result));
                continue;
            }
        }
        result.push_back(std::move(field.first));
    }
    return result;
}

void Interpreter::glob_step(const Pattern& component, GlobCandidates& candidates) {
    const Charge budget = [this](std::size_t units) {
        charge(units);
        return true;
    };
    GlobCandidates next;
    for (const auto& [shown, path] : candidates) {
        const std::string join_shown = shown.empty() || shown.back() == '/' ? shown : shown + "/";
        const std::string join_path = path == "/" ? "/" : path + "/";
        if (!component.has_wildcards()) {
            next.emplace_back(join_shown + component.text, join_path + component.text);
            continue;
        }
        for (const auto& name : ctx_->vfs.list(path)) {
            charge(1);
            // A leading dot is only matched by a pattern that starts with
            // one, so * does not list hidden files.
            if (name.front() == '.' && component.text.front() != '.' && !ctx_->dotglob) {
                continue;
            }
            if (pattern_match(component, name, budget)) {
                next.emplace_back(join_shown + name, join_path + name);
                if (next.size() >= limits::kMaxGlobMatches) {
                    break;
                }
            }
        }
    }
    candidates = std::move(next);
}

void Interpreter::glob_recurse(GlobCandidates& candidates, bool last) {
    GlobCandidates next;
    for (const auto& start : candidates) {
        if (!last) {
            next.push_back(start);  // ** may be no directory at all
        }
        GlobCandidates pending{start};
        while (!pending.empty() && next.size() < limits::kMaxGlobMatches) {
            const auto [shown, path] = std::move(pending.back());
            pending.pop_back();
            glob_walk_one(shown, path, last, next, pending);
        }
    }
    candidates = std::move(next);
}

void Interpreter::glob_walk_one(const std::string& shown,
                                const std::string& path,
                                bool last,
                                GlobCandidates& next,
                                GlobCandidates& pending) {
    const std::string join_shown = shown.empty() || shown.back() == '/' ? shown : shown + "/";
    const std::string join_path = path == "/" ? "/" : path + "/";
    for (const auto& name : ctx_->vfs.list(path)) {
        charge(1);
        if (name.front() == '.' && !ctx_->dotglob) {
            continue;
        }
        const VfsNode* node = ctx_->vfs.find_link(join_path + name);
        // bash does not follow a link to a directory while it walks.
        const bool directory = node != nullptr && node->is_directory && !node->is_link();
        if (last || directory) {
            next.emplace_back(join_shown + name, join_path + name);
            if (next.size() >= limits::kMaxGlobMatches) {
                return;
            }
        }
        if (directory) {
            pending.emplace_back(join_shown + name, join_path + name);
        }
    }
}

Interpreter::Args Interpreter::glob(const std::string& word, const std::string& mask) {
    const bool absolute = !word.empty() && word.front() == '/';
    // Each candidate: the text to show, and the absolute path behind it.
    GlobCandidates candidates = {{absolute ? "/" : "", absolute ? "/" : ctx_->cwd}};
    auto components = glob_components(word, mask);
    for (std::size_t index = 0; index < components.size(); ++index) {
        Pattern& component = components[index];
        if (component.text.empty()) {
            continue;  // a doubled or leading slash
        }
        component.multibyte = !dash();
        // shopt -s globstar: ** alone is any number of directories, and as
        // the last component every file under them as well.
        if (ctx_->globstar && component.text == "**" && !component.literal[0] &&
            !component.literal[1]) {
            glob_recurse(candidates, index + 1 == components.size());
        } else {
            glob_step(component, candidates);
        }
        if (candidates.empty()) {
            return {};
        }
    }
    Args matches;
    for (auto& [shown, path] : candidates) {
        if (ctx_->vfs.exists(path)) {
            matches.push_back(std::move(shown));
        }
    }
    std::sort(matches.begin(), matches.end());
    return matches;
}

// NOLINTEND(misc-no-recursion)

}  // namespace arapuca::ssh
