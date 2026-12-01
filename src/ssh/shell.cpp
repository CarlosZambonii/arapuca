#include <arapuca/core/limits.hpp>
#include <arapuca/ssh/interpreter.hpp>
#include <arapuca/ssh/shell.hpp>

#include <algorithm>
#include <chrono>
#include <semaphore>
#include <utility>

namespace arapuca::ssh {

std::string ShellContext::home() const {
    return username == "root" ? "/root" : "/home/" + username;
}

std::string ShellContext::resolve(std::string_view path) const {
    return Vfs::resolve(cwd, path).value_or(cwd);
}

void CommandRegistry::add(std::string name, CommandHandler handler) {
    handlers_.insert_or_assign(std::move(name), std::move(handler));
}

const CommandHandler* CommandRegistry::find(std::string_view name) const {
    const auto found = handlers_.find(std::string(name));
    return found == handlers_.end() ? nullptr : &found->second;
}

std::vector<std::string> CommandRegistry::names() const {
    std::vector<std::string> out;
    out.reserve(handlers_.size());
    for (const auto& [name, handler] : handlers_) {
        out.push_back(name);
    }
    return out;
}

std::string command_not_found(std::string_view name) {
    std::string message = "bash: ";
    message.append(name);
    message += ": command not found\n";
    return message;
}

/// BusyBox ash does not say "command not found": it says "not found", prefixed
/// with the shell's own argv[0], which on a logged in Telnet session is -sh.
/// The scripts that fingerprint an embedded device read exactly this.
std::string applet_not_found(std::string_view name) {
    std::string message = "-sh: ";
    message.append(name);
    message += ": not found\n";
    return message;
}

Shell::Shell(const CommandRegistry& registry, ShellContext context)
    : registry_(&registry), context_(std::move(context)) {
    if (context_.random_state == 0) {
        // Each session draws its own $RANDOM sequence, as each new bash does.
        const auto ticks = std::chrono::steady_clock::now().time_since_epoch().count();
        context_.random_state =
            static_cast<std::uint32_t>(ticks) ^
            static_cast<std::uint32_t>(static_cast<std::uint64_t>(ticks) >> 32U) ^ 0x9E3779B9U;
    }
    if (context_.cwd.empty()) {
        context_.cwd = context_.home();
    }
    if (context_.env.empty()) {
        if (context_.persona == Persona::Busybox) {
            context_.env = {{"HOME", context_.cwd},
                            {"USER", context_.username},
                            {"SHELL", "/bin/sh"},
                            {"PATH", "/usr/sbin:/usr/bin:/sbin:/bin"},
                            {"PWD", context_.cwd}};
        } else {
            context_.env = {
                {"HOME", context_.home()},
                {"USER", context_.username},
                {"SHELL", "/bin/bash"},
                {"PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"},
                {"TERM", "xterm-256color"},
                {"LANG", "en_US.UTF-8"},
                {"PWD", context_.cwd}};
        }
    }
    // The starting environment counts against the session like any variable.
    context_.variable_bytes = 0;
    for (const auto& [name, value] : context_.env) {
        context_.variable_bytes += value.size();
    }
    for (const auto& [name, value] : context_.vars) {
        context_.variable_bytes += value.size();
    }
}

std::string Shell::prompt() const {
    // A command still waiting for its closing keyword or quote gets the
    // continuation prompt, PS2, in both bash and ash.
    if (!pending_.empty()) {
        return "> ";
    }

    const bool is_root = context_.username == "root";

    // BusyBox ash shows the working directory and a bare # or $, with none of
    // bash's user@host. It is the prompt a camera or a router gives, which is
    // what the Telnet persona is impersonating.
    if (context_.persona == Persona::Busybox) {
        std::string out = context_.cwd;
        out += is_root ? " # " : " $ ";
        return out;
    }

    std::string directory = context_.cwd;
    const std::string home = context_.home();
    if (directory == home) {
        directory = "~";
    } else if (directory.starts_with(home + "/")) {
        directory = "~" + directory.substr(home.size());
    }

    std::string out = context_.username;
    out += "@";
    out += context_.hostname;
    out += ":";
    out += directory;
    out += is_root ? "# " : "$ ";
    return out;
}

namespace {

/// A slot in the process wide limit on interpreter runs at once.
class RunSlot {
public:
    RunSlot()
        : acquired_(
              gate().try_acquire_for(std::chrono::milliseconds{limits::kShellSlotWaitMillis})) {}

    ~RunSlot() {
        if (acquired_) {
            gate().release();
        }
    }

    RunSlot(const RunSlot&) = delete;
    RunSlot& operator=(const RunSlot&) = delete;
    RunSlot(RunSlot&&) = delete;
    RunSlot& operator=(RunSlot&&) = delete;

    [[nodiscard]] bool acquired() const {
        return acquired_;
    }

private:
    static std::counting_semaphore<limits::kMaxConcurrentShells>& gate() {
        static std::counting_semaphore<limits::kMaxConcurrentShells> slots(
            limits::kMaxConcurrentShells);
        return slots;
    }

    bool acquired_;
};

/// The message a shell prints for a script that does not parse. bash names
/// the token in backquotes, and in a script also the line number and the
/// line; ash quotes the token in double quotes.
std::string syntax_message(const script::SyntaxError& error,
                           std::string_view source,
                           const ShellContext& context) {
    if (context.persona == Persona::Busybox) {
        if (error.incomplete()) {
            return "-sh: syntax error: unexpected end of file\n";
        }
        return "-sh: syntax error: unexpected \"" + error.token() + "\"\n";
    }
    if (context.interactive) {
        if (error.incomplete()) {
            return "bash: syntax error: unexpected end of file\n";
        }
        return "bash: syntax error near unexpected token `" + error.token() + "'\n";
    }
    const auto lines = static_cast<std::size_t>(std::count(source.begin(), source.end(), '\n'));
    if (error.incomplete()) {
        return "bash: -c: line " + std::to_string(lines + 1) +
               ": syntax error: unexpected end of file\n";
    }
    const std::string first_line(source.substr(0, source.find('\n')));
    return "bash: -c: line 1: syntax error near unexpected token `" + error.token() +
           "'\nbash: -c: line 1: `" + first_line + "'\n";
}

}  // namespace

Shell::Result Shell::execute(std::string_view line, std::string_view stdin_data) {
    Result result;

    // The transcript and the MITRE mapping keep working on the line as
    // typed, split the simple way: it is a record of what was sent, not of
    // what the interpreter made of it.
    const ParsedCommandLine parsed = parse_command_line(line);
    result.segments = parsed.segments;

    if (!parsed.segments.empty()) {
        context_.history.emplace_back(line);
        // The transcript is capped per session elsewhere; here the history
        // list is capped so a loop cannot grow it without bound.
        if (context_.history.size() > 1000) {
            context_.history.erase(context_.history.begin());
        }
    }

    std::string source = pending_.empty() ? std::string(line) : pending_ + "\n" + std::string(line);
    pending_.clear();

    Interpreter::Streams streams;
    if (source.size() > limits::kMaxScriptBytes) {
        streams.err =
            context_.persona == Persona::Busybox ? "-sh: line too long\n" : "bash: line too long\n";
        context_.last_status = 2;
    } else {
        // Only so many lines are interpreted at once, process wide; the rest
        // wait their turn, which under a flood looks like a slow server.
        const RunSlot slot;
        if (!slot.acquired()) {
            result.status = context_.last_status;
            return result;
        }

        // Each line has a deadline, shortened once the session has spent
        // its total, so no session can hold the CPU.
        using std::chrono::milliseconds;
        const auto spent = std::chrono::duration_cast<milliseconds>(context_.shell_time).count();
        const long remaining = limits::kMaxSessionShellMillis * Shell::kTimeScale - spent;
        const long allowed = std::clamp(remaining,
                                        limits::kMinShellMillis * Shell::kTimeScale,
                                        limits::kMaxShellMillis * Shell::kTimeScale);
        const auto started = std::chrono::steady_clock::now();

        Interpreter interpreter(*registry_, context_, streams);
        interpreter.set_deadline(started + milliseconds{allowed});
        const auto account = [&] {
            context_.shell_time += std::chrono::steady_clock::now() - started;
        };
        try {
            (void)interpreter.run(source, stdin_data);
            account();
        } catch (const script::SyntaxError& error) {
            account();
            if (error.incomplete() && context_.interactive) {
                // Wait for the rest, as a terminal shell does after `if x; then`.
                pending_ = std::move(source);
                result.needs_more = true;
                result.status = context_.last_status;
                return result;
            }
            streams.err += syntax_message(error, source, context_);
            context_.last_status = 2;
        }
    }

    // Interactive sessions write both streams to the terminal, already
    // interleaved by the interpreter. A one shot command keeps them apart.
    if (context_.interactive) {
        streams.out += streams.err;
        streams.err.clear();
    }
    result.output = std::move(streams.out);
    if (result.output.size() > kMaxOutputBytes) {
        result.output.resize(kMaxOutputBytes);
    }
    result.error = std::move(streams.err);
    if (result.error.size() > kMaxOutputBytes) {
        result.error.resize(kMaxOutputBytes);
    }
    result.urls = std::move(streams.urls);
    result.unknown_commands = std::move(streams.unknown);
    result.status = context_.last_status;
    result.exit_requested = context_.exit_requested;
    context_.env["PWD"] = context_.cwd;
    return result;
}

}  // namespace arapuca::ssh
