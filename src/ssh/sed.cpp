// sed, the subset scripts use: s///, y///, d, p, q, Q, =, n, N, h, H, g, G,
// x, a, i, c and { } blocks, with line, $ and /regex/ addresses, ranges and
// !. Options -n, -e, -E/-r and -i. Regular expressions go through the
// linear time engine in regex.cpp, and every line spends from a work budget,
// so neither a hostile pattern nor a long input can hold the session.

#include <arapuca/core/limits.hpp>
#include <arapuca/ssh/regex.hpp>
#include <arapuca/ssh/text_input.hpp>

#include <cctype>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <utility>
#include <vector>

namespace arapuca::ssh {
namespace {

struct SedError {
    std::string message;
};

struct Address {
    enum class Kind : std::uint8_t { None, Line, Last, Pattern };
    Kind kind = Kind::None;
    std::size_t line = 0;
    std::shared_ptr<Regex> regex;
};

struct SedCommand {
    Address first;
    Address second;
    bool negate = false;
    char name = 0;
    std::string text;  ///< a, i, c text; s replacement
    std::shared_ptr<Regex> regex;
    bool global = false;
    bool print = false;
    std::size_t occurrence = 1;
    std::string from;  ///< y source
    std::string to;    ///< y destination
    int exit_code = 0;
    std::size_t block_end = 0;  ///< for {: the index of its }
    bool active = false;        ///< range state
    bool started = false;       ///< 0,/re/ has opened
};

class SedParser {
public:
    SedParser(std::string_view script, bool extended) : script_(script), extended_(extended) {}

    std::vector<SedCommand> parse() {
        std::vector<SedCommand> commands;
        std::vector<std::size_t> open_blocks;
        while (true) {
            skip_separators();
            if (pos_ >= script_.size()) {
                break;
            }
            SedCommand command = parse_command();
            if (command.name == '{') {
                open_blocks.push_back(commands.size());
            } else if (command.name == '}') {
                if (open_blocks.empty()) {
                    fail("unexpected `}'");
                }
                commands[open_blocks.back()].block_end = commands.size();
                open_blocks.pop_back();
            }
            commands.push_back(std::move(command));
            if (commands.size() > 1024) {
                fail("script too long");
            }
        }
        if (!open_blocks.empty()) {
            fail("unmatched `{'");
        }
        return commands;
    }

private:
    [[noreturn]] void fail(const std::string& what) const {
        throw SedError{"-e expression #1, char " + std::to_string(pos_ + 1) + ": " + what};
    }

    void skip_blanks() {
        while (pos_ < script_.size() && (script_[pos_] == ' ' || script_[pos_] == '\t')) {
            ++pos_;
        }
    }

    /// Skip ; blanks, newlines and # comments between commands.
    void skip_separators() {
        while (pos_ < script_.size()) {
            const char c = script_[pos_];
            if (c == '#') {
                const auto end = script_.find('\n', pos_);
                pos_ = end == std::string_view::npos ? script_.size() : end;
            } else if (c == ';' || std::isspace(static_cast<unsigned char>(c)) != 0) {
                ++pos_;
            } else {
                break;
            }
        }
    }

    /// Text up to an unescaped `delimiter`, with \delimiter turned into the
    /// delimiter and other escapes kept for the regex or replacement.
    std::string delimited(char delimiter) {
        std::string out;
        while (pos_ < script_.size() && script_[pos_] != delimiter) {
            if (script_[pos_] == '\\' && pos_ + 1 < script_.size()) {
                if (script_[pos_ + 1] == delimiter) {
                    out.push_back(delimiter);
                } else if (script_[pos_ + 1] == 'n' && delimiter != 'n') {
                    out.push_back('\n');
                } else {
                    out.push_back('\\');
                    out.push_back(script_[pos_ + 1]);
                }
                pos_ += 2;
                continue;
            }
            out.push_back(script_[pos_++]);
        }
        if (pos_ >= script_.size()) {
            fail("unterminated `s' command");
        }
        ++pos_;  // the delimiter
        return out;
    }

    std::shared_ptr<Regex> compile(const std::string& pattern, bool ignore_case) {
        if (pattern.empty()) {
            if (!last_regex_) {
                fail("no previous regular expression");
            }
            return last_regex_;
        }
        try {
            last_regex_ = std::make_shared<Regex>(
                pattern, extended_ ? Regex::Flavor::Extended : Regex::Flavor::Basic, ignore_case);
        } catch (const RegexError& error) {
            fail(error.what());
        }
        return last_regex_;
    }

    std::optional<Address> address() {
        Address address;
        if (pos_ >= script_.size()) {
            return std::nullopt;
        }
        const char c = script_[pos_];
        if (std::isdigit(static_cast<unsigned char>(c)) != 0) {
            std::size_t value = 0;
            while (pos_ < script_.size() &&
                   std::isdigit(static_cast<unsigned char>(script_[pos_])) != 0) {
                value = std::min<std::size_t>(
                    value * 10 + static_cast<std::size_t>(script_[pos_] - '0'), 1U << 30U);
                ++pos_;
            }
            address.kind = Address::Kind::Line;
            address.line = value;
            return address;
        }
        if (c == '$') {
            ++pos_;
            address.kind = Address::Kind::Last;
            return address;
        }
        if (c == '/' || c == '\\') {
            char delimiter = '/';
            if (c == '\\') {
                if (pos_ + 1 >= script_.size()) {
                    fail("unexpected end of address");
                }
                delimiter = script_[pos_ + 1];
                ++pos_;
            }
            ++pos_;
            const std::string pattern = delimited(delimiter);
            bool ignore_case = false;
            if (pos_ < script_.size() && (script_[pos_] == 'I')) {
                ignore_case = true;
                ++pos_;
            }
            address.kind = Address::Kind::Pattern;
            address.regex = compile(pattern, ignore_case);
            return address;
        }
        return std::nullopt;
    }

    void substitution(SedCommand& command) {
        if (pos_ >= script_.size()) {
            fail("unterminated `s' command");
        }
        const char delimiter = script_[pos_++];
        const std::string pattern = delimited(delimiter);
        command.text = delimited(delimiter);
        bool ignore_case = false;
        while (pos_ < script_.size() &&
               std::string_view("gpiIm0123456789w").find(script_[pos_]) != std::string_view::npos) {
            const char flag = script_[pos_++];
            if (flag == 'g') {
                command.global = true;
            } else if (flag == 'p') {
                command.print = true;
            } else if (flag == 'i' || flag == 'I') {
                ignore_case = true;
            } else if (std::isdigit(static_cast<unsigned char>(flag)) != 0) {
                command.occurrence = static_cast<std::size_t>(flag - '0');
            } else if (flag == 'w') {
                while (pos_ < script_.size() && script_[pos_] != '\n') {
                    ++pos_;  // a w file: accepted, not written
                }
            }
        }
        if (command.occurrence == 0) {
            fail("number option to `s' command may not be zero");
        }
        command.regex = compile(pattern, ignore_case);
    }

    void transliteration(SedCommand& command) {
        if (pos_ >= script_.size()) {
            fail("unterminated `y' command");
        }
        const char delimiter = script_[pos_++];
        command.from = delimited(delimiter);
        command.to = delimited(delimiter);
        if (command.from.size() != command.to.size()) {
            fail("strings for `y' command are different lengths");
        }
    }

    /// The text of a, i or c: `a text` on one line, or `a\` and the next.
    void text_argument(SedCommand& command) {
        skip_blanks();
        if (pos_ < script_.size() && script_[pos_] == '\\') {
            ++pos_;
            if (pos_ < script_.size() && script_[pos_] == '\n') {
                ++pos_;
            }
        }
        const auto end = script_.find('\n', pos_);
        command.text = std::string(script_.substr(pos_, end - pos_));
        pos_ = end == std::string_view::npos ? script_.size() : end;
    }

    SedCommand parse_command() {
        SedCommand command;
        if (auto first = address()) {
            command.first = std::move(*first);
            if (pos_ < script_.size() && script_[pos_] == ',') {
                ++pos_;
                auto second = address();
                if (!second) {
                    fail("unexpected `,'");
                }
                command.second = std::move(*second);
            }
        }
        skip_blanks();
        while (pos_ < script_.size() && script_[pos_] == '!') {
            command.negate = true;
            ++pos_;
            skip_blanks();
        }
        if (pos_ >= script_.size()) {
            fail("missing command");
        }
        command.name = script_[pos_++];
        switch (command.name) {
            case 's':
                substitution(command);
                break;
            case 'y':
                transliteration(command);
                break;
            case 'a':
            case 'i':
            case 'c':
                text_argument(command);
                break;
            case 'q':
            case 'Q':
                skip_blanks();
                while (pos_ < script_.size() &&
                       std::isdigit(static_cast<unsigned char>(script_[pos_])) != 0) {
                    command.exit_code =
                        std::min(command.exit_code * 10 + (script_[pos_++] - '0'), 255);
                }
                break;
            case '{':
            case '}':
            case 'd':
            case 'D':
            case 'p':
            case 'P':
            case 'n':
            case 'N':
            case '=':
            case 'h':
            case 'H':
            case 'g':
            case 'G':
            case 'x':
            case 'l':
                break;
            default:
                --pos_;
                fail(std::string("unknown command: `") + command.name + "'");
        }
        return command;
    }

    std::string_view script_;
    bool extended_;
    std::size_t pos_ = 0;
    std::shared_ptr<Regex> last_regex_;
};

/// Runs a parsed script over lines, the way sed's cycle does.
class SedRun {
public:
    SedRun(std::vector<SedCommand> commands, bool quiet)
        : commands_(std::move(commands)), quiet_(quiet) {}

    /// Process all of `text`. Returns false when q or Q ended the run.
    bool process(std::string_view text, std::string& out, bool last_input) {
        lines_ = split_lines(text);
        index_ = 0;
        last_input_ = last_input;
        while (index_ < lines_.size() && !stopped_) {
            std::string pattern(lines_[index_++]);
            ++line_number_;
            cycle(std::move(pattern), out);
            if (out.size() > limits::kMaxPipeBytes) {
                out.resize(limits::kMaxPipeBytes);
                stopped_ = true;
            }
        }
        return !stopped_;
    }

    [[nodiscard]] int exit_code() const {
        return exit_code_;
    }

private:
    [[nodiscard]] bool is_last_line() const {
        return last_input_ && index_ >= lines_.size();
    }

    bool charge(std::size_t units) {
        work_ += units;
        if (work_ > limits::kMaxShellWork) {
            stopped_ = true;
            return false;
        }
        return true;
    }

    bool matches(const Address& address, const std::string& pattern) {
        switch (address.kind) {
            case Address::Kind::None:
                return true;
            case Address::Kind::Line:
                return line_number_ == address.line;
            case Address::Kind::Last:
                return is_last_line();
            case Address::Kind::Pattern: {
                const Charge budget = [this](std::size_t units) { return charge(units); };
                return address.regex->search(pattern, 0, budget).has_value();
            }
        }
        return false;
    }

    bool selected(SedCommand& command, const std::string& pattern) {
        bool chosen = false;
        if (command.second.kind == Address::Kind::None) {
            chosen = matches(command.first, pattern);
        } else if (command.first.kind == Address::Kind::Line && command.first.line == 0 &&
                   !command.started) {
            // 0,/re/: the range is open before the first line, so /re/ can
            // close it on line 1 already.
            command.started = true;
            chosen = true;
            command.active = !matches(command.second, pattern);
        } else if (command.active) {
            chosen = true;
            const bool ends = command.second.kind == Address::Kind::Line
                                  ? line_number_ >= command.second.line
                                  : matches(command.second, pattern);
            command.active = !ends;
        } else if (matches(command.first, pattern)) {
            chosen = true;
            command.active =
                command.second.kind != Address::Kind::Line || command.second.line > line_number_;
        }
        return chosen != command.negate;
    }

    static std::string replacement(const SedCommand& command,
                                   std::string_view line,
                                   const RegexMatch& match) {
        std::string out;
        const std::string& text = command.text;
        for (std::size_t i = 0; i < text.size() && out.size() <= limits::kMaxPipeBytes; ++i) {
            if (text[i] == '&') {
                out += line.substr(match.begin(), match.end() - match.begin());
            } else if (text[i] == '\\' && i + 1 < text.size()) {
                const char next = text[++i];
                if (next >= '1' && next <= '9') {
                    const auto group = static_cast<std::size_t>(next - '0');
                    if (match.begin(group) != static_cast<std::size_t>(-1)) {
                        out +=
                            line.substr(match.begin(group), match.end(group) - match.begin(group));
                    }
                } else {
                    out.push_back(next == 'n' ? '\n' : next);
                }
            } else {
                out.push_back(text[i]);
            }
        }
        return out;
    }

    bool substitute(const SedCommand& command, std::string& pattern) {
        const Charge budget = [this](std::size_t units) { return charge(units); };
        std::string result;
        std::size_t at = 0;
        std::size_t copied = 0;
        std::size_t count = 0;
        bool replaced = false;
        auto previous_end = static_cast<std::size_t>(-1);
        while (at <= pattern.size()) {
            const auto found = command.regex->search(pattern, at, budget);
            if (!found) {
                break;
            }
            const RegexMatch* match = &found.value();
            // An empty match right where the previous match ended does not
            // count: s/l*/X/g on "hello" gives XhXeXoX.
            if (match->begin() == match->end() && match->begin() == previous_end) {
                at = match->end() + 1;
                continue;
            }
            previous_end = match->end();
            ++count;
            if (count >= command.occurrence) {
                result += pattern.substr(copied, match->begin() - copied);
                result += replacement(command, pattern, *match);
                if (result.size() > limits::kMaxPipeBytes) {
                    // The pattern space is bounded like a pipe; past it the
                    // run stops, as a real sed would when memory ran out.
                    stopped_ = true;
                    result.resize(limits::kMaxPipeBytes);
                    pattern = std::move(result);
                    return true;
                }
                copied = match->end();
                replaced = true;
                if (!command.global) {
                    break;
                }
            }
            at = match->end() == match->begin() ? match->end() + 1 : match->end();
        }
        if (replaced) {
            result += pattern.substr(std::min(copied, pattern.size()));
            pattern = std::move(result);
        }
        return replaced;
    }

    /// One command. Returns false when the cycle ends here (d, n at the end,
    /// q, Q).
    bool execute(SedCommand& command,
                 std::string& pattern,
                 std::string& out,
                 std::vector<std::string>& after) {
        switch (command.name) {
            case 's':
                if (substitute(command, pattern) && command.print) {
                    out += pattern + "\n";
                }
                return true;
            case 'y':
                for (char& c : pattern) {
                    const auto found = command.from.find(c);
                    if (found != std::string::npos) {
                        c = command.to[found];
                    }
                }
                return true;
            case 'd':
                deleted_ = true;
                return false;
            case 'D':
                // Without a newline D is d. With one, the first line goes and
                // the cycle starts again on the rest, reading nothing new.
                deleted_ = true;
                if (const auto newline = pattern.find('\n'); newline != std::string::npos) {
                    pattern.erase(0, newline + 1);
                    restart_ = true;
                }
                return false;
            case 'l':
                out += unambiguous(pattern);
                return true;
            case 'p':
            case 'P':
                out +=
                    (command.name == 'P' ? pattern.substr(0, pattern.find('\n')) : pattern) + "\n";
                return true;
            case '=':
                out += std::to_string(line_number_) + "\n";
                return true;
            case 'a':
                after.push_back(command.text);
                return true;
            case 'i':
                out += command.text + "\n";
                return true;
            case 'c':
                if (command.second.kind == Address::Kind::None || !command.active) {
                    out += command.text + "\n";
                }
                deleted_ = true;
                return false;
            case 'q':
            case 'Q':
                stopped_ = true;
                exit_code_ = command.exit_code;
                deleted_ = command.name == 'Q';
                return false;
            default:
                return execute_hold(command.name, pattern, out);
        }
    }

    /// The pattern and hold spaces are bounded like a pipe. A command that
    /// would grow one past that stops the run, as a real sed would when its
    /// memory ran out, instead of growing without end.
    bool bounded(std::string& space) {
        if (space.size() <= limits::kMaxPipeBytes) {
            return true;
        }
        space.resize(limits::kMaxPipeBytes);
        stopped_ = true;
        return false;
    }

    /// The l command: the pattern space with escapes for what does not
    /// print, wrapped at 69 characters, and a $ at the end.
    static std::string unambiguous(const std::string& pattern) {
        std::string body;
        for (const char c : pattern) {
            const auto byte = static_cast<unsigned char>(c);
            const std::string_view simple = "\\\a\b\f\n\r\t\v";
            const std::string_view letters = "\\abfnrtv";
            const auto known = simple.find(c);
            if (known != std::string_view::npos && c != '\\') {
                body += '\\';
                body += letters[known];
            } else if (c == '\\') {
                body += "\\\\";
            } else if (std::isprint(byte) == 0) {
                body += '\\';
                body += static_cast<char>('0' + ((byte >> 6U) & 7U));
                body += static_cast<char>('0' + ((byte >> 3U) & 7U));
                body += static_cast<char>('0' + (byte & 7U));
            } else {
                body += c;
            }
        }
        std::string out;
        for (std::size_t at = 0; at < body.size(); at += 69) {
            out += body.substr(at, 69);
            if (at + 69 < body.size()) {
                out += "\\\n";
            }
        }
        return out + "$\n";
    }

    /// n, N and the hold space commands.
    bool execute_hold(char name, std::string& pattern, std::string& out) {
        switch (name) {
            case 'n':
                if (index_ >= lines_.size()) {
                    return false;
                }
                if (!quiet_) {
                    out += pattern + "\n";
                }
                pattern = std::string(lines_[index_++]);
                ++line_number_;
                return true;
            case 'N':
                if (index_ >= lines_.size()) {
                    return false;  // GNU prints the pattern space and stops
                }
                pattern += "\n";
                pattern += lines_[index_++];
                ++line_number_;
                return bounded(pattern);
            case 'h':
                hold_ = pattern;
                return true;
            case 'H':
                hold_ += "\n" + pattern;
                return bounded(hold_);
            case 'g':
                pattern = hold_;
                return true;
            case 'G':
                pattern += "\n" + hold_;
                return bounded(pattern);
            case 'x':
                std::swap(pattern, hold_);
                return true;
            default:
                return true;  // { } and l
        }
    }

    void cycle(std::string pattern, std::string& out) {
        while (true) {
            restart_ = false;
            run_commands(pattern, out);
            if (!restart_ || stopped_ || !charge(1)) {
                break;
            }
        }
    }

    void run_commands(std::string& pattern, std::string& out) {
        deleted_ = false;
        std::vector<std::string> after;
        for (std::size_t pc = 0; pc < commands_.size(); ++pc) {
            if (!charge(1)) {
                return;
            }
            SedCommand& command = commands_[pc];
            if (command.name == '}') {
                continue;
            }
            if (!selected(command, pattern)) {
                if (command.name == '{') {
                    pc = command.block_end;
                }
                continue;
            }
            if (!execute(command, pattern, out, after)) {
                break;
            }
        }
        if (!deleted_ && !quiet_) {
            out += pattern + "\n";
        }
        for (const auto& text : after) {
            out += text + "\n";
        }
    }

    std::vector<SedCommand> commands_;
    bool quiet_;
    std::vector<std::string_view> lines_;
    std::size_t index_ = 0;
    std::size_t line_number_ = 0;
    bool last_input_ = true;
    bool deleted_ = false;
    bool restart_ = false;
    bool stopped_ = false;
    int exit_code_ = 0;
    std::string hold_;
    std::size_t work_ = 0;
};

struct SedOptions {
    bool quiet = false;
    bool extended = false;
    bool in_place = false;
    std::string script;
    bool have_script = false;
    std::vector<std::string> files;
};

SedOptions parse_options(const std::vector<std::string>& argv) {
    SedOptions options;
    for (std::size_t i = 1; i < argv.size(); ++i) {
        const std::string& word = argv[i];
        if ((word == "-e" || word == "--expression") && i + 1 < argv.size()) {
            options.script += (options.have_script ? "\n" : "") + argv[++i];
            options.have_script = true;
        } else if (word.starts_with("-i") || word.starts_with("--in-place")) {
            options.in_place = true;
        } else if (word.size() > 1 && word[0] == '-' && word[1] != '-') {
            options.quiet = options.quiet || word.find('n') != std::string::npos;
            options.extended = options.extended || word.find_first_of("Er") != std::string::npos;
            if (word.back() == 'e' && i + 1 < argv.size()) {
                options.script += (options.have_script ? "\n" : "") + argv[++i];
                options.have_script = true;
            }
        } else if (word == "--quiet" || word == "--silent") {
            options.quiet = true;
        } else if (word == "--regexp-extended") {
            options.extended = true;
        } else if (!options.have_script) {
            options.script = word;
            options.have_script = true;
        } else {
            options.files.push_back(word);
        }
    }
    return options;
}

}  // namespace

CommandOutcome cmd_sed(ShellContext& context, const std::vector<std::string>& argv) {
    CommandOutcome outcome;
    const SedOptions options = parse_options(argv);
    if (!options.have_script) {
        outcome.error = "Usage: sed [OPTION]... {script-only-if-no-other-script} [input-file]...\n";
        outcome.status = 1;
        return outcome;
    }
    std::vector<SedCommand> commands;
    try {
        commands = SedParser(options.script, options.extended).parse();
    } catch (const SedError& error) {
        outcome.error = "sed: " + error.message + "\n";
        outcome.status = 1;
        return outcome;
    }

    const auto sources = gather_sources(context, options.files, "sed", outcome);
    if (options.in_place) {
        // Each file is edited on its own and written back, once.
        std::set<std::string> seen;
        for (const auto& source : sources) {
            if (source.name == "-" || !seen.insert(context.resolve(source.name)).second) {
                continue;
            }
            if (seen.size() > limits::kMaxToolOutputFiles) {
                break;
            }
            SedRun run(commands, options.quiet);
            std::string edited;
            (void)run.process(source.text, edited, true);
            outcome.writes.push_back({context.resolve(source.name), std::move(edited), false, {}});
        }
        return outcome;
    }
    SedRun run(std::move(commands), options.quiet);
    for (std::size_t i = 0; i < sources.size(); ++i) {
        if (!run.process(sources[i].text, outcome.output, i + 1 == sources.size())) {
            break;
        }
    }
    if (run.exit_code() != 0) {
        outcome.status = run.exit_code();
    }
    return outcome;
}

}  // namespace arapuca::ssh
