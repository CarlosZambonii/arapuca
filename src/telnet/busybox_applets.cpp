// BusyBox applets answer bad options and failed files in their own words,
// which differ from the GNU coreutils the shared handlers imitate. A bot that
// runs `cat /nonexistent` or `ls -z` reads those words back, so the Telnet
// persona puts each applet's own usage text and error forms on top of the
// shared handlers.
#include <arapuca/telnet/busybox.hpp>

#include <algorithm>
#include <array>
#include <cctype>
#include <initializer_list>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace arapuca::telnet {

namespace {

#include "busybox_usage.inc"

constexpr std::string_view kHeader =
    "BusyBox v1.19.4 (2018-11-15 13:19:42 CST) multi-call binary.\n";

/// How many operands an applet needs, and how many it takes at most.
struct OperandRule {
    std::string_view name;
    std::size_t least = 0;
    std::size_t most = static_cast<std::size_t>(-1);
};

constexpr std::array<OperandRule, 29> kOperands = {{
    {"basename", 1, 2}, {"chmod", 2}, {"chown", 2},     {"cp", 2},     {"dirname", 1, 1},
    {"egrep", 1},       {"fgrep", 1}, {"ftpget", 2},    {"grep", 1},   {"hostname", 0, 1},
    {"ln", 1},          {"mkdir", 1}, {"mv", 2},        {"rm", 1},     {"sed", 1},
    {"seq", 1, 3},      {"tftp", 1},  {"touch", 1},     {"tr", 1, 2},  {"uname", 0, 0},
    {"wget", 1},        {"which", 1}, {"whoami", 0, 0}, {"md5sum", 0}, {"rmdir", 1},
    {"ping", 1, 1},     {"stat", 1},  {"clear", 0, 0},  {"tty", 0, 0},
}};

/// The words parsed from an applet's usage: the option letters it takes,
/// and those of them that take a value.
struct Options {
    std::string letters;
    std::string with_value;
};

Options options_of(std::string_view usage) {
    Options options;
    for (std::size_t i = 0; i + 1 < usage.size(); ++i) {
        if (usage[i] != '-' ||
            (i > 0 && std::isalnum(static_cast<unsigned char>(usage[i - 1])) != 0)) {
            continue;
        }
        std::size_t j = i + 1;
        while (j < usage.size() && std::isalnum(static_cast<unsigned char>(usage[j])) != 0) {
            options.letters += usage[j];
            ++j;
        }
        // "-m MODE" or "-w WIDTH": a single letter followed by a word in capitals.
        if (j == i + 2 && j + 1 < usage.size() && usage[j] == ' ' &&
            std::isupper(static_cast<unsigned char>(usage[j + 1])) != 0) {
            options.with_value += usage[i + 1];
        }
        i = j;
    }
    return options;
}

std::optional<std::string_view> usage_of(std::string_view applet) {
    const auto* found = std::find_if(
        kUsage.begin(), kUsage.end(), [&](const auto& entry) { return entry.first == applet; });
    if (found == kUsage.end()) {
        return std::nullopt;
    }
    return found->second;
}

/// A word an applet takes as an operand though it starts with a dash: a
/// lone dash, a negative number, or a chmod mode such as -x.
bool is_operand(std::string_view applet, std::string_view word) {
    if (word.size() < 2 || word[0] != '-') {
        return true;
    }
    const bool numbers = applet == "head" || applet == "tail";
    if (!numbers && std::isdigit(static_cast<unsigned char>(word[1])) != 0) {
        return true;
    }
    return applet == "chmod" && word.find_first_not_of("rwxXst", 1) == std::string_view::npos;
}

/// The first letter of the option word `word` that the applet does not
/// take; a letter that takes a value at the end of the word takes the
/// next word too, so `i` moves past it.
std::optional<char> unknown_letter(std::string_view applet,
                                   std::string_view word,
                                   const Options& options,
                                   std::size_t& i) {
    const bool numbers = applet == "head" || applet == "tail";
    for (std::size_t at = 1; at < word.size(); ++at) {
        const char letter = word[at];
        if (numbers && std::isdigit(static_cast<unsigned char>(letter)) != 0) {
            continue;
        }
        if (options.letters.find(letter) == std::string::npos) {
            return letter;
        }
        if (options.with_value.find(letter) != std::string::npos) {
            if (at + 1 == word.size()) {
                ++i;  // the value is the next word
            }
            break;
        }
    }
    return std::nullopt;
}

/// What the arguments get wrong, as BusyBox reports it before running:
/// an unknown option, or too few or too many operands. Nothing when they
/// are fine.
std::optional<ssh::CommandOutcome> check_arguments(std::string_view applet,
                                                   std::string_view usage,
                                                   const std::vector<std::string>& argv) {
    const std::string full =
        busybox_usage(applet).value_or(std::string(kHeader) + std::string(usage));
    const auto refuse = [&](std::string lead, int status) {
        ssh::CommandOutcome outcome;
        outcome.error = std::move(lead) + full;
        outcome.status = status;
        return outcome;
    };
    Options options = options_of(usage);
    if (applet == "tar") {
        options.letters += "cxt";  // written c|x|t in the usage, with no dash
    }
    if (applet == "rm") {
        options.letters += "v";  // taken and ignored
    }
    std::size_t operands = 0;
    bool only_operands = false;
    bool forced = false;
    for (std::size_t i = 1; i < argv.size(); ++i) {
        const std::string& word = argv[i];
        if (only_operands || is_operand(applet, word)) {
            ++operands;
            continue;
        }
        if (word == "--") {
            only_operands = true;
            continue;
        }
        if (word == "--help") {
            // BusyBox 1.19 shows a usage and fails, --help or not; 1.2x
            // later made --help succeed.
            return refuse({}, 1);
        }
        if (word.starts_with("--")) {
            // A long option the usage names, such as wget's
            // --no-check-certificate, is taken.
            const std::string name = word.substr(0, word.find('='));
            if (usage.find(name) == std::string_view::npos) {
                return refuse(std::string(applet) + ": unrecognized option '" + word + "'\n", 1);
            }
            continue;
        }
        const auto bad = unknown_letter(applet, word, options, i);
        if (bad) {
            return refuse(std::string(applet) + ": invalid option -- '" + *bad + "'\n", 1);
        }
        if (i >= argv.size()) {
            // The last letter takes a value, and no word is left for it.
            return refuse(
                std::string(applet) + ": option requires an argument -- '" + word.back() + "'\n",
                1);
        }
        forced = forced || word.find('f') != std::string::npos;
    }
    const auto* rule = std::find_if(
        kOperands.begin(), kOperands.end(), [&](const auto& r) { return r.name == applet; });
    // rm -f with nothing to remove is quiet, as with a glob that matched nothing.
    const bool quiet_rm = applet == "rm" && forced && operands == 0;
    if (rule != kOperands.end() && !quiet_rm && (operands < rule->least || operands > rule->most)) {
        // grep's usage, like its other errors, is status 2.
        return refuse({}, applet == "grep" || applet == "egrep" || applet == "fgrep" ? 2 : 1);
    }
    return std::nullopt;
}

/// The text between the first pair of single quotes in `text`.
std::optional<std::pair<std::string, std::string>> quoted_and_rest(std::string_view text) {
    const auto open = text.find('\'');
    if (open == std::string_view::npos) {
        return std::nullopt;
    }
    const auto close = text.find('\'', open + 1);
    if (close == std::string_view::npos) {
        return std::nullopt;
    }
    return std::pair{std::string(text.substr(open + 1, close - open - 1)),
                     std::string(text.substr(close + 1))};
}

/// The parts of a message, joined.
std::string join(std::initializer_list<std::string_view> parts) {
    std::string out;
    for (const auto part : parts) {
        out += part;
    }
    return out;
}

/// A path as the GNU tools quote it, without the quotes: shell_quote wraps
/// a name that needs quoting in single quotes, escaping an inner one as
/// '\''. A double-quoted name is unwrapped the same way.
std::string unquoted(std::string_view path) {
    if (path.size() >= 2 && path.front() == '\'' && path.back() == '\'') {
        std::string out(path.substr(1, path.size() - 2));
        std::string::size_type at = 0;
        while ((at = out.find("'\\''", at)) != std::string::npos) {
            out.replace(at, 4, "'");
        }
        return out;
    }
    if (path.size() >= 2 && path.front() == '"' && path.back() == '"') {
        std::string out(path.substr(1, path.size() - 2));
        std::string::size_type at = 0;
        while ((at = out.find("\\\"", at)) != std::string::npos) {
            out.replace(at, 2, "\"");
        }
        return out;
    }
    return std::string(path);
}

/// A GNU message about a quoted path, "cannot access 'P': R", in BusyBox's
/// words for the same failure, without the applet's name.
std::optional<std::string> quoted_form(std::string_view applet, std::string_view body) {
    // GNU's opening words, and BusyBox's; empty for BusyBox's plain "P: R".
    static constexpr std::array<std::pair<std::string_view, std::string_view>, 9> kQuoted = {{
        {"cannot access '", ""},
        {"cannot touch '", ""},
        {"failed to access '", ""},
        {"cannot remove '", "can't remove '"},
        {"cannot create directory '", "can't create directory '"},
        {"cannot stat '", "can't stat '"},
        {"failed to open '", "can't open '"},
        {"cannot open '", ""},
        {"invalid number of lines: '", "invalid number '"},
    }};
    const auto* match = std::find_if(kQuoted.begin(), kQuoted.end(), [&](const auto& entry) {
        return body.starts_with(entry.first);
    });
    const auto parts = quoted_and_rest(body);
    if (match == kQuoted.end() || !parts) {
        return std::nullopt;
    }
    auto [path, rest] = *parts;
    if (rest.starts_with(" for reading")) {
        rest.erase(0, std::string_view(" for reading").size());
    }
    std::string_view ours = match->second;
    if (match->first == "cannot open '" && applet == "tail") {
        ours = "can't open '";
    } else if (match->first == "cannot stat '" && applet == "mv") {
        ours = "can't rename '";
    }
    if (ours.empty()) {
        return join({path, rest});
    }
    return join({ours, path, "'", rest});
}

/// One GNU error line in the words BusyBox uses for the same failure, or
/// nothing to drop the line.
std::optional<std::string> busybox_line(std::string_view applet, std::string_view line) {
    const std::string lead = std::string(applet) + ": ";
    if (line.starts_with("Try '") || line.ends_with("Error is not recoverable: exiting now")) {
        return std::nullopt;
    }
    std::string child;
    if (line.starts_with("tar (child): ")) {  // GNU tar's gzip child: plain tar in BusyBox
        child = "tar: " + std::string(line.substr(13));
        line = child;
    }
    if (!line.starts_with(lead)) {
        return std::string(line);
    }
    const std::string_view body = line.substr(lead.size());
    if (auto quoted = quoted_form(applet, body)) {
        return lead + *quoted;
    }
    if (body.starts_with("cannot read: ")) {  // sort
        return join({lead, body.substr(std::string_view("cannot read: ").size())});
    }
    if (body.starts_with("can't read ")) {  // sed
        return join({lead, body.substr(std::string_view("can't read ").size())});
    }
    if (body.starts_with("cannot open \"")) {  // awk: cannot open "P" (R)
        const auto close = body.find("\" (");
        if (close != std::string_view::npos && body.ends_with(")")) {
            const auto path = body.substr(13, close - 13);
            const auto reason = body.substr(close + 3, body.size() - close - 4);
            return join({lead, path, ": ", reason});
        }
    }
    if (const auto at = body.find(": Cannot open: "); at != std::string_view::npos) {  // tar
        return join({lead, "can't open '", body.substr(0, at), "': ", body.substr(at + 15)});
    }
    if (body == "missing operand") {  // expr
        return lead + "too few arguments";
    }
    if (body.starts_with("you must specify a list")) {  // cut
        return lead + "expected a list of bytes, characters, or fields";
    }
    // cat, uniq and the checksums: "can't open 'P': R"; a directory is a
    // read error. The path arrives as the GNU tools quoted it, and the
    // quotes come off: BusyBox supplies its own.
    static constexpr std::array<std::string_view, 5> kOpeners = {
        "cat", "uniq", "md5sum", "sha256sum", "tee"};
    if (std::find(kOpeners.begin(), kOpeners.end(), applet) != kOpeners.end()) {
        if (const auto colon = body.rfind(": "); colon != std::string_view::npos) {
            const auto reason = body.substr(colon + 2);
            if (reason == "Is a directory" && applet == "cat") {
                return lead + "read error: Is a directory";
            }
            return join({lead, "can't open '", unquoted(body.substr(0, colon)), "': ", reason});
        }
    }
    return std::string(line);
}

std::string busybox_words(std::string_view applet, std::string_view error) {
    std::string out;
    std::size_t start = 0;
    while (start < error.size()) {
        auto end = error.find('\n', start);
        if (end == std::string_view::npos) {
            end = error.size();
        }
        if (const auto line = busybox_line(applet, error.substr(start, end - start))) {
            out += *line;
            out += '\n';
        }
        start = end + 1;
    }
    return out;
}

}  // namespace

namespace {

/// BusyBox 1.19 chattr prints its usage for a -v with no value, a flag
/// letter it does not know, or no file after the flags.
bool chattr_shows_usage(const std::vector<std::string>& argv) {
    static constexpr std::string_view kFlags = "ASDacdijsTtu";
    std::size_t i = 1;
    for (; i < argv.size(); ++i) {
        const std::string& word = argv[i];
        if (word == "-R") {
            continue;
        }
        if (word == "-v") {
            if (++i >= argv.size()) {
                return true;
            }
            continue;
        }
        if (word.empty() || (word[0] != '-' && word[0] != '+' && word[0] != '=')) {
            break;
        }
        if (word.find_first_not_of(kFlags, 1) != std::string::npos) {
            return true;
        }
    }
    return i >= argv.size();
}

/// printenv NAME...: each value it finds, and status 1 when one is missing.
/// BusyBox takes no options, so -x is a name too.
ssh::CommandOutcome printenv_values(const ssh::ShellContext& context,
                                    const std::vector<std::string>& argv) {
    ssh::CommandOutcome outcome;
    for (std::size_t i = 1; i < argv.size(); ++i) {
        const auto found = context.env.find(argv[i]);
        if (found == context.env.end()) {
            outcome.status = 1;
        } else {
            outcome.output += found->second + "\n";
        }
    }
    return outcome;
}

}  // namespace

std::optional<std::string> busybox_usage(std::string_view applet) {
    const auto usage = usage_of(applet);
    if (!usage) {
        return std::nullopt;
    }
    // bb_show_usage in 1.19 writes "Usage: ", the name, a space and the
    // text, then two newlines: the space stays when the applet takes
    // nothing, as in "Usage: true ".
    std::string text = std::string(kHeader) + std::string(*usage) + "\n";
    const std::string line = "\nUsage: " + std::string(applet);
    if (const auto at = text.find(line);
        at != std::string::npos && text.compare(at + line.size(), 1, "\n") == 0) {
        text.insert(at + line.size(), " ");
    }
    return text;
}

namespace {

/// An applet that reads no options, or parses its own: only a lone --help,
/// which BusyBox catches before the applet runs, prints a usage.
ssh::CommandHandler own_arguments(ssh::CommandHandler inner, std::string name) {
    return [inner = std::move(inner), name = std::move(name)](
               ssh::ShellContext& context, const std::vector<std::string>& argv) {
        if ((argv.size() == 2 && argv[1] == "--help") ||
            (name == "chattr" && chattr_shows_usage(argv))) {
            ssh::CommandOutcome outcome;
            outcome.error = busybox_usage(name).value_or("");
            outcome.status = 1;
            return outcome;
        }
        if (name == "printenv" && argv.size() > 1) {
            return printenv_values(context, argv);
        }
        return inner(context, argv);
    };
}

/// The status BusyBox gives where the GNU tool behind an applet differs:
/// 1 where GNU ls, sed, awk and tar give 2, and 2 for expr's too few
/// arguments.
int busybox_status(const std::string& name, const ssh::CommandOutcome& outcome) {
    if (outcome.status == 2 && (name == "ls" || name == "sed" || name == "awk" || name == "tar")) {
        return 1;
    }
    if (name == "expr" && outcome.error.ends_with("too few arguments\n")) {
        return 2;
    }
    return outcome.status;
}

/// An applet with a usage: its arguments are checked first, and its
/// messages and status are BusyBox's.
ssh::CommandHandler checked_applet(ssh::CommandHandler inner,
                                   std::string name,
                                   std::optional<std::string_view> usage) {
    return [inner = std::move(inner), name = std::move(name), usage](
               ssh::ShellContext& context, const std::vector<std::string>& argv) {
        if (usage) {
            if (auto refused = check_arguments(name, *usage, argv)) {
                return std::move(*refused);
            }
        }
        ssh::CommandOutcome outcome = inner(context, argv);
        if (!outcome.error.empty()) {
            outcome.error = busybox_words(name, outcome.error);
        }
        outcome.status = busybox_status(name, outcome);
        return outcome;
    };
}

}  // namespace

void add_applet_words(ssh::CommandRegistry& registry) {
    static constexpr std::array<std::string_view, 12> kOwnArguments = {"ps",
                                                                       "free",
                                                                       "uptime",
                                                                       "top",
                                                                       "who",
                                                                       "find",
                                                                       "init",
                                                                       "sh",
                                                                       "pwd",
                                                                       "echo",
                                                                       "printenv",
                                                                       "chattr"};
    for (const auto& name : registry.names()) {
        const ssh::CommandHandler* handler = registry.find(name);
        if (handler == nullptr || name == "busybox" || name == "/bin/busybox") {
            continue;
        }
        if (std::ranges::find(kOwnArguments, name) != kOwnArguments.end()) {
            registry.add(name, own_arguments(*handler, name));
        } else {
            registry.add(name, checked_applet(*handler, name, usage_of(name)));
        }
    }
}

}  // namespace arapuca::telnet
