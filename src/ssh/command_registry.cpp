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
#include <arapuca/ssh/pattern.hpp>
#include <arapuca/ssh/regex.hpp>
#include <arapuca/ssh/shell.hpp>
#include <arapuca/ssh/shell_text.hpp>

#include <algorithm>
#include <array>
#include <cctype>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <ctime>
#include <format>
#include <iomanip>
#include <memory>
#include <optional>
#include <ranges>
#include <span>
#include <sstream>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace arapuca::ssh {
namespace {

/// A whole decimal number, as history's offsets and counts are written;
/// nothing for anything else.
std::optional<std::size_t> whole_number(std::string_view text) {
    std::size_t value = 0;
    const auto* end = std::span(text).subspan(text.size()).data();
    const auto [stop, error] = std::from_chars(text.data(), end, value);
    if (text.empty() || error != std::errc{} || stop != end) {
        return std::nullopt;
    }
    return value;
}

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

/// Whether the session's user may read the file an operand names, links
/// followed: /etc/shadow and /root stay closed to a non-root login.
bool readable(const ShellContext& context, const std::string& operand) {
    const auto canonical = context.vfs.canonical(context.resolve(operand), true);
    return canonical && may_read(context, *canonical);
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

/// Arguments that are not option flags. An empty argument is an operand,
/// as `ls ""` is a request for a file with no name.
std::vector<std::string> operands(const std::vector<std::string>& argv) {
    std::vector<std::string> out;
    for (std::size_t i = 1; i < argv.size(); ++i) {
        if (argv[i].empty() || argv[i].front() != '-') {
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

/// One entry of a listing: the name ls prints and the node behind it, which
/// is the link itself for a link.
struct ListedEntry {
    std::string name;
    const VfsNode* node;
};

/// 1K blocks a node takes on ext4 with 4K blocks, as `total` adds them: a
/// directory takes one block, a short link none, a file its size rounded up.
std::size_t blocks_of(const VfsNode& node) {
    if (node.is_link()) {
        return 0;
    }
    return (node.size() + 4095) / 4096 * 4;
}

/// The size column of `ls -l`. A character device shows its major and minor
/// numbers there instead; /dev/null, 1 and 3, is the only one in the tree.
std::string size_column(const VfsNode& node, bool human) {
    if (node.mode.starts_with('c')) {
        return "1, 3";
    }
    if (!human || node.size() < 1024) {
        return std::to_string(node.size());
    }
    auto size = static_cast<double>(node.size());
    std::size_t power = 0;
    constexpr std::string_view kUnits = " KMGTPE";
    while (size >= 1024 && power + 1 < kUnits.size()) {
        size /= 1024;
        ++power;
    }
    return size < 10 ? std::format("{:.1f}{}", size, kUnits[power])
                     : std::format("{:.0f}{}", size, kUnits[power]);
}

/// The lines of `ls -l`, with the columns as wide as their widest entry, as
/// GNU ls aligns them.
std::vector<std::string> long_lines(const std::vector<ListedEntry>& entries, bool human) {
    std::size_t links_width = 0;
    std::size_t owner_width = 0;
    std::size_t group_width = 0;
    std::size_t size_width = 0;
    const auto link_count = [](const VfsNode& node) {
        std::size_t subdirectories = 0;
        for (const auto& [name, child] : node.children) {
            subdirectories += child.is_directory ? 1 : 0;
        }
        return node.is_directory ? std::to_string(2 + subdirectories) : std::string("1");
    };
    for (const auto& entry : entries) {
        links_width = std::max(links_width, link_count(*entry.node).size());
        owner_width = std::max(owner_width, entry.node->owner.size());
        group_width = std::max(group_width, entry.node->group.size());
        size_width = std::max(size_width, size_column(*entry.node, human).size());
    }
    const auto pad_left = [](const std::string& text, std::size_t width) {
        return std::string(width - std::min(width, text.size()), ' ') + text;
    };
    const auto pad_right = [](const std::string& text, std::size_t width) {
        return text + std::string(width - std::min(width, text.size()), ' ');
    };

    std::vector<std::string> lines;
    lines.reserve(entries.size());
    for (const auto& entry : entries) {
        const VfsNode& node = *entry.node;
        std::string mode = node.mode;
        if (mode.empty()) {
            mode = node.is_directory ? "drwxr-xr-x" : "-rw-r--r--";
        }
        std::string line =
            mode + " " + pad_left(link_count(node), links_width) + " " +
            pad_right(node.owner, owner_width) + " " + pad_right(node.group, group_width) + " " +
            pad_left(size_column(node, human), size_width) + " " + node.mtime + " " + entry.name;
        if (node.is_link()) {
            line += " -> " + node.link_target;
        }
        lines.push_back(std::move(line));
    }
    return lines;
}

/// GNU ls's column layout: the most columns that fit the width, filled down
/// each column first, each column as wide as its longest name plus two, and
/// the gaps filled with tabs at every eighth position, then spaces.
std::string in_columns(const std::vector<std::string>& names, std::size_t width) {
    constexpr std::size_t kMinColumnWidth = 3;
    const std::size_t count = names.size();
    if (count == 0) {
        return {};
    }
    const std::size_t max_columns =
        std::min(count, std::max<std::size_t>(1, width / kMinColumnWidth));

    // For each candidate number of columns, the width of each column and
    // whether the line still fits.
    struct Candidate {
        bool fits = true;
        std::size_t line = 0;
        std::vector<std::size_t> columns;
    };

    std::vector<Candidate> candidates(max_columns);
    for (std::size_t i = 0; i < max_columns; ++i) {
        candidates[i].line = (i + 1) * kMinColumnWidth;
        candidates[i].columns.assign(i + 1, kMinColumnWidth);
    }
    for (std::size_t file = 0; file < count; ++file) {
        for (std::size_t i = 0; i < max_columns; ++i) {
            Candidate& candidate = candidates[i];
            if (!candidate.fits) {
                continue;
            }
            const std::size_t rows = (count + i) / (i + 1);
            const std::size_t column = file / rows;
            const std::size_t length = names[file].size() + (column == i ? 0 : 2);
            if (candidate.columns[column] < length) {
                candidate.line += length - candidate.columns[column];
                candidate.columns[column] = length;
                candidate.fits = candidate.line < width;
            }
        }
    }
    std::size_t columns = max_columns;
    while (columns > 1 && !candidates[columns - 1].fits) {
        --columns;
    }
    const auto& widths = candidates[columns - 1].columns;
    const std::size_t rows = (count + columns - 1) / columns;

    std::string out;
    for (std::size_t row = 0; row < rows; ++row) {
        std::size_t column = 0;
        std::size_t position = 0;
        std::size_t file = row;
        while (true) {
            out += names[file];
            const std::size_t end = position + names[file].size();
            const std::size_t next = position + widths[column];
            file += rows;
            if (file >= count) {
                break;
            }
            std::size_t from = end;
            while (from < next) {
                if (next / 8 > (from + 1) / 8) {
                    out += '\t';
                    from += 8 - from % 8;
                } else {
                    out += ' ';
                    ++from;
                }
            }
            position = next;
            ++column;
        }
        out += '\n';
    }
    return out;
}

// --- individual commands --------------------------------------------------

/// The entries of one directory as ls shows them: . and .. first with -a,
/// hidden names only with -a or -A. A link inside is listed as itself.
std::vector<ListedEntry> directory_entries(const ShellContext& context,
                                           const std::string& path,
                                           const VfsNode& node,
                                           bool show_dots,
                                           bool show_hidden) {
    std::vector<ListedEntry> entries;
    if (show_dots) {
        const VfsNode* parent = context.vfs.find(path + "/..");
        entries.push_back({".", &node});
        entries.push_back({"..", parent != nullptr ? parent : &node});
    }
    for (const auto& [name, child] : node.children) {
        if (!show_hidden && !name.empty() && name.front() == '.') {
            continue;
        }
        entries.push_back({name, &child});
    }
    return entries;
}

/// The width ls fills: $COLUMNS when it is a number, else the terminal's,
/// else 80.
std::size_t listing_width(const ShellContext& context) {
    if (const auto found = context.env.find("COLUMNS"); found != context.env.end()) {
        const std::string& text = found->second;
        std::size_t value = 0;
        const bool digits =
            !text.empty() && text.size() <= 6 &&
            std::all_of(text.begin(), text.end(), [](char c) { return c >= '0' && c <= '9'; });
        if (digits) {
            for (const char c : text) {
                value = value * 10 + static_cast<std::size_t>(c - '0');
            }
        }
        if (value > 0) {
            return std::min<std::size_t>(value, 512);
        }
    }
    return context.output_is_terminal ? context.terminal_columns : 80;
}

/// One block of ls output: the entries of a directory, or the files named
/// on the command line, in the format the flags ask for.
std::string render_listing(const ShellContext& context,
                           const std::vector<std::string>& argv,
                           const std::vector<ListedEntry>& entries,
                           bool listing) {
    std::string out;
    if (has_flag(argv, 'l')) {
        if (listing) {
            std::size_t blocks = 0;
            for (const auto& entry : entries) {
                blocks += blocks_of(*entry.node);
            }
            out += "total " + std::to_string(blocks) + "\n";
        }
        for (const auto& line : long_lines(entries, has_flag(argv, 'h'))) {
            out += line + "\n";
        }
        return out;
    }
    std::vector<std::string> names;
    names.reserve(entries.size());
    for (const auto& entry : entries) {
        names.push_back(entry.name);
    }
    if (has_flag(argv, '1') || (!context.output_is_terminal && !has_flag(argv, 'C'))) {
        for (const auto& name : names) {
            out += name + "\n";
        }
        return out;
    }
    return in_columns(names, listing_width(context));
}

std::string child_path(std::string_view parent, std::string_view child) {
    std::string path(parent);
    if (!parent.ends_with('/')) {
        path += '/';
    }
    path += child;
    return path;
}

/// GNU ls with several operands: the errors first, then the files named,
/// together and sorted, then each directory under its own name.
// Keep GNU ls operand handling, ordering and rendering in one place.
// NOLINTNEXTLINE(readability-function-cognitive-complexity)
CommandOutcome cmd_ls(ShellContext& context, const std::vector<std::string>& argv) {
    auto targets = operands(argv);
    const bool implicit = targets.empty();
    if (implicit) {
        targets.emplace_back(".");
    }

    const bool long_format = has_flag(argv, 'l');
    // -a also lists . and .., -A only the hidden entries.
    const bool show_dots = has_flag(argv, 'a');
    const bool show_hidden = show_dots || has_flag(argv, 'A');
    const bool directory_itself = has_flag(argv, 'd');

    CommandOutcome outcome;
    std::vector<ListedEntry> files;
    std::vector<std::pair<std::string, const VfsNode*>> directories;
    for (const auto& operand : targets) {
        const std::string path = context.resolve(operand);
        // A link named on the command line is followed, except by -l and
        // -d, which show the link itself unless the name ends in a slash.
        const VfsNode* link = operand.empty() ? nullptr : context.vfs.find_link(path);
        const VfsNode* node = context.find(operand);
        const bool show_link = link != nullptr && link->is_link() &&
                               (long_format || directory_itself || node == nullptr) &&
                               !operand.ends_with('/');
        if (show_link) {
            node = link;
        }
        if (node == nullptr) {
            outcome.error +=
                "ls: cannot access '" + operand + "': " + context.missing_reason(operand) + "\n";
            outcome.status = 2;
            continue;
        }
        if (node->is_directory && !directory_itself) {
            if (!may_list(context, context.vfs.canonical(path, true).value_or(path))) {
                outcome.error += "ls: cannot open directory '" + operand + "': Permission denied\n";
                outcome.status = 2;
                continue;
            }
            directories.emplace_back(operand, node);
        } else {
            files.push_back({implicit ? path : operand, node});
        }
    }

    const bool by_size = has_flag(argv, 'S');
    const bool by_time = has_flag(argv, 't');
    const bool reverse = has_flag(argv, 'r');
    const bool by_extension = has_flag(argv, 'X');
    const bool by_version = has_flag(argv, 'v');
    const bool recursive = !directory_itself && has_flag(argv, 'R');
    const auto less = [&](const ListedEntry& a, const ListedEntry& b) {
        const auto order = [&](const ListedEntry& first, const ListedEntry& second) {
            if (by_size && first.node->size() != second.node->size()) {
                return first.node->size() > second.node->size();
            }
            if (by_time && first.node->mtime_order != second.node->mtime_order) {
                return first.node->mtime_order > second.node->mtime_order;
            }
            if (by_extension) {
                const auto extension = [](std::string_view name) {
                    const auto dot = name.rfind('.');
                    return dot == std::string_view::npos || dot == 0 ? std::string_view()
                                                                     : name.substr(dot + 1);
                };
                const auto x = extension(first.name);
                const auto y = extension(second.name);
                if (x != y) {
                    return x < y;
                }
            }
            if (by_version) {
                return version_compare(first.name, second.name) < 0;
            }
            return first.name < second.name;
        };
        return reverse ? order(b, a) : order(a, b);
    };
    std::sort(files.begin(), files.end(), less);
    std::sort(directories.begin(), directories.end(), [&](const auto& a, const auto& b) {
        return less({a.first, a.second}, {b.first, b.second});
    });
    std::reverse(directories.begin(), directories.end());
    if (!files.empty()) {
        outcome.output += render_listing(context, argv, files, false);
    }
    std::size_t visited = 0;
    while (!directories.empty() && outcome.output.size() < limits::kMaxPipeBytes &&
           visited++ < limits::kMaxGlobMatches) {
        auto [operand, node] = std::move(directories.back());
        directories.pop_back();
        if (!outcome.output.empty()) {
            outcome.output += "\n";
        }
        if (recursive || targets.size() > 1) {
            outcome.output += operand + ":\n";
        }
        auto entries =
            directory_entries(context, context.resolve(operand), *node, show_dots, show_hidden);
        if (by_size || by_time || reverse || by_extension || by_version) {
            std::sort(entries.begin(), entries.end(), less);
        }
        outcome.output += render_listing(context, argv, entries, true);
        if (recursive) {
            for (const auto& entry : entries | std::views::reverse) {
                if (entry.node->is_directory && entry.name != "." && entry.name != "..") {
                    const std::string child = child_path(operand, entry.name);
                    if (!may_list(context,
                                  context.vfs.canonical(context.resolve(child), true)
                                      .value_or(context.resolve(child)))) {
                        outcome.error +=
                            "ls: cannot open directory '" + child + "': Permission denied\n";
                        outcome.status = 2;
                        continue;
                    }
                    directories.emplace_back(child, entry.node);
                }
            }
        }
    }
    return outcome;
}

CommandOutcome cmd_cd(ShellContext& context, const std::vector<std::string>& argv) {
    const auto targets = operands(argv);
    const std::string requested = targets.empty() ? context.home() : targets.front();
    if (requested.empty()) {
        return ok();  // bash's cd does nothing with an empty operand
    }
    const std::string path = requested == "-" ? context.home() : context.resolve(requested);

    const VfsNode* node = requested == "-" ? context.vfs.find(path) : context.find(requested);
    if (node == nullptr) {
        if (const VfsNode* file = context.vfs.find(path); file != nullptr && !file->is_directory) {
            return fail("bash: cd: " + requested + ": Not a directory\n");
        }
        return fail("bash: cd: " + requested + ": " + context.missing_reason(requested) + "\n");
    }
    if (!node->is_directory) {
        return fail("bash: cd: " + requested + ": Not a directory\n");
    }
    context.cwd = path;
    return ok();
}

CommandOutcome cmd_pwd(ShellContext& context, const std::vector<std::string>& argv) {
    // BusyBox 1.19.4's pwd takes no options at all (its usage is just
    // "pwd"), so on the camera every argument is ignored and the directory
    // is printed, even -x. The -L/-P handling below is the GNU shell's.
    if (context.persona == Persona::Busybox) {
        return ok(context.cwd + "\n");
    }
    // -L prints the logical directory, the path as typed: cd stores the
    // resolved but unfollowed path in context.cwd, so that is already it.
    // -P prints the physical one, every link replaced by its target. The
    // last of -L/-P wins, as in bash; anything else is an invalid option.
    bool physical = false;
    for (std::size_t i = 1; i < argv.size(); ++i) {
        const std::string& word = argv[i];
        if (word == "--") {
            break;
        }
        if (word.size() > 1 && word[0] == '-' && word[1] != '-') {
            for (const char flag : word.substr(1)) {
                if (flag == 'L') {
                    physical = false;
                } else if (flag == 'P') {
                    physical = true;
                } else {
                    return fail("pwd: invalid option -- '" + std::string(1, flag) +
                                    "'\nTry 'pwd --help' for more information.\n",
                                1);
                }
            }
            continue;
        }
        // bash warns on stderr and prints anyway; the operand changes nothing.
        CommandOutcome outcome;
        outcome.error = "pwd: ignoring non-option arguments\n";
        outcome.output = (physical ? context.vfs.canonical(context.cwd, true).value_or(context.cwd)
                                   : context.cwd) +
                         "\n";
        return outcome;
    }
    if (physical) {
        return ok(context.vfs.canonical(context.cwd, true).value_or(context.cwd) + "\n");
    }
    return ok(context.cwd + "\n");
}

CommandOutcome cmd_whoami(ShellContext& context, const std::vector<std::string>& /*argv*/) {
    return ok(context.username + "\n");
}

CommandOutcome cmd_id(ShellContext& context, const std::vector<std::string>& argv) {
    // One identity for id, $UID and /proc/self/status: passwd and group
    // decide, with a stable fallback for a login they do not name.
    const Identity identity = identity_of(context);
    const std::string& user = context.username;
    std::string flags;
    for (std::size_t i = 1; i < argv.size() && argv[i].starts_with('-'); ++i) {
        flags += argv[i].substr(1);
    }
    const bool names = flags.find('n') != std::string::npos;
    if (flags.find_first_of("ugG") != std::string::npos) {
        if (flags.find('G') != std::string::npos) {
            std::string out;
            for (const auto& [gid, name] : identity.groups) {
                if (!out.empty()) {
                    out += ' ';
                }
                out += names ? name : std::to_string(gid);
            }
            return ok(out + "\n");
        }
        if (flags.find('g') != std::string::npos) {
            return ok((names ? identity.groups.front().second : std::to_string(identity.gid)) +
                      "\n");
        }
        return ok((names ? user : std::to_string(identity.uid)) + "\n");
    }
    std::string groups;
    for (const auto& [gid, name] : identity.groups) {
        if (!groups.empty()) {
            groups += ',';
        }
        groups += std::to_string(gid) + "(" + name + ")";
    }
    return ok(std::format("uid={}({}) gid={}({}) groups={}\n",
                          identity.uid,
                          user,
                          identity.gid,
                          identity.groups.front().second,
                          groups));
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
        const VfsNode* node = context.find(target);
        if (node == nullptr) {
            outcome.error +=
                "cat: " + shell_quote(target) + ": " + context.missing_reason(target) + "\n";
            outcome.status = 1;
            continue;
        }
        if (node->is_directory) {
            outcome.error += "cat: " + shell_quote(target) + ": Is a directory\n";
            outcome.status = 1;
            continue;
        }
        if (!readable(context, target)) {
            outcome.error += "cat: " + shell_quote(target) + ": Permission denied\n";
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

// The echo builtin always runs first, so this handler is not what prints.
// The registration is what matters: the registry is the catalogue of the
// commands attackers type, and the coverage test pins echo in it, as it
// does cd, exit and history, which are builtins with registry entries
// too. Removing it as dead code would take echo out of the catalogue.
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

/// --- Live process, memory and disk state (H24) ---------------------------
/// ps, top, free, df, uptime and w used to print frozen strings. The
/// process list, the session's start, the memory in /proc/meminfo, the
/// sizes in the fake filesystem and the load averages in /proc/loadavg are
/// the fake state, so these commands read them. The sizes a process shows
/// (VSZ/RSS) stay the persona's fixed numbers: the fake state has no
/// per-process memory accounting.

std::string join_words(const std::vector<std::string>& words) {
    std::string joined;
    for (const std::string& word : words) {
        joined += (joined.empty() ? "" : " ") + word;
    }
    return joined;
}

/// The session's clock, as date prints it: the real UTC time.
std::string clock_hms() {
    const std::time_t now = std::time(nullptr);
    std::tm utc{};
    if (::gmtime_r(&now, &utc) == nullptr) {
        return "00:00:00";
    }
    std::ostringstream out;
    out << std::put_time(&utc, "%T");
    return out.str();
}

/// HH:MM of a time point, as ps START and w LOGIN@ show it.
std::string clock_hm(std::chrono::system_clock::time_point when) {
    const std::time_t time = std::chrono::system_clock::to_time_t(when);
    std::tm utc{};
    if (::gmtime_r(&time, &utc) == nullptr) {
        return "00:00";
    }
    std::ostringstream out;
    out << std::put_time(&utc, "%H:%M");
    return out.str();
}

/// How long the host has been up, in procps' words: from the persisted
/// boot epoch, not from the login. A session that just started on a host
/// up for five days says five days, as /proc/uptime does.
std::string uptime_words(const ShellContext& context) {
    const long long seconds = static_cast<long long>(host_clock(context)->uptime_seconds());
    const long long days = seconds / 86400;
    const long long hours = (seconds % 86400) / 3600;
    const long long minutes = (seconds % 3600) / 60;
    if (days > 0) {
        return std::format("{} day{},  {}:{:02d}", days, days == 1 ? "" : "s", hours, minutes);
    }
    if (hours > 0) {
        return std::format("{}:{:02d}", hours, minutes);
    }
    return std::format("{} min", minutes);
}

/// The three load averages /proc/loadavg reports for this session.
std::array<std::string, 3> load_average(const ShellContext& context) {
    std::array<std::string, 3> loads{"0.08", "0.12", "0.09"};
    const VfsNode* node = context.find("/proc/loadavg");
    if (node == nullptr) {
        return loads;
    }
    std::istringstream in(node->content);
    for (std::string& load : loads) {
        if (!(in >> load)) {
            break;
        }
    }
    return loads;
}

/// The first line of uptime, and of top and w, which share it.
std::string uptime_line(const ShellContext& context) {
    const auto loads = load_average(context);
    return std::format(" {} up {},  1 user,  load average: {}, {}, {}\n",
                       clock_hms(),
                       uptime_words(context),
                       loads[0],
                       loads[1],
                       loads[2]);
}

/// A meminfo value, in KiB; 0 when the file or the key is missing.
std::uint64_t meminfo_kib(const ShellContext& context, std::string_view key) {
    const VfsNode* node = context.find("/proc/meminfo");
    if (node == nullptr) {
        return 0;
    }
    for (const std::string& line : lines_of(node->content)) {
        if (line.starts_with(key) && line.size() > key.size() && line[key.size()] == ':') {
            std::istringstream in(line.substr(key.size() + 1));
            std::uint64_t value = 0;
            in >> value;
            return value;
        }
    }
    return 0;
}

struct Memory {
    std::uint64_t total = 0;
    std::uint64_t used = 0;
    std::uint64_t free = 0;
    std::uint64_t shared = 0;
    std::uint64_t buff_cache = 0;
    std::uint64_t available = 0;
    std::uint64_t swap_total = 0;
    std::uint64_t swap_free = 0;
};

/// Memory from /proc/meminfo, with procps' arithmetic: used is total minus
/// free, buffers, cached and reclaimable slab; buff/cache is those three.
Memory read_memory(const ShellContext& context) {
    const std::uint64_t total = meminfo_kib(context, "MemTotal");
    if (total == 0) {
        // /proc/meminfo is part of the frozen filesystem; this only covers
        // a session built without it.
        return Memory{4030400, 1148848, 792504, 12544, 2089048, 2574592, 0, 0};
    }
    Memory memory;
    memory.total = total;
    memory.free = meminfo_kib(context, "MemFree");
    memory.shared = meminfo_kib(context, "Shmem");
    memory.buff_cache = meminfo_kib(context, "Buffers") + meminfo_kib(context, "Cached") +
                        meminfo_kib(context, "SReclaimable");
    memory.available = meminfo_kib(context, "MemAvailable");
    memory.used = total - std::min(total, memory.free + memory.buff_cache);
    memory.swap_total = meminfo_kib(context, "SwapTotal");
    memory.swap_free = meminfo_kib(context, "SwapFree");
    return memory;
}

/// KiB as free -h prints it: one decimal in GiB, whole MiB, 0B for nothing.
std::string free_human(std::uint64_t kib) {
    if (kib == 0) {
        return "0B";
    }
    if (kib >= std::uint64_t{1024} * 1024) {
        return std::format("{:.1f}Gi", static_cast<double>(kib) / 1048576.0);
    }
    if (kib >= 1024) {
        return std::format("{}Mi", (kib + 512) / 1024);
    }
    return std::format("{}Ki", kib);
}

/// KiB as df -h prints it: the largest unit, one decimal below 10, whole
/// above (rounded up, as the old table did: 78.6 GiB showed as 79G).
std::string df_human(std::uint64_t kib) {
    if (kib == 0) {
        return "0";
    }
    if (kib >= std::uint64_t{1024} * 1024) {
        const double gib = static_cast<double>(kib) / 1048576.0;
        if (gib < 10.0) {
            return std::format("{:.1f}G", gib);
        }
        return std::format("{}G", static_cast<std::uint64_t>(std::ceil(gib)));
    }
    if (kib >= 1024) {
        const double mib = static_cast<double>(kib) / 1024.0;
        if (mib < 10.0) {
            return std::format("{:.1f}M", mib);
        }
        return std::format("{}M", static_cast<std::uint64_t>(std::ceil(mib)));
    }
    return std::format("{}K", kib);
}

/// The fake disk's used space: every file and directory in the virtual
/// filesystem, at the size ls shows, in 1K blocks. Links count for
/// themselves, never followed.
std::uint64_t vfs_used_kib(const ShellContext& context) {
    std::uint64_t bytes = 0;
    std::vector<std::string> stack{"/"};
    while (!stack.empty()) {
        const std::string path = std::move(stack.back());
        stack.pop_back();
        for (const std::string& name : context.vfs.list(path)) {
            std::string child = path == "/" ? std::string() : path;
            child += '/';
            child += name;
            const VfsNode* node = context.vfs.find_link(child);
            if (node == nullptr) {
                continue;
            }
            bytes += node->size();
            if (node->is_directory) {
                stack.push_back(child);
            }
        }
    }
    return (bytes + 1023) / 1024;
}

struct LiveProcess {
    std::string user;
    int pid = 0;
    std::string command;
    std::uint64_t vsz = 0;  ///< KiB, the persona's fixed size for the kind
    std::uint64_t rss = 0;
    std::uint64_t shr = 0;
    std::string tty = "?";
    std::string state = "S";
    std::string start;
    double mem_percent = 0.0;
    std::string cpu_time = "0:00";
};

/// The processes that actually exist in this session: the sshd that owns
/// it, the shell, the session's daemons, and the command itself. Finished
/// background jobs are not here: they are done, and ps would not list them.
std::vector<LiveProcess> live_processes(const ShellContext& context,
                                        const std::string& self,
                                        const std::string& self_state) {
    const std::uint64_t total = read_memory(context).total;
    const auto percent = [total](std::uint64_t rss) {
        return total == 0 ? 0.0 : static_cast<double>(rss) * 100.0 / static_cast<double>(total);
    };
    const std::string start = clock_hm(context.login_time);
    const auto clock = host_clock(context);
    const double uptime = clock->uptime_seconds();
    // procps shows the start date once a process is a day old.
    std::string boot_start = start;
    {
        const std::time_t boot = clock->boot_epoch();
        std::tm utc{};
        if (::gmtime_r(&boot, &utc) != nullptr) {
            std::ostringstream out;
            out << std::put_time(&utc, uptime >= 86400.0 ? "%b%d" : "%H:%M");
            boot_start = out.str();
        }
    }
    const auto cpu_time = [uptime](double rate) {
        const auto seconds = static_cast<long long>(uptime * rate);
        if (seconds >= 3600) {
            return std::format(
                "{}:{:02d}:{:02d}", seconds / 3600, (seconds / 60) % 60, seconds % 60);
        }
        return std::format("{}:{:02d}", seconds / 60, seconds % 60);
    };
    std::vector<LiveProcess> processes;
    for (const SystemProcess& process : host_system_processes()) {
        processes.push_back({process.user,
                             process.pid,
                             process.command,
                             process.vsz,
                             process.rss,
                             process.rss / 2,
                             "?",
                             process.state,
                             boot_start,
                             percent(process.rss),
                             cpu_time(process.cpu_rate)});
    }
    processes.push_back({"root",
                         context.parent_pid,
                         "sshd: " + context.username + " [priv]",
                         17204,
                         6980,
                         4096,
                         "?",
                         "Ss",
                         start,
                         percent(6980),
                         "0:00"});
    processes.push_back({context.username,
                         context.pid,
                         "-bash",
                         9284,
                         3120,
                         2048,
                         "pts/0",
                         "Ss",
                         start,
                         percent(3120),
                         "0:00"});
    for (const ShellContext::Daemon& daemon : context.daemons) {
        std::string command = daemon.cmdline;
        std::ranges::replace(command, '\0', ' ');
        while (!command.empty() && command.back() == ' ') {
            command.pop_back();
        }
        if (command.empty()) {
            command = daemon.comm;
        }
        processes.push_back({context.username,
                             daemon.pid,
                             command,
                             8192,
                             2048,
                             1024,
                             "?",
                             "S",
                             start,
                             percent(2048),
                             "0:00"});
    }
    const int self_pid = context.command_pid != 0 ? context.command_pid : context.next_pid;
    processes.push_back({context.username,
                         self_pid,
                         self,
                         9284,
                         3120,
                         1024,
                         "pts/0",
                         self_state,
                         start,
                         percent(3120),
                         "0:00"});
    std::ranges::sort(processes, {}, &LiveProcess::pid);
    return processes;
}

CommandOutcome cmd_ps(ShellContext& context, const std::vector<std::string>& argv) {
    if (has_flag(argv, 'a') || has_option(argv, "aux") || has_flag(argv, 'e')) {
        std::ostringstream out;
        out << "USER         PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND\n";
        for (const LiveProcess& process : live_processes(context, join_words(argv), "R+")) {
            out << std::format("{:<11}{:>5}  0.0 {:>4.1f} {:>6} {:>6} {:<9}{:<5}{:>5}  {:>4} {}\n",
                               process.user,
                               process.pid,
                               process.mem_percent,
                               process.vsz,
                               process.rss,
                               process.tty,
                               process.state,
                               process.start,
                               process.cpu_time,
                               process.command);
        }
        return ok(out.str());
    }
    // The shell and ps itself: ps names its own pid, which is the one
    // the command took when it started, not the next one in line.
    const int ps_pid = context.command_pid != 0 ? context.command_pid : context.next_pid;
    return ok(
        std::format("    PID TTY          TIME CMD\n"
                    "{:>7} pts/0    00:00:00 bash\n"
                    "{:>7} pts/0    00:00:00 ps\n",
                    context.pid,
                    ps_pid));
}

CommandOutcome cmd_top(ShellContext& context, const std::vector<std::string>& argv) {
    const Memory memory = read_memory(context);
    const std::vector<LiveProcess> processes = live_processes(context, join_words(argv), "R");
    const std::size_t total = processes.size();
    const auto loads = load_average(context);
    std::ostringstream out;
    out << std::format("top - {} up {},  1 user,  load average: {}, {}, {}\n",
                       clock_hms(),
                       uptime_words(context),
                       loads[0],
                       loads[1],
                       loads[2]);
    out << std::format(
        "Tasks: {} total, {:>3} running, {:>3} sleeping, {:>3} stopped, {:>3} "
        "zombie\n",
        total,
        1,
        total - 1,
        0,
        0);
    // No CPU accounting exists in the fake state, so the split stays the
    // persona's idle-system numbers; the memory lines are live.
    out << "%Cpu(s):  1.3 us,  0.7 sy,  0.0 ni, 97.8 id,  0.2 wa,  0.0 hi,  0.0 si,  0.0 st\n";
    out << std::format(
        "MiB Mem : {:>8.1f} total, {:>8.1f} free, {:>8.1f} used, {:>8.1f} "
        "buff/cache\n",
        static_cast<double>(memory.total) / 1024.0,
        static_cast<double>(memory.free) / 1024.0,
        static_cast<double>(memory.used) / 1024.0,
        static_cast<double>(memory.buff_cache) / 1024.0);
    out << std::format(
        "MiB Swap: {:>8.1f} total, {:>8.1f} free, {:>8.1f} used. {:>8.1f} avail "
        "Mem\n",
        static_cast<double>(memory.swap_total) / 1024.0,
        static_cast<double>(memory.swap_free) / 1024.0,
        static_cast<double>(memory.swap_total - memory.swap_free) / 1024.0,
        static_cast<double>(memory.available) / 1024.0);
    out << "\n    PID USER      PR  NI    VIRT    RES    SHR S  %CPU  %MEM     TIME+ COMMAND\n";
    for (const LiveProcess& process : processes) {
        out << std::format(
            "{:>7} {:<9}20   0 {:>7} {:>6} {:>6} {} {:>4.1f} {:>4.1f}   0:00.00 "
            "{}\n",
            process.pid,
            process.user,
            process.vsz,
            process.rss,
            process.shr,
            process.state,
            0.0,
            process.mem_percent,
            process.command);
        (void)process.cpu_time;
    }
    return ok(out.str());
}

CommandOutcome cmd_free(ShellContext& context, const std::vector<std::string>& argv) {
    const Memory memory = read_memory(context);
    if (has_flag(argv, 'h')) {
        std::ostringstream out;
        out << "               total        used        free      shared  buff/cache   available\n"
            << "Mem:    ";
        for (const std::string& value : {free_human(memory.total),
                                         free_human(memory.used),
                                         free_human(memory.free),
                                         free_human(memory.shared),
                                         free_human(memory.buff_cache),
                                         free_human(memory.available)}) {
            out << std::setw(12) << value;
        }
        out << "\nSwap:   " << std::setw(12) << free_human(memory.swap_total) << std::setw(12)
            << free_human(memory.swap_total - memory.swap_free) << std::setw(12)
            << free_human(memory.swap_free) << "\n";
        return ok(out.str());
    }
    // The same memory as /proc/meminfo, in KiB, scaled the way procps does:
    // a plain shift, so 4030400 KiB is 3935 MiB and 3 GiB.
    const std::array<std::uint64_t, 6> memory_kib = {
        memory.total, memory.used, memory.free, memory.shared, memory.buff_cache, memory.available};
    unsigned shift = 0;
    if (has_flag(argv, 'm') || has_option(argv, "--mega") || has_option(argv, "--mebi")) {
        shift = 10;
    } else if (has_flag(argv, 'g') || has_option(argv, "--giga") || has_option(argv, "--gibi")) {
        shift = 20;
    }
    std::ostringstream out;
    out << "               total        used        free      shared  buff/cache   available\n"
        << "Mem:    ";
    for (const auto kib : memory_kib) {
        out << std::setw(12) << (kib >> shift);
    }
    out << "\nSwap:   " << std::setw(12) << (memory.swap_total >> shift) << std::setw(12)
        << ((memory.swap_total - memory.swap_free) >> shift) << std::setw(12)
        << (memory.swap_free >> shift) << "\n";
    return ok(out.str());
}

CommandOutcome cmd_df(ShellContext& context, const std::vector<std::string>& argv) {
    // The persona's 79 GiB disk; the used space is the fake filesystem.
    const std::uint64_t total = 82437332;
    const std::uint64_t used = vfs_used_kib(context);
    const std::uint64_t available = total - std::min(total, used);
    const std::uint64_t percent = total == 0 ? 0 : used * 100 / total;
    const Memory memory = read_memory(context);
    const std::uint64_t shm = memory.total / 2;   // tmpfs defaults to half the RAM
    const std::uint64_t run = memory.total / 10;  // /run defaults to a tenth
    if (has_flag(argv, 'h')) {
        return ok(
            std::format("Filesystem      Size  Used Avail Use% Mounted on\n"
                        "{:<16}{:>4}  {:>4}  {:>4}  {}% /\n"
                        "{:<16}{:>4}  {:>4}  {:>4}  {}% /dev/shm\n"
                        "{:<16}{:>4}  {:>4}  {:>4}  {}% /run\n",
                        "/dev/vda1",
                        df_human(total),
                        df_human(used),
                        df_human(available),
                        percent,
                        "tmpfs",
                        df_human(shm),
                        "0",
                        df_human(shm),
                        0,
                        "tmpfs",
                        df_human(run),
                        "0",
                        df_human(run),
                        0));
    }
    return ok(
        std::format("Filesystem     1K-blocks     Used Available Use% Mounted on\n"
                    "{:<15}{:>9} {:>8}  {:>8}  {}% /\n"
                    "{:<15}{:>9} {:>8}  {:>8}  {}% /dev/shm\n",
                    "/dev/vda1",
                    total,
                    used,
                    available,
                    percent,
                    "tmpfs",
                    shm,
                    0,
                    shm,
                    0));
}

CommandOutcome cmd_uptime(ShellContext& context, const std::vector<std::string>& /*argv*/) {
    return ok(uptime_line(context));
}

/// bash's history: the lines of ~/.bash_history it read at login, then
/// this session's, numbered from the first and printed as "%5d  %s".
constexpr std::string_view kHistoryUsage =
    "history: usage: history [-c] [-d offset] [n] or history -anrw [filename] or history -ps "
    "arg [arg...]\n";

/// Reads ~/.bash_history into the history once, before the session's own
/// lines, as bash does at login.
void load_history_file(ShellContext& context, const std::string& file) {
    if (context.history_file_loaded) {
        return;
    }
    context.history_file_loaded = true;
    const VfsNode* node = context.vfs.find(file);
    if (node == nullptr || node->is_directory) {
        return;
    }
    std::vector<std::string> lines;
    std::istringstream in(node->content);
    for (std::string line; std::getline(in, line) && lines.size() < 1000;) {
        if (!line.empty()) {
            lines.push_back(line);
        }
    }
    for (const auto& line : std::ranges::reverse_view(lines)) {
        context.history_bytes += line.size();
        context.history.push_front(line);
    }
}

/// history -d offset: removes one entry.
CommandOutcome history_delete(ShellContext& context,
                              const std::vector<std::string>& argv,
                              std::size_t i) {
    if (i + 1 >= argv.size()) {
        return fail(
            "-bash: history: -d: option requires an argument\n" + std::string(kHistoryUsage), 2);
    }
    const std::string& offset = argv[i + 1];
    const std::size_t position = whole_number(offset).value_or(0);
    if (position == 0 || position > context.history.size()) {
        return fail("-bash: history: " + offset + ": history position out of range\n");
    }
    const auto entry = context.history.begin() + static_cast<std::ptrdiff_t>(position - 1);
    context.history_bytes -= entry->size();
    context.history.erase(entry);
    return ok();
}

/// history -p prints its arguments; -s stores them as one entry.
CommandOutcome history_words(ShellContext& context,
                             const std::vector<std::string>& argv,
                             std::size_t i) {
    const std::string& flag = argv[i];
    std::string out;
    std::string joined;
    for (std::size_t word = i + 1; word < argv.size(); ++word) {
        out += argv[word] + "\n";
        joined += (joined.empty() ? "" : " ") + argv[word];
    }
    if (flag.find('s') != std::string::npos && !joined.empty()) {
        context.history_bytes += joined.size();
        context.history.push_back(joined);
        return ok();
    }
    return ok(out);
}

/// One history option: everything but a count. Each ends the command.
CommandOutcome history_flag(ShellContext& context,
                            const std::vector<std::string>& argv,
                            std::size_t i,
                            const std::string& file) {
    const std::string& flag = argv[i];
    if (flag == "-c") {
        context.history.clear();
        context.history_bytes = 0;
        return ok();
    }
    if (flag == "-d") {
        return history_delete(context, argv, i);
    }
    if (flag.find_first_not_of("anrw", 1) != std::string::npos) {
        const auto bad = flag.find_first_not_of("anrwps", 1);
        if (bad == std::string::npos) {
            return history_words(context, argv, i);
        }
        return fail("-bash: history: -" + flag.substr(bad, 1) + ": invalid option\n" +
                        std::string(kHistoryUsage),
                    2);
    }
    if (flag.find('w') != std::string::npos) {
        std::string text;
        for (const auto& entry : context.history) {
            text += entry + "\n";
        }
        const std::string target = i + 1 < argv.size() ? context.resolve(argv[i + 1]) : file;
        if (!context.create_file(target, text)) {
            return fail("-bash: history: " + target + ": cannot create: Permission denied\n");
        }
    }
    return ok();  // -a, -n and -r change nothing a session can see
}

CommandOutcome cmd_history(ShellContext& context, const std::vector<std::string>& argv) {
    const std::string file = context.home() + "/.bash_history";
    load_history_file(context, file);
    std::size_t i = 1;
    if (i < argv.size() && argv[i] == "--") {
        ++i;
    } else if (i < argv.size() && argv[i].size() > 1 && argv[i][0] == '-') {
        return history_flag(context, argv, i, file);
    }
    std::size_t first = 0;
    if (i < argv.size()) {
        const std::string& count = argv[i];
        const auto parsed = whole_number(count);
        if (!parsed) {
            return fail("-bash: history: " + count + ": numeric argument required\n");
        }
        if (i + 1 < argv.size()) {
            return fail("-bash: history: too many arguments\n");
        }
        const std::size_t wanted = *parsed;
        first = wanted >= context.history.size() ? 0 : context.history.size() - wanted;
    }
    std::string out;
    for (std::size_t index = first; index < context.history.size(); ++index) {
        out += std::format("{:>5}  {}\n", index + 1, context.history[index]);
    }
    return ok(out);
}

}  // namespace

std::string ls_long_listing(const std::vector<std::pair<std::string, const VfsNode*>>& entries) {
    std::vector<ListedEntry> listed;
    listed.reserve(entries.size());
    for (const auto& [name, node] : entries) {
        listed.push_back({name, node});
    }
    std::string out;
    for (const std::string& line : long_lines(listed, false)) {
        out += line + "\n";
    }
    return out;
}

/// Where each program lives and where its manual page is. Ubuntu 22.04 has
/// a merged /usr and puts /usr/bin before /bin on PATH, so which answers
/// /usr/bin/bash, not /bin/bash. config/filesystem.yaml holds a file or link
/// at each path, and a test keeps the two in step.
const std::vector<KnownProgram>& known_programs() {
    static const std::vector<KnownProgram> kKnown = {
        {"apt", "/usr/bin/apt", "man8/apt.8.gz"},
        {"apt-get", "/usr/bin/apt-get", "man8/apt-get.8.gz"},
        {"awk", "/usr/bin/awk", "man1/awk.1.gz"},
        {"base64", "/usr/bin/base64", "man1/base64.1.gz"},
        {"basename", "/usr/bin/basename", "man1/basename.1.gz"},
        {"bash", "/usr/bin/bash", "man1/bash.1.gz"},
        {"cat", "/usr/bin/cat", "man1/cat.1.gz"},
        {"chattr", "/usr/bin/chattr", "man1/chattr.1.gz"},
        {"chmod", "/usr/bin/chmod", "man1/chmod.1.gz"},
        {"chown", "/usr/bin/chown", "man1/chown.1.gz"},
        {"clear", "/usr/bin/clear", "man1/clear.1.gz"},
        {"cp", "/usr/bin/cp", "man1/cp.1.gz"},
        {"crontab", "/usr/bin/crontab", "man1/crontab.1.gz"},
        {"curl", "/usr/bin/curl", "man1/curl.1.gz"},
        {"cut", "/usr/bin/cut", "man1/cut.1.gz"},
        {"dash", "/usr/bin/dash", "man1/dash.1.gz"},
        {"date", "/usr/bin/date", "man1/date.1.gz"},
        {"dd", "/usr/bin/dd", "man1/dd.1.gz"},
        {"df", "/usr/bin/df", "man1/df.1.gz"},
        {"dir", "/usr/bin/dir", "man1/dir.1.gz"},
        {"dirname", "/usr/bin/dirname", "man1/dirname.1.gz"},
        {"docker", "/usr/bin/docker", ""},
        {"echo", "/usr/bin/echo", "man1/echo.1.gz"},
        {"egrep", "/usr/bin/egrep", "man1/egrep.1.gz"},
        {"env", "/usr/bin/env", "man1/env.1.gz"},
        {"expr", "/usr/bin/expr", "man1/expr.1.gz"},
        {"fgrep", "/usr/bin/fgrep", "man1/fgrep.1.gz"},
        {"file", "/usr/bin/file", "man1/file.1.gz"},
        {"find", "/usr/bin/find", "man1/find.1.gz"},
        {"free", "/usr/bin/free", "man1/free.1.gz"},
        {"gcc", "/usr/bin/gcc", "man1/gcc.1.gz"},
        {"gcc-11", "/usr/bin/gcc-11", "man1/gcc-11.1.gz"},
        {"git", "/usr/bin/git", "man1/git.1.gz"},
        {"grep", "/usr/bin/grep", "man1/grep.1.gz"},
        {"head", "/usr/bin/head", "man1/head.1.gz"},
        {"hostname", "/usr/bin/hostname", "man1/hostname.1.gz"},
        {"htop", "/usr/bin/htop", "man1/htop.1.gz"},
        {"id", "/usr/bin/id", "man1/id.1.gz"},
        {"ifconfig", "/usr/sbin/ifconfig", "man8/ifconfig.8.gz"},
        {"ip", "/usr/sbin/ip", "man8/ip.8.gz"},
        {"iptables", "/usr/sbin/iptables", "man8/iptables.8.gz"},
        {"iptables-legacy", "/usr/sbin/iptables-legacy", "man8/iptables-legacy.8.gz"},
        {"iptables-nft", "/usr/sbin/iptables-nft", "man8/iptables-nft.8.gz"},
        {"kill", "/usr/bin/kill", "man1/kill.1.gz"},
        {"ln", "/usr/bin/ln", "man1/ln.1.gz"},
        {"ls", "/usr/bin/ls", "man1/ls.1.gz"},
        {"lsattr", "/usr/bin/lsattr", "man1/lsattr.1.gz"},
        {"lscpu", "/usr/bin/lscpu", "man1/lscpu.1.gz"},
        {"mawk", "/usr/bin/mawk", "man1/mawk.1.gz"},
        {"md5sum", "/usr/bin/md5sum", "man1/md5sum.1.gz"},
        {"mkdir", "/usr/bin/mkdir", "man1/mkdir.1.gz"},
        {"mv", "/usr/bin/mv", "man1/mv.1.gz"},
        {"nc", "/usr/bin/nc", "man1/nc.1.gz"},
        {"nc.openbsd", "/usr/bin/nc.openbsd", "man1/nc.openbsd.1.gz"},
        {"netstat", "/usr/bin/netstat", "man8/netstat.8.gz"},
        {"nohup", "/usr/bin/nohup", "man1/nohup.1.gz"},
        {"nproc", "/usr/bin/nproc", "man1/nproc.1.gz"},
        {"passwd", "/usr/bin/passwd", "man1/passwd.1.gz"},
        {"perl", "/usr/bin/perl", "man1/perl.1.gz"},
        {"ping", "/usr/bin/ping", "man8/ping.8.gz"},
        {"printenv", "/usr/bin/printenv", "man1/printenv.1.gz"},
        {"ps", "/usr/bin/ps", "man1/ps.1.gz"},
        {"pwd", "/usr/bin/pwd", "man1/pwd.1.gz"},
        {"python3", "/usr/bin/python3", "man1/python3.1.gz"},
        {"python3.10", "/usr/bin/python3.10", "man1/python3.10.1.gz"},
        {"rev", "/usr/bin/rev", "man1/rev.1.gz"},
        {"rm", "/usr/bin/rm", "man1/rm.1.gz"},
        {"scp", "/usr/bin/scp", "man1/scp.1.gz"},
        {"sed", "/usr/bin/sed", "man1/sed.1.gz"},
        {"seq", "/usr/bin/seq", "man1/seq.1.gz"},
        {"service", "/usr/sbin/service", "man8/service.8.gz"},
        {"sh", "/usr/bin/sh", "man1/sh.1.gz"},
        {"sha256sum", "/usr/bin/sha256sum", "man1/sha256sum.1.gz"},
        {"sleep", "/usr/bin/sleep", "man1/sleep.1.gz"},
        {"sort", "/usr/bin/sort", "man1/sort.1.gz"},
        {"ss", "/usr/bin/ss", "man8/ss.8.gz"},
        {"ssh", "/usr/bin/ssh", "man1/ssh.1.gz"},
        {"su", "/usr/bin/su", "man1/su.1.gz"},
        {"sudo", "/usr/bin/sudo", "man8/sudo.8.gz"},
        {"stat", "/usr/bin/stat", "man1/stat.1.gz"},
        {"systemctl", "/usr/bin/systemctl", "man1/systemctl.1.gz"},
        {"tail", "/usr/bin/tail", "man1/tail.1.gz"},
        {"tar", "/usr/bin/tar", "man1/tar.1.gz"},
        {"tee", "/usr/bin/tee", "man1/tee.1.gz"},
        {"top", "/usr/bin/top", "man1/top.1.gz"},
        {"touch", "/usr/bin/touch", "man1/touch.1.gz"},
        {"tty", "/usr/bin/tty", "man1/tty.1.gz"},
        {"tr", "/usr/bin/tr", "man1/tr.1.gz"},
        {"uname", "/usr/bin/uname", "man1/uname.1.gz"},
        {"uniq", "/usr/bin/uniq", "man1/uniq.1.gz"},
        {"uptime", "/usr/bin/uptime", "man1/uptime.1.gz"},
        {"useradd", "/usr/sbin/useradd", "man8/useradd.8.gz"},
        {"w", "/usr/bin/w", "man1/w.1.gz"},
        {"wc", "/usr/bin/wc", "man1/wc.1.gz"},
        {"wget", "/usr/bin/wget", "man1/wget.1.gz"},
        {"whereis", "/usr/bin/whereis", "man1/whereis.1.gz"},
        {"which", "/usr/bin/which", "man1/which.1.gz"},
        {"who", "/usr/bin/who", "man1/who.1.gz"},
        {"whoami", "/usr/bin/whoami", "man1/whoami.1.gz"},
        {"xargs", "/usr/bin/xargs", "man1/xargs.1.gz"},
        {"yes", "/usr/bin/yes", "man1/yes.1.gz"},
    };
    return kKnown;
}

namespace {

const KnownProgram* known_program(std::string_view name) {
    const auto& known = known_programs();
    const auto found = std::find_if(
        known.begin(), known.end(), [&](const KnownProgram& entry) { return entry.name == name; });
    return found == known.end() ? nullptr : &*found;
}

/// which prints nothing for a program it cannot find and exits 1; whereis
/// prints the bare name with a colon and exits 0.
CommandOutcome cmd_which(ShellContext& /*context*/, const std::vector<std::string>& argv) {
    const bool whereis = argv.front() == "whereis";
    std::string out;
    int status = 0;
    for (const auto& target : operands(argv)) {
        const KnownProgram* program = known_program(target);
        if (whereis) {
            out += target + ":";
            if (program != nullptr) {
                out += " " + std::string(program->path);
                if (!program->manual.empty()) {
                    out += " /usr/share/man/" + std::string(program->manual);
                }
            }
            out += "\n";
        } else if (program != nullptr) {
            out += std::string(program->path) + "\n";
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

/// The flags e2fsprogs 1.46 knows, in the order lsattr prints them.
constexpr std::string_view kChattrFlags = "suSDiadAcEjItTeCxFNPVm";
constexpr std::string_view kChattrUsage =
    "Usage: chattr [-pRVf] [-+=aAcCdDeijPsStTuFx] [-v version] files...\n";

/// What a chattr command line asks for.
struct ChattrRequest {
    std::string added;
    std::string removed;
    std::optional<std::string> assigned;
    std::vector<std::string> files;
    /// Set when the line is refused, with the message e2fsprogs prints.
    std::string error;
};

/// As in e2fsprogs: -R, -V and -f are options, -v and -p take a value, any
/// other word that starts with -, + or = is a mode such as -ia or +i, and
/// the rest are files.
ChattrRequest parse_chattr(const std::vector<std::string>& argv) {
    ChattrRequest request;
    for (std::size_t i = 1; i < argv.size(); ++i) {
        const std::string& word = argv[i];
        if (word == "-v" || word == "-p") {
            ++i;  // the version or project number
            continue;
        }
        const bool option = word.size() > 1 && word.front() == '-' &&
                            word.find_first_not_of("RVf", 1) == std::string::npos;
        if (option) {
            continue;
        }
        const bool mode = request.files.empty() && !word.empty() &&
                          (word.front() == '-' || word.front() == '+' || word.front() == '=');
        if (!mode) {
            request.files.push_back(word);
            continue;
        }
        const std::string flags = word.substr(1);
        const auto bad = std::find_if(flags.begin(), flags.end(), [](char flag) {
            return kChattrFlags.find(flag) == std::string_view::npos;
        });
        if (bad != flags.end()) {
            request.error = "chattr: bad attribute flag " + std::string(1, *bad) + "\n" +
                            std::string(kChattrUsage);
            return request;
        }
        if (word.front() == '+') {
            request.added += flags;
        } else if (word.front() == '-') {
            request.removed += flags;
        } else {
            request.assigned = flags;
        }
    }
    const bool no_mode = request.added.empty() && request.removed.empty() && !request.assigned;
    if (no_mode || request.files.empty()) {
        request.error = std::string(kChattrUsage);
    }
    return request;
}

/// chattr +i and chattr -ia are how bots pin their authorized_keys and
/// unpin someone else's. Root changes the flags in silence and the VFS then
/// enforces i and a; anyone else gets the e2fsprogs refusal.
CommandOutcome cmd_chattr(ShellContext& context, const std::vector<std::string>& argv) {
    const ChattrRequest request = parse_chattr(argv);
    if (!request.error.empty()) {
        return fail(request.error);
    }
    CommandOutcome outcome;
    for (const auto& file : request.files) {
        const std::string path = context.resolve(file);
        const VfsNode* node = file.empty() ? nullptr : context.vfs.find_link(path);
        if (node == nullptr) {
            outcome.error +=
                "chattr: No such file or directory while trying to stat " + file + "\n";
            outcome.status = 1;
            continue;
        }
        // A link has no flags of its own, and chattr does not follow it.
        if (node->is_link()) {
            outcome.error +=
                "chattr: Operation not supported while reading flags on " + file + "\n";
            outcome.status = 1;
            continue;
        }
        if (context.username != "root") {
            outcome.error +=
                "chattr: Operation not permitted while setting flags on " + file + "\n";
            outcome.status = 1;
            continue;
        }
        std::string flags = request.assigned.value_or(node->attributes);
        for (const char flag : request.added) {
            if (flags.find(flag) == std::string::npos) {
                flags += flag;
            }
        }
        std::erase_if(flags,
                      [&](char flag) { return request.removed.find(flag) != std::string::npos; });
        (void)context.vfs.set_attributes(path, std::move(flags));
    }
    return outcome;
}

/// The 22 columns lsattr prints, in e2fsprogs's order, with the extent
/// flag every ext4 file carries.
std::string lsattr_flags(const VfsNode& node) {
    std::string out(kChattrFlags.size(), '-');
    for (std::size_t i = 0; i < kChattrFlags.size(); ++i) {
        if (kChattrFlags[i] == 'e' || node.has_attribute(kChattrFlags[i])) {
            out[i] = kChattrFlags[i];
        }
    }
    return out + " ";
}

CommandOutcome cmd_lsattr(ShellContext& context, const std::vector<std::string>& argv) {
    const bool directory_itself = has_flag(argv, 'd');
    auto files = operands(argv);
    if (files.empty()) {
        files.emplace_back(".");
    }
    CommandOutcome outcome;
    for (const auto& file : files) {
        const std::string path = context.resolve(file);
        const VfsNode* node = file.empty() ? nullptr : context.vfs.find_link(path);
        if (node == nullptr) {
            outcome.error +=
                "lsattr: No such file or directory while trying to stat " + file + "\n";
            outcome.status = 1;
            continue;
        }
        // e2fsprogs looks at the name with lstat, so a link, even one to a
        // directory, is a file it cannot read flags from.
        if (node->is_link()) {
            outcome.error +=
                "lsattr: Operation not supported While reading flags on " + file + "\n";
            outcome.status = 1;
            continue;
        }
        if (!node->is_directory || directory_itself) {
            outcome.output += lsattr_flags(*node) + file + "\n";
            continue;
        }
        const std::string prefix = file.ends_with('/') ? file : file + "/";
        for (const auto& [name, child] : node->children) {
            // Hidden names are skipped without -a. A link has no flags to
            // read, and e2fsprogs says so on standard error.
            if (name.starts_with('.')) {
                continue;
            }
            if (child.is_link()) {
                outcome.error.append("lsattr: Operation not supported While reading flags on ")
                    .append(prefix)
                    .append(name)
                    .append("\n");
                outcome.status = 1;
                continue;
            }
            outcome.output.append(lsattr_flags(child)).append(prefix).append(name).append("\n");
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
        (void)context.create_file(context.resolve(name), "");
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
        (void)context.create_file(context.resolve(name), "");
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
        if (is_chmod && !context.vfs.set_mode(
                            path, apply_mode(node->mode, words.front(), node->is_directory))) {
            // chattr +i: the change is refused even to root.
            outcome.error +=
                "chmod: changing permissions of '" + words[i] + "': Operation not permitted\n";
            outcome.status = 1;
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
        if (target.empty()) {
            out += "rm: cannot remove '': No such file or directory\n";
            status = 1;
            continue;
        }
        switch (context.vfs.remove(context.resolve(target))) {
            case Vfs::RemoveResult::Ok:
                break;
            case Vfs::RemoveResult::NotFound:
                if (!force) {
                    out += "rm: cannot remove '" + target + "': No such file or directory\n";
                    status = 1;
                }
                break;
            case Vfs::RemoveResult::NotPermitted:
                // chattr +i beats -f, which is the point of setting it.
                out += "rm: cannot remove '" + target + "': Operation not permitted\n";
                status = 1;
                break;
        }
    }
    return status == 0 ? ok(std::move(out)) : fail(std::move(out), status);
}

/// Why a new entry cannot be made at `path`: its directory is missing or
/// carries chattr +i, or the session is out of room.
std::string creation_failure(const ShellContext& context, const std::string& path) {
    const VfsNode* parent = context.vfs.find(path + "/..");
    if (parent == nullptr || !parent->is_directory) {
        return "No such file or directory";
    }
    if (parent->has_attribute('i')) {
        return "Operation not permitted";
    }
    return "No space left on device";
}

/// The last component of a path, as basename gives it.
std::string last_component(const std::string& path) {
    const auto end = path.find_last_not_of('/');
    if (end == std::string::npos) {
        return "/";
    }
    const auto slash = path.find_last_of('/', end);
    const std::size_t start = slash == std::string::npos ? 0 : slash + 1;
    return path.substr(start, end - start + 1);
}

/// What `ln` without -s makes: a copy, written by the interpreter like any
/// other file a command writes, so the session's byte limit and the write
/// permission check apply. Ubuntu's protected_hardlinks lets a user link
/// only files they own.
CommandOutcome hard_link(const ShellContext& context,
                         const std::string& target,
                         const std::string& name,
                         const std::string& path) {
    const VfsNode* source = context.vfs.find(context.resolve(target));
    if (source == nullptr) {
        return fail("ln: failed to access '" + target + "': No such file or directory\n");
    }
    if (source->is_directory) {
        return fail("ln: " + target + ": hard link not allowed for directory\n");
    }
    if (context.username != "root" && source->owner != context.username) {
        return fail("ln: failed to create hard link '" + name + "' => '" + target +
                    "': Operation not permitted\n");
    }
    CommandOutcome outcome;
    outcome.writes.push_back(
        {path,
         source->content,
         false,
         source->mode,
         source->declared_size,
         context.vfs.canonical(context.resolve(target), true).value_or(context.resolve(target))});
    return outcome;
}

/// An empty name is a path that cannot exist, so the link has nowhere to
/// go, and GNU ln says so in its own words.
std::optional<CommandOutcome> ln_empty_operand(bool symbolic,
                                               const std::vector<std::string>& words) {
    const std::string& target = words.front();
    if (!target.empty() && (words.size() < 2 || !words[1].empty())) {
        return std::nullopt;
    }
    const std::string name = words.size() > 1 ? words[1] : last_component(target);
    if (symbolic) {
        return fail("ln: failed to create symbolic link '" + name +
                    "': No such file or directory\n");
    }
    if (target.empty()) {
        return fail("ln: failed to access '': No such file or directory\n");
    }
    return fail("ln: failed to create hard link '" + name + "' => '" + target +
                "': No such file or directory\n");
}

/// ln -s, which bots use to point .bash_history at /dev/null. A hard link
/// is a copy here, which looks the same until someone compares inodes.
CommandOutcome cmd_ln(ShellContext& context, const std::vector<std::string>& argv) {
    const bool symbolic = has_flag(argv, 's');
    const bool force = has_flag(argv, 'f');
    const bool no_dereference = has_flag(argv, 'n');
    const auto words = operands(argv);
    if (words.empty()) {
        return fail("ln: missing file operand\nTry 'ln --help' for more information.\n");
    }
    const std::string& target = words.front();
    if (auto problem = ln_empty_operand(symbolic, words)) {
        return std::move(*problem);
    }
    std::string name = words.size() > 1 ? words[1] : last_component(target);
    std::string path = context.resolve(name);
    // Into a directory, the link takes the target's name, unless -n says a
    // link to a directory is to be replaced rather than entered.
    const VfsNode* existing_link = context.vfs.find_link(path);
    const VfsNode* existing = context.vfs.find(path);
    const bool replace_link =
        no_dereference && existing_link != nullptr && existing_link->is_link();
    if (existing != nullptr && existing->is_directory && !replace_link) {
        name = (name.ends_with('/') ? name : name + "/") + last_component(target);
        path = context.resolve(name);
        existing_link = context.vfs.find_link(path);
    }
    const std::string kind = symbolic ? "symbolic link" : "hard link";
    if (symbolic && target.size() > Vfs::kMaxPathLength) {
        return fail("ln: failed to create " + kind + " '" + name + "': File name too long\n");
    }
    // A link where the link itself already is, as `ln -f a a`.
    const std::string real_name = context.vfs.canonical(path, false).value_or(path);
    const std::string source = context.resolve(target);
    if (!symbolic && existing_link != nullptr &&
        context.vfs.canonical(source, true).value_or(source) ==
            context.vfs.canonical(path, true).value_or(path)) {
        return fail("ln: '" + target + "' and '" + name + "' are the same file\n");
    }
    if (const auto denial = write_denial(context, real_name); !denial.empty()) {
        return fail("ln: failed to create " + kind + " '" + name + "': " + std::string(denial) +
                    "\n");
    }
    if (!symbolic) {
        CommandOutcome check = hard_link(context, target, name, path);
        if (check.status != 0) {
            return check;
        }
    }
    if (existing_link != nullptr) {
        if (!force) {
            return fail("ln: failed to create " + kind + " '" + name + "': File exists\n");
        }
        if (existing_link->is_directory) {
            return fail("ln: " + name + ": cannot overwrite directory\n");
        }
        if (context.vfs.remove(path) == Vfs::RemoveResult::NotPermitted) {
            return fail("ln: cannot remove '" + name + "': Operation not permitted\n");
        }
    }
    if (!symbolic) {
        return hard_link(context, target, name, path);
    }
    if (!context.vfs.create_link(path, target)) {
        return fail("ln: failed to create symbolic link '" + name +
                    "': " + creation_failure(context, path) + "\n");
    }
    stamp_created_owner(context, path);
    return ok();
}

/// Why a directory or link may not be made at `path` even though its parent
/// is there: /proc and /sys take no new entries, and a user writes only in
/// their own places. Empty when it may be made.
std::string denied_reason(const ShellContext& context, const std::string& path) {
    const std::string real = context.vfs.canonical(path, false).value_or(path);
    const auto denial = write_denial(context, real);
    if (denial.empty()) {
        return {};
    }
    return real.starts_with("/proc") || real.starts_with("/sys") ? "No such file or directory"
                                                                 : std::string(denial);
}

/// mkdir -p: each missing directory on the way is made, and one that is
/// already there is not an error. On failure, the error names the part of
/// the operand that failed, as GNU mkdir does: 'f' for `mkdir -p f/b`. The
/// walk is over the resolved path, which Vfs::kMaxDepth keeps short.
std::string make_parents(ShellContext& context, const std::string& target) {
    const std::string path = context.resolve(target);
    const std::string relative_to = target.starts_with('/') ? "/" : context.cwd + "/";
    const auto parts = split_path(path);
    std::string walked;
    for (std::size_t i = 0; i < parts.size(); ++i) {
        walked += '/';
        walked += parts[i];
        const bool last = i + 1 == parts.size();
        const VfsNode* node = context.vfs.find(walked);
        if (node != nullptr && node->is_directory) {
            continue;
        }
        std::string reason;
        if (node != nullptr) {
            reason = last ? "File exists" : "Not a directory";
        } else if (reason = denied_reason(context, walked); reason.empty()) {
            if (context.vfs.create_directory(walked)) {
                stamp_created_owner(context, walked);
            } else {
                reason = creation_failure(context, walked);
            }
        }
        if (!reason.empty()) {
            std::string shown = target;
            if (relative_to == "/") {
                shown = walked;
            } else if (walked.starts_with(relative_to)) {
                shown = walked.substr(relative_to.size());
            }
            std::string error = "mkdir: cannot create directory '";
            error.append(shown).append("': ").append(reason).append("\n");
            return error;
        }
    }
    return {};
}

CommandOutcome cmd_mkdir(ShellContext& context, const std::vector<std::string>& argv) {
    const bool parents = has_flag(argv, 'p') || has_option(argv, "--parents");
    std::string out;
    int status = 0;
    for (const auto& target : operands(argv)) {
        // A path past Vfs::kMaxDepth does not resolve, and resolve() then
        // gives the working directory, which exists: mkdir -p reported
        // success and made nothing. The kernel's word for a path it will not
        // take is ENAMETOOLONG.
        if (!target.empty() && !Vfs::resolve(context.cwd, target)) {
            out += "mkdir: cannot create directory '" + target + "': File name too long\n";
            status = 1;
            continue;
        }
        const std::string path = context.resolve(target);
        if (parents && !target.empty()) {
            if (const std::string error = make_parents(context, target); !error.empty()) {
                out += error;
                status = 1;
            }
            continue;
        }
        const std::string denied = target.empty() || context.vfs.find_link(path) != nullptr
                                       ? std::string()
                                       : denied_reason(context, path);
        if (!target.empty() && denied.empty() && context.vfs.create_directory(path)) {
            stamp_created_owner(context, path);
            continue;
        }
        std::string reason = "No such file or directory";  // an empty name is never there
        if (!target.empty() && context.vfs.find_link(path) != nullptr) {
            reason = "File exists";
        } else if (!target.empty()) {
            reason = denied.empty() ? creation_failure(context, path) : denied;
        }
        out.append("mkdir: cannot create directory '")
            .append(target)
            .append("': ")
            .append(reason)
            .append("\n");
        status = 1;
    }
    return status == 0 ? ok(std::move(out)) : fail(std::move(out), status);
}

CommandOutcome cmd_touch(ShellContext& context, const std::vector<std::string>& argv) {
    CommandOutcome outcome;
    for (const auto& target : operands(argv)) {
        if (target.empty()) {
            outcome.error += "touch: cannot touch '': No such file or directory\n";
            outcome.status = 1;
            continue;
        }
        const std::string path = context.resolve(target);
        if (const VfsNode* node = context.vfs.find(path); node != nullptr) {
            // Setting the times is a change the kernel refuses on an
            // immutable or append-only file.
            if (node->has_attribute('i') || node->has_attribute('a')) {
                outcome.error +=
                    "touch: setting times of '" + target + "': Operation not permitted\n";
                outcome.status = 1;
            } else if (may_write(context, context.vfs.canonical(path, true).value_or(path))) {
                context.vfs.touch(context.vfs.canonical(path, true).value_or(path));
            }
            continue;
        }
        if (context.create_file(path, "")) {
            continue;
        }
        outcome.error +=
            "touch: cannot touch '" + target + "': " + creation_failure(context, path) + "\n";
        outcome.status = 1;
    }
    return outcome;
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

/// `text` padded with spaces to `width`, or left as it is when longer.
std::string padded(std::string text, std::size_t width) {
    if (text.size() < width) {
        text.append(width - text.size(), ' ');
    }
    return text;
}

/// The attacker's own connection is the one established line, as it is on
/// a real host.
CommandOutcome cmd_netstat(ShellContext& context, const std::vector<std::string>& /*argv*/) {
    const std::string local = "10.0.3.14:" + std::to_string(context.local_port);
    const std::string remote = context.client_address + ":" + std::to_string(context.client_port);
    const bool ipv4_peer =
        !context.client_address.empty() && context.client_address.find(':') == std::string::npos;
    return ok(
        "Active Internet connections (servers and established)\n"
        "Proto Recv-Q Send-Q Local Address           Foreign Address         State\n"
        "tcp        0      0 0.0.0.0:22              0.0.0.0:*               LISTEN\n"
        "tcp        0      0 127.0.0.1:5432          0.0.0.0:*               LISTEN\n"
        "tcp        0      0 127.0.0.1:8000          0.0.0.0:*               LISTEN\n"
        "tcp        0      0 0.0.0.0:80              0.0.0.0:*               LISTEN\n" +
        // The port the attacker came in on is listening too.
        (context.local_port == 22
             ? std::string()
             : "tcp        0      0 " +
                   padded("0.0.0.0:" + std::to_string(context.local_port), 23) +
                   " 0.0.0.0:*               LISTEN\n") +
        // An IPv4 peer only, as /proc/net/tcp has it: an IPv6 one would be a
        // tcp6 line to a host address these hosts do not have.
        (ipv4_peer ? "tcp        0    312 " + padded(local, 23) + " " + padded(remote, 23) +
                         " ESTABLISHED\n"
                   : std::string()) +
        "tcp6       0      0 :::22                   :::*                    LISTEN\n");
}

/// The link local address a MAC address implies, modified EUI-64: the
/// universal/local bit flips and ff:fe goes in the middle. Derived rather
/// than written beside the MAC, so a sensor configured with its own
/// address does not print the showcase sensor's IPv6 next to it.
std::string link_local_of(const std::string& mac) {
    std::array<unsigned, 6> octet{};
    for (std::size_t i = 0; i < octet.size(); ++i) {
        if (mac.size() != 17) {
            return "fe80::17ff:fe09:9267";
        }
        const auto digit = [](char c) -> unsigned {
            if (c >= '0' && c <= '9') {
                return static_cast<unsigned>(c - '0');
            }
            if (c >= 'a' && c <= 'f') {
                return static_cast<unsigned>(c - 'a' + 10);
            }
            if (c >= 'A' && c <= 'F') {
                return static_cast<unsigned>(c - 'A' + 10);
            }
            return 16;
        };
        const unsigned high = digit(mac[i * 3]);
        const unsigned low = digit(mac[(i * 3) + 1]);
        if (high > 15 || low > 15) {
            return "fe80::17ff:fe09:9267";
        }
        // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-constant-array-index)
        octet[i] = (high << 4U) | low;
    }
    const unsigned first = ((octet[0] ^ 2U) << 8U) | octet[1];
    const unsigned second = (octet[2] << 8U) | 0xFFU;
    const unsigned third = 0xFE00U | octet[3];
    const unsigned fourth = (octet[4] << 8U) | octet[5];
    if (first == 0) {
        return std::format("fe80::{:x}:{:x}:{:x}", second, third, fourth);
    }
    return std::format("fe80::{:x}:{:x}:{:x}:{:x}", first, second, third, fourth);
}

CommandOutcome cmd_ifconfig(ShellContext& context, const std::vector<std::string>& /*argv*/) {
    return ok(
        "ens3: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500\n"
        "        inet 10.0.3.14  netmask 255.255.255.0  broadcast 10.0.3.255\n"
        "        inet6 " +
        link_local_of(context.mac_address) +
        "  prefixlen 64  scopeid 0x20<link>\n"
        "        ether " +
        (context.mac_address.empty() ? "02:00:17:09:92:67" : context.mac_address) +
        "  txqueuelen 1000  (Ethernet)\n"
        "        RX packets 8824119  bytes 2914884012 (2.9 GB)\n"
        "        TX packets 7120043  bytes 1884221904 (1.8 GB)\n"
        "\n"
        "lo: flags=73<UP,LOOPBACK,RUNNING>  mtu 65536\n"
        "        inet 127.0.0.1  netmask 255.0.0.0\n"
        "        loop  txqueuelen 1000  (Local Loopback)\n");
}

CommandOutcome cmd_ip(ShellContext& context, const std::vector<std::string>& argv) {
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
        "    link/ether " +
        (context.mac_address.empty() ? "02:00:17:09:92:67" : context.mac_address) +
        " brd ff:ff:ff:ff:ff:ff\n"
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

CommandOutcome cmd_systemctl(ShellContext& context, const std::vector<std::string>& argv) {
    const std::string action = argv.size() > 1 ? argv[1] : std::string();

    struct Unit {
        const char* name;
        const char* description;
        int main_pid;
        const char* comm;
        int tasks;
    };

    static constexpr std::array<Unit, 5> kUnits = {{
        {"ssh", "OpenBSD Secure Shell server", 655, "sshd", 1},
        {"nginx", "A high performance web server and a reverse proxy server", 735, "nginx", 2},
        {"postgresql", "PostgreSQL RDBMS", 748, "postgres", 7},
        {"cron", "Regular background program processing daemon", 720, "cron", 1},
        {"systemd-journald", "Journal Service", 612, "systemd-journal", 1},
    }};
    const auto find_unit = [](std::string name) -> const Unit* {
        if (name.ends_with(".service")) {
            name.resize(name.size() - 8);
        }
        for (const Unit& unit : kUnits) {
            if (name == unit.name) {
                return &unit;
            }
        }
        return nullptr;
    };
    if (action == "status" && argv.size() > 2) {
        const Unit* unit = find_unit(argv[2]);
        if (unit == nullptr) {
            return fail("Unit " + argv[2] + (argv[2].ends_with(".service") ? "" : ".service") +
                            " could not be found.\n",
                        4);
        }
        const auto clock = host_clock(context);
        const std::time_t boot = clock->boot_epoch();
        std::tm utc{};
        std::string since;
        if (::gmtime_r(&boot, &utc) != nullptr) {
            std::ostringstream out;
            out << std::put_time(&utc, "%a %Y-%m-%d %H:%M:%S UTC");
            since = out.str();
        }
        const long long days = static_cast<long long>(clock->uptime_seconds()) / 86400;
        return ok(std::format(
            "* {}.service - {}\n"
            "     Loaded: loaded (/lib/systemd/system/{}.service; enabled; vendor preset: "
            "enabled)\n"
            "     Active: active (running) since {}; {} day{} ago\n"
            "   Main PID: {} ({})\n"
            "      Tasks: {} (limit: 4617)\n",
            unit->name,
            unit->description,
            unit->name,
            since,
            days,
            days == 1 ? "" : "s",
            unit->main_pid,
            unit->comm,
            unit->tasks));
    }
    if (action == "is-active" && argv.size() > 2) {
        if (find_unit(argv[2]) == nullptr) {
            return fail("inactive\n", 3);
        }
        return ok("active\n");
    }
    if (action == "list-units" || action == "list-unit-files") {
        return ok(
            "UNIT FILE                 STATE    VENDOR PRESET\n"
            "ssh.service               enabled  enabled\n"
            "nginx.service             enabled  enabled\n"
            "postgresql.service        enabled  enabled\n"
            "cron.service              enabled  enabled\n");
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
    if (identity_of(context).in_group("sudo")) {
        // Reached directly, without the wrapper that prompts: the honest
        // answer is that a password stands in the way.
        return fail("sudo: a password is required\n");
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

CommandOutcome cmd_date(ShellContext& /*context*/, const std::vector<std::string>& argv) {
    std::string format = "%a %b %e %T UTC %Y";
    for (const auto& word : argv) {
        if (word.starts_with('+')) {
            format = word.substr(1);
        }
    }
    const auto now = std::time(nullptr);
    std::tm utc{};
    if (::gmtime_r(&now, &utc) == nullptr) {
        return fail("date: cannot read the clock\n");
    }
    std::ostringstream output;
    output << std::put_time(&utc, format.c_str()) << '\n';
    return ok(output.str());
}

CommandOutcome cmd_nproc(ShellContext& /*context*/, const std::vector<std::string>& /*argv*/) {
    return ok("2\n");
}

CommandOutcome cmd_w(ShellContext& context, const std::vector<std::string>& argv) {
    // procps cuts FROM at 16 characters.
    const std::string from = context.client_address.substr(0, 16);
    const std::time_t login = std::chrono::system_clock::to_time_t(context.login_time);
    std::tm utc{};
    std::ostringstream login_at;
    if (::gmtime_r(&login, &utc) != nullptr) {
        login_at << std::put_time(&utc, "%Y-%m-%d %H:%M");
    }
    if (argv.front() == "who") {
        // who leaves the host out, brackets and all, when utmp has none.
        return ok(padded(context.username, 8) + " pts/0        " + login_at.str() +
                  (context.client_address.empty() ? std::string("\n")
                                                  : " (" + context.client_address + ")\n"));
    }
    // JCPU is the time the shell has spent interpreting this session.
    const double jcpu = std::chrono::duration<double>(context.shell_time).count();
    return ok(uptime_line(context) +
              "USER     TTY      FROM             LOGIN@   IDLE   JCPU   PCPU WHAT\n" +
              padded(context.username.substr(0, 8), 8) + " pts/0    " + padded(from, 16) + " " +
              clock_hm(context.login_time) + "    0.00s  " + std::format("{:.2f}s", jcpu) +
              "  0.00s -bash\n");
}

struct HeadTailOptions {
    std::size_t count = 10;
    bool bytes = false;
    bool from_line = false;  ///< tail -n +N, tail -c +N
    bool all_but = false;    ///< head -n -N, head -c -N: all but the last N
    bool quiet = false;      ///< -q: never a file name header
    bool verbose = false;    ///< -v: a header even for one file
    bool follow = false;     ///< -f/-F: a fake shell cannot follow a file
    std::vector<std::string> files;
};

/// The N of -n N, -nN or -N; tail also takes +N. False when it is not one.
bool parse_count(std::string value, bool head, HeadTailOptions& options) {
    if (!value.empty() && value.front() == '+' && !head) {
        options.from_line = true;
        value.erase(0, 1);
    }
    if (!value.empty() && value.front() == '-') {
        options.all_but = head;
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
/// The head and tail flags that take no value: -q, -v, -f and -F, their
/// long forms, and a cluster of them such as -qv. True when `word` was one.
/// Kept apart from parse_head_tail so that function stays under the
/// cognitive complexity threshold.
bool apply_head_tail_flag(const std::string& word, HeadTailOptions& options) {
    const auto set_quiet = [&options] {
        options.quiet = true;
        options.verbose = false;
    };
    const auto set_verbose = [&options] {
        options.verbose = true;
        options.quiet = false;
    };
    if (word == "-q" || word == "--quiet" || word == "--silent") {
        set_quiet();
        return true;
    }
    if (word == "-v" || word == "--verbose") {
        set_verbose();
        return true;
    }
    if (word == "-f" || word == "-F" || word == "--follow" || word.starts_with("--follow=")) {
        // -f/-F are not discarded: nothing can append while a command
        // runs, so following would hang the session. cmd_head_tail
        // prints the current contents and says so instead.
        options.follow = true;
        return true;
    }
    if (word.size() > 1 && word[0] == '-' && word[1] != '-' &&
        word.find_first_not_of("qfFv", 1) == std::string::npos) {
        if (word.find('q') != std::string::npos) {
            set_quiet();
        }
        if (word.find('v') != std::string::npos) {
            set_verbose();
        }
        if (word.find_first_of("fF") != std::string::npos) {
            options.follow = true;
        }
        return true;
    }
    return false;
}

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
        } else if (!apply_head_tail_flag(word, options)) {
            options.files.push_back(word);
        }
    }
    return std::nullopt;
}

/// The bytes head -c or tail -c keeps of `text`.
std::string select_bytes(const std::string& text, bool head, const HeadTailOptions& options) {
    const std::size_t count = options.count;
    if (head && options.all_but) {
        return text.substr(0, text.size() > count ? text.size() - count : 0);
    }
    if (head) {
        return text.substr(0, std::min(count, text.size()));
    }
    if (options.from_line) {
        // tail -c +N starts at byte N, counted from 1.
        const std::size_t first = count == 0 ? 0 : count - 1;
        return first < text.size() ? text.substr(first) : std::string();
    }
    return text.size() > count ? text.substr(text.size() - count) : text;
}

/// The lines or bytes head or tail keeps of `text`.
std::string select_head_tail(const std::string& text, bool head, const HeadTailOptions& options) {
    const std::size_t count = options.count;
    if (options.bytes) {
        return select_bytes(text, head, options);
    }
    const auto lines = lines_of(text);
    std::size_t first = 0;
    std::size_t last = lines.size();
    if (head && options.all_but) {
        last = lines.size() > count ? lines.size() - count : 0;
    } else if (head) {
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

void follow_note(const std::string& name, const HeadTailOptions& options, CommandOutcome& outcome);

CommandOutcome cmd_head_tail(ShellContext& context,
                             const std::vector<std::string>& argv,
                             bool from_start) {
    const std::string name = from_start ? "head" : "tail";
    HeadTailOptions options;
    if (const auto error = parse_head_tail(argv, from_start, options)) {
        return fail(*error);
    }

    if (options.files.empty()) {
        CommandOutcome outcome;
        if (options.verbose) {
            outcome.output =
                "==> standard input <==\n" + select_head_tail(context.input, from_start, options);
        } else {
            outcome.output = select_head_tail(context.input, from_start, options);
        }
        follow_note(name, options, outcome);
        return outcome;
    }

    CommandOutcome outcome;
    bool shown_header = false;
    for (const auto& file : options.files) {
        const std::string* text = &context.input;
        if (file != "-") {
            const VfsNode* node = context.find(file);
            if (node == nullptr) {
                outcome.error += name;
                outcome.error += ": cannot open '";
                outcome.error += file;
                outcome.error += "' for reading: ";
                outcome.error += context.missing_reason(file);
                outcome.error += '\n';
                outcome.status = 1;
                continue;
            }
            if (node->is_directory) {
                outcome.error += name;
                outcome.error += ": error reading '";
                outcome.error += file;
                outcome.error += "': Is a directory\n";
                outcome.status = 1;
                continue;
            }
            if (!readable(context, file)) {
                outcome.error += name;
                outcome.error += ": cannot open '";
                outcome.error += file;
                outcome.error += "' for reading: Permission denied\n";
                outcome.status = 1;
                continue;
            }
            text = &node->content;
        }
        if ((options.files.size() > 1 && !options.quiet) || options.verbose) {
            if (shown_header) {
                outcome.output += '\n';
            }
            outcome.output += "==> " + (file == "-" ? "standard input" : file) + " <==\n";
            shown_header = true;
        }
        outcome.output += select_head_tail(*text, from_start, options);
        // The pipe cap truncates silently, as it does for cat, grep and
        // the rest: the cap is a resource bound, not a failure of the
        // command, so there is no warning and no non-zero status. A real
        // head of the same input would print it all and exit 0; this one
        // prints what the pipe holds and exits 0 the same way.
        if (outcome.output.size() >= limits::kMaxPipeBytes) {
            outcome.output.resize(limits::kMaxPipeBytes);
            break;
        }
    }
    follow_note(name, options, outcome);
    return outcome;
}

/// -f/-F cannot follow a file here: nothing appends while a command runs,
/// and waiting would hang the session. The current contents are shown and
/// the note says so, on stderr so a pipe still gets clean output.
void follow_note(const std::string& name, const HeadTailOptions& options, CommandOutcome& outcome) {
    if (options.follow && outcome.status == 0) {
        outcome.error += name +
                         ": following is not supported in this shell; showing the current "
                         "contents only\n";
    }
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
    bool recursive = false;
    bool pattern_specified = false;
    /// -a/--text: read a binary file as text. -I: skip binary files.
    /// -b/--byte-offset: print the byte offset of each match.
    bool text = false;
    bool skip_binary = false;
    bool byte_offset = false;
    std::size_t before = 0;
    std::size_t after = 0;
    std::string argument_error;
    std::size_t max_count = std::string::npos;
    /// -m was given something that is not a number.
    bool bad_max_count = false;
    std::vector<std::string> patterns;
    std::vector<std::string> files;
    /// --include, --exclude and --exclude-dir globs, matched against a
    /// file's base name.
    std::vector<std::string> include;
    std::vector<std::string> exclude;
    std::vector<std::string> exclude_dir;
};

/// Whether `glob` matches the last component of `path`.
bool base_name_matches(std::string_view glob, std::string_view path) {
    while (path.size() > 1 && path.ends_with('/')) {
        path.remove_suffix(1);
    }
    const auto slash = path.rfind('/');
    const std::string_view base = slash == std::string_view::npos ? path : path.substr(slash + 1);
    std::size_t work = 0;
    return pattern_match(Pattern::plain(glob), base, [&work](std::size_t n) {
        work += n;
        return work < limits::kMaxShellWork;
    });
}

/// Whether --include and --exclude let grep read the file `path`.
bool grep_wants_file(const GrepOptions& options, std::string_view path) {
    const auto matches = [&](const std::string& glob) { return base_name_matches(glob, path); };
    if (std::ranges::any_of(options.exclude, matches)) {
        return false;
    }
    return options.include.empty() || std::ranges::any_of(options.include, matches);
}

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
            case 'a':
                options.text = true;
                break;
            case 'I':
                options.skip_binary = true;
                break;
            case 'b':
                options.byte_offset = true;
                break;
            case 'r':
            case 'R':
                options.recursive = true;
                break;
            case 'x':
                options.whole_line = true;
                break;
            default:
                break;
        }
    }
}

/// A GNU long option. Each one maps to the short flag it spells out; the
/// file filters and colour are accepted and do nothing here. Anything else is
/// refused as grep refuses it. Long words used to be split into letters, so
/// --include='*.txt' turned on -i, -n, -c, -l and -x at once.
void grep_long_option(std::string_view word, GrepOptions& options) {
    const auto eq = word.find('=');
    const std::string_view name = word.substr(0, eq);
    static constexpr std::array<std::pair<std::string_view, std::string_view>, 19> kFlags = {{
        {"--ignore-case", "i"},
        {"--invert-match", "v"},
        {"--count", "c"},
        {"--quiet", "q"},
        {"--silent", "q"},
        {"--line-number", "n"},
        {"--only-matching", "o"},
        {"--files-with-matches", "l"},
        {"--no-filename", "h"},
        {"--with-filename", "H"},
        {"--extended-regexp", "E"},
        {"--fixed-strings", "F"},
        {"--basic-regexp", ""},
        {"--word-regexp", "w"},
        {"--line-regexp", "x"},
        {"--recursive", "r"},
        {"--dereference-recursive", "R"},
        {"--text", "a"},
        {"--byte-offset", "b"},
    }};
    for (const auto& [long_name, flags] : kFlags) {
        if (name == long_name && eq == std::string_view::npos) {
            grep_flags(flags, options);
            return;
        }
    }
    if (eq != std::string_view::npos) {
        const std::string value(word.substr(eq + 1));
        if (name == "--include") {
            options.include.push_back(value);
            return;
        }
        if (name == "--exclude") {
            options.exclude.push_back(value);
            return;
        }
        if (name == "--exclude-dir") {
            options.exclude_dir.push_back(value);
            return;
        }
        if (name == "--binary-files") {
            if (value == "text") {
                options.text = true;
            } else if (value == "binary") {
                options.text = false;
                options.skip_binary = false;
            } else if (value == "without-match") {
                options.skip_binary = true;
            } else {
                options.argument_error = "grep: invalid argument '" + value +
                                         "' for '--binary-files'\nTry 'grep --help' for more "
                                         "information.\n";
            }
            return;
        }
    }
    if (name == "--color" || name == "--colour" || name == "--label") {
        return;
    }
    options.argument_error = "grep: unrecognized option '" + std::string(word) +
                             "'\nUsage: grep [OPTION]... PATTERNS [FILE]...\n"
                             "Try 'grep --help' for more information.\n";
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

void read_grep_patterns(GrepOptions& options,
                        const ShellContext& context,
                        const std::string& file) {
    options.pattern_specified = true;
    const auto* node = file == "-" ? nullptr : context.find(file);
    if (file != "-" && (node == nullptr || node->is_directory)) {
        options.argument_error = "grep: " + file + ": " + context.missing_reason(file) + "\n";
        return;
    }
    if (file != "-" && !readable(context, file)) {
        options.argument_error = "grep: " + file + ": Permission denied\n";
        return;
    }
    auto patterns = lines_of(node == nullptr ? context.input : node->content);
    const auto slots = limits::kMaxFields - std::min(options.patterns.size(), limits::kMaxFields);
    if (patterns.size() > slots) {
        options.argument_error = "grep: too many patterns\n";
        return;
    }
    std::move(patterns.begin(), patterns.end(), std::back_inserter(options.patterns));
}

void set_grep_context(GrepOptions& options, char flag, std::string_view value) {
    const auto count = grep_count(value);
    if (!count) {
        options.argument_error = "grep: invalid context length\n";
        return;
    }
    if (flag != 'A') {
        options.before = *count;
    }
    if (flag != 'B') {
        options.after = *count;
    }
}

// The argument grammar keeps its ordered alternatives together so -- and option values
// are consumed correctly.
// NOLINTNEXTLINE(readability-function-cognitive-complexity)
GrepOptions parse_grep(const ShellContext& context, const std::vector<std::string>& argv) {
    GrepOptions options;
    options.extended = argv.front() == "egrep";
    options.fixed = argv.front() == "fgrep";
    bool parse_options = true;
    for (std::size_t i = 1; i < argv.size(); ++i) {
        const std::string& word = argv[i];
        if (parse_options && word == "--") {
            parse_options = false;
        } else if (parse_options && word == "-f" && i + 1 < argv.size()) {
            read_grep_patterns(options, context, argv[++i]);
        } else if (parse_options && word.size() >= 2 && word[0] == '-' &&
                   std::string_view("ABC").find(word[1]) != std::string_view::npos) {
            auto value = std::string_view(word).substr(2);
            if (value.empty() && i + 1 < argv.size()) {
                value = argv[++i];
            }
            set_grep_context(options, word[1], value);
        } else if (parse_options && word == "-e" && i + 1 < argv.size()) {
            options.pattern_specified = true;
            options.patterns.push_back(argv[++i]);
        } else if (parse_options && (word == "-m" || word == "--max-count") &&
                   i + 1 < argv.size()) {
            set_max_count(options, argv[++i]);
        } else if (parse_options && word.starts_with("--max-count=")) {
            set_max_count(options, std::string_view(word).substr(12));
        } else if (parse_options && word.size() > 2 && word.starts_with("-m")) {
            set_max_count(options, std::string_view(word).substr(2));
        } else if (parse_options &&
                   (word == "--include" || word == "--exclude" || word == "--exclude-dir") &&
                   i + 1 < argv.size()) {
            // getopt also takes the glob as the next word.
            grep_long_option(word + "=" + argv[++i], options);
        } else if (parse_options && word.starts_with("--")) {
            grep_long_option(word, options);
        } else if (parse_options && word.size() > 1 && word[0] == '-' && word != "-") {
            grep_flags(std::string_view(word).substr(1), options);
        } else if (!options.pattern_specified) {
            options.pattern_specified = true;
            options.patterns.push_back(word);
        } else {
            options.files.push_back(word);
        }
        if (!options.argument_error.empty()) {
            break;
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

using GrepSources = std::vector<std::pair<std::string, std::string_view>>;

void grep_add_directory(const ShellContext& context,
                        GrepSources& sources,
                        const GrepOptions& options,
                        const std::string& file,
                        const VfsNode& node,
                        std::size_t& visited) {
    std::vector<std::pair<std::string, const VfsNode*>> pending{{file, &node}};
    while (!pending.empty() && visited++ < limits::kMaxGlobMatches) {
        auto [path, entry] = std::move(pending.back());
        pending.pop_back();
        if (!entry->is_directory) {
            if (grep_wants_file(options, path) && readable(context, path)) {
                sources.emplace_back(std::move(path), entry->content);
            }
            continue;
        }
        for (const auto& [name, child] : entry->children | std::views::reverse) {
            if (child.is_link()) {
                continue;
            }
            const bool excluded_dir =
                child.is_directory && std::ranges::any_of(options.exclude_dir, [&](const auto& g) {
                    return base_name_matches(g, name);
                });
            if (!excluded_dir) {
                pending.emplace_back(child_path(path, name), &child);
            }
        }
    }
}

/// The files grep reads: views into the filesystem and the input, never
/// copies; the nodes stay put for the life of the call.
GrepSources grep_sources(const ShellContext& context,
                         const GrepOptions& options,
                         CommandOutcome& outcome) {
    GrepSources sources;
    auto files = options.files;
    if (files.empty()) {
        files.emplace_back(options.recursive ? "." : "-");
    }
    std::size_t visited = 0;
    for (const auto& file : files) {
        if (file == "-") {
            sources.emplace_back("(standard input)", context.input);
            continue;
        }
        const VfsNode* node = context.find(file);
        if (node == nullptr) {
            outcome.error += "grep: " + file + ": No such file or directory\n";
            outcome.status = 2;
        } else if (!node->is_directory) {
            if (!readable(context, file)) {
                outcome.error += "grep: " + file + ": Permission denied\n";
                outcome.status = 2;
            } else if (grep_wants_file(options, file)) {
                sources.emplace_back(file, node->content);
            }
        } else if (!options.recursive) {
            outcome.error += "grep: " + file + ": Is a directory\n";
        } else {
            grep_add_directory(context, sources, options, file, *node, visited);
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

    /// Search one source. Returns true when any line was selected. A binary
    /// file is not printed line by line: with -I it is skipped outright,
    /// with -a it is read as text, and otherwise a match is one line on
    /// standard error, as GNU grep reports it, with -c and -l keeping their
    /// counts and names.
    bool search(const std::string& name,
                std::string_view content,
                bool many,
                std::string& out,
                std::string& err) {
        const bool binary = !options_.text && content.find('\0') != std::string_view::npos;
        if (binary && options_.skip_binary) {
            return false;
        }
        const bool silent = options_.quiet || options_.count_only || options_.names_only;
        std::size_t count = 0;
        const auto lines = lines_of(content);
        // The byte offset of each line's first byte, for -b.
        std::vector<std::size_t> offsets(lines.size());
        for (std::size_t i = 0, at = 0; i < lines.size(); ++i) {
            offsets[i] = at;
            at += lines[i].size() + 1;
        }
        const bool with_context =
            !silent && !options_.only_matching && (options_.before != 0 || options_.after != 0);
        std::vector<bool> selected(with_context ? lines.size() : 0);
        for (std::size_t i = 0; i < lines.size(); ++i) {
            const auto& line = lines[i];
            if (!charge(1 + line.size() / 64) || count >= options_.max_count ||
                out.size() >= limits::kMaxPipeBytes) {
                break;
            }
            std::vector<std::pair<std::size_t, std::size_t>> hits;
            if (matches(line, hits) == options_.invert) {
                continue;
            }
            ++count;
            if (silent || binary) {
                continue;
            }
            if (with_context) {
                selected[i] = true;
            } else {
                write_selection(name, i + 1, many, line, hits, offsets[i], out);
            }
        }
        if (with_context && !binary) {
            write_context(name, many, lines, selected, offsets, out);
        }
        if (options_.count_only) {
            out += (many ? name + ":" : "") + std::to_string(count) + "\n";
        }
        if (options_.names_only && count > 0) {
            out += name + "\n";
        }
        if (binary && count > 0 && !options_.count_only && !options_.names_only &&
            !options_.quiet) {
            err += "grep: " + name + ": binary file matches\n";
        }
        return count > 0;
    }

private:
    void write_selection(const std::string& name,
                         std::size_t number,
                         bool many,
                         const std::string& line,
                         const std::vector<std::pair<std::size_t, std::size_t>>& hits,
                         std::size_t line_offset,
                         std::string& out) const {
        if (!options_.only_matching || options_.invert) {
            write_line(name, number, many, line, out, ':', offset_of(line_offset));
            return;
        }
        for (const auto& [begin, end] : hits) {
            write_line(name,
                       number,
                       many,
                       line.substr(begin, end - begin),
                       out,
                       ':',
                       offset_of(line_offset + begin));
        }
    }

    void write_context(const std::string& name,
                       bool many,
                       const std::vector<std::string>& lines,
                       const std::vector<bool>& selected,
                       const std::vector<std::size_t>& offsets,
                       std::string& out) const {
        std::size_t next = 0;
        bool started = false;
        for (std::size_t i = 0; i < lines.size() && out.size() < limits::kMaxPipeBytes; ++i) {
            if (!selected[i]) {
                continue;
            }
            const auto begin = i - std::min(i, options_.before);
            const auto end = i + 1 + std::min(lines.size() - i - 1, options_.after);
            if (started && begin > next) {
                out += "--\n";
            }
            started = true;
            next = std::max(begin, next);
            for (; next < end && out.size() < limits::kMaxPipeBytes; ++next) {
                write_line(name,
                           next + 1,
                           many,
                           lines[next],
                           out,
                           selected[next] ? ':' : '-',
                           offset_of(offsets[next]));
            }
        }
    }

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

    /// The -b offset to print, or nothing when -b was not given.
    [[nodiscard]] std::optional<std::size_t> offset_of(std::size_t offset) const {
        return options_.byte_offset ? std::optional<std::size_t>(offset) : std::nullopt;
    }

    void write_line(const std::string& name,
                    std::size_t number,
                    bool many,
                    const std::string& text,
                    std::string& out,
                    char separator = ':',
                    std::optional<std::size_t> offset = std::nullopt) const {
        if (many) {
            out += name;
            out += separator;
        }
        if (options_.numbers) {
            out += std::to_string(number);
            out += separator;
        }
        if (offset) {
            out += std::to_string(*offset);
            out += separator;
        }
        out += text;
        out += '\n';
    }

    GrepOptions options_;
    std::vector<Needle> needles_;
    std::size_t work_ = 0;
};

CommandOutcome cmd_grep(ShellContext& context, const std::vector<std::string>& argv) {
    GrepRun run(parse_grep(context, argv));
    const GrepOptions& options = run.options();
    if (options.bad_max_count) {
        return fail("grep: invalid max count\n", 2);
    }
    if (!options.argument_error.empty()) {
        return fail(options.argument_error, 2);
    }
    if (!options.pattern_specified) {
        return fail(
            "Usage: grep [OPTION]... PATTERNS [FILE]...\nTry 'grep --help' for more information.\n",
            2);
    }
    if (const auto error = run.compile()) {
        return fail(*error, 2);
    }

    CommandOutcome outcome;
    const auto sources = grep_sources(context, options, outcome);
    const bool recursive_directory =
        options.recursive &&
        (options.files.empty() || std::ranges::any_of(options.files, [&](const auto& file) {
             return file != "-" && context.vfs.is_directory(context.resolve(file));
         }));
    const bool many = (recursive_directory || options.files.size() > 1) && !options.no_names;
    bool matched_any = false;
    for (const auto& [name, content] : sources) {
        matched_any = run.search(name, content, many, outcome.output, outcome.error) || matched_any;
    }
    if (options.quiet) {
        outcome.output.clear();
        if (matched_any) {
            outcome.error.clear();
        }
    }
    // grep's rule: 2 when a file could not be read, even if another one
    // matched, except that -q with a match is 0. A missing file used to be
    // forgotten as soon as any other file matched.
    if (outcome.status != 0) {
        outcome.status = options.quiet && matched_any ? 0 : 2;
    } else {
        outcome.status = matched_any ? 0 : 1;
    }
    return outcome;
}

CommandOutcome cmd_interpreter(ShellContext& /*context*/, const std::vector<std::string>& argv) {
    // python, perl and friends. Script content is never run, and a quiet exit
    // is what a short script usually looks like from the outside.
    const bool python = argv[0].starts_with("python3");
    if (argv.size() > 1 && (argv[1] == "--version" || (python && argv[1] == "-V"))) {
        return ok(python ? "Python 3.10.12\n" : "v5.34.0\n");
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
    registry.add("ln", cmd_ln);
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

    // Ubuntu 22.04 has python3 and perl, and no python or php until a
    // package brings them: those two are not found, as there.
    for (const char* interpreter : {"python3", "python3.10", "perl", "sh", "bash"}) {
        registry.add(interpreter, cmd_interpreter);
    }

    registry.add_text_tools();
    registry.add_host_tools();
    registry.add_host_programs();

    return registry;
}

}  // namespace arapuca::ssh
