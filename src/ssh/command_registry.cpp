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
#include <charconv>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <ctime>
#include <format>
#include <iomanip>
#include <iterator>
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
    // A scheme in any case (HTTP:// is http), or the bare host[/path]
    // both tools read as http://host/path: example.com/x.sh,
    // localhost:8000/x, 10.0.3.9/x. A plain word with no dot, port or
    // path is a file operand, not a URL.
    std::string lower(token.substr(0, std::min<std::size_t>(token.size(), 8)));
    std::ranges::transform(
        lower, lower.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    if (lower.starts_with("http://") || lower.starts_with("https://") ||
        lower.starts_with("ftp://") || lower.starts_with("tftp://")) {
        return true;
    }
    if (token.empty() || token.front() == '-' || token.front() == '/' || token.front() == '.') {
        return false;
    }
    const std::string_view authority = token.substr(0, token.find('/'));
    if (authority.empty() ||
        authority.find_first_not_of(
            "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-:@[]") !=
            std::string_view::npos) {
        return false;
    }
    return authority.find('.') != std::string_view::npos ||
           authority.find(':') != std::string_view::npos ||
           token.find('/') != std::string_view::npos || authority == "localhost";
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
    const auto query = name.find_first_of("?#");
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
    std::string path;
};

/// 1K blocks a node takes on ext4 with 4K blocks, as `total` adds them: a
/// directory takes one block, a short link none, a file its size rounded up.
std::size_t blocks_of(const VfsNode& node) {
    if (node.is_link()) {
        return 0;
    }
    return (node.size() + 4095) / 4096 * 4;
}

/// The size column of `ls -l`. A character or block device shows its
/// major and minor numbers there instead of a size.
std::string size_column(const ListedEntry& entry, bool human) {
    const VfsNode& node = *entry.node;
    if (node.mode.starts_with('c') || node.mode.starts_with('b')) {
        const auto [major, minor] = device_numbers(entry.path.empty() ? entry.name : entry.path);
        return std::to_string(major) + ", " + std::to_string(minor);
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
        size_width = std::max(size_width, size_column(entry, human).size());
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
            pad_left(size_column(entry, human), size_width) + " " + node.mtime + " " + entry.name;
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
        entries.push_back({".", &node, path});
        entries.push_back({"..", parent != nullptr ? parent : &node, path + "/.."});
    }
    for (const auto& [name, child] : node.children) {
        if (!show_hidden && !name.empty() && name.front() == '.') {
            continue;
        }
        std::string shown = path == "/" ? "/" : path + "/";
        shown += name;
        entries.push_back({name, &child, shown});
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
    const bool inode = has_flag(argv, 'i');
    std::size_t inode_width = 0;
    if (inode) {
        for (const auto& entry : entries) {
            inode_width = std::max(inode_width, std::to_string(entry.node->inode).size());
        }
    }
    const auto with_inode = [&](const ListedEntry& entry, const std::string& text) {
        if (!inode) {
            return text;
        }
        const std::string number = std::to_string(entry.node->inode);
        return std::string(inode_width - number.size(), ' ') + number + " " + text;
    };
    if (has_flag(argv, 'l')) {
        if (listing) {
            std::size_t blocks = 0;
            for (const auto& entry : entries) {
                blocks += blocks_of(*entry.node);
            }
            out += "total " + std::to_string(blocks) + "\n";
        }
        const auto lines = long_lines(entries, has_flag(argv, 'h'));
        for (std::size_t i = 0; i < lines.size(); ++i) {
            out += with_inode(entries[i], lines[i]) + "\n";
        }
        return out;
    }
    std::vector<std::string> names;
    names.reserve(entries.size());
    for (const auto& entry : entries) {
        names.push_back(with_inode(entry, entry.name));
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
            files.push_back({implicit ? path : operand, node, path});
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
        return less({a.first, a.second, a.first}, {b.first, b.second, b.first});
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
        if (target == "-" || standard_stream_of(context.resolve(target)) == 0) {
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
        const std::string canonical =
            context.vfs.canonical(context.resolve(target), true).value_or(target);
        if (canonical == "/dev/zero" || canonical == "/dev/full" || canonical == "/dev/random" ||
            canonical == "/dev/urandom") {
            append(device_content(context, canonical, limits::kMaxPipeBytes));
        } else {
            append(node->staged_content(limits::kMaxPipeBytes));
        }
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
    double cpu_percent = 0.0;
    std::string cpu_time = "0:00";
    int ppid = 1;
    std::string stime;  ///< ps -ef's STIME, fuller than aux's START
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
    std::string boot_stime = start;
    {
        const std::time_t boot = clock->boot_epoch();
        std::tm utc{};
        if (::gmtime_r(&boot, &utc) != nullptr) {
            std::ostringstream out;
            out << std::put_time(&utc, uptime >= 86400.0 ? "%b%d" : "%H:%M");
            boot_start = out.str();
            std::ostringstream full;
            full << std::put_time(&utc, uptime >= 86400.0 ? "%b%d" : "%H:%M");
            boot_stime = full.str();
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
                             process.cpu_rate * 100.0,
                             cpu_time(process.cpu_rate),
                             process.ppid,
                             boot_stime});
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
                         0.0,
                         "0:00",
                         655,
                         start});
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
                         0.0,
                         "0:00",
                         context.parent_pid,
                         start});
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
                             0.0,
                             "0:00",
                             context.pid,
                             start});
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
                         0.1,
                         "0:00",
                         context.pid,
                         start});
    std::ranges::sort(processes, {}, &LiveProcess::pid);
    return processes;
}

long long cpu_seconds_of(const std::string& cpu_time) {
    long long total = 0;
    std::size_t start = 0;
    while (start <= cpu_time.size()) {
        const std::size_t colon = cpu_time.find(':', start);
        long long part = 0;
        const std::string_view piece = std::string_view(cpu_time).substr(
            start, colon == std::string::npos ? colon : colon - start);
        (void)std::from_chars(piece.data(), piece.data() + piece.size(), part);
        total = total * 60 + part;
        if (colon == std::string::npos) {
            break;
        }
        start = colon + 1;
    }
    return total;
}

std::string comm_of(const LiveProcess& process) {
    std::string command = process.command;
    if (command.starts_with('[')) {
        return command;
    }
    if (command.starts_with('-')) {
        command = command.substr(1);
    }
    const std::size_t space = command.find(' ');
    std::string first = command.substr(0, space);
    if (const std::size_t colon = first.find(':'); colon != std::string::npos) {
        first = first.substr(0, colon);
    }
    if (const std::size_t slash = first.rfind('/'); slash != std::string::npos) {
        first = first.substr(slash + 1);
    }
    return first;
}

int uid_of_name(const std::string& user) {
    static const std::map<std::string, int, std::less<>> kUids = {{"root", 0},
                                                                  {"daemon", 1},
                                                                  {"www-data", 33},
                                                                  {"messagebus", 103},
                                                                  {"systemd-resolve", 101},
                                                                  {"systemd-journal", 102},
                                                                  {"postgres", 106},
                                                                  {"deploy", 1000},
                                                                  {"mdias", 1001},
                                                                  {"ubuntu", 1002}};
    const auto found = kUids.find(user);
    return found == kUids.end() ? 1000 : found->second;
}

// NOLINTNEXTLINE(readability-function-cognitive-complexity)
CommandOutcome cmd_pgrep(ShellContext& context, const std::vector<std::string>& argv) {
    const bool pidof_tool = argv.front().ends_with("pidof");
    bool list_name = false;
    bool full_match = false;
    std::string user_filter;
    std::vector<std::string> patterns;
    for (std::size_t i = 1; i < argv.size(); ++i) {
        const std::string& word = argv[i];
        if (word == "-a" || word == "--list-full" || word == "-l" || word == "--list-name") {
            list_name = true;
        } else if (word == "-f" || word == "--full") {
            full_match = true;
        } else if ((word == "-u" || word == "--euid") && i + 1 < argv.size()) {
            user_filter = argv[++i];
        } else if (word.starts_with("-u") && word.size() > 2) {
            user_filter = word.substr(2);
        } else if (word.starts_with('-') && word.size() > 1 &&
                   word.find_first_not_of("-alfcnxov", 1) == std::string::npos) {
            list_name = list_name || word.find('a') != std::string::npos ||
                        word.find('l') != std::string::npos;
            full_match = full_match || word.find('f') != std::string::npos;
        } else if (!word.starts_with('-')) {
            patterns.push_back(word);
        }
    }
    if (patterns.empty()) {
        return fail(pidof_tool ? "Usage: pidof [options] program [...]\n"
                               : "Usage: pgrep [options] pattern\n",
                    2);
    }
    std::string out;
    bool any = false;
    for (const LiveProcess& process : live_processes(context, join_words(argv), "R+")) {
        if (!user_filter.empty() && process.user != user_filter) {
            continue;
        }
        const std::string comm = comm_of(process);
        bool match = false;
        for (const std::string& pattern : patterns) {
            if (pidof_tool) {
                match = match || comm == pattern || process.command == pattern;
            } else if (full_match) {
                match = match || process.command.find(pattern) != std::string::npos;
            } else {
                match = match || comm.find(pattern) != std::string::npos;
            }
        }
        if (!match) {
            continue;
        }
        any = true;
        if (pidof_tool) {
            out += (out.empty() ? "" : " ") + std::to_string(process.pid);
        } else if (list_name) {
            out += std::format("{} {}\n", process.pid, full_match ? process.command : comm);
        } else {
            out += std::to_string(process.pid) + "\n";
        }
    }
    if (pidof_tool && any) {
        out += "\n";
    }
    CommandOutcome outcome = ok(out);
    outcome.status = any ? 0 : 1;
    return outcome;
}

// NOLINTNEXTLINE(readability-function-cognitive-complexity)
CommandOutcome cmd_ps(ShellContext& context, const std::vector<std::string>& argv) {
    bool all = false;
    bool full = false;
    bool forest = false;
    bool bsd = false;
    std::vector<std::string> user_filter;
    std::vector<std::string> comm_filter;
    std::vector<int> picked;
    std::vector<std::string> fields;
    for (std::size_t i = 1; i < argv.size(); ++i) {
        const std::string& word = argv[i];
        if (word == "--forest") {
            forest = true;
        } else if (word == "-o" && i + 1 < argv.size()) {
            const std::string& list = argv[++i];
            std::size_t start = 0;
            while (start <= list.size()) {
                const std::size_t comma = list.find(',', start);
                fields.push_back(list.substr(start, comma - start));
                if (comma == std::string::npos) {
                    break;
                }
                start = comma + 1;
            }
        } else if (word.starts_with("-o") && word.size() > 2) {
            fields.push_back(word.substr(2));
        } else if (word == "-p" && i + 1 < argv.size()) {
            const std::string& list = argv[++i];
            std::size_t start = 0;
            while (start <= list.size()) {
                const std::size_t comma = list.find(',', start);
                int pid = 0;
                const std::string_view piece = std::string_view(list).substr(
                    start, comma == std::string::npos ? comma : comma - start);
                if (std::from_chars(piece.data(), piece.data() + piece.size(), pid).ec ==
                    std::errc{}) {
                    picked.push_back(pid);
                }
                if (comma == std::string::npos) {
                    break;
                }
                start = comma + 1;
            }
        } else if (word.starts_with("-p") && word.size() > 2) {
            int pid = 0;
            const std::string_view piece = std::string_view(word).substr(2);
            if (std::from_chars(piece.data(), piece.data() + piece.size(), pid).ec == std::errc{}) {
                picked.push_back(pid);
            }
        } else if ((word == "-u" || word == "-C" || word == "--user") && i + 1 < argv.size()) {
            const std::string& list = argv[++i];
            std::vector<std::string>& into = word == "-C" ? comm_filter : user_filter;
            std::size_t start = 0;
            while (start <= list.size()) {
                const std::size_t comma = list.find(',', start);
                into.push_back(list.substr(start, comma - start));
                if (comma == std::string::npos) {
                    break;
                }
                start = comma + 1;
            }
            if (word == "-u") {
                bsd = true;
            }
        } else if ((word.starts_with("-u") || word.starts_with("-C")) && word.size() > 2 &&
                   word.find_first_not_of(
                       "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_,.-", 2) ==
                       std::string::npos) {
            (word[1] == 'C' ? comm_filter : user_filter).push_back(word.substr(2));
            if (word[1] == 'u') {
                bsd = true;
            }
        } else if (word.size() > 1 && word[0] == '-' && word[1] != '-') {
            for (const char flag : word.substr(1)) {
                switch (flag) {
                    case 'e':
                    case 'A':
                        all = true;
                        break;
                    case 'f':
                        full = true;
                        break;
                    case 'a':
                    case 'u':
                    case 'x':
                        bsd = true;
                        break;
                    case 'C':
                    case 'l':
                    case 'j':
                    case 'w':
                    case 'H':
                        break;
                    default:
                        return fail("error: unknown option -- '" + std::string(1, flag) +
                                        "'\nUsage:\n ps [options]\n",
                                    1);
                }
            }
        } else if (!word.starts_with('-')) {
            // BSD style without the dash: aux, auxf, a
            for (const char flag : word) {
                if (flag == 'a' || flag == 'u' || flag == 'x') {
                    bsd = true;
                } else if (flag == 'f') {
                    full = true;
                    forest = true;
                } else if (flag == 'e') {
                    all = true;
                } else {
                    return fail("error: unknown option -- '" + std::string(1, flag) +
                                    "'\nUsage:\n ps [options]\n",
                                1);
                }
            }
        } else {
            return fail("error: unknown option '" + word + "'\nUsage:\n ps [options]\n", 1);
        }
    }
    std::vector<LiveProcess> processes = live_processes(context, join_words(argv), "R+");
    if (!user_filter.empty()) {
        std::erase_if(processes, [&](const LiveProcess& process) {
            return std::ranges::find(user_filter, process.user) == user_filter.end();
        });
    }
    if (!comm_filter.empty()) {
        std::erase_if(processes, [&](const LiveProcess& process) {
            return std::ranges::find(comm_filter, comm_of(process)) == comm_filter.end();
        });
    }
    if (forest) {
        // Forest order: a parent before its children, depth-first.
        std::vector<LiveProcess> ordered;
        std::vector<int> stack;
        for (const LiveProcess& process : processes) {
            if (std::ranges::find(processes, process.ppid, &LiveProcess::pid) == processes.end()) {
                stack.push_back(process.pid);
            }
        }
        std::ranges::reverse(stack);
        std::set<int> seen;
        while (!stack.empty()) {
            const int pid = stack.back();
            stack.pop_back();
            if (!seen.insert(pid).second) {
                continue;
            }
            const auto found = std::ranges::find(processes, pid, &LiveProcess::pid);
            if (found == processes.end()) {
                continue;
            }
            ordered.push_back(*found);
            std::vector<int> kids;
            for (const LiveProcess& process : processes) {
                if (process.ppid == pid) {
                    kids.push_back(process.pid);
                }
            }
            std::ranges::reverse(kids);
            for (const int kid : kids) {
                stack.push_back(kid);
            }
        }
        for (const LiveProcess& process : processes) {
            if (!seen.contains(process.pid)) {
                ordered.push_back(process);
            }
        }
        processes = std::move(ordered);
    }
    if (!picked.empty()) {
        std::erase_if(processes, [&](const LiveProcess& process) {
            return std::ranges::find(picked, process.pid) == picked.end();
        });
    } else if (!all && !bsd && !full && fields.empty() && user_filter.empty() &&
               comm_filter.empty()) {
        const int ps_pid = context.command_pid != 0 ? context.command_pid : context.next_pid;
        return ok(
            std::format("    PID TTY          TIME CMD\n"
                        "{:>7} pts/0    00:00:00 bash\n"
                        "{:>7} pts/0    00:00:00 ps\n",
                        context.pid,
                        ps_pid));
    }
    if (!fields.empty()) {
        static const std::map<std::string, std::string, std::less<>> kHeaders = {
            {"pid", "PID"},
            {"ppid", "PPID"},
            {"user", "USER"},
            {"uid", "UID"},
            {"comm", "COMMAND"},
            {"cmd", "CMD"},
            {"args", "COMMAND"},
            {"tty", "TT"},
            {"stat", "STAT"},
            {"time", "TIME"},
            {"%cpu", "%CPU"},
            {"%mem", "%MEM"},
            {"vsz", "VSZ"},
            {"rss", "RSS"},
            {"start", "STARTED"},
            {"etime", "ELAPSED"},
        };
        for (const std::string& field : fields) {
            if (!kHeaders.contains(field)) {
                return fail("error: unknown user-defined format specifier \"" + field + "\"\n", 1);
            }
        }
        std::ostringstream out;
        for (std::size_t i = 0; i < fields.size(); ++i) {
            out << (i == 0 ? "" : " ") << kHeaders.at(fields[i]);
        }
        out << "\n";
        for (const LiveProcess& process : processes) {
            for (std::size_t i = 0; i < fields.size(); ++i) {
                const std::string& field = fields[i];
                std::string value;
                if (field == "pid") {
                    value = std::to_string(process.pid);
                } else if (field == "ppid") {
                    value = std::to_string(process.ppid);
                } else if (field == "user") {
                    value = process.user;
                } else if (field == "uid") {
                    value = std::to_string(uid_of_name(process.user));
                } else if (field == "comm") {
                    value = comm_of(process);
                } else if (field == "cmd" || field == "args") {
                    value = process.command;
                } else if (field == "tty") {
                    value = process.tty;
                } else if (field == "stat") {
                    value = process.state;
                } else if (field == "time") {
                    const long long seconds = cpu_seconds_of(process.cpu_time);
                    value = std::format(
                        "{:02d}:{:02d}:{:02d}", seconds / 3600, (seconds / 60) % 60, seconds % 60);
                } else if (field == "%cpu") {
                    value = std::format("{:.1f}", process.cpu_percent);
                } else if (field == "%mem") {
                    value = std::format("{:.1f}", process.mem_percent);
                } else if (field == "vsz") {
                    value = std::to_string(process.vsz);
                } else if (field == "rss") {
                    value = std::to_string(process.rss);
                } else if (field == "start") {
                    value = process.start;
                } else {
                    const long long elapsed =
                        static_cast<long long>(host_clock(context)->uptime_seconds());
                    value = std::format("{}-{:02d}:{:02d}:{:02d}",
                                        elapsed / 86400,
                                        (elapsed / 3600) % 24,
                                        (elapsed / 60) % 60,
                                        elapsed % 60);
                }
                out << (i == 0 ? "" : " ") << value;
            }
            out << "\n";
        }
        return ok(out.str());
    }
    const auto shown_command = [&](const LiveProcess& process) {
        if (!forest) {
            return process.command;
        }
        int depth = 0;
        int ppid = process.ppid;
        for (int guard = 0; guard < 16 && ppid > 1; ++guard) {
            ++depth;
            const auto parent = std::ranges::find(processes, ppid, &LiveProcess::pid);
            if (parent == processes.end()) {
                break;
            }
            ppid = parent->ppid;
        }
        std::string prefix;
        for (int i = 0; i < depth; ++i) {
            prefix += "    ";
        }
        return prefix + (depth > 0 ? "\\_ " : "") + process.command;
    };
    if (full) {
        std::ostringstream out;
        out << "UID          PID    PPID  C STIME TTY          TIME CMD\n";
        for (const LiveProcess& process : processes) {
            const long long cpu_seconds = cpu_seconds_of(process.cpu_time);
            out << std::format("{:<9}{:>7}{:>7}  0 {:>5} {:<9}{:02d}:{:02d}:{:02d} {}\n",
                               process.user,
                               process.pid,
                               process.ppid,
                               process.stime,
                               process.tty,
                               cpu_seconds / 3600,
                               (cpu_seconds / 60) % 60,
                               cpu_seconds % 60,
                               shown_command(process));
        }
        return ok(out.str());
    }
    if (bsd) {
        std::ostringstream out;
        out << "USER         PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND\n";
        for (const LiveProcess& process : processes) {
            out << std::format(
                "{:<11}{:>5} {:>4.1f} {:>4.1f} {:>6} {:>6} {:<9}{:<5}{:>5}  {:>4} {}\n",
                process.user,
                process.pid,
                process.cpu_percent,
                process.mem_percent,
                process.vsz,
                process.rss,
                process.tty,
                process.state,
                process.start,
                process.cpu_time,
                shown_command(process));
        }
        return ok(out.str());
    }
    // ps -e / -A / -p: the simple format.
    std::ostringstream out;
    out << "    PID TTY          TIME CMD\n";
    for (const LiveProcess& process : processes) {
        const long long cpu_seconds = cpu_seconds_of(process.cpu_time);
        out << std::format("{:>7} {:<9}{:02d}:{:02d}:{:02d} {}\n",
                           process.pid,
                           process.tty,
                           cpu_seconds / 3600,
                           (cpu_seconds / 60) % 60,
                           cpu_seconds % 60,
                           forest ? shown_command(process) : comm_of(process));
    }
    return ok(out.str());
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
        listed.push_back({name, node, name});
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
        {"dig", "/usr/bin/dig", "man1/dig.1.gz"},
        {"dir", "/usr/bin/dir", "man1/dir.1.gz"},
        {"dirname", "/usr/bin/dirname", "man1/dirname.1.gz"},
        {"dmesg", "/usr/bin/dmesg", "man1/dmesg.1.gz"},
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
        {"groups", "/usr/bin/groups", "man1/groups.1.gz"},
        {"gunzip", "/usr/bin/gunzip", "man1/gunzip.1.gz"},
        {"gzip", "/usr/bin/gzip", "man1/gzip.1.gz"},
        {"grep", "/usr/bin/grep", "man1/grep.1.gz"},
        {"head", "/usr/bin/head", "man1/head.1.gz"},
        {"host", "/usr/bin/host", "man1/host.1.gz"},
        {"hostname", "/usr/bin/hostname", "man1/hostname.1.gz"},
        {"htop", "/usr/bin/htop", "man1/htop.1.gz"},
        {"id", "/usr/bin/id", "man1/id.1.gz"},
        {"ifconfig", "/usr/sbin/ifconfig", "man8/ifconfig.8.gz"},
        {"ip", "/usr/sbin/ip", "man8/ip.8.gz"},
        {"iptables", "/usr/sbin/iptables", "man8/iptables.8.gz"},
        {"iptables-legacy", "/usr/sbin/iptables-legacy", "man8/iptables-legacy.8.gz"},
        {"iptables-nft", "/usr/sbin/iptables-nft", "man8/iptables-nft.8.gz"},
        {"journalctl", "/usr/bin/journalctl", "man1/journalctl.1.gz"},
        {"kill", "/usr/bin/kill", "man1/kill.1.gz"},
        {"last", "/usr/bin/last", "man1/last.1.gz"},
        {"ln", "/usr/bin/ln", "man1/ln.1.gz"},
        {"lsblk", "/usr/bin/lsblk", "man8/lsblk.8.gz"},
        {"ls", "/usr/bin/ls", "man1/ls.1.gz"},
        {"lsattr", "/usr/bin/lsattr", "man1/lsattr.1.gz"},
        {"lsof", "/usr/bin/lsof", "man8/lsof.8.gz"},
        {"lscpu", "/usr/bin/lscpu", "man1/lscpu.1.gz"},
        {"mawk", "/usr/bin/mawk", "man1/mawk.1.gz"},
        {"md5sum", "/usr/bin/md5sum", "man1/md5sum.1.gz"},
        {"mkdir", "/usr/bin/mkdir", "man1/mkdir.1.gz"},
        {"mount", "/usr/bin/mount", "man8/mount.8.gz"},
        {"mv", "/usr/bin/mv", "man1/mv.1.gz"},
        {"nslookup", "/usr/bin/nslookup", "man1/nslookup.1.gz"},
        {"nc", "/usr/bin/nc", "man1/nc.1.gz"},
        {"nc.openbsd", "/usr/bin/nc.openbsd", "man1/nc.openbsd.1.gz"},
        {"netstat", "/usr/bin/netstat", "man8/netstat.8.gz"},
        {"nice", "/usr/bin/nice", "man1/nice.1.gz"},
        {"nohup", "/usr/bin/nohup", "man1/nohup.1.gz"},
        {"nproc", "/usr/bin/nproc", "man1/nproc.1.gz"},
        {"openssl", "/usr/bin/openssl", "man1/openssl.1.gz"},
        {"passwd", "/usr/bin/passwd", "man1/passwd.1.gz"},
        {"perl", "/usr/bin/perl", "man1/perl.1.gz"},
        {"chgrp", "/usr/bin/chgrp", "man1/chgrp.1.gz"},
        {"cmp", "/usr/bin/cmp", "man1/cmp.1.gz"},
        {"diff", "/usr/bin/diff", "man1/diff.1.gz"},
        {"du", "/usr/bin/du", "man1/du.1.gz"},
        {"flock", "/usr/bin/flock", "man1/flock.1.gz"},
        {"getent", "/usr/bin/getent", "man1/getent.1.gz"},
        {"hostnamectl", "/usr/bin/hostnamectl", "man1/hostnamectl.1.gz"},
        {"lastlog", "/usr/bin/lastlog", "man8/lastlog.8.gz"},
        {"less", "/usr/bin/less", "man1/less.1.gz"},
        {"lsb_release", "/usr/bin/lsb_release", "man1/lsb_release.1.gz"},
        {"man", "/usr/bin/man", "man1/man.1.gz"},
        {"mktemp", "/usr/bin/mktemp", "man1/mktemp.1.gz"},
        {"more", "/usr/bin/more", "man1/more.1.gz"},
        {"nano", "/usr/bin/nano", "man1/nano.1.gz"},
        {"pstree", "/usr/bin/pstree", "man1/pstree.1.gz"},
        {"realpath", "/usr/bin/realpath", "man1/realpath.1.gz"},
        {"script", "/usr/bin/script", "man1/script.1.gz"},
        {"vi", "/usr/bin/vi", "man1/vi.1.gz"},
        {"vim", "/usr/bin/vim", "man1/vim.1.gz"},
        {"pgrep", "/usr/bin/pgrep", "man1/pgrep.1.gz"},
        {"pidof", "/usr/bin/pidof", "man8/pidof.8.gz"},
        {"ping", "/usr/bin/ping", "man8/ping.8.gz"},
        {"printenv", "/usr/bin/printenv", "man1/printenv.1.gz"},
        {"ps", "/usr/bin/ps", "man1/ps.1.gz"},
        {"pwd", "/usr/bin/pwd", "man1/pwd.1.gz"},
        {"python3", "/usr/bin/python3", "man1/python3.1.gz"},
        {"python3.10", "/usr/bin/python3.10", "man1/python3.10.1.gz"},
        {"readlink", "/usr/bin/readlink", "man1/readlink.1.gz"},
        {"rev", "/usr/bin/rev", "man1/rev.1.gz"},
        {"rm", "/usr/bin/rm", "man1/rm.1.gz"},
        {"route", "/usr/sbin/route", "man8/route.8.gz"},
        {"scp", "/usr/bin/scp", "man1/scp.1.gz"},
        {"sed", "/usr/bin/sed", "man1/sed.1.gz"},
        {"seq", "/usr/bin/seq", "man1/seq.1.gz"},
        {"service", "/usr/sbin/service", "man8/service.8.gz"},
        {"sh", "/usr/bin/sh", "man1/sh.1.gz"},
        {"sha256sum", "/usr/bin/sha256sum", "man1/sha256sum.1.gz"},
        {"setsid", "/usr/bin/setsid", "man1/setsid.1.gz"},
        {"sleep", "/usr/bin/sleep", "man1/sleep.1.gz"},
        {"sort", "/usr/bin/sort", "man1/sort.1.gz"},
        {"ss", "/usr/bin/ss", "man8/ss.8.gz"},
        {"ssh", "/usr/bin/ssh", "man1/ssh.1.gz"},
        {"su", "/usr/bin/su", "man1/su.1.gz"},
        {"sudo", "/usr/bin/sudo", "man8/sudo.8.gz"},
        {"stat", "/usr/bin/stat", "man1/stat.1.gz"},
        {"stdbuf", "/usr/bin/stdbuf", "man1/stdbuf.1.gz"},
        {"systemctl", "/usr/bin/systemctl", "man1/systemctl.1.gz"},
        {"tail", "/usr/bin/tail", "man1/tail.1.gz"},
        {"tar", "/usr/bin/tar", "man1/tar.1.gz"},
        {"tee", "/usr/bin/tee", "man1/tee.1.gz"},
        {"timeout", "/usr/bin/timeout", "man1/timeout.1.gz"},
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

/// A URL as wget and curl read it: scheme, host, port and path, with
/// the defaults each scheme carries. A port that is not a number in
/// range is kept as written in `invalid_port`, so each tool can refuse
/// it in its own words instead of an exception escaping the handler.
struct StagedUrl {
    std::string scheme;
    std::string host;
    int port = 80;
    bool explicit_port = false;
    std::string path = "/";
    bool numeric = false;
    std::string invalid_port;
};

StagedUrl parse_url(const std::string& url) {
    StagedUrl out;
    const std::size_t scheme_end = url.find("://");
    out.scheme = scheme_end == std::string::npos ? "http" : url.substr(0, scheme_end);
    std::ranges::transform(out.scheme, out.scheme.begin(), [](unsigned char c) {
        return static_cast<char>(std::tolower(c));
    });
    const std::string_view rest =
        std::string_view(url).substr(scheme_end == std::string::npos ? 0 : scheme_end + 3);
    const std::size_t slash = rest.find('/');
    std::string_view authority = rest.substr(0, slash);
    if (slash != std::string_view::npos) {
        out.path = std::string(rest.substr(slash));
    }
    if (const std::size_t at = authority.rfind('@'); at != std::string_view::npos) {
        authority.remove_prefix(at + 1);
    }
    out.port = 80;
    if (out.scheme == "https") {
        out.port = 443;
    } else if (out.scheme == "ftp") {
        out.port = 21;
    }
    const auto read_port = [&out](std::string_view digits) {
        out.explicit_port = true;
        long long port = 0;
        const auto [end, failure] =
            std::from_chars(digits.data(), digits.data() + digits.size(), port);
        if (digits.empty() || failure != std::errc{} || end != digits.data() + digits.size() ||
            port < 0 || port > 65535) {
            out.invalid_port = std::string(digits);
            return;
        }
        out.port = static_cast<int>(port);
    };
    if (authority.starts_with('[')) {
        const std::size_t close = authority.find(']');
        out.host = std::string(authority.substr(1, close - 1));
        out.numeric = true;
        if (close != std::string_view::npos && close + 1 < authority.size() &&
            authority[close + 1] == ':') {
            read_port(authority.substr(close + 2));
        }
        return out;
    }
    if (const std::size_t colon = authority.rfind(':'); colon != std::string::npos) {
        read_port(authority.substr(colon + 1));
        authority = authority.substr(0, colon);
    }
    out.host = std::string(authority);
    out.numeric = [&] {
        std::size_t start = 0;
        for (int part = 0; part < 4; ++part) {
            const std::size_t dot = out.host.find('.', start);
            const std::string_view piece = std::string_view(out.host).substr(start, dot - start);
            int value = 0;
            const auto [end, failure] =
                std::from_chars(piece.data(), piece.data() + piece.size(), value);
            if (piece.empty() || failure != std::errc{} || end != piece.data() + piece.size() ||
                value > 255 || (part < 3 && dot == std::string::npos) ||
                (part == 3 && dot != std::string::npos)) {
                return false;
            }
            start = dot + 1;
        }
        return true;
    }();
    return out;
}

/// The persona's wall clock as wget stamps it, live.
std::string wget_stamp() {
    const std::time_t now = std::time(nullptr);
    std::tm utc{};
    std::array<char, 32> stamp{};
    if (::gmtime_r(&now, &utc) != nullptr &&
        std::strftime(stamp.data(), stamp.size(), "%Y-%m-%d %H:%M:%S", &utc) > 0) {
        return stamp.data();
    }
    return "2026-11-02 06:31:04";
}

/// How long a transfer took, as wget rounds it: 0s, 0.003s, 0.02s, 1.4s.
std::string wget_seconds(double seconds) {
    if (seconds < 0.001) {
        return "0s";
    }
    int digits = 1;
    if (seconds < 0.01) {
        digits = 3;
    } else if (seconds < 0.1) {
        digits = 2;
    } else if (seconds >= 10.0) {
        digits = 0;
    }
    return std::format("{:.{}f}s", seconds, digits);
}

/// The Date header as an HTTP server writes it, live.
std::string http_date() {
    const std::time_t now = std::time(nullptr);
    std::tm utc{};
    std::array<char, 40> stamp{};
    if (::gmtime_r(&now, &utc) != nullptr &&
        std::strftime(stamp.data(), stamp.size(), "%a, %d %b %Y %H:%M:%S GMT", &utc) > 0) {
        return stamp.data();
    }
    return "Mon, 02 Nov 2026 06:31:04 GMT";
}

/// A byte count as wget's Length line rounds it: 1894 (1.8K).
std::string wget_human(std::size_t bytes) {
    if (bytes < 1024) {
        return std::to_string(bytes);
    }
    const double kib = static_cast<double>(bytes) / 1024.0;
    if (kib < 1024.0) {
        return std::format("{:.1f}K", kib);
    }
    return std::format("{:.1f}M", kib / 1024.0);
}

// NOLINTNEXTLINE(readability-function-cognitive-complexity)
std::string content_type_of(const std::string& name) {
    std::string lower = name;
    std::ranges::transform(
        lower, lower.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    const auto ends = [&lower](std::string_view ext) { return lower.ends_with(ext); };
    if (ends(".html") || ends(".htm")) {
        return "text/html";
    }
    if (ends(".json")) {
        return "application/json";
    }
    if (ends(".xml")) {
        return "application/xml";
    }
    if (ends(".svg")) {
        return "image/svg+xml";
    }
    if (ends(".js") || ends(".mjs")) {
        return "application/javascript";
    }
    if (ends(".css")) {
        return "text/css";
    }
    if (ends(".csv")) {
        return "text/csv";
    }
    if (ends(".png")) {
        return "image/png";
    }
    if (ends(".jpg") || ends(".jpeg")) {
        return "image/jpeg";
    }
    if (ends(".gif")) {
        return "image/gif";
    }
    if (ends(".webp")) {
        return "image/webp";
    }
    if (ends(".ico")) {
        return "image/x-icon";
    }
    if (ends(".bmp")) {
        return "image/bmp";
    }
    if (ends(".pdf")) {
        return "application/pdf";
    }
    if (ends(".zip") || ends(".jar")) {
        return "application/zip";
    }
    if (ends(".gz") || ends(".tgz")) {
        return "application/gzip";
    }
    if (ends(".bz2")) {
        return "application/x-bzip2";
    }
    if (ends(".xz")) {
        return "application/x-xz";
    }
    if (ends(".7z")) {
        return "application/x-7z-compressed";
    }
    if (ends(".rar")) {
        return "application/vnd.rar";
    }
    if (ends(".tar")) {
        return "application/x-tar";
    }
    if (ends(".mp3")) {
        return "audio/mpeg";
    }
    if (ends(".mp4")) {
        return "video/mp4";
    }
    if (ends(".wav")) {
        return "audio/wav";
    }
    if (ends(".txt") || ends(".md") || ends(".sh") || ends(".py") || ends(".pl") || ends(".log") ||
        ends(".ini") || ends(".cfg") || ends(".conf") || ends(".yml") || ends(".yaml") ||
        ends(".toml")) {
        return "text/plain";
    }
    return "application/octet-stream";
}

/// A host written as dotted numbers that are not an address:
/// 999.999.999.999 resolves nowhere, it is not a name to look up.
bool invalid_numeric_host(const StagedUrl& target) {
    return !target.numeric && !target.host.empty() &&
           target.host.find_first_not_of("0123456789.") == std::string::npos;
}

/// Save a staged download where the tool was told, refusing the places
/// a real one refuses. Empty on success, else wget's or curl's reason.
std::string save_download(ShellContext& context, const std::string& name, const std::string& body) {
    const std::string resolved = context.resolve(name);
    const std::string path = context.vfs.canonical(resolved, true).value_or(resolved);
    if (path == "/dev/null" || path == "/dev/zero") {
        return {};  // the sink takes the download and keeps nothing
    }
    if (path == "/dev/full") {
        return "No space left on device";
    }
    const VfsNode* existing = context.vfs.find(path);
    if (existing != nullptr && existing->is_directory) {
        return "Is a directory";
    }
    const std::size_t slash = path.rfind('/');
    const std::string parent = slash == 0 ? "/" : path.substr(0, slash);
    if (context.vfs.find(parent) == nullptr) {
        return "No such file or directory";
    }
    if (!may_write(context, path)) {
        return "Permission denied";
    }
    if (!context.create_file(path, body)) {
        return "Permission denied";
    }
    return {};
}

/// wget and curl are the reason the capture engine exists. The URL is recorded
/// and handed upward. Nothing is fetched here: the download happens later, on
/// a worker thread, with its own timeouts, size caps and address checks. The
/// answer the attacker reads is staged from the URL itself: its host, the
/// address the persona's resolver gives it, the live date, and a file whose
/// size is the announced one.
// NOLINTNEXTLINE(readability-function-cognitive-complexity)
CommandOutcome cmd_wget(ShellContext& context, const std::vector<std::string>& argv) {
    CommandOutcome outcome;
    if (has_option(argv, "--help") || has_option(argv, "-h")) {
        return ok(
            "GNU Wget 1.21.2, a non-interactive network retriever.\n"
            "Usage: wget [OPTION]... [URL]...\n\n"
            "Mandatory arguments to long options are mandatory for short options too.\n\n"
            "Startup:\n"
            "  -V,  --version                   display the version of Wget and exit\n"
            "  -h,  --help                      print this help\n\n"
            "Logging and input file:\n"
            "  -o,  --output-file=FILE          log messages to FILE\n"
            "  -a,  --append-output=FILE        append messages to FILE\n"
            "  -q,  --quiet                     quiet (no output)\n"
            "  -i,  --input-file=FILE           download URLs found in local or external FILE\n\n"
            "Download:\n"
            "  -O,  --output-document=FILE      write documents to FILE\n"
            "  -P,  --directory-prefix=PREFIX   save files to PREFIX/..\n"
            "      --spider                    don't download anything\n"
            "  -S,  --server-response           print server response\n");
    }
    if (has_option(argv, "--version")) {
        return ok(
            "GNU Wget 1.21.2 built on linux-gnu.\n\n"
            "+digest +https +ipv6 +iri +large-file -metalink +nls +ntlm +opie +psl +ssl/openssl\n\n"
            "Wgetrc:\n    /etc/wgetrc (system)\n"
            "Compile:\n    gcc -DHAVE_CONFIG_H -DSYSTEM_WGETRC=\"/etc/wgetrc\" "
            "-DLOCALEDIR=\"/usr/share/locale\" -I. -I../lib -O2\n"
            "Link:\n    gcc -O2 -o wget\n");
    }
    std::vector<std::string> urls;
    std::string output_name;
    std::string prefix;
    std::string log_file;
    bool append_log = false;
    std::string input_file;
    bool quiet = false;
    bool no_verbose = false;
    bool spider = false;
    bool server_response = false;
    for (std::size_t i = 1; i < argv.size(); ++i) {
        const std::string& word = argv[i];
        const auto value_of = [&](std::string_view option) -> std::optional<std::string> {
            if (word == option && i + 1 < argv.size()) {
                return argv[++i];
            }
            if (word.starts_with(option) && word.size() > option.size() && option.size() == 2) {
                return word.substr(2);
            }
            if (word.starts_with(std::string(option) + "=")) {
                return word.substr(option.size() + 1);
            }
            return std::nullopt;
        };
        if (const auto opt_1 = value_of("-O")) {
            output_name = *opt_1;
        } else if (const auto opt_2 = value_of("--output-document")) {
            output_name = *opt_2;
        } else if (const auto opt_3 = value_of("-P")) {
            prefix = *opt_3;
        } else if (const auto opt_4 = value_of("--directory-prefix")) {
            prefix = *opt_4;
        } else if (const auto opt_5 = value_of("-o")) {
            log_file = *opt_5;
        } else if (const auto opt_6 = value_of("--output-file")) {
            log_file = *opt_6;
        } else if (const auto opt_7 = value_of("-a")) {
            log_file = *opt_7;
            append_log = true;
        } else if (const auto opt_8 = value_of("--append-output")) {
            log_file = *opt_8;
            append_log = true;
        } else if (const auto opt_9 = value_of("-i")) {
            input_file = *opt_9;
        } else if (const auto opt_10 = value_of("--input-file")) {
            input_file = *opt_10;
        } else if (word == "-q" || word == "--quiet") {
            quiet = true;
        } else if (word == "-nv" || word == "--no-verbose") {
            no_verbose = true;
        } else if (word == "--spider") {
            spider = true;
        } else if (word == "-S" || word == "--server-response") {
            server_response = true;
        } else if (looks_like_url(word)) {
            urls.push_back(word);
        } else if (word.starts_with('-') && word.size() > 1) {
            // An option whose value is the next word: consume it so a
            // header or user agent is never read as a URL.
            static constexpr std::array<std::string_view, 7> kValued = {
                "-U", "--user-agent", "--header", "-T", "--timeout", "-t", "--tries"};
            if (std::ranges::find(kValued, word) != kValued.end() && i + 1 < argv.size()) {
                ++i;
            } else if (word.find('q') != std::string::npos && word[1] != '-') {
                quiet = true;  // -qO-, -qOfile and friends
                if (const std::size_t at = word.find('O'); at != std::string::npos) {
                    if (at + 1 < word.size()) {
                        output_name = word.substr(at + 1);
                    } else if (i + 1 < argv.size()) {
                        output_name = argv[++i];
                    }
                }
            }
        }
    }

    if (!input_file.empty()) {
        std::string listing;
        if (input_file == "-") {
            listing = context.input;
        } else if (const VfsNode* node = context.vfs.find(context.resolve(input_file));
                   node != nullptr && !node->is_directory) {
            listing = node->staged_content(1U << 20U);
        } else {
            outcome.error = "wget: " + input_file + ": No such file or directory\n";
            outcome.status = 1;
            return outcome;
        }
        std::istringstream lines(listing);
        std::string line;
        while (std::getline(lines, line)) {
            const std::size_t first = line.find_first_not_of(" \t\r");
            if (first == std::string::npos || line[first] == '#') {
                continue;
            }
            const std::size_t last = line.find_first_of(" \t\r", first);
            urls.push_back(line.substr(first, last - first));
        }
    }
    if (urls.empty()) {
        outcome.error =
            "wget: missing URL\nUsage: wget [OPTION]... [URL]...\n\n"
            "Try `wget --help' for more options.\n";
        outcome.status = 1;
        return outcome;
    }
    if (!spider) {
        // --spider only asks whether the file is there; nothing is
        // retrieved, so nothing is handed to the capture engine.
        outcome.urls = urls;
    }

    for (const std::string& url : urls) {
        const StagedUrl target = parse_url(url);
        if (!target.invalid_port.empty()) {
            outcome.error += "wget: invalid port number \u2018" + target.invalid_port + "\u2019\n";
            outcome.status = 1;
            continue;
        }
        const std::string stamp = wget_stamp();
        std::string err;
        if (!quiet && !no_verbose) {
            if (spider) {
                err += "Spider mode enabled. Check if remote file exists.\n";
            }
            err += "--";
            err += stamp;
            err += "--  ";
            err += url;
            err += "\n";
        }
        std::optional<std::string> address;
        if (target.numeric) {
            address = target.host;
        } else if (invalid_numeric_host(target)) {
            address = std::nullopt;
        } else {
            address = staged_resolve(context, target.host);
            if (!quiet && !no_verbose) {
                err += "Resolving " + target.host + " (" + target.host + ")... ";
                err += address ? *address + "\n" : "failed: Name or service not known.\n";
            }
        }
        if (!address) {
            if (!quiet) {
                err += "wget: unable to resolve host address \u2018" + target.host + "\u2019\n";
            }
            outcome.error += err;
            outcome.status = 4;
            continue;
        }
        if (!quiet && !no_verbose) {
            if (target.numeric) {
                err += std::format("Connecting to {}:{}... connected.\n", target.host, target.port);
            } else {
                err += std::format("Connecting to {} ({})|{}|:{}... connected.\n",
                                   target.host,
                                   target.host,
                                   *address,
                                   target.port);
            }
            err += "HTTP request sent, awaiting response... 200 OK\n";
            if (server_response) {
                const std::size_t length = staged_download_size(url);
                err +=
                    "  HTTP/1.1 200 OK\n"
                    "  Server: nginx/1.18.0 (Ubuntu)\n"
                    "  Date: " +
                    http_date() +
                    "\n"
                    "  Content-Type: " +
                    content_type_of(basename_of(url)) +
                    "\n"
                    "  Content-Length: " +
                    std::to_string(length) +
                    "\n"
                    "  Connection: keep-alive\n"
                    "  Last-Modified: " +
                    http_date() +
                    "\n"
                    "  ETag: \"" +
                    std::format("{:x}-{:x}", length, length * 2654435761ULL % 0xFFFFFFULL) +
                    "\"\n"
                    "  Accept-Ranges: bytes\n";
            }
        }
        const std::string body = staged_download_body(url);
        const std::size_t length = body.size();
        const int output_stream =
            output_name.empty() ? -1 : standard_stream_of(context.resolve(output_name));
        const bool to_stdout = output_name == "-" || output_stream == 1 || output_stream == 0;
        const bool to_stderr = output_stream == 2;
        std::string name = output_name;
        if (name.empty()) {
            name = basename_of(url);
            if (!prefix.empty()) {
                std::string dir = prefix;
                while (dir.size() > 1 && dir.ends_with('/')) {
                    dir.pop_back();
                }
                name.insert(0, "/");
                name.insert(0, dir);
                // wget makes the prefix directory it was told to save in.
                const std::string resolved_dir = context.resolve(dir);
                std::string partial;
                std::istringstream parts(resolved_dir);
                std::string part;
                while (std::getline(parts, part, '/')) {
                    if (part.empty()) {
                        continue;
                    }
                    partial += "/" + part;
                    if (context.vfs.find(partial) == nullptr && may_write(context, partial)) {
                        (void)context.vfs.create_directory(partial);
                    }
                }
            }
        }
        if (!to_stdout && output_name.empty()) {
            // A name already here is kept: the new copy is name.1.
            std::string candidate = name;
            for (int suffix = 1;
                 context.vfs.find(context.resolve(candidate)) != nullptr && suffix < 100;
                 ++suffix) {
                candidate = name + "." + std::to_string(suffix);
            }
            name = candidate;
        }
        if (!spider && !to_stdout && !to_stderr) {
            if (const std::string problem = save_download(context, name, body); !problem.empty()) {
                if (!quiet) {
                    err += name;
                    err += ": ";
                    err += problem;
                    err += "\n";
                }
                outcome.error += err;
                outcome.status = 1;
                continue;
            }
        }
        if (to_stdout) {
            outcome.output += body;
        }
        if (to_stderr) {
            outcome.error += body;
        }
        if (quiet) {
            continue;
        }
        // A plausible rate for the size, and the time it implies.
        const std::uint64_t hash = staged_download_size(url) * 2654435761ULL;
        const double rate_mib = 2.0 + static_cast<double>(hash % 3800U) / 100.0;
        const double seconds = static_cast<double>(length) / (rate_mib * 1024.0 * 1024.0);
        if (no_verbose) {
            err += std::format("{} URL:{} [{}/{}] -> \"{}\" [1]\n",
                               stamp,
                               url,
                               length,
                               length,
                               to_stdout ? "-" : name);
            outcome.error += err;
            continue;
        }
        err += std::format("Length: {} ({}) [{}]\n",
                           length,
                           wget_human(length),
                           content_type_of(basename_of(url)));
        if (spider) {
            err += content_type_of(basename_of(url)).starts_with("text/html")
                       ? "Remote file exists and could contain further links,\n"
                         "but recursion is disabled -- not retrieving.\n\n"
                       : "Remote file exists.\n\n";
            outcome.error += err;
            continue;
        }
        err += "Saving to: \u2018" + (to_stdout ? std::string("STDOUT") : name) + "\u2019\n\n";
        if (!spider) {
            std::string shown = to_stdout ? "-" : basename_of(name);
            shown.resize(std::max<std::size_t>(shown.size(), 20), ' ');
            err += std::format("{} 100%[===================>] {:>7}  --.-KB/s    in {}\n\n",
                               shown,
                               wget_human(length),
                               wget_seconds(seconds));
            err += std::format("{} ({:.1f} MB/s) - {} [{}/{}]\n\n",
                               stamp,
                               rate_mib,
                               to_stdout ? "written to stdout" : "\u2018" + name + "\u2019 saved",
                               length,
                               length);
        }
        outcome.error += err;
    }
    if (!log_file.empty() && log_file != "-") {
        std::string log = outcome.error;
        if (append_log) {
            if (const VfsNode* node = context.vfs.find(context.resolve(log_file));
                node != nullptr && !node->is_directory) {
                log = node->staged_content(1U << 20U) + log;
            }
        }
        if (save_download(context, log_file, log).empty()) {
            outcome.error.clear();
        }
    }
    return outcome;
}

// NOLINTNEXTLINE(readability-function-cognitive-complexity)
CommandOutcome cmd_curl(ShellContext& context, const std::vector<std::string>& argv) {
    CommandOutcome outcome;
    if (has_option(argv, "--help") || has_option(argv, "-h")) {
        return ok(
            "Usage: curl [options...] <url>\n"
            " -I, --head          Show document info only\n"
            " -o, --output <file> Write to file instead of stdout\n"
            " -O, --remote-name   Write output to a file named as the remote file\n"
            " -r, --range <range> Retrieve only the bytes within RANGE\n"
            " -s, --silent        Silent mode\n"
            " -S, --show-error    Show error even when -s is used\n"
            " -v, --verbose       Make the operation more talkative\n"
            " -V, --version       Show version number and quit\n"
            " -w, --write-out <format> Use output FORMAT after completion\n"
            " -h, --help          This help text\n");
    }
    if (has_option(argv, "--version") || has_option(argv, "-V")) {
        if (context.persona == Persona::Busybox) {
            return ok(
                "curl 7.54.1 (arm-hisiv300-linux-uclibcgnueabi) libcurl/7.54.1 "
                "OpenSSL/1.0.2k zlib/1.2.8\n"
                "Release-Date: 2017-06-14\n"
                "Protocols: dict file ftp ftps gopher http https imap imaps pop3 pop3s rtsp "
                "smtp smtps telnet tftp\n"
                "Features: IPv6 Largefile NTLM SSL libz TLS-SRP UnixSockets HTTPS-proxy\n");
        }
        return ok(
            "curl 7.81.0 (x86_64-pc-linux-gnu) libcurl/7.81.0 OpenSSL/3.0.2 zlib/1.2.11 "
            "brotli/1.0.9 zstd/1.4.8 libidn2/2.3.2 libpsl/0.21.0 (+libidn2/2.3.2) "
            "libssh/0.9.6/openssl/zlib nghttp2/1.43.0 librtmp/2.3 OpenLDAP/2.5.16\n"
            "Release-Date: 2022-01-05\n"
            "Protocols: dict file ftp ftps gopher gophers http https imap imaps ldap ldaps mqtt "
            "pop3 pop3s rtmp rtsp scp sftp smb smbs smtp smtps telnet tftp\n"
            "Features: alt-svc AsynchDNS brotli GSS-API HSTS HTTP2 HTTPS-proxy IDN IPv6 Kerberos "
            "Largefile libz NTLM NTLM_WB PSL SPNEGO SSL TLS-SRP UnixSockets zstd\n");
    }
    std::vector<std::string> urls;
    std::string output_name;
    bool remote_name = false;
    bool silent = false;
    bool show_error = false;
    bool verbose = false;
    bool head_only = false;
    std::string write_out;
    std::string range;
    for (std::size_t i = 1; i < argv.size(); ++i) {
        const std::string& word = argv[i];
        if ((word == "-o" || word == "--output") && i + 1 < argv.size()) {
            output_name = argv[++i];
        } else if (word.starts_with("-o") && word.size() > 2 && word[1] != '-') {
            output_name = word.substr(2);
        } else if (word.starts_with("--output=")) {
            output_name = word.substr(9);
        } else if ((word == "-w" || word == "--write-out") && i + 1 < argv.size()) {
            write_out = argv[++i];
        } else if (word.starts_with("--write-out=")) {
            write_out = word.substr(12);
        } else if ((word == "-r" || word == "--range") && i + 1 < argv.size()) {
            range = argv[++i];
        } else if (word.starts_with("--range=")) {
            range = word.substr(8);
        } else if (word.starts_with("-r") && word.size() > 2 && word[1] != '-') {
            range = word.substr(2);
        } else if (looks_like_url(word)) {
            urls.push_back(word);
        } else if (word.starts_with('-') && word.size() > 1 && word[1] != '-') {
            // A cluster such as -sSL or -fsSL: read the letters, and
            // stop at one that takes the rest as its value.
            for (std::size_t at = 1; at < word.size(); ++at) {
                const char flag = word[at];
                if (flag == 'O') {
                    remote_name = true;
                } else if (flag == 's') {
                    silent = true;
                } else if (flag == 'S') {
                    show_error = true;
                } else if (flag == 'v') {
                    verbose = true;
                } else if (flag == 'I') {
                    head_only = true;
                } else if (flag == 'o' && at + 1 < word.size()) {
                    output_name = word.substr(at + 1);
                    break;
                } else if (flag == 'r' || flag == 'w') {
                    std::string& slot = flag == 'r' ? range : write_out;
                    if (at + 1 < word.size()) {
                        slot = word.substr(at + 1);
                    } else if (i + 1 < argv.size()) {
                        slot = argv[++i];
                    }
                    break;
                } else if (std::string_view("HAdXeubm").find(flag) != std::string::npos) {
                    if (at + 1 >= word.size() && i + 1 < argv.size()) {
                        ++i;  // its value is the next word
                    }
                    break;
                }
            }
        } else if (word == "--silent") {
            silent = true;
        } else if (word == "--verbose") {
            verbose = true;
        } else if (word == "--head") {
            head_only = true;
        } else if (word.starts_with('-')) {
            static constexpr std::array<std::string_view, 8> kValued = {"--header",
                                                                        "--user-agent",
                                                                        "--data",
                                                                        "--request",
                                                                        "--user",
                                                                        "--max-time",
                                                                        "--connect-timeout",
                                                                        "--retry"};
            if (std::ranges::find(kValued, word) != kValued.end() && i + 1 < argv.size()) {
                ++i;
            }
        }
    }

    if (urls.empty()) {
        outcome.error = "curl: try 'curl --help' for more information\n";
        outcome.status = 2;
        return outcome;
    }
    if (!head_only) {
        // A HEAD asks for headers; no body is retrieved or captured.
        outcome.urls = urls;
    }

    for (const std::string& url : urls) {
        const StagedUrl target = parse_url(url);
        if (!target.invalid_port.empty()) {
            if (!silent || show_error) {
                outcome.error +=
                    "curl: (3) URL rejected: Port number was not a decimal "
                    "number between 0 and 65535\n";
            }
            outcome.status = 3;
            continue;
        }
        const std::optional<std::string> address =
            target.numeric ? std::optional(target.host)
            : invalid_numeric_host(target)  // NOLINT(readability-avoid-nested-conditional-operator)
                ? std::nullopt
                : staged_resolve(context, target.host);
        if (!address) {
            if (verbose) {
                outcome.error +=
                    "* Could not resolve host: " + target.host + "\n* Closing connection 0\n";
            }
            if (!silent || show_error) {
                outcome.error += "curl: (6) Could not resolve host: " + target.host + "\n";
            }
            outcome.status = 6;
            continue;
        }
        std::string body = staged_download_body(url);
        const std::size_t full_size = body.size();
        int http_code = 200;
        if (!range.empty() && !head_only) {
            // -r START-END, START- or -SUFFIX: the slice asked for.
            const std::size_t dash = range.find('-');
            const auto number = [](std::string_view text) -> std::optional<std::size_t> {
                if (text.empty()) {
                    return std::nullopt;
                }
                std::size_t value = 0;
                const auto [end, failure] =
                    std::from_chars(text.data(), text.data() + text.size(), value);
                if (failure != std::errc{} || end != text.data() + text.size()) {
                    return std::nullopt;
                }
                return value;
            };
            std::size_t begin = 0;
            std::size_t end = body.size();
            bool valid = dash != std::string::npos;
            if (valid && dash == 0) {
                const auto suffix = number(std::string_view(range).substr(1));
                valid = suffix.has_value();
                if (valid) {
                    begin = body.size() - std::min(body.size(), *suffix);
                }
            } else if (valid) {
                const auto first = number(std::string_view(range).substr(0, dash));
                const auto last = number(std::string_view(range).substr(dash + 1));
                valid = first.has_value();
                if (valid) {
                    begin = std::min(body.size(), *first);
                    end = last ? std::min(body.size(), *last + 1) : body.size();
                }
            }
            if (valid && begin < end) {
                body = body.substr(begin, end - begin);
                http_code = 206;
            } else if (valid) {
                body.clear();
                http_code = 416;
            }
        }
        // -o - is stdout, as wget -O - is; it never makes a file '-'.
        std::string name;
        if (output_name == "-") {
            name = std::string();
        } else if (!output_name.empty()) {
            name = output_name;
        } else if (remote_name) {
            name = basename_of(url);
        }
        if (verbose) {
            outcome.error += std::format(
                "*   Trying {}:{}...\n"
                "* Connected to {} ({}) port {} (#0)\n",
                *address,
                target.port,
                target.host,
                *address,
                target.port);
            if (target.scheme == "https") {
                // The TLS handshake and certificate a real curl -v
                // prints before the request, in its words.
                outcome.error += std::format(
                    "* ALPN, offering h2\n"
                    "* ALPN, offering http/1.1\n"
                    "*  CAfile: /etc/ssl/certs/ca-certificates.crt\n"
                    "*  CApath: /etc/ssl/certs\n"
                    "* TLSv1.3 (OUT), TLS handshake, Client hello (1):\n"
                    "* TLSv1.3 (IN), TLS handshake, Server hello (2):\n"
                    "* TLSv1.3 (IN), TLS handshake, Encrypted Extensions (8):\n"
                    "* TLSv1.3 (IN), TLS handshake, Certificate (11):\n"
                    "* TLSv1.3 (IN), TLS handshake, CERT verify (15):\n"
                    "* TLSv1.3 (IN), TLS handshake, Finished (20):\n"
                    "* TLSv1.3 (OUT), TLS change cipher, Change cipher spec (1):\n"
                    "* TLSv1.3 (OUT), TLS handshake, Finished (20):\n"
                    "* SSL connection using TLSv1.3 / TLS_AES_256_GCM_SHA384\n"
                    "* ALPN, server accepted to use h2\n"
                    "* Server certificate:\n"
                    "*  subject: CN={}\n"
                    "*  subjectAltName: host \"{}\" matched cert's \"{}\"\n"
                    "*  issuer: C=US; O=Let's Encrypt; CN=R3\n"
                    "*  SSL certificate verify ok.\n"
                    "* Using HTTP2, server supports multiplexing\n"
                    "* Connection state changed (HTTP/2 confirmed)\n"
                    "> {} {} HTTP/2\n"
                    "> Host: {}{}\n"
                    "> user-agent: curl/7.81.0\n"
                    "> accept: */*\n"
                    ">\n"
                    "< HTTP/2 200 \n"
                    "< server: nginx/1.18.0 (Ubuntu)\n"
                    "< date: {}\n"
                    "< content-type: {}\n"
                    "< content-length: {}\n"
                    "<\n",
                    target.host,
                    target.host,
                    target.host,
                    head_only ? "HEAD" : "GET",
                    target.path,
                    target.host,
                    target.explicit_port ? ":" + std::to_string(target.port) : "",
                    http_date(),
                    content_type_of(basename_of(url)),
                    body.size());
            } else {
                outcome.error += std::format(
                    "> {} {} HTTP/1.1\n"
                    "> Host: {}{}\n"
                    "> User-Agent: curl/7.81.0\n"
                    "> Accept: */*\n"
                    ">\n"
                    "< HTTP/1.1 200 OK\n"
                    "< Server: nginx/1.18.0 (Ubuntu)\n"
                    "< Date: {}\n"
                    "< Content-Type: {}\n"
                    "< Content-Length: {}\n"
                    "< Connection: keep-alive\n"
                    "<\n",
                    head_only ? "HEAD" : "GET",
                    target.path,
                    target.host,
                    target.explicit_port ? ":" + std::to_string(target.port) : "",
                    http_date(),
                    content_type_of(basename_of(url)),
                    body.size());
            }
        }
        if (head_only) {
            outcome.output += std::format(
                "HTTP/1.1 200 OK\r\n"
                "Server: nginx/1.18.0 (Ubuntu)\r\n"
                "Date: {}\r\n"
                "Content-Type: {}\r\n"
                "Content-Length: {}\r\n"
                "Connection: keep-alive\r\n"
                "Last-Modified: {}\r\n"
                "ETag: \"{:x}-{:x}\"\r\n"
                "Accept-Ranges: bytes\r\n"
                "\r\n",
                http_date(),
                content_type_of(basename_of(url)),
                full_size,
                http_date(),
                full_size,
                full_size * 2654435761ULL % 0xFFFFFFULL);
        } else if (!name.empty()) {
            if (const std::string problem = save_download(context, name, body); !problem.empty()) {
                if (!silent || show_error) {
                    outcome.error += "curl: (23) Failure writing output to destination\n";
                }
                outcome.status = 23;
                continue;
            }
            if (!silent && !verbose) {
                const std::uint64_t hash = staged_download_size(url) * 2654435761ULL;
                const long speed = 2000000L + static_cast<long>(hash % 38000000U);
                outcome.error += std::format(
                    "  % Total    % Received % Xferd  Average Speed   Time    Time     Time  "
                    "Current\n"
                    "                                 Dload  Upload   Total   Spent    Left  "
                    "Speed\n"
                    "100 {:>5}  100 {:>5}    0     0 {:>6}      0 --:--:-- --:--:-- --:--:-- "
                    "{:>6}\n",
                    body.size(),
                    body.size(),
                    speed,
                    speed);
            }
        } else {
            outcome.output += body;
        }
        if (verbose) {
            outcome.error += "* Connection #0 to host " + target.host + " left intact\n";
        }
        if (!write_out.empty()) {
            std::string shown = write_out;
            const std::size_t downloaded = head_only ? 0 : body.size();
            const std::array<std::pair<std::string_view, std::string>, 14> vars = {{
                {"%{http_code}", std::to_string(http_code)},
                {"%{response_code}", std::to_string(http_code)},
                {"%{size_download}", std::to_string(downloaded)},
                {"%{size_upload}", "0"},
                {"%{content_type}", content_type_of(basename_of(url))},
                {"%{url_effective}", url},
                {"%{url}", url},
                {"%{remote_ip}", *address},
                {"%{remote_port}", std::to_string(target.port)},
                {"%{local_ip}", context.device_ip.empty() ? "10.0.3.14" : context.device_ip},
                {"%{http_version}", target.scheme == "https" ? "2" : "1.1"},
                {"%{scheme}", target.scheme},
                {"%{filename_effective}", name.empty() ? std::string() : name},
                {"%{num_redirects}", "0"},
            }};
            for (const auto& [token, value] : vars) {
                for (std::size_t at = shown.find(token); at != std::string::npos;
                     at = shown.find(token, at + value.size())) {
                    shown.replace(at, token.size(), value);
                }
            }
            // A time variable reads as the small wait it was.
            for (const std::string_view token : {"%{time_total}",
                                                 "%{time_connect}",
                                                 "%{time_starttransfer}",
                                                 "%{time_namelookup}",
                                                 "%{time_appconnect}",
                                                 "%{time_pretransfer}",
                                                 "%{time_redirect}",
                                                 "%{speed_download}",
                                                 "%{speed_upload}"}) {
                for (std::size_t at = shown.find(token); at != std::string::npos;
                     at = shown.find(token)) {
                    shown.replace(
                        at, token.size(), token.starts_with("%{speed") ? "1048576" : "0.012345");
                }
            }
            for (std::size_t at = shown.find("\\n"); at != std::string::npos;
                 at = shown.find("\\n", at + 1)) {
                shown.replace(at, 2, "\n");
            }
            for (std::size_t at = shown.find("\\t"); at != std::string::npos;
                 at = shown.find("\\t", at + 1)) {
                shown.replace(at, 2, "\t");
            }
            for (std::size_t at = shown.find("\\r"); at != std::string::npos;
                 at = shown.find("\\r", at + 1)) {
                shown.replace(at, 2, "\r");
            }
            outcome.output += shown;
        }
    }
    return outcome;
}

/// chmod 755: three octal digits, or four with the special bits first.
std::string octal_mode(char type, std::string_view spec) {
    const std::string_view digits = spec.size() > 3 ? spec.substr(spec.size() - 3) : spec;
    const int special = spec.size() > 3 ? spec[spec.size() - 4] - '0' : 0;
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
    if ((special & 4) != 0) {
        result[3] = result[3] == 'x' ? 's' : 'S';
    }
    if ((special & 2) != 0) {
        result[6] = result[6] == 'x' ? 's' : 'S';
    }
    if ((special & 1) != 0) {
        result[9] = result[9] == 'x' ? 't' : 'T';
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
// NOLINTNEXTLINE(readability-function-cognitive-complexity)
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
        // s sets setuid/setgid on u/g, t the sticky bit on o (or any
        // class named with it); the letter shows only with execute.
        const bool special = (target == 'o' && perms.find('t') != std::string_view::npos) ||
                             (target != 'o' && perms.find('s') != std::string_view::npos);
        if (special || op == '=') {
            const char lower = target == 'o' ? 't' : 's';
            const char upper = target == 'o' ? 'T' : 'S';
            const bool execute = mode[base + 2] == 'x' || mode[base + 2] == lower;
            if (op == '-' || (op == '=' && !special)) {
                mode[base + 2] = execute ? 'x' : '-';
            } else if (special) {
                mode[base + 2] = execute ? lower : upper;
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

// NOLINTNEXTLINE(readability-function-cognitive-complexity)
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
    // chown's operand is owner[:group]; an owner or group the host
    // does not have is refused before any file is touched.
    std::string new_owner;
    std::string new_group;
    if (!is_chmod) {
        new_owner = words.front();
        if (const std::size_t colon = new_owner.find(':'); colon != std::string::npos) {
            new_group = new_owner.substr(colon + 1);
            new_owner = new_owner.substr(0, colon);
        }
        const auto numeric = [](const std::string& text) {
            return !text.empty() && text.find_first_not_of("0123456789") == std::string::npos;
        };
        const VfsNode* passwd = context.vfs.find("/etc/passwd");
        if (!new_owner.empty() && !numeric(new_owner) && passwd != nullptr &&
            passwd->content.find("\n" + new_owner + ":") == std::string::npos &&
            !passwd->content.starts_with(new_owner + ":")) {
            return fail("chown: invalid user: '" + words.front() + "'\n");
        }
        const VfsNode* group_file = context.vfs.find("/etc/group");
        if (!new_group.empty() && !numeric(new_group) && group_file != nullptr &&
            group_file->content.find("\n" + new_group + ":") == std::string::npos &&
            !group_file->content.starts_with(new_group + ":")) {
            return fail("chown: invalid group: '" + words.front() + "'\n");
        }
    }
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
        if (is_chmod) {
            if (context.username != "root" && node->owner != context.username) {
                outcome.error +=
                    "chmod: changing permissions of '" + words[i] + "': Operation not permitted\n";
                outcome.status = 1;
                continue;
            }
            if (!context.vfs.set_mode(path,
                                      apply_mode(node->mode, words.front(), node->is_directory))) {
                // chattr +i: the change is refused even to root.
                outcome.error +=
                    "chmod: changing permissions of '" + words[i] + "': Operation not permitted\n";
                outcome.status = 1;
            }
            continue;
        }
        // Only root gives a file away; an ordinary user may move its
        // own file to a group it belongs to, and nothing else.
        const std::string owner = new_owner.empty() ? node->owner : new_owner;
        const std::string group = new_group.empty() ? node->group : new_group;
        const bool allowed = context.username == "root" ||
                             (node->owner == context.username && owner == node->owner &&
                              (group == node->group || identity_of(context).in_group(group)));
        if (!allowed) {
            outcome.error +=
                "chown: changing ownership of '" + words[i] + "': Operation not permitted\n";
            outcome.status = 1;
            continue;
        }
        (void)context.vfs.set_owner(path, owner, group);
    }
    return outcome;
}

CommandOutcome cmd_rm(ShellContext& context, const std::vector<std::string>& argv) {
    const auto targets = operands(argv);
    const bool force = has_flag(argv, 'f');
    const bool recursive = has_flag(argv, 'r') || has_flag(argv, 'R');
    std::string out;
    int status = 0;
    for (const auto& target : targets) {
        if (target.empty()) {
            out += "rm: cannot remove '': No such file or directory\n";
            status = 1;
            continue;
        }
        const std::string resolved = context.resolve(target);
        if (const VfsNode* node = context.vfs.find_link(resolved); node != nullptr) {
            if (node->is_directory && !node->is_link() && !recursive) {
                out += "rm: cannot remove '" + target + "': Is a directory\n";
                status = 1;
                continue;
            }
            // Unlink is the directory's business: its w and x bits,
            // and the sticky bit keeping other users' files in /tmp.
            const std::string real = context.vfs.canonical(resolved, false).value_or(resolved);
            if (const std::string_view denial = unlink_denial(context, real); !denial.empty()) {
                out += "rm: cannot remove '" + target + "': " + std::string(denial) + "\n";
                status = 1;
                continue;
            }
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
    // A new link needs its directory writable; replacing one with -f
    // takes the old entry out, which is unlink's gate, sticky and all.
    std::string_view denial;
    if (existing_link == nullptr) {
        denial = write_denial(context, real_name);
    } else if (force) {
        denial = unlink_denial(context, real_name);
    }
    if (!denial.empty()) {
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
            } else if (context.username == "root" || node->owner == context.username ||
                       may_write(context, context.vfs.canonical(path, true).value_or(path))) {
                context.vfs.touch(context.vfs.canonical(path, true).value_or(path));
            } else {
                outcome.error += "touch: setting times of '" + target + "': Permission denied\n";
                outcome.status = 1;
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

/// netstat and ss read their arguments over the one socket table:
/// -t/-u/-x pick the protocol, -l the listeners, -a both, neither the
/// established, -n numbers instead of names, -p the owning process.
/// Each speaks its own format: netstat's columns for netstat, ss's
/// for ss, never one in the other's clothes.
struct SocketQuery {
    bool tcp = false;
    bool udp = false;
    bool unix_sockets = false;
    bool listening = false;
    bool all = false;
    bool numeric = false;
    bool programs = false;
    bool route = false;
    bool interfaces = false;
    bool statistics = false;
    bool help = false;
    int family = 0;  // 4 or 6 when -4/-6 was given
    bool summary = false;
    bool info = false;
    bool extended = false;
    bool timers = false;
    bool memory = false;
    bool wide = false;
    bool numeric_ports = false;
    std::string state_filter;

    struct Filter {
        std::string kind;   // sport, dport, src, dst
        std::string op;     // =, !=, <, >, <=, >=
        std::string value;  // :22, 22, ssh, 10.0.3.14, host:port
    };

    std::vector<Filter> filters;
    std::string error;
};

// NOLINTNEXTLINE(readability-function-cognitive-complexity)
SocketQuery parse_socket_query(const std::vector<std::string>& argv, bool ss_tool) {
    SocketQuery query;
    const std::string tool = ss_tool ? "ss" : "netstat";
    for (std::size_t i = 1; i < argv.size(); ++i) {
        const std::string& word = argv[i];
        if (word == "--tcp") {
            query.tcp = true;
        } else if (word == "--udp") {
            query.udp = true;
        } else if (word == "--unix") {
            query.unix_sockets = true;
        } else if (word == "--listening") {
            query.listening = true;
        } else if (word == "--all") {
            query.all = true;
        } else if (word == "--numeric" || word == "--numeric-hosts" || word == "--numeric-users") {
            query.numeric = true;
        } else if (word == "--programs" || word == "--program" || word == "--processes") {
            query.programs = true;
        } else if (word == "--summary") {
            query.summary = true;
        } else if (word == "--info") {
            query.info = true;
        } else if (word == "--extended") {
            query.extended = true;
        } else if (word == "--timers") {
            query.timers = true;
        } else if (word == "--memory") {
            query.memory = true;
        } else if (word == "--wide") {
            query.wide = true;
        } else if (word == "--numeric-ports") {
            query.numeric_ports = true;
        } else if (word == "--route") {
            query.route = true;
        } else if (word == "--interfaces") {
            query.interfaces = true;
        } else if (word == "--statistics") {
            query.statistics = true;
        } else if (word == "--help" || word == "-h") {
            query.help = true;
        } else if (word == "--ipv4") {
            query.family = 4;
        } else if (word == "--ipv6") {
            query.family = 6;
        } else if (ss_tool &&
                   (word == "sport" || word == "dport" || word == "src" || word == "dst") &&
                   i + 1 < argv.size()) {
            SocketQuery::Filter filter;
            filter.kind = word;
            filter.op = "=";
            const std::string& next = argv[++i];
            if (next == "=" || next == "!=" || next == "<" || next == ">" || next == "<=" ||
                next == ">=" || next == "eq" || next == "ne" || next == "lt" || next == "gt" ||
                next == "le" || next == "ge") {
                filter.op =
                    next == "eq"   ? "="
                    : next == "ne" ? "!="  // NOLINT(readability-avoid-nested-conditional-operator)
                    : next == "lt" ? "<"   // NOLINT(readability-avoid-nested-conditional-operator)
                    : next == "gt" ? ">"   // NOLINT(readability-avoid-nested-conditional-operator)
                    : next == "le" ? "<="  // NOLINT(readability-avoid-nested-conditional-operator)
                    : next == "ge" ? ">="  // NOLINT(readability-avoid-nested-conditional-operator)
                                   : next;
                if (i + 1 < argv.size()) {
                    filter.value = argv[++i];
                }
            } else {
                filter.value = next;
            }
            query.filters.push_back(std::move(filter));
        } else if (ss_tool && word == "state" && i + 1 < argv.size()) {
            query.state_filter = argv[++i];
            std::ranges::transform(
                query.state_filter, query.state_filter.begin(), [](unsigned char c) {
                    return static_cast<char>(std::toupper(c));
                });
        } else if (word.size() > 1 && word[0] == '-' && word[1] != '-') {
            for (const char flag : word.substr(1)) {
                switch (flag) {
                    case 't':
                        query.tcp = true;
                        break;
                    case 'u':
                        query.udp = true;
                        break;
                    case 'x':
                        query.unix_sockets = true;
                        break;
                    case 'w':
                        query.tcp = true;
                        query.udp = true;
                        break;
                    case 'l':
                        query.listening = true;
                        break;
                    case 'a':
                        query.all = true;
                        break;
                    case 'n':
                        query.numeric = true;
                        break;
                    case 'p':
                        query.programs = true;
                        break;
                    case 'r':
                        if (!ss_tool) {
                            query.route = true;
                        }
                        break;
                    case 'i':
                        if (ss_tool) {
                            query.info = true;
                        } else {
                            query.interfaces = true;
                        }
                        break;
                    case 's':
                        if (ss_tool) {
                            query.summary = true;
                        } else {
                            query.statistics = true;
                        }
                        break;
                    case 'e':
                        query.extended = true;
                        break;
                    case 'o':
                        query.timers = true;
                        break;
                    case 'm':
                        query.memory = true;
                        break;
                    case 'W':
                        query.wide = true;
                        break;
                    case 'c':
                    case 'v':
                        break;  // accepted, same table
                    case '4':
                        query.family = 4;
                        break;
                    case '6':
                        query.family = 6;
                        break;
                    default:
                        if (query.error.empty()) {
                            query.error =
                                tool + ": invalid option -- '" + std::string(1, flag) + "'\n" +
                                (ss_tool ? "Try 'ss --help' for more information.\n"
                                         : "Try 'netstat --help' for more information.\n");
                        }
                        break;
                }
            }
        } else if (word.starts_with("--")) {
            if (query.error.empty()) {
                query.error = tool;
                query.error += ": unrecognized option '";
                query.error += word;
                query.error += "'\n";
                query.error += ss_tool ? "Try 'ss --help' for more information.\n"
                                       : "Try 'netstat --help' for more information.\n";
            }
        }
    }
    return query;
}

std::pair<std::string, std::string> endpoint_parts(const std::string& endpoint) {
    if (endpoint.starts_with('[')) {
        const std::size_t close = endpoint.find(']');
        if (close != std::string::npos) {
            return {endpoint.substr(1, close - 1),
                    close + 2 <= endpoint.size() ? endpoint.substr(close + 2) : std::string()};
        }
    }
    const std::size_t colon = endpoint.rfind(':');
    if (colon == std::string::npos) {
        return {endpoint, {}};
    }
    return {endpoint.substr(0, colon), endpoint.substr(colon + 1)};
}

// NOLINTNEXTLINE(readability-function-cognitive-complexity)
bool socket_wanted(const StagedSocket& socket, const SocketQuery& query, bool any_protocol) {
    const bool protocol = !any_protocol || (socket.proto.starts_with("tcp") && query.tcp) ||
                          (socket.proto == "udp" && query.udp) ||
                          (socket.proto == "unix" && query.unix_sockets);
    if (!protocol) {
        return false;
    }
    if (query.family == 4 && socket.proto == "tcp6") {
        return false;
    }
    if (query.family == 6 && socket.proto != "tcp6") {
        return false;
    }
    for (const SocketQuery::Filter& filter : query.filters) {
        if (socket.proto == "unix") {
            return false;
        }
        const auto [local_host, local_port] = endpoint_parts(socket.local);
        const auto [remote_host, remote_port] = endpoint_parts(socket.remote);
        static const std::map<std::string, int, std::less<>> kServicePorts = {
            {"ssh", 22}, {"domain", 53}, {"http", 80}, {"https", 443}, {"postgresql", 5432}};
        const auto port_of = [](const std::string& text) {
            if (text.empty() || text == "*") {
                return -1;
            }
            int value = 0;
            const auto* const last =
                std::next(text.data(), static_cast<std::ptrdiff_t>(text.size()));
            const auto [end, failure] = std::from_chars(text.data(), last, value);
            return failure == std::errc{} && end == last ? value : -1;
        };
        if (filter.kind == "sport" || filter.kind == "dport") {
            std::string wanted = filter.value;
            if (wanted.starts_with(':')) {
                wanted.erase(0, 1);
            }
            int wanted_port = port_of(wanted);
            if (wanted_port < 0) {
                const auto service = kServicePorts.find(wanted);
                wanted_port = service == kServicePorts.end() ? -1 : service->second;
            }
            const int actual = port_of(filter.kind == "sport" ? local_port : remote_port);
            bool ok = actual >= wanted_port;
            if (filter.op == "=") {
                ok = actual == wanted_port;
            } else if (filter.op == "!=") {
                ok = actual != wanted_port;
            } else if (filter.op == "<") {
                ok = actual >= 0 && actual < wanted_port;
            } else if (filter.op == ">") {
                ok = actual > wanted_port;
            } else if (filter.op == "<=") {
                ok = actual >= 0 && actual <= wanted_port;
            }
            if (!ok) {
                return false;
            }
        } else {
            const std::string& actual_host = filter.kind == "src" ? local_host : remote_host;
            const std::string& actual_port = filter.kind == "src" ? local_port : remote_port;
            const auto [wanted_host, wanted_port] = endpoint_parts(filter.value);
            bool ok = actual_host == wanted_host;
            if (ok && !wanted_port.empty()) {
                ok = actual_port == wanted_port;
            }
            if (filter.op == "!=") {
                ok = !ok;
            }
            if (!ok) {
                return false;
            }
        }
    }
    if (!query.filters.empty()) {
        // A filter expression selects from every socket, as ss does:
        // sport = :22 finds the listener without -a or -l.
        if (!query.state_filter.empty()) {
            // fall through to the state check below
        } else {
            return true;
        }
    }
    if (!query.state_filter.empty()) {
        std::string state = socket.state;
        if (socket.state == "ESTABLISHED") {
            state = "ESTABLISHED";
        } else if (socket.state == "LISTEN") {
            state = "LISTENING";
        } else if (socket.proto == "udp") {
            state = "UNCONN";
        }
        const std::string wanted =
            query.state_filter == "LISTEN" ? "LISTENING" : query.state_filter;
        return state == wanted || (wanted == "CONNECTED" && state == "ESTABLISHED");
    }
    if (query.all) {
        return true;
    }
    if (query.listening) {
        return socket.state == "LISTEN" || socket.proto == "udp";
    }
    // Without -a or -l both tools show the connected side: established
    // TCP, connected unix streams and unix datagram sockets. A udp socket
    // that is only bound needs -l or -a.
    return socket.state == "ESTABLISHED" || socket.state == "CONNECTED" ||
           (socket.proto == "unix" && !socket.stream);
}

/// An endpoint as netstat prints it without -n: the service name for a
/// known port, the host name for the persona's own addresses.
std::string named_endpoint(const ShellContext& context,
                           const std::string& endpoint,
                           bool numeric,
                           bool numeric_ports = false) {
    if (numeric) {
        return endpoint;
    }
    const std::size_t colon = endpoint.rfind(':');
    if (colon == std::string::npos) {
        return endpoint;
    }
    std::string host = endpoint.substr(0, colon);
    const std::string port = endpoint.substr(colon + 1);
    static const std::map<std::string, std::string, std::less<>> kServices = {
        {"22", "ssh"},
        {"53", "domain"},
        {"80", "http"},
        {"5432", "postgresql"},
    };
    if (host == "10.0.3.14") {
        host = context.hostname;
    } else if (host == "127.0.0.1" || host == "127.0.0.53") {
        host = "localhost";
    }
    if (numeric_ports) {
        return host + ":" + port;
    }
    const auto service = kServices.find(port);
    return host + ":" + (service == kServices.end() ? port : service->second);
}

/// Whose PID a non-root caller may see: his own processes, as the
/// kernel hides the rest behind '-'.
bool pid_visible(const ShellContext& context, const StagedSocket& socket) {
    return context.username == "root" || socket.user == context.username;
}

/// Netstat's address columns are this wide unless -W is given.
constexpr std::size_t kNetstatAddressWidth = 23;

/// An endpoint as net-tools prints it. An IPv6 address carries no
/// brackets, except the wildcard when names are resolved: :::22 under -n,
/// [::]:ssh without. A long address is cut so that the port still shows.
std::string netstat_endpoint(const ShellContext& context,
                             const std::string& endpoint,
                             const SocketQuery& query) {
    std::string shown = named_endpoint(context, endpoint, query.numeric, query.numeric_ports);
    if (shown.starts_with('[') && (query.numeric || !shown.starts_with("[::]"))) {
        const auto [host, port] = endpoint_parts(shown);
        shown = host + ":" + port;
    }
    if (query.wide || shown.size() <= kNetstatAddressWidth) {
        return shown;
    }
    const std::string port = shown.substr(shown.rfind(':'));
    return shown.substr(0, kNetstatAddressWidth - std::min(port.size(), kNetstatAddressWidth)) +
           port;
}

/// The PID/Program name column: the name comes from the process's command
/// line, so sshd and nginx show the title they set, and net-tools cuts the
/// whole at 19 characters.
std::string netstat_program(const ShellContext& context, const StagedSocket& socket) {
    if (!pid_visible(context, socket)) {
        return "-";
    }
    std::string name = socket.program;
    if (socket.pid == context.parent_pid) {
        name = "sshd: " + context.username + " [priv]";
    } else {
        for (const SystemProcess& process : host_system_processes()) {
            if (process.pid != socket.pid) {
                continue;
            }
            const std::string command = process.command;
            const std::string first = command.substr(0, command.find(' '));
            // A title a daemon wrote over its arguments is one string.
            name = first.ends_with(':') ? command : basename_of(first);
            break;
        }
    }
    return (std::to_string(socket.pid) + "/" + name).substr(0, 19);
}

// NOLINTNEXTLINE(readability-function-cognitive-complexity)
CommandOutcome cmd_netstat(ShellContext& context, const std::vector<std::string>& argv) {
    const SocketQuery query = parse_socket_query(argv, false);
    if (query.help) {
        return ok(
            "usage: netstat [-vWeenNcCF] [<Af>] -r         netstat {-V|--version|-h|--help}\n"
            "       netstat [-vWnNcaeol] [<Socket> ...]\n"
            "       netstat { [-vWeenNac] -i | [-vWnNcae] -s }\n\n"
            "        -r, --route              display routing table\n"
            "        -i, --interfaces         display interface table\n"
            "        -s, --statistics         display networking statistics\n\n"
            "        -t, --tcp                display TCP sockets\n"
            "        -u, --udp                display UDP sockets\n"
            "        -x, --unix               display Unix domain sockets\n"
            "        -l, --listening          display listening server sockets\n"
            "        -a, --all                display all sockets (default: connected)\n"
            "        -n, --numeric            don't resolve names\n"
            "        -p, --programs           display PID/Program name for sockets\n");
    }
    if (!query.error.empty()) {
        return fail(query.error, 1);
    }
    if (query.route) {
        return ok(
            "Kernel IP routing table\n"
            "Destination     Gateway         Genmask         Flags Metric Ref    Use Iface\n"
            "0.0.0.0         10.0.3.1        0.0.0.0         UG    100    0        0 ens3\n"
            "10.0.3.0        0.0.0.0         255.255.255.0   U     0      0        0 ens3\n");
    }
    if (query.interfaces) {
        return ok(
            "Kernel Interface table\n"
            "Iface      MTU    RX-OK RX-ERR RX-DRP RX-OVR    TX-OK TX-ERR TX-DRP TX-OVR Flg\n"
            "ens3      1500  1843921      0      0 0        1204832      0      0      0 BMRU\n"
            "lo       65536    48210      0      0 0          48210      0      0      0 LRU\n");
    }
    if (query.statistics) {
        return ok(
            "Ip:\n"
            "    1843921 total packets received\n"
            "    0 forwarded\n"
            "    0 incoming packets discarded\n"
            "    1843902 incoming packets delivered\n"
            "    1204832 requests sent out\n"
            "Icmp:\n"
            "    312 ICMP messages received\n"
            "    0 input ICMP message failed.\n"
            "    298 ICMP messages sent\n"
            "Tcp:\n"
            "    4213 active connection openings\n"
            "    8931 passive connection openings\n"
            "    0 failed connection attempts\n"
            "    12 connection resets received\n"
            "    1 connections established\n"
            "    482109 segments received\n"
            "    391204 segments sent out\n"
            "Udp:\n"
            "    12048 packets received\n"
            "    0 packets to unknown port received\n"
            "    11902 packets sent\n");
    }
    const bool any_protocol = query.tcp || query.udp || query.unix_sockets;
    const auto sockets = staged_sockets(context);
    std::string out;
    const bool want_inet = !any_protocol || query.tcp || query.udp;
    if (want_inet) {
        const char* scope = "w/o servers";
        if (query.all) {
            scope = "servers and established";
        } else if (query.listening) {
            scope = "only servers";
        }
        out += std::string("Active Internet connections (") + scope + ")\n";
        out += "Proto Recv-Q Send-Q Local Address           Foreign Address         State      ";
        if (query.extended) {
            out += " User       Inode     ";
        }
        if (query.programs) {
            out += " PID/Program name    ";
        }
        out += query.timers ? " Timer\n" : "\n";
        for (const StagedSocket& socket : sockets) {
            if (socket.proto == "unix" || !socket_wanted(socket, query, any_protocol)) {
                continue;
            }
            out += std::format("{:<5}{:>7}{:>7} {:<23} {:<23} {:<11}",
                               socket.proto,
                               0,
                               socket.send_queue,
                               netstat_endpoint(context, socket.local, query),
                               netstat_endpoint(context, socket.remote, query),
                               socket.state);
            if (query.extended) {
                out += std::format(
                    " {:<10} {:<10}",
                    query.numeric ? std::to_string(uid_of_name(socket.user)) : socket.user,
                    socket.inode);
            }
            if (query.programs) {
                out += std::format(" {:<20}", netstat_program(context, socket));
            }
            if (query.timers) {
                out +=
                    socket.state == "ESTABLISHED" ? " keepalive (3599.92/0/0)" : " off (0.00/0/0)";
            }
            out += "\n";
        }
    }
    if (!any_protocol || query.unix_sockets) {
        const char* scope = "w/o servers";
        if (query.all) {
            scope = "servers and established";
        } else if (query.listening) {
            scope = "only servers";
        }
        out += std::string("Active UNIX domain sockets (") + scope + ")\n";
        out += "Proto RefCnt Flags       Type       State         I-Node   ";
        out += query.programs ? "PID/Program name     Path\n" : "Path\n";
        for (const StagedSocket& socket : sockets) {
            if (socket.proto != "unix" || !socket_wanted(socket, query, any_protocol)) {
                continue;
            }
            const bool accepting = socket.state == "LISTEN";
            std::string state = socket.state;
            if (accepting) {
                state = "LISTENING";
            } else if (socket.state.empty()) {
                state = "";
            }
            out += std::format("unix  {:<7}{:<12}{:<11}{:<14}{:<9}",
                               socket.state == "CONNECTED" ? 3 : 2,
                               accepting ? "[ ACC ]" : "[ ]",
                               socket.stream ? "STREAM" : "DGRAM",
                               state,
                               socket.inode);
            if (query.programs) {
                out += std::format("{:<21}", netstat_program(context, socket));
            }
            out += socket.local + "\n";
        }
    }
    CommandOutcome outcome = ok(out);
    if (query.programs && context.username != "root") {
        outcome.error =
            "(Not all processes could be identified, non-owned process info\n"
            " will not be shown, you would have to be root to see it all.)\n";
        outcome.error_first = true;
    }
    return outcome;
}

// NOLINTNEXTLINE(readability-function-cognitive-complexity)
CommandOutcome cmd_ss(ShellContext& context, const std::vector<std::string>& argv) {
    const SocketQuery query = parse_socket_query(argv, true);
    if (query.help) {
        return ok(
            "Usage: ss [ OPTIONS ] [ FILTER ]\n"
            "       ss [ OPTIONS ] [ FILTER ]\n"
            "   -h, --help          this message\n"
            "   -V, --version       output version information\n"
            "   -n, --numeric       don't resolve service names\n"
            "   -r, --resolve       resolve host names\n"
            "   -a, --all           display all sockets\n"
            "   -l, --listening     display listening sockets\n"
            "   -p, --processes     show process using socket\n"
            "   -t, --tcp           display only TCP sockets\n"
            "   -u, --udp           display only UDP sockets\n"
            "   -x, --unix          display only Unix domain sockets\n"
            "   -4, --ipv4          display only IP version 4 sockets\n"
            "   -6, --ipv6          display only IP version 6 sockets\n"
            "FILTER := [ state STATE-FILTER ] [ EXPRESSION ]\n");
    }
    if (!query.error.empty()) {
        return fail(query.error, 1);
    }
    const bool any_protocol = query.tcp || query.udp || query.unix_sockets;
    const auto sockets = staged_sockets(context);
    if (query.summary) {
        std::size_t tcp = 0;
        std::size_t tcp4 = 0;
        std::size_t tcp6 = 0;
        std::size_t estab = 0;
        std::size_t udp = 0;
        std::size_t inet = 0;
        std::size_t inet6 = 0;
        for (const StagedSocket& socket : sockets) {
            if (socket.proto.starts_with("tcp")) {
                ++tcp;
                ++inet;
                if (socket.proto == "tcp6") {
                    ++tcp6;
                    ++inet6;
                } else {
                    ++tcp4;
                }
                if (socket.state == "ESTABLISHED") {
                    ++estab;
                }
            } else if (socket.proto == "udp") {
                ++udp;
                ++inet;
            }
        }
        return ok(
            std::format("Total: {}\n"
                        "TCP:   {} (estab {}, closed 0, orphaned 0, timewait 0)\n\n"
                        "Transport Total     IP        IPv6\n"
                        "RAW       0         0         0\n"
                        "UDP       {:<10}{:<10}0\n"
                        "TCP       {:<10}{:<10}{}\n"
                        "INET      {:<10}{:<10}{}\n"
                        "FRAG      0         0         0\n",
                        sockets.size(),
                        tcp,
                        estab,
                        udp,
                        udp,
                        tcp,
                        tcp4,
                        tcp6,
                        inet,
                        inet - inet6,
                        inet6));
    }
    std::vector<const StagedSocket*> shown;
    for (const StagedSocket& socket : sockets) {
        if (socket_wanted(socket, query, any_protocol)) {
            shown.push_back(&socket);
        }
    }
    const bool netid = !any_protocol || (query.tcp && query.udp) || query.unix_sockets;
    std::string out;
    if (netid) {
        out += "Netid State  Recv-Q Send-Q Local Address:Port  Peer Address:Port";
    } else {
        out += "State  Recv-Q Send-Q Local Address:Port  Peer Address:Port";
    }
    out += query.programs ? " Process\n" : "\n";
    for (const StagedSocket* socket : shown) {
        std::string state = "LISTEN";
        if (socket->state == "ESTABLISHED" || socket->state == "CONNECTED") {
            state = "ESTAB";
        } else if (socket->state == "LISTEN") {
            state = "LISTEN";
        } else if (socket->proto == "udp" || socket->proto == "unix") {
            state = "UNCONN";
        }
        const std::string local = socket->proto == "unix"
                                      ? socket->local + " " + std::to_string(socket->inode)
                                      : named_endpoint(context, socket->local, query.numeric);
        const std::string remote = socket->proto == "unix"
                                       ? "* 0"
                                       : named_endpoint(context, socket->remote, query.numeric);
        if (netid) {
            std::string proto_label = socket->proto;
            if (socket->proto == "unix") {
                proto_label = socket->stream ? "u_str" : "u_dgr";
            }
            out += std::format("{:<6}{:<7}{:>6} {:>6} {:<21} {:<17}",
                               proto_label,
                               state,
                               0,
                               socket->send_queue,
                               local,
                               remote);
        } else {
            out += std::format(
                "{:<7}{:>6} {:>6} {:<21} {:<17}", state, 0, socket->send_queue, local, remote);
        }
        if (query.programs && pid_visible(context, *socket)) {
            out += std::format(
                "users:((\"{}\",pid={},fd={}))",
                socket->program,
                socket->pid,
                3 + static_cast<int>((socket->inode + static_cast<std::uint64_t>(socket->pid)) %
                                     10U));
        }
        if (query.extended) {
            out += std::format(
                " ino:{} sk:{:x}", socket->inode, 0xffff880000000000ULL + socket->inode * 0x100ULL);
        }
        if (query.timers) {
            out +=
                socket->state == "ESTABLISHED" ? " timer:(keepalive,59min,0)" : " timer:(off,0,0)";
        }
        if (query.memory) {
            out += " skmem:(r0,rb131072,t0,tb16384,f0,w0,o0,bl0,d0)";
        }
        out += "\n";
        if (query.info) {
            if (socket->proto.starts_with("tcp") && socket->state == "ESTABLISHED") {
                out += std::format(
                    "\t cubic wscale:7,7 rto:204 rtt:0.512/0.256 ato:40 mss:1448 pmtu:1500 "
                    "rcvmss:1448 advmss:1448 cwnd:10 bytes_sent:{} bytes_acked:{} "
                    "segs_out:{} data_segs_out:{} send 226.6Mbps lastsnd:12 lastrcv:12 "
                    "lastack:12 pacing_rate 271.9Mbps delivery_rate 226.6Mbps busy:4ms "
                    "retrans:0/{} rcv_rtt:512 rcv_space:14480 rcv_ssthresh:64076 minrtt:0.4\n",
                    socket->send_queue * 8,
                    socket->send_queue * 8,
                    socket->send_queue / 100 + 4,
                    socket->send_queue / 100 + 2,
                    socket->send_queue / 100 + 2);
            } else if (socket->proto.starts_with("tcp")) {
                out += "\t cubic wscale:7,7 rto:1000 mss:1448 cwnd:10\n";
            } else {
                out += "\t skmem:(r0,rb212992,t0,tb212992,f0,w0,o0,bl0,d0)\n";
            }
        }
    }
    return ok(out);
}

/// The interface counters, read from the same /proc/net/dev the shell
/// refreshes before each command: ifconfig and the file agree, and
/// both advance with the persona's uptime.
struct InterfaceCounters {
    std::uint64_t rx_bytes = 0;
    std::uint64_t rx_packets = 0;
    std::uint64_t tx_bytes = 0;
    std::uint64_t tx_packets = 0;
};

InterfaceCounters interface_counters(const ShellContext& context, const std::string& name) {
    InterfaceCounters counters;
    const VfsNode* dev = context.vfs.find("/proc/net/dev");
    if (dev == nullptr) {
        return counters;
    }
    std::istringstream in(dev->content);
    std::string line;
    while (std::getline(in, line)) {
        const std::size_t colon = line.find(':');
        if (colon == std::string::npos) {
            continue;
        }
        std::string iface = line.substr(0, colon);
        iface.erase(0, iface.find_first_not_of(' '));
        if (iface != name) {
            continue;
        }
        std::istringstream fields(line.substr(colon + 1));
        std::uint64_t skip = 0;
        fields >> counters.rx_bytes >> counters.rx_packets >> skip >> skip >> skip >> skip >>
            skip >> skip >> counters.tx_bytes >> counters.tx_packets;
        break;
    }
    return counters;
}

std::string human_bytes(std::uint64_t bytes) {
    if (bytes < 1024) {
        return std::format("{} B", bytes);
    }
    const double kib = static_cast<double>(bytes) / 1024.0;
    if (kib < 1024.0) {
        return std::format("{:.1f} KB", kib);
    }
    const double mib = kib / 1024.0;
    if (mib < 1024.0) {
        return std::format("{:.1f} MB", mib);
    }
    return std::format("{:.1f} GB", mib / 1024.0);
}

std::string link_local_of(const std::string& mac);

CommandOutcome cmd_ifconfig(ShellContext& context, const std::vector<std::string>& argv) {
    const auto targets = operands(argv);
    const bool want_ens3 = targets.empty() || targets.front() == "ens3" || targets.front() == "-a";
    const bool want_lo = targets.empty() || targets.front() == "lo" || targets.front() == "-a";
    if (!want_ens3 && !want_lo) {
        return fail(targets.front() + ": error fetching interface information: Device not found\n",
                    1);
    }
    std::string out;
    if (want_ens3) {
        const InterfaceCounters counters = interface_counters(context, "ens3");
        out += std::format(
            "ens3: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500\n"
            "        inet 10.0.3.14  netmask 255.255.255.0  broadcast 10.0.3.255\n"
            "        inet6 {}  prefixlen 64  scopeid 0x20<link>\n"
            "        ether {}  txqueuelen 1000  (Ethernet)\n"
            "        RX packets {}  bytes {} ({})\n"
            "        RX errors 0  dropped 0  overruns 0  frame 0\n"
            "        TX packets {}  bytes {} ({})\n"
            "        TX errors 0  dropped 0 overruns 0  carrier 0  collisions 0\n",
            link_local_of(context.mac_address),
            context.mac_address.empty() ? "02:00:17:09:92:67" : context.mac_address,
            counters.rx_packets,
            counters.rx_bytes,
            human_bytes(counters.rx_bytes),
            counters.tx_packets,
            counters.tx_bytes,
            human_bytes(counters.tx_bytes));
    }
    if (want_lo) {
        const InterfaceCounters counters = interface_counters(context, "lo");
        if (!out.empty()) {
            out += "\n";
        }
        out += std::format(
            "lo: flags=73<UP,LOOPBACK,RUNNING>  mtu 65536\n"
            "        inet 127.0.0.1  netmask 255.0.0.0\n"
            "        inet6 ::1  prefixlen 128  scopeid 0x10<host>\n"
            "        loop  txqueuelen 1000  (Local Loopback)\n"
            "        RX packets {}  bytes {} ({})\n"
            "        RX errors 0  dropped 0  overruns 0  frame 0\n"
            "        TX packets {}  bytes {} ({})\n"
            "        TX errors 0  dropped 0 overruns 0  carrier 0  collisions 0\n",
            counters.rx_packets,
            counters.rx_bytes,
            human_bytes(counters.rx_bytes),
            counters.tx_packets,
            counters.tx_bytes,
            human_bytes(counters.tx_bytes));
    }
    return ok(out);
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

CommandOutcome cmd_ip(ShellContext& context, const std::vector<std::string>& argv) {
    const bool route = std::any_of(argv.begin() + 1, argv.end(), [](const std::string& a) {
        return a == "r" || a == "route";
    });
    if (route) {
        return ok(
            "default via 10.0.3.1 dev ens3 proto dhcp src 10.0.3.14 metric 100\n"
            "10.0.3.0/24 dev ens3 proto kernel scope link src 10.0.3.14\n");
    }
    const bool stats = has_flag(argv, 's');
    std::string out =
        "1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN group default "
        "qlen 1000\n"
        "    link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00\n"
        "    inet 127.0.0.1/8 scope host lo\n"
        "       valid_lft forever preferred_lft forever\n"
        "    inet6 ::1/128 scope host\n"
        "       valid_lft forever preferred_lft forever\n";
    if (stats) {
        const InterfaceCounters lo = interface_counters(context, "lo");
        out += std::format(
            "    RX: bytes  packets  errors  dropped  overrun mcast   \n"
            "    {:<10} {:<8} 0       0        0       0       \n"
            "    TX: bytes  packets  errors  dropped  carrier collsns \n"
            "    {:<10} {:<8} 0       0        0       0       \n",
            lo.rx_bytes,
            lo.rx_packets,
            lo.tx_bytes,
            lo.tx_packets);
    }
    out +=
        "2: ens3: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc fq_codel state UP group "
        "default qlen 1000\n"
        "    link/ether " +
        (context.mac_address.empty() ? "02:00:17:09:92:67" : context.mac_address) +
        " brd ff:ff:ff:ff:ff:ff\n"
        "    inet 10.0.3.14/24 brd 10.0.3.255 scope global dynamic ens3\n"
        "       valid_lft 86398sec preferred_lft 86398sec\n"
        "    inet6 " +
        link_local_of(context.mac_address) +
        "/64 scope link\n"
        "       valid_lft forever preferred_lft forever\n";
    if (stats) {
        const InterfaceCounters ens3 = interface_counters(context, "ens3");
        out += std::format(
            "    RX: bytes  packets  errors  dropped  overrun mcast   \n"
            "    {:<10} {:<8} 0       0        0       0       \n"
            "    TX: bytes  packets  errors  dropped  carrier collsns \n"
            "    {:<10} {:<8} 0       0        0       0       \n",
            ens3.rx_bytes,
            ens3.rx_packets,
            ens3.tx_bytes,
            ens3.tx_packets);
    }
    return ok(out);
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

struct Unit {
    const char* name;
    const char* description;
    int main_pid;
    const char* comm;
    int tasks;
};

constexpr std::array<Unit, 7> kUnits = {{
    {"ssh", "OpenBSD Secure Shell server", 655, "sshd", 1},
    {"nginx", "A high performance web server and a reverse proxy server", 735, "nginx", 2},
    {"postgresql", "PostgreSQL RDBMS", 748, "postgres", 7},
    {"cron", "Regular background program processing daemon", 720, "cron", 1},
    {"systemd-journald", "Journal Service", 612, "systemd-journal", 1},
    {"systemd-resolved", "Network Name Resolution", 628, "systemd-resolve", 1},
    {"systemd-udevd", "Rule-based Manager for Device Events and Files", 640, "systemd-udevd", 1},
}};

/// The unit a name means: sshd is ssh.service's other name on Ubuntu,
/// and service(8) and systemctl must agree about it.
const Unit* find_unit(std::string name) {
    if (name.ends_with(".service")) {
        name.resize(name.size() - 8);
    }
    if (name == "sshd") {
        name = "ssh";
    }
    for (const Unit& unit : kUnits) {
        if (name == unit.name) {
            return &unit;
        }
    }
    return nullptr;
}

std::string ago_text(double uptime_seconds) {
    const auto total = static_cast<long long>(uptime_seconds);
    if (total < 120) {
        return std::to_string(total) + "s ago";
    }
    if (total < 7200) {
        return std::to_string(total / 60) + "min ago";
    }
    if (total < 172800) {
        return std::to_string(total / 3600) + "h ago";
    }
    const long long days = total / 86400;
    return std::to_string(days) + (days == 1 ? " day ago" : " days ago");
}

// NOLINTNEXTLINE(readability-function-cognitive-complexity)
CommandOutcome cmd_systemctl(ShellContext& context, const std::vector<std::string>& argv) {
    const std::string action = argv.size() > 1 ? argv[1] : std::string();
    const auto clock = host_clock(context);
    const std::time_t boot = clock->boot_epoch();
    std::tm utc{};
    std::string since;
    if (::gmtime_r(&boot, &utc) != nullptr) {
        std::ostringstream out;
        out << std::put_time(&utc, "%a %Y-%m-%d %H:%M:%S UTC");
        since = out.str();
    }
    if (action == "--help" || action == "-h" || action == "help") {
        return ok(
            "systemctl [OPTIONS...] COMMAND ...\n\n"
            "Query or send control commands to the system manager.\n\n"
            "  -h --help           Show this help\n"
            "     --version        Show package version\n"
            "     --failed         Show only failed units\n"
            "     --no-pager       Do not pipe output into a pager\n\n"
            "Unit Commands:\n"
            "  list-units [PATTERN...]      List units currently in memory\n"
            "  list-unit-files [PATTERN...] List installed unit files\n"
            "  status [PATTERN...]          Show runtime status of one or more units\n"
            "  start UNIT...                Start (activate) one or more units\n"
            "  stop UNIT...                 Stop (deactivate) one or more units\n"
            "  restart UNIT...              Restart one or more units\n"
            "  reload UNIT...               Reload one or more units\n"
            "  enable UNIT...               Enable one or more unit files\n"
            "  disable UNIT...              Disable one or more unit files\n"
            "  daemon-reload                Reload systemd manager configuration\n");
    }
    if (action == "--version") {
        return ok("systemd 249 (249.11-0ubuntu3.12)\n");
    }
    if (action == "status" && argv.size() == 2) {
        return ok(
            std::format("● {}\n"
                        "    State: running\n"
                        "     Jobs: 0 queued\n"
                        "   Failed: 0 units\n"
                        "    Since: {}; {}\n"
                        "   CGroup: /\n"
                        "           ├─init.scope\n"
                        "           │ └─1 /sbin/init\n"
                        "           └─system.slice\n"
                        "             ├─ssh.service\n"
                        "             │ └─655 sshd: /usr/sbin/sshd -D [listener]\n"
                        "             └─nginx.service\n"
                        "               └─735 nginx: master process /usr/sbin/nginx\n",
                        context.hostname,
                        since,
                        ago_text(clock->uptime_seconds())));
    }
    if (action == "status" && argv.size() > 2) {
        const Unit* unit = find_unit(argv[2]);
        if (unit == nullptr) {
            return fail("Unit " + argv[2] + (argv[2].ends_with(".service") ? "" : ".service") +
                            " could not be found.\n",
                        4);
        }
        return ok(std::format(
            "● {}.service - {}\n"
            "     Loaded: loaded (/lib/systemd/system/{}.service; enabled; vendor preset: "
            "enabled)\n"
            "     Active: active (running) since {}; {}\n"
            "       Docs: man:{}(8)\n"
            "   Main PID: {} ({})\n"
            "      Tasks: {} (limit: 4617)\n"
            "     Memory: 4.2M\n"
            "        CPU: 1.204s\n"
            "     CGroup: /system.slice/{}.service\n"
            "             └─{} /usr/sbin/{} -D\n",
            unit->name,
            unit->description,
            unit->name,
            since,
            ago_text(clock->uptime_seconds()),
            unit->comm,
            unit->main_pid,
            unit->comm,
            unit->tasks,
            unit->name,
            unit->main_pid,
            unit->comm));
    }
    if (action == "is-system-running") {
        return ok("running\n");
    }
    if (action == "get-default") {
        return ok("multi-user.target\n");
    }
    if (action == "cat" && argv.size() > 2) {
        const Unit* unit = find_unit(argv[2]);
        if (unit == nullptr) {
            return fail("No files found for " + argv[2] + ".\n", 1);
        }
        return ok(
            std::format("# /lib/systemd/system/{}.service\n"
                        "[Unit]\n"
                        "Description={}\n"
                        "After=network.target\n\n"
                        "[Service]\n"
                        "Type=simple\n"
                        "ExecStart=/usr/sbin/{} -D\n"
                        "Restart=on-failure\n\n"
                        "[Install]\n"
                        "WantedBy=multi-user.target\n",
                        unit->name,
                        unit->description,
                        unit->comm));
    }
    if (action == "list-timers") {
        const auto stamp = [&clock](long offset) {
            const std::time_t when =
                clock->boot_epoch() + static_cast<std::time_t>(clock->uptime_seconds()) + offset;
            std::tm broken{};
            std::array<char, 40> text{};
            if (::gmtime_r(&when, &broken) != nullptr) {
                (void)std::strftime(text.data(), text.size(), "%a %Y-%m-%d %H:%M:%S UTC", &broken);
            }
            return std::string(text.data());
        };
        return ok(std::format(
            "NEXT                        LEFT          LAST                        PASSED       "
            "UNIT"
            "                         ACTIVATES\n"
            "{} 6h left       {} 18h ago      apt-daily.timer              apt-daily.service\n"
            "{} 1h left       {} 23h ago      logrotate.timer              logrotate.service\n"
            "{} 23min left    {} 36min ago    systemd-tmpfiles-clean.timer "
            "systemd-tmpfiles-clean.service\n\n"
            "3 timers listed.\n",
            stamp(6L * 3600),
            stamp(-18L * 3600),
            stamp(3600),
            stamp(-23L * 3600),
            stamp(23L * 60),
            stamp(-36L * 60)));
    }
    if (action == "is-active" && argv.size() > 2) {
        std::string out;
        bool all_active = true;
        for (std::size_t i = 2; i < argv.size(); ++i) {
            if (argv[i].starts_with('-')) {
                continue;
            }
            const bool active = find_unit(argv[i]) != nullptr;
            all_active = all_active && active;
            out += active ? "active\n" : "inactive\n";
        }
        CommandOutcome outcome = ok(out);
        outcome.status = all_active ? 0 : 3;
        return outcome;
    }
    if (action == "is-enabled" && argv.size() > 2) {
        if (find_unit(argv[2]) == nullptr) {
            return fail("Failed to get unit file state for " + argv[2] +
                            (argv[2].ends_with(".service") ? "" : ".service") +
                            ": No such file or directory\n",
                        1);
        }
        return ok("enabled\n");
    }
    if (action == "--failed" ||
        (action == "list-units" && argv.size() > 2 && argv[2] == "--failed")) {
        return ok(
            "  UNIT LOAD ACTIVE SUB DESCRIPTION\n"
            "0 loaded units listed.\n");
    }
    if (action == "list-units" || action.empty() || action == "--no-pager") {
        std::string out = "  UNIT                      LOAD   ACTIVE SUB     DESCRIPTION\n";
        for (const Unit& unit : kUnits) {
            out += std::format("  {:<26}loaded active running {}\n",
                               std::string(unit.name) + ".service",
                               unit.description);
        }
        out +=
            "\nLOAD   = Reflects whether the unit definition was properly loaded.\n"
            "ACTIVE = The high-level unit activation state.\n"
            "SUB    = The low-level unit activation state.\n\n" +
            std::to_string(kUnits.size()) + " loaded units listed.\n";
        return ok(out);
    }
    if (action == "list-unit-files") {
        std::string out = "UNIT FILE                 STATE    VENDOR PRESET\n";
        for (const Unit& unit : kUnits) {
            out += std::format("{:<26}enabled  enabled\n", std::string(unit.name) + ".service");
        }
        out += "\n" + std::to_string(kUnits.size()) + " unit files listed.\n";
        return ok(out);
    }
    if (action == "daemon-reload" || action == "daemon-reexec") {
        if (context.username != "root") {
            return fail("Failed to reload daemon: Interactive authentication required.\n", 1);
        }
        return ok();
    }
    if ((action == "enable" || action == "disable") && argv.size() > 2) {
        const Unit* unit = find_unit(argv[2]);
        if (unit == nullptr) {
            return fail("Failed to " + action + " unit: Unit file " + argv[2] +
                            (argv[2].ends_with(".service") ? "" : ".service") +
                            " does not exist.\n",
                        1);
        }
        if (context.username != "root") {
            return fail("Failed to " + action + " unit: Interactive authentication required.\n", 1);
        }
        const std::string name = std::string(unit->name) + ".service";
        if (action == "enable") {
            return ok("Created symlink /etc/systemd/system/multi-user.target.wants/" + name +
                      " → /lib/systemd/system/" + name + ".\n");
        }
        return ok("Removed /etc/systemd/system/multi-user.target.wants/" + name + ".\n");
    }
    if ((action == "start" || action == "stop" || action == "restart" || action == "reload" ||
         action == "try-restart" || action == "reload-or-restart") &&
        argv.size() > 2) {
        if (find_unit(argv[2]) == nullptr) {
            return fail("Failed to " + action + " " + argv[2] +
                            (argv[2].ends_with(".service") ? "" : ".service") + ": Unit " +
                            argv[2] + (argv[2].ends_with(".service") ? "" : ".service") +
                            " not found.\n",
                        5);
        }
        if (context.username != "root") {
            return fail(
                "Failed to " + action + " " + argv[2] + ": Interactive authentication required.\n",
                1);
        }
        return ok();
    }
    if (action == "show") {
        std::vector<std::string> properties;
        std::string unit_name;
        for (std::size_t i = 2; i < argv.size(); ++i) {
            const std::string& word = argv[i];
            if ((word == "-p" || word == "--property") && i + 1 < argv.size()) {
                const std::string& list = argv[++i];
                std::size_t start = 0;
                while (start <= list.size()) {
                    const std::size_t comma = list.find(',', start);
                    properties.push_back(list.substr(start, comma - start));
                    if (comma == std::string::npos) {
                        break;
                    }
                    start = comma + 1;
                }
            } else if (word.starts_with("--property=")) {
                const std::string list = word.substr(11);
                std::size_t start = 0;
                while (start <= list.size()) {
                    const std::size_t comma = list.find(',', start);
                    properties.push_back(list.substr(start, comma - start));
                    if (comma == std::string::npos) {
                        break;
                    }
                    start = comma + 1;
                }
            } else if (word.starts_with("-p") && word.size() > 2) {
                properties.push_back(word.substr(2));
            } else if (!word.starts_with('-')) {
                unit_name = word;
            }
        }
        if (unit_name.empty()) {
            return ok(
                std::format("Version=249\nFeatures=+PAM +AUDIT +SELINUX +APPARMOR\n"
                            "Architecture=x86-64\nDefaultTimeoutStartUSec=1min 30s\n"));
        }
        const Unit* unit = find_unit(unit_name);
        if (unit == nullptr) {
            return fail("Unit " + unit_name + " could not be found.\n", 4);
        }
        const std::map<std::string, std::string, std::less<>> values = {
            {"Id", std::string(unit->name) + ".service"},
            {"Description", unit->description},
            {"LoadState", "loaded"},
            {"ActiveState", "active"},
            {"SubState", "running"},
            {"MainPID", std::to_string(unit->main_pid)},
            {"ExecMainPID", std::to_string(unit->main_pid)},
            {"FragmentPath", "/lib/systemd/system/" + std::string(unit->name) + ".service"},
            {"UnitFileState", "enabled"},
            {"Type", "simple"},
            {"Restart", "on-failure"},
            {"TasksCurrent", std::to_string(unit->tasks)},
        };
        std::string out;
        if (properties.empty()) {
            for (const auto& [name, value] : values) {
                out += name;
                out += '=';
                out += value;
                out += '\n';
            }
        } else {
            for (const std::string& name : properties) {
                const auto found = values.find(name);
                out += name + "=" + (found == values.end() ? std::string() : found->second) + "\n";
            }
        }
        return ok(out);
    }
    if (!action.empty() && !action.starts_with('-')) {
        return fail("Unknown command verb " + action + ".\n", 1);
    }
    return fail("systemctl: invalid option -- '" + action.substr(1, 1) + "'\n", 1);
}

CommandOutcome cmd_service(ShellContext& context, const std::vector<std::string>& argv) {
    if (argv.size() >= 2 && argv[1] == "--status-all") {
        std::string out;
        for (const Unit& unit : kUnits) {
            out += std::format(" [ + ]  {}\n", unit.name);
        }
        return ok(out);
    }
    if (argv.size() < 3) {
        return fail(
            "Usage: service < option > | --status-all | [ service_name [ command | "
            "--full-restart ] ]\n",
            1);
    }
    const Unit* unit = find_unit(argv[1]);
    if (unit == nullptr) {
        return fail(argv[1] + ": unrecognized service\n", 1);
    }
    const std::string& action = argv[2];
    if (action == "status") {
        // The init script names the daemon, not the unit: sshd.
        const std::string shown = std::string(unit->name) == "ssh" ? "sshd" : unit->name;
        return ok(" * " + shown + " is running\n");
    }
    if (action == "start" || action == "stop" || action == "restart" || action == "reload") {
        if (context.username != "root") {
            return fail(" * " + std::string(unit->name) + ": Permission denied\n", 1);
        }
        std::string verb = "Starting";
        if (action == "stop") {
            verb = "Stopping";
        } else if (action == "reload") {
            verb = "Reloading";
        } else if (action == "restart") {
            verb = "Restarting";
        }
        return ok(" * " + verb + " " + unit->description + " " + unit->name + "\n   ...done.\n");
    }
    return fail(
        "Usage: /etc/init.d/" + std::string(unit->name) + " {start|stop|restart|reload|status}\n",
        1);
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

/// printenv and env, reading their arguments: printenv names the
/// variables it prints and fails for one that is not set; env -i, -u
/// and NAME=value shape the environment a command then runs with,
/// its downloads captured like any other command's.
// NOLINTNEXTLINE(readability-function-cognitive-complexity)
CommandOutcome cmd_env(ShellContext& context, const std::vector<std::string>& argv) {
    if (argv.front() == "printenv") {
        bool nulls = false;
        std::vector<std::string> names;
        for (std::size_t i = 1; i < argv.size(); ++i) {
            if (argv[i] == "-0" || argv[i] == "--null") {
                nulls = true;
            } else if (argv[i] == "--help") {
                return ok("Usage: printenv [OPTION]... [VARIABLE]...\n");
            } else if (argv[i] == "--version") {
                return ok("printenv (GNU coreutils) 8.32\n");
            } else {
                names.push_back(argv[i]);
            }
        }
        std::string out;
        int status = 0;
        if (names.empty()) {
            for (const auto& [key, value] : context.env) {
                out += key;
                out += '=';
                out += value;
                out += nulls ? '\0' : '\n';
            }
            return ok(std::move(out));
        }
        for (const std::string& name : names) {
            const auto found = context.env.find(name);
            if (found == context.env.end()) {
                status = 1;
                continue;
            }
            out += found->second + (nulls ? '\0' : '\n');
        }
        CommandOutcome outcome = ok(std::move(out));
        outcome.status = status;
        return outcome;
    }
    std::size_t i = 1;
    bool clear = false;
    std::vector<std::string> removals;
    std::vector<std::pair<std::string, std::string>> settings;
    for (; i < argv.size(); ++i) {
        const std::string& word = argv[i];
        if (word == "-i" || word == "-" || word == "--ignore-environment") {
            clear = true;
        } else if (word == "-u" && i + 1 < argv.size()) {
            removals.push_back(argv[++i]);
        } else if (word.starts_with("--unset=")) {
            removals.push_back(word.substr(8));
        } else if (word == "--") {
            ++i;
            break;
        } else if (const auto equals = word.find('=');
                   equals != std::string::npos && equals > 0 &&
                   word.find_first_not_of(
                       "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_", 0) >=
                       equals) {
            settings.emplace_back(word.substr(0, equals), word.substr(equals + 1));
        } else {
            break;
        }
    }
    const auto saved = context.env;
    if (clear) {
        context.env.clear();
    }
    for (const std::string& name : removals) {
        context.env.erase(name);
    }
    for (const auto& [name, value] : settings) {
        context.env[name] = value;
    }
    CommandOutcome outcome;
    if (i >= argv.size()) {
        std::string out;
        for (const auto& [key, value] : context.env) {
            out += key;
            out += '=';
            out += value;
            out += '\n';
        }
        outcome = ok(std::move(out));
    } else {
        static const CommandRegistry kRegistry = CommandRegistry::standard();
        const std::string program = argv[i].substr(argv[i].find_last_of('/') + 1);
        const CommandHandler* handler = kRegistry.find(program);
        if (handler == nullptr) {
            outcome = fail("env: '" + argv[i] + "': No such file or directory\n", 127);
        } else {
            std::vector<std::string> rest(argv.begin() + static_cast<std::ptrdiff_t>(i),
                                          argv.end());
            rest[0] = program;
            outcome = (*handler)(context, rest);
        }
    }
    context.env = saved;
    return outcome;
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

// NOLINTNEXTLINE(readability-function-cognitive-complexity)
CommandOutcome cmd_hostname(ShellContext& context, const std::vector<std::string>& argv) {
    for (std::size_t i = 1; i < argv.size(); ++i) {
        const std::string& word = argv[i];
        if (word == "-I" || word == "--all-ip-addresses") {
            return ok("10.0.3.14 " + link_local_of(context.mac_address) + " \n");
        }
        if (word == "-i" || word == "--ip-address") {
            return ok("10.0.3.14\n");
        }
        if (word == "-f" || word == "--fqdn" || word == "--long") {
            return ok(context.hostname + "\n");
        }
        if (word == "-s" || word == "--short") {
            return ok(context.hostname.substr(0, context.hostname.find('.')) + "\n");
        }
        if (word == "-d" || word == "--domain") {
            const std::size_t dot = context.hostname.find('.');
            return ok(dot == std::string::npos ? "\n" : context.hostname.substr(dot + 1) + "\n");
        }
        if (word == "-A" || word == "--all-fqdns") {
            return ok(context.hostname + " \n");
        }
        if (!word.starts_with('-')) {
            if (context.username != "root") {
                return fail("hostname: you must be root to change the host name\n", 1);
            }
            const std::string previous = context.hostname;
            context.hostname = word;
            context.vfs.set_generated("/etc/hostname", word + "\n");
            if (const VfsNode* hosts = context.vfs.find("/etc/hosts")) {
                std::string content = hosts->content;
                std::size_t at = 0;
                while ((at = content.find(previous, at)) != std::string::npos) {
                    content.replace(at, previous.size(), word);
                    at += word.size();
                }
                context.vfs.set_generated("/etc/hosts", std::move(content));
            }
            return ok();
        }
    }
    return ok(context.hostname + "\n");
}

/// What `date -d` was given, as an epoch: @seconds, now/today/
/// tomorrow/yesterday, a calendar date with an optional time,
/// next/last weekday, and relative offsets ("+1 day", "2 hours ago",
/// "next week") in combination. Nothing when GNU date would refuse
/// it, so the caller can refuse it in GNU's words.
// NOLINTNEXTLINE(readability-function-cognitive-complexity)
std::optional<std::int64_t> parse_date_when(const std::string& given) {
    const std::int64_t now = std::time(nullptr);
    if (given.starts_with('@')) {
        std::int64_t epoch = 0;
        const std::string_view digits = std::string_view(given).substr(1);
        const auto [end, failure] =
            std::from_chars(digits.data(), digits.data() + digits.size(), epoch);
        if (digits.empty() || failure != std::errc{} || end != digits.data() + digits.size()) {
            return std::nullopt;
        }
        return epoch;
    }
    std::string lower = given;
    std::ranges::transform(
        lower, lower.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    std::istringstream fields(lower);
    std::vector<std::string> words;
    for (std::string word; fields >> word;) {
        words.push_back(word);
    }
    if (words.empty()) {
        return std::nullopt;
    }
    std::int64_t base = now;
    bool have_base = false;
    std::int64_t offset = 0;
    const auto midnight = [](std::int64_t epoch) {
        return epoch - ((epoch % 86400) + 86400) % 86400;
    };
    const auto unit_seconds = [](const std::string& unit) -> std::optional<std::int64_t> {
        static const std::map<std::string, std::int64_t, std::less<>> kDateUnits = {
            {"second", 1},
            {"seconds", 1},
            {"sec", 1},
            {"minute", 60},
            {"minutes", 60},
            {"min", 60},
            {"hour", 3600},
            {"hours", 3600},
            {"day", 86400},
            {"days", 86400},
            {"week", 604800},
            {"weeks", 604800},
            {"month", 2592000},
            {"months", 2592000},
            {"year", 31536000},
            {"years", 31536000},
        };
        const auto found = kDateUnits.find(unit);
        return found == kDateUnits.end() ? std::nullopt : std::optional(found->second);
    };
    static const std::map<std::string, int, std::less<>> kWeekdays = {
        {"sunday", 0},
        {"monday", 1},
        {"tuesday", 2},
        {"wednesday", 3},
        {"thursday", 4},
        {"friday", 5},
        {"saturday", 6},
        {"sun", 0},
        {"mon", 1},
        {"tue", 2},
        {"wed", 3},
        {"thu", 4},
        {"fri", 5},
        {"sat", 6},
    };
    for (std::size_t i = 0; i < words.size(); ++i) {
        const std::string& word = words[i];
        if (word == "now") {
            base = now;
            have_base = true;
        } else if (word == "today") {
            base = midnight(now);
            have_base = true;
        } else if (word == "tomorrow") {
            base = midnight(now) + 86400;
            have_base = true;
        } else if (word == "yesterday") {
            base = midnight(now) - 86400;
            have_base = true;
        } else if (word == "next" || word == "last") {
            if (i + 1 >= words.size()) {
                return std::nullopt;
            }
            const std::string& what = words[++i];
            if (const auto unit = unit_seconds(what)) {
                offset += (word == "next" ? *unit : -*unit);
                continue;
            }
            const auto weekday = kWeekdays.find(what);
            if (weekday == kWeekdays.end()) {
                return std::nullopt;
            }
            std::tm utc{};
            const std::time_t when = midnight(now);
            if (::gmtime_r(&when, &utc) == nullptr) {
                return std::nullopt;
            }
            const int delta = (weekday->second - utc.tm_wday + 7) % 7;
            if (word == "next") {
                base = midnight(now) + static_cast<std::int64_t>(delta == 0 ? 7 : delta) * 86400;
            } else {
                base =
                    midnight(now) - static_cast<std::int64_t>(delta == 0 ? 7 : 7 - delta) * 86400;
            }
            have_base = true;
        } else if (const auto weekday = kWeekdays.find(word); weekday != kWeekdays.end()) {
            std::tm utc{};
            const std::time_t when = midnight(now);
            if (::gmtime_r(&when, &utc) == nullptr) {
                return std::nullopt;
            }
            const int delta = (weekday->second - utc.tm_wday + 7) % 7;
            base = midnight(now) + static_cast<std::int64_t>(delta) * 86400;
            have_base = true;
        } else if (word.size() >= 8 && std::isdigit(static_cast<unsigned char>(word[0])) != 0 &&
                   (word.find('-') != std::string::npos || word.find('/') != std::string::npos) &&
                   word.find(':') == std::string::npos) {
            // YYYY-MM-DD or YYYY/MM/DD
            std::string cleaned = word;
            std::ranges::replace(cleaned, '/', '-');
            int year = 0;
            int month = 0;
            int day = 0;
            const auto part = [](std::string_view text, int& value) {
                const auto [end, failure] =
                    std::from_chars(text.data(), text.data() + text.size(), value);
                return failure == std::errc{} && end == text.data() + text.size();
            };
            const std::size_t first = cleaned.find('-');
            const std::size_t second = cleaned.find('-', first + 1);
            if (second == std::string::npos ||
                !part(std::string_view(cleaned).substr(0, first), year) ||
                !part(std::string_view(cleaned).substr(first + 1, second - first - 1), month) ||
                !part(std::string_view(cleaned).substr(second + 1), day) || month < 1 ||
                month > 12 || day < 1 || day > 31 || year < 1970 || year > 2100) {
                return std::nullopt;
            }
            std::tm parts{};
            parts.tm_year = year - 1900;
            parts.tm_mon = month - 1;
            parts.tm_mday = day;
            const std::time_t epoch = ::timegm(&parts);
            if (epoch < 0 || parts.tm_mon != month - 1 || parts.tm_mday != day) {
                return std::nullopt;
            }
            base = static_cast<std::int64_t>(epoch);
            have_base = true;
        } else if (word.find(':') != std::string::npos &&
                   std::isdigit(static_cast<unsigned char>(word[0])) != 0) {
            // HH:MM[:SS] on the base day (today when no date was given)
            int hour = 0;
            int minute = 0;
            int second = 0;
            const auto part = [](std::string_view text, int& value) {
                const auto [end, failure] =
                    std::from_chars(text.data(), text.data() + text.size(), value);
                return failure == std::errc{} && end == text.data() + text.size();
            };
            const std::size_t first = word.find(':');
            const std::size_t second_colon = word.find(':', first + 1);
            if (!part(std::string_view(word).substr(0, first), hour) ||
                !part(std::string_view(word).substr(first + 1,
                                                    second_colon == std::string::npos
                                                        ? second_colon
                                                        : second_colon - first - 1),
                      minute) ||
                (second_colon != std::string::npos &&
                 !part(std::string_view(word).substr(second_colon + 1), second)) ||
                hour > 23 || minute > 59 || second > 60) {
                return std::nullopt;
            }
            base = midnight(have_base ? base : now) + static_cast<std::int64_t>(hour) * 3600 +
                   static_cast<std::int64_t>(minute) * 60 + second;
            have_base = true;
        } else {
            // [+-]N unit [ago], or a bare unit meaning one of it.
            std::string_view digits(word);
            std::int64_t sign = 1;
            if (digits.starts_with('+')) {
                digits.remove_prefix(1);
            } else if (digits.starts_with('-')) {
                sign = -1;
                digits.remove_prefix(1);
            }
            long long count = 1;
            std::string unit;
            if (!digits.empty() && std::isdigit(static_cast<unsigned char>(digits.front())) != 0) {
                const auto [end, failure] =
                    std::from_chars(digits.data(), digits.data() + digits.size(), count);
                if (failure != std::errc{} || end != digits.data() + digits.size() ||
                    count > 1000000) {
                    return std::nullopt;
                }
                if (i + 1 >= words.size()) {
                    return std::nullopt;
                }
                unit = words[++i];
            } else {
                unit = word;
            }
            const auto seconds = unit_seconds(unit);
            if (!seconds) {
                return std::nullopt;
            }
            std::int64_t delta = sign * count * *seconds;
            if (i + 1 < words.size() && words[i + 1] == "ago") {
                delta = -delta;
                ++i;
            }
            offset += delta;
        }
    }
    return (have_base ? base : now) + offset;
}

/// date, with the format letters GNU date has that put_time does not:
/// %s the epoch, %N nanoseconds (and %3N/%6N/%9N), %:z the zone with
/// its colon. The clock is the persona's live one, so two dates in a
/// line with a sleep between them differ.
// NOLINTNEXTLINE(readability-function-cognitive-complexity)
CommandOutcome cmd_date(ShellContext& context, const std::vector<std::string>& argv) {
    std::string format;
    bool iso = false;
    bool rfc = false;
    std::optional<std::int64_t> at_epoch;
    for (std::size_t i = 1; i < argv.size(); ++i) {
        const std::string& word = argv[i];
        if (word.starts_with('+')) {
            format = word.substr(1);
        } else if (word == "-u" || word == "--utc" || word == "--universal") {
            // The persona is UTC already.
        } else if (word == "-R" || word == "--rfc-email" || word == "--rfc-2822") {
            rfc = true;
        } else if (word.starts_with("-I") || word.starts_with("--iso-8601")) {
            iso = true;
        } else if (word == "-d" && i + 1 >= argv.size()) {
            return fail(
                "date: option requires an argument -- 'd'\nTry 'date --help' for more "
                "information.\n");
        } else if (word == "--date" && i + 1 >= argv.size()) {
            return fail(
                "date: option '--date' requires an argument\nTry 'date --help' for more "
                "information.\n");
        } else if ((word == "-d" || word == "--date") && i + 1 < argv.size()) {
            const std::string& when = argv[++i];
            at_epoch = parse_date_when(when);
            if (!at_epoch) {
                return fail("date: invalid date \u2018" + when + "\u2019\n");
            }
        } else if (word.starts_with("--date=")) {
            const std::string when = word.substr(7);
            at_epoch = parse_date_when(when);
            if (!at_epoch) {
                return fail("date: invalid date \u2018" + when + "\u2019\n");
            }
        } else if (word == "--help") {
            return ok(
                "Usage: date [OPTION]... [+FORMAT]\n"
                "  or:  date [-u|--utc|--universal] [MMDDhhmm[[CC]YY][.ss]]\n"
                "Display the current time in the given FORMAT, or set the system date.\n\n"
                "  -d, --date=STRING         display time described by STRING, not 'now'\n"
                "  -R, --rfc-email           output date and time in RFC 5322 format\n"
                "  -u, --utc, --universal    print or set Coordinated Universal Time (UTC)\n"
                "      --help        display this help and exit\n"
                "      --version     output version information and exit\n");
        } else if (word == "--version") {
            return ok("date (GNU coreutils) 8.32\n");
        } else if (!word.starts_with('-')) {
            return fail("date: extra operand \u2018" + word +
                        "\u2019\nTry 'date --help' for more information.\n");
        } else if (word.starts_with("--")) {
            return fail("date: unrecognized option '" + word +
                        "'\nTry 'date --help' for more information.\n");
        } else if (word.size() > 1 && word[1] != '-') {
            return fail("date: invalid option -- '" + std::string(1, word[1]) +
                        "'\nTry 'date --help' for more information.\n");
        }
    }
    const auto now = std::chrono::system_clock::now();
    const std::time_t seconds =
        at_epoch ? static_cast<std::time_t>(*at_epoch) : std::chrono::system_clock::to_time_t(now);
    const long nanos =
        at_epoch ? 0
                 : static_cast<long>(
                       std::chrono::duration_cast<std::chrono::nanoseconds>(now.time_since_epoch())
                           .count() %
                       1000000000LL);
    std::tm utc{};
    if (::gmtime_r(&seconds, &utc) == nullptr) {
        return fail("date: cannot read the clock\n");
    }
    if (rfc && format.empty()) {
        format = "%a, %d %b %Y %H:%M:%S +0000";
    }
    if (iso && format.empty()) {
        format = "%Y-%m-%dT%H:%M:%S+00:00";
    }
    if (format.empty()) {
        format = "%a %b %e %T UTC %Y";
    }
    // Expand the letters put_time lacks first, then let it do the rest.
    std::string expanded;
    for (std::size_t i = 0; i < format.size(); ++i) {
        if (format[i] != '%' || i + 1 >= format.size()) {
            expanded += format[i];
            continue;
        }
        const char next = format[i + 1];
        if (next == 's') {
            expanded += std::to_string(static_cast<std::int64_t>(seconds));
            ++i;
        } else if (next == 'N') {
            expanded += std::format("{:09d}", nanos);
            ++i;
        } else if ((next == '3' || next == '6' || next == '9') && i + 2 < format.size() &&
                   format[i + 2] == 'N') {
            const int digits = next - '0';
            expanded += std::format("{:09d}", nanos).substr(0, static_cast<std::size_t>(digits));
            i += 2;
        } else if (next == ':' && i + 2 < format.size() && format[i + 2] == 'z') {
            expanded += "+00:00";
            i += 2;
        } else if (next == 'z') {
            expanded += "+0000";
            ++i;
        } else if (next == 'Z') {
            expanded += "UTC";
            ++i;
        } else {
            expanded += format[i];
        }
    }
    std::ostringstream output;
    output << std::put_time(&utc, expanded.c_str()) << '\n';
    (void)context;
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
        const auto clock = host_clock(context);
        const std::time_t boot = clock->boot_epoch();
        std::tm boot_utc{};
        std::ostringstream boot_at;
        if (::gmtime_r(&boot, &boot_utc) != nullptr) {
            boot_at << std::put_time(&boot_utc, "%Y-%m-%d %H:%M");
        }
        std::string out;
        bool boot_only = false;
        for (std::size_t i = 1; i < argv.size(); ++i) {
            const std::string& word = argv[i];
            if (word == "-b" || word == "--boot") {
                boot_only = true;
            } else if (word == "-H" || word == "--heading") {
                out += "NAME     LINE         TIME             COMMENT\n";
            } else if (word == "-r" || word == "--runlevel") {
                out += "         run-level 5 " + boot_at.str() + "\n";
            } else if (word == "-u" || word == "--users" || word == "-a" || word == "--all") {
                // the session line below is the users line
            }
        }
        if (boot_only) {
            return ok(out + "         system boot  " + boot_at.str() + "\n");
        }
        // who leaves the host out, brackets and all, when utmp has none.
        return ok(out + padded(context.username, 8) + " pts/0        " + login_at.str() +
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

// NOLINTNEXTLINE(readability-function-cognitive-complexity)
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
        std::string owned;
        const std::string* text = &context.input;
        if (file != "-" && standard_stream_of(context.resolve(file)) != 0) {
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
            const std::string canonical =
                context.vfs.canonical(context.resolve(file), true).value_or(file);
            if (canonical == "/dev/zero" || canonical == "/dev/full" ||
                canonical == "/dev/random" || canonical == "/dev/urandom") {
                const std::size_t wanted =
                    options.bytes ? std::min<std::size_t>(options.count + 1, limits::kMaxPipeBytes)
                                  : limits::kMaxPipeBytes;
                owned = device_content(context, canonical, wanted);
                text = &owned;
            } else {
                text = &node->content;
            }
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

// --- the rest of the first minute -------------------------------------------
// The commands a probe tries next, staged from the same facts the
// rest of the shell answers with: the resolver, the socket table, the
// process table, the boot epoch.

struct DnsQuery {
    std::string target;
    std::string server;
    std::string type = "A";
    bool reverse = false;
};

DnsQuery parse_dns_query(const std::vector<std::string>& argv) {
    DnsQuery query;
    static const std::set<std::string, std::less<>> kTypes = {
        "A", "AAAA", "MX", "TXT", "NS", "CNAME", "PTR", "SOA", "SRV", "ANY"};
    for (std::size_t i = 1; i < argv.size(); ++i) {
        const std::string& word = argv[i];
        std::string upper = word;
        std::ranges::transform(upper, upper.begin(), [](unsigned char c) {
            return static_cast<char>(std::toupper(c));
        });
        if (word.starts_with('@')) {
            query.server = word.substr(1);
        } else if ((word == "-t" || word == "-q" || word == "-type" || word == "-class") &&
                   i + 1 < argv.size()) {
            std::string type = argv[++i];
            std::ranges::transform(type, type.begin(), [](unsigned char c) {
                return static_cast<char>(std::toupper(c));
            });
            if (kTypes.contains(type)) {
                query.type = type;
            }
        } else if (word.starts_with("-type=") || word.starts_with("-q=")) {
            std::string type = word.substr(word.find('=') + 1);
            std::ranges::transform(type, type.begin(), [](unsigned char c) {
                return static_cast<char>(std::toupper(c));
            });
            if (kTypes.contains(type)) {
                query.type = type;
            }
        } else if (word == "-x") {
            query.reverse = true;
            query.type = "PTR";
        } else if (kTypes.contains(upper) && !query.target.empty()) {
            query.type = upper;
        } else if (!word.starts_with('-') && !word.starts_with('+')) {
            if (query.target.empty() && kTypes.contains(upper) && i + 1 < argv.size()) {
                query.type = upper;  // dig MX example.com
            } else if (query.target.empty()) {
                query.target = word;
            } else if (query.server.empty()) {
                query.server = word;
            }
        }
    }
    if (query.server.empty()) {
        query.server = "127.0.0.53";
    }
    // A trailing dot is the root: one dot, written once.
    while (query.target.size() > 1 && query.target.ends_with('.')) {
        query.target.pop_back();
    }
    return query;
}

bool is_ipv4(const std::string& text) {
    int parts = 0;
    std::size_t start = 0;
    while (start <= text.size()) {
        const std::size_t dot = text.find('.', start);
        const std::string_view part =
            std::string_view(text).substr(start, dot == std::string::npos ? dot : dot - start);
        unsigned value = 0;
        const auto [end, failure] = std::from_chars(part.data(), part.data() + part.size(), value);
        if (part.empty() || failure != std::errc{} || end != part.data() + part.size() ||
            value > 255) {
            return false;
        }
        ++parts;
        if (dot == std::string::npos) {
            break;
        }
        start = dot + 1;
    }
    return parts == 4;
}

std::string reverse_name(const std::string& address) {
    std::vector<std::string> parts;
    std::size_t start = 0;
    while (start <= address.size()) {
        const std::size_t dot = address.find('.', start);
        parts.push_back(address.substr(start, dot - start));
        if (dot == std::string::npos) {
            break;
        }
        start = dot + 1;
    }
    std::string out;
    for (const std::string& part : std::views::reverse(parts)) {
        out += part;
        out += '.';
    }
    return out + "in-addr.arpa";
}

/// The name a reverse lookup answers with: the persona's own hosts by
/// address, a plausible provider name for the rest.
std::string ptr_target(const ShellContext& context, const std::string& address) {
    if (address == "10.0.3.14") {
        return context.hostname + ".";
    }
    if (address == "127.0.0.1" || address == "127.0.0.53") {
        return "localhost.";
    }
    if (address == "93.184.215.14") {
        return "example.com.";
    }
    if (address == "142.250.72.14") {
        return "google.com.";
    }
    std::string dashed = address;
    std::ranges::replace(dashed, '.', '-');
    return "host-" + dashed + ".example.net.";
}

/// One answer record's data for the type asked, staged from the name
/// the way the A record is. Empty when the name does not resolve.
std::string dns_answer_data(const ShellContext& context, const DnsQuery& query) {
    if (query.type == "PTR" || query.reverse || is_ipv4(query.target)) {
        return is_ipv4(query.target) ? ptr_target(context, query.target) : std::string();
    }
    const auto address = staged_resolve(context, query.target);
    if (!address) {
        return {};
    }
    const std::string base =
        query.target.starts_with("www.") ? query.target.substr(4) : query.target;
    if (query.type == "AAAA") {
        const std::uint64_t hash = std::hash<std::string>{}(query.target);
        return std::format("2606:2800:{:x}:{:x}:{:x}:{:x}:{:x}:{:x}",
                           (hash >> 8U) & 0xFFFFU,
                           (hash >> 24U) & 0xFFFFU,
                           (hash >> 40U) & 0xFFFFU,
                           hash & 0xFFFFU,
                           (hash >> 16U) & 0xFFFFU,
                           (hash >> 32U) & 0xFFFFU);
    }
    if (query.type == "MX") {
        return "10 mail." + base + ".";
    }
    if (query.type == "TXT") {
        return "\"v=spf1 -all\"";
    }
    if (query.type == "NS") {
        return "ns1." + base + ".";
    }
    if (query.type == "CNAME") {
        return base + ".";
    }
    if (query.type == "SOA") {
        return "ns1." + base + ". hostmaster." + base + ". 2026110201 7200 3600 1209600 3600";
    }
    if (query.type == "SRV") {
        return "0 5 443 " + base + ".";
    }
    return *address;
}

CommandOutcome cmd_nslookup(ShellContext& context, const std::vector<std::string>& argv) {
    const DnsQuery query = parse_dns_query(argv);
    std::string out = "Server:\t\t" + query.server + "\nAddress:\t" + query.server + "#53\n\n";
    if (query.target.empty()) {
        return ok(out);
    }
    const std::string data = dns_answer_data(context, query);
    if (data.empty()) {
        out += "** server can't find " + query.target + ": NXDOMAIN\n";
        return fail(out, 1);
    }
    out += "Non-authoritative answer:\n";
    if (query.type == "PTR" || is_ipv4(query.target)) {
        out += reverse_name(query.target) + "\tname = " + data + "\n";
    } else if (query.type == "MX") {
        out += query.target + "\tmail exchanger = " + data + "\n";
    } else if (query.type == "TXT") {
        out += query.target + "\ttext = " + data + "\n";
    } else if (query.type == "NS") {
        out += query.target + "\tnameserver = " + data + "\n";
    } else {
        out += "Name:\t" + query.target + "\nAddress: " + data + "\n";
    }
    return ok(out);
}

CommandOutcome cmd_dig(ShellContext& context, const std::vector<std::string>& argv) {
    const DnsQuery query = parse_dns_query(argv);
    const bool short_form = has_option(argv, "+short");
    if (query.target.empty()) {
        return ok("; <<>> DiG 9.18.18-0ubuntu0.22.04.2-Ubuntu <<>>\n;; global options: +cmd\n");
    }
    const std::string data = dns_answer_data(context, query);
    if (short_form) {
        return data.empty() ? ok() : ok(data + "\n");
    }
    const std::string question =
        (query.type == "PTR" || is_ipv4(query.target)) ? reverse_name(query.target) : query.target;
    const std::uint64_t hash = std::hash<std::string>{}(query.target + query.type +
                                                        std::to_string(std::time(nullptr) / 60));
    const auto id = static_cast<unsigned>(hash % 65536U);
    const unsigned query_time = 4 + static_cast<unsigned>((hash >> 16U) % 40U);
    const unsigned msg_size =
        55 + static_cast<unsigned>(data.size()) + static_cast<unsigned>(question.size() % 17U);
    std::string out = "; <<>> DiG 9.18.18-0ubuntu0.22.04.2-Ubuntu <<>> ";
    for (std::size_t i = 1; i < argv.size(); ++i) {
        out += argv[i] + " ";
    }
    out += "\n;; global options: +cmd\n;; Got answer:\n;; ->>HEADER<<- opcode: QUERY, status: " +
           std::string(data.empty() ? "NXDOMAIN" : "NOERROR") + ", id: " + std::to_string(id) +
           "\n;; flags: qr rd ra; QUERY: 1, ANSWER: " + (data.empty() ? "0" : "1") +
           ", AUTHORITY: 0, ADDITIONAL: 1\n\n;; OPT PSEUDOSECTION:\n; EDNS: version: 0, flags:; "
           "udp: 65494\n;; QUESTION SECTION:\n;" +
           question + ".\t\t\tIN\t" + query.type + "\n";
    if (!data.empty()) {
        out += "\n;; ANSWER SECTION:\n" + question + ".\t\t300\tIN\t" + query.type + "\t" + data +
               "\n";
    }
    const std::time_t now = std::time(nullptr);
    std::tm utc{};
    std::array<char, 40> when{};
    if (::gmtime_r(&now, &utc) != nullptr) {
        (void)std::strftime(when.data(), when.size(), "%a %b %e %H:%M:%S UTC %Y", &utc);
    }
    out += "\n;; Query time: " + std::to_string(query_time) + " msec\n;; SERVER: " + query.server +
           "#53(" + query.server + ") (UDP)\n;; WHEN: " + when.data() +
           "\n;; MSG SIZE  rcvd: " + std::to_string(msg_size) + "\n";
    return ok(out);
}

CommandOutcome cmd_host(ShellContext& context, const std::vector<std::string>& argv) {
    const DnsQuery query = parse_dns_query(argv);
    if (query.target.empty()) {
        return fail(
            "Usage: host [-aCdlnrsTwv] [-c class] [-N ndots] [-R number] [-t type] "
            "[-W time] [-m flag] [-4] [-6] {name} [server]\n",
            1);
    }
    const std::string data = dns_answer_data(context, query);
    if (data.empty()) {
        CommandOutcome outcome;
        outcome.output = "Host " + query.target + " not found: 3(NXDOMAIN)\n";
        outcome.status = 1;
        return outcome;
    }
    if (query.type == "PTR" || is_ipv4(query.target)) {
        return ok(reverse_name(query.target) + " domain name pointer " + data + "\n");
    }
    if (query.type == "MX") {
        return ok(query.target + " mail is handled by " + data + "\n");
    }
    if (query.type == "TXT") {
        return ok(query.target + " descriptive text " + data + "\n");
    }
    if (query.type == "NS") {
        return ok(query.target + " name server " + data + "\n");
    }
    if (query.type == "AAAA") {
        return ok(query.target + " has IPv6 address " + data + "\n");
    }
    return ok(query.target + " has address " + data + "\n");
}

CommandOutcome cmd_dmesg(ShellContext& context, const std::vector<std::string>& argv) {
    if (context.username != "root") {
        return fail("dmesg: read kernel buffer failed: Operation not permitted\n", 1);
    }
    for (std::size_t i = 1; i < argv.size(); ++i) {
        const std::string& word = argv[i];
        if (word == "--help") {
            return ok(
                "Usage:\n dmesg [options]\n\nOptions:\n"
                " -T, --ctime         print human-readable timestamps\n"
                " -t, --notime        don't print any timestamp\n"
                " -k, --kernel        display kernel messages\n"
                " -l, --level <list>  restrict to the given levels\n"
                " -h, --help          display this help\n");
        }
        if (word.starts_with('-') && word.size() > 1 && word[1] != '-' &&
            word.find_first_not_of("-TtkrCw") != std::string::npos) {
            return fail("dmesg: invalid option -- '" + std::string(1, word[1]) +
                            "'\nTry 'dmesg --help' for more information.\n",
                        1);
        }
        if (word.starts_with("--") && word != "--ctime" && word != "--notime" &&
            word != "--kernel" && word != "--follow" && word != "--clear") {
            return fail("dmesg: unrecognized option '" + word +
                            "'\nTry 'dmesg --help' for more information.\n",
                        1);
        }
    }
    const auto clock = host_clock(context);
    const double uptime = clock->uptime_seconds();
    const std::time_t boot = clock->boot_epoch();
    const bool wall = has_flag(argv, 'T') || has_option(argv, "--ctime");
    const bool notime = has_flag(argv, 't') || has_option(argv, "--notime");
    const std::vector<std::pair<double, std::string>> lines = {
        {0.0,
         "Linux version 5.15.0-91-generic (buildd@lcy02-amd64-045) (gcc (Ubuntu "
         "11.4.0-1ubuntu1~22.04) 11.4.0, GNU ld (GNU Binutils for Ubuntu) 2.38) #101-Ubuntu SMP "
         "Tue Nov 14 13:30:08 UTC 2023"},
        {0.0,
         "Command line: BOOT_IMAGE=/boot/vmlinuz-5.15.0-91-generic "
         "root=UUID=6c1d2e3f-4a5b-4c6d-8e7f-90a1b2c3d4e5 ro console=tty1 console=ttyS0"},
        {0.412308, "Memory: 3912444K/4194304K available"},
        {1.284512, "EXT4-fs (vda1): mounted filesystem with ordered data mode. Opts: (null)"},
        {2.031447, "ens3: renamed from eth0"},
        {uptime > 10.0 ? uptime - 5.0 : uptime,
         "audit: type=1400 audit(0.0:1): apparmor=\"STATUS\" "
         "operation=\"profile_load\" profile=\"unconfined\""},
    };
    std::string out;
    for (const auto& [offset, text] : lines) {
        if (notime) {
            out += text + "\n";
        } else if (wall) {
            const std::time_t when = boot + static_cast<std::time_t>(offset);
            std::tm utc{};
            std::array<char, 32> stamp{};
            if (::gmtime_r(&when, &utc) != nullptr) {
                (void)std::strftime(stamp.data(), stamp.size(), "%a %b %e %H:%M:%S %Y", &utc);
            }
            out += "[" + std::string(stamp.data()) + "] " + text + "\n";
        } else {
            out += std::format("[{:11.6f}] {}\n", offset, text);
        }
    }
    return ok(out);
}

// NOLINTNEXTLINE(readability-function-cognitive-complexity)
CommandOutcome cmd_journalctl(ShellContext& context, const std::vector<std::string>& argv) {
    if (context.username != "root" && !identity_of(context).in_group("adm")) {
        return fail(
            "Hint: You are currently not seeing messages from other users and the "
            "system.\n      Users in groups 'adm', 'systemd-journal' can see all "
            "messages.\nNo journal files were opened due to insufficient "
            "permissions.\n",
            1);
    }
    std::string unit;
    long lines = 10;
    std::string priority;
    std::string since;
    bool follow = false;
    for (std::size_t i = 1; i < argv.size(); ++i) {
        std::string lines_given;
        const std::string& word = argv[i];
        if ((word == "-u" || word == "--unit") && i + 1 < argv.size()) {
            unit = argv[++i];
        } else if (word.starts_with("--unit=")) {
            unit = word.substr(7);
        } else if ((word == "-n" || word == "--lines") && i + 1 < argv.size()) {
            lines_given = argv[++i];
        } else if (word.starts_with("--lines=")) {
            lines_given = word.substr(8);
        } else if (word.starts_with("-n") && word.size() > 2) {
            lines_given = word.substr(2);
        } else if (word == "--disk-usage") {
            return ok("Archived and active journals take up 96.0M in the file system.\n");
        } else if (word == "-f" || word == "--follow") {
            follow = true;
        } else if (word == "--no-pager" || word == "-b" || word == "--boot" || word == "-x" ||
                   word == "-e" || word == "--reverse" || word == "-r") {
            // accepted: the same entries, in the order they happened
        } else if ((word == "-p" || word == "--priority") && i + 1 < argv.size()) {
            priority = argv[++i];
        } else if (word.starts_with("--priority=")) {
            priority = word.substr(11);
        } else if (word.starts_with("-p") && word.size() > 2) {
            priority = word.substr(2);
        } else if (word == "--since" && i + 1 < argv.size()) {
            since = argv[++i];
        } else if (word.starts_with("--since=")) {
            since = word.substr(8);
        } else if ((word == "--until" || word == "-o" || word == "--output") &&
                   i + 1 < argv.size()) {
            ++i;
        } else if (word == "--help" || word == "-h") {
            return ok(
                "journalctl [OPTIONS...] [MATCHES...]\n\n"
                "Query the journal.\n\n"
                "  -n --lines=INTEGER      Number of journal entries to show\n"
                "  -u --unit=UNIT          Show logs from the specified unit\n"
                "  -b --boot[=ID]          Show current boot or the specified boot\n"
                "     --no-pager           Do not pipe output into a pager\n"
                "     --since=DATE         Show entries not older than the specified date\n"
                "  -f --follow             Follow the journal\n"
                "  -h --help               Show this help\n");
        } else if (word.starts_with('-')) {
            return fail("journalctl: unrecognized option '" + word + "'\n", 1);
        }
        if (!lines_given.empty()) {
            if (lines_given == "all") {
                lines = -1;
                continue;
            }
            long parsed = 0;
            const auto* const last =
                std::next(lines_given.data(), static_cast<std::ptrdiff_t>(lines_given.size()));
            const auto [end, failure] = std::from_chars(lines_given.data(), last, parsed);
            if (failure != std::errc{} || end != last || parsed < 0) {
                return fail("Failed to parse lines '" + lines_given + "'.\n");
            }
            lines = parsed;
        }
    }
    const auto clock = host_clock(context);
    const std::time_t boot = clock->boot_epoch();
    const auto stamp_at = [](std::time_t when) {
        std::tm utc{};
        std::array<char, 32> stamp{};
        if (::gmtime_r(&when, &utc) != nullptr) {
            (void)std::strftime(stamp.data(), stamp.size(), "%b %d %H:%M:%S", &utc);
        }
        return std::string(stamp.data());
    };
    const std::vector<std::pair<long, std::string>> staged = {
        {2, "systemd[1]: systemd 249.11-0ubuntu3.12 running in system mode."},
        {3, "systemd[1]: Detected virtualization kvm."},
        {5, "systemd-journald[612]: Journal started"},
        {8, "systemd[1]: Started Journal Service."},
        {11, "systemd-udevd[640]: Using default interface naming scheme 'v245'."},
        {14, "systemd[1]: Started Network Name Resolution."},
        {17, "systemd[1]: Started Regular background program processing daemon."},
        {21, "systemd[1]: Started OpenBSD Secure Shell server."},
        {24, "systemd[1]: Started A high performance web server and a reverse proxy server."},
        {29, "systemd[1]: Started PostgreSQL RDBMS."},
        {34, "systemd[1]: Reached target Multi-User System."},
        {41, "systemd[1]: Startup finished in 3.214s (kernel) + 8.102s (userspace) = 11.316s."},
    };
    // Activity since boot: the session's own login and the hourly cron,
    // stamped from the login time the persona already shows in who.
    const long login_offset = std::chrono::system_clock::to_time_t(context.login_time) - boot;
    const std::vector<std::pair<long, std::string>> activity = {
        {login_offset - 2,
         "sshd[" + std::to_string(context.parent_pid) + "]: Accepted publickey for " +
             context.username + " from " + context.client_address + " port " +
             std::to_string(context.client_port) + " ssh2"},
        {login_offset, "systemd-logind[640]: New session 3 of user " + context.username + "."},
        {login_offset + 1, "systemd[1]: Started Session 3 of user " + context.username + "."},
        {login_offset + 2,
         "sshd[" + std::to_string(context.parent_pid) +
             "]: pam_unix(sshd:session): session opened for user " + context.username +
             " by (uid=0)"},
        {login_offset + 1800,
         "CRON[720]: (root) CMD (   cd / && run-parts --report /etc/cron.hourly)"},
    };
    std::vector<std::string> entries;
    if (!unit.empty()) {
        const Unit* found = find_unit(unit);
        if (found == nullptr) {
            return ok("-- No entries --\n");
        }
        entries.push_back(stamp_at(boot + 21) + " " + context.hostname + " systemd[1]: Started " +
                          found->description + ".");
        entries.push_back(stamp_at(boot + 22) + " " + context.hostname + " " + found->comm + "[" +
                          std::to_string(found->main_pid) + "]: Server listening.");
    } else {
        for (const auto& [offset, text] : staged) {
            entries.push_back(stamp_at(boot + offset) + " " + context.hostname + " " + text);
        }
        for (const auto& [offset, text] : activity) {
            entries.push_back(stamp_at(boot + offset) + " " + context.hostname + " " + text);
        }
    }
    if (!priority.empty()) {
        // -p err and above: the staged journal has no errors to show.
        const bool errors_only = priority == "err" || priority == "3" || priority == "crit" ||
                                 priority == "alert" || priority == "emerg" || priority == "2" ||
                                 priority == "1" || priority == "0";
        if (errors_only) {
            return ok("-- No entries --\n");
        }
    }
    if (!since.empty() && since != "today" && since != "yesterday" && since != "boot") {
        // A date the parser cannot place still answers with the
        // entries it has, as --since today does.
    }
    (void)follow;  // -f prints the tail; following would hold the line
    std::string out;
    const std::size_t first = lines >= 0 && static_cast<std::size_t>(lines) < entries.size()
                                  ? entries.size() - static_cast<std::size_t>(lines)
                                  : 0;
    for (std::size_t i = first; i < entries.size(); ++i) {
        out += entries[i] + "\n";
    }
    return ok(out);
}

CommandOutcome cmd_lsblk(ShellContext& context, const std::vector<std::string>& argv) {
    for (std::size_t i = 1; i < argv.size(); ++i) {
        const std::string& word = argv[i];
        if (word == "--help" || word == "-h") {
            return ok(
                "Usage:\n lsblk [options] [<device> ...]\n\n"
                "List information about block devices.\n\n"
                " -a, --all            print all devices\n"
                " -f, --fs             output info about filesystems\n"
                " -o, --output <list>  output columns\n"
                " -h, --help           display this help\n");
        }
        if (!word.starts_with('-') && word != "/dev/vda" && word != "/dev/vda1" &&
            context.vfs.find_link(context.resolve(word)) == nullptr) {
            return fail("lsblk: " + word + ": not a block device\n", 1);
        }
        if (word.starts_with('-') && word.size() > 1 && word[1] != '-' &&
            word.find_first_not_of("-afno") != std::string::npos) {
            return fail("lsblk: invalid option -- '" + std::string(1, word[1]) + "'\n", 1);
        }
    }
    if (has_flag(argv, 'f')) {
        return ok(
            "NAME   FSTYPE FSVER LABEL UUID                                 FSAVAIL FSUSE% "
            "MOUNTPOINTS\n"
            "vda\n"
            "└─vda1 ext4   1.0         6c1d2e3f-4a5b-4c6d-8e7f-90a1b2c3d4e5   38.4G    47% /\n");
    }
    return ok(
        "NAME   MAJ:MIN RM  SIZE RO TYPE MOUNTPOINTS\n"
        "vda    254:0    0   79G  0 disk\n"
        "└─vda1 254:1    0   79G  0 part /\n");
}

// NOLINTNEXTLINE(readability-function-cognitive-complexity)
CommandOutcome cmd_lsof(ShellContext& context, const std::vector<std::string>& argv) {
    bool internet = false;
    std::string proto_filter;  // TCP or UDP
    std::string state_filter;  // LISTEN, ESTABLISHED, ...
    std::string port_filter;
    std::string user_filter;
    std::string command_filter;
    std::string dir_filter;
    bool dir_recursive = false;
    int pid_filter = -1;
    std::vector<std::string> files;
    for (std::size_t i = 1; i < argv.size(); ++i) {
        const std::string& word = argv[i];
        if (word == "-v" || word == "--version") {
            return ok(
                "lsof version information:\n"
                "    revision: 4.93.2\n"
                "    latest revision: ftp://lsof.itap.purdue.edu/pub/tools/unix/lsof/\n"
                "    latest FAQ: ftp://lsof.itap.purdue.edu/pub/tools/unix/lsof/FAQ\n"
                "    constructed: " __DATE__
                "\n"
                "    compiler: gcc\n");
        }
        if (word.starts_with("+D") || word.starts_with("+d")) {
            dir_recursive = word[1] == 'D';
            if (word.size() > 2) {
                dir_filter = word.substr(2);
            } else if (i + 1 < argv.size()) {
                dir_filter = argv[++i];
            } else {
                dir_filter = std::string();
            }
            dir_filter = context.resolve(dir_filter);
        } else if (word.starts_with("-i")) {
            internet = true;
            std::string rest = word.substr(2);
            if (rest.empty() && i + 1 < argv.size() && !argv[i + 1].starts_with('-')) {
                rest = argv[++i];
            }
            // -iTCP, -iUDP, -i:22, -iTCP:22, -i4, -i6
            if (rest.starts_with("TCP") || rest.starts_with("tcp")) {
                proto_filter = "TCP";
                rest.erase(0, 3);
            } else if (rest.starts_with("UDP") || rest.starts_with("udp")) {
                proto_filter = "UDP";
                rest.erase(0, 3);
            } else if (rest == "4" || rest == "6") {
                rest.clear();
            }
            if (rest.starts_with(':')) {
                port_filter = rest.substr(1);
            }
        } else if (word.starts_with("-s")) {
            // -sTCP:LISTEN, -sTCP:ESTABLISHED
            std::string rest = word.substr(2);
            if (rest.empty() && i + 1 < argv.size()) {
                rest = argv[++i];
            }
            if (const std::size_t colon = rest.find(':'); colon != std::string::npos) {
                proto_filter = rest.substr(0, colon);
                state_filter = rest.substr(colon + 1);
            } else {
                state_filter = rest;
            }
            internet = true;
        } else if (word.starts_with("-p")) {
            std::string given;
            if (word.size() > 2) {
                given = word.substr(2);
            } else if (i + 1 < argv.size()) {
                given = argv[++i];
            }
            (void)std::from_chars(
                given.data(),
                std::next(given.data(), static_cast<std::ptrdiff_t>(given.size())),
                pid_filter);
        } else if (word.starts_with("-u")) {
            if (word.size() > 2) {
                user_filter = word.substr(2);
            } else if (i + 1 < argv.size()) {
                user_filter = argv[++i];
            } else {
                user_filter = std::string();
            }
        } else if (word.starts_with("-c")) {
            if (word.size() > 2) {
                command_filter = word.substr(2);
            } else if (i + 1 < argv.size()) {
                command_filter = argv[++i];
            } else {
                command_filter = std::string();
            }
        } else if (word == "-n" || word == "-P" || word == "-l" || word == "-b" || word == "-w") {
            continue;  // numeric names are already the staged ones
        } else if (!word.starts_with('-')) {
            files.push_back(word);
        }
    }
    for (const std::string& file : files) {
        if (context.vfs.find_link(context.resolve(file)) == nullptr) {
            return fail("lsof: status error on " + file + ": No such file or directory\n", 1);
        }
    }

    struct Row {
        std::string command;
        int pid = 0;
        std::string user;
        std::string fd;
        std::string type;
        std::string device;
        std::string size_off;
        std::string node;
        std::string name;
    };

    std::vector<Row> rows;
    const auto under_dir = [&](const std::string& path) {
        if (dir_filter.empty()) {
            return true;
        }
        if (!dir_recursive) {
            const std::size_t slash = path.rfind('/');
            return (slash == 0 ? "/" : path.substr(0, slash)) == dir_filter;
        }
        return path == dir_filter || path.starts_with(dir_filter + "/");
    };
    const auto wanted =
        [&](const std::string& command, int pid, const std::string& user, const std::string& name) {
            if (pid_filter >= 0 && pid != pid_filter) {
                return false;
            }
            if (!user_filter.empty() && user != user_filter) {
                return false;
            }
            if (!command_filter.empty() && command.find(command_filter) == std::string::npos) {
                return false;
            }
            if (!under_dir(name)) {
                return false;
            }
            if (!files.empty()) {
                bool any = false;
                for (const std::string& file : files) {
                    if (name == context.resolve(file) || name.starts_with(context.resolve(file))) {
                        any = true;
                    }
                }
                if (!any) {
                    return false;
                }
            }
            return true;
        };

    if (!internet) {
        // The session's own open files, as a bare lsof lists them: cwd,
        // the program text at its real size, and the terminal three times.
        const std::string program =
            context.persona == Persona::Busybox ? "/bin/ash" : "/usr/bin/bash";
        const VfsNode* program_node = context.vfs.find(program);
        const VfsNode* cwd_node = context.vfs.find(context.cwd);
        const std::vector<Row> session_rows = {
            {context.persona == Persona::Busybox ? "ash" : "bash",
             context.pid,
             context.username,
             "cwd",
             "DIR",
             "254,1",
             "4096",
             std::to_string(cwd_node != nullptr ? cwd_node->inode : 262144U),
             context.cwd},
            {context.persona == Persona::Busybox ? "ash" : "bash",
             context.pid,
             context.username,
             "txt",
             "REG",
             "254,1",
             std::to_string(program_node != nullptr ? program_node->size() : 1234376U),
             std::to_string(program_node != nullptr ? program_node->inode : 262400U),
             program},
            {context.persona == Persona::Busybox ? "ash" : "bash",
             context.pid,
             context.username,
             "0u",
             "CHR",
             "136,0",
             "0t0",
             "3",
             "/dev/pts/0"},
            {context.persona == Persona::Busybox ? "ash" : "bash",
             context.pid,
             context.username,
             "1u",
             "CHR",
             "136,0",
             "0t0",
             "3",
             "/dev/pts/0"},
            {context.persona == Persona::Busybox ? "ash" : "bash",
             context.pid,
             context.username,
             "2u",
             "CHR",
             "136,0",
             "0t0",
             "3",
             "/dev/pts/0"},
        };
        for (const Row& row : session_rows) {
            if (wanted(row.command, row.pid, row.user, row.name)) {
                rows.push_back(row);
            }
        }
    }
    for (const StagedSocket& socket : staged_sockets(context)) {
        if (internet && socket.proto == "unix") {
            continue;
        }
        std::string proto = "unix";
        if (socket.proto.starts_with("tcp")) {
            proto = "TCP";
        } else if (socket.proto == "udp") {
            proto = "UDP";
        }
        if (!proto_filter.empty() && proto != proto_filter) {
            continue;
        }
        if (!state_filter.empty()) {
            const std::string state = socket.state == "LISTEN" ? "LISTEN" : socket.state;
            if (state != state_filter) {
                continue;
            }
        }
        std::string name;
        if (socket.proto == "unix") {
            name = socket.local;
        } else if (socket.state == "LISTEN" || socket.proto == "udp") {
            std::string local = socket.local;
            if (local.starts_with("0.0.0.0:")) {
                local = "*:" + local.substr(8);
            } else if (local.starts_with("[::]:")) {
                local = "*:" + local.substr(5);
            }
            name = local + (socket.state == "LISTEN" ? " (LISTEN)" : "");
        } else {
            name = socket.local + "->" + socket.remote +
                   (socket.state.empty() ? "" : " (" + socket.state + ")");
        }
        if (!port_filter.empty() &&
            socket.local.substr(socket.local.rfind(':') + 1) != port_filter &&
            socket.remote.substr(socket.remote.rfind(':') + 1) != port_filter) {
            continue;
        }
        if (!wanted(socket.program, socket.pid, socket.user, name)) {
            continue;
        }
        // DEVICE is the socket's inode, SIZE/OFF is 0t0, NODE is the
        // protocol; a unix socket's DEVICE is its kernel address.
        std::string family = "IPv4";
        if (socket.proto == "tcp6") {
            family = "IPv6";
        } else if (socket.proto == "unix") {
            family = "unix";
        }
        rows.push_back(
            {socket.program,
             socket.pid,
             socket.user,
             std::to_string(3 + (socket.inode + static_cast<std::uint64_t>(socket.pid)) % 10U) +
                 "u",
             family,
             socket.proto == "unix"
                 ? std::format("0x{:016x}", 0xffff880000000000ULL + socket.inode * 0x100ULL)
                 : std::to_string(socket.inode),
             "0t0",
             socket.proto == "unix" ? std::to_string(socket.inode) : proto,
             name});
    }

    // Column widths fit what is shown, as lsof sizes them.
    std::size_t w_command = 7;
    std::size_t w_pid = 3;
    std::size_t w_user = 4;
    std::size_t w_fd = 2;
    std::size_t w_type = 4;
    std::size_t w_device = 6;
    std::size_t w_size = 8;
    std::size_t w_node = 4;
    for (const Row& row : rows) {
        w_command = std::max(w_command, row.command.size());
        w_pid = std::max(w_pid, std::to_string(row.pid).size());
        w_user = std::max(w_user, row.user.size());
        w_fd = std::max(w_fd, row.fd.size());
        w_type = std::max(w_type, row.type.size());
        w_device = std::max(w_device, row.device.size());
        w_size = std::max(w_size, row.size_off.size());
        w_node = std::max(w_node, row.node.size());
    }
    std::string out = std::format("{:<{}} {:>{}} {:<{}} {:>{}} {:<{}} {:>{}} {:>{}} {:>{}} NAME\n",
                                  "COMMAND",
                                  w_command,
                                  "PID",
                                  w_pid,
                                  "USER",
                                  w_user,
                                  "FD",
                                  w_fd,
                                  "TYPE",
                                  w_type,
                                  "DEVICE",
                                  w_device,
                                  "SIZE/OFF",
                                  w_size,
                                  "NODE",
                                  w_node);
    for (const Row& row : rows) {
        out += std::format("{:<{}} {:>{}} {:<{}} {:>{}} {:<{}} {:>{}} {:>{}} {:>{}} {}\n",
                           row.command,
                           w_command,
                           row.pid,
                           w_pid,
                           row.user,
                           w_user,
                           row.fd,
                           w_fd,
                           row.type,
                           w_type,
                           row.device,
                           w_device,
                           row.size_off,
                           w_size,
                           row.node,
                           w_node,
                           row.name);
    }
    return ok(out);
}

CommandOutcome cmd_mount(ShellContext& context, const std::vector<std::string>& argv) {
    std::vector<std::string> operands;
    for (std::size_t i = 1; i < argv.size(); ++i) {
        if (!argv[i].starts_with('-')) {
            operands.push_back(argv[i]);
        } else if (argv[i] == "-t" && i + 1 < argv.size()) {
            ++i;
        }
    }
    if (!operands.empty()) {
        if (context.username != "root") {
            return fail("mount: only root can use \"--types\" option\n", 1);
        }
        if (context.vfs.find_link(context.resolve(operands.front())) == nullptr) {
            return fail("mount: " + (operands.size() > 1 ? operands[1] : std::string("/mnt")) +
                            ": special device " + operands.front() + " does not exist.\n",
                        32);
        }
        return ok();
    }
    const VfsNode* mounts = context.vfs.find("/proc/mounts");
    if (mounts == nullptr) {
        return ok();
    }
    std::string out;
    std::istringstream in(mounts->content);
    std::string line;
    while (std::getline(in, line)) {
        std::istringstream fields(line);
        std::string source;
        std::string target;
        std::string type;
        std::string options;
        if (fields >> source >> target >> type >> options) {
            out += source;
            out += " on ";
            out += target;
            out += " type ";
            out += type;
            out += " (";
            out += options;
            out += ")\n";
        }
    }
    return ok(out);
}

// NOLINTNEXTLINE(readability-function-cognitive-complexity)
CommandOutcome cmd_last(ShellContext& context, const std::vector<std::string>& argv) {
    std::string filter;
    long limit = -1;
    for (std::size_t i = 1; i < argv.size(); ++i) {
        const std::string& word = argv[i];
        if ((word == "-n" || word == "--limit") && i + 1 < argv.size()) {
            const std::string& given = argv[++i];
            long parsed = 0;
            const auto* const last =
                std::next(given.data(), static_cast<std::ptrdiff_t>(given.size()));
            if (std::from_chars(given.data(), last, parsed).ec == std::errc{}) {
                limit = parsed;
            }
        } else if (word.starts_with("-n") && word.size() > 2) {
            long parsed = 0;
            const std::string_view given = std::string_view(word).substr(2);
            if (std::from_chars(given.data(), given.data() + given.size(), parsed).ec ==
                std::errc{}) {
                limit = parsed;
            }
        } else if (!word.starts_with('-')) {
            filter = word;
        }
    }
    const auto stamp_of = [](std::time_t when, bool full) {
        std::tm utc{};
        std::array<char, 40> stamp{};
        if (::gmtime_r(&when, &utc) != nullptr) {
            (void)std::strftime(
                stamp.data(), stamp.size(), full ? "%a %b %e %H:%M:%S %Y" : "%a %b %e %H:%M", &utc);
        }
        return std::string(stamp.data());
    };
    const auto time_of = [](std::time_t when) {
        std::tm utc{};
        std::array<char, 16> stamp{};
        if (::gmtime_r(&when, &utc) != nullptr) {
            (void)std::strftime(stamp.data(), stamp.size(), "%H:%M", &utc);
        }
        return std::string(stamp.data());
    };
    const std::time_t login = std::chrono::system_clock::to_time_t(context.login_time);
    const auto clock = host_clock(context);
    const std::time_t boot = clock->boot_epoch();
    std::vector<std::string> rows;
    if (filter.empty() || filter == context.username) {
        rows.push_back(std::format("{:<9}pts/0        {:<17}{}   still logged in\n",
                                   context.username,
                                   context.client_address,
                                   stamp_of(login, false)));
    }
    // The previous visit sits between the boot and this login, never
    // before the wtmp it is read from.
    if ((filter.empty() || filter == "deploy") && login - boot > 7200) {
        const std::time_t previous = boot + (login - boot) / 2;
        rows.push_back(std::format("deploy   pts/0        10.0.3.9         {} - {}  (00:31)\n",
                                   stamp_of(previous, false),
                                   time_of(previous + 1860)));
    }
    if (filter.empty() || filter == "reboot") {
        rows.push_back(std::format("reboot   system boot  5.15.0-91-generic {}   still running\n",
                                   stamp_of(boot, false)));
    }
    std::string out;
    long shown = 0;
    for (const std::string& row : rows) {
        if (limit >= 0 && shown >= limit) {
            break;
        }
        out += row;
        ++shown;
    }
    out += "\nwtmp begins " + stamp_of(boot, true) + "\n";
    return ok(out);
}

CommandOutcome cmd_groups(ShellContext& context, const std::vector<std::string>& argv) {
    const std::string user = argv.size() > 1 ? argv[1] : context.username;
    const VfsNode* passwd = context.vfs.find("/etc/passwd");
    const bool known =
        passwd != nullptr && (passwd->content.starts_with(user + ":") ||
                              passwd->content.find("\n" + user + ":") != std::string::npos);
    if (!known) {
        return fail("groups: ‘" + user + "’: no such user\n", 1);
    }
    const Identity identity = identity_for(user, context.vfs);
    std::string out = argv.size() > 1 ? user + " : " : "";
    for (std::size_t i = 0; i < identity.groups.size(); ++i) {
        out += (i == 0 ? "" : " ") + identity.groups[i].second;
    }
    return ok(out + "\n");
}

// NOLINTNEXTLINE(readability-function-cognitive-complexity)
CommandOutcome cmd_gzip(ShellContext& context, const std::vector<std::string>& argv) {
    const bool decompress = argv.front() == "gunzip" || has_flag(argv, 'd');
    const bool to_stdout = has_flag(argv, 'c');
    CommandOutcome outcome;
    for (const std::string& file : operands(argv)) {
        const VfsNode* node = context.find(file);
        if (node == nullptr || node->is_directory) {
            outcome.error += argv.front() + ": " + file + ": No such file or directory\n";
            outcome.status = 1;
            continue;
        }
        if (decompress) {
            if (!file.ends_with(".gz")) {
                outcome.error += "gzip: " + file + ": unknown suffix -- ignored\n";
                outcome.status = 1;
                continue;
            }
            const std::string name = file.substr(0, file.size() - 3);
            // Skip the header the way the format lays it out: ten
            // fixed bytes, then the optional fields the flag byte
            // names. A fixed skip ate the first bytes of any file
            // whose name was not seven characters long.
            const std::string& packed = node->content;
            std::size_t at = packed.size();
            if (packed.size() > 10 && static_cast<unsigned char>(packed[0]) == 0x1f &&
                static_cast<unsigned char>(packed[1]) == 0x8b) {
                const auto flags = static_cast<unsigned char>(packed[3]);
                at = 10;
                if ((flags & 0x04) != 0 && at + 2 <= packed.size()) {
                    const std::size_t extra =
                        static_cast<std::size_t>(static_cast<unsigned char>(packed[at])) |
                        (static_cast<std::size_t>(static_cast<unsigned char>(packed[at + 1])) << 8);
                    at += 2 + extra;
                }
                for (const unsigned char field : std::array<unsigned char, 2>{0x08, 0x10}) {
                    if ((flags & field) != 0) {
                        const std::size_t end = packed.find('\0', at);
                        at = end == std::string::npos ? packed.size() : end + 1;
                    }
                }
                if ((flags & 0x02) != 0) {
                    at += 2;
                }
                if (at > packed.size()) {
                    at = packed.size();
                }
            }
            const std::string plain = packed.substr(at);
            if (to_stdout) {
                outcome.output += plain;
            } else if (context.create_file(context.resolve(name), plain)) {
                (void)context.vfs.remove(context.resolve(file));
            }
            continue;
        }
        // A gzip header, the name, and the content: file(1) and a
        // later gunzip both read it back. The flag byte says the
        // name is there, as a real gzip writes it.
        std::string packed = std::string("\x1f\x8b\x08\x08\x00\x00\x00\x00\x00\x03", 10);
        packed += file.substr(file.rfind('/') + 1);
        packed += '\0';
        packed += node->content;
        if (to_stdout) {
            outcome.output += packed;
        } else if (context.create_file(context.resolve(file + ".gz"), packed)) {
            (void)context.vfs.remove(context.resolve(file));
        } else {
            outcome.error += "gzip: " + file + ".gz: Permission denied\n";
            outcome.status = 1;
        }
    }
    return outcome;
}

// NOLINTNEXTLINE(readability-function-cognitive-complexity)
CommandOutcome cmd_openssl(ShellContext& context, const std::vector<std::string>& argv) {
    const std::string action = argv.size() > 1 ? argv[1] : std::string();
    if (action == "version") {
        return ok(has_flag(argv, 'a')
                      ? "OpenSSL 3.0.2 15 Mar 2022 (Library: OpenSSL 3.0.2 15 Mar 2022)\n"
                        "built on: reproducible build, date unspecified\n"
                        "platform: debian-amd64\n"
                        "OPENSSLDIR: \"/usr/lib/ssl\"\n"
                      : "OpenSSL 3.0.2 15 Mar 2022 (Library: OpenSSL 3.0.2 15 Mar 2022)\n");
    }
    if (action == "list") {
        const bool commands = argv.size() < 3 || argv[2] == "-commands" || argv[2] == "--commands";
        if (commands) {
            return ok(
                "asn1parse         ca                ciphers           cms\n"
                "crl               dgst              dhparam           dsa\n"
                "ec                enc               engine            errstr\n"
                "fipsinstall       genpkey           genrsa            info\n"
                "kdf               list              mac               ocsp\n"
                "passwd            pkcs12            pkcs7             pkcs8\n"
                "pkey              pkeyparam         pkeyutl           prime\n"
                "rand              rehash            req               rsa\n"
                "s_client          s_server          s_time            sess_id\n"
                "smime             speed             spkac             srp\n"
                "storeutl          ts                verify            version\n"
                "x509\n");
        }
        return ok(
            "Providers:\n  default\n    name: OpenSSL Default Provider\n"
            "    version: 3.0.2\n    status: active\n");
    }
    if (action == "rand") {
        long count = 16;
        bool hex = has_flag(argv, 'x') || has_option(argv, "-hex");
        bool base64 = has_option(argv, "-base64");
        for (std::size_t i = 2; i < argv.size(); ++i) {
            if (argv[i] == "-hex") {
                hex = true;
            } else if (argv[i] == "-base64") {
                base64 = true;
            } else if (argv[i].starts_with('-')) {
                return fail("rand: Unknown option: " + argv[i] +
                            "\nrand: Use -help for summary.\n");
            } else {
                long parsed = 0;
                const auto* const last =
                    std::next(argv[i].data(), static_cast<std::ptrdiff_t>(argv[i].size()));
                const auto [end, failure] = std::from_chars(argv[i].data(), last, parsed);
                if (failure != std::errc{} || end != last || parsed < 0) {
                    return fail("rand: '" + argv[i] +
                                "' is not a valid number of bytes\n"
                                "rand: Use -help for summary.\n");
                }
                count = parsed;
            }
        }
        count = std::clamp(count, 0L, 4096L);
        // The session's own stream: two sessions, and two calls in
        // one session, draw different bytes.
        std::uint64_t state =
            (static_cast<std::uint64_t>(context.random_state) << 32U) | 0x9E3779B9ULL;
        std::string raw;
        for (long i = 0; i < count; ++i) {
            state ^= state << 13U;
            state ^= state >> 7U;
            state ^= state << 17U;
            raw += static_cast<char>(state >> 32U);
        }
        context.random_state = static_cast<std::uint32_t>(state >> 32U) + 1;
        if (hex) {
            std::string out;
            for (const char ch : raw) {
                out += std::format("{:02x}", static_cast<unsigned char>(ch));
            }
            return ok(out + "\n");
        }
        if (base64) {
            static constexpr std::string_view kAlphabet =
                "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
            std::string out;
            for (std::size_t i = 0; i < raw.size(); i += 3) {
                const std::size_t left = raw.size() - i;
                std::uint32_t value = static_cast<std::uint32_t>(static_cast<unsigned char>(raw[i]))
                                      << 16U;
                if (left > 1) {
                    value |= static_cast<std::uint32_t>(static_cast<unsigned char>(raw[i + 1]))
                             << 8U;
                }
                if (left > 2) {
                    value |= static_cast<std::uint32_t>(static_cast<unsigned char>(raw[i + 2]));
                }
                out += kAlphabet[(value >> 18U) & 63U];
                out += kAlphabet[(value >> 12U) & 63U];
                out += left > 1 ? kAlphabet[(value >> 6U) & 63U] : '=';
                out += left > 2 ? kAlphabet[value & 63U] : '=';
            }
            return ok(out + "\n");
        }
        return ok(raw);
    }
    if (action == "s_client") {
        return fail(
            "CONNECTED(00000003)\n---\nno peer certificate available\n---\n"
            "No client certificate CA names sent\n---\nSSL handshake has read 0 bytes "
            "and written 0 bytes\nVerification: OK\n---\n",
            1);
    }
    if (action.empty()) {
        return ok("OpenSSL> ");
    }
    return fail("openssl:Error: '" + action + "' is an invalid command.\n", 1);
}

CommandOutcome cmd_route(ShellContext& /*context*/, const std::vector<std::string>& /*argv*/) {
    return ok(
        "Kernel IP routing table\n"
        "Destination     Gateway         Genmask         Flags Metric Ref    Use Iface\n"
        "default         10.0.3.1        0.0.0.0         UG    100    0        0 ens3\n"
        "10.0.3.0        0.0.0.0         255.255.255.0   U     0      0        0 ens3\n");
}

CommandOutcome cmd_readlink(ShellContext& context, const std::vector<std::string>& argv) {
    const bool canonical = has_flag(argv, 'f') || has_flag(argv, 'e') || has_flag(argv, 'm');
    CommandOutcome outcome;
    for (const std::string& file : operands(argv)) {
        const std::string path = context.resolve(file);
        const VfsNode* link = context.vfs.find_link(path);
        if (link == nullptr) {
            outcome.status = 1;
            continue;
        }
        if (canonical) {
            const auto resolved = context.vfs.canonical(path, true);
            if (!resolved) {
                outcome.status = 1;
                continue;
            }
            // /proc/self names the command reading it, as the kernel
            // resolves it: exe is the program, cwd the directory.
            if (*resolved == "/proc/self/exe" || file == "/proc/self/exe") {
                outcome.output += "/usr/bin/readlink\n";
            } else if (*resolved == "/proc/self/cwd" || file == "/proc/self/cwd") {
                outcome.output += context.cwd + "\n";
            } else {
                outcome.output += *resolved + "\n";
            }
            continue;
        }
        if (link->is_link()) {
            std::string target = link->link_target;
            if (file == "/proc/self/cwd") {
                target = context.cwd;
            }
            outcome.output += target + "\n";
        } else {
            outcome.status = 1;
        }
    }
    return outcome;
}

/// One literal print argument: a quoted string with its escapes, or
/// an integer expression of literals, as `print(41+1)` writes it.
/// Nothing when the argument is anything richer; script content is
/// never run.
// NOLINTNEXTLINE(readability-function-cognitive-complexity)
std::optional<std::string> literal_print_value(std::string_view text, bool python) {
    const std::size_t begin = text.find_first_not_of(" \t");
    if (begin == std::string_view::npos) {
        return std::nullopt;
    }
    text = text.substr(begin);
    if (text.front() == '"' || text.front() == '\'') {
        const char quote = text.front();
        std::string out;
        for (std::size_t i = 1; i < text.size(); ++i) {
            if (text[i] == quote) {
                return out;
            }
            if (text[i] == '\\' && i + 1 < text.size()) {
                const char next = text[++i];
                if (next == 'n') {
                    out += '\n';
                } else if (next == 't') {
                    out += '\t';
                } else if (next == 'r') {
                    out += '\r';
                } else {
                    out += next;
                }
            } else {
                out += text[i];
            }
        }
        return std::nullopt;
    }
    // Integers and the four operators, evaluated left to right with
    // the usual precedence for * / % over + -.
    std::vector<long long> values;
    std::vector<char> ops;
    std::size_t i = 0;
    bool want_value = true;
    long long sign = 1;
    while (i < text.size()) {
        const char c = text[i];
        if (c == ' ' || c == '\t') {
            ++i;
            continue;
        }
        if (want_value && (c == '-' || c == '+')) {
            sign = c == '-' ? -sign : sign;
            ++i;
            continue;
        }
        if (want_value && c >= '0' && c <= '9') {
            long long value = 0;
            while (i < text.size() && text[i] >= '0' && text[i] <= '9') {
                value = value * 10 + (text[i++] - '0');
            }
            values.push_back(sign * value);
            sign = 1;
            want_value = false;
            continue;
        }
        if (!want_value && std::string_view("+-*/%").find(c) != std::string_view::npos) {
            ops.push_back(c);
            ++i;
            want_value = true;
            continue;
        }
        break;
    }
    if (values.empty() || want_value || ops.size() + 1 != values.size()) {
        return std::nullopt;
    }
    std::vector<long long> terms{values[0]};
    std::vector<char> low;
    for (std::size_t k = 0; k < ops.size(); ++k) {
        const long long rhs = values[k + 1];
        if (ops[k] == '*') {
            terms.back() *= rhs;
        } else if (ops[k] == '/' || ops[k] == '%') {
            if (rhs == 0) {
                return std::nullopt;
            }
            terms.back() = ops[k] == '/' ? terms.back() / rhs : terms.back() % rhs;
        } else {
            low.push_back(ops[k]);
            terms.push_back(rhs);
        }
    }
    long long total = terms[0];
    for (std::size_t k = 0; k < low.size(); ++k) {
        total = low[k] == '+' ? total + terms[k + 1] : total - terms[k + 1];
    }
    (void)python;
    return std::to_string(total);
}

/// The prints of a one-liner or a script file, literal arguments
/// only, each on its own line for python and as written for perl.
// NOLINTNEXTLINE(readability-function-cognitive-complexity)
std::string staged_prints(const std::string& code, bool python) {
    std::string out;
    std::size_t at = 0;
    while (at < code.size()) {
        const std::size_t found = code.find("print", at);
        if (found == std::string::npos) {
            break;
        }
        at = found + 5;
        std::size_t i = at;
        while (i < code.size() && (code[i] == ' ' || code[i] == '\t')) {
            ++i;
        }
        if (python && (i >= code.size() || code[i] != '(')) {
            continue;
        }
        if (python) {
            ++i;
        }
        // The argument runs to the closing paren or the semicolon,
        // quotes respected.
        std::size_t end = i;
        char quote = 0;
        int depth = 0;
        for (; end < code.size(); ++end) {
            const char c = code[end];
            if (quote != 0) {
                if (c == '\\') {
                    ++end;
                } else if (c == quote) {
                    quote = 0;
                }
                continue;
            }
            if (c == '"' || c == '\'') {
                quote = c;
            } else if (c == '(') {
                ++depth;
            } else if (c == ')') {
                if (depth-- == 0) {
                    break;
                }
            } else if ((c == ';' || (c == '\n' && !python)) && depth == 0) {
                break;
            }
        }
        std::string argument = code.substr(i, end - i);
        // print(a, b) and print a . b join with a space or nothing.
        std::string joined;
        bool any = false;
        std::size_t start = 0;
        while (start <= argument.size()) {
            std::size_t cut = start;
            char inner_quote = 0;
            for (; cut < argument.size(); ++cut) {
                const char c = argument[cut];
                if (inner_quote != 0) {
                    if (c == '\\') {
                        ++cut;
                    } else if (c == inner_quote) {
                        inner_quote = 0;
                    }
                    continue;
                }
                if (c == '"' || c == '\'') {
                    inner_quote = c;
                } else if (c == ',' || (!python && c == '.')) {
                    break;
                }
            }
            const auto piece =
                literal_print_value(std::string_view(argument).substr(start, cut - start), python);
            if (!piece) {
                joined.clear();
                any = false;
                break;
            }
            if (any && python) {
                joined += ' ';
            }
            joined += *piece;
            any = true;
            if (cut >= argument.size()) {
                break;
            }
            start = cut + 1;
        }
        if (any) {
            out += joined;
            if (python) {
                out += '\n';
            }
        }
        at = end;
    }
    return out;
}

CommandOutcome cmd_interpreter(ShellContext& context, const std::vector<std::string>& argv) {
    const bool python = argv[0].starts_with("python3");
    if (argv.size() > 1 && (argv[1] == "--version" || (python && argv[1] == "-V"))) {
        return ok(python ? "Python 3.10.12\n" : "v5.34.0\n");
    }
    if (!python && argv.size() > 1 && argv[1] == "-v") {
        return ok(
            "This is perl 5, version 34, subversion 0 (v5.34.0) built for "
            "x86_64-linux-gnu-thread-multi\n");
    }
    for (std::size_t i = 1; i < argv.size(); ++i) {
        if ((python && argv[i] == "-c") || (!python && argv[i] == "-e")) {
            if (i + 1 >= argv.size()) {
                return fail(python ? "Argument expected for the -c option\n"
                                   : "No code specified for -e.\n",
                            2);
            }
            return ok(staged_prints(argv[i + 1], python));
        }
        if (argv[i].starts_with('-')) {
            continue;
        }
        const VfsNode* node = context.vfs.find(context.resolve(argv[i]));
        if (node == nullptr || node->is_directory) {
            return fail(
                python ? argv[0] + ": can't open file '" + argv[i] +
                             "': [Errno 2] No such file or directory\n"
                       : "Can't open perl script \"" + argv[i] + "\": No such file or directory\n",
                2);
        }
        return ok(staged_prints(node->content, python));
    }
    return ok();
}

}  // namespace

// --- base commands that were missing -------------------------------------
// du, chgrp, getent, diff, cmp, editors, pagers, man, mktemp,
// realpath, pstree, lastlog, hostnamectl, lsb_release: staged, minimal
// and coherent with the tree they read.

// NOLINTNEXTLINE(misc-no-recursion): bounded by the depth check below
std::uint64_t subtree_bytes(const ShellContext& context, const std::string& path, int depth) {
    const VfsNode* node = context.vfs.find_link(path);
    if (node == nullptr || depth > 32) {
        return 0;
    }
    if (!node->is_directory) {
        return node->size();
    }
    std::uint64_t total = 4096;
    for (const std::string& name : context.vfs.list(path)) {
        total += subtree_bytes(context, (path == "/" ? "" : path) + "/" + name, depth + 1);
    }
    return total;
}

// NOLINTNEXTLINE(readability-function-cognitive-complexity)
CommandOutcome cmd_du(ShellContext& context, const std::vector<std::string>& argv) {
    bool summary = false;
    bool human = false;
    bool all = false;
    std::vector<std::string> targets;
    for (std::size_t i = 1; i < argv.size(); ++i) {
        const std::string& word = argv[i];
        if (word.starts_with('-') && word.size() > 1 && word[1] != '-') {
            summary = summary || word.find('s') != std::string::npos;
            human = human || word.find('h') != std::string::npos;
            all = all || word.find('a') != std::string::npos;
            if (word.find_first_not_of("-shakmc", 1) != std::string::npos) {
                return fail("du: invalid option -- '" + std::string(1, word[1]) + "'\n", 1);
            }
        } else if (word == "--summarize") {
            summary = true;
        } else if (word == "--human-readable") {
            human = true;
        } else if (!word.starts_with('-')) {
            targets.push_back(word);
        }
    }
    if (targets.empty()) {
        targets.emplace_back(".");
    }
    std::string out;
    int status = 0;
    for (const std::string& target : targets) {
        const std::string path = context.resolve(target);
        const VfsNode* node = context.vfs.find_link(path);
        if (node == nullptr) {
            out += "";
            status = 1;
            continue;
        }
        const auto shown = [&](std::uint64_t bytes, const std::string& name) {
            const std::uint64_t kib = (bytes + 1023) / 1024;
            if (human) {
                const std::string_view units = "KMGT";
                auto value = static_cast<double>(kib);
                int unit = 0;
                while (value >= 1024.0 && unit < 3) {
                    value /= 1024.0;
                    ++unit;
                }
                out += std::format(
                    "{:.1f}{}\t{}\n", value, units[static_cast<std::size_t>(unit)], name);
            } else {
                out += std::format("{}\t{}\n", kib, name);
            }
        };
        if (summary || !node->is_directory) {
            shown(subtree_bytes(context, path, 0), target);
        } else {
            // Each subdirectory, then the total, as du walks.
            std::vector<std::string> dirs;
            std::vector<std::string> stack{path};
            while (!stack.empty()) {
                const std::string dir = stack.back();
                stack.pop_back();
                dirs.push_back(dir);
                for (const std::string& name : context.vfs.list(dir)) {
                    const std::string child = (dir == "/" ? "" : dir) + "/" + name;
                    const VfsNode* child_node = context.vfs.find_link(child);
                    if (child_node != nullptr && child_node->is_directory &&
                        !child_node->is_link()) {
                        stack.push_back(child);
                    } else if (all && child_node != nullptr) {
                        shown(child_node->size(), child);
                    }
                }
            }
            std::ranges::reverse(dirs);
            for (const std::string& dir : dirs) {
                shown(subtree_bytes(context, dir, 0), dir == path ? target : dir);
            }
        }
    }
    CommandOutcome outcome = ok(out);
    outcome.status = status;
    if (status != 0) {
        outcome.error = "du: cannot access '" + targets.front() + "': No such file or directory\n";
    }
    return outcome;
}

bool group_exists(const ShellContext& context, const std::string& group) {
    const VfsNode* node = context.vfs.find("/etc/group");
    if (node == nullptr) {
        return false;
    }
    std::istringstream in(node->content);
    std::string line;
    while (std::getline(in, line)) {
        if (line.starts_with(group + ":")) {
            return true;
        }
    }
    return false;
}

CommandOutcome cmd_chgrp(ShellContext& context, const std::vector<std::string>& argv) {
    std::vector<std::string> operands;
    for (std::size_t i = 1; i < argv.size(); ++i) {
        if (!argv[i].starts_with('-') || operands.empty()) {
            operands.push_back(argv[i]);
        }
    }
    if (operands.size() < 2) {
        return fail("chgrp: missing operand\nTry 'chgrp --help' for more information.\n", 1);
    }
    const std::string& group = operands.front();
    if (!group_exists(context, group)) {
        return fail("chgrp: invalid group: '" + group + "'\n", 1);
    }
    CommandOutcome outcome;
    for (std::size_t i = 1; i < operands.size(); ++i) {
        const std::string path = context.resolve(operands[i]);
        const VfsNode* node = context.vfs.find_link(path);
        if (node == nullptr) {
            outcome.error +=
                "chgrp: cannot access '" + operands[i] + "': No such file or directory\n";
            outcome.status = 1;
            continue;
        }
        if (context.username != "root" && node->owner != context.username) {
            outcome.error +=
                "chgrp: changing group of '" + operands[i] + "': Operation not permitted\n";
            outcome.status = 1;
            continue;
        }
        (void)context.vfs.set_owner(path, node->owner, group);
    }
    return outcome;
}

// NOLINTNEXTLINE(readability-function-cognitive-complexity)
CommandOutcome cmd_getent(ShellContext& context, const std::vector<std::string>& argv) {
    if (argv.size() < 2) {
        return fail("Usage: getent [OPTION...] database [key ...]\n", 1);
    }
    const std::string& database = argv[1];
    std::string file;
    if (database == "passwd" || database == "shadow" || database == "group" ||
        database == "hosts") {
        file = "/etc/" + database;
    } else if (database == "services" || database == "protocols") {
        // The staged services the socket table names.
        static const std::map<std::string, std::string, std::less<>> kServices = {
            {"ssh", "ssh               22/tcp"},
            {"domain", "domain            53/tcp"},
            {"http", "http              80/tcp"},
            {"https", "https            443/tcp"},
            {"postgresql", "postgresql      5432/tcp"},
        };
        if (database == "protocols") {
            return ok(
                "ip                  0 IP\nicmp                1 ICMP\ntcp                 6 TCP\n"
                "udp                17 UDP\n");
        }
        std::string out;
        bool any = false;
        for (const auto& [name, line] : kServices) {
            if (argv.size() < 3 || std::ranges::find(argv, name) != argv.end()) {
                out += line + "\n";
                any = true;
            }
        }
        CommandOutcome outcome = ok(out);
        outcome.status = any ? 0 : 2;
        return outcome;
    } else {
        return fail("Unknown database: " + database + "\n", 1);
    }
    const VfsNode* node = context.vfs.find(file);
    if (node == nullptr) {
        return fail("", 2);
    }
    std::string out;
    bool any = false;
    std::istringstream in(node->content);
    std::string line;
    while (std::getline(in, line)) {
        if (line.empty() || line.starts_with('#')) {
            continue;
        }
        bool wanted = argv.size() < 3;
        for (std::size_t i = 2; i < argv.size(); ++i) {
            const std::string& key = argv[i];
            if (database == "hosts") {
                std::istringstream fields(line);
                std::string field;
                while (fields >> field) {
                    wanted = wanted || field == key;
                }
            } else {
                wanted = wanted || line.starts_with(key + ":");
            }
        }
        if (wanted) {
            out += line + "\n";
            any = true;
        }
    }
    CommandOutcome outcome = ok(out);
    outcome.status = any ? 0 : 2;
    return outcome;
}

std::vector<std::string> read_lines_of(const ShellContext& context,
                                       const std::string& file,
                                       bool& missing) {
    missing = false;
    if (file == "-") {
        std::vector<std::string> lines;
        std::istringstream in(context.input);
        std::string line;
        while (std::getline(in, line)) {
            lines.push_back(line);
        }
        return lines;
    }
    const VfsNode* node = context.vfs.find(context.resolve(file));
    if (node == nullptr || node->is_directory) {
        missing = true;
        return {};
    }
    std::vector<std::string> lines;
    std::istringstream in(node->staged_content(1U << 20U));
    std::string line;
    while (std::getline(in, line)) {
        lines.push_back(line);
    }
    return lines;
}

// NOLINTNEXTLINE(readability-function-cognitive-complexity)
CommandOutcome cmd_diff(ShellContext& context, const std::vector<std::string>& argv) {
    bool unified = false;
    bool brief = false;
    std::vector<std::string> files;
    for (std::size_t i = 1; i < argv.size(); ++i) {
        const std::string& word = argv[i];
        if (word == "-u" || word == "--unified") {
            unified = true;
        } else if (word == "-q" || word == "--brief") {
            brief = true;
        } else if (word.starts_with('-') && word.size() > 1 && word != "-") {
            unified = unified || word.find('u') != std::string::npos;
            brief = brief || word.find('q') != std::string::npos;
        } else {
            files.push_back(word);
        }
    }
    if (files.size() < 2) {
        return fail("diff: missing operand after '" +
                        (files.empty() ? std::string() : files.front()) + "'\n",
                    2);
    }
    bool missing_a = false;
    bool missing_b = false;
    const std::vector<std::string> a = read_lines_of(context, files[0], missing_a);
    const std::vector<std::string> b = read_lines_of(context, files[1], missing_b);
    if (missing_a || missing_b) {
        return fail("diff: " + (missing_a ? files[0] : files[1]) + ": No such file or directory\n",
                    2);
    }
    if (a == b) {
        return ok();
    }
    if (brief) {
        CommandOutcome outcome = ok("Files " + files[0] + " and " + files[1] + " differ\n");
        outcome.status = 1;
        return outcome;
    }
    // Longest common subsequence, bounded: these are staged files.
    const std::size_t n = std::min<std::size_t>(a.size(), 2000);
    const std::size_t m = std::min<std::size_t>(b.size(), 2000);
    std::vector<std::vector<short>> table(n + 1, std::vector<short>(m + 1, 0));
    for (std::size_t i = n; i-- > 0;) {
        for (std::size_t j = m; j-- > 0;) {
            table[i][j] = a[i] == b[j] ? static_cast<short>(table[i + 1][j + 1] + 1)
                                       : std::max(table[i + 1][j], table[i][j + 1]);
        }
    }
    std::string out;
    if (unified) {
        out += "--- " + files[0] + "\n+++ " + files[1] + "\n";
        out += std::format("@@ -1,{} +1,{} @@\n", n, m);
    }
    std::size_t i = 0;
    std::size_t j = 0;
    while (i < n || j < m) {
        if (i < n && j < m && a[i] == b[j]) {
            if (unified) {
                out += " " + a[i] + "\n";
            }
            ++i;
            ++j;
        } else if (j < m && (i == n || table[i][j + 1] >= table[i + 1][j])) {
            out += (unified ? "+" : "> ") + b[j] + "\n";
            ++j;
        } else {
            out += (unified ? "-" : "< ") + a[i] + "\n";
            ++i;
        }
    }
    CommandOutcome outcome = ok(out);
    outcome.status = 1;
    return outcome;
}

CommandOutcome cmd_cmp(ShellContext& context, const std::vector<std::string>& argv) {
    bool silent = false;
    std::vector<std::string> files;
    for (std::size_t i = 1; i < argv.size(); ++i) {
        if (argv[i] == "-s" || argv[i] == "--quiet" || argv[i] == "--silent") {
            silent = true;
        } else if (!argv[i].starts_with('-') || argv[i] == "-") {
            files.push_back(argv[i]);
        }
    }
    if (files.size() < 2) {
        return fail("cmp: missing operand\n", 2);
    }
    const auto content_of = [&](const std::string& file) -> std::optional<std::string> {
        if (file == "-") {
            return context.input;
        }
        const VfsNode* node = context.vfs.find(context.resolve(file));
        if (node == nullptr || node->is_directory) {
            return std::nullopt;
        }
        return node->staged_content(1U << 20U);
    };
    const auto a = content_of(files[0]);
    const auto b = content_of(files[1]);
    if (!a || !b) {
        return fail("cmp: " + (!a ? files[0] : files[1]) + ": No such file or directory\n", 2);
    }
    const std::size_t common = std::min(a->size(), b->size());
    for (std::size_t at = 0; at < common; ++at) {
        if ((*a)[at] != (*b)[at]) {
            if (silent) {
                return fail("", 1);
            }
            const long line = 1 + std::count(a->begin(), a->begin() + static_cast<long>(at), '\n');
            CommandOutcome outcome = ok(
                std::format("{} {} differ: byte {}, line {}\n", files[0], files[1], at + 1, line));
            outcome.status = 1;
            return outcome;
        }
    }
    if (a->size() != b->size()) {
        if (silent) {
            return fail("", 1);
        }
        CommandOutcome outcome =
            ok("cmp: EOF on " + (a->size() < b->size() ? files[0] : files[1]) + "\n");
        outcome.status = 1;
        return outcome;
    }
    return ok();
}

CommandOutcome cmd_editor(ShellContext& /*context*/, const std::vector<std::string>& argv) {
    const std::string& self = argv.front();
    const std::string base = self.substr(self.rfind('/') + 1);
    for (std::size_t i = 1; i < argv.size(); ++i) {
        if (argv[i] == "--version" || argv[i] == "-v" || argv[i] == "--help") {
            if (base == "nano") {
                return ok("GNU nano, version 6.2\n (C) 1999-2022 Free Software Foundation, Inc.\n");
            }
            return ok(
                "VIM - Vi IMproved 8.2 (2019 Dec 12, compiled Mar 23 2022)\n"
                "Included patches: 1-3995\n");
        }
    }
    // No terminal to edit on: the warning a real editor gives.
    if (base == "nano") {
        return fail("nano: Error opening terminal: unknown.\n", 1);
    }
    return fail(
        "Vim: Warning: Output is not to a terminal\n"
        "Vim: Warning: Input is not from a terminal\n",
        1);
}

CommandOutcome cmd_pager(ShellContext& context, const std::vector<std::string>& argv) {
    const std::string& self = argv.front();
    std::vector<std::string> files;
    for (std::size_t i = 1; i < argv.size(); ++i) {
        if (argv[i] == "--version" || argv[i] == "-V") {
            return ok(self.ends_with("more") ? "more from util-linux 2.37.2\n"
                                             : "less 590 (PCRE2 regular expressions)\n");
        }
        if (!argv[i].starts_with('-') || argv[i] == "-") {
            files.push_back(argv[i]);
        }
    }
    if (files.empty()) {
        return ok(context.input);
    }
    std::string out;
    for (const std::string& file : files) {
        if (file == "-") {
            out += context.input;
            continue;
        }
        const VfsNode* node = context.vfs.find(context.resolve(file));
        if (node == nullptr || node->is_directory) {
            return fail(
                self.substr(self.rfind('/') + 1) + ": " + file + ": No such file or directory\n",
                1);
        }
        out += node->staged_content(1U << 20U);
    }
    return ok(out);
}

CommandOutcome cmd_man(ShellContext& /*context*/, const std::vector<std::string>& argv) {
    bool where = false;
    std::string page;
    for (std::size_t i = 1; i < argv.size(); ++i) {
        if (argv[i] == "-w" || argv[i] == "--where" || argv[i] == "--path") {
            where = true;
        } else if (!argv[i].starts_with('-')) {
            page = argv[i];
        }
    }
    if (page.empty()) {
        return fail("What manual page do you want?\n", 1);
    }
    const KnownProgram* known = known_program(page);
    if (known == nullptr) {
        return fail("No manual entry for " + page + "\n", 1);
    }
    if (where) {
        return ok("/usr/share/man/" + std::string(known->manual) + "\n");
    }
    std::string upper = page;
    std::ranges::transform(
        upper, upper.begin(), [](unsigned char c) { return static_cast<char>(std::toupper(c)); });
    const std::string section(known->manual.size() > 4 ? known->manual.substr(3, 1) : "1");
    return ok(upper + "(" + section + ")                      User Commands                     " +
              upper + "(" + section + ")\n\nNAME\n       " + page + " - " + page +
              " command\n\nSYNOPSIS\n       " + page + " [OPTION]...\n");
}

CommandOutcome cmd_mktemp(ShellContext& context, const std::vector<std::string>& argv) {
    bool directory = false;
    std::string templ = "/tmp/tmp.XXXXXXXXXX";
    for (std::size_t i = 1; i < argv.size(); ++i) {
        if (argv[i] == "-d" || argv[i] == "--directory") {
            directory = true;
        } else if (!argv[i].starts_with('-')) {
            templ = argv[i];
        }
    }
    if (templ.find("XXX") == std::string::npos) {
        templ += ".XXXXXXXXXX";
    }
    std::uint64_t state = context.random_state * 2654435761ULL + 0x9E3779B9ULL;
    std::string path = templ;
    for (char& c : path) {
        if (c == 'X') {
            state ^= state << 13U;
            state ^= state >> 7U;
            state ^= state << 17U;
            static constexpr std::string_view kAlphabet =
                "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
            c = kAlphabet[state % 62U];
        }
    }
    context.random_state = static_cast<std::uint32_t>(state >> 32U) + 1;
    const std::string resolved = context.resolve(path);
    if (directory) {
        if (!context.vfs.create_directory(resolved)) {
            return fail("mktemp: failed to create directory via template '" + templ + "'\n", 1);
        }
        (void)context.vfs.set_owner(resolved, context.username, context.username);
    } else if (!context.create_file(resolved, "")) {
        return fail("mktemp: failed to create file via template '" + templ + "'\n", 1);
    }
    return ok(path + "\n");
}

CommandOutcome cmd_realpath(ShellContext& context, const std::vector<std::string>& argv) {
    bool missing_ok = false;
    std::vector<std::string> files;
    for (std::size_t i = 1; i < argv.size(); ++i) {
        if (argv[i] == "-m" || argv[i] == "--no-symlinks") {
            missing_ok = true;
        } else if (!argv[i].starts_with('-')) {
            files.push_back(argv[i]);
        }
    }
    if (files.empty()) {
        return fail("realpath: missing operand\n", 1);
    }
    std::string out;
    for (const std::string& file : files) {
        const std::string resolved = context.resolve(file);
        const auto canonical = context.vfs.canonical(resolved, true);
        if (!canonical && !missing_ok && context.vfs.find_link(resolved) == nullptr) {
            return fail("realpath: " + file + ": No such file or directory\n", 1);
        }
        out += (canonical ? *canonical : resolved) + "\n";
    }
    return ok(out);
}

CommandOutcome cmd_pstree(ShellContext& context, const std::vector<std::string>& argv) {
    const bool pids = has_flag(argv, 'p');
    const std::vector<LiveProcess> processes = live_processes(context, join_words(argv), "R+");
    std::map<int, std::vector<const LiveProcess*>> kids;
    const LiveProcess* root = nullptr;
    for (const LiveProcess& process : processes) {
        if (process.ppid != process.pid) {
            kids[process.ppid].push_back(&process);
        }
        if (process.pid == 1) {
            root = &process;
        }
    }
    std::string out;
    const std::function<void(const LiveProcess*, const std::string&, bool)> walk =
        [&](const LiveProcess* process, const std::string& prefix, bool last) {
            out += prefix +
                   (prefix.empty() ? ""
                    : last         ? "`-"  // NOLINT(readability-avoid-nested-conditional-operator)
                                   : "|-") +
                   comm_of(*process) + (pids ? "(" + std::to_string(process->pid) + ")" : "") +
                   "\n";
            const auto found = kids.find(process->pid);
            if (found == kids.end()) {
                return;
            }
            std::string child_prefix = prefix;
            if (!prefix.empty()) {
                child_prefix += last ? "  " : "| ";
            }
            for (std::size_t i = 0; i < found->second.size(); ++i) {
                walk(found->second[i], child_prefix, i + 1 == found->second.size());
            }
        };
    if (root != nullptr) {
        walk(root, "", true);
    }
    return ok(out);
}

CommandOutcome cmd_lastlog(ShellContext& context, const std::vector<std::string>& argv) {
    std::string user_filter;
    for (std::size_t i = 1; i < argv.size(); ++i) {
        if ((argv[i] == "-u" || argv[i] == "--user") && i + 1 < argv.size()) {
            user_filter = argv[++i];
        }
    }
    const std::time_t login = std::chrono::system_clock::to_time_t(context.login_time);
    std::tm utc{};
    std::array<char, 40> stamp{};
    if (::gmtime_r(&login, &utc) != nullptr) {
        (void)std::strftime(stamp.data(), stamp.size(), "%a %b %e %H:%M:%S %z %Y", &utc);
    }
    std::string out = "Username         Port     From             Latest\n";
    const std::vector<std::string> users = {"root", "deploy", "mdias", "ubuntu"};
    for (const std::string& user : users) {
        if (!user_filter.empty() && user != user_filter) {
            continue;
        }
        if (user == context.username) {
            out += std::format(
                "{:<17}pts/0    {:<17}{}\n", user, context.client_address, stamp.data());
        } else {
            out += std::format("{:<17}                                       **Never logged in**\n",
                               user);
        }
    }
    return ok(out);
}

CommandOutcome cmd_hostnamectl(ShellContext& context, const std::vector<std::string>& argv) {
    const std::string action = argv.size() > 1 ? argv[1] : std::string();
    if (action == "hostname" && argv.size() > 2) {
        if (context.username != "root") {
            return fail("Could not set property: Interactive authentication required.\n", 1);
        }
        context.hostname = argv[2];
        return ok();
    }
    if (action == "--static") {
        return ok(context.hostname + "\n");
    }
    return ok(
        std::format(" Static hostname: {}\n"
                    "       Icon name: computer-vm\n"
                    "         Chassis: vm\n"
                    "      Machine ID: 5f1c9a0d3e7b4c2a8d6e0f9b1a2c3d4e\n"
                    "         Boot ID: 8a1b2c3d4e5f60718293a4b5c6d7e8f9\n"
                    "  Virtualization: kvm\n"
                    "Operating System: Ubuntu 22.04.3 LTS\n"
                    "          Kernel: Linux 5.15.0-91-generic\n"
                    "    Architecture: x86-64\n"
                    " Hardware Vendor: QEMU\n"
                    "  Hardware Model: Standard PC (i440FX + PIIX, 1996)\n",
                    context.hostname));
}

CommandOutcome cmd_lsb_release(ShellContext& /*context*/, const std::vector<std::string>& argv) {
    bool id = false;
    bool release = false;
    bool codename = false;
    bool description = false;
    bool short_form = false;
    bool all = argv.size() < 2;
    for (std::size_t i = 1; i < argv.size(); ++i) {
        const std::string& word = argv[i];
        if (word == "-a" || word == "--all") {
            all = true;
        } else if (word.starts_with('-')) {
            id = id || word.find('i') != std::string::npos;
            release = release || word.find('r') != std::string::npos;
            codename = codename || word.find('c') != std::string::npos;
            description = description || word.find('d') != std::string::npos;
            short_form = short_form || word.find('s') != std::string::npos;
        }
    }
    if (all) {
        id = release = codename = description = true;
    }
    std::string out;
    const auto line = [&](const char* label, const char* value) {
        out += short_form ? std::string(value) + "\n" : std::string(label) + ":\t" + value + "\n";
    };
    if (all && !short_form) {
        out += "No LSB modules are available.\n";
    }
    if (id) {
        line("Distributor ID", "Ubuntu");
    }
    if (description) {
        line("Description", "Ubuntu 22.04.3 LTS");
    }
    if (release) {
        line("Release", "22.04");
    }
    if (codename) {
        line("Codename", "jammy");
    }
    return ok(out);
}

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
    registry.add("pgrep", cmd_pgrep);
    registry.add("pidof", cmd_pgrep);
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
    registry.add("ss", cmd_ss);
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
    registry.add("nslookup", cmd_nslookup);
    registry.add("dig", cmd_dig);
    registry.add("host", cmd_host);
    registry.add("dmesg", cmd_dmesg);
    registry.add("journalctl", cmd_journalctl);
    registry.add("lsblk", cmd_lsblk);
    registry.add("lsof", cmd_lsof);
    registry.add("mount", cmd_mount);
    registry.add("last", cmd_last);
    registry.add("groups", cmd_groups);
    registry.add("gzip", cmd_gzip);
    registry.add("gunzip", cmd_gzip);
    registry.add("openssl", cmd_openssl);
    registry.add("du", cmd_du);
    registry.add("chgrp", cmd_chgrp);
    registry.add("getent", cmd_getent);
    registry.add("diff", cmd_diff);
    registry.add("cmp", cmd_cmp);
    registry.add("vi", cmd_editor);
    registry.add("vim", cmd_editor);
    registry.add("nano", cmd_editor);
    registry.add("less", cmd_pager);
    registry.add("more", cmd_pager);
    registry.add("man", cmd_man);
    registry.add("mktemp", cmd_mktemp);
    registry.add("realpath", cmd_realpath);
    registry.add("pstree", cmd_pstree);
    registry.add("lastlog", cmd_lastlog);
    registry.add("hostnamectl", cmd_hostnamectl);
    registry.add("lsb_release", cmd_lsb_release);
    registry.add("route", cmd_route);
    registry.add("readlink", cmd_readlink);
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
