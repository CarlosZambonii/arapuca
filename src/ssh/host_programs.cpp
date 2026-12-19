// The programs `which` finds on the host and a bot then runs.
//
// `which gcc git docker` is how a bot decides what it can use, and a program
// that `which` lists and the shell then calls "command not found" is a tell.
// Each handler here answers the probes bots send (--version, a bare call, the
// usual failure) in the program's own words, as Ubuntu 22.04 ships it.
//
// Nothing runs. cp, mv, tar, git init and useradd change the session's copy of
// the filesystem only. gcc writes an ELF header where its output would be, so
// `./a.out` "runs" as any dropped binary does. nc, ssh and scp reach nothing:
// every connection is refused, which the safety rules require anyway.

#include <arapuca/core/limits.hpp>
#include <arapuca/ssh/shell.hpp>
#include <arapuca/ssh/shell_text.hpp>

#include <algorithm>
#include <cctype>
#include <cstddef>
#include <functional>
#include <initializer_list>
#include <optional>
#include <set>
#include <string>
#include <string_view>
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

std::string_view program_name(const std::vector<std::string>& argv) {
    const std::string_view name = argv.front();
    const auto slash = name.find_last_of('/');
    return slash == std::string_view::npos ? name : name.substr(slash + 1);
}

/// Join pieces into one string with a single allocation.
std::string concat(std::initializer_list<std::string_view> parts) {
    std::size_t size = 0;
    for (const auto part : parts) {
        size += part.size();
    }
    std::string out;
    out.reserve(size);
    for (const auto part : parts) {
        out.append(part);
    }
    return out;
}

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

/// The last component of a path, as basename gives it.
std::string last_component(std::string_view path) {
    const auto end = path.find_last_not_of('/');
    if (end == std::string_view::npos) {
        return path.empty() ? std::string() : std::string("/");
    }
    const auto slash = path.find_last_of('/', end);
    const std::size_t start = slash == std::string_view::npos ? 0 : slash + 1;
    return std::string(path.substr(start, end - start + 1));
}

std::string join(std::string_view directory, std::string_view name) {
    std::string out(directory);
    if (!out.ends_with('/')) {
        out += '/';
    }
    out += name;
    return out;
}

/// Command line options in getopt's style: clustered short flags, some of
/// which take a value (attached or the next word), long options, and "--"
/// ending them. Operands keep their order.
struct Options {
    std::string flags;
    std::vector<std::pair<char, std::string>> values;
    std::vector<std::string> long_options;
    std::vector<std::string> operands;
    /// The first unknown short flag, for the "invalid option" message.
    std::optional<char> unknown;

    [[nodiscard]] bool has(char flag) const {
        return flags.find(flag) != std::string::npos;
    }

    [[nodiscard]] bool has(std::string_view option) const {
        return std::any_of(long_options.begin(), long_options.end(), [&](const std::string& word) {
            return word == option || word.starts_with(std::string(option) + "=");
        });
    }

    [[nodiscard]] std::optional<std::string> value(char flag) const {
        std::optional<std::string> found;
        for (const auto& [name, text] : values) {
            if (name == flag) {
                found = text;
            }
        }
        return found;
    }
};

Options parse_options(const std::vector<std::string>& argv,
                      std::string_view known,
                      std::string_view with_value) {
    Options options;
    bool ended = false;
    for (std::size_t i = 1; i < argv.size(); ++i) {
        const std::string& word = argv[i];
        if (ended || word.size() < 2 || word.front() != '-') {
            options.operands.push_back(word);
            continue;
        }
        if (word == "--") {
            ended = true;
            continue;
        }
        if (word.starts_with("--")) {
            options.long_options.push_back(word);
            continue;
        }
        for (std::size_t j = 1; j < word.size(); ++j) {
            const char flag = word[j];
            if (with_value.find(flag) != std::string_view::npos) {
                std::string text = word.substr(j + 1);
                if (text.empty() && i + 1 < argv.size()) {
                    text = argv[++i];
                }
                options.values.emplace_back(flag, std::move(text));
                break;
            }
            if (known.find(flag) == std::string_view::npos && !options.unknown) {
                options.unknown = flag;
            }
            options.flags += flag;
        }
    }
    return options;
}

std::string try_help(std::string_view tool) {
    return "Try '" + std::string(tool) + " --help' for more information.\n";
}

std::string coreutils_version(std::string_view tool, std::string_view authors) {
    return std::string(tool) +
           " (GNU coreutils) 8.32\n"
           "Copyright (C) 2020 Free Software Foundation, Inc.\n"
           "License GPLv3+: GNU GPL version 3 or later <https://gnu.org/licenses/gpl.html>.\n"
           "This is free software: you are free to change and redistribute it.\n"
           "There is NO WARRANTY, to the extent permitted by law.\n\n"
           "Written by " +
           std::string(authors) + ".\n";
}

/// The usual failures before any file is touched: an unknown option, a
/// missing operand, several sources into something that is not a directory.
std::optional<CommandOutcome> check_copy_operands(const ShellContext& context,
                                                  std::string_view tool,
                                                  const Options& options) {
    if (options.unknown) {
        return fail(std::string(tool) + ": invalid option -- '" + *options.unknown + "'\n" +
                    try_help(tool));
    }
    const auto& words = options.operands;
    if (words.empty()) {
        return fail(std::string(tool) + ": missing file operand\n" + try_help(tool));
    }
    if (words.size() == 1) {
        return fail(std::string(tool) + ": missing destination file operand after '" +
                    words.front() + "'\n" + try_help(tool));
    }
    const VfsNode* destination = context.find(words.back());
    if (words.size() > 2 && (destination == nullptr || !destination->is_directory)) {
        return fail(std::string(tool) + ": target '" + words.back() + "' is not a directory\n");
    }
    return std::nullopt;
}

// --- cp ---------------------------------------------------------------------

struct CopyJob {
    ShellContext* context = nullptr;
    bool recursive = false;
    bool verbose = false;
    bool no_clobber = false;
    CommandOutcome outcome;
    std::size_t entries = 0;
    /// Bytes queued in outcome.writes. The interpreter charges them when it
    /// applies the writes, so the queue itself must stay within what the
    /// session could still write.
    std::size_t queued_bytes = 0;
    bool full = false;
};

/// Why an entry may not be made at `target`: a place the session may not
/// write, or a directory carrying chattr +i. Empty when it may be made.
std::string creation_denied(const ShellContext& context, const std::string& target) {
    const std::string real = context.vfs.canonical(target, false).value_or(target);
    if (const auto denial = write_denial(context, real); !denial.empty()) {
        return std::string(denial);
    }
    if (const VfsNode* parent = context.vfs.find(real + "/..");
        parent != nullptr && parent->has_attribute('i')) {
        return "Operation not permitted";
    }
    return {};
}

void copy_error(CopyJob& job, std::string message) {
    job.outcome.error += "cp: " + std::move(message) + "\n";
    job.outcome.status = 1;
}

void copy_file(CopyJob& job,
               const VfsNode& source,
               const std::string& target,
               const std::string& target_name,
               const VfsNode* existing) {
    if (existing != nullptr && existing->is_directory) {
        copy_error(job, "cannot overwrite directory '" + target_name + "' with non-directory");
        return;
    }
    if (existing != nullptr && job.no_clobber) {
        return;
    }
    // The same file named twice is copied once: the second copy would
    // write the same bytes to the same place.
    const auto queued = std::find_if(job.outcome.writes.begin(),
                                     job.outcome.writes.end(),
                                     [&](const auto& write) { return write.path == target; });
    if (queued != job.outcome.writes.end() && queued->content == source.content) {
        return;
    }
    const std::size_t room =
        limits::kMaxVfsWrittenBytes -
        std::min(limits::kMaxVfsWrittenBytes, job.context->vfs.written_bytes());
    if (job.queued_bytes + source.content.size() > room) {
        copy_error(job, "error writing '" + target_name + "': No space left on device");
        job.full = true;
        return;
    }
    job.queued_bytes += source.content.size();
    job.outcome.writes.push_back({target,
                                  source.content,
                                  false,
                                  existing == nullptr ? source.mode : std::string(),
                                  source.declared_size});
}

// The source tree is the session's own, at most Vfs::kMaxDepth deep, and a
// directory is never copied into itself, so the recursion ends.
// NOLINTNEXTLINE(misc-no-recursion)
void copy_node(CopyJob& job,
               const VfsNode& source,
               const std::string& source_name,
               const std::string& target_name) {
    ShellContext& context = *job.context;
    const std::string target = context.resolve(target_name);
    const VfsNode* existing = context.vfs.find(target);
    if (existing == nullptr && ++job.entries > Vfs::kMaxCreatedNodes) {
        copy_error(job,
                   "cannot create regular file '" + target_name + "': No space left on device");
        job.full = true;
        return;
    }
    const char* kind = "regular file";
    if (source.is_link()) {
        kind = "symbolic link";
    } else if (source.is_directory) {
        kind = "directory";
    }
    if (existing == nullptr || source.is_link()) {
        if (const std::string denied = creation_denied(context, target); !denied.empty()) {
            copy_error(job,
                       "cannot create " + std::string(kind) + " '" + target_name + "': " + denied);
            return;
        }
    }
    if (job.verbose) {
        job.outcome.output += "'" + source_name + "' -> '" + target_name + "'\n";
    }
    if (source.is_link()) {
        // cp -r copies a link as a link, the one named on the command line too.
        if (!context.vfs.create_link(target, source.link_target)) {
            copy_error(job, "cannot create symbolic link '" + target_name + "': File exists");
        } else {
            stamp_created_owner(context, target);
        }
        return;
    }
    if (!source.is_directory) {
        if (!may_read(context,
                      context.vfs.canonical(context.resolve(source_name), true)
                          .value_or(context.resolve(source_name)))) {
            copy_error(job, "cannot open '" + source_name + "' for reading: Permission denied");
            return;
        }
        copy_file(job, source, target, target_name, existing);
        return;
    }
    if (existing != nullptr && !existing->is_directory) {
        copy_error(job,
                   "cannot overwrite non-directory '" + target_name + "' with directory '" +
                       source_name + "'");
        return;
    }
    if (existing == nullptr) {
        if (!context.vfs.create_directory(target)) {
            copy_error(job,
                       "cannot create directory '" + target_name + "': No space left on device");
            job.full = true;
            return;
        }
        (void)context.vfs.set_mode(target, source.mode);
        stamp_created_owner(context, target);
    }
    for (const auto& [name, child] : source.children) {
        copy_node(job, child, join(source_name, name), join(target_name, name));
        if (job.full) {
            return;
        }
    }
}

/// `cp f nodir/`: a name ending in a slash must be a directory.
std::optional<std::string> slash_target_error(const ShellContext& context,
                                              std::string_view tool,
                                              const std::string& source,
                                              const std::string& destination) {
    if (!destination.ends_with('/') || context.find(destination) != nullptr) {
        return std::nullopt;
    }
    if (tool == "mv") {
        return "mv: cannot move '" + source + "' to '" + destination + "': Not a directory\n";
    }
    if (context.vfs.find(context.resolve(destination)) != nullptr) {
        return "cp: cannot stat '" + destination + "': Not a directory\n";
    }
    return "cp: cannot create regular file '" + destination + "': Not a directory\n";
}

CommandOutcome cmd_cp(ShellContext& context, const std::vector<std::string>& argv) {
    const Options options = parse_options(argv, "aRrfipvndLPHlsTux", "tS");
    if (options.has("--version")) {
        return ok(coreutils_version("cp", "Torbjorn Granlund, David MacKenzie, and Jim Meyering"));
    }
    if (auto problem = check_copy_operands(context, "cp", options)) {
        return std::move(*problem);
    }
    CopyJob job;
    job.context = &context;
    job.recursive = options.has('r') || options.has('R') || options.has('a') ||
                    options.has("--recursive") || options.has("--archive");
    job.verbose = options.has('v') || options.has("--verbose");
    job.no_clobber = options.has('n') || options.has("--no-clobber");

    const auto& words = options.operands;
    const std::string& destination = words.back();
    const VfsNode* destination_node = context.find(destination);
    const bool into = destination_node != nullptr && destination_node->is_directory;
    for (std::size_t i = 0; i + 1 < words.size() && !job.full; ++i) {
        const std::string& source_name = words[i];
        const VfsNode* source = context.find(source_name);
        // -r copies a link named on the command line as a link.
        if (const VfsNode* link = source_name.empty() || source_name.ends_with('/')
                                      ? nullptr
                                      : context.vfs.find_link(context.resolve(source_name));
            job.recursive && link != nullptr && link->is_link()) {
            source = link;
        }
        if (source == nullptr) {
            copy_error(job,
                       "cannot stat '" + source_name + "': " + context.missing_reason(source_name));
            continue;
        }
        if (source->is_directory && !job.recursive) {
            copy_error(job, "-r not specified; omitting directory '" + source_name + "'");
            continue;
        }
        if (auto error = slash_target_error(context, "cp", source_name, destination)) {
            job.outcome.error += *error;
            job.outcome.status = 1;
            continue;
        }
        const std::string target_name =
            into ? join(destination, last_component(source_name)) : destination;
        const bool follow = !source->is_link();
        const std::string from = context.vfs.canonical(context.resolve(source_name), follow)
                                     .value_or(context.resolve(source_name));
        const std::string to = context.vfs.canonical(context.resolve(target_name), follow)
                                   .value_or(context.resolve(target_name));
        if (from == to) {
            copy_error(job,
                       concat({"'", source_name, "' and '", target_name, "' are the same file"}));
            continue;
        }
        if (source->is_directory && to.starts_with(from + "/")) {
            copy_error(job,
                       concat({"cannot copy a directory, '",
                               source_name,
                               "', into itself, '",
                               target_name,
                               "'"}));
            continue;
        }
        copy_node(job, *source, source_name, target_name);
    }
    return std::move(job.outcome);
}

// --- mv ---------------------------------------------------------------------

std::string rename_failure(Vfs::RenameResult result,
                           const std::string& source,
                           const std::string& target) {
    const std::string move = "mv: cannot move '" + source + "' to '" + target + "': ";
    switch (result) {
        case Vfs::RenameResult::Ok:
            return {};
        case Vfs::RenameResult::NotFound:
            return "mv: cannot stat '" + source + "': No such file or directory\n";
        case Vfs::RenameResult::NoParent:
            return move + "No such file or directory\n";
        case Vfs::RenameResult::NotPermitted:
            return move + "Operation not permitted\n";
        case Vfs::RenameResult::IsDirectory:
            return "mv: cannot overwrite directory '" + target + "' with non-directory\n";
        case Vfs::RenameResult::NotDirectory:
            return "mv: cannot overwrite non-directory '" + target + "' with directory '" + source +
                   "'\n";
        case Vfs::RenameResult::NotEmpty:
            return move + "Directory not empty\n";
        case Vfs::RenameResult::IntoItself:
            return "mv: cannot move '" + source + "' to a subdirectory of itself, '" + target +
                   "'\n";
        case Vfs::RenameResult::Loop:
            return "mv: cannot stat '" + source + "': Too many levels of symbolic links\n";
        case Vfs::RenameResult::TooDeep:
            return move + "File name too long\n";
    }
    return {};
}

// NOLINTNEXTLINE(readability-function-cognitive-complexity)
CommandOutcome cmd_mv(ShellContext& context, const std::vector<std::string>& argv) {
    const Options options = parse_options(argv, "bfinTuvZ", "tS");
    if (options.has("--version")) {
        return ok(coreutils_version("mv", "Mike Parker, David MacKenzie, and Jim Meyering"));
    }
    if (auto problem = check_copy_operands(context, "mv", options)) {
        return std::move(*problem);
    }
    const bool verbose = options.has('v') || options.has("--verbose");
    const bool no_clobber = options.has('n') || options.has("--no-clobber");
    const auto& words = options.operands;
    const std::string& destination = words.back();
    const VfsNode* destination_node = context.find(destination);
    const bool into = destination_node != nullptr && destination_node->is_directory;

    CommandOutcome outcome;
    for (std::size_t i = 0; i + 1 < words.size(); ++i) {
        const std::string& source_name = words[i];
        const std::string source = context.resolve(source_name);
        // mv moves a link itself, so the name is looked up without
        // following it, unless a trailing slash asks for the directory.
        const VfsNode* node = nullptr;
        if (source_name.ends_with('/')) {
            node = context.find(source_name);
        } else if (!source_name.empty()) {
            node = context.vfs.find_link(source);
        }
        if (node == nullptr) {
            outcome.error += "mv: cannot stat '" + source_name +
                             "': " + context.missing_reason(source_name) + "\n";
            outcome.status = 1;
            continue;
        }
        if (auto error = slash_target_error(context, "mv", source_name, destination)) {
            outcome.error += *error;
            outcome.status = 1;
            continue;
        }
        const std::string target_name =
            into ? join(destination, last_component(source_name)) : destination;
        const std::string target = context.resolve(target_name);
        const std::string from = context.vfs.canonical(source, false).value_or(source);
        const std::string to = context.vfs.canonical(target, false).value_or(target);
        if (from == to) {
            outcome.error +=
                concat({"mv: '", source_name, "' and '", target_name, "' are the same file\n"});
            outcome.status = 1;
            continue;
        }
        if (no_clobber && context.vfs.find_link(target) != nullptr) {
            continue;
        }
        // Rename takes the source out of its directory and puts the
        // destination into its own: both directories' w and x bits,
        // and a sticky directory keeps other users' files at either
        // end. The files' own modes do not enter into it.
        const std::string_view from_denial = unlink_denial(context, from);
        const std::string_view to_denial = context.vfs.find_link(to) != nullptr
                                               ? unlink_denial(context, to)
                                               : write_denial(context, to);
        if (!from_denial.empty() || !to_denial.empty()) {
            const std::string_view denial = !from_denial.empty() ? from_denial : to_denial;
            outcome.error += concat(
                {"mv: cannot move '", source_name, "' to '", target_name, "': ", denial, "\n"});
            outcome.status = 1;
            continue;
        }
        const auto result = context.vfs.rename(source, target);
        if (result != Vfs::RenameResult::Ok) {
            outcome.error += rename_failure(result, source_name, target_name);
            outcome.status = 1;
            continue;
        }
        if (verbose) {
            outcome.output += concat({"renamed '", source_name, "' -> '", target_name, "'\n"});
        }
    }
    return outcome;
}

// --- tar --------------------------------------------------------------------

/// GNU tar takes its first word as flags even without a dash: `tar xzf a`.
std::vector<std::string> tar_arguments(const std::vector<std::string>& argv) {
    std::vector<std::string> out(argv);
    if (out.size() > 1 && !out[1].empty() && out[1].front() != '-') {
        out[1].insert(out[1].begin(), '-');
    }
    return out;
}

constexpr std::string_view kTarFatal = "tar: Error is not recoverable: exiting now\n";
constexpr std::string_view kTarFailed = "tar: Exiting with failure status due to previous errors\n";

constexpr std::size_t kTarBlock = 512;
constexpr std::size_t kTarRecord = 10240;
constexpr std::string_view kGzipMagic = "\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03";

/// The member names of an archive this tar wrote: one ustar header block
/// per member, the name at offset 0 and the magic at 257. A gzip archive
/// holds the gzip header and then the names, one per line, so that it stays
/// as small as a real compressed one.
std::optional<std::vector<std::string>> tar_members(std::string_view archive, bool gzip) {
    std::vector<std::string> names;
    if (gzip) {
        if (!archive.starts_with(kGzipMagic) || archive.size() == kGzipMagic.size()) {
            return std::nullopt;
        }
        archive.remove_prefix(kGzipMagic.size());
        for (const auto& name : lines_of(archive)) {
            names.push_back(name);
        }
        return names;
    }
    for (std::size_t at = 0; at + kTarBlock <= archive.size(); at += kTarBlock) {
        const std::string_view block = archive.substr(at, kTarBlock);
        if (block.substr(257, 5) != "ustar") {
            return std::nullopt;
        }
        names.emplace_back(block.substr(0, std::min<std::size_t>(100, block.find('\0'))));
    }
    if (names.empty()) {
        return std::nullopt;
    }
    return names;
}

std::string tar_header(std::string_view name) {
    std::string block(kTarBlock, '\0');
    block.replace(0, std::min<std::size_t>(name.size(), 99), name.substr(0, 99));
    block.replace(257, 8, std::string("ustar  \0", 8));
    return block;
}

CommandOutcome tar_cannot_open(const std::string& file, const std::string& reason, bool gzip) {
    if (gzip) {
        return fail("tar (child): " + file + ": Cannot open: " + reason +
                        "\ntar (child): Error is not recoverable: exiting now\n"
                        "tar: Child returned status 2\n" +
                        std::string(kTarFatal),
                    2);
    }
    return fail("tar: " + file + ": Cannot open: " + reason + "\n" + std::string(kTarFatal), 2);
}

CommandOutcome tar_read(const ShellContext& context, const Options& options, bool gzip) {
    const auto file = options.value('f');
    std::string archive;
    if (!file || *file == "-") {
        if (context.input.empty() && context.has_terminal()) {
            return fail(
                "tar: Refusing to read archive contents from terminal (missing -f "
                "option?)\n" +
                    std::string(kTarFatal),
                2);
        }
        archive = context.input;
    } else {
        const VfsNode* node = context.find(*file);
        const bool denied =
            node != nullptr && !node->is_directory &&
            !may_read(context, context.vfs.canonical(context.resolve(*file), true).value_or(*file));
        if (node == nullptr || node->is_directory || denied) {
            std::string reason = "Is a directory";
            if (denied) {
                reason = "Permission denied";
            } else if (node == nullptr) {
                reason = context.missing_reason(*file);
            }
            return tar_cannot_open(*file, reason, gzip);
        }
        archive = node->content;
    }
    if (const auto members = tar_members(archive, gzip)) {
        // An archive made in this session lists and extracts; the members
        // it names are already where tar found them.
        CommandOutcome outcome;
        if (options.has('t') || options.has("--list") || options.has('v')) {
            for (const auto& name : *members) {
                outcome.output += name + "\n";
            }
        }
        return outcome;
    }
    if (gzip) {
        // A download that came through empty, or not gzip at all.
        const bool magic = archive.size() >= 2 && archive[0] == '\x1f' && archive[1] == '\x8b';
        return fail(
            std::string("\ngzip: stdin: ") +
                (archive.empty() || magic ? "unexpected end of file" : "not in gzip format") +
                "\ntar: Child returned status 1\n" + std::string(kTarFatal),
            2);
    }
    return fail("tar: This does not look like a tar archive\n" + std::string(kTarFailed), 2);
}

/// The members `tar c` packs for one operand: the name, and under a
/// directory everything in it, at most Vfs::kMaxCreatedNodes names in all.
// NOLINTNEXTLINE(misc-no-recursion)
void tar_collect(const VfsNode& node, const std::string& name, std::vector<std::string>& names) {
    if (names.size() >= Vfs::kMaxCreatedNodes) {
        return;
    }
    names.push_back(node.is_directory ? name + "/" : name);
    if (!node.is_directory) {
        return;
    }
    for (const auto& [child_name, child] : node.children) {
        tar_collect(child, concat({name, "/", child_name}), names);
    }
}

std::pair<std::string, std::size_t> tar_archive(const std::vector<std::string>& members,
                                                bool gzip) {
    std::string archive(gzip ? kGzipMagic : std::string_view());
    for (const auto& member : members) {
        archive += gzip ? member + "\n" : tar_header(member);
    }
    // Members are not packed, only named. The size shown is what GNU tar
    // pads an archive to, or for gzip about what an empty member costs.
    const std::size_t declared =
        gzip ? 96 + 24 * members.size()
             : ((kTarBlock * members.size() * 2 + 2 * kTarBlock + kTarRecord - 1) / kTarRecord) *
                   kTarRecord;
    return {archive, declared};
}

CommandOutcome tar_create(const ShellContext& context, const Options& options, bool gzip) {
    if (options.operands.empty()) {
        return fail(
            "tar: Cowardly refusing to create an empty archive\n"
            "Try 'tar --help' or 'tar --usage' for more information.\n",
            2);
    }
    const auto file = options.value('f');
    if ((!file || *file == "-") && context.output_is_terminal) {
        return fail("tar: Refusing to write archive contents to terminal (missing -f option?)\n" +
                        std::string(kTarFatal),
                    2);
    }
    CommandOutcome outcome;
    bool stripped = false;
    std::vector<std::string> members;
    for (const auto& name : options.operands) {
        const VfsNode* node = context.find(name);
        if (node == nullptr) {
            outcome.error +=
                "tar: " + name + ": Cannot stat: " + context.missing_reason(name) + "\n";
            outcome.status = 2;
            continue;
        }
        const std::string canonical =
            context.vfs.canonical(context.resolve(name), true).value_or(name);
        if (node->is_directory ? !may_list(context, canonical) : !may_read(context, canonical)) {
            outcome.error += "tar: " + name + ": Cannot open: Permission denied\n";
            outcome.status = 2;
            continue;
        }
        const auto first = name.find_first_not_of('/');
        if (first != 0 && !stripped) {
            outcome.error += "tar: Removing leading `/' from member names\n";
            stripped = true;
        }
        std::string member = first == std::string::npos ? std::string() : name.substr(first);
        while (member.ends_with('/')) {
            member.pop_back();
        }
        tar_collect(*node, member.empty() ? std::string(".") : member, members);
    }
    if (options.has('v')) {
        for (const auto& member : members) {
            outcome.output += member + "\n";
        }
    }
    const auto [archive, declared] = tar_archive(members, gzip);
    if (file && *file != "-") {
        outcome.writes.push_back({context.resolve(*file), archive, false, {}, declared});
    } else {
        outcome.output += archive;
    }
    if (outcome.status != 0) {
        outcome.error += kTarFailed;
    }
    return outcome;
}

CommandOutcome cmd_tar(ShellContext& context, const std::vector<std::string>& argv) {
    const Options options = parse_options(tar_arguments(argv), "cxtzjJvpkmOrudAP", "fCbTXIN");
    if (options.has("--version")) {
        return ok(
            "tar (GNU tar) 1.34\n"
            "Copyright (C) 2021 Free Software Foundation, Inc.\n"
            "License GPLv3+: GNU GPL version 3 or later <https://gnu.org/licenses/gpl.html>.\n"
            "This is free software: you are free to change and redistribute it.\n"
            "There is NO WARRANTY, to the extent permitted by law.\n\n"
            "Written by John Gilmore and Jay Fenlason.\n");
    }
    const bool create = options.has('c') || options.has("--create");
    const bool read =
        options.has('x') || options.has('t') || options.has("--extract") || options.has("--list");
    if (!create && !read) {
        return fail(
            "tar: You must specify one of the '-Acdtrux', '--delete' or '--test-label' options\n"
            "Try 'tar --help' or 'tar --usage' for more information.\n",
            2);
    }
    if (create && read) {
        return fail(
            "tar: You may not specify more than one '-Acdtrux', '--delete' or  '--test-label' "
            "option\nTry 'tar --help' or 'tar --usage' for more information.\n",
            2);
    }
    if (create) {
        return tar_create(context, options, options.has('z') || options.has("--gzip"));
    }
    return tar_read(context, options, options.has('z') || options.has("--gzip"));
}

// --- gcc --------------------------------------------------------------------

constexpr std::string_view kGccVersion = "11.4.0";
constexpr std::string_view kGccPackage = "Ubuntu 11.4.0-1ubuntu1~22.04";

/// The bytes a compiled program starts with: any program on the host will
/// do, they all share the x86-64 header.
std::string elf_bytes(const ShellContext& context) {
    if (const VfsNode* node = context.vfs.find("/usr/bin/gcc-11"); node != nullptr) {
        return node->content;
    }
    return "\x7f"
           "ELF";
}

bool compiles(std::string_view name) {
    return name.ends_with(".c") || name.ends_with(".cc") || name.ends_with(".cpp") ||
           name.ends_with(".s") || name.ends_with(".S") || name.ends_with(".o") ||
           name.ends_with(".i");
}

std::string replace_extension(std::string_view name, std::string_view extension) {
    std::string base = last_component(name);
    const auto dot = base.find_last_of('.');
    if (dot != std::string::npos && dot > 0) {
        base.erase(dot);
    }
    return base + std::string(extension);
}

std::optional<CommandOutcome> gcc_query(std::string_view name,
                                        const std::vector<std::string>& argv) {
    if (argv.size() != 2) {
        if (argv.size() == 1) {
            return fail(std::string(name) +
                        ": fatal error: no input files\ncompilation terminated.\n");
        }
        return std::nullopt;
    }
    const std::string& word = argv[1];
    if (word == "--version") {
        return ok(
            std::string(name) + " (" + std::string(kGccPackage) + ") " + std::string(kGccVersion) +
            "\nCopyright (C) 2021 Free Software Foundation, Inc.\n"
            "This is free software; see the source for copying conditions.  There is NO\n"
            "warranty; not even for MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.\n\n");
    }
    if (word == "-dumpversion") {
        return ok("11\n");
    }
    if (word == "-dumpfullversion") {
        return ok(std::string(kGccVersion) + "\n");
    }
    if (word == "-dumpmachine") {
        return ok("x86_64-linux-gnu\n");
    }
    if (word == "-v") {
        return fail("Using built-in specs.\nCOLLECT_GCC=" + std::string(name) +
                        "\nCOLLECT_LTO_WRAPPER=/usr/lib/gcc/x86_64-linux-gnu/11/lto-wrapper\n"
                        "OFFLOAD_TARGET_NAMES=nvptx-none:amdgcn-amdhsa\n"
                        "OFFLOAD_TARGET_DEFAULT=1\n"
                        "Target: x86_64-linux-gnu\n"
                        "Thread model: posix\n"
                        "Supported LTO compression algorithms: zlib zstd\n"
                        "gcc version " +
                        std::string(kGccVersion) + " (" + std::string(kGccPackage) + ") \n",
                    0);
    }
    return std::nullopt;
}

struct GccRequest {
    std::optional<std::string> output;
    bool compile_only = false;
    bool assemble_only = false;
    std::vector<std::string> inputs;
};

GccRequest parse_gcc(const std::vector<std::string>& argv) {
    static const std::set<std::string, std::less<>> kWithValue = {
        "-I", "-L", "-D", "-include", "-x"};
    GccRequest request;
    for (std::size_t i = 1; i < argv.size(); ++i) {
        const std::string& word = argv[i];
        if (word == "-o" && i + 1 < argv.size()) {
            request.output = argv[++i];
        } else if (word.starts_with("-o") && word.size() > 2) {
            request.output = word.substr(2);
        } else if (word == "-c") {
            request.compile_only = true;
        } else if (word == "-S") {
            request.assemble_only = true;
        } else if (kWithValue.contains(word) && i + 1 < argv.size()) {
            ++i;
        } else if (!word.starts_with('-')) {
            request.inputs.push_back(word);
        }
    }
    return request;
}

/// The error for an input that is not there: cc1 reports a source file,
/// the driver anything else.
std::string gcc_missing_input(const ShellContext& context,
                              const std::string& name,
                              const std::string& input) {
    const bool source = compiles(input) && !input.ends_with(".o");
    const bool fatal = compiles(input);
    return concat({source ? std::string_view("cc1") : std::string_view(name),
                   fatal ? ": fatal error: " : ": error: ",
                   input,
                   ": ",
                   context.missing_reason(input),
                   "\n"});
}

/// gcc -c and gcc -S: an object or an assembly file per input.
CommandOutcome gcc_compile_only(const ShellContext& context,
                                const std::string& name,
                                const GccRequest& request) {
    if (request.output && request.inputs.size() > 1) {
        return fail(name +
                    ": fatal error: cannot specify '-o' with '-c', '-S' or '-E' with multiple "
                    "files\ncompilation terminated.\n");
    }
    CommandOutcome outcome;
    for (const auto& input : request.inputs) {
        const bool assembly = request.assemble_only;
        const std::string object =
            request.output.value_or(replace_extension(input, assembly ? ".s" : ".o"));
        std::string content;
        if (assembly) {
            content = concat({"\t.file\t\"",
                              last_component(input),
                              "\"\n\t.text\n\t.ident\t\"GCC: (",
                              kGccPackage,
                              ") ",
                              kGccVersion,
                              "\"\n\t.section\t.note.GNU-stack,\"\",@progbits\n"});
        } else {
            content = elf_bytes(context);
        }
        outcome.writes.push_back({context.resolve(object),
                                  std::move(content),
                                  false,
                                  "-rw-r--r--",
                                  assembly ? 0 : std::size_t{1496}});
    }
    return outcome;
}

CommandOutcome cmd_gcc(ShellContext& context, const std::vector<std::string>& argv) {
    const std::string name(program_name(argv));
    if (auto answer = gcc_query(name, argv)) {
        return std::move(*answer);
    }
    const GccRequest request = parse_gcc(argv);

    CommandOutcome outcome;
    std::vector<const VfsNode*> sources;
    for (const auto& input : request.inputs) {
        const VfsNode* node = context.find(input);
        if (node == nullptr) {
            outcome.error += gcc_missing_input(context, name, input);
            outcome.status = 1;
            continue;
        }
        sources.push_back(node);
    }
    if (outcome.status != 0) {
        outcome.error += "compilation terminated.\n";
        return outcome;
    }
    if (sources.empty()) {
        return fail(name + ": fatal error: no input files\ncompilation terminated.\n");
    }
    if (request.compile_only || request.assemble_only) {
        return gcc_compile_only(context, name, request);
    }
    const bool has_main = std::any_of(sources.begin(), sources.end(), [](const VfsNode* node) {
        return node->content.find("main") != std::string::npos;
    });
    if (!has_main) {
        return fail(
            "/usr/bin/ld: /usr/lib/gcc/x86_64-linux-gnu/11/../../../x86_64-linux-gnu/Scrt1.o: in "
            "function `_start':\n(.text+0x1b): undefined reference to `main'\n"
            "collect2: error: ld returned 1 exit status\n");
    }
    outcome.writes.push_back({context.resolve(request.output.value_or("a.out")),
                              elf_bytes(context),
                              false,
                              "-rwxr-xr-x",
                              15960});
    return outcome;
}

// --- git --------------------------------------------------------------------

constexpr std::string_view kGitUsage =
    "usage: git [--version] [--help] [-C <path>] [-c <name>=<value>]\n"
    "           [--exec-path[=<path>]] [--html-path] [--man-path] [--info-path]\n"
    "           [-p | --paginate | -P | --no-pager] [--no-replace-objects] [--bare]\n"
    "           [--git-dir=<path>] [--work-tree=<path>] [--namespace=<name>]\n"
    "           [--super-prefix=<path>] [--config-env=<name>=<envvar>]\n"
    "           <command> [<args>]\n"
    "\n"
    "These are common Git commands used in various situations:\n"
    "\n"
    "start a working area (see also: git help tutorial)\n"
    "   clone     Clone a repository into a new directory\n"
    "   init      Create an empty Git repository or reinitialize an existing one\n"
    "\n"
    "work on the current change (see also: git help everyday)\n"
    "   add       Add file contents to the index\n"
    "   mv        Move or rename a file, a directory, or a symlink\n"
    "   restore   Restore working tree files\n"
    "   rm        Remove files from the working tree and from the index\n"
    "\n"
    "examine the history and state (see also: git help revisions)\n"
    "   bisect    Use binary search to find the commit that introduced a bug\n"
    "   diff      Show changes between commits, commit and working tree, etc\n"
    "   grep      Print lines matching a pattern\n"
    "   log       Show commit logs\n"
    "   show      Show various types of objects\n"
    "   status    Show the working tree status\n"
    "\n"
    "grow, mark and tweak your common history\n"
    "   branch    List, create, or delete branches\n"
    "   commit    Record changes to the repository\n"
    "   merge     Join two or more development histories together\n"
    "   rebase    Reapply commits on top of another base tip\n"
    "   reset     Reset current HEAD to the specified state\n"
    "   switch    Switch branches\n"
    "   tag       Create, list, delete or verify a tag object signed with GPG\n"
    "\n"
    "collaborate (see also: git help workflows)\n"
    "   fetch     Download objects and refs from another repository\n"
    "   pull      Fetch from and integrate with another repository or a local branch\n"
    "   push      Update remote refs along with local objects\n"
    "\n"
    "'git help -a' and 'git help -g' list available subcommands and some\n"
    "concept guides. See 'git help <command>' or 'git help <concept>'\n"
    "to read about a specific subcommand or concept.\n"
    "See 'git help git' for an overview of the system.\n";

constexpr std::string_view kGitInitHint =
    "hint: Using 'master' as the name for the initial branch. This default branch name\n"
    "hint: is subject to change. To configure the initial branch name to use in all\n"
    "hint: of your new repositories, which will suppress this warning, call:\n"
    "hint: \n"
    "hint: \tgit config --global init.defaultBranch <name>\n"
    "hint: \n"
    "hint: Names commonly chosen instead of 'master' are 'main', 'trunk' and\n"
    "hint: 'development'. The just-created branch can be renamed via this command:\n"
    "hint: \n"
    "hint: \tgit branch -m <name>\n";

/// The repository the working directory is in, found as git finds it: a
/// .git directory here or in a parent.
std::optional<std::string> git_repository(const ShellContext& context) {
    std::string directory = context.cwd;
    for (std::size_t depth = 0; depth <= Vfs::kMaxDepth; ++depth) {
        if (context.vfs.is_directory(join(directory, ".git"))) {
            return directory;
        }
        if (directory == "/") {
            break;
        }
        const auto slash = directory.find_last_of('/');
        directory = slash == 0 ? std::string("/") : directory.substr(0, slash);
    }
    return std::nullopt;
}

CommandOutcome git_init(ShellContext& context, const std::vector<std::string>& words) {
    bool quiet = false;
    std::string named = ".";
    for (std::size_t i = 1; i < words.size(); ++i) {
        if (words[i] == "-q" || words[i] == "--quiet") {
            quiet = true;
        } else if (!words[i].starts_with('-')) {
            named = words[i];
        }
    }
    const std::string directory = context.resolve(named);
    const std::string git = join(directory, ".git");
    if (context.vfs.is_directory(git)) {
        return ok(quiet ? std::string()
                        : "Reinitialized existing Git repository in " + git + "/\n");
    }
    // Checked where the links on the way lead, as the kernel checks.
    const std::string real = context.vfs.canonical(git, false).value_or(git);
    if (!may_write(context, real) || real.starts_with("/proc") || real.starts_with("/sys")) {
        return fail("fatal: cannot mkdir " + git + ": Permission denied\n", 128);
    }
    if (!context.vfs.is_directory(directory)) {
        (void)context.vfs.create_directory(directory);
    }
    for (const char* part :
         {"", "/branches", "/hooks", "/info", "/objects", "/refs", "/refs/heads", "/refs/tags"}) {
        (void)context.vfs.create_directory(git + part);
    }
    CommandOutcome outcome;
    outcome.writes.push_back({git + "/HEAD", "ref: refs/heads/master\n", false, {}, 0});
    outcome.writes.push_back({git + "/config",
                              "[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n"
                              "\tbare = false\n\tlogallrefupdates = true\n",
                              false,
                              {},
                              0});
    outcome.error = std::string(kGitInitHint);
    if (!quiet) {
        outcome.output = "Initialized empty Git repository in " + git + "/\n";
    }
    return outcome;
}

CommandOutcome git_clone(ShellContext& context, const std::vector<std::string>& words) {
    if (words.size() < 2) {
        return fail(
            "fatal: You must specify a repository to clone.\n\n"
            "usage: git clone [<options>] [--] <repo> [<dir>]\n",
            129);
    }
    const std::string& url = words[1];
    std::string directory = words.size() > 2 ? words[2] : last_component(url);
    if (directory.ends_with(".git") && words.size() <= 2) {
        directory.resize(directory.size() - 4);
    }
    if (const VfsNode* existing = context.find(directory);
        existing != nullptr && (!existing->is_directory || !existing->children.empty())) {
        return fail("fatal: destination path '" + directory +
                        "' already exists and is not an empty directory.\n",
                    128);
    }
    // The fetch dies in the middle, as a flaky TLS link makes it die: the
    // repository is never there, and nothing was fetched to keep it.
    return fail("Cloning into '" + directory +
                    "'...\n"
                    "error: RPC failed; curl 56 GnuTLS recv error (-9): Error decoding the "
                    "received TLS packet.\n"
                    "fatal: early EOF\n"
                    "fatal: fetch-pack: invalid index-pack output\n",
                128);
}

CommandOutcome cmd_git(ShellContext& context, const std::vector<std::string>& argv) {
    std::vector<std::string> words;
    for (std::size_t i = 1; i < argv.size(); ++i) {
        if ((argv[i] == "-C" || argv[i] == "-c") && words.empty() && i + 1 < argv.size()) {
            ++i;  // a directory or a setting: neither changes anything here
            continue;
        }
        if (words.empty() && argv[i].starts_with('-') && argv[i] != "--version" &&
            argv[i] != "--help") {
            continue;
        }
        words.push_back(argv[i]);
    }
    if (words.empty() || words.front() == "--help" || words.front() == "help") {
        CommandOutcome usage = ok(std::string(kGitUsage));
        usage.status = words.empty() ? 1 : 0;
        return usage;
    }
    const std::string& command = words.front();
    if (command == "--version" || command == "version") {
        return ok("git version 2.34.1\n");
    }
    if (command == "init") {
        return git_init(context, words);
    }
    if (command == "clone") {
        return git_clone(context, words);
    }
    if (command == "config") {
        // Setting a value succeeds; reading one finds nothing set.
        const auto values = std::count_if(words.begin() + 1, words.end(), [](const auto& word) {
            return !word.starts_with('-');
        });
        return values >= 2 ? ok() : fail({}, 1);
    }
    static const std::set<std::string, std::less<>> kRepositoryCommands = {
        "add",    "am",    "bisect", "blame",  "branch", "checkout", "cherry-pick",
        "commit", "diff",  "fetch",  "grep",   "log",    "merge",    "mv",
        "pull",   "push",  "rebase", "remote", "reset",  "restore",  "rm",
        "show",   "stash", "status", "switch", "tag"};
    if (!kRepositoryCommands.contains(command)) {
        return fail("git: '" + command + "' is not a git command. See 'git --help'.\n");
    }
    if (!git_repository(context)) {
        return fail("fatal: not a git repository (or any of the parent directories): .git\n", 128);
    }
    if (command == "status") {
        return ok(
            "On branch master\n\nNo commits yet\n\n"
            "nothing to commit (create/copy files and use \"git add\" to track)\n");
    }
    return ok();
}

// --- docker -----------------------------------------------------------------

constexpr std::string_view kDockerDaemon =
    "Cannot connect to the Docker daemon at unix:///var/run/docker.sock. Is the docker daemon "
    "running?\n";

CommandOutcome cmd_docker(ShellContext& /*context*/, const std::vector<std::string>& argv) {
    if (argv.size() < 2 || argv[1] == "--help" || argv[1] == "help") {
        return ok(
            "\nUsage:  docker [OPTIONS] COMMAND\n\n"
            "A self-sufficient runtime for containers\n\n"
            "Common Commands:\n"
            "  run         Create and run a new container from an image\n"
            "  exec        Execute a command in a running container\n"
            "  ps          List containers\n"
            "  build       Build an image from a Dockerfile\n"
            "  pull        Download an image from a registry\n"
            "  push        Upload an image to a registry\n"
            "  images      List images\n"
            "  login       Log in to a registry\n"
            "  logout      Log out from a registry\n"
            "  search      Search Docker Hub for images\n"
            "  version     Show the Docker version information\n"
            "  info        Display system-wide information\n\n"
            "Run 'docker COMMAND --help' for more information on a command.\n\n"
            "For more help on how to use Docker, head to https://docs.docker.com/go/guides/\n");
    }
    if (argv[1] == "--version" || argv[1] == "-v") {
        return ok("Docker version 24.0.5, build 24.0.5-0ubuntu1~22.04.1\n");
    }
    if (argv[1] == "version") {
        CommandOutcome outcome = fail(std::string(kDockerDaemon));
        outcome.output =
            "Client:\n"
            " Version:           24.0.5\n"
            " API version:       1.43\n"
            " Go version:        go1.20.3\n"
            " Git commit:        24.0.5-0ubuntu1~22.04.1\n"
            " Built:             Mon Aug 21 19:50:14 2023\n"
            " OS/Arch:           linux/amd64\n"
            " Context:           default\n";
        return outcome;
    }
    return fail(std::string(kDockerDaemon));
}

// --- nc, ssh, scp -----------------------------------------------------------

constexpr std::string_view kNcUsage =
    "usage: nc [-46CDdFhklNnrStUuvZz] [-I length] [-i interval] [-M ttl]\n"
    "\t  [-m minttl] [-O length] [-P proxy_username] [-p source_port]\n"
    "\t  [-q seconds] [-s sourceaddr] [-T keyword] [-V rtable] [-W recvlimit] [-w timeout]\n"
    "\t  [-X proxy_protocol] [-x proxy_address[:port]] \t  [destination] [port]\n";

CommandOutcome cmd_nc(ShellContext& /*context*/, const std::vector<std::string>& argv) {
    const Options options = parse_options(argv, "46CDdFhklNnrStUuvZz", "IiMmOPpqsTVWwXx");
    if (options.has('h')) {
        return fail("OpenBSD netcat (Debian patchlevel 1.218-4ubuntu1)\n" + std::string(kNcUsage));
    }
    if (options.unknown) {
        return fail("nc: invalid option -- '" + std::string(1, *options.unknown) + "'\n" +
                    std::string(kNcUsage));
    }
    const bool verbose = options.has('v');
    if (options.has('l')) {
        const auto port = options.value('p');
        if (options.operands.empty() && !port) {
            return fail("nc: missing port with option -l\n");
        }
        // The listener never sees a peer, and the session moves on.
        const std::string& listening = port ? *port : options.operands.back();
        return verbose ? fail("Listening on 0.0.0.0 " + listening + "\n", 0) : ok();
    }
    if (options.operands.size() < 2) {
        return fail(std::string(kNcUsage));
    }
    // Nothing leaves this host: every connection is refused.
    if (!verbose) {
        return fail({});
    }
    std::string error;
    for (std::size_t i = 1; i < options.operands.size(); ++i) {
        error += "nc: connect to " + options.operands.front() + " port " + options.operands[i] +
                 " (" + (options.has('u') ? "udp" : "tcp") + ") failed: Connection refused\n";
    }
    return fail(std::move(error));
}

constexpr std::string_view kSshOptionsWithValue = "BbcDEeFIiJLlmOoPpQRSWw";

/// The host part of [user@]host[:path].
std::string host_of(std::string_view destination) {
    if (const auto at = destination.find('@'); at != std::string_view::npos) {
        destination.remove_prefix(at + 1);
    }
    return std::string(destination.substr(0, destination.find(':')));
}

CommandOutcome cmd_ssh(ShellContext& /*context*/, const std::vector<std::string>& argv) {
    const Options options = parse_options(argv, "46AaCfGgKkMNnqsTtVvXxYy", kSshOptionsWithValue);
    if (options.has('V')) {
        return fail("OpenSSH_8.9p1 Ubuntu-3ubuntu0.4, OpenSSL 3.0.2 15 Mar 2022\n", 0);
    }
    if (options.operands.empty() || options.unknown) {
        return fail(
            (options.unknown ? "unknown option -- " + std::string(1, *options.unknown) + "\n"
                             : std::string()) +
                "usage: ssh [-46AaCfGgKkMNnqsTtVvXxYy] [-B bind_interface]\n"
                "           [-b bind_address] [-c cipher_spec] [-D [bind_address:]port]\n"
                "           [-E log_file] [-e escape_char] [-F configfile] [-I pkcs11]\n"
                "           [-i identity_file] [-J [user@]host[:port]] [-L address]\n"
                "           [-l login_name] [-m mac_spec] [-O ctl_cmd] [-o option] [-p port]\n"
                "           [-Q query_option] [-R address] [-S ctl_path] [-W host:port]\n"
                "           [-w local_tun[:remote_tun]] destination [command]\n",
            255);
    }
    return fail("ssh: connect to host " + host_of(options.operands.front()) + " port " +
                    options.value('p').value_or("22") + ": Connection refused\n",
                255);
}

CommandOutcome cmd_scp(ShellContext& context, const std::vector<std::string>& argv) {
    const Options options = parse_options(argv, "346ABCOpqRrsTv", "cDFiJloPS");
    if (options.operands.size() < 2 || options.unknown) {
        return fail(
            "usage: scp [-346ABCOpqRrsTv] [-c cipher] [-D sftp_server_path] [-F ssh_config]\n"
            "           [-i identity_file] [-J destination] [-l limit]\n"
            "           [-o ssh_option] [-P port] [-S program] source ... target\n");
    }
    for (const auto& word : options.operands) {
        if (const auto colon = word.find(':');
            colon != std::string::npos && word.find('/') > colon) {
            return fail("ssh: connect to host " + host_of(word) + " port " +
                        options.value('P').value_or("22") +
                        ": Connection refused\r\nlost connection\n");
        }
    }
    // Both ends local: scp copies as cp does.
    std::vector<std::string> copy{"cp"};
    if (options.has('r')) {
        copy.emplace_back("-r");
    }
    copy.insert(copy.end(), options.operands.begin(), options.operands.end());
    return cmd_cp(context, copy);
}

// --- accounts: passwd and useradd --------------------------------------------

struct Account {
    std::string name;
    long uid = -1;
};

std::vector<Account> accounts(const ShellContext& context) {
    std::vector<Account> out;
    const VfsNode* passwd = context.vfs.find("/etc/passwd");
    if (passwd == nullptr) {
        return out;
    }
    for (const auto& line : lines_of(passwd->content)) {
        const auto first = line.find(':');
        const auto second = line.find(':', first == std::string::npos ? first : first + 1);
        const auto third = line.find(':', second == std::string::npos ? second : second + 1);
        if (first == std::string::npos || second == std::string::npos ||
            third == std::string::npos) {
            continue;
        }
        Account account;
        account.name = line.substr(0, first);
        const std::string uid = line.substr(second + 1, third - second - 1);
        if (!uid.empty() && uid.size() < 10 && std::all_of(uid.begin(), uid.end(), [](char c) {
                return std::isdigit(static_cast<unsigned char>(c)) != 0;
            })) {
            account.uid = std::stol(uid);
        }
        out.push_back(std::move(account));
    }
    return out;
}

bool has_account(const ShellContext& context, std::string_view name) {
    const auto all = accounts(context);
    return std::any_of(
        all.begin(), all.end(), [&](const Account& account) { return account.name == name; });
}

/// Days since 1970-01-01 as MM/DD/YYYY, the way passwd -S prints the date
/// of the last change (Howard Hinnant's civil_from_days).
std::string date_of_day(long days) {
    const long z = days + 719468;
    const long era = (z >= 0 ? z : z - 146096) / 146097;
    const long doe = z - era * 146097;
    const long yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    const long doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    const long mp = (5 * doy + 2) / 153;
    const long day = doy - (153 * mp + 2) / 5 + 1;
    const long month = mp < 10 ? mp + 3 : mp - 9;
    const long year = yoe + era * 400 + (month <= 2 ? 1 : 0);
    const auto two = [](long value) { return (value < 10 ? "0" : "") + std::to_string(value); };
    return two(month) + "/" + two(day) + "/" + std::to_string(year);
}

/// The fields of a user's line in /etc/shadow, or empty.
std::vector<std::string> shadow_entry(const ShellContext& context, const std::string& user) {
    const VfsNode* shadow = context.vfs.find("/etc/shadow");
    if (shadow == nullptr) {
        return {};
    }
    for (const auto& line : lines_of(shadow->content)) {
        if (!line.starts_with(user + ":")) {
            continue;
        }
        std::vector<std::string> fields;
        std::size_t start = 0;
        while (true) {
            const auto colon = line.find(':', start);
            fields.push_back(
                line.substr(start, colon == std::string::npos ? colon : colon - start));
            if (colon == std::string::npos) {
                break;
            }
            start = colon + 1;
        }
        return fields;
    }
    return {};
}

/// Change the password field of a user in /etc/shadow, as the setuid
/// passwd may whoever runs it. The file only shrinks or grows by one hash,
/// so it is written in place, outside the session's write accounting.
void set_shadow_password(ShellContext& context,
                         const std::string& user,
                         const std::function<std::string(const std::string&)>& change) {
    const VfsNode* shadow = context.vfs.find("/etc/shadow");
    if (shadow == nullptr) {
        return;
    }
    std::string out;
    for (const auto& line : lines_of(shadow->content)) {
        if (!line.starts_with(user + ":")) {
            out += line + "\n";
            continue;
        }
        const auto first = line.find(':');
        const auto second = line.find(':', first + 1);
        const auto third = line.find(':', second == std::string::npos ? second : second + 1);
        if (second == std::string::npos || third == std::string::npos) {
            out += line + "\n";
            continue;
        }
        out += user + ":" + change(line.substr(first + 1, second - first - 1)) + ":20759" +
               line.substr(third) + "\n";
    }
    (void)context.vfs.write_file("/etc/shadow", out, false);
}

/// A yescrypt hash in the shape Ubuntu 22.04 writes, made from the new
/// password without any real hashing: nobody can check it against anything.
std::string fake_hash(const std::string& user, const std::string& password) {
    static constexpr std::string_view kAlphabet =
        "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    std::size_t state = std::hash<std::string>{}(user + ":" + password);
    const auto letters = [&](std::size_t count) {
        std::string out;
        for (std::size_t i = 0; i < count; ++i) {
            state = state * 6364136223846793005ULL + 1442695040888963407ULL;
            out += kAlphabet[(state >> 33U) % kAlphabet.size()];
        }
        return out;
    };
    const std::string salt = letters(22);
    return "$y$j9T$" + salt + "$" + letters(43);
}

std::string passwd_status(const ShellContext& context, const std::string& user) {
    const auto fields = shadow_entry(context, user);
    if (fields.size() < 3) {
        return user + " L 01/01/1970 0 99999 7 -1\n";
    }
    const std::string& hash = fields[1];
    const char* status = "P";
    if (hash.empty()) {
        status = "NP";
    } else if (hash.starts_with('!') || hash.starts_with('*')) {
        status = "L";
    }
    long day = 0;
    if (!fields[2].empty() && fields[2].size() < 8 &&
        std::all_of(
            fields[2].begin(), fields[2].end(), [](char c) { return c >= '0' && c <= '9'; })) {
        day = std::stol(fields[2]);
    }
    return user + " " + status + " " + date_of_day(day) + " 0 99999 7 -1\n";
}

CommandOutcome cmd_passwd(ShellContext& context, const std::vector<std::string>& argv) {
    const Options options = parse_options(argv, "adelSuk", "inwx");
    const std::string user = options.operands.empty() ? context.username : options.operands.front();
    if (user != context.username && context.username != "root") {
        return fail("passwd: You may not view or modify password information for " + user + ".\n");
    }
    if (!has_account(context, user)) {
        return fail("passwd: user '" + user + "' does not exist\n");
    }
    if (options.has('S')) {
        return ok(passwd_status(context, user));
    }
    if (options.has('l') || options.has('u') || options.has('d')) {
        if (context.username != "root") {
            return fail("passwd: Permission denied.\n");
        }
        set_shadow_password(context, user, [&](const std::string& hash) {
            if (options.has('d')) {
                return std::string();
            }
            if (options.has('l')) {
                return hash.starts_with('!') ? hash : "!" + hash;
            }
            return hash.starts_with('!') ? hash.substr(1) : hash;
        });
        return fail("passwd: password changed.\n", 0);
    }
    if (options.has('e')) {
        return fail("passwd: password expiry information changed.\n", 0);
    }
    // The prompts and the verdict go to the terminal through PAM, which is
    // standard error here. The answers come from standard input.
    const auto answers = lines_of(context.input);
    std::string error;
    std::size_t next = 0;
    if (context.username != "root") {
        error += "Changing password for " + user + ".\nCurrent password: ";
        ++next;
    }
    error += "New password: ";
    const std::string first = next < answers.size() ? answers[next] : std::string();
    if (first.empty()) {
        return fail(error +
                        "\nNo password has been supplied.\npasswd: Authentication token "
                        "manipulation error\npasswd: password unchanged\n",
                    10);
    }
    error += "Retype new password: ";
    const std::string second = next + 1 < answers.size() ? answers[next + 1] : std::string();
    if (first != second) {
        return fail(error +
                        "Sorry, passwords do not match.\npasswd: Authentication token "
                        "manipulation error\npasswd: password unchanged\n",
                    10);
    }
    set_shadow_password(
        context, user, [&](const std::string& /*hash*/) { return fake_hash(user, first); });
    return fail(error + "passwd: password updated successfully\n", 0);
}

constexpr std::string_view kUseraddUsage =
    "Usage: useradd [options] LOGIN\n"
    "       useradd -D\n"
    "       useradd -D [options]\n"
    "\n"
    "Options:\n"
    "      --badnames                do not check for bad names\n"
    "  -b, --base-dir BASE_DIR       base directory for the home directory of the\n"
    "                                new account\n"
    "      --btrfs-subvolume-home    use BTRFS subvolume for home directory\n"
    "  -c, --comment COMMENT         GECOS field of the new account\n"
    "  -d, --home-dir HOME_DIR       home directory of the new account\n"
    "  -D, --defaults                print or change default useradd configuration\n"
    "  -e, --expiredate EXPIRE_DATE  expiration date of the new account\n"
    "  -f, --inactive INACTIVE       password inactivity period of the new account\n"
    "  -g, --gid GROUP               name or ID of the primary group of the new\n"
    "                                account\n"
    "  -G, --groups GROUPS           list of supplementary groups of the new\n"
    "                                account\n"
    "  -h, --help                    display this help message and exit\n"
    "  -k, --skel SKEL_DIR           use this alternative skeleton directory\n"
    "  -K, --key KEY=VALUE           override /etc/login.defs defaults\n"
    "  -l, --no-log-init             do not add the user to the lastlog and\n"
    "                                faillog databases\n"
    "  -m, --create-home             create the user's home directory\n"
    "  -M, --no-create-home          do not create the user's home directory\n"
    "  -N, --no-user-group           do not create a group with the same name as\n"
    "                                the user\n"
    "  -o, --non-unique              allow to create users with duplicate\n"
    "                                (non-unique) UID\n"
    "  -p, --password PASSWORD       encrypted password of the new account\n"
    "  -r, --system                  create a system account\n"
    "  -R, --root CHROOT_DIR         directory to chroot into\n"
    "  -P, --prefix PREFIX_DIR       prefix directory where are located the /etc/* files\n"
    "  -s, --shell SHELL             login shell of the new account\n"
    "  -u, --uid UID                 user ID of the new account\n"
    "  -U, --user-group              create a group with the same name as the user\n"
    "  -Z, --selinux-user SEUSER     use a specific SEUSER for the SELinux user mapping\n"
    "      --extrausers              Use the extra users database\n"
    "\n";

bool valid_user_name(std::string_view name) {
    if (name.empty() || name.size() > 32 || name == "." || name == "..") {
        return false;
    }
    const auto lower = [](char c) { return (c >= 'a' && c <= 'z') || c == '_'; };
    if (!lower(name.front())) {
        return false;
    }
    for (std::size_t i = 1; i < name.size(); ++i) {
        const char c = name[i];
        // A trailing $ is allowed, for Samba machine accounts.
        const bool digit = c >= '0' && c <= '9';
        const bool trailing_dollar = c == '$' && i + 1 == name.size();
        const bool allowed = lower(c) || digit || c == '-' || trailing_dollar;
        if (!allowed) {
            return false;
        }
    }
    return true;
}

/// /etc/group with `user` added to each group in `groups` (comma separated).
/// Empty when a group does not exist, and `missing` names it.
std::optional<std::string> group_file_with(const std::string& content,
                                           const std::string& user,
                                           std::string_view groups,
                                           std::string& missing) {
    std::vector<std::string> wanted;
    std::size_t start = 0;
    while (start <= groups.size() && !groups.empty()) {
        const auto comma = groups.find(',', start);
        wanted.emplace_back(
            groups.substr(start, comma == std::string_view::npos ? comma : comma - start));
        if (comma == std::string_view::npos) {
            break;
        }
        start = comma + 1;
    }
    std::string out;
    std::set<std::string, std::less<>> found;
    for (auto line : lines_of(content)) {
        const std::string name = line.substr(0, line.find(':'));
        if (std::find(wanted.begin(), wanted.end(), name) != wanted.end()) {
            found.insert(name);
            line += line.ends_with(':') ? user : "," + user;
        }
        out += line + "\n";
    }
    for (const auto& name : wanted) {
        if (!found.contains(name)) {
            missing = name;
            return std::nullopt;
        }
    }
    return out;
}

/// The numeric id of a group given by name or number, from /etc/group.
std::optional<std::string> group_id(const std::string& content, const std::string& group) {
    for (const auto& line : lines_of(content)) {
        const auto first = line.find(':');
        const auto second = first == std::string::npos ? first : line.find(':', first + 1);
        const auto third = second == std::string::npos ? second : line.find(':', second + 1);
        if (third == std::string::npos) {
            continue;
        }
        std::string id = line.substr(second + 1, third - second - 1);
        if (line.substr(0, first) == group || id == group) {
            return id;
        }
    }
    return std::nullopt;
}

/// useradd -m: the home, owned by the user, with a copy of /etc/skel. The
/// skeleton is three small files of the host's own, so the copy is made
/// here rather than charged as the attacker's writes; the node limit still
/// applies.
void make_home(ShellContext& context,
               CommandOutcome& outcome,
               const std::string& home,
               const std::string& user) {
    const std::string real = context.vfs.canonical(home, false).value_or(home);
    if (context.vfs.find(real) != nullptr) {
        outcome.error += "useradd: warning: the home directory " + home +
                         " already exists.\nuseradd: Not copying any file from skel directory "
                         "into it.\n";
        return;
    }
    if (!may_write(context, real) || real.starts_with("/proc") || real.starts_with("/sys") ||
        !context.vfs.create_directory(real)) {
        outcome.error += "useradd: cannot create directory " + home + "\n";
        outcome.status = 12;
        return;
    }
    (void)context.vfs.set_owner(real, user, user);
    const VfsNode* skel = context.vfs.find("/etc/skel");
    if (skel == nullptr || !skel->is_directory) {
        return;
    }
    for (const auto& [name, file] : skel->children) {
        if (file.is_directory || file.is_link()) {
            continue;
        }
        const std::string path = join(real, name);
        if (context.create_file(path, file.content)) {
            (void)context.vfs.set_owner(path, user, user);
        }
    }
}

/// The new account's uid: -u's, or one past the highest regular uid.
/// Sets `id`, or returns the failure.
std::optional<CommandOutcome> choose_uid(const ShellContext& context,
                                         const Options& options,
                                         std::string& id) {
    long uid = 1000;
    const auto known = accounts(context);
    for (const auto& account : known) {
        if (account.uid >= uid && account.uid < 60000) {
            uid = account.uid + 1;
        }
    }
    if (const auto given = options.value('u')) {
        if (given->empty() || given->size() >= 10 ||
            !std::all_of(
                given->begin(), given->end(), [](char c) { return c >= '0' && c <= '9'; })) {
            return fail("useradd: invalid user ID '" + *given + "'\n", 3);
        }
        uid = std::stol(*given);
        if (!options.has('o') && std::any_of(known.begin(), known.end(), [&](const Account& a) {
                return a.uid == uid;
            })) {
            return fail("useradd: UID " + *given + " is not unique\n", 4);
        }
    }
    id = std::to_string(uid);
    return std::nullopt;
}

CommandOutcome cmd_useradd(ShellContext& context, const std::vector<std::string>& argv) {
    const Options options = parse_options(argv, "DhlmMNorU", "bcdefgGkKpRPsuZ");
    if (options.has('h') || options.has("--help")) {
        return ok(std::string(kUseraddUsage));
    }
    if (context.username != "root") {
        return fail(
            "useradd: Permission denied.\nuseradd: cannot lock /etc/passwd; try again later.\n");
    }
    if (options.operands.size() != 1 || options.unknown) {
        return fail(std::string(kUseraddUsage), 2);
    }
    const std::string& user = options.operands.front();
    if (!valid_user_name(user)) {
        return fail("useradd: invalid user name '" + user + "'\n", 3);
    }
    if (has_account(context, user)) {
        return fail("useradd: user '" + user + "' already exists\n", 9);
    }
    const VfsNode* group_file = context.vfs.find("/etc/group");
    const std::string groups = group_file == nullptr ? std::string() : group_file->content;
    if (!options.value('g') && groups.find("\n" + user + ":") != std::string::npos) {
        return fail("useradd: group " + user +
                        " exists - if you want to add this user to that group, use -g.\n",
                    9);
    }
    std::string with_groups = groups;
    if (const auto supplementary = options.value('G')) {
        std::string missing;
        auto updated = group_file_with(groups, user, *supplementary, missing);
        if (!updated) {
            return fail("useradd: group '" + missing + "' does not exist\n", 6);
        }
        with_groups = std::move(*updated);
    }

    std::string id;
    if (auto problem = choose_uid(context, options, id)) {
        return std::move(*problem);
    }
    const std::string home = options.value('d').value_or("/home/" + user);
    const std::string shell = options.value('s').value_or("/bin/sh");
    std::string gid = id;
    if (const auto group = options.value('g')) {
        const auto found = group_id(groups, *group);
        if (!found) {
            return fail("useradd: group '" + *group + "' does not exist\n", 6);
        }
        gid = *found;
    }

    CommandOutcome outcome;
    outcome.writes.push_back({"/etc/passwd",
                              user + ":x:" + id + ":" + gid + ":" +
                                  options.value('c').value_or("") + ":" + home + ":" + shell + "\n",
                              true,
                              {},
                              0});
    if (!options.value('g')) {
        with_groups += user + ":x:" + id + ":\n";
    }
    outcome.writes.push_back({"/etc/group", with_groups, false, {}, 0});
    if (context.vfs.exists("/etc/shadow")) {
        outcome.writes.push_back(
            {"/etc/shadow",
             user + ":" + options.value('p').value_or("!") + ":20759:0:99999:7:::\n",
             true,
             {},
             0});
    }
    if (options.has('m')) {
        make_home(context, outcome, home, user);
    }
    return outcome;
}

// --- iptables ---------------------------------------------------------------

/// /usr/sbin/iptables leads to xtables-nft-multi, as Ubuntu 22.04 sets the
/// alternative; iptables-legacy is the old backend, still installed.
std::string iptables_name(const std::vector<std::string>& argv) {
    return program_name(argv) == "iptables-legacy" ? "iptables v1.8.7 (legacy)"
                                                   : "iptables v1.8.7 (nf_tables)";
}

std::vector<std::string> chains_of(std::string_view table) {
    if (table == "nat") {
        return {"PREROUTING", "INPUT", "OUTPUT", "POSTROUTING"};
    }
    if (table == "mangle") {
        return {"PREROUTING", "INPUT", "FORWARD", "OUTPUT", "POSTROUTING"};
    }
    if (table == "raw") {
        return {"PREROUTING", "OUTPUT"};
    }
    return {"INPUT", "FORWARD", "OUTPUT"};
}

CommandOutcome cmd_iptables(ShellContext& context, const std::vector<std::string>& argv) {
    const Options options = parse_options(argv, "LSFXZnvxh46", "ADIRNPtEjpsdiomg");
    if (options.has('V') || options.has("--version")) {
        return ok(iptables_name(argv) + "\n");
    }
    const std::string table = options.value('t').value_or("filter");
    const bool legacy = program_name(argv) == "iptables-legacy";
    if (context.username != "root") {
        if (!legacy) {
            return fail(iptables_name(argv) +
                            ": Could not fetch rule set generation id: Permission denied (you "
                            "must be root)\n",
                        4);
        }
        return fail(iptables_name(argv) + ": can't initialize iptables table `" + table +
                        "': Permission denied (you must be root)\n"
                        "Perhaps iptables or your kernel needs to be upgraded.\n",
                    3);
    }
    if (table != "filter" && table != "nat" && table != "mangle" && table != "raw" &&
        table != "security") {
        return fail(iptables_name(argv) + ": can't initialize iptables table `" + table +
                        "': Table does not exist (do you need to insmod?)\n"
                        "Perhaps iptables or your kernel needs to be upgraded.\n",
                    3);
    }
    const auto chains = chains_of(table);
    if (options.has('L') || options.has("--list")) {
        const bool verbose = options.has('v');
        std::string out;
        for (const auto& chain : chains) {
            if (!out.empty()) {
                out += "\n";
            }
            out += "Chain " + chain + " (policy ACCEPT" + (verbose ? " 0 packets, 0 bytes" : "") +
                   ")\n";
            out += verbose ? " pkts bytes target     prot opt in     out     source               "
                             "destination         \n"
                           : "target     prot opt source               destination         \n";
        }
        return ok(std::move(out));
    }
    if (options.has('S')) {
        std::string out;
        for (const auto& chain : chains) {
            out += "-P " + chain + " ACCEPT\n";
        }
        return ok(std::move(out));
    }
    if (options.value('D')) {
        // No rule is ever stored, so none matches.
        return fail("iptables: Bad rule (does a matching rule exist in that chain?).\n");
    }
    if (options.value('A') || options.value('I') || options.value('N') || options.value('P') ||
        options.value('R') || options.value('E') || options.has('F') || options.has('X') ||
        options.has('Z')) {
        return ok();
    }
    return fail(iptables_name(argv) +
                    ": no command specified\nTry `iptables -h' or 'iptables --help' for more "
                    "information.\n",
                2);
}

}  // namespace

void CommandRegistry::add_host_programs() {
    add("cp", cmd_cp);
    add("mv", cmd_mv);
    add("tar", cmd_tar);
    add("gcc", cmd_gcc);
    add("gcc-11", cmd_gcc);
    add("git", cmd_git);
    add("docker", cmd_docker);
    add("nc", cmd_nc);
    add("nc.openbsd", cmd_nc);
    add("ssh", cmd_ssh);
    add("scp", cmd_scp);
    add("passwd", cmd_passwd);
    add("useradd", cmd_useradd);
    add("iptables", cmd_iptables);
    add("iptables-legacy", cmd_iptables);
    add("iptables-nft", cmd_iptables);
}

}  // namespace arapuca::ssh
