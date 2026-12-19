#include <arapuca/core/limits.hpp>
#include <arapuca/core/logging.hpp>
#include <arapuca/ssh/vfs.hpp>

#include <yaml-cpp/yaml.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <ctime>
#include <fstream>
#include <initializer_list>
#include <optional>
#include <ranges>
#include <set>
#include <sstream>
#include <tuple>
#include <utility>
#include <vector>

namespace arapuca::ssh {
namespace {

/// The first 64 bytes of an x86-64 PIE executable, as Ubuntu 22.04 builds
/// its programs. Loaders read these bytes from /bin/echo or /bin/ls to choose
/// which architecture to download, so a program file starts with them.
std::string elf_header() {
    static constexpr std::array<unsigned char, 64> kHeader = {
        0x7f, 'E',  'L',  'F',  0x02, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x03, 0x00, 0x3e, 0x00, 0x01, 0x00, 0x00, 0x00, 0x60, 0x6d,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x28, 0x13, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x40, 0x00, 0x38, 0x00, 0x0d, 0x00, 0x40, 0x00, 0x1f, 0x00, 0x1e, 0x00};
    std::string out;
    out.reserve(kHeader.size());
    for (const unsigned char byte : kHeader) {
        out.push_back(static_cast<char>(byte));
    }
    return out;
}

/// The 52 byte header of a 32-bit ARM program or library, as a HiSilicon
/// uClibc toolchain links them for the ARM926EJ-S: little endian, EABI
/// version 5, soft float. A program is ET_EXEC at 0x8000, a library ET_DYN
/// at 0. The section table ends the file, so its offset follows from the
/// size `ls -l` shows, and no two files of different sizes look alike.
/// Mirai's loader reads exactly these 52 bytes of /bin/echo with dd to
/// choose its arm build.
std::string arm_elf_header(bool library, std::size_t size) {
    constexpr std::uint32_t kSectionBytes = 40;
    const std::uint16_t sections = library ? 22 : 24;
    const std::uint32_t table = sections * kSectionBytes;
    const auto file = static_cast<std::uint32_t>(std::max<std::size_t>(size, 4096));
    const std::uint32_t entry = library ? 0x00000f60U : 0x0000c1d0U;
    std::string out = {
        "\x7f"
        "ELF\x01\x01\x01",
        7};
    out.append(9, '\0');
    const auto put16 = [&out](std::uint32_t value) {
        out.push_back(static_cast<char>(value & 0xffU));
        out.push_back(static_cast<char>((value >> 8U) & 0xffU));
    };
    const auto put32 = [&put16](std::uint32_t value) {
        put16(value & 0xffffU);
        put16(value >> 16U);
    };
    put16(library ? 3 : 2);                    // e_type
    put16(0x28);                               // e_machine: ARM
    put32(1);                                  // e_version
    put32(entry);                              // e_entry
    put32(52);                                 // e_phoff
    put32(file - table);                       // e_shoff
    put32(0x05000000U | (library ? 0U : 2U));  // e_flags: EABI5, entry point
    put16(52);                                 // e_ehsize
    put16(32);                                 // e_phentsize
    put16(library ? 4 : 6);                    // e_phnum
    put16(kSectionBytes);                      // e_shentsize
    put16(sections);                           // e_shnum
    put16(sections - 1U);                      // e_shstrndx
    return out;
}

/// The first 10 bytes of a gzip member, as gzip -9 writes the manual pages
/// under /usr/share/man: magic, deflate, no name, no time, maximum
/// compression, Unix. `file` and `zcat | head` look at these.
std::string gzip_header() {
    return {"\x1f\x8b\x08\x00\x00\x00\x00\x00\x02\x03", 10};
}

/// The header an `elf:` key asks for: `true` is an x86-64 program of the
/// Ubuntu host, `arm` and `arm-lib` a program and a library of the device.
std::optional<std::string> elf_content(const YAML::Node& node) {
    if (!node["elf"]) {
        return std::nullopt;
    }
    const auto kind = node["elf"].as<std::string>();
    const std::size_t size = node["size"] ? node["size"].as<std::size_t>() : 0;
    if (kind == "arm" || kind == "arm-lib") {
        return arm_elf_header(kind == "arm-lib", size);
    }
    if (kind == "true") {
        return elf_header();
    }
    return std::nullopt;
}

/// Report keys a mapping does not know, same wording as
/// Config::check_keys. A misspelled `content` is otherwise silently ignored
/// and the file loads empty, which reads as a trap that says nothing rather
/// than a broken description.
void warn_unknown_keys(const YAML::Node& node,
                       const std::string& section,
                       std::initializer_list<std::string_view> known) {
    if (!node.IsMap()) {
        return;
    }
    for (const auto& item : node) {
        const auto key = item.first.as<std::string>();
        if (std::find(known.begin(), known.end(), key) == known.end()) {
            core::log().warn("unknown key '{}.{}' ignored", section, key);
        }
    }
}

/// The type of one entry and what goes with it: the mode, and a file's
/// content and size or a link's target.
void load_entry(const YAML::Node& node, VfsNode& target) {
    const std::string type = node["type"] ? node["type"].as<std::string>() : "file";
    if (type == "dir" || type == "directory") {
        target.is_directory = true;
        target.mode = node["mode"] ? node["mode"].as<std::string>() : "drwxr-xr-x";
    } else if (type == "file") {
        target.is_directory = false;
        target.mode = node["mode"] ? node["mode"].as<std::string>() : "-rw-r--r--";
        if (node["content"]) {
            target.content = node["content"].as<std::string>();
        }
        if (auto header = elf_content(node)) {
            target.content = std::move(*header);
        }
        if (node["gzip"] && node["gzip"].as<bool>()) {
            target.content = gzip_header();
        }
        if (node["size"]) {
            target.declared_size = node["size"].as<std::size_t>();
        }
    } else if (type == "link") {
        target.is_directory = false;
        target.mode = "lrwxrwxrwx";
        target.link_target = node["target"] ? node["target"].as<std::string>() : std::string();
        if (target.link_target.empty() || target.link_target.size() > Vfs::kMaxPathLength ||
            target.link_target.find('\0') != std::string::npos) {
            throw VfsError("a link needs a target of at most the path length limit");
        }
    } else {
        throw VfsError("unknown filesystem entry type '" + type + "'");
    }
}

/// parse_ls_mtime for today, in UTC: the loader's clock.
std::optional<std::tuple<int, int, int, int, int>> ls_mtime_key(const std::string& mtime) {
    const std::time_t now = std::chrono::system_clock::to_time_t(std::chrono::system_clock::now());
    std::tm utc{};
    if (::gmtime_r(&now, &utc) == nullptr) {
        return std::nullopt;
    }
    return detail::parse_ls_mtime(mtime, utc.tm_year + 1900, utc.tm_mon + 1, utc.tm_mday);
}

// NOLINTNEXTLINE(misc-no-recursion)
void collect_nodes(VfsNode& node, std::vector<VfsNode*>& out) {
    out.push_back(&node);
    for (auto& [name, child] : node.children) {
        collect_nodes(child, out);
    }
}

// NOLINTNEXTLINE(misc-no-recursion)
void collect_paths(VfsNode& node,
                   const std::string& path,
                   std::vector<std::pair<std::string, VfsNode*>>& out) {
    out.emplace_back(path, &node);
    for (auto& [name, child] : node.children) {
        std::string child_path = path == "/" ? std::string{} : path;
        child_path += '/';
        child_path += name;
        collect_paths(child, child_path, out);
    }
}

/// A scattered inode for a path: FNV-1a through a splitmix finalizer,
/// spread over the range a 79G ext4 numbers its files in. The same
/// path numbers the same on every load, and neighbours in a listing
/// are not neighbours in number, as on a filesystem that has lived.
std::size_t scattered_inode(std::string_view path) {
    std::uint64_t hash = 1469598103934665603ULL;
    for (const char c : path) {
        hash ^= static_cast<unsigned char>(c);
        hash *= 1099511628211ULL;
    }
    hash ^= hash >> 33U;
    hash *= 0xff51afd7ed558ccdULL;
    hash ^= hash >> 33U;
    hash *= 0xc4ceb9fe1a85ec53ULL;
    hash ^= hash >> 33U;
    return 262144 + static_cast<std::size_t>(hash % (1ULL << 20U));
}

// Recursion is how a tree is built. The depth argument bounds it, and the
// bound is checked on the first line.
// NOLINTNEXTLINE(misc-no-recursion)
void build_tree(const YAML::Node& node,
                VfsNode& target,
                std::size_t depth,
                const std::string& mtime,
                const std::string& path) {
    if (depth > Vfs::kMaxDepth) {
        throw VfsError("filesystem description nests deeper than the allowed limit");
    }
    if (!node.IsMap()) {
        throw VfsError("every filesystem entry must be a mapping");
    }

    warn_unknown_keys(node,
                      "filesystem entry " + path,
                      {"type",
                       "mode",
                       "content",
                       "elf",
                       "gzip",
                       "size",
                       "target",
                       "owner",
                       "group",
                       "mtime",
                       "children"});
    load_entry(node, target);

    if (!mtime.empty()) {
        target.mtime = mtime;
    }
    if (node["owner"]) {
        target.owner = node["owner"].as<std::string>();
    }
    if (node["group"]) {
        target.group = node["group"].as<std::string>();
    }
    if (node["mtime"]) {
        target.mtime = node["mtime"].as<std::string>();
    }

    if (const YAML::Node children = node["children"]) {
        if (!target.is_directory) {
            throw VfsError("a file entry cannot have children");
        }
        if (!children.IsMap()) {
            throw VfsError("children must be a mapping of name to entry");
        }
        for (const auto& child : children) {
            const auto name = child.first.as<std::string>();
            if (name.empty() || name == "." || name == ".." ||
                name.find('/') != std::string::npos) {
                throw VfsError("invalid entry name '" + name + "'");
            }
            std::string child_path = path;
            child_path += '/';
            child_path += name;
            build_tree(child.second, target.children[name], depth + 1, mtime, child_path);
        }
    }
}

/// Append the components of `path` to `parts`, resolving `.` and `..` as it
/// goes. Returns false when the result would pass the depth bound.
///
/// Used for both the working directory and the path argument. An earlier
/// version normalised only the argument and copied the working directory
/// verbatim, so a working directory containing `..` passed straight into the
/// result. The fake shell only ever stores an already resolved path there, so
/// nothing was reachable, but the function's contract says it never returns a
/// path outside the virtual root, and as written that was not true. The fuzz
/// target found it.
bool append_normalized(std::vector<std::string_view>& parts, std::string_view path) {
    for (const auto& component : split_path(path)) {
        if (component == ".") {
            continue;
        }
        if (component == "..") {
            // At the root this is a no op, which is what a real kernel does
            // with /.. and is what stops any traversal out of the tree.
            if (!parts.empty()) {
                parts.pop_back();
            }
            continue;
        }
        if (parts.size() >= Vfs::kMaxDepth) {
            return false;
        }
        parts.push_back(component);
    }
    return true;
}

}  // namespace

std::string VfsNode::staged_content(std::size_t limit) const {
    const std::size_t wanted = std::min(size(), limit);
    if (content.size() >= wanted) {
        return content.substr(0, wanted);
    }
    std::string out = content;
    out.resize(wanted);
    // Deterministic bytes after the header, seeded by the header and
    // the declared size so a copy hashes like the original.
    std::uint64_t state = 1469598103934665603ULL ^ declared_size;
    for (const char c : content) {
        state = (state ^ static_cast<unsigned char>(c)) * 1099511628211ULL;
    }
    state |= 1ULL;
    for (std::size_t i = content.size(); i < wanted; ++i) {
        state ^= state << 13U;
        state ^= state >> 7U;
        state ^= state << 17U;
        out[i] = static_cast<char>(state >> 32U);
    }
    return out;
}

std::size_t VfsNode::size() const {
    if (is_directory) {
        return 4096;
    }
    if (is_link()) {
        return link_target.size();
    }
    return std::max(declared_size, content.size());
}

std::vector<std::string_view> split_path(std::string_view path) {
    std::vector<std::string_view> parts;
    std::size_t index = 0;
    while (index < path.size()) {
        while (index < path.size() && path[index] == '/') {
            ++index;
        }
        const std::size_t start = index;
        while (index < path.size() && path[index] != '/') {
            ++index;
        }
        if (index > start) {
            parts.push_back(path.substr(start, index - start));
        }
    }
    return parts;
}

Vfs::Vfs() {
    root_.is_directory = true;
    root_.mode = "drwxr-xr-x";
    root_.inode = 2;  // ext4's root
}

// One load pass over the declared tree, kept whole.
// NOLINTNEXTLINE(readability-function-cognitive-complexity)
Vfs Vfs::from_yaml(const std::string& yaml_text) {
    Vfs vfs;

    YAML::Node root;
    try {
        root = YAML::Load(yaml_text);
    } catch (const YAML::Exception& error) {
        throw VfsError(std::string("cannot parse filesystem description: ") + error.what());
    }

    if (!root || root.IsNull()) {
        return vfs;
    }

    // The .as<>() calls below throw YAML::BadConversion on a mistyped
    // value, which is the same malformed file as a syntax error: it comes
    // back as the loader's own error, never as a raw YAML exception.
    try {
        const YAML::Node tree = root.IsMap() && root["root"] ? root["root"] : root;
        if (!tree.IsMap()) {
            throw VfsError("filesystem description must be a mapping");
        }
        if (root.IsMap() && root["root"]) {
            // Only with a "root" key does this level have attributes of its own.
            // A bare mapping's keys are entry names, checked one by one in
            // build_tree below.
            warn_unknown_keys(root, "filesystem", {"root", "mtime"});
        }

        // A top level "mtime" dates every entry that names no time of its own,
        // as a firmware image built on one day does.
        const std::string mtime =
            root.IsMap() && root["root"] && root["mtime"] ? root["mtime"].as<std::string>() : "";

        // The document describes the children of /, so a top level "root" key is
        // optional sugar rather than another level of nesting.
        if (tree["children"] || tree["type"]) {
            build_tree(tree, vfs.root_, 0, mtime, "/");
            vfs.root_.is_directory = true;
        } else {
            if (!mtime.empty()) {
                vfs.root_.mtime = mtime;
            }
            for (const auto& child : tree) {
                const auto name = child.first.as<std::string>();
                if (name.empty() || name.find('/') != std::string::npos) {
                    throw VfsError("invalid top level entry name '" + name + "'");
                }
                build_tree(child.second, vfs.root_.children[name], 1, mtime, "/" + name);
            }
        }
    } catch (const YAML::Exception& error) {
        throw VfsError(std::string("cannot parse filesystem description: ") + error.what());
    }

    // The loader dates every entry, but the order `test -nt`/`-ot` reads
    // is a sequence number, and until now only files a session wrote got
    // one: two fixture files compared equal whatever their mtimes said.
    // Order the loaded tree by its mtimes, ties sharing one step, so
    // -nt and -ot read the dates the filesystem was described with, and
    // a file written from now on still lands after all of them.
    std::vector<VfsNode*> nodes;
    collect_nodes(vfs.root_, nodes);
    std::ranges::stable_sort(nodes, [](const VfsNode* a, const VfsNode* b) {
        static constexpr std::tuple<int, int, int, int, int> kOldest{0, 0, 0, 0, 0};
        return ls_mtime_key(a->mtime).value_or(kOldest) < ls_mtime_key(b->mtime).value_or(kOldest);
    });
    std::size_t order = 0;
    std::optional<std::tuple<int, int, int, int, int>> last;
    for (VfsNode* node : nodes) {
        const auto key = ls_mtime_key(node->mtime).value_or(std::tuple{0, 0, 0, 0, 0});
        if (!last.has_value() || *last != key) {
            ++order;
            last = key;
        }
        node->mtime_order = order;
    }
    vfs.mtime_order_ = order;

    // Every node an inode, scattered by path so the same tree numbers
    // the same on every load but a listing does not read 1, 2, 3 in
    // name order: stat, ls -i and find -ls agree, and none of them
    // prints the 0 a fresh node starts with. Collisions step forward
    // until free, which is rare in a range this wide.
    std::vector<std::pair<std::string, VfsNode*>> in_tree_order;
    collect_paths(vfs.root_, "/", in_tree_order);
    std::set<std::size_t> taken{2};
    for (auto& [path, node] : in_tree_order) {
        if (node->inode != 0) {
            taken.insert(node->inode);
            continue;
        }
        std::size_t inode = scattered_inode(path);
        while (taken.contains(inode)) {
            ++inode;
        }
        node->inode = inode;
        taken.insert(inode);
        vfs.next_inode_ = std::max(vfs.next_inode_, inode);
    }

    return vfs;
}

Vfs Vfs::from_file(const std::filesystem::path& path) {
    const std::ifstream input(path);
    if (!input) {
        throw VfsError("cannot open filesystem description: " + path.string());
    }
    std::ostringstream buffer;
    buffer << input.rdbuf();
    return from_yaml(buffer.str());
}

std::optional<std::string> Vfs::resolve(std::string_view cwd, std::string_view input) {
    if (input.empty()) {
        // A bare `cd` means home, but that decision belongs to the shell. Here
        // an empty path simply resolves to the current directory.
        input = ".";
    }
    if (input.size() > kMaxPathLength || cwd.size() > kMaxPathLength) {
        return std::nullopt;
    }

    std::vector<std::string_view> parts;
    if (input.front() != '/') {
        if (!append_normalized(parts, cwd)) {
            return std::nullopt;
        }
    }
    if (!append_normalized(parts, input)) {
        return std::nullopt;
    }

    std::string out;
    out.reserve(input.size() + cwd.size() + 1);
    for (const auto& part : parts) {
        out.push_back('/');
        out.append(part);
    }
    if (out.empty()) {
        out = "/";
    }
    return out;
}

namespace {

/// The entry `name` in a directory node, or null when the node is null, is
/// not a directory, or has no such entry.
const VfsNode* child_of(const VfsNode* directory, const std::string& name) {
    if (directory == nullptr || !directory->is_directory) {
        return nullptr;
    }
    const auto found = directory->children.find(name);
    return found == directory->children.end() ? nullptr : &found->second;
}

/// Walk a path that has no links in it, from the root down. A template so
/// that the same walk serves the const and the mutable lookups.
template<typename Node>
Node* walk_from(Node& root, std::string_view link_free_path) {
    Node* node = &root;
    for (const auto& component : split_path(link_free_path)) {
        if (!node->is_directory) {
            return nullptr;
        }
        const auto child = node->children.find(std::string(component));
        if (child == node->children.end()) {
            return nullptr;
        }
        node = &child->second;
    }
    return node;
}

}  // namespace

std::optional<std::string> Vfs::canonical(std::string_view absolute_path, bool follow_last) const {
    if (absolute_path.size() > kMaxPathLength) {
        return std::nullopt;
    }
    // The components still to walk, the next one last, so that a link's
    // target is put in front of the rest with a push to the back.
    std::vector<std::string> pending;
    const auto push_front = [&pending](std::string_view path) {
        for (const auto part : split_path(path) | std::views::reverse) {
            pending.emplace_back(part);
        }
    };
    push_front(absolute_path);

    std::vector<std::string> done;
    // nodes[i] is the node at done[0..i), or null once the walk has left the
    // tree (the rest of the path is then kept as text).
    std::vector<const VfsNode*> nodes{&root_};
    std::size_t hops = 0;
    while (!pending.empty()) {
        std::string name = std::move(pending.back());
        pending.pop_back();
        if (name == ".") {
            continue;
        }
        if (name == "..") {
            // At the root this stays at the root, which is what stops any
            // walk out of the tree, link or no link.
            if (!done.empty()) {
                done.pop_back();
                nodes.pop_back();
            }
            continue;
        }
        const VfsNode* child = child_of(nodes.back(), name);
        if (child != nullptr && child->is_link() && (follow_last || !pending.empty())) {
            if (++hops > kMaxLinkHops) {
                return std::nullopt;
            }
            if (child->link_target.front() == '/') {
                done.clear();
                nodes.resize(1);
            }
            push_front(child->link_target);
            continue;
        }
        if (done.size() >= kMaxDepth) {
            return std::nullopt;
        }
        done.push_back(std::move(name));
        nodes.push_back(child);
    }

    std::string out;
    for (const auto& part : done) {
        out.push_back('/');
        out.append(part);
    }
    return out.empty() ? std::string("/") : out;
}

bool Vfs::loops(std::string_view absolute_path) const {
    return absolute_path.size() <= kMaxPathLength && !canonical(absolute_path, true);
}

std::string Vfs::missing_reason(std::string_view absolute_path) const {
    if (absolute_path.size() > kMaxPathLength) {
        return "File name too long";
    }
    const auto path = canonical(absolute_path, true);
    if (!path) {
        return "Too many levels of symbolic links";
    }
    const VfsNode* node = &root_;
    for (const auto part : split_path(*path)) {
        if (!node->is_directory) {
            return "Not a directory";
        }
        const auto child = node->children.find(std::string(part));
        if (child == node->children.end()) {
            break;
        }
        node = &child->second;
    }
    return "No such file or directory";
}

const VfsNode* Vfs::find(std::string_view absolute_path) const {
    const auto path = canonical(absolute_path, true);
    return path ? walk_from(root_, *path) : nullptr;
}

const VfsNode* Vfs::find_link(std::string_view absolute_path) const {
    const auto path = canonical(absolute_path, false);
    return path ? walk_from(root_, *path) : nullptr;
}

VfsNode* Vfs::find_mutable(std::string_view absolute_path) {
    const auto path = canonical(absolute_path, true);
    return path ? walk_from(root_, *path) : nullptr;
}

VfsNode* Vfs::parent_of(std::string_view absolute_path, std::string& leaf) {
    // The directories on the way are followed; the last component is not,
    // so the caller decides what a link there means.
    const auto path = canonical(absolute_path, false);
    if (!path) {
        return nullptr;
    }
    const auto parts = split_path(*path);
    if (parts.empty()) {
        return nullptr;  // the root has no parent
    }
    leaf = std::string(parts.back());
    const auto slash = path->find_last_of('/');
    VfsNode* node = walk_from(root_, std::string_view(*path).substr(0, slash));
    return node != nullptr && node->is_directory ? node : nullptr;
}

bool Vfs::exists(std::string_view absolute_path) const {
    return find(absolute_path) != nullptr;
}

bool Vfs::is_directory(std::string_view absolute_path) const {
    const VfsNode* node = find(absolute_path);
    return node != nullptr && node->is_directory;
}

std::vector<std::string> Vfs::list(std::string_view absolute_path) const {
    std::vector<std::string> names;
    const VfsNode* node = find(absolute_path);
    if (node == nullptr || !node->is_directory) {
        return names;
    }
    names.reserve(node->children.size());
    for (const auto& [name, child] : node->children) {
        names.push_back(name);
    }
    return names;
}

bool Vfs::create_file(std::string_view absolute_path, std::string content) {
    // The character devices are sinks, not files: writing one keeps
    // nothing, so a download to /dev/null cannot poison the session's
    // /dev/null for the next cat. /dev/full refuses, as it does.
    const auto sink = canonical(absolute_path, true);
    if (sink && (*sink == "/dev/null" || *sink == "/dev/zero")) {
        return true;
    }
    if (sink && *sink == "/dev/full") {
        return false;
    }
    if (created_ >= kMaxCreatedNodes) {
        return false;
    }
    // Through a link at the end, the file created is the link's target,
    // which is what the canonical path already names.
    if (!sink) {
        return false;
    }
    std::string leaf;
    VfsNode* parent = parent_of(*sink, leaf);
    if (parent == nullptr || leaf.empty()) {
        return false;
    }

    const bool existed = parent->children.contains(leaf);
    if (existed
            ? parent->children[leaf].has_attribute('i') || parent->children[leaf].has_attribute('a')
            : parent->has_attribute('i')) {
        return false;
    }
    VfsNode& node = parent->children[leaf];
    if (node.is_directory) {
        return false;
    }
    node.declared_size = 0;
    node.is_directory = false;
    node.content = std::move(content);
    stamp(node);
    if (node.mode.empty()) {
        node.mode = "-rw-r--r--";
    }
    // Only a new node counts against the limit. Overwriting a file the
    // attacker already made is not growth, and counting it would let a loop
    // of `echo x > f` exhaust the session's writes.
    if (!existed) {
        ++created_;
    }
    return true;
}

Vfs::WriteResult Vfs::write_file(std::string_view absolute_path,
                                 std::string_view content,
                                 bool append) {
    // Writing through a link writes its target, and creates it when the
    // target does not exist yet, as open(2) with O_CREAT does.
    const auto target = canonical(absolute_path, true);
    if (!target) {
        return WriteResult::Loop;
    }
    if (*target == "/dev/null" || *target == "/dev/zero") {
        return WriteResult::Ok;  // the sink keeps nothing
    }
    if (*target == "/dev/full") {
        return WriteResult::Limit;
    }
    std::string leaf;
    VfsNode* parent = parent_of(*target, leaf);
    if (parent == nullptr || leaf.empty()) {
        return WriteResult::NoParent;
    }
    const auto found = parent->children.find(leaf);
    if (found != parent->children.end() && found->second.is_directory) {
        return WriteResult::IsDirectory;
    }
    if (found == parent->children.end()
            ? parent->has_attribute('i')
            : found->second.has_attribute('i') || (!append && found->second.has_attribute('a'))) {
        return WriteResult::NotPermitted;
    }
    if (found == parent->children.end() && created_ >= kMaxCreatedNodes) {
        return WriteResult::Limit;
    }
    const std::size_t current = found == parent->children.end() ? 0 : found->second.content.size();
    const std::size_t final_size = append ? current + content.size() : content.size();
    if (final_size > limits::kMaxVfsFileBytes ||
        written_bytes_ + content.size() > limits::kMaxVfsWrittenBytes) {
        return WriteResult::Limit;
    }

    if (found == parent->children.end()) {
        ++created_;
    }
    VfsNode& node = parent->children[leaf];
    if (node.mode.empty()) {
        node.mode = "-rw-r--r--";
    }
    node.declared_size = 0;
    stamp(node);
    if (append) {
        node.content.append(content);
    } else {
        node.content.assign(content);
    }
    written_bytes_ += content.size();
    return WriteResult::Ok;
}

bool Vfs::set_mode(std::string_view absolute_path, std::string mode) {
    VfsNode* node = find_mutable(absolute_path);
    // The kernel refuses a mode change on an immutable or append-only node.
    if (node == nullptr || node->has_attribute('i') || node->has_attribute('a')) {
        return false;
    }
    node->mode = std::move(mode);
    return true;
}

bool Vfs::set_attributes(std::string_view absolute_path, std::string attributes) {
    VfsNode* node = find_mutable(absolute_path);
    if (node == nullptr) {
        return false;
    }
    node->attributes = std::move(attributes);
    return true;
}

namespace {

/// Levels below a node, itself included. The tree is at most kMaxDepth
/// deep, so the recursion is too.
// NOLINTNEXTLINE(misc-no-recursion)
std::size_t height_of(const VfsNode& node) {
    std::size_t deepest = 0;
    for (const auto& [name, child] : node.children) {
        deepest = std::max(deepest, height_of(child));
    }
    return deepest + 1;
}

}  // namespace

bool Vfs::set_declared_size(std::string_view absolute_path, std::size_t size) {
    VfsNode* node = find_mutable(absolute_path);
    if (node == nullptr || node->is_directory || node->has_attribute('i')) {
        return false;
    }
    node->declared_size = size;
    return true;
}

bool Vfs::set_owner(std::string_view absolute_path, std::string owner, std::string group) {
    VfsNode* node = find_mutable(absolute_path);
    if (node == nullptr) {
        return false;
    }
    node->owner = std::move(owner);
    node->group = std::move(group);
    return true;
}

bool Vfs::set_link_owner(std::string_view absolute_path, std::string owner, std::string group) {
    const auto path = canonical(absolute_path, false);
    VfsNode* node = path ? walk_from(root_, *path) : nullptr;
    if (node == nullptr) {
        return false;
    }
    node->owner = std::move(owner);
    node->group = std::move(group);
    return true;
}

Vfs::RenameResult Vfs::rename(std::string_view from, std::string_view to) {
    const auto source_path = canonical(from, false);
    const auto target_path = canonical(to, false);
    if (!source_path || !target_path) {
        return RenameResult::Loop;
    }
    std::string source_leaf;
    VfsNode* source_parent = parent_of(*source_path, source_leaf);
    if (source_parent == nullptr || !source_parent->children.contains(source_leaf)) {
        return RenameResult::NotFound;
    }
    if (*source_path == *target_path) {
        return RenameResult::Ok;
    }
    const VfsNode& source = source_parent->children.at(source_leaf);
    if (source.is_directory && target_path->starts_with(*source_path + "/")) {
        return RenameResult::IntoItself;
    }
    std::string target_leaf;
    VfsNode* target_parent = parent_of(*target_path, target_leaf);
    if (target_parent == nullptr || target_leaf.empty()) {
        return RenameResult::NoParent;
    }
    // The depth bound holds for the whole tree, moved parts included.
    if (split_path(*target_path).size() - 1 + height_of(source) > kMaxDepth) {
        return RenameResult::TooDeep;
    }
    const auto locked = [](const VfsNode& node) {
        return node.has_attribute('i') || node.has_attribute('a');
    };
    if (locked(*source_parent) || locked(source) || locked(*target_parent)) {
        return RenameResult::NotPermitted;
    }
    if (const auto existing = target_parent->children.find(target_leaf);
        existing != target_parent->children.end()) {
        const VfsNode& replaced = existing->second;
        if (locked(replaced)) {
            return RenameResult::NotPermitted;
        }
        if (replaced.is_directory && !source.is_directory) {
            return RenameResult::IsDirectory;
        }
        if (!replaced.is_directory && source.is_directory) {
            return RenameResult::NotDirectory;
        }
        if (replaced.is_directory && !replaced.children.empty()) {
            return RenameResult::NotEmpty;
        }
        target_parent->children.erase(existing);
    }
    // Map nodes keep their addresses when moved, and the target's directory
    // is not inside the source (checked above), so both parents stay valid.
    auto handle = source_parent->children.extract(source_leaf);
    handle.key() = target_leaf;
    target_parent->children.insert(std::move(handle));
    return RenameResult::Ok;
}

void Vfs::set_generated(std::string_view absolute_path, std::string content) {
    // Never through a link: an attacker who replaces /proc/self/comm with a
    // link must not get the host to write into the link's target.
    const auto path = canonical(absolute_path, false);
    VfsNode* node = path ? walk_from(root_, *path) : nullptr;
    if (node != nullptr && !node->is_directory && !node->is_link()) {
        node->content = std::move(content);
        // A rewrite is a write: the stamp moves with the content, or a
        // file rewritten before every command keeps its creation time.
        stamp(*node);
    }
}

void Vfs::add_generated(std::string_view absolute_path,
                        std::string content,
                        std::string_view link_target) {
    const auto parts = split_path(absolute_path);
    if (parts.empty()) {
        return;
    }
    VfsNode* node = &root_;
    for (std::size_t i = 0; i + 1 < parts.size(); ++i) {
        const auto [entry, added] = node->children.try_emplace(std::string(parts[i]));
        if (added) {
            entry->second.is_directory = true;
            entry->second.mode = "dr-xr-xr-x";
            stamp(entry->second);
        }
        if (!entry->second.is_directory) {
            return;
        }
        node = &entry->second;
    }
    VfsNode& leaf = node->children[std::string(parts.back())];
    if (leaf.is_directory) {
        return;
    }
    leaf.content = std::move(content);
    leaf.link_target = std::string(link_target);
    stamp(leaf);
    leaf.mode = link_target.empty() ? "-r--r--r--" : "lrwxrwxrwx";
}

void Vfs::touch(std::string_view absolute_path) {
    if (auto* node = find_mutable(absolute_path)) {
        stamp(*node);
    }
}

void Vfs::share_inode(std::string_view source, std::string_view target) {
    auto* original = find_mutable(source);
    auto* link = find_mutable(target);
    if (original != nullptr && link != nullptr) {
        if (original->inode == 0) {
            original->inode = ++next_inode_;
        }
        link->inode = original->inode;
        link->mtime = original->mtime;
        link->mtime_epoch = original->mtime_epoch;
        link->mtime_order = original->mtime_order;
    }
}

bool Vfs::set_inode(std::string_view absolute_path, std::size_t inode) {
    VfsNode* node = find_mutable(absolute_path);
    if (node == nullptr || inode == 0) {
        return false;
    }
    node->inode = inode;
    next_inode_ = std::max(next_inode_, inode);
    return true;
}

void Vfs::remove_generated(std::string_view absolute_path) {
    std::string leaf;
    if (auto* parent = parent_of(absolute_path, leaf)) {
        parent->children.erase(leaf);
    }
}

bool Vfs::create_link(std::string_view absolute_path, std::string_view target) {
    if (created_ >= kMaxCreatedNodes || target.empty() || target.size() > kMaxPathLength ||
        target.find('\0') != std::string_view::npos) {
        return false;
    }
    std::string leaf;
    VfsNode* parent = parent_of(absolute_path, leaf);
    if (parent == nullptr || leaf.empty() || parent->children.contains(leaf) ||
        parent->has_attribute('i')) {
        return false;
    }
    VfsNode& node = parent->children[leaf];
    node.mode = "lrwxrwxrwx";
    node.link_target = std::string(target);
    stamp(node);
    ++created_;
    return true;
}

bool Vfs::create_directory(std::string_view absolute_path) {
    if (created_ >= kMaxCreatedNodes) {
        return false;
    }
    // A directory of its own: the depth limit is kMaxDepth, the bound
    // resolve, canonical and the loader already enforce. parent_of would
    // refuse a too-deep path too, through canonical, but the check belongs
    // here, on the function that creates the depth, so it holds even if
    // the parent lookup changes. The depth counted is the canonical one:
    // .. and links collapse first, as they do for every other lookup.
    const auto canonical_path = canonical(absolute_path, false);
    if (!canonical_path || split_path(*canonical_path).size() > kMaxDepth) {
        return false;
    }
    std::string leaf;
    VfsNode* parent = parent_of(absolute_path, leaf);
    if (parent == nullptr || leaf.empty()) {
        return false;
    }
    if (parent->children.contains(leaf) || parent->has_attribute('i')) {
        return false;
    }

    VfsNode& node = parent->children[leaf];
    node.is_directory = true;
    node.mode = "drwxr-xr-x";
    stamp(node);
    ++created_;
    return true;
}

Vfs::RemoveResult Vfs::remove(std::string_view absolute_path) {
    std::string leaf;
    VfsNode* parent = parent_of(absolute_path, leaf);
    if (parent == nullptr || leaf.empty()) {
        return RemoveResult::NotFound;
    }
    const auto found = parent->children.find(leaf);
    if (found == parent->children.end()) {
        return RemoveResult::NotFound;
    }
    if (parent->has_attribute('i') || parent->has_attribute('a') ||
        found->second.has_attribute('i') || found->second.has_attribute('a')) {
        return RemoveResult::NotPermitted;
    }
    parent->children.erase(found);
    return RemoveResult::Ok;
}

std::size_t Vfs::node_count() const {
    std::size_t count = 0;
    // NOLINTNEXTLINE(misc-no-recursion)
    const auto walk = [&count](const VfsNode& node, auto&& self) -> void {
        ++count;
        for (const auto& [name, child] : node.children) {
            self(child, self);
        }
    };
    walk(root_, walk);
    return count;
}

void Vfs::replace_text(const std::string& from, const std::string& to) {
    if (from.empty() || from == to) {
        return;
    }
    // NOLINTNEXTLINE(misc-no-recursion)
    const auto walk = [&from, &to](VfsNode& node, auto&& self) -> void {
        for (std::size_t at = node.content.find(from); at != std::string::npos;
             at = node.content.find(from, at + to.size())) {
            node.content.replace(at, from.size(), to);
        }
        for (auto& [name, child] : node.children) {
            (void)name;
            self(child, self);
        }
    };
    walk(root_, walk);
}

void Vfs::rename_host(const std::string& from, const std::string& to) {
    replace_text(from, to);
}

std::optional<std::tuple<int, int, int, int, int>> detail::parse_ls_mtime(std::string_view mtime,
                                                                          int today_year,
                                                                          int today_month,
                                                                          int today_day) {
    static constexpr std::array<std::string_view, 12> kMonths = {
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"};
    const auto digits = [](std::string_view text) -> std::optional<int> {
        if (text.empty()) {
            return std::nullopt;
        }
        int value = 0;
        for (const char c : text) {
            if (c < '0' || c > '9') {
                return std::nullopt;
            }
            value = value * 10 + (c - '0');
            if (value > 100000) {
                return std::nullopt;
            }
        }
        return value;
    };
    std::istringstream in{std::string(mtime)};
    std::string month;
    int day = 0;
    std::string rest;
    if (!(in >> month >> day >> rest)) {
        return std::nullopt;
    }
    const auto* const found = std::ranges::find(kMonths, month);
    if (found == kMonths.end() || day < 1 || day > 31) {
        return std::nullopt;
    }
    const int month_number = static_cast<int>(found - kMonths.begin()) + 1;
    const auto colon = rest.find(':');
    if (colon == std::string::npos) {
        const auto year = digits(rest);
        if (!year.has_value() || *year < 1970 || *year > 3000) {
            return std::nullopt;
        }
        return std::tuple{*year, month_number, day, 0, 0};
    }
    const auto hour = digits(rest.substr(0, colon));
    const auto minute = digits(rest.substr(colon + 1));
    if (!hour.has_value() || !minute.has_value() || *hour > 23 || *minute > 59) {
        return std::nullopt;
    }
    const bool after_today =
        month_number > today_month || (month_number == today_month && day > today_day);
    return std::tuple{after_today ? today_year - 1 : today_year, month_number, day, *hour, *minute};
}

}  // namespace arapuca::ssh
