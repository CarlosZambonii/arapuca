// The fake filesystem the fake shell walks.
//
// Everything here is in memory and described by YAML. Nothing touches the real
// filesystem, which is the point: safety invariant S1 says attacker input is
// never executed, and the matching rule for the filesystem is that an attacker
// can never name a real path. `cat /etc/shadow` reads a fabricated string from
// a map, and no syscall is involved.
//
// Path resolution is the security sensitive part of this file. An attacker
// will try `../../../../etc/passwd`, `//etc//passwd`, a path made of nothing
// but dots, and a path thousands of components long. Resolution is therefore
// purely textual, bounded, and cannot produce anything above the virtual root.
#pragma once

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <tuple>
#include <vector>

namespace arapuca::ssh {

// A node holds a map of nodes, so its destructor is recursive by nature. The
// depth is bounded at load time by kMaxDepth.
// NOLINTNEXTLINE(misc-no-recursion)
struct VfsNode {
    bool is_directory = false;
    /// File contents. Empty for directories.
    std::string content;
    std::string owner = "root";
    std::string group = "root";
    /// Rendered by `ls -l`, for example "-rw-r--r--".
    std::string mode;
    /// Rendered by `ls -l`. Fabricated, and stable across sessions so an
    /// attacker returning later sees a consistent machine.
    std::string mtime = "Nov  2 14:30";
    /// The same moment as an epoch, with seconds, when the clock that
    /// stamped it knew one: stat prints it exactly instead of reading
    /// the ls stamp back at minute precision. Zero: only the stamp.
    std::int64_t mtime_epoch = 0;
    std::size_t mtime_order = 0;
    std::size_t inode = 0;
    std::map<std::string, VfsNode> children;
    /// The target of a symbolic link, exactly as `ln -s` stored it. Empty for
    /// anything that is not a link. A link is never a directory itself.
    std::string link_target;
    /// The size `ls -l` shows for a program whose content is only its ELF
    /// header. Zero means the size is the size of the content.
    std::size_t declared_size = 0;
    /// The chattr flags set on this node, as letters (for example "ia").
    /// `i` refuses every change and `a` accepts appends only.
    std::string attributes;

    [[nodiscard]] std::size_t size() const;

    /// The bytes a reader gets: the content, extended deterministically
    /// to the declared size when the content is only a staged header,
    /// so ls, wc, cat and a copy all agree on the file. At most `limit`
    /// bytes are built.
    [[nodiscard]] std::string staged_content(std::size_t limit) const;

    [[nodiscard]] bool is_link() const {
        return !link_target.empty();
    }

    [[nodiscard]] bool has_attribute(char flag) const {
        return attributes.find(flag) != std::string::npos;
    }
};

class VfsError : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

class Vfs {
public:
    Vfs();

    [[nodiscard]] static Vfs from_yaml(const std::string& yaml_text);
    [[nodiscard]] static Vfs from_file(const std::filesystem::path& path);

    /// Resolve `input` against `cwd` into an absolute, normalized path.
    ///
    /// Returns nothing only when the input is unusable (empty, or longer than
    /// the limit). It never returns a path outside the virtual root: `..` at
    /// the root is absorbed, exactly as it is on a real system where
    /// /.. is /.
    /// Static because resolution is pure path arithmetic and never consults
    /// the tree. Whether a resolved path exists is a separate question, asked
    /// with exists() or find().
    [[nodiscard]] static std::optional<std::string> resolve(std::string_view cwd,
                                                            std::string_view input);

    /// The node at a path, following every symbolic link on the way and at
    /// the end, as stat(2) does. Null when nothing is there or a link loops.
    [[nodiscard]] const VfsNode* find(std::string_view absolute_path) const;
    /// The same, except that a link at the end is returned itself, as
    /// lstat(2) does.
    [[nodiscard]] const VfsNode* find_link(std::string_view absolute_path) const;

    /// The path with every link replaced by its target, and `.` and `..`
    /// applied after each replacement, as the kernel walks a path. With
    /// `follow_last` false a link at the end stays. Nothing when the walk
    /// passes kMaxLinkHops links (the kernel's ELOOP) or kMaxDepth levels.
    /// It can never leave the virtual root: an absolute target starts again
    /// from the virtual /, and `..` at the root stays at the root.
    [[nodiscard]] std::optional<std::string> canonical(std::string_view absolute_path,
                                                       bool follow_last) const;
    /// True when the path cannot be walked because its links loop.
    [[nodiscard]] bool loops(std::string_view absolute_path) const;
    /// Why find() gave null for a path, as the strerror text a GNU tool
    /// prints: a loop of links, a file used as a directory on the way, or a
    /// name that is not there.
    [[nodiscard]] std::string missing_reason(std::string_view absolute_path) const;
    [[nodiscard]] bool exists(std::string_view absolute_path) const;
    [[nodiscard]] bool is_directory(std::string_view absolute_path) const;

    /// Entry names in a directory, sorted. Empty when the path is not a
    /// directory, which the caller distinguishes with is_directory().
    [[nodiscard]] std::vector<std::string> list(std::string_view absolute_path) const;

    /// Session local mutation. An attacker who writes a file sees it again
    /// later in the same session, and the next session starts clean, because
    /// each session holds its own copy of the tree.
    bool create_file(std::string_view absolute_path, std::string content);

    /// The time, as ls shows it, that a file made or written from now on
    /// gets. Empty keeps the node's default, for a host whose clock stands
    /// still.
    void set_clock(std::string mtime, std::int64_t epoch = 0) {
        clock_ = std::move(mtime);
        clock_epoch_ = epoch;
    }

    /// Give a node a chosen inode, as a remembered /tmp mark comes
    /// back with the one it had. False when the path is not there.
    bool set_inode(std::string_view absolute_path, std::size_t inode);

    enum class WriteResult : std::uint8_t {
        Ok,
        NoParent,      ///< a directory on the way does not exist
        IsDirectory,   ///< the path names a directory
        Limit,         ///< a session limit on files or bytes was reached
        NotPermitted,  ///< chattr +i, or +a and not an append
        Loop,          ///< the links on the way loop
    };

    /// Write or append to a file, creating it if needed. This is what a
    /// shell redirection does. Bounded by kMaxCreatedNodes, by
    /// limits::kMaxVfsFileBytes per file and by limits::kMaxVfsWrittenBytes
    /// for the whole session.
    WriteResult write_file(std::string_view absolute_path, std::string_view content, bool append);

    /// Change the permission string `ls -l` shows, as chmod does. False when
    /// the path does not exist or is immutable.
    bool set_mode(std::string_view absolute_path, std::string mode);
    /// Replace the chattr flags of the node a path names. False when the
    /// path does not exist.
    bool set_attributes(std::string_view absolute_path, std::string attributes);
    /// Give a file the size `ls -l` shows when its content is only a header,
    /// as a copy of /usr/bin/ls keeps the size of the original. False when
    /// the path is not a file or is immutable.
    bool set_declared_size(std::string_view absolute_path, std::size_t size);
    /// Change the owner and group `ls -l` shows, as useradd -m gives the new
    /// home to its user. False when the path does not exist.
    bool set_owner(std::string_view absolute_path, std::string owner, std::string group);
    /// As set_owner, but the last component is not followed: lchown.
    /// Stamping a just-made symlink must not give its target away.
    bool set_link_owner(std::string_view absolute_path, std::string owner, std::string group);
    bool create_directory(std::string_view absolute_path);

    enum class RemoveResult : std::uint8_t {
        Ok,
        NotFound,
        NotPermitted,  ///< the node or its directory carries chattr +i or +a
    };

    /// Remove a file, a link (not what it points at) or a directory tree.
    RemoveResult remove(std::string_view absolute_path);

    enum class RenameResult : std::uint8_t {
        Ok,
        NotFound,      ///< the source is not there
        NoParent,      ///< the destination's directory is not there
        NotPermitted,  ///< chattr +i or +a on a node or directory involved
        IsDirectory,   ///< a file onto an existing directory
        NotDirectory,  ///< a directory onto an existing file
        NotEmpty,      ///< a directory onto a directory that has entries
        IntoItself,    ///< a directory into its own subtree
        Loop,          ///< the links on the way loop
        TooDeep,       ///< the moved tree would end deeper than kMaxDepth
    };

    /// Move a node to a new name, as rename(2) does: a link moves itself,
    /// not its target, and an existing file or empty directory at the
    /// destination is replaced. No node is created, so no limit is charged.
    RenameResult rename(std::string_view from, std::string_view to);

    /// Make a symbolic link, as `ln -s target path`. The link counts against
    /// kMaxCreatedNodes. False when the path exists, has no parent, the
    /// target is empty or too long, or the limit is reached.
    bool create_link(std::string_view absolute_path, std::string_view target);

    /// Replace the content of a file the host generates, such as
    /// /proc/self/comm. Not an attacker write, so it is not counted, and it
    /// changes nothing when the file does not exist.
    void set_generated(std::string_view absolute_path, std::string content);
    /// Put a file the host generates into the tree, with the directories on
    /// the way, as the kernel shows /proc/<pid> for each process. A non-empty
    /// `link_target` makes a link instead, as /proc/<pid>/exe. Not an
    /// attacker write, so no limit counts it. Nothing changes when a node on
    /// the way is not a directory, or the last one is a directory already.
    void add_generated(std::string_view absolute_path,
                       std::string content,
                       std::string_view link_target = {});

    void touch(std::string_view absolute_path);
    void share_inode(std::string_view source, std::string_view target);
    void remove_generated(std::string_view absolute_path);

    /// Replace the emulated host's name in every file content: /etc/hostname,
    /// /etc/hosts and the fabricated logs all name it. Called once at startup
    /// with the configured hostname, so a sensor that answers as another host
    /// does not have its own files contradict it. Link targets are left
    /// alone: no link in the shipped trees names the host. A no-op when the
    /// names match or the old name is empty.
    void rename_host(const std::string& from, const std::string& to);

    /// Replace one literal in every file content, as rename_host does for
    /// the host name: the machine-id a sensor presents is configured per
    /// sensor, while the shipped filesystem carries the showcase one. A
    /// no-op when the values match or the old value is empty.
    void replace_text(const std::string& from, const std::string& to);

    [[nodiscard]] std::size_t node_count() const;

    /// Bytes written by write_file in this session, against
    /// limits::kMaxVfsWrittenBytes.
    [[nodiscard]] std::size_t written_bytes() const {
        return written_bytes_;
    }

    /// Longest path accepted, and deepest nesting resolved. Both bound the
    /// work an attacker can ask for with one command.
    static constexpr std::size_t kMaxPathLength = 4096;
    static constexpr std::size_t kMaxDepth = 64;
    /// Files an attacker may create in one session.
    static constexpr std::size_t kMaxCreatedNodes = 256;
    /// Links followed in one walk before it fails, as Linux's MAXSYMLINKS.
    static constexpr std::size_t kMaxLinkHops = 40;

private:
    std::string clock_;
    std::int64_t clock_epoch_ = 0;

    void stamp(VfsNode& node) {
        node.mtime_order = ++mtime_order_;
        if (!clock_.empty()) {
            node.mtime = clock_;
            node.mtime_epoch = clock_epoch_;
        }
        if (node.inode == 0) {
            node.inode = ++next_inode_;
        }
    }

    [[nodiscard]] VfsNode* find_mutable(std::string_view absolute_path);
    [[nodiscard]] VfsNode* parent_of(std::string_view absolute_path, std::string& leaf);

    VfsNode root_;
    std::size_t mtime_order_ = 0;
    std::size_t next_inode_ = 262144;
    std::size_t created_ = 0;
    std::size_t written_bytes_ = 0;
};

/// Split an absolute path into components, dropping empties. Exposed because
/// the shell needs it too, and because it is worth testing on its own.
[[nodiscard]] std::vector<std::string_view> split_path(std::string_view path);

namespace detail {

/// A date as `ls -l` prints it, as (year, month, day, hour, minute), or
/// nothing when it is not one. "Mar 23  2022" names its year. "Nov  2
/// 14:30" names none, because ls only prints a time for dates in the last
/// six months: it is this year, unless that would put it after today, in
/// which case it was last year. Today is passed in so this can be tested
/// on any date.
[[nodiscard]] std::optional<std::tuple<int, int, int, int, int>> parse_ls_mtime(
    std::string_view mtime, int today_year, int today_month, int today_day);

}  // namespace detail

}  // namespace arapuca::ssh
