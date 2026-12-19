#include <arapuca/core/limits.hpp>
#include <arapuca/core/logging.hpp>
#include <arapuca/ssh/interpreter.hpp>
#include <arapuca/ssh/shell.hpp>

#include <algorithm>
#include <array>
#include <cctype>
#include <charconv>
#include <chrono>
#include <condition_variable>
#include <ctime>
#include <deque>
#include <format>
#include <iterator>
#include <mutex>
#include <optional>
#include <ranges>
#include <span>
#include <sstream>
#include <string>
#include <tuple>
#include <utility>

namespace arapuca::ssh {

int ShellContext::max_pid() const {
    // The highest pid the kernel hands out, one below its pid_max. The
    // BusyBox camera runs an old kernel with the 32 bit era default of 32768;
    // a current distribution kernel allows 2^22.
    return persona == Persona::Busybox ? 32767 : 4194303;
}

std::optional<int> ShellContext::allocate_pid() {
    // One more try than there are taken pids always meets a free one, while
    // the range is larger than that; the range is tens of thousands, and
    // the taken pids a few dozen.
    // Other sessions' pids count among the taken ones.
    const std::size_t attempts = reserved_pids.size() + daemons.size() + 2 +
                                 (pid_lease != nullptr ? PidLease::held_count() : 0);
    for (std::size_t attempt = 0; attempt < attempts; ++attempt) {
        const int candidate = next_pid;
        next_pid = candidate >= max_pid() ? kFirstUserPid : candidate + 1;
        const bool taken =
            candidate == pid ||
            std::ranges::find(reserved_pids, candidate) != reserved_pids.end() ||
            std::ranges::any_of(daemons,
                                [candidate](const Daemon& d) { return d.pid == candidate; }) ||
            (pid_lease != nullptr && pid_lease->held_by_other(candidate));
        if (!taken) {
            if (pid_lease != nullptr) {
                (void)pid_lease->claim(candidate);
            }
            return candidate;
        }
    }
    // Every try met a taken pid: the space is full, and the next pid in
    // line is unchecked. Handing it out would put two processes on one
    // pid, so there is no pid to give.
    return std::nullopt;
}

bool ShellContext::allocated_child_pid(std::int64_t candidate) const {
    if (next_pid >= first_child_pid) {
        return candidate >= first_child_pid && candidate < next_pid;
    }
    // Wrapped: the children hold first_child_pid..max_pid, then
    // kFirstUserPid..next_pid - 1.
    return (candidate >= first_child_pid && candidate <= max_pid()) ||
           (candidate >= kFirstUserPid && candidate < next_pid);
}

namespace {

/// bash's hash_string: FNV-1, 32 bit.
std::uint32_t bash_hash(std::string_view key) {
    std::uint32_t hash = 2166136261U;
    for (const char c : key) {
        hash *= 16777619U;
        hash ^= static_cast<unsigned char>(c);
    }
    return hash;
}

}  // namespace

std::vector<std::string> ShellContext::Array::keys() const {
    std::vector<std::string> out;
    out.reserve(size());
    if (!associative) {
        for (const auto& [index, value] : indexed) {
            out.push_back(std::to_string(index));
        }
        return out;
    }
    std::vector<std::tuple<std::uint32_t, std::uint64_t, const std::string*>> order;
    order.reserve(keyed.size());
    for (const auto& [key, entry] : keyed) {
        // An associative array starts with 1024 buckets, and a bucket holds
        // its newest item first.
        order.emplace_back(bash_hash(key) & 1023U, ~entry.second, &key);
    }
    std::ranges::sort(order);
    for (const auto& item : order) {
        out.push_back(*std::get<2>(item));
    }
    return out;
}

std::vector<std::string> ShellContext::Array::values() const {
    std::vector<std::string> out;
    out.reserve(size());
    if (!associative) {
        for (const auto& [index, value] : indexed) {
            out.push_back(value);
        }
        return out;
    }
    for (const auto& key : keys()) {
        out.push_back(keyed.find(key)->second.first);
    }
    return out;
}

std::optional<std::int64_t> ShellContext::Array::parse_index(std::string_view text) {
    std::int64_t value = 0;
    const auto* end = std::span(text).subspan(text.size()).data();
    const auto parsed = std::from_chars(text.data(), end, value);
    if (text.empty() || parsed.ec != std::errc{} || parsed.ptr != end) {
        return std::nullopt;
    }
    return value;
}

void ShellContext::Array::set(const std::string& key, std::string value) {
    if (!associative) {
        indexed[parse_index(key).value_or(0)] = std::move(value);
        return;
    }
    if (const auto found = keyed.find(key); found != keyed.end()) {
        found->second.first = std::move(value);
        return;
    }
    keyed.emplace(key, std::make_pair(std::move(value), next_order++));
}

std::string ShellContext::home() const {
    return identity_of(*this).home;
}

std::string ShellContext::resolve(std::string_view path) const {
    return Vfs::resolve(cwd, path).value_or(cwd);
}

bool ShellContext::create_file(std::string_view path, std::string content) {
    const std::string target = vfs.canonical(path, true).value_or(std::string(path));
    const bool existed = vfs.find(target) != nullptr;
    if (!may_write(*this, target) || !vfs.create_file(path, std::move(content))) {
        return false;
    }
    if (!existed) {
        stamp_created_owner(*this, target);
    }
    return true;
}

const VfsNode* ShellContext::find(std::string_view operand) const {
    if (operand.empty()) {
        return nullptr;
    }
    const VfsNode* node = vfs.find(resolve(operand));
    if (node != nullptr && !node->is_directory && operand.ends_with('/')) {
        return nullptr;
    }
    return node;
}

std::string ShellContext::missing_reason(std::string_view operand) const {
    if (operand.empty()) {
        return "No such file or directory";
    }
    const std::string path = resolve(operand);
    if (const VfsNode* node = vfs.find(path); node != nullptr && !node->is_directory) {
        return "Not a directory";  // found, so the operand ended in a slash
    }
    return vfs.missing_reason(path);
}

namespace {

/// Undo the kernel's octal escapes in a /proc/mounts field.
std::string unescape_mount_field(std::string_view text) {
    std::string out;
    for (std::size_t i = 0; i < text.size(); ++i) {
        if (text[i] == '\\' && i + 3 < text.size() &&
            text.substr(i + 1, 3).find_first_not_of("01234567") == std::string_view::npos) {
            out += static_cast<char>((text[i + 1] - '0') * 64 + (text[i + 2] - '0') * 8 +
                                     (text[i + 3] - '0'));
            i += 3;
        } else {
            out += text[i];
        }
    }
    return out;
}

/// Whether the mount holding `path` is read only: the longest mount point
/// that contains it, the last one listed when two share a point, as the
/// kernel stacks them. No /proc/mounts means nothing is read only.
bool on_read_only_mount(const ShellContext& context, std::string_view path) {
    const VfsNode* mounts = context.vfs.find("/proc/mounts");
    if (mounts == nullptr || mounts->is_directory) {
        return false;
    }
    std::size_t best = 0;
    bool read_only = false;
    std::string_view text = mounts->content;
    while (!text.empty()) {
        const auto newline = text.find('\n');
        const std::string_view line = text.substr(0, newline);
        text = newline == std::string_view::npos ? std::string_view() : text.substr(newline + 1);
        std::array<std::string_view, 4> fields{};
        std::size_t count = 0;
        std::size_t at = 0;
        while (count < fields.size() && at < line.size()) {
            const auto start = line.find_first_not_of(' ', at);
            if (start == std::string_view::npos) {
                break;
            }
            const auto end = line.find(' ', start);
            fields.at(count++) = line.substr(start, end - start);
            at = end == std::string_view::npos ? line.size() : end;
        }
        if (count < 4) {
            continue;
        }
        const std::string dir = unescape_mount_field(fields[1]);
        const bool contains =
            dir == "/" || path == dir ||
            (path.starts_with(dir) && path.size() > dir.size() && path[dir.size()] == '/');
        if (contains && dir.size() >= best) {
            best = dir.size();
            const std::string_view options = fields[3];
            read_only = options == "ro" || options.starts_with("ro,");
        }
    }
    return read_only;
}

/// Defined with the identity helpers below; the write gate needs them.
bool mode_allows(const ShellContext& context,
                 const Identity& identity,
                 const VfsNode& node,
                 char wanted);
bool may_traverse(const ShellContext& context, const Identity& identity, std::string_view path);

/// The directory a path sits in, "/" for a top level name.
std::string_view parent_of_path(std::string_view path) {
    const auto slash = path.find_last_of('/');
    return slash == 0 || slash == std::string_view::npos ? "/" : path.substr(0, slash);
}

/// Why the kernel would refuse before mode bits are even read: /proc
/// and /sys take no writes, and a read-only mount refuses root too.
/// Empty when neither applies. A missing parent is ENOENT, which the
/// caller words itself, so only a write that would really reach the
/// filesystem is EROFS.
std::string_view mount_denial(const ShellContext& context, std::string_view path) {
    if (path == "/proc" || path.starts_with("/proc/") || path == "/sys" ||
        path.starts_with("/sys/")) {
        return "Permission denied";
    }
    if ((context.vfs.find(path) != nullptr || context.vfs.find(parent_of_path(path)) != nullptr) &&
        on_read_only_mount(context, path)) {
        return "Read-only file system";
    }
    return {};
}

}  // namespace

bool may_write(const ShellContext& context, std::string_view path) {
    return write_denial(context, path).empty();
}

std::string_view write_denial(const ShellContext& context, std::string_view path) {
    if (path == "/dev/null" || path == "/dev/zero" || path == "/dev/stdout" ||
        path == "/dev/stderr" || path == "/dev/tty" || path == "/dev/pts/0" ||
        path.starts_with("/dev/fd/")) {
        return {};  // the sinks and the terminal take what is written
    }
    if (const std::string_view denial = mount_denial(context, path); !denial.empty()) {
        return denial;
    }
    const Identity identity = identity_of(context);
    if (identity.uid == 0) {
        return {};
    }
    // Mode, owner and group decide, as the kernel reads them: an
    // existing file needs its own w bit for this user, a new entry
    // needs w and x on its directory, and every directory above needs
    // x before either is reached. There is no allowlist of places: a
    // directory the user owns, /opt/app for deploy, is writable
    // because its mode says so, and a 444 file in /tmp refuses
    // because its mode says that.
    if (!may_traverse(context, identity, path)) {
        return "Permission denied";
    }
    if (const VfsNode* node = context.vfs.find(path); node != nullptr) {
        if (node->is_directory) {
            return mode_allows(context, identity, *node, 'w') &&
                           mode_allows(context, identity, *node, 'x')
                       ? std::string_view{}
                       : std::string_view{"Permission denied"};
        }
        return mode_allows(context, identity, *node, 'w') ? std::string_view{}
                                                          : std::string_view{"Permission denied"};
    }
    const VfsNode* parent = context.vfs.find(parent_of_path(path));
    if (parent == nullptr || !parent->is_directory) {
        // The parent is missing or a file: ENOENT or ENOTDIR, which
        // the caller words. Only a parent that is there and closed
        // to this user is a permission denial.
        return {};
    }
    return mode_allows(context, identity, *parent, 'w') &&
                   mode_allows(context, identity, *parent, 'x')
               ? std::string_view{}
               : std::string_view{"Permission denied"};
}

std::string_view unlink_denial(const ShellContext& context, std::string_view path) {
    if (const std::string_view denial = mount_denial(context, path); !denial.empty()) {
        return denial;
    }
    const Identity identity = identity_of(context);
    if (identity.uid == 0) {
        return {};
    }
    if (!may_traverse(context, identity, path)) {
        return "Permission denied";
    }
    const VfsNode* parent = context.vfs.find(parent_of_path(path));
    if (parent == nullptr || !parent->is_directory) {
        return {};  // missing: the caller words ENOENT
    }
    if (!mode_allows(context, identity, *parent, 'w') ||
        !mode_allows(context, identity, *parent, 'x')) {
        return "Permission denied";
    }
    // A sticky directory keeps other users' files: only the file's
    // owner, the directory's owner or root may take one out, however
    // writable the directory itself is.
    const bool sticky =
        parent->mode.size() >= 10 && (parent->mode[9] == 't' || parent->mode[9] == 'T');
    if (sticky && parent->owner != context.username) {
        if (const VfsNode* node = context.vfs.find_link(path);
            node != nullptr && node->owner != context.username) {
            return "Operation not permitted";
        }
    }
    return {};
}

bool may_execute(const ShellContext& context, std::string_view path) {
    const Identity identity = identity_of(context);
    if (identity.uid == 0) {
        return context.vfs.find(path) != nullptr;
    }
    const VfsNode* node = context.vfs.find(path);
    return node != nullptr && may_traverse(context, identity, path) &&
           mode_allows(context, identity, *node, 'x');
}

bool is_private(const ShellContext& context, std::string_view path) {
    return context.username != "root" && (path == "/root" || path.starts_with("/root/"));
}

namespace {

std::vector<std::string> split_colon(std::string_view line) {
    std::vector<std::string> fields;
    std::size_t start = 0;
    while (true) {
        const std::size_t colon = line.find(':', start);
        fields.emplace_back(line.substr(start, colon - start));
        if (colon == std::string_view::npos) {
            return fields;
        }
        start = colon + 1;
    }
}

std::vector<std::string> file_lines(const Vfs& vfs, std::string_view path) {
    std::vector<std::string> lines;
    const VfsNode* node = vfs.find(path);
    if (node == nullptr || node->is_directory) {
        return lines;
    }
    std::size_t start = 0;
    const std::string& text = node->content;
    while (start < text.size()) {
        const std::size_t end = text.find('\n', start);
        lines.push_back(text.substr(start, end - start));
        if (end == std::string::npos) {
            break;
        }
        start = end + 1;
    }
    return lines;
}

int parse_id(const std::string& text, int fallback) {
    int value = 0;
    const auto* end = std::span(text).subspan(text.size()).data();
    const auto parsed = std::from_chars(text.data(), end, value);
    return parsed.ec == std::errc{} && parsed.ptr == end ? value : fallback;
}

/// The uid a login gets when /etc/passwd does not name it. The credential
/// list accepts these names, so the host must have an answer for them, and
/// it must be the same answer everywhere: a fixed table for the known
/// names, a stable hash for anything else a wildcard let in.
int fallback_uid(const std::string& username) {
    static const std::map<std::string, int, std::less<>> kKnown = {
        {"admin", 1003},
        {"pi", 1004},
        {"support", 1005},
        {"user", 1006},
        {"guest", 1007},
        {"test", 1008},
        {"oracle", 1009},
        {"mysql", 1010},
        {"ftp", 1011},
        {"git", 1012},
        {"jenkins", 1013},
        {"tomcat", 1014},
        {"nagios", 1015},
        {"debian", 1016},
        {"centos", 1017},
        {"ubnt", 1018},
    };
    if (const auto found = kKnown.find(username); found != kKnown.end()) {
        return found->second;
    }
    std::uint32_t hash = 2166136261U;
    for (const char c : username) {
        hash = (hash ^ static_cast<unsigned char>(c)) * 16777619U;
    }
    return 2000 + static_cast<int>(hash % 2000U);
}

}  // namespace

bool Identity::in_group(std::string_view name) const {
    return std::ranges::any_of(groups, [name](const auto& group) { return group.second == name; });
}

Identity identity_for(const std::string& username, const Vfs& vfs) {
    Identity identity;
    identity.uid = username == "root" ? 0 : fallback_uid(username);
    identity.gid = identity.uid;
    identity.home = username == "root" ? "/root" : "/home/" + username;

    std::string primary_group = username;
    for (const std::string& line : file_lines(vfs, "/etc/passwd")) {
        const auto fields = split_colon(line);
        if (fields.size() >= 6 && fields[0] == username) {
            identity.uid = parse_id(fields[2], identity.uid);
            identity.gid = parse_id(fields[3], identity.gid);
            if (!fields[5].empty()) {
                identity.home = fields[5];
            }
            break;
        }
    }
    std::vector<std::pair<int, std::string>> supplementary;
    for (const std::string& line : file_lines(vfs, "/etc/group")) {
        const auto fields = split_colon(line);
        if (fields.size() < 4) {
            continue;
        }
        const int gid = parse_id(fields[2], -1);
        if (gid == identity.gid) {
            primary_group = fields[0];
        }
        // The member list is comma separated; the primary group is not
        // listed again as supplementary.
        std::size_t start = 0;
        while (start <= fields[3].size()) {
            const std::size_t comma = fields[3].find(',', start);
            const std::string member = fields[3].substr(start, comma - start);
            if (member == username && gid != identity.gid && gid >= 0) {
                supplementary.emplace_back(gid, fields[0]);
            }
            if (comma == std::string::npos) {
                break;
            }
            start = comma + 1;
        }
    }
    identity.groups.emplace_back(identity.gid, primary_group);
    identity.groups.insert(identity.groups.end(), supplementary.begin(), supplementary.end());
    return identity;
}

Identity identity_of(const ShellContext& context) {
    return identity_for(context.username, context.vfs);
}

namespace {

/// The permission class the session's user falls into for a node:
/// 0 owner, 1 group, 2 other.
int permission_class(const ShellContext& context, const Identity& identity, const VfsNode& node) {
    if (node.owner == context.username) {
        return 0;
    }
    if (identity.in_group(node.group)) {
        return 1;
    }
    return 2;
}

bool mode_allows(const ShellContext& context,
                 const Identity& identity,
                 const VfsNode& node,
                 char wanted) {
    if (identity.uid == 0) {
        return true;
    }
    std::string mode = node.mode;
    if (mode.size() < 10) {
        mode = node.is_directory ? "drwxr-xr-x" : "-rw-r--r--";
    }
    const std::size_t at =
        1 + static_cast<std::size_t>(permission_class(context, identity, node)) * 3;
    const std::string_view bits = std::string_view(mode).substr(at, 3);
    if (wanted == 'r') {
        return bits[0] == 'r';
    }
    if (wanted == 'w') {
        return bits[1] == 'w';
    }
    return bits[2] == 'x' || bits[2] == 's' || bits[2] == 't';
}

/// Execute permission on every directory above `path`, as the kernel
/// checks before it ever looks at the file itself.
bool may_traverse(const ShellContext& context, const Identity& identity, std::string_view path) {
    if (identity.uid == 0) {
        return true;
    }
    std::string prefix;
    for (const std::string_view part : split_path(path)) {
        const VfsNode* dir = context.vfs.find(prefix.empty() ? "/" : prefix);
        if (dir != nullptr && dir->is_directory && !mode_allows(context, identity, *dir, 'x')) {
            return false;
        }
        prefix += '/';
        prefix += part;
    }
    return true;
}

}  // namespace

void stamp_created_owner(ShellContext& context, std::string_view path) {
    const Identity identity = identity_of(context);
    const std::string group =
        identity.groups.empty() ? context.username : identity.groups.front().second;
    (void)context.vfs.set_link_owner(path, context.username, group);
}

bool may_read(const ShellContext& context, std::string_view path) {
    const Identity identity = identity_of(context);
    if (identity.uid == 0) {
        return true;
    }
    const VfsNode* node = context.vfs.find(path);
    if (node == nullptr) {
        return false;
    }
    return may_traverse(context, identity, path) && mode_allows(context, identity, *node, 'r');
}

bool may_list(const ShellContext& context, std::string_view path) {
    const Identity identity = identity_of(context);
    if (identity.uid == 0) {
        return true;
    }
    const VfsNode* node = context.vfs.find(path);
    if (node == nullptr || !node->is_directory) {
        return false;
    }
    return may_traverse(context, identity, path) && mode_allows(context, identity, *node, 'r') &&
           mode_allows(context, identity, *node, 'x');
}

const std::vector<SystemProcess>& host_system_processes() {
    static const std::vector<SystemProcess> kProcesses = {
        {"root", 1, "/sbin/init", "systemd", 169452, 13240, "Ss", 0.00004},
        {"root", 2, "[kthreadd]", "kthreadd", 0, 0, "S", 0.0, 0},
        {"root", 3, "[rcu_gp]", "rcu_gp", 0, 0, "I", 0.0, 2},
        {"root", 4, "[rcu_par_gp]", "rcu_par_gp", 0, 0, "I", 0.0, 2},
        {"root", 10, "[kworker/0:0H-events_highpri]", "kworker/0:0H", 0, 0, "I", 0.0, 2},
        {"root", 12, "[mm_percpu_wq]", "mm_percpu_wq", 0, 0, "I", 0.0, 2},
        {"root", 13, "[ksoftirqd/0]", "ksoftirqd/0", 0, 0, "S", 0.00001, 2},
        {"root", 14, "[rcu_sched]", "rcu_sched", 0, 0, "I", 0.00002, 2},
        {"root", 15, "[migration/0]", "migration/0", 0, 0, "S", 0.0, 2},
        {"root", 17, "[cpuhp/0]", "cpuhp/0", 0, 0, "S", 0.0, 2},
        {"root", 18, "[cpuhp/1]", "cpuhp/1", 0, 0, "S", 0.0, 2},
        {"root", 19, "[migration/1]", "migration/1", 0, 0, "S", 0.0, 2},
        {"root", 20, "[ksoftirqd/1]", "ksoftirqd/1", 0, 0, "S", 0.00001, 2},
        {"root", 21, "[kworker/1:0H-events_highpri]", "kworker/1:0H", 0, 0, "I", 0.0, 2},
        {"root",
         612,
         "/lib/systemd/systemd-journald",
         "systemd-journal",
         46852,
         11236,
         "Ss",
         0.00003},
        {"systemd-resolve",
         628,
         "/lib/systemd/systemd-resolved",
         "systemd-resolve",
         21632,
         7120,
         "Ss",
         0.00002},
        {"root", 640, "/lib/systemd/systemd-udevd", "systemd-udevd", 21804, 6240, "Ss", 0.00001},
        {"root",
         655,
         "sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups",
         "sshd",
         17204,
         6980,
         "Ss",
         0.00001},
        {"root", 720, "/usr/sbin/cron -f", "cron", 10236, 3480, "Ss", 0.00001},
        {"root",
         735,
         "nginx: master process /usr/sbin/nginx -g daemon on; master_process on;",
         "nginx",
         55236,
         6248,
         "Ss",
         0.00002},
        {"www-data", 736, "nginx: worker process", "nginx", 55612, 8120, "S", 0.002, 735},
        {"postgres",
         748,
         "/usr/lib/postgresql/14/bin/postgres -D /var/lib/postgresql/14/main -c "
         "config_file=/etc/postgresql/14/main/postgresql.conf",
         "postgres",
         412368,
         28672,
         "Ss",
         0.0001},
        {"postgres",
         760,
         "postgres: 14/main: checkpointer",
         "postgres",
         412368,
         18432,
         "Ss",
         0.00005,
         748},
        {"postgres",
         761,
         "postgres: 14/main: background writer",
         "postgres",
         412368,
         16896,
         "Ss",
         0.00003,
         748},
        {"postgres",
         762,
         "postgres: 14/main: walwriter",
         "postgres",
         412368,
         15488,
         "Ss",
         0.00002,
         748},
        {"postgres",
         763,
         "postgres: 14/main: autovacuum launcher",
         "postgres",
         412368,
         14976,
         "Ss",
         0.00001,
         748},
        {"postgres",
         764,
         "postgres: 14/main: stats collector",
         "postgres",
         412368,
         14336,
         "Ss",
         0.00001,
         748},
        {"postgres",
         765,
         "postgres: 14/main: logical replication launcher",
         "postgres",
         412368,
         14208,
         "Ss",
         0.0,
         748},
        {"deploy", 812, "node /opt/app/server.js", "node", 912384, 68416, "Sl", 0.006},
    };
    return kProcesses;
}

std::shared_ptr<core::PersonaClock> host_clock(const ShellContext& context) {
    if (context.clock != nullptr) {
        return context.clock;
    }
    // One ephemeral clock for shells built without a service, so their
    // uptime still advances and two of them agree.
    static const auto kClock = std::make_shared<core::PersonaClock>(nullptr, "ssh", 443642.71);
    return kClock;
}

void refresh_host_clock(ShellContext& context) {
    const auto clock = host_clock(context);
    const double uptime = clock->uptime_seconds();
    const std::time_t now = std::time(nullptr);
    std::tm utc{};
    if (::gmtime_r(&now, &utc) != nullptr) {
        std::array<char, 32> stamp{};
        if (std::strftime(stamp.data(), stamp.size(), "%b %e %H:%M", &utc) > 0) {
            context.vfs.set_clock(stamp.data(), static_cast<std::int64_t>(now));
        }
    }
    const double idle = uptime * 1.993;
    context.vfs.set_generated("/proc/uptime", std::format("{:.2f} {:.2f}\n", uptime, idle));
    const auto loads = core::persona_load("ssh", uptime);
    const int last_pid = context.command_pid != 0 ? context.command_pid : context.next_pid;
    context.vfs.set_generated(
        "/proc/loadavg",
        std::format("{:.2f} {:.2f} {:.2f} 1/188 {}\n", loads[0], loads[1], loads[2], last_pid));
    // Network counters grow with uptime at the rate the shipped snapshot
    // implies, so ifconfig and /proc/net/dev move between visits.
    const auto counter = [uptime](double per_second) {
        return static_cast<std::uint64_t>(uptime * per_second);
    };
    context.vfs.set_generated(
        "/proc/net/dev",
        std::format(
            "Inter-|   Receive                                                |  Transmit\n"
            " face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets "
            "errs drop fifo colls carrier compressed\n"
            "    lo:{:8} {:7}    0    0    0     0          0         0 {:8} {:7}    0    0    "
            "0     0       0          0\n"
            "  ens3:{:8} {:7}    0    0    0     0          0         0 {:8} {:7}    0    0    "
            "0     0       0          0\n",
            counter(108.7),
            counter(0.906),
            counter(108.7),
            counter(0.906),
            counter(6570.0),
            counter(19.9),
            counter(4247.0),
            counter(16.0)));
    clock->note_uptime();
}

namespace {

std::string ls_stamp(std::int64_t epoch, Persona persona) {
    // The camera's clock is CST (UTC+8); the Ubuntu host is UTC.
    const std::time_t when = epoch + (persona == Persona::Busybox ? 8 * 3600 : 0);
    std::tm parts{};
    if (::gmtime_r(&when, &parts) == nullptr) {
        return "Nov  2 14:30";
    }
    std::array<char, 32> stamp{};
    if (std::strftime(stamp.data(), stamp.size(), "%b %e %H:%M", &parts) == 0) {
        return "Nov  2 14:30";
    }
    return stamp.data();
}

std::int64_t epoch_of_ls_stamp(const std::string& stamp, Persona persona) {
    // "Today" in the persona's zone: the camera is CST (UTC+8), so its
    // early morning is still yesterday in UTC and a stamp from it is
    // not last year's.
    const std::time_t now = std::time(nullptr) + (persona == Persona::Busybox ? 8 * 3600 : 0);
    std::tm today{};
    if (::gmtime_r(&now, &today) == nullptr) {
        return now;
    }
    const auto parsed =
        detail::parse_ls_mtime(stamp, today.tm_year + 1900, today.tm_mon + 1, today.tm_mday);
    if (!parsed) {
        return now;
    }
    const auto& [year, month, day, hour, minute] = *parsed;
    std::tm parts{};
    parts.tm_year = year - 1900;
    parts.tm_mon = month - 1;
    parts.tm_mday = day;
    parts.tm_hour = hour;
    parts.tm_min = minute;
    const std::time_t epoch = ::timegm(&parts);
    if (epoch < 0) {
        return now;
    }
    return static_cast<std::int64_t>(epoch) - (persona == Persona::Busybox ? 8 * 3600 : 0);
}

}  // namespace

std::string remembered_snapshot(const VfsNode& node) {
    std::string snapshot = node.owner;
    snapshot += '\0';
    snapshot += node.group;
    snapshot += '\0';
    snapshot += node.mode;
    snapshot += '\0';
    snapshot += std::to_string(node.size());
    snapshot += '\0';
    snapshot += node.link_target;
    snapshot += '\0';
    snapshot += node.content;
    return snapshot;
}

/// The remembered name for a path: a top-level /tmp mark keeps its
/// plain base name (the old state's spelling), anything deeper or
/// elsewhere is the path without its leading slash.
std::string remembered_name(const std::string& path) {
    if (path.starts_with("/tmp/") && path.find('/', 5) == std::string::npos) {
        return path.substr(5);
    }
    return path.substr(1);
}

std::string remembered_path(const std::string& name) {
    return name.find('/') == std::string::npos ? "/tmp/" + name : "/" + name;
}

/// The roots a session's marks are harvested from.
std::vector<std::string> remembered_roots(const ShellContext& context) {
    if (context.persona == Persona::Busybox) {
        return {"/tmp"};
    }
    std::vector<std::string> roots{"/tmp", "/dev/shm", "/var/tmp"};
    const std::string home = context.home();
    if (!home.empty() && home != "/") {
        roots.push_back(home);
    }
    return roots;
}

/// Every file and link under the remembered roots, by remembered
/// name. Directories are walked, not remembered themselves; the
/// walk is bounded in depth and count.
std::map<std::string, std::string> remembered_walk(const ShellContext& context) {
    std::map<std::string, std::string> found;
    std::vector<std::pair<std::string, int>> stack;
    // Pushed in reverse, so the stack visits the roots in their listed
    // order: /tmp first, the home last.
    const std::vector<std::string> roots = remembered_roots(context);
    for (auto root = roots.rbegin(); root != roots.rend(); ++root) {
        stack.emplace_back(*root, 0);
    }
    while (!stack.empty() && found.size() < 256) {
        const auto [dir, depth] = stack.back();
        stack.pop_back();
        for (const std::string& name : context.vfs.list(dir)) {
            const std::string path = (dir == "/" ? "" : dir) + "/" + name;
            const VfsNode* node = context.vfs.find_link(path);
            if (node == nullptr) {
                continue;
            }
            if (node->is_directory && !node->is_link()) {
                if (depth < 4) {
                    stack.emplace_back(path, depth + 1);
                }
            } else {
                found[remembered_name(path)] = path;
            }
        }
    }
    return found;
}

// One staged-memory seeding pass, kept whole.
// NOLINTNEXTLINE(readability-function-cognitive-complexity)
void seed_persona_memory(ShellContext& context) {
    if (context.clock == nullptr || context.clock->state() == nullptr) {
        return;
    }
    const auto& state = context.clock->state();
    const char* persona_name = context.persona == Persona::Busybox ? "telnet" : "ssh";
    // The tree as shipped is the baseline: only what a session adds
    // or changes under the remembered roots is harvested, so the
    // staged .bashrc does not spend the remembered cap.
    for (const auto& [name, path] : remembered_walk(context)) {
        if (const VfsNode* node = context.vfs.find_link(path)) {
            context.remembered_tmp_seen[name] = remembered_snapshot(*node);
        }
    }
    for (const core::RememberedFile& file : state->remembered_files(persona_name)) {
        const std::string path = remembered_path(file.name);
        if (context.vfs.find_link(path) != nullptr) {
            continue;
        }
        // Parent directories the mark lived in come back with it.
        for (std::size_t slash = path.find('/', 1); slash != std::string::npos;
             slash = path.find('/', slash + 1)) {
            const std::string parent = path.substr(0, slash);
            if (context.vfs.find_link(parent) == nullptr && context.vfs.create_directory(parent)) {
                (void)context.vfs.set_owner(
                    parent, file.owner, file.group.empty() ? file.owner : file.group);
            }
        }
        context.vfs.set_clock(ls_stamp(file.mtime_epoch, context.persona), file.mtime_epoch);
        const bool link = !file.mode.empty() && file.mode.front() == 'l';
        const bool made = link ? context.vfs.create_link(path, file.content)
                               : context.vfs.create_file(path, file.content);
        if (made) {
            if (link) {
                (void)context.vfs.set_link_owner(
                    path, file.owner, file.group.empty() ? file.owner : file.group);
            } else {
                (void)context.vfs.set_owner(
                    path, file.owner, file.group.empty() ? file.owner : file.group);
                if (!file.mode.empty()) {
                    (void)context.vfs.set_mode(path, file.mode);
                }
                if (file.declared_size > file.content.size()) {
                    (void)context.vfs.set_declared_size(
                        path, static_cast<std::size_t>(file.declared_size));
                }
            }
            if (file.inode != 0) {
                (void)context.vfs.set_inode(path, static_cast<std::size_t>(file.inode));
            }
            context.remembered_tmp.insert(file.name);
            if (const VfsNode* seeded = context.vfs.find_link(path)) {
                context.remembered_tmp_seen[file.name] = remembered_snapshot(*seeded);
            }
        }
    }
    if (context.persona != Persona::Bash) {
        return;
    }
    // This login joins the log it is about to read, as sshd writes it
    // before the shell starts. The lines are the state's sanitised
    // copies, so a crafted username cannot smuggle escapes into the file.
    const std::int64_t now = core::now_epoch_seconds();
    const auto when = static_cast<std::time_t>(now);
    std::tm parts{};
    std::array<char, 32> stamp{};
    if (::gmtime_r(&when, &parts) != nullptr) {
        (void)std::strftime(stamp.data(), stamp.size(), "%b %e %H:%M:%S", &parts);
    }
    // Never the real peer: this log is read by the next visitor. The
    // login is recorded first and the staged pair it was given is the
    // one the log line names, so the next MOTD and this line agree.
    state->record_login(context.username, {now, "10.0.3.9", context.client_port});
    const auto staged = state->last_login(context.username);
    const std::string address = staged ? staged->address : "10.0.3.9";
    const std::uint16_t port = staged ? staged->port : context.client_port;
    state->append_auth_log(
        {std::format("{} {} sshd[{}]: Accepted password for {} from {} port {} ssh2",
                     stamp.data(),
                     context.hostname,
                     context.parent_pid,
                     context.username,
                     address,
                     port),
         std::format("{} {} sshd[{}]: pam_unix(sshd:session): session opened for user {}",
                     stamp.data(),
                     context.hostname,
                     context.parent_pid,
                     context.username)});
    const VfsNode* log = context.vfs.find("/var/log/auth.log");
    if (log != nullptr && !log->is_directory) {
        std::string content = log->content;
        if (!content.empty() && !content.ends_with('\n')) {
            content += '\n';
        }
        for (const std::string& line : state->auth_log_lines()) {
            content += line;
            content += '\n';
        }
        context.vfs.set_generated("/var/log/auth.log", std::move(content));
    }
}

void harvest_persona_memory(ShellContext& context) {
    if (context.clock == nullptr || context.clock->state() == nullptr) {
        return;
    }
    std::map<std::string, std::string> walk = remembered_walk(context);
    // The walk is bounded: a remembered mark it did not reach is looked up
    // where it lives, so a session that fills its home cannot have another
    // visitor's mark taken for deleted.
    for (const std::string& name : context.remembered_tmp) {
        if (!walk.contains(name)) {
            const std::string path = remembered_path(name);
            if (const VfsNode* node = context.vfs.find_link(path);
                node != nullptr && !node->is_directory) {
                walk.emplace(name, path);
            }
        }
    }
    std::vector<core::RememberedFile> upserts;
    std::set<std::string> present;
    for (const auto& [name, path] : walk) {
        const VfsNode* node = context.vfs.find_link(path);
        if (node == nullptr || node->is_directory) {
            continue;
        }
        present.insert(name);
        if (const auto seen = context.remembered_tmp_seen.find(name);
            seen != context.remembered_tmp_seen.end() &&
            seen->second == remembered_snapshot(*node)) {
            continue;  // unchanged here: another session's delete stands
        }
        core::RememberedFile file{name,
                                  node->is_link() ? node->link_target : node->content,
                                  node->owner,
                                  node->mtime_epoch != 0
                                      ? node->mtime_epoch
                                      : epoch_of_ls_stamp(node->mtime, context.persona),
                                  {},
                                  {},
                                  0,
                                  0,
                                  0,
                                  {}};
        file.mode = node->mode;
        file.group = node->group;
        file.inode = node->inode;
        file.declared_size = node->size();
        file.order = node->mtime_order;
        upserts.push_back(std::move(file));
    }
    std::set<std::string> removals;
    for (const std::string& name : context.remembered_tmp) {
        if (!present.contains(name)) {
            removals.insert(name);
        }
    }
    const auto kept = context.clock->state()->update_remembered(
        std::move(upserts), removals, context.persona == Persona::Busybox ? "telnet" : "ssh");
    context.remembered_tmp.clear();
    for (const core::RememberedFile& file : kept) {
        if (present.contains(file.name)) {
            context.remembered_tmp.insert(file.name);
        }
    }
    // What is here now is what this session has seen, kept or not.
    context.remembered_tmp_seen.clear();
    for (const auto& [name, path] : walk) {
        if (const VfsNode* node = context.vfs.find_link(path)) {
            context.remembered_tmp_seen[name] = remembered_snapshot(*node);
        }
    }
}

void CommandRegistry::add(std::string name, CommandHandler handler) {
    handlers_.insert_or_assign(std::move(name), std::move(handler));
}

void CommandRegistry::remove(std::string_view name) {
    handlers_.erase(std::string(name));
}

const CommandHandler* CommandRegistry::find(std::string_view name) const {
    const auto found = handlers_.find(std::string(name));
    return found == handlers_.end() ? nullptr : &found->second;
}

void CommandRegistry::allow_without_file(std::string name) {
    without_file_.insert(std::move(name));
}

bool CommandRegistry::runs_without_file(std::string_view name) const {
    return without_file_.contains(name);
}

void CommandRegistry::add_applet(std::string name) {
    applets_.insert(std::move(name));
}

bool CommandRegistry::is_applet(std::string_view name) const {
    return applets_.contains(name);
}

std::string_view default_path(Persona persona) {
    // The same values the shell starts with when the environment is empty.
    return persona == Persona::Busybox ? std::string_view("/usr/sbin:/usr/bin:/sbin:/bin")
                                       : std::string_view(
                                             "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:"
                                             "/sbin:/bin");
}

std::string search_path_in(const ShellContext& context,
                           std::string_view name,
                           bool executable,
                           std::string_view dirs) {
    if (name.empty() || name.find('/') != std::string_view::npos) {
        return {};
    }
    while (true) {
        const auto colon = dirs.find(':');
        const std::string dir(dirs.substr(0, colon));
        // An empty entry is the working directory, as POSIX says.
        std::string candidate = dir.empty() ? std::string(name) : dir + "/" + std::string(name);
        if (const auto resolved = Vfs::resolve(context.cwd, candidate)) {
            const VfsNode* node = context.vfs.find(*resolved);
            const bool runs =
                node != nullptr && node->mode.size() >= 10 &&
                (node->mode[3] == 'x' || node->mode[6] == 'x' || node->mode[9] == 'x');
            if (node != nullptr && !node->is_directory && (runs || !executable)) {
                return candidate;
            }
        }
        if (colon == std::string_view::npos) {
            return {};
        }
        dirs.remove_prefix(colon + 1);
    }
}

std::string search_path(const ShellContext& context, std::string_view name, bool executable) {
    // No PATH set is the shell's own default, as a fresh login has it.
    const auto path = context.env.find("PATH");
    const std::string_view dirs =
        path == context.env.end() ? default_path(context.persona) : std::string_view(path->second);
    return search_path_in(context, name, executable, dirs);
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

namespace {

/// `value` as `digits` upper case hex digits, as /proc/net/tcp prints.
std::string hex(unsigned value, int digits) {
    static constexpr std::string_view kDigits = "0123456789ABCDEF";
    std::string out(static_cast<std::size_t>(digits), '0');
    for (int i = digits - 1; i >= 0; --i) {
        out[static_cast<std::size_t>(i)] = kDigits[value & 0xFU];
        value >>= 4U;
    }
    return out;
}

/// An IPv4 address as /proc/net/tcp prints it: the four bytes in network
/// order read as one little-endian word, so 198.51.100.23 is 176433C6.
std::optional<std::string> proc_net_address(std::string_view dotted) {
    std::array<unsigned, 4> bytes{};
    std::size_t index = 0;
    std::size_t start = 0;
    while (start <= dotted.size()) {
        const auto dot = std::min(dotted.find('.', start), dotted.size());
        const std::string_view part = dotted.substr(start, dot - start);
        start = dot + 1;
        unsigned value = 0;
        const auto [end, error] = std::from_chars(part.data(), part.data() + part.size(), value);
        if (index == bytes.size() || part.empty() || error != std::errc{} ||
            end != part.data() + part.size() || value > 255) {
            return std::nullopt;
        }
        bytes.at(index++) = value;
    }
    if (index != bytes.size()) {
        return std::nullopt;
    }
    return hex(bytes[3], 2) + hex(bytes[2], 2) + hex(bytes[1], 2) + hex(bytes[0], 2);
}

namespace {

std::uint64_t staged_hash64(std::string_view text) {
    std::uint64_t hash = 14695981039346656037ULL;
    for (const char c : text) {
        hash ^= static_cast<unsigned char>(c);
        hash *= 1099511628211ULL;
    }
    return hash;
}

bool plausible_domain(std::string_view name) {
    if (name.empty() || name.size() > 253) {
        return false;
    }
    static constexpr std::array<std::string_view, 6> kReserved = {
        "invalid", "example", "test", "local", "localhost", "internal"};
    const bool single_label = name.find('.') == std::string_view::npos;
    if (!single_label) {
        const std::string_view tld = name.substr(name.rfind('.') + 1);
        if (tld.size() < 2 || std::ranges::any_of(tld, [](char c) { return c < 'a' || c > 'z'; })) {
            return false;
        }
        if (std::ranges::find(kReserved, tld) != kReserved.end()) {
            return false;
        }
    } else if (std::ranges::find(kReserved, name) != kReserved.end()) {
        return false;
    }
    std::size_t start = 0;
    while (start <= name.size()) {
        const std::size_t dot = name.find('.', start);
        const std::string_view label = name.substr(start, dot - start);
        // Underscores ride along in real names (my_host, _dmarc) and
        // resolvers answer them; only the TLD is letters alone.
        if (label.empty() || label.size() > 63 || label.front() == '-' || label.back() == '-' ||
            std::ranges::any_of(label, [](char c) {
                return (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' && c != '_';
            })) {
            return false;
        }
        if (dot == std::string_view::npos) {
            break;
        }
        start = dot + 1;
    }
    return true;
}

}  // namespace

}  // namespace

std::optional<std::string> staged_resolve(const ShellContext& context, std::string_view name) {
    std::string lower(name);
    std::ranges::transform(
        lower, lower.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    if (lower.ends_with('.')) {
        lower.pop_back();
    }
    if (lower == "localhost") {
        return "127.0.0.1";
    }
    const VfsNode* hosts = context.vfs.find("/etc/hosts");
    if (hosts != nullptr && !hosts->is_directory) {
        std::istringstream in(hosts->content);
        std::string line;
        while (std::getline(in, line)) {
            std::istringstream fields(line);
            std::string address;
            if (!(fields >> address) || address.starts_with('#')) {
                continue;
            }
            std::string alias;
            while (fields >> alias) {
                std::string alias_lower = alias;
                std::ranges::transform(alias_lower, alias_lower.begin(), [](unsigned char c) {
                    return static_cast<char>(std::tolower(c));
                });
                if (alias_lower == lower && address.find(':') == std::string::npos) {
                    return address;
                }
            }
        }
    }
    static const std::map<std::string, std::string, std::less<>> kPublic = {
        {"example.com", "93.184.215.14"},
        {"google.com", "142.250.72.14"},
        {"cloudflare.com", "104.16.132.229"},
        {"one.one.one.one", "1.1.1.1"},
        {"archive.ubuntu.com", "91.189.91.83"},
        {"security.ubuntu.com", "91.189.91.83"},
    };
    if (const auto found = kPublic.find(lower); found != kPublic.end()) {
        return found->second;
    }
    if (!plausible_domain(lower)) {
        return std::nullopt;
    }
    const std::uint64_t hash = staged_hash64(lower);
    if (lower.find('.') == std::string::npos) {
        // A single label is a name on the persona's own LAN, the way
        // a search domain or LLMNR would answer it: an address beside
        // the host's, never the host itself.
        int host = 9 + static_cast<int>(hash % 40U);
        if (host >= 14) {
            ++host;
        }
        return "10.0.3." + std::to_string(host);
    }
    // One address of its own in a block hosting providers announce,
    // never a documentation, private or reserved one.
    static constexpr std::array<unsigned, 10> kFirst = {5, 31, 45, 46, 77, 91, 103, 176, 185, 193};
    return std::format("{}.{}.{}.{}",
                       kFirst.at(hash % kFirst.size()),
                       (hash >> 8U) & 0xFFU,
                       (hash >> 16U) & 0xFFU,
                       1 + ((hash >> 24U) % 254U));
}

std::size_t staged_download_size(std::string_view url) {
    return 700 + staged_hash64(url) % 3000U;
}

// One staged body per file kind, kept whole.
// NOLINTNEXTLINE(readability-function-cognitive-complexity)
std::string staged_download_body(std::string_view url) {
    const std::size_t size = staged_download_size(url);
    std::string path(url);
    if (const std::size_t query = path.find('?'); query != std::string::npos) {
        path.resize(query);
    }
    std::string lower = path;
    std::ranges::transform(
        lower, lower.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    const auto pad_lines = [size](std::string body, const std::string& line) {
        while (body.size() < size) {
            const std::size_t room = size - body.size();
            if (room <= line.size()) {
                body.append(line.substr(0, room));
                break;
            }
            body += line;
        }
        body.resize(size);
        return body;
    };
    if (lower.ends_with(".html") || lower.ends_with(".htm") || lower.ends_with('/') ||
        lower.find('/', lower.find("://") + 3) == std::string::npos) {
        // A page is a page, not a shell script in a trench coat.
        return pad_lines(
                   "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n"
                   "<title>Welcome</title>\n</head>\n<body>\n<h1>It works!</h1>\n<!-- ",
                   "........................................................................\n")
                   .substr(0, size - 22) +
               " -->\n</body>\n</html>\n";
    }
    if (lower.ends_with(".txt") || lower.ends_with(".md")) {
        return pad_lines(
            "This file was generated for download.\n",
            "........................................................................\n");
    }
    if (lower.ends_with(".sh") || lower.ends_with(".py") || lower.ends_with(".pl") ||
        lower.ends_with(".php")) {
        std::string body = "#!/bin/sh\n";
        if (lower.ends_with(".py")) {
            body = "#!/usr/bin/env python3\n";
        } else if (lower.ends_with(".pl")) {
            body = "#!/usr/bin/perl\n";
        } else if (lower.ends_with(".php")) {
            body = "<?php\n";
        }
        // Comment padding to the announced size: a script a probe
        // cats reads as one, and there is nothing in it to run.
        while (body.size() < size) {
            const std::size_t room = size - body.size();
            if (room == 1) {
                body += '\n';
                break;
            }
            const std::size_t line = std::min<std::size_t>(room, 72);
            body += '#';
            body.append(line - 2, '-');
            body += '\n';
        }
        return body;
    }

    if (lower.ends_with(".json")) {
        std::string body = R"({"status":"ok","data":")";
        body.append(size - body.size() - 3, '.');
        body += "\"}\n";
        return body;
    }
    if (lower.ends_with(".xml")) {
        return pad_lines(
                   "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<root><!-- ",
                   "........................................................................\n")
                   .substr(0, size - 14) +
               " --></root>\n";
    }
    if (lower.ends_with(".svg")) {
        return pad_lines(
                   "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"64\" height=\"64\">"
                   "<!-- ",
                   "........................................................................\n")
                   .substr(0, size - 13) +
               " --></svg>\n";
    }
    if (lower.ends_with(".js") || lower.ends_with(".mjs")) {
        return pad_lines(
            "function main() { return 0; }\nmain();\n// ",
            "........................................................................\n");
    }
    if (lower.ends_with(".css")) {
        return pad_lines(
            "body { margin: 0; color: #222222; }\n/* ",
            "........................................................................\n");
    }
    if (lower.ends_with(".csv") || lower.ends_with(".tsv")) {
        return pad_lines("id,name,value\n", "1,alpha,42\n");
    }
    if (lower.ends_with(".yml") || lower.ends_with(".yaml") || lower.ends_with(".toml") ||
        lower.ends_with(".ini") || lower.ends_with(".cfg") || lower.ends_with(".conf") ||
        lower.ends_with(".log")) {
        return pad_lines(
            "# configuration\nkey = value\n",
            "........................................................................\n");
    }
    if (lower.ends_with(".pdf")) {
        return pad_lines(
            "%PDF-1.4\n% ",
            "........................................................................\n");
    }
    // Binary formats read as themselves: the magic a probe checks with
    // file or xxd, then deterministic bytes to the announced size.
    const auto binary = [size, url](const std::string& header) {
        std::string body(size, '\0');
        std::uint64_t state = staged_hash64(url) | 1ULL;
        for (std::size_t i = 0; i < size; ++i) {
            state ^= state << 13U;
            state ^= state >> 7U;
            state ^= state << 17U;
            body[i] = static_cast<char>(state >> 32U);
        }
        body.replace(0, header.size(), header);
        return body;
    };
    if (lower.ends_with(".png")) {
        return binary(std::string("\x89PNG\r\n\x1a\n", 8));
    }
    if (lower.ends_with(".jpg") || lower.ends_with(".jpeg")) {
        return binary(std::string("\xff\xd8\xff\xe0\x00\x10JFIF\x00", 11));
    }
    if (lower.ends_with(".gif")) {
        return binary("GIF89a");
    }
    if (lower.ends_with(".zip") || lower.ends_with(".jar") || lower.ends_with(".apk")) {
        return binary(std::string("PK\x03\x04", 4));
    }
    if (lower.ends_with(".gz") || lower.ends_with(".tgz")) {
        return binary(std::string("\x1f\x8b\x08\x00", 4));
    }
    if (lower.ends_with(".bz2")) {
        return binary("BZh9");
    }
    if (lower.ends_with(".xz")) {
        return binary(
            std::string("\xfd"
                        "7zXZ\x00",
                        6));
    }
    if (lower.ends_with(".7z")) {
        return binary(std::string("7z\xbc\xaf\x27\x1c", 6));
    }
    if (lower.ends_with(".rar")) {
        return binary(std::string("Rar!\x1a\x07\x00", 7));
    }
    if (lower.ends_with(".tar")) {
        std::string body = binary("file.txt");
        body.replace(257, 6, std::string("ustar\x00", 6));
        return body;
    }
    if (lower.ends_with(".mp3")) {
        return binary("ID3");
    }
    if (lower.ends_with(".mp4") || lower.ends_with(".mov")) {
        return binary(
            std::string("\x00\x00\x00\x18"
                        "ftypisom",
                        12));
    }
    if (lower.ends_with(".wav")) {
        std::string body = binary("RIFF");
        body.replace(8, 4, "WAVE");
        return body;
    }
    if (lower.ends_with(".webp")) {
        std::string body = binary("RIFF");
        body.replace(8, 4, "WEBP");
        return body;
    }
    if (lower.ends_with(".ico")) {
        return binary(std::string("\x00\x00\x01\x00", 4));
    }
    if (lower.ends_with(".bmp")) {
        return binary("BM");
    }
    if (lower.ends_with(".deb")) {
        return binary("!<arch>\n");
    }
    if (lower.ends_with(".rpm")) {
        return binary(std::string("\xed\xab\xee\xdb", 4));
    }
    // A staged binary: a full ELF64 header with program headers, then
    // deterministic non-zero bytes where the code and data would be,
    // so xxd and strings do not read a header over a field of zeros.
    std::string body(size, '\0');
    std::uint64_t state = staged_hash64(url) | 1ULL;
    for (std::size_t i = 0; i < size; ++i) {
        state ^= state << 13U;
        state ^= state >> 7U;
        state ^= state << 17U;
        body[i] = static_cast<char>(state >> 32U);
    }
    const auto put16 = [&body](std::size_t at, std::uint32_t value) {
        body[at] = static_cast<char>(value & 0xffU);
        body[at + 1] = static_cast<char>((value >> 8U) & 0xffU);
    };
    const auto put32 = [&body](std::size_t at, std::uint32_t value) {
        for (int i = 0; i < 4; ++i) {
            body[at + static_cast<std::size_t>(i)] =
                static_cast<char>((value >> (8U * static_cast<unsigned>(i))) & 0xffU);
        }
    };
    const auto put64 = [&body](std::size_t at, std::uint64_t value) {
        for (int i = 0; i < 8; ++i) {
            body[at + static_cast<std::size_t>(i)] =
                static_cast<char>((value >> (8U * static_cast<unsigned>(i))) & 0xffU);
        }
    };
    body.replace(0,
                 4,
                 "\x7f"
                 "ELF");
    body[4] = 2;  // ELFCLASS64
    body[5] = 1;  // little endian
    body[6] = 1;  // version
    for (std::size_t i = 7; i < 16; ++i) {
        body[i] = 0;
    }
    put16(16, 3);   // ET_DYN, a PIE
    put16(18, 62);  // x86-64
    put32(20, 1);
    put64(24, 0x1060);  // entry
    put64(32, 64);      // program headers follow the header
    put64(40, 0);       // no section table in a stripped binary
    put32(48, 0);
    put16(52, 64);
    put16(54, 56);
    put16(56, 2);
    put16(58, 64);
    put16(60, 0);
    put16(62, 0);
    // Two program headers: the interpreter and a loadable segment.
    put32(64, 3);  // PT_INTERP
    put32(68, 4);
    put64(72, 0x238);
    put64(80, 0x238);
    put64(88, 0x238);
    put64(96, 28);
    put64(104, 28);
    put64(112, 1);
    put32(120, 1);  // PT_LOAD
    put32(124, 5);
    put64(128, 0);
    put64(136, 0);
    put64(144, 0);
    put64(152, size);
    put64(160, size);
    put64(168, 0x1000);
    const std::string interp = "/lib64/ld-linux-x86-64.so.2";
    if (size > 0x238 + interp.size()) {
        body.replace(0x238, interp.size() + 1, interp + '\0');
    }
    std::string symbols = "main";
    symbols += '\0';
    symbols += "printf";
    symbols += '\0';
    symbols += "__libc_start_main";
    symbols += '\0';
    symbols += "GLIBC_2.34";
    symbols += '\0';
    if (size > symbols.size() + 16) {
        body.replace(size - symbols.size() - 8, symbols.size(), symbols);
    }
    return body;
}

std::pair<int, int> device_numbers(std::string_view path) {
    if (path == "/dev/pts/0" || path.ends_with("/pts/0")) {
        return {136, 0};
    }
    const std::size_t slash = path.rfind('/');
    const std::string_view name = slash == std::string_view::npos ? path : path.substr(slash + 1);
    if (name == "null") {
        return {1, 3};
    }
    if (name == "zero") {
        return {1, 5};
    }
    if (name == "full") {
        return {1, 7};
    }
    if (name == "random") {
        return {1, 8};
    }
    if (name == "urandom") {
        return {1, 9};
    }
    if (name == "tty") {
        return {5, 0};
    }
    if (name == "ptmx") {
        return {5, 2};
    }
    if (name == "console") {
        return {5, 1};
    }
    return {0, 0};
}

std::string device_content(ShellContext& context, std::string_view path, std::size_t limit) {
    const std::size_t slash = path.rfind('/');
    const std::string_view name = slash == std::string_view::npos ? path : path.substr(slash + 1);
    if (name == "zero" || name == "full") {
        const std::string zeros(limit, '\0');
        return zeros;
    }
    if (name != "random" && name != "urandom") {
        return {};
    }
    if (context.random_state == 0) {
        const auto ticks = std::chrono::steady_clock::now().time_since_epoch().count();
        context.random_state =
            (static_cast<std::uint32_t>(ticks) ^
             static_cast<std::uint32_t>(static_cast<std::uint64_t>(ticks) >> 32U) ^
             (static_cast<std::uint32_t>(context.pid) * 2654435761U)) |
            1U;
    }
    std::string out(limit, '\0');
    std::uint32_t state = context.random_state;
    for (std::size_t i = 0; i < limit; ++i) {
        state ^= state << 13U;
        state ^= state >> 17U;
        state ^= state << 5U;
        out[i] = static_cast<char>(state >> 24U);
    }
    context.random_state = state;
    return out;
}

int standard_stream_of(std::string_view path) {
    if (path == "/dev/stdin") {
        return 0;
    }
    if (path == "/dev/stdout") {
        return 1;
    }
    if (path == "/dev/stderr") {
        return 2;
    }
    const auto fd_of = [](std::string_view tail) {
        if (tail.size() == 1 && tail[0] >= '0' && tail[0] <= '2') {
            return tail[0] - '0';
        }
        return -1;
    };
    if (path.starts_with("/dev/fd/")) {
        return fd_of(path.substr(8));
    }
    if (path.starts_with("/proc/self/fd/")) {
        return fd_of(path.substr(14));
    }
    if (path.starts_with("/proc/")) {
        const std::size_t fd = path.find("/fd/");
        if (fd != std::string_view::npos) {
            const std::string_view pid = path.substr(6, fd - 6);
            if (!pid.empty() &&
                std::ranges::all_of(pid, [](char c) { return c >= '0' && c <= '9'; })) {
                return fd_of(path.substr(fd + 4));
            }
        }
    }
    return -1;
}

std::vector<StagedSocket> staged_sockets(const ShellContext& context) {
    std::vector<StagedSocket> sockets = {
        {"tcp", "0.0.0.0:22", "0.0.0.0:*", "LISTEN", 655, "sshd", "root", 18342, 0, true},
        {"tcp",
         "127.0.0.53:53",
         "0.0.0.0:*",
         "LISTEN",
         628,
         "systemd-resolve",
         "systemd-resolve",
         17153,
         0,
         true},
        {"tcp",
         "127.0.0.1:5432",
         "0.0.0.0:*",
         "LISTEN",
         748,
         "postgres",
         "postgres",
         21877,
         0,
         true},
        {"tcp", "127.0.0.1:8000", "0.0.0.0:*", "LISTEN", 812, "node", "deploy", 22410, 0, true},
        {"tcp", "0.0.0.0:80", "0.0.0.0:*", "LISTEN", 735, "nginx", "root", 19021, 0, true},
    };
    if (context.local_port != 22) {
        sockets.push_back({"tcp",
                           "0.0.0.0:" + std::to_string(context.local_port),
                           "0.0.0.0:*",
                           "LISTEN",
                           655,
                           "sshd",
                           "root",
                           18343,
                           0,
                           true});
    }
    std::string peer = context.client_address;
    if (peer.starts_with("::ffff:") && peer.find('.', 7) != std::string::npos) {
        peer.erase(0, 7);
    }
    if (!peer.empty()) {
        const std::uint64_t hash = staged_hash64(peer + ":" + std::to_string(context.client_port) +
                                                 ":" + std::to_string(context.parent_pid));
        const std::uint64_t queue = 1 + hash % 1460U;
        const std::uint64_t inode = 840000 + hash % 90000U;
        if (peer.find(':') == std::string::npos) {
            sockets.push_back({"tcp",
                               "10.0.3.14:" + std::to_string(context.local_port),
                               peer + ":" + std::to_string(context.client_port),
                               "ESTABLISHED",
                               context.parent_pid,
                               "sshd",
                               "root",
                               inode,
                               queue,
                               true});
        } else {
            sockets.push_back({"tcp6",
                               "[fe80::17ff:fe09:9267]:" + std::to_string(context.local_port),
                               "[" + peer + "]:" + std::to_string(context.client_port),
                               "ESTABLISHED",
                               context.parent_pid,
                               "sshd",
                               "root",
                               inode,
                               queue,
                               true});
        }
    }
    sockets.push_back({"tcp6", "[::]:22", "[::]:*", "LISTEN", 655, "sshd", "root", 18344, 0, true});
    if (context.local_port != 22) {
        sockets.push_back({"tcp6",
                           "[::]:" + std::to_string(context.local_port),
                           "[::]:*",
                           "LISTEN",
                           655,
                           "sshd",
                           "root",
                           18345,
                           0,
                           true});
    }
    sockets.push_back({"udp",
                       "127.0.0.53:53",
                       "0.0.0.0:*",
                       "",
                       628,
                       "systemd-resolve",
                       "systemd-resolve",
                       17154,
                       0,
                       false});
    sockets.push_back({"unix",
                       "/run/systemd/journal/syslog",
                       "",
                       "",
                       612,
                       "systemd-journal",
                       "root",
                       16321,
                       0,
                       false});
    sockets.push_back({"unix",
                       "/run/systemd/journal/stdout",
                       "",
                       "CONNECTED",
                       612,
                       "systemd-journal",
                       "root",
                       16322,
                       0,
                       true});
    sockets.push_back(
        {"unix", "/run/systemd/notify", "", "", 1, "systemd", "root", 15210, 0, false});
    sockets.push_back({"unix",
                       "/var/run/postgresql/.s.PGSQL.5432",
                       "",
                       "LISTEN",
                       748,
                       "postgres",
                       "postgres",
                       21880,
                       0,
                       true});
    sockets.push_back({"unix",
                       "/run/dbus/system_bus_socket",
                       "",
                       "LISTEN",
                       640,
                       "dbus-daemon",
                       "messagebus",
                       17531,
                       0,
                       true});
    return sockets;
}

namespace {

/// The attacker's own connection, in the places a real host shows it. An
/// IPv4 peer reached through an IPv6 socket is written as plain IPv4. The
/// address is kept as it is: who, last and SSH_CLIENT name the real peer.
/// Only an IPv4 peer has a line in /proc/net/tcp; an IPv6 one would be in
/// tcp6, which these hosts do not list, and an unknown one in neither.
// One staged socket table per persona, kept whole.
// NOLINTNEXTLINE(readability-function-cognitive-complexity)
void show_connection(ShellContext& context) {
    if (context.client_address.starts_with("::ffff:")) {
        context.client_address.erase(0, 7);
    }
    const auto remote = proc_net_address(context.client_address);
    if (context.persona == Persona::Busybox) {
        // The camera: telnetd on 23, its web page on 80, RTSP on 554, the
        // XiongMai DVR protocol on 34567 and ONVIF on 8899, all owned by
        // root, at the address the firmware ships with, 192.168.1.10.
        // Kernel 3.4 pads each line to 149 characters.
        const auto line = [](std::string text) {
            text.resize(149, ' ');
            return text + "\n";
        };
        std::string table = line(
            "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  "
            "timeout inode");
        // In the order the 3.4 kernel walks its listening hash, port & 31:
        // 8899, 34567, 554, 80, 23.
        static constexpr std::array<std::pair<const char*, const char*>, 5> kListening = {
            {{"22C3", "1195"},
             {"8707", "1192"},
             {"022A", "1190"},
             {"0050", "1187"},
             {"0017", "1044"}}};
        int slot = 0;
        for (const auto& [port, inode] : kListening) {
            table +=
                line("   " + std::to_string(slot++) + ": 00000000:" + port +
                     " 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 " +
                     inode + " 1 c2e1c000 100 0 0 10 -1");
        }
        if (remote) {
            // The camera's own address, as /proc prints it, from the
            // configured device address rather than the shipped one.
            const std::string local = proc_net_address(context.device_ip).value_or("0A01A8C0");
            table += line("   " + std::to_string(slot) + ": " + local + ":0017 " + *remote + ":" +
                          hex(context.client_port, 4) +
                          " 01 00000000:00000000 02:000AFC8E 00000000     0        0 21877 4 "
                          "c2e1d200 20 4 31 10 -1");
        }
        context.vfs.set_generated("/proc/net/tcp", table);
        return;
    }
    // /proc/net/{tcp,tcp6,udp,unix} from the one socket table netstat
    // and ss read, so the four tell the same story.
    // One /proc/net line, address forms included.
    // NOLINTNEXTLINE(readability-function-cognitive-complexity)
    const auto proc_line = [&context](int slot, const StagedSocket& socket) {
        const auto split = [](const std::string& endpoint) {
            const std::size_t colon = endpoint.rfind(':');
            return std::pair{endpoint.substr(0, colon), endpoint.substr(colon + 1)};
        };
        const auto [local_host, local_port] = split(socket.local);
        const auto [remote_host, remote_port] = split(socket.remote);
        // One address in /proc form, v4-in-v6 included.
        // NOLINTNEXTLINE(readability-function-cognitive-complexity)
        const auto address = [](const std::string& host, bool v6) {
            if (!v6) {
                return proc_net_address(host).value_or("00000000");
            }
            std::string text = host;
            if (text.starts_with('[') && text.ends_with(']')) {
                text = text.substr(1, text.size() - 2);
            }
            if (text == "*" || text.empty()) {
                text = "::";
            }
            std::vector<std::string> groups;
            const std::size_t gap = text.find("::");
            const auto split_groups = [&groups](std::string_view part) {
                std::size_t start = 0;
                while (start < part.size()) {
                    const std::size_t colon = part.find(':', start);
                    groups.emplace_back(part.substr(start, colon - start));
                    if (colon == std::string_view::npos) {
                        break;
                    }
                    start = colon + 1;
                }
            };
            if (gap == std::string::npos) {
                split_groups(text);
            } else {
                std::vector<std::string> head;
                std::vector<std::string> tail;
                const auto collect = [](std::string_view part, std::vector<std::string>& into) {
                    std::size_t start = 0;
                    while (start < part.size()) {
                        const std::size_t colon = part.find(':', start);
                        into.emplace_back(part.substr(start, colon - start));
                        if (colon == std::string_view::npos) {
                            break;
                        }
                        start = colon + 1;
                    }
                };
                collect(std::string_view(text).substr(0, gap), head);
                collect(std::string_view(text).substr(gap + 2), tail);
                groups = head;
                for (std::size_t i = head.size() + tail.size(); i < 8; ++i) {
                    groups.emplace_back("0");
                }
                groups.insert(groups.end(), tail.begin(), tail.end());
            }
            std::array<unsigned, 16> bytes{};
            for (std::size_t i = 0; i < groups.size() && i < 8; ++i) {
                unsigned value = 0;
                const std::string& group = groups[i];
                if (group.find('.') != std::string::npos) {
                    const auto v4 = proc_net_address(group);
                    if (v4) {
                        // proc_net_address already byte-reverses; undo it
                        // into plain network order for the last word.
                        const std::string_view hex_v4 = *v4;
                        for (std::size_t b = 0; b < 4; ++b) {
                            unsigned byte = 0;
                            const std::string_view pair = hex_v4.substr((3 - b) * 2, 2);
                            (void)std::from_chars(
                                pair.data(),
                                std::next(pair.data(), static_cast<std::ptrdiff_t>(pair.size())),
                                byte,
                                16);
                            bytes.at(12 + b) = byte;
                        }
                    }
                    break;
                }
                (void)std::from_chars(
                    group.data(),
                    std::next(group.data(), static_cast<std::ptrdiff_t>(group.size())),
                    value,
                    16);
                bytes.at(i * 2) = (value >> 8U) & 0xFFU;
                bytes.at(i * 2 + 1) = value & 0xFFU;
            }
            std::string out;
            for (std::size_t word = 0; word < 4; ++word) {
                for (std::size_t b = 4; b-- > 0;) {
                    out += hex(bytes.at(word * 4 + b), 2);
                }
            }
            return out;
        };
        const bool v6 = socket.proto == "tcp6";
        std::string state = "07";
        if (socket.state == "LISTEN") {
            state = "0A";
        } else if (socket.state == "ESTABLISHED") {
            state = "01";
        }
        const int uid = identity_for(socket.user, context.vfs).uid;
        std::string line = std::format(
            "{:4}: {}:{} {}:{} {} {:08X}:00000000 {} 00000000 {:5}        0 {} {} "
            "0000000000000000 100 0 0 10 {}",
            slot,
            address(local_host, v6),
            hex(static_cast<unsigned>(std::stoi(local_port)), 4),
            address(remote_host == "*" ? "0.0.0.0" : remote_host, v6),
            hex(remote_port == "*" ? 0U : static_cast<unsigned>(std::stoi(remote_port)), 4),
            state,
            socket.send_queue,
            socket.state == "ESTABLISHED" ? "01:00000014" : "00:00000000",
            uid,
            socket.inode,
            socket.state == "ESTABLISHED" ? 4 : 1,
            socket.state == "ESTABLISHED" ? -1 : 0);
        line.resize(149, ' ');
        return line + "\n";
    };
    const std::string header =
        "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  "
        "timeout inode                                                     \n";
    std::string tcp = header;
    // tcp6 addresses are 32 hex digits wide; its header says so, as
    // the YAML's own copy does.
    std::string tcp6 =
        "  sl  local_address                         remote_address                        st "
        "tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n";
    std::string udp = header;
    std::string unix_table = "Num       RefCount Protocol Flags    Type St Inode Path\n";
    int tcp_slot = 0;
    int tcp6_slot = 0;
    int udp_slot = 0;
    for (const StagedSocket& socket : staged_sockets(context)) {
        if (socket.proto == "tcp") {
            tcp += proc_line(tcp_slot++, socket);
        } else if (socket.proto == "tcp6") {
            tcp6 += proc_line(tcp6_slot++, socket);
        } else if (socket.proto == "udp") {
            udp += proc_line(udp_slot++, socket);
        } else {
            unix_table += std::format("ffff{:012x}: 00000002 00000000 {} {:04d} {} {} {}\n",
                                      socket.inode * 2654435761ULL & 0xFFFFFFFFFFFFULL,
                                      socket.state == "LISTEN" ? "00010000" : "00000000",
                                      socket.stream ? 1 : 2,
                                      socket.state == "CONNECTED" ? "03" : "01",
                                      socket.inode,
                                      socket.local);
        }
    }
    context.vfs.set_generated("/proc/net/tcp", tcp);
    context.vfs.set_generated("/proc/net/tcp6", tcp6);
    context.vfs.set_generated("/proc/net/udp", udp);
    context.vfs.set_generated("/proc/net/unix", unix_table);
}

/// The live Ubuntu host behind a bash session: a clock that moves
/// /proc/uptime and loadavg before each command, the system processes in
/// /proc, and a home directory for a login the shipped tree does not have
/// one for. The BusyBox persona builds its own device tree instead.
// One staged host seeding pass, kept whole.
// NOLINTNEXTLINE(readability-function-cognitive-complexity)
void seed_bash_host(ShellContext& context) {
    if (context.persona != Persona::Bash) {
        return;
    }
    if (!context.before_command) {
        context.before_command = refresh_host_clock;
    }
    for (const SystemProcess& process : host_system_processes()) {
        if (std::ranges::find(context.reserved_pids, process.pid) == context.reserved_pids.end()) {
            context.reserved_pids.push_back(process.pid);
        }
        const std::string base = "/proc/" + std::to_string(process.pid);
        const Identity owner = identity_for(process.user, context.vfs);
        std::string cmdline = process.command;
        if (!cmdline.starts_with('[')) {
            std::ranges::replace(cmdline, ' ', '\0');
            cmdline += '\0';
        } else {
            cmdline.clear();
        }
        context.vfs.add_generated(base + "/comm", std::string(process.comm) + "\n");
        context.vfs.add_generated(base + "/cmdline", cmdline);
        context.vfs.add_generated(base + "/cgroup", "0::/init.scope\n");
        context.vfs.add_generated(
            base + "/status",
            std::format("Name:\t{}\nUmask:\t0022\nState:\t{} (sleeping)\nTgid:\t{}\n"
                        "Ngid:\t0\nPid:\t{}\nPPid:\t{}\nTracerPid:\t0\n"
                        "Uid:\t{}\t{}\t{}\t{}\nGid:\t{}\t{}\t{}\t{}\nFDSize:\t64\n"
                        "Groups:\t{}\nVmSize:\t{:8} kB\nVmRSS:\t{:8} kB\nThreads:\t1\n",
                        process.comm,
                        std::string_view(process.state).empty()
                            ? '\0'
                            : std::string_view(process.state).front(),
                        process.pid,
                        process.pid,
                        process.ppid,
                        owner.uid,
                        owner.uid,
                        owner.uid,
                        owner.uid,
                        owner.gid,
                        owner.gid,
                        owner.gid,
                        owner.gid,
                        owner.gid,
                        process.vsz,
                        process.rss));
        std::string exe;
        const std::string command(process.command);
        if (process.pid == 1) {
            exe = "/sbin/init";
        } else if (process.pid == 655) {
            exe = "/usr/sbin/sshd";
        } else if (std::string_view(process.comm) == "nginx") {
            exe = "/usr/sbin/nginx";
        } else if (std::string_view(process.user) == "postgres") {
            exe = "/usr/lib/postgresql/14/bin/postgres";
        } else if (std::string_view(process.comm) == "node") {
            exe = "/usr/bin/node";
        } else if (command.starts_with('/')) {
            exe = command.substr(0, command.find(' '));
        }
        if (!exe.empty()) {
            context.vfs.add_generated(base + "/exe", "", exe);
        }
        std::string cwd = "/";
        if (std::string_view(process.user) == "postgres") {
            cwd = "/var/lib/postgresql/14/main";
        } else if (std::string_view(process.comm) == "node") {
            cwd = "/opt/app";
        }
        context.vfs.add_generated(base + "/cwd", "", cwd);
        context.vfs.add_generated(base + "/root", "", "/");
        for (int fd = 0; fd < 3; ++fd) {
            context.vfs.add_generated(base + "/fd/" + std::to_string(fd), "", "/dev/null");
        }
        (void)context.vfs.set_owner(base, process.user, process.user);
        for (const char* name : {"comm", "cmdline", "cgroup", "status"}) {
            (void)context.vfs.set_owner(base + "/" + name, process.user, process.user);
        }
        for (const char* name : {"exe", "cwd", "root"}) {
            (void)context.vfs.set_link_owner(base + "/" + name, process.user, process.user);
        }
    }
    // The session itself: its sshd and its shell have /proc entries of
    // their own, and /proc/self points at the shell until a command runs.
    const auto add_session_proc = [&context](int pid,
                                             const std::string& user,
                                             const std::string& comm,
                                             const std::string& cmdline,
                                             int ppid,
                                             const std::string& exe,
                                             const std::string& cwd,
                                             const std::string& environ) {
        const std::string base = "/proc/" + std::to_string(pid);
        const Identity owner = identity_for(user, context.vfs);
        context.vfs.add_generated(base + "/comm", comm + "\n");
        context.vfs.add_generated(base + "/cmdline", cmdline);
        context.vfs.add_generated(
            base + "/cgroup",
            "0::/user.slice/user-" + std::to_string(owner.uid) + ".slice/session-1.scope\n");
        context.vfs.add_generated(base + "/environ", environ);
        context.vfs.add_generated(
            base + "/status",
            std::format("Name:\t{}\nUmask:\t0022\nState:\tS (sleeping)\nTgid:\t{}\n"
                        "Ngid:\t0\nPid:\t{}\nPPid:\t{}\nTracerPid:\t0\n"
                        "Uid:\t{}\t{}\t{}\t{}\nGid:\t{}\t{}\t{}\t{}\nFDSize:\t64\n"
                        "Groups:\t{}\nVmSize:\t    9284 kB\nVmRSS:\t    3120 kB\nThreads:\t1\n",
                        comm,
                        pid,
                        pid,
                        ppid,
                        owner.uid,
                        owner.uid,
                        owner.uid,
                        owner.uid,
                        owner.gid,
                        owner.gid,
                        owner.gid,
                        owner.gid,
                        owner.gid));
        context.vfs.add_generated(base + "/stat",
                                  std::format("{} ({}) S {} {} {} 34816 {} 4194304 120 0 0 0 0 "
                                              "0 0 0 20 0 1 0 {} 9502720 798720 0 0 0 0 0 0 0 0 "
                                              "0 0 0 0 0 17 0 0 0 0 0 0\n",
                                              pid,
                                              comm,
                                              ppid,
                                              pid,
                                              ppid,
                                              pid,
                                              pid));
        context.vfs.add_generated(base + "/exe", "", exe);
        context.vfs.add_generated(base + "/cwd", "", cwd);
        context.vfs.add_generated(base + "/root", "", "/");
        for (int fd = 0; fd < 3; ++fd) {
            context.vfs.add_generated(base + "/fd/" + std::to_string(fd), "", "/dev/pts/0");
        }
        (void)context.vfs.set_owner(base, user, user);
        for (const char* name : {"comm", "cmdline", "cgroup", "environ", "status", "stat"}) {
            (void)context.vfs.set_owner(base + "/" + name, user, user);
        }
        for (const char* name : {"exe", "cwd", "root"}) {
            (void)context.vfs.set_link_owner(base + "/" + name, user, user);
        }
    };
    std::string environ;
    if (!context.env.empty()) {
        for (const auto& [name, value] : context.env) {
            environ += name;
            environ += '=';
            environ += value;
            environ += '\0';
        }
    } else {
        const std::string home_dir = context.home();
        environ = "HOME=" + home_dir + '\0' + "USER=" + context.username + '\0' +
                  "LOGNAME=" + context.username + '\0' + "SHELL=/bin/bash" + '\0' +
                  "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin" + '\0' +
                  "TERM=xterm-256color" + '\0' + "LANG=en_US.UTF-8" + '\0' +
                  "PWD=" + (context.cwd.empty() ? home_dir : context.cwd) + '\0';
    }
    if (context.parent_pid > 0) {
        std::string cmdline = "sshd: " + context.username + " [priv]";
        cmdline += '\0';
        add_session_proc(
            context.parent_pid, "root", "sshd", cmdline, 655, "/usr/sbin/sshd", "/", "");
    }
    if (context.pid > 0) {
        std::string cmdline = "-bash";
        cmdline += '\0';
        add_session_proc(context.pid,
                         context.username,
                         "bash",
                         cmdline,
                         context.parent_pid,
                         "/usr/bin/bash",
                         context.cwd.empty() ? context.home() : context.cwd,
                         environ);
        context.vfs.remove_generated("/proc/self");
        context.vfs.add_generated("/proc/self", "", std::to_string(context.pid));
    }
    context.vfs.add_generated("/dev/pts/0", "");
    (void)context.vfs.set_mode("/dev/pts/0", "crw--w----");
    (void)context.vfs.set_owner("/dev/pts/0", context.username, "tty");
    const std::string home = context.home();
    if (home.starts_with("/home/") && context.vfs.find(home) == nullptr &&
        context.vfs.create_directory(home)) {
        (void)context.vfs.set_owner(home, context.username, context.username);
        for (const char* name : {".bashrc", ".profile", ".bash_logout"}) {
            const VfsNode* skel = context.vfs.find(std::string("/etc/skel/") + name);
            if (skel != nullptr && !skel->is_directory) {
                (void)context.vfs.create_file(home + "/" + name, skel->content);
                (void)context.vfs.set_owner(home + "/" + name, context.username, context.username);
            }
        }
    }
    refresh_host_clock(context);
}

/// The environment a fresh login starts with, when the service gave the
/// session none of its own.
void seed_default_environment(ShellContext& context) {
    if (!context.env.empty()) {
        return;
    }
    if (context.persona == Persona::Busybox) {
        context.env = {{"HOME", context.cwd},
                       {"USER", context.username},
                       {"SHELL", "/bin/sh"},
                       {"PATH", std::string(default_path(context.persona))},
                       {"PWD", context.cwd}};
    } else {
        context.env = {
            {"HOME", context.home()},
            {"USER", context.username},
            {"LOGNAME", context.username},
            {"MAIL", "/var/mail/" + context.username},
            {"SHELL", "/bin/bash"},
            {"PATH", std::string(default_path(context.persona))},
            {"TERM", context.terminal_type.empty() ? "xterm-256color" : context.terminal_type},
            {"LANG", "en_US.UTF-8"},
            {"PWD", context.cwd}};
        if (!context.client_address.empty()) {
            context.env["SSH_CLIENT"] = context.client_address + " " +
                                        std::to_string(context.client_port) + " " +
                                        std::to_string(context.local_port);
            context.env["SSH_CONNECTION"] = context.client_address + " " +
                                            std::to_string(context.client_port) + " 10.0.3.14 " +
                                            std::to_string(context.local_port);
            if (context.interactive) {
                context.env["SSH_TTY"] = "/dev/pts/0";
            }
        }
    }
}

void seed_bash_arrays(ShellContext& context) {
    if (context.persona != Persona::Bash || context.arrays.contains("BASH_VERSINFO")) {
        return;
    }
    // bash's own arrays, as a fresh bash 5.1.16 has them; BASH_VERSINFO is
    // what scripts test for the version.
    ShellContext::Array version;
    const std::array<std::string_view, 6> parts = {
        "5", "1", "16", "1", "release", "x86_64-pc-linux-gnu"};
    for (std::size_t i = 0; i < parts.size(); ++i) {
        version.indexed[static_cast<std::int64_t>(i)] = std::string(parts.at(i));
    }
    context.arrays["BASH_VERSINFO"] = std::move(version);
    context.readonly.insert("BASH_VERSINFO");
    for (const char* name :
         {"BASH_ARGC", "BASH_ARGV", "BASH_LINENO", "BASH_SOURCE", "DIRSTACK", "GROUPS"}) {
        context.arrays[name] = ShellContext::Array{};
    }
    for (const char* name : {"BASH_ALIASES", "BASH_CMDS"}) {
        ShellContext::Array keyed;
        keyed.associative = true;
        context.arrays[name] = std::move(keyed);
    }
}

void recount_variable_bytes(ShellContext& context) {
    // The starting environment counts against the session like any variable.
    context.variable_bytes = 0;
    for (const auto& [name, array] : context.arrays) {
        context.variable_bytes += array.size() * limits::kArrayElementCost;
        for (const auto& value : array.values()) {
            context.variable_bytes += value.size();
        }
    }
    for (const auto& [name, value] : context.env) {
        context.variable_bytes += value.size();
    }
    for (const auto& [name, value] : context.vars) {
        context.variable_bytes += value.size();
    }
}

}  // namespace

Shell::Shell(const CommandRegistry& registry, ShellContext context)
    : registry_(&registry), context_(std::move(context)) {
    // /sys names the same Ethernet address ifconfig and ip print: the
    // shipped tree carries the showcase sensor's, and a collection
    // sensor answering with its own MAC in ifconfig and the showcase
    // one in /sys names two machines in one session. The kernel
    // prints the address lowercase.
    if (!context_.mac_address.empty()) {
        std::string mac = context_.mac_address;
        std::ranges::transform(
            mac, mac.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
        context_.vfs.set_generated(context_.persona == Persona::Busybox
                                       ? "/sys/class/net/eth0/address"
                                       : "/sys/class/net/ens3/address",
                                   mac + "\n");
    }
    show_connection(context_);
    seed_persona_memory(context_);
    seed_bash_host(context_);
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
    seed_default_environment(context_);
    if (context_.persona == Persona::Bash) {
        // What ~/.bashrc sets on Ubuntu, so the session answers like
        // the file it can cat: prompt, aliases, history sizes.
        context_.vars.try_emplace("PS1", R"(\u@\h:\w\$ )");
        context_.vars.try_emplace("PS2", "> ");
        context_.vars.try_emplace("HISTSIZE", "1000");
        context_.vars.try_emplace("HISTFILESIZE", "2000");
        context_.vars.try_emplace("HISTCONTROL", "ignoredups:ignorespace");
        context_.env.try_emplace("HISTFILE", context_.home() + "/.bash_history");
        context_.aliases.try_emplace("ll", "ls -alF");
        context_.aliases.try_emplace("la", "ls -A");
        context_.aliases.try_emplace("l", "ls -CF");
    }
    seed_bash_arrays(context_);
    recount_variable_bytes(context_);
}

namespace {

/// A variable of the session, the shell's own first, then the environment.
const std::string* session_variable(const ShellContext& context, const std::string& name) {
    if (const auto var = context.vars.find(name); var != context.vars.end()) {
        return &var->second;
    }
    if (const auto env = context.env.find(name); env != context.env.end()) {
        return &env->second;
    }
    return nullptr;
}

/// PS1 or PS2 with the backslash escapes bash and BusyBox ash decode: \u
/// user, \h and \H host, \w and \W directory, \$ # for root, \n, \\,
/// and \[ \] dropped. Parameter expansion in a prompt is not done; the
/// text is shown as written, cut to a sane length.
std::string render_prompt(const ShellContext& context, std::string_view text) {
    constexpr std::size_t kMaxPrompt = 256;
    const bool is_root = context.username == "root";
    std::string directory = context.cwd;
    const std::string home = context.home();
    if (context.persona != Persona::Busybox) {
        if (directory == home) {
            directory = "~";
        } else if (directory.starts_with(home + "/")) {
            directory = "~" + directory.substr(home.size());
        }
    }
    std::string out;
    for (std::size_t i = 0; i < text.size() && out.size() < kMaxPrompt; ++i) {
        if (text[i] != '\\' || i + 1 == text.size()) {
            out += text[i];
            continue;
        }
        const char c = text[++i];
        switch (c) {
            case 'u':
                out += context.username;
                break;
            case 'h':
                out += context.hostname.substr(0, context.hostname.find('.'));
                break;
            case 'H':
                out += context.hostname;
                break;
            case 'w':
                out += directory;
                break;
            case 'W':
                out += directory == "/" || directory == "~"
                           ? directory
                           : directory.substr(directory.find_last_of('/') + 1);
                break;
            case '$':
                out += is_root ? '#' : '$';
                break;
            case 'n':
                out += '\n';
                break;
            case '\\':
                out += '\\';
                break;
            case '[':
            case ']':
                break;
            default:
                out += '\\';
                out += c;
        }
    }
    out.resize(std::min(out.size(), kMaxPrompt));
    return out;
}

}  // namespace

std::string Shell::prompt() const {
    if (!context_.pending_sudo.empty()) {
        return {};  // the sudo password prompt is already on the line
    }
    // A command still waiting for its closing keyword or quote gets the
    // continuation prompt, PS2, in both bash and ash.
    if (!pending_.empty()) {
        if (const std::string* ps2 = session_variable(context_, "PS2")) {
            return render_prompt(context_, *ps2);
        }
        return "> ";
    }
    // A PS1 the session set is used as it is; without one, the login's own.
    if (const std::string* ps1 = session_variable(context_, "PS1")) {
        return render_prompt(context_, *ps1);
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

/// The process wide limit on interpreter runs at once, as a fair
/// queue. A counting semaphore lets a new arrival barge ahead of a
/// waiter that has been queued for seconds, so under a flood the
/// work that must not be dropped, a sudo prompt's rest, could wait
/// behind an endless stream of ordinary lines. Here every waiter
/// takes a ticket and slots go in ticket order; a timed waiter that
/// gives up leaves the queue and the next in line proceeds.
class ShellGate {
public:
    /// Wait for a slot however long it takes.
    void acquire() {
        std::unique_lock<std::mutex> lock(mutex_);
        const std::uint64_t ticket = next_ticket_++;
        queue_.push_back(ticket);
        condition_.wait(lock,
                        [this, ticket] { return queue_.front() == ticket && available_ > 0; });
        queue_.pop_front();
        --available_;
        // The next in line may also fit.
        condition_.notify_all();
    }

    /// Wait up to `budget` for a slot; false when it runs out.
    bool try_acquire_for(std::chrono::milliseconds budget) {
        std::unique_lock<std::mutex> lock(mutex_);
        if (queue_.empty() && available_ > 0) {
            --available_;
            return true;
        }
        const std::uint64_t ticket = next_ticket_++;
        queue_.push_back(ticket);
        const bool granted = condition_.wait_for(
            lock, budget, [this, ticket] { return queue_.front() == ticket && available_ > 0; });
        if (!granted) {
            const auto at = std::find(queue_.begin(), queue_.end(), ticket);
            if (at != queue_.end()) {
                queue_.erase(at);
            }
            // Leaving the head of the queue may unblock the next.
            condition_.notify_all();
            return false;
        }
        queue_.pop_front();
        --available_;
        condition_.notify_all();
        return true;
    }

    void release() {
        {
            const std::lock_guard<std::mutex> lock(mutex_);
            ++available_;
        }
        condition_.notify_all();
    }

private:
    std::mutex mutex_;
    std::condition_variable condition_;
    std::ptrdiff_t available_ = limits::kMaxConcurrentShells;
    std::deque<std::uint64_t> queue_;
    std::uint64_t next_ticket_ = 0;
};

/// A slot in the process wide limit on interpreter runs at once.
class RunSlot {
public:
    RunSlot()
        : acquired_(
              gate().try_acquire_for(std::chrono::milliseconds{limits::kShellSlotWaitMillis})) {}

    /// Wait for a slot however long it takes. For work that must not be
    /// dropped, the rest of a line behind a sudo prompt: the holders are
    /// deadline bounded interpreter runs, so the wait is bounded by
    /// their deadlines in practice, and dropping the rest would lose
    /// commands the attacker typed after the password.
    struct WaitForever {};

    explicit RunSlot(WaitForever /*unused*/) : acquired_(true) {
        gate().acquire();
    }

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

    /// Run `wait` with the slot given back, then take a slot again,
    /// queueing fairly behind whoever arrived meanwhile. Returns how
    /// long parking took in all. sleep parks this way: it interprets
    /// nothing, and sixteen sleeping sessions used to hold every
    /// slot for up to thirty seconds and starve the rest.
    std::chrono::steady_clock::duration park(const std::function<void()>& wait) {
        const auto began = std::chrono::steady_clock::now();
        if (acquired_) {
            gate().release();
            acquired_ = false;
        }
        wait();
        gate().acquire();
        acquired_ = true;
        return std::chrono::steady_clock::now() - began;
    }

private:
    static ShellGate& gate() {
        static ShellGate slots;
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
        return "-sh: syntax error: " + error.ash_message() + "\n";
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

void Shell::source_login_profile(const std::string& path) {
    const VfsNode* file = context_.vfs.find(path);
    if (file == nullptr || file->is_directory) {
        return;
    }
    // Run as the login shell reads it: what it prints goes nowhere, and it
    // is not a line the attacker typed, so it leaves no history.
    const std::size_t lines = context_.history.size();
    (void)execute(". " + path);
    while (context_.history.size() > lines) {
        context_.history_bytes -= context_.history.back().size();
        context_.history.pop_back();
    }
}

namespace {

void finish_result(ShellContext& context, Interpreter::Streams& streams, Shell::Result& result);

/// Answer a waiting sudo password prompt: this line is the password, not
/// a command. It leaves no history, as a terminal with echo off leaves
/// none. Any non-empty password is accepted: the attacker who reached a
/// sudo account already proved they know its password at login, and the
/// shell has no second secret to check against. Nothing when no prompt
/// is waiting and the line is a command of its own.
/// Add what a later part of the same line produced to `result`: its
/// output, its status, and the URLs and unknown commands telemetry needs.
void append_result(Shell::Result& result, const Shell::Result& rest) {
    result.output += rest.output;
    result.error += rest.error;
    result.status = rest.status;
    // Flags from the rest are the line's flags: an exit, a
    // continuation or a truncation behind the sudo used to be lost
    // here, so the session stayed open after `sudo id; exit`.
    result.exit_requested = result.exit_requested || rest.exit_requested;
    result.needs_more = result.needs_more || rest.needs_more;
    result.output_truncated = result.output_truncated || rest.output_truncated;
    result.error_truncated = result.error_truncated || rest.error_truncated;
    for (const std::string& name : rest.unknown_commands) {
        if (std::find(result.unknown_commands.begin(), result.unknown_commands.end(), name) ==
            result.unknown_commands.end()) {
            result.unknown_commands.push_back(name);
        }
    }
    for (const auto& [name, count] : rest.unknown_occurrences) {
        result.unknown_occurrences[name] += count;
    }
    result.urls.insert(result.urls.end(), rest.urls.begin(), rest.urls.end());
}

/// Run what was typed after the sudo, now that its password is in.
/// Frames run innermost first, threading the status; a second sudo
/// in the rest prompts again and its own rest goes before whatever
/// of the first line is still waiting.
Shell::Result run_sudo_frames(Shell& shell, const CommandRegistry& registry, int status) {
    // The rest of the line is interpreted work like any line, and takes
    // a slot in the process wide cap like one. It used to run outside
    // the cap, so every session parked at a sudo prompt could interpret
    // at once past it.
    RunSlot slot(RunSlot::WaitForever{});
    ShellContext& context = shell.context();
    Shell::Result result;
    result.status = status;
    Interpreter::Streams streams;
    Interpreter interpreter(registry, context, streams);
    interpreter.set_park_hook(
        [&slot](const std::function<void()>& wait) { return slot.park(wait); });
    // The rest of the line gets the time and the fault handling any line
    // gets in Shell::execute: a deadline from what the session has left,
    // and a fault fails the command instead of ending the session.
    using std::chrono::milliseconds;
    const auto started = std::chrono::steady_clock::now();
    const auto parked_before = context.parked_this_line;
    const auto spent = std::chrono::duration_cast<milliseconds>(context.shell_time).count();
    const long allowed = std::clamp(limits::kMaxSessionShellMillis * Shell::kTimeScale - spent,
                                    limits::kMinShellMillis * Shell::kTimeScale,
                                    limits::kMaxShellMillis * Shell::kTimeScale);
    interpreter.set_deadline(started + milliseconds{allowed});
    while (!context.pending_sudo_frames.empty() && context.pending_sudo.empty()) {
        const ShellContext::SudoFrame frame = context.pending_sudo_frames.front();
        context.pending_sudo_frames.erase(context.pending_sudo_frames.begin());
        const std::size_t waiting = context.pending_sudo_frames.size();
        try {
            status = interpreter.run_frame(*frame.rest, frame.and_or, status);
        } catch (const script::SyntaxError& error) {
            streams.err += error.what();
            streams.err += '\n';
            status = 2;
        } catch (const std::exception& error) {
            core::log().warn("shell command failed: {}", error.what());
            status = 1;
        } catch (...) {
            // An internal control signal must never escape to the
            // session thread and abort the daemon.
            core::log().warn("shell command failed: internal signal");
            context.sudo_hold_line = false;
            status = 1;
        }
        result.status = status;
        context.last_status = status;
        if (!context.pending_sudo.empty() && context.pending_sudo_frames.size() > waiting) {
            // The rest asked for another password: its frames were
            // appended behind the first line's remainder, but they
            // belong in front of it.
            auto& frames = context.pending_sudo_frames;
            std::rotate(frames.begin(),
                        frames.begin() + static_cast<std::ptrdiff_t>(waiting),
                        frames.end());
        }
    }
    context.shell_time +=
        (std::chrono::steady_clock::now() - started) - (context.parked_this_line - parked_before);
    finish_result(context, streams, result);
    result.status = status;
    return result;
}

/// The held line is done: its replay bookkeeping must not leak into
/// the next line, whose sudo ordinals start again from one.
void clear_sudo_replay(ShellContext& context) {
    context.sudo_preapproved.clear();
    context.sudo_refused_ordinals.clear();
    context.sudo_preapproved_commands.clear();
    context.sudo_refused_commands.clear();
    context.sudo_replay_reached = false;
    context.sudo_mute_until = 0;
    context.sudo_muted = false;
}

/// A sudo inside the rest of a line stopped at a prompt the frames
/// could not resume from. Its prompt was never written (the barrier
/// path throws before printing it), so write it now, after everything
/// before it, and clear the hold flag the unwinding set: the frames
/// carry the rest, there is no whole line to hold.
void note_sudo_prompt(Shell& shell, Shell::Result& result) {
    ShellContext& context = shell.context();
    if (!context.pending_sudo.empty() && context.sudo_hold_line) {
        context.sudo_hold_line = false;
        result.output += "[sudo] password for " + context.username + ": ";
    }
}

// See execute, below; one sudo answer, kept whole.
// NOLINTNEXTLINE(misc-no-recursion,readability-function-cognitive-complexity)
std::optional<Shell::Result> run_pending_sudo(Shell& shell,
                                              const CommandRegistry& registry,
                                              std::string_view line,
                                              std::string_view stdin_data) {
    ShellContext& context = shell.context();
    if (context.pending_sudo.empty()) {
        return std::nullopt;
    }
    Shell::Result result;
    result.sudo_password_input = true;
    std::vector<std::string> command = std::move(context.pending_sudo);
    context.pending_sudo.clear();
    if (line.empty()) {
        if (++context.pending_sudo_tries >= 3) {
            context.pending_sudo_tries = 0;
            result.output = "sudo: 3 incorrect password attempts\n";
            result.status = 1;
            context.last_status = 1;
            if (!context.pending_sudo_line.empty()) {
                // The held line replays now, its sudo failing without
                // asking, the output before it muted because it was
                // shown before the prompt.
                const std::string held = std::move(context.pending_sudo_line);
                context.pending_sudo_line.clear();
                context.sudo_refused_ordinals.insert(context.pending_sudo_ordinal);
                context.sudo_refused_commands[context.pending_sudo_ordinal] = command;
                context.sudo_replay_reached = false;
                context.sudo_mute_until = context.pending_sudo_ordinal;
                context.sudo_muted = true;
                Shell::Result rest = shell.execute_held_line(held, stdin_data);
                note_sudo_prompt(shell, rest);
                if (shell.context().pending_sudo.empty()) {
                    clear_sudo_replay(shell.context());
                }
                append_result(result, rest);
                return result;
            }
            Shell::Result rest = run_sudo_frames(shell, registry, 1);
            note_sudo_prompt(shell, rest);
            if (shell.context().pending_sudo.empty()) {
                clear_sudo_replay(shell.context());
            }
            append_result(result, rest);
            return result;
        }
        context.pending_sudo = std::move(command);
        result.output = "Sorry, try again.\n[sudo] password for " + context.username + ": ";
        result.status = 1;
        context.last_status = 1;
        return result;
    }
    context.pending_sudo_tries = 0;
    context.sudo_valid_until =
        std::chrono::steady_clock::now() + ShellContext::kSudoTimestampTimeout;
    if (!context.pending_sudo_line.empty()) {
        // The password is in: the held line replays whole from the
        // state before it ran, muted until the sudo that prompted,
        // which goes through on the approval recorded by ordinal.
        const std::string held = std::move(context.pending_sudo_line);
        context.pending_sudo_line.clear();
        context.sudo_preapproved.insert(context.pending_sudo_ordinal);
        context.sudo_preapproved_commands[context.pending_sudo_ordinal] = command;
        context.sudo_replay_reached = false;
        context.sudo_mute_until = context.pending_sudo_ordinal;
        context.sudo_muted = true;
        Shell::Result rest = shell.execute_held_line(held, stdin_data);
        rest.sudo_password_input = true;
        note_sudo_prompt(shell, rest);
        if (shell.context().pending_sudo.empty()) {
            clear_sudo_replay(shell.context());
        }
        return rest;
    }
    const std::string user = context.username;
    const std::string target = context.pending_sudo_user;
    const std::map<std::string, std::string> saved_env = context.env;
    context.username = target;
    context.env["HOME"] = target == "root" ? "/root" : "/home/" + target;
    context.env["USER"] = target;
    context.env["LOGNAME"] = target;
    context.env["SHELL"] = "/bin/bash";
    std::string quoted;
    for (const std::string& word : command) {
        if (!quoted.empty()) {
            quoted += ' ';
        }
        quoted += '\'';
        for (const char c : word) {
            if (c == '\'') {
                quoted += "'\\''";
            } else {
                quoted += c;
            }
        }
        quoted += '\'';
    }
    // The wrapped command is a run of its own, with ordinals of its
    // own: the held line's approvals must not answer for a sudo inside
    // it. The frames behind it keep counting from the line, so they
    // are cleared only once nothing is pending, below.
    const std::set<int> preapproved = context.sudo_preapproved;
    const std::set<int> refused = context.sudo_refused_ordinals;
    const auto preapproved_commands = context.sudo_preapproved_commands;
    const auto refused_commands = context.sudo_refused_commands;
    clear_sudo_replay(context);
    const std::size_t history_lines = context.history.size();
    result = shell.execute_must_run(quoted, stdin_data);
    result.sudo_password_input = true;
    shell.context().sudo_preapproved = preapproved;
    shell.context().sudo_refused_ordinals = refused;
    shell.context().sudo_preapproved_commands = preapproved_commands;
    shell.context().sudo_refused_commands = refused_commands;
    while (context.history.size() > history_lines) {
        context.history_bytes -= context.history.back().size();
        context.history.pop_back();
    }
    shell.context().username = user;
    shell.context().env = saved_env;
    if (!shell.context().pending_sudo_frames.empty() && shell.context().pending_sudo.empty()) {
        const Shell::Result rest = run_sudo_frames(shell, registry, result.status);
        append_result(result, rest);
    }
    note_sudo_prompt(shell, result);
    if (shell.context().pending_sudo.empty()) {
        clear_sudo_replay(shell.context());
    }
    return result;
}

/// Fold the interpreter's streams into the result the caller sends: the
/// terminal merge, the per line caps, and the session bookkeeping that
/// follows every command.
void finish_result(ShellContext& context, Interpreter::Streams& streams, Shell::Result& result) {
    // Interactive sessions write both streams to the terminal, already
    // interleaved by the interpreter. A one shot command keeps them apart.
    if (context.interactive) {
        streams.out += streams.err;
        streams.err.clear();
        streams.truncated = streams.truncated || streams.err_truncated;
        streams.err_truncated = false;
    }
    result.output = std::move(streams.out);
    if (context.sudo_muted) {
        // The replay never reached the sudo it was muted for: the
        // line took another path the second time, as a clock, a
        // shared file or an expired timestamp can make it do. The
        // muted output is then not a repeat of what was shown
        // before the prompt but output no one has seen, so it is
        // shown, and the divergence is logged, instead of the
        // replay ending in a silence no one can explain. It may
        // repeat a prefix that did run the same way; that is the
        // honest cost of not swallowing the rest.
        if (!streams.muted.empty()) {
            core::log().warn(
                "held sudo replay never reached its sudo; showing its divergent output");
            result.output = std::move(streams.muted) + result.output;
        }
        context.sudo_muted = false;
        context.sudo_mute_until = 0;
    }
    if (result.output.size() > Shell::kMaxOutputBytes) {
        result.output.resize(Shell::kMaxOutputBytes);
        result.output_truncated = true;
    }
    if (streams.truncated) {
        result.output_truncated = true;
    }
    result.error = std::move(streams.err);
    if (result.error.size() > Shell::kMaxOutputBytes) {
        result.error.resize(Shell::kMaxOutputBytes);
        result.error_truncated = true;
    }
    if (streams.err_truncated) {
        result.error_truncated = true;
    }
    result.urls = std::move(streams.urls);
    // Distinct normalized names, in first-seen order: the classifier counts
    // unknown commands as a typo signal, and one typo typed three ways
    // (`foo`, `/bin/foo`, `./foo`) is one typo, not three.
    for (auto& name : streams.unknown) {
        ++result.unknown_occurrences[name];
        if (std::find(result.unknown_commands.begin(), result.unknown_commands.end(), name) ==
            result.unknown_commands.end()) {
            result.unknown_commands.push_back(std::move(name));
        }
    }
    result.status = context.last_status;
    result.exit_requested = context.exit_requested;
    context.env["PWD"] = context.cwd;
    harvest_persona_memory(context);
}

}  // namespace

// Answering a sudo prompt re-enters execute for the wrapped command, and
// that is the only recursion: pending_sudo is cleared before the inner
// call, so the inner line cannot take the sudo branch again and the depth
// is one. source_login_profile reaches execute the same way, once.
Shell::Result Shell::execute(std::string_view line, std::string_view stdin_data) {
    return execute_with_policy(line, stdin_data, SlotPolicy::Timed);
}

// NOLINTNEXTLINE(misc-no-recursion): the sudo replay re-enters once, see execute above
Shell::Result Shell::execute_must_run(std::string_view line, std::string_view stdin_data) {
    return execute_with_policy(line, stdin_data, SlotPolicy::WaitForever);
}

// NOLINTNEXTLINE(misc-no-recursion): the replay re-enters execute once
Shell::Result Shell::execute_held_line(const std::string& held, std::string_view stdin_data) {
    const std::vector<std::string> prefix_urls = sudo_prefix_urls_;
    const std::map<std::string, std::size_t> prefix_unknown = sudo_prefix_unknown_;
    const std::size_t history_lines = context_.history.size();
    Result result = execute_must_run(held, stdin_data);
    while (context_.history.size() > history_lines) {
        context_.history_bytes -= context_.history.back().size();
        context_.history.pop_back();
    }
    // The prefix was captured at the prompt; the replay recording it
    // again is the same fetch, not a second one. Occurrences are
    // counted, so a real second fetch or typo after the sudo stays,
    // and deduplication happens only when the replay actually
    // reached the sudo that prompted: a divergent replay's captures
    // are its own, not repeats. A replay that stopped at another
    // prompt has already recorded its own prefix capture for the
    // next replay, which replaces the one consumed here.
    if (context_.pending_sudo_line.empty()) {
        sudo_prefix_urls_.clear();
        sudo_prefix_unknown_.clear();
    }
    if (context_.sudo_replay_reached) {
        for (const std::string& url : prefix_urls) {
            const auto at = std::find(result.urls.begin(), result.urls.end(), url);
            if (at != result.urls.end()) {
                result.urls.erase(at);
            }
        }
        for (const auto& [name, count] : prefix_unknown) {
            const auto occurrences = result.unknown_occurrences.find(name);
            if (occurrences == result.unknown_occurrences.end()) {
                continue;
            }
            if (occurrences->second <= count) {
                result.unknown_occurrences.erase(occurrences);
                const auto at =
                    std::find(result.unknown_commands.begin(), result.unknown_commands.end(), name);
                if (at != result.unknown_commands.end()) {
                    result.unknown_commands.erase(at);
                }
            } else {
                occurrences->second -= count;
            }
        }
    }
    return result;
}

// One line end to end, kept whole.
// NOLINTNEXTLINE(misc-no-recursion,readability-function-cognitive-complexity)
Shell::Result Shell::execute_with_policy(std::string_view line,
                                         std::string_view stdin_data,
                                         SlotPolicy policy) {
    Result result;

    if (std::optional<Result> sudo = run_pending_sudo(*this, *registry_, line, stdin_data)) {
        return std::move(*sudo);
    }

    // The transcript and the MITRE mapping keep working on the line as
    // typed, split the simple way: it is a record of what was sent, not of
    // what the interpreter made of it.
    const ParsedCommandLine parsed = parse_command_line(line);
    result.segments = parsed.segments;

    if (!parsed.segments.empty()) {
        context_.history.emplace_back(line);
        context_.history_bytes += line.size();
        // The transcript is capped per session elsewhere; here the history
        // is capped in lines and in bytes so a loop cannot grow it.
        while (!context_.history.empty() && (context_.history.size() > limits::kMaxHistoryLines ||
                                             context_.history_bytes > limits::kMaxHistoryBytes)) {
            context_.history_bytes -= context_.history.front().size();
            context_.history.pop_front();
        }
    }

    std::string source = pending_.empty() ? std::string(line) : pending_ + "\n" + std::string(line);
    pending_.clear();

    // A sudo that can prompt is the only thing that can hold this line
    // for a password it cannot resume from. Only a non-root member of
    // the sudo group on a terminal can be prompted, and every such
    // line pays for the snapshot below, inside the slot: a scan for
    // the word sudo was bypassed by split variables, transitive
    // functions, encoded text and files named through variables,
    // and each bypass duplicated the prefix's effects. The copy is
    // the whole session, filesystem included, bounded by the
    // session's memory lease; correctness over the copy's cost.
    const bool may_prompt = context_.interactive && context_.username != "root" &&
                            identity_of(context_).in_group("sudo");
    std::optional<ShellContext> before;
    std::size_t held_before = 0;

    Interpreter::Streams streams;
    if (source.size() > limits::kMaxScriptBytes) {
        streams.err =
            context_.persona == Persona::Busybox ? "-sh: line too long\n" : "bash: line too long\n";
        context_.last_status = 2;
    } else {
        // Only so many lines are interpreted at once, process wide; the rest
        // wait their turn, which under a flood looks like a slow server.
        // Work behind a sudo prompt waits however long it takes instead
        // of being dropped: see execute_must_run.
        std::optional<RunSlot> slot;
        if (policy == SlotPolicy::WaitForever) {
            slot.emplace(RunSlot::WaitForever{});
        } else {
            slot.emplace();
        }
        if (!slot->acquired()) {
            result.status = context_.last_status;
            return result;
        }

        if (may_prompt) {
            // The state before the line, so a line held at a sudo
            // prompt can be replayed from here once the password is in:
            // its effects and output then happen exactly once, in
            // order, instead of once before the prompt and again after
            // it. The copy's memory lease starts uncharged; the real
            // one is juggled around the restore below.
            before = context_;
            held_before = context_.memory.held();
        }
        context_.sudo_call_count = 0;

        // Each line has a deadline, shortened once the session has spent
        // its total, so no session can hold the CPU.
        using std::chrono::milliseconds;
        const auto spent = std::chrono::duration_cast<milliseconds>(context_.shell_time).count();
        const long remaining = limits::kMaxSessionShellMillis * Shell::kTimeScale - spent;
        const long allowed = std::clamp(remaining,
                                        limits::kMinShellMillis * Shell::kTimeScale,
                                        limits::kMaxShellMillis * Shell::kTimeScale);
        const auto started = std::chrono::steady_clock::now();
        const auto parked_before = context_.parked_this_line;

        Interpreter interpreter(*registry_, context_, streams);
        interpreter.set_deadline(started + milliseconds{allowed});
        interpreter.set_park_hook(
            [&slot](const std::function<void()>& wait) { return slot->park(wait); });
        const auto account = [&] {
            // Parked sleep is not interpreter work and does not
            // spend the session budget.
            context_.shell_time += (std::chrono::steady_clock::now() - started) -
                                   (context_.parked_this_line - parked_before);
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
        } catch (const std::exception& error) {
            // Every control signal is caught inside run(), so this is a
            // fault: memory, a filesystem limit, a bug. It fails the one
            // command, as a shell reports a failed command, instead of ending
            // a session that is still recording.
            account();
            core::log().warn("shell command failed: {}", error.what());
            context_.last_status = 1;
        } catch (...) {
            // Safety net: an internal control signal escaping run()
            // (the EXIT-trap sudo once did) fails this command, never
            // the daemon. Whatever it left pending is dropped.
            account();
            core::log().warn("shell command failed: internal signal");
            context_.sudo_hold_line = false;
            context_.pending_sudo.clear();
            context_.pending_sudo_frames.clear();
            context_.pending_sudo_line.clear();
            context_.last_status = 1;
        }
    }

    if (context_.sudo_hold_line) {
        // A sudo the rest of the line could not be resumed from. This
        // run was the line reaching its prompt: what it printed goes
        // out now, before the prompt, in the order a terminal shows
        // it, and the session goes back to the state before the line.
        // The password replays the line from there, muted until this
        // sudo, so its effects and output happen once. The state this
        // run reached is kept beside the prompt for Ctrl-C, which
        // adopts it: on a real terminal the effects before the sudo
        // stand when the prompt is interrupted.
        context_.sudo_hold_line = false;
        // What the prefix fetched and mistyped is captured now, at
        // the prompt: Ctrl-C or a disconnect here must not lose it,
        // and the replay removes its second recording of the same
        // prefix. A replay that diverged and prompted again without
        // reaching its sudo shows its muted output here, for the
        // same reason finish_result shows it at the end of a line.
        result.urls = streams.urls;
        for (const std::string& name : streams.unknown) {
            ++result.unknown_occurrences[name];
            if (std::find(result.unknown_commands.begin(), result.unknown_commands.end(), name) ==
                result.unknown_commands.end()) {
                result.unknown_commands.push_back(name);
            }
        }
        sudo_prefix_urls_ = result.urls;
        sudo_prefix_unknown_ = result.unknown_occurrences;
        result.output =
            (context_.sudo_muted ? streams.muted : std::string{}) + streams.out + streams.err;
        if (result.output.size() > kMaxOutputBytes) {
            result.output.resize(kMaxOutputBytes);
            result.output_truncated = true;
        }
        result.output_truncated =
            result.output_truncated || streams.truncated || streams.err_truncated;
        result.output += "[sudo] password for " + context_.username + ": ";
        result.status = context_.last_status;
        if (before.has_value()) {
            std::vector<std::string> command = std::move(context_.pending_sudo);
            const std::string target = context_.pending_sudo_user;
            const int ordinal = context_.pending_sudo_ordinal;
            const auto shell_time = context_.shell_time;
            // Frames captured before this line ran are the rest of an
            // earlier line behind a plain sudo; they survive the hold.
            // Frames captured during this run belong to the held line
            // and are discarded with it, to be captured again on the
            // replay.
            // Guarded by the has_value check above; nothing resets it between.
            // NOLINTNEXTLINE(bugprone-unchecked-optional-access)
            std::vector<ShellContext::SudoFrame> frames = before.value().pending_sudo_frames;
            MemoryLease lease = std::move(context_.memory);
            sudo_prefix_held_ = lease.held();
            sudo_prefix_context_ = std::move(context_);
            // NOLINTNEXTLINE(bugprone-unchecked-optional-access)
            context_ = std::move(before.value());
            context_.memory = std::move(lease);
            // Back to what the pre-line state held; shrinking a lease
            // cannot fail, and the prefix state's charge is recorded
            // for Ctrl-C to restore.
            (void)context_.memory.resize(held_before);
            // The parked prefix is a second copy of the session:
            // charge its bytes to the lease while it waits, so two
            // contexts are not held for the price of one. If the
            // process budget cannot take it, the hold still works
            // and the copy is the declared residue.
            sudo_prefix_charged_ = context_.memory.grow(sudo_prefix_held_);
            context_.shell_time = shell_time;
            context_.pending_sudo = std::move(command);
            context_.pending_sudo_user = target;
            context_.pending_sudo_tries = 0;
            context_.pending_sudo_ordinal = ordinal;
            context_.pending_sudo_frames = std::move(frames);
            context_.pending_sudo_line = std::move(source);
        } else {
            // No snapshot: the prompt was reached from a login the
            // snapshot does not cover (the line changed user first).
            // The line still waits and replays, as it did before
            // snapshots existed.
            context_.pending_sudo_frames.clear();
            context_.pending_sudo_line = std::move(source);
        }
        return result;
    }

    // A replay that never reached the sudo it was muted for is
    // handled in finish_result, which shows its divergent output
    // and clears the mute so it cannot leak into the next line.
    if (sudo_prefix_context_ && sudo_prefix_charged_) {
        (void)context_.memory.resize(context_.memory.held() - sudo_prefix_held_);
        sudo_prefix_charged_ = false;
    }
    sudo_prefix_context_.reset();
    finish_result(context_, streams, result);
    return result;
}

void Shell::cancel_pending_sudo() {
    // Ctrl-C also drops a continuation waiting for its closing
    // keyword: the next line is a new command, not the rest of the
    // interrupted one.
    pending_.clear();
    if (sudo_prefix_context_) {
        // What ran before the sudo stands, as on a real terminal.
        context_ = std::move(*sudo_prefix_context_);
        sudo_prefix_context_.reset();
        sudo_prefix_charged_ = false;
        (void)context_.memory.resize(sudo_prefix_held_);
        harvest_persona_memory(context_);
    }
    context_.pending_sudo.clear();
    context_.pending_sudo_tries = 0;
    context_.pending_sudo_frames.clear();
    context_.pending_sudo_line.clear();
    context_.sudo_hold_line = false;
    context_.sudo_preapproved.clear();
    context_.sudo_refused_ordinals.clear();
    context_.sudo_preapproved_commands.clear();
    context_.sudo_refused_commands.clear();
    context_.sudo_replay_reached = false;
    context_.sudo_mute_until = 0;
    context_.sudo_muted = false;
    sudo_prefix_urls_.clear();
    sudo_prefix_unknown_.clear();
}

void assign_session_pids(ShellContext& context, int sshd_pid) {
    context.parent_pid = sshd_pid;
    context.pid = sshd_pid + 2;
    context.first_child_pid = sshd_pid + 68;
    context.next_pid = context.first_child_pid;
    // The processes the persona always runs, as Telnet's
    // start_device_session reserves its device processes: the sshd. The
    // shell's own pid is skipped by allocate_pid itself. Without this, a
    // wrap of the allocation could hand the sshd's pid to a child.
    context.reserved_pids = {sshd_pid};
    // Hold this session's pids against the other live sessions, as
    // the device persona does: two shells must not show one pid.
    if (context.pid_lease == nullptr) {
        context.pid_lease = std::make_shared<PidLease>();
    }
    (void)context.pid_lease->claim(context.parent_pid);
    (void)context.pid_lease->claim(context.pid);
    for (const SystemProcess& process : host_system_processes()) {
        context.reserved_pids.push_back(process.pid);
    }
    refresh_host_clock(context);
}

}  // namespace arapuca::ssh
