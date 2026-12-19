// Replacing a private state file without a window where it is readable
// or writable through a planted link.
//
// The persona state, the VirusTotal budget and the quarantine sidecar
// all hold attacker-influenced content in a directory the daemon owns.
// Writing through a fixed "<path>.tmp" name defeated the mode on the
// target: a pre-existing temporary kept its 0644, and a symlink planted
// at that name was followed and truncated. The replacement is staged
// under a unique mkstemp name in the same directory, which is created
// O_EXCL with mode 0600 and never follows a link, fchmod'ed to the
// wanted mode before the first byte, fsynced, and renamed over the
// target, so a reader sees the old file or the new one, never a torn
// or world-readable one. The directory is fsynced after the rename:
// without it a crash can roll the rename back and resurrect the old
// file, which for a budget or a persona state is the state the
// replacement existed to move past. The staging descriptor is
// close-on-exec, so no child process inherits it.
#pragma once

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cerrno>
#include <filesystem>
#include <string>
#include <string_view>
#include <system_error>

namespace arapuca::util {

/// Write `content` to `path` atomically, private from the first byte.
/// False when anything failed. Before the rename the target is
/// untouched and no temporary is left behind; after a successful
/// rename a directory-fsync failure still reports false, but the
/// new file is already in place and may not survive a crash --
/// callers must not assume the old content stands on false.
inline bool write_private_file_atomically(const std::filesystem::path& path,
                                          std::string_view content,
                                          mode_t mode = S_IRUSR | S_IWUSR) {
    std::string temporary = path.string() + ".tmp.XXXXXX";
    const int fd = ::mkostemp(temporary.data(), O_CLOEXEC);
    if (fd < 0) {
        return false;
    }
    bool ok = ::fchmod(fd, mode) == 0;
    std::size_t written = 0;
    while (ok && written < content.size()) {
        const ssize_t count = ::write(fd, content.data() + written, content.size() - written);
        if (count < 0 && errno == EINTR) {
            continue;
        }
        if (count <= 0) {
            ok = false;
            break;
        }
        written += static_cast<std::size_t>(count);
    }
    ok = ok && ::fsync(fd) == 0;
    ok = ::close(fd) == 0 && ok;
    std::error_code error;
    if (ok) {
        std::filesystem::rename(temporary, path, error);
        ok = !error;
    }
    if (ok) {
        // Make the rename itself durable. A failure here is reported
        // as a failed write even though the new file is in place:
        // the caller asked for state that survives a crash, and
        // this rename may not.
        const std::filesystem::path parent =
            path.has_parent_path() ? path.parent_path() : std::filesystem::path(".");
        // NOLINTNEXTLINE(cppcoreguidelines-pro-type-vararg,hicpp-vararg)
        const int dir_fd = ::open(parent.c_str(), O_RDONLY | O_CLOEXEC | O_DIRECTORY);
        if (dir_fd < 0) {
            ok = false;
        } else {
            ok = ::fsync(dir_fd) == 0;
            ok = ::close(dir_fd) == 0 && ok;
        }
    } else {
        std::filesystem::remove(temporary, error);
    }
    return ok;
}

}  // namespace arapuca::util
