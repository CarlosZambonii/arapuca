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
// or world-readable one.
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
/// False when anything failed; the target is then untouched and no
/// temporary is left behind.
inline bool write_private_file_atomically(const std::filesystem::path& path,
                                          std::string_view content,
                                          mode_t mode = S_IRUSR | S_IWUSR) {
    std::string temporary = path.string() + ".tmp.XXXXXX";
    const int fd = ::mkstemp(temporary.data());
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
    if (!ok) {
        std::filesystem::remove(temporary, error);
    }
    return ok;
}

}  // namespace arapuca::util
