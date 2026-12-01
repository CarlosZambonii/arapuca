// The printf builtin's formatting, apart from the shell.
//
// Bots use printf to produce exact bytes and then compare them, so the
// conversions follow bash's printf: %s %b %q %c %d %i %o %u %x %X and the
// floating point ones, with flags, width and precision, the format reused
// until the arguments run out. No C format string is ever built from the
// attacker's text: integers are formatted by hand and floating point numbers
// through std::to_chars.
#pragma once

#include <arapuca/ssh/pattern.hpp>

#include <string>
#include <string_view>
#include <vector>

namespace arapuca::ssh {

struct PrintfResult {
    std::string text;
    /// Messages for standard error, without the shell's "bash: " prefix.
    std::vector<std::string> errors;
    int status = 0;
};

/// Format `args` with `format`, whose backslash escapes are already
/// decoded. Output stops at `max_bytes`; `charge` pays for the work.
[[nodiscard]] PrintfResult format_printf(std::string_view format,
                                         const std::vector<std::string>& args,
                                         const Charge& charge,
                                         std::size_t max_bytes);

}  // namespace arapuca::ssh
