// Text conventions of the shell: backslash escapes and quoting.
//
// Three dialects of escapes exist and bots tell them apart. $'\101' is
// octal with up to three digits, echo -e wants \0101 with a leading zero,
// and printf's format takes \101 but stops at \c only inside %b. Getting the
// dialect wrong prints the wrong byte, which a script that checks its own
// output notices.
#pragma once

#include <cstdint>
#include <string>
#include <string_view>

namespace arapuca::ssh {

enum class EscapeStyle : std::uint8_t {
    AnsiC,     ///< $'...'
    Echo,      ///< echo -e and printf %b
    DashEcho,  ///< dash's echo: as Echo, and \nnn without the leading zero too
    Printf,    ///< printf's format string
};

struct Decoded {
    std::string text;
    /// True when \c was seen in the Echo style: no further output at all.
    bool stop = false;
};

[[nodiscard]] Decoded decode_escapes(std::string_view text, EscapeStyle style);

/// Quote a value the way bash's `set` does: unchanged when it is made of
/// safe characters, otherwise in single quotes.
[[nodiscard]] std::string shell_quote(std::string_view value);

[[nodiscard]] bool has_control(std::string_view value);

/// bash's $'...' quoting: \n, \t and the other C escapes by name, any
/// other control byte in octal.
[[nodiscard]] std::string ansic_quote(std::string_view value);

/// A value as declare -p prints it: in double quotes, or as $'...' when it
/// holds a control character.
[[nodiscard]] std::string declare_quote(std::string_view value);

/// Quote a value the way printf %q does: each special character escaped with
/// a backslash, or $'...' when there are control characters.
[[nodiscard]] std::string shell_escape(std::string_view value);

/// GNU's version order (filevercmp), which ls -v and sort -V use: digit
/// runs compare as numbers, a file suffix such as .tar.gz is weighed
/// last, ~ sorts before anything. Negative, zero or positive.
[[nodiscard]] int version_compare(std::string_view a, std::string_view b);

}  // namespace arapuca::ssh
