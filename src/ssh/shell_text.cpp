#include <arapuca/ssh/shell_text.hpp>

#include <algorithm>
#include <cctype>
#include <optional>

namespace arapuca::ssh {
namespace {

int hex_value(char c) {
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    const auto lower = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    if (lower >= 'a' && lower <= 'f') {
        return lower - 'a' + 10;
    }
    return -1;
}

bool is_octal(char c) {
    return c >= '0' && c <= '7';
}

/// The single letter escapes all three styles share: \n, \t and so on.
std::optional<char> simple_escape(char letter) {
    switch (letter) {
        case 'n':
            return '\n';
        case 't':
            return '\t';
        case 'r':
            return '\r';
        case 'a':
            return '\a';
        case 'b':
            return '\b';
        case 'f':
            return '\f';
        case 'v':
            return '\v';
        case 'e':
        case 'E':
            return '\x1b';
        case '\\':
            return '\\';
        default:
            return std::nullopt;
    }
}

/// Read up to `limit` digits of `base` starting at text[i + 1], moving i to
/// the last digit used. Returns the number of digits read.
std::size_t read_digits(
    std::string_view text, std::size_t& i, int base, std::size_t limit, int& value) {
    std::size_t digits = 0;
    while (digits < limit && i + 1 < text.size()) {
        const char c = text[i + 1];
        int digit = -1;
        if (base == 16) {
            digit = hex_value(c);
        } else if (is_octal(c)) {
            digit = c - '0';
        }
        if (digit < 0) {
            break;
        }
        value = value * base + digit;
        ++i;
        ++digits;
    }
    return digits;
}

/// \xHH, and the octal forms: \0NNN for echo, \NNN otherwise. Returns
/// false when `next` starts neither.
bool numeric_escape(
    std::string_view text, std::size_t& i, char next, EscapeStyle style, std::string& out) {
    if (next == 'x') {
        int value = 0;
        if (read_digits(text, i, 16, 2, value) == 0) {
            out += "\\x";
        } else {
            out.push_back(static_cast<char>(value));
        }
        return true;
    }
    if (style == EscapeStyle::DashEcho && next == '0') {
        int value = 0;
        (void)read_digits(text, i, 8, 3, value);
        out.push_back(static_cast<char>(value & 0xFF));
        return true;
    }
    const bool echo = style == EscapeStyle::Echo;
    if (echo ? next == '0' : is_octal(next)) {
        int value = echo ? 0 : next - '0';
        (void)read_digits(text, i, 8, echo ? 3 : 2, value);
        out.push_back(static_cast<char>(value & 0xFF));
        return true;
    }
    return false;
}

}  // namespace

Decoded decode_escapes(std::string_view text, EscapeStyle style) {
    Decoded decoded;
    std::string& out = decoded.text;
    out.reserve(text.size());

    for (std::size_t i = 0; i < text.size(); ++i) {
        const char c = text[i];
        if (c != '\\' || i + 1 >= text.size()) {
            out.push_back(c);
            continue;
        }
        const char next = text[++i];
        if (style == EscapeStyle::DashEcho && (next == 'x' || next == 'E')) {
            out.push_back('\\');  // dash's echo knows neither
            out.push_back(next);
            continue;
        }
        if (const auto simple = simple_escape(next)) {
            out.push_back(*simple);
            continue;
        }
        const bool echo = style == EscapeStyle::Echo || style == EscapeStyle::DashEcho;
        if (next == 'c' && echo) {
            decoded.stop = true;
            return decoded;
        }
        if (next == 'c' && style == EscapeStyle::AnsiC && i + 1 < text.size()) {
            out.push_back(static_cast<char>(text[++i] & 0x1F));
            continue;
        }
        if ((next == '\'' || next == '"' || next == '?') && !echo) {
            out.push_back(next);
            continue;
        }
        // Octal: echo wants a leading zero and then up to three digits; the
        // other two take one to three digits directly.
        if (numeric_escape(text, i, next, style, out)) {
            continue;
        }
        out.push_back('\\');
        out.push_back(next);
    }
    return decoded;
}

std::string shell_quote(std::string_view value) {
    if (value.empty()) {
        return "''";
    }
    const bool safe = std::all_of(value.begin(), value.end(), [](char c) {
        return std::isalnum(static_cast<unsigned char>(c)) != 0 ||
               std::string_view("_-./:=@%+,").find(c) != std::string_view::npos;
    });
    if (safe) {
        return std::string(value);
    }
    std::string out = "'";
    for (const char c : value) {
        if (c == '\'') {
            out += "'\\''";
        } else {
            out.push_back(c);
        }
    }
    out += "'";
    return out;
}

bool has_control(std::string_view value) {
    return std::any_of(value.begin(), value.end(), [](char c) {
        return std::iscntrl(static_cast<unsigned char>(c)) != 0;
    });
}

std::string ansic_quote(std::string_view value) {
    std::string out = "$'";
    for (const char c : value) {
        switch (c) {
            case '\a':
                out += "\\a";
                break;
            case '\b':
                out += "\\b";
                break;
            case '\f':
                out += "\\f";
                break;
            case '\v':
                out += "\\v";
                break;
            case '\n':
                out += "\\n";
                break;
            case '\t':
                out += "\\t";
                break;
            case '\r':
                out += "\\r";
                break;
            case '\x1b':
                out += "\\E";
                break;
            case '\'':
                out += "\\'";
                break;
            case '\\':
                out += "\\\\";
                break;
            default:
                if (std::iscntrl(static_cast<unsigned char>(c)) != 0) {
                    const auto byte = static_cast<unsigned char>(c);
                    out += "\\";
                    out.push_back(static_cast<char>('0' + ((byte >> 6U) & 7U)));
                    out.push_back(static_cast<char>('0' + ((byte >> 3U) & 7U)));
                    out.push_back(static_cast<char>('0' + (byte & 7U)));
                } else {
                    out.push_back(c);
                }
        }
    }
    return out + "'";
}

std::string declare_quote(std::string_view value) {
    if (has_control(value)) {
        return ansic_quote(value);
    }
    std::string out = "\"";
    for (const char c : value) {
        if (c == '"' || c == '\\' || c == '$' || c == '`') {
            out += '\\';
        }
        out += c;
    }
    return out + "\"";
}

std::string shell_escape(std::string_view value) {
    if (value.empty()) {
        return "''";
    }
    const bool control = std::any_of(value.begin(), value.end(), [](char c) {
        return std::iscntrl(static_cast<unsigned char>(c)) != 0;
    });
    if (control) {
        std::string out = "$'";
        for (const char c : value) {
            switch (c) {
                case '\n':
                    out += "\\n";
                    break;
                case '\t':
                    out += "\\t";
                    break;
                case '\r':
                    out += "\\r";
                    break;
                case '\x1b':
                    out += "\\E";
                    break;
                case '\'':
                    out += "\\'";
                    break;
                case '\\':
                    out += "\\\\";
                    break;
                default:
                    if (std::iscntrl(static_cast<unsigned char>(c)) != 0) {
                        const auto byte = static_cast<unsigned char>(c);
                        out += "\\";
                        out.push_back(static_cast<char>('0' + ((byte >> 6U) & 7U)));
                        out.push_back(static_cast<char>('0' + ((byte >> 3U) & 7U)));
                        out.push_back(static_cast<char>('0' + (byte & 7U)));
                    } else {
                        out.push_back(c);
                    }
            }
        }
        return out + "'";
    }
    std::string out;
    for (const char c : value) {
        if (std::isalnum(static_cast<unsigned char>(c)) == 0 &&
            std::string_view("_-./:=@%+,").find(c) == std::string_view::npos &&
            static_cast<unsigned char>(c) < 0x80) {
            out.push_back('\\');
        }
        out.push_back(c);
    }
    return out;
}

namespace {

bool ascii_digit(char c) {
    return c >= '0' && c <= '9';
}

bool ascii_alpha(char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
}

int version_order(char c) {
    if (ascii_digit(c)) {
        return 0;
    }
    if (ascii_alpha(c)) {
        return static_cast<unsigned char>(c);
    }
    if (c == '~') {
        return -1;
    }
    return static_cast<unsigned char>(c) + 256;
}

/// gnulib's verrevcmp: alternating runs of non digits, compared by
/// version_order, and digit runs, compared as numbers.
/// One digit run of verrevcmp, after the leading zeros: a longer run is
/// the larger number, and runs of one length compare by their first
/// different digit. Moves i and j past the runs.
int digit_run(std::string_view a, std::size_t& i, std::string_view b, std::size_t& j) {
    const auto at = [](std::string_view s, std::size_t k) { return k < s.size() ? s[k] : '\0'; };
    while (at(a, i) == '0') {
        ++i;
    }
    while (at(b, j) == '0') {
        ++j;
    }
    int first_diff = 0;
    while (ascii_digit(at(a, i)) && ascii_digit(at(b, j))) {
        if (first_diff == 0) {
            first_diff = at(a, i) - at(b, j);
        }
        ++i;
        ++j;
    }
    if (ascii_digit(at(a, i))) {
        return 1;
    }
    if (ascii_digit(at(b, j))) {
        return -1;
    }
    return first_diff;
}

int version_runs(std::string_view a, std::string_view b) {
    std::size_t i = 0;
    std::size_t j = 0;
    while (i < a.size() || j < b.size()) {
        while ((i < a.size() && !ascii_digit(a[i])) || (j < b.size() && !ascii_digit(b[j]))) {
            const int x = i < a.size() ? version_order(a[i]) : 0;
            const int y = j < b.size() ? version_order(b[j]) : 0;
            if (x != y) {
                return x - y;
            }
            ++i;
            ++j;
        }
        if (const int order = digit_run(a, i, b, j); order != 0) {
            return order;
        }
    }
    return 0;
}

/// Where the file suffix starts: the longest tail made of
/// (\.[A-Za-z~][A-Za-z0-9~]*)* parts.
std::size_t suffix_start(std::string_view name) {
    const auto is_suffix = [&](std::size_t pos) {
        while (pos < name.size()) {
            if (name[pos] != '.' || pos + 1 >= name.size() ||
                (!ascii_alpha(name[pos + 1]) && name[pos + 1] != '~')) {
                return false;
            }
            pos += 2;
            while (pos < name.size() &&
                   (ascii_alpha(name[pos]) || ascii_digit(name[pos]) || name[pos] == '~')) {
                ++pos;
            }
        }
        return true;
    };
    for (std::size_t i = 0; i < name.size(); ++i) {
        if (name[i] == '.' && is_suffix(i)) {
            return i;
        }
    }
    return name.size();
}

}  // namespace

int version_compare(std::string_view a, std::string_view b) {
    if (a == b) {
        return 0;
    }
    if (a.empty() || b.empty()) {
        return a.empty() ? -1 : 1;
    }
    for (const std::string_view special : {std::string_view("."), std::string_view("..")}) {
        if (a == special || b == special) {
            return a == special ? -1 : 1;
        }
    }
    if ((a.front() == '.') != (b.front() == '.')) {
        return a.front() == '.' ? -1 : 1;
    }
    const std::string_view pa = a.substr(0, suffix_start(a));
    const std::string_view pb = b.substr(0, suffix_start(b));
    // coreutils 8.32, as Ubuntu 22.04 ships it: equal prefixes fall back to
    // the plain byte order of the whole names.
    int result = version_runs(pa, pb);
    if (result == 0) {
        result = a < b ? -1 : 1;
    }
    return result;
}

}  // namespace arapuca::ssh
