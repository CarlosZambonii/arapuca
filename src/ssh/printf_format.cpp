#include <arapuca/ssh/printf_format.hpp>
#include <arapuca/ssh/shell_text.hpp>

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <charconv>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <iterator>
#include <optional>
#include <system_error>

namespace arapuca::ssh {
namespace {

/// printf's numeric argument: an integer in C syntax, or 'c for the code of
/// the character c. False when the text is not a number; the value is then
/// what the leading part parsed to, as bash prints it.
bool printf_integer(std::string_view text, std::int64_t& value) {
    if (text.empty()) {
        value = 0;
        return true;
    }
    if (text.front() == '\'' || text.front() == '"') {
        value = text.size() > 1 ? static_cast<unsigned char>(text[1]) : 0;
        return true;
    }
    const std::string copy(text);
    errno = 0;
    char* end = nullptr;
    value = std::strtoll(copy.c_str(), &end, 0);
    if (errno == ERANGE) {
        return false;  // strtoll saturates; bash reports it and prints the bound
    }
    return end != nullptr && *end == '\0';
}

bool has_flag(std::string_view flags, char flag) {
    return flags.find(flag) != std::string_view::npos;
}

/// Pad `sign` and `body` to `width`: on the right with -, with zeros after
/// the sign with 0 when `zero_ok`, otherwise with spaces on the left.
std::string pad(const std::string& sign,
                const std::string& body,
                std::string_view flags,
                int width,
                bool zero_ok) {
    std::string out = sign + body;
    const auto wanted = static_cast<std::size_t>(std::max(width, 0));
    if (out.size() >= wanted) {
        return out;
    }
    const std::size_t missing = wanted - out.size();
    if (has_flag(flags, '-')) {
        out.append(missing, ' ');
    } else if (has_flag(flags, '0') && zero_ok) {
        out = sign + std::string(missing, '0') + body;
    } else {
        out.insert(0, missing, ' ');
    }
    return out;
}

std::string digits_in_base(std::uint64_t magnitude, unsigned base, bool upper) {
    const std::string_view alphabet = upper ? "0123456789ABCDEF" : "0123456789abcdef";
    std::string digits;
    while (magnitude != 0) {
        digits.push_back(alphabet[magnitude % base]);
        magnitude /= base;
    }
    std::reverse(digits.begin(), digits.end());
    return digits.empty() ? std::string("0") : digits;
}

unsigned base_of(char conversion) {
    if (conversion == 'o') {
        return 8;
    }
    if (conversion == 'x' || conversion == 'X') {
        return 16;
    }
    return 10;
}

std::string integer_sign(bool negative, bool is_signed, std::string_view flags) {
    if (negative) {
        return "-";
    }
    if (is_signed && has_flag(flags, '+')) {
        return "+";
    }
    if (is_signed && has_flag(flags, ' ')) {
        return " ";
    }
    return {};
}

std::string format_integer(
    std::int64_t value, char conversion, std::string_view flags, int width, int precision) {
    const bool is_signed = conversion == 'd' || conversion == 'i';
    const bool negative = is_signed && value < 0;
    const std::uint64_t magnitude =
        negative ? 0 - static_cast<std::uint64_t>(value) : static_cast<std::uint64_t>(value);

    std::string digits = (magnitude == 0 && precision == 0)
                             ? std::string()
                             : digits_in_base(magnitude, base_of(conversion), conversion == 'X');
    if (precision > 0 && digits.size() < static_cast<std::size_t>(precision)) {
        digits.insert(0, static_cast<std::size_t>(precision) - digits.size(), '0');
    }
    std::string sign = integer_sign(negative, is_signed, flags);
    if (has_flag(flags, '#') && conversion == 'o' && (digits.empty() || digits.front() != '0')) {
        digits.insert(digits.begin(), '0');
    }
    if (has_flag(flags, '#') && (conversion == 'x' || conversion == 'X') && value != 0) {
        sign += conversion == 'x' ? "0x" : "0X";
    }
    return pad(sign, digits, flags, width, precision < 0);
}

std::chars_format chars_format_of(char lower) {
    switch (lower) {
        case 'e':
            return std::chars_format::scientific;
        case 'g':
            return std::chars_format::general;
        case 'a':
            return std::chars_format::hex;
        default:
            return std::chars_format::fixed;
    }
}

/// C prints an exponent with a sign and at least two digits: 1e+06.
void normalise_exponent(std::string& text) {
    const auto e = text.find_first_of("eE");
    if (e == std::string::npos) {
        return;
    }
    std::size_t digit = e + 1;
    if (digit >= text.size() || (text[digit] != '+' && text[digit] != '-')) {
        text.insert(digit, "+");
    }
    ++digit;
    if (text.size() - digit < 2) {
        text.insert(digit, "0");
    }
}

std::string float_body(double magnitude, char lower, int precision) {
    int digits = precision < 0 ? 6 : precision;
    if (lower == 'g' && digits == 0) {
        digits = 1;
    }
    // A fixed conversion of 1e308 needs 309 digits before the point; the
    // precision is bounded so the buffer always fits.
    digits = std::min(digits, 1000);
    std::string buffer(static_cast<std::size_t>(digits) + 400, '\0');
    char* const first = buffer.data();
    char* const last = std::next(first, static_cast<std::ptrdiff_t>(buffer.size()));
    const auto format = chars_format_of(lower);
    const auto result = lower == 'a' && precision < 0
                            ? std::to_chars(first, last, magnitude, format)
                            : std::to_chars(first, last, magnitude, format, digits);
    if (result.ec != std::errc()) {
        return "0";
    }
    std::string text(first, static_cast<std::size_t>(std::distance(first, result.ptr)));
    if (lower == 'a') {
        text.insert(0, "0x");
    } else {
        normalise_exponent(text);
    }
    return text;
}

std::string format_double(
    double value, char conversion, std::string_view flags, int width, int precision) {
    const char lower = static_cast<char>(std::tolower(static_cast<unsigned char>(conversion)));
    std::string text = float_body(std::fabs(value), lower, precision);
    if (std::isupper(static_cast<unsigned char>(conversion)) != 0) {
        std::transform(text.begin(), text.end(), text.begin(), [](unsigned char c) {
            return static_cast<char>(std::toupper(c));
        });
    }
    std::string sign;
    if (std::signbit(value) && !std::isnan(value)) {
        sign = "-";
    } else if (has_flag(flags, '+')) {
        sign = "+";
    } else if (has_flag(flags, ' ')) {
        sign = " ";
    }
    return pad(sign, text, flags, width, std::isfinite(value));
}

/// One conversion's flags, width, precision and letter.
struct Spec {
    std::string flags;
    int width = 0;
    int precision = -1;
    char conversion = 0;
};

class Printf {
public:
    Printf(std::string_view format,
           const std::vector<std::string>& args,
           const Charge& charge,
           std::size_t max_bytes)
        : format_(format), args_(&args), charge_(&charge), max_bytes_(max_bytes) {}

    PrintfResult run() {
        // The format is reused until the arguments run out, and is used once
        // even when there are none.
        while (!stop_) {
            const std::size_t before = next_;
            one_pass();
            if (next_ == before || next_ >= args_->size()) {
                break;  // nothing consumed, or nothing left
            }
        }
        return std::move(result_);
    }

private:
    void one_pass() {
        for (std::size_t i = 0; i < format_.size() && !stop_; ++i) {
            if (*charge_ && !(*charge_)(1)) {
                stop_ = true;
                return;
            }
            if (format_[i] != '%') {
                result_.text.push_back(format_[i]);
                continue;
            }
            if (i + 1 < format_.size() && format_[i + 1] == '%') {
                result_.text.push_back('%');
                ++i;
                continue;
            }
            Spec spec;
            if (!parse_spec(i, spec)) {
                fail("`" + std::string(format_.substr(i)) + "': missing format character");
                return;
            }
            convert(spec);
            if (result_.text.size() > max_bytes_) {
                stop_ = true;
            }
        }
    }

    std::optional<std::string> take() {
        if (next_ < args_->size()) {
            return (*args_)[next_++];
        }
        return std::nullopt;
    }

    void fail(std::string message) {
        result_.errors.push_back(std::move(message));
        result_.status = 1;
        stop_ = true;
    }

    /// A width or precision: digits, or * for the next argument. Wider than
    /// the output can hold is the same as the output's worth.
    bool number(std::size_t& j, int& value) {
        const auto cap = static_cast<std::int64_t>(max_bytes_);
        if (j < format_.size() && format_[j] == '*') {
            std::int64_t parsed = 0;
            (void)printf_integer(take().value_or("0"), parsed);
            value = static_cast<int>(std::clamp<std::int64_t>(parsed, -cap, cap));
            ++j;
            return true;
        }
        bool any = false;
        std::int64_t parsed = 0;
        while (j < format_.size() && format_[j] >= '0' && format_[j] <= '9') {
            parsed = std::min<std::int64_t>(parsed * 10 + (format_[j] - '0'), cap);
            ++j;
            any = true;
        }
        value = static_cast<int>(parsed);
        return any;
    }

    /// Read the spec after the % at `i`; leave `i` on its conversion letter.
    bool parse_spec(std::size_t& i, Spec& spec) {
        std::size_t j = i + 1;
        while (j < format_.size() &&
               std::string_view("-+ #0").find(format_[j]) != std::string_view::npos) {
            if (spec.flags.size() < 5) {
                spec.flags.push_back(format_[j]);
            }
            ++j;
        }
        (void)number(j, spec.width);
        if (spec.width < 0) {
            spec.flags.push_back('-');
            spec.width = -spec.width;
        }
        if (j < format_.size() && format_[j] == '.') {
            ++j;
            if (!number(j, spec.precision)) {
                spec.precision = 0;
            }
        }
        while (j < format_.size() &&
               std::string_view("hlLjzt").find(format_[j]) != std::string_view::npos) {
            ++j;  // length modifiers mean nothing here
        }
        if (j >= format_.size()) {
            return false;
        }
        spec.conversion = format_[j];
        i = j;
        return true;
    }

    void pad_string(std::string value, const Spec& spec) {
        if (spec.precision >= 0 && value.size() > static_cast<std::size_t>(spec.precision)) {
            value.resize(static_cast<std::size_t>(spec.precision));
        }
        result_.text += pad("", value, spec.flags, spec.width, false);
    }

    void convert(const Spec& spec) {
        const char c = spec.conversion;
        if (c == 's') {
            pad_string(take().value_or(""), spec);
        } else if (c == 'b') {
            const Decoded decoded = decode_escapes(take().value_or(""), EscapeStyle::Echo);
            pad_string(decoded.text, spec);
            stop_ = stop_ || decoded.stop;
        } else if (c == 'q') {
            pad_string(shell_escape(take().value_or("")), spec);
        } else if (c == 'c') {
            // %c prints the first byte of the argument, and a NUL byte for
            // an empty or missing one, as bash does; the quote rule that
            // makes %d print the code of 'a does not apply here.
            const std::string argument = take().value_or("");
            pad_string(argument.empty() ? std::string(1, '\0') : argument.substr(0, 1), spec);
        } else if (std::string_view("diouxX").find(c) != std::string_view::npos) {
            integer(spec);
        } else if (std::string_view("eEfFgGaA").find(c) != std::string_view::npos) {
            floating(spec);
        } else {
            fail("`" + std::string(1, c) + "': invalid format character");
        }
    }

    void integer(const Spec& spec) {
        const std::string argument = take().value_or("");
        std::int64_t value = 0;
        if (!printf_integer(argument, value)) {
            result_.errors.push_back(argument + ": invalid number");
            result_.status = 1;
        }
        result_.text +=
            format_integer(value, spec.conversion, spec.flags, spec.width, spec.precision);
    }

    void floating(const Spec& spec) {
        const std::string argument = take().value_or("0");
        char* end = nullptr;
        double value = std::strtod(argument.c_str(), &end);
        if (end == nullptr || *end != '\0') {
            result_.errors.push_back(argument + ": invalid number");
            result_.status = 1;
            value = 0;
        }
        result_.text +=
            format_double(value, spec.conversion, spec.flags, spec.width, spec.precision);
    }

    std::string_view format_;
    const std::vector<std::string>* args_;
    const Charge* charge_;
    std::size_t max_bytes_;
    std::size_t next_ = 0;
    bool stop_ = false;
    PrintfResult result_;
};

}  // namespace

PrintfResult format_printf(std::string_view format,
                           const std::vector<std::string>& args,
                           const Charge& charge,
                           std::size_t max_bytes) {
    Printf printf_run(format, args, charge, max_bytes);
    return printf_run.run();
}

}  // namespace arapuca::ssh
