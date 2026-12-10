#include <arapuca/ssh/pattern.hpp>

#include <algorithm>
#include <array>
#include <cctype>
#include <utility>

namespace arapuca::ssh {
namespace {

/// One character of `text` at `at`: a whole UTF-8 sequence when `multibyte`
/// and the bytes form a valid one, else the single byte. Returns the code
/// point and how many bytes it took.
std::pair<char32_t, std::size_t> unit_at(std::string_view text, std::size_t at, bool multibyte) {
    const auto lead = static_cast<unsigned char>(text[at]);
    if (!multibyte || lead < 0x80) {
        return {lead, 1};
    }
    std::size_t length = 0;
    char32_t value = 0;
    if ((lead & 0xE0U) == 0xC0U) {
        length = 2;
        value = lead & 0x1FU;
    } else if ((lead & 0xF0U) == 0xE0U) {
        length = 3;
        value = lead & 0x0FU;
    } else if ((lead & 0xF8U) == 0xF0U) {
        length = 4;
        value = lead & 0x07U;
    } else {
        return {lead, 1};
    }
    if (at + length > text.size()) {
        return {lead, 1};
    }
    for (std::size_t k = 1; k < length; ++k) {
        const auto next = static_cast<unsigned char>(text[at + k]);
        if ((next & 0xC0U) != 0x80U) {
            return {lead, 1};
        }
        value = (value << 6U) | (next & 0x3FU);
    }
    return {value, length};
}

bool special(const Pattern& pattern, std::size_t index, char wanted) {
    return pattern.text[index] == wanted && !pattern.literal[index];
}

/// The named classes of a bracket expression, such as [:alpha:].
bool in_class(std::string_view name, unsigned char c) {
    if (name == "alpha") {
        return std::isalpha(c) != 0;
    }
    if (name == "digit") {
        return std::isdigit(c) != 0;
    }
    if (name == "alnum") {
        return std::isalnum(c) != 0;
    }
    if (name == "upper") {
        return std::isupper(c) != 0;
    }
    if (name == "lower") {
        return std::islower(c) != 0;
    }
    if (name == "space") {
        return std::isspace(c) != 0;
    }
    if (name == "blank") {
        return c == ' ' || c == '\t';
    }
    if (name == "punct") {
        return std::ispunct(c) != 0;
    }
    if (name == "xdigit") {
        return std::isxdigit(c) != 0;
    }
    if (name == "cntrl") {
        return std::iscntrl(c) != 0;
    }
    if (name == "print") {
        return std::isprint(c) != 0;
    }
    if (name == "graph") {
        return std::isgraph(c) != 0;
    }
    return false;
}

/// Whether c is in the [:name:] class. A multibyte letter counts as a
/// letter, as in a UTF-8 locale.
bool in_named_class(std::string_view name, char32_t c) {
    if (c < 0x80) {
        return in_class(name, static_cast<unsigned char>(c));
    }
    return name == "alpha" || name == "alnum" || name == "print" || name == "graph";
}

/// One item of a bracket expression at i: a [:class:], a range or one
/// character. Sets found when c is in it, and returns the index past it.
std::size_t bracket_item(const Pattern& pattern, std::size_t i, char32_t c, bool& found) {
    if (special(pattern, i, '[') && i + 1 < pattern.text.size() && pattern.text[i + 1] == ':') {
        if (const auto close = pattern.text.find(":]", i + 2); close != std::string::npos) {
            const std::string_view name =
                std::string_view(pattern.text).substr(i + 2, close - (i + 2));
            found = found || in_named_class(name, c);
            return close + 2;
        }
    }
    const auto [low, low_size] = unit_at(pattern.text, i, pattern.multibyte);
    const std::size_t dash = i + low_size;
    if (dash + 1 < pattern.text.size() && special(pattern, dash, '-') &&
        !special(pattern, dash + 1, ']')) {
        const auto [high, high_size] = unit_at(pattern.text, dash + 1, pattern.multibyte);
        // A reversed range matches nothing: c >= low && c <= high is false
        // for every c when low is past high, which is what bash does with
        // [z-a]. No special case is needed, or wanted.
        found = found || (c >= low && c <= high);
        return dash + 1 + high_size;
    }
    found = found || c == low;
    return i + low_size;
}

/// Match one character against the bracket expression starting at `start`
/// (the index of the opening [). Returns the index past the closing ], or
/// zero when the bracket is not closed, in which case [ is a literal.
std::size_t match_bracket(const Pattern& pattern, std::size_t start, char32_t c, bool& matched) {
    std::size_t i = start + 1;
    bool negate = false;
    if (i < pattern.text.size() && (special(pattern, i, '!') || special(pattern, i, '^'))) {
        negate = true;
        ++i;
    }
    bool found = false;
    bool first = true;
    while (i < pattern.text.size()) {
        if (special(pattern, i, ']') && !first) {
            matched = found != negate;
            return i + 1;
        }
        first = false;
        i = bracket_item(pattern, i, c, found);
    }
    return 0;
}

}  // namespace

Pattern Pattern::plain(std::string_view text, bool all_literal) {
    Pattern pattern;
    pattern.text = std::string(text);
    pattern.literal.assign(text.size(), all_literal);
    return pattern;
}

bool Pattern::has_wildcards() const {
    for (std::size_t i = 0; i < text.size(); ++i) {
        if (!literal[i] && (text[i] == '*' || text[i] == '?' || text[i] == '[')) {
            return true;
        }
    }
    return false;
}

bool pattern_match(const Pattern& pattern, std::string_view text, const Charge& charge) {
    std::size_t p = 0;
    std::size_t t = 0;
    std::size_t star = std::string::npos;
    std::size_t resume = 0;
    const std::size_t size = pattern.text.size();

    while (t < text.size()) {
        if (charge && !charge(1)) {
            return false;
        }
        if (p < size && special(pattern, p, '*')) {
            // Collapse runs of stars; they mean the same as one.
            while (p < size && special(pattern, p, '*')) {
                ++p;
            }
            star = p;
            resume = t;
            continue;
        }
        if (p < size) {
            bool ok = false;
            std::size_t next = p + 1;
            // ? and a bracket take one character: in a UTF-8 locale, all the
            // bytes of a multibyte one.
            std::size_t taken = 1;
            if (special(pattern, p, '?')) {
                ok = true;
                taken = unit_at(text, t, pattern.multibyte).second;
            } else if (special(pattern, p, '[')) {
                const auto [unit, unit_size] = unit_at(text, t, pattern.multibyte);
                bool matched = false;
                const std::size_t end = match_bracket(pattern, p, unit, matched);
                if (end == 0) {
                    ok = text[t] == '[';
                } else {
                    ok = matched;
                    next = end;
                    taken = unit_size;
                }
            } else {
                ok = pattern.text[p] == text[t];
            }
            if (ok) {
                p = next;
                t += taken;
                continue;
            }
        }
        if (star == std::string::npos) {
            return false;
        }
        p = star;
        resume += unit_at(text, resume, pattern.multibyte).second;
        t = resume;
    }
    while (p < size && special(pattern, p, '*')) {
        ++p;
    }
    return p == size;
}

}  // namespace arapuca::ssh
