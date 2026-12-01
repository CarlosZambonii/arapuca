#include <arapuca/ssh/pattern.hpp>

#include <algorithm>
#include <array>
#include <cctype>

namespace arapuca::ssh {
namespace {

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

/// Match one character against the bracket expression starting at `start`
/// (the index of the opening [). Returns the index past the closing ], or
/// zero when the bracket is not closed, in which case [ is a literal.
std::size_t match_bracket(const Pattern& pattern, std::size_t start, char c, bool& matched) {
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

        // [:class:]
        if (special(pattern, i, '[') && i + 1 < pattern.text.size() && pattern.text[i + 1] == ':') {
            const auto close = pattern.text.find(":]", i + 2);
            if (close != std::string::npos) {
                const std::string_view name =
                    std::string_view(pattern.text).substr(i + 2, close - (i + 2));
                if (in_class(name, static_cast<unsigned char>(c))) {
                    found = true;
                }
                i = close + 2;
                continue;
            }
        }

        const char low = pattern.text[i];
        if (i + 2 < pattern.text.size() && special(pattern, i + 1, '-') &&
            !special(pattern, i + 2, ']')) {
            const char high = pattern.text[i + 2];
            if (static_cast<unsigned char>(c) >= static_cast<unsigned char>(low) &&
                static_cast<unsigned char>(c) <= static_cast<unsigned char>(high)) {
                found = true;
            }
            i += 3;
            continue;
        }
        if (c == low) {
            found = true;
        }
        ++i;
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
            if (special(pattern, p, '?')) {
                ok = true;
            } else if (special(pattern, p, '[')) {
                bool matched = false;
                const std::size_t end = match_bracket(pattern, p, text[t], matched);
                if (end == 0) {
                    ok = text[t] == '[';
                } else {
                    ok = matched;
                    next = end;
                }
            } else {
                ok = pattern.text[p] == text[t];
            }
            if (ok) {
                p = next;
                ++t;
                continue;
            }
        }
        if (star == std::string::npos) {
            return false;
        }
        p = star;
        t = ++resume;
    }
    while (p < size && special(pattern, p, '*')) {
        ++p;
    }
    return p == size;
}

}  // namespace arapuca::ssh
