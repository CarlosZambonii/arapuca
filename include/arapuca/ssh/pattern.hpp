// Shell pattern matching: the * ? and [...] of case, [[ == ]], ${x#pat} and
// pathname expansion.
//
// A character that was quoted in the script matches only itself, so a
// pattern carries a per character flag. Matching is the classic wildcard
// algorithm with a single backtrack point per star; its worst case is the
// product of the two lengths, and every step is charged to the caller's work
// budget, so a hostile pattern stops at the budget rather than at the CPU.
#pragma once

#include <cstddef>
#include <functional>
#include <string>
#include <string_view>
#include <vector>

namespace arapuca::ssh {

struct Pattern {
    std::string text;
    /// One entry per byte of text: true when the byte was quoted.
    std::vector<bool> literal;
    /// Match by UTF-8 character, as bash in a UTF-8 locale does: ? and a
    /// bracket take a whole multibyte character. dash and BusyBox ash match
    /// by byte.
    bool multibyte = false;

    /// A pattern with no quoting at all, or with everything quoted.
    [[nodiscard]] static Pattern plain(std::string_view text, bool all_literal = false);

    /// True when an unquoted * ? or [ appears.
    [[nodiscard]] bool has_wildcards() const;
};

/// Charge `n` work units; return false when the budget is gone.
using Charge = std::function<bool(std::size_t)>;

/// Whole string match. Returns false when the budget runs out.
[[nodiscard]] bool pattern_match(const Pattern& pattern,
                                 std::string_view text,
                                 const Charge& charge);

}  // namespace arapuca::ssh
