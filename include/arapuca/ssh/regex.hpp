// Regular expressions for the fake shell's text tools: grep, sed, awk,
// expr and [[ =~ ]].
//
// The patterns come from attackers, so a backtracking engine is out: a
// pattern like (a*)*b against a line of a's takes exponential time there.
// This is a Pike VM, Thompson's construction simulated with every thread in
// lock step and submatches carried along. Its cost is the product of the
// text and the program length, both bounded, and every step is charged to
// the caller's work budget.
//
// Matching is POSIX leftmost-longest, as grep and sed do it. Both flavours
// are supported: basic (BRE, with GNU's \+ \? \| extensions) and extended
// (ERE). Back references inside a pattern are not: they cannot be matched
// in linear time, and a pattern using one is refused as GNU grep would
// refuse a malformed one.
#pragma once

#include <arapuca/ssh/pattern.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace arapuca::ssh {

class RegexError : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

struct RegexMatch {
    /// Start and end of the whole match and of groups 1 to 9; npos for a
    /// group that did not take part.
    std::array<std::size_t, 20> spans{};

    [[nodiscard]] std::size_t begin(std::size_t group = 0) const {
        return spans.at(group * 2);
    }

    [[nodiscard]] std::size_t end(std::size_t group = 0) const {
        return spans.at(group * 2 + 1);
    }
};

class Regex {
public:
    enum class Flavor : std::uint8_t { Basic, Extended };

    /// Compile `pattern`. Throws RegexError for a malformed pattern, a back
    /// reference to a group not yet opened, or one past the size limits.
    Regex(std::string_view pattern, Flavor flavor, bool ignore_case = false);

    /// The leftmost-longest match at or after `from`. Returns nothing when
    /// there is none, or when `charge` reports the budget gone.
    [[nodiscard]] std::optional<RegexMatch> search(std::string_view text,
                                                   std::size_t from,
                                                   const Charge& charge) const;

    /// How many groups the pattern opens, up to the 9 a match records.
    [[nodiscard]] std::size_t groups() const {
        return groups_;
    }

    /// One instruction of the compiled program. Public so the compiler's
    /// helpers can build it; not meant for use outside regex.cpp.
    struct Instruction {
        enum class Op : std::uint8_t {
            Char,
            Any,
            Class,
            Split,
            Jump,
            Save,
            Bol,
            Eol,
            Word,
            Backref,  ///< \1 to \9: the text group x matched, again
            Match
        };
        Op op = Op::Match;
        unsigned char c = 0;
        std::size_t x = 0;
        std::size_t y = 0;
        std::size_t set = 0;  ///< index into classes_ for Class
    };

private:
    std::vector<Instruction> program_;
    std::vector<std::array<bool, 256>> classes_;
    bool ignore_case_ = false;
    /// A back reference is not regular: such a program runs on a bounded
    /// backtracking matcher instead of the Pike VM.
    bool backrefs_ = false;
    std::size_t groups_ = 0;

    friend class RegexCompiler;
};

}  // namespace arapuca::ssh
