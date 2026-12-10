#include <arapuca/ssh/pattern.hpp>

#include <gtest/gtest.h>

#include <string>

namespace {

using arapuca::ssh::Pattern;
using arapuca::ssh::pattern_match;

bool match(const std::string& pattern, const std::string& text) {
    return pattern_match(Pattern::plain(pattern), text, nullptr);
}

TEST(Pattern, Wildcards) {
    EXPECT_TRUE(match("*", ""));
    EXPECT_TRUE(match("*.tar.*", "foo.tar.gz"));
    EXPECT_FALSE(match("*.zip", "foo.tar.gz"));
    EXPECT_TRUE(match("a?c", "abc"));
    EXPECT_FALSE(match("a?c", "ac"));
    EXPECT_TRUE(match("a*b*c", "aXXbYYc"));
    EXPECT_FALSE(match("a*b*c", "aXXbYY"));
}

TEST(Pattern, Brackets) {
    EXPECT_TRUE(match("[a-z]", "q"));
    EXPECT_FALSE(match("[a-z]", "Q"));
    EXPECT_TRUE(match("[!a-z]", "Q"));
    EXPECT_TRUE(match("[^0-9]x", "ax"));
    EXPECT_TRUE(match("[[:digit:]][[:alpha:]]", "1a"));
    EXPECT_TRUE(match("[]]", "]"));
    EXPECT_TRUE(match("[abc", "[abc"));  // an unclosed bracket is literal
    // A reversed range matches nothing, in bash and here: the test is
    // c >= low && c <= high, which no character satisfies when low is
    // past high. Verified against real bash before pinning it.
    EXPECT_FALSE(match("[z-a]", "a"));
    EXPECT_FALSE(match("[z-a]", "m"));
    EXPECT_FALSE(match("[z-a]", "z"));
    EXPECT_FALSE(match("[z-a]", "-"));
    EXPECT_TRUE(match("[!z-a]", "a"));
}

TEST(Pattern, QuotedCharactersAreLiteral) {
    const Pattern pattern = Pattern::plain("a*", true);
    EXPECT_TRUE(pattern_match(pattern, "a*", nullptr));
    EXPECT_FALSE(pattern_match(pattern, "abc", nullptr));
    EXPECT_FALSE(pattern.has_wildcards());
    EXPECT_TRUE(Pattern::plain("a*").has_wildcards());
}

// The worst case of the algorithm is the product of the two lengths. The
// budget is what bounds it.
TEST(Pattern, BudgetStopsAHostilePattern) {
    const std::string pattern = std::string(200, '*') + "b";
    const std::string text(5000, 'a');
    std::size_t spent = 0;
    const auto budget = [&](std::size_t units) {
        spent += units;
        return spent < 10000;
    };
    EXPECT_FALSE(pattern_match(Pattern::plain(pattern), text, budget));
    EXPECT_LE(spent, 10001U);
}

}  // namespace
