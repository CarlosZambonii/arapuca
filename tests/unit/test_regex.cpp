#include <arapuca/ssh/regex.hpp>

#include <gtest/gtest.h>

#include <chrono>
#include <string>

namespace {

using arapuca::ssh::Regex;
using arapuca::ssh::RegexError;
using arapuca::ssh::RegexMatch;

using Flavor = Regex::Flavor;

/// The text the leftmost-longest match covers, or "<none>".
std::string found(const std::string& pattern,
                  const std::string& text,
                  Flavor flavor = Flavor::Extended,
                  bool ignore_case = false) {
    const Regex regex(pattern, flavor, ignore_case);
    const auto match = regex.search(text, 0, nullptr);
    if (!match) {
        return "<none>";
    }
    return text.substr(match->begin(), match->end() - match->begin());
}

TEST(Regex, LiteralsAndDot) {
    EXPECT_EQ("abc", found("abc", "xxabcxx"));
    EXPECT_EQ("a-c", found("a.c", "a-c"));
    EXPECT_EQ("<none>", found("abd", "abc"));
    EXPECT_EQ("", found("", "anything"));
}

TEST(Regex, LeftmostLongest) {
    EXPECT_EQ("aaa", found("a*", "aaab"));
    EXPECT_EQ("xyz", found("x|xy|xyz", "xyz"));  // POSIX takes the longest
    EXPECT_EQ("ab", found("a|ab", "ab"));
    EXPECT_EQ("b", found("b+", "abbc").substr(0, 1));
}

TEST(Regex, AnEmptyMatchAfterAPositionWithNoThreads) {
    // At 0 nothing survives ($ needs the end); the seed at the end must
    // still get through.
    EXPECT_EQ("", found("$", "ab"));
    EXPECT_EQ("b", found("^a|b", "xb"));
}

TEST(Regex, Anchors) {
    EXPECT_EQ("root", found("^root", "root:x:0:0"));
    EXPECT_EQ("<none>", found("^x", "root:x"));
    EXPECT_EQ("bash", found("bash$", "/bin/bash"));
    EXPECT_EQ("", found("^$", ""));
    // In BRE a ^ that is not first, or a $ that is not last, is literal.
    EXPECT_EQ("a^b", found("a^b", "a^b", Flavor::Basic));
    EXPECT_EQ("a$b", found("a$b", "a$b", Flavor::Basic));
}

TEST(Regex, BracketExpressions) {
    EXPECT_EQ("42", found("[0-9]+", "abc42def"));
    EXPECT_EQ("ABC", found("[[:upper:]]+", "xABCx"));
    EXPECT_EQ("x", found("[^a-c]", "abcx"));
    EXPECT_EQ("]", found("[]]", "a]b"));
    EXPECT_EQ("a-", found("[a-]+", "a-b"));
    EXPECT_THROW(Regex("[abc", Flavor::Extended), RegexError);
    EXPECT_THROW(Regex("[z-a]", Flavor::Extended), RegexError);
}

TEST(Regex, BasicAndExtendedDiffer) {
    // BRE: + ? | ( ) { are literal unless escaped (GNU extensions).
    EXPECT_EQ("a+", found("a+", "a+", Flavor::Basic));
    EXPECT_EQ("aaa", found("a\\+", "aaa", Flavor::Basic));
    EXPECT_EQ("cat", found("dog\\|cat", "a cat", Flavor::Basic));
    EXPECT_EQ("(x)", found("(x)", "(x)", Flavor::Basic));
    EXPECT_EQ("abab", found("\\(ab\\)*", "abab", Flavor::Basic));
    // ERE
    EXPECT_EQ("abab", found("(ab)*", "abab"));
    EXPECT_EQ("cat", found("dog|cat", "a cat"));
    EXPECT_EQ("a{", found("a{", "a{"));  // not an interval: literal
}

TEST(Regex, Intervals) {
    EXPECT_EQ("aaa", found("a{3}", "aaaa").substr(0, 3));
    EXPECT_EQ("aaaa", found("a{2,}", "aaaa"));
    EXPECT_EQ("aaa", found("a{1,3}", "aaaa"));
    EXPECT_EQ("aa", found("a\\{2\\}", "aaa", Flavor::Basic));
    EXPECT_THROW(Regex("a{300}", Flavor::Extended), RegexError);
    EXPECT_THROW(Regex("a{3,1}", Flavor::Extended), RegexError);
    EXPECT_THROW(Regex("a\\{x\\}", Flavor::Basic), RegexError);
}

TEST(Regex, Groups) {
    const Regex regex("([a-z]+)=([0-9]+)", Flavor::Extended);
    const auto found_match = regex.search("key=42", 0, nullptr);
    if (!found_match.has_value()) {
        ADD_FAILURE() << "no match";
        return;
    }
    const auto& match = *found_match;
    EXPECT_EQ(0U, match.begin(1));
    EXPECT_EQ(3U, match.end(1));
    EXPECT_EQ(4U, match.begin(2));
    EXPECT_EQ(6U, match.end(2));
}

TEST(Regex, IgnoreCase) {
    EXPECT_EQ("MemTotal", found("memtotal", "MemTotal: 4030400 kB", Flavor::Extended, true));
    EXPECT_EQ("ABC", found("[a-c]+", "xABCx", Flavor::Extended, true));
}

TEST(Regex, BackReferencesMatchTheGroupsText) {
    // GNU grep takes \1 in both flavours; one to a group not yet opened is
    // refused as it refuses it.
    EXPECT_THROW(Regex("\\1\\(a\\)", Flavor::Basic), RegexError);
    EXPECT_THROW(Regex("(a)\\2", Flavor::Extended), RegexError);
    const arapuca::ssh::Charge unlimited;
    const Regex doubled(R"(\([a-z]\)\1)", Flavor::Basic);
    const auto hit = doubled.search("abccd", 0, unlimited).value_or(RegexMatch{});
    EXPECT_EQ(hit.begin(), 2U);
    EXPECT_EQ(hit.end(), 4U);
    EXPECT_FALSE(doubled.search("abcd", 0, unlimited));
    // Longest at the leftmost start, as POSIX asks.
    const Regex word("(a+)b\\1", Flavor::Extended);
    const auto longest = word.search("xaabaa", 0, unlimited).value_or(RegexMatch{});
    EXPECT_EQ(longest.begin(), 1U);
    EXPECT_EQ(longest.end(), 6U);
    EXPECT_TRUE(Regex("(A)\\1", Flavor::Extended, true).search("aA", 0, unlimited));
}

TEST(Regex, BackReferenceBacktrackingIsBounded) {
    // Exponential for a backtracker; the budget ends it and the search
    // reports no match rather than running on.
    const Regex nasty("((a*)*)*b\\1", Flavor::Extended);
    std::size_t spent = 0;
    const arapuca::ssh::Charge budget = [&spent](std::size_t units) {
        spent += units;
        return spent < 100000;
    };
    EXPECT_FALSE(nasty.search(std::string(40, 'a'), 0, budget));
    EXPECT_LE(spent, 100001U);
}

TEST(Regex, SizeLimits) {
    EXPECT_THROW(Regex(std::string(2000, 'a'), Flavor::Extended), RegexError);
    EXPECT_THROW(Regex("(((((a{200}){200}){200})))", Flavor::Extended), RegexError);
    EXPECT_THROW(Regex(std::string(200, '(') + "a" + std::string(200, ')'), Flavor::Extended),
                 RegexError);
}

// The patterns that make backtracking engines take exponential time run in
// linear time here.
TEST(Regex, PathologicalPatternsAreLinear) {
    const std::string text(20000, 'a');
    const auto started = std::chrono::steady_clock::now();
    EXPECT_EQ("<none>", found("(a*)*b", text));
    EXPECT_EQ("<none>", found("(a|aa)+b", text));
    EXPECT_EQ("<none>", found("(a+)+b", text));
    EXPECT_LT(std::chrono::steady_clock::now() - started, std::chrono::seconds{20});
}

TEST(Regex, BudgetStopsTheSearch) {
    const Regex regex("(a|b)*c", Flavor::Extended);
    std::size_t spent = 0;
    const auto budget = [&](std::size_t units) {
        spent += units;
        return spent < 1000;
    };
    EXPECT_FALSE(regex.search(std::string(100000, 'a'), 0, budget).has_value());
    EXPECT_LE(spent, 1001U);
}

TEST(Regex, SearchFromAnOffset) {
    const Regex regex("o", Flavor::Extended);
    const auto first = regex.search("foo", 0, nullptr);
    if (!first.has_value()) {
        ADD_FAILURE() << "no first match";
        return;
    }
    const auto second = regex.search("foo", first->end(), nullptr);
    if (!second.has_value()) {
        ADD_FAILURE() << "no second match";
        return;
    }
    EXPECT_EQ(2U, second->begin());
}

}  // namespace
