#include <arapuca/core/limits.hpp>
#include <arapuca/ssh/script.hpp>

#include <gtest/gtest.h>

#include <algorithm>
#include <string>
#include <string_view>

namespace {

using arapuca::ssh::script::Node;
using arapuca::ssh::script::parse;
using arapuca::ssh::script::Redirect;
using arapuca::ssh::script::SyntaxError;

const Node& first(const arapuca::ssh::script::NodePtr& tree) {
    return *tree->children.at(0);
}

TEST(ScriptParser, SimpleCommandKeepsRawWords) {
    const auto tree = parse("echo \"a b\" 'c' $x");
    const Node& node = first(tree);
    ASSERT_EQ(Node::Kind::Simple, node.kind);
    ASSERT_EQ(4U, node.words.size());
    EXPECT_EQ("\"a b\"", node.words[1]);
    EXPECT_EQ("$x", node.words[3]);
}

TEST(ScriptParser, AssignmentsBeforeTheCommand) {
    const auto tree = parse("A=1 B=\"x y\" env");
    const Node& node = first(tree);
    ASSERT_EQ(2U, node.assignments.size());
    EXPECT_EQ("B=\"x y\"", node.assignments[1]);
    ASSERT_EQ(1U, node.words.size());
}

TEST(ScriptParser, SeparatorsInsideQuotesAndSubstitutionsAreText) {
    const auto tree = parse("echo \"a;b\" $(echo c; echo d) `x|y` ${v:-;}");
    const Node& node = first(tree);
    ASSERT_EQ(Node::Kind::Simple, node.kind);
    EXPECT_EQ(5U, node.words.size());
}

TEST(ScriptParser, AndOrAndPipelines) {
    const auto tree = parse("a | b && c || d");
    const Node& node = first(tree);
    ASSERT_EQ(Node::Kind::AndOr, node.kind);
    ASSERT_EQ(3U, node.children.size());
    EXPECT_EQ(Node::Kind::Pipeline, node.children[0]->kind);
    EXPECT_TRUE(node.flags[0]);
    EXPECT_FALSE(node.flags[1]);
}

TEST(ScriptParser, RedirectionsWithDescriptors) {
    const auto tree = parse("cmd 2>/dev/null >>out <in 2>&1 &>both");
    const Node& node = first(tree);
    ASSERT_EQ(5U, node.redirects.size());
    EXPECT_EQ(2, node.redirects[0].fd);
    EXPECT_EQ(Redirect::Op::Output, node.redirects[0].op);
    EXPECT_EQ(Redirect::Op::Append, node.redirects[1].op);
    EXPECT_EQ(Redirect::Op::Input, node.redirects[2].op);
    EXPECT_EQ(Redirect::Op::DupOutput, node.redirects[3].op);
    EXPECT_EQ("1", node.redirects[3].target);
    EXPECT_EQ(Redirect::Op::OutputBoth, node.redirects[4].op);
}

TEST(ScriptParser, HereDocumentBodiesAreRead) {
    const auto tree = parse("cat <<EOF\nline $x\nEOF\necho after");
    ASSERT_EQ(2U, tree->children.size());
    const Node& cat = first(tree);
    ASSERT_EQ(1U, cat.redirects.size());
    EXPECT_EQ("line $x\n", cat.redirects[0].here_body);
    EXPECT_TRUE(cat.redirects[0].here_expand);
}

TEST(ScriptParser, QuotedHereDocumentDelimiterTurnsExpansionOff) {
    const auto tree = parse("cat <<'EOF'\n$x\nEOF");
    EXPECT_FALSE(first(tree).redirects[0].here_expand);
}

TEST(ScriptParser, TabStrippedHereDocument) {
    const auto tree = parse("cat <<-EOF\n\t\tx\n\tEOF");
    EXPECT_EQ("x\n", first(tree).redirects[0].here_body);
}

TEST(ScriptParser, CompoundCommands) {
    EXPECT_EQ(Node::Kind::If, first(parse("if a; then b; elif c; then d; else e; fi")).kind);
    EXPECT_EQ(Node::Kind::While, first(parse("while a; do b; done")).kind);
    EXPECT_EQ(Node::Kind::Until, first(parse("until a; do b; done")).kind);
    EXPECT_EQ(Node::Kind::For, first(parse("for i in 1 2; do echo $i; done")).kind);
    EXPECT_EQ(Node::Kind::Case, first(parse("case $x in a|b) y;; *) z;; esac")).kind);
    EXPECT_EQ(Node::Kind::Group, first(parse("{ a; b; }")).kind);
    EXPECT_EQ(Node::Kind::Subshell, first(parse("(a; b)")).kind);
    EXPECT_EQ(Node::Kind::Function, first(parse("f() { a; }")).kind);
    EXPECT_EQ(Node::Kind::Function, first(parse("function g { a; }")).kind);
    EXPECT_EQ(Node::Kind::Arith, first(parse("((x = 1 + 2))")).kind);
    EXPECT_EQ(Node::Kind::ArithFor, first(parse("for ((i=0;i<3;i++)); do :; done")).kind);
}

TEST(ScriptParser, DoubleBracketKeepsOperatorsAsWords) {
    const auto tree = parse("[[ -n $x && ( $y < z || ! a ) ]]");
    const Node& node = first(tree);
    ASSERT_EQ(Node::Kind::Simple, node.kind);
    EXPECT_EQ("[[", node.words.front());
    EXPECT_EQ("]]", node.words.back());
    EXPECT_NE(std::find(node.words.begin(), node.words.end(), "&&"), node.words.end());
}

TEST(ScriptParser, LineNumbersAreCounted) {
    const auto tree = parse("a\nb\n\nc");
    ASSERT_EQ(3U, tree->children.size());
    EXPECT_EQ(1U, tree->children[0]->line);
    EXPECT_EQ(2U, tree->children[1]->line);
    EXPECT_EQ(4U, tree->children[2]->line);
}

TEST(ScriptParser, IncompleteInputIsFlaggedNotWrong) {
    for (const char* script : {"if true; then",
                               "echo 'open",
                               "echo \"open",
                               "for i in 1",
                               "f() {",
                               "cat <<EOF\nno end",
                               "echo $(open",
                               "a &&"}) {
        try {
            (void)parse(script);
            ADD_FAILURE() << script;
        } catch (const SyntaxError& error) {
            EXPECT_TRUE(error.incomplete()) << script;
        }
    }
}

TEST(ScriptParser, WrongInputNamesTheToken) {
    try {
        (void)parse("if; then fi");
        FAIL();
    } catch (const SyntaxError& error) {
        EXPECT_FALSE(error.incomplete());
        EXPECT_EQ(";", error.token());
    }
    try {
        (void)parse("echo )");
        FAIL();
    } catch (const SyntaxError& error) {
        EXPECT_EQ(")", error.token());
    }
}

bool parse_fails(const std::string& script) {
    try {
        (void)parse(script);
    } catch (const SyntaxError&) {
        return true;
    }
    return false;
}

std::string repeat(std::string_view piece, std::size_t times) {
    std::string out;
    for (std::size_t i = 0; i < times; ++i) {
        out += piece;
    }
    return out;
}

// The parser is recursive. Nesting past the bound is a syntax error, never a
// stack overflow.
TEST(ScriptParser, DeepNestingIsRefused) {
    EXPECT_TRUE(parse_fails(repeat("(", 2000)));
    EXPECT_TRUE(parse_fails(repeat("if a; then ", 500)));
    EXPECT_TRUE(parse_fails("echo " + repeat("$(", 2000)));
}

TEST(ScriptParser, TooManyNodesIsRefused) {
    EXPECT_TRUE(parse_fails(repeat("a;", arapuca::limits::kMaxSyntaxNodes + 10)));
}

TEST(ScriptParser, OversizedScriptIsRefused) {
    const std::string big(arapuca::limits::kMaxScriptBytes + 1, 'a');
    EXPECT_THROW((void)parse(big), SyntaxError);
}

TEST(ScriptParser, AssignmentSplitting) {
    using arapuca::ssh::script::split_assignment;
    EXPECT_EQ("A", split_assignment("A=1").name);
    EXPECT_EQ("1", split_assignment("A=1").value);
    EXPECT_TRUE(split_assignment("A+=1").append);
    EXPECT_TRUE(split_assignment("1A=1").name.empty());
    EXPECT_TRUE(split_assignment("=1").name.empty());
    EXPECT_TRUE(split_assignment("echo").name.empty());
}

}  // namespace
