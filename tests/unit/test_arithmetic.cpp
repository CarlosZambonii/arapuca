#include <arapuca/ssh/arithmetic.hpp>

#include <gtest/gtest.h>

#include <cstdint>
#include <limits>
#include <map>
#include <string>
#include <string_view>

namespace {

using arapuca::ssh::ArithmeticError;
using arapuca::ssh::ArithmeticHooks;
using arapuca::ssh::evaluate_arithmetic;

struct Variables {
    std::map<std::string, std::string, std::less<>> values;

    ArithmeticHooks hooks() {
        ArithmeticHooks hooks;
        hooks.get = [this](std::string_view name) {
            const auto found = values.find(name);
            return found == values.end() ? std::string() : found->second;
        };
        hooks.set = [this](std::string_view name, std::string value) {
            values[std::string(name)] = std::move(value);
        };
        return hooks;
    }
};

std::int64_t eval(const std::string& expression) {
    Variables variables;
    return evaluate_arithmetic(expression, variables.hooks());
}

TEST(Arithmetic, TheBotProbes) {
    EXPECT_EQ(27367, eval("51*536+31"));
    EXPECT_EQ(198006, eval("415*477+51"));
    EXPECT_EQ(42, eval("41+1"));
}

TEST(Arithmetic, PrecedenceAndAssociativity) {
    EXPECT_EQ(14, eval("2+3*4"));
    EXPECT_EQ(20, eval("(2+3)*4"));
    EXPECT_EQ(512, eval("2**3**2"));  // right associative
    EXPECT_EQ(1, eval("10-5-4"));     // left associative
    EXPECT_EQ(-3, eval("-7/2"));
    EXPECT_EQ(-1, eval("-7%2"));
    EXPECT_EQ(1, eval("1 < 2 && 2 < 3"));
    EXPECT_EQ(2, eval("0 ? 1 : 2"));
}

TEST(Arithmetic, Bases) {
    EXPECT_EQ(31, eval("0x1F"));
    EXPECT_EQ(8, eval("010"));
    EXPECT_EQ(5, eval("2#101"));
    EXPECT_EQ(35, eval("36#z"));
    EXPECT_EQ(255, eval("16#ff"));
    EXPECT_THROW(eval("08"), ArithmeticError);
    EXPECT_THROW(eval("2#102"), ArithmeticError);
    EXPECT_THROW(eval("65#1"), ArithmeticError);
}

TEST(Arithmetic, WrapsLikeBashWithoutUndefinedBehaviour) {
    constexpr auto kMax = std::numeric_limits<std::int64_t>::max();
    constexpr auto kMin = std::numeric_limits<std::int64_t>::min();
    EXPECT_EQ(kMin, eval("9223372036854775807+1"));
    EXPECT_EQ(kMin, eval("-9223372036854775807-1"));
    EXPECT_EQ(kMin, eval("(-9223372036854775807-1)/-1"));
    EXPECT_EQ(0, eval("(-9223372036854775807-1)%-1"));
    EXPECT_EQ(0, eval("1<<62<<1<<1"));
    EXPECT_EQ(2, eval("1<<65"));  // the shift count is taken modulo 64
    EXPECT_EQ(kMax, eval("9223372036854775807"));
    EXPECT_EQ(0, eval("2**64"));
    EXPECT_NO_THROW(eval("3**9223372036854775807"));  // square and multiply, not a loop
}

/// The message an expression fails with, or empty when it does not fail.
std::string error_of(const std::string& expression) {
    try {
        (void)eval(expression);
    } catch (const ArithmeticError& error) {
        return error.what();
    }
    return {};
}

std::string repeat(std::string_view piece, int times) {
    std::string out;
    for (int i = 0; i < times; ++i) {
        out += piece;
    }
    return out;
}

TEST(Arithmetic, ErrorsReadLikeBash) {
    EXPECT_EQ("1/0: division by 0 (error token is \"0\")", error_of("1/0"));
    EXPECT_EQ("1 +: syntax error: operand expected (error token is \"+\")", error_of("1 +"));
    EXPECT_FALSE(error_of("2**-1").empty());
    EXPECT_FALSE(error_of("(1").empty());
    EXPECT_FALSE(error_of("1 $ 2").empty());
}

TEST(Arithmetic, ShortCircuitSkipsSideEffectsAndErrors) {
    EXPECT_EQ(0, eval("0 && 1/0"));
    EXPECT_EQ(1, eval("1 || 1/0"));
    EXPECT_EQ(2, eval("1 ? 2 : 1/0"));
    Variables variables;
    (void)evaluate_arithmetic("0 && (x = 5)", variables.hooks());
    EXPECT_FALSE(variables.values.contains("x"));
}

TEST(Arithmetic, VariablesAndAssignment) {
    Variables variables;
    variables.values["a"] = "3";
    variables.values["b"] = "a*2";  // a value that is an expression
    auto hooks = variables.hooks();
    EXPECT_EQ(6, evaluate_arithmetic("b", hooks));
    EXPECT_EQ(3, evaluate_arithmetic("a++", hooks));
    EXPECT_EQ("4", variables.values["a"]);
    EXPECT_EQ(5, evaluate_arithmetic("++a", hooks));
    EXPECT_EQ(15, evaluate_arithmetic("a*=3", hooks));
    EXPECT_EQ(0, evaluate_arithmetic("unset_name", hooks));
    EXPECT_EQ(7, evaluate_arithmetic("c = 7, c", hooks));
}

TEST(Arithmetic, SelfReferenceIsBounded) {
    Variables variables;
    variables.values["a"] = "a+1";
    EXPECT_THROW((void)evaluate_arithmetic("a", variables.hooks()), ArithmeticError);
}

TEST(Arithmetic, NestingIsBounded) {
    EXPECT_FALSE(error_of(repeat("(", 5000) + "1" + repeat(")", 5000)).empty());
    EXPECT_FALSE(error_of("2" + repeat("**2", 5000)).empty());
    EXPECT_FALSE(error_of(repeat("-", 5000) + "1").empty());
}

TEST(Arithmetic, EmptyIsZero) {
    EXPECT_EQ(0, eval(""));
    EXPECT_EQ(0, eval("   "));
}

}  // namespace
