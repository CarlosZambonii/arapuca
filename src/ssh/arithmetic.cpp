// A precedence climbing evaluator for bash arithmetic.
//
// Precedence, lowest first, as in the bash manual: comma, assignment, ?:,
// ||, &&, |, ^, &, == !=, < <= > >=, << >>, + -, * / %, **, unary, postfix.
// Every arithmetic operation goes through unsigned 64 bit integers and back,
// which gives the two's complement wrap bash shows without the undefined
// behaviour signed overflow has in C++.

#include <arapuca/core/limits.hpp>
#include <arapuca/ssh/arithmetic.hpp>

#include <algorithm>
#include <array>
#include <limits>
#include <optional>
#include <utility>
#include <vector>

namespace arapuca::ssh {
namespace {

using Int = std::int64_t;
using UInt = std::uint64_t;

constexpr Int kMin = std::numeric_limits<Int>::min();

Int wrap(UInt value) {
    return static_cast<Int>(value);
}

Int add(Int a, Int b) {
    return wrap(static_cast<UInt>(a) + static_cast<UInt>(b));
}

Int sub(Int a, Int b) {
    return wrap(static_cast<UInt>(a) - static_cast<UInt>(b));
}

Int mul(Int a, Int b) {
    return wrap(static_cast<UInt>(a) * static_cast<UInt>(b));
}

Int shift_left(Int a, Int b) {
    return wrap(static_cast<UInt>(a) << (static_cast<UInt>(b) & 63U));
}

Int shift_right(Int a, Int b) {
    // Arithmetic shift, defined for negative values since C++20.
    return a >> (static_cast<UInt>(b) & 63U);
}

Int power(Int base, Int exponent) {
    UInt result = 1;
    auto factor = static_cast<UInt>(base);
    auto remaining = static_cast<UInt>(exponent);
    while (remaining != 0) {
        if ((remaining & 1U) != 0) {
            result *= factor;
        }
        factor *= factor;
        remaining >>= 1U;
    }
    return wrap(result);
}

bool is_space(char c) {
    return c == ' ' || c == '\t' || c == '\n' || c == '\r';
}

bool is_alpha(char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_';
}

bool is_digit(char c) {
    return c >= '0' && c <= '9';
}

struct Token {
    enum class Type : std::uint8_t { Number, Name, Op, End };
    Type type = Type::End;
    std::string text;
    Int value = 0;
    std::size_t at = 0;
};

constexpr std::array<std::string_view, 37> kOperators = {
    "<<=", ">>=", "**", "++", "--", "<<", ">>", "<=", ">=", "==", "!=", "&&", "||",
    "+=",  "-=",  "*=", "/=", "%=", "&=", "^=", "|=", "+",  "-",  "*",  "/",  "%",
    "<",   ">",   "&",  "|",  "^",  "!",  "~",  "?",  ":",  "=",  ",",
};

/// The value of one digit in `base`, with the alphabet bash uses: 0-9,
/// a-z, A-Z (the same as a-z up to base 36), @ and _. -1 when it is none.
Int digit_value(char c, Int base) {
    if (is_digit(c)) {
        return c - '0';
    }
    if (c >= 'a' && c <= 'z') {
        return c - 'a' + 10;
    }
    if (c >= 'A' && c <= 'Z') {
        return base <= 36 ? c - 'A' + 10 : c - 'A' + 36;
    }
    if (c == '@') {
        return 62;
    }
    if (c == '_') {
        return 63;
    }
    return -1;
}

/// The comparison operators, which yield 1 or 0.
std::optional<Int> compare(std::string_view op, Int left, Int right) {
    if (op == "==") {
        return left == right ? 1 : 0;
    }
    if (op == "!=") {
        return left != right ? 1 : 0;
    }
    if (op == "<") {
        return left < right ? 1 : 0;
    }
    if (op == "<=") {
        return left <= right ? 1 : 0;
    }
    if (op == ">") {
        return left > right ? 1 : 0;
    }
    if (op == ">=") {
        return left >= right ? 1 : 0;
    }
    return std::nullopt;
}

/// The bitwise and arithmetic operators that cannot fail.
std::optional<Int> combine(std::string_view op, Int left, Int right) {
    if (op == "+") {
        return add(left, right);
    }
    if (op == "-") {
        return sub(left, right);
    }
    if (op == "*") {
        return mul(left, right);
    }
    if (op == "<<") {
        return shift_left(left, right);
    }
    if (op == ">>") {
        return shift_right(left, right);
    }
    if (op == "&") {
        return left & right;
    }
    if (op == "|") {
        return left | right;
    }
    if (op == "^") {
        return left ^ right;
    }
    return compare(op, left, right);
}

// The grammar below is recursive descent, so its functions call each other
// by design. The recursion is bounded twice: by kMaxArithmeticNesting within
// one expression (the Nest guard every recursive rule takes) and by
// kMaxArithmeticDepth across variables whose values are expressions.
// NOLINTBEGIN(misc-no-recursion)
class Evaluator {
public:
    Evaluator(std::string_view text, const ArithmeticHooks& hooks, std::size_t depth)
        : text_(text), hooks_(&hooks), depth_(depth) {
        tokenize();
    }

    Int run() {
        if (tokens_.size() == 1) {
            if (hooks_->posix) {
                error("syntax error: operand expected", 0);  // dash wants a value
            }
            return 0;  // an empty expression is zero
        }
        const Int value = comma(true);
        if (current().type != Token::Type::End) {
            error("syntax error in expression", current().at);
        }
        return value;
    }

private:
    /// What dash says for the same fault: a missing operand, a missing colon,
    /// something left over, or a division by zero.
    static std::string posix_reason(std::string_view reason) {
        if (reason == "division by 0") {
            return "division by zero";
        }
        if (reason == "syntax error: operand expected") {
            return "expecting primary";
        }
        if (reason == "`:' expected for conditional expression") {
            return "expecting ':'";
        }
        return "expecting EOF";
    }

    [[noreturn]] void error(std::string_view reason, std::size_t at) const {
        // bash names the rest of the expression from the offending token; at
        // the very end there is none, and it names the last token instead.
        if (at >= text_.size() && pos_ > 0 && pos_ - 1 < tokens_.size()) {
            at = tokens_[pos_ - 1].at;
        }
        std::string_view shown = text_;
        while (!shown.empty() && is_space(shown.front())) {
            shown.remove_prefix(1);
        }
        while (!shown.empty() && is_space(shown.back())) {
            shown.remove_suffix(1);
        }
        std::string message(shown);
        message += ": ";
        message += reason;
        message += " (error token is \"";
        std::string token = at < text_.size() ? std::string(text_.substr(at)) : std::string();
        while (!token.empty() && is_space(token.back())) {
            token.pop_back();
        }
        message += token;
        message += "\")";
        throw ArithmeticError(message, posix_reason(reason), std::string(text_));
    }

    void charge() {
        if (hooks_->charge && !hooks_->charge(1)) {
            throw ArithmeticError(std::string(text_) + ": expression too complex");
        }
    }

    /// Index of the first byte at or after `from` that `keep` rejects.
    template<typename Predicate>
    [[nodiscard]] std::size_t scan(std::size_t from, Predicate keep) const {
        while (from < text_.size() && keep(text_[from])) {
            ++from;
        }
        return from;
    }

    /// The operator at `at`, longest first, or an error.
    [[nodiscard]] std::string_view operator_at(std::size_t at) const {
        if (text_[at] == '(' || text_[at] == ')') {
            return text_.substr(at, 1);
        }
        for (const auto op : kOperators) {
            // dash has no ** ++ or --: it reads each character on its own.
            if (hooks_->posix && (op == "**" || op == "++" || op == "--")) {
                continue;
            }
            if (text_.substr(at, op.size()) == op) {
                return op;
            }
        }
        error("syntax error: invalid arithmetic operator", at);
    }

    void tokenize() {
        std::size_t i = 0;
        while (i < text_.size()) {
            if (is_space(text_[i])) {
                ++i;
                continue;
            }
            charge();
            Token token;
            token.at = i;
            std::size_t end = 0;
            if (is_digit(text_[i])) {
                end = scan(
                    i, [](char c) { return is_alpha(c) || is_digit(c) || c == '#' || c == '@'; });
                token.type = Token::Type::Number;
                token.text = std::string(text_.substr(i, end - i));
                token.value = parse_number(token.text, i);
            } else if (is_alpha(text_[i])) {
                end = scan(i, [](char c) { return is_alpha(c) || is_digit(c); });
                // bash's a[i+1]: the subscript goes with the name, and the
                // shell evaluates it when it reads or sets the element.
                if (!hooks_->posix && end < text_.size() && text_[end] == '[') {
                    std::size_t depth = 0;
                    std::size_t k = end;
                    for (; k < text_.size(); ++k) {
                        if (text_[k] == '[') {
                            ++depth;
                        } else if (text_[k] == ']' && --depth == 0) {
                            break;
                        }
                    }
                    if (k >= text_.size()) {
                        error("bad array subscript", end);
                    }
                    end = k + 1;
                }
                token.type = Token::Type::Name;
                token.text = std::string(text_.substr(i, end - i));
            } else {
                const std::string_view match = operator_at(i);
                token.type = Token::Type::Op;
                token.text = std::string(match);
                end = i + match.size();
            }
            i = end;
            tokens_.push_back(std::move(token));
        }
        Token end;
        end.at = text_.size();
        tokens_.push_back(end);
    }

    /// The base a literal is written in, and its digits: base#digits for
    /// bases 2 to 64, 0x hex, leading-zero octal, otherwise decimal.
    [[nodiscard]] std::pair<Int, std::string_view> base_of(std::string_view literal,
                                                           std::size_t at) const {
        if (const auto hash = literal.find('#'); hash != std::string_view::npos) {
            Int base = 0;
            for (const char c : literal.substr(0, hash)) {
                if (!is_digit(c) || base > 64) {
                    error("invalid arithmetic base", at);
                }
                base = base * 10 + (c - '0');
            }
            if (base < 2 || base > 64) {
                error("invalid arithmetic base", at);
            }
            return {base, literal.substr(hash + 1)};
        }
        if (literal.size() > 1 && literal[0] == '0' && (literal[1] == 'x' || literal[1] == 'X')) {
            return {16, literal.substr(2)};
        }
        if (literal.size() > 1 && literal[0] == '0') {
            return {8, literal.substr(1)};
        }
        return {10, literal};
    }

    [[nodiscard]] Int parse_number(std::string_view literal, std::size_t at) const {
        const auto [base, digits] = base_of(literal, at);
        if (digits.empty()) {
            error("invalid number", at);
        }
        UInt value = 0;
        for (const char c : digits) {
            const Int digit = digit_value(c, base);
            if (digit < 0) {
                error("invalid number", at);
            }
            if (digit >= base) {
                error("value too great for base", at);
            }
            value = value * static_cast<UInt>(base) + static_cast<UInt>(digit);
        }
        return wrap(value);
    }

    [[nodiscard]] const Token& current() const {
        return tokens_[pos_];
    }

    [[nodiscard]] bool at_op(std::string_view op) const {
        return current().type == Token::Type::Op && current().text == op;
    }

    Int variable(std::string_view name) {
        const std::string value = hooks_->get ? hooks_->get(name) : std::string();
        if (value.empty()) {
            return 0;
        }
        if (hooks_->posix) {
            return posix_number(value);
        }
        if (depth_ + 1 > limits::kMaxArithmeticDepth) {
            throw ArithmeticError(std::string(name) + ": expression recursion level exceeded");
        }
        return evaluate_arithmetic(value, *hooks_, depth_ + 1);
    }

    /// A hex (0x...), octal (0...) or decimal integer, with nothing after it.
    static bool posix_digits(std::string_view digits) {
        const auto all = [](std::string_view text, auto&& accept) {
            return !text.empty() && std::all_of(text.begin(), text.end(), accept);
        };
        if (digits.size() > 2 && digits[0] == '0' && (digits[1] == 'x' || digits[1] == 'X')) {
            return all(digits.substr(2), [](char c) {
                return is_digit(c) || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
            });
        }
        if (digits.starts_with('0')) {
            return all(digits, [](char c) { return c >= '0' && c <= '7'; });
        }
        return all(digits, [](char c) { return is_digit(c); });
    }

    /// A variable's value in dash: leading blanks, an optional sign, then a
    /// decimal, octal (0...) or hex (0x...) integer and nothing after it, or
    /// the error dash gives for anything else.
    [[nodiscard]] Int posix_number(const std::string& value) const {
        std::string_view digits = value;
        while (!digits.empty() &&
               (digits.front() == ' ' || digits.front() == '\t' || digits.front() == '\n')) {
            digits.remove_prefix(1);
        }
        bool negative = false;
        if (!digits.empty() && (digits.front() == '-' || digits.front() == '+')) {
            negative = digits.front() == '-';
            digits.remove_prefix(1);
        }
        if (!posix_digits(digits)) {
            throw ArithmeticError(
                "Illegal number: " + value, "Illegal number: " + value, std::string(text_), true);
        }
        const Int number = parse_number(digits, 0);
        return negative ? sub(0, number) : number;
    }

    void assign(const std::string& name, Int value, bool live) {
        if (live && hooks_->set) {
            hooks_->set(name, std::to_string(value));
        }
    }

    // --- grammar ----------------------------------------------------------

    Int comma(bool live) {
        Int value = assignment(live);
        while (at_op(",") && !hooks_->posix) {
            ++pos_;
            value = assignment(live);
        }
        return value;
    }

    Int assignment(bool live) {
        const Nest nest(*this);
        static constexpr std::array<std::string_view, 11> kAssign = {
            "=", "+=", "-=", "*=", "/=", "%=", "<<=", ">>=", "&=", "^=", "|="};
        if (current().type == Token::Type::Name && pos_ + 1 < tokens_.size() &&
            tokens_[pos_ + 1].type == Token::Type::Op) {
            const std::string& op = tokens_[pos_ + 1].text;
            for (const auto candidate : kAssign) {
                if (op != candidate) {
                    continue;
                }
                const std::string name = current().text;
                pos_ += 2;
                const Int right = assignment(live);
                Int value = right;
                if (op != "=") {
                    const Int left = live ? variable(name) : 0;
                    value = binary(op.substr(0, op.size() - 1), left, right, live);
                }
                assign(name, value, live);
                return value;
            }
        }
        return conditional(live);
    }

    Int conditional(bool live) {
        const Nest nest(*this);
        const Int test = logical_or(live);
        if (!at_op("?")) {
            return test;
        }
        ++pos_;
        const Int yes = comma(live && test != 0);
        if (!at_op(":")) {
            error("`:' expected for conditional expression", current().at);
        }
        ++pos_;
        const Int no = conditional(live && test == 0);
        return test != 0 ? yes : no;
    }

    Int logical_or(bool live) {
        Int value = logical_and(live);
        while (at_op("||")) {
            ++pos_;
            const Int right = logical_and(live && value == 0);
            value = (value != 0 || right != 0) ? 1 : 0;
        }
        return value;
    }

    Int logical_and(bool live) {
        Int value = level(0, live);
        while (at_op("&&")) {
            ++pos_;
            const Int right = level(0, live && value != 0);
            value = (value != 0 && right != 0) ? 1 : 0;
        }
        return value;
    }

    /// The left associative binary levels, from | down to * / %.
    Int level(std::size_t index, bool live) {
        static const std::array<std::vector<std::string_view>, 8> kLevels = {{
            {"|"},
            {"^"},
            {"&"},
            {"==", "!="},
            {"<", "<=", ">", ">="},
            {"<<", ">>"},
            {"+", "-"},
            {"*", "/", "%"},
        }};
        if (index == kLevels.size()) {
            return exponent(live);
        }
        Int value = level(index + 1, live);
        while (current().type == Token::Type::Op) {
            const std::string& op = current().text;
            bool matched = false;
            for (const auto candidate : kLevels.at(index)) {
                if (op == candidate) {
                    matched = true;
                    break;
                }
            }
            if (!matched) {
                break;
            }
            const std::string chosen = op;
            ++pos_;
            // A division by zero names the divisor, the token after the
            // operator.
            const std::size_t at = current().at;
            const Int right = level(index + 1, live);
            value = binary(chosen, value, right, live, at);
        }
        return value;
    }

    Int exponent(bool live) {
        const Nest nest(*this);
        const Int base = unary(live);
        if (!at_op("**")) {
            return base;
        }
        const std::size_t at = current().at;
        ++pos_;
        const Int power_of = exponent(live);  // right associative
        if (live && power_of < 0) {
            error("exponent less than 0", at);
        }
        return power(base, power_of);
    }

    /// Every recursive rule takes one of these, so that no chain of
    /// operators, right associative or nested, can recurse past the bound.
    class Nest {
    public:
        explicit Nest(Evaluator& evaluator) : evaluator_(evaluator) {
            evaluator_.charge();
            if (++evaluator_.nesting_ > limits::kMaxArithmeticNesting) {
                evaluator_.error("expression nested too deeply", evaluator_.current().at);
            }
        }

        ~Nest() {
            --evaluator_.nesting_;
        }

        Nest(const Nest&) = delete;
        Nest& operator=(const Nest&) = delete;
        Nest(Nest&&) = delete;
        Nest& operator=(Nest&&) = delete;

    private:
        Evaluator& evaluator_;
    };

    Int unary(bool live) {
        const Nest nest(*this);

        if (current().type == Token::Type::Op) {
            const std::string op = current().text;
            if (op == "+" || op == "-" || op == "!" || op == "~") {
                ++pos_;
                const Int value = unary(live);
                if (op == "-") {
                    return sub(0, value);
                }
                if (op == "!") {
                    return value == 0 ? 1 : 0;
                }
                if (op == "~") {
                    return ~value;
                }
                return value;
            }
            if (op == "++" || op == "--") {
                ++pos_;
                if (current().type != Token::Type::Name) {
                    error("syntax error: operand expected", current().at);
                }
                const std::string name = current().text;
                ++pos_;
                const Int value = (live ? variable(name) : 0);
                const Int updated = op == "++" ? add(value, 1) : sub(value, 1);
                assign(name, updated, live);
                return updated;
            }
        }
        return postfix(live);
    }

    Int postfix(bool live) {
        const Token& token = current();
        if (token.type == Token::Type::Number) {
            ++pos_;
            return token.value;
        }
        if (token.type == Token::Type::Name) {
            const std::string name = token.text;
            ++pos_;
            const Int value = live ? variable(name) : 0;
            if (at_op("++") || at_op("--")) {
                const bool increment = current().text == "++";
                ++pos_;
                assign(name, increment ? add(value, 1) : sub(value, 1), live);
            }
            return value;
        }
        if (at_op("(")) {
            ++pos_;
            const Int value = comma(live);
            if (!at_op(")")) {
                error("missing `)'", current().at);
            }
            ++pos_;
            return value;
        }
        error("syntax error: operand expected", token.at);
    }

    Int binary(std::string_view op, Int left, Int right, bool live, std::size_t at = 0) {
        if (op == "/" || op == "%") {
            if (right == 0) {
                if (!live) {
                    return 0;
                }
                error("division by 0", at == 0 ? current().at : at);
            }
            if (left == kMin && right == -1) {
                return op == "/" ? kMin : 0;
            }
            return op == "/" ? left / right : left % right;
        }
        if (const auto value = combine(op, left, right)) {
            return *value;
        }
        error("syntax error: invalid arithmetic operator", at);
    }

    std::string_view text_;
    const ArithmeticHooks* hooks_;
    std::size_t depth_ = 0;
    std::vector<Token> tokens_;
    std::size_t pos_ = 0;
    std::size_t nesting_ = 0;
};

// NOLINTEND(misc-no-recursion)

}  // namespace

// NOLINTNEXTLINE(misc-no-recursion): bounded by kMaxArithmeticDepth
Int evaluate_arithmetic(std::string_view expression,
                        const ArithmeticHooks& hooks,
                        std::size_t depth) {
    if (expression.size() > limits::kMaxExpandedWord) {
        throw ArithmeticError("expression too long");
    }
    Evaluator evaluator(expression, hooks, depth);
    return evaluator.run();
}

}  // namespace arapuca::ssh
