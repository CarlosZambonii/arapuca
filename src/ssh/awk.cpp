// awk, the subset reconnaissance scripts use, after mawk 1.3.4, which is
// what `awk` is on Ubuntu 22.04.
//
// BEGIN and END, patterns (expressions, /regex/ and ranges), fields with NF,
// NR, FNR, FS, OFS, ORS and $0, associative arrays, if, while, do, for and
// for-in, next, exit, print and printf, and the string and number built-ins.
// system() and command getline never run anything: system returns 0 and
// prints nothing, as a program whose output was discarded would look.
//
// Every evaluation step, loop iteration and output byte is bounded: a work
// budget, kMaxPipeBytes of output, and caps on arrays and recursion.

#include <arapuca/core/limits.hpp>
#include <arapuca/ssh/printf_format.hpp>
#include <arapuca/ssh/regex.hpp>
#include <arapuca/ssh/shell.hpp>
#include <arapuca/ssh/shell_text.hpp>
#include <arapuca/ssh/text_input.hpp>
#include <arapuca/util/scoped_counter.hpp>

#include <algorithm>
#include <array>
#include <cctype>
#include <charconv>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <iterator>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <utility>
#include <vector>

namespace arapuca::ssh {
namespace {

constexpr std::size_t kMaxDepth = 64;
constexpr std::size_t kMaxArrayEntries = 10000;
constexpr std::size_t kMaxRegexCache = 64;
constexpr std::size_t kMaxOutputFiles = 16;
constexpr std::size_t kMaxEvalDepth = 200;

struct AwkError {
    std::string message;
};

/// The end of the input or of the program: next, exit, and the budget.
struct NextSignal {};

/// nextfile: the rest of this input file is skipped.
struct NextFileSignal {};

struct ExitSignal {
    int status = 0;
};

struct BreakSignal {};

struct ContinueSignal {};

// --- lexer --------------------------------------------------------------------

struct Token {
    enum class Type : std::uint8_t {
        Number,
        String,
        Regex,
        Name,
        Builtin,
        Keyword,
        Op,
        Newline,
        End
    };
    Type type = Type::End;
    std::string text;
    double number = 0;
    std::size_t line = 1;
};

bool is_builtin_name(std::string_view name) {
    static const std::set<std::string, std::less<>> kNames = {
        "length",  "substr",  "index", "split",  "sub",   "gsub",  "match", "sprintf",
        "tolower", "toupper", "int",   "sqrt",   "exp",   "log",   "sin",   "cos",
        "atan2",   "rand",    "srand", "system", "close", "fflush"};
    return kNames.contains(name);
}

bool is_keyword(std::string_view name) {
    static const std::set<std::string, std::less<>> kKeywords = {"BEGIN",
                                                                 "END",
                                                                 "if",
                                                                 "else",
                                                                 "while",
                                                                 "for",
                                                                 "do",
                                                                 "break",
                                                                 "continue",
                                                                 "next",
                                                                 "nextfile",
                                                                 "exit",
                                                                 "print",
                                                                 "printf",
                                                                 "delete",
                                                                 "in",
                                                                 "getline",
                                                                 "function",
                                                                 "return"};
    return kKeywords.contains(name);
}

class Lexer {
public:
    explicit Lexer(std::string_view source) : source_(source) {}

    std::vector<Token> run() {
        std::vector<Token> tokens;
        while (true) {
            Token token = next(tokens.empty() ? nullptr : &tokens.back());
            tokens.push_back(std::move(token));
            if (tokens.back().type == Token::Type::End) {
                break;
            }
            if (tokens.size() > limits::kMaxSyntaxNodes) {
                throw AwkError{"program too long"};
            }
        }
        return tokens;
    }

private:
    [[noreturn]] void fail(std::string_view near) const {
        throw AwkError{"line " + std::to_string(line_) + ": syntax error at or near " +
                       std::string(near)};
    }

    /// A / starts a regular expression unless it follows an operand, where
    /// it divides.
    static bool divides_after(const Token* previous) {
        if (previous == nullptr) {
            return false;
        }
        switch (previous->type) {
            case Token::Type::Number:
            case Token::Type::String:
            case Token::Type::Name:
            case Token::Type::Regex:
                return true;
            case Token::Type::Op:
                return previous->text == ")" || previous->text == "]" || previous->text == "$" ||
                       previous->text == "++" || previous->text == "--";
            default:
                return false;
        }
    }

    void skip_blanks() {
        while (pos_ < source_.size()) {
            const char c = source_[pos_];
            if (c == ' ' || c == '\t' || c == '\r') {
                ++pos_;
            } else if (c == '\\' && pos_ + 1 < source_.size() && source_[pos_ + 1] == '\n') {
                pos_ += 2;
                ++line_;
            } else if (c == '#') {
                while (pos_ < source_.size() && source_[pos_] != '\n') {
                    ++pos_;
                }
            } else {
                break;
            }
        }
    }

    Token string_literal() {
        Token token;
        token.line = line_;
        token.type = Token::Type::String;
        ++pos_;
        while (pos_ < source_.size() && source_[pos_] != '"') {
            char c = source_[pos_++];
            if (c == '\\' && pos_ < source_.size()) {
                const char next = source_[pos_++];
                switch (next) {
                    case 'n':
                        c = '\n';
                        break;
                    case 't':
                        c = '\t';
                        break;
                    case 'r':
                        c = '\r';
                        break;
                    case '\\':
                        c = '\\';
                        break;
                    case '"':
                        c = '"';
                        break;
                    case '/':
                        c = '/';
                        break;
                    default:
                        token.text.push_back('\\');
                        c = next;
                }
            }
            token.text.push_back(c);
        }
        if (pos_ >= source_.size()) {
            fail("end of file");
        }
        ++pos_;
        return token;
    }

    Token regex_literal() {
        Token token;
        token.line = line_;
        token.type = Token::Type::Regex;
        ++pos_;
        while (pos_ < source_.size() && source_[pos_] != '/') {
            if (source_[pos_] == '\\' && pos_ + 1 < source_.size() && source_[pos_ + 1] == '/') {
                token.text.push_back('/');
                pos_ += 2;
                continue;
            }
            if (source_[pos_] == '\n') {
                fail("newline in regular expression");
            }
            token.text.push_back(source_[pos_++]);
        }
        if (pos_ >= source_.size()) {
            fail("end of file");
        }
        ++pos_;
        return token;
    }

    Token number_literal() {
        Token token;
        token.line = line_;
        token.type = Token::Type::Number;
        std::size_t consumed = 0;
        while (pos_ + consumed < source_.size() &&
               (std::isdigit(static_cast<unsigned char>(source_[pos_ + consumed])) != 0 ||
                source_[pos_ + consumed] == '.' || source_[pos_ + consumed] == 'e' ||
                source_[pos_ + consumed] == 'E' ||
                ((source_[pos_ + consumed] == '+' || source_[pos_ + consumed] == '-') &&
                 consumed > 0 &&
                 (source_[pos_ + consumed - 1] == 'e' || source_[pos_ + consumed - 1] == 'E')))) {
            ++consumed;
        }
        token.text = std::string(source_.substr(pos_, consumed));
        token.number = std::strtod(token.text.c_str(), nullptr);
        pos_ += consumed;
        return token;
    }

    Token word() {
        Token token;
        token.line = line_;
        const std::size_t start = pos_;
        while (pos_ < source_.size() &&
               (std::isalnum(static_cast<unsigned char>(source_[pos_])) != 0 ||
                source_[pos_] == '_')) {
            ++pos_;
        }
        token.text = std::string(source_.substr(start, pos_ - start));
        if (is_keyword(token.text)) {
            token.type = Token::Type::Keyword;
        } else if (is_builtin_name(token.text)) {
            token.type = Token::Type::Builtin;
        } else {
            token.type = Token::Type::Name;
        }
        return token;
    }

    Token next(const Token* previous) {
        skip_blanks();
        Token token;
        token.line = line_;
        if (pos_ >= source_.size()) {
            return token;
        }
        const char c = source_[pos_];
        if (c == '\n') {
            ++pos_;
            ++line_;
            token.type = Token::Type::Newline;
            return token;
        }
        if (c == '"') {
            return string_literal();
        }
        if (c == '/' && !divides_after(previous)) {
            return regex_literal();
        }
        if (std::isdigit(static_cast<unsigned char>(c)) != 0 ||
            (c == '.' && pos_ + 1 < source_.size() &&
             std::isdigit(static_cast<unsigned char>(source_[pos_ + 1])) != 0)) {
            return number_literal();
        }
        if (std::isalpha(static_cast<unsigned char>(c)) != 0 || c == '_') {
            return word();
        }
        static constexpr std::array<std::string_view, 21> kLong = {
            "+=", "-=", "*=", "/=", "%=", "^=", "==", "<=", ">=", "!=", "!~",
            "++", "--", "&&", "||", ">>", "**", "{",  "}",  "(",  ")"};
        for (const auto op : kLong) {
            if (source_.substr(pos_, op.size()) == op) {
                pos_ += op.size();
                token.type = Token::Type::Op;
                token.text = op == "**" ? "^" : std::string(op);
                return token;
            }
        }
        if (std::string_view("[];,+-*/%^!><|?:~$=").find(c) == std::string_view::npos) {
            fail(std::string(1, c));
        }
        ++pos_;
        token.type = Token::Type::Op;
        token.text = std::string(1, c);
        return token;
    }

    std::string_view source_;
    std::size_t pos_ = 0;
    std::size_t line_ = 1;
};

// --- syntax tree --------------------------------------------------------------

struct Expr;
using ExprPtr = std::unique_ptr<Expr>;

struct Expr {
    enum class Kind : std::uint8_t {
        Number,
        String,
        Regex,  ///< /re/ alone: a match against $0
        Variable,
        Field,    ///< $expr
        Element,  ///< name[subscript]
        Assign,   ///< text is the operator: = += -= ...
        Unary,    ///< text: - + !
        Binary,   ///< text: the operator, including concatenation as " "
        Logical,  ///< && ||
        Match,    ///< ~ !~
        Ternary,
        In,      ///< (subscript in array)
        IncDec,  ///< text: "++" or "--"; prefix true for ++x
        Call,    ///< built-in: text is the name
        Group,
        Getline,  ///< text: "" plain, "<" from a file, "|" from a command
    };
    Kind kind = Kind::Number;
    std::string text;
    double number = 0;
    bool prefix = false;
    std::vector<ExprPtr> args;
};

struct Stmt;
using StmtPtr = std::unique_ptr<Stmt>;

struct Stmt {
    enum class Kind : std::uint8_t {
        Block,
        Expression,
        Print,
        Printf,
        If,
        While,
        Do,
        For,
        ForIn,
        Next,
        NextFile,
        Exit,
        Break,
        Continue,
        Delete,
        Getline
    };
    Kind kind = Kind::Block;
    std::vector<ExprPtr> exprs;  ///< print/printf arguments; condition; for clauses
    std::vector<StmtPtr> body;   ///< block statements; then/else; loop body
    std::string name;            ///< for-in variable, delete array; print redirection
    ExprPtr target;              ///< print > target, >> target, | target
    std::string array;           ///< for-in array
};

struct Rule {
    enum class Kind : std::uint8_t { Begin, End, Always, Pattern, Range };
    Kind kind = Kind::Always;
    ExprPtr pattern;
    ExprPtr end_pattern;
    StmtPtr action;  ///< null: print $0
    bool in_range = false;
};

// --- parser -------------------------------------------------------------------

class Parser {
public:
    explicit Parser(std::vector<Token> tokens)
        : tokens_(std::move(tokens)), lines_(1 + newlines(tokens_)) {}

    std::vector<Rule> program() {
        std::vector<Rule> rules;
        skip_terminators();
        while (peek().type != Token::Type::End) {
            rules.push_back(rule());
            skip_terminators();
        }
        return rules;
    }

private:
    static std::size_t newlines(const std::vector<Token>& tokens) {
        return static_cast<std::size_t>(
            std::count_if(tokens.begin(), tokens.end(), [](const Token& token) {
                return token.type == Token::Type::Newline;
            }));
    }

    [[nodiscard]] const Token& peek(std::size_t ahead = 0) const {
        return tokens_[std::min(pos_ + ahead, tokens_.size() - 1)];
    }

    [[noreturn]] void fail() const {
        const Token& token = peek();
        std::string near = token.text;
        if (token.type == Token::Type::End) {
            near = "end of file";
        } else if (token.type == Token::Type::Newline) {
            near = "end of line";
        }
        throw AwkError{"line " + std::to_string(token.line) + ": syntax error at or near " + near};
    }

    [[nodiscard]] bool at_op(std::string_view op) const {
        return peek().type == Token::Type::Op && peek().text == op;
    }

    [[nodiscard]] bool at_keyword(std::string_view word) const {
        return peek().type == Token::Type::Keyword && peek().text == word;
    }

    bool accept_op(std::string_view op) {
        if (at_op(op)) {
            ++pos_;
            return true;
        }
        return false;
    }

    void expect_op(std::string_view op) {
        if (!accept_op(op)) {
            fail();
        }
    }

    void skip_newlines() {
        while (peek().type == Token::Type::Newline) {
            ++pos_;
        }
    }

    void skip_terminators() {
        while (peek().type == Token::Type::Newline || at_op(";")) {
            ++pos_;
        }
    }

    Rule rule() {
        Rule rule;
        if (at_keyword("BEGIN") || at_keyword("END")) {
            rule.kind = peek().text == "BEGIN" ? Rule::Kind::Begin : Rule::Kind::End;
            ++pos_;
            skip_newlines();
            in_main_rule_ = false;
            rule.action = block();
            in_main_rule_ = true;
            return rule;
        }
        if (at_keyword("function")) {
            throw AwkError{"line " + std::to_string(peek().line) +
                           ": function definitions are not supported"};
        }
        if (!at_op("{")) {
            rule.kind = Rule::Kind::Pattern;
            rule.pattern = expression();
            if (accept_op(",")) {
                skip_newlines();
                rule.kind = Rule::Kind::Range;
                rule.end_pattern = expression();
            }
        }
        if (at_op("{")) {
            rule.action = block();
        }
        return rule;
    }

    // NOLINTBEGIN(misc-no-recursion): bounded by kMaxDepth through Nest
    struct Nest {
        explicit Nest(Parser& parser) : guard_(parser.depth_) {
            if (parser.depth_ > kMaxDepth) {
                throw AwkError{"line " + std::to_string(parser.peek().line) +
                               ": program nested too deeply"};
            }
        }

        util::ScopedCounter guard_;
    };

    StmtPtr block() {
        const Nest nest(*this);
        expect_op("{");
        auto stmt = std::make_unique<Stmt>();
        stmt->kind = Stmt::Kind::Block;
        skip_terminators();
        while (!at_op("}")) {
            if (peek().type == Token::Type::End) {
                throw AwkError{"line " + std::to_string(lines_ + 1) +
                               ": missing } near end of file"};
            }
            stmt->body.push_back(statement());
            skip_terminators();
        }
        ++pos_;
        return stmt;
    }

    static StmtPtr simple(Stmt::Kind kind) {
        auto stmt = std::make_unique<Stmt>();
        stmt->kind = kind;
        return stmt;
    }

    StmtPtr statement() {
        const Nest nest(*this);
        if (at_op("{")) {
            return block();
        }
        if (peek().type == Token::Type::Keyword) {
            return keyword_statement();
        }
        auto stmt = simple(Stmt::Kind::Expression);
        stmt->exprs.push_back(expression());
        return stmt;
    }

    // NOLINTNEXTLINE(readability-function-cognitive-complexity)
    StmtPtr keyword_statement() {
        const std::string word = peek().text;
        const std::size_t word_line = peek().line;
        ++pos_;
        if (word == "print" || word == "printf") {
            return print_statement(word == "print" ? Stmt::Kind::Print : Stmt::Kind::Printf);
        }
        if (word == "if") {
            return if_statement();
        }
        if (word == "while") {
            auto stmt = simple(Stmt::Kind::While);
            expect_op("(");
            stmt->exprs.push_back(expression());
            expect_op(")");
            skip_newlines();
            stmt->body.push_back(loop_body());
            return stmt;
        }
        if (word == "do") {
            auto stmt = simple(Stmt::Kind::Do);
            skip_newlines();
            stmt->body.push_back(loop_body());
            skip_terminators();
            if (!at_keyword("while")) {
                fail();
            }
            ++pos_;
            expect_op("(");
            stmt->exprs.push_back(expression());
            expect_op(")");
            return stmt;
        }
        if (word == "for") {
            return for_statement();
        }
        if (word == "next" || word == "nextfile" || word == "break" || word == "continue") {
            if (word == "next" || word == "nextfile") {
                if (!in_main_rule_) {
                    throw AwkError{"line " + std::to_string(word_line) + ": improper use of " +
                                   word};
                }
                return simple(word == "next" ? Stmt::Kind::Next : Stmt::Kind::NextFile);
            }
            if (loop_depth_ == 0) {
                throw AwkError{"line " + std::to_string(word_line) + ": " + word +
                               " statement outside of loop"};
            }
            return simple(word == "break" ? Stmt::Kind::Break : Stmt::Kind::Continue);
        }
        if (word == "exit") {
            auto stmt = simple(Stmt::Kind::Exit);
            if (!at_op(";") && !at_op("}") && peek().type != Token::Type::Newline &&
                peek().type != Token::Type::End) {
                stmt->exprs.push_back(expression());
            }
            return stmt;
        }
        if (word == "delete") {
            auto stmt = simple(Stmt::Kind::Delete);
            if (peek().type != Token::Type::Name) {
                fail();
            }
            stmt->name = peek().text;
            ++pos_;
            if (accept_op("[")) {
                stmt->exprs.push_back(expression());
                expect_op("]");
            }
            return stmt;
        }
        --pos_;
        if (word == "getline") {
            auto stmt = simple(Stmt::Kind::Expression);
            stmt->exprs.push_back(expression());
            return stmt;
        }
        fail();
    }

    [[nodiscard]] bool at_print_end() const {
        return at_op(";") || at_op("}") || at_op(">") || at_op(">>") || at_op("|") ||
               peek().type == Token::Type::Newline || peek().type == Token::Type::End;
    }

    void print_arguments(Stmt& stmt, bool parenthesised) {
        stmt.exprs.push_back(expression(!parenthesised));
        while (accept_op(",")) {
            skip_newlines();
            stmt.exprs.push_back(expression(!parenthesised));
        }
    }

    StmtPtr print_statement(Stmt::Kind kind) {
        auto stmt = simple(kind);
        // print (a, b) > "f" takes a bracketed list; print (x) ? a : b is an
        // expression that starts with a bracket. Try the list first and fall
        // back when what follows the bracket is not the end of the print.
        const std::size_t start = pos_;
        bool done = false;
        if (accept_op("(") && !at_op(")")) {
            print_arguments(*stmt, true);
            if (accept_op(")") && at_print_end()) {
                done = true;
            } else {
                stmt->exprs.clear();
                pos_ = start;
            }
        }
        if (!done && !at_print_end()) {
            print_arguments(*stmt, false);
        }
        if (at_op(">") || at_op(">>") || at_op("|")) {
            stmt->name = peek().text;
            ++pos_;
            stmt->target = concatenation();
        }
        return stmt;
    }

    StmtPtr if_statement() {
        auto stmt = simple(Stmt::Kind::If);
        expect_op("(");
        stmt->exprs.push_back(expression());
        expect_op(")");
        skip_newlines();
        stmt->body.push_back(statement());
        const std::size_t save = pos_;
        skip_terminators();
        if (at_keyword("else")) {
            ++pos_;
            skip_newlines();
            stmt->body.push_back(statement());
        } else {
            pos_ = save;
        }
        return stmt;
    }

    StmtPtr for_statement() {
        expect_op("(");
        if (peek().type == Token::Type::Name && peek(1).type == Token::Type::Keyword &&
            peek(1).text == "in" && peek(2).type == Token::Type::Name &&
            peek(3).type == Token::Type::Op && peek(3).text == ")") {
            auto stmt = simple(Stmt::Kind::ForIn);
            stmt->name = peek().text;
            stmt->array = peek(2).text;
            pos_ += 4;
            skip_newlines();
            stmt->body.push_back(loop_body());
            return stmt;
        }
        auto stmt = simple(Stmt::Kind::For);
        for (int clause = 0; clause < 3; ++clause) {
            const std::string_view closer = clause < 2 ? ";" : ")";
            if (at_op(closer)) {
                stmt->exprs.push_back(nullptr);
            } else {
                stmt->exprs.push_back(expression());
            }
            expect_op(closer);
        }
        skip_newlines();
        stmt->body.push_back(loop_body());
        return stmt;
    }

    /// A loop body, parsed with the loop depth raised so break and
    /// continue inside it are in their place.
    StmtPtr loop_body() {
        ++loop_depth_;
        StmtPtr body = statement();
        --loop_depth_;
        return body;
    }

    // --- expressions, lowest precedence first --------------------------------

    ExprPtr node(Expr::Kind kind, std::string text = {}) {
        if (++nodes_ > limits::kMaxSyntaxNodes) {
            throw AwkError{"program too long"};
        }
        auto expr = std::make_unique<Expr>();
        expr->kind = kind;
        expr->text = std::move(text);
        return expr;
    }

    ExprPtr binary(Expr::Kind kind, std::string op, ExprPtr left, ExprPtr right) {
        auto expr = node(kind, std::move(op));
        expr->args.push_back(std::move(left));
        expr->args.push_back(std::move(right));
        return expr;
    }

    /// `no_greater`: inside print without brackets, > is a redirection.
    ExprPtr expression(bool no_greater = false) {
        const Nest nest(*this);
        const bool saved = no_greater_;
        no_greater_ = no_greater;
        ExprPtr expr = ternary();
        no_greater_ = saved;
        return expr;
    }

    static bool is_lvalue(const Expr& expr) {
        return expr.kind == Expr::Kind::Variable || expr.kind == Expr::Kind::Field ||
               expr.kind == Expr::Kind::Element;
    }

    ExprPtr ternary() {
        ExprPtr test = logical_or();
        if (peek().type == Token::Type::Op && is_lvalue(*test)) {
            static const std::set<std::string, std::less<>> kAssign = {
                "=", "+=", "-=", "*=", "/=", "%=", "^="};
            if (kAssign.contains(peek().text)) {
                const std::string op = peek().text;
                ++pos_;
                skip_newlines();
                return binary(Expr::Kind::Assign, op, std::move(test), ternary());
            }
        }
        if (!accept_op("?")) {
            return test;
        }
        skip_newlines();
        auto expr = node(Expr::Kind::Ternary);
        expr->args.push_back(std::move(test));
        expr->args.push_back(ternary());
        skip_newlines();
        expect_op(":");
        skip_newlines();
        expr->args.push_back(ternary());
        return expr;
    }

    ExprPtr logical_or() {
        ExprPtr left = logical_and();
        while (at_op("||")) {
            ++pos_;
            skip_newlines();
            left = binary(Expr::Kind::Logical, "||", std::move(left), logical_and());
        }
        return left;
    }

    ExprPtr logical_and() {
        ExprPtr left = in_expression();
        while (at_op("&&")) {
            ++pos_;
            skip_newlines();
            left = binary(Expr::Kind::Logical, "&&", std::move(left), in_expression());
        }
        return left;
    }

    ExprPtr in_expression() {
        ExprPtr left = match_expression();
        while (at_keyword("in")) {
            ++pos_;
            if (peek().type != Token::Type::Name) {
                fail();
            }
            auto expr = node(Expr::Kind::In, peek().text);
            ++pos_;
            expr->args.push_back(std::move(left));
            left = std::move(expr);
        }
        return left;
    }

    ExprPtr match_expression() {
        ExprPtr left = relational();
        while (at_op("~") || at_op("!~")) {
            const std::string op = peek().text;
            ++pos_;
            left = binary(Expr::Kind::Match, op, std::move(left), relational());
        }
        return left;
    }

    /// getline, getline var, getline < file, and with `source` set,
    /// command | getline [var].
    ExprPtr getline_expression(ExprPtr source) {
        ++pos_;  // getline
        auto expr = node(Expr::Kind::Getline, source ? "|" : "");
        ExprPtr target;
        if (peek().type == Token::Type::Name || at_op("$")) {
            target = postfix_free_primary();
        }
        expr->args.push_back(std::move(target));
        if (!source && at_op("<")) {
            ++pos_;
            expr->text = "<";
            source = postfix_free_primary();
        }
        expr->args.push_back(std::move(source));
        return expr;
    }

    ExprPtr relational() {
        ExprPtr left = concatenation();
        while (at_op("|") && peek(1).type == Token::Type::Keyword && peek(1).text == "getline") {
            ++pos_;  // |
            left = getline_expression(std::move(left));
        }
        static const std::set<std::string, std::less<>> kOps = {"<", "<=", "==", "!=", ">=", ">"};
        while (peek().type == Token::Type::Op && kOps.contains(peek().text) &&
               !(no_greater_ && peek().text == ">")) {
            const std::string op = peek().text;
            ++pos_;
            left = binary(Expr::Kind::Binary, op, std::move(left), concatenation());
        }
        return left;
    }

    [[nodiscard]] bool starts_operand() const {
        const Token& token = peek();
        switch (token.type) {
            case Token::Type::Number:
            case Token::Type::String:
            case Token::Type::Regex:
            case Token::Type::Name:
            case Token::Type::Builtin:
                return true;
            case Token::Type::Op:
                return token.text == "$" || token.text == "(" || token.text == "!" ||
                       token.text == "-" || token.text == "+" || token.text == "++" ||
                       token.text == "--";
            default:
                return false;
        }
    }

    ExprPtr concatenation() {
        ExprPtr left = additive();
        while (starts_operand() && !at_keyword("in")) {
            left = binary(Expr::Kind::Binary, " ", std::move(left), additive());
        }
        return left;
    }

    ExprPtr additive() {
        ExprPtr left = multiplicative();
        while (at_op("+") || at_op("-")) {
            const std::string op = peek().text;
            ++pos_;
            left = binary(Expr::Kind::Binary, op, std::move(left), multiplicative());
        }
        return left;
    }

    ExprPtr multiplicative() {
        ExprPtr left = unary();
        while (at_op("*") || at_op("/") || at_op("%")) {
            const std::string op = peek().text;
            ++pos_;
            left = binary(Expr::Kind::Binary, op, std::move(left), unary());
        }
        return left;
    }

    ExprPtr unary() {
        const Nest nest(*this);
        if (at_op("!") || at_op("-") || at_op("+")) {
            const std::string op = peek().text;
            ++pos_;
            auto expr = node(Expr::Kind::Unary, op);
            expr->args.push_back(unary());
            return expr;
        }
        return power();
    }

    ExprPtr power() {
        ExprPtr base = postfix();
        if (accept_op("^")) {
            return binary(Expr::Kind::Binary, "^", std::move(base), unary());
        }
        return base;
    }

    ExprPtr postfix() {
        if (at_op("++") || at_op("--")) {
            const std::string op = peek().text;
            ++pos_;
            auto expr = node(Expr::Kind::IncDec, op);
            expr->prefix = true;
            expr->args.push_back(postfix());
            if (!is_lvalue(*expr->args.front())) {
                fail();
            }
            return expr;
        }
        ExprPtr operand = primary();
        if ((at_op("++") || at_op("--")) && is_lvalue(*operand)) {
            auto expr = node(Expr::Kind::IncDec, peek().text);
            ++pos_;
            expr->args.push_back(std::move(operand));
            return expr;
        }
        return operand;
    }

    ExprPtr primary() {
        const Nest nest(*this);
        const Token token = peek();
        switch (token.type) {
            case Token::Type::Number: {
                ++pos_;
                auto expr = node(Expr::Kind::Number, token.text);
                expr->number = token.number;
                return expr;
            }
            case Token::Type::String:
                ++pos_;
                return node(Expr::Kind::String, token.text);
            case Token::Type::Regex:
                ++pos_;
                return node(Expr::Kind::Regex, token.text);
            case Token::Type::Name:
                return name_expression();
            case Token::Type::Builtin:
                return call();
            case Token::Type::Op:
                return operator_primary(token.text);
            case Token::Type::Keyword:
                if (token.text == "getline") {
                    return getline_expression(nullptr);
                }
                fail();
            default:
                fail();
        }
    }

    ExprPtr operator_primary(const std::string& op) {
        if (op == "$") {
            ++pos_;
            auto expr = node(Expr::Kind::Field);
            expr->args.push_back(postfix_free_primary());
            return expr;
        }
        if (op == "(") {
            ++pos_;
            auto expr = node(Expr::Kind::Group);
            expr->args.push_back(expression());
            expect_op(")");
            return expr;
        }
        if (op == "-" || op == "!" || op == "+") {
            return unary();
        }
        fail();
    }

    /// The operand of $: a primary without a postfix increment, so $i++ is
    /// ($i)++.
    ExprPtr postfix_free_primary() {
        if (at_op("-") || at_op("+")) {
            return unary();
        }
        return primary();
    }

    ExprPtr name_expression() {
        const std::string name = peek().text;
        ++pos_;
        if (accept_op("[")) {
            auto expr = node(Expr::Kind::Element, name);
            expr->args.push_back(expression());
            while (accept_op(",")) {
                auto joined = node(Expr::Kind::Binary, "SUBSEP");
                joined->args.push_back(std::move(expr->args.back()));
                joined->args.push_back(expression());
                expr->args.back() = std::move(joined);
            }
            expect_op("]");
            return expr;
        }
        return node(Expr::Kind::Variable, name);
    }

    ExprPtr call() {
        const std::string name = peek().text;
        ++pos_;
        auto expr = node(Expr::Kind::Call, name);
        if (!accept_op("(")) {
            if (name != "length") {
                fail();
            }
            return expr;  // length without brackets is length($0)
        }
        if (!at_op(")")) {
            expr->args.push_back(expression());
            while (accept_op(",")) {
                skip_newlines();
                expr->args.push_back(expression());
            }
        }
        expect_op(")");
        return expr;
    }

    // NOLINTEND(misc-no-recursion)

    std::vector<Token> tokens_;
    std::size_t pos_ = 0;
    std::size_t depth_ = 0;
    std::size_t nodes_ = 0;
    std::size_t lines_ = 1;
    bool no_greater_ = false;
    /// Where the statement being parsed sits, for the refusals mawk
    /// makes before running anything: break and continue need a
    /// loop, next and nextfile need a main rule. A program refused
    /// here prints nothing and never reaches END, even when the
    /// misplaced statement is on a path no run would take.
    bool in_main_rule_ = true;
    std::size_t loop_depth_ = 0;
};

// --- values -------------------------------------------------------------------

/// An awk value: a number, a string, or a string from input that also looks
/// like a number (strnum), which compares as a number.
struct Value {
    enum class Type : std::uint8_t { Number, String, StrNum };
    Type type = Type::StrNum;  ///< uninitialised compares as both "" and 0
    double number = 0;
    std::string text;
};

bool looks_numeric(std::string_view text) {
    std::size_t i = 0;
    while (i < text.size() && std::isspace(static_cast<unsigned char>(text[i])) != 0) {
        ++i;
    }
    if (i == text.size()) {
        return false;
    }
    const std::string copy(text.substr(i));
    char* end = nullptr;
    (void)std::strtod(copy.c_str(), &end);
    if (end == copy.c_str()) {
        return false;
    }
    std::string_view rest(end);
    while (!rest.empty() && std::isspace(static_cast<unsigned char>(rest.front())) != 0) {
        rest.remove_prefix(1);
    }
    return rest.empty() && copy.find_first_of("xXnN") == std::string::npos;
}

Value number_value(double number) {
    Value value;
    value.type = Value::Type::Number;
    value.number = number;
    return value;
}

Value string_value(std::string text) {
    Value value;
    value.type = Value::Type::String;
    value.text = std::move(text);
    return value;
}

Value input_value(std::string text) {
    if (!looks_numeric(text)) {
        return string_value(std::move(text));
    }
    Value value;
    value.type = Value::Type::StrNum;
    value.number = std::strtod(text.c_str(), nullptr);
    value.text = std::move(text);
    return value;
}

/// A number at full precision in its shortest exact form, for printf.
std::string exact_number(double number) {
    std::array<char, 64> buffer{};
    const auto written = std::to_chars(buffer.data(), std::next(buffer.data(), 64), number);
    return {buffer.data(), static_cast<std::size_t>(std::distance(buffer.data(), written.ptr))};
}

/// The conversion letters of a printf format, in order; * counts as one
/// that takes a number.
std::vector<char> conversions(std::string_view format) {
    std::vector<char> letters;
    for (std::size_t i = 0; i < format.size(); ++i) {
        if (format[i] != '%') {
            continue;
        }
        if (i + 1 < format.size() && format[i + 1] == '%') {
            ++i;
            continue;
        }
        for (++i; i < format.size(); ++i) {
            const char c = format[i];
            if (c == '*') {
                letters.push_back('d');
            } else if (std::isalpha(static_cast<unsigned char>(c)) != 0 &&
                       std::string_view("hlLjzt").find(c) == std::string_view::npos) {
                letters.push_back(c);
                break;
            }
        }
    }
    return letters;
}

std::string format_number(double number) {
    if (std::isfinite(number) && number == std::floor(number) &&
        std::fabs(number) < 1.8446744073709552e19) {
        // mawk prints an integral value as an integer while it fits 64 bits.
        std::array<char, 32> digits{};
        const auto written = std::to_chars(
            digits.data(), std::next(digits.data(), 32), number, std::chars_format::fixed, 0);
        return {digits.data(), static_cast<std::size_t>(std::distance(digits.data(), written.ptr))};
    }
    if (std::isnan(number)) {
        return "nan";
    }
    if (std::isinf(number)) {
        return number < 0 ? "-inf" : "inf";
    }
    // OFMT is %.6g. The number goes in at full precision, written in its
    // shortest exact form, so the rounding is printf's and nothing else's.
    std::array<char, 64> buffer{};
    const auto written = std::to_chars(buffer.data(), std::next(buffer.data(), 64), number);
    const std::string exact(buffer.data(),
                            static_cast<std::size_t>(std::distance(buffer.data(), written.ptr)));
    return format_printf("%.6g", {exact}, nullptr, 64).text;
}

double to_number(const Value& value) {
    if (value.type == Value::Type::String) {
        return std::strtod(value.text.c_str(), nullptr);
    }
    return value.number;
}

std::string to_text(const Value& value) {
    if (value.type == Value::Type::Number) {
        return format_number(value.number);
    }
    return value.text;
}

bool truthy(const Value& value) {
    if (value.type == Value::Type::Number) {
        return value.number != 0;
    }
    if (value.type == Value::Type::StrNum && !value.text.empty()) {
        return value.number != 0;
    }
    return !value.text.empty();
}

// --- evaluation ---------------------------------------------------------------

class Machine {
public:
    Machine(std::vector<Rule> rules, std::string& out, const ShellContext& context)
        : rules_(std::move(rules)), out_(&out), context_(&context) {
        variables_["FS"] = string_value(" ");
        variables_["OFS"] = string_value(" ");
        variables_["ORS"] = string_value("\n");
        variables_["SUBSEP"] = string_value("\x1c");
        variables_["NR"] = number_value(0);
        variables_["NF"] = number_value(0);
        variables_["FNR"] = number_value(0);
    }

    void set(const std::string& name, std::string value) {
        variables_[name] = input_value(std::move(value));
    }

    /// What print > file wrote, for the interpreter to apply with its
    /// permission check: path, content, and whether the first write appended.
    [[nodiscard]] std::vector<CommandOutcome::FileWrite> files() const {
        std::vector<CommandOutcome::FileWrite> writes;
        writes.reserve(files_.size());
        for (const auto& [path, file] : files_) {
            writes.push_back({path, file.content, file.append, {}});
        }
        return writes;
    }

    /// One operand: an input, or a VAR=value assignment that takes
    /// effect before the operand after it, as awk orders them.
    struct Operand {
        std::optional<TextSource> source;
        std::string name;
        std::string value;
    };

    int run(const std::vector<TextSource>& sources) {
        std::vector<Operand> operands;
        operands.reserve(sources.size());
        for (const auto& source : sources) {
            operands.push_back({source, {}, {}});
        }
        return run(operands);
    }

    /// Run BEGIN, every operand, then END. Returns the exit status.
    int run(const std::vector<Operand>& operands) {
        try {
            run_rules(Rule::Kind::Begin);
            if (has_main_rules()) {
                for (const auto& operand : operands) {
                    if (operand.source) {
                        process(*operand.source);
                    } else {
                        set(operand.name, operand.value);
                    }
                }
            }
        } catch (const ExitSignal& exit) {
            status_ = exit.status;
        } catch (const BreakSignal&) {
            throw AwkError{"line 1: break statement outside of loop"};
        } catch (const ContinueSignal&) {
            throw AwkError{"line 1: continue statement outside of loop"};
        } catch (const NextSignal&) {
            throw AwkError{"line 1: improper use of next"};
        } catch (const NextFileSignal&) {
            throw AwkError{"line 1: improper use of nextfile"};
        }
        // exit in BEGIN or in a rule still runs END; exit in END stops it.
        try {
            run_rules(Rule::Kind::End);
        } catch (const ExitSignal& exit) {
            status_ = exit.status;
        } catch (const BreakSignal&) {
            // The 18 December 2026 fuzz nightly crash: END {break}
            // threw out of the machine and aborted the daemon. mawk
            // refuses the program; so does this, as an error the
            // caller reports, never as an escaping signal.
            throw AwkError{"line 1: break statement outside of loop"};
        } catch (const ContinueSignal&) {
            throw AwkError{"line 1: continue statement outside of loop"};
        } catch (const NextSignal&) {
            throw AwkError{"line 1: improper use of next"};
        } catch (const NextFileSignal&) {
            throw AwkError{"line 1: improper use of nextfile"};
        }
        return status_;
    }

private:
    [[nodiscard]] bool has_main_rules() const {
        return std::any_of(rules_.begin(), rules_.end(), [](const Rule& rule) {
            return rule.kind != Rule::Kind::Begin;
        });
    }

    void charge(std::size_t units = 1) {
        work_ += units;
        if (work_ > limits::kMaxShellWork || out_->size() > limits::kMaxPipeBytes) {
            throw ExitSignal{status_};
        }
    }

    void run_rules(Rule::Kind kind) {
        for (auto& rule : rules_) {
            if (rule.kind == kind) {
                execute(*rule.action);
            }
        }
    }

    void process(const TextSource& source) {
        variables_["FNR"] = number_value(0);
        variables_["FILENAME"] = string_value(source.name);
        for (const auto line : split_lines(source.text)) {
            charge();
            set_record(std::string(line));
            variables_["NR"] = number_value(to_number(variables_["NR"]) + 1);
            variables_["FNR"] = number_value(to_number(variables_["FNR"]) + 1);
            try {
                for (auto& rule : rules_) {
                    apply(rule);
                }
            } catch (const NextSignal&) {  // NOLINT(bugprone-empty-catch)
                // next: on to the following record
            } catch (const NextFileSignal&) {
                // nextfile: the rest of this file is skipped
                return;
            }
        }
    }

    bool rule_selects(Rule& rule) {
        switch (rule.kind) {
            case Rule::Kind::Always:
                return true;
            case Rule::Kind::Pattern:
                return truthy(evaluate(*rule.pattern));
            case Rule::Kind::Range:
                if (!rule.in_range && truthy(evaluate(*rule.pattern))) {
                    rule.in_range = true;
                }
                if (rule.in_range) {
                    if (truthy(evaluate(*rule.end_pattern))) {
                        rule.in_range = false;
                    }
                    return true;
                }
                return false;
            default:
                return false;
        }
    }

    void apply(Rule& rule) {
        if (!rule_selects(rule)) {
            return;
        }
        if (rule.action) {
            execute(*rule.action);
        } else {
            *out_ += record_ + to_text(variables_["ORS"]);
        }
    }

    // --- records and fields ---------------------------------------------------

    void set_record(std::string record) {
        record_ = std::move(record);
        split_record();
    }

    void split_record() {
        fields_.clear();
        const std::string separator = to_text(variables_["FS"]);
        if (separator == " ") {
            std::size_t at = 0;
            while (at < record_.size()) {
                while (at < record_.size() &&
                       std::isspace(static_cast<unsigned char>(record_[at])) != 0) {
                    ++at;
                }
                if (at >= record_.size()) {
                    break;
                }
                const auto end = record_.find_first_of(" \t\n", at);
                fields_.push_back(record_.substr(at, end - at));
                at = end == std::string::npos ? record_.size() : end;
            }
        } else if (!record_.empty()) {
            split_with(record_, separator, fields_);
        }
        variables_["NF"] = number_value(static_cast<double>(fields_.size()));
    }

    /// Split on a separator of one character, or on a regular expression.
    void split_with(const std::string& text,
                    const std::string& separator,
                    std::vector<std::string>& out) {
        if (separator.size() == 1 && separator != " ") {
            std::size_t start = 0;
            while (true) {
                const auto end = text.find(separator[0], start);
                out.push_back(text.substr(start, end - start));
                if (end == std::string::npos) {
                    break;
                }
                start = end + 1;
            }
            return;
        }
        const Regex& regex = compiled(separator);
        std::size_t start = 0;
        while (start <= text.size()) {
            const auto match = regex.search(text, start, budget());
            if (!match || match->end() == match->begin()) {
                out.push_back(text.substr(start));
                break;
            }
            out.push_back(text.substr(start, match->begin() - start));
            start = match->end();
        }
    }

    void rebuild_record() {
        const std::string separator = to_text(variables_["OFS"]);
        std::string record;
        for (std::size_t i = 0; i < fields_.size(); ++i) {
            if (i > 0) {
                record += separator;
            }
            record += fields_[i];
            if (record.size() > limits::kMaxExpandedWord) {
                throw AwkError{"record too long"};
            }
        }
        record_ = std::move(record);
    }

    [[nodiscard]] Value field(std::size_t index) const {
        if (index == 0) {
            return input_value(record_);
        }
        if (index > fields_.size()) {
            return string_value("");
        }
        return input_value(fields_[index - 1]);
    }

    void set_field(std::size_t index, std::string value) {
        if (index == 0) {
            set_record(std::move(value));
            return;
        }
        if (index > 10000) {
            throw AwkError{"field index too large"};
        }
        if (index > fields_.size()) {
            fields_.resize(index);
        }
        fields_[index - 1] = std::move(value);
        variables_["NF"] = number_value(static_cast<double>(fields_.size()));
        rebuild_record();
    }

    // --- regular expressions ----------------------------------------------------

    Charge budget() {
        return [this](std::size_t units) {
            work_ += units;
            return work_ <= limits::kMaxShellWork;
        };
    }

    const Regex& compiled(const std::string& pattern) {
        auto found = regexes_.find(pattern);
        if (found == regexes_.end()) {
            if (regexes_.size() >= kMaxRegexCache) {
                regexes_.clear();
            }
            try {
                found =
                    regexes_
                        .emplace(pattern, std::make_shared<Regex>(pattern, Regex::Flavor::Extended))
                        .first;
            } catch (const RegexError& error) {
                throw AwkError{std::string("regular expression compile failed (") + error.what() +
                               ")\n" + pattern};
            }
        }
        return *found->second;
    }

    bool regex_matches(const std::string& text, const std::string& pattern) {
        return compiled(pattern).search(text, 0, budget()).has_value();
    }

    /// The pattern a ~ or a sub() operand stands for: a /regex/ literal as
    /// itself, anything else by its string value.
    // NOLINTNEXTLINE(misc-no-recursion): bounded by the tree depth
    std::string pattern_of(const Expr& expr) {
        if (expr.kind == Expr::Kind::Regex) {
            return expr.text;
        }
        return to_text(evaluate(expr));
    }

    // --- statements --------------------------------------------------------------

    // NOLINTBEGIN(misc-no-recursion): bounded by the tree depth, itself
    // bounded by the parser's kMaxDepth
    void execute(const Stmt& stmt) {
        charge();
        switch (stmt.kind) {
            case Stmt::Kind::Block:
                for (const auto& inner : stmt.body) {
                    execute(*inner);
                }
                return;
            case Stmt::Kind::Expression:
                (void)evaluate(*stmt.exprs.front());
                return;
            case Stmt::Kind::Print:
                print(stmt);
                return;
            case Stmt::Kind::Printf:
                print_formatted(stmt);
                return;
            case Stmt::Kind::If:
                if (truthy(evaluate(*stmt.exprs.front()))) {
                    execute(*stmt.body.front());
                } else if (stmt.body.size() > 1) {
                    execute(*stmt.body[1]);
                }
                return;
            default:
                execute_control(stmt);
        }
    }

    void execute_control(const Stmt& stmt) {
        switch (stmt.kind) {
            case Stmt::Kind::While:
            case Stmt::Kind::Do:
            case Stmt::Kind::For:
            case Stmt::Kind::ForIn:
                loop(stmt);
                return;
            case Stmt::Kind::Next:
                throw NextSignal{};
            case Stmt::Kind::NextFile:
                throw NextFileSignal{};
            case Stmt::Kind::Exit:
                throw ExitSignal{stmt.exprs.empty()
                                     ? status_
                                     : static_cast<int>(to_number(evaluate(*stmt.exprs.front())))};
            case Stmt::Kind::Break:
                throw BreakSignal{};
            case Stmt::Kind::Continue:
                throw ContinueSignal{};
            case Stmt::Kind::Delete:
                if (stmt.exprs.empty()) {
                    arrays_.erase(stmt.name);
                } else {
                    arrays_[stmt.name].erase(to_text(evaluate(*stmt.exprs.front())));
                }
                return;
            default:
                return;  // getline: there is no further input to read
        }
    }

    /// One pass of a loop body. Returns false on break.
    bool body(const Stmt& stmt) {
        try {
            execute(*stmt.body.front());
        } catch (const BreakSignal&) {
            return false;
        } catch (const ContinueSignal&) {  // NOLINT(bugprone-empty-catch)
        }
        return true;
    }

    void loop(const Stmt& stmt) {
        if (stmt.kind == Stmt::Kind::ForIn) {
            std::vector<std::string> keys;
            for (const auto& [key, value] : arrays_[stmt.array]) {
                keys.push_back(key);
            }
            for (const auto& key : keys) {
                charge();
                assign_variable(stmt.name, string_value(key));
                if (!body(stmt)) {
                    return;
                }
            }
            return;
        }
        if (stmt.kind == Stmt::Kind::Do) {
            while (true) {
                charge();
                if (!body(stmt) || !truthy(evaluate(*stmt.exprs.front()))) {
                    return;
                }
            }
        }
        if (stmt.kind == Stmt::Kind::For && stmt.exprs[0]) {
            (void)evaluate(*stmt.exprs[0]);
        }
        const Expr* condition =
            stmt.kind == Stmt::Kind::For ? stmt.exprs[1].get() : stmt.exprs.front().get();
        while (condition == nullptr || truthy(evaluate(*condition))) {
            charge();
            if (!body(stmt)) {
                return;
            }
            if (stmt.kind == Stmt::Kind::For && stmt.exprs[2]) {
                (void)evaluate(*stmt.exprs[2]);
            }
        }
    }

    /// Where a print goes: standard output, a file buffer, or nowhere for
    /// print | "command", which runs nothing.
    std::string* sink(const Stmt& stmt) {
        if (!stmt.target) {
            return out_;
        }
        const std::string target = to_text(evaluate(*stmt.target));
        if (stmt.name == "|") {
            discard_.clear();
            return &discard_;
        }
        if (target == "/dev/stdout" || target == "-") {
            return out_;
        }
        const std::string path = context_->resolve(target);
        auto found = files_.find(path);
        if (found == files_.end()) {
            if (files_.size() >= kMaxOutputFiles) {
                throw AwkError{"too many output files"};
            }
            found = files_.emplace(path, OutputFile{{}, stmt.name == ">>"}).first;
        }
        return &found->second.content;
    }

    static void emit(std::string* destination, const std::string& text) {
        if (destination->size() + text.size() > limits::kMaxPipeBytes) {
            destination->append(text.substr(
                0, limits::kMaxPipeBytes - std::min(limits::kMaxPipeBytes, destination->size())));
            return;
        }
        *destination += text;
    }

    void print(const Stmt& stmt) {
        std::string line;
        if (stmt.exprs.empty()) {
            line = record_;
        }
        const std::string separator = to_text(variables_["OFS"]);
        for (std::size_t i = 0; i < stmt.exprs.size(); ++i) {
            if (i > 0) {
                line += separator;
            }
            line += to_text(evaluate(*stmt.exprs[i]));
        }
        line += to_text(variables_["ORS"]);
        emit(sink(stmt), line);
    }

    std::string sprintf_of(const std::vector<ExprPtr>& args) {
        if (args.empty()) {
            return {};
        }
        const std::string decoded =
            decode_escapes(to_text(evaluate(*args.front())), EscapeStyle::Printf).text;
        const std::vector<char> letters = conversions(decoded);
        std::vector<std::string> values;
        for (std::size_t i = 1; i < args.size(); ++i) {
            const Value value = evaluate(*args[i]);
            const char letter = letters.empty() ? 's' : letters[(i - 1) % letters.size()];
            if (value.type != Value::Type::String && letter == 'c') {
                // %c of a number is the character with that code.
                values.emplace_back(1,
                                    static_cast<char>(static_cast<int>(to_number(value)) & 0xFF));
            } else if (value.type != Value::Type::String && letter != 's') {
                values.push_back(exact_number(to_number(value)));
            } else {
                values.push_back(to_text(value));
            }
        }
        return format_printf(decoded, values, budget(), limits::kMaxPipeBytes).text;
    }

    void print_formatted(const Stmt& stmt) {
        emit(sink(stmt), sprintf_of(stmt.exprs));
    }

    /// getline: from a command it runs nothing and reads end of file; from a
    /// file it reads the fake filesystem; plain getline has no further
    /// input here and reads end of file.
    Value getline(const Expr& expr) {
        const Expr* target = expr.args[0].get();
        if (expr.text == "|") {
            (void)evaluate(*expr.args[1]);
            return number_value(0);
        }
        if (expr.text != "<") {
            return number_value(0);
        }
        const std::string name = to_text(evaluate(*expr.args[1]));
        const VfsNode* node = context_->vfs.find(context_->resolve(name));
        if (node == nullptr || node->is_directory ||
            !may_read(*context_,
                      context_->vfs.canonical(context_->resolve(name), true).value_or(name))) {
            return number_value(-1);
        }
        std::size_t& cursor = cursors_[name];
        if (cursor >= node->content.size()) {
            return number_value(0);
        }
        const auto end = node->content.find('\n', cursor);
        std::string line = node->content.substr(cursor, end - cursor);
        cursor = end == std::string::npos ? node->content.size() : end + 1;
        if (target != nullptr) {
            (void)assign(*target, input_value(std::move(line)));
        } else {
            set_record(std::move(line));
        }
        return number_value(1);
    }

    // --- expressions ----------------------------------------------------------------

    /// Put `value` in `slot`, keeping the bytes all variables and arrays
    /// hold within kMaxAwkBytes: a loop of assignments of large strings
    /// replaces, it does not accumulate, but many large values are refused.
    void store(Value& slot, const Value& value, std::size_t key_bytes = 0) {
        const std::size_t old_size =
            slot.text.size() +
            (slot.type == Value::Type::StrNum && slot.text.empty() ? 0 : key_bytes);
        const std::size_t new_size = value.text.size() + key_bytes;
        if (value.text.size() > limits::kMaxExpandedWord ||
            stored_ - std::min(stored_, old_size) + new_size > limits::kMaxAwkBytes) {
            throw AwkError{"out of memory"};
        }
        stored_ = stored_ - std::min(stored_, old_size) + new_size;
        slot = value;
    }

    void assign_variable(const std::string& name, const Value& value) {
        if (name == "NF") {
            fields_.resize(std::min<std::size_t>(
                static_cast<std::size_t>(std::max(0.0, to_number(value))), 10000));
            rebuild_record();
        }
        store(variables_[name], value);
    }

    Value assign(const Expr& target, Value value) {
        switch (target.kind) {
            case Expr::Kind::Variable:
                assign_variable(target.text, value);
                break;
            case Expr::Kind::Field:
                set_field(static_cast<std::size_t>(
                              std::max(0.0, to_number(evaluate(*target.args.front())))),
                          to_text(value));
                break;
            case Expr::Kind::Element: {
                auto& array = arrays_[target.text];
                const std::string key = to_text(evaluate(*target.args.front()));
                if (!array.contains(key) && array.size() >= kMaxArrayEntries) {
                    throw AwkError{"array too large"};
                }
                store(array[key], value, key.size());
                break;
            }
            default:
                break;
        }
        return value;
    }

    Value lookup(const Expr& expr) {
        switch (expr.kind) {
            case Expr::Kind::Variable: {
                const auto found = variables_.find(expr.text);
                return found == variables_.end() ? Value() : found->second;
            }
            case Expr::Kind::Field:
                return field(static_cast<std::size_t>(
                    std::max(0.0, to_number(evaluate(*expr.args.front())))));
            case Expr::Kind::Element: {
                auto& array = arrays_[expr.text];
                const std::string key = to_text(evaluate(*expr.args.front()));
                const auto found = array.find(key);
                if (found != array.end()) {
                    return found->second;
                }
                if (array.size() < kMaxArrayEntries) {
                    array[key] = Value();  // a reference creates the element
                }
                return {};
            }
            default:
                return evaluate(expr);
        }
    }

    Value evaluate(const Expr& expr) {
        charge();
        // A chain of 2000 concatenations is a tree 2000 deep; the walk is
        // bounded so the stack is.
        const util::ScopedCounter nesting(eval_depth_);
        if (eval_depth_ > kMaxEvalDepth) {
            throw AwkError{"expression nested too deeply"};
        }
        switch (expr.kind) {
            case Expr::Kind::Number:
                return number_value(expr.number);
            case Expr::Kind::String:
                return string_value(expr.text);
            case Expr::Kind::Regex:
                return number_value(regex_matches(record_, expr.text) ? 1 : 0);
            case Expr::Kind::Variable:
            case Expr::Kind::Field:
            case Expr::Kind::Element:
                return lookup(expr);
            case Expr::Kind::Group:
                return evaluate(*expr.args.front());
            case Expr::Kind::Assign:
                return evaluate_assignment(expr);
            case Expr::Kind::Ternary:
                return truthy(evaluate(*expr.args[0])) ? evaluate(*expr.args[1])
                                                       : evaluate(*expr.args[2]);
            default:
                return evaluate_operator(expr);
        }
    }

    Value evaluate_operator(const Expr& expr) {
        switch (expr.kind) {
            case Expr::Kind::Unary: {
                const Value operand = evaluate(*expr.args.front());
                if (expr.text == "!") {
                    return number_value(truthy(operand) ? 0 : 1);
                }
                return number_value(expr.text == "-" ? -to_number(operand) : to_number(operand));
            }
            case Expr::Kind::Logical: {
                const bool left = truthy(evaluate(*expr.args[0]));
                if (expr.text == "&&") {
                    return number_value(left && truthy(evaluate(*expr.args[1])) ? 1 : 0);
                }
                return number_value(left || truthy(evaluate(*expr.args[1])) ? 1 : 0);
            }
            case Expr::Kind::Match: {
                const bool matched =
                    regex_matches(to_text(evaluate(*expr.args[0])), pattern_of(*expr.args[1]));
                return number_value(matched == (expr.text == "~") ? 1 : 0);
            }
            case Expr::Kind::In:
                return number_value(
                    arrays_[expr.text].contains(to_text(evaluate(*expr.args.front()))) ? 1 : 0);
            case Expr::Kind::IncDec:
                return increment(expr);
            case Expr::Kind::Call:
                return call(expr);
            case Expr::Kind::Getline:
                return getline(expr);
            default:
                return evaluate_binary(expr);
        }
    }

    Value evaluate_assignment(const Expr& expr) {
        const Expr& target = *expr.args[0];
        Value value = evaluate(*expr.args[1]);
        if (expr.text != "=") {
            value = arithmetic(expr.text.substr(0, 1), to_number(lookup(target)), to_number(value));
        }
        return assign(target, value);
    }

    Value increment(const Expr& expr) {
        const Expr& target = *expr.args.front();
        const double before = to_number(lookup(target));
        const double after = expr.text == "++" ? before + 1 : before - 1;
        (void)assign(target, number_value(after));
        return number_value(expr.prefix ? after : before);
    }

    static Value arithmetic(std::string_view op, double a, double b) {
        if (op == "+") {
            return number_value(a + b);
        }
        if (op == "-") {
            return number_value(a - b);
        }
        if (op == "*") {
            return number_value(a * b);
        }
        if (op == "^") {
            return number_value(std::pow(a, b));
        }
        if (b == 0) {
            throw AwkError{op == "/" ? "division by zero" : "division by zero in %"};
        }
        return number_value(op == "/" ? a / b : std::fmod(a, b));
    }

    static Value compare(std::string_view op, const Value& left, const Value& right) {
        int order = 0;
        const bool numeric = left.type != Value::Type::String && right.type != Value::Type::String;
        if (numeric) {
            const double a = to_number(left);
            const double b = to_number(right);
            order = static_cast<int>(a > b) - static_cast<int>(a < b);
        } else {
            order = to_text(left).compare(to_text(right));
        }
        bool result = false;
        if (op == "<") {
            result = order < 0;
        } else if (op == "<=") {
            result = order <= 0;
        } else if (op == "==") {
            result = order == 0;
        } else if (op == "!=") {
            result = order != 0;
        } else if (op == ">=") {
            result = order >= 0;
        } else {
            result = order > 0;
        }
        return number_value(result ? 1 : 0);
    }

    Value evaluate_binary(const Expr& expr) {
        const Value left = evaluate(*expr.args[0]);
        const Value right = evaluate(*expr.args[1]);
        const std::string& op = expr.text;
        if (op == " ") {
            std::string joined = to_text(left) + to_text(right);
            if (joined.size() > limits::kMaxExpandedWord) {
                throw AwkError{"string too long"};
            }
            return string_value(std::move(joined));
        }
        if (op == "SUBSEP") {
            return string_value(to_text(left) + to_text(variables_["SUBSEP"]) + to_text(right));
        }
        if (op == "<" || op == "<=" || op == "==" || op == "!=" || op == ">=" || op == ">") {
            return compare(op, left, right);
        }
        return arithmetic(op, to_number(left), to_number(right));
    }

    // --- built-in functions ------------------------------------------------------

    std::string argument_text(const Expr& expr, std::size_t index) {
        return index < expr.args.size() ? to_text(evaluate(*expr.args[index])) : std::string();
    }

    double argument_number(const Expr& expr, std::size_t index) {
        return index < expr.args.size() ? to_number(evaluate(*expr.args[index])) : 0;
    }

    Value call(const Expr& expr) {
        const std::string& name = expr.text;
        if (name == "length" && expr.args.size() == 1 &&
            expr.args[0]->kind == Expr::Kind::Variable && arrays_.contains(expr.args[0]->text)) {
            return number_value(static_cast<double>(arrays_[expr.args[0]->text].size()));
        }
        if (name == "length") {
            return number_value(static_cast<double>(
                expr.args.empty() ? record_.size() : argument_text(expr, 0).size()));
        }
        if (name == "substr") {
            return string_value(substring(expr));
        }
        if (name == "index") {
            const auto found = argument_text(expr, 0).find(argument_text(expr, 1));
            return number_value(found == std::string::npos ? 0 : static_cast<double>(found + 1));
        }
        if (name == "tolower" || name == "toupper") {
            std::string text = argument_text(expr, 0);
            for (char& c : text) {
                const auto byte = static_cast<unsigned char>(c);
                c = static_cast<char>(name == "tolower" ? std::tolower(byte) : std::toupper(byte));
            }
            return string_value(std::move(text));
        }
        if (name == "sprintf") {
            return string_value(sprintf_of(expr.args));
        }
        if (name == "split") {
            return split_call(expr);
        }
        if (name == "sub" || name == "gsub") {
            return substitute(expr, name == "gsub");
        }
        if (name == "match") {
            return match_call(expr);
        }
        return math_call(expr);
    }

    Value math_call(const Expr& expr) {
        const std::string& name = expr.text;
        const double x = argument_number(expr, 0);
        if (name == "int") {
            return number_value(std::trunc(x));
        }
        if (name == "sqrt") {
            return number_value(std::sqrt(x));
        }
        if (name == "exp") {
            return number_value(std::exp(x));
        }
        if (name == "log") {
            return number_value(std::log(x));
        }
        if (name == "sin") {
            return number_value(std::sin(x));
        }
        if (name == "cos") {
            return number_value(std::cos(x));
        }
        if (name == "atan2") {
            return number_value(std::atan2(x, argument_number(expr, 1)));
        }
        if (name == "rand") {
            seed_ = seed_ * 1103515245U + 12345U;
            return number_value(static_cast<double>((seed_ >> 16U) & 0x7FFFU) / 32768.0);
        }
        if (name == "srand") {
            const auto previous = static_cast<double>(seed_);
            seed_ = static_cast<std::uint32_t>(x);
            return number_value(previous);
        }
        // system(), close() and fflush(): nothing runs. Evaluate the
        // arguments for their side effects and report success.
        for (const auto& argument : expr.args) {
            (void)evaluate(*argument);
        }
        return number_value(0);
    }

    std::string substring(const Expr& expr) {
        const std::string text = argument_text(expr, 0);
        const double start = std::round(argument_number(expr, 1));
        const double length = expr.args.size() > 2 ? std::round(argument_number(expr, 2)) : 1e18;
        // mawk moves a start below 1 up to 1 and keeps the length:
        // substr("hello", 0, 2) is "he" there, unlike gawk.
        const double first = std::max(start, 1.0);
        if (length <= 0 || first > static_cast<double>(text.size())) {
            return {};
        }
        const auto offset = static_cast<std::size_t>(first - 1);
        const auto count =
            static_cast<std::size_t>(std::min(length, static_cast<double>(text.size())));
        return text.substr(offset, count);
    }

    Value split_call(const Expr& expr) {
        if (expr.args.size() < 2 || expr.args[1]->kind != Expr::Kind::Variable) {
            throw AwkError{"split: second argument must be an array"};
        }
        const std::string text = argument_text(expr, 0);
        const std::string separator =
            expr.args.size() > 2 ? pattern_of(*expr.args[2]) : to_text(variables_["FS"]);
        std::vector<std::string> pieces;
        if (separator == " ") {
            std::size_t at = 0;
            while (at < text.size()) {
                at = text.find_first_not_of(" \t\n", at);
                if (at == std::string::npos) {
                    break;
                }
                const auto end = text.find_first_of(" \t\n", at);
                pieces.push_back(text.substr(at, end - at));
                at = end == std::string::npos ? text.size() : end;
            }
        } else if (!text.empty()) {
            split_with(text, separator, pieces);
        }
        auto& array = arrays_[expr.args[1]->text];
        array.clear();
        for (std::size_t i = 0; i < pieces.size() && i < kMaxArrayEntries; ++i) {
            array[std::to_string(i + 1)] = input_value(pieces[i]);
        }
        return number_value(static_cast<double>(pieces.size()));
    }

    /// The replacement of sub and gsub: & is the matched text and \\& a
    /// literal ampersand. Stops once the result passes the word limit.
    static void append_replacement(std::string& result,
                                   const std::string& replacement,
                                   std::string_view matched) {
        for (std::size_t i = 0; i < replacement.size() && result.size() <= limits::kMaxExpandedWord;
             ++i) {
            if (replacement[i] == '\\' && i + 1 < replacement.size() && replacement[i + 1] == '&') {
                result.push_back('&');
                ++i;
            } else if (replacement[i] == '&') {
                result += matched;
            } else {
                result.push_back(replacement[i]);
            }
        }
    }

    Value substitute(const Expr& expr, bool global) {
        if (expr.args.size() < 2) {
            throw AwkError{"sub: not enough arguments"};
        }
        const Regex& regex = compiled(pattern_of(*expr.args[0]));
        const std::string replacement = argument_text(expr, 1);
        const bool on_record = expr.args.size() < 3;
        std::string text = on_record ? record_ : to_text(lookup(*expr.args[2]));
        std::string result;
        std::size_t at = 0;
        std::size_t copied = 0;
        std::size_t count = 0;
        auto previous_end = static_cast<std::size_t>(-1);
        while (at <= text.size()) {
            const auto found = regex.search(text, at, budget());
            if (!found) {
                break;
            }
            const RegexMatch* match = &found.value();
            if (match->begin() == match->end() && match->begin() == previous_end) {
                // An empty match where the last one ended is skipped, as in
                // sed: the character after it is copied and the search goes on.
                if (match->end() < text.size()) {
                    result += text.substr(copied, match->end() + 1 - copied);
                    copied = match->end() + 1;
                }
                at = match->end() + 1;
                continue;
            }
            previous_end = match->end();
            if (result.size() > limits::kMaxExpandedWord) {
                throw AwkError{"string too long"};
            }
            result += text.substr(copied, match->begin() - copied);
            append_replacement(
                result,
                replacement,
                std::string_view(text).substr(match->begin(), match->end() - match->begin()));
            copied = match->end();
            ++count;
            if (!global) {
                break;
            }
            at = match->end() == match->begin() ? match->end() + 1 : match->end();
            if (match->end() == match->begin() && match->end() < text.size()) {
                result.push_back(text[match->end()]);
                copied = match->end() + 1;
            }
        }
        if (count == 0) {
            return number_value(0);
        }
        result += text.substr(std::min(copied, text.size()));
        if (on_record) {
            set_record(std::move(result));
        } else {
            (void)assign(*expr.args[2], string_value(std::move(result)));
        }
        return number_value(static_cast<double>(count));
    }

    Value match_call(const Expr& expr) {
        const std::string text = argument_text(expr, 0);
        const auto match = expr.args.size() > 1
                               ? compiled(pattern_of(*expr.args[1])).search(text, 0, budget())
                               : std::nullopt;
        double start = 0;
        double length = -1;
        if (match.has_value()) {
            const RegexMatch& found = match.value();
            start = static_cast<double>(found.begin() + 1);
            length = static_cast<double>(found.end() - found.begin());
        }
        variables_["RSTART"] = number_value(start);
        variables_["RLENGTH"] = number_value(length);
        return number_value(start);
    }

    // NOLINTEND(misc-no-recursion)

    std::vector<Rule> rules_;
    std::string* out_;
    std::map<std::string, Value, std::less<>> variables_;
    std::map<std::string, std::map<std::string, Value>, std::less<>> arrays_;
    std::map<std::string, std::shared_ptr<Regex>, std::less<>> regexes_;
    std::string record_;
    std::vector<std::string> fields_;
    std::size_t work_ = 0;
    std::uint32_t seed_ = 1;
    int status_ = 0;
    const ShellContext* context_;

    struct OutputFile {
        std::string content;
        bool append = false;
    };

    std::map<std::string, OutputFile, std::less<>> files_;
    std::map<std::string, std::size_t, std::less<>> cursors_;
    std::string discard_;
    std::size_t stored_ = 0;
    std::size_t eval_depth_ = 0;
};

struct AwkOptions {
    std::string program;
    bool have_program = false;
    std::string separator;
    std::vector<std::pair<std::string, std::string>> assignments;
    std::vector<std::string> files;
};

std::optional<std::string> parse_awk_options(const std::vector<std::string>& argv,
                                             AwkOptions& options) {
    for (std::size_t i = 1; i < argv.size(); ++i) {
        const std::string& word = argv[i];
        if (word == "-F" && i + 1 < argv.size()) {
            options.separator = argv[++i];
        } else if (word.starts_with("-F") && word.size() > 2) {
            options.separator = word.substr(2);
        } else if (word == "-v" && i + 1 < argv.size()) {
            const std::string& assignment = argv[++i];
            const auto equals = assignment.find('=');
            if (equals == std::string::npos) {
                return "improper assignment: -v " + assignment;
            }
            options.assignments.emplace_back(assignment.substr(0, equals),
                                             assignment.substr(equals + 1));
        } else if (word == "-f") {
            return "-f progfile is not supported";
        } else if (word == "--") {
            continue;
        } else if (!options.have_program) {
            options.program = word;
            options.have_program = true;
        } else {
            options.files.push_back(word);
        }
    }
    if (!options.have_program) {
        return "usage: awk [-F value] [-v var=value] [--] 'program text' [file ...]";
    }
    return std::nullopt;
}

}  // namespace

CommandOutcome cmd_awk(ShellContext& context, const std::vector<std::string>& argv) {
    CommandOutcome outcome;
    AwkOptions options;
    if (const auto problem = parse_awk_options(argv, options)) {
        outcome.error = "awk: " + *problem + "\n";
        outcome.status = 2;
        return outcome;
    }
    std::vector<Rule> rules;
    try {
        rules = Parser(Lexer(options.program).run()).program();
    } catch (const AwkError& error) {
        outcome.error = "awk: " + error.message + "\n";
        outcome.status = 2;
        return outcome;
    }

    // VAR=value operands assign between files, in order; only the
    // rest are inputs. With no input operand at all, stdin is read
    // (after any assignments), as awk does.
    std::vector<Machine::Operand> operands;
    bool any_input = false;
    // One bound for every file operand together: gathered one at a time,
    // a thousand copies of a large binary would each start from zero.
    std::size_t gathered = 0;
    for (const std::string& file : options.files) {
        const std::size_t equals = file.find('=');
        const bool assignment =
            equals != std::string::npos && equals > 0 &&
            (std::isalpha(static_cast<unsigned char>(file.front())) != 0 || file.front() == '_') &&
            file.substr(0, equals).find_first_not_of(
                "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_") ==
                std::string::npos;
        if (assignment) {
            operands.push_back({std::nullopt,
                                file.substr(0, equals),
                                decode_escapes(file.substr(equals + 1), EscapeStyle::Printf).text});
        } else {
            any_input = true;
            for (auto& source : gather_sources(context, {file}, "awk", outcome, gathered)) {
                operands.push_back({std::move(source), {}, {}});
            }
        }
    }
    if (!any_input) {
        operands.push_back({TextSource{"-", context.input}, {}, {}});
    }
    Machine machine(std::move(rules), outcome.output, context);
    if (!options.separator.empty()) {
        machine.set("FS",
                    options.separator == "t"
                        ? std::string("\t")
                        : decode_escapes(options.separator, EscapeStyle::Printf).text);
    }
    for (auto& [name, value] : options.assignments) {
        machine.set(name, decode_escapes(value, EscapeStyle::Printf).text);
    }
    try {
        const int status = machine.run(operands);
        if (status != 0) {
            outcome.status = status;
        }
    } catch (const AwkError& error) {
        outcome.error += "awk: run time error: " + error.message + "\n";
        outcome.status = 2;
    }
    if (outcome.output.size() > limits::kMaxPipeBytes) {
        outcome.output.resize(limits::kMaxPipeBytes);
    }
    for (auto& write : machine.files()) {
        outcome.writes.push_back(std::move(write));
    }
    return outcome;
}

}  // namespace arapuca::ssh
