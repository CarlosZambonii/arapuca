// A recursive descent parser for the subset of POSIX sh that bots use.
//
// The grammar follows the POSIX Shell Command Language closely enough that a
// script valid there either parses the same way here or is refused with the
// error bash would give. The lexer and the parser share one cursor over the
// source, because here documents are read by the lexer at the newline that
// follows the redirection the parser has just consumed.

#include <arapuca/core/limits.hpp>
#include <arapuca/ssh/script.hpp>

#include <algorithm>
#include <array>
#include <cctype>
#include <deque>
#include <optional>
#include <utility>

namespace arapuca::ssh::script {
namespace {

using limits::kMaxParseDepth;
using limits::kMaxPipeBytes;
using limits::kMaxScriptBytes;
using limits::kMaxSyntaxNodes;

bool is_blank(char character) {
    return character == ' ' || character == '\t' || character == '\r';
}

/// Characters that end an unquoted word.
bool is_meta(char character) {
    return is_blank(character) || character == '\n' || character == ';' || character == '&' ||
           character == '|' || character == '<' || character == '>' || character == '(' ||
           character == ')';
}

bool is_digit(char character) {
    return character >= '0' && character <= '9';
}

struct Token {
    enum class Type : std::uint8_t { Word, Op, Newline, End };
    Type type = Type::End;
    std::string text;
    /// For a redirection operator written with a descriptor, such as 2>.
    int fd = -1;
    std::size_t start = 0;
    std::size_t end = 0;
    /// A bash compound assignment, name=(...), read as one word.
    bool compound = false;
};

/// NAME= or NAME+=: a word that a ( right after makes a compound
/// assignment in bash.
bool compound_prefix(std::string_view word) {
    if (!word.ends_with('=')) {
        return false;
    }
    word.remove_suffix(1);
    if (word.ends_with('+')) {
        word.remove_suffix(1);
    }
    return is_name(word);
}

/// Operators, longest first so that the first match is the right one.
constexpr std::array<std::string_view, 21> kOperators = {
    "&>>", "<<<", "<<-", "&>", "&&", "||", "|&", ";;", "<<", ">>", "<&",
    ">&",  "<>",  ">|",  ";",  "&",  "|",  "<",  ">",  "(",  ")",
};

struct PendingHereDoc {
    std::string delimiter;
    bool strip_tabs = false;
};

// The lexer's scanners and the parser's rules are recursive descent and
// call each other by design. Both are bounded by kMaxParseDepth: the
// scanners count their nesting in `depth`, the parser in DepthGuard, and a
// script past the bound is a syntax error rather than a deeper stack.
// NOLINTBEGIN(misc-no-recursion)
class Lexer {
public:
    explicit Lexer(std::string_view source, Dialect dialect = Dialect::Bash)
        : source_(source), dialect_(dialect) {}

    /// Produce the next token. Here document bodies registered before a
    /// newline are read when that newline is reached.
    Token next() {
        skip_blanks();
        Token token;
        token.start = pos_;
        if (pos_ >= source_.size()) {
            if (!pending_.empty()) {
                throw SyntaxError("", true);
            }
            token.type = Token::Type::End;
            token.end = pos_;
            return token;
        }

        const char character = source_[pos_];
        if (character == '\n') {
            ++pos_;
            read_here_documents();
            token.type = Token::Type::Newline;
            token.text = "newline";
            token.end = pos_;
            return token;
        }

        if (const auto op = match_operator(pos_); !op.empty()) {
            pos_ += op.size();
            token.type = Token::Type::Op;
            token.text = std::string(op);
            token.end = pos_;
            return token;
        }

        const std::size_t end = scan_word(pos_, 0);
        token.type = Token::Type::Word;
        token.text = std::string(source_.substr(pos_, end - pos_));
        pos_ = end;
        token.end = end;

        // bash reads name=(a b c) as one assignment word, the list
        // included; dash and ash take the ( for a syntax error.
        if (dialect_ == Dialect::Bash && pos_ < source_.size() && source_[pos_] == '(' &&
            compound_prefix(token.text)) {
            const std::size_t close = scan_compound(pos_);
            token.text += std::string(source_.substr(pos_, close - pos_));
            token.compound = true;
            pos_ = close;
            token.end = close;
            return token;
        }

        // An all digit word glued to < or > is the descriptor of a
        // redirection: the 2 in 2>/dev/null.
        if (pos_ < source_.size() && (source_[pos_] == '<' || source_[pos_] == '>') &&
            token.text.size() <= 2 && std::all_of(token.text.begin(), token.text.end(), is_digit)) {
            const auto op = match_operator(pos_);
            if (!op.empty()) {
                Token redirect;
                redirect.type = Token::Type::Op;
                redirect.text = std::string(op);
                redirect.fd = std::stoi(token.text);
                redirect.start = token.start;
                pos_ += op.size();
                redirect.end = pos_;
                return redirect;
            }
        }
        return token;
    }

    /// Bodies read so far, in the order their redirections were registered.
    std::vector<std::string> bodies;

    void register_here_document(std::string delimiter, bool strip_tabs) {
        pending_.push_back({std::move(delimiter), strip_tabs});
    }

    [[nodiscard]] std::string_view source() const {
        return source_;
    }

    [[nodiscard]] std::size_t position() const {
        return pos_;
    }

    /// The word after =~ in [[ ]]. bash reads it as a regular expression:
    /// ( ) and | belong to the word, and so do blanks inside parentheses.
    /// Nothing when no such word follows.
    std::optional<Token> regex_word() {
        skip_blanks();
        std::size_t i = pos_;
        std::size_t depth = 0;
        while (i < source_.size()) {
            const char c = source_[i];
            if (depth == 0 &&
                (is_blank(c) || c == '\n' || c == ';' || c == '&' || c == '<' || c == '>')) {
                break;
            }
            if (c == '\n') {
                break;
            }
            if (c == '(') {
                ++depth;
                ++i;
            } else if (c == ')') {
                depth -= depth > 0 ? 1 : 0;
                ++i;
            } else if (c == '|' || is_blank(c)) {
                ++i;
            } else {
                i = skip_unit(i, 1);
            }
        }
        if (i == pos_ || source_.substr(pos_, i - pos_) == "]]") {
            return std::nullopt;
        }
        Token token;
        token.type = Token::Type::Word;
        token.start = pos_;
        token.text = std::string(source_.substr(pos_, i - pos_));
        token.end = i;
        pos_ = i;
        return token;
    }

    void reposition(std::size_t position) {
        pos_ = position;
    }

    /// Scan an arithmetic expression that starts at `from`, just past an
    /// opening ((, up to the matching )). Returns the expression and moves
    /// the cursor past the closing brackets.
    std::string scan_arithmetic(std::size_t from) {
        std::size_t depth = 0;
        for (std::size_t i = from; i < source_.size(); ++i) {
            const char character = source_[i];
            if (character == '(') {
                ++depth;
                if (depth > kMaxParseDepth) {
                    throw SyntaxError("(", false);
                }
            } else if (character == ')') {
                if (depth == 0) {
                    if (i + 1 < source_.size() && source_[i + 1] == ')') {
                        pos_ = i + 2;
                        return std::string(source_.substr(from, i - from));
                    }
                    throw SyntaxError(")", false);
                }
                --depth;
            }
        }
        throw SyntaxError("", true, "", "Missing '))'");
    }

    /// The end of a compound assignment's list that starts at the ( at
    /// `from`: words, blanks, newlines and comments up to the ).
    [[nodiscard]] std::size_t scan_compound(std::size_t from) const {
        std::size_t i = from + 1;
        while (i < source_.size()) {
            const char character = source_[i];
            if (is_blank(character) || character == '\n') {
                ++i;
            } else if (character == '\\' && i + 1 < source_.size() && source_[i + 1] == '\n') {
                i += 2;
            } else if (character == '#') {
                while (i < source_.size() && source_[i] != '\n') {
                    ++i;
                }
            } else if (character == ')') {
                return i + 1;
            } else if (is_meta(character)) {
                throw SyntaxError(std::string(1, character), false);
            } else {
                i = scan_word(i, 0);
            }
        }
        throw SyntaxError("", true);
    }

    void skip_blanks() {
        while (pos_ < source_.size()) {
            const char character = source_[pos_];
            if (is_blank(character)) {
                ++pos_;
            } else if (character == '\\' && pos_ + 1 < source_.size() &&
                       source_[pos_ + 1] == '\n') {
                pos_ += 2;  // a line continuation is not a token boundary of its own
            } else if (character == '#') {
                while (pos_ < source_.size() && source_[pos_] != '\n') {
                    ++pos_;
                }
            } else {
                break;
            }
        }
    }

private:
    [[nodiscard]] std::string_view match_operator(std::size_t at) const {
        for (const auto op : kOperators) {
            // dash reads these as two operators each: <<< is << then <.
            // BusyBox ash knows &> and &>> but not the other two.
            if (dialect_ == Dialect::Dash &&
                (op == "&>>" || op == "<<<" || op == "&>" || op == "|&")) {
                continue;
            }
            if (dialect_ == Dialect::Ash && (op == "<<<" || op == "|&")) {
                continue;
            }
            if (source_.substr(at, op.size()) == op) {
                return op;
            }
        }
        return {};
    }

    /// The end of the word starting at `from`. Quotes and substitutions are
    /// skipped as units, so a ; inside "..." or $(...) does not end it.
    [[nodiscard]] std::size_t scan_word(std::size_t from, std::size_t depth) const {
        std::size_t i = from;
        // bash reads the subscript of name[sub]=value whole, blanks and
        // all: m[a b]=1 is one word.
        if (dialect_ == Dialect::Bash && depth == 0) {
            i = subscript_word(from);
        }
        while (i < source_.size()) {
            const char character = source_[i];
            if (is_meta(character)) {
                break;
            }
            i = skip_unit(i, depth);
        }
        return i;
    }

public:
    /// Skip one quoting or substitution unit starting at `i`, or one plain
    /// character. Returns the index just past it.
    [[nodiscard]] std::size_t skip_unit(std::size_t i, std::size_t depth) const {
        if (depth > kMaxParseDepth) {
            throw SyntaxError(std::string(1, source_[i]), false);
        }
        const char character = source_[i];
        switch (character) {
            case '\\':
                if (i + 1 >= source_.size()) {
                    throw SyntaxError("", true);
                }
                return i + 2;
            case '\'':
                return skip_single(i);
            case '"':
                return skip_double(i, depth + 1);
            case '`':
                return skip_backtick(i);
            case '$':
                return skip_dollar(i, depth + 1);
            default:
                return i + 1;
        }
    }

private:
    /// Past the [subscript] of a name[subscript]= or name[subscript]+= at
    /// `from`, or `from` itself when no such assignment starts there.
    [[nodiscard]] std::size_t subscript_word(std::size_t from) const {
        std::size_t i = from;
        const auto name_char = [](char c, bool first) {
            return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' ||
                   (!first && c >= '0' && c <= '9');
        };
        while (i < source_.size() && name_char(source_[i], i == from)) {
            ++i;
        }
        if (i == from || i >= source_.size() || source_[i] != '[') {
            return from;
        }
        std::size_t depth = 0;
        while (i < source_.size()) {
            const char c = source_[i];
            if (c == '\n') {
                return from;
            }
            if (c == '[') {
                ++depth;
                ++i;
            } else if (c == ']') {
                ++i;
                if (--depth == 0) {
                    break;
                }
            } else {
                i = skip_unit(i, 1);
            }
        }
        if (depth != 0 || i >= source_.size()) {
            return from;
        }
        if (source_[i] == '=' ||
            (source_[i] == '+' && i + 1 < source_.size() && source_[i + 1] == '=')) {
            return i;
        }
        return from;
    }

    [[nodiscard]] std::size_t skip_single(std::size_t i) const {
        const auto close = source_.find('\'', i + 1);
        if (close == std::string_view::npos) {
            throw SyntaxError("", true, "", "Unterminated quoted string");
        }
        return close + 1;
    }

    [[nodiscard]] std::size_t skip_double(std::size_t i, std::size_t depth) const {
        ++i;
        while (i < source_.size()) {
            const char character = source_[i];
            if (character == '"') {
                return i + 1;
            }
            if (character == '\\') {
                i += 2;
            } else if (character == '`') {
                i = skip_backtick(i);
            } else if (character == '$') {
                i = skip_dollar(i, depth + 1);
            } else {
                ++i;
            }
        }
        throw SyntaxError("", true, "", "Unterminated quoted string");
    }

    [[nodiscard]] std::size_t skip_backtick(std::size_t i) const {
        ++i;
        while (i < source_.size()) {
            if (source_[i] == '\\') {
                i += 2;
                continue;
            }
            if (source_[i] == '`') {
                return i + 1;
            }
            ++i;
        }
        throw SyntaxError("", true, "", "EOF in backquote substitution");
    }

    /// $name, ${...}, $(...), $((...)) and $'...'.
    [[nodiscard]] std::size_t skip_dollar(std::size_t i, std::size_t depth) const {
        if (depth > kMaxParseDepth) {
            throw SyntaxError("$", false);
        }
        if (i + 1 >= source_.size()) {
            return i + 1;
        }
        const char next = source_[i + 1];
        if (next == '{') {
            return skip_braces(i + 2, depth);
        }
        if (next == '(' && dialect_ != Dialect::Bash && i + 2 < source_.size() &&
            source_[i + 2] == '(') {
            return skip_dash_arithmetic(i + 3, depth);
        }
        if (next == '(') {
            return skip_command_substitution(i + 2, depth);
        }
        if (next == '\'' && dialect_ != Dialect::Dash) {
            // ANSI C quoting: backslash escapes the closing quote.
            std::size_t j = i + 2;
            while (j < source_.size()) {
                if (source_[j] == '\\') {
                    j += 2;
                    continue;
                }
                if (source_[j] == '\'') {
                    return j + 1;
                }
                ++j;
            }
            throw SyntaxError("", true);
        }
        return i + 1;
    }

    /// From just past dash's "$((" to just past the "))" that closes it. dash
    /// never reads it as a command substitution: a bracket left open is
    /// "Missing '))'", and a lone ")" is part of the expression.
    [[nodiscard]] std::size_t skip_dash_arithmetic(std::size_t i, std::size_t depth) const {
        std::size_t open = 0;
        while (i < source_.size()) {
            const char character = source_[i];
            if (character == '(') {
                if (++open > kMaxParseDepth) {
                    throw SyntaxError("(", false);
                }
                ++i;
            } else if (character == ')' && open > 0) {
                --open;
                ++i;
            } else if (character == ')' && i + 1 < source_.size() && source_[i + 1] == ')') {
                return i + 2;
            } else if (character == '\'' || character == '"' || character == '\\' ||
                       character == '`' || character == '$') {
                i = skip_unit(i, depth + 1);
            } else {
                ++i;
            }
        }
        throw SyntaxError("", true, "", "Missing '))'");
    }

    [[nodiscard]] std::size_t skip_braces(std::size_t i, std::size_t depth) const {
        while (i < source_.size()) {
            const char character = source_[i];
            if (character == '}') {
                return i + 1;
            }
            if (character == '\'' || character == '"' || character == '\\' || character == '`' ||
                character == '$') {
                i = skip_unit(i, depth + 1);
            } else {
                ++i;
            }
        }
        throw SyntaxError("", true, "", "Missing '}'");
    }

    /// From just past "$(" to just past the matching ")". Quotes and nested
    /// substitutions are skipped as units; bare brackets are counted.
    [[nodiscard]] std::size_t skip_command_substitution(std::size_t i, std::size_t depth) const {
        std::size_t open = 1;
        bool word_start = true;
        while (i < source_.size()) {
            const char character = source_[i];
            if (character == '#' && word_start) {
                while (i < source_.size() && source_[i] != '\n') {
                    ++i;
                }
                continue;
            }
            word_start = is_blank(character) || character == '\n' || character == ';';
            if (character == '(') {
                if (++open > kMaxParseDepth) {
                    throw SyntaxError("(", false);
                }
                ++i;
            } else if (character == ')') {
                if (--open == 0) {
                    return i + 1;
                }
                ++i;
            } else if (character == '\'' || character == '"' || character == '\\' ||
                       character == '`' || character == '$') {
                i = skip_unit(i, depth + 1);
            } else {
                ++i;
            }
        }
        throw SyntaxError("", true, ")", "");
    }

    void read_here_documents() {
        while (!pending_.empty()) {
            const PendingHereDoc here = std::move(pending_.front());
            pending_.pop_front();

            std::string body;
            bool found = false;
            while (pos_ < source_.size()) {
                auto line_end = source_.find('\n', pos_);
                const bool last = line_end == std::string_view::npos;
                if (last) {
                    line_end = source_.size();
                }
                std::string_view line = source_.substr(pos_, line_end - pos_);
                pos_ = last ? line_end : line_end + 1;
                if (here.strip_tabs) {
                    while (!line.empty() && line.front() == '\t') {
                        line.remove_prefix(1);
                    }
                }
                if (line == here.delimiter) {
                    found = true;
                    break;
                }
                if (body.size() + line.size() + 1 > kMaxPipeBytes) {
                    throw SyntaxError("<<", false);
                }
                body.append(line);
                body.push_back('\n');
            }
            if (!found) {
                throw SyntaxError("", true);
            }
            bodies.push_back(std::move(body));
        }
    }

    std::string_view source_;
    Dialect dialect_ = Dialect::Bash;
    std::size_t pos_ = 0;
    std::deque<PendingHereDoc> pending_;
};

/// Words that end a list when they appear where a command would start.
bool is_list_terminator(const Token& token) {
    if (token.type == Token::Type::End) {
        return true;
    }
    if (token.type == Token::Type::Op) {
        return token.text == ")" || token.text == ";;";
    }
    if (token.type != Token::Type::Word) {
        return false;
    }
    static constexpr std::array<std::string_view, 8> kTerminators = {
        "then", "else", "elif", "fi", "do", "done", "esac", "}"};
    return std::find(kTerminators.begin(), kTerminators.end(), token.text) != kTerminators.end();
}

/// The delimiter of a here document with its quoting removed. Any quoting at
/// all turns expansion off in the body, which is how bash decides.
std::pair<std::string, bool> here_delimiter(std::string_view raw) {
    std::string out;
    bool quoted = false;
    for (std::size_t i = 0; i < raw.size(); ++i) {
        const char character = raw[i];
        if (character == '\'' || character == '"') {
            quoted = true;
            continue;
        }
        if (character == '\\' && i + 1 < raw.size()) {
            quoted = true;
            out.push_back(raw[++i]);
            continue;
        }
        out.push_back(character);
    }
    return {out, !quoted};
}

class Parser {
public:
    Parser(std::string_view source, Dialect dialect) : lexer_(source, dialect), dialect_(dialect) {
        for (std::size_t i = 0; i < source.size(); ++i) {
            if (source[i] == '\n') {
                newlines_.push_back(i);
            }
        }
    }

    NodePtr program() {
        auto list = parse_list();
        if (peek().type != Token::Type::End) {
            fail(peek());
        }
        // Bodies were read in registration order; hand them to their nodes.
        if (lexer_.bodies.size() != here_targets_.size()) {
            throw SyntaxError("", true);
        }
        for (std::size_t i = 0; i < here_targets_.size(); ++i) {
            auto& [node, index] = here_targets_[i];
            node->redirects.at(index).here_body = std::move(lexer_.bodies[i]);
        }
        return list;
    }

    /// The line of the input the lexer has reached, counted from 1.
    [[nodiscard]] std::size_t current_line() const {
        const std::size_t at = std::min(lexer_.position(), lexer_.source().size());
        return 1 +
               static_cast<std::size_t>(std::lower_bound(newlines_.begin(), newlines_.end(), at) -
                                        newlines_.begin());
    }

private:
    using MutableNode = std::shared_ptr<Node>;

    /// dash or BusyBox ash: POSIX sh without bash's (( )), arrays,
    /// for (( )) or brace expansion, and with their shorter error words.
    [[nodiscard]] bool dash() const {
        return dialect_ != Dialect::Bash;
    }

    /// dash alone: BusyBox ash keeps bash's [[ ]] and function keyword.
    [[nodiscard]] bool plain_dash() const {
        return dialect_ == Dialect::Dash;
    }

    struct DepthGuard {
        explicit DepthGuard(Parser& parser) : parser_(parser) {
            if (++parser_.depth_ > kMaxParseDepth) {
                throw SyntaxError(parser_.peek().text, false);
            }
        }

        ~DepthGuard() {
            --parser_.depth_;
        }

        DepthGuard(const DepthGuard&) = delete;
        DepthGuard& operator=(const DepthGuard&) = delete;
        DepthGuard(DepthGuard&&) = delete;
        DepthGuard& operator=(DepthGuard&&) = delete;

    private:
        Parser& parser_;
    };

    MutableNode make(Node::Kind kind) {
        if (++nodes_ > kMaxSyntaxNodes) {
            throw SyntaxError(peek().text, false);
        }
        auto node = std::make_shared<Node>();
        node->kind = kind;
        const std::size_t at = peek().start;
        node->line =
            1 + static_cast<std::size_t>(std::lower_bound(newlines_.begin(), newlines_.end(), at) -
                                         newlines_.begin());
        return node;
    }

    const Token& peek(std::size_t ahead = 0) {
        while (lookahead_.size() <= ahead) {
            lookahead_.push_back(lexer_.next());
        }
        return lookahead_[ahead];
    }

    Token take() {
        (void)peek();
        Token token = std::move(lookahead_.front());
        lookahead_.pop_front();
        return token;
    }

    /// Stop at `token`. `expected` names what the grammar wanted there,
    /// which dash adds to its message.
    [[noreturn]] static void fail(const Token& token, std::string expected = {}) {
        if (token.type == Token::Type::End) {
            throw SyntaxError("", true, std::move(expected), "");
        }
        throw SyntaxError(token.text, false, std::move(expected), "");
    }

    bool at_word(std::string_view word) {
        const Token& token = peek();
        return token.type == Token::Type::Word && token.text == word;
    }

    bool at_op(std::string_view op) {
        const Token& token = peek();
        return token.type == Token::Type::Op && token.text == op;
    }

    void expect_word(std::string_view word) {
        if (!at_word(word)) {
            fail(peek(), std::string(word));
        }
        (void)take();
    }

    void skip_newlines() {
        while (peek().type == Token::Type::Newline) {
            (void)take();
        }
    }

    /// A list: and-or lists separated by ; & or newlines, ending at a
    /// terminator word, a closing bracket, ;; or the end of input.
    MutableNode parse_list() {
        const DepthGuard guard(*this);
        auto list = make(Node::Kind::List);
        skip_newlines();
        while (!is_list_terminator(peek())) {
            list->children.push_back(parse_and_or());
            bool background = false;
            const Token& separator = peek();
            if (separator.type == Token::Type::Op &&
                (separator.text == ";" || separator.text == "&")) {
                background = separator.text == "&";
                (void)take();
                list->flags.push_back(background);
                skip_newlines();
                continue;
            }
            list->flags.push_back(background);
            if (separator.type == Token::Type::Newline) {
                skip_newlines();
                continue;
            }
            break;
        }
        return list;
    }

    /// A list that must not be empty, as the body of then, do or { }.
    /// `closer` is the word that would end it: at the end of the input dash
    /// says it was expecting that word.
    MutableNode parse_compound_list(std::string_view closer = {}) {
        auto list = parse_list();
        if (list->children.empty()) {
            const Token& token = peek();
            fail(token, token.type == Token::Type::End ? std::string(closer) : std::string());
        }
        return list;
    }

    NodePtr parse_and_or() {
        auto first = parse_pipeline();
        if (!at_op("&&") && !at_op("||")) {
            return first;
        }
        auto node = make(Node::Kind::AndOr);
        node->children.push_back(std::move(first));
        while (at_op("&&") || at_op("||")) {
            node->flags.push_back(take().text == "&&");
            skip_newlines();
            node->children.push_back(parse_pipeline());
        }
        return node;
    }

    NodePtr parse_pipeline() {
        bool negate = false;
        if (at_word("!")) {
            (void)take();
            negate = true;
        }
        MutableNode stage = parse_command();
        if (!negate && !at_op("|") && !at_op("|&")) {
            return stage;
        }
        auto node = make(Node::Kind::Pipeline);
        node->negate = negate;
        while (at_op("|") || at_op("|&")) {
            if (take().text == "|&") {
                // a |& b is a 2>&1 | b. The redirection belongs to the stage
                // before the bar.
                Redirect merge;
                merge.op = Redirect::Op::DupOutput;
                merge.fd = 2;
                merge.target = "1";
                stage->redirects.push_back(std::move(merge));
            }
            node->children.push_back(std::move(stage));
            skip_newlines();
            stage = parse_command();
        }
        node->children.push_back(std::move(stage));
        return node;
    }

    MutableNode parse_command() {
        const DepthGuard guard(*this);
        const Token& token = peek();
        if (token.type == Token::Type::Op && token.text == "(") {
            return parse_bracketed();
        }
        if (token.type == Token::Type::Word) {
            if (auto compound = parse_keyword_command(token.text)) {
                return compound;
            }
            if (is_list_terminator(token) || token.text == "in") {
                fail(token);
            }
            if (auto function = parse_function_definition()) {
                return function;
            }
        }
        return parse_simple();
    }

    /// coproc NAME compound-command, coproc compound-command or coproc
    /// simple-command. A NAME is only taken before a compound command.
    MutableNode parse_coproc() {
        (void)take();
        auto node = make(Node::Kind::Coproc);
        const Token& first = peek();
        if (first.type == Token::Type::Word && is_name(first.text)) {
            const Token& after = peek(1);
            static constexpr std::array<std::string_view, 8> kCompound = {
                "{", "if", "while", "until", "for", "case", "select", "[["};
            const bool compound = (after.type == Token::Type::Op && after.text == "(") ||
                                  (after.type == Token::Type::Word &&
                                   std::ranges::find(kCompound, after.text) != kCompound.end());
            if (compound) {
                node->name = take().text;
            }
        }
        node->body = parse_command();
        return node;
    }

    /// (( expression )), which bash tries first, or a ( subshell ).
    MutableNode parse_bracketed() {
        const auto source = lexer_.source();
        const std::size_t open = peek().start;
        if (!dash() && lookahead_.size() == 1 && open + 1 < source.size() &&
            source[open + 1] == '(') {
            // make() peeks, so it comes before the lookahead is dropped: the
            // cursor is then moved past the expression by hand.
            auto node = make(Node::Kind::Arith);
            lookahead_.clear();
            node->name = lexer_.scan_arithmetic(open + 2);
            parse_redirects(*node);
            return node;
        }
        (void)take();
        auto node = make(Node::Kind::Subshell);
        node->body = parse_compound_list(")");
        if (!at_op(")")) {
            fail(peek(), ")");
        }
        (void)take();
        parse_redirects(*node);
        return node;
    }

    /// A compound command that starts with a reserved word, or null.
    MutableNode parse_keyword_command(const std::string& word) {
        if (word == "if") {
            return parse_if();
        }
        if (word == "while" || word == "until") {
            return parse_loop(word == "until");
        }
        if (word == "for") {
            return parse_for();
        }
        if (word == "select" && !dash()) {
            return parse_for(true);
        }
        if (word == "case") {
            return parse_case();
        }
        if (word == "coproc" && !dash()) {
            return parse_coproc();
        }
        if (word == "{") {
            (void)take();
            auto node = make(Node::Kind::Group);
            node->body = parse_compound_list("}");
            expect_word("}");
            parse_redirects(*node);
            return node;
        }
        if (word == "function" && !plain_dash()) {
            (void)take();
            const Token name = take();
            if (name.type != Token::Type::Word || !is_name(name.text)) {
                fail(name);
            }
            if (at_op("(")) {
                (void)take();
                if (!at_op(")")) {
                    fail(peek());
                }
                (void)take();
            }
            return parse_function_body(name.text);
        }
        return nullptr;
    }

    /// name ( ) body, or null when the next tokens are not that.
    MutableNode parse_function_definition() {
        const Token& first = peek();
        const Token& second = peek(1);
        if (second.type != Token::Type::Op || second.text != "(" || !is_name(first.text)) {
            return nullptr;
        }
        const Token& third = peek(2);
        if (third.type != Token::Type::Op || third.text != ")") {
            fail(third);
        }
        const std::string name = take().text;
        (void)take();
        (void)take();
        return parse_function_body(name);
    }

    MutableNode parse_function_body(const std::string& name) {
        skip_newlines();
        auto node = make(Node::Kind::Function);
        node->name = name;
        const Token& token = peek();
        const bool compound =
            (token.type == Token::Type::Word &&
             (token.text == "{" || token.text == "if" || token.text == "while" ||
              token.text == "until" || token.text == "for" || token.text == "case")) ||
            (token.type == Token::Type::Op && token.text == "(");
        if (!compound) {
            fail(token);
        }
        node->body = parse_command();
        parse_redirects(*node);
        return node;
    }

    MutableNode parse_if() {
        expect_word("if");
        auto node = make(Node::Kind::If);
        node->children.push_back(parse_compound_list("then"));
        expect_word("then");
        node->children.push_back(parse_compound_list("fi"));
        while (at_word("elif")) {
            (void)take();
            node->children.push_back(parse_compound_list("then"));
            expect_word("then");
            node->children.push_back(parse_compound_list("fi"));
        }
        if (at_word("else")) {
            (void)take();
            node->body = parse_compound_list("fi");
        }
        expect_word("fi");
        parse_redirects(*node);
        return node;
    }

    MutableNode parse_loop(bool until) {
        (void)take();
        auto node = make(until ? Node::Kind::Until : Node::Kind::While);
        node->children.push_back(parse_compound_list("do"));
        expect_word("do");
        node->body = parse_compound_list("done");
        expect_word("done");
        parse_redirects(*node);
        return node;
    }

    /// The name after for, or the error for anything else.
    Token take_loop_variable() {
        Token name = take();
        if (name.type != Token::Type::Word || !is_name(name.text)) {
            if (dash() && name.type != Token::Type::End) {
                throw SyntaxError(name.text, false, "", "Bad for loop variable");
            }
            fail(name);
        }
        return name;
    }

    MutableNode parse_for(bool select = false) {
        expect_word(select ? "select" : "for");

        // for (( init; test; step )), bash only.
        if (!select && lookahead_.empty() && !dash()) {
            lexer_.skip_blanks();
            const auto source = lexer_.source();
            const auto at = lexer_.position();
            if (source.substr(at, 2) == "((") {
                const std::string clauses = lexer_.scan_arithmetic(at + 2);
                auto node = make(Node::Kind::ArithFor);
                std::size_t begin = 0;
                for (int part = 0; part < 3; ++part) {
                    const auto semicolon = clauses.find(';', begin);
                    if (part < 2 && semicolon == std::string::npos) {
                        throw SyntaxError("((", false);
                    }
                    const auto end = part < 2 ? semicolon : clauses.size();
                    node->words.push_back(clauses.substr(begin, end - begin));
                    begin = end + 1;
                }
                if (at_op(";")) {
                    (void)take();
                }
                skip_newlines();
                expect_word("do");
                node->body = parse_compound_list();
                expect_word("done");
                parse_redirects(*node);
                return node;
            }
        }

        const Token name = take_loop_variable();
        auto node = make(Node::Kind::For);
        node->name = name.text;
        node->select = select;

        skip_newlines();
        if (at_word("in")) {
            (void)take();
            node->has_in = true;
            while (peek().type == Token::Type::Word) {
                node->words.push_back(take().text);
            }
            if (at_op(";")) {
                (void)take();
            } else if (peek().type != Token::Type::Newline) {
                fail(peek());
            }
        } else if (at_op(";")) {
            (void)take();
        }
        skip_newlines();
        expect_word("do");
        node->body = parse_compound_list("done");
        expect_word("done");
        parse_redirects(*node);
        return node;
    }

    MutableNode parse_case() {
        expect_word("case");
        const Token word = take();
        if (word.type != Token::Type::Word) {
            fail(word);
        }
        auto node = make(Node::Kind::Case);
        node->name = word.text;
        skip_newlines();
        expect_word("in");
        skip_newlines();

        while (!at_word("esac")) {
            if (at_op("(")) {
                (void)take();
            }
            std::vector<std::string> patterns;
            while (true) {
                const Token pattern = take();
                if (pattern.type != Token::Type::Word) {
                    fail(pattern, pattern.type == Token::Type::End ? ")" : "");
                }
                patterns.push_back(pattern.text);
                if (at_op("|")) {
                    (void)take();
                    continue;
                }
                break;
            }
            if (!at_op(")")) {
                fail(peek(), ")");
            }
            (void)take();
            node->patterns.push_back(std::move(patterns));
            node->children.push_back(parse_list());
            if (at_op(";;")) {
                (void)take();
                skip_newlines();
                continue;
            }
            if (!at_word("esac")) {
                fail(peek());
            }
        }
        expect_word("esac");
        parse_redirects(*node);
        return node;
    }

    static bool is_redirect_op(const Token& token) {
        if (token.type != Token::Type::Op) {
            return false;
        }
        const std::string& text = token.text;
        return text == "<" || text == ">" || text == ">>" || text == ">|" || text == "<&" ||
               text == ">&" || text == "<>" || text == "<<" || text == "<<-" || text == "<<<" ||
               text == "&>" || text == "&>>";
    }

    void parse_redirects(Node& node) {
        while (is_redirect_op(peek())) {
            parse_redirect(node);
        }
    }

    void parse_redirect(Node& node) {
        const Token op = take();
        const Token target = take();
        if (target.type != Token::Type::Word) {
            fail(target);
        }

        // dash checks the descriptor of >& and <& as it parses: a word that
        // is not a number, a dash or an expansion is an error at once.
        if (plain_dash() && (op.text == ">&" || op.text == "<&") && target.text != "-" &&
            target.text.find('$') == std::string::npos &&
            !std::all_of(target.text.begin(), target.text.end(), is_digit)) {
            throw SyntaxError(target.text, false, "", "Bad fd number");
        }

        Redirect redirect;
        redirect.fd = op.fd;
        redirect.target = target.text;
        const std::string& text = op.text;
        if (text == "<") {
            redirect.op = Redirect::Op::Input;
        } else if (text == ">" || text == ">|") {
            redirect.op = Redirect::Op::Output;
            redirect.force = text == ">|";
        } else if (text == ">>") {
            redirect.op = Redirect::Op::Append;
        } else if (text == ">&") {
            redirect.op = Redirect::Op::DupOutput;
        } else if (text == "<&") {
            redirect.op = Redirect::Op::DupInput;
        } else if (text == "<>") {
            redirect.op = Redirect::Op::ReadWrite;
        } else if (text == "<<<") {
            redirect.op = Redirect::Op::HereString;
        } else if (text == "&>") {
            redirect.op = Redirect::Op::OutputBoth;
        } else if (text == "&>>") {
            redirect.op = Redirect::Op::AppendBoth;
        } else {
            redirect.op = Redirect::Op::HereDoc;
            auto [delimiter, expand] = here_delimiter(target.text);
            redirect.here_expand = expand;
            lexer_.register_here_document(std::move(delimiter), text == "<<-");
            // The node is owned by a shared_ptr the parser holds, so its
            // address is stable; the body is attached once it has been read.
            here_targets_.emplace_back(&node, node.redirects.size());
        }
        node.redirects.push_back(std::move(redirect));
    }

    /// One token inside [[ ]], where the operators && || < > ( ) ! are
    /// words of the test, not shell syntax. Clears `double_bracket` at ]].
    void take_conditional_token(Node& node, std::size_t& end, bool& double_bracket) {
        if (peek().type == Token::Type::End) {
            fail(peek());
        }
        if (peek().type == Token::Type::Newline) {
            (void)take();
            return;
        }
        Token word = take();
        end = word.end;
        const bool closing = word.type == Token::Type::Word && word.text == "]]";
        if (word.fd >= 0) {
            word.text = std::to_string(word.fd) + word.text;
        }
        const bool regex = word.type == Token::Type::Word && word.text == "=~";
        node.words.push_back(std::move(word.text));
        if (closing) {
            double_bracket = false;
        }
        if (regex && lookahead_.empty()) {
            if (auto pattern = lexer_.regex_word()) {
                end = pattern->end;
                node.words.push_back(std::move(pattern->text));
            }
        }
    }

    /// Whether a word before the command name assigns: NAME=value, and in
    /// bash NAME+=value and NAME[i]=value. dash and ash take the last two
    /// for a command name.
    [[nodiscard]] bool assigns(const Node& node, const Token& token) const {
        if (!node.words.empty()) {
            return false;
        }
        if (const auto assignment = split_assignment(token.text);
            !assignment.name.empty() && !(dash() && assignment.append)) {
            return true;
        }
        return !dash() && !split_element_assignment(token.text).name.empty();
    }

    MutableNode parse_simple() {
        auto node = make(Node::Kind::Simple);
        const std::size_t start = peek().start;
        std::size_t end = start;

        bool double_bracket = false;
        while (true) {
            const Token& token = peek();
            if (double_bracket) {
                take_conditional_token(*node, end, double_bracket);
                continue;
            }
            if (is_redirect_op(token)) {
                parse_redirect(*node);
                end = lexer_.position();
                continue;
            }
            if (token.type != Token::Type::Word) {
                break;
            }
            if (assigns(*node, token)) {
                end = token.end;
                node->assignments.push_back(take().text);
                continue;
            }
            // A list is an argument only to the builtins that declare.
            static constexpr std::array<std::string_view, 5> kDeclaring = {
                "declare", "typeset", "local", "export", "readonly"};
            if (token.compound &&
                (node->words.empty() ||
                 std::ranges::find(kDeclaring, node->words.front()) == kDeclaring.end())) {
                throw SyntaxError("(", false);
            }
            end = token.end;
            if (node->words.empty() && token.text == "[[" && !plain_dash()) {
                double_bracket = true;
            }
            node->words.push_back(take().text);
        }

        if (node->words.empty() && node->assignments.empty() && node->redirects.empty()) {
            fail(peek());
        }
        node->source = std::string(lexer_.source().substr(start, end - start));
        return node;
    }

    Lexer lexer_;
    Dialect dialect_ = Dialect::Bash;
    std::deque<Token> lookahead_;
    std::size_t depth_ = 0;
    std::size_t nodes_ = 0;
    std::vector<std::pair<Node*, std::size_t>> here_targets_;
    std::vector<std::size_t> newlines_;
};

// NOLINTEND(misc-no-recursion)

}  // namespace

bool is_name(std::string_view text) {
    if (text.empty()) {
        return false;
    }
    const auto alpha = [](char c) {
        return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_';
    };
    if (!alpha(text.front())) {
        return false;
    }
    return std::all_of(text.begin(), text.end(), [&](char c) { return alpha(c) || is_digit(c); });
}

ElementAssignment split_element_assignment(std::string_view word) {
    const auto open = word.find('[');
    if (open == std::string_view::npos || open == 0 || !is_name(word.substr(0, open))) {
        return {};
    }
    // The subscript ends at its matching ], quotes and $(...) skipped.
    const Lexer lexer(word, Dialect::Bash);
    std::size_t depth = 0;
    std::size_t i = open;
    while (i < word.size()) {
        const char c = word[i];
        if (c == '[') {
            ++depth;
            ++i;
        } else if (c == ']') {
            if (--depth == 0) {
                break;
            }
            ++i;
        } else {
            i = lexer.skip_unit(i, 0);
        }
    }
    if (i >= word.size() || i + 1 >= word.size()) {
        return {};
    }
    std::size_t equals = i + 1;
    bool append = false;
    if (word[equals] == '+') {
        append = true;
        ++equals;
    }
    if (equals >= word.size() || word[equals] != '=') {
        return {};
    }
    return {std::string(word.substr(0, open)),
            std::string(word.substr(open + 1, i - open - 1)),
            std::string(word.substr(equals + 1)),
            append};
}

std::vector<std::string> compound_words(std::string_view list) {
    // The list as the lexer read it, without its parentheses: its words,
    // each still quoted as it was typed.
    Lexer lexer(list, Dialect::Bash);
    std::vector<std::string> words;
    for (;;) {
        lexer.skip_blanks();
        while (lexer.position() < list.size() && list[lexer.position()] == '\n') {
            lexer.reposition(lexer.position() + 1);
            lexer.skip_blanks();
        }
        if (lexer.position() >= list.size()) {
            return words;
        }
        const std::size_t start = lexer.position();
        std::size_t i = start;
        while (i < list.size() && !is_meta(list[i])) {
            i = lexer.skip_unit(i, 0);
        }
        if (i == start) {
            throw SyntaxError(std::string(1, list[i]), false);
        }
        words.emplace_back(list.substr(start, i - start));
        lexer.reposition(i);
    }
}

Assignment split_assignment(std::string_view word) {
    const auto equals = word.find('=');
    if (equals == std::string_view::npos || equals == 0) {
        return {};
    }
    std::string_view name = word.substr(0, equals);
    bool append = false;
    if (name.ends_with('+')) {
        name.remove_suffix(1);
        append = true;
    }
    if (!is_name(name)) {
        return {};
    }
    return {std::string(name), std::string(word.substr(equals + 1)), append};
}

std::size_t skip_unit(std::string_view text, std::size_t at, Dialect dialect) {
    if (at >= text.size()) {
        return text.size();
    }
    const Lexer lexer(text, dialect);
    return lexer.skip_unit(at, 0);
}

NodePtr parse(std::string_view source, Dialect dialect) {
    if (source.size() > kMaxScriptBytes) {
        throw SyntaxError("", false);
    }
    Parser parser(source, dialect);
    try {
        return parser.program();
    } catch (SyntaxError& error) {
        error.set_line(parser.current_line());
        throw;
    }
}

namespace {

/// How dash names a token in a syntax error: reserved words and operators
/// in quotes, any redirection as "redirection", anything else as "word".
std::string dash_token_name(const std::string& token) {
    static constexpr std::array<std::string_view, 27> kQuoted = {
        "!",  "case", "do",   "done",  "elif",  "else", "esac", "fi", "for",
        "if", "in",   "then", "until", "while", "{",    "}",    ";",  "&",
        "&&", "||",   "|",    "(",     ")",     ";;",   "`",    "((", "))"};
    static constexpr std::array<std::string_view, 9> kRedirections = {
        "<", ">", ">>", "<&", ">&", "<>", "<<", "<<-", ">|"};
    if (token == "newline") {
        return token;
    }
    if (std::find(kQuoted.begin(), kQuoted.end(), token) != kQuoted.end()) {
        return "\"" + token + "\"";
    }
    if (std::find(kRedirections.begin(), kRedirections.end(), token) != kRedirections.end()) {
        return "redirection";
    }
    return "word";
}

}  // namespace

std::string SyntaxError::dash_message() const {
    if (!reason_.empty()) {
        return reason_;
    }
    std::string message =
        (incomplete_ || token_.empty() ? std::string("end of file") : dash_token_name(token_)) +
        " unexpected";
    if (!expected_.empty()) {
        message += " (expecting " + dash_token_name(expected_) + ")";
    }
    return message;
}

std::string SyntaxError::ash_message() const {
    if (!reason_.empty()) {
        std::string reason = reason_;
        reason[0] = static_cast<char>(std::tolower(static_cast<unsigned char>(reason[0])));
        return reason;
    }
    std::string message =
        "unexpected " +
        (incomplete_ || token_.empty() ? std::string("end of file") : dash_token_name(token_));
    if (!expected_.empty()) {
        message += " (expecting " + dash_token_name(expected_) + ")";
    }
    return message;
}

}  // namespace arapuca::ssh::script
