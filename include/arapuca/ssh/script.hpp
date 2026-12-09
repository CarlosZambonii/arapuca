// Parsing a POSIX sh script into a syntax tree.
//
// The fake shell used to split a line on ; && || and run each piece as a list
// of words. Bots noticed. A script that checks `$((51*536+31))`, defines a
// function, or loops over a list is testing for a real shell, and a tokenizer
// fails every one of those tests in the first second of the session.
//
// This parser covers the grammar those scripts use: lists, pipelines, && and
// ||, redirections, here documents, if, while, until, for, case, brace
// groups, subshells and function definitions. Words are kept as the raw text
// that was typed, quotes included, and are expanded later by the
// interpreter, which is where $VAR, $(...) and $((...)) are given meaning.
//
// Nothing here executes anything. The output is a tree of strings, and safety
// invariant S1 holds structurally: the interpreter that walks the tree only
// calls the fake command handlers.
//
// Every dimension of the input is bounded: the script length, the nesting
// depth (the parser is recursive, so this is its stack bound) and the number
// of nodes. A script past a bound is a syntax error, not a crash.
#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace arapuca::ssh::script {

/// One redirection, such as `2>/dev/null` or `<<EOF`.
struct Redirect {
    enum class Op : std::uint8_t {
        Input,       ///< <
        Output,      ///< > and >|
        Append,      ///< >>
        DupOutput,   ///< >&
        DupInput,    ///< <&
        ReadWrite,   ///< <>
        HereDoc,     ///< << and <<-
        HereString,  ///< <<<, bash only
        OutputBoth,  ///< &>, bash only: stdout and stderr to one file
        AppendBoth,  ///< &>>, bash only
    };

    Op op = Op::Output;
    /// The descriptor redirected. -1 means the operator's default: 0 for the
    /// input forms, 1 for the output forms.
    int fd = -1;
    /// The target as typed, still to be expanded. For a here document, the
    /// delimiter.
    std::string target;
    /// The body of a here document.
    std::string here_body;
    /// >|: write even with noclobber set.
    bool force = false;
    /// False when the delimiter was quoted, which turns expansion off in the
    /// body.
    bool here_expand = true;
};

struct Node;
using NodePtr = std::shared_ptr<const Node>;

/// One node of the tree. A single struct with a kind, rather than a variant
/// of node types, keeps the walk in the interpreter a plain switch, and the
/// parser is the only place that builds one.
struct Node {
    enum class Kind : std::uint8_t {
        Simple,    ///< assignments, words and redirections
        Pipeline,  ///< children joined by |, possibly negated with !
        AndOr,     ///< children joined by && and ||
        List,      ///< children separated by ; & or newline
        If,        ///< condition/body pairs, then an optional else
        While,     ///< condition and body
        Until,     ///< condition and body
        For,       ///< name, words, body
        Case,      ///< word, then pattern lists with bodies
        Group,     ///< { list; }
        Subshell,  ///< ( list )
        Function,  ///< name() body
        Arith,     ///< (( expression )), bash only; the expression in `name`
        ArithFor,  ///< for (( init; test; step )), bash only; in `words`
        Coproc,    ///< coproc [NAME] command, bash only; NAME in `name`
    };

    Kind kind = Kind::Simple;

    // Simple: NAME=value prefixes and the command words, raw.
    std::vector<std::string> assignments;
    std::vector<std::string> words;

    /// Redirections on a simple command, or after a compound command.
    std::vector<Redirect> redirects;

    // Pipeline, AndOr, List, If: the children in order.
    std::vector<NodePtr> children;

    /// Pipeline: true when it began with !.
    bool negate = false;

    /// AndOr: one entry per child after the first, true for && and false for
    /// ||. List: one entry per child, true when the child ended with &.
    std::vector<bool> flags;

    /// For: the loop variable. Function: the function name. Case: the word.
    /// Coproc: the name given, or empty for COPROC.
    std::string name;

    /// For: false when there was no `in`, which iterates over "$@".
    bool has_in = false;

    /// For: a bash select, which shows the words as a menu and reads the
    /// choice, instead of a for.
    bool select = false;

    /// Case: the patterns of each item, raw; the bodies are in `children`.
    std::vector<std::vector<std::string>> patterns;

    /// While, Until, For, Group, Subshell, Function: the body. If: the else
    /// branch, or null. While and Until keep their condition in children[0].
    NodePtr body;

    /// The source text the node was parsed from, for the transcript and for
    /// error messages. Only set on simple commands.
    std::string source;

    /// The line the node starts on, counted from 1, for the "line N" bash
    /// puts in the errors of a script.
    std::size_t line = 1;
};

/// A script that does not parse.
class SyntaxError : public std::runtime_error {
public:
    SyntaxError(std::string token, bool incomplete)
        : std::runtime_error(incomplete ? "unexpected end of input" : "syntax error near " + token),
          token_(std::move(token)),
          incomplete_(incomplete) {}

    /// The same, with what dash says about it: the token the grammar
    /// expected at this point, or a whole reason of its own such as
    /// "Unterminated quoted string".
    SyntaxError(std::string token, bool incomplete, std::string expected, std::string reason)
        : SyntaxError(std::move(token), incomplete) {
        expected_ = std::move(expected);
        reason_ = std::move(reason);
    }

    /// The token the parser stopped at, as bash names it in its message.
    [[nodiscard]] const std::string& token() const {
        return token_;
    }

    /// True when the script was cut short rather than wrong: an open quote,
    /// an `if` with no `fi`. An interactive shell asks for more input with
    /// its continuation prompt; a script gets the end of file error.
    [[nodiscard]] bool incomplete() const {
        return incomplete_;
    }

    /// The line the error is on, counted from 1.
    [[nodiscard]] std::size_t line() const {
        return line_;
    }

    void set_line(std::size_t line) {
        line_ = line;
    }

    /// The message dash prints after "Syntax error: ", such as
    /// `"fi" unexpected` or `end of file unexpected (expecting "done")`.
    [[nodiscard]] std::string dash_message() const;

    /// The message BusyBox ash prints after "syntax error: ", such as
    /// `unexpected "fi"` or `unexpected end of file (expecting "done")`.
    [[nodiscard]] std::string ash_message() const;

private:
    std::string token_;
    bool incomplete_ = false;
    std::string expected_;
    std::string reason_;
    std::size_t line_ = 1;
};

/// Which shell's grammar to parse. Dash is POSIX sh without the bash
/// additions: no [[ ]], (( )), function keyword, <<<, &> or |&. Ash is
/// BusyBox's shell: dash's grammar with [[ ]], the function keyword,
/// $'...', &> and &>> put back.
enum class Dialect : std::uint8_t {
    Bash,
    Dash,
    Ash,
};

/// Parse a whole script. Throws SyntaxError. Returns a List node, possibly
/// with no children for an empty or comment only script.
[[nodiscard]] NodePtr parse(std::string_view source, Dialect dialect = Dialect::Bash);

/// The index just past the quoting or substitution unit that starts at
/// `at`: a quoted string, $(...), ${...}, $((...)), `...`, a backslash
/// escape, or one plain character. The expander uses it to find where a
/// construct ends with exactly the rules the parser used, so it is given
/// the parser's dialect. Throws SyntaxError when the unit is not closed.
[[nodiscard]] std::size_t skip_unit(std::string_view text,
                                    std::size_t at,
                                    Dialect dialect = Dialect::Bash);

/// True for a valid shell variable name: a letter or underscore, then
/// letters, digits and underscores.
[[nodiscard]] bool is_name(std::string_view text);

/// The text of a NAME=value word split at the =, or an empty name when the
/// word is not an assignment.
struct Assignment {
    std::string name;
    std::string value;
    bool append = false;  ///< NAME+=value, bash only
};

[[nodiscard]] Assignment split_assignment(std::string_view word);

/// NAME[SUBSCRIPT]=value, bash's assignment to one array element, split
/// into its parts; an empty name when the word is not one.
struct ElementAssignment {
    std::string name;
    std::string subscript;
    std::string value;
    bool append = false;
};

[[nodiscard]] ElementAssignment split_element_assignment(std::string_view word);

/// The words of a compound assignment's list, the text between its
/// parentheses, each as it was typed. Throws SyntaxError on a stray
/// operator.
[[nodiscard]] std::vector<std::string> compound_words(std::string_view list);

}  // namespace arapuca::ssh::script
