// Shell arithmetic, as in $((51*536+31)).
//
// Bots compute a number in the shell and compare it with the answer they
// expect: a fake shell that echoes "$((51*536+31))" back verbatim has told
// them what it is. This evaluator implements the bash arithmetic grammar on
// 64 bit integers, wrapping on overflow the way bash does, with no undefined
// behaviour on any input: division of the minimum by -1, shifts past the
// width and huge exponents are all defined here.
//
// Variables are read and written through callbacks, so the evaluator knows
// nothing about the interpreter. A variable whose value is itself an
// expression is evaluated recursively, as bash does, to a bounded depth.
#pragma once

#include <cstdint>
#include <functional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>

namespace arapuca::ssh {

/// An expression bash would refuse. The message is the part bash prints after
/// "bash: ", such as `1/0: division by 0 (error token is "0")`.
class ArithmeticError : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;

    /// For dash, which words its errors differently: the reason in dash's
    /// words ("division by zero", "expecting primary") and the expression as
    /// written. When `whole` is set the reason is the full message, as for
    /// "Illegal number: foo".
    ArithmeticError(const std::string& message,
                    std::string posix_reason,
                    std::string expression,
                    bool whole = false)
        : std::runtime_error(message),
          posix_reason_(std::move(posix_reason)),
          expression_(std::move(expression)),
          whole_(whole) {}

    [[nodiscard]] const std::string& posix_reason() const {
        return posix_reason_;
    }

    [[nodiscard]] const std::string& expression() const {
        return expression_;
    }

    [[nodiscard]] bool whole() const {
        return whole_;
    }

private:
    std::string posix_reason_;
    std::string expression_;
    bool whole_ = false;
};

struct ArithmeticHooks {
    /// The value of a variable, empty when unset.
    std::function<std::string(std::string_view)> get;
    /// Assign a variable, for = += ++ and the like.
    std::function<void(std::string_view, std::string)> set;
    /// Spend work units. Returns false when the budget is gone, which aborts
    /// the evaluation.
    std::function<bool(std::size_t)> charge;
    /// The arithmetic of dash: no **, ++, -- or comma, and a variable must
    /// hold a number, not an expression.
    bool posix = false;
};

[[nodiscard]] std::int64_t evaluate_arithmetic(std::string_view expression,
                                               const ArithmeticHooks& hooks,
                                               std::size_t depth = 0);

}  // namespace arapuca::ssh
