// A depth counter that goes back down however the scope is left.
//
// The parser, the interpreter and the arithmetic evaluator are recursive and
// bound their recursion by counting it. The count must drop on every exit,
// including the exceptions that carry break, return and exit through the
// interpreter, so it is held by an object rather than decremented by hand.
#pragma once

#include <cstddef>

namespace arapuca::util {

class ScopedCounter {
public:
    explicit ScopedCounter(std::size_t& counter) : counter_(&counter) {
        ++*counter_;
    }

    ~ScopedCounter() {
        --*counter_;
    }

    ScopedCounter(const ScopedCounter&) = delete;
    ScopedCounter& operator=(const ScopedCounter&) = delete;
    ScopedCounter(ScopedCounter&&) = delete;
    ScopedCounter& operator=(ScopedCounter&&) = delete;

private:
    std::size_t* counter_;
};

}  // namespace arapuca::util
