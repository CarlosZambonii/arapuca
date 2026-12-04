// A variable set for a scope and given back its old value however the scope
// is left.
//
// The interpreter leaves scopes by exceptions as often as by return: exit,
// return and a fatal error of dash all unwind through them. A value set by
// hand and reset by hand would stay wrong after any of those.
#pragma once

#include <utility>

namespace arapuca::util {

template<typename T>
class ScopedValue {
public:
    ScopedValue(T& variable, T value) : variable_(&variable), previous_(std::move(variable)) {
        variable = std::move(value);
    }

    ~ScopedValue() {
        *variable_ = std::move(previous_);
    }

    ScopedValue(const ScopedValue&) = delete;
    ScopedValue& operator=(const ScopedValue&) = delete;
    ScopedValue(ScopedValue&&) = delete;
    ScopedValue& operator=(ScopedValue&&) = delete;

private:
    T* variable_;
    T previous_;
};

}  // namespace arapuca::util
