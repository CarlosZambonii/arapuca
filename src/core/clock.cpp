#include <arapuca/core/clock.hpp>

#include <array>
#include <ctime>

namespace arapuca::core {

std::string to_rfc3339_millis(TimePoint tp) {
    const auto since_epoch = tp.time_since_epoch();
    // floor, not duration_cast: a cast truncates toward zero, so a time before
    // 1970 got a negative millisecond part and printed the wrong second.
    const auto seconds = std::chrono::floor<std::chrono::seconds>(since_epoch);
    const auto millis =
        std::chrono::duration_cast<std::chrono::milliseconds>(since_epoch - seconds);

    const std::time_t time = seconds.count();
    std::tm utc{};
    // gmtime_r rather than gmtime: the writer thread is not the only caller,
    // and gmtime returns a shared static buffer.
    std::array<char, 32> buffer{};
    const std::size_t date_len =
        gmtime_r(&time, &utc) == nullptr
            ? 0
            : std::strftime(buffer.data(), buffer.size(), "%Y-%m-%dT%H:%M:%S", &utc);
    if (date_len == 0) {
        // A year the C library cannot format. A fixed sentinel that no real
        // event carries, rather than a plausible date that would be wrong.
        return "0000-00-00T00:00:00.000Z";
    }

    // The fractional part is written by hand rather than with snprintf. This
    // runs for every event, and avoiding a variadic call removes both the cost
    // and the question of whether anyone checked its return value.
    const auto fraction = static_cast<unsigned>(millis.count());
    std::string out(buffer.data(), date_len);
    out.push_back('.');
    out.push_back(static_cast<char>('0' + ((fraction / 100) % 10)));
    out.push_back(static_cast<char>('0' + ((fraction / 10) % 10)));
    out.push_back(static_cast<char>('0' + (fraction % 10)));
    out.push_back('Z');
    return out;
}

std::int64_t to_unix_millis(TimePoint tp) {
    return std::chrono::duration_cast<std::chrono::milliseconds>(tp.time_since_epoch()).count();
}

}  // namespace arapuca::core
