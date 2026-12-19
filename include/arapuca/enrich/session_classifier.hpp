// Bot or likely human, decided from how a session was typed rather than from
// what was typed.
//
// The useful signal in a honeypot is rhythm. A script pastes a fixed command
// list at machine speed with almost no variation between commands, while a
// person pauses to read output, makes typing mistakes, and uses the line
// editor. None of that requires understanding the commands themselves, which
// is why this is a few arithmetic checks and not a model.
//
// The output is deliberately three valued. A two command session carries no
// evidence either way, and reporting Unknown is more honest, and more useful
// on a dashboard, than guessing.
//
// A second, separate axis asks whether a session is compatible with an
// LLM agent driving the shell: deliberate pauses between commands, no line
// editing, and verbose, comment carrying commands. Measured against
// scripted simulations (18 December 2026) the middle of the rhythm range
// is shared by jittered scripts, slow people and agents alike, so rhythm
// alone separates nothing there, and the content signals are ones a real
// agent may simply not leak. The label therefore says compatible, never
// detected: it is a triage hint for reading a transcript, with its reasons
// attached, and a person pasting long commands at a deliberate pace can
// earn it. The bot/human verdict above is unchanged by it.
#pragma once

#include <arapuca/core/limits.hpp>

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <list>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace arapuca::enrich {

enum class SessionClass : std::uint8_t { Unknown, Bot, LikelyHuman };

[[nodiscard]] std::string_view to_string(SessionClass verdict);

/// What the SSH session recorded while it was alive.
struct SessionSignals {
    /// Milliseconds between the arrival of consecutive commands, on the
    /// monotonic clock (see gap_ms). One entry per command after the first,
    /// so a session of N commands has N-1 gaps.
    /// One entry per recorded command after the first. Capped by
    /// limits::kMaxInterCommandGaps; record_gap() enforces it, so the
    /// vector cannot grow past the cap however long a session runs.
    std::vector<std::int64_t> inter_command_gaps_ms;

    /// Record one gap, unless the cap is already reached. The services end
    /// a session at the command cap, but the bound belongs here, on the
    /// vector itself, not as a consequence of a check somewhere else.
    void record_gap(std::int64_t gap_ms) {
        if (inter_command_gaps_ms.size() < limits::kMaxInterCommandGaps) {
            inter_command_gaps_ms.push_back(gap_ms);
        }
    }

    std::size_t command_count = 0;
    std::int64_t duration_ms = 0;
    /// Commands the fake shell did not recognize. A person mistypes, a script
    /// usually does not.
    std::size_t unknown_commands = 0;
    /// Backspace or arrow keys seen in the raw input stream.
    bool used_line_editing = false;
    /// Tab pressed. Almost conclusive on its own: a script has no reason to
    /// ask a remote shell to complete a word for it.
    bool used_tab_completion = false;

    /// Commands longer than kLongCommandChars. In the simulations an
    /// agent's commands ran a median of 15 characters against 6-7 for a
    /// bot, a jittered script and a person, with the long tail only on the
    /// agent side. A person pasting a one liner produces these too, which
    /// is why length is one family of evidence among several.
    std::size_t long_commands = 0;
    /// Commands that talk: a comment, or an echo/printf of a quoted phrase.
    /// Nobody scripting a honeypot narrates, and a person typing at a shell
    /// rarely does; an agent explaining itself to its own transcript does.
    std::size_t verbose_commands = 0;
    /// Shell segments across every line, so one exec line carrying four
    /// commands is not mistaken for a one command session.
    std::size_t total_segments = 0;

    /// Record one command line's shape. Only counts are kept, never the
    /// text: the command event already carries the line itself.
    void note_command(std::string_view line, std::size_t segments);
};

struct Classification {
    SessionClass verdict = SessionClass::Unknown;
    /// Negative leans bot, positive leans human, zero is no evidence. Kept in
    /// the event so a dashboard can show how confident the call was.
    double score = 0.0;
    /// Human readable explanation of which signals fired.
    std::string reason;
    /// Compatibility with an agent driven session, 0 to 1. Not a
    /// probability and not a detection; see the note at the top.
    double agent_score = 0.0;
    /// True only when the score clears kAgentCompatibleThreshold on at
    /// least two families of evidence.
    bool agent_compatible = false;
    /// Which agent compatible signals fired, in words. Never empty.
    std::string agent_reason;
};

/// A command longer than this counts as long. Set from the simulations:
/// the other classes produced none over 30 characters.
inline constexpr std::size_t kLongCommandChars = 30;

/// Score at or beyond which, with two families of evidence, a session is
/// labelled agent compatible. Set so deliberate pauses plus no line
/// editing (a jittered script, a slow person) stay below it.
inline constexpr double kAgentCompatibleThreshold = 0.50;

/// Minimum commands before a verdict other than Unknown is produced.
inline constexpr std::size_t kMinimumCommandsForVerdict = 3;

/// Score at or beyond which the verdict is decided. Set so that no single
/// weak signal decides on its own: a tab, a pause or a typo needs a second
/// signal beside it. Two signals are strong enough alone, each for a reason
/// given beside its weight: a median gap no person produces, and a line
/// corrected with the editor.
inline constexpr double kVerdictThreshold = 0.30;

/// Milliseconds from one command's arrival to the next, never negative.
/// Taken on the monotonic clock, because the wall clock can step backward
/// under NTP and a negative gap read as machine speed.
[[nodiscard]] inline std::int64_t gap_ms(std::chrono::steady_clock::time_point previous,
                                         std::chrono::steady_clock::time_point current) {
    const auto gap =
        std::chrono::duration_cast<std::chrono::milliseconds>(current - previous).count();
    return gap > 0 ? static_cast<std::int64_t>(gap) : std::int64_t{0};
}

/// Gaps needed before the rhythm signals (regularity and irregularity) are
/// trusted at all. The coefficient of variation over three or four samples is
/// noise, and treating it as evidence let a near constant four command session
/// outvote a tab completion, which is close to conclusive on its own.
inline constexpr std::size_t kMinimumGapsForRhythm = 5;

[[nodiscard]] Classification classify_session(const SessionSignals& signals);

/// The agent compatible axis on its own, for a producer with no shell
/// session to classify.
struct AgentCompatibility {
    double score = 0.0;
    bool compatible = false;
    std::string reason;
};

/// What one HTTP connection did, aggregated by the service. HTTP has no
/// session end to classify, so each request carries the running totals
/// and this assessment of them. The same honesty rule applies: an
/// adaptive enumeration that switches user agents is compatible with an
/// agent, and equally compatible with a person changing tools mid hunt.
struct HttpSignals {
    std::size_t requests = 0;
    /// TCP connections the requests arrived on. The service aggregates by
    /// source address over a window, because an agent opening a connection
    /// per request is the default, not the exception; the count rides
    /// along so the reason can say the evidence spans connections, which
    /// a shared address can merge from strangers.
    std::size_t connections = 1;
    std::size_t distinct_user_agents = 0;
    std::size_t distinct_paths = 0;
    /// A tool user agent (curl, a scripting library) and a browser one on
    /// the same connection.
    bool tool_and_browser_user_agent = false;
    std::vector<std::int64_t> inter_request_gaps_ms;
};

[[nodiscard]] AgentCompatibility http_agent_compatibility(const HttpSignals& signals);

/// Per-address HTTP aggregates over a sliding idle window, across
/// connections. An agent opening a connection per request never
/// accumulated anything within one connection, so the enumeration was
/// invisible; aggregating by address makes it visible, at the declared
/// cost that a shared address can merge strangers, which the connection
/// count in the signals exposes. Bounded: at most `cap` addresses (at
/// least one, whatever cap is asked for), the least recently seen
/// evicted first in O(1), each aggregate caps its hashes, keeps the
/// most recent gaps, and restarts at a maximum age so continuous
/// traffic at a reused address does not merge forever.
class HttpAddressAggregates {
public:
    explicit HttpAddressAggregates(std::size_t cap = 4096) : cap_(std::max<std::size_t>(cap, 1)) {}

    /// Fold one request in and return the address's running signals.
    /// User agents and paths arrive hashed: the counts are the signal.
    HttpSignals observe(const std::string& address,
                        int port,
                        std::size_t user_agent_hash,
                        std::size_t path_hash,
                        bool tool_user_agent,
                        bool browser_user_agent,
                        std::int64_t now_ms);

    [[nodiscard]] std::size_t size() const {
        return entries_.size();
    }

private:
    struct Entry {
        std::int64_t first_seen_ms = 0;
        std::int64_t last_seen_ms = 0;
        std::list<std::string>::iterator recency;
        std::size_t requests = 0;
        std::unordered_set<std::size_t> user_agents;
        std::unordered_set<std::size_t> paths;
        std::unordered_set<int> ports;
        std::vector<std::int64_t> gaps;
        bool tool_user_agent = false;
        bool browser_user_agent = false;
    };

    std::size_t cap_;
    std::unordered_map<std::string, Entry> entries_;
    /// Addresses by last observation, oldest first. Eviction took a
    /// scan of every entry under the service mutex for each new
    /// address at the cap; the list makes it the front element.
    std::list<std::string> recency_;
};

/// Helpers exposed for the tests, and because a dashboard query sometimes
/// wants the same numbers.
[[nodiscard]] double median(std::vector<std::int64_t> values);
[[nodiscard]] double coefficient_of_variation(const std::vector<std::int64_t>& values);

}  // namespace arapuca::enrich
