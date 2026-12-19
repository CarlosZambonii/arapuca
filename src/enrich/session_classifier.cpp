#include <arapuca/enrich/session_classifier.hpp>

#include <algorithm>
#include <cmath>
#include <iterator>
#include <numeric>
#include <sstream>
#include <utility>

namespace arapuca::enrich {
namespace {

// Weights. They are small integers over ten rather than tuned constants,
// because the point is a readable explanation on a dashboard, not accuracy to
// the third decimal. Read them against kVerdictThreshold (0.30).
//
// The gaps are measured from one command's arrival to the next, so they hold
// the attacker's think time and the network round trip, and not the time the
// shell took to answer.
//
// Decides alone:
//   machine speed  a median under 200 ms over at least two gaps. Reading a
//                  prompt and typing a command takes a person longer, every
//                  time.
//   fast           a median of 200 to 600 ms. A script that waits for each
//                  prompt lands here once the round trip from another
//                  continent is added; before this weight decided alone,
//                  those sessions all stayed unknown.
//   metronome      five or more gaps with almost no variation.
//   line editing   backspace or arrows: nothing scripted corrects itself.
// Needs a second signal:
//   tab, a long median pause, an irregular rhythm, unrecognised commands.
//   Each is common in people and possible in a script (a tab in a pasted
//   string, a sleep between commands, a dictionary of probes).
constexpr double kMachineSpeedWeight = -0.60;
constexpr double kFastWeight = -0.30;
constexpr double kDeliberateWeight = 0.20;
constexpr double kMetronomeWeight = -0.30;
constexpr double kIrregularWeight = 0.20;
constexpr double kLineEditingWeight = 0.40;
constexpr double kTabCompletionWeight = 0.25;
constexpr double kTypoWeight = 0.15;

constexpr double kMachineSpeedMs = 200.0;
constexpr double kFastMs = 600.0;
constexpr double kDeliberateMs = 1200.0;
constexpr double kMetronomeCv = 0.20;
constexpr double kIrregularCv = 0.60;

// Agent compatibility weights, read against kAgentCompatibleThreshold
// (0.50). No family decides alone: narration is the strongest single
// signal and still needs a second family beside it.
constexpr double kVerboseWeight = 0.35;
constexpr double kVerboseOnceWeight = 0.20;
constexpr double kLongCommandsWeight = 0.25;
constexpr double kDeliberatePaceWeight = 0.20;
constexpr double kNoEditingWeight = 0.10;
// A median gap under this leaves no room for a model to have read the
// output and answered, whatever the commands look like; and a session
// corrected with the line editor or completed with tab is a person at a
// terminal until proven otherwise. Either caps the score below the label.
constexpr double kAgentScoreCap = 0.40;
constexpr double kAgentPaceMinMs = 1200.0;
constexpr double kAgentPaceMaxMs = 10000.0;

std::string_view trimmed(std::string_view line) {
    const std::size_t first = line.find_first_not_of(" \t\r\n");
    if (first == std::string_view::npos) {
        return {};
    }
    const std::size_t last = line.find_last_not_of(" \t\r\n");
    return line.substr(first, last - first + 1);
}

// A trailing comment of two or more words, outside any quotes: the agent
// explaining the command it just ran. A hash inside a quoted string or a
// URL fragment is not a comment, and a one word comment is a marker.
bool trailing_comment(std::string_view line) {
    char quote = '\0';
    for (std::size_t i = 0; i + 1 < line.size(); ++i) {
        const char c = line[i];
        if (quote != '\0') {
            if (c == quote) {
                quote = '\0';
            }
            continue;
        }
        if (c == '"' || c == '\'') {
            quote = c;
            continue;
        }
        if (c == ' ' && line[i + 1] == '#') {
            const std::string_view comment = trimmed(line.substr(i + 2));
            return comment.find(' ') != std::string_view::npos;
        }
    }
    return false;
}

// Narration: a comment (leading or trailing), markdown leaked into the
// shell, or an echo/printf of a quoted phrase with spaces in it. Not the
// echo of a marker a script checks for, which is one word.
bool narrates(std::string_view line) {
    if (line.starts_with("#") || line.starts_with("**") || line.starts_with("```")) {
        return true;
    }
    if (trailing_comment(line)) {
        return true;
    }
    for (const std::string_view verb : {"echo ", "printf "}) {
        if (!line.starts_with(verb)) {
            continue;
        }
        const std::size_t quote = line.find_first_of("\"'", verb.size());
        if (quote == std::string_view::npos) {
            return false;
        }
        const std::size_t close = line.find(line[quote], quote + 1);
        if (close == std::string_view::npos) {
            return false;
        }
        const std::string_view phrase = line.substr(quote + 1, close - quote - 1);
        return phrase.find(' ') != std::string_view::npos &&
               phrase.find(' ', phrase.find(' ') + 1) != std::string_view::npos;
    }
    return false;
}

void note(std::ostringstream& reason, bool& first, const std::string& text) {
    if (!first) {
        reason << ", ";
    }
    reason << text;
    first = false;
}

}  // namespace

std::string_view to_string(SessionClass verdict) {
    // clang-format off
    switch (verdict) {
        case SessionClass::Bot:         return "bot";
        case SessionClass::LikelyHuman: return "likely_human";
        case SessionClass::Unknown:     return "unknown";
    }
    // clang-format on
    return "unknown";
}

double median(std::vector<std::int64_t> values) {
    if (values.empty()) {
        return 0.0;
    }
    std::sort(values.begin(), values.end());
    const std::size_t middle = values.size() / 2;
    if (values.size() % 2 == 1) {
        return static_cast<double>(values[middle]);
    }
    return (static_cast<double>(values[middle - 1]) + static_cast<double>(values[middle])) / 2.0;
}

double coefficient_of_variation(const std::vector<std::int64_t>& values) {
    if (values.size() < 2) {
        return 0.0;
    }

    const double sum =
        std::accumulate(values.begin(), values.end(), 0.0, [](double acc, std::int64_t value) {
            return acc + static_cast<double>(value);
        });
    const double mean = sum / static_cast<double>(values.size());
    if (mean <= 0.0) {
        return 0.0;
    }

    double variance = 0.0;
    for (const std::int64_t value : values) {
        const double delta = static_cast<double>(value) - mean;
        variance += delta * delta;
    }
    variance /= static_cast<double>(values.size());

    return std::sqrt(variance) / mean;
}

void SessionSignals::note_command(std::string_view line, std::size_t segments) {
    total_segments += segments;
    const std::string_view text = trimmed(line);
    if (text.size() > kLongCommandChars) {
        ++long_commands;
    }
    if (narrates(text)) {
        ++verbose_commands;
    }
}

namespace {

// The agent compatible axis. Kept apart from the verdict scoring so the
// two questions, scripted or human and agent compatible or not, cannot
// borrow each other's evidence.
void score_agent_compatibility(const SessionSignals& signals, Classification& result) {
    std::ostringstream reason;
    bool first = true;
    double score = 0.0;
    int families = 0;

    if (signals.verbose_commands >= 2) {
        score += kVerboseWeight;
        ++families;
        note(reason, first, std::to_string(signals.verbose_commands) + " narrating commands");
    } else if (signals.verbose_commands == 1) {
        score += kVerboseOnceWeight;
        ++families;
        note(reason, first, "a narrating command");
    }

    const std::size_t commands = std::max(signals.command_count, std::size_t{1});
    if (signals.long_commands >= 3 && signals.long_commands * 4 >= commands) {
        score += kLongCommandsWeight;
        ++families;
        note(reason, first, std::to_string(signals.long_commands) + " long commands");
    }

    const double gap = median(signals.inter_command_gaps_ms);
    bool deliberate = false;
    if (signals.inter_command_gaps_ms.size() >= 2 && gap >= kAgentPaceMinMs &&
        gap <= kAgentPaceMaxMs) {
        const double variation = coefficient_of_variation(signals.inter_command_gaps_ms);
        // Near constant is a sleep in a script; wildly irregular is a
        // person away from the keyboard. Inference pauses in the
        // simulations sat between, at a variation of about 0.28.
        // No exemption for short sessions: three near-identical gaps are
        // a metronome, not a deliberate pace, however few they are.
        deliberate = variation >= 0.10 && variation <= 0.65;
    }
    if (deliberate) {
        score += kDeliberatePaceWeight;
        ++families;
        note(reason,
             first,
             "median gap " + std::to_string(static_cast<long>(gap)) + "ms is a deliberate pace");
    }

    if (signals.command_count >= kMinimumCommandsForVerdict && !signals.used_line_editing &&
        !signals.used_tab_completion) {
        score += kNoEditingWeight;
        note(reason, first, "no line editing or tab completion");
    }

    if (signals.used_line_editing || signals.used_tab_completion) {
        score = std::min(score, kAgentScoreCap);
        note(reason, first, "line editing or tab completion caps this");
    }
    if (signals.inter_command_gaps_ms.size() >= 2 && gap < kFastMs) {
        score = std::min(score, kAgentScoreCap);
        note(reason, first, "median gap leaves no room to read output");
    }

    result.agent_score = std::clamp(score, 0.0, 1.0);
    result.agent_compatible = result.agent_score >= kAgentCompatibleThreshold && families >= 2 &&
                              signals.command_count >= kMinimumCommandsForVerdict;
    result.agent_reason = first ? "no agent compatible signals" : reason.str();
}

}  // namespace

Classification classify_session(const SessionSignals& signals) {
    Classification result;
    score_agent_compatibility(signals, result);

    if (signals.command_count < kMinimumCommandsForVerdict) {
        result.verdict = SessionClass::Unknown;
        result.reason = "too few commands for a verdict";
        return result;
    }

    std::ostringstream reason;
    bool first = true;
    double score = 0.0;

    const double gap = median(signals.inter_command_gaps_ms);
    if (!signals.inter_command_gaps_ms.empty()) {
        if (gap < kMachineSpeedMs) {
            score += kMachineSpeedWeight;
            note(reason,
                 first,
                 "median gap " + std::to_string(static_cast<long>(gap)) +
                     "ms is below human typing speed");
        } else if (gap < kFastMs) {
            score += kFastWeight;
            note(reason,
                 first,
                 "median gap " + std::to_string(static_cast<long>(gap)) + "ms is fast");
        } else if (gap > kDeliberateMs) {
            score += kDeliberateWeight;
            note(reason,
                 first,
                 "median gap " + std::to_string(static_cast<long>(gap)) +
                     "ms suggests reading output");
        }
    }

    // Rhythm needs enough samples to mean anything. Below the threshold the
    // spread of two or three gaps says nothing about whether a person or a
    // script produced them.
    if (signals.inter_command_gaps_ms.size() >= kMinimumGapsForRhythm) {
        const double variation = coefficient_of_variation(signals.inter_command_gaps_ms);
        if (variation < kMetronomeCv) {
            score += kMetronomeWeight;
            note(reason, first, "timing is near constant, which is scripted");
        } else if (variation > kIrregularCv) {
            score += kIrregularWeight;
            note(reason, first, "timing is irregular");
        }
    }

    if (signals.used_tab_completion) {
        score += kTabCompletionWeight;
        note(reason, first, "tab completion used");
    }
    if (signals.used_line_editing) {
        score += kLineEditingWeight;
        note(reason, first, "line editing used");
    }
    if (signals.unknown_commands > 0) {
        score += kTypoWeight;
        note(reason,
             first,
             std::to_string(signals.unknown_commands) +
                 " unrecognized commands, possibly typing mistakes");
    }

    score = std::clamp(score, -1.0, 1.0);
    result.score = score;

    if (score <= -kVerdictThreshold) {
        result.verdict = SessionClass::Bot;
    } else if (score >= kVerdictThreshold) {
        result.verdict = SessionClass::LikelyHuman;
    } else {
        result.verdict = SessionClass::Unknown;
    }

    result.reason = first ? "no distinguishing signals" : reason.str();
    return result;
}

HttpSignals HttpAddressAggregates::observe(const std::string& address,
                                           int port,
                                           std::size_t user_agent_hash,
                                           std::size_t path_hash,
                                           bool tool_user_agent,
                                           bool browser_user_agent,
                                           std::int64_t now_ms) {
    // Long enough for an agent pausing between steps, short enough that
    // yesterday's scanner does not merge with today's visitor at a reused
    // address.
    constexpr std::int64_t kIdleMs = 10LL * 60 * 1000;
    // Continuous traffic never goes idle, so the idle window alone let
    // one aggregate merge a reused address for as long as it kept
    // talking. An hour is longer than an enumeration session and short
    // enough that the next tenant of the address starts clean.
    constexpr std::int64_t kMaxAgeMs = 60LL * 60 * 1000;
    // Gaps kept per address, the most recent ones: the first 64 judged
    // a long enumeration on its opening burst forever.
    constexpr std::size_t kMaxGaps = 64;

    auto found = entries_.find(address);
    const bool expired =
        found != entries_.end() && (now_ms - found->second.last_seen_ms >= kIdleMs ||
                                    now_ms - found->second.first_seen_ms >= kMaxAgeMs);
    if (found == entries_.end() || expired) {
        if (expired) {
            recency_.erase(found->second.recency);
            entries_.erase(found);
        }
        while (entries_.size() >= cap_) {
            entries_.erase(recency_.front());
            recency_.pop_front();
        }
        recency_.push_back(address);
        Entry fresh;
        fresh.first_seen_ms = now_ms;
        fresh.last_seen_ms = now_ms;
        fresh.recency = std::prev(recency_.end());
        found = entries_.emplace(address, std::move(fresh)).first;
    } else {
        recency_.splice(recency_.end(), recency_, found->second.recency);
    }
    Entry& entry = found->second;
    if (entry.requests > 0) {
        entry.gaps.push_back(std::max<std::int64_t>(0, now_ms - entry.last_seen_ms));
        if (entry.gaps.size() > kMaxGaps) {
            entry.gaps.erase(entry.gaps.begin());
        }
    }
    entry.last_seen_ms = now_ms;
    ++entry.requests;
    if (entry.ports.size() < 64) {
        entry.ports.insert(port);
    }
    if (entry.user_agents.size() < 16) {
        entry.user_agents.insert(user_agent_hash);
    }
    if (entry.paths.size() < 64) {
        entry.paths.insert(path_hash);
    }
    entry.tool_user_agent = entry.tool_user_agent || tool_user_agent;
    entry.browser_user_agent = entry.browser_user_agent || browser_user_agent;

    HttpSignals signals;
    signals.requests = entry.requests;
    signals.connections = entry.ports.size();
    signals.distinct_user_agents = entry.user_agents.size();
    signals.distinct_paths = entry.paths.size();
    signals.tool_and_browser_user_agent = entry.tool_user_agent && entry.browser_user_agent;
    signals.inter_request_gaps_ms = entry.gaps;
    return signals;
}

}  // namespace arapuca::enrich

namespace arapuca::enrich {
namespace {

// HTTP weights, read against the same threshold. Switching user agents
// mid connection is the strongest single signal and still needs a second
// family: enumeration across paths, or a deliberate pace.
constexpr double kUserAgentSwitchWeight = 0.35;
constexpr double kEnumerationWeight = 0.20;
constexpr double kHttpPaceWeight = 0.20;
constexpr std::size_t kMinimumRequestsForAgentLabel = 4;
constexpr std::size_t kEnumerationPaths = 4;

}  // namespace

AgentCompatibility http_agent_compatibility(const HttpSignals& signals) {
    AgentCompatibility result;
    std::ostringstream reason;
    bool first = true;
    double score = 0.0;
    int families = 0;

    if (signals.distinct_user_agents >= 2) {
        score += kUserAgentSwitchWeight;
        ++families;
        const std::string span =
            signals.connections > 1
                ? " across " + std::to_string(signals.connections) + " connections from one address"
                : " on one connection";
        note(reason,
             first,
             std::to_string(signals.distinct_user_agents) + " user agents" + span +
                 (signals.tool_and_browser_user_agent ? ", tool and browser" : ""));
    }
    if (signals.distinct_paths >= kEnumerationPaths) {
        score += kEnumerationWeight;
        ++families;
        note(reason, first, std::to_string(signals.distinct_paths) + " distinct paths");
    }
    const double gap = median(signals.inter_request_gaps_ms);
    // The same variation gate as the shell axis: a metronome at a
    // deliberate-looking pace is a sleep in a script, and without the
    // gate enumeration plus a fixed sleep earned the pace family.
    const double variation = coefficient_of_variation(signals.inter_request_gaps_ms);
    if (signals.inter_request_gaps_ms.size() >= 2 && gap >= kAgentPaceMinMs &&
        gap <= kAgentPaceMaxMs && variation >= 0.10 && variation <= 0.65) {
        score += kHttpPaceWeight;
        ++families;
        note(reason,
             first,
             "median gap " + std::to_string(static_cast<long>(gap)) + "ms is a deliberate pace");
    }
    if (signals.inter_request_gaps_ms.size() >= 2 && gap < kFastMs) {
        score = std::min(score, kAgentScoreCap);
        note(reason, first, "median gap leaves no room to read output");
    }

    result.score = std::clamp(score, 0.0, 1.0);
    result.compatible = result.score >= kAgentCompatibleThreshold && families >= 2 &&
                        signals.requests >= kMinimumRequestsForAgentLabel;
    result.reason = first ? "no agent compatible signals" : reason.str();
    return result;
}

}  // namespace arapuca::enrich
