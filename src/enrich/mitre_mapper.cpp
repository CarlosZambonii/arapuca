#include <arapuca/core/logging.hpp>
#include <arapuca/enrich/mitre_mapper.hpp>

#include <yaml-cpp/yaml.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <cstddef>
#include <fstream>
#include <initializer_list>
#include <optional>
#include <set>
#include <sstream>
#include <string>
#include <utility>

namespace arapuca::enrich {
namespace {

std::string lower(std::string_view input) {
    std::string out(input);
    std::transform(out.begin(), out.end(), out.begin(), [](unsigned char c) {
        return static_cast<char>(std::tolower(c));
    });
    return out;
}

std::optional<core::EventType> parse_event_type(std::string_view name) {
    using core::EventType;
    static constexpr std::array<std::pair<std::string_view, EventType>, 14> kNames = {{
        {"ssh.auth_attempt", EventType::SshAuthAttempt},
        {"ssh.session_start", EventType::SshSessionStart},
        {"ssh.command", EventType::SshCommand},
        {"ssh.channel_denied", EventType::SshChannelDenied},
        {"ssh.session_end", EventType::SshSessionEnd},
        {"telnet.auth_attempt", EventType::TelnetAuthAttempt},
        {"telnet.session_start", EventType::TelnetSessionStart},
        {"telnet.command", EventType::TelnetCommand},
        {"telnet.session_end", EventType::TelnetSessionEnd},
        {"http.request", EventType::HttpRequest},
        {"http.login_attempt", EventType::HttpLoginAttempt},
        {"capture.download", EventType::CaptureDownload},
        {"capture.vt_lookup", EventType::CaptureVtLookup},
        {"honeypot.lifecycle", EventType::HoneypotLifecycle},
    }};
    for (const auto& [text, type] : kNames) {
        if (text == name) {
            return type;
        }
    }
    return std::nullopt;
}

}  // namespace

std::optional<MatchKind> parse_match_kind(std::string_view name) {
    if (name == "contains") {
        return MatchKind::Contains;
    }
    if (name == "prefix") {
        return MatchKind::Prefix;
    }
    if (name == "equals") {
        return MatchKind::Equals;
    }
    if (name == "regex") {
        return MatchKind::Regex;
    }
    return std::nullopt;
}

namespace {

/// The SSH type a Telnet event shares its techniques with. A rule written
/// for ssh.command describes a command, whatever carried it, so it applies
/// to telnet.command too; a rule naming only telnet.command stays Telnet's.
std::optional<core::EventType> ssh_counterpart(core::EventType type) {
    switch (type) {
        case core::EventType::TelnetAuthAttempt:
            return core::EventType::SshAuthAttempt;
        case core::EventType::TelnetCommand:
            return core::EventType::SshCommand;
        case core::EventType::TelnetSessionStart:
            return core::EventType::SshSessionStart;
        case core::EventType::TelnetSessionEnd:
            return core::EventType::SshSessionEnd;
        default:
            return std::nullopt;
    }
}

}  // namespace

bool MitreRule::matches(core::EventType type, std::string_view subject) const {
    return match_span(type, subject).has_value();
}

std::optional<MatchSpan> MitreRule::match_span(core::EventType type,
                                               std::string_view subject) const {
    if (!event_types.empty()) {
        const auto listed = [this](core::EventType wanted) {
            return std::find(event_types.begin(), event_types.end(), wanted) != event_types.end();
        };
        const auto counterpart = ssh_counterpart(type);
        if (!listed(type) && !(counterpart && listed(*counterpart))) {
            return std::nullopt;
        }
    }

    if (subject.size() > MitreMapper::kMaxSubject) {
        subject = subject.substr(0, MitreMapper::kMaxSubject);
    }

    const std::string haystack = case_sensitive ? std::string(subject) : lower(subject);
    const std::string needle = case_sensitive ? pattern : lower(pattern);

    switch (kind) {
        case MatchKind::Contains: {
            const auto at = haystack.find(needle);
            if (at == std::string::npos) {
                return std::nullopt;
            }
            return MatchSpan{at, needle.size()};
        }
        case MatchKind::Prefix:
            if (!haystack.starts_with(needle)) {
                return std::nullopt;
            }
            return MatchSpan{0, needle.size()};
        case MatchKind::Equals:
            if (haystack != needle) {
                return std::nullopt;
            }
            return MatchSpan{0, haystack.size()};
        case MatchKind::Regex: {
            if (!compiled.has_value()) {
                return std::nullopt;
            }
            try {
                std::match_results<std::string::const_iterator> found;
                if (!std::regex_search(haystack, found, *compiled)) {
                    return std::nullopt;
                }
                return MatchSpan{static_cast<std::size_t>(found.position()),
                                 static_cast<std::size_t>(found.length())};
            } catch (const std::regex_error&) {
                // A regex that blows its complexity budget must not take the
                // session thread with it. No match is the safe answer.
                return std::nullopt;
            }
        }
    }
    return std::nullopt;
}

namespace {

/// Report keys a mapping does not know. A misspelled `technique` or `match`
/// is otherwise silently ignored and the rule loads half blind, the same way
/// a misspelled limit in arapuca.yaml used to. Same wording as
/// Config::check_keys; the loaders have no warnings channel, so it goes
/// straight to the log.
void warn_unknown_keys(const YAML::Node& node,
                       const std::string& section,
                       std::initializer_list<std::string_view> known) {
    if (!node.IsMap()) {
        return;
    }
    for (const auto& item : node) {
        const auto key = item.first.as<std::string>();
        if (std::find(known.begin(), known.end(), key) == known.end()) {
            core::log().warn("unknown key '{}.{}' ignored", section, key);
        }
    }
}

/// Build one rule, reporting every problem with the rule id so an operator can
/// find it in a file of dozens.
MitreRule parse_rule(const YAML::Node& node, std::size_t index) {
    const std::string where = "rule " + std::to_string(index);
    if (!node.IsMap()) {
        throw MitreError(where + " must be a mapping");
    }

    MitreRule rule;
    rule.id = node["id"] ? node["id"].as<std::string>() : ("rule-" + std::to_string(index));
    const std::string context = where + " (" + rule.id + ")";
    warn_unknown_keys(node,
                      "mitre rule " + rule.id,
                      {"id",
                       "technique_id",
                       "technique",
                       "tactic",
                       "pattern",
                       "case_sensitive",
                       "match",
                       "event_types"});

    if (!node["technique_id"] || !node["technique"] || !node["pattern"]) {
        throw MitreError(context + " needs technique_id, technique and pattern");
    }
    rule.technique_id = node["technique_id"].as<std::string>();
    rule.technique = node["technique"].as<std::string>();
    rule.tactic = node["tactic"] ? node["tactic"].as<std::string>() : std::string();
    // An ATT&CK id is T and four digits, with an optional sub-technique of a
    // dot and three digits. A typo here would publish a technique that does
    // not exist, on a public page.
    const auto& id = rule.technique_id;
    const auto digits = [&id](std::size_t from, std::size_t count) {
        return id.size() >= from + count &&
               std::all_of(id.begin() + static_cast<std::ptrdiff_t>(from),
                           id.begin() + static_cast<std::ptrdiff_t>(from + count),
                           [](char c) { return c >= '0' && c <= '9'; });
    };
    const bool well_formed = id.size() >= 5 && id[0] == 'T' && digits(1, 4) &&
                             (id.size() == 5 || (id.size() == 9 && id[5] == '.' && digits(6, 3)));
    if (!well_formed) {
        throw MitreError(context + " has technique_id '" + id +
                         "', expected T and four digits, optionally .and three");
    }
    if (rule.tactic.empty()) {
        throw MitreError(context + " needs a tactic");
    }
    rule.pattern = node["pattern"].as<std::string>();

    if (node["case_sensitive"]) {
        rule.case_sensitive = node["case_sensitive"].as<bool>();
    }

    if (node["match"]) {
        const auto name = node["match"].as<std::string>();
        const auto kind = parse_match_kind(name);
        if (!kind.has_value()) {
            std::string message = context;
            message += " has unknown match kind '";
            message += name;
            message += "', expected contains, prefix, equals or regex";
            throw MitreError(message);
        }
        rule.kind = *kind;
    }

    if (const YAML::Node types = node["event_types"]) {
        if (!types.IsSequence()) {
            throw MitreError(context + " event_types must be a sequence");
        }
        for (const auto& entry : types) {
            const auto name = entry.as<std::string>();
            const auto type = parse_event_type(name);
            if (!type.has_value()) {
                std::string message = context;
                message += " has unknown event type '";
                message += name;
                message += "'";
                throw MitreError(message);
            }
            rule.event_types.push_back(*type);
        }
    }

    if (rule.kind == MatchKind::Regex) {
        try {
            // Compiled once at load, never per event. A broken expression is a
            // startup failure, which is the right time to find out.
            auto flags = std::regex::ECMAScript | std::regex::optimize;
            if (!rule.case_sensitive) {
                flags |= std::regex::icase;
            }
            rule.compiled.emplace(rule.pattern, flags);
        } catch (const std::regex_error& error) {
            throw MitreError(context + " has an invalid regex: " + error.what());
        }
    }

    return rule;
}

}  // namespace

MitreMapper MitreMapper::from_yaml(const std::string& yaml_text) {
    MitreMapper mapper;

    YAML::Node root;
    try {
        root = YAML::Load(yaml_text);
    } catch (const YAML::Exception& error) {
        throw MitreError(std::string("cannot parse MITRE rules: ") + error.what());
    }

    if (!root || root.IsNull()) {
        return mapper;
    }

    const YAML::Node rules = root.IsMap() ? root["rules"] : root;
    if (!rules || !rules.IsSequence()) {
        throw MitreError("MITRE rules must be a sequence under the key 'rules'");
    }
    if (root.IsMap()) {
        warn_unknown_keys(root, "mitre", {"rules"});
    }

    mapper.rules_.reserve(rules.size());
    std::set<std::string> seen;
    for (std::size_t index = 0; index < rules.size(); ++index) {
        // parse_rule throws MitreError for a rule that is wrong, but a value
        // of the wrong YAML type (a sequence where a string belongs, a word
        // where a bool belongs) throws YAML::BadConversion from .as<>(). That
        // is a rule error too, not a crash the operator has to decode: it
        // comes back as a MitreError naming the rule, like the rest.
        MitreRule rule;
        try {
            rule = parse_rule(rules[index], index);
        } catch (const YAML::Exception& error) {
            throw MitreError("rule " + std::to_string(index) +
                             " has a value of the wrong type: " + error.what());
        }
        // Rule ids are unique so a classification can name the rule that
        // produced it. A second rule with the same id is either dead or a
        // copy edited in one place only.
        if (!seen.insert(rule.id).second) {
            throw MitreError("rule " + std::to_string(index) + " repeats the id '" + rule.id + "'");
        }
        mapper.rules_.push_back(std::move(rule));
    }

    return mapper;
}

MitreMapper MitreMapper::from_file(const std::filesystem::path& path) {
    const std::ifstream input(path);
    if (!input) {
        throw MitreError("cannot open MITRE rules file: " + path.string());
    }
    std::ostringstream buffer;
    buffer << input.rdbuf();
    return from_yaml(buffer.str());
}

const MitreRule* MitreMapper::match_rule(core::EventType type, std::string_view subject) const {
    // Best match, not first match: every rule is tried, and the winner is
    // the earliest match in the subject, then the longest span at that
    // start. A general rule listed above a specific one no longer shadows
    // it. Exact ties keep file order, so the file still has a last word.
    // The cost is trying every rule instead of stopping at the first, which
    // is bounded: a few dozen rules over a capped subject, on the session
    // thread, same as one match already was.
    const MitreRule* best = nullptr;
    MatchSpan best_span{std::string_view::npos, 0};
    for (const auto& rule : rules_) {
        const auto span = rule.match_span(type, subject);
        if (!span.has_value()) {
            continue;
        }
        if (best == nullptr || span->start < best_span.start ||
            (span->start == best_span.start && span->length > best_span.length)) {
            best = &rule;
            best_span = *span;
        }
    }
    return best;
}

std::optional<core::Mitre> MitreMapper::match(core::EventType type,
                                              std::string_view subject) const {
    const MitreRule* rule = match_rule(type, subject);
    if (rule == nullptr) {
        return std::nullopt;
    }
    return core::Mitre{rule->technique_id, rule->technique, rule->tactic};
}

}  // namespace arapuca::enrich
