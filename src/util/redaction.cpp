#include <arapuca/core/limits.hpp>
#include <arapuca/util/redaction.hpp>

#include <algorithm>
#include <array>
#include <cctype>
#include <charconv>
#include <cstdint>
#include <format>
#include <span>
#include <string>
#include <utility>
#include <vector>

namespace arapuca::util {
namespace {

constexpr std::array<char, 16> kHex = {
    '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'a', 'b', 'c', 'd', 'e', 'f'};

/// Length of the UTF-8 sequence a lead byte announces, or 0 if it is not a
/// valid lead byte.
std::size_t sequence_length(unsigned char lead) {
    if (lead < 0x80U) {
        return 1;
    }
    if ((lead & 0xE0U) == 0xC0U) {
        return 2;
    }
    if ((lead & 0xF0U) == 0xE0U) {
        return 3;
    }
    if ((lead & 0xF8U) == 0xF0U) {
        return 4;
    }
    return 0;  // continuation byte or an invalid 5 or 6 byte lead
}

/// Validate a full sequence, rejecting overlong encodings, surrogates and
/// anything above U+10FFFF. Those are exactly the inputs that make a naive
/// decoder disagree with the JSON serializer.
bool is_valid_sequence(std::string_view input, std::size_t pos, std::size_t len) {
    if (pos + len > input.size()) {
        return false;
    }
    const auto byte_at = [&](std::size_t i) { return static_cast<unsigned char>(input[pos + i]); };

    for (std::size_t i = 1; i < len; ++i) {
        if ((byte_at(i) & 0xC0U) != 0x80U) {
            return false;
        }
    }

    const unsigned char lead = byte_at(0);
    std::uint32_t code_point = 0;
    switch (len) {
        case 1:
            return true;
        case 2:
            code_point = ((lead & 0x1FU) << 6) | (byte_at(1) & 0x3FU);
            return code_point >= 0x80U;
        case 3:
            code_point =
                ((lead & 0x0FU) << 12) | ((byte_at(1) & 0x3FU) << 6) | (byte_at(2) & 0x3FU);
            return code_point >= 0x800U && (code_point < 0xD800U || code_point > 0xDFFFU);
        case 4:
            code_point = ((lead & 0x07U) << 18) | ((byte_at(1) & 0x3FU) << 12) |
                         ((byte_at(2) & 0x3FU) << 6) | (byte_at(3) & 0x3FU);
            return code_point >= 0x10000U && code_point <= 0x10FFFFU;
        default:
            return false;
    }
}

void append_escape(std::string& out, unsigned char byte) {
    out.push_back('\\');
    out.push_back('x');
    // Both indices are masked to four bits and kHex holds exactly sixteen
    // entries, so the bound is a property of the expression. This runs once
    // per escaped byte of attacker input, which is the hot path under a flood.
    // NOLINTBEGIN(cppcoreguidelines-pro-bounds-constant-array-index)
    out.push_back(kHex[(byte >> 4U) & 0x0FU]);
    out.push_back(kHex[byte & 0x0FU]);
    // NOLINTEND(cppcoreguidelines-pro-bounds-constant-array-index)
}

bool is_control(unsigned char byte) {
    return byte < 0x20U || byte == 0x7FU;
}

/// A valid UTF-8 sequence that is still a control: the C1 range (U+0080 to
/// U+009F), and the bidirectional overrides, embeddings, isolates and marks
/// that make a terminal or a dashboard show text in a different order from
/// the one it is stored in (U+061C, U+200E, U+200F, U+202A to U+202E,
/// U+2066 to U+2069).
bool is_encoded_control(std::string_view input, std::size_t pos, std::size_t len) {
    const auto at = [&](std::size_t offset) {
        return static_cast<unsigned char>(input[pos + offset]);
    };
    if (len == 2) {
        return (at(0) == 0xC2U && at(1) <= 0x9FU) || (at(0) == 0xD8U && at(1) == 0x9CU);
    }
    if (len == 3 && at(0) == 0xE2U && at(1) == 0x80U) {
        return at(2) == 0x8EU || at(2) == 0x8FU || (at(2) >= 0xAAU && at(2) <= 0xAEU);
    }
    if (len == 3 && at(0) == 0xE2U && at(1) == 0x81U) {
        return at(2) >= 0xA6U && at(2) <= 0xA9U;
    }
    return false;
}

}  // namespace

bool sensitive_key(std::string_view key) {
    std::string decoded;
    for (std::size_t i = 0; i < key.size(); ++i) {
        unsigned byte = static_cast<unsigned char>(key[i]);
        if (key[i] == '%' && i + 2 < key.size()) {
            const char* end = key.data() + i + 3;
            unsigned value = 0;
            const auto result = std::from_chars(key.data() + i + 1, end, value, 16);
            if (result.ptr == end && result.ec == std::errc{}) {
                byte = value;
                i += 2;
            }
        }
        decoded += static_cast<char>(std::tolower(static_cast<unsigned char>(byte)));
    }
    // Substrings catch the long spellings (user_password, X-Amz-Credential).
    // The short names are matched whole, because as substrings they would
    // swallow ordinary fields such as "side" or "design".
    constexpr std::array<std::string_view, 14> kSensitiveParts{"token",
                                                               "key",
                                                               "auth",
                                                               "pass",
                                                               "pwd",
                                                               "secret",
                                                               "cookie",
                                                               "session",
                                                               "sessid",
                                                               "signature",
                                                               "credential",
                                                               "private",
                                                               "bearer",
                                                               "jwt"};
    constexpr std::array<std::string_view, 6> kSensitiveNames{
        "pw", "psw", "sid", "sig", "code", "otp"};
    return std::ranges::any_of(
               kSensitiveParts,
               [&decoded](auto name) { return decoded.find(name) != std::string::npos; }) ||
           std::ranges::any_of(kSensitiveNames, [&decoded](auto name) { return decoded == name; });
}

namespace {

// A URL nested in a parameter can nest another; the bound keeps an attacker
// from turning that into deep recursion.
constexpr int kMaxNestedUrls = 4;

/// Whether a value holds a URL that was percent-encoded into it, as a
/// redirect_uri or a callback does: "%3A%2F%2F" in any case.
bool holds_encoded_url(std::string_view value) {
    constexpr std::string_view kEncoded = "%3a%2f%2f";
    constexpr std::string_view kDoubleEncoded = "%253a%252f%252f";
    std::string lower(value);
    std::ranges::transform(
        lower, lower.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return lower.find(kEncoded) != std::string::npos ||
           lower.find(kDoubleEncoded) != std::string::npos;
}

/// Each %XX of `value` as its byte; a % without two hex digits stays.
std::string percent_decoded(std::string_view value) {
    std::string decoded;
    for (std::size_t i = 0; i < value.size(); ++i) {
        unsigned byte = 0;
        const auto digits = value.substr(i + 1, 2);
        if (value[i] == '%' && digits.size() == 2 &&
            std::isxdigit(static_cast<unsigned char>(digits[0])) != 0 &&
            std::isxdigit(static_cast<unsigned char>(digits[1])) != 0) {
            const auto* end = std::span(digits).subspan(2).data();
            (void)std::from_chars(digits.data(), end, byte, 16);
            decoded += static_cast<char>(byte);
            i += 2;
        } else {
            decoded += value[i];
        }
    }
    return decoded;
}

/// Every byte but the unreserved ones of RFC 3986 as %XX.
std::string percent_encoded(std::string_view value) {
    std::string encoded;
    for (const char c : value) {
        const auto byte = static_cast<unsigned char>(c);
        if (std::isalnum(byte) != 0 || c == '-' || c == '.' || c == '_' || c == '~') {
            encoded += c;
        } else {
            encoded += std::format("%{:02X}", byte);
        }
    }
    return encoded;
}

// NOLINTBEGIN(misc-no-recursion): bounded by kMaxNestedUrls
std::string redact_url_at_depth(std::string_view url, int depth);

/// A value that holds a percent-encoded URL: decoded once and redacted as
/// a URL. It is encoded again only when the redaction changed it, so a
/// value with nothing to hide is recorded as it came.
std::string redact_encoded_url(std::string_view value, int depth) {
    const std::string decoded = percent_decoded(value);
    if (depth < kMaxNestedUrls && decoded.find("://") == std::string::npos &&
        holds_encoded_url(decoded)) {
        // Encoded twice: redact the inner encoding, then re-encode.
        const std::string inner = redact_encoded_url(decoded, depth + 1);
        return inner == decoded ? std::string(value) : percent_encoded(inner);
    }
    const std::string redacted = redact_url_at_depth(decoded, depth);
    return redacted == decoded ? std::string(value) : percent_encoded(redacted);
}

std::string redact_fields_at_depth(std::string_view fields, int depth) {
    std::string result;
    while (!fields.empty()) {
        const auto boundary = fields.find_first_of("&;");
        const auto field = fields.substr(0, boundary);
        const auto equals = field.find('=');
        if (equals != std::string_view::npos && sensitive_key(field.substr(0, equals))) {
            result += field.substr(0, equals + 1);
            result += "[redacted]";
        } else if (equals != std::string_view::npos && depth < kMaxNestedUrls &&
                   field.find("://", equals) != std::string_view::npos) {
            result += field.substr(0, equals + 1);
            result += redact_url_at_depth(field.substr(equals + 1), depth + 1);
        } else if (equals != std::string_view::npos && depth < kMaxNestedUrls &&
                   holds_encoded_url(field.substr(equals + 1))) {
            result += field.substr(0, equals + 1);
            result += redact_encoded_url(field.substr(equals + 1), depth + 1);
        } else {
            result += field;
        }
        if (boundary == std::string_view::npos) {
            break;
        }
        result += fields[boundary];
        fields.remove_prefix(boundary + 1);
    }
    return result;
}

std::string redact_url_at_depth(std::string_view url, int depth) {
    std::string result;
    const auto scheme = url.find("://");
    if (scheme != std::string_view::npos) {
        const auto start = scheme + 3;
        const auto authority = url.substr(start, url.find_first_of("/?#", start) - start);
        const auto userinfo = authority.rfind('@');
        if (userinfo != std::string_view::npos) {
            result += url.substr(0, start);
            url.remove_prefix(start + userinfo + 1);
        }
    }
    // The fragment never reaches the server, but it is recorded, and an
    // implicit OAuth flow puts the access token there.
    std::string_view fragment;
    const auto hash = url.find('#');
    if (hash != std::string_view::npos) {
        fragment = url.substr(hash + 1);
        url = url.substr(0, hash);
    }
    const auto query = url.find('?');
    result += url.substr(0, query);
    if (query != std::string_view::npos) {
        result += '?';
        result += redact_fields_at_depth(url.substr(query + 1), depth);
    }
    if (hash != std::string_view::npos) {
        result += '#';
        result += redact_fields_at_depth(fragment, depth);
    }
    return result;
}

// NOLINTEND(misc-no-recursion)

bool is_scheme_char(char character) {
    return std::isalnum(static_cast<unsigned char>(character)) != 0 || character == '+' ||
           character == '-' || character == '.';
}

bool is_token_char(char c) {
    return std::isalnum(static_cast<unsigned char>(c)) != 0 || c == '.' || c == '_' || c == '~' ||
           c == '+' || c == '/' || c == '=' || c == '-';
}

std::string lower_of(std::string_view text) {
    std::string lower(text);
    std::ranges::transform(
        lower, lower.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return lower;
}

/// Secrets that arrive without a URL around them: an Authorization
/// header, a bare token= assignment, userinfo with no scheme, and
/// the password piped or here-stringed into sudo -S. Each pattern
/// is narrow enough that ordinary command text survives.
// One forward pass per bare-secret shape. Each replacement moves the scan
// past itself, so the work is linear in the text: a line of thousands of
// matches costs one copy, not one copy and one rescan per match.
// "[redacted]" lowers to itself, so `lower` stays aligned with `result`.
// NOLINTNEXTLINE(readability-function-cognitive-complexity)
std::string redact_bare_secrets(std::string_view text) {
    constexpr std::string_view kRedacted = "[redacted]";
    std::string result(text);
    std::string lower = lower_of(result);
    const auto replace = [&result, &lower, kRedacted](std::size_t begin, std::size_t count) {
        result.replace(begin, count, kRedacted);
        lower.replace(begin, count, kRedacted);
    };
    // A stage collects its spans in order over the unchanged text, then
    // rebuilds once.
    std::vector<std::pair<std::size_t, std::size_t>> spans;
    const auto apply = [&result, &lower, &spans, kRedacted] {
        if (spans.empty()) {
            return;
        }
        std::string out;
        out.reserve(result.size() + spans.size() * kRedacted.size());
        std::size_t from = 0;
        for (const auto& [begin, count] : spans) {
            out.append(result, from, begin - from);
            out += kRedacted;
            from = begin + count;
        }
        out.append(result, from);
        result = std::move(out);
        lower = lower_of(result);
        spans.clear();
    };
    // Bearer / Basic credentials.
    for (const std::string_view scheme : {"bearer ", "basic "}) {
        for (std::size_t at = lower.find(scheme); at != std::string::npos;
             at = lower.find(scheme, at + 1)) {
            const std::size_t begin = at + scheme.size();
            std::size_t end = begin;
            while (end < result.size() && is_token_char(result[end])) {
                ++end;
            }
            if (end > begin) {
                spans.emplace_back(begin, end - begin);
                at = end - 1;
            }
        }
        apply();
    }
    // sudo -S <<<password
    if (lower.find("sudo") != std::string::npos) {
        const std::size_t here = result.find("<<<");
        if (here != std::string::npos) {
            std::size_t begin = here + 3;
            while (begin < result.size() && (result[begin] == ' ' || result[begin] == '\t')) {
                ++begin;
            }
            std::size_t end = begin;
            while (end < result.size() &&
                   std::string_view(" \t\r\n;|&'\"").find(result[end]) == std::string_view::npos) {
                ++end;
            }
            if (end > begin && result.substr(begin, end - begin) != kRedacted) {
                replace(begin, end - begin);
            }
        }
        // echo password | sudo -S ...
        for (const std::string_view producer : {"echo ", "printf "}) {
            const std::size_t pipe = result.find('|');
            if (pipe == std::string::npos || lower.find("sudo", pipe) == std::string::npos ||
                lower.find("-s", pipe) == std::string::npos) {
                break;
            }
            const std::size_t at = lower.find(producer);
            if (at == std::string::npos || at > pipe) {
                continue;
            }
            std::size_t begin = at + producer.size();
            while (begin < pipe && (result[begin] == ' ' || result[begin] == '-')) {
                // Skip echo's own flags (-n, -e) as whole words.
                std::size_t word_end = begin;
                while (word_end < pipe && result[word_end] != ' ') {
                    ++word_end;
                }
                if (result[begin] == '-' && word_end - begin <= 3) {
                    begin = word_end + 1;
                } else {
                    break;
                }
            }
            std::size_t end = begin;
            while (end < pipe && result[end] != ' ' && result[end] != '\t') {
                ++end;
            }
            if (end > begin && result.substr(begin, end - begin) != kRedacted) {
                replace(begin, end - begin);
            }
        }
    }
    // user:password@host with no scheme.
    for (std::size_t at = result.find('@'); at != std::string::npos;
         at = result.find('@', at + 1)) {
        std::size_t begin = at;
        while (begin > 0 && result[begin - 1] != '/' &&
               (is_token_char(result[begin - 1]) || result[begin - 1] == ':')) {
            --begin;
        }
        const std::size_t colon = result.find(':', begin);
        if (colon == std::string::npos || colon >= at || colon == begin) {
            continue;
        }
        if (result.substr(colon + 1, at - colon - 1) == kRedacted) {
            continue;
        }
        // The host side must look like a host, not a sentence.
        std::size_t host_end = at + 1;
        while (host_end < result.size() &&
               (std::isalnum(static_cast<unsigned char>(result[host_end])) != 0 ||
                result[host_end] == '.' || result[host_end] == '-')) {
            ++host_end;
        }
        if (host_end == at + 1) {
            continue;
        }
        spans.emplace_back(colon + 1, at - colon - 1);
    }
    apply();
    // Bare sensitive assignments: token=..., otp=..., private_key=...
    for (std::size_t at = result.find('='); at != std::string::npos;
         at = result.find('=', at + 1)) {
        std::size_t begin = at;
        while (begin > 0 && (std::isalnum(static_cast<unsigned char>(result[begin - 1])) != 0 ||
                             result[begin - 1] == '_' || result[begin - 1] == '-')) {
            --begin;
        }
        if (begin == at || !sensitive_key(std::string_view(result).substr(begin, at - begin))) {
            continue;
        }
        std::size_t end = at + 1;
        while (end < result.size() &&
               std::string_view(" \t\r\n;|&'\"").find(result[end]) == std::string_view::npos) {
            ++end;
        }
        if (end > at + 1 && result.substr(at + 1, end - at - 1) != kRedacted) {
            spans.emplace_back(at + 1, end - at - 1);
            at = end - 1;
        }
    }
    apply();
    return result;
}

}  // namespace

std::string redact_fields(std::string_view fields) {
    return redact_fields_at_depth(fields, 0);
}

std::string redact_url(std::string_view url) {
    return redact_url_at_depth(url, 0);
}

std::string redact_urls_in_text(std::string_view input) {
    const std::string owned = redact_bare_secrets(input);
    std::string_view text = owned;
    // Each "://" starts its own URL, so a second URL glued to the first with
    // ";" or "${IFS}" is redacted too. Shell metacharacters end a URL because
    // a bot command line is the usual input here.
    constexpr std::string_view kUrlEnd = " \t\r\n\"'<>;|$(){}`\\";
    constexpr std::string_view kWordEnd = " \t\r\n\"'<>|";
    std::string result;
    for (auto scheme = text.find("://"); scheme != std::string_view::npos;
         scheme = text.find("://")) {
        auto start = scheme;
        while (start > 0 && is_scheme_char(text[start - 1])) {
            --start;
        }
        result += text.substr(0, start);
        const auto end = text.find_first_of(kUrlEnd, scheme + 3);
        result += redact_url(text.substr(start, end - start));
        if (end == std::string_view::npos) {
            return result;
        }
        // A metacharacter ends the URL, not the shell word: in
        // "http://h/?a=$X&token=s" the rest of the word is still query string.
        // Redact its fields up to the end of the word or the next URL.
        auto word_end = std::min(text.find_first_of(kWordEnd, end), text.size());
        const auto next = text.find("://", end);
        if (next < word_end) {
            word_end = next;
            while (word_end > end && is_scheme_char(text[word_end - 1])) {
                --word_end;
            }
        }
        result += redact_fields(text.substr(end, word_end - end));
        text.remove_prefix(word_end);
    }
    result += text;
    return result;
}

Sanitized sanitize(std::string_view input, std::size_t max_bytes) {
    Sanitized result;
    result.text.reserve(input.size() < max_bytes ? input.size() : max_bytes);

    std::size_t pos = 0;
    while (pos < input.size()) {
        const auto byte = static_cast<unsigned char>(input[pos]);

        // Control characters and invalid bytes both become a visible escape,
        // which costs four output bytes. Checking the budget before appending
        // is what keeps the result from ever ending in a half written escape.
        if (is_control(byte)) {
            if (result.text.size() + 4 > max_bytes) {
                result.truncated = true;
                break;
            }
            append_escape(result.text, byte);
            ++pos;
            continue;
        }

        const std::size_t len = sequence_length(byte);
        if (len == 0 || !is_valid_sequence(input, pos, len)) {
            if (result.text.size() + 4 > max_bytes) {
                result.truncated = true;
                break;
            }
            append_escape(result.text, byte);
            ++pos;
            continue;
        }

        if (is_encoded_control(input, pos, len)) {
            if (result.text.size() + (4 * len) > max_bytes) {
                result.truncated = true;
                break;
            }
            for (std::size_t i = 0; i < len; ++i) {
                append_escape(result.text, static_cast<unsigned char>(input[pos + i]));
            }
            pos += len;
            continue;
        }

        if (result.text.size() + len > max_bytes) {
            result.truncated = true;
            break;
        }
        result.text.append(input.substr(pos, len));
        pos += len;
    }

    return result;
}

std::string sanitize_text(std::string_view input) {
    return sanitize(input, limits::kMaxEventStringField).text;
}

}  // namespace arapuca::util
