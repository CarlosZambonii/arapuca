// The coreutils that scripts pipe through: seq, wc, cut, tr, sort, uniq,
// rev, tee, basename, dirname, dd, yes, md5sum, sha256sum, base64 and expr.
//
// Each follows GNU coreutils 8.32 on Ubuntu 22.04 closely enough for the
// output a script reads back: formats, padding, error messages and exit
// statuses. Every one is bounded: output stops at a pipe's worth, inputs are
// already bounded by the interpreter, and none loops on its own input.

#include <arapuca/capture/hashing.hpp>
#include <arapuca/core/limits.hpp>
#include <arapuca/ssh/printf_format.hpp>
#include <arapuca/ssh/regex.hpp>
#include <arapuca/ssh/shell_text.hpp>
#include <arapuca/ssh/text_input.hpp>

#include <algorithm>
#include <array>
#include <cctype>
#include <cerrno>
#include <charconv>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <format>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace arapuca::ssh {

namespace {

/// Each tool names a missing file in its own words. The coreutils quote the
/// name only when it needs quoting; sed, mawk and util-linux rev never do.
std::string missing_file_error(const ShellContext& context,
                               std::string_view tool,
                               const std::string& file,
                               const std::string& given_reason = {}) {
    const std::string reason = given_reason.empty() ? context.missing_reason(file) : given_reason;
    const std::string name(tool);
    if (tool == "sed") {
        return "sed: can't read " + file + ": " + reason + "\n";
    }
    if (tool == "awk" || tool == "mawk") {
        return name + ": cannot open \"" + file + "\" (" + reason + ")\n";
    }
    if (tool == "rev") {
        return "rev: cannot open " + file + ": " + reason + "\n";
    }
    if (tool == "sort") {
        return "sort: cannot read: " + shell_quote(file) + ": " + reason + "\n";
    }
    return name + ": " + shell_quote(file) + ": " + reason + "\n";
}

}  // namespace

std::vector<TextSource> gather_sources(const ShellContext& context,
                                       const std::vector<std::string>& files,
                                       std::string_view tool,
                                       CommandOutcome& outcome) {
    std::size_t total = 0;
    return gather_sources(context, files, tool, outcome, total);
}

std::vector<TextSource> gather_sources(const ShellContext& context,
                                       const std::vector<std::string>& files,
                                       std::string_view tool,
                                       CommandOutcome& outcome,
                                       std::size_t& total) {
    std::vector<TextSource> sources;
    if (files.empty()) {
        sources.push_back({"-", context.input});
    }
    // The same operand given a thousand times is read a thousand times by
    // the real tools. Here what all the operands add up to is bounded, so a
    // repeated operand cannot multiply a large input.
    for (const auto& file : files) {
        if (total > limits::kMaxToolInputBytes) {
            break;
        }
        if (file == "-") {
            sources.push_back({"-", context.input});
            total += context.input.size();
            continue;
        }
        const VfsNode* node = context.find(file);
        if (node == nullptr) {
            outcome.error += missing_file_error(context, tool, file);
            outcome.status = tool == "sed" || tool == "awk" || tool == "sort" ? 2 : 1;
        } else if (node->is_directory) {
            outcome.error += std::string(tool) + ": " + shell_quote(file) + ": Is a directory\n";
            outcome.status = 1;
        } else if (!may_read(context,
                             context.vfs.canonical(context.resolve(file), true).value_or(file))) {
            outcome.error += missing_file_error(context, tool, file, "Permission denied");
            outcome.status = tool == "sed" || tool == "awk" || tool == "sort" ? 2 : 1;
        } else {
            sources.push_back({file, node->staged_content(limits::kMaxToolInputBytes * 32)});
            total += sources.back().text.size();
        }
    }
    return sources;
}

std::vector<std::string_view> split_lines(std::string_view text) {
    std::vector<std::string_view> lines;
    std::size_t start = 0;
    while (start < text.size()) {
        const auto end = text.find('\n', start);
        if (end == std::string_view::npos) {
            lines.push_back(text.substr(start));
            break;
        }
        lines.push_back(text.substr(start, end - start));
        start = end + 1;
    }
    return lines;
}

std::string join_lines(const std::vector<std::string>& lines) {
    std::string out;
    for (const auto& line : lines) {
        if (out.size() + line.size() + 1 > limits::kMaxPipeBytes) {
            break;
        }
        out += line;
        out += '\n';
    }
    return out;
}

namespace {

CommandOutcome usage_error(std::string_view tool, std::string_view message) {
    CommandOutcome outcome;
    outcome.error = std::string(tool) + ": " + std::string(message) + "\nTry '" +
                    std::string(tool) + " --help' for more information.\n";
    outcome.status = 1;
    return outcome;
}

/// Operands that are not options. "--" ends the options.
std::vector<std::string> operands_of(const std::vector<std::string>& argv) {
    std::vector<std::string> out;
    bool options = true;
    for (std::size_t i = 1; i < argv.size(); ++i) {
        const std::string& word = argv[i];
        if (options && word == "--") {
            options = false;
            continue;
        }
        if (options && word.size() > 1 && word[0] == '-') {
            continue;
        }
        out.push_back(word);
    }
    return out;
}

bool has_flag(const std::vector<std::string>& argv, char flag) {
    for (std::size_t i = 1; i < argv.size(); ++i) {
        const std::string& word = argv[i];
        if (word.size() > 1 && word[0] == '-' && word[1] != '-' &&
            word.find(flag) != std::string::npos) {
            return true;
        }
    }
    return false;
}

// --- seq ----------------------------------------------------------------------

struct SeqNumber {
    double value = 0;
    int decimals = 0;
};

std::optional<SeqNumber> seq_number(const std::string& text) {
    if (text.empty()) {
        return std::nullopt;
    }
    char* end = nullptr;
    errno = 0;
    const double value = std::strtod(text.c_str(), &end);
    if (end == nullptr || *end != '\0' || errno == ERANGE || !std::isfinite(value)) {
        return std::nullopt;
    }
    const auto dot = text.find('.');
    const int decimals = dot == std::string::npos ? 0 : static_cast<int>(text.size() - dot - 1);
    return SeqNumber{value, std::min(decimals, 20)};
}

std::string seq_format(double value, int decimals, std::size_t width) {
    std::string text;
    if (decimals == 0) {
        text = std::to_string(std::llround(value));
    } else {
        const double scale = std::pow(10.0, decimals);
        const auto scaled = std::llround(std::fabs(value) * scale);
        std::string digits = std::to_string(scaled);
        if (digits.size() <= static_cast<std::size_t>(decimals)) {
            digits.insert(0, static_cast<std::size_t>(decimals) + 1 - digits.size(), '0');
        }
        digits.insert(digits.size() - static_cast<std::size_t>(decimals), ".");
        text = (value < 0 ? "-" : "") + digits;
    }
    if (text.size() < width) {
        const bool negative = text.starts_with('-');
        text.insert(negative ? 1 : 0, width - text.size(), '0');
    }
    return text;
}

/// Validate a seq -f format the way GNU seq reports it: exactly one
/// floating conversion, no length modifier, no star. Nothing when it is
/// usable; the message without the "seq: " prefix otherwise.
std::optional<std::string> seq_format_error(std::string_view format) {
    std::size_t conversions = 0;
    for (std::size_t i = 0; i < format.size(); ++i) {
        if (format[i] != '%') {
            continue;
        }
        if (i + 1 < format.size() && format[i + 1] == '%') {
            ++i;  // %% is a literal percent, not a directive
            continue;
        }
        std::size_t at = i + 1;
        while (at < format.size() &&
               std::string_view("-+ #0").find(format[at]) != std::string_view::npos) {
            ++at;
        }
        if (at < format.size() && format[at] == '*') {
            return "format '" + std::string(format) + "' has unknown %* directive";
        }
        while (at < format.size() && std::isdigit(static_cast<unsigned char>(format[at])) != 0) {
            ++at;
        }
        if (at < format.size() && format[at] == '.') {
            ++at;
            while (at < format.size() &&
                   std::isdigit(static_cast<unsigned char>(format[at])) != 0) {
                ++at;
            }
        }
        if (at >= format.size()) {
            return "format '" + std::string(format) + "' ends in %";
        }
        if (std::string_view("aAeEfFgG").find(format[at]) == std::string_view::npos) {
            return "format '" + std::string(format) + "' has unknown %" +
                   std::string(1, format[at]) + " directive";
        }
        ++conversions;
        i = at;
    }
    if (conversions == 0) {
        return "format '" + std::string(format) + "' has no % directive";
    }
    if (conversions > 1) {
        return "format '" + std::string(format) + "' has too many % directives";
    }
    return std::nullopt;
}

// Keep GNU seq's option parsing and output in one place, as the
// program does.
// NOLINTNEXTLINE(readability-function-cognitive-complexity)
CommandOutcome cmd_seq(ShellContext& /*context*/, const std::vector<std::string>& argv) {
    std::string separator = "\n";
    std::string format;  ///< -f: a printf format for each number
    bool equal_width = false;
    std::vector<std::string> numbers;
    for (std::size_t i = 1; i < argv.size(); ++i) {
        const std::string& word = argv[i];
        if (word == "-s" && i + 1 < argv.size()) {
            separator = argv[++i];
        } else if (word.starts_with("-s") && word.size() > 2) {
            separator = word.substr(2);
        } else if (word == "-f" || word == "--format") {
            if (i + 1 < argv.size()) {
                format = argv[++i];
            }
        } else if (word.starts_with("--format=")) {
            format = word.substr(9);
        } else if (word.starts_with("-f") && word.size() > 2) {
            format = word.substr(2);
        } else if (word == "-w" || word == "--equal-width") {
            equal_width = true;
        } else {
            numbers.push_back(word);  // negative numbers too
        }
    }
    if (numbers.empty()) {
        return usage_error("seq", "missing operand");
    }
    if (numbers.size() > 3) {
        return usage_error("seq", "extra operand '" + numbers[3] + "'");
    }
    if (!format.empty()) {
        if (const auto error = seq_format_error(format)) {
            CommandOutcome outcome;
            outcome.error = "seq: " + *error + "\n";
            outcome.status = 1;
            return outcome;
        }
    }
    std::vector<SeqNumber> parsed;
    for (const auto& number : numbers) {
        const auto value = seq_number(number);
        if (!value) {
            return usage_error("seq", "invalid floating point argument: '" + number + "'");
        }
        parsed.push_back(*value);
    }
    const SeqNumber first = parsed.size() > 1 ? parsed[0] : SeqNumber{1, 0};
    const SeqNumber step = parsed.size() == 3 ? parsed[1] : SeqNumber{1, 0};
    const SeqNumber last = parsed.back();
    if (step.value == 0) {
        return usage_error("seq", "invalid Zero increment value: '" + numbers[1] + "'");
    }
    const int decimals = std::max(first.decimals, step.decimals);
    std::size_t width = 0;
    if (equal_width) {
        width = std::max(seq_format(first.value, decimals, 0).size(),
                         seq_format(last.value, decimals, 0).size());
    }

    CommandOutcome outcome;
    for (std::size_t n = 0;; ++n) {
        const double value = first.value + static_cast<double>(n) * step.value;
        if ((step.value > 0 && value > last.value + 1e-9) ||
            (step.value < 0 && value < last.value - 1e-9)) {
            break;
        }
        if (n > 0) {
            outcome.output += separator;
        }
        if (!format.empty()) {
            // The format does the rounding: the value goes in at full
            // precision, as the shortest string that reads back to it.
            // std::format's default for a double is that shortest form.
            const std::string argument = std::format("{}", value);
            outcome.output +=
                format_printf(format, {argument}, nullptr, limits::kMaxPipeBytes).text;
        } else {
            outcome.output += seq_format(value, decimals, width);
        }
        if (outcome.output.size() >= limits::kMaxPipeBytes) {
            break;
        }
    }
    if (!outcome.output.empty()) {
        outcome.output += '\n';
    }
    return outcome;
}

// --- wc -------------------------------------------------------------------------

struct WcCounts {
    std::size_t lines = 0;
    std::size_t words = 0;
    std::size_t bytes = 0;
    std::size_t chars = 0;  ///< UTF-8 characters: continuation bytes do not count
    std::size_t longest = 0;
};

WcCounts count_text(std::string_view text) {
    WcCounts counts;
    counts.bytes = text.size();
    bool in_word = false;
    std::size_t line_length = 0;
    for (const char c : text) {
        const auto byte = static_cast<unsigned char>(c);
        if ((byte & 0xC0U) != 0x80U) {
            ++counts.chars;
        }
        const bool space = std::isspace(byte) != 0;
        if (!space && !in_word) {
            ++counts.words;
        }
        in_word = !space;
        if (c == '\n') {
            ++counts.lines;
            counts.longest = std::max(counts.longest, line_length);
            line_length = 0;
        } else {
            ++line_length;
        }
    }
    counts.longest = std::max(counts.longest, line_length);
    return counts;
}

std::string wc_row(const WcCounts& counts,
                   std::string_view columns,
                   std::size_t width,
                   const std::string& name) {
    std::string row;
    for (const char column : columns) {
        std::size_t value = counts.longest;
        if (column == 'l') {
            value = counts.lines;
        } else if (column == 'w') {
            value = counts.words;
        } else if (column == 'c') {
            value = counts.bytes;
        } else if (column == 'm') {
            value = counts.chars;
        }
        std::string number = std::to_string(value);
        if (number.size() < width) {
            number.insert(0, width - number.size(), ' ');
        }
        if (!row.empty()) {
            row += ' ';
        }
        row += number;
    }
    if (name != "-" && !name.empty()) {
        row += ' ';
        row += name;
    }
    return row + "\n";
}

CommandOutcome cmd_wc(ShellContext& context, const std::vector<std::string>& argv) {
    std::string columns;
    for (const char flag : std::string_view("lwmcL")) {
        if (has_flag(argv, flag)) {
            columns.push_back(flag);
        }
    }
    if (columns.empty()) {
        columns = "lwc";
    }
    CommandOutcome outcome;
    const auto files = operands_of(argv);
    const auto sources = gather_sources(context, files, "wc", outcome);

    std::vector<WcCounts> counts;
    WcCounts total;
    bool any_stdin = false;
    for (const auto& source : sources) {
        counts.push_back(count_text(source.text));
        total.lines += counts.back().lines;
        total.words += counts.back().words;
        total.bytes += counts.back().bytes;
        total.chars += counts.back().chars;
        total.longest = std::max(total.longest, counts.back().longest);
        any_stdin = any_stdin || source.name == "-";
    }
    // GNU wc pads to the width of the largest total among the columns shown;
    // standard input has no size it can know, so it uses 7. A lone count is
    // not padded.
    std::size_t width = 1;
    const auto total_for = [&total](char column) -> std::size_t {
        switch (column) {
            case 'l':
                return total.lines;
            case 'w':
                return total.words;
            case 'm':
                return total.chars;
            case 'L':
                return total.longest;
            default:
                return total.bytes;
        }
    };
    for (const char column : columns) {
        width = std::max(width, std::to_string(total_for(column)).size());
    }
    if (any_stdin) {
        width = 7;
    }
    if (columns.size() == 1 && sources.size() == 1) {
        width = 1;
    }
    for (std::size_t i = 0; i < sources.size(); ++i) {
        outcome.output += wc_row(counts[i], columns, width, files.empty() ? "" : sources[i].name);
    }
    // The total follows two or more operands, the missing ones included.
    if (sources.size() > 1 || files.size() > 1) {
        outcome.output += wc_row(total, columns, width, "total");
    }
    return outcome;
}

// --- cut --------------------------------------------------------------------------

struct Range {
    std::size_t from = 1;
    std::size_t to = static_cast<std::size_t>(-1);
};

std::optional<std::size_t> range_number(std::string_view text) {
    if (text.empty() || text.size() > 9 ||
        !std::all_of(text.begin(), text.end(), [](char c) { return c >= '0' && c <= '9'; })) {
        return std::nullopt;
    }
    return std::stoul(std::string(text));
}

/// One item of a cut list: N, N-M, N- or -M.
std::optional<Range> parse_range(std::string_view item) {
    Range range;
    const auto dash = item.find('-');
    if (dash == std::string_view::npos) {
        const auto value = range_number(item);
        if (!value.has_value() || value.value() == 0) {
            return std::nullopt;
        }
        range.from = value.value();
        range.to = value.value();
        return range;
    }
    const auto low = item.substr(0, dash);
    const auto high = item.substr(dash + 1);
    const auto from = range_number(low);
    const auto to = range_number(high);
    if ((low.empty() && high.empty()) || (!low.empty() && !from.has_value()) ||
        (!high.empty() && !to.has_value())) {
        return std::nullopt;
    }
    range.from = from.value_or(1);
    range.to = to.value_or(range.to);
    if (range.from == 0) {
        return std::nullopt;
    }
    return range;
}

/// Ranges sorted and merged, so selected() is a binary search however long
/// the list was.
std::vector<Range> merge_ranges(std::vector<Range> ranges) {
    std::sort(ranges.begin(), ranges.end(), [](const Range& a, const Range& b) {
        return a.from < b.from;
    });
    std::vector<Range> merged;
    for (const Range& range : ranges) {
        const bool overlaps =
            !merged.empty() && (merged.back().to == static_cast<std::size_t>(-1) ||
                                range.from <= merged.back().to + 1);
        if (overlaps) {
            merged.back().to = std::max(merged.back().to, range.to);
        } else {
            merged.push_back(range);
        }
    }
    return merged;
}

std::optional<std::vector<Range>> parse_ranges(std::string_view list) {
    std::vector<Range> ranges;
    std::size_t start = 0;
    while (start <= list.size()) {
        const auto comma = list.find(',', start);
        const auto range = parse_range(list.substr(start, comma - start));
        if (!range.has_value()) {
            return std::nullopt;
        }
        ranges.push_back(range.value());
        if (comma == std::string_view::npos) {
            break;
        }
        start = comma + 1;
    }
    return merge_ranges(std::move(ranges));
}

bool selected(const std::vector<Range>& ranges, std::size_t position) {
    auto after = std::upper_bound(
        ranges.begin(), ranges.end(), position, [](std::size_t value, const Range& range) {
            return value < range.from;
        });
    if (after == ranges.begin()) {
        return false;
    }
    return position <= std::prev(after)->to;
}

std::string cut_fields(std::string_view line,
                       char delimiter,
                       const std::string& output_delimiter,
                       const std::vector<Range>& ranges) {
    std::string out;
    std::size_t field = 1;
    std::size_t start = 0;
    bool first = true;
    while (true) {
        const auto end = line.find(delimiter, start);
        if (selected(ranges, field)) {
            if (!first) {
                out += output_delimiter;
            }
            out += line.substr(start, end - start);
            first = false;
        }
        if (end == std::string_view::npos) {
            break;
        }
        start = end + 1;
        ++field;
    }
    return out;
}

struct CutOptions {
    std::string list;
    char mode = 0;  ///< f, c or b
    char delimiter = '\t';
    /// --output-delimiter, empty means the input delimiter.
    std::string output_delimiter;
    bool only_delimited = false;
    bool zero_terminated = false;  ///< -z: records end with NUL, not a newline
    std::vector<std::string> files;
};

CutOptions parse_cut(const std::vector<std::string>& argv) {
    CutOptions options;
    for (std::size_t i = 1; i < argv.size(); ++i) {
        const std::string& word = argv[i];
        const bool takes = word == "-f" || word == "-c" || word == "-b" || word == "-d";
        const bool attached = word.size() > 2 && word[0] == '-' &&
                              std::string_view("fcbd").find(word[1]) != std::string_view::npos;
        if ((takes && i + 1 < argv.size()) || attached) {
            const std::string value = attached ? word.substr(2) : argv[++i];
            if (word[1] == 'd') {
                // POSIX names one delimiter character; a longer -d takes its
                // first character (GNU instead errors on a multi-character
                // delimiter).
                options.delimiter = value.empty() ? '\0' : value.front();
            } else {
                options.mode = word[1];
                options.list = value;
            }
        } else if (word == "--output-delimiter" && i + 1 < argv.size()) {
            options.output_delimiter = argv[++i];
        } else if (word.starts_with("--output-delimiter=")) {
            options.output_delimiter = word.substr(19);
        } else if (word.size() > 1 && word[0] == '-' &&
                   word.find_first_not_of("sz", 1) == std::string::npos) {
            if (word.find('s') != std::string::npos) {
                options.only_delimited = true;
            }
            if (word.find('z') != std::string::npos) {
                options.zero_terminated = true;
            }
        } else {
            options.files.push_back(word);
        }
    }
    return options;
}

/// One line through cut, or nothing when -s drops it.
std::optional<std::string> cut_line(std::string_view line,
                                    const CutOptions& options,
                                    const std::vector<Range>& ranges) {
    if (options.mode != 'f') {
        std::string out;
        for (std::size_t k = 0; k < line.size(); ++k) {
            if (selected(ranges, k + 1)) {
                out.push_back(line[k]);
            }
        }
        return out;
    }
    if (line.find(options.delimiter) == std::string_view::npos) {
        if (options.only_delimited) {
            return std::nullopt;
        }
        return std::string(line);
    }
    return cut_fields(line,
                      options.delimiter,
                      options.output_delimiter.empty() ? std::string(1, options.delimiter)
                                                       : options.output_delimiter,
                      ranges);
}

// Keep GNU cut's option parsing and output in one place, as the
// program does.
// NOLINTNEXTLINE(readability-function-cognitive-complexity)
CommandOutcome cmd_cut(ShellContext& context, const std::vector<std::string>& argv) {
    const CutOptions options = parse_cut(argv);
    if (options.mode == 0) {
        return usage_error("cut", "you must specify a list of bytes, characters, or fields");
    }
    const auto ranges = parse_ranges(options.list);
    if (!ranges.has_value()) {
        return usage_error("cut", "fields and positions are numbered from 1");
    }
    CommandOutcome outcome;
    std::vector<std::string> lines;
    for (const auto& source : gather_sources(context, options.files, "cut", outcome)) {
        if (options.zero_terminated) {
            // NUL-terminated records, cut the same way as lines.
            std::size_t start = 0;
            while (start < source.text.size()) {
                const auto end = source.text.find('\0', start);
                const std::string_view line =
                    end == std::string::npos
                        ? std::string_view(source.text).substr(start)
                        : std::string_view(source.text).substr(start, end - start);
                if (auto cut = cut_line(line, options, ranges.value())) {
                    lines.push_back(std::move(cut.value()));
                }
                if (end == std::string::npos) {
                    break;
                }
                start = end + 1;
            }
        } else {
            for (const auto line : split_lines(source.text)) {
                if (auto cut = cut_line(line, options, ranges.value())) {
                    lines.push_back(std::move(cut.value()));
                }
            }
        }
    }
    if (options.zero_terminated) {
        // Every record is written with its terminator, as GNU cut does.
        for (const auto& line : lines) {
            if (outcome.output.size() + line.size() + 1 > limits::kMaxPipeBytes) {
                break;
            }
            outcome.output += line;
            outcome.output.push_back('\0');
        }
    } else {
        outcome.output = join_lines(lines);
    }
    return outcome;
}

// --- tr ---------------------------------------------------------------------------

/// Whether `c` is in the [:name:] class tr names.
bool tr_class(std::string_view name, unsigned char c) {
    if (name == "alpha") {
        return std::isalpha(c) != 0;
    }
    if (name == "digit") {
        return std::isdigit(c) != 0;
    }
    if (name == "alnum") {
        return std::isalnum(c) != 0;
    }
    if (name == "upper") {
        return std::isupper(c) != 0;
    }
    if (name == "lower") {
        return std::islower(c) != 0;
    }
    if (name == "space") {
        return std::isspace(c) != 0;
    }
    if (name == "blank") {
        return c == ' ' || c == '\t';
    }
    if (name == "punct") {
        return std::ispunct(c) != 0;
    }
    if (name == "xdigit") {
        return std::isxdigit(c) != 0;
    }
    if (name == "cntrl") {
        return std::iscntrl(c) != 0;
    }
    if (name == "print") {
        return std::isprint(c) != 0;
    }
    return name == "graph" && std::isgraph(c) != 0;
}

/// Expand a tr set: escapes, ranges and [:classes:]. Nothing when a range
/// runs backwards, as GNU tr refuses it, with the range in `bad_range`.
std::optional<std::string> expand_set(std::string_view spec, std::string& bad_range) {
    const std::string text = decode_escapes(spec, EscapeStyle::Printf).text;
    std::string out;
    for (std::size_t i = 0; i < text.size(); ++i) {
        if (text[i] == '[' && i + 1 < text.size() && text[i + 1] == ':') {
            const auto close = text.find(":]", i + 2);
            if (close != std::string::npos) {
                const std::string name = text.substr(i + 2, close - i - 2);
                for (int c = 0; c < 256; ++c) {
                    if (tr_class(name, static_cast<unsigned char>(c))) {
                        out.push_back(static_cast<char>(c));
                    }
                }
                i = close + 1;
                continue;
            }
        }
        if (i + 2 < text.size() && text[i + 1] == '-') {
            const auto low = static_cast<unsigned char>(text[i]);
            const auto high = static_cast<unsigned char>(text[i + 2]);
            if (low > high) {
                bad_range = std::string{text[i], '-', text[i + 2]};
                return std::nullopt;
            }
            for (unsigned c = low; c <= high; ++c) {
                out.push_back(static_cast<char>(c));
            }
            i += 2;
            continue;
        }
        out.push_back(text[i]);
        if (out.size() > limits::kMaxPipeBytes) {
            break;
        }
    }
    return out;
}

std::array<bool, 256> membership(const std::string& set, bool complement) {
    std::array<bool, 256> members{};
    for (const char c : set) {
        members.at(static_cast<unsigned char>(c)) = true;
    }
    if (complement) {
        for (auto& member : members) {
            member = !member;
        }
    }
    return members;
}

// Keep GNU tr's option parsing and output in one place, as the
// program does.
// NOLINTNEXTLINE(readability-function-cognitive-complexity)
CommandOutcome cmd_tr(ShellContext& context, const std::vector<std::string>& argv) {
    bool remove = false;
    bool squeeze = false;
    bool complement = false;
    bool truncate = false;  ///< -t: SET1 is cut to SET2's length
    std::vector<std::string> sets;
    for (std::size_t i = 1; i < argv.size(); ++i) {
        const std::string& word = argv[i];
        if (word.size() > 1 && word[0] == '-' &&
            word.find_first_not_of("dscCt", 1) == std::string::npos) {
            remove = remove || word.find('d') != std::string::npos;
            squeeze = squeeze || word.find('s') != std::string::npos;
            complement = complement || word.find_first_of("cC") != std::string::npos;
            truncate = truncate || word.find('t') != std::string::npos;
        } else {
            sets.push_back(word);
        }
    }
    if (sets.empty()) {
        return usage_error("tr", "missing operand");
    }
    if (!remove && !squeeze && sets.size() < 2) {
        return usage_error("tr", "missing operand after '" + sets[0] + "'");
    }
    if (remove && squeeze && sets.size() < 2) {
        return usage_error("tr",
                           "missing operand after '" + sets[0] +
                               "'\nTwo strings must be given when both deleting and squeezing "
                               "repeats.");
    }
    std::string bad_range;
    const std::optional<std::string> first = expand_set(sets[0], bad_range);
    const std::optional<std::string> second =
        sets.size() > 1 ? expand_set(sets[1], bad_range) : std::optional<std::string>("");
    if (!first || !second) {
        CommandOutcome outcome;
        outcome.error =
            "tr: range-endpoints of '" + bad_range + "' are in reverse collating sequence order\n";
        outcome.status = 1;
        return outcome;
    }
    const auto in_first = membership(*first, complement);

    std::array<char, 256> map{};
    for (std::size_t c = 0; c < map.size(); ++c) {
        map.at(c) = static_cast<char>(c);
    }
    if (!remove && !second->empty()) {
        for (std::size_t k = 0; k < first->size(); ++k) {
            if (truncate && k >= second->size()) {
                break;  // -t leaves the rest of SET1 unmapped
            }
            map.at(static_cast<unsigned char>((*first)[k])) =
                (*second)[std::min(k, second->size() - 1)];
        }
    }
    // GNU squeezes SET2 whenever there is one, deleting or not.
    const auto squeeze_set = membership(second->empty() ? *first : *second, false);

    CommandOutcome outcome;
    char last = '\0';
    bool have_last = false;
    for (const char c : context.input) {
        const auto byte = static_cast<unsigned char>(c);
        if (remove && in_first.at(byte)) {
            continue;
        }
        const char mapped = remove ? c : map.at(byte);
        if (squeeze && have_last && mapped == last &&
            squeeze_set.at(static_cast<unsigned char>(mapped))) {
            continue;
        }
        outcome.output.push_back(mapped);
        last = mapped;
        have_last = true;
    }
    return outcome;
}

// --- sort, uniq, rev ----------------------------------------------------------

enum class SortMode : std::uint8_t {
    Text,
    Numeric,  ///< -n: a leading number, no exponent
    General,  ///< -g: what strtod reads, exponents included
    Human,    ///< -h: a number with a K, M, G... suffix
    Month,    ///< -M: JAN < FEB ... < DEC, anything else first
    Version,  ///< -V: GNU version order
};

struct SortOptions {
    bool reverse = false;
    SortMode mode = SortMode::Text;
    bool unique = false;
    bool fold = false;
    bool ignore_blanks = false;    ///< -b anywhere: ignore leading blanks
    bool dictionary = false;       ///< -d anywhere: dictionary order
    std::size_t key = 0;           ///< 1 based first field, 0 for the whole line
    std::size_t key_end = 0;       ///< last field of the key, 0 for the end of the line
    std::size_t key_char = 0;      ///< 1 based character in the first field, 0 for its start
    std::size_t key_end_char = 0;  ///< 1 based character in the last field, 0 for its end
    char separator = '\0';
    std::string output;
    std::vector<std::string> files;
    // What the key spec itself says. A spec with any option letter uses
    // only its own letters; a bare spec inherits the global ones.
    bool key_has_letters = false;
    SortMode key_mode = SortMode::Text;
    bool key_reverse = false;
    bool key_fold = false;
    bool key_ignore_blanks = false;
    bool key_dictionary = false;
};

/// One half of -k, "field[.char]": the field number and the character
/// inside it, 0 when no .char was given.
void parse_key_position(const std::string& text, std::size_t& field, std::size_t& character) {
    field = std::strtoul(text.c_str(), nullptr, 10);
    const auto dot = text.find('.');
    character =
        dot == std::string::npos ? 0 : std::strtoul(text.substr(dot + 1).c_str(), nullptr, 10);
}

/// -k2 or -k2,3: the key runs from field 2 to field 3, or to the end of
/// the line. A .char counts from the start of its field, and the letters
/// after a position are that key's own options: n, r, b, d and f.
void parse_key(const std::string& value, SortOptions& options) {
    const auto comma = value.find(',');
    parse_key_position(value.substr(0, comma), options.key, options.key_char);
    if (comma == std::string::npos) {
        options.key_end = 0;
        options.key_end_char = 0;
    } else {
        parse_key_position(value.substr(comma + 1), options.key_end, options.key_end_char);
    }
    options.key_has_letters = value.find_first_of("bdfghinrMV") != std::string::npos;
    for (const char letter : value) {
        switch (letter) {
            case 'n':
                options.key_mode = SortMode::Numeric;
                break;
            case 'g':
                options.key_mode = SortMode::General;
                break;
            case 'h':
                options.key_mode = SortMode::Human;
                break;
            case 'M':
                options.key_mode = SortMode::Month;
                break;
            case 'V':
                options.key_mode = SortMode::Version;
                break;
            default:
                break;
        }
    }
    options.key_reverse = value.find('r') != std::string::npos;
    options.key_fold = value.find('f') != std::string::npos;
    options.key_ignore_blanks = value.find('b') != std::string::npos;
    options.key_dictionary = value.find('d') != std::string::npos;
}

/// A cluster of sort's letter options, such as -rnu.
void sort_letters(const std::string& word, SortOptions& options) {
    options.reverse = options.reverse || word.find('r') != std::string::npos;
    options.unique = options.unique || word.find('u') != std::string::npos;
    options.fold = options.fold || word.find('f') != std::string::npos;
    options.ignore_blanks = options.ignore_blanks || word.find('b') != std::string::npos;
    options.dictionary = options.dictionary || word.find('d') != std::string::npos;
    // The last of -n -g -h -M -V given wins, as GNU reports no clash only
    // when they agree; mixing them is an error there.
    for (const char letter : word.substr(1)) {
        switch (letter) {
            case 'n':
                options.mode = SortMode::Numeric;
                break;
            case 'g':
                options.mode = SortMode::General;
                break;
            case 'h':
                options.mode = SortMode::Human;
                break;
            case 'M':
                options.mode = SortMode::Month;
                break;
            case 'V':
                options.mode = SortMode::Version;
                break;
            default:
                break;
        }
    }
}

SortOptions parse_sort(const std::vector<std::string>& argv) {
    SortOptions options;
    for (std::size_t i = 1; i < argv.size(); ++i) {
        const std::string& word = argv[i];
        const bool valued = word == "-k" || word == "-t" || word == "-o";
        const bool attached = word.size() > 2 && word[0] == '-' &&
                              (word[1] == 'k' || word[1] == 't' || word[1] == 'o');
        if ((valued && i + 1 < argv.size()) || attached) {
            const char which = word[1];
            const std::string value = attached ? word.substr(2) : argv[++i];
            if (which == 'k') {
                parse_key(value, options);
            } else if (which == 't') {
                options.separator = value.empty() ? '\0' : value.front();
            } else {
                options.output = value;
            }
        } else if (word.size() > 1 && word[0] == '-' && word[1] != '-') {
            sort_letters(word, options);
        } else {
            options.files.push_back(word);
        }
    }
    return options;
}

/// Where each field of `line` starts. With no separator, fields are split
/// at runs of blanks and each field includes the blanks before it, as GNU
/// sort counts them.
std::vector<std::size_t> field_starts(const std::string& line, char separator) {
    std::vector<std::size_t> starts = {0};
    if (separator != '\0') {
        for (std::size_t at = line.find(separator); at != std::string::npos;
             at = line.find(separator, at + 1)) {
            starts.push_back(at + 1);
        }
        return starts;
    }
    std::size_t at = 0;
    while (at < line.size()) {
        while (at < line.size() && (line[at] == ' ' || line[at] == '\t')) {
            ++at;
        }
        while (at < line.size() && line[at] != ' ' && line[at] != '\t') {
            ++at;
        }
        if (at < line.size()) {
            starts.push_back(at);
        }
    }
    return starts;
}

std::string sort_key(const std::string& line, const SortOptions& options) {
    if (options.key == 0) {
        return line;
    }
    const auto starts = field_starts(line, options.separator);
    if (options.key > starts.size()) {
        return {};
    }
    std::size_t begin = starts[options.key - 1];
    // A .char counts from the start of its field, blanks included.
    if (options.key_char > 1) {
        begin = std::min(begin + options.key_char - 1, line.size());
    }
    std::size_t end = line.size();
    if (options.key_end != 0 && options.key_end <= starts.size()) {
        if (options.key_end < starts.size()) {
            end = starts[options.key_end] - (options.separator != '\0' ? 1 : 0);
        }
        if (options.key_end_char > 0) {
            end = std::min(starts[options.key_end - 1] + options.key_end_char, end);
        }
    }
    if (end < begin) {
        return {};
    }
    return line.substr(begin, end - begin);
}

/// The number a -n, -g or -h key stands for. A key that is no number is 0
/// for -n and -h and sorts first for -g, as in GNU sort.
/// The first member is the -h suffix rank (none, K, M, ...), which GNU
/// compares before the number: 2 < 1K < 1M.
std::pair<int, double> sort_number(const std::string& key, SortMode mode) {
    const std::size_t at = key.find_first_not_of(" \t");
    if (at == std::string::npos) {
        return {0, mode == SortMode::General ? -HUGE_VAL : 0};
    }
    if (mode == SortMode::General) {
        // The tail is copied so that strtod's stop is compared with its
        // start, with no pointer arithmetic.
        const std::string tail = key.substr(at);
        char* end = nullptr;
        const double value = std::strtod(tail.c_str(), &end);
        return {0, end == tail.c_str() ? -HUGE_VAL : value};
    }
    // -n and -h: [-]digits[.digits], nothing else.
    std::size_t end = at;
    if (end < key.size() && key[end] == '-') {
        ++end;
    }
    while (end < key.size() && std::isdigit(static_cast<unsigned char>(key[end])) != 0) {
        ++end;
    }
    if (end < key.size() && key[end] == '.') {
        ++end;
        while (end < key.size() && std::isdigit(static_cast<unsigned char>(key[end])) != 0) {
            ++end;
        }
    }
    const double value = std::strtod(key.substr(at, end - at).c_str(), nullptr);
    int rank = 0;
    if (mode == SortMode::Human && end < key.size()) {
        constexpr std::string_view kSuffixes = "KMGTPEZY";
        const char unit = key[end] == 'k' ? 'K' : key[end];
        if (const auto power = kSuffixes.find(unit); power != std::string_view::npos) {
            rank = static_cast<int>(power) + 1;
        }
    }
    // A negative number with a suffix is below one without.
    return {value < 0 ? -rank : rank, value};
}

/// JAN is 1 ... DEC is 12, case ignored, after leading blanks; 0 otherwise.
int month_of(const std::string& key) {
    constexpr std::array<std::string_view, 12> kMonths = {
        "JAN", "FEB", "MAR", "APR", "MAY", "JUN", "JUL", "AUG", "SEP", "OCT", "NOV", "DEC"};
    const std::size_t at = key.find_first_not_of(" \t");
    if (at == std::string::npos || key.size() < at + 3) {
        return 0;
    }
    std::string head = key.substr(at, 3);
    for (char& c : head) {
        c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
    }
    for (std::size_t i = 0; i < kMonths.size(); ++i) {
        if (head == kMonths.at(i)) {
            return static_cast<int>(i) + 1;
        }
    }
    return 0;
}

std::string fold_case(std::string text) {
    std::transform(text.begin(), text.end(), text.begin(), [](unsigned char c) {
        return static_cast<char>(std::toupper(c));
    });
    return text;
}

/// Dictionary order keeps only letters, digits and blanks.
std::string dictionary_key(const std::string& key) {
    std::string out;
    for (const char c : key) {
        const auto byte = static_cast<unsigned char>(c);
        if (std::isalnum(byte) != 0 || c == ' ' || c == '\t') {
            out.push_back(c);
        }
    }
    return out;
}

// Keep GNU sort's option parsing and output in one place, as the
// program does.
// NOLINTNEXTLINE(readability-function-cognitive-complexity)
CommandOutcome cmd_sort(ShellContext& context, const std::vector<std::string>& argv) {
    const SortOptions options = parse_sort(argv);
    // A key with its own letters uses only those; a bare key, or no key,
    // inherits the global options.
    const SortMode mode = options.key_has_letters ? options.key_mode : options.mode;
    const bool reverse = options.key_has_letters ? options.key_reverse : options.reverse;
    const bool fold = options.key_has_letters ? options.key_fold : options.fold;
    const bool ignore_blanks =
        options.key_has_letters ? options.key_ignore_blanks : options.ignore_blanks;
    const bool dictionary = options.key_has_letters ? options.key_dictionary : options.dictionary;
    CommandOutcome outcome;
    std::vector<std::string> lines;
    for (const auto& source : gather_sources(context, options.files, "sort", outcome)) {
        for (const auto line : split_lines(source.text)) {
            lines.emplace_back(line);
        }
    }
    const auto key_of = [&](const std::string& line) {
        std::string key = sort_key(line, options);
        if (ignore_blanks) {
            const std::size_t at = key.find_first_not_of(" \t");
            key = at == std::string::npos ? std::string() : key.substr(at);
        }
        if (dictionary) {
            key = dictionary_key(key);
        }
        return fold ? fold_case(std::move(key)) : key;
    };
    const auto less = [&](const std::string& a, const std::string& b) {
        if (mode != SortMode::Text) {
            const std::string x = key_of(a);
            const std::string y = key_of(b);
            int order = 0;
            if (mode == SortMode::Version) {
                order = version_compare(x, y);
            } else if (mode == SortMode::Month) {
                order = month_of(x) - month_of(y);
            } else {
                const auto p = sort_number(x, mode);
                const auto q = sort_number(y, mode);
                order = static_cast<int>(p > q) - static_cast<int>(p < q);
            }
            if (order != 0) {
                return order < 0;
            }
            return a < b;
        }
        const std::string x = key_of(a);
        const std::string y = key_of(b);
        return x != y ? x < y : a < b;
    };
    std::stable_sort(lines.begin(), lines.end(), less);
    if (reverse) {
        std::reverse(lines.begin(), lines.end());
    }
    if (options.unique) {
        lines.erase(std::unique(lines.begin(),
                                lines.end(),
                                [&](const std::string& a, const std::string& b) {
                                    return key_of(a) == key_of(b);
                                }),
                    lines.end());
    }
    std::string text = join_lines(lines);
    if (!options.output.empty()) {
        outcome.writes.push_back({context.resolve(options.output), std::move(text), false, {}});
    } else {
        outcome.output = std::move(text);
    }
    return outcome;
}

CommandOutcome cmd_uniq(ShellContext& context, const std::vector<std::string>& argv) {
    const bool count = has_flag(argv, 'c');
    const bool only_repeated = has_flag(argv, 'd');
    const bool only_unique = has_flag(argv, 'u');
    const bool fold = has_flag(argv, 'i');
    auto files = operands_of(argv);
    CommandOutcome outcome;
    if (files.size() > 2) {
        outcome.error =
            "uniq: extra operand '" + files[2] + "'\nTry 'uniq --help' for more information.\n";
        outcome.status = 1;
        return outcome;
    }
    // The second operand is the file uniq writes; "-" is standard output.
    std::string output_file;
    if (files.size() == 2) {
        output_file = files[1] == "-" ? std::string() : files[1];
        files.resize(1);
    }
    std::vector<std::string> lines;
    std::vector<std::string_view> all;
    const auto sources = gather_sources(context, files, "uniq", outcome);
    for (const auto& source : sources) {
        for (const auto line : split_lines(source.text)) {
            all.push_back(line);
        }
    }
    const auto same = [&](std::string_view a, std::string_view b) {
        return fold ? fold_case(std::string(a)) == fold_case(std::string(b)) : a == b;
    };
    for (std::size_t i = 0; i < all.size();) {
        std::size_t j = i + 1;
        while (j < all.size() && same(all[i], all[j])) {
            ++j;
        }
        const std::size_t run = j - i;
        if ((!only_repeated || run > 1) && (!only_unique || run == 1)) {
            std::string line;
            if (count) {
                const std::string number = std::to_string(run);
                line.assign(number.size() < 7 ? 7 - number.size() : 0, ' ');
                line += number;
                line += ' ';
            }
            line += all[i];
            lines.push_back(std::move(line));
        }
        i = j;
    }
    if (!output_file.empty()) {
        if (outcome.status != 0) {
            return outcome;  // no input, so the output file is never opened
        }
        outcome.writes.push_back({context.resolve(output_file), join_lines(lines), false, {}});
        return outcome;
    }
    outcome.output = join_lines(lines);
    return outcome;
}

CommandOutcome cmd_rev(ShellContext& context, const std::vector<std::string>& argv) {
    CommandOutcome outcome;
    std::vector<std::string> lines;
    for (const auto& source : gather_sources(context, operands_of(argv), "rev", outcome)) {
        for (const auto line : split_lines(source.text)) {
            lines.emplace_back(line.rbegin(), line.rend());
        }
    }
    outcome.output = join_lines(lines);
    return outcome;
}

// --- files and names ------------------------------------------------------------

CommandOutcome cmd_tee(ShellContext& context, const std::vector<std::string>& argv) {
    CommandOutcome outcome;
    const bool append = has_flag(argv, 'a');
    outcome.output = context.input;
    std::set<std::string> seen;
    for (const auto& file : operands_of(argv)) {
        const std::string path = context.resolve(file);
        if (file == "/dev/null" || !seen.insert(path).second) {
            continue;
        }
        if (seen.size() > limits::kMaxToolOutputFiles) {
            outcome.error += "tee: " + file + ": Too many open files\n";
            outcome.status = 1;
            break;
        }
        outcome.writes.push_back({path, context.input, append, {}});
    }
    return outcome;
}

CommandOutcome cmd_basename(ShellContext& /*context*/, const std::vector<std::string>& argv) {
    const auto names = operands_of(argv);
    if (names.empty()) {
        return usage_error("basename", "missing operand");
    }
    const bool multiple = has_flag(argv, 'a');
    CommandOutcome outcome;
    const std::size_t count = multiple ? names.size() : 1;
    for (std::size_t i = 0; i < count; ++i) {
        std::string name = names[i];
        while (name.size() > 1 && name.ends_with('/')) {
            name.pop_back();
        }
        const auto slash = name.find_last_of('/');
        if (slash != std::string::npos && name.size() > 1) {
            name = name.substr(slash + 1);
        }
        if (!multiple && names.size() > 1 && name.ends_with(names[1]) && name != names[1]) {
            name.resize(name.size() - names[1].size());
        }
        outcome.output += name + "\n";
    }
    return outcome;
}

CommandOutcome cmd_dirname(ShellContext& /*context*/, const std::vector<std::string>& argv) {
    const auto names = operands_of(argv);
    if (names.empty()) {
        return usage_error("dirname", "missing operand");
    }
    CommandOutcome outcome;
    for (std::string name : names) {
        while (name.size() > 1 && name.ends_with('/')) {
            name.pop_back();
        }
        const auto slash = name.find_last_of('/');
        if (slash == std::string::npos) {
            name = ".";
        } else {
            name.resize(slash == 0 ? 1 : slash);
        }
        outcome.output += name + "\n";
    }
    return outcome;
}

/// dd if= of= bs= count= skip=: Mirai uses it to read the first bytes of a
/// file it dropped, and checks the record counts on standard error.
// Keep GNU dd's option parsing and output in one place, as the
// program does.
// NOLINTNEXTLINE(readability-function-cognitive-complexity)
CommandOutcome cmd_dd(ShellContext& context, const std::vector<std::string>& argv) {
    std::string input_file;
    std::string output_file;
    std::size_t ibs = 512;
    std::size_t obs = 512;
    auto count = static_cast<std::size_t>(-1);
    std::size_t skip = 0;
    std::size_t seek = 0;
    bool quiet = false;
    bool notrunc = false;
    bool sync = false;
    bool noerror = false;
    for (std::size_t i = 1; i < argv.size(); ++i) {
        const std::string& word = argv[i];
        const auto equals = word.find('=');
        if (equals == std::string::npos) {
            return usage_error("dd", "unrecognized operand '" + word + "'");
        }
        const std::string key = word.substr(0, equals);
        const std::string value = word.substr(equals + 1);
        const auto parse_number = [](const std::string& text) {
            char* end = nullptr;
            const unsigned long long parsed = std::strtoull(text.c_str(), &end, 10);
            std::size_t multiplier = 1;
            if (end != nullptr && *end != '\0') {
                switch (*end) {
                    case 'c':
                        multiplier = 1;
                        break;
                    case 'w':
                        multiplier = 2;
                        break;
                    case 'b':
                        multiplier = 512;
                        break;
                    case 'k':
                    case 'K':
                        multiplier = 1024;
                        break;
                    case 'M':
                        multiplier = 1024ULL * 1024;
                        break;
                    case 'G':
                        multiplier = 1024ULL * 1024 * 1024;
                        break;
                    default:
                        break;
                }
                const std::string_view suffix(end);
                if (suffix.size() > 1 && suffix[1] == 'B') {
                    if (*end == 'k' || *end == 'K') {
                        multiplier = 1000;
                    } else if (*end == 'M') {
                        multiplier = 1000ULL * 1000;
                    } else if (*end == 'G') {
                        multiplier = 1000ULL * 1000 * 1000;
                    }
                }
            }
            const unsigned long long scaled = parsed > limits::kMaxPipeBytes / multiplier
                                                  ? limits::kMaxPipeBytes
                                                  : parsed * multiplier;
            return static_cast<std::size_t>(
                std::min<unsigned long long>(scaled, limits::kMaxPipeBytes));
        };
        const auto number = parse_number(value);
        if (key == "if") {
            input_file = value;
        } else if (key == "of") {
            output_file = value;
        } else if (key == "bs") {
            ibs = std::max<std::size_t>(1, number);
            obs = ibs;
        } else if (key == "ibs") {
            ibs = std::max<std::size_t>(1, number);
        } else if (key == "obs") {
            obs = std::max<std::size_t>(1, number);
        } else if (key == "count") {
            count = number;
        } else if (key == "skip") {
            skip = number;
        } else if (key == "seek") {
            seek = number;
        } else if (key == "status") {
            quiet = value == "none";
        } else if (key == "conv") {
            // A comma list; an unknown conversion is an error, as GNU reports
            // it. noerror is accepted and has nothing to do here: a read
            // never fails part-way in this shell.
            std::size_t start = 0;
            while (start <= value.size()) {
                const auto comma = value.find(',', start);
                const std::string conversion = value.substr(start, comma - start);
                if (conversion == "notrunc") {
                    notrunc = true;
                } else if (conversion == "sync") {
                    sync = true;
                } else if (conversion == "noerror") {
                    noerror = true;
                } else {
                    return usage_error("dd", "invalid conversion: '" + conversion + "'");
                }
                if (comma == std::string::npos) {
                    break;
                }
                start = comma + 1;
            }
        }
    }
    (void)noerror;
    CommandOutcome outcome;
    std::string zeros;
    std::string_view data = context.input;
    if (!input_file.empty()) {
        const std::string canonical_input =
            context.vfs.canonical(context.resolve(input_file), true).value_or(input_file);
        if (standard_stream_of(context.resolve(input_file)) == 0) {
            data = context.input;
        } else if (canonical_input == "/dev/zero" || canonical_input == "/dev/full" ||
                   canonical_input == "/dev/random" || canonical_input == "/dev/urandom") {
            // An endless source, bounded by what the caller asked for
            // (or a pipe's worth with no count).
            const std::size_t wanted =
                count == static_cast<std::size_t>(-1)
                    ? limits::kMaxPipeBytes
                    : std::min(count * ibs + skip * ibs, limits::kMaxPipeBytes);
            zeros = device_content(context, canonical_input, wanted);
            data = zeros;
        } else {
            const VfsNode* node = context.vfs.find(context.resolve(input_file));
            if (node == nullptr || node->is_directory ||
                !may_read(context,
                          context.vfs.canonical(context.resolve(input_file), true)
                              .value_or(input_file))) {
                outcome.error = "dd: failed to open '" + input_file + "': " +
                                (node == nullptr || node->is_directory ? "No such file or directory"
                                                                       : "Permission denied") +
                                "\n";
                outcome.status = 1;
                return outcome;
            }
            data = node->content;
        }
    }
    const std::size_t start = std::min(data.size(), skip * ibs);
    const std::size_t available = data.size() - start;
    const std::size_t wanted =
        count == static_cast<std::size_t>(-1) ? available : std::min(count * ibs, available);
    std::string copied(data.substr(start, wanted));
    if (sync && copied.size() % ibs != 0) {
        // A short final block is padded with NULs to a full input block.
        copied.append(ibs - copied.size() % ibs, '\0');
    }
    std::string written;
    if (!output_file.empty() && notrunc) {
        // Keep the existing file past what is written, padding with NULs up
        // to the seek offset when it is shorter.
        const std::size_t at = std::min(seek * obs, limits::kMaxPipeBytes);
        const VfsNode* existing = context.vfs.find(context.resolve(output_file));
        if (existing != nullptr && !existing->is_directory) {
            written = existing->content;
        }
        if (written.size() < at) {
            written.append(at - written.size(), '\0');
        }
        if (written.size() < at + copied.size()) {
            written.resize(at + copied.size(), '\0');
        }
        written.replace(at, copied.size(), copied);
    } else {
        // A fresh file (or stdout): NULs fill the seek offset, then the data.
        const std::size_t pad = std::min(seek * obs, limits::kMaxPipeBytes);
        written.assign(pad, '\0');
        written += copied;
    }
    if (output_file.empty()) {
        outcome.output = written;
    } else {
        outcome.writes.push_back({context.resolve(output_file), written, false, {}});
    }
    if (!quiet) {
        const auto records = [](std::size_t size, std::size_t block) {
            return std::to_string(size / block) + "+" + std::to_string(size % block == 0 ? 0 : 1);
        };
        outcome.error = records(copied.size(), ibs) + " records in\n" +
                        records(copied.size(), obs) + " records out\n";
        // BusyBox prints the two record lines only, unless it was built with
        // FEATURE_DD_THIRD_STATUS_LINE; GNU dd adds the bytes and the speed.
        if (context.persona != Persona::Busybox) {
            outcome.error += std::to_string(copied.size()) + " bytes copied, 0.000112 s, " +
                             std::to_string(copied.size() / 112 + 1) + " kB/s\n";
        }
    }
    return outcome;
}

CommandOutcome cmd_yes(ShellContext& /*context*/, const std::vector<std::string>& argv) {
    std::string line;
    for (std::size_t i = 1; i < argv.size(); ++i) {
        if (i > 1) {
            line += ' ';
        }
        line += argv[i];
    }
    if (line.empty()) {
        line = "y";
    }
    line += '\n';
    // A real yes runs until its reader goes away; this one stops at what a
    // pipe holds, which is all a reader such as head ever takes.
    CommandOutcome outcome;
    while (outcome.output.size() + line.size() <= limits::kMaxPipeBytes) {
        outcome.output += line;
    }
    return outcome;
}

CommandOutcome cmd_hashsum(ShellContext& context,
                           const std::vector<std::string>& argv,
                           bool sha256) {
    const std::string tool = sha256 ? "sha256sum" : "md5sum";
    CommandOutcome outcome;
    const auto files = operands_of(argv);
    for (const auto& source : gather_sources(context, files, tool, outcome)) {
        const std::string digest =
            sha256 ? capture::sha256_hex(source.text) : capture::md5_hex(source.text);
        outcome.output += digest + "  " + source.name + "\n";
    }
    return outcome;
}

// --- base64 -----------------------------------------------------------------------

constexpr std::string_view kBase64 =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

std::string base64_encode(std::string_view data, std::size_t wrap) {
    std::string out;
    std::size_t column = 0;
    const auto put = [&](char c) {
        if (wrap != 0 && column == wrap) {
            out.push_back('\n');
            column = 0;
        }
        out.push_back(c);
        ++column;
    };
    for (std::size_t i = 0; i < data.size(); i += 3) {
        const std::size_t left = std::min<std::size_t>(3, data.size() - i);
        std::uint32_t chunk = 0;
        for (std::size_t k = 0; k < 3; ++k) {
            chunk = (chunk << 8U) | (k < left ? static_cast<unsigned char>(data[i + k]) : 0U);
        }
        for (std::size_t k = 0; k < 4; ++k) {
            put(k <= left ? kBase64[(chunk >> (18U - 6U * k)) & 63U] : '=');
        }
    }
    if (!out.empty() && wrap != 0) {
        out.push_back('\n');
    }
    return out;
}

/// Decode, stopping at the first byte that is not base64. Returns false
/// when the input was not clean base64, as `base64 -d` reports it.
bool base64_decode(std::string_view text, bool ignore_garbage, std::string& out) {
    std::uint32_t buffer = 0;
    int bits = 0;
    bool padding = false;
    std::size_t symbols = 0;
    for (const char c : text) {
        if (c == '\n' || c == '\r' ||
            (ignore_garbage && kBase64.find(c) == std::string_view::npos && c != '=')) {
            continue;
        }
        ++symbols;
        if (c == '=') {
            padding = true;
            continue;
        }
        const auto value = kBase64.find(c);
        // Each group of four is independent: padding ends one group, so a
        // value at the start of the next group is not after padding, and
        // the leftover bits of the finished group are padding bits, not
        // part of the next one. That is what lets concatenated encodings
        // such as "YQ==Yg==" decode.
        if (symbols % 4 == 1) {
            padding = false;
            buffer = 0;
            bits = 0;
        }
        if (value == std::string_view::npos || padding) {
            return false;
        }
        buffer = (buffer << 6U) | static_cast<std::uint32_t>(value);
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out.push_back(static_cast<char>((buffer >> static_cast<unsigned>(bits)) & 0xFFU));
        }
    }
    // Input that stops short of a whole group of four is invalid, as GNU
    // base64 -d reports it, after printing what it did decode.
    return symbols % 4 == 0;
}

CommandOutcome cmd_base64(ShellContext& context, const std::vector<std::string>& argv) {
    bool decode = false;
    bool ignore_garbage = false;
    std::size_t wrap = 76;
    std::vector<std::string> files;
    for (std::size_t i = 1; i < argv.size(); ++i) {
        const std::string& word = argv[i];
        if (word == "-d" || word == "--decode" || word == "-D") {
            decode = true;
        } else if (word == "-i" || word == "--ignore-garbage") {
            ignore_garbage = true;
        } else if (word == "-w" && i + 1 < argv.size()) {
            wrap = std::strtoul(argv[++i].c_str(), nullptr, 10);
        } else if (word.starts_with("-w")) {
            wrap = std::strtoul(word.substr(2).c_str(), nullptr, 10);
        } else if (word.starts_with("--wrap=")) {
            wrap = std::strtoul(word.substr(7).c_str(), nullptr, 10);
        } else {
            files.push_back(word);
        }
    }
    CommandOutcome outcome;
    const auto sources = gather_sources(context, files, "base64", outcome);
    if (sources.empty()) {
        return outcome;
    }
    // Every source is read, in order, as GNU base64 reads them (GNU errors
    // on a second file operand; this shell concatenates instead).
    std::string text;
    for (const auto& source : sources) {
        text += source.text;
    }
    if (!decode) {
        outcome.output = base64_encode(text, wrap);
        return outcome;
    }
    if (!base64_decode(text, ignore_garbage, outcome.output)) {
        outcome.error = "base64: invalid input\n";
        outcome.status = 1;
    }
    return outcome;
}

// --- expr --------------------------------------------------------------------------

/// expr's grammar, lowest precedence first: | & comparisons + - * / % :
/// and the keyword functions. Exit status 0 for a non-null, non-zero result,
/// 1 for null or zero, 2 for bad syntax and errors such as division by zero.
class Expr {
public:
    explicit Expr(const std::vector<std::string>& argv) : args_(&argv) {}

    CommandOutcome run() {
        CommandOutcome outcome;
        if (args_->size() < 2) {
            return usage_error("expr", "missing operand");
        }
        std::string result;
        try {
            result = alternation();
            if (pos_ != args_->size()) {
                throw Failure{2, "syntax error: unexpected argument '" + at(pos_) + "'"};
            }
        } catch (const Failure& failure) {
            outcome.error = "expr: " + failure.message + "\n";
            outcome.status = failure.status;
            return outcome;
        }
        outcome.output = result + "\n";
        outcome.status = (result.empty() || result == "0") ? 1 : 0;
        return outcome;
    }

private:
    struct Failure {
        int status = 2;
        std::string message;
    };

    [[nodiscard]] const std::string& at(std::size_t i) const {
        return (*args_)[i];
    }

    bool accept(std::string_view op) {
        if (pos_ < args_->size() && at(pos_) == op) {
            ++pos_;
            return true;
        }
        return false;
    }

    static bool is_number(const std::string& text) {
        const std::size_t i = !text.empty() && (text[0] == '-' || text[0] == '+') ? 1 : 0;
        if (i >= text.size() || text.size() > 19) {
            return false;
        }
        return std::all_of(text.begin() + static_cast<std::ptrdiff_t>(i), text.end(), [](char c) {
            return c >= '0' && c <= '9';
        });
    }

    static std::int64_t number(const std::string& text) {
        if (!is_number(text)) {
            throw Failure{2, "non-integer argument"};
        }
        return std::strtoll(text.c_str(), nullptr, 10);
    }

    static bool truthy(const std::string& value) {
        return !value.empty() && value != "0";
    }

    // NOLINTBEGIN(misc-no-recursion): bounded by the argument count, which is
    // bounded by kMaxFields
    std::string alternation() {
        std::string left = conjunction();
        while (accept("|")) {
            const std::string right = conjunction();
            if (!truthy(left)) {
                left = truthy(right) ? right : "0";
            }
        }
        return left;
    }

    std::string conjunction() {
        std::string left = comparison();
        while (accept("&")) {
            const std::string right = comparison();
            left = truthy(left) && truthy(right) ? left : "0";
        }
        return left;
    }

    std::string comparison() {
        std::string left = additive();
        static constexpr std::array<std::string_view, 6> kOps = {"<", "<=", "=", "==", "!=", ">="};
        while (pos_ < args_->size()) {
            const std::string op = at(pos_);
            if (std::find(kOps.begin(), kOps.end(), op) == kOps.end() && op != ">") {
                break;
            }
            ++pos_;
            const std::string right = additive();
            const bool numeric = is_number(left) && is_number(right);
            int order = left.compare(right);
            if (numeric) {
                order = static_cast<int>(number(left) > number(right)) -
                        static_cast<int>(number(left) < number(right));
            }
            bool value = false;
            if (op == "<") {
                value = order < 0;
            } else if (op == "<=") {
                value = order <= 0;
            } else if (op == "=" || op == "==") {
                value = order == 0;
            } else if (op == "!=") {
                value = order != 0;
            } else if (op == ">=") {
                value = order >= 0;
            } else {
                value = order > 0;
            }
            left = value ? "1" : "0";
        }
        return left;
    }

    std::string additive() {
        std::string left = multiplicative();
        while (pos_ < args_->size() && (at(pos_) == "+" || at(pos_) == "-")) {
            const bool plus = at(pos_++) == "+";
            const std::int64_t a = number(left);
            const std::int64_t b = number(multiplicative());
            left = std::to_string(plus ? static_cast<std::int64_t>(static_cast<std::uint64_t>(a) +
                                                                   static_cast<std::uint64_t>(b))
                                       : static_cast<std::int64_t>(static_cast<std::uint64_t>(a) -
                                                                   static_cast<std::uint64_t>(b)));
        }
        return left;
    }

    std::string multiplicative() {
        std::string left = matching();
        while (pos_ < args_->size() && (at(pos_) == "*" || at(pos_) == "/" || at(pos_) == "%")) {
            const std::string op = at(pos_++);
            const std::int64_t a = number(left);
            const std::int64_t b = number(matching());
            if (op != "*" && b == 0) {
                throw Failure{2, "division by zero"};
            }
            if (op == "*") {
                left = std::to_string(static_cast<std::int64_t>(static_cast<std::uint64_t>(a) *
                                                                static_cast<std::uint64_t>(b)));
            } else if (a == std::numeric_limits<std::int64_t>::min() && b == -1) {
                left = op == "/" ? std::to_string(a) : "0";
            } else {
                left = std::to_string(op == "/" ? a / b : a % b);
            }
        }
        return left;
    }

    std::string matching() {
        std::string left = primary();
        while (accept(":")) {
            left = match(left, primary());
        }
        return left;
    }

    std::string primary() {
        if (pos_ >= args_->size()) {
            throw Failure{2, "syntax error: missing argument after '" + at(pos_ - 1) + "'"};
        }
        std::string word = at(pos_++);
        if (word == "(") {
            std::string value = alternation();
            if (!accept(")")) {
                throw Failure{2, "syntax error: expecting ')'"};
            }
            return value;
        }
        if (word == "length") {
            return std::to_string(primary().size());
        }
        if (word == "substr") {
            const std::string text = primary();
            const std::int64_t start = number(primary());
            const std::int64_t length = number(primary());
            if (start < 1 || length < 1 || static_cast<std::uint64_t>(start) > text.size()) {
                return {};
            }
            return text.substr(static_cast<std::size_t>(start - 1),
                               static_cast<std::size_t>(length));
        }
        if (word == "index") {
            const std::string text = primary();
            const std::string chars = primary();
            const auto found = text.find_first_of(chars);
            return std::to_string(found == std::string::npos ? 0 : found + 1);
        }
        if (word == "match") {
            const std::string text = primary();
            return match(text, primary());
        }
        if (word == "+" && pos_ < args_->size()) {
            return at(pos_++);
        }
        return word;
    }

    // NOLINTEND(misc-no-recursion)

    /// STRING : REGEX, anchored at the start: the first group, or the length
    /// of the match.
    static std::string match(const std::string& text, const std::string& pattern) {
        try {
            const Regex regex("^" + pattern, Regex::Flavor::Basic);
            const auto found = regex.search(text, 0, nullptr);
            const bool group = pattern.find("\\(") != std::string::npos;
            if (!found) {
                return group ? std::string() : std::string("0");
            }
            if (group && found->begin(1) != static_cast<std::size_t>(-1)) {
                return text.substr(found->begin(1), found->end(1) - found->begin(1));
            }
            return group ? std::string() : std::to_string(found->end() - found->begin());
        } catch (const RegexError& error) {
            throw Failure{2, error.what()};
        }
    }

    const std::vector<std::string>* args_;
    std::size_t pos_ = 1;
};

CommandOutcome cmd_expr(ShellContext& /*context*/, const std::vector<std::string>& argv) {
    Expr expr(argv);
    return expr.run();
}

}  // namespace

void CommandRegistry::add_text_tools() {
    add("seq", cmd_seq);
    add("wc", cmd_wc);
    add("cut", cmd_cut);
    add("tr", cmd_tr);
    add("sort", cmd_sort);
    add("uniq", cmd_uniq);
    add("rev", cmd_rev);
    add("tee", cmd_tee);
    add("basename", cmd_basename);
    add("dirname", cmd_dirname);
    add("dd", cmd_dd);
    add("yes", cmd_yes);
    add("expr", cmd_expr);
    add("base64", cmd_base64);
    add("sed", cmd_sed);
    add("awk", cmd_awk);
    add("mawk", cmd_awk);
    add("md5sum", [](ShellContext& context, const std::vector<std::string>& argv) {
        return cmd_hashsum(context, argv, false);
    });
    add("sha256sum", [](ShellContext& context, const std::vector<std::string>& argv) {
        return cmd_hashsum(context, argv, true);
    });
}

}  // namespace arapuca::ssh
