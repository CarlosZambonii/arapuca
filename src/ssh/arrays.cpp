// bash's arrays: indexed and associative, their assignment, expansion and
// listing. dash and ash have none, so nothing here runs in those dialects.
//
// An array lives in ShellContext::arrays, and a name is either an array or a
// plain variable. Element bytes count against the same budget as plain
// variables, and limits::kMaxArrayElements bounds one array's size.

#include <arapuca/core/limits.hpp>
#include <arapuca/ssh/interpreter.hpp>
#include <arapuca/ssh/script.hpp>
#include <arapuca/ssh/shell_text.hpp>
#include <arapuca/util/scoped_value.hpp>

#include <algorithm>
#include <cctype>
#include <charconv>
#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <ranges>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace arapuca::ssh {

using Array = ShellContext::Array;

namespace {

/// The value an array holds for `key`, or null.
const std::string* element_of(const Array& array, const std::string& key) {
    if (array.associative) {
        const auto found = array.keyed.find(key);
        return found == array.keyed.end() ? nullptr : &found->second.first;
    }
    const auto found = array.indexed.find(Array::parse_index(key).value_or(0));
    return found == array.indexed.end() ? nullptr : &found->second;
}

/// a + b as bash's 64 bit arithmetic gives it, wrapping past the ends
/// instead of the undefined overflow of signed integers.
std::int64_t wrapped_add(std::int64_t a, std::int64_t b) {
    return static_cast<std::int64_t>(static_cast<std::uint64_t>(a) + static_cast<std::uint64_t>(b));
}

/// One past the highest index, where a[-1] counts back from.
std::int64_t top_of(const Array& array) {
    return array.indexed.empty() ? 0 : wrapped_add(array.indexed.rbegin()->first, 1);
}

/// Where the subscript that opens `text` with [ closes, quotes skipped.
std::size_t subscript_end(std::string_view text) {
    std::size_t depth = 0;
    char quote = 0;
    for (std::size_t i = 0; i < text.size(); ++i) {
        const char c = text[i];
        if (quote != 0) {
            if (c == '\\' && quote == '"') {
                ++i;
            } else if (c == quote) {
                quote = 0;
            }
            continue;
        }
        if (c == '\\') {
            ++i;
        } else if (c == '\'' || c == '"') {
            quote = c;
        } else if (c == '[') {
            ++depth;
        } else if (c == ']' && --depth == 0) {
            return i;
        }
    }
    return std::string_view::npos;
}

/// The bytes an array's elements hold.
std::size_t bytes_of(const Array& array) {
    std::size_t total = array.size() * limits::kArrayElementCost;
    if (array.associative) {
        for (const auto& [key, entry] : array.keyed) {
            total += key.size() + entry.first.size();
        }
    } else {
        for (const auto& [index, value] : array.indexed) {
            total += value.size();
        }
    }
    return total;
}

}  // namespace

std::size_t Interpreter::array_bytes() const {
    std::size_t total = 0;
    for (const auto& [name, array] : ctx_->arrays) {
        total += bytes_of(array);
    }
    return total;
}

std::optional<std::pair<std::string, std::string>> Interpreter::split_subscript(
    std::string_view word) {
    const auto open = word.find('[');
    if (open == std::string_view::npos || open == 0 || !word.ends_with(']') ||
        !script::is_name(word.substr(0, open))) {
        return std::nullopt;
    }
    const std::size_t close = subscript_end(word.substr(open));
    if (close == std::string_view::npos || open + close + 1 != word.size()) {
        return std::nullopt;
    }
    return std::pair<std::string, std::string>{std::string(word.substr(0, open)),
                                               std::string(word.substr(open + 1, close - 1))};
}

void Interpreter::refresh_dynamic(std::string_view name) const {
    // bash fills GROUPS and DIRSTACK when a script reads them by name; a
    // listing before that shows them empty, and after it the last value.
    if (ctx_->persona != Persona::Bash || !ctx_->arrays.contains(name)) {
        return;
    }
    Array fresh;
    if (name == "GROUPS") {
        // The user's group ids, as id -G prints them: one identity,
        // wherever it is asked.
        const Identity identity = identity_of(*ctx_);
        for (std::size_t i = 0; i < identity.groups.size(); ++i) {
            fresh.indexed[static_cast<std::int64_t>(i)] = std::to_string(identity.groups[i].first);
        }
    } else if (name == "DIRSTACK") {
        // The working directory first, then the stack, as dirs prints it.
        fresh.indexed[0] = ctx_->cwd;
        for (std::size_t i = 0; i < ctx_->dir_stack.size(); ++i) {
            fresh.indexed[static_cast<std::int64_t>(i + 1)] = ctx_->dir_stack[i];
        }
    } else {
        return;
    }
    publish_array(std::string(name), std::move(fresh));
}

const Array* Interpreter::find_array(std::string_view name) const {
    refresh_dynamic(name);
    const auto found = ctx_->arrays.find(name);
    return found == ctx_->arrays.end() ? nullptr : &found->second;
}

Array* Interpreter::make_array(const std::string& name, bool associative, Io& io) {
    if (const auto found = ctx_->arrays.find(name); found != ctx_->arrays.end()) {
        return &found->second;
    }
    if (ctx_->env.size() + ctx_->vars.size() + ctx_->arrays.size() >= limits::kMaxShellVariables) {
        err(io, prefix() + name + ": cannot create variable\n");
        return nullptr;
    }
    Array array;
    array.associative = associative;
    // A plain variable becomes element 0 of the array, as in bash.
    for (auto* table : {&ctx_->vars, &ctx_->env}) {
        if (const auto scalar = table->find(name); scalar != table->end()) {
            array.set("0", std::move(scalar->second));
            table->erase(scalar);
        }
    }
    return &(ctx_->arrays[name] = std::move(array));
}

std::optional<std::string> Interpreter::array_key(const Array& array,
                                                  std::string_view raw,
                                                  const std::string& shown,
                                                  Io& io) {
    if (array.associative) {
        std::string key = expand_single(raw, io);
        if (key.empty()) {
            err(io, prefix() + shown + ": bad array subscript\n");
            return std::nullopt;
        }
        return key;
    }
    if (raw.empty()) {
        err(io, prefix() + shown + ": bad array subscript\n");
        return std::nullopt;
    }
    std::int64_t index = arithmetic(expand_arithmetic_text(raw, io), io);
    if (index < 0) {
        index = wrapped_add(index, top_of(array));
        if (index < 0) {
            err(io, prefix() + shown + ": bad array subscript\n");
            return std::nullopt;
        }
    }
    return std::to_string(index);
}

bool Interpreter::store_element(
    const std::string& name, Array& array, const std::string& key, std::string value, Io& io) {
    const std::string* old = element_of(array, key);
    if (old == nullptr && array.size() >= limits::kMaxArrayElements) {
        err(io, prefix() + name + ": cannot create element: too many elements\n");
        return false;
    }
    const std::size_t key_size = array.associative ? key.size() : 0;
    const std::size_t old_size = old == nullptr ? 0 : old->size() + key_size;
    const std::size_t new_size =
        value.size() + key_size + (old == nullptr ? limits::kArrayElementCost : 0);
    const std::size_t before = ctx_->variable_bytes;
    const std::size_t after = before - std::min(before, old_size) + new_size;
    if (after > limits::kMaxVariableBytes) {
        err(io, prefix() + "xmalloc: cannot allocate " + std::to_string(value.size()) + " bytes\n");
        return false;
    }
    ctx_->variable_bytes = after;
    if (!account()) {
        ctx_->variable_bytes = before;
        err(io, prefix() + "xmalloc: cannot allocate " + std::to_string(value.size()) + " bytes\n");
        return false;
    }
    charge(1 + value.size() / 64);
    array.set(key, std::move(value));
    return true;
}

std::string Interpreter::attribute_value(const std::string& name, std::string value, Io& io) {
    const auto attribute = ctx_->var_attributes.find(name);
    if (attribute == ctx_->var_attributes.end()) {
        return value;
    }
    switch (attribute->second) {
        case 'i':
            return std::to_string(arithmetic(value, io));
        case 'l':
            std::ranges::transform(value, value.begin(), [](unsigned char c) {
                return static_cast<char>(std::tolower(c));
            });
            return value;
        case 'u':
            std::ranges::transform(value, value.begin(), [](unsigned char c) {
                return static_cast<char>(std::toupper(c));
            });
            return value;
        default:
            return value;
    }
}

bool Interpreter::assign_element(const std::string& name,
                                 std::string_view raw_subscript,
                                 std::string value,
                                 bool append,
                                 Io& io) {
    const std::string shown = name + "[" + std::string(raw_subscript) + "]";
    if (ctx_->readonly.contains(name)) {
        err(io, prefix() + name + ": readonly variable\n");
        return false;
    }
    Array* array = make_array(name, false, io);
    if (array == nullptr) {
        return false;
    }
    const auto key = array_key(*array, raw_subscript, shown, io);
    if (!key) {
        return false;
    }
    if (append) {
        const std::string* old = element_of(*array, *key);
        value.insert(0, old == nullptr ? std::string() : *old);
    }
    value = attribute_value(name, std::move(value), io);
    return store_element(name, *array, *key, std::move(value), io);
}

std::optional<std::vector<Interpreter::CompoundItem>> Interpreter::compound_items(
    const std::string& name, std::string_view list, Io& io) {
    std::vector<std::string> words;
    try {
        words = script::compound_words(list);
    } catch (const script::SyntaxError&) {
        err(io, prefix() + "syntax error near unexpected token `('\n");
        return std::nullopt;
    }
    std::vector<CompoundItem> items;
    std::size_t bytes = 0;
    const auto add = [&](CompoundItem item) {
        bytes += item.value.size() + limits::kArrayElementCost;
        items.push_back(std::move(item));
        if (bytes > limits::kMaxVariableBytes) {
            err(io,
                prefix() + "xmalloc: cannot allocate " + std::to_string(list.size()) + " bytes\n");
            return false;
        }
        if (items.size() > limits::kMaxArrayElements * 2) {
            err(io, prefix() + name + ": cannot create element: too many elements\n");
            return false;
        }
        return true;
    };
    for (const auto& word : words) {
        // [key]=value and [key]+=value name their element.
        const std::size_t close = word.starts_with('[') ? subscript_end(word) : std::string::npos;
        const std::string_view tail = close == std::string::npos
                                          ? std::string_view()
                                          : std::string_view(word).substr(close + 1);
        const bool plus = tail.starts_with("+=");
        if (plus || tail.starts_with('=')) {
            const std::string_view raw_value = tail.substr(plus ? 2 : 1);
            if (!add({word.substr(1, close - 1), plus, expand_single(raw_value, io, true)})) {
                return std::nullopt;
            }
            continue;
        }
        for (auto& field : expand_words({word}, io)) {
            if (!add({std::nullopt, false, std::move(field)})) {
                return std::nullopt;
            }
        }
    }
    return items;
}

bool Interpreter::put_element(
    const std::string& name, Array& work, const std::string& key, std::string value, Io& io) {
    if (work.size() >= limits::kMaxArrayElements && element_of(work, key) == nullptr) {
        return false;
    }
    charge(1 + value.size() / 64);
    work.set(key, attribute_value(name, std::move(value), io));
    return true;
}

bool Interpreter::put_keyed(const std::string& name,
                            Array& work,
                            const std::string& raw,
                            CompoundItem& item,
                            std::int64_t& next,
                            bool& ok,
                            Io& io) {
    const auto key = array_key(work, raw, name + "[" + raw + "]", io);
    if (!key) {
        ok = false;
        return true;  // a bad subscript skips its item, as in bash
    }
    if (item.add) {
        const std::string* old = element_of(work, *key);
        item.value.insert(0, old == nullptr ? std::string() : *old);
    }
    if (!work.associative) {
        next = wrapped_add(Array::parse_index(*key).value_or(0), 1);
    }
    return put_element(name, work, *key, std::move(item.value), io);
}

bool Interpreter::fill_array(
    const std::string& name, Array& work, std::vector<CompoundItem>& items, bool& ok, Io& io) {
    std::int64_t next = top_of(work);
    std::optional<std::string> pending_key;  // a key waiting for its value
    for (auto& item : items) {
        if (item.raw_key) {
            if (!put_keyed(name, work, *item.raw_key, item, next, ok, io)) {
                return false;
            }
        } else if (!work.associative) {
            if (!put_element(name, work, std::to_string(next), std::move(item.value), io)) {
                return false;
            }
            next = wrapped_add(next, 1);
        } else if (!pending_key) {
            // bash 5.1 takes an associative list without subscripts as key
            // value pairs.
            pending_key = std::move(item.value);
        } else {
            const std::string key = std::move(*pending_key);
            pending_key.reset();
            if (!key.empty() && !put_element(name, work, key, std::move(item.value), io)) {
                return false;
            }
        }
    }
    const std::string last = pending_key.value_or("");
    return last.empty() || put_element(name, work, last, std::string(), io);
}

bool Interpreter::assign_compound(
    const std::string& name, std::string_view list, bool append, bool associative, Io& io) {
    if (ctx_->readonly.contains(name)) {
        err(io, prefix() + name + ": readonly variable\n");
        return false;
    }
    // First every item is expanded, as bash does before it assigns any.
    auto items = compound_items(name, list, io);
    if (!items) {
        return false;
    }
    std::size_t bytes = 0;
    for (const auto& item : *items) {
        bytes += item.value.size() + limits::kArrayElementCost;
    }
    // The new values can only add this much: refuse before changing anything.
    if (ctx_->variable_bytes + bytes > limits::kMaxVariableBytes) {
        err(io, prefix() + "xmalloc: cannot allocate " + std::to_string(list.size()) + " bytes\n");
        return false;
    }

    // Then the array is changed. a+=(...) grows it where it is, with no
    // copy, so a loop of appends stays linear; if the element limit stops
    // it part way, what was added before stays, and the error says so.
    const auto found = ctx_->arrays.find(name);
    const bool in_place = append && found != ctx_->arrays.end();
    // What a replaced array held, put back if the list fails.
    Array previous;
    bool had_previous = false;
    if (found != ctx_->arrays.end() && !in_place) {
        had_previous = true;
        previous = std::move(found->second);
        ctx_->arrays.erase(found);
    }
    std::vector<std::pair<std::map<std::string, std::string>*, std::string>> scalars;
    for (auto* table : {&ctx_->vars, &ctx_->env}) {
        if (const auto scalar = table->find(name); scalar != table->end()) {
            scalars.emplace_back(table, std::move(scalar->second));
            table->erase(scalar);
        }
    }
    if (!in_place && !had_previous && scalars.empty() &&
        ctx_->env.size() + ctx_->vars.size() + ctx_->arrays.size() >= limits::kMaxShellVariables) {
        err(io, prefix() + name + ": cannot create variable\n");
        return false;
    }
    Array fresh;
    Array& work = in_place ? found->second : fresh;
    work.associative = work.associative || associative || (had_previous && previous.associative);
    if (append && !in_place && !scalars.empty()) {
        work.set("0", scalars.front().second);
    }
    bool ok = true;
    if (!fill_array(name, work, *items, ok, io)) {
        if (!in_place) {
            if (had_previous) {
                ctx_->arrays[name] = std::move(previous);
            }
            for (auto& [table, value] : scalars) {
                (*table)[name] = std::move(value);
            }
        }
        recount_variables();
        err(io, prefix() + name + ": cannot create element: too many elements\n");
        return false;
    }
    if (!in_place) {
        ctx_->arrays[name] = std::move(fresh);
    }
    recount_variables();
    if (ctx_->variable_bytes > limits::kMaxVariableBytes || !account()) {
        // [k]+=v can pass the check above, and the session's memory can be
        // spent elsewhere: the array goes, as a failed allocation leaves
        // nothing behind.
        ctx_->arrays.erase(name);
        recount_variables();
        err(io, prefix() + "xmalloc: cannot allocate " + std::to_string(list.size()) + " bytes\n");
        return false;
    }
    return ok;
}

std::optional<std::string> Interpreter::element_value(const std::string& name,
                                                      std::string_view raw_subscript,
                                                      Io& io) {
    const Array* array = find_array(name);
    if (array == nullptr) {
        // A plain variable is an array of one, at index 0.
        const std::int64_t index = arithmetic(expand_arithmetic_text(raw_subscript, io), io);
        return index == 0 || index == -1 ? get_var(name) : std::nullopt;
    }
    const auto key = array_key(*array, raw_subscript, name, io);
    if (!key) {
        return std::nullopt;
    }
    const std::string* value = element_of(*array, *key);
    return value == nullptr ? std::nullopt : std::optional<std::string>(*value);
}

void Interpreter::unset_element(const std::string& name, std::string_view raw_subscript, Io& io) {
    if (raw_subscript == "@" || raw_subscript == "*") {
        unset_var(name);
        return;
    }
    const auto found = ctx_->arrays.find(name);
    if (found == ctx_->arrays.end()) {
        // unset 'x[0]' on a plain variable unsets it.
        if (get_var(name) && arithmetic(expand_arithmetic_text(raw_subscript, io), io) == 0) {
            unset_var(name);
        }
        return;
    }
    Array& array = found->second;
    const auto key =
        array_key(array, raw_subscript, name + "[" + std::string(raw_subscript) + "]", io);
    if (!key) {
        return;
    }
    if (array.associative) {
        array.keyed.erase(*key);
    } else {
        array.indexed.erase(Array::parse_index(*key).value_or(0));
    }
    recount_variables();
}

std::vector<std::string> Interpreter::array_values(const std::string& name) const {
    if (const Array* array = find_array(name)) {
        return array->values();
    }
    if (const auto scalar = get_var(name)) {
        return {*scalar};
    }
    return {};
}

void Interpreter::add_list(const std::vector<std::string>& items,
                           bool star,
                           bool quoted,
                           Builder& out) {
    if (star && quoted) {
        // "${a[*]}" is one word, joined by the first character of IFS.
        const auto ifs = get_var("IFS");
        const std::string separator = ifs ? ifs->substr(0, 1) : std::string(" ");
        std::string joined;
        for (std::size_t i = 0; i < items.size(); ++i) {
            if (i > 0) {
                joined += separator;
            }
            joined += items[i];
        }
        out.add(joined, 'q');
        return;
    }
    bool first = true;
    for (const auto& item : items) {
        // Unquoted, an empty element makes no word at all.
        if (!quoted && item.empty()) {
            continue;
        }
        if (!first) {
            out.mark('B');
        }
        first = false;
        out.add(item, quoted ? 'q' : 'e');
    }
}

void Interpreter::expand_array(std::string_view inner,
                               const std::string& name,
                               std::string_view rest,
                               bool indirect,
                               Io& io,
                               Builder& out,
                               bool quoted) {
    const std::size_t close = subscript_end(rest);
    if (close == std::string_view::npos) {
        bad_substitution(inner, io);
    }
    const std::string_view subscript = rest.substr(1, close - 1);
    const std::string_view after = rest.substr(close + 1);
    const bool all = subscript == "@" || subscript == "*";
    const bool star = subscript == "*";

    if (indirect) {
        // ${!a[@]}: the keys, or for a plain variable its one index.
        if (!all || !after.empty()) {
            bad_substitution(inner, io);
        }
        std::vector<std::string> keys;
        if (const Array* array = find_array(name)) {
            keys = array->keys();
        } else if (get_var(name)) {
            keys = {"0"};
        }
        add_list(keys, star, quoted, out);
        return;
    }
    if (all) {
        expand_all_elements(inner, name, subscript, after, io, out, quoted);
        return;
    }
    if (subscript.empty()) {
        bad_substitution(inner, io);
    }
    std::string shown = name + "[" + std::string(subscript) + "]";
    std::optional<std::string> value = element_value(name, subscript, io);
    const char kind = quoted ? 'q' : 'e';
    if (after.empty()) {
        if (!value && ctx_->nounset) {
            unbound(shown, io);
        }
        out.add(value.value_or(""), kind);
        return;
    }
    expand_brace_rest(inner, after, shown, value, io, out, quoted, kind);
}

std::vector<std::string> Interpreter::array_slice(const std::string& name,
                                                  const std::vector<std::string>& values,
                                                  std::string_view spec,
                                                  Io& io) {
    // ${a[@]:offset:length}: the elements from index offset on.
    const auto split = spec.find(':');
    std::int64_t offset = arithmetic(expand_arithmetic_text(spec.substr(0, split), io), io);
    std::size_t length = values.size();
    if (split != std::string_view::npos) {
        const std::int64_t given =
            arithmetic(expand_arithmetic_text(spec.substr(split + 1), io), io);
        if (given < 0) {
            err(io,
                prefix() + std::string(spec.substr(split + 1)) + ": substring expression < 0\n");
            throw AbortSignal{expansion_failure()};
        }
        length = static_cast<std::size_t>(given);
    }
    std::vector<std::string> picked;
    const Array* array = find_array(name);
    if (array != nullptr && !array->associative) {
        // An indexed array counts by index, holes and all.
        if (offset < 0) {
            offset = wrapped_add(offset, top_of(*array));
        }
        for (auto at = array->indexed.lower_bound(offset);
             at != array->indexed.end() && picked.size() < length;
             ++at) {
            picked.push_back(at->second);
        }
        return picked;
    }
    if (offset < 0) {
        offset += static_cast<std::int64_t>(values.size());
    }
    for (auto i = static_cast<std::size_t>(std::max<std::int64_t>(offset, 0));
         i < values.size() && picked.size() < length;
         ++i) {
        picked.push_back(values[i]);
    }
    return picked;
}

void Interpreter::expand_all_elements(std::string_view inner,
                                      const std::string& name,
                                      std::string_view subscript,
                                      std::string_view after,
                                      Io& io,
                                      Builder& out,
                                      bool quoted) {
    const bool star = subscript == "*";
    const std::vector<std::string> values = array_values(name);
    const std::string shown = name + "[" + std::string(subscript) + "]";
    if (after.empty()) {
        if (values.empty() && ctx_->nounset && find_array(name) == nullptr) {
            unbound(shown, io);
        }
        add_list(values, star, quoted, out);
        return;
    }
    const bool colon = after.front() == ':';
    const std::string_view op = colon && after.size() > 1 ? after.substr(0, 2) : after.substr(0, 1);
    std::string joined;
    for (std::size_t i = 0; i < values.size(); ++i) {
        joined += (i > 0 ? " " : "") + values[i];
    }
    const bool set = !values.empty() && (!colon || !joined.empty());
    if (op == ":-" || op == "-" || op == ":=" || op == "=" || op == ":?" || op == "?") {
        if (set) {
            add_list(values, star, quoted, out);
        } else {
            const std::optional<std::string> none;
            brace_default(op, after.substr(op.size()), shown, none, io, out, quoted);
        }
        return;
    }
    if (op == ":+" || op == "+") {
        if (set) {
            brace_default(op, after.substr(op.size()), shown, joined, io, out, quoted);
        }
        return;
    }
    if (colon) {
        add_list(array_slice(name, values, after.substr(1), io), star, quoted, out);
        return;
    }
    // Any other operator, # % / ^ , and the rest, works on each element.
    std::vector<std::string> results;
    results.reserve(values.size());
    for (const auto& value : values) {
        Builder piece(*this);
        std::optional<std::string> current = value;
        std::string element = shown;
        expand_brace_rest(inner, after, element, current, io, piece, true, 'q');
        results.push_back(std::move(piece.text));
    }
    add_list(results, star, quoted, out);
}

std::string Interpreter::array_listing(const std::string& name, const Array& array) {
    std::string out = name + "=(";
    const auto quoted = [](std::string_view value) { return declare_quote(value); };
    if (array.associative) {
        for (const auto& key : array.keys()) {
            // A key that needs quoting is printed in double quotes too.
            const bool plain = std::ranges::all_of(key, [](char c) {
                return std::isalnum(static_cast<unsigned char>(c)) != 0 || c == '_' || c == '-' ||
                       c == '.' || c == '/' || c == ':' || c == '@';
            });
            out += "[" + (plain ? key : quoted(key)) + "]=" + quoted(*element_of(array, key)) + " ";
        }
        return out + ")";
    }
    bool first = true;
    for (const auto& [index, value] : array.indexed) {
        out += (first ? "[" : " [") + std::to_string(index) + "]=" + quoted(value);
        first = false;
    }
    return out + ")";
}

void Interpreter::publish_pipe_status() {
    if (dash()) {
        return;
    }
    Array status;
    for (std::size_t i = 0; i < pipe_status_.size(); ++i) {
        status.indexed[static_cast<std::int64_t>(i)] = std::to_string(pipe_status_[i]);
    }
    publish_array("PIPESTATUS", std::move(status));
}

void Interpreter::publish_array(const std::string& name, Array array) const {
    // Kept in the byte count without a recount of every variable: this
    // runs after each command and at each function call.
    Array& slot = ctx_->arrays[name];
    ctx_->variable_bytes -= std::min(ctx_->variable_bytes, bytes_of(slot));
    ctx_->variable_bytes += bytes_of(array);
    slot = std::move(array);
}

void Interpreter::publish_funcname() {
    if (ctx_->persona != Persona::Bash) {
        return;
    }
    // Outside every function FUNCNAME is declared but holds nothing.
    if (function_names_.empty()) {
        if (const auto found = ctx_->arrays.find("FUNCNAME"); found != ctx_->arrays.end()) {
            ctx_->variable_bytes -= std::min(ctx_->variable_bytes, bytes_of(found->second));
            ctx_->arrays.erase(found);
        }
        return;
    }
    // The running function first, then the ones that called it.
    Array names;
    std::int64_t index = 0;
    for (const auto& name : std::ranges::reverse_view(function_names_)) {
        names.indexed[index++] = name;
    }
    publish_array("FUNCNAME", std::move(names));
}

}  // namespace arapuca::ssh

namespace arapuca::ssh {

std::shared_ptr<Interpreter::Input> Interpreter::input_for(std::size_t fd, Io& io) {
    if (fd == 0) {
        return io.input;
    }
    if (fd < io.inputs.size()) {
        return io.inputs.at(fd);
    }
    const auto coproc = coprocs_.find(std::to_string(fd));
    return coproc == coprocs_.end() ? nullptr : coproc->second;
}

std::optional<int> Interpreter::mapfile_option(char flag,
                                               const std::string& value,
                                               const std::string& command,
                                               MapfileOptions& options,
                                               Io& io) {
    const auto parsed = Array::parse_index(value);
    const auto refuse = [&](std::string_view what) {
        err(io, builtin_prefix(command) + value + ": " + std::string(what) + "\n");
        return 1;
    };
    switch (flag) {
        case 'd':
            options.delimiter = value.empty() ? '\0' : value.front();
            return std::nullopt;
        case 'n':
        case 's':
            if (!parsed || *parsed < 0) {
                return refuse("invalid line count");
            }
            (flag == 'n' ? options.count : options.skip) = static_cast<std::size_t>(*parsed);
            return std::nullopt;
        case 'O':
            if (!parsed || *parsed < 0) {
                return refuse("invalid array origin");
            }
            options.origin = parsed;
            return std::nullopt;
        case 'u':
            if (!parsed || *parsed < 0) {
                return refuse("invalid file descriptor specification");
            }
            options.fd = static_cast<std::size_t>(*parsed);
            return std::nullopt;
        case 'C':
            options.callback = value;
            return std::nullopt;
        default:  // 'c'
            if (!parsed || *parsed <= 0) {
                return refuse("invalid callback quantum");
            }
            options.quantum = static_cast<std::size_t>(*parsed);
            return std::nullopt;
    }
}

std::optional<int> Interpreter::parse_mapfile(const Args& argv, MapfileOptions& options, Io& io) {
    const std::string& command = argv.front();
    const std::string usage =
        command +
        ": usage: mapfile [-d delim] [-n count] [-O origin] [-s count] [-t] [-u fd] "
        "[-C callback] [-c quantum] [array]\n";
    std::size_t i = 1;
    for (; i < argv.size() && argv[i].size() > 1 && argv[i][0] == '-'; ++i) {
        const std::string& word = argv[i];
        if (word == "--") {
            ++i;
            break;
        }
        for (std::size_t at = 1; at < word.size(); ++at) {
            const char flag = word[at];
            if (flag == 't') {
                options.trim = true;
                continue;
            }
            std::string message = builtin_prefix(command);
            message += '-';
            message += flag;
            if (std::string_view("dnOsuCc").find(flag) == std::string_view::npos) {
                message += ": invalid option\n";
                err(io, message + usage);
                return 2;
            }
            // The option's value: the rest of this word, or the next one.
            if (at + 1 == word.size() && i + 1 == argv.size()) {
                message += ": option requires an argument\n";
                err(io, message + usage);
                return 2;
            }
            const std::string value = at + 1 < word.size() ? word.substr(at + 1) : argv[++i];
            if (const auto refused = mapfile_option(flag, value, command, options, io)) {
                return refused;
            }
            break;
        }
    }
    options.target = i < argv.size() ? argv[i] : std::string("MAPFILE");
    if (!script::is_name(options.target)) {
        err(io, builtin_prefix(command) + "`" + options.target + "': not a valid identifier\n");
        return 1;
    }
    return std::nullopt;
}

int Interpreter::b_mapfile(Args& argv, Io& io) {
    MapfileOptions options;
    if (const auto refused = parse_mapfile(argv, options, io)) {
        return *refused;
    }
    const std::string& command = argv.front();
    const std::string& target = options.target;
    const std::shared_ptr<Input> input = input_for(options.fd, io);
    if (options.fd != 0 && input == nullptr) {
        err(io,
            builtin_prefix(command) + std::to_string(options.fd) +
                ": invalid file descriptor: Bad file descriptor\n");
        return 1;
    }
    if (ctx_->readonly.contains(target)) {
        err(io, prefix() + target + ": readonly variable\n");
        return 1;
    }
    if (const Array* existing = find_array(target); existing != nullptr && existing->associative) {
        err(io, builtin_prefix(command) + target + ": not an indexed array\n");
        return 1;
    }
    // Without -O the array starts empty.
    if (!options.origin) {
        unset_var(target);
    }
    Array* array = make_array(target, false, io);
    if (array == nullptr) {
        return 1;
    }
    std::int64_t index = options.origin.value_or(0);
    std::size_t stored = 0;
    std::size_t seen = 0;
    while (input != nullptr && input->pos < input->data.size() &&
           (options.count == 0 || stored < options.count)) {
        auto [line, found] = read_record(*input, true, options.delimiter, std::nullopt);
        if (found && !options.trim) {
            line.push_back(options.delimiter);
        }
        if (seen++ < options.skip) {
            continue;
        }
        if (options.callback && (stored + 1) % options.quantum == 0) {
            (void)run_text(
                *options.callback + " " + std::to_string(index) + " " + shell_escape(line),
                io,
                std::nullopt,
                false,
                "eval");
            // The callback may have changed or removed the array.
            array = make_array(target, false, io);
            if (array == nullptr || array->associative) {
                return 1;
            }
        }
        if (!store_element(target, *array, std::to_string(index), std::move(line), io)) {
            return 1;
        }
        index = wrapped_add(index, 1);
        ++stored;
    }
    return 0;
}

}  // namespace arapuca::ssh

namespace arapuca::ssh {

int Interpreter::run_coproc(const Node& node, Io& io) {
    const std::string name = node.name.empty() ? std::string("COPROC") : node.name;
    // bash gives the first coprocess descriptors 63 and 60, the next ones
    // the numbers below them.
    const std::size_t serial = coprocs_.size();
    if (serial >= limits::kMaxCoprocs) {
        err(io, prefix() + "coproc: too many coprocesses\n");
        return 1;
    }
    const std::string reader = std::to_string(63 - serial);
    const std::string writer = std::to_string(60 - serial);
    // With no pid left the fork fails, as in a real shell, and the
    // coprocess does not start.
    const std::optional<int> pid = ctx_->allocate_pid();
    if (!pid) {
        err(io, prefix() + "fork: Resource temporarily unavailable\n");
        return 1;
    }
    auto output = std::make_shared<Input>();
    {
        Io inner = io;
        inner.input = std::make_shared<Input>();
        inner.fds[1] = &output->data;
        Snapshot saved = snapshot();
        const util::ScopedValue job_scope(job_pid_,
                                          node.body->kind == Node::Kind::Simple ? *pid : 0);
        try {
            (void)execute(*node.body, inner);
        } catch (const ExitSignal&) {      // NOLINT(bugprone-empty-catch)
        } catch (const ReturnSignal&) {    // NOLINT(bugprone-empty-catch)
        } catch (const BreakSignal&) {     // NOLINT(bugprone-empty-catch)
        } catch (const ContinueSignal&) {  // NOLINT(bugprone-empty-catch)
        } catch (...) {
            restore(std::move(saved));
            throw;
        }
        restore(std::move(saved));
    }
    if (ctx_->pid_lease != nullptr) {
        (void)ctx_->pid_lease->claim(*pid);
    }
    ctx_->last_background_pid = *pid;
    coprocs_[reader] = std::move(output);
    coproc_writers_.insert(writer);
    if (ctx_->readonly.contains(name)) {
        err(io, prefix() + name + ": readonly variable\n");
        return 1;
    }
    unset_var(name);
    Array* fds = make_array(name, false, io);
    if (fds == nullptr || !store_element(name, *fds, "0", reader, io) ||
        !store_element(name, *fds, "1", writer, io)) {
        return 1;
    }
    (void)set_var(name + "_PID", std::to_string(*pid), io);
    return 0;
}

}  // namespace arapuca::ssh
