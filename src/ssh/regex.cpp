#include <arapuca/ssh/regex.hpp>
#include <arapuca/util/scoped_counter.hpp>

#include <algorithm>
#include <cctype>
#include <memory>
#include <utility>

namespace arapuca::ssh {
namespace {

/// Longest pattern, most instructions after compiling, and the largest
/// repetition count accepted. Counted repetition copies its operand, so the
/// program bound is what keeps a{255}{255} from growing without limit.
constexpr std::size_t kMaxPattern = 1024;
constexpr std::size_t kMaxProgram = 4096;
constexpr std::size_t kMaxRepeat = 255;
constexpr std::size_t kMaxNesting = 64;
constexpr std::size_t kUnbounded = static_cast<std::size_t>(-1);
constexpr std::size_t kNoSpan = static_cast<std::size_t>(-1);

struct Node {
    enum class Kind : std::uint8_t {
        Empty,
        Char,
        Any,
        Class,
        Bol,
        Eol,
        Word,
        Concat,
        Alt,
        Repeat,
        Group,
        Backref
    };
    Kind kind = Kind::Empty;
    unsigned char c = 0;
    std::size_t set = 0;
    std::size_t min = 0;
    std::size_t max = 0;
    std::size_t group = 0;  ///< 1 to 9 for a capturing group, 0 otherwise
    std::vector<std::unique_ptr<Node>> children;
};

using NodePtr = std::unique_ptr<Node>;

NodePtr make(Node::Kind kind) {
    auto node = std::make_unique<Node>();
    node->kind = kind;
    return node;
}

bool in_named_class(std::string_view name, unsigned char c) {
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
    if (name == "graph") {
        return std::isgraph(c) != 0;
    }
    return false;
}

}  // namespace

/// Parses a pattern into a tree and compiles the tree into the program of a
/// Regex. Recursive descent, bounded by kMaxNesting.
class RegexCompiler {
public:
    RegexCompiler(std::string_view pattern, Regex::Flavor flavor, bool ignore_case, Regex& target)
        : text_(pattern),
          extended_(flavor == Regex::Flavor::Extended),
          ignore_case_(ignore_case),
          target_(&target) {}

    void run() {
        if (text_.size() > kMaxPattern) {
            throw RegexError("pattern too long");
        }
        const NodePtr tree = alternation();
        if (pos_ != text_.size()) {
            throw RegexError("Unmatched ) or \\)");
        }
        // Save 0 and 1 bracket the whole match.
        emit({Regex::Instruction::Op::Save, 0, 0, 0, 0});
        compile(*tree);
        emit({Regex::Instruction::Op::Save, 0, 1, 0, 0});
        emit({Regex::Instruction::Op::Match, 0, 0, 0, 0});
        target_->groups_ = std::min<std::size_t>(groups_, 9);
    }

private:
    using Op = Regex::Instruction::Op;

    [[nodiscard]] bool at_end() const {
        return pos_ >= text_.size();
    }

    [[nodiscard]] bool looking_at(std::string_view token) const {
        return text_.substr(pos_, token.size()) == token;
    }

    [[nodiscard]] std::string_view alt_token() const {
        return extended_ ? "|" : "\\|";
    }

    [[nodiscard]] std::string_view open_token() const {
        return extended_ ? "(" : "\\(";
    }

    [[nodiscard]] std::string_view close_token() const {
        return extended_ ? ")" : "\\)";
    }

    // NOLINTBEGIN(misc-no-recursion): bounded by kMaxNesting
    NodePtr alternation() {
        if (depth_ >= kMaxNesting) {
            throw RegexError("pattern nested too deeply");
        }
        const util::ScopedCounter nesting(depth_);
        NodePtr first = concatenation();
        if (!looking_at(alt_token())) {
            return first;
        }
        auto alt = make(Node::Kind::Alt);
        alt->children.push_back(std::move(first));
        while (looking_at(alt_token())) {
            pos_ += alt_token().size();
            alt->children.push_back(concatenation());
        }
        return alt;
    }

    NodePtr concatenation() {
        auto concat = make(Node::Kind::Concat);
        const std::size_t start = pos_;
        while (!at_end() && !looking_at(alt_token()) &&
               (depth_ <= 1 || !looking_at(close_token()))) {
            concat->children.push_back(repetition(pos_ == start));
        }
        return concat;
    }

    NodePtr repetition(bool first_in_branch) {
        NodePtr atom_node = atom(first_in_branch);
        while (!at_end()) {
            std::size_t min = 0;
            std::size_t max = 0;
            if (!quantifier(min, max)) {
                break;
            }
            auto repeat = make(Node::Kind::Repeat);
            repeat->min = min;
            repeat->max = max;
            repeat->children.push_back(std::move(atom_node));
            atom_node = std::move(repeat);
        }
        return atom_node;
    }

    NodePtr atom(bool first_in_branch) {
        const char c = text_[pos_];
        if (looking_at(open_token())) {
            pos_ += open_token().size();
            auto group = make(Node::Kind::Group);
            group->group = ++groups_ <= 9 ? groups_ : 0;
            group->children.push_back(alternation());
            if (!looking_at(close_token())) {
                throw RegexError("Unmatched ( or \\(");
            }
            pos_ += close_token().size();
            return group;
        }
        if (c == '*' && first_in_branch) {
            ++pos_;
            return literal('*');  // a leading star is an ordinary character
        }
        if (c == '.') {
            ++pos_;
            return make(Node::Kind::Any);
        }
        if (c == '^' && (extended_ || first_in_branch)) {
            ++pos_;
            return make(Node::Kind::Bol);
        }
        if (c == '$' &&
            (extended_ || pos_ + 1 == text_.size() || looking_at_end_of_branch(pos_ + 1))) {
            ++pos_;
            return make(Node::Kind::Eol);
        }
        if (c == '[') {
            return bracket();
        }
        if (c == '\\') {
            return escape();
        }
        ++pos_;
        return literal(static_cast<unsigned char>(c));
    }

    // NOLINTEND(misc-no-recursion)

    [[nodiscard]] bool looking_at_end_of_branch(std::size_t at) const {
        const std::string_view rest = text_.substr(at);
        return rest.starts_with(alt_token()) || rest.starts_with(close_token());
    }

    /// A literal character. With -i it is stored folded; the text is folded
    /// as it is read, so the two meet. Escapes such as \W are classes, not
    /// literals, and are never folded into something else.
    [[nodiscard]] NodePtr literal(unsigned char c) const {
        auto node = make(Node::Kind::Char);
        node->c = ignore_case_ ? static_cast<unsigned char>(std::tolower(c)) : c;
        return node;
    }

    /// \b \B \< \>: zero width assertions about word characters.
    static NodePtr word_assertion(char which) {
        auto node = make(Node::Kind::Word);
        node->c = static_cast<unsigned char>(which);
        return node;
    }

    NodePtr class_node(const std::array<bool, 256>& members) {
        auto node = make(Node::Kind::Class);
        node->set = target_->classes_.size();
        target_->classes_.push_back(members);
        return node;
    }

    NodePtr escape() {
        if (pos_ + 1 >= text_.size()) {
            throw RegexError("Trailing backslash");
        }
        const char next = text_[pos_ + 1];
        pos_ += 2;
        if (next >= '1' && next <= '9') {
            const auto group = static_cast<std::size_t>(next - '0');
            if (group > groups_) {
                throw RegexError("Invalid back reference");
            }
            auto node = make(Node::Kind::Backref);
            node->group = group;
            target_->backrefs_ = true;
            return node;
        }
        const auto members = [&](auto keep) {
            std::array<bool, 256> set{};
            for (std::size_t i = 0; i < set.size(); ++i) {
                set.at(i) = keep(static_cast<unsigned char>(i));
            }
            return class_node(set);
        };
        switch (next) {
            case 'w':
                return members([](unsigned char c) { return std::isalnum(c) != 0 || c == '_'; });
            case 'W':
                return members([](unsigned char c) { return std::isalnum(c) == 0 && c != '_'; });
            case 's':
                return members([](unsigned char c) { return std::isspace(c) != 0; });
            case 'S':
                return members([](unsigned char c) { return std::isspace(c) == 0; });
            case 'b':
            case 'B':
            case '<':
            case '>':
                return word_assertion(next);
            case '`':
                return make(Node::Kind::Bol);
            case '\'':
                return make(Node::Kind::Eol);
            case 'n':
                return literal('\n');
            case 't':
                return literal('\t');
            default:
                return literal(static_cast<unsigned char>(next));
        }
    }

    /// One member of a bracket expression at pos_: a named class such as
    /// [:digit:], a range such as a-z, or a single byte. Moves pos_ past it.
    void bracket_member(unsigned char c, std::array<bool, 256>& set) {
        if (c == '[' && pos_ + 1 < text_.size() && text_[pos_ + 1] == ':') {
            const auto close = text_.find(":]", pos_ + 2);
            if (close == std::string_view::npos) {
                throw RegexError("Unmatched [, [^, [:, [., or [=");
            }
            const std::string_view name = text_.substr(pos_ + 2, close - pos_ - 2);
            for (std::size_t i = 0; i < set.size(); ++i) {
                set.at(i) = set.at(i) || in_named_class(name, static_cast<unsigned char>(i));
            }
            pos_ = close + 2;
            return;
        }
        if (pos_ + 2 < text_.size() && text_[pos_ + 1] == '-' && text_[pos_ + 2] != ']') {
            const auto high = static_cast<unsigned char>(text_[pos_ + 2]);
            if (high < c) {
                throw RegexError("Invalid range end");
            }
            for (unsigned i = c; i <= high; ++i) {
                set.at(i) = true;
            }
            pos_ += 3;
            return;
        }
        set.at(c) = true;
        ++pos_;
    }

    /// [abc], [^a-z], [[:digit:]_], []x] and the like.
    NodePtr bracket() {
        ++pos_;  // [
        std::array<bool, 256> set{};
        bool negate = false;
        if (!at_end() && text_[pos_] == '^') {
            negate = true;
            ++pos_;
        }
        bool first = true;
        while (true) {
            if (at_end()) {
                throw RegexError("Unmatched [, [^, [:, [., or [=");
            }
            const auto c = static_cast<unsigned char>(text_[pos_]);
            if (c == ']' && !first) {
                ++pos_;
                break;
            }
            first = false;
            bracket_member(c, set);
        }
        if (ignore_case_) {
            // The text is folded before it is tested, so the class needs the
            // folded form of each member, before any negation: [^a] with -i
            // must refuse A as well as a.
            for (std::size_t c = 0; c < set.size(); ++c) {
                if (set.at(c)) {
                    set.at(static_cast<std::size_t>(std::tolower(static_cast<int>(c)))) = true;
                }
            }
        }
        if (negate) {
            for (auto& member : set) {
                member = !member;
            }
            set.at('\n') = false;
        }
        return class_node(set);
    }

    /// *, +, ?, {m,n} in ERE; *, \+, \?, \{m,n\} in BRE.
    bool quantifier(std::size_t& min, std::size_t& max) {
        const char c = text_[pos_];
        if (c == '*') {
            ++pos_;
            min = 0;
            max = kUnbounded;
            return true;
        }
        const std::string_view plus = extended_ ? "+" : "\\+";
        const std::string_view question = extended_ ? "?" : "\\?";
        const std::string_view brace = extended_ ? "{" : "\\{";
        if (looking_at(plus)) {
            pos_ += plus.size();
            min = 1;
            max = kUnbounded;
            return true;
        }
        if (looking_at(question)) {
            pos_ += question.size();
            min = 0;
            max = 1;
            return true;
        }
        if (looking_at(brace)) {
            return interval(brace.size(), min, max);
        }
        return false;
    }

    std::size_t number(std::size_t& at) const {
        std::size_t value = 0;
        while (at < text_.size() && std::isdigit(static_cast<unsigned char>(text_[at])) != 0) {
            value =
                std::min(value * 10 + static_cast<std::size_t>(text_[at] - '0'), kMaxRepeat + 1);
            ++at;
        }
        return value;
    }

    /// {m}, {m,} and {m,n}. In ERE a brace that does not start a valid
    /// interval is an ordinary character, as GNU grep -E treats it.
    bool interval(std::size_t opener, std::size_t& min, std::size_t& max) {
        std::size_t at = pos_ + opener;
        const std::size_t digits = at;
        min = number(at);
        max = min;
        if (at < text_.size() && text_[at] == ',') {
            ++at;
            const std::size_t upper_start = at;
            max = number(at);
            if (at == upper_start) {
                max = kUnbounded;
            }
        }
        const std::string_view closer = extended_ ? "}" : "\\}";
        if (at == digits || text_.substr(at, closer.size()) != closer) {
            if (extended_) {
                return false;
            }
            throw RegexError("Invalid content of \\{\\}");
        }
        if (min > kMaxRepeat || (max != kUnbounded && (max > kMaxRepeat || max < min))) {
            throw RegexError("Invalid content of \\{\\}");
        }
        pos_ = at + closer.size();
        return true;
    }

    // --- compilation ------------------------------------------------------

    std::size_t emit(Regex::Instruction instruction) {
        if (target_->program_.size() >= kMaxProgram) {
            throw RegexError("Regular expression too big");
        }
        target_->program_.push_back(instruction);
        return target_->program_.size() - 1;
    }

    std::vector<Regex::Instruction>& program() {
        return target_->program_;
    }

    // NOLINTBEGIN(misc-no-recursion): the tree is at most kMaxNesting deep
    void compile(const Node& node) {
        // Counted repetition revisits its operand. A body that emits nothing,
        // such as \b, never trips kMaxProgram, so the visits are bounded too:
        // x\b{255}{255}{255} is refused instead of compiled for minutes.
        if (++visits_ > kMaxProgram * 4) {
            throw RegexError("Regular expression too big");
        }
        switch (node.kind) {
            case Node::Kind::Empty:
                return;
            case Node::Kind::Char:
                emit({Op::Char, node.c, 0, 0, 0});
                return;
            case Node::Kind::Any:
                emit({Op::Any, 0, 0, 0, 0});
                return;
            case Node::Kind::Class:
                emit({Op::Class, 0, 0, 0, node.set});
                return;
            case Node::Kind::Bol:
                emit({Op::Bol, 0, 0, 0, 0});
                return;
            case Node::Kind::Word:
                emit({Op::Word, node.c, 0, 0, 0});
                return;
            case Node::Kind::Eol:
                emit({Op::Eol, 0, 0, 0, 0});
                return;
            case Node::Kind::Concat:
                for (const auto& child : node.children) {
                    compile(*child);
                }
                return;
            case Node::Kind::Alt:
                compile_alternation(node, 0);
                return;
            case Node::Kind::Repeat:
                compile_repeat(node);
                return;
            case Node::Kind::Backref:
                emit({Op::Backref, 0, node.group, 0, 0});
                return;
            case Node::Kind::Group:
                if (node.group != 0) {
                    emit({Op::Save, 0, node.group * 2, 0, 0});
                }
                compile(*node.children.front());
                if (node.group != 0) {
                    emit({Op::Save, 0, node.group * 2 + 1, 0, 0});
                }
                return;
        }
    }

    void compile_alternation(const Node& node, std::size_t index) {
        if (index + 1 == node.children.size()) {
            compile(*node.children[index]);
            return;
        }
        const std::size_t split = emit({Op::Split, 0, 0, 0, 0});
        program()[split].x = program().size();
        compile(*node.children[index]);
        const std::size_t jump = emit({Op::Jump, 0, 0, 0, 0});
        program()[split].y = program().size();
        compile_alternation(node, index + 1);
        program()[jump].x = program().size();
    }

    void compile_repeat(const Node& node) {
        const Node& body = *node.children.front();
        for (std::size_t i = 0; i < node.min; ++i) {
            compile(body);
        }
        if (node.max == kUnbounded) {
            const std::size_t split = emit({Op::Split, 0, 0, 0, 0});
            program()[split].x = program().size();
            compile(body);
            emit({Op::Jump, 0, split, 0, 0});
            program()[split].y = program().size();
            return;
        }
        std::vector<std::size_t> splits;
        for (std::size_t i = node.min; i < node.max; ++i) {
            const std::size_t split = emit({Op::Split, 0, 0, 0, 0});
            program()[split].x = program().size();
            splits.push_back(split);
            compile(body);
        }
        for (const std::size_t split : splits) {
            program()[split].y = program().size();
        }
    }

    // NOLINTEND(misc-no-recursion)

    std::string_view text_;
    bool extended_;
    bool ignore_case_;
    Regex* target_;
    std::size_t pos_ = 0;
    std::size_t depth_ = 0;
    std::size_t groups_ = 0;
    std::size_t visits_ = 0;
};

Regex::Regex(std::string_view pattern, Flavor flavor, bool ignore_case)
    : ignore_case_(ignore_case) {
    RegexCompiler compiler(pattern, flavor, ignore_case, *this);
    compiler.run();
}

namespace {

struct Thread {
    std::size_t pc = 0;
    std::array<std::size_t, 20> spans{};
};

/// The threads alive at one position, with a mark per instruction so the
/// epsilon closure adds each at most once.
struct ThreadList {
    std::vector<Thread> threads;
    std::vector<std::size_t> marks;
    /// A mark equal to this means "already in this list". It starts at 1,
    /// above the marks' initial 0.
    std::size_t generation = 1;
};

}  // namespace

namespace {

/// One run of the Pike VM over a text: two thread lists that swap at every
/// position, and the best match so far.
class PikeRun {
public:
    PikeRun(const std::vector<Regex::Instruction>& program,
            const std::vector<std::array<bool, 256>>& classes,
            bool ignore_case,
            std::string_view text,
            const Charge& charge)
        : program_(&program),
          classes_(&classes),
          ignore_case_(ignore_case),
          text_(text),
          charge_(&charge) {
        current_.marks.assign(program.size(), 0);
        next_.marks.assign(program.size(), 0);
    }

    std::optional<RegexMatch> run(std::size_t from) {
        for (std::size_t at = from; at <= text_.size(); ++at) {
            if (!best_) {
                Thread seed;
                seed.spans.fill(kNoSpan);
                add(current_, seed, at);
            }
            if (exhausted_) {
                return std::nullopt;
            }
            if (current_.threads.empty()) {
                if (best_) {
                    break;
                }
                // Nothing survived here. A fresh generation lets the next
                // position's seed through the marks this one left.
                ++current_.generation;
                continue;
            }
            ++next_.generation;
            if (!step(at) || exhausted_) {
                return std::nullopt;
            }
            current_.threads.clear();
            std::swap(current_, next_);
        }
        return best_;
    }

    /// A program with a back reference: depth first over every path from
    /// each start, longest match at the leftmost start that has one. The
    /// stack is explicit and every step is charged, so the worst case is
    /// the budget, not the call stack or the clock.
    std::optional<RegexMatch> run_backtracking(std::size_t from) {
        struct Frame {
            std::size_t pc;
            std::size_t at;
            std::size_t empty_steps;  ///< steps since input was last consumed
            std::array<std::size_t, 20> spans;
        };

        std::vector<Frame> frames;
        for (std::size_t start = from; start <= text_.size(); ++start) {
            Frame seed{0, start, 0, {}};
            seed.spans.fill(kNoSpan);
            frames.push_back(seed);
            while (!frames.empty()) {
                if (*charge_ && !(*charge_)(1)) {
                    return std::nullopt;
                }
                Frame frame = frames.back();
                frames.pop_back();
                // A loop that matches nothing would go round for ever.
                if (frame.empty_steps > program_->size()) {
                    continue;
                }
                const Regex::Instruction& instruction = (*program_)[frame.pc];
                switch (instruction.op) {
                    case Op::Match:
                        record(Thread{frame.pc, frame.spans});
                        break;
                    case Op::Jump:
                        frames.push_back(
                            {instruction.x, frame.at, frame.empty_steps + 1, frame.spans});
                        break;
                    case Op::Split:
                        frames.push_back(
                            {instruction.y, frame.at, frame.empty_steps + 1, frame.spans});
                        frames.push_back(
                            {instruction.x, frame.at, frame.empty_steps + 1, frame.spans});
                        break;
                    case Op::Save:
                        frame.spans.at(instruction.x) = frame.at;
                        frames.push_back(
                            {frame.pc + 1, frame.at, frame.empty_steps + 1, frame.spans});
                        break;
                    case Op::Bol:
                    case Op::Eol:
                    case Op::Word:
                        if (holds(instruction, frame.at)) {
                            frames.push_back(
                                {frame.pc + 1, frame.at, frame.empty_steps + 1, frame.spans});
                        }
                        break;
                    case Op::Backref: {
                        const std::size_t begin = frame.spans.at(instruction.x * 2);
                        const std::size_t end = frame.spans.at(instruction.x * 2 + 1);
                        if (begin == kNoSpan || end == kNoSpan || end < begin) {
                            break;  // a group that took no part matches nothing
                        }
                        const std::size_t length = end - begin;
                        if (frame.at + length > text_.size() ||
                            !same_text(begin, frame.at, length)) {
                            break;
                        }
                        frames.push_back({frame.pc + 1,
                                          frame.at + length,
                                          length == 0 ? frame.empty_steps + 1 : 0,
                                          frame.spans});
                        break;
                    }
                    default:
                        if (frame.at < text_.size() && consumes(instruction, text_[frame.at])) {
                            frames.push_back({frame.pc + 1, frame.at + 1, 0, frame.spans});
                        }
                }
            }
            if (best_) {
                return best_;
            }
        }
        return std::nullopt;
    }

private:
    using Op = Regex::Instruction::Op;

    [[nodiscard]] bool same_text(std::size_t first, std::size_t second, std::size_t length) const {
        for (std::size_t i = 0; i < length; ++i) {
            auto a = static_cast<unsigned char>(text_[first + i]);
            auto b = static_cast<unsigned char>(text_[second + i]);
            if (ignore_case_) {
                a = static_cast<unsigned char>(std::tolower(a));
                b = static_cast<unsigned char>(std::tolower(b));
            }
            if (a != b) {
                return false;
            }
        }
        return true;
    }

    /// The epsilon closure of a thread: follow Split, Jump, Save and the
    /// anchors without consuming input. An explicit stack, so a long chain
    /// of splits cannot deepen the call stack.
    void add(ThreadList& list, Thread start, std::size_t at) {
        stack_.push_back(start);
        while (!stack_.empty()) {
            // Every step of the closure is work, charged like a consuming
            // step, so a program of empty loops cannot run unaccounted.
            if (*charge_ && !(*charge_)(1)) {
                exhausted_ = true;
                stack_.clear();
                return;
            }
            Thread thread = stack_.back();
            stack_.pop_back();
            if (list.marks[thread.pc] == list.generation) {
                continue;
            }
            list.marks[thread.pc] = list.generation;
            const Regex::Instruction& instruction = (*program_)[thread.pc];
            switch (instruction.op) {
                case Op::Jump:
                    thread.pc = instruction.x;
                    stack_.push_back(thread);
                    break;
                case Op::Split: {
                    Thread other = thread;
                    other.pc = instruction.y;
                    thread.pc = instruction.x;
                    stack_.push_back(other);  // lower priority: popped later
                    stack_.push_back(thread);
                    break;
                }
                case Op::Save:
                    thread.spans.at(instruction.x) = at;
                    ++thread.pc;
                    stack_.push_back(thread);
                    break;
                case Op::Bol:
                case Op::Eol:
                case Op::Word:
                    if (holds(instruction, at)) {
                        ++thread.pc;
                        stack_.push_back(thread);
                    }
                    break;
                default:
                    list.threads.push_back(thread);
            }
        }
    }

    [[nodiscard]] bool word_at(std::size_t at) const {
        if (at >= text_.size()) {
            return false;
        }
        const auto c = static_cast<unsigned char>(text_[at]);
        return std::isalnum(c) != 0 || c == '_';
    }

    /// Whether a zero width assertion holds between at - 1 and at.
    [[nodiscard]] bool holds(const Regex::Instruction& instruction, std::size_t at) const {
        if (instruction.op == Op::Bol) {
            return at == 0;
        }
        if (instruction.op == Op::Eol) {
            return at == text_.size();
        }
        const bool before = at > 0 && word_at(at - 1);
        const bool after = word_at(at);
        switch (instruction.c) {
            case 'b':
                return before != after;
            case 'B':
                return before == after;
            case '<':
                return !before && after;
            default:
                return before && !after;  // \>
        }
    }

    [[nodiscard]] bool consumes(const Regex::Instruction& instruction, char c) const {
        auto byte = static_cast<unsigned char>(c);
        if (ignore_case_) {
            byte = static_cast<unsigned char>(std::tolower(byte));
        }
        switch (instruction.op) {
            case Op::Char:
                return instruction.c == byte;
            case Op::Any:
                return true;
            case Op::Class:
                return (*classes_)[instruction.set].at(byte);
            default:
                return false;
        }
    }

    /// Advance every thread over the character at `at`. False when the
    /// budget ran out.
    bool step(std::size_t at) {
        for (const Thread& thread : current_.threads) {
            if (*charge_ && !(*charge_)(1)) {
                return false;
            }
            // Leftmost-longest: once a match starts somewhere, threads that
            // started later can never win.
            if (best_ && thread.spans[0] > best_->begin()) {
                continue;
            }
            const Regex::Instruction& instruction = (*program_)[thread.pc];
            if (instruction.op == Op::Match) {
                record(thread);
                continue;
            }
            if (at < text_.size() && consumes(instruction, text_[at])) {
                Thread moved = thread;
                ++moved.pc;
                add(next_, moved, at + 1);
            }
        }
        return true;
    }

    void record(const Thread& thread) {
        const bool better = !best_ || thread.spans[0] < best_->begin() ||
                            (thread.spans[0] == best_->begin() && thread.spans[1] > best_->end());
        if (better) {
            best_ = RegexMatch{thread.spans};
        }
    }

    const std::vector<Regex::Instruction>* program_;
    const std::vector<std::array<bool, 256>>* classes_;
    bool ignore_case_;
    std::string_view text_;
    const Charge* charge_;
    ThreadList current_;
    ThreadList next_;
    std::vector<Thread> stack_;
    std::optional<RegexMatch> best_;
    bool exhausted_ = false;
};

}  // namespace

std::optional<RegexMatch> Regex::search(std::string_view text,
                                        std::size_t from,
                                        const Charge& charge) const {
    PikeRun run(program_, classes_, ignore_case_, text, charge);
    return backrefs_ ? run.run_backtracking(from) : run.run(from);
}

}  // namespace arapuca::ssh
