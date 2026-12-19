// Walking a parsed script: expansion, redirection, pipelines and builtins.
//
// This is where the fake shell stops being a tokenizer. $VAR, $(...),
// $((...)), "$@", globs, here documents, 2>/dev/null, pipes, functions,
// loops and `set --` all behave as they do in bash or in BusyBox ash,
// because the bots that probe a honeypot check exactly these.
//
// Nothing is executed. A command name is looked up among the interpreter's
// builtins, then among the fake command handlers; a file the attacker wrote
// into the fake filesystem is interpreted if it is a script and otherwise
// "runs" silently. There is no path from here to a process, a socket or the
// real filesystem, and scripts/check_no_exec.sh checks that.
//
// Every dimension of the work is bounded by limits.hpp: the work units one
// line may spend, the call depth, the bytes in a pipe, a word, a variable and
// a file. When a bound is reached the line stops.
#pragma once

#include <arapuca/ssh/pattern.hpp>
#include <arapuca/ssh/script.hpp>
#include <arapuca/ssh/shell.hpp>

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace arapuca::ssh {

/// read's options, as parse_read in builtins.cpp reads them.
struct ReadOptions {
    bool raw = false;
    char delimiter = '\n';
    std::optional<std::size_t> count;
    bool exact = false;  ///< -N: read exactly count chars, delimiter included
    std::vector<std::string> names;
    std::optional<std::string> timeout;  ///< -t
    std::optional<std::string> fd;       ///< -u
    std::optional<std::string> array;    ///< -a, bash only
};

class Interpreter {
public:
    /// Where a line's output ends up.
    struct Streams {
        std::string out;
        std::string err;
        /// Terminal output muted while a held line replays up to the
        /// sudo that prompted. Kept, not discarded: if the replay
        /// takes another path and never reaches that sudo, this is
        /// output no one has seen, and it is shown instead of being
        /// swallowed in silence.
        std::string muted;
        std::vector<std::string> urls;
        std::vector<std::string> unknown;
        /// Set when output, or errors, for the terminal were dropped at the
        /// pipe cap.
        bool truncated = false;
        bool err_truncated = false;
    };

    Interpreter(const CommandRegistry& registry, ShellContext& context, Streams& streams);

    /// The wall clock time after which the line stops.
    void set_deadline(std::chrono::steady_clock::time_point deadline) {
        deadline_ = deadline;
    }

    /// Run `wait` without holding an interpreter slot, returning how
    /// long it took in all. sleep parks through this: a sleeping
    /// session interprets nothing, and holding its slot for up to
    /// thirty seconds starved every other session behind the cap.
    /// The shell installs the hook; without one, sleep waits inline.
    using ParkHook =
        std::function<std::chrono::steady_clock::duration(const std::function<void()>&)>;

    void set_park_hook(ParkHook hook) {
        park_hook_ = std::move(hook);
    }

    /// A child shell on the same line shares the line's wait budget:
    /// run() must not reset what the parent already slept.
    void preserve_wait_budget() {
        preserve_wait_budget_ = true;
    }

    /// Parse and run a script. Throws script::SyntaxError, which the caller
    /// formats, because the message depends on the persona and on whether the
    /// shell is interactive. Returns the exit status of the last command.
    int run(std::string_view source, std::string_view stdin_data);

    /// Name this shell as `sh -c script name` names it, and speak the
    /// dialect that name speaks: find -exec sh runs a child shell
    /// through here, with $0 and the error prefix to match.
    void set_shell(std::string name, script::Dialect dialect) {
        arg0_ = std::move(name);
        dialect_ = dialect;
    }

    /// Run one captured sudo continuation frame with the sudo's own
    /// status as its starting point.
    int run_frame(const script::Node& node, bool and_or, int status);

    /// The prefix bash or ash puts before its own error messages:
    /// "bash: ", "bash: line 3: " or "-sh: ".
    [[nodiscard]] std::string prefix(std::size_t line = 0) const;

    /// name=([0]="a" [1]="b"), as declare -p and set print an array.
    [[nodiscard]] static std::string array_listing(const std::string& name,
                                                   const ShellContext::Array& array);

private:
    using Node = script::Node;
    using Args = std::vector<std::string>;

    /// Standard input, shared by the commands of one redirection scope so
    /// that successive `read`s consume successive lines.
    struct Input {
        std::string data;
        std::size_t pos = 0;
        /// The file this input reads, empty for stdin, a pipe or a
        /// descriptor dup: `exec` records it so the descriptor survives
        /// to the next line.
        std::string path;

        [[nodiscard]] std::string_view rest() const {
            return std::string_view(data).substr(pos);
        }
    };

    /// The descriptors a command sees. A null entry is /dev/null or closed.
    struct Io {
        std::shared_ptr<Input> input;
        std::array<std::string*, 10> fds{};
        /// Descriptors 3 to 9 opened for reading, `3<file`, which `<&3`
        /// reads from. Shared, so two reads through one descriptor go on
        /// where the other stopped.
        std::array<std::shared_ptr<Input>, 10> inputs{};
        /// A null fds entry that is still open: /dev/null, or a descriptor
        /// open only for reading that was duped onto this one. Duping
        /// from one succeeds; duping from a closed descriptor is an error.
        std::array<bool, 10> open_null{};
    };

    // Control flow, unwound with exceptions so that break and return work
    // from any depth of nested compound commands.
    struct BreakSignal {
        std::size_t levels = 1;
    };

    struct ContinueSignal {
        std::size_t levels = 1;
    };

    struct ReturnSignal {
        int status = 0;
    };

    struct ExitSignal {
        int status = 0;
    };

    /// The line stops here: the work budget is spent or a fatal expansion
    /// error occurred.
    struct AbortSignal {
        int status = 1;
    };

    /// An interactive sudo asked for its password: the line stops
    /// here, the rest of it is captured as continuation frames, and
    /// nothing after the sudo runs before the password line arrives.
    struct SudoSignal {};

    /// What a subshell restores when it ends. Shell state only: the
    /// filesystem is deliberately not here. A real shell forks, so a
    /// subshell, a pipeline stage, a background job and a command
    /// substitution all share the parent's filesystem (a file one of them
    /// creates stays), while variables, the working directory, options and
    /// traps do not leak back. Snapshotting the VFS would make the fake
    /// shell roll back files a real one keeps.
    struct Snapshot {
        std::map<std::string, std::string> env;
        std::map<std::string, std::string> vars;
        std::map<std::string, ShellContext::Array, std::less<>> arrays;
        std::vector<std::string> positional;
        std::map<std::string, ShellContext::Function> functions;
        std::map<std::string, std::string> aliases;
        std::set<std::string> readonly;
        std::string cwd;
        bool errexit = false;
        bool nounset = false;
        bool noglob = false;
        bool xtrace = false;
        bool pipefail = false;
        bool noclobber = false;
        std::optional<bool> braceexpand;
        bool nullglob = false;
        bool globstar = false;
        bool dotglob = false;
        bool failglob = false;
        std::map<int, ShellContext::BackgroundJob> background_jobs;
        int next_job_id = 1;
        int last_background_pid = 0;
        unsigned file_mask = 0022;
        std::map<char, std::string> resource_limits;
        bool exit_requested = false;
        std::map<int, std::string> traps;
        /// PIPESTATUS names the last foreground pipeline: a background job
        /// or a subshell does not change it for the shell that started it.
        std::vector<int> pipe_status;
        /// The descriptors a bare `exec` left open: a subshell is a fork,
        /// so what it opens stays with it.
        std::array<std::optional<ShellContext::ExecFd>, 10> exec_fds;
    };

    /// Expansion output before field splitting: each byte carries how it got
    /// there, which decides whether IFS splits at it and whether it can be a
    /// glob character.
    struct Builder {
        explicit Builder(Interpreter& owner) : owner_(&owner) {}

        std::string text;
        /// 'q' quoted, 'l' unquoted literal, 'e' unquoted expansion result,
        /// 'B' a field break forced by "$@", 'Z' a quoted empty string that
        /// still makes a field.
        std::string mask;
        void add(std::string_view piece, char kind);
        void mark(char kind);

    private:
        /// Every byte added is charged to the line's work budget, so a large
        /// expansion spends it like any other work.
        Interpreter* owner_;
    };

    // --- execution --------------------------------------------------------
    int execute(const Node& node, Io& io);
    int execute_node(const Node& node, Io& io);
    int run_list(const Node& node, Io& io);
    /// Runs one job of a list that ends in &, and records it. 1 when no
    /// pid was left to run it under.
    int run_background(const Node& job, Io& io);
    int run_and_or(const Node& node, Io& io);
    int run_pipeline(const Node& node, Io& io);
    int run_simple(const Node& node, Io& io);
    int run_if(const Node& node, Io& io);
    int run_loop(const Node& node, Io& io);
    int run_for(const Node& node, Io& io);
    int run_arith_for(const Node& node, Io& io);
    /// bash's select: the menu and PS3 on standard error, then one answer a
    /// round from standard input, until break or the end of the input.
    int run_select(const Node& node, const Args& items, Io& io);
    [[nodiscard]] std::string select_menu(const Args& items) const;
    int run_case(const Node& node, Io& io);
    int run_subshell(const Node& body, Io& io);
    int run_condition(const Node& node, Io& io);
    int run_body(const Node& node, Io& io);
    int run_double_bracket(const std::vector<std::string>& raw, Io& io);

    using OpenFiles = std::vector<std::pair<std::string, std::unique_ptr<std::string>>>;
    using SavedEnv = std::vector<std::pair<std::string, std::optional<std::string>>>;

    /// The descriptors being built for one command's redirections, the
    /// files they opened, and where errors about them go.
    struct RedirectScope {
        Io io;
        OpenFiles files;
        std::size_t line = 0;
        Io* outer = nullptr;
    };

    int assign_only(const Node& node, Io& io);
    void trace(const Args& argv, Io& io);
    SavedEnv prefix_assignments(const Node& node, bool keep, Io& io);
    void restore_env(SavedEnv& saved);
    /// A file a redirection could not open, worded as the shell words it.
    bool open_failure(RedirectScope& scope,
                      const std::string& target,
                      const std::string& reason,
                      bool reading);
    bool redirect_failure(RedirectScope& scope, const std::string& message);
    bool open_output(RedirectScope& scope,
                     const std::string& target,
                     bool append,
                     std::string*& sink,
                     bool force = false);
    bool redirect_input(const script::Redirect& redirect,
                        const std::string& target,
                        RedirectScope& scope);
    bool redirect_duplicate(const script::Redirect& redirect,
                            const std::string& target,
                            std::size_t fd,
                            RedirectScope& scope);
    bool redirect_duplicate_input(const std::string& target, std::size_t fd, RedirectScope& scope);
    bool apply_redirect(const script::Redirect& redirect, RedirectScope& scope);

    int with_redirects(const std::vector<script::Redirect>& redirects,
                       Io& io,
                       const std::function<int(Io&)>& action,
                       std::size_t line,
                       bool permanent = false);
    /// What a bare `exec` left open, kept on the session so the next
    /// line finds it: record the descriptors of one permanent scope,
    /// and rebuild them for a fresh line.
    void record_exec_fds(const RedirectScope& scope);
    void seed_exec_fds(Io& io);

    int dispatch(Args argv, Io& io, std::size_t line);
    int call_function(const ShellContext::Function& function, Args argv, Io& io, std::size_t line);
    int run_handler(const CommandHandler& handler, const Args& argv, Io& io, std::size_t line);
    void refresh_proc_self(const Args& argv);
    int apply_writes(const CommandOutcome& outcome, const std::string& command, Io& io);
    int run_path(const std::string& path, Args argv, Io& io, std::size_t line);
    /// On a device, whether the file at `resolved` is the BusyBox binary:
    /// a link to /bin/busybox or a copy of its bytes.
    [[nodiscard]] bool is_busybox_binary(const std::string& resolved, const VfsNode* node) const;
    int run_text(std::string_view text,
                 Io& io,
                 std::optional<Args> positional,
                 bool subshell,
                 std::string_view name,
                 std::optional<std::string> arg0 = std::nullopt);
    /// The message for a text that does not parse, and its status.
    int parse_failure(const script::SyntaxError& error,
                      Io& io,
                      std::string_view name,
                      const std::optional<std::string>& arg0);
    /// A word the parser took that the expander cannot close.
    int expansion_syntax_error(const script::SyntaxError& error, Io& io);
    std::string substitute(std::string_view script, Io& io);

    // --- expansion --------------------------------------------------------
    Args expand_words(const std::vector<std::string>& raw, Io& io, bool split_and_glob = true);
    std::string expand_single(std::string_view raw, Io& io, bool assignment = false);
    Pattern expand_pattern(std::string_view raw, Io& io);
    std::string expand_here(std::string_view body, Io& io);
    std::string expand_arithmetic_text(std::string_view expression, Io& io);
    std::size_t expand_tilde(std::string_view raw, std::size_t from, Builder& out, bool assignment);
    std::size_t expand_quoted_char(std::string_view raw, std::size_t i, Io& io, Builder& out);
    std::size_t expand_unquoted_char(
        std::string_view raw, std::size_t i, Io& io, Builder& out, bool assignment);
    std::size_t expand_paren(std::string_view raw, std::size_t at, Io& io, Builder& out, char kind);
    std::optional<std::size_t> expand_old_arithmetic(
        std::string_view raw, std::size_t at, Io& io, Builder& out, char kind);
    void expand_into(std::string_view raw, Io& io, Builder& out, bool quoted, bool assignment);
    std::size_t expand_dollar(
        std::string_view raw, std::size_t at, Io& io, Builder& out, bool quoted);
    void expand_braces(std::string_view inner, Io& io, Builder& out, bool quoted);
    void expand_brace_rest(std::string_view inner,
                           std::string_view rest,
                           std::string& name,
                           std::optional<std::string>& value,
                           Io& io,
                           Builder& out,
                           bool quoted,
                           char kind);
    [[noreturn]] void bad_substitution(std::string_view inner, Io& io);
    /// $name with set -u and no such variable: bash's message, or dash's.
    [[noreturn]] void unbound(std::string_view name, Io& io);
    bool follow_indirection(std::string_view inner,
                            std::string& name,
                            std::optional<std::string>& value,
                            Io& io);
    bool brace_length(std::string_view inner, Io& io, Builder& out, char kind);
    void brace_default(std::string_view op,
                       std::string_view word,
                       const std::string& name,
                       const std::optional<std::string>& value,
                       Io& io,
                       Builder& out,
                       bool quoted);
    std::string trim_pattern(const std::string& current, std::string_view rest, Io& io);
    std::size_t longest_match_at(const std::string& current,
                                 std::size_t k,
                                 const Pattern& pattern,
                                 bool to_end);
    std::string replace_pattern(const std::string& current, std::string_view spec, Io& io);
    void substring(
        const std::string& current, std::string_view spec, Io& io, Builder& out, char kind);
    /// ${x/a/b}, ${x:1:2} and ${x^^}, which dash does not have. False for
    /// anything else.
    bool bash_brace_form(
        const std::string& current, std::string_view rest, Io& io, Builder& out, char kind);
    std::size_t expand_backtick(
        std::string_view raw, std::size_t at, Io& io, Builder& out, bool quoted);
    void expand_parameter(std::string_view name, Io& io, Builder& out, bool quoted);
    Args split_fields(const Builder& built, Io& io);
    using GlobCandidates = std::vector<std::pair<std::string, std::string>>;
    void glob_step(const Pattern& component, GlobCandidates& candidates);
    void glob_recurse(GlobCandidates& candidates, bool last);
    /// One directory of a ** walk: its matches into next, its
    /// subdirectories into pending.
    void glob_walk_one(const std::string& shown,
                       const std::string& path,
                       bool last,
                       GlobCandidates& next,
                       GlobCandidates& pending);
    Args glob(const std::string& word, const std::string& mask);
    std::int64_t arithmetic(std::string_view expression, Io& io);
    /// ash's few words for an arithmetic error bash describes at length.
    [[nodiscard]] static std::string ash_arithmetic_reason(std::string_view message);

    // --- variables --------------------------------------------------------
    [[nodiscard]] std::optional<std::string> get_var(std::string_view name) const;
    [[nodiscard]] std::optional<std::string> special(std::string_view name) const;
    [[nodiscard]] std::optional<std::string> special_parameter(std::string_view name) const;
    [[nodiscard]] std::optional<std::string> shell_variable(std::string_view name) const;
    [[nodiscard]] std::string option_flags() const;
    [[nodiscard]] std::string shell_name() const;
    bool set_var(const std::string& given, std::string value, Io& io);
    void unset_var(const std::string& name);

    // --- arrays, bash only (arrays.cpp) ------------------------------------
    /// "name[subscript]" split in two; nothing for any other word.
    [[nodiscard]] static std::optional<std::pair<std::string, std::string>> split_subscript(
        std::string_view word);
    [[nodiscard]] const ShellContext::Array* find_array(std::string_view name) const;
    /// The array `name`, made now if it is not one yet: a plain variable
    /// of that name becomes its element 0. Null when no variable can be made.
    ShellContext::Array* make_array(const std::string& name, bool associative, Io& io);
    /// The key a raw subscript names: an expanded word for an associative
    /// array, an arithmetic index for an indexed one, a negative one counted
    /// from the end. Nothing, and an error printed, for a bad subscript.
    std::optional<std::string> array_key(const ShellContext::Array& array,
                                         std::string_view raw,
                                         const std::string& shown,
                                         Io& io);
    bool store_element(const std::string& name,
                       ShellContext::Array& array,
                       const std::string& key,
                       std::string value,
                       Io& io);
    /// A value through declare's -i, -l and -u.
    std::string attribute_value(const std::string& name, std::string value, Io& io);
    /// name[subscript]=value and name[subscript]+=value.
    bool assign_element(const std::string& name,
                        std::string_view raw_subscript,
                        std::string value,
                        bool append,
                        Io& io);

    /// One item of a list assignment, expanded: [key]=value, [key]+=value
    /// or a plain value.
    struct CompoundItem {
        std::optional<std::string> raw_key;
        bool add = false;
        std::string value;
    };

    /// Every item of a list, expanded first, as bash does. Nothing, with
    /// the error printed, when the list does not parse or is too big.
    std::optional<std::vector<CompoundItem>> compound_items(const std::string& name,
                                                            std::string_view list,
                                                            Io& io);
    /// One element into `work`, through declare's attributes. False when
    /// the element limit refuses a new one.
    bool put_element(const std::string& name,
                     ShellContext::Array& work,
                     const std::string& key,
                     std::string value,
                     Io& io);
    /// A [key]=value or [key]+=value item; a bad subscript sets `ok` false.
    bool put_keyed(const std::string& name,
                   ShellContext::Array& work,
                   const std::string& raw,
                   CompoundItem& item,
                   std::int64_t& next,
                   bool& ok,
                   Io& io);
    /// Put the items in `work`. False when the element limit stops it;
    /// `ok` goes false for a bad subscript, which only skips its item.
    bool fill_array(const std::string& name,
                    ShellContext::Array& work,
                    std::vector<CompoundItem>& items,
                    bool& ok,
                    Io& io);
    /// name=(list) and name+=(list); `list` is the text between the
    /// parentheses.
    bool assign_compound(
        const std::string& name, std::string_view list, bool append, bool associative, Io& io);
    std::optional<std::string> element_value(const std::string& name,
                                             std::string_view raw_subscript,
                                             Io& io);
    void unset_element(const std::string& name, std::string_view raw_subscript, Io& io);
    /// Every value of the array `name`; a plain variable is a list of one.
    [[nodiscard]] std::vector<std::string> array_values(const std::string& name) const;
    /// A list as "${a[@]}" (separate words) or "${a[*]}" (one, joined by IFS).
    void add_list(const std::vector<std::string>& items, bool star, bool quoted, Builder& out);
    /// ${a[@]...} and ${a[*]...}: the whole list, an operator on it, or a
    /// slice.
    void expand_all_elements(std::string_view inner,
                             const std::string& name,
                             std::string_view subscript,
                             std::string_view after,
                             Io& io,
                             Builder& out,
                             bool quoted);
    /// The elements ${a[@]:offset:length} picks; `spec` is offset:length.
    std::vector<std::string> array_slice(const std::string& name,
                                         const std::vector<std::string>& values,
                                         std::string_view spec,
                                         Io& io);
    /// ${name[...]...}, `rest` starting at the [.
    void expand_array(std::string_view inner,
                      const std::string& name,
                      std::string_view rest,
                      bool indirect,
                      Io& io,
                      Builder& out,
                      bool quoted);
    [[nodiscard]] std::size_t array_bytes() const;
    /// PIPESTATUS as the array bash keeps, from pipe_status_.
    void publish_pipe_status();
    /// One NAME=value, NAME+=value, NAME=(list) or NAME[i]=value word.
    bool assign_word(const std::string& raw, Io& io);
    /// Recompute ShellContext::variable_bytes after the variables changed in
    /// bulk: a restored subshell, a function's locals put back.
    void recount_variables();
    /// Set the session's memory lease to what it now holds, plus `extra`
    /// about to be written. False when the shared budget has no room.
    bool account(std::size_t extra = 0);
    Snapshot snapshot();
    void restore(Snapshot saved);

    // --- builtins ---------------------------------------------------------
    using Builtin = int (Interpreter::*)(Args&, Io&);
    [[nodiscard]] static const std::map<std::string, Builtin, std::less<>>& builtins();
    void make_exported(const std::string& name);
    bool export_one(const std::string& word, bool unexport, Io& io);
    bool readonly_one(const std::string& given, char array, Io& io);
    /// Puts a whole array in place, the byte count kept.
    void publish_array(const std::string& name, ShellContext::Array array) const;
    /// GROUPS and DIRSTACK get their value when they are read by name.
    void refresh_dynamic(std::string_view name) const;
    /// FUNCNAME from the functions being run.
    void publish_funcname();
    /// The directory stack as dirs prints it: -l full names, -p one a
    /// line, -v numbered.
    [[nodiscard]] std::string dir_listing(bool full, bool lines, bool numbered) const;
    int dirs_builtin(const Args& argv, Io& io);
    int pushd_builtin(const Args& argv, Io& io);
    /// nice's and stdbuf's options, before the command; a status for a bad one.
    std::optional<int> wrapper_options(const Args& argv, std::size_t end, int& adjustment, Io& io);
    /// What a wrapper does when no command follows.
    int wrapper_missing(const std::string& self, Io& io);
    /// wait's options: -n, -f and -p var. A status for a bad one.
    std::optional<int> wait_options(
        const Args& argv, std::size_t& i, bool& any, std::string& pid_variable, Io& io);
    /// wait -n: the oldest finished job among those named.
    int wait_next(const Args& argv, std::size_t i, const std::string& pid_variable, Io& io);
    /// wait for one id: its status, and whether wait stops there.
    std::pair<int, bool> wait_id(const std::string& word, const std::string& pid_variable, Io& io);
    /// jobs' option letters, up to the first operand; a status for a bad one.
    std::optional<int> jobs_options(const Args& argv, std::size_t& i, Io& io);
    /// One line of jobs for a finished job, in the dialect's columns.
    [[nodiscard]] std::string job_line(int id,
                                       const ShellContext::BackgroundJob& job,
                                       char mark,
                                       bool long_form) const;
    /// The context flag behind a globbing shopt option, or null.
    bool* shopt_glob(std::string_view name);
    /// A shopt option's state: set in this session, or bash's default.
    bool shopt_state(std::string_view name);
    void set_shopt(std::string_view name, bool value);
    /// read's input: standard input, or what -u names. A status for a bad
    /// descriptor.
    std::optional<int> read_source(const ReadOptions& options,
                                   std::shared_ptr<Input>& source,
                                   Io& io);
    /// read -t: a status when the timeout decides the outcome.
    std::optional<int> read_timeout(const ReadOptions& options, bool no_input, Io& io);
    /// read -a: the fields into a new array `name`.
    bool read_array(const std::string& name, const std::vector<std::string>& fields, Io& io);
    /// read into its names, or REPLY.
    int read_names(const ReadOptions& options, Input* source, Io& io);
    /// Where cd goes: its operand, $HOME or $OLDPWD. A status when it
    /// cannot go anywhere.
    std::optional<int> cd_target(const std::vector<std::string>& operands,
                                 std::string& target,
                                 bool& print,
                                 Io& io);
    /// The directory CDPATH finds for a relative name, if any.
    std::optional<std::string> cd_search(const std::string& target, bool& print);
    /// Keep the outer value of a name `local` is about to shadow.
    void save_local(const std::string& name);
    /// declare's work on an array: a list, -a or -A, or a name already one.
    bool declare_array(const std::string& name,
                       const script::Assignment& assignment,
                       bool list,
                       char array,
                       Io& io);
    /// declare -p, and declare with no names.
    int declare_print(const std::string& command,
                      const std::vector<std::string>& names,
                      char array,
                      Io& io);
    /// declare -i, -l, -u or -n on the name in `word`.
    void set_attribute(const std::string& word, char attribute);
    /// `array` is 'a' for declare -a, 'A' for declare -A, or 0.
    bool declare_one(const std::string& given,
                     const std::string& command,
                     bool scoped,
                     bool do_export,
                     bool do_readonly,
                     char array,
                     Io& io);
    std::pair<std::string, bool> read_record(Input& input,
                                             bool raw,
                                             char delimiter,
                                             std::optional<std::size_t> count,
                                             bool exact = false);
    /// What `type` says about a name: its kind and the sentence, or nothing.
    [[nodiscard]] std::optional<std::pair<std::string, std::string>> describe(
        const std::string& name) const;
    int run_shell_file(const std::string& self, const Args& rest, Io& io);
    int run_nohup(Args rest, Io& io);
    int b_colon(Args& argv, Io& io);
    int b_false(Args& argv, Io& io);
    int b_echo(Args& argv, Io& io);
    int b_printf(Args& argv, Io& io);
    int b_test(Args& argv, Io& io);
    /// set with no arguments in dash and ash: every variable, quoted.
    [[nodiscard]] std::string dash_variables() const;
    int b_set(Args& argv, Io& io);
    int b_shift(Args& argv, Io& io);
    int b_unset(Args& argv, Io& io);
    int b_export(Args& argv, Io& io);
    int b_readonly(Args& argv, Io& io);
    int b_local(Args& argv, Io& io);
    int b_read(Args& argv, Io& io);
    /// mapfile and readarray (arrays.cpp).
    int b_mapfile(Args& argv, Io& io);

    struct MapfileOptions {
        char delimiter = '\n';
        std::size_t count = 0;  ///< -n; 0 is every line
        std::optional<std::int64_t> origin;
        std::size_t skip = 0;
        bool trim = false;
        std::size_t fd = 0;
        std::optional<std::string> callback;
        std::size_t quantum = 5000;
        std::string target;
    };

    /// mapfile's options; the status to return for a bad one.
    std::optional<int> parse_mapfile(const Args& argv, MapfileOptions& options, Io& io);
    std::optional<int> mapfile_option(char flag,
                                      const std::string& value,
                                      const std::string& command,
                                      MapfileOptions& options,
                                      Io& io);
    /// What descriptor `fd` reads from: standard input, a 3<file, or a
    /// coprocess. Null when nothing is open there.
    std::shared_ptr<Input> input_for(std::size_t fd, Io& io);
    /// coproc: the command runs at once, as a subshell with nothing on its
    /// input, and what it wrote waits on the descriptor in NAME[0].
    int run_coproc(const Node& node, Io& io);
    /// A coprocess's output, by the descriptor number NAME[0] holds.
    std::map<std::string, std::shared_ptr<Input>, std::less<>> coprocs_;
    /// The descriptors in NAME[1], which take writes and drop them.
    std::set<std::string, std::less<>> coproc_writers_;
    int b_eval(Args& argv, Io& io);
    int b_exec(Args& argv, Io& io);
    int b_source(Args& argv, Io& io);
    int b_return(Args& argv, Io& io);
    int b_break(Args& argv, Io& io);
    int b_continue(Args& argv, Io& io);
    int b_exit(Args& argv, Io& io);
    int b_cd(Args& argv, Io& io);
    int b_type(Args& argv, Io& io);
    int b_command(Args& argv, Io& io);
    int b_hash(Args& argv, Io& io);
    int b_alias(Args& argv, Io& io);
    int b_unalias(Args& argv, Io& io);
    int b_ulimit(Args& argv, Io& io);
    int b_umask(Args& argv, Io& io);
    int b_kill(Args& argv, Io& io);
    int b_let(Args& argv, Io& io);
    int b_shell(Args& argv, Io& io);
    int b_wrapper(Args& argv, Io& io);
    int b_sudo(Args& argv, Io& io);
    int b_sudo_stdin(Args rest, const std::string& target_user, Io& io);
    int b_env(Args& argv, Io& io);
    int b_xargs(Args& argv, Io& io);
    int run_program(Args argv, Io& io, const std::string& caller);
    int b_sleep(Args& argv, Io& io);
    /// A foreground wait of up to `seconds`, under the caps sleep keeps
    /// (15 s for one wait, 30 s for the line) and parked like sleep: no
    /// interpreter slot held, the deadline and session budget given the
    /// parked time back. Used by wait and fg on a running job.
    void wait_parked(double seconds);
    /// The parking itself, for a wait already capped.
    void park_for(double wait);
    /// What sh -c says with no command after it.
    [[nodiscard]] std::string missing_command_message(const std::string& self, bool ash) const;
    /// type's answer for a name it cannot find, and its status.
    int type_not_found(const std::string& name, bool brief, Io& io);
    /// type -a for one name: every alias, keyword, function, builtin and
    /// file it names. False when it names nothing.
    bool type_every(const std::string& name, bool brief, bool no_function, Io& io);
    /// type for one name: 0 found, else type_not_found's status.
    int type_one(const std::string& name, bool brief, bool path_only, bool no_function, Io& io);
    /// command -v for one name: the status so far, or the failure.
    int command_v(const std::string& name, Io& io, int status);
    int b_time(Args& argv, Io& io);
    int b_busybox(Args& argv, Io& io);
    /// kill as BusyBox ash has it: its own signal list and its own words.
    int ash_kill(Args& argv, Io& io);
    /// kill -l as BusyBox ash has it.
    int ash_kill_list(const Args& argv, Io& io);
    /// kill -l as bash and dash have it: every Linux signal, or the name or
    /// number of the ones given.
    int kill_list(const Args& argv, Io& io);
    // trap, jobs, fg, bg, wait and getopts: a session with no job running,
    // worded as each shell words it.
    int b_trap(Args& argv, Io& io);
    int b_jobs(Args& argv, Io& io);
    /// jobs -x: job specs in the arguments become pids, then the command runs.
    int jobs_x(const Args& argv, std::size_t from, Io& io);
    int b_times(Args& argv, Io& io);
    /// pushd, popd and dirs over the session's directory stack.
    int b_dirstack(Args& argv, Io& io);
    /// help: ash's list of builtins; bash's pages are not kept.
    int b_help(Args& argv, Io& io);
    /// builtin NAME: run the builtin, skipping functions and programs.
    int b_builtin(Args& argv, Io& io);
    int b_enable(Args& argv, Io& io);
    int b_caller(Args& argv, Io& io);
    int b_bind(Args& argv, Io& io);
    int b_suspend(Args& argv, Io& io);
    int b_disown(Args& argv, Io& io);
    std::map<int, ShellContext::BackgroundJob>::iterator find_job(std::string_view spec);
    int b_shopt(Args& argv, Io& io);
    void print_shopt(
        Io& io, std::string_view flags, std::string_view name, bool enabled, bool quiet);
    int b_fg(Args& argv, Io& io);
    int b_wait(Args& argv, Io& io);
    int b_getopts(Args& argv, Io& io);
    /// trap with no signal: the traps set, as `trap` prints them.
    [[nodiscard]] std::string trap_listing(const std::set<int>* only = nullptr) const;
    /// Runs and clears the EXIT trap as a shell ends; the shell's status.
    int run_exit_trap(Io& io, int status);
    /// A job spec that names no job: ash's, dash's or bash's words for it,
    /// and the status.
    int no_such_job(std::string_view name, const std::string& spec, Io& io);
    /// An option ash's and dash's nextopt() does not take: its error and
    /// status 2.
    int illegal_option(std::string_view name, const std::string& word, Io& io);
    /// One step of getopts over `words`, after the shell's own checks.
    /// trap -p with signal names: the traps named, or an error for each bad name.
    int trap_print(const Args& argv, std::size_t first, Io& io);
    /// getopts's message for an unknown letter or a missing value.
    void getopts_complain(char letter, bool unknown, Io& io);
    int getopts_step(const std::string& letters,
                     const std::string& name,
                     const Args& words,
                     Io& io);
    /// set -o name: nothing to go on, or the status set ends with.
    std::optional<int> set_option_name(const std::string& word,
                                       const std::string& option,
                                       bool on,
                                       Io& io);
    /// The letters of a set word that ash does not take, which end its script.
    void refuse_ash_set_letters(const std::string& word, Io& io);
    /// read's options as dash or ash checks them: the status of a refusal.
    std::optional<int> refuse_read_options(const Args& argv, Io& io);

    // --- helpers ----------------------------------------------------------
    void charge(std::size_t units);

    /// dash or BusyBox ash: the POSIX shells, which share their grammar
    /// and most of their behaviour.
    [[nodiscard]] bool dash() const {
        return dialect_ != script::Dialect::Bash;
    }

    /// BusyBox ash, the shell of the Telnet persona. It words its errors
    /// its own way and keeps a few bash features dash lacks.
    [[nodiscard]] bool ash() const {
        return dialect_ == script::Dialect::Ash;
    }

    /// dash alone, for what ash does the bash way.
    [[nodiscard]] bool plain_dash() const {
        return dialect_ == script::Dialect::Dash;
    }

    /// The start of a builtin's error: "bash: line 1: cd: " in bash,
    /// "sh: 1: cd: " in dash, "sh: cd: line 0: " in ash.
    [[nodiscard]] std::string builtin_prefix(std::string_view name) const;
    /// The line ash puts in its errors, when it puts one.
    [[nodiscard]] std::string ash_line() const;

    /// The start of an error from a BusyBox applet run inside ash, such as
    /// test: its name as the shell was started, with no line.
    [[nodiscard]] std::string ash_applet_prefix() const {
        if (!applet_name_.empty()) {
            return applet_name_ + ": ";
        }
        return arg0_.empty() ? "-sh: " : "sh: ";
    }

    /// A builtin run as the device's applet of the same name: BusyBox prints
    /// the usage for a lone --help (test excepted) and for the applets that
    /// need an operand and got none, before the applet itself runs.
    int run_builtin_applet(Builtin builtin, Args& argv, Io& io);

    /// A builtin of bash that dash does not have: dash looks for a program
    /// of that name and finds none.
    [[nodiscard]] static bool bash_only(std::string_view name);
    /// A bash builtin this shell does not have: all of them in dash, most
    /// of them in ash.
    [[nodiscard]] bool lacks_builtin(std::string_view name) const;
    /// An error after which dash, not being interactive, exits with status 2:
    /// a bad substitution, an illegal option to a special builtin.
    [[noreturn]] void dash_fatal(Io& io, const std::string& message);
    /// The same for an error of the builtin `name`, which ash words as
    /// "sh: name: line 0: message" and dash as "sh: 1: name: message".
    [[noreturn]] void builtin_fatal(Io& io, std::string_view name, const std::string& message);

    /// The status an expansion error ends a line with: 1 at a terminal and
    /// in a bash script (a script file and stdin both exit 1 in real bash,
    /// verified on this machine) and 2 in dash, whose fatal errors exit 2
    /// (its unbound variable already leaves through dash_fatal with 2; this
    /// is the same answer for the paths that reach here).
    [[nodiscard]] int expansion_failure() const {
        if (ctx_->interactive) {
            return 1;
        }
        return dash() ? 2 : 1;
    }

    /// Brace expansion of one raw word: a{b,c} and {1..5}.
    void expand_brace_word(const std::string& word,
                           std::vector<std::string>& out,
                           std::size_t depth);
    void write(std::string* target, std::string_view text);
    void out(Io& io, std::string_view text);
    void err(Io& io, std::string_view text);
    /// The absolute path a command name resolves to, or empty.
    [[nodiscard]] std::string command_path(std::string_view name) const;
    [[nodiscard]] static bool is_builtin(std::string_view name);
    /// A builtin of this shell, as type and command -v report it: the
    /// interpreter's own, or one the registry answers (history in bash and
    /// ash), less the ones this shell lacks.
    [[nodiscard]] bool has_builtin(std::string_view name) const;
    /// The directories whose commands run by their bare name too.
    [[nodiscard]] static const std::set<std::string, std::less<>>& bin_dirs();
    /// A name with a slash as type and command -v give it: the name itself
    /// when running it would find a command, or empty.
    [[nodiscard]] std::string slash_path(const std::string& name) const;
    [[nodiscard]] bool can_write(std::string_view path) const;
    bool test_expression(const Args& args, std::size_t begin, std::size_t end, Io& io, int& status);
    [[nodiscard]] std::optional<bool> test_string(std::string_view op,
                                                  std::string_view operand) const;
    [[nodiscard]] std::optional<bool> test_special_file(std::string_view op,
                                                        const std::string& path) const;
    [[nodiscard]] bool test_file(std::string_view op,
                                 const VfsNode& node,
                                 const std::string& path) const;
    [[nodiscard]] bool test_unary(std::string_view op, std::string_view operand) const;
    std::optional<bool> test_binary(std::string_view left,
                                    std::string_view op,
                                    std::string_view right,
                                    Io& io,
                                    bool double_bracket,
                                    int& status);

    const CommandRegistry* registry_;
    std::vector<int> pipe_status_;
    ShellContext* ctx_;
    Streams* streams_;
    std::size_t work_ = 0;
    std::size_t depth_ = 0;
    /// The pid a background job was forked as, for the simple command that
    /// is the whole job: it runs as that process, so $! names it. 0 else.
    int job_pid_ = 0;
    /// declare -n is setting a reference's own value, not its target's.
    bool naming_reference_ = false;
    /// The niceness nice gave the commands it runs.
    int niceness_ = 0;
    /// What sleep would have slept, for time to report; a year at most.
    static constexpr std::uint64_t kMaxSleptMs = 365ULL * 86400 * 1000;
    std::uint64_t slept_ms_ = 0;
    /// Sleep asked for inside the background job now starting: it
    /// sets when the job ends instead of holding the shell.
    std::uint64_t job_sleep_ms_ = 0;
    /// Seconds a wrapping `timeout` allows the command to sleep before
    /// it is cut off with status 124. Empty: no timeout wraps it.
    std::optional<double> timeout_budget_;
    std::size_t loop_depth_ = 0;
    std::size_t function_depth_ = 0;
    std::size_t source_depth_ = 0;
    std::size_t condition_depth_ = 0;
    /// Simple commands being run, one inside another for a function
    /// call, eval, source or a command substitution.
    std::size_t simple_depth_ = 0;
    /// Compound commands being run that a sudo prompt cannot be resumed
    /// from: a pipeline, if, a loop, case, a subshell or a background job.
    std::size_t sudo_barrier_ = 0;
    std::size_t line_ = 1;

    /// Saved values of variables made local in each active function call.
    struct LocalSaved {
        std::string name;
        std::optional<std::string> value;
        std::optional<ShellContext::Array> array;
    };

    std::vector<std::vector<LocalSaved>> locals_;
    /// The terminal's stdout buffer, for nohup, which writes to nohup.out
    /// when its output would otherwise reach the terminal.
    std::string* terminal_ = nullptr;
    /// Set by a command substitution; the status of an assignment-only
    /// command is the status of its last substitution.
    int substitution_status_ = 0;
    /// True when the last and-or list ended before its final command, which
    /// exempts its failure from set -e.
    bool errexit_exempt_ = false;
    /// Files opened by `exec >file`, written when the line ends.
    OpenFiles persistent_;
    /// Recursion of execute(), against limits::kMaxExecutionDepth.
    std::size_t frames_ = 0;
    /// When this line's time is up, and how many charges since the clock was
    /// last read.
    std::chrono::steady_clock::time_point deadline_ = std::chrono::steady_clock::time_point::max();
    std::size_t charges_ = 0;
    ParkHook park_hook_;
    bool preserve_wait_budget_ = false;
    /// $0 inside `sh -c` or a script file; empty for the shell itself.
    std::string arg0_;
    /// True while ash runs a script file rather than -c text: the file's
    /// name then leads every error, with the line it is on.
    bool ash_file_ = false;
    /// ( ) and $( ) bodies being run: an error there ends the subshell,
    /// never the login shell's line.
    std::size_t subshells_ = 0;
    /// The language being run: bash, or dash inside `sh` and `dash`, which
    /// is what /bin/sh is on Ubuntu.
    script::Dialect dialect_ = script::Dialect::Bash;
    /// The builtin whose text is running, as dash names it in the errors of
    /// that text: eval. Empty inside any other builtin.
    std::string dash_command_;
    /// The BusyBox applet a builtin now runs as (`busybox kill`, /bin/kill):
    /// its errors name the applet, not the shell.
    std::string applet_name_;
    /// The functions being run, innermost last, for $FUNCNAME.
    std::vector<std::string> function_names_;
};

}  // namespace arapuca::ssh
