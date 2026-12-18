// bash arrays against the bounds in limits.hpp and against input meant to
// break them. What arrays print is checked against real bash in
// test_shell_arrays_parity.cpp; this file checks what real bash cannot
// show: the limits, the dialects without arrays, and the state a session
// keeps.

#include <arapuca/core/limits.hpp>
#include <arapuca/ssh/shell.hpp>
#include <arapuca/telnet/busybox.hpp>

#include <gtest/gtest.h>

#include <chrono>
#include <string>

namespace {

using arapuca::ssh::CommandRegistry;
using arapuca::ssh::Persona;
using arapuca::ssh::Shell;
using arapuca::ssh::ShellContext;
using arapuca::ssh::Vfs;

Shell make(bool interactive = false, Persona persona = Persona::Bash) {
    static const CommandRegistry kBash = CommandRegistry::standard();
    static const CommandRegistry kBusybox = arapuca::telnet::busybox_registry();
    ShellContext context;
    context.vfs = Vfs::from_file(std::string(ARAPUCA_CONFIG_DIR) + (persona == Persona::Busybox
                                                                        ? "/telnet_filesystem.yaml"
                                                                        : "/filesystem.yaml"));
    context.interactive = interactive;
    context.persona = persona;
    if (persona == Persona::Busybox) {
        context.cwd = "/";
    }
    return {persona == Persona::Busybox ? kBusybox : kBash, std::move(context)};
}

std::chrono::milliseconds one_line_limit() {
    return std::chrono::milliseconds{arapuca::limits::kMaxShellMillis * Shell::kTimeScale + 2000};
}

TEST(ShellArrays, DashAndAshHaveNone) {
    auto sh = make();
    // dash, through sh -c: a list is a syntax error, an element a command.
    auto result = sh.execute("sh -c 'a=(1 2)'");
    EXPECT_EQ(2, result.status);
    EXPECT_NE(std::string::npos, result.error.find("Syntax error: \"(\" unexpected"));
    result = sh.execute("sh -c 'a[1]=x'");
    EXPECT_EQ(127, result.status);
    EXPECT_TRUE(sh.context().arrays.find("a") == sh.context().arrays.end());

    auto device = make(false, Persona::Busybox);
    result = device.execute("a=(1 2)");
    EXPECT_EQ(2, result.status);
    result = device.execute("a[1]=x");
    EXPECT_EQ(127, result.status);
    EXPECT_TRUE(device.context().arrays.empty());
    // ash's set lists no arrays either.
    EXPECT_EQ(std::string::npos, device.execute("set").output.find("BASH_VERSINFO"));
}

// A failed assignment ends a bash -c script, as bash's own errors there
// do (readonly, a bad subscript, xmalloc), so each limit is hit last on
// its line and the state is read on the next.

TEST(ShellArrays, OneArrayStopsAtTheElementLimit) {
    auto sh = make();
    const auto started = std::chrono::steady_clock::now();
    auto result = sh.execute("for i in $(seq 1 1100); do a+=($i); done");
    EXPECT_LT(std::chrono::steady_clock::now() - started, one_line_limit());
    EXPECT_EQ("bash: line 1: a: cannot create element: too many elements\n", result.error);
    result = sh.execute("echo ${#a[@]} ${a[-1]}");
    EXPECT_EQ(std::to_string(arapuca::limits::kMaxArrayElements) + " 1024\n", result.output);
    // a[i]= and mapfile meet the same limit.
    auto other = make();
    (void)other.execute("for i in $(seq 0 1100); do b[$i]=; done");
    EXPECT_EQ(arapuca::limits::kMaxArrayElements, other.context().arrays.at("b").size());
    auto lines = make();
    (void)lines.execute("seq 1 1100 > /tmp/n; mapfile -t c < /tmp/n");
    EXPECT_EQ(arapuca::limits::kMaxArrayElements, lines.context().arrays.at("c").size());
}

TEST(ShellArrays, BytesCountAgainstTheVariableBudget) {
    auto sh = make();
    // One list too big is refused whole, before anything changes.
    auto result = sh.execute(R"(x=$(printf '%60000s' a); a=("$x" "$x" "$x"))");
    EXPECT_NE(std::string::npos, result.error.find("xmalloc: cannot allocate"));
    EXPECT_EQ("0\n", sh.execute("echo ${#a[@]}").output);
    EXPECT_LE(sh.context().variable_bytes, arapuca::limits::kMaxVariableBytes);

    // Many arrays of empty elements cost their bookkeeping.
    auto many = make();
    (void)many.execute(
        R"sh(for i in $(seq 1 400); do eval "a$i=('' '' '' '' '' '' '' '' '' '')"; done)sh");
    EXPECT_LE(many.context().variable_bytes, arapuca::limits::kMaxVariableBytes);
    std::size_t elements = 0;
    for (const auto& [name, array] : many.context().arrays) {
        elements += array.size();
    }
    EXPECT_LE(elements * arapuca::limits::kArrayElementCost, arapuca::limits::kMaxVariableBytes);
}

TEST(ShellArrays, IndexesWrapAsBashDoes) {
    auto sh = make();
    const auto result = sh.execute(
        "a[9223372036854775807]=x; a+=(y); echo ${!a[@]}; echo ${a[-1]}; "
        "b=(1); b[-9223372036854775808]=q; echo not reached");
    EXPECT_EQ("-9223372036854775808 9223372036854775807\nx\n", result.output);
    EXPECT_EQ("bash: line 1: b[-9223372036854775808]: bad array subscript\n", result.error);
}

TEST(ShellArrays, SubscriptsAreBoundedWork) {
    auto sh = make();
    // A subscript is arithmetic, with its own nesting and budget.
    const auto started = std::chrono::steady_clock::now();
    auto result = sh.execute("a[$(printf '%.0s(' {1..5000})1$(printf '%.0s)' {1..5000})]=x");
    EXPECT_NE(0, result.status);
    EXPECT_TRUE(sh.context().arrays.find("a") == sh.context().arrays.end() ||
                sh.context().arrays.at("a").size() == 0);
    (void)sh.execute("declare -A m; for i in {1..3000}; do m[k$i]=$i; done");
    EXPECT_LT(std::chrono::steady_clock::now() - started, one_line_limit());
    result = sh.execute("echo ${#m[@]}");
    EXPECT_EQ(std::to_string(arapuca::limits::kMaxArrayElements) + "\n", result.output);
}

TEST(ShellArrays, ASessionKeepsItsArrays) {
    auto sh = make(true);
    (void)sh.execute("a=(one two three); declare -A m=([k]=v)");
    EXPECT_EQ("two v\n", sh.execute("echo ${a[1]} ${m[k]}").output);
    // A subshell and a pipeline stage change their own copies only.
    EXPECT_EQ("x\n",
              sh.execute("(a[1]=x; echo ${a[1]}); echo ${a[1]} | grep -c x").output.substr(0, 2));
    EXPECT_EQ("two\n", sh.execute("echo ${a[1]}").output);
    // A function's local array goes when it returns.
    EXPECT_EQ("l\ntwo\n", sh.execute("f(){ local a=(l); echo $a; }; f; echo ${a[1]}").output);
}

TEST(ShellArrays, BashVersinfoIsThePersonasAndReadOnly) {
    auto sh = make();
    const auto result = sh.execute("echo ${BASH_VERSINFO[@]}; BASH_VERSINFO[0]=9; echo no");
    EXPECT_EQ("5 1 16 1 release x86_64-pc-linux-gnu\n", result.output);
    EXPECT_EQ("bash: line 1: BASH_VERSINFO: readonly variable\n", result.error);
}

TEST(ShellArrays, CoprocessesAreBounded) {
    auto sh = make();
    const auto result = sh.execute(
        "coproc A { echo a; }; coproc B { echo b; }; coproc C { echo c; }; coproc D { echo d; }; "
        "echo $?; read -u ${C[0]} x; echo $x ${A[0]} ${B[0]} ${C[0]}; echo hi >&${C[1]}");
    EXPECT_EQ("1\nc 63 62 61\n", result.output);
    EXPECT_EQ("bash: line 1: coproc: too many coprocesses\n", result.error);
}

}  // namespace

namespace {

// FUNCNAME is an array: the running function first, then its callers.
// Outside every function it is declared but has no value. These outputs
// are bash 5.2's, the same as the persona's 5.1.16 here.
TEST(ShellArrays, FuncnameIsTheCallStack) {
    Shell sh = make();
    EXPECT_EQ(sh.execute("declare -p FUNCNAME").output, "declare -a FUNCNAME\n");
    EXPECT_EQ(sh.execute("f(){ g; }; g(){ declare -p FUNCNAME; echo \"${FUNCNAME[@]} "
                         "${#FUNCNAME[@]} $FUNCNAME\"; }; f; echo \"[${FUNCNAME[@]}] "
                         "${#FUNCNAME[@]}\"")
                  .output,
              "declare -a FUNCNAME=([0]=\"g\" [1]=\"f\")\ng f 2 g\n[] 0\n");
}

// GROUPS holds the user's group ids, as id -G prints them.
TEST(ShellArrays, GroupsHoldTheUsersGroups) {
    Shell root = make();
    EXPECT_EQ(root.execute("declare -p GROUPS").output, "declare -a GROUPS=([0]=\"0\")\n");
    Shell user = make();
    user.context().username = "deploy";
    EXPECT_EQ(user.execute("echo ${GROUPS[@]}; id -G; id -Gn").output,
              "1000 4 27\n1000 4 27\ndeploy adm sudo\n");
}

// bash fills GROUPS and DIRSTACK when they are read by name: a listing
// before that shows them empty, after it the value last read.
TEST(ShellArrays, DynamicArraysTakeTheirValueWhenRead) {
    Shell sh = make();
    EXPECT_EQ(sh.execute("declare -p -a | grep -E 'GROUPS|DIRSTACK'").output,
              "declare -a DIRSTACK=()\ndeclare -a GROUPS=()\n");
    EXPECT_EQ(sh.execute("echo ${DIRSTACK[@]}; cd /tmp; declare -p -a | grep DIRSTACK; "
                         "echo $DIRSTACK; declare -p DIRSTACK")
                  .output,
              "/root\ndeclare -a DIRSTACK=([0]=\"/root\")\n/tmp\ndeclare -a "
              "DIRSTACK=([0]=\"/tmp\")\n");
}

}  // namespace
