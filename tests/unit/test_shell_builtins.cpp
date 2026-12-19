// The rarer builtins, as bash 5.1 on Ubuntu 22.04, dash and the camera's
// BusyBox ash answer them: shopt, times, kill -l, ulimit -H, jobs and the
// job builtins, history, declare and its attributes, read -t and -u, cd
// with CDPATH and -P, type -a, time, nice and stdbuf, select, the directory
// stack, help, builtin, enable, caller, bind and suspend.
#include <arapuca/ssh/shell.hpp>
#include <arapuca/ssh/vfs.hpp>
#include <arapuca/telnet/busybox.hpp>
#include <arapuca/telnet/device.hpp>

#include <gtest/gtest.h>

#include <string>

using arapuca::ssh::CommandRegistry;
using arapuca::ssh::Persona;
using arapuca::ssh::Shell;
using arapuca::ssh::ShellContext;
using arapuca::ssh::Vfs;

namespace {

Shell bash_shell() {
    static const CommandRegistry kRegistry = CommandRegistry::standard();
    ShellContext ctx;
    ctx.username = "root";
    ctx.cwd = "/root";
    ctx.vfs = Vfs::from_file(std::string(ARAPUCA_CONFIG_DIR) + "/filesystem.yaml");
    return {kRegistry, std::move(ctx)};
}

Shell device_shell() {
    static const CommandRegistry kRegistry = arapuca::telnet::busybox_registry();
    ShellContext ctx;
    ctx.persona = Persona::Busybox;
    ctx.cwd = "/";
    ctx.hostname = "LocalHost";
    ctx.vfs = Vfs::from_file(std::string(ARAPUCA_CONFIG_DIR) + "/telnet_filesystem.yaml");
    arapuca::telnet::start_device_session(ctx);
    return {kRegistry, std::move(ctx)};
}

std::string run(Shell& shell, const std::string& line) {
    return shell.execute(line).output;
}

}  // namespace

TEST(ShellBuiltins, ShoptListsEveryBashOptionWithItsDefault) {
    auto sh = bash_shell();
    EXPECT_EQ("53\n", run(sh, "shopt | wc -l"));
    // A login shell with Ubuntu's .bashrc and bash-completion.
    EXPECT_EQ("login_shell    \ton\nextglob        \ton\nhistappend     \ton\n",
              run(sh, "shopt login_shell extglob histappend"));
    // bash -c is neither.
    EXPECT_EQ("extglob        \toff\nlogin_shell    \toff\n1\n",
              run(sh, "bash -c 'shopt extglob login_shell; echo $?'"));
    EXPECT_EQ("globstar       \ton\n", run(sh, "shopt -s globstar; shopt globstar"));
}

TEST(ShellBuiltins, TimesPrintsTwoLinesInEachShellsFormat) {
    auto sh = bash_shell();
    EXPECT_EQ("0m0.004s 0m0.002s\n0m0.000s 0m0.000s\n", run(sh, "times"));
    EXPECT_EQ("0m0.004000s 0m0.002000s\n0m0.000000s 0m0.000000s\n", run(sh, "dash -c times"));
    auto device = device_shell();
    EXPECT_EQ("0m0.000s 0m0.000s\n0m0.000s 0m0.000s\n", run(device, "times"));
}

TEST(ShellBuiltins, KillListsEveryLinuxSignal) {
    auto sh = bash_shell();
    EXPECT_EQ("13\n", run(sh, "kill -l | wc -l"));
    EXPECT_EQ("63) SIGRTMAX-1\t64) SIGRTMAX\t\n", run(sh, "kill -l | tail -1"));
    // A number names its signal, an exit status above 128 too, a name its
    // number.
    EXPECT_EQ("KILL\nKILL\n15\n9\n", run(sh, "kill -l 9 137 TERM sigkill"));
    EXPECT_EQ("bash: kill: 99: invalid signal specification\n", run(sh, "kill -l 99"));
    EXPECT_EQ("PWR\nSYS\n", run(sh, "dash -c 'kill -l' | tail -2"));
}

// H17: an invalid -s/-n value is an error, not a silent fall back to the
// previous signal, and bash stops the kill instead of killing with it.
TEST(ShellBuiltins, KillWithAnInvalidSignalIsAnError) {
    auto sh = bash_shell();
    EXPECT_EQ("bash: kill: FOO: invalid signal specification\n1\n",
              run(sh, "kill -s FOO $$; echo $?"));
    EXPECT_EQ("bash: kill: FOO: invalid signal specification\n1\n",
              run(sh, "kill -n FOO $$; echo $?"));
    EXPECT_EQ("bash: kill: -s: option requires an argument\n1\n", run(sh, "kill -s; echo $?"));
    EXPECT_EQ("bash: kill: FOO: invalid signal specification\n1\n",
              run(sh, "kill -FOO $$; echo $?"));
    EXPECT_EQ("0\n", run(sh, "kill -s TERM $$; echo $?"));
    // The job an invalid signal named is still there afterwards. kill and
    // echo are builtins and took no pid, so the job is the first child.
    EXPECT_EQ("[1] 41190\nbash: kill: FOO: invalid signal specification\n1\n",
              run(sh, "sleep 30 & kill -s FOO $!; echo $?"));
    EXPECT_EQ("[1]+  Running                 sleep 30\n", run(sh, "jobs"));
}

TEST(ShellBuiltins, UlimitHardLimitsDifferFromTheSoftOnes) {
    auto sh = bash_shell();
    EXPECT_EQ("524288\n1024\nunlimited\nunlimited\n",
              run(sh, "ulimit -Hn; ulimit -n; ulimit -Hs; ulimit -H -c"));
    EXPECT_EQ("8192\n", run(sh, "ulimit -s"));
    EXPECT_NE(std::string::npos,
              run(sh, "ulimit -Ha").find("open files                          (-n) 524288\n"));
}

// H18: ulimit -a reports the limits the session set, not the table's
// defaults, in bash, dash and ash.
TEST(ShellBuiltins, UlimitAllReportsTheLimitsTheSessionSet) {
    auto sh = bash_shell();
    (void)run(sh, "ulimit -n 2048; ulimit -s 4096");
    EXPECT_NE(std::string::npos,
              run(sh, "ulimit -a").find("open files                          (-n) 2048\n"));
    EXPECT_NE(std::string::npos,
              run(sh, "ulimit -a").find("stack size                  (kbytes, -s) 4096\n"));
    EXPECT_NE(std::string::npos,
              run(sh, "ulimit -Ha").find("open files                          (-n) 2048\n"));
    EXPECT_NE(std::string::npos,
              run(sh, "dash -c 'ulimit -n 2048; ulimit -a'").find("nofiles              2048\n"));
    auto device = device_shell();
    (void)run(device, "ulimit -n 2048");
    EXPECT_NE(std::string::npos,
              run(device, "ulimit -a").find("-n: file descriptors               2048\n"));
}

// H19: test -s reads the bytes actually in the file. A stub with a
// declared size and no content is empty; a file with content is not.
TEST(ShellBuiltins, TestSUsesTheRealFileSize) {
    ShellContext ctx;
    ctx.username = "root";
    ctx.cwd = "/root";
    ctx.vfs = Vfs::from_file(std::string(ARAPUCA_CONFIG_DIR) + "/filesystem.yaml");
    ASSERT_TRUE(ctx.vfs.create_file("/tmp/empty", ""));
    ASSERT_TRUE(ctx.vfs.set_declared_size("/tmp/empty", 4096));
    ASSERT_TRUE(ctx.vfs.create_file("/tmp/full", "x"));
    static const CommandRegistry kRegistry = CommandRegistry::standard();
    Shell sh(kRegistry, std::move(ctx));
    EXPECT_EQ("1\n", run(sh, "test -s /tmp/empty; echo $?"));
    EXPECT_EQ("0\n", run(sh, "test -s /tmp/full; echo $?"));
    EXPECT_EQ("0\n", run(sh, "[ -s /tmp/full ]; echo $?"));
}

// test -t is true when the descriptor is open on a terminal, as real
// test does. This shell's 0, 1 and 2 are the terminal exactly when the
// session has one; 3 to 9 are files a redirection opened, and anything
// else is not open at all.
TEST(ShellBuiltins, TestTIsTrueOnlyForTheTerminalDescriptors) {
    auto sh = bash_shell();
    EXPECT_EQ("0\n", run(sh, "test -t 0; echo $?"));
    EXPECT_EQ("0\n", run(sh, "test -t 1; echo $?"));
    EXPECT_EQ("0\n", run(sh, "test -t 2; echo $?"));
    EXPECT_EQ("1\n", run(sh, "test -t 3; echo $?"));
    EXPECT_EQ("1\n", run(sh, "test -t 10; echo $?"));
    EXPECT_EQ("1\n", run(sh, "test -t foo; echo $?"));
    ShellContext ctx;
    ctx.username = "root";
    ctx.cwd = "/root";
    ctx.interactive = false;
    ctx.vfs = Vfs::from_file(std::string(ARAPUCA_CONFIG_DIR) + "/filesystem.yaml");
    static const CommandRegistry kRegistry = CommandRegistry::standard();
    Shell once(kRegistry, std::move(ctx));
    EXPECT_EQ("1\n", run(once, "test -t 1; echo $?"));
}

// test -o reports every set -o option, with the same values set -o lists,
// so the two cannot drift apart. Unknown names are false, as in bash, and
// shopt options are not set -o options.
TEST(ShellBuiltins, TestOReportsEverySetOOption) {
    auto sh = bash_shell();
    EXPECT_EQ("0\n", run(sh, "test -o braceexpand; echo $?"));
    EXPECT_EQ("0\n", run(sh, "test -o hashall; echo $?"));
    EXPECT_EQ("0\n", run(sh, "test -o emacs; echo $?"));
    EXPECT_EQ("1\n", run(sh, "test -o nounset; echo $?"));
    EXPECT_EQ("0\n", run(sh, "set -u; test -o nounset; echo $?"));
    EXPECT_EQ("0\n", run(sh, "set -o pipefail; test -o pipefail; echo $?"));
    EXPECT_EQ("1\n", run(sh, "set +o pipefail; test -o pipefail; echo $?"));
    EXPECT_EQ("1\n", run(sh, "test -o bogusoption; echo $?"));
    EXPECT_EQ("1\n", run(sh, "test -o nullglob; echo $?"));
    EXPECT_EQ("pipefail       \ton\n", run(sh, "set -o pipefail; set -o | grep pipefail"));
    // A one shot shell has no terminal, so the tty-dependent options are off.
    ShellContext ctx;
    ctx.username = "root";
    ctx.cwd = "/root";
    ctx.interactive = false;
    ctx.vfs = Vfs::from_file(std::string(ARAPUCA_CONFIG_DIR) + "/filesystem.yaml");
    static const CommandRegistry kRegistry = CommandRegistry::standard();
    Shell once(kRegistry, std::move(ctx));
    EXPECT_EQ("1\n", run(once, "test -o emacs; echo $?"));
    auto device = device_shell();
    EXPECT_EQ("1\n", run(device, "test -o errexit; echo $?"));
    EXPECT_EQ("1\n", run(device, "test -o pipefail; echo $?"));
    EXPECT_EQ("0\n", run(device, "set -e; test -o errexit; echo $?"));
}

TEST(ShellBuiltins, JobsNamesTheCommandAndForgetsAReportedJob) {
    auto sh = bash_shell();
    (void)run(sh, "sleep 1 &");
    EXPECT_EQ("[1]+  Running                 sleep 1\n", run(sh, "jobs"));
    EXPECT_EQ("[1]+  Running                 sleep 1\n", run(sh, "jobs"));
    (void)run(sh, "wait %1");
    EXPECT_EQ("", run(sh, "jobs"));
    (void)run(sh, "false &");
    const std::string listed = run(sh, "jobs -l");
    EXPECT_NE(std::string::npos, listed.find("Exit 1                  false\n")) << listed;
    EXPECT_TRUE(listed.starts_with("[1]+ ")) << listed;
}

TEST(ShellBuiltins, DisownTakesItsOptions) {
    auto sh = bash_shell();
    (void)run(sh, "sleep 1 &");
    EXPECT_EQ("", run(sh, "disown -h"));
    EXPECT_EQ("[1]+  Running                 sleep 1\n", run(sh, "jobs"));  // -h keeps it
    const auto bad = sh.execute("disown -x");
    EXPECT_EQ(2, bad.status);
    EXPECT_EQ(
        "bash: disown: -x: invalid option\ndisown: usage: disown [-h] [-ar] [jobspec ... | pid "
        "...]\n",
        bad.output);
}

TEST(ShellBuiltins, WaitReportsAFinishedJobAndItsPid) {
    auto sh = bash_shell();
    const std::string started = run(sh, "sleep 1 &");
    const std::string pid = started.substr(4, started.size() - 5);  // "[1] <pid>\n"
    EXPECT_EQ("0 " + pid + "\n", run(sh, "wait -n -p v; echo $? $v"));
    EXPECT_EQ("127\n", run(sh, "wait -n; echo $?"));  // nothing left to wait for
    const std::string again = run(sh, "sleep 1 &");
    EXPECT_EQ(again.substr(4), run(sh, "jobs -x echo %1"));  // the spec becomes the pid
}

// wait -p: the pid lands in the variable for a named job, and for -n; with
// no id bash waits for all the jobs and returns 0, and the variable is
// cleared rather than set, because no one job's status is reported.
TEST(ShellBuiltins, WaitPStoresThePidForANamedJobAndClearsItOtherwise) {
    auto sh = bash_shell();
    const std::string started = run(sh, "sleep 1 &");
    const std::string pid = started.substr(4, started.size() - 5);  // "[1] <pid>\n"
    EXPECT_EQ("0 " + pid + "\n", run(sh, "wait -p v %1; echo $? $v"));
    // Already reaped: the error is on the terminal, then the 127.
    EXPECT_EQ("bash: wait: %1: no such job\n127\n", run(sh, "wait -p v %1; echo $?"));
    (void)run(sh, "sleep 1 &");  // one job for the no-id form to wait for
    EXPECT_EQ("0\n", run(sh, "v=old; wait -p v; echo $?"));
    EXPECT_EQ("\n", run(sh, "echo $v"));
    // -p with an unknown job is 127 and the variable stays unset.
    const auto bad = sh.execute("wait -p v %9; echo $?");
    EXPECT_EQ("bash: wait: %9: no such job\n127\n", bad.output);
    EXPECT_EQ("\n", run(sh, "echo $v"));
}

TEST(ShellBuiltins, HistoryStartsAfterTheSavedOne) {
    auto sh = bash_shell();
    // ~/.bash_history comes first; this line is numbered after it.
    const std::string last = run(sh, "history 1");
    EXPECT_TRUE(last.ends_with("  history 1\n")) << last;
    EXPECT_NE("    1", last.substr(0, 5)) << last;
    EXPECT_EQ(' ', last.front());
    EXPECT_EQ("-bash: history: 99999: history position out of range\n1\n",
              run(sh, "history -d 99999; echo $?"));
    EXPECT_EQ(
        "-bash: history: -x: invalid option\nhistory: usage: history [-c] [-d offset] [n] or "
        "history -anrw [filename] or history -ps arg [arg...]\n2\n",
        run(sh, "history -x; echo $?"));
}

TEST(ShellBuiltins, DeclareQuotesAndShowsAttributes) {
    auto sh = bash_shell();
    EXPECT_EQ("declare -x B=\"x\\\"y\\$z\"\n",
              run(sh, "export B='x\"y$z'; export -p | grep ' B='"));
    EXPECT_EQ("declare -r R=\"1\"\n", run(sh, "readonly R=1; declare -p R"));
    EXPECT_EQ("bash: declare: NOPE: not found\n1\n", run(sh, "declare -p NOPE; echo $?"));
}

TEST(ShellBuiltins, DeclareAttributesApplyToLaterAssignments) {
    auto sh = bash_shell();
    EXPECT_EQ("3\n8\n", run(sh, "declare -i n=1+2; echo $n; n=4*2; echo $n"));
    EXPECT_EQ("ABC\nDEF\ndeclare -u u=\"DEF\"\n",
              run(sh, "declare -u u=abc; echo $u; u=def; echo $u; declare -p u"));
    EXPECT_EQ("abc\n", run(sh, "declare -l l=ABC; echo $l"));
    EXPECT_EQ("5 5\n", run(sh, "X=1; declare -n r=X; r=5; echo $X $r"));
    EXPECT_EQ("1\n", run(sh, "f(){ declare -g G=1; }; f; echo $G"));
}

TEST(ShellBuiltins, ReadTimesOutAndChecksItsDescriptor) {
    auto sh = bash_shell();
    EXPECT_EQ("1\n", run(sh, "read -t 0 x; echo $?"));
    EXPECT_EQ("142\n", run(sh, "read -t 1 x; echo $?"));  // 128 + SIGALRM
    EXPECT_EQ("bash: read: 3: invalid file descriptor: Bad file descriptor\n1\n",
              run(sh, "read -u 3 x; echo $?"));
    EXPECT_EQ("bash: read: abc: invalid timeout specification\n1\n",
              run(sh, "read -t abc x; echo $?"));
}

// M71: -n reads up to N characters and still stops at the delimiter;
// -N reads exactly N, and the delimiter is just a character. At end of
// input with fewer than N, both fail, as bash does: there is no more
// input to wait for here.
TEST(ShellBuiltins, ReadNReadsUpToAndReadNReadsExactly) {
    auto sh = bash_shell();
    EXPECT_EQ("[ab] 0\n", run(sh, "read -n 3 x <<< 'ab'; echo \"[$x] $?\""));
    EXPECT_EQ("[abc] 0\n", run(sh, "read -n 3 x <<< 'abcdef'; echo \"[$x] $?\""));
    EXPECT_EQ("[ab\n] 0\n", run(sh, "read -N 3 x <<< 'ab'; echo \"[$x] $?\""));
    EXPECT_EQ("[abc] 0\n", run(sh, "read -N 3 x <<< 'abcdef'; echo \"[$x] $?\""));
    run(sh, "printf 'ab' > /tmp/short");
    EXPECT_EQ("[ab] 1\n", run(sh, "read -n 3 x < /tmp/short; echo \"[$x] $?\""));
    EXPECT_EQ("[ab] 1\n", run(sh, "read -N 3 x < /tmp/short; echo \"[$x] $?\""));
    EXPECT_EQ("[ab\n] 0\n",
              run(sh, "printf 'ab\\ncd\\n' > /tmp/two; read -N 3 x < /tmp/two; echo \"[$x] $?\""));
    // -N does no IFS processing at all: the newline stays, extra names
    // stay empty, and -a gets one element with the exact characters.
    EXPECT_EQ("[ab\n][] 0\n", run(sh, "read -N 3 a b <<< 'ab'; echo \"[$a][$b] $?\""));
    EXPECT_EQ("a b c\n1\n",
              run(sh, "read -N 5 -a arr <<< 'a b c'; echo ${arr[0]}; echo ${#arr[@]}"));
}

TEST(ShellBuiltins, CdFollowsCdpathAndResolvesLinksWithP) {
    auto sh = bash_shell();
    EXPECT_EQ("/etc/ssh\n/etc/ssh\n", run(sh, "CDPATH=/etc; cd ssh; pwd"));
    EXPECT_EQ("/usr/bin\n", run(sh, "cd -P /bin; pwd"));  // /bin is a link on merged /usr
    EXPECT_EQ("/bin\n", run(sh, "cd -L /bin; pwd"));
}

// pwd -L/-P: the flag belongs to pwd itself, not only to cd. /bin is a link
// on merged /usr, so the logical and physical directories differ there,
// and the last of -L/-P wins.
// ls -R/-t/-S/-r/-h: the sort flags were accepted and ignored until the
// review; they now order the listing. A directory counts 4096 bytes, so
// it leads -S; -t follows creation order, newest first.
TEST(ShellBuiltins, LsSortsByTimeAndSizeReversesAndRecurses) {
    auto sh = bash_shell();
    run(sh,
        "mkdir -p /tmp/ls/sub; printf 'xx' > /tmp/ls/small; printf 'xxxxxxxxxx' > "
        "/tmp/ls/big; printf 'xxxxx' > /tmp/ls/mid; printf 'y' > /tmp/ls/sub/inner");
    // The test shell is a terminal, so plain ls uses columns, as GNU ls
    // does; -1 is the one-per-line form the order is read in.
    EXPECT_EQ("big\nmid\nsmall\nsub\n", run(sh, "ls -1 /tmp/ls"));
    EXPECT_EQ("mid\nbig\nsmall\nsub\n", run(sh, "ls -1t /tmp/ls"));
    EXPECT_EQ("sub\nbig\nmid\nsmall\n", run(sh, "ls -1S /tmp/ls"));
    EXPECT_EQ("sub\nsmall\nmid\nbig\n", run(sh, "ls -1r /tmp/ls"));
    EXPECT_EQ("small\nmid\nbig\nsub\n", run(sh, "ls -1Sr /tmp/ls"));
    EXPECT_EQ("sub\nsmall\nbig\nmid\n", run(sh, "ls -1tr /tmp/ls"));
    EXPECT_EQ("/tmp/ls:\nbig\nmid\nsmall\nsub\n\n/tmp/ls/sub:\ninner\n", run(sh, "ls -1R /tmp/ls"));
    const std::string human = run(sh, "ls -lh /tmp/ls");
    EXPECT_NE(std::string::npos, human.find("4.0K")) << human;
    EXPECT_NE(std::string::npos, human.find("sub\n")) << human;
    const std::string plain = run(sh, "ls -l /tmp/ls");
    EXPECT_NE(std::string::npos, plain.find("4096")) << plain;
    EXPECT_EQ(std::string::npos, human.find("4096"));
}

TEST(ShellBuiltins, PwdLogicalAndPhysicalDifferOnALink) {
    auto sh = bash_shell();
    EXPECT_EQ("/bin\n", run(sh, "cd /bin; pwd -L"));
    EXPECT_EQ("/usr/bin\n", run(sh, "cd /bin; pwd -P"));
    EXPECT_EQ("/bin\n", run(sh, "pwd"));
    EXPECT_EQ("/usr/bin\n", run(sh, "pwd -LP"));
    EXPECT_EQ("/bin\n", run(sh, "pwd -PL"));
    EXPECT_EQ("/root\n", run(sh, "cd /root; pwd -P"));
    const auto bad = sh.execute("pwd -x");
    EXPECT_EQ(1, bad.status);
    // Interactive shells merge stderr into the output.
    EXPECT_EQ("pwd: invalid option -- 'x'\nTry 'pwd --help' for more information.\n", bad.output);
    EXPECT_EQ("", bad.error);
}

// M77: cd "" is a no-op that succeeds in bash and dash, cd with two
// arguments is an error in bash, and cd with HOME unset reports it. The
// ash side is pinned in the parity corpus: ash tries the first argument
// of `cd a b` and returns 0 silently with HOME unset.
TEST(ShellBuiltins, CdEmptyAndMultiArgAndHomeless) {
    auto sh = bash_shell();
    EXPECT_EQ("0\n", run(sh, "cd \"\"; echo $?"));
    EXPECT_EQ("bash: cd: too many arguments\n1\n", run(sh, "cd a b; echo $?"));
    EXPECT_EQ("bash: cd: HOME not set\n1\n", run(sh, "unset HOME; cd; echo $?"));
}

// M77, the rest of cd's empty cases: bash treats an empty OLDPWD as
// unset for `cd -`, while dash and ash fall through to ".", and stay
// put, printing where they landed, when HOME is unset too. An empty
// HOME stays put in bash as well.
TEST(ShellBuiltins, CdEmptyOldpwdAndHomelessDash) {
    auto sh = bash_shell();
    EXPECT_EQ("bash: cd: OLDPWD not set\n1\n", run(sh, "OLDPWD=; cd -; echo $?"));
    EXPECT_EQ("bash: cd: OLDPWD not set\n1\n", run(sh, "unset OLDPWD; cd -; echo $?"));
    EXPECT_EQ("0\n", run(sh, "HOME=; cd; echo $?"));
    EXPECT_EQ("0\n", run(sh, "sh -c 'unset HOME; cd; echo $?'"));
    EXPECT_EQ("/root\n0\n", run(sh, "sh -c 'unset OLDPWD; cd -; echo $?'"));
    EXPECT_EQ("/root\n0\n", run(sh, "sh -c 'OLDPWD=; cd -; echo $?'"));
}

TEST(ShellBuiltins, TypeAListsEveryWayANameRuns) {
    auto sh = bash_shell();
    EXPECT_EQ("echo is a shell builtin\necho is /usr/bin/echo\necho is /bin/echo\n",
              run(sh, "type -a echo"));
    EXPECT_EQ("builtin\nfile\nfile\n", run(sh, "type -at echo"));
    EXPECT_EQ("bash: type: f: not found\n1\n", run(sh, "f(){ :; }; type -f f; echo $?"));
    EXPECT_EQ("shopt is a shell builtin\npushd is a shell builtin\n", run(sh, "type shopt pushd"));
}

// The echo handler stays registered even though the builtin always wins:
// the registry is the catalogue of the commands attackers type, and the
// coverage test pins echo in it, as it does cd, exit and history.
TEST(ShellBuiltins, EchoStaysRegisteredAsACatalogueEntry) {
    auto sh = bash_shell();
    EXPECT_EQ("hi\n", run(sh, "echo hi"));
    EXPECT_EQ("/usr/bin/echo\n", run(sh, "which echo"));
    auto device = device_shell();
    EXPECT_EQ("echo\n", run(device, "busybox --list | grep '^echo$'"));
    EXPECT_EQ("hi\n", run(device, "echo hi"));
}

TEST(ShellBuiltins, TimeCountsWhatSleepWouldHaveSlept) {
    auto sh = bash_shell();
    EXPECT_EQ("\nreal\t0m2.002s\nuser\t0m0.001s\nsys\t0m0.000s\n", run(sh, "time sleep 2"));
}

// M78: time -p is the POSIX option, with its own format: seconds with two
// decimals, no leading blank line, no tabs.
TEST(ShellBuiltins, TimePortableOptionUsesPosixFormat) {
    auto sh = bash_shell();
    EXPECT_EQ("real 2.00\nuser 0.00\nsys 0.00\n", run(sh, "time -p sleep 2"));
    EXPECT_EQ("real 0.00\nuser 0.00\nsys 0.00\n", run(sh, "time -p true"));
    EXPECT_EQ("real 0.00\nuser 0.00\nsys 0.00\n", run(sh, "time -p"));
}

// printf %c: the first byte of the argument, and a NUL byte for an empty
// or missing one, as bash does. The quote rule that makes %d print the
// code of 'a does not apply to %c.
TEST(ShellBuiltins, PrintfPercentCPrintsANulForAnEmptyArgument) {
    auto sh = bash_shell();
    EXPECT_EQ("a", run(sh, "printf '%c' ab"));
    EXPECT_EQ(std::string(1, '\0'), run(sh, "printf '%c' ''"));
    EXPECT_EQ(std::string(1, '\0'), run(sh, "printf '%c'"));
    EXPECT_EQ(std::string("  \0", 3), run(sh, "printf '%3c' ''"));
    EXPECT_EQ("'\n", run(sh, "printf '%c\\n' \"'a\""));
}

// M81: set with no arguments prints plain name=value in bash 5.2, not the
// declare -- form (only declare -p does that), and dash set has no LINENO
// line. Both are pinned as they are, not changed.
TEST(ShellBuiltins, SetWithoutArgsPrintsPlainAssignments) {
    auto sh = bash_shell();
    EXPECT_EQ("FOO='bar baz'\n", run(sh, "FOO='bar baz'; set | grep '^FOO='"));
    EXPECT_EQ("", run(sh, "FOO='bar baz'; set | grep '^declare -- FOO='"));
    EXPECT_EQ("", run(sh, "dash -c 'set' | grep '^LINENO='"));
}

TEST(ShellBuiltins, NiceAndStdbufReadTheirValues) {
    auto sh = bash_shell();
    EXPECT_EQ("0\n5\n5\n10\n", run(sh, "nice; nice -n 5 nice; nice -5 nice; nice nice"));
    EXPECT_EQ("nice: invalid adjustment 'x'\nTry 'nice --help' for more information.\n125\n",
              run(sh, "nice -n x echo hi; echo $?"));
    EXPECT_EQ("hi\nhi2\n", run(sh, "stdbuf -oL echo hi; stdbuf -o L echo hi2"));
    EXPECT_EQ(
        "stdbuf: you must specify a buffering mode option\nTry 'stdbuf --help' for more "
        "information.\n125\n",
        run(sh, "stdbuf echo hi; echo $?"));
}

// timeout --signal/-s names the signal the timeout would send; the fake
// shell never lets a command run long enough to need one, so the signal is
// parsed and the command runs. --kill-after is consumed the same way.
TEST(ShellBuiltins, TimeoutSignalIsParsedAndTheCommandRuns) {
    auto sh = bash_shell();
    EXPECT_EQ("hi\n", run(sh, "timeout --signal=TERM 5 echo hi"));
    EXPECT_EQ("hi\n", run(sh, "timeout --signal TERM 5 echo hi"));
    EXPECT_EQ("hi\n", run(sh, "timeout -s KILL 5 echo hi"));
    EXPECT_EQ("hi\n", run(sh, "timeout -s TERM --kill-after 2 5 echo hi"));
    EXPECT_EQ("hi\n", run(sh, "timeout -k 2 -s INT 5 echo hi"));
    EXPECT_EQ("hi\n", run(sh, "timeout 5 echo hi"));
    const auto missing = sh.execute("timeout --signal=TERM 5");
    EXPECT_EQ(125, missing.status);
    EXPECT_NE(std::string::npos, missing.output.find("timeout: missing operand"));
    const auto bad = sh.execute("timeout --signal=TERM x echo hi");
    EXPECT_EQ(125, bad.status);
    EXPECT_NE(std::string::npos, bad.output.find("timeout: invalid time interval 'x'"));
}

TEST(ShellBuiltins, SelectShowsTheMenuAndReadsTheChoice) {
    auto sh = bash_shell();
    EXPECT_EQ("1) a\n2) b\n#? got a\n",
              run(sh, "select x in a b; do echo got $x; break; done <<< 1"));
    // dash and ash have no select.
    EXPECT_EQ("dash: 1: Syntax error: \"do\" unexpected\n",
              run(sh, "dash -c 'select x in a; do echo; done'"));
    auto device = device_shell();
    EXPECT_EQ("-sh: syntax error: unexpected \"do\"\n",
              run(device, "select x in a b; do echo $x; break; done"));
}

TEST(ShellBuiltins, PushdPopdAndDirsKeepAStack) {
    auto sh = bash_shell();
    EXPECT_EQ(
        "/tmp ~\n/etc /tmp ~\n 0  /etc\n 1  /tmp\n 2  ~\n/tmp ~\n~\nbash: popd: directory stack "
        "empty\n",
        run(sh, "pushd /tmp; pushd /etc; dirs -v; popd; popd; popd"));
    EXPECT_EQ("bash: pushd: /nx: No such file or directory\n1\n", run(sh, "pushd /nx; echo $?"));
}

TEST(ShellBuiltins, HelpBuiltinAndEnable) {
    auto sh = bash_shell();
    EXPECT_TRUE(run(sh, "help").starts_with("GNU bash, version 5.1.16(1)-release"));
    EXPECT_EQ(
        "bash: help: no help topics match `nosuch'.  Try `help help' or `man -k nosuch' or `info "
        "nosuch'.\n1\n",
        run(sh, "help nosuch; echo $?"));
    EXPECT_EQ("hi\nbash: builtin: ls: not a shell builtin\n1\n",
              run(sh, "builtin echo hi; builtin ls; echo $?"));
    EXPECT_EQ("enable .\nenable :\n61\n", run(sh, "enable | head -2; enable | wc -l"));
    EXPECT_EQ("enable -n echo\n", run(sh, "enable -n echo; enable -n"));
    auto device = device_shell();
    EXPECT_EQ(
        "Built-in commands:\n------------------\n\t. : [ [[ alias bg break cd chdir command "
        "continue echo eval exec\n\texit export false fg getopts hash help history jobs kill "
        "let\n\tlocal printf pwd read readonly return set shift source test times\n\ttrap true "
        "type ulimit umask unalias unset wait\n\n",
        run(device, "help"));
}

TEST(ShellBuiltins, CallerBindAndSuspend) {
    auto sh = bash_shell();
    EXPECT_EQ("1\n", run(sh, "caller; echo $?"));
    EXPECT_EQ("1 NULL\n", run(sh, "f(){ caller; }; f"));
    EXPECT_EQ("bash: suspend: cannot suspend a login shell\n1\n", run(sh, "suspend; echo $?"));
    EXPECT_EQ("bash: suspend: cannot suspend: no job control\n", run(sh, "bash -c suspend"));
    EXPECT_NE(std::string::npos,
              run(sh, "bash -c 'bind -P'").find("bind: warning: line editing not enabled\n"));
}
