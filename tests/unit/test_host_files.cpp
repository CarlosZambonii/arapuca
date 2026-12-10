// The files and small tools a bot reads to decide whether the host is real.
//
// Each test is a check seen in captured sessions: count the processors two
// ways, look for a container in /proc/1/cgroup, compare uptime with
// /proc/uptime. The answers must agree with each other, because a probe that
// finds two of them disagreeing has found a honeypot.

#include <arapuca/ssh/shell.hpp>

#include <gtest/gtest.h>

#include <chrono>
#include <string>

namespace {

using arapuca::ssh::CommandRegistry;
using arapuca::ssh::Shell;
using arapuca::ssh::ShellContext;
using arapuca::ssh::Vfs;

Shell make(const std::string& user = "root") {
    static const CommandRegistry kRegistry = CommandRegistry::standard();
    ShellContext context;
    context.vfs = Vfs::from_file(std::string(ARAPUCA_CONFIG_DIR) + "/filesystem.yaml");
    context.interactive = false;
    context.username = user;
    context.cwd = user == "root" ? "/root" : "/home/" + user;
    return {kRegistry, std::move(context)};
}

std::string run(const std::string& line, const std::string& user = "root") {
    auto sh = make(user);
    const auto result = sh.execute(line);
    return result.output + result.error;
}

TEST(HostFiles, ProcessorCountAgreesEverywhere) {
    EXPECT_EQ(
        "2\n2\n2\n",
        run("grep -c ^processor /proc/cpuinfo; nproc; lscpu | awk '/^CPU\\(s\\):/ {print $2}'"));
    EXPECT_EQ("Intel(R) Xeon(R) Platinum 8259CL CPU @ 2.50GHz\n",
              run("grep -m1 'model name' /proc/cpuinfo | cut -d: -f2 | sed 's/^ //'"));
}

TEST(HostFiles, NoContainerInTheCgroups) {
    EXPECT_EQ("0::/init.scope\n", run("cat /proc/1/cgroup"));
    EXPECT_EQ("systemd\n", run("cat /proc/1/comm"));
    // grep -c prints the zero and still exits 1.
    EXPECT_EQ("0\n1\n", run("grep -ci -e docker -e lxc -e kubepods /proc/self/cgroup; echo $?"));
}

// H24: ps, top, uptime and df read the session, not frozen strings: ps
// lists the sshd, the shell and itself and no system process that is not
// there, top counts those three, uptime starts at the session, and df
// grows when a file is written to the fake filesystem.
TEST(HostFiles, LiveCommandsReadTheSession) {
    static const CommandRegistry kRegistry = CommandRegistry::standard();
    ShellContext context;
    context.vfs = Vfs::from_file(std::string(ARAPUCA_CONFIG_DIR) + "/filesystem.yaml");
    context.interactive = false;
    arapuca::ssh::assign_session_pids(context, 52310);
    Shell sh(kRegistry, std::move(context));

    const std::string aux = sh.execute("ps aux").output;
    EXPECT_NE(aux.find("sshd: root [priv]"), std::string::npos);
    EXPECT_NE(aux.find("-bash"), std::string::npos);
    EXPECT_NE(aux.find("ps aux"), std::string::npos);
    EXPECT_EQ(aux.find("/sbin/init"), std::string::npos);
    EXPECT_EQ(aux.find("nginx"), std::string::npos);
    EXPECT_EQ(aux.find("postgres"), std::string::npos);
    EXPECT_EQ(aux.find("sync.sh"), std::string::npos);

    const std::string top = sh.execute("top").output;
    EXPECT_NE(top.find("Tasks: 3 total"), std::string::npos);
    EXPECT_NE(top.find("MiB Mem :   3935.9 total"), std::string::npos);
    EXPECT_EQ(top.find("systemd"), std::string::npos);
    EXPECT_EQ(top.find("postgres"), std::string::npos);

    // A session that just started has been up 0 minutes.
    const std::string uptime = sh.execute("uptime").output;
    EXPECT_NE(uptime.find(" up 0 min,  1 user,  load average: 0.08, 0.12, 0.09"),
              std::string::npos);

    // df counts the fake filesystem: writing a file grows the used space.
    const std::string before = sh.execute("df | awk '/vda1/ {print $3}'").output;
    sh.execute("seq 20000 > /tmp/big");
    const std::string after = sh.execute("df | awk '/vda1/ {print $3}'").output;
    EXPECT_LT(std::stoi(before), std::stoi(after));
    EXPECT_NE(sh.execute("df -h").output.find("79G"), std::string::npos);
}

TEST(HostFiles, UptimeAndMemoryAgreeWithProc) {
    EXPECT_EQ("5\n", run("awk '{print int($1/86400)}' /proc/uptime"));
    EXPECT_EQ("4030400\n", run("awk '/^MemTotal/ {print $2}' /proc/meminfo"));
    EXPECT_EQ("4030400\n", run("free | awk '/^Mem:/ {print $2}'"));
    EXPECT_EQ("2574592\n", run("awk '/^MemAvailable/ {print $2}' /proc/meminfo"));
    // procps: used = total - free - buffers - cached - SReclaimable.
    EXPECT_EQ("1148848\n",
              run("awk '/^(MemTotal|MemFree|Buffers|Cached|SReclaimable):/ {v[$1] = $2} END "
                  "{print v[\"MemTotal:\"] - v[\"MemFree:\"] - v[\"Buffers:\"] - v[\"Cached:\"] - "
                  "v[\"SReclaimable:\"]}' /proc/meminfo"));
    EXPECT_EQ("1148848\n", run("free | awk '/^Mem:/ {print $3}'"));
}

TEST(HostFiles, FreeScalesLikeProcps) {
    EXPECT_EQ(
        "               total        used        free      shared  buff/cache   available\n"
        "Mem:            3935        1121         773          12        2040        2514\n"
        "Swap:              0           0           0\n",
        run("free -m"));
    EXPECT_EQ("Mem:               3           1           0           0           1           2\n",
              run("free -g | grep Mem"));
    EXPECT_EQ("Mem:         4030400     1148848      792504       12544     2089048     2574592\n",
              run("free | grep Mem"));
}

TEST(HostFiles, GroupsAgreeWithId) {
    EXPECT_EQ("uid=1000(deploy) gid=1000(deploy) groups=1000(deploy),27(sudo)\n",
              run("id", "deploy"));
    EXPECT_EQ("sudo:x:27:deploy,mdias\n", run("grep ^sudo: /etc/group"));
    EXPECT_EQ("nogroup:x:65534:\n", run("grep 65534 /etc/group"));
}

TEST(HostFiles, ReleaseFilesNameTheSameUbuntu) {
    EXPECT_EQ("Ubuntu 22.04.3 LTS \\n \\l\n\n", run("cat /etc/issue"));
    EXPECT_EQ("DISTRIB_RELEASE=22.04\n", run("grep RELEASE /etc/lsb-release"));
    EXPECT_EQ("bookworm/sid\n", run("cat /etc/debian_version"));
    EXPECT_EQ("5.15.0-91-generic\n5.15.0-91-generic\n",
              run("uname -r; awk '{print $3}' /proc/version"));
}

// /etc/shells names login shells only: tmux and screen are not login
// shells on Ubuntu, and no such binaries exist in this filesystem.
// L25: a login shell reads /etc/profile. The profile sets the Ubuntu
// login PATH and umask, and leaves no history behind.
TEST(HostFiles, TheLoginReadsEtcProfile) {
    auto shell = make();
    shell.source_login_profile("/etc/profile");
    const auto result = shell.execute("echo $PATH; umask");
    EXPECT_EQ("/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n0022\n",
              result.output + result.error);
    EXPECT_TRUE(shell.context().history.empty() ||
                shell.context().history.back().find("profile") == std::string::npos);
}

TEST(HostFiles, ShellsListsOnlyLoginShells) {
    EXPECT_EQ(
        "# /etc/shells: valid login shells\n/bin/sh\n/bin/bash\n/usr/bin/bash\n"
        "/bin/rbash\n/usr/bin/rbash\n/usr/bin/sh\n/bin/dash\n/usr/bin/dash\n",
        run("cat /etc/shells"));
}

TEST(HostFiles, LscpuAgreesWithCpuinfoAndFlattensInAPipe) {
    EXPECT_EQ(
        "Model name:                         Intel(R) Xeon(R) Platinum 8259CL CPU @ 2.50GHz\n",
        run("lscpu | grep 'Model name'"));
    EXPECT_EQ("Vulnerability Meltdown:             Not affected\n", run("lscpu | grep Meltdown"));
    // Not affected by Meltdown, so no cpu_meltdown bug and no pti flag.
    EXPECT_EQ("0\n", run("grep -c -e cpu_meltdown -e ' pti ' /proc/cpuinfo"));
    auto sh = make();
    sh.context().interactive = true;
    const auto tree = sh.execute("lscpu").output;
    EXPECT_NE(std::string::npos, tree.find("\n  Model name:            Intel(R) Xeon(R)"));
    EXPECT_NE(std::string::npos, tree.find("\nVulnerabilities:         \n  Gather data"));
}

TEST(HostFiles, NetworkTablesMatchNetstat) {
    // Port 22 listening on every address, as netstat shows it.
    EXPECT_EQ("1\n", run("grep -c '00000000:0016 00000000:0000 0A' /proc/net/tcp"));
    EXPECT_EQ("ens3\n", run("awk '$2 == \"00000000\" {print $1}' /proc/net/route"));
    // The kernel pads every row of these tables to a fixed width.
    EXPECT_EQ("149\n", run("head -1 /proc/net/tcp | awk '{print length($0)}'"));
    EXPECT_EQ("127\n", run("tail -1 /proc/net/route | awk '{print length($0)}'"));
    EXPECT_EQ("  ens3:2914884012 8824119\n", run("grep ens3 /proc/net/dev | cut -c1-25"));
}

TEST(HostFiles, RootHasTheUsualDotfiles) {
    EXPECT_EQ(".bash_history\n.bashrc\n.cache\n.profile\n.ssh\n",
              run("ls -a /root | grep '^\\.[a-z]'"));
    const auto key = run("cat /root/.ssh/authorized_keys");
    EXPECT_TRUE(key.starts_with("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI"));
    EXPECT_EQ(std::string::npos, key.find("Placeholder"));
    EXPECT_EQ("0\n", run("grep -rci placeholder /home/mdias/.ssh/authorized_keys"));
}

TEST(HostFiles, GrepMaxCountInEveryForm) {
    EXPECT_EQ("processor\t: 0\n", run("grep -m1 ^processor /proc/cpuinfo"));
    EXPECT_EQ("processor\t: 0\n", run("grep --max-count=1 ^processor /proc/cpuinfo"));
    EXPECT_EQ("processor\t: 0\n", run("grep -m 1 ^processor /proc/cpuinfo"));
    EXPECT_EQ("grep: invalid max count\n2\n", run("grep -m abc x /etc/hostname 2>&1; echo $?"));
}

TEST(HostFiles, LsPrintsOneNamePerLineOffTheTerminal) {
    EXPECT_EQ("snap\n", run("ls /root"));
    EXPECT_EQ("8\n6\n", run("ls -a /root | wc -l; ls -A /root | wc -l"));
    EXPECT_EQ(".\n..\n.bash_history\n", run("ls -a /root | head -3"));
    auto sh = make();
    sh.context().interactive = true;
    EXPECT_EQ(".  ..  .bash_history  .bashrc  .cache  .profile  .ssh  snap\n",
              sh.execute("ls -a /root").output);
    EXPECT_EQ(".\n", sh.execute("ls -a /root | head -1").output);
    EXPECT_EQ("snap\n", sh.execute("echo $(ls /root)").output);
}

TEST(HostFiles, WhichAnswersWithMergedUsrPaths) {
    EXPECT_EQ("/usr/bin/bash\n/usr/bin/sh\n/usr/sbin/ip\n", run("which bash sh ip"));
    EXPECT_EQ("1\n", run("which no-such-tool; echo $?"));
    EXPECT_EQ("wget: /usr/bin/wget /usr/share/man/man1/wget.1.gz\nno-such-tool:\n0\n",
              run("whereis wget no-such-tool; echo $?"));
    EXPECT_EQ("docker: /usr/bin/docker\n", run("whereis docker"));
    EXPECT_EQ("ip: /usr/sbin/ip /usr/share/man/man8/ip.8.gz\n", run("whereis ip"));
}

TEST(HostFiles, ChattrSucceedsForRootOnly) {
    EXPECT_EQ("0\n", run("chattr -ia /root/.ssh/authorized_keys; echo $?"));
    EXPECT_EQ("0\n", run("chattr -R +i /tmp; echo $?"));
    EXPECT_EQ("chattr: Operation not permitted while setting flags on /home/deploy/.bashrc\n1\n",
              run("chattr +i /home/deploy/.bashrc 2>&1; echo $?", "deploy"));
    EXPECT_EQ("chattr: No such file or directory while trying to stat /nope\n1\n",
              run("chattr -i /nope 2>&1; echo $?"));
    EXPECT_EQ("1\n", run("chattr /etc/passwd 2>/dev/null; echo $?"));
    EXPECT_EQ("0\n", run("chattr -v 7 +i /etc/passwd; echo $?"));
    EXPECT_EQ("--------------e------- /etc/passwd\n", run("lsattr /etc/passwd"));
    EXPECT_EQ("--------------e------- /root/snap\n", run("lsattr /root"));
    EXPECT_EQ("--------------e------- /root\n", run("lsattr -d /root"));
}

}  // namespace

namespace {

// The tests below cover the items the phase 3 review left open.

TEST(HostFiles, EveryKnownProgramIsAFileOnDisk) {
    // which and whereis answer from a table, ls and [ -x ] from the
    // filesystem; a probe that compares them must find the same machine.
    const auto vfs = Vfs::from_file(std::string(ARAPUCA_CONFIG_DIR) + "/filesystem.yaml");
    for (const auto& program : arapuca::ssh::known_programs()) {
        const auto* node = vfs.find(program.path);
        ASSERT_NE(nullptr, node) << program.path;
        EXPECT_FALSE(node->is_directory) << program.path;
        EXPECT_NE('-', node->mode.at(3)) << program.path;  // x, or s for setuid
        EXPECT_GT(node->size(), 0U) << program.path;
    }
}

TEST(HostFiles, MergedUsrIsMadeOfLinks) {
    EXPECT_EQ("yes\n",
              run("[ -L /bin ] && [ -d /bin ] && [ -x /usr/bin/wget ] && "
                  "[ -x /bin/wget ] && [ -s /bin/ls ] && [ ! -L /usr ] && echo yes"));
    EXPECT_EQ("lrwxrwxrwx 1 root root 7 Nov  2 14:30 /bin -> usr/bin\n", run("ls -l /bin"));
    EXPECT_EQ("-rwxr-xr-x 1 root root 503144 Mar 23  2022 /bin/wget\n", run("ls -l /bin/wget"));
    EXPECT_EQ("lrwxrwxrwx 1 root root 4 Mar 23  2022 /usr/bin/sh -> dash\n",
              run("ls -l /usr/bin/sh"));
    EXPECT_EQ("yes\n", run("[ \"$(ls /bin)\" = \"$(ls /usr/bin/)\" ] && echo yes"));
    EXPECT_EQ("89\n", run("ls /bin/ | wc -l"));
    // A loader reads the ELF header of a common program to choose which
    // architecture to fetch: x86-64 here, as uname -m says.
    EXPECT_EQ("f0VMRgIBAQAAAAAAAAAAAAMAPgA=\n", run("head -c 20 /bin/echo | base64"));
    // The parent of a link is the parent of its target, as the kernel walks.
    EXPECT_EQ("bin\n", run("ls /usr/bin/../ | head -1"));
    EXPECT_EQ("/usr/bin/awk -> /etc/alternatives/awk\n",
              run("ls -l /usr/bin/awk | awk '{print $9, $10, $11}'"));
}

TEST(HostFiles, LnPointsHistoryAtDevNull) {
    EXPECT_EQ("lrwxrwxrwx 1 root root 9 Nov  2 14:30 /root/.bash_history -> /dev/null\n",
              run("ln -sf /dev/null /root/.bash_history; echo secret >> /root/.bash_history; "
                  "cat /root/.bash_history; ls -l /root/.bash_history"));
    EXPECT_EQ("ln: failed to create symbolic link '/root/.bashrc': File exists\n1\n",
              run("ln -s /dev/null /root/.bashrc 2>&1; echo $?"));
    // Into a directory the link takes the target's name; removing it leaves
    // the target alone.
    EXPECT_EQ(
        "passwd -> /etc/passwd\nroot:x:0:0:root:/root:/bin/bash\nyes\n",
        run("cd /tmp && ln -s /etc/passwd . && ls -l | tail -1 | awk '{print $9, $10, $11}' && "
            "head -1 passwd && rm passwd && [ -f /etc/passwd ] && echo yes"));
    // A hard link here is a copy with the same content.
    EXPECT_EQ("srv-web-03\n", run("ln /etc/hostname /tmp/h && cat /tmp/h"));
}

TEST(HostFiles, LinkLoopsFailAsTheKernelDoes) {
    EXPECT_EQ(
        "cat: a: Too many levels of symbolic links\n"
        "ls: cannot access 'a/': Too many levels of symbolic links\n"
        "bash: line 1: a: Too many levels of symbolic links\n",
        run("cd /tmp && ln -s b a && ln -s a b && cat a; ls a/; echo x > a"));
    EXPECT_EQ("lrwxrwxrwx 1 root root 1 Nov  2 14:30 a -> b\n",
              run("cd /tmp && ln -s b a && ln -s a b && ls -l a"));
}

TEST(HostFiles, ChattrFlagsAreKeptAndEnforced) {
    EXPECT_EQ(
        "----i---------e------- /root/.ssh/authorized_keys\n"
        "bash: line 1: /root/.ssh/authorized_keys: Operation not permitted\n"
        "rm: cannot remove '/root/.ssh/authorized_keys': Operation not permitted\n"
        "chmod: changing permissions of '/root/.ssh/authorized_keys': Operation not "
        "permitted\n"
        "--------------e------- /root/.ssh/authorized_keys\nadded\n",
        run("{ f=/root/.ssh/authorized_keys; chattr +i $f; lsattr $f; echo k >> $f; rm -f $f; "
            "chmod 600 $f; chattr -ia $f; lsattr $f; echo added >> $f; tail -1 $f; } 2>&1"));
    EXPECT_EQ(
        "-----a--------e------- /tmp/log\n"
        "bash: line 1: /tmp/log: Operation not permitted\n"
        "rm: cannot remove '/tmp/log': Operation not permitted\nfirst\nsecond\n",
        run("{ echo first > /tmp/log; chattr +a /tmp/log; lsattr /tmp/log; echo x > /tmp/log; "
            "echo second >> /tmp/log; rm /tmp/log; cat /tmp/log; } 2>&1"));
    EXPECT_EQ("touch: cannot touch '/tmp/locked/new': Operation not permitted\n",
              run("mkdir /tmp/locked; chattr +i /tmp/locked; touch /tmp/locked/new 2>&1; "
                  "[ -e /tmp/locked/new ] || true"));
    EXPECT_EQ(
        "chattr: bad attribute flag z\n"
        "Usage: chattr [-pRVf] [-+=aAcCdDeijPsStTuFx] [-v version] files...\n1\n",
        run("chattr +z /etc/passwd 2>&1; echo $?"));
}

TEST(HostFiles, ProcSelfIsTheCommandReadingIt) {
    EXPECT_EQ("cat\n", run("cat /proc/self/comm"));
    EXPECT_EQ("head\n", run("head -1 /proc/self/comm"));
    EXPECT_EQ("Name:\tgrep\n", run("grep ^Name /proc/self/status"));
    EXPECT_EQ("TracerPid:\t0\n", run("grep TracerPid /proc/self/status"));
    EXPECT_EQ("Uid:\t1000\t1000\t1000\t1000\n", run("grep ^Uid /proc/self/status", "deploy"));
}

TEST(HostFiles, TheAttackerSeesTheirOwnConnection) {
    static const CommandRegistry kRegistry = CommandRegistry::standard();
    ShellContext context;
    context.vfs = Vfs::from_file(std::string(ARAPUCA_CONFIG_DIR) + "/filesystem.yaml");
    context.interactive = false;
    context.client_address = "::ffff:203.0.113.9";
    context.client_port = 40000;
    // H24: w and who read the session, not a frozen clock. Pin the login at
    // 2026-11-02 06:30 UTC and 30 ms of shell time, as the expectations say.
    context.login_time = std::chrono::system_clock::from_time_t(1793601000);
    context.shell_time = std::chrono::milliseconds(30);
    Shell sh(kRegistry, std::move(context));
    // JCPU is the real time the shell has spent, so w runs first: every
    // command before it adds its own run time to the pinned 30 ms, and a
    // slow build (ASan, TSan) turned 0.03s into 0.04s.
    EXPECT_EQ("root     pts/0    203.0.113.9      06:30    0.00s  0.03s  0.00s -bash\n",
              sh.execute("w | tail -1").output);
    EXPECT_EQ("tcp        0    312 10.0.3.14:22            203.0.113.9:40000       ESTABLISHED\n",
              sh.execute("netstat -tnp | grep ESTAB").output);
    EXPECT_EQ("   4: 0E03000A:0016 097100CB:9C40 01\n",
              sh.execute("grep ' 01 ' /proc/net/tcp | cut -c1-36").output);
    EXPECT_EQ("root     pts/0        2026-11-02 06:30 (203.0.113.9)\n", sh.execute("who").output);
}

TEST(HostFiles, LsTotalCountsWhatItLists) {
    // A directory and a 4893 byte file take 4 and 8 blocks, an empty file
    // none; with -a, . and .. are a directory each.
    const std::string setup =
        "mkdir /tmp/t && cd /tmp/t && seq 1200 > f && touch e && mkdir d && "
        "touch .hidden; ";
    EXPECT_EQ("total 12\n", run(setup + "ls -l | head -1"));
    EXPECT_EQ("total 20\n", run(setup + "ls -la | head -1"));
}

/// An exec with a pty, as `ssh -t host ls` makes, at a given width.
Shell with_terminal(std::size_t columns) {
    static const CommandRegistry kRegistry = CommandRegistry::standard();
    ShellContext context;
    context.vfs = Vfs::from_file(std::string(ARAPUCA_CONFIG_DIR) + "/filesystem.yaml");
    context.interactive = false;
    context.exec_pty = true;
    context.terminal_columns = columns;
    return {kRegistry, std::move(context)};
}

TEST(HostFiles, LsFillsTheTerminalAsGnuLsDoes) {
    // Each expected text is GNU ls 9.4's own output for the same names.
    auto sh = with_terminal(80);
    EXPECT_EQ(
        "apt\t  date\t   grep      nc.openbsd  seq\t    tr\n"
        "apt-get   dd\t   head      netstat\t sh\t    uname\n"
        "awk\t  df\t   hostname  nohup\t sha256sum  uniq\n"
        "base64\t  dir\t   htop      nproc\t sleep\t    uptime\n"
        "basename  dirname  id\t     passwd\t sort\t    w\n"
        "bash\t  docker   kill      perl\t ss\t    wc\n"
        "cat\t  echo\t   ln\t     printenv\t ssh\t    wget\n"
        "chattr\t  egrep    ls\t     ps\t\t su\t    whereis\n"
        "chmod\t  env\t   lsattr    pwd\t sudo\t    which\n"
        "chown\t  expr\t   lscpu     python3\t systemctl  which.debianutils\n"
        "cp\t  fgrep    mawk      python3.10  tail\t    who\n"
        "crontab   free\t   md5sum    rev\t tar\t    whoami\n"
        "curl\t  gcc\t   mkdir     rm\t\t tee\t    xargs\n"
        "cut\t  gcc-11   mv\t     scp\t top\t    yes\n"
        "dash\t  git\t   nc\t     sed\t touch\n",
        sh.execute("ls /usr/bin").output);
    EXPECT_EQ("yes\n", sh.execute("[ -t 1 ] && echo yes").output);
    EXPECT_EQ("apt\n", sh.execute("ls /usr/bin | head -1").output);

    auto narrow = with_terminal(40);
    EXPECT_EQ(
        "bin   etc   lib32   opt   run\ttmp\n"
        "boot  home  lib64   proc  sbin\tusr\n"
        "dev   lib   libx32  root  srv\tvar\n",
        narrow.execute("ls /").output);
    // $COLUMNS wins over the terminal, as it does for GNU ls.
    EXPECT_EQ(narrow.execute("ls /").output, with_terminal(200).execute("COLUMNS=40 ls /").output);

    auto exec = make();
    EXPECT_EQ("", exec.execute("[ -t 1 ] && echo yes").output);
}

}  // namespace

namespace {

// Findings of the independent review of this change.

TEST(HostFilesReview, LnOntoItselfDoesNotCrash) {
    EXPECT_EQ("ln: 'a' and 'a' are the same file\nhi\n",
              run("cd /tmp; echo hi > a; ln -f a a 2>&1; cat a"));
    EXPECT_EQ("0\n", run("cd /tmp; echo hi > a; ln -s a l; ln -sf l l; echo $?"));
}

TEST(HostFilesReview, HardLinksCountAgainstTheSessionLimit) {
    // 32 KiB copied 200 times would be 6.4 MB; the session stops far sooner.
    const auto out =
        run("printf '%32768s' x > /tmp/big; i=0; while [ $i -lt 200 ]; do ln /tmp/big /tmp/c$i "
            "2>/dev/null || break; i=$((i+1)); done; echo $i");
    EXPECT_LT(std::stoi(out), 200);
    EXPECT_EQ("-rwxr-xr-x\n", run("ln /usr/bin/ls /tmp/ls2 && ls -l /tmp/ls2 | cut -c1-10"));
}

TEST(HostFilesReview, LnKeepsToWhatAUserMayWrite) {
    EXPECT_EQ("ln: failed to create symbolic link '/etc/evil': Permission denied\n",
              run("ln -s /x /etc/evil 2>&1", "deploy"));
    EXPECT_EQ("ln: failed to create hard link '/tmp/s' => '/etc/shadow': Operation not permitted\n",
              run("ln /etc/shadow /tmp/s 2>&1", "deploy"));
    EXPECT_EQ("ln: failed to create symbolic link 'x': File name too long\n",
              run("cd /tmp; ln -s $(printf '%5000s' a | tr ' ' a) x 2>&1"));
}

TEST(HostFilesReview, ALinkIntoRootIsStillRoot) {
    EXPECT_EQ(
        "bash: line 1: cd: /tmp/r: Permission denied\nno\n",
        run("ln -s /root /tmp/r; cd /tmp/r 2>&1; [ -r /tmp/r/.bashrc ] && echo yes || echo no",
            "deploy"));
}

TEST(HostFilesReview, GeneratedFilesNeverWriteThroughALink) {
    // The shell refuses the link in /proc; the VFS refuses it again.
    EXPECT_EQ("srv-web-03\n",
              run("rm -f /proc/self/comm; ln -s /etc/hostname /proc/self/comm 2>/dev/null; "
                  "cat /etc/hostname"));
    auto vfs = Vfs::from_file(std::string(ARAPUCA_CONFIG_DIR) + "/filesystem.yaml");
    ASSERT_EQ(Vfs::RemoveResult::Ok, vfs.remove("/proc/self/comm"));
    ASSERT_TRUE(vfs.create_link("/proc/self/comm", "/etc/hostname"));
    vfs.set_generated("/proc/self/comm", "cat\n");
    EXPECT_EQ("srv-web-03\n", vfs.find("/etc/hostname")->content);
}

TEST(HostFilesReview, FlagsOnLinksAndLockedDirectories) {
    EXPECT_EQ("lsattr: Operation not supported While reading flags on /bin/sh\n",
              run("lsattr /bin/sh 2>&1"));
    EXPECT_EQ("chattr: Operation not supported while reading flags on /bin/sh\n",
              run("chattr +i /bin/sh 2>&1"));
    EXPECT_EQ(
        "mkdir: cannot create directory '/tmp/l/d': Operation not permitted\n"
        "ln: failed to create symbolic link '/tmp/l/q': Operation not permitted\n",
        run("mkdir /tmp/l; chattr +i /tmp/l; mkdir /tmp/l/d 2>&1; ln -s a /tmp/l/q 2>&1"));
    EXPECT_EQ(
        "chmod: changing permissions of '/tmp/f': Operation not permitted\n"
        "touch: setting times of '/tmp/f': Operation not permitted\n",
        run("touch /tmp/f; chattr +a /tmp/f; chmod 600 /tmp/f 2>&1; touch /tmp/f 2>&1"));
}

TEST(HostFilesReview, SmallTells) {
    EXPECT_EQ("crw-rw-rw- 1 root root 1, 3 Nov  2 06:12 /dev/null\n", run("ls -l /dev/null"));
    EXPECT_EQ("/usr/bin/ln\n/usr/bin/who\n", run("which ln who"));
    EXPECT_EQ("Python 3.10.12\n", run("python3.10 -V"));
}

TEST(HostFilesReview, TelnetPortListens) {
    static const CommandRegistry kRegistry = CommandRegistry::standard();
    ShellContext context;
    context.vfs = Vfs::from_file(std::string(ARAPUCA_CONFIG_DIR) + "/filesystem.yaml");
    context.interactive = false;
    context.local_port = 23;
    Shell sh(kRegistry, std::move(context));
    EXPECT_EQ(
        "tcp        0      0 0.0.0.0:23              0.0.0.0:*               LISTEN\n"
        "tcp        0    312 10.0.3.14:23            198.51.100.23:51234     ESTABLISHED\n",
        sh.execute("netstat -tn | grep ':23 '").output);
}

TEST(HostFilesReview, AnIpv6OrUnknownPeerIsNotReplaced) {
    static const CommandRegistry kRegistry = CommandRegistry::standard();
    const auto shell_from = [](std::string address) {
        ShellContext context;
        context.vfs = Vfs::from_file(std::string(ARAPUCA_CONFIG_DIR) + "/filesystem.yaml");
        context.interactive = false;
        context.client_address = std::move(address);
        context.client_port = 51234;
        // H24: who reads the session's login time; pin it as above.
        context.login_time = std::chrono::system_clock::from_time_t(1793601000);
        return Shell(kRegistry, std::move(context));
    };
    // An IPv6 peer is named as it is, not swapped for a made up IPv4 one;
    // it has no tcp line, as it would be in tcp6.
    Shell v6 = shell_from("2001:db8::7");
    EXPECT_EQ(v6.execute("who").output, "root     pts/0        2026-11-02 06:30 (2001:db8::7)\n");
    EXPECT_EQ(v6.execute("netstat -tn | grep -c ESTABLISHED").output, "0\n");
    EXPECT_EQ(v6.execute("grep -c ' 01 ' /proc/net/tcp").output, "0\n");
    // An address that could not be read: who shows no host at all.
    Shell unknown = shell_from("");
    EXPECT_EQ(unknown.execute("who").output, "root     pts/0        2026-11-02 06:30\n");
}

}  // namespace
