// The files and small tools a bot reads to decide whether the host is real.
//
// Each test is a check seen in captured sessions: count the processors two
// ways, look for a container in /proc/1/cgroup, compare uptime with
// /proc/uptime. The answers must agree with each other, because a probe that
// finds two of them disagreeing has found a honeypot.

#include <arapuca/ssh/shell.hpp>

#include <gtest/gtest.h>

#include <algorithm>
#include <chrono>
#include <regex>
#include <sstream>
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

// ps, top, uptime and df read the live host, not frozen strings: ps
// lists systemd and the daemons behind the listening ports beside the
// session, top counts them, uptime is the host's five days (not the
// session's zero minutes), and df grows when a file is written.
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
    EXPECT_NE(aux.find("/sbin/init"), std::string::npos);
    EXPECT_NE(aux.find("nginx: master process"), std::string::npos);
    EXPECT_NE(aux.find("postgres: 14/main: checkpointer"), std::string::npos);
    EXPECT_NE(aux.find("node /opt/app/server.js"), std::string::npos);

    const std::string top = sh.execute("top").output;
    EXPECT_NE(top.find("Tasks: 32 total"), std::string::npos);
    EXPECT_NE(top.find("MiB Mem :   3935.9 total"), std::string::npos);
    EXPECT_NE(top.find("systemd"), std::string::npos);
    EXPECT_NE(top.find("postgres"), std::string::npos);

    // The host has been up five days, whoever just logged in, and the
    // load averages drift around the persona's idle instead of sitting
    // at one frozen triple.
    const std::string uptime = sh.execute("uptime").output;
    EXPECT_NE(uptime.find(" up 5 days"), std::string::npos) << uptime;
    EXPECT_NE(uptime.find("1 user,  load average: 0."), std::string::npos) << uptime;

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
    EXPECT_EQ("uid=1000(deploy) gid=1000(deploy) groups=1000(deploy),4(adm),27(sudo)\n",
              run("id", "deploy"));
    EXPECT_EQ("sudo:x:27:deploy,mdias,ubuntu\n", run("grep ^sudo: /etc/group"));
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
    // The counters grow with the host uptime; their shape is the table's.
    const std::string dev = run("grep ens3 /proc/net/dev");
    EXPECT_TRUE(dev.starts_with("  ens3:29")) << dev;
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
    EXPECT_EQ("134\n", run("ls /bin/ | wc -l"));
    // A loader reads the ELF header of a common program to choose which
    // architecture to fetch: x86-64 here, as uname -m says.
    EXPECT_EQ("f0VMRgIBAQAAAAAAAAAAAAMAPgA=\n", run("head -c 20 /bin/echo | base64"));
    // The parent of a link is the parent of its target, as the kernel walks.
    EXPECT_EQ("bin\n", run("ls /usr/bin/../ | head -1"));
    EXPECT_EQ("/usr/bin/awk -> /etc/alternatives/awk\n",
              run("ls -l /usr/bin/awk | awk '{print $9, $10, $11}'"));
}

TEST(HostFiles, LnPointsHistoryAtDevNull) {
    // The link is made now, so it dates from now, not from the shipped
    // tree's November.
    EXPECT_EQ("lrwxrwxrwx 1 root root 9 /root/.bash_history -> /dev/null\n",
              run("ln -sf /dev/null /root/.bash_history; echo secret >> /root/.bash_history; "
                  "cat /root/.bash_history; ls -l /root/.bash_history | "
                  "awk '{print $1,$2,$3,$4,$5,$9,$10,$11}'"));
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
    EXPECT_EQ("lrwxrwxrwx 1 root root 1 a -> b\n",
              run("cd /tmp && ln -s b a && ln -s a b && ls -l a | "
                  "awk '{print $1,$2,$3,$4,$5,$9,$10,$11}'"));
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
    const std::string established = sh.execute("netstat -tnp | grep ESTAB").output;
    EXPECT_NE(established.find("10.0.3.14:22"), std::string::npos) << established;
    EXPECT_NE(established.find("203.0.113.9:40000"), std::string::npos) << established;
    EXPECT_NE(established.find("ESTABLISHED"), std::string::npos) << established;
    EXPECT_NE(established.find("/sshd"), std::string::npos) << established;
    EXPECT_EQ("   5: 0E03000A:0016 097100CB:9C40 01\n",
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
        "apt\t  dir\t   host\t\tmount\t    realpath   top\n"
        "apt-get   dirname  hostname\tmv\t    rev        touch\n"
        "awk\t  dmesg    hostnamectl\tnano\t    rm\t       tr\n"
        "base64\t  docker   htop\t\tnc\t    scp        tty\n"
        "basename  du\t   id\t\tnc.openbsd  script     uname\n"
        "bash\t  echo\t   journalctl\tnetstat     sed        uniq\n"
        "cat\t  egrep    kill\t\tnice\t    seq        uptime\n"
        "chattr\t  env\t   last\t\tnohup\t    setsid     vi\n"
        "chgrp\t  expr\t   lastlog\tnproc\t    sh\t       vim\n"
        "chmod\t  fgrep    less\t\tnslookup    sha256sum  w\n"
        "chown\t  file\t   ln\t\topenssl     sleep      wc\n"
        "clear\t  find\t   ls\t\tpasswd\t    sort       wget\n"
        "cmp\t  flock    lsattr\tperl\t    ss\t       whereis\n"
        "cp\t  free\t   lsb_release\tpgrep\t    ssh        which\n"
        "crontab   gcc\t   lsblk\tpidof\t    stat       which.debianutils\n"
        "curl\t  gcc-11   lscpu\tping\t    stdbuf     who\n"
        "cut\t  getent   lsof\t\tprintenv    su\t       whoami\n"
        "dash\t  git\t   man\t\tps\t    sudo       xargs\n"
        "date\t  grep\t   mawk\t\tpstree\t    systemctl  yes\n"
        "dd\t  groups   md5sum\tpwd\t    tail\n"
        "df\t  gunzip   mkdir\tpython3     tar\n"
        "diff\t  gzip\t   mktemp\tpython3.10  tee\n"
        "dig\t  head\t   more\t\treadlink    timeout\n",
        sh.execute("ls /usr/bin").output);
    EXPECT_EQ("yes\n", sh.execute("[ -t 1 ] && echo yes").output);
    EXPECT_EQ("apt\n", sh.execute("ls /usr/bin | head -1").output);

    auto narrow = with_terminal(40);
    EXPECT_EQ(
        "bin   home   libx32  run   tmp\n"
        "boot  lib    opt     sbin  usr\n"
        "dev   lib32  proc    srv   var\n"
        "etc   lib64  root    sys\n",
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
    // rm names the refusal, as GNU rm does on procfs even with -f.
    EXPECT_EQ("srv-web-03\nrm: cannot remove '/proc/self/comm': Permission denied\n",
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
    const std::string port23 = sh.execute("netstat -tan | grep ':23 '").output;
    EXPECT_NE(port23.find("0.0.0.0:23"), std::string::npos) << port23;
    EXPECT_NE(port23.find("LISTEN"), std::string::npos) << port23;
    EXPECT_NE(port23.find("198.51.100.23:51234"), std::string::npos) << port23;
    EXPECT_NE(port23.find("ESTABLISHED"), std::string::npos) << port23;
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
    // its established line is tcp6, so /proc/net/tcp has none.
    Shell v6 = shell_from("2001:db8::7");
    EXPECT_EQ(v6.execute("who").output, "root     pts/0        2026-11-02 06:30 (2001:db8::7)\n");
    EXPECT_EQ(v6.execute("netstat -tn | grep -c ESTABLISHED").output, "1\n");
    EXPECT_EQ(v6.execute("grep -c ' 01 ' /proc/net/tcp").output, "0\n");
    // An address that could not be read: who shows no host at all.
    Shell unknown = shell_from("");
    EXPECT_EQ(unknown.execute("who").output, "root     pts/0        2026-11-02 06:30\n");
}

// Casa Viva front A: the identity a login gets is one identity, wherever
// it is asked. mdias used to be uid 1001 to `id` and 1000 to $UID and
// /proc/self/status; ubuntu logged in with deploy's uid and no home.
TEST(HostFiles, IdentityAgreesEverywhere) {
    EXPECT_EQ(
        "uid=1001(mdias) gid=1001(mdias) groups=1001(mdias),4(adm),27(sudo)\n"
        "1001 1001\n"
        "Uid:\t1001\t1001\t1001\t1001\n",
        run("id; echo $UID $EUID; grep ^Uid: /proc/self/status", "mdias"));
    EXPECT_EQ(
        "uid=1002(ubuntu) gid=1002(ubuntu) groups=1002(ubuntu),4(adm),27(sudo)\n"
        "/home/ubuntu\n",
        run("id; pwd", "ubuntu"));
    EXPECT_NE(std::string::npos, run("ls -a /home/ubuntu", "ubuntu").find(".bashrc"));
    // A login the passwd file does not name still gets one stable uid.
    const std::string guest = run("id -u; echo $UID", "guest");
    EXPECT_EQ(guest.substr(0, guest.find('\n')),
              guest.substr(guest.find('\n') + 1, guest.size() - guest.find('\n') - 2));
}

// /etc/shadow and /root are closed to a non-root login, through every
// tool that reads a file, not just cat.
TEST(HostFiles, ShadowAndRootAreClosedToNonRoot) {
    const std::string out =
        run("cat /etc/shadow; head -1 /etc/shadow; grep root /etc/shadow; "
            "wc -l /etc/shadow; cp /etc/shadow /tmp/s; ls /root; cat /root/.bashrc; "
            "dd if=/etc/shadow 2>/dev/null; tar -cf - /etc/shadow 2>/dev/null | wc -c; "
            "awk 'BEGIN{while((getline line < \"/etc/shadow\") > 0) print line}'; "
            "echo $?",
            "deploy");
    EXPECT_EQ(std::string::npos, out.find("$6$")) << out;
    EXPECT_NE(std::string::npos, out.find("Permission denied")) << out;
    EXPECT_NE(std::string::npos, run("cat /etc/shadow").find("root:$6$"));
    EXPECT_EQ("no\n", run("[ -r /etc/shadow ] && echo yes || echo no", "deploy"));
}

// A file a user makes is theirs in ls -l, and its mtime is now, not the
// shipped tree's November date.
TEST(HostFiles, CreatedFilesBelongToTheirMakerAndDateFromNow) {
    auto sh = make("deploy");
    const std::string out = sh.execute("touch /tmp/marca; ls -l /tmp/marca; date '+%b %e'").output;
    EXPECT_NE(std::string::npos, out.find("deploy deploy")) << out;
    const std::string today = out.substr(out.rfind('\n', out.size() - 2) + 1);
    EXPECT_NE(std::string::npos, out.find(today.substr(0, today.size() - 1) + " ")) << out;
}

// /sys exists and names the same interface ifconfig does; /dev has the
// usual devices; db-internal is the database host, not this one.
TEST(HostFiles, SysDevAndHostsAgreeWithTheStory) {
    EXPECT_EQ("02:00:17:09:92:67\n", run("cat /sys/class/net/ens3/address"));
    EXPECT_EQ("up\n", run("cat /sys/class/net/ens3/operstate"));
    EXPECT_EQ("0-1\n", run("cat /sys/devices/system/cpu/online"));
    EXPECT_NE(std::string::npos, run("ls /dev").find("urandom"));
    EXPECT_NE(std::string::npos, run("ls /dev").find("pts"));
    EXPECT_EQ("10.0.3.22 db-internal staging\n", run("grep db-internal /etc/hosts"));
    EXPECT_NE(std::string::npos, run("cat /etc/hosts").find("10.0.3.14 srv-web-03\n"));
}

// ping, find, stat, file, clear and tty answer plausibly; ping is
// staged, so the neighbours in the story answer and the empty LAN does
// not.
TEST(HostFiles, SmallToolsAnswer) {
    EXPECT_NE(std::string::npos,
              run("ping -c2 db-internal").find("64 bytes from 10.0.3.22: icmp_seq=1"));
    EXPECT_NE(std::string::npos, run("ping -c1 10.0.3.1").find("0% packet loss"));
    EXPECT_NE(std::string::npos,
              run("ping -c1 10.0.3.99; echo $?").find("Destination Host Unreachable"));
    EXPECT_NE(std::string::npos,
              run("ping -c1 no-such-host.invalid 2>&1; echo $?").find("Name or service not known"));
    EXPECT_EQ("/etc/passwd\n", run("find /etc -maxdepth 1 -name passwd"));
    EXPECT_NE(std::string::npos, run("find / -maxdepth 1 -type d").find("/sys"));
    const std::string denied = run("find /root -maxdepth 1 2>&1; echo $?", "deploy");
    EXPECT_NE(std::string::npos, denied.find("Permission denied")) << denied;
    EXPECT_NE(std::string::npos, run("stat /etc/passwd").find("regular file"));
    EXPECT_EQ("644 root /etc/passwd\n", run("stat -c '%a %U %n' /etc/passwd"));
    EXPECT_EQ("/etc/passwd: ASCII text\n", run("file /etc/passwd"));
    EXPECT_NE(std::string::npos, run("file /usr/bin/ls").find("ELF 64-bit"));
    EXPECT_EQ("/tmp: directory\n", run("file /tmp"));
    EXPECT_EQ("\x1b[H\x1b[2J\x1b[3J", run("clear"));
    EXPECT_EQ("not a TTY\n1\n", run("tty 2>&1; echo $?"));
    EXPECT_EQ("/usr/bin/ping\n/usr/bin/find\n/usr/bin/stat\n", run("which ping find stat"));
}

// The classic find probes work as an expression over the fake tree:
// permission bits, owners, -o, !, parentheses and a staged -exec.
TEST(HostFiles, FindSpeaksTheClassicPredicates) {
    EXPECT_EQ("/usr/bin/passwd\n/usr/bin/su\n/usr/bin/sudo\n", run("find /usr/bin -perm -4000"));
    EXPECT_EQ("/usr/bin/crontab\n", run("find /usr/bin -perm /2000"));
    EXPECT_EQ("/usr/bin/passwd\n/usr/bin/su\n/usr/bin/sudo\n", run("find /usr/bin -perm u+s"));
    EXPECT_NE(std::string::npos, run("find /home -maxdepth 1 -user deploy").find("/home/deploy"));
    EXPECT_EQ("/etc/group\n/etc/passwd\n",
              run("find /etc -maxdepth 1 \\( -name passwd -o -name group \\)"));
    EXPECT_EQ(std::string::npos,
              run("find /etc -maxdepth 1 ! -name passwd").find("\n/etc/passwd\n"));
    EXPECT_EQ("achou /etc/passwd\n",
              run("find /etc -maxdepth 1 -name passwd -exec echo achou {} \\;"));
    EXPECT_EQ("", run("find /etc -maxdepth 1 -name passwd -exec false \\; -print"));
    EXPECT_EQ("/etc/group /etc/passwd\n",
              run("find /etc -maxdepth 1 \\( -name passwd -o -name group \\) -exec echo {} +"));
}

// The symbolic SUID probes linpeas and GTFOBins use answer exactly what
// the octal one does, not every file in the tree.
TEST(HostFiles, FindSymbolicPermAfterAPrefixFilters) {
    const std::string suid = "/usr/bin/passwd\n/usr/bin/su\n/usr/bin/sudo\n";
    EXPECT_EQ(suid, run("find /usr/bin -perm -u=s"));
    EXPECT_EQ(suid, run("find /usr/bin -perm /u=s"));
    EXPECT_EQ(suid, run("find /usr/bin -perm +u=s"));
    EXPECT_EQ("/usr/bin/crontab\n/usr/bin/passwd\n/usr/bin/su\n/usr/bin/sudo\n",
              run("find /usr/bin -perm /u=s,g=s"));
    EXPECT_EQ("", run("find /usr/bin -perm -u=s,g=s"));
}

// The SUID probe as it is typed, from the root of the tree: the same three
// binaries the /usr/bin probe finds, nothing else, for root and for an
// ordinary user. The user also hears about the directories it cannot
// read and gets find's status 1, the way the real tool answers.
TEST(HostFiles, FindSuidFromTheRootOfTheTree) {
    const std::string suid = "/usr/bin/passwd\n/usr/bin/su\n/usr/bin/sudo\n";
    auto root = make("root").execute("find / -perm -4000");
    EXPECT_EQ(suid, root.output);
    EXPECT_EQ("", root.error);
    EXPECT_EQ(0, root.status);

    auto deploy = make("deploy").execute("find / -perm -4000");
    EXPECT_EQ(suid, deploy.output);
    EXPECT_EQ(1, deploy.status);
    EXPECT_NE(std::string::npos, deploy.error.find("find: '/root': Permission denied"))
        << deploy.error;
    // Every line of the error is one of those refusals, nothing else.
    const std::regex refusal("find: '[^'\\n]+': Permission denied\n");
    EXPECT_EQ("", std::regex_replace(deploy.error, refusal, "")) << deploy.error;
    EXPECT_EQ(suid, run("find / -perm -4000 2>/dev/null", "deploy"));
}

// -delete and -exec rm ask what unlink would: an ordinary user cannot
// remove root's files, and rm leaves a directory alone without -r.
TEST(HostFiles, FindRemovesOnlyWhatTheUserMay) {
    auto sh = make("deploy");
    auto result = sh.execute("find /etc -maxdepth 1 -name passwd -delete; echo $?");
    EXPECT_EQ("1\n", result.output);
    EXPECT_EQ("find: cannot delete '/etc/passwd': Permission denied\n", result.error);
    result = sh.execute("find /etc -maxdepth 1 -name group -exec rm {} \\;");
    EXPECT_EQ("rm: cannot remove '/etc/group': Permission denied\n", result.error);
    result = sh.execute("ls /etc/passwd /etc/group");
    EXPECT_EQ("/etc/group\n/etc/passwd\n", result.output);

    auto root = make("root");
    result = root.execute("find / -maxdepth 1 -name etc -exec rm {} \\;");
    EXPECT_EQ("rm: cannot remove '/etc': Is a directory\n", result.error);
    EXPECT_EQ("/etc/passwd\n", root.execute("ls /etc/passwd").output);
}

// Once a file is gone, the rest of the expression sees it gone, the way
// the real tools would, and never reads the removed node.
TEST(HostFiles, FindAfterRemovalSeesTheFileGone) {
    auto sh = make("root");
    auto result =
        sh.execute("echo abc > /tmp/f1; find /tmp -name f1 -exec rm {} \\; -exec cat {} \\;");
    EXPECT_EQ("", result.output);
    EXPECT_EQ("cat: /tmp/f1: No such file or directory\n", result.error);
    result = sh.execute("echo x > /tmp/f2; find /tmp -name f2 -delete -ls");
    EXPECT_NE(std::string::npos, result.output.find("/tmp/f2")) << result.output;
    EXPECT_EQ("", sh.execute("ls /tmp/f2 2>/dev/null").output);
}

// -exec ... {} + hands every match to one command, and ls -l answers in
// ls's own columns.
TEST(HostFiles, FindExecPlusReachesEveryPath) {
    const std::string listed = run("ls -la /usr/bin/passwd /usr/bin/su /usr/bin/sudo");
    ASSERT_EQ(3, std::count(listed.begin(), listed.end(), '\n')) << listed;
    EXPECT_EQ(listed, run("find /usr/bin -perm -4000 -exec ls -la {} +"));
    EXPECT_EQ("/etc/group\n/etc/passwd\n",
              run("find /etc -maxdepth 1 \\( -name passwd -o -name group \\) "
                  "-exec grep -l root {} +"));
    EXPECT_EQ(run("ls -l /usr/bin/passwd"), run("find /usr/bin -name passwd -exec ls -l {} \\;"));
}

// systemctl status names the unit asked for, with the boot the host
// clock gives, not ssh.service with an October date.
TEST(HostFiles, SystemctlNamesTheUnitAskedFor) {
    const std::string nginx = run("systemctl status nginx");
    EXPECT_NE(std::string::npos, nginx.find("nginx.service")) << nginx;
    EXPECT_NE(std::string::npos, nginx.find("Main PID: 735")) << nginx;
    EXPECT_EQ(std::string::npos, nginx.find("ssh.service")) << nginx;
    EXPECT_NE(std::string::npos,
              run("systemctl status no-such-unit 2>&1; echo $?")
                  .find("Unit no-such-unit.service could not be found."));
    EXPECT_EQ("active\ninactive\n",
              run("systemctl is-active nginx; systemctl is-active no-such-unit"));
}

}  // namespace

namespace {

// Casa Viva follow-up, front A: the tells the bigger audit left open.
// wget and curl answer with the persona's live date, the host and
// address the URL names, and a file whose size is the announced one.
TEST(HostFiles, WgetAnswersWithTheLiveDateAndTheUrlHost) {
    auto sh = make();
    const std::string today = sh.execute("date '+%Y-%m-%d'").output;
    const auto result = sh.execute("cd /tmp && wget http://example.com/x.sh");
    EXPECT_EQ(0, result.status) << result.error;
    EXPECT_NE(std::string::npos, result.error.find("--" + today.substr(0, 10) + " "))
        << result.error;
    EXPECT_NE(std::string::npos,
              result.error.find("Resolving example.com (example.com)... 93.184.215.14"))
        << result.error;
    EXPECT_NE(std::string::npos,
              result.error.find("Connecting to example.com (example.com)|93.184.215.14|:80... "
                                "connected."))
        << result.error;
    EXPECT_EQ(std::string::npos, result.error.find("198.51.100.9")) << result.error;
    EXPECT_EQ(std::string::npos, result.error.find("2026-11-02")) << result.error;
    // The announced length is the saved file's size, and it is not empty.
    const std::size_t at = result.error.find("Length: ");
    ASSERT_NE(std::string::npos, at) << result.error;
    const long announced = std::stol(result.error.substr(at + 8));
    EXPECT_GT(announced, 0);
    EXPECT_EQ(std::to_string(announced) + "\n", sh.execute("stat -c %s /tmp/x.sh").output);
    EXPECT_NE(std::string::npos,
              result.error.find("saved [" + std::to_string(announced) + "/" +
                                std::to_string(announced) + "]"))
        << result.error;
    // The capture engine still hears about the URL.
    ASSERT_EQ(1U, result.urls.size());
    EXPECT_EQ("http://example.com/x.sh", result.urls[0]);
}

TEST(HostFiles, WgetAndCurlFailLikeTheRealOnesOnABadHost) {
    auto sh = make();
    const auto bad = sh.execute("wget http://no-such-host.invalid/x.sh; echo rc=$?");
    EXPECT_NE(std::string::npos, bad.output.find("rc=4")) << bad.output << bad.error;
    EXPECT_NE(std::string::npos,
              bad.error.find("Resolving no-such-host.invalid (no-such-host.invalid)... failed: "
                             "Name or service not known."))
        << bad.error;
    EXPECT_NE(std::string::npos, bad.error.find("unable to resolve host address")) << bad.error;
    EXPECT_EQ("", sh.execute("ls /tmp/x.sh 2>/dev/null").output);

    const auto curl_bad = sh.execute("curl http://no-such-host.invalid/x; echo rc=$?");
    EXPECT_NE(std::string::npos, curl_bad.output.find("rc=6")) << curl_bad.output;
    EXPECT_NE(std::string::npos,
              curl_bad.error.find("curl: (6) Could not resolve host: no-such-host.invalid"))
        << curl_bad.error;
}

TEST(HostFiles, WgetToAnIpUrlNamesThatIp) {
    auto sh = make();
    const auto result = sh.execute("cd /tmp && wget http://203.0.113.55:8080/a.bin");
    EXPECT_EQ(0, result.status) << result.error;
    EXPECT_EQ(std::string::npos, result.error.find("Resolving")) << result.error;
    EXPECT_NE(std::string::npos, result.error.find("Connecting to 203.0.113.55:8080... connected."))
        << result.error;
    EXPECT_GT(std::stoi(sh.execute("stat -c %s /tmp/a.bin").output), 0);
}

TEST(HostFiles, CurlVerboseAndVersionsAnswer) {
    auto sh = make();
    const auto verbose = sh.execute("curl -v http://example.com/x.sh -o /tmp/x.sh");
    EXPECT_EQ(0, verbose.status) << verbose.error;
    EXPECT_NE(std::string::npos, verbose.error.find("Trying 93.184.215.14:80...")) << verbose.error;
    EXPECT_NE(std::string::npos,
              verbose.error.find("* Connected to example.com (93.184.215.14) port 80"))
        << verbose.error;
    EXPECT_NE(std::string::npos, verbose.error.find("> GET /x.sh HTTP/1.1")) << verbose.error;
    EXPECT_NE(std::string::npos, verbose.error.find("< HTTP/1.1 200 OK")) << verbose.error;
    EXPECT_GT(std::stoi(sh.execute("stat -c %s /tmp/x.sh").output), 0);

    EXPECT_TRUE(run("curl --version").starts_with("curl 7.81.0 "));
    EXPECT_TRUE(run("wget --version").starts_with("GNU Wget 1.21.2 "));
    // The same URL stages the same size through both tools.
    auto other = make();
    (void)other.execute("cd /tmp && wget -q http://example.com/x.sh");
    EXPECT_EQ(sh.execute("stat -c %s /tmp/x.sh").output,
              other.execute("stat -c %s /tmp/x.sh").output);
}

// netstat and ss read their arguments: -tn is the established session,
// -tln the listeners, -tulpn both protocols with the owning process,
// and ss speaks ss, not netstat.
TEST(HostFiles, NetstatAndSsReadTheirArguments) {
    auto sh = make();
    const std::string established = sh.execute("netstat -tn").output;
    EXPECT_NE(std::string::npos, established.find("ESTABLISHED")) << established;
    EXPECT_EQ(std::string::npos, established.find("LISTEN")) << established;
    EXPECT_TRUE(established.starts_with("Active Internet connections (w/o servers)\n"))
        << established;

    const std::string listening = sh.execute("netstat -tln").output;
    EXPECT_NE(std::string::npos, listening.find("0.0.0.0:22")) << listening;
    EXPECT_NE(std::string::npos, listening.find("LISTEN")) << listening;
    EXPECT_EQ(std::string::npos, listening.find("ESTABLISHED")) << listening;
    EXPECT_TRUE(listening.starts_with("Active Internet connections (only servers)\n")) << listening;

    const std::string both = sh.execute("netstat -tulpn").output;
    EXPECT_NE(std::string::npos, both.find("udp")) << both;
    EXPECT_NE(std::string::npos, both.find("127.0.0.53:53")) << both;
    EXPECT_NE(std::string::npos, both.find("655/sshd")) << both;
    EXPECT_NE(std::string::npos, both.find("735/nginx")) << both;
    EXPECT_NE(std::string::npos, both.find("PID/Program name")) << both;

    const std::string unix_rows = sh.execute("netstat -xln").output;
    EXPECT_NE(std::string::npos, unix_rows.find("Active UNIX domain sockets")) << unix_rows;
    EXPECT_NE(std::string::npos, unix_rows.find("/var/run/postgresql/.s.PGSQL.5432")) << unix_rows;
    EXPECT_EQ(std::string::npos, unix_rows.find("ESTABLISHED")) << unix_rows;

    const std::string ss_listening = sh.execute("ss -tlnp").output;
    EXPECT_TRUE(ss_listening.starts_with("State")) << ss_listening;
    EXPECT_NE(std::string::npos, ss_listening.find("LISTEN")) << ss_listening;
    EXPECT_NE(std::string::npos, ss_listening.find("0.0.0.0:22")) << ss_listening;
    EXPECT_NE(std::string::npos, ss_listening.find("users:((\"sshd\",pid=655")) << ss_listening;
    EXPECT_EQ(std::string::npos, ss_listening.find("Active Internet")) << ss_listening;

    const std::string ss_established = sh.execute("ss -tn").output;
    EXPECT_NE(std::string::npos, ss_established.find("ESTAB")) << ss_established;
    EXPECT_EQ(std::string::npos, ss_established.find("LISTEN")) << ss_established;

    const std::string ss_both = sh.execute("ss -tulpn").output;
    EXPECT_TRUE(ss_both.starts_with("Netid")) << ss_both;
    EXPECT_NE(std::string::npos, ss_both.find("udp")) << ss_both;
    EXPECT_NE(std::string::npos, ss_both.find("UNCONN")) << ss_both;

    // The tables a bot can cat tell the same story.
    EXPECT_NE(std::string::npos, sh.execute("cat /proc/net/udp").output.find(":0035"));
    EXPECT_NE(std::string::npos, sh.execute("cat /proc/net/unix").output.find(".s.PGSQL.5432"));
    EXPECT_NE(std::string::npos, sh.execute("cat /proc/net/tcp6").output.find(":0016"));
}

// find -exec stages the programs a probe runs: sh -c prints, chmod
// changes the mode, cp and mv move files in the tree, and a program
// that does not exist fails with 127.
TEST(HostFiles, FindExecStagesShChmodCpMv) {
    auto sh = make();
    EXPECT_EQ(
        "oi /etc/passwd\n",
        sh.execute("find /etc -maxdepth 1 -name passwd -exec sh -c 'echo oi $1' sh {} \\;").output);
    EXPECT_EQ("x\n",
              sh.execute("find /etc -maxdepth 1 -name passwd -exec sh -c 'echo x' \\;").output);
    (void)sh.execute("echo hi > /tmp/f.sh");
    (void)sh.execute("find /tmp -maxdepth 1 -name f.sh -exec chmod 777 {} \\;");
    EXPECT_EQ("777\n", sh.execute("stat -c %a /tmp/f.sh").output);
    (void)sh.execute("find /tmp -maxdepth 1 -name f.sh -exec cp {} /tmp/g.sh \\;");
    EXPECT_EQ("hi\n", sh.execute("cat /tmp/g.sh").output);
    (void)sh.execute("find /tmp -maxdepth 1 -name g.sh -exec mv {} /tmp/h.sh \\;");
    EXPECT_EQ("", sh.execute("ls /tmp/g.sh 2>/dev/null").output);
    EXPECT_EQ("hi\n", sh.execute("cat /tmp/h.sh").output);
    const auto missing =
        sh.execute("find /etc -maxdepth 1 -name passwd -exec no-such-tool-xyz {} \\; ; echo rc=$?");
    EXPECT_NE(std::string::npos, missing.output.find("rc=127")) << missing.output;
    EXPECT_NE(std::string::npos,
              missing.error.find("find: 'no-such-tool-xyz': No such file or directory"))
        << missing.error;
}

// The A8 battery: the small commands a probe tries in the first
// minute answer as the persona, not as a frozen snapshot.
TEST(HostFiles, SmallBatteryAnswers) {
    auto sh = make();
    EXPECT_EQ("10.0.3.14\n", sh.execute("hostname -i").output);
    EXPECT_TRUE(sh.execute("hostname -I").output.starts_with("10.0.3.14 "));
    EXPECT_EQ("srv-web-03\n", sh.execute("hostname").output);

    const std::string epoch_nanos = sh.execute("date +%s%N").output;
    EXPECT_EQ(20U, epoch_nanos.size()) << epoch_nanos;  // 19 digits and the newline
    EXPECT_EQ(std::string::npos, epoch_nanos.find_first_not_of("0123456789\n")) << epoch_nanos;

    const std::string ef = sh.execute("ps -ef").output;
    EXPECT_TRUE(ef.starts_with("UID          PID    PPID  C STIME TTY          TIME CMD\n")) << ef;
    EXPECT_NE(std::string::npos, ef.find("/sbin/init")) << ef;
    EXPECT_NE(std::string::npos, ef.find("ps -ef")) << ef;
    EXPECT_NE(ef, sh.execute("ps aux").output);

    EXPECT_NE(std::string::npos,
              sh.execute("systemctl status sshd").output.find("ssh.service - OpenBSD"));
    EXPECT_EQ("active\n", sh.execute("systemctl is-active sshd").output);
    EXPECT_EQ(" * sshd is running\n", sh.execute("service ssh status").output);
    EXPECT_EQ(" * sshd is running\n", sh.execute("service sshd status").output);
    const auto unknown_service = sh.execute("service no-such status; echo rc=$?");
    EXPECT_NE(std::string::npos, unknown_service.output.find("rc=1")) << unknown_service.output;
    EXPECT_NE(
        std::string::npos,
        (unknown_service.output + unknown_service.error).find("no-such: unrecognized service"))
        << unknown_service.output << unknown_service.error;

    // ifconfig's counters are /proc/net/dev's counters.
    const std::string dev = sh.execute("grep ens3 /proc/net/dev").output;
    const std::string ifconfig = sh.execute("ifconfig ens3").output;
    std::istringstream fields(dev.substr(dev.find(':') + 1));
    std::string rx_bytes;
    std::string rx_packets;
    fields >> rx_bytes >> rx_packets;
    // The counters advance between the two commands, as a live
    // interface's do; they agree to within a second's traffic.
    const std::size_t rx_at = ifconfig.find("RX packets ");
    ASSERT_NE(std::string::npos, rx_at) << ifconfig;
    std::istringstream shown(ifconfig.substr(rx_at));
    std::string word;
    long long shown_packets = 0;
    long long shown_bytes = 0;
    shown >> word >> word >> shown_packets >> word >> shown_bytes;
    EXPECT_LE(std::llabs(shown_bytes - std::stoll(rx_bytes)), 20000) << ifconfig << dev;
    EXPECT_LE(std::llabs(shown_packets - std::stoll(rx_packets)), 100) << ifconfig << dev;

    // /proc/self has the basic entries, naming the command reading them.
    EXPECT_NE(std::string::npos,
              sh.execute("cat /proc/self/cmdline | tr '\\0' ' '").output.find("cat "));
    EXPECT_EQ("/root\n", sh.execute("readlink /proc/self/cwd").output);
    EXPECT_NE(std::string::npos,
              sh.execute("readlink /proc/self/exe").output.find("/usr/bin/readlink"));
    EXPECT_NE(std::string::npos,
              sh.execute("cat /proc/self/environ | tr '\\0' '\\n'").output.find("USER=root"));
    EXPECT_NE(std::string::npos, sh.execute("ls /proc/self/fd").output.find('0'));
    EXPECT_NE(std::string::npos, sh.execute("cat /proc/self/stat").output.find("(cat)"));

    // DNS tools resolve the same staged addresses wget does.
    EXPECT_NE(std::string::npos,
              sh.execute("nslookup example.com").output.find("Address: 93.184.215.14"));
    EXPECT_EQ("93.184.215.14\n", sh.execute("dig +short example.com").output);
    EXPECT_EQ("example.com has address 93.184.215.14\n", sh.execute("host example.com").output);
    const auto nxdomain = sh.execute("host no-such-host.invalid; echo rc=$?");
    EXPECT_NE(std::string::npos, nxdomain.output.find("not found: 3(NXDOMAIN)")) << nxdomain.output;
    EXPECT_NE(std::string::npos, nxdomain.output.find("rc=1")) << nxdomain.output;
    EXPECT_EQ("/usr/bin/nslookup\n/usr/bin/dig\n/usr/bin/host\n",
              sh.execute("which nslookup dig host").output);
}

// sleep waits, within its cap, and the clock moves inside one line.
TEST(HostFiles, SleepWaitsAndTheClockMoves) {
    auto sh = make();
    const auto started = std::chrono::steady_clock::now();
    const std::string out = sh.execute("date +%s; sleep 1; date +%s").output;
    const double waited =
        std::chrono::duration<double>(std::chrono::steady_clock::now() - started).count();
    EXPECT_GE(waited, 0.9);
    std::istringstream lines(out);
    long first = 0;
    long second = 0;
    lines >> first >> second;
    EXPECT_GE(second - first, 1);
    // A background sleep does not hold the shell.
    const auto bg_started = std::chrono::steady_clock::now();
    (void)sh.execute("sleep 30 &");
    EXPECT_LT(std::chrono::duration<double>(std::chrono::steady_clock::now() - bg_started).count(),
              2.0);
}

// ping's times drift between calls instead of repeating one frozen
// sequence, and stay in a plausible range for the target.
TEST(HostFiles, PingTimesDrift) {
    auto sh = make();
    const std::string first = sh.execute("ping -c 3 8.8.8.8").output;
    (void)sh.execute("sleep 1");
    const std::string second = sh.execute("ping -c 3 8.8.8.8").output;
    EXPECT_NE(first, second);
    EXPECT_NE(std::string::npos, first.find("64 bytes from 8.8.8.8: icmp_seq=1"));
    EXPECT_NE(std::string::npos, first.find("0% packet loss"));
}

// Inodes are real numbers, stable for the same file across sessions.
TEST(HostFiles, InodesAreNonZeroAndStable) {
    const std::string first = run("stat -c %i /etc/passwd");
    EXPECT_NE("0\n", first);
    EXPECT_EQ(first, run("stat -c %i /etc/passwd"));
    auto sh = make();
    (void)sh.execute("touch /tmp/marca");
    const std::string made = sh.execute("stat -c %i /tmp/marca").output;
    EXPECT_NE("0\n", made);
    EXPECT_EQ(made, sh.execute("stat -c %i /tmp/marca").output);
    EXPECT_NE(made, sh.execute("stat -c %i /etc/passwd").output);
    // find -ls and ls -i agree with stat.
    EXPECT_NE(std::string::npos,
              sh.execute("ls -i /etc/passwd").output.find(first.substr(0, first.size() - 1)));
}

TEST(HostFiles, FindPredicatesSelect) {
    EXPECT_EQ("/etc/hostname\n/etc/hosts\n",
              run("find /etc -maxdepth 1 -type f -name 'host*' -print"));
    EXPECT_NE(std::string::npos, run("find /etc -maxdepth 1 -type d").find("/etc/alternatives\n"));
    EXPECT_EQ("", run("find /etc -maxdepth 1 -false"));
    EXPECT_NE(std::string::npos,
              run("find /etc -maxdepth 1 -path '/etc/host*'").find("/etc/hostname\n"));
    EXPECT_NE(std::string::npos, run("find /etc -maxdepth 1 -size +1k").find("/etc\n"));
    EXPECT_NE(std::string::npos, run("find /etc -maxdepth 1 -group root").find("/etc/crontab\n"));
    EXPECT_EQ("", run("find /etc -maxdepth 1 -nogroup"));
    EXPECT_NE(std::string::npos, run("find /etc -maxdepth 1 -perm 644").find("/etc/group\n"));
    EXPECT_NE(std::string::npos, run("find /etc -maxdepth 1 -user root").find("/etc\n"));
    EXPECT_EQ("", run("find /etc -maxdepth 1 -nouser"));
    EXPECT_EQ("/etc\n", run("find /etc -maxdepth 0 -prune -print"));
}

TEST(HostFiles, FindErrorsSpeakFind) {
    // run() puts stdout before stderr, so the status comes first.
    EXPECT_EQ("1\nfind: '/nosuch': No such file or directory\n", run("find /nosuch; echo $?"));
    EXPECT_EQ("1\nfind: unknown predicate `-bogus'\n", run("find /etc -bogus; echo $?"));
    EXPECT_EQ("1\nfind: missing argument to `-name'\n", run("find /etc -name; echo $?"));
}

TEST(HostFiles, FindExecStagedPrograms) {
    EXPECT_EQ("hi /etc/hostname\n", run("find /etc/hostname -exec printf 'hi %s\\n' {} \\;"));
    EXPECT_EQ("/etc/hostname\n",
              run("find /etc/hostname -exec false \\; -print; "
                  "find /etc/hostname -exec true \\; -print"));
    EXPECT_EQ("/root\nroot\nsrv-web-03\nuid=0(root) gid=0(root) groups=0(root)\nLinux\n",
              run("find /etc/hostname -exec sh -c "
                  "'pwd; whoami; hostname; id; uname' \\;"));
    EXPECT_EQ("srv-web-03\n/etc/hostname\n/etc/hostname\n",
              run("find /etc/hostname -exec cat {} \\; -exec ls {} \\; "
                  "-exec test -f {} \\; -print"));
    auto sh = make();
    (void)sh.execute("find /etc/hostname -exec chmod 600 {} \\;");
    EXPECT_EQ("600\n", sh.execute("stat -c %a /etc/hostname").output);
    (void)sh.execute("echo x > /tmp/zz1");
    (void)sh.execute("find /tmp -maxdepth 1 -name 'zz1' -exec cp {} /tmp/zz2 \\;");
    EXPECT_EQ("x\n", sh.execute("cat /tmp/zz2").output);
    (void)sh.execute("find /tmp -maxdepth 1 -name 'zz2' -exec touch /tmp/zz3 \\;");
    EXPECT_EQ("/tmp/zz3\n", sh.execute("ls /tmp/zz3").output);
}

TEST(HostFiles, StatFormats) {
    EXPECT_EQ("-rw-r--r-- 644 root root 1 11 regular file\n",
              run("stat -c '%A %a %U %G %h %s %F' /etc/hostname"));
    EXPECT_NE(std::string::npos, run("stat -c '%n %y' /etc").find("/etc 2026-"));
    EXPECT_EQ("character special file\n", run("stat -c %F /dev/null"));
    EXPECT_EQ("11\n", run("stat --format=%s /etc/hostname"));
    EXPECT_EQ("1\nstat: cannot statx '/nosuch': No such file or directory\n",
              run("stat /nosuch; echo $?"));
}

TEST(HostFiles, FileTypes) {
    EXPECT_EQ("/etc/hostname: ASCII text\n", run("file /etc/hostname"));
    EXPECT_EQ("/etc: directory\n", run("file /etc"));
    EXPECT_NE(std::string::npos, run("file /bin/ls").find("ELF 64-bit"));
    EXPECT_EQ("ASCII text\n", run("file -b /etc/hostname"));
    EXPECT_NE(std::string::npos, run("file --mime-type /etc/hostname").find("ASCII"));
    EXPECT_EQ("/nosuch: cannot open `/nosuch' (No such file or directory)\n1\n",
              run("file /nosuch; echo $?"));
    auto sh = make();
    (void)sh.execute("printf '#!/bin/sh\\n' > /tmp/s.sh");
    EXPECT_NE(std::string::npos, sh.execute("file /tmp/s.sh").output.find("/bin/sh script"));
}

TEST(HostFiles, PingUsageAndUnknownHost) {
    EXPECT_NE(std::string::npos, run("ping; echo $?").find("Usage: ping"));
    EXPECT_NE(std::string::npos,
              run("ping -c 1 nosuchhost.invalid; echo $?").find("Name or service not known"));
}

}  // namespace
