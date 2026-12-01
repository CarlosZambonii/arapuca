// The files and small tools a bot reads to decide whether the host is real.
//
// Each test is a check seen in captured sessions: count the processors two
// ways, look for a container in /proc/1/cgroup, compare uptime with
// /proc/uptime. The answers must agree with each other, because a probe that
// finds two of them disagreeing has found a honeypot.

#include <arapuca/ssh/shell.hpp>

#include <gtest/gtest.h>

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
    EXPECT_EQ("wget: /usr/bin/wget\nno-such-tool:\n0\n", run("whereis wget no-such-tool; echo $?"));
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
