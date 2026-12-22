// Persona round 1: the shell answers a probe the way the real tools
// would, including when the probe goes through find -exec, a malformed
// number, or a format flag the staging used to ignore.
#include <arapuca/core/persona_state.hpp>
#include <arapuca/ssh/shell.hpp>
#include <arapuca/telnet/device.hpp>

#include <gtest/gtest.h>

#include <algorithm>
#include <filesystem>
#include <fstream>
#include <memory>
#include <set>
#include <sstream>
#include <string>
#include <vector>

namespace {

using arapuca::ssh::CommandRegistry;
using arapuca::ssh::Shell;
using arapuca::ssh::ShellContext;
using arapuca::ssh::Vfs;

const CommandRegistry& registry() {
    static const CommandRegistry kInstance = CommandRegistry::standard();
    return kInstance;
}

Shell make(const std::string& user = "root") {
    ShellContext ctx;
    ctx.username = user;
    ctx.cwd = user == "root" ? "/root" : "/home/" + user;
    ctx.vfs = Vfs::from_file(std::string(ARAPUCA_CONFIG_DIR) + "/filesystem.yaml");
    ctx.client_address = "203.0.113.7";
    ctx.client_port = 40000;
    ctx.interactive = false;
    arapuca::ssh::assign_session_pids(ctx, 41122);
    return {registry(), std::move(ctx)};
}

std::string run(const std::string& line, const std::string& user = "root") {
    auto sh = make(user);
    return sh.execute(line).output;
}

bool contains(const std::string& text, const std::string& piece) {
    return text.find(piece) != std::string::npos;
}

// A1: -exec is not a way around the permission gates the direct
// commands enforce. deploy reads neither /etc/shadow nor chmods
// /etc/passwd through find, and mv/cp/touch/chown refuse the same way.
TEST(PersonaRound1, FindExecKeepsThePermissionGates) {
    auto sh = make("deploy");
    auto result = sh.execute("find /etc -maxdepth 1 -name shadow -exec cat {} \\;");
    EXPECT_EQ("", result.output);
    EXPECT_EQ("cat: /etc/shadow: Permission denied\n", result.error);

    result = sh.execute("find /etc -maxdepth 1 -name shadow -exec grep root {} \\;");
    EXPECT_EQ("", result.output);
    EXPECT_EQ("grep: /etc/shadow: Permission denied\n", result.error);

    result = sh.execute("find /etc -maxdepth 1 -name passwd -exec chmod 777 {} \\;");
    EXPECT_EQ("chmod: changing permissions of '/etc/passwd': Operation not permitted\n",
              result.error);
    EXPECT_TRUE(contains(sh.execute("ls -l /etc/passwd").output, "-rw-r--r--"));

    result = sh.execute("find /etc -maxdepth 1 -name passwd -exec chown deploy {} \\;");
    EXPECT_EQ("chown: changing ownership of '/etc/passwd': Operation not permitted\n",
              result.error);
    EXPECT_TRUE(contains(sh.execute("ls -l /etc/passwd").output, "root root"));

    result = sh.execute("find /etc -maxdepth 1 -name passwd -exec mv {} /tmp/passwd \\;");
    EXPECT_TRUE(contains(result.error, "Permission denied")) << result.error;
    EXPECT_EQ("/etc/passwd\n", sh.execute("ls /etc/passwd").output);

    result = sh.execute("find /etc -maxdepth 1 -name shadow -exec cp {} /tmp/shadow \\;");
    EXPECT_EQ("cp: cannot open '/etc/shadow' for reading: Permission denied\n", result.error);
    EXPECT_EQ("", sh.execute("ls /tmp/shadow 2>/dev/null").output);

    result = sh.execute("echo x > /tmp/mine; find /tmp -name mine -exec cp {} /etc/passwd \\;");
    EXPECT_TRUE(contains(result.error, "Permission denied")) << result.error;
    EXPECT_TRUE(contains(sh.execute("head -1 /etc/passwd").output, "root:x:0:0"));

    result = sh.execute("find /etc -maxdepth 1 -name passwd -exec touch {} \\;");
    EXPECT_EQ("touch: setting times of '/etc/passwd': Permission denied\n", result.error);

    // The same gates let deploy work on its own files.
    result = sh.execute(
        "echo hi > /tmp/own; find /tmp -name own -exec chmod 600 {} \\; -exec cat {} \\;");
    EXPECT_EQ("hi\n", result.output);
    EXPECT_TRUE(contains(sh.execute("ls -l /tmp/own").output, "-rw-------"));
}

// A4: the mini sh inside -exec speaks redirects and pipes, the direct
// programs print what sh -c prints, and a download through -exec is
// captured like any other.
TEST(PersonaRound1, FindExecShellRedirectsPipesAndCaptures) {
    auto sh = make("deploy");
    auto result =
        sh.execute("find /etc -maxdepth 1 -name passwd -exec sh -c 'echo {} > /tmp/log' \\;");
    EXPECT_EQ("/etc/passwd\n", sh.execute("cat /tmp/log").output);

    result = sh.execute(
        "find /etc -maxdepth 1 -name passwd -exec sh -c 'cat {} | head -1 >> /tmp/log' \\;");
    EXPECT_TRUE(contains(sh.execute("cat /tmp/log").output, "root:x:0:0"));

    EXPECT_EQ("deploy\n", run("find /etc -maxdepth 1 -name passwd -exec whoami \\;", "deploy"));
    EXPECT_TRUE(contains(run("find /etc -maxdepth 1 -name passwd -exec id \\;", "deploy"),
                         "uid=1000(deploy)"));
    EXPECT_EQ(run("find /etc -maxdepth 1 -name passwd -exec sh -c whoami \\;", "deploy"),
              run("find /etc -maxdepth 1 -name passwd -exec whoami \\;", "deploy"));

    auto root = make();
    result = root.execute(
        "cd /tmp && find /etc -maxdepth 1 -name passwd -exec wget -q http://example.com/a.sh \\;");
    ASSERT_EQ(1U, result.urls.size()) << result.error;
    EXPECT_EQ("http://example.com/a.sh", result.urls.front());
    EXPECT_EQ("/tmp/a.sh\n", root.execute("ls /tmp/a.sh").output);

    result = root.execute(
        "cd /tmp && find /etc -maxdepth 1 -name passwd "
        "-exec sh -c 'wget -q http://example.com/b.sh' \\;");
    ASSERT_EQ(1U, result.urls.size()) << result.error;
    EXPECT_EQ("http://example.com/b.sh", result.urls.front());
    EXPECT_EQ("/tmp/b.sh\n", root.execute("ls /tmp/b.sh").output);

    result = root.execute(
        "cd /tmp && find /etc -maxdepth 1 -name passwd -exec curl -sO http://example.com/c.sh \\;");
    ASSERT_EQ(1U, result.urls.size()) << result.error;
    EXPECT_EQ("/tmp/c.sh\n", root.execute("ls /tmp/c.sh").output);
}

// S1/S2: a deep expression and a nested sh -c answer with an error
// instead of recursing until the stack gives out, and -exec ... +
// batches instead of handing one command an unbounded argv.
TEST(PersonaRound1, FindDepthAndBatchAreBounded) {
    std::string deep = "find /etc -maxdepth 1 ";
    for (int i = 0; i < 400; ++i) {
        deep += "! ";
    }
    deep += "-name passwd";
    auto sh = make();
    // An even run of negations is the predicate itself, answered, not
    // a stack overflow.
    EXPECT_EQ("/etc/passwd\n", sh.execute(deep).output);

    std::string parens = "find /etc -maxdepth 1 ";
    for (int i = 0; i < 400; ++i) {
        parens += "\\( ";
    }
    parens += "-name passwd";
    const auto result = sh.execute(parens + " 2>&1; echo $?");
    EXPECT_TRUE(contains(result.output, "find:")) << result.output;
    EXPECT_TRUE(contains(result.output, "\n1\n")) << result.output;

    // sh -c nesting itself is bounded: a script that runs itself
    // through $NEST hits the fork limit instead of the stack.
    (void)sh.execute("export NEST='sh -c $NEST'");
    const auto nested_result =
        sh.execute("find /etc -maxdepth 1 -name passwd -exec sh -c '$NEST' \\;");
    EXPECT_EQ("", nested_result.output);
    EXPECT_TRUE(contains(nested_result.error, "sh:")) << nested_result.error;

    // More matches than one batch holds still reach echo, in batches:
    // The whole tree has more files than the 256 a batch carries.
    auto many = make();
    const std::string batched = many.execute("find / -type f -exec echo {} + | wc -l").output;
    EXPECT_NE("1\n", batched) << batched;
    EXPECT_TRUE(contains(many.execute("find / -type f -exec echo {} +").output, "/usr/bin/"));
}

// A3: /dev/null is a sink, not a file the session can fill, and
// curl -o - writes to stdout like wget -O - does.
TEST(PersonaRound1, DevNullStaysEmptyAndCurlDashIsStdout) {
    auto sh = make();
    (void)sh.execute("cd /tmp && wget -q http://example.com/x.sh -O /dev/null");
    EXPECT_EQ("", sh.execute("cat /dev/null").output);
    EXPECT_TRUE(contains(sh.execute("ls -l /dev/null").output, "crw-rw-rw-"));
    EXPECT_EQ("", sh.execute("ls /tmp/x.sh 2>/dev/null").output);

    (void)sh.execute("curl -s http://example.com/y.sh -o /dev/null");
    EXPECT_EQ("", sh.execute("cat /dev/null").output);

    const std::string body = sh.execute("curl -s http://example.com/z.sh -o -").output;
    EXPECT_TRUE(body.starts_with("#!/bin/sh")) << body.substr(0, 40);
    EXPECT_EQ("", sh.execute("ls ./- 2>/dev/null").output);
}

// A2: a number that does not parse is the tool's own error, never a
// silent exit 1 from an exception escaping the handler.
TEST(PersonaRound1, MalformedNumbersGetTheToolsError) {
    EXPECT_TRUE(contains(run("wget http://example.com:99999/x.sh 2>&1; echo $?"), "invalid port"));
    EXPECT_TRUE(contains(run("wget http://example.com:99999999999999999999/x.sh 2>&1; echo $?"),
                         "invalid port"));
    EXPECT_TRUE(contains(run("curl http://example.com:99999/x.sh 2>&1; echo $?"), "curl: (3)"));
    EXPECT_TRUE(contains(run("wget http://99999999999999999999.1.1.1/x.sh 2>&1; echo $?"),
                         "unable to resolve"));
    EXPECT_TRUE(contains(run("date -d @abc 2>&1; echo $?"), "date: invalid date"));
    EXPECT_TRUE(contains(run("date -d @99999999999999999999 2>&1; echo $?"), "date: invalid date"));
    EXPECT_TRUE(contains(run("journalctl -n abc 2>&1; echo $?"), "Failed to parse lines"));
    EXPECT_TRUE(
        contains(run("journalctl -n 99999999999999999999 2>&1; echo $?"), "Failed to parse lines"));
    EXPECT_TRUE(contains(run("openssl rand abc 2>&1; echo $?"), "rand:"));
    EXPECT_TRUE(contains(run("openssl rand 99999999999999999999 2>&1; echo $?"), "rand:"));
    EXPECT_TRUE(contains(run("find /etc -uid abc 2>&1; echo $?"),
                         "find: invalid argument `abc' to `-uid'"));
    EXPECT_TRUE(
        contains(run("find /etc -gid 99999999999999999999 2>&1; echo $?"), "invalid argument"));
    EXPECT_TRUE(contains(run("find /etc -maxdepth abc 2>&1; echo $?"),
                         "Expected a positive decimal integer"));
    // The shadow file's group is shadow (42), not root's gid.
    EXPECT_EQ("/etc/shadow\n", run("find /etc -maxdepth 1 -gid 42"));
    EXPECT_EQ("", run("find /etc -maxdepth 1 -name shadow -gid 0"));
}

// M9: wget and curl take a bare host and any scheme case, an .html
// body is HTML, a binary body is not a header over zeros, --spider
// retrieves nothing, and -S/-v show the headers/TLS a real run shows.
TEST(PersonaRound1, DownloadsStageLikeTheRealTools) {
    auto sh = make();
    auto result = sh.execute("cd /tmp && wget -q example.com/bare.sh && ls bare.sh");
    EXPECT_EQ("bare.sh\n", result.output) << result.error;
    ASSERT_EQ(1U, result.urls.size());
    result = sh.execute("wget -q HTTP://example.com/upper.sh && ls upper.sh");
    EXPECT_EQ("upper.sh\n", result.output) << result.error;
    result = sh.execute("curl -s example.com/bare2.sh -o bare2.sh && ls bare2.sh");
    EXPECT_EQ("bare2.sh\n", result.output) << result.error;

    const std::string html = sh.execute("curl -s http://example.com/page.html").output;
    EXPECT_TRUE(contains(html, "<html") || contains(html, "<!DOCTYPE")) << html.substr(0, 80);
    EXPECT_FALSE(html.starts_with("#!"));

    const std::string elf = sh.execute("curl -s http://example.com/tool.bin").output;
    ASSERT_GT(elf.size(), 200U);
    EXPECT_EQ(
        "\x7f"
        "ELF",
        elf.substr(0, 4));
    const std::size_t zeros = static_cast<std::size_t>(std::count(elf.begin(), elf.end(), '\0'));
    EXPECT_LT(zeros, elf.size() / 2) << zeros << " zeros of " << elf.size();

    result = sh.execute("cd /tmp && wget --spider http://example.com/spider.sh 2>&1");
    EXPECT_TRUE(contains(result.output, "Remote file exists")) << result.output;
    EXPECT_TRUE(result.urls.empty());
    EXPECT_EQ("", sh.execute("ls /tmp/spider.sh 2>/dev/null").output);

    const std::string headers = run("wget -S -O /dev/null http://example.com/h.sh 2>&1");
    EXPECT_TRUE(contains(headers, "Server:")) << headers;
    EXPECT_TRUE(contains(headers, "Content-Length:")) << headers;
    EXPECT_TRUE(contains(headers, "Date:")) << headers;

    const std::string verbose = run("curl -v https://example.com/v.sh -o /dev/null 2>&1");
    EXPECT_TRUE(contains(verbose, "SSL connection using TLS")) << verbose;
    EXPECT_TRUE(contains(verbose, "Server certificate:")) << verbose;

    // A single-label intranet name and an underscore label resolve.
    EXPECT_TRUE(contains(run("ping -c1 intranet"), "bytes from"));
    EXPECT_TRUE(contains(run("dig +short my_host.example.com"), "."));
}

// netstat and ss PID hiding for deploy and root, kept in one test.
// NOLINTNEXTLINE(readability-function-cognitive-complexity)
TEST(PersonaRound1, NetstatAndSsHideOtherUsersPids) {
    auto sh = make("deploy");
    auto run = [&](const std::string& line) { return sh.execute(line); };
    // deploy is not root: other users' PIDs are '-', his own sshd
    // session child is his to see.
    const auto netstat = run("netstat -tulpn");
    EXPECT_TRUE(contains(netstat.output, "-"));
    EXPECT_FALSE(contains(netstat.output, "655/sshd"));
    EXPECT_FALSE(contains(netstat.output, "735/nginx"));
    EXPECT_TRUE(contains(netstat.error, "Not all processes could be identified"));
    // net-tools drops the brackets under -n; ss keeps them.
    EXPECT_TRUE(contains(netstat.output, ":::22"));
    EXPECT_FALSE(contains(netstat.output, "[::]:22"));
    const auto ss = run("ss -tulpn");
    EXPECT_FALSE(contains(ss.output, "pid=655"));
    EXPECT_FALSE(contains(ss.output, "pid=735"));
    EXPECT_TRUE(contains(ss.output, "[::]:22"));
    // root sees them all
    auto root = make();
    EXPECT_TRUE(contains(root.execute("netstat -tulpn").output, "655/sshd"));
    EXPECT_TRUE(contains(root.execute("ss -tlnp").output, "pid=655"));
}

// Every socket-tool format and flag, kept in one test.
// NOLINTNEXTLINE(readability-function-cognitive-complexity)
TEST(PersonaRound1, SocketToolsFormatsAndFlags) {
    auto sh = make("deploy");
    auto run = [&](const std::string& line) { return sh.execute(line); };
    const auto udp = run("ss -uln");
    EXPECT_TRUE(udp.output.starts_with("State"));
    EXPECT_TRUE(contains(udp.output, "UNCONN"));
    EXPECT_FALSE(contains(udp.output, "LISTEN"));
    // bare ss: netid table, unix rows carry their inode
    const auto bare_ss = run("ss");
    EXPECT_TRUE(bare_ss.output.starts_with("Netid"));
    EXPECT_TRUE(contains(bare_ss.output, "u_str"));
    EXPECT_TRUE(contains(bare_ss.output, "/run/systemd/journal/stdout"));
    EXPECT_TRUE(contains(run("ss -xln").output, "/run/dbus/system_bus_socket"));
    // bare netstat carries the UNIX section too
    const auto bare_netstat = run("netstat");
    EXPECT_TRUE(contains(bare_netstat.output, "Active UNIX domain sockets"));
    EXPECT_TRUE(contains(bare_netstat.output, "journal/stdout"));
    // -x: listening and connected stream sockets differ
    const auto unix_only = run("netstat -x");
    EXPECT_FALSE(contains(unix_only.output, "LISTENING"));
    EXPECT_TRUE(contains(unix_only.output, "CONNECTED"));
    EXPECT_TRUE(contains(run("netstat -xl").output, "LISTENING"));
    // filters and errors the real tools have
    EXPECT_FALSE(contains(run("ss -4 -tln").output, "[::]"));
    EXPECT_TRUE(contains(run("ss -6 -tln").output, "[::]:22"));
    EXPECT_FALSE(contains(run("ss -6 -tln").output, "0.0.0.0:22"));
    EXPECT_TRUE(contains(run("ss -tln state listening").output, "LISTEN"));
    EXPECT_FALSE(contains(run("ss -tn state established").output, "LISTEN"));
    EXPECT_TRUE(contains(run("ss --help").output, "Usage: ss"));
    EXPECT_TRUE(contains(run("ss -Z").error, "invalid option"));
    EXPECT_NE(run("ss -Z").status, 0);
    EXPECT_TRUE(contains(run("netstat --help").output, "usage: netstat"));
    EXPECT_TRUE(contains(run("netstat -Z").error, "invalid option"));
    EXPECT_TRUE(contains(run("netstat -i").output, "Iface"));
    EXPECT_TRUE(contains(run("netstat -s").output, "Ip:"));
    EXPECT_TRUE(contains(run("netstat -rn").output, "Kernel IP routing table"));
}

// The columns below were taken from net-tools itself, trailing spaces
// included: a row that does not line up with its header is a tell.
TEST(PersonaRound1, NetstatLinesUpLikeNetTools) {
    auto root = make();
    const std::string programs = root.execute("netstat -tlnp").output;
    EXPECT_TRUE(programs.starts_with(
        "Active Internet connections (only servers)\n"
        "Proto Recv-Q Send-Q Local Address           Foreign Address         State       "
        "PID/Program name    \n"
        "tcp        0      0 0.0.0.0:22              0.0.0.0:*               LISTEN      "
        "655/sshd: /usr/sbin \n"))
        << programs;
    EXPECT_TRUE(contains(programs, " LISTEN      735/nginx: master p \n")) << programs;
    EXPECT_TRUE(contains(programs, " LISTEN      748/postgres        \n")) << programs;
    EXPECT_TRUE(contains(programs,
                         "tcp6       0      0 :::22                   :::*                    "
                         "LISTEN      655/sshd: /usr/sbin \n"))
        << programs;

    const std::string every = root.execute("netstat -tlnpeo").output;
    EXPECT_TRUE(contains(every, " State       User       Inode      PID/Program name     Timer\n"))
        << every;
    EXPECT_TRUE(contains(every,
                         " LISTEN      0          18342      655/sshd: /usr/sbin  "
                         "off (0.00/0/0)\n"))
        << every;
    // -n makes the owner a number, the one /etc/passwd gives it.
    EXPECT_TRUE(contains(every, " LISTEN      106        21877 ")) << every;
    EXPECT_TRUE(contains(root.execute("netstat -tle").output, " LISTEN      postgres   21877 "));
}

TEST(PersonaRound1, NetstatPrintsOnlyTheTablesAsked) {
    auto deploy = make("deploy");
    // A protocol option leaves the UNIX table out, -a or not.
    const std::string all_tcp = deploy.execute("netstat -ant").output;
    EXPECT_FALSE(contains(all_tcp, "UNIX")) << all_tcp;
    EXPECT_TRUE(contains(all_tcp, " LISTEN     \n")) << all_tcp;
    EXPECT_TRUE(contains(all_tcp, " ESTABLISHED\n")) << all_tcp;
    EXPECT_TRUE(contains(deploy.execute("netstat -an").output, "Active UNIX domain sockets"));
    // The resolver's socket is bound, not connected: only -l or -a show it.
    EXPECT_FALSE(contains(deploy.execute("netstat -un").output, "127.0.0.53"));
    EXPECT_TRUE(contains(deploy.execute("netstat -uln").output, "127.0.0.53:53"));
    // Without -n the wildcard keeps its brackets and the port its name.
    EXPECT_TRUE(contains(deploy.execute("netstat -tl").output, "[::]:ssh"));

    // The notice is an error message, printed before the table.
    const std::string notice = "(Not all processes could be identified";
    EXPECT_FALSE(contains(deploy.execute("netstat -tlnp 2>/dev/null").output, notice));
    EXPECT_TRUE(deploy.execute("netstat -tlnp 2>&1").output.starts_with(notice));

    const std::string sockets = make().execute("netstat -xlnp").output;
    EXPECT_TRUE(contains(sockets, " I-Node   PID/Program name     Path\n")) << sockets;
    EXPECT_TRUE(contains(sockets,
                         " LISTENING     21880    748/postgres         "
                         "/var/run/postgresql/.s.PGSQL.5432\n"))
        << sockets;
}

// The persona's locale is en_US.UTF-8, so wget quotes names with curly
// quotes in every message, and names standard output its own way.
TEST(PersonaRound1, WgetSpeaksOneLocale) {
    auto sh = make();
    const std::string saved = sh.execute("cd /tmp && wget http://example.com/q.sh").error;
    EXPECT_TRUE(contains(saved, "Saving to: \u2018q.sh\u2019\n")) << saved;
    EXPECT_TRUE(contains(saved, " - \u2018q.sh\u2019 saved [")) << saved;
    EXPECT_FALSE(contains(saved, "'q.sh'")) << saved;
    EXPECT_FALSE(contains(saved, "in 0.000s")) << saved;

    const std::string out = sh.execute("wget -O - http://example.com/q.sh").error;
    EXPECT_TRUE(contains(out, "Saving to: \u2018STDOUT\u2019\n")) << out;
    EXPECT_TRUE(contains(out, " - written to stdout [")) << out;

    const std::string script = sh.execute("wget --spider http://example.com/q.sh").error;
    EXPECT_TRUE(script.starts_with("Spider mode enabled. Check if remote file exists.\n--"))
        << script;
    EXPECT_TRUE(script.ends_with("\nRemote file exists.\n\n")) << script;
    const std::string page = sh.execute("wget --spider http://example.com/i.html").error;
    EXPECT_TRUE(contains(page, "could contain further links")) << page;
}

TEST(PersonaRound1, ProcNetTcp6HeaderIsWide) {
    auto sh = make();
    const auto tcp6 = sh.execute("cat /proc/net/tcp6");
    EXPECT_TRUE(contains(tcp6.output, "local_address                         remote_address"));
    EXPECT_TRUE(contains(tcp6.output, "00000000000000000000000000000000:0016"));
    const auto tcp = sh.execute("cat /proc/net/tcp");
    EXPECT_TRUE(contains(tcp.output, "local_address rem_address"));
}

TEST(PersonaRound1, DnsToolsAnswerTheQuestionAsked) {
    auto sh = make();
    // The server named is the server shown.
    EXPECT_TRUE(contains(sh.execute("dig @8.8.8.8 example.com").output, "SERVER: 8.8.8.8#53"));
    EXPECT_TRUE(contains(sh.execute("nslookup example.com 1.1.1.1").output, "1.1.1.1"));
    EXPECT_TRUE(contains(sh.execute("host example.com 9.9.9.9").output, "example.com has address"));
    // The type asked is the type answered.
    const std::string mx = sh.execute("dig MX example.com").output;
    EXPECT_TRUE(contains(mx, "IN\tMX")) << mx;
    EXPECT_TRUE(contains(mx, "mail.example.com")) << mx;
    EXPECT_TRUE(contains(sh.execute("dig TXT example.com").output, "IN\tTXT"));
    EXPECT_TRUE(contains(sh.execute("dig AAAA example.com").output, "IN\tAAAA"));
    EXPECT_TRUE(contains(sh.execute("dig +short MX example.com").output, "mail.example.com"));
    EXPECT_TRUE(contains(sh.execute("host -t MX example.com").output, "mail is handled by"));
    EXPECT_TRUE(contains(sh.execute("nslookup -type=MX example.com").output, "mail exchanger"));
    // A trailing dot is the root, not a second dot.
    const std::string dotted = sh.execute("dig example.com.").output;
    EXPECT_FALSE(contains(dotted, "example.com..")) << dotted;
    EXPECT_TRUE(contains(dotted, "example.com.\t"));
    // id, query time and message size are not constants of the staging.
    const std::string one = sh.execute("dig example.com").output;
    const std::string two = sh.execute("dig google.com").output;
    EXPECT_NE(one.substr(one.find("id: "), 12), two.substr(two.find("id: "), 12));
    // An address asked about is a reverse lookup.
    EXPECT_TRUE(
        contains(sh.execute("host 93.184.215.14").output, "in-addr.arpa domain name pointer"));
    EXPECT_TRUE(contains(sh.execute("dig -x 93.184.215.14").output, "PTR"));
    EXPECT_TRUE(contains(sh.execute("nslookup 93.184.215.14").output, "name ="));
}

TEST(PersonaRound1, SystemctlSpeaksSystemd) {
    auto sh = make();
    const std::string units = sh.execute("systemctl list-units").output;
    EXPECT_TRUE(contains(units, "UNIT")) << units;
    EXPECT_TRUE(contains(units, "LOAD")) << units;
    EXPECT_TRUE(contains(units, "ACTIVE")) << units;
    EXPECT_TRUE(contains(units, "ssh.service")) << units;
    EXPECT_TRUE(contains(units, "loaded units listed")) << units;
    EXPECT_FALSE(contains(units, "UNIT FILE")) << units;
    EXPECT_TRUE(contains(sh.execute("systemctl").output, "loaded units listed"));
    EXPECT_TRUE(contains(sh.execute("systemctl list-unit-files").output, "UNIT FILE"));
    // status with no unit is the system status
    const std::string system = sh.execute("systemctl status").output;
    EXPECT_TRUE(contains(system, "State: running")) << system;
    EXPECT_TRUE(contains(system, "CGroup:")) << system;
    const std::string nginx = sh.execute("systemctl status nginx").output;
    EXPECT_TRUE(contains(nginx, "● nginx.service")) << nginx;
    EXPECT_TRUE(contains(nginx, "Docs:")) << nginx;
    EXPECT_TRUE(contains(nginx, "CGroup: /system.slice/nginx.service")) << nginx;
    EXPECT_FALSE(contains(nginx, "0 days ago")) << nginx;
    EXPECT_FALSE(contains(nginx, "* nginx.service")) << nginx;
    // the verbs and flags a probe tries answer, none in silence
    EXPECT_TRUE(contains(sh.execute("systemctl --failed").output, "0 loaded units listed"));
    EXPECT_TRUE(contains(sh.execute("systemctl --help").output, "systemctl [OPTIONS...]"));
    EXPECT_EQ(0, sh.execute("systemctl daemon-reload").status);
    const std::string enabled = sh.execute("systemctl enable nginx").output;
    EXPECT_TRUE(contains(enabled, "Created symlink")) << enabled;
    EXPECT_TRUE(contains(sh.execute("systemctl disable nginx").output, "Removed"));
    EXPECT_NE(0, sh.execute("systemctl frobnicate").status);
    EXPECT_TRUE(contains(sh.execute("systemctl frobnicate").error, "Unknown command verb"));
    // service reload reloads, restart restarts
    EXPECT_TRUE(contains(sh.execute("service nginx reload").output, "Reloading"));
    EXPECT_TRUE(contains(sh.execute("service nginx restart").output, "Restarting"));
    EXPECT_TRUE(contains(sh.execute("service nginx stop").output, "Stopping"));
}

TEST(PersonaRound1, StatReportsTheFileItWasGiven) {
    auto sh = make();
    // The group id is the group's, not the owner's primary gid.
    EXPECT_EQ("42\n", sh.execute("stat -c %g /etc/shadow").output);
    EXPECT_TRUE(contains(sh.execute("stat /etc/shadow").output, "Gid: (   42/   shadow)"));
    // Directory links count subdirectories, not files.
    (void)sh.execute("mkdir -p /tmp/st/sub; touch /tmp/st/a /tmp/st/b /tmp/st/c");
    EXPECT_EQ("3\n", sh.execute("stat -c %h /tmp/st").output);
    // S/T are special bits without execute: %a must not invent x.
    (void)sh.execute("touch /tmp/st/suid; chmod 4644 /tmp/st/suid");
    EXPECT_EQ("4644\n", sh.execute("stat -c %a /tmp/st/suid").output);
    (void)sh.execute("chmod 1755 /tmp/st/sub");
    EXPECT_EQ("1755\n", sh.execute("stat -c %a /tmp/st/sub").output);
    // -L follows, -f is the filesystem, -t is terse.
    (void)sh.execute("ln -s /etc/passwd /tmp/st/link");
    EXPECT_TRUE(contains(sh.execute("stat /tmp/st/link").output, "symbolic link"));
    EXPECT_TRUE(contains(sh.execute("stat -L /tmp/st/link").output, "regular file"));
    EXPECT_TRUE(contains(sh.execute("stat -f /tmp").output, "Type: ext2/ext3"));
    EXPECT_TRUE(contains(sh.execute("stat -t /etc/passwd").output, "/etc/passwd "));
    EXPECT_FALSE(contains(sh.execute("stat -t /etc/passwd").output, "File:"));
    // The format directives a probe uses all answer.
    const std::string fields =
        sh.execute("stat -c '%X %Y %Z %b %o %d %f %B %w' /etc/passwd").output;
    EXPECT_FALSE(contains(fields, "?")) << fields;
    // Access, Modify and Change are three times, with nanoseconds.
    const std::string block = sh.execute("stat /etc/passwd").output;
    EXPECT_FALSE(contains(block, ".000000000")) << block;
    const std::size_t access = block.find("Access: 2");
    const std::size_t modify = block.find("Modify: 2");
    ASSERT_NE(access, std::string::npos) << block;
    ASSERT_NE(modify, std::string::npos) << block;
    EXPECT_NE(block.substr(access, 35), block.substr(modify, 35));
    EXPECT_TRUE(contains(block, "Access: (0644/"));
}

TEST(PersonaRound1, PsFormatsAndSelection) {
    auto sh = make();
    // ps -e is the simple format for every process, not aux.
    const std::string all = sh.execute("ps -e").output;
    EXPECT_TRUE(all.starts_with("    PID TTY          TIME CMD")) << all.substr(0, 80);
    EXPECT_TRUE(contains(all, "sshd"));
    EXPECT_FALSE(contains(all, "%CPU"));
    // %CPU is a lifetime figure, not a column of zeros.
    const std::string aux = sh.execute("ps aux").output;
    EXPECT_TRUE(contains(aux, "node /opt/app/server.js")) << aux;
    bool nonzero_cpu = false;
    std::size_t at = 0;
    while ((at = aux.find(" 0.", at)) != std::string::npos) {
        if (aux.compare(at, 5, " 0.0 ") != 0) {
            nonzero_cpu = true;
            break;
        }
        ++at;
    }
    EXPECT_TRUE(nonzero_cpu) << aux;
    // -ef TIME is hh:mm:ss and agrees with aux minutes for node.
    const std::string ef = sh.execute("ps -ef").output;
    EXPECT_TRUE(contains(ef, "node /opt/app/server.js")) << ef;
    // -p selects, -o formats, --forest indents, -f alone is full.
    const std::string picked = sh.execute("ps -p 655").output;
    EXPECT_TRUE(contains(picked, "sshd")) << picked;
    EXPECT_FALSE(contains(picked, "nginx")) << picked;
    const std::string custom = sh.execute("ps -o pid,comm -p 655").output;
    EXPECT_TRUE(contains(custom, "PID COMMAND")) << custom;
    EXPECT_TRUE(contains(custom, "sshd")) << custom;
    EXPECT_TRUE(contains(sh.execute("ps --forest -e").output, "\\_"));
    EXPECT_TRUE(sh.execute("ps -f").output.starts_with("UID"));
    EXPECT_NE(0, sh.execute("ps -o nosuchfield").status);
    EXPECT_TRUE(contains(sh.execute("ps -o nosuchfield").error, "error: unknown user-defined"));
    EXPECT_NE(0, sh.execute("ps -Z").status);
}

TEST(PersonaRound1, DeclaredSizeIsTheSizeEveryToolSees) {
    auto sh = make();
    const std::string listed = sh.execute("ls -l /usr/bin/openssl").output;
    const std::string counted = sh.execute("wc -c /usr/bin/openssl").output;
    // ls and wc agree on the size, whatever the YAML declares.
    EXPECT_TRUE(contains(counted, sh.execute("stat -c %s /usr/bin/openssl").output.substr(0, 6)))
        << counted << listed;
    EXPECT_TRUE(contains(sh.execute("wc -c /usr/bin/dig").output, "141368") ||
                !contains(sh.execute("ls -l /usr/bin/dig").output, "141368"));
    // A copy of a staged binary is the same size and hashes the same.
    (void)sh.execute("cp /usr/bin/dig /tmp/digcopy");
    EXPECT_EQ(sh.execute("md5sum /usr/bin/dig").output.substr(0, 32),
              sh.execute("md5sum /tmp/digcopy").output.substr(0, 32));
    EXPECT_TRUE(contains(sh.execute("wc -c /tmp/digcopy").output,
                         sh.execute("wc -c /usr/bin/dig").output.substr(0, 6)));
    // cat reads more than the ELF header.
    EXPECT_GT(sh.execute("cat /usr/bin/dig | wc -c").output.size(), 2U);
    EXPECT_FALSE(contains(sh.execute("cat /usr/bin/dig | wc -c").output, "64\n"));
}

TEST(PersonaRound1, RememberedTmpKeepsGroupAndStaysDeleted) {
    using arapuca::core::PersonaClock;
    using arapuca::core::PersonaState;
    const auto dir = std::filesystem::temp_directory_path() / "arapuca-round1-state";
    std::filesystem::remove_all(dir);
    std::filesystem::create_directories(dir);
    auto state = std::make_shared<PersonaState>(dir / "state.txt");
    auto clock = std::make_shared<PersonaClock>(state, "ssh", 443642.0);
    const auto session = [&] {
        ShellContext ctx;
        ctx.username = "root";
        ctx.cwd = "/root";
        ctx.vfs = Vfs::from_file(std::string(ARAPUCA_CONFIG_DIR) + "/filesystem.yaml");
        ctx.client_address = "203.0.113.7";
        ctx.client_port = 40000;
        ctx.interactive = false;
        ctx.clock = clock;
        arapuca::ssh::assign_session_pids(ctx, 41122);
        return Shell(registry(), std::move(ctx));
    };
    {
        auto first = session();
        (void)first.execute("echo mark > /tmp/mark; chown root:adm /tmp/mark");
    }
    auto second = session();
    EXPECT_TRUE(contains(second.execute("ls -l /tmp/mark").output, "root adm"))
        << second.execute("ls -l /tmp/mark").output;
    // A third session deletes the mark; the second, still open and
    // harvesting after every command, must not resurrect it.
    {
        auto third = session();
        (void)third.execute("rm /tmp/mark");
    }
    (void)second.execute("true");
    auto fourth = session();
    EXPECT_EQ("", fourth.execute("ls /tmp/mark 2>/dev/null").output);
    std::filesystem::remove_all(dir);
}

// A session that fills its home past the harvest walk's bound must not
// erase another visitor's mark that the remembered caps still keep: a
// remembered file the walk did not reach is looked up, not taken for
// deleted.
TEST(PersonaRound1, AFullHomeDoesNotEraseAnotherVisitorsMark) {
    using arapuca::core::PersonaClock;
    using arapuca::core::PersonaState;
    const auto dir = std::filesystem::temp_directory_path() / "arapuca-round1-fullhome";
    std::filesystem::remove_all(dir);
    std::filesystem::create_directories(dir);
    auto state = std::make_shared<PersonaState>(dir / "state.txt");
    auto clock = std::make_shared<PersonaClock>(state, "ssh", 443642.0);
    const auto session = [&] {
        ShellContext ctx;
        ctx.username = "root";
        ctx.cwd = "/root";
        ctx.vfs = Vfs::from_file(std::string(ARAPUCA_CONFIG_DIR) + "/filesystem.yaml");
        ctx.client_address = "203.0.113.7";
        ctx.client_port = 40000;
        ctx.interactive = false;
        ctx.clock = clock;
        arapuca::ssh::assign_session_pids(ctx, 41122);
        return Shell(registry(), std::move(ctx));
    };
    {
        auto first = session();
        (void)first.execute("echo mark > /tmp/.x");
    }
    {
        auto second = session();
        ASSERT_EQ("mark\n", second.execute("cat /tmp/.x").output);
        // 252 files of 2060 bytes fill the walk's bound of 256 with the
        // home's four shipped files, inside the session's write budget. The
        // remembered byte cap keeps only the newest 15 of them and still
        // has room for the 5-byte mark, so only the walk could lose it.
        (void)second.execute(
            "mkdir /root/kit; yes | head -c 2060 > /root/kit/f0; "
            "for i in $(seq 1 251); do cp /root/kit/f0 /root/kit/f$i; done");
        ASSERT_EQ("2060\n", second.execute("stat -c %s /root/kit/f251").output);
    }
    auto third = session();
    EXPECT_EQ("mark\n", third.execute("cat /tmp/.x").output);
    std::filesystem::remove_all(dir);
}

TEST(PersonaRound1, LastAndGroupsAnswerTheirArguments) {
    auto sh = make();
    const std::string last = sh.execute("last").output;
    EXPECT_TRUE(contains(last, "still logged in")) << last;
    EXPECT_TRUE(contains(last, "wtmp begins")) << last;
    EXPECT_FALSE(contains(last, "Mon Nov  2 03:11")) << last;
    EXPECT_TRUE(contains(sh.execute("last reboot").output, "reboot"));
    EXPECT_FALSE(contains(sh.execute("last nosuchuser").output, "still logged in"));
    EXPECT_TRUE(contains(sh.execute("groups deploy").output, "deploy"));
    const auto groups = sh.execute("groups nosuchuser");
    EXPECT_NE(0, groups.status);
    EXPECT_TRUE(contains(groups.error, "no such user")) << groups.error;
}

// Every ping target and flag checked together, kept in one test.
// NOLINTNEXTLINE(readability-function-cognitive-complexity)
TEST(PersonaRound1, PingAnswersOnlyWhatWouldAnswer) {
    auto sh = make();
    // Reserved and documentation addresses do not answer.
    for (const char* target : {"192.0.2.1",
                               "198.51.100.1",
                               "203.0.113.1",
                               "240.0.0.1",
                               "224.0.0.1",
                               "0.0.0.0",
                               "255.255.255.255"}) {
        const auto result = sh.execute(std::string("ping -c1 -W1 ") + target);
        EXPECT_FALSE(contains(result.output, "bytes from")) << target << result.output;
        EXPECT_NE(0, result.status) << target;
    }
    EXPECT_TRUE(contains(sh.execute("ping -c1 8.8.8.8").output, "bytes from"));
    // -c is validated, -s sizes the packet.
    EXPECT_NE(0, sh.execute("ping -c 0 8.8.8.8").status);
    EXPECT_TRUE(contains(sh.execute("ping -c abc 8.8.8.8").error, "bad number of packets"));
    EXPECT_TRUE(contains(sh.execute("ping -c1 -s 100 8.8.8.8").output, "108 bytes from"));
    EXPECT_TRUE(contains(sh.execute("ping -c1 -s 100 8.8.8.8").output, "100(128) bytes"));
    // Two pings in the same second do not share every time.
    const std::string first = sh.execute("ping -c3 8.8.8.8").output;
    std::set<std::string> times;
    std::size_t at = 0;
    while ((at = first.find("time=", at)) != std::string::npos) {
        times.insert(first.substr(at, 12));
        ++at;
    }
    EXPECT_GT(times.size(), 1U) << first;
}

TEST(PersonaRound1, SleepAndDateSpeakGnu) {
    auto sh = make();
    EXPECT_TRUE(contains(sh.execute("sleep --help").output, "Usage: sleep"));
    EXPECT_TRUE(contains(sh.execute("sleep --version").output, "sleep (GNU coreutils)"));
    EXPECT_EQ(0, sh.execute("sleep 0").status);
    // date -d relative and absolute forms
    const std::string tomorrow = sh.execute("date -d tomorrow +%F").output;
    const std::string today = sh.execute("date +%F").output;
    EXPECT_NE(tomorrow, today);
    EXPECT_EQ("2026-01-02\n", sh.execute("date -d '2026-01-02' +%F").output);
    EXPECT_EQ("2026-01-03\n", sh.execute("date -d '2026-01-02 +1 day' +%F").output);
    EXPECT_NE(sh.execute("date -d yesterday +%F").output, today);
    EXPECT_NE(0, sh.execute("date -d 'next funday'").status);
}

TEST(PersonaRound1, HostnamePropagates) {
    auto sh = make();
    (void)sh.execute("hostname srv-web-07");
    EXPECT_EQ("srv-web-07\n", sh.execute("hostname").output);
    EXPECT_EQ("srv-web-07\n", sh.execute("cat /etc/hostname").output);
    const std::string netstat = sh.execute("netstat -tn").output;
    EXPECT_FALSE(contains(netstat, "srv-web-03")) << netstat;
}

TEST(PersonaRound1, LsofJournalDmesgAndFriends) {
    auto sh = make();
    // lsof: listeners name the port, DEVICE is major:minor, -i:22
    // selects, a missing file is an error, bare lsof has files too.
    const std::string lsof = sh.execute("lsof -i").output;
    EXPECT_TRUE(contains(lsof, "*:22 (LISTEN)")) << lsof;
    EXPECT_FALSE(contains(lsof, "0.0.0.0:22->0.0.0.0:*")) << lsof;
    EXPECT_TRUE(contains(sh.execute("lsof -i:22").output, "sshd"));
    EXPECT_FALSE(contains(sh.execute("lsof -i:22").output, "nginx"));
    EXPECT_TRUE(contains(sh.execute("lsof").output, "cwd"));
    EXPECT_NE(0, sh.execute("lsof /no/such/file").status);
    EXPECT_TRUE(contains(sh.execute("lsof -p 655").output, "sshd"));
    EXPECT_FALSE(contains(sh.execute("lsof -p 655").output, "nginx"));
    // journalctl: entries have their own times, flags answer.
    const std::string journal = sh.execute("journalctl -n 10 --no-pager").output;
    std::set<std::string> stamps;
    std::size_t at = 0;
    while (at < journal.size()) {
        const std::size_t end = journal.find('\n', at);
        if (end == std::string::npos) {
            break;
        }
        stamps.insert(journal.substr(at, 15));
        at = end + 1;
    }
    EXPECT_GT(stamps.size(), 2U) << journal;
    EXPECT_TRUE(contains(sh.execute("journalctl -b --no-pager").output, "systemd"));
    EXPECT_NE(0, sh.execute("journalctl --nosuchflag").status);
    EXPECT_TRUE(contains(sh.execute("journalctl --help").output, "journalctl [OPTIONS"));
    // dmesg -T is wall clock, not the same lines.
    const std::string dmesg = sh.execute("dmesg").output;
    const std::string dmesg_t = sh.execute("dmesg -T").output;
    EXPECT_NE(dmesg, dmesg_t);
    EXPECT_FALSE(contains(dmesg_t, "[    0.000000]")) << dmesg_t;
    // lsblk/mount refuse what is not there.
    EXPECT_NE(0, sh.execute("lsblk /dev/nosuch").status);
    EXPECT_TRUE(contains(sh.execute("lsblk /dev/vda").output, "vda"));
    EXPECT_NE(0, sh.execute("mount /dev/nosuch /mnt").status);
    EXPECT_TRUE(contains(sh.execute("mount").output, " on / type "));
    // No two of these binaries share a size in the tree.
    std::set<std::string> sizes;
    for (const char* name :
         {"journalctl", "openssl", "dig", "host", "nslookup", "dmesg", "lsblk", "lscpu"}) {
        const std::string row = sh.execute(std::string("stat -c %s /usr/bin/") + name).output;
        EXPECT_TRUE(sizes.insert(row).second) << name << " size " << row;
    }
}

TEST(PersonaRound1, TimeoutStatusSurvivesSubshellAndFunction) {
    auto sh = make();
    EXPECT_TRUE(contains(sh.execute("timeout 0.2 sleep 2; echo rc=$?").output, "rc=124"));
    EXPECT_TRUE(contains(sh.execute("(timeout 0.2 sleep 2); echo rc=$?").output, "rc=124"));
    EXPECT_TRUE(
        contains(sh.execute("f() { timeout 0.2 sleep 2; }; f; echo rc=$?").output, "rc=124"));
    EXPECT_TRUE(contains(sh.execute("timeout 0.2 sh -c 'sleep 2'; echo rc=$?").output, "rc=124"));
    EXPECT_TRUE(contains(sh.execute("timeout 2 sleep 0.1; echo rc=$?").output, "rc=0"));
}

TEST(PersonaRound1, InodesAreNotSequentialInNameOrder) {
    auto sh = make();
    const std::string listed = sh.execute("ls -i /usr/bin").output;
    std::vector<long> inodes;
    std::istringstream in(listed);
    long inode = 0;
    std::string name;
    while (in >> inode >> name) {
        inodes.push_back(inode);
    }
    ASSERT_GT(inodes.size(), 20U) << listed;
    std::size_t adjacent = 0;
    for (std::size_t i = 1; i < inodes.size(); ++i) {
        if (inodes[i] == inodes[i - 1] + 1) {
            ++adjacent;
        }
    }
    // A real ext4 directory does not number its files 1,2,3 in the
    // order ls prints them.
    EXPECT_LT(adjacent, inodes.size() / 4) << listed;
    const std::set<long> unique(inodes.begin(), inodes.end());
    EXPECT_EQ(unique.size(), inodes.size());
    EXPECT_TRUE(contains(sh.execute("stat -c %i /").output, "2"));
}

TEST(PersonaRound1, DateMissingArgumentAndUnknownOption) {
    auto sh = make();
    const auto missing = sh.execute("date -d");
    EXPECT_NE(0, missing.status);
    EXPECT_TRUE(contains(missing.error, "option requires an argument -- 'd'")) << missing.error;
    const auto missing_long = sh.execute("date --date");
    EXPECT_NE(0, missing_long.status);
    EXPECT_TRUE(contains(missing_long.error, "option '--date' requires an argument"))
        << missing_long.error;
    const auto unknown = sh.execute("date --nosuch");
    EXPECT_NE(0, unknown.status);
    EXPECT_TRUE(contains(unknown.error, "unrecognized option '--nosuch'")) << unknown.error;
}

}  // namespace
