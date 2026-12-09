// Text and file commands against the real tools' output: GNU coreutils,
// grep and findutils for the SSH host, BusyBox for the Telnet device.
#include <arapuca/ssh/shell.hpp>
#include <arapuca/ssh/shell_text.hpp>
#include <arapuca/telnet/busybox.hpp>
#include <arapuca/telnet/device.hpp>

#include <gtest/gtest.h>

#include <chrono>
#include <sstream>
#include <string>

namespace {

using arapuca::ssh::CommandRegistry;
using arapuca::ssh::Persona;
using arapuca::ssh::Shell;
using arapuca::ssh::ShellContext;
using arapuca::ssh::Vfs;

Shell shell() {
    static const CommandRegistry kRegistry = CommandRegistry::standard();
    ShellContext ctx;
    ctx.username = "root";
    ctx.cwd = "/root";
    ctx.vfs = Vfs::from_file(std::string(ARAPUCA_CONFIG_DIR) + "/filesystem.yaml");
    return {kRegistry, std::move(ctx)};
}

Shell device() {
    static const CommandRegistry kRegistry = arapuca::telnet::busybox_registry();
    ShellContext ctx;
    ctx.persona = Persona::Busybox;
    ctx.cwd = "/";
    ctx.vfs = Vfs::from_file(std::string(ARAPUCA_CONFIG_DIR) + "/telnet_filesystem.yaml");
    arapuca::telnet::start_device_session(ctx);
    return {kRegistry, std::move(ctx)};
}

std::string run(Shell& sh, const std::string& line) {
    return sh.execute(line).output;
}

/// Standard output then standard error, as a terminal shows them.
std::string both(Shell& sh, const std::string& line) {
    const auto result = sh.execute(line);
    return result.output + result.error;
}

TEST(TextCommands, HeadWithANegativeCountKeepsAllButTheLast) {
    Shell sh = shell();
    EXPECT_EQ(run(sh, "printf '1\\n2\\n3\\n4\\n' | head -n -1"), "1\n2\n3\n");
    EXPECT_EQ(run(sh, "printf '1\\n2\\n' | head -n -5"), "");
    EXPECT_EQ(run(sh, "printf 'abcdef' | head -c -2"), "abcd");
}

TEST(TextCommands, TailFromAByte) {
    Shell sh = shell();
    EXPECT_EQ(run(sh, "printf 'abcdef' | tail -c +3"), "cdef");
    EXPECT_EQ(run(sh, "printf 'abc' | tail -c +9"), "");
}

TEST(TextCommands, HeadQuietAndVerboseHeaders) {
    Shell sh = shell();
    run(sh, "echo a > /tmp/x; echo b > /tmp/y");
    EXPECT_EQ(run(sh, "head -q /tmp/x /tmp/y"), "a\nb\n");
    EXPECT_EQ(run(sh, "head -v /tmp/x"), "==> /tmp/x <==\na\n");
    EXPECT_EQ(run(sh, "echo s | tail -v"), "==> standard input <==\ns\n");
}

TEST(TextCommands, VersionOrderIsGnus) {
    using arapuca::ssh::version_compare;
    EXPECT_LT(version_compare("a9", "a10"), 0);
    EXPECT_LT(version_compare("1.2.9", "1.2.10"), 0);
    EXPECT_LT(version_compare("1.0~rc1", "1.0"), 0);
    EXPECT_LT(version_compare("foo-1.2.tar.gz", "foo-1.10.tar.gz"), 0);
    EXPECT_LT(version_compare(".hidden", "a"), 0);
    EXPECT_EQ(version_compare("x1", "x1"), 0);
}

TEST(TextCommands, LsSortsByVersionAndByExtension) {
    Shell sh = shell();
    run(sh, "mkdir /tmp/v; cd /tmp/v; touch a10 a9 a1 b.txt c.c a.txt d");
    // The suffix is weighed last: a.txt compares as "a", before a1.
    EXPECT_EQ(run(sh, "ls -1v /tmp/v"), "a.txt\na1\na9\na10\nb.txt\nc.c\nd\n");
    // No extension first, then by extension, then by name.
    EXPECT_EQ(run(sh, "ls -1X /tmp/v"), "a1\na10\na9\nd\nc.c\na.txt\nb.txt\n");
}

TEST(TextCommands, SortModes) {
    Shell sh = shell();
    EXPECT_EQ(run(sh, "printf '1e3\\n20\\n3\\n' | sort -g"), "3\n20\n1e3\n");
    // -n reads only a leading number: 1e3 is 1.
    EXPECT_EQ(run(sh, "printf '20\\n1e3\\n3\\n' | sort -n"), "1e3\n3\n20\n");
    EXPECT_EQ(run(sh, "printf '1M\\n2K\\n512\\n1K\\n' | sort -h"), "512\n1K\n2K\n1M\n");
    EXPECT_EQ(run(sh, "printf 'mar\\nJAN\\nxyz\\nFeb\\n' | sort -M"), "xyz\nJAN\nFeb\nmar\n");
    EXPECT_EQ(run(sh, "printf 'v1.10\\nv1.9\\nv1.2\\n' | sort -V"), "v1.2\nv1.9\nv1.10\n");
}

TEST(TextCommands, UniqWritesItsSecondOperand) {
    Shell sh = shell();
    run(sh, "printf 'a\\na\\nb\\n' > /tmp/in");
    EXPECT_EQ(run(sh, "uniq /tmp/in /tmp/out"), "");
    EXPECT_EQ(run(sh, "cat /tmp/out"), "a\nb\n");
    const auto extra = sh.execute("uniq /tmp/in /tmp/out /tmp/z");
    EXPECT_EQ(extra.status, 1);
    EXPECT_EQ(extra.output + extra.error,
              "uniq: extra operand '/tmp/z'\nTry 'uniq --help' for more information.\n");
}

TEST(TextCommands, GrepIncludeAndExcludeFilter) {
    Shell sh = shell();
    run(sh,
        "mkdir -p /tmp/g/skip; echo hit > /tmp/g/a.c; echo hit > /tmp/g/b.h; "
        "echo hit > /tmp/g/skip/c.c");
    EXPECT_EQ(run(sh, "grep -rl hit /tmp/g --include='*.c' --exclude-dir=skip"), "/tmp/g/a.c\n");
    EXPECT_EQ(run(sh, "grep -rl hit /tmp/g --exclude '*.c'"), "/tmp/g/b.h\n");
    EXPECT_EQ(run(sh, "grep -l hit /tmp/g/a.c /tmp/g/b.h --include=*.h"), "/tmp/g/b.h\n");
}

TEST(DeviceFileCommands, FindAgeFollowsTheClock) {
    using namespace std::chrono;
    Shell sh = device();
    // /bin/busybox dates from 15 November 2018, read on the camera's clock.
    const auto now = floor<seconds>(system_clock::now() + arapuca::telnet::kDeviceZoneOffset);
    const auto age = duration_cast<days>(now - sys_days{year{2018} / November / 15}).count();
    EXPECT_EQ(run(sh, "find /bin/busybox -mtime " + std::to_string(age)), "/bin/busybox\n");
    EXPECT_EQ(run(sh, "find /bin/busybox -mtime " + std::to_string(age - 2)), "");
}

TEST(DeviceFileCommands, FindLinksAgreesWithLs) {
    Shell sh = device();
    // /mnt holds custom, mtd and web: 2 + 3 links, as ls -ld shows.
    std::istringstream ls(run(sh, "ls -ld /mnt"));
    std::string mode;
    std::string links;
    ls >> mode >> links;
    EXPECT_EQ(links, "5");
    EXPECT_EQ(run(sh, "find /mnt -maxdepth 0 -links 5"), "/mnt\n");
}

// Settled, not changed: the walk stops where the tree's own resolution
// stops, after 40 links, with the kernel's ELOOP message.
TEST(DeviceFileCommands, ALinkLoopEndsAsTheKernelEndsIt) {
    Shell sh = device();
    run(sh, "mkdir /var/l; ln -s /var/l /var/l/x");
    const auto find = sh.execute("find /var/l -follow");
    EXPECT_EQ(find.status, 1);
    EXPECT_NE((find.output + find.error).find("Too many levels of symbolic links"),
              std::string::npos)
        << find.output;
    const auto du = sh.execute("du -L /var/l");
    EXPECT_EQ(du.status, 1);
    EXPECT_NE((du.output + du.error).find("Too many levels of symbolic links"), std::string::npos)
        << du.output;
}

TEST(DeviceFileCommands, DfBlockSizeTakesASuffix) {
    Shell sh = device();
    EXPECT_EQ(run(sh, "df -B 1M /"), run(sh, "df -B 1048576 /"));
    EXPECT_EQ(both(sh, "df -B x /; echo $?"), "df: invalid number 'x'\n1\n");
}

TEST(DeviceFileCommands, DateWritesALongFormat) {
    Shell sh = device();
    std::string format;
    for (int i = 0; i < 300; ++i) {
        format += "%%";
    }
    // 600 percent signs, past the 512 bytes date used to stop at.
    EXPECT_EQ(run(sh, "date +" + format + format), std::string(600, '%') + "\n");
}

}  // namespace
