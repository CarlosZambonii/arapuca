// Text and file commands against the real tools' output: GNU coreutils,
// grep and findutils for the SSH host, BusyBox for the Telnet device.
#include <arapuca/ssh/shell.hpp>
#include <arapuca/ssh/shell_text.hpp>

#include <gtest/gtest.h>

#include <string>

namespace {

using arapuca::ssh::CommandRegistry;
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

std::string run(Shell& sh, const std::string& line) {
    return sh.execute(line).output;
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

}  // namespace
