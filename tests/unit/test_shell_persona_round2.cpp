// Persona round 2: the second review's shell findings. Each test names
// the finding it pins, so a regression says which probe would catch it.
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

bool contains(const std::string& text, const std::string& piece) {
    return text.find(piece) != std::string::npos;
}

// A1: the write gate reads mode, owner, group and the sticky bit, not
// an allowlist of directories. deploy owns /opt/app and writes there;
// a 444 file of its own refuses a write; another user's file in the
// sticky /tmp cannot be removed or renamed over.
TEST(PersonaRound2, WriteGateReadsModeOwnerAndSticky) {
    auto sh = make("deploy");
    auto result = sh.execute("echo hi > /opt/app/new.txt && cat /opt/app/new.txt");
    EXPECT_EQ("hi\n", result.output) << result.error;
    EXPECT_TRUE(contains(sh.execute("ls -l /opt/app/new.txt").output, "deploy deploy"));

    result = sh.execute("echo x > /tmp/ro.txt && chmod 444 /tmp/ro.txt && echo y > /tmp/ro.txt");
    EXPECT_TRUE(contains(result.error, "Permission denied")) << result.error;
    EXPECT_EQ("x\n", sh.execute("cat /tmp/ro.txt").output);
    // Removing it is the directory's business, and /tmp is writable.
    EXPECT_EQ(0, sh.execute("rm /tmp/ro.txt").status);
    EXPECT_EQ("", sh.execute("ls /tmp/ro.txt 2>/dev/null").output);

    // A file another user left in /tmp: sticky keeps it.
    auto root = make();
    (void)root.execute("echo secret > /tmp/rootfile");
    // The same tree, handed to deploy: root's file is not deploy's to take.
    ShellContext ctx = root.context();
    ctx.username = "deploy";
    ctx.cwd = "/home/deploy";
    Shell deploy{registry(), std::move(ctx)};
    result = deploy.execute("rm /tmp/rootfile");
    EXPECT_NE(0, result.status);
    EXPECT_TRUE(contains(result.error, "Operation not permitted")) << result.error;
    EXPECT_EQ("secret\n", deploy.execute("cat /tmp/rootfile").output);
    result = deploy.execute("echo mine > /tmp/mine && mv /tmp/mine /tmp/rootfile");
    EXPECT_NE(0, result.status);
    EXPECT_EQ("secret\n", deploy.execute("cat /tmp/rootfile").output);
    result = deploy.execute("echo z > /tmp/rootfile");
    EXPECT_TRUE(contains(result.error, "Permission denied")) << result.error;

    // Group write counts, and a directory without x keeps its files.
    result = deploy.execute("mkdir /tmp/grp && chmod 2775 /tmp/grp && echo a > /tmp/grp/f");
    EXPECT_EQ(0, result.status) << result.error;
    result = deploy.execute("cat /home/mdias/.ssh/authorized_keys");
    EXPECT_TRUE(contains(result.error, "Permission denied")) << result.error;
    result = deploy.execute("echo x > /etc/evil");
    EXPECT_TRUE(contains(result.error, "Permission denied")) << result.error;
    result = deploy.execute("echo x > /usr/bin/evil");
    EXPECT_TRUE(contains(result.error, "Permission denied")) << result.error;
    // Root still writes a 444 file, as root does.
    EXPECT_EQ(
        0, root.execute("echo a > /tmp/r444 && chmod 444 /tmp/r444 && echo b > /tmp/r444").status);
    EXPECT_EQ("b\n", root.execute("cat /tmp/r444").output);
}

}  // namespace

// -printf formats, -fprint writes through the write gate, and the time
// and regex predicates read the node instead of answering true.
TEST(PersonaRound2, FindPrintfFprintTimeAndRegex) {
    auto deploy = make("deploy");
    deploy.execute("mkdir -p /tmp/fd; echo hello > /tmp/fd/a.txt; echo x > /tmp/fd/b.log");
    auto result = deploy.execute("find /tmp/fd -name a.txt -printf '%p %f %s %m %u\\n'");
    EXPECT_EQ("/tmp/fd/a.txt a.txt 6 644 deploy\n", result.output);
    result = deploy.execute("find /tmp/fd -type f -printf '%f\\n' | sort");
    EXPECT_EQ("a.txt\nb.log\n", result.output);
    result = deploy.execute("find /tmp/fd -name a.txt -fprint /tmp/list.txt; cat /tmp/list.txt");
    EXPECT_EQ("/tmp/fd/a.txt\n", result.output);
    result = deploy.execute(
        "find /tmp/fd -name a.txt -fprintf /tmp/list2.txt '%f:%s\\n'; "
        "cat /tmp/list2.txt");
    EXPECT_EQ("a.txt:6\n", result.output);
    result = deploy.execute("find /tmp/fd -name a.txt -fprint /etc/list.txt; echo $?");
    EXPECT_TRUE(contains(result.error, "Permission denied")) << result.error;
    EXPECT_TRUE(contains(result.output, "1\n")) << result.output;
    result = deploy.execute("find /tmp/fd -name a.txt -fls /tmp/fls.txt; cat /tmp/fls.txt");
    EXPECT_TRUE(contains(result.output, "/tmp/fd/a.txt")) << result.output;
    // A file made now is not a day old, and is under a minute old.
    result = deploy.execute("find /tmp/fd -name a.txt -mtime +0 -print; echo end");
    EXPECT_EQ("end\n", result.output);
    result = deploy.execute("find /tmp/fd -name a.txt -mtime -1 -print");
    EXPECT_EQ("/tmp/fd/a.txt\n", result.output);
    result = deploy.execute("find /tmp/fd -name a.txt -mmin -5 -print");
    EXPECT_EQ("/tmp/fd/a.txt\n", result.output);
    result = deploy.execute("find /tmp/fd -name a.txt -mmin +5 -print; echo end");
    EXPECT_EQ("end\n", result.output);
    // An old staged file is old by every clock find asks about.
    result = deploy.execute("find /etc -maxdepth 1 -name passwd -mtime +30 -print");
    EXPECT_EQ("/etc/passwd\n", result.output);
    result = deploy.execute("find /etc -maxdepth 1 -name passwd -atime +30 -print");
    EXPECT_EQ("/etc/passwd\n", result.output);
    result = deploy.execute("find /etc -maxdepth 1 -name passwd -ctime +30 -print");
    EXPECT_EQ("/etc/passwd\n", result.output);
    // -newer compares against the reference file's mtime.
    result = deploy.execute("find /tmp/fd -name a.txt -newer /etc/passwd -print");
    EXPECT_EQ("/tmp/fd/a.txt\n", result.output);
    result = deploy.execute(
        "find /etc -maxdepth 1 -name passwd -newer /tmp/fd/a.txt -print; "
        "echo end");
    EXPECT_EQ("end\n", result.output);
    // -regex matches the whole path, for real.
    result = deploy.execute("find /tmp/fd -regex '.*\\.txt' -print");
    EXPECT_EQ("/tmp/fd/a.txt\n", result.output);
    result = deploy.execute("find /tmp/fd -regex '.*\\.zzz' -print; echo end");
    EXPECT_EQ("end\n", result.output);
    result = deploy.execute("find /tmp/fd -iregex '.*A\\.TXT' -print");
    EXPECT_EQ("/tmp/fd/a.txt\n", result.output);
}

// The comma operator, -quit, -lname, -samefile, -inum, an unknown
// -user, a slash after a file, -size on a directory, -ls link counts
// and -exec printf with numeric conversions.
TEST(PersonaRound2, FindOperatorsAndEdges) {
    auto deploy = make("deploy");
    deploy.execute("mkdir -p /tmp/fd/sub; echo hello > /tmp/fd/a.txt; ln -s a.txt /tmp/fd/link");
    auto result = deploy.execute("find /tmp/fd -name a.txt -print , -name b.log -print; echo end");
    EXPECT_EQ("/tmp/fd/a.txt\nend\n", result.output);
    result = deploy.execute("find /tmp/fd -type f -print -quit | wc -l");
    EXPECT_EQ("1\n", result.output);
    result = deploy.execute("find /tmp/fd -lname 'a.*' -print");
    EXPECT_EQ("/tmp/fd/link\n", result.output);
    result = deploy.execute("find /tmp/fd -samefile /tmp/fd/a.txt -print");
    EXPECT_EQ("/tmp/fd/a.txt\n", result.output);
    result = deploy.execute("stat -c %i /tmp/fd/a.txt");
    const std::string inode = result.output.substr(0, result.output.find('\n'));
    result = deploy.execute("find /tmp/fd -inum " + inode + " -print");
    EXPECT_EQ("/tmp/fd/a.txt\n", result.output);
    result = deploy.execute("find /tmp/fd -user nosuchuser99 -print; echo $?");
    EXPECT_TRUE(contains(result.error, "not the name of a known user")) << result.error;
    EXPECT_TRUE(contains(result.output, "1\n")) << result.output;
    result = deploy.execute("find /etc/passwd/ -print; echo $?");
    EXPECT_TRUE(contains(result.error, "Not a directory")) << result.error;
    EXPECT_TRUE(contains(result.output, "1\n")) << result.output;
    // A directory's size is its 4096 entry, not "matches everything".
    result = deploy.execute("find /tmp -maxdepth 1 -name fd -size +100k -print; echo end");
    EXPECT_EQ("end\n", result.output);
    result = deploy.execute("find /tmp -maxdepth 1 -name fd -size -100k -print");
    EXPECT_EQ("/tmp/fd\n", result.output);
    // -ls shows a directory's real link count (2 + subdirectories).
    result = deploy.execute("find /tmp -maxdepth 1 -name fd -ls");
    EXPECT_TRUE(contains(result.output, " 3 deploy")) << result.output;
    result = deploy.execute("find /tmp/fd -name a.txt -exec printf '%d %s\\n' 42 {} \\;");
    EXPECT_EQ("42 /tmp/fd/a.txt\n", result.output);
    // -newermt takes a date.
    result = deploy.execute("find /tmp/fd -name a.txt -newermt '2020-01-01' -print");
    EXPECT_EQ("/tmp/fd/a.txt\n", result.output);
    result = deploy.execute("find /tmp/fd -name a.txt -newermt '2999-01-01' -print; echo end");
    EXPECT_EQ("end\n", result.output);
}
