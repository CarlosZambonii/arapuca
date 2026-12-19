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
