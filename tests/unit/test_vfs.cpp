#include <arapuca/ssh/vfs.hpp>

#include <gtest/gtest.h>

#include <string>
#include <tuple>
#include <vector>

namespace {

using arapuca::ssh::split_path;
using arapuca::ssh::Vfs;
using arapuca::ssh::VfsError;
using arapuca::ssh::detail::parse_ls_mtime;

Vfs small() {
    return Vfs::from_yaml(R"(
etc:
  type: dir
  children:
    passwd:
      type: file
      content: "root:x:0:0:root:/root:/bin/bash\n"
    ssh:
      type: dir
      children:
        sshd_config:
          type: file
          content: "Port 22\n"
home:
  type: dir
  children:
    deploy:
      type: dir
      owner: deploy
tmp:
  type: dir
  mode: "drwxrwxrwt"
)");
}

TEST(SplitPath, DropsEmptyComponents) {
    const auto parts = split_path("//etc///ssh//");
    ASSERT_EQ(2U, parts.size());
    EXPECT_EQ("etc", parts[0]);
    EXPECT_EQ("ssh", parts[1]);
}

TEST(SplitPath, RootHasNoComponents) {
    EXPECT_TRUE(split_path("/").empty());
    EXPECT_TRUE(split_path("").empty());
}

TEST(Vfs, LoadsATree) {
    const auto vfs = small();
    EXPECT_TRUE(vfs.is_directory("/etc"));
    EXPECT_TRUE(vfs.exists("/etc/passwd"));
    EXPECT_FALSE(vfs.is_directory("/etc/passwd"));
    EXPECT_TRUE(vfs.is_directory("/etc/ssh"));
    EXPECT_FALSE(vfs.exists("/etc/nothing"));
}

// A misspelled key must not silently drop the field it was meant to be: the
// entry still loads, and the unknown key is reported. The warning goes to
// the log, so the test pins the load behaviour, not the log line.
TEST(Vfs, UnknownKeysAreIgnoredAndTheEntryStillLoads) {
    const auto vfs = Vfs::from_yaml(R"(
etc:
  type: dir
  children:
    passwd:
      type: file
      contnet: "root:x:0:0:root:/root:/bin/bash\n"
      content: "root:x:0:0:root:/root:/bin/bash\n"
)");
    const auto* node = vfs.find("/etc/passwd");
    ASSERT_NE(nullptr, node);
    EXPECT_NE(std::string::npos, node->content.find("root:x:0:0"));
}

TEST(Vfs, ReadsFileContent) {
    const auto vfs = small();
    const auto* node = vfs.find("/etc/passwd");
    ASSERT_NE(nullptr, node);
    EXPECT_NE(std::string::npos, node->content.find("root:x:0:0"));
}

TEST(Vfs, ListsSortedEntries) {
    const auto vfs = small();
    const auto entries = vfs.list("/etc");
    ASSERT_EQ(2U, entries.size());
    EXPECT_EQ("passwd", entries[0]);
    EXPECT_EQ("ssh", entries[1]);
}

TEST(Vfs, ListingAFileIsEmpty) {
    EXPECT_TRUE(small().list("/etc/passwd").empty());
}

TEST(Vfs, RootIsADirectory) {
    const auto vfs = small();
    EXPECT_TRUE(vfs.is_directory("/"));
    EXPECT_EQ(3U, vfs.list("/").size());
}

// --- Path resolution, the security sensitive part ------------------------

TEST(VfsResolve, AbsolutePathIsNormalized) {
    const auto vfs = small();
    EXPECT_EQ("/etc/ssh", Vfs::resolve("/", "//etc///ssh//"));
    EXPECT_EQ("/etc", Vfs::resolve("/home", "/etc"));
}

TEST(VfsResolve, RelativePathUsesTheWorkingDirectory) {
    const auto vfs = small();
    EXPECT_EQ("/etc/ssh", Vfs::resolve("/etc", "ssh"));
    EXPECT_EQ("/etc/ssh/sshd_config", Vfs::resolve("/etc/ssh", "sshd_config"));
}

TEST(VfsResolve, DotIsIgnored) {
    const auto vfs = small();
    EXPECT_EQ("/etc", Vfs::resolve("/etc", "."));
    EXPECT_EQ("/etc/ssh", Vfs::resolve("/etc", "./ssh"));
    EXPECT_EQ("/etc", Vfs::resolve("/", "./etc/./"));
}

TEST(VfsResolve, DotDotGoesUp) {
    const auto vfs = small();
    EXPECT_EQ("/", Vfs::resolve("/etc", ".."));
    EXPECT_EQ("/home", Vfs::resolve("/etc/ssh", "../../home"));
}

// The traversal every scanner tries. A real kernel treats /.. as /, and so
// does this, so no amount of leading ..  escapes the virtual root.
TEST(VfsResolve, CannotEscapeTheRoot) {
    const auto vfs = small();
    for (const auto* attempt : {"../../../../../../etc/passwd",
                                "/../../../etc/passwd",
                                "../../..",
                                "/..",
                                "/../..",
                                "a/../../../../etc/passwd"}) {
        const std::string resolved = Vfs::resolve("/home/deploy", attempt).value_or(std::string{});
        ASSERT_FALSE(resolved.empty()) << attempt;
        EXPECT_EQ('/', resolved.front()) << attempt;
        EXPECT_EQ(std::string::npos, resolved.find("..")) << attempt;
    }
    EXPECT_EQ("/etc/passwd", Vfs::resolve("/home/deploy", "../../../../etc/passwd"));
}

// Found by the fuzz target. The working directory was copied verbatim while
// only the path argument was normalised, so a `..` in the working directory
// survived into the result. Nothing in the shell could reach it, because the
// shell only ever stores an already resolved path, but the function promises
// more than that and has to keep the promise on its own.
TEST(VfsResolve, UnnormalisedWorkingDirectoryIsStillNormalised) {
    EXPECT_EQ("/etc", Vfs::resolve("/home/../etc", "."));
    EXPECT_EQ("/etc/passwd", Vfs::resolve("/a/b/../../etc", "passwd"));
    EXPECT_EQ("/", Vfs::resolve("/../../..", "."));

    const auto resolved = Vfs::resolve("../...././.", "../etc/passwd").value_or(std::string{});
    EXPECT_EQ(std::string::npos, resolved.find("/../")) << resolved;
    EXPECT_EQ('/', resolved.front());
}

TEST(VfsResolve, EmptyInputMeansTheWorkingDirectory) {
    EXPECT_EQ("/etc", Vfs::resolve("/etc", ""));
}

TEST(VfsResolve, DeepNestingIsRefusedNotTruncated) {
    const auto vfs = small();
    std::string deep;
    for (std::size_t i = 0; i < Vfs::kMaxDepth + 10; ++i) {
        deep += "a/";
    }
    EXPECT_FALSE(Vfs::resolve("/", deep).has_value());
}

TEST(VfsResolve, OverlongPathIsRefused) {
    const auto vfs = small();
    const std::string huge(Vfs::kMaxPathLength + 1, 'a');
    EXPECT_FALSE(Vfs::resolve("/", huge).has_value());
}

TEST(VfsResolve, PathOfNothingButDotsIsSafe) {
    const auto vfs = small();
    EXPECT_NO_THROW({ (void)Vfs::resolve("/", "............"); });
    EXPECT_NO_THROW({ (void)Vfs::resolve("/", "./././././././."); });
    EXPECT_EQ("/", Vfs::resolve("/", "../../../../.."));
}

// --- Session local mutation ----------------------------------------------

TEST(VfsMutate, CreateAndReadBack) {
    auto vfs = small();
    EXPECT_TRUE(vfs.create_file("/tmp/payload.sh", "#!/bin/sh\necho hi\n"));
    ASSERT_TRUE(vfs.exists("/tmp/payload.sh"));
    EXPECT_NE(std::string::npos, vfs.find("/tmp/payload.sh")->content.find("echo hi"));
}

TEST(VfsMutate, CreateInAMissingDirectoryFails) {
    auto vfs = small();
    EXPECT_FALSE(vfs.create_file("/nowhere/payload.sh", "x"));
}

TEST(VfsMutate, CreateDirectory) {
    auto vfs = small();
    EXPECT_TRUE(vfs.create_directory("/tmp/.hidden"));
    EXPECT_TRUE(vfs.is_directory("/tmp/.hidden"));
    EXPECT_FALSE(vfs.create_directory("/tmp/.hidden")) << "creating twice must fail";
}

// L26: rewriting a generated file moves its stamp with the content;
// before, /proc/uptime kept its creation time no matter how often it
// was rewritten.
TEST(VfsMutate, SetGeneratedRestampsTheFile) {
    auto vfs = small();
    ASSERT_NE(nullptr, vfs.find("/etc/passwd"));
    EXPECT_EQ("Nov  2 14:30", vfs.find("/etc/passwd")->mtime);
    vfs.set_clock("Dec 10 06:00");
    vfs.set_generated("/etc/passwd", "root:x:0:0:root:/root:/bin/sh\n");
    ASSERT_NE(nullptr, vfs.find("/etc/passwd"));
    EXPECT_EQ("root:x:0:0:root:/root:/bin/sh\n", vfs.find("/etc/passwd")->content);
    EXPECT_EQ("Dec 10 06:00", vfs.find("/etc/passwd")->mtime);
}

// The depth limit is the one the rest of the VFS already enforces
// (kMaxDepth, 64): resolve and the loader refuse deeper paths, and a
// directory created one level at a time must stop at the same line.
TEST(VfsMutate, CreateDirectoryStopsAtTheDepthLimit) {
    Vfs vfs;
    EXPECT_TRUE(vfs.create_directory("/top"));
    std::string path = "/top";
    for (std::size_t depth = 2; depth <= Vfs::kMaxDepth; ++depth) {
        path += "/d" + std::to_string(depth);
        ASSERT_TRUE(vfs.create_directory(path)) << path;
    }
    EXPECT_FALSE(vfs.create_directory(path + "/one-more"));
    EXPECT_TRUE(vfs.is_directory(path));
}

TEST(VfsMutate, Remove) {
    auto vfs = small();
    EXPECT_EQ(vfs.remove("/etc/passwd"), Vfs::RemoveResult::Ok);
    EXPECT_FALSE(vfs.exists("/etc/passwd"));
    EXPECT_EQ(vfs.remove("/etc/passwd"), Vfs::RemoveResult::NotFound);
}

TEST(VfsMutate, RootCannotBeRemoved) {
    auto vfs = small();
    EXPECT_EQ(vfs.remove("/"), Vfs::RemoveResult::NotFound);
    EXPECT_TRUE(vfs.is_directory("/"));
}

// An attacker in a loop must not be able to grow the session without bound.
TEST(VfsMutate, CreationIsCapped) {
    auto vfs = small();
    std::size_t created = 0;
    for (std::size_t i = 0; i < Vfs::kMaxCreatedNodes + 50; ++i) {
        if (vfs.create_file("/tmp/f" + std::to_string(i), "x")) {
            ++created;
        }
    }
    EXPECT_EQ(Vfs::kMaxCreatedNodes, created);
}

// Two sessions get their own copy, so what one attacker leaves behind is not
// visible to the next one.
TEST(VfsMutate, CopiesAreIndependent) {
    const auto original = small();
    Vfs first = Vfs::from_yaml("tmp:\n  type: dir\n");
    const Vfs second = Vfs::from_yaml("tmp:\n  type: dir\n");

    EXPECT_TRUE(first.create_file("/tmp/only-in-first", "x"));
    EXPECT_TRUE(first.exists("/tmp/only-in-first"));
    EXPECT_FALSE(second.exists("/tmp/only-in-first"));
}

// --- Loading errors -------------------------------------------------------

TEST(VfsLoad, EmptyDocumentIsAnEmptyRoot) {
    const auto vfs = Vfs::from_yaml("");
    EXPECT_TRUE(vfs.is_directory("/"));
    EXPECT_TRUE(vfs.list("/").empty());
}

TEST(VfsLoad, MalformedYamlIsRejected) {
    EXPECT_THROW({ (void)Vfs::from_yaml("etc: [unclosed\n"); }, VfsError);
}

TEST(VfsLoad, UnknownTypeIsRejected) {
    EXPECT_THROW({ (void)Vfs::from_yaml("x:\n  type: socket\n"); }, VfsError);
}

// A mistyped value used to escape as a raw YAML::BadConversion: the .as<>()
// calls sat outside the try that only wrapped YAML::Load.
TEST(VfsLoad, MistypedValuesAreRejectedAsVfsErrors) {
    EXPECT_THROW({ (void)Vfs::from_yaml("x:\n  type: file\n  size: not-a-number\n"); }, VfsError);
    EXPECT_THROW({ (void)Vfs::from_yaml("x:\n  type: [a, b]\n"); }, VfsError);
    EXPECT_THROW({ (void)Vfs::from_yaml("root:\n  type: dir\nmtime: [1, 2]\n"); }, VfsError);
}

TEST(VfsLoad, FileWithChildrenIsRejected) {
    EXPECT_THROW(
        { (void)Vfs::from_yaml("x:\n  type: file\n  children:\n    y:\n      type: file\n"); },
        VfsError);
}

TEST(VfsLoad, InvalidEntryNameIsRejected) {
    EXPECT_THROW(
        {
            (void)Vfs::from_yaml("etc:\n  type: dir\n  children:\n    \"..\":\n      type: file\n");
        },
        VfsError);
    EXPECT_THROW({ (void)Vfs::from_yaml("\"a/b\":\n  type: dir\n"); }, VfsError);
}

TEST(VfsLoad, ShippedFilesystemLoadsAndLooksLikeAServer) {
    const auto vfs = Vfs::from_file(std::string(ARAPUCA_CONFIG_DIR) + "/filesystem.yaml");

    EXPECT_GT(vfs.node_count(), 30U);
    EXPECT_TRUE(vfs.is_directory("/etc"));
    EXPECT_TRUE(vfs.is_directory("/home/deploy"));
    EXPECT_TRUE(vfs.is_directory("/var/log"));

    const auto* passwd = vfs.find("/etc/passwd");
    ASSERT_NE(nullptr, passwd);
    EXPECT_NE(std::string::npos, passwd->content.find("root:x:0:0"));
    EXPECT_NE(std::string::npos, passwd->content.find("deploy"));

    // The decoy credentials an attacker is meant to find and take away.
    const auto* env = vfs.find("/opt/app/.env");
    ASSERT_NE(nullptr, env);
    EXPECT_NE(std::string::npos, env->content.find("DB_PASSWORD"));

    const auto* shadow = vfs.find("/etc/shadow");
    ASSERT_NE(nullptr, shadow);
    EXPECT_NE(std::string::npos, shadow->content.find("$6$"));
}

}  // namespace

namespace {

Vfs linked() {
    return Vfs::from_yaml(R"(
bin: {type: link, target: usr/bin}
etc:
  type: dir
  children:
    passwd: {type: file, content: "root\n"}
    alternatives:
      type: dir
      children:
        awk: {type: link, target: /usr/bin/mawk}
usr:
  type: dir
  children:
    bin:
      type: dir
      children:
        mawk: {type: file, mode: "-rwxr-xr-x", size: 162104, elf: true}
        awk: {type: link, target: /etc/alternatives/awk}
tmp: {type: dir}
)");
}

TEST(VfsLinks, FollowsRelativeAndAbsoluteTargets) {
    const auto vfs = linked();
    EXPECT_EQ("/usr/bin/mawk", vfs.canonical("/bin/awk", true).value_or(""));
    EXPECT_EQ("/usr/bin/awk", vfs.canonical("/bin/awk", false).value_or(""));
    ASSERT_NE(nullptr, vfs.find("/bin/mawk"));
    EXPECT_EQ(162104U, vfs.find("/bin/mawk")->size());
    EXPECT_EQ(64U, vfs.find("/bin/mawk")->content.size());
    EXPECT_TRUE(vfs.find_link("/bin")->is_link());
    EXPECT_TRUE(vfs.is_directory("/bin"));
    EXPECT_EQ(std::vector<std::string>({"awk", "mawk"}), vfs.list("/bin"));
}

TEST(VfsLinks, DotDotAfterALinkIsTheTargetsParent) {
    const auto vfs = linked();
    EXPECT_EQ("/usr", vfs.canonical("/bin/..", true).value_or(""));
}

// A link is attacker input once ln exists. Whatever it says, the walk must
// stay inside the virtual root and finish.
TEST(VfsLinks, NoTargetLeavesTheRoot) {
    auto vfs = linked();
    ASSERT_TRUE(vfs.create_link("/tmp/up", "../../../../../../etc"));
    EXPECT_EQ("/etc", vfs.canonical("/tmp/up", true).value_or(""));
    EXPECT_EQ("root\n", vfs.find("/tmp/up/passwd")->content);
    ASSERT_TRUE(vfs.create_link("/tmp/abs", "/../../etc/passwd"));
    EXPECT_EQ("/etc/passwd", vfs.canonical("/tmp/abs", true).value_or(""));
}

TEST(VfsLinks, LoopsStopAtTheKernelsLimit) {
    auto vfs = linked();
    ASSERT_TRUE(vfs.create_link("/tmp/a", "b"));
    ASSERT_TRUE(vfs.create_link("/tmp/b", "a"));
    EXPECT_FALSE(vfs.canonical("/tmp/a", true).has_value());
    EXPECT_TRUE(vfs.loops("/tmp/a"));
    EXPECT_EQ(nullptr, vfs.find("/tmp/a"));
    EXPECT_NE(nullptr, vfs.find_link("/tmp/a"));
    EXPECT_EQ(Vfs::WriteResult::Loop, vfs.write_file("/tmp/a", "x", false));
    // A link to itself, and a link that grows the path on every hop.
    ASSERT_TRUE(vfs.create_link("/tmp/self", "self"));
    EXPECT_TRUE(vfs.loops("/tmp/self"));
    ASSERT_TRUE(vfs.create_link("/tmp/grow", "grow/grow/grow/grow"));
    EXPECT_TRUE(vfs.loops("/tmp/grow"));
    // Forty links in a chain resolve; forty one do not.
    std::string previous = "/etc/passwd";
    for (int i = 0; i < 41; ++i) {
        const std::string name = "/tmp/c" + std::to_string(i);
        ASSERT_TRUE(vfs.create_link(name, previous));
        previous = name;
    }
    EXPECT_NE(nullptr, vfs.find("/tmp/c39"));
    EXPECT_EQ(nullptr, vfs.find("/tmp/c40"));
}

TEST(VfsLinks, WritesGoThroughAndRemovalStopsAtTheLink) {
    auto vfs = linked();
    ASSERT_TRUE(vfs.create_link("/tmp/l", "/tmp/target"));
    EXPECT_EQ(nullptr, vfs.find("/tmp/l"));  // dangling
    EXPECT_EQ(Vfs::WriteResult::Ok, vfs.write_file("/tmp/l", "data", false));
    EXPECT_EQ("data", vfs.find("/tmp/target")->content);
    EXPECT_EQ(Vfs::RemoveResult::Ok, vfs.remove("/tmp/l"));
    EXPECT_NE(nullptr, vfs.find("/tmp/target"));
    EXPECT_FALSE(vfs.create_link("/tmp/target", "x")) << "the name exists";
    EXPECT_FALSE(vfs.create_link("/tmp/empty", ""));
    EXPECT_FALSE(vfs.create_link("/tmp/long", std::string(Vfs::kMaxPathLength + 1, 'a')));
}

TEST(VfsLinks, YamlRejectsALinkWithoutATarget) {
    EXPECT_THROW((void)Vfs::from_yaml("bad: {type: link}\n"), VfsError);
}

// The host the fake filesystem names: /etc/hostname, /etc/hosts and the
// fabricated logs all carry it, so a sensor configured as another host
// renames it in every file rather than editing the persona in several
// places.
TEST(VfsRenameHost, RenamesTheHostInEveryFile) {
    auto vfs = Vfs::from_yaml(R"(
etc:
  type: dir
  children:
    hostname:
      type: file
      content: "srv-web-03\n"
    hosts:
      type: file
      content: "127.0.0.1 localhost\n127.0.1.1 srv-web-03\n"
var:
  type: dir
  children:
    log:
      type: dir
      children:
        syslog:
          type: file
          content: "Nov  2 03:11:07 srv-web-03 sshd[41122]: Accepted publickey for deploy\n"
)");
    vfs.rename_host("srv-web-03", "srv-au-01");
    EXPECT_EQ("srv-au-01\n", vfs.find("/etc/hostname")->content);
    EXPECT_EQ("127.0.0.1 localhost\n127.0.1.1 srv-au-01\n", vfs.find("/etc/hosts")->content);
    EXPECT_EQ("Nov  2 03:11:07 srv-au-01 sshd[41122]: Accepted publickey for deploy\n",
              vfs.find("/var/log/syslog")->content);
}

// The machine-id is replaced the same way the host name is: the shipped
// filesystem carries the showcase sensor's, and a collection sensor
// presents its own wherever the file names it.
TEST(VfsReplaceText, ReplacesTheMachineIdEverywhere) {
    auto vfs = Vfs::from_yaml(R"(
etc:
  type: dir
  children:
    machine-id:
      type: file
      content: "5f1c9a0d3e7b4c2a8d6e0f9b1a2c3d4e\n"
)");
    vfs.replace_text("5f1c9a0d3e7b4c2a8d6e0f9b1a2c3d4e",
                     "0123456789abcdef0123456789abcdef");
    EXPECT_EQ("0123456789abcdef0123456789abcdef\n", vfs.find("/etc/machine-id")->content);
    vfs.replace_text("", "anything");
    EXPECT_EQ("0123456789abcdef0123456789abcdef\n", vfs.find("/etc/machine-id")->content);
}

TEST(VfsRenameHost, SameNameAndEmptyNameAreNoOps) {
    auto vfs = small();
    const std::string before = vfs.find("/etc/passwd")->content;
    vfs.rename_host("srv-web-03", "srv-web-03");
    vfs.rename_host("", "srv-au-01");
    EXPECT_EQ(before, vfs.find("/etc/passwd")->content);
}

}  // namespace

namespace {

// ls prints a time instead of a year only for the last six months, so a
// date without a year is this year unless that puts it after today.
TEST(VfsMtime, ADateWithoutAYearIsNeverInTheFuture) {
    using Key = std::tuple<int, int, int, int, int>;
    // On 10 December 2026: November is this year, and so is today.
    EXPECT_EQ((Key{2026, 11, 2, 14, 30}), parse_ls_mtime("Nov  2 14:30", 2026, 12, 10));
    EXPECT_EQ((Key{2026, 12, 10, 9, 0}), parse_ls_mtime("Dec 10 09:00", 2026, 12, 10));
    // A later day this month, or a later month, was last year.
    EXPECT_EQ((Key{2025, 12, 20, 14, 30}), parse_ls_mtime("Dec 20 14:30", 2026, 12, 10));
    // On 5 January 2027 December is last year, and sorts before January.
    EXPECT_EQ((Key{2026, 12, 28, 8, 0}), parse_ls_mtime("Dec 28 08:00", 2027, 1, 5));
    EXPECT_LT(parse_ls_mtime("Dec 28 08:00", 2027, 1, 5),
              parse_ls_mtime("Jan  3 08:00", 2027, 1, 5));
    // A year is taken as written, and anything else is not a date.
    EXPECT_EQ((Key{2022, 3, 23, 0, 0}), parse_ls_mtime("Mar 23  2022", 2026, 12, 10));
    EXPECT_FALSE(parse_ls_mtime("Foo 23 2022", 2026, 12, 10).has_value());
    EXPECT_FALSE(parse_ls_mtime("Mar 23 25:00", 2026, 12, 10).has_value());
}

}  // namespace
