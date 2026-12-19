// The small shared helpers: private state files and socket options.
#include <arapuca/util/private_file.hpp>
#include <arapuca/util/socket_options.hpp>

#include <gtest/gtest.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <unistd.h>

#include <filesystem>
#include <fstream>
#include <string>

namespace {

std::filesystem::path temp_dir(const std::string& name) {
    const auto dir = std::filesystem::temp_directory_path() / ("arapuca-util-" + name);
    std::filesystem::remove_all(dir);
    std::filesystem::create_directories(dir);
    return dir;
}

std::string read_all(const std::filesystem::path& path) {
    std::ifstream input(path, std::ios::binary);
    return {std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>()};
}

}  // namespace

TEST(PrivateFile, WritesAtomicallyWithPrivateMode) {
    const auto dir = temp_dir("basic");
    const auto path = dir / "state.txt";
    ASSERT_TRUE(arapuca::util::write_private_file_atomically(path, "secret\n"));
    EXPECT_EQ("secret\n", read_all(path));
    EXPECT_EQ(std::filesystem::perms::owner_read | std::filesystem::perms::owner_write,
              std::filesystem::status(path).permissions());
    // No staging file is left behind.
    for (const auto& entry : std::filesystem::directory_iterator(dir)) {
        EXPECT_EQ(path, entry.path());
    }
    std::filesystem::remove_all(dir);
}

// A temporary planted at the old fixed name, readable or as a link to
// somewhere else, must not decide where the bytes land or who reads
// them.
TEST(PrivateFile, APlantedTemporaryIsNotFollowedOrReused) {
    const auto dir = temp_dir("planted");
    const auto path = dir / "state.txt";
    const auto victim = dir / "victim.txt";
    { std::ofstream(victim) << "untouched"; }
    std::filesystem::create_symlink(victim, path.string() + ".tmp");

    ASSERT_TRUE(arapuca::util::write_private_file_atomically(path, "secret\n"));
    EXPECT_EQ("secret\n", read_all(path));
    EXPECT_EQ("untouched", read_all(victim));
    EXPECT_EQ(std::filesystem::perms::owner_read | std::filesystem::perms::owner_write,
              std::filesystem::status(path).permissions());
    std::filesystem::remove_all(dir);
}

TEST(PrivateFile, ReplacingAReadableFileMakesItPrivate) {
    const auto dir = temp_dir("replace");
    const auto path = dir / "state.txt";
    { std::ofstream(path) << "old"; }
    std::filesystem::permissions(
        path,
        std::filesystem::perms::owner_read | std::filesystem::perms::owner_write |
            std::filesystem::perms::group_read | std::filesystem::perms::others_read);
    ASSERT_TRUE(arapuca::util::write_private_file_atomically(path, "new\n"));
    EXPECT_EQ("new\n", read_all(path));
    EXPECT_EQ(std::filesystem::perms::none,
              std::filesystem::status(path).permissions() &
                  (std::filesystem::perms::group_all | std::filesystem::perms::others_all));
    std::filesystem::remove_all(dir);
}

TEST(SocketOptions, TcpNodelayIsSetOnAConnectedSocket) {
    // Bind a TCP socket on loopback and accept the connection to itself,
    // the shape an accepted honeypot connection has.
    const int listener = ::socket(AF_INET, SOCK_STREAM, 0);
    ASSERT_GE(listener, 0);
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    address.sin_port = 0;
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
    ASSERT_EQ(0, ::bind(listener, reinterpret_cast<sockaddr*>(&address), sizeof(address)));
    ASSERT_EQ(0, ::listen(listener, 1));
    socklen_t length = sizeof(address);
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
    ASSERT_EQ(0, ::getsockname(listener, reinterpret_cast<sockaddr*>(&address), &length));
    const int client = ::socket(AF_INET, SOCK_STREAM, 0);
    ASSERT_GE(client, 0);
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
    ASSERT_EQ(0, ::connect(client, reinterpret_cast<sockaddr*>(&address), sizeof(address)));
    const int accepted = ::accept(listener, nullptr, nullptr);
    ASSERT_GE(accepted, 0);

    int value = -1;
    socklen_t value_length = sizeof(value);
    ASSERT_EQ(0, ::getsockopt(accepted, IPPROTO_TCP, TCP_NODELAY, &value, &value_length));
    EXPECT_EQ(0, value) << "Nagle is on by default, which is the defect";
    ASSERT_TRUE(arapuca::util::set_tcp_nodelay(accepted));
    ASSERT_EQ(0, ::getsockopt(accepted, IPPROTO_TCP, TCP_NODELAY, &value, &value_length));
    EXPECT_EQ(1, value);
    EXPECT_FALSE(arapuca::util::set_tcp_nodelay(-1));

    ::close(accepted);
    ::close(client);
    ::close(listener);
}
