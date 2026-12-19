// Reading a socket option on the server's side of a test connection.
//
// The integration tests run the honeypot services in the test process, so
// the socket a service accepted is one of this process's descriptors. The
// helper connects to a loopback port, finds the descriptor whose peer is
// the connection's own local address, and reads the option there: what the
// service set, not what the client set.
#pragma once

#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <unistd.h>

#include <chrono>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <optional>
#include <string>
#include <thread>

namespace arapuca::testing {

/// Whether `fd` is a connected socket whose peer is `local`, written as
/// IPv4 or, on a dual-stack listener, as the IPv4-mapped IPv6 address.
[[nodiscard]] inline bool peer_is(int fd, const sockaddr_in& local) {
    sockaddr_storage peer{};
    socklen_t length = sizeof(peer);
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
    if (::getpeername(fd, reinterpret_cast<sockaddr*>(&peer), &length) != 0) {
        return false;
    }
    if (peer.ss_family == AF_INET) {
        // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
        const auto* v4 = reinterpret_cast<const sockaddr_in*>(&peer);
        return v4->sin_port == local.sin_port && v4->sin_addr.s_addr == local.sin_addr.s_addr;
    }
    if (peer.ss_family == AF_INET6) {
        // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
        const auto* v6 = reinterpret_cast<const sockaddr_in6*>(&peer);
        if (v6->sin6_port != local.sin_port || !IN6_IS_ADDR_V4MAPPED(&v6->sin6_addr)) {
            return false;
        }
        std::uint32_t mapped = 0;
        std::memcpy(&mapped, &v6->sin6_addr.s6_addr[12], sizeof(mapped));
        return mapped == local.sin_addr.s_addr;
    }
    return false;
}

/// TCP_NODELAY as the service left it on the socket it accepted for a fresh
/// connection to `port`. The option is set a moment after accept, on the
/// service's thread, so this waits up to `budget` for it to read 1, and
/// returns the last value read. Empty when no accepted socket was found.
[[nodiscard]] inline std::optional<int> accepted_tcp_nodelay(
    std::uint16_t port, std::chrono::milliseconds budget = std::chrono::milliseconds(2000)) {
    const int client = ::socket(AF_INET, SOCK_STREAM, 0);
    if (client < 0) {
        return std::nullopt;
    }
    sockaddr_in server{};
    server.sin_family = AF_INET;
    server.sin_port = htons(port);
    server.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
    if (::connect(client, reinterpret_cast<const sockaddr*>(&server), sizeof(server)) != 0) {
        ::close(client);
        return std::nullopt;
    }
    sockaddr_in local{};
    socklen_t local_length = sizeof(local);
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
    (void)::getsockname(client, reinterpret_cast<sockaddr*>(&local), &local_length);

    std::optional<int> seen;
    const auto deadline = std::chrono::steady_clock::now() + budget;
    while (std::chrono::steady_clock::now() < deadline) {
        std::error_code error;
        for (const auto& entry : std::filesystem::directory_iterator("/proc/self/fd", error)) {
            int fd = -1;
            try {
                fd = std::stoi(entry.path().filename().string());
            } catch (const std::exception&) {
                continue;
            }
            if (fd == client) {
                continue;
            }
            if (!peer_is(fd, local)) {
                continue;
            }
            int value = -1;
            socklen_t value_length = sizeof(value);
            if (::getsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &value, &value_length) == 0) {
                seen = value;
            }
        }
        if (seen == 1) {
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }
    ::close(client);
    return seen;
}

}  // namespace arapuca::testing
