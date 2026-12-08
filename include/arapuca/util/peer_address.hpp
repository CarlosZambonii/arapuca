// The address of a peer, as every service writes it.
//
// The listeners are dual stack: one IPv6 socket also takes IPv4, and the
// kernel then hands over an IPv4 peer as an IPv4 mapped address. Written as
// it comes, the same attacker would be 203.0.113.5 on one host and
// ::ffff:203.0.113.5 on another, and GeoIP, the per address limits and the
// exporters would treat the two as strangers.
#pragma once

#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <string>
#include <string_view>

namespace arapuca::util {

/// `address` with an IPv4 mapped IPv6 prefix taken off, any other address
/// as it is.
[[nodiscard]] inline std::string unmapped_address(std::string_view address) {
    constexpr std::string_view kMapped = "::ffff:";
    if (address.size() > kMapped.size() && address.substr(0, kMapped.size()) == kMapped &&
        address.find('.') != std::string_view::npos) {
        return std::string(address.substr(kMapped.size()));
    }
    return std::string(address);
}

/// Whether this host can listen on IPv6: a container started with IPv6
/// turned off creates the socket but cannot bind it.
[[nodiscard]] inline bool ipv6_available() {
    const int fd = ::socket(AF_INET6, SOCK_STREAM, 0);
    if (fd < 0) {
        return false;
    }
    sockaddr_in6 address{};
    address.sin6_family = AF_INET6;
    address.sin6_addr = in6addr_any;
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
    const bool bound = ::bind(fd, reinterpret_cast<sockaddr*>(&address), sizeof(address)) == 0;
    ::close(fd);
    return bound;
}

}  // namespace arapuca::util
