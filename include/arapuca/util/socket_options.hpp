// Socket options every accepted or dialled connection gets.
#pragma once

#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>

namespace arapuca::util {

/// Turn Nagle off on one connected socket. Interactive answers here
/// are a few bytes at a time (an echoed character, a prompt, a small
/// HTTP response), and Nagle against the peer's delayed ACK held each
/// one for a constant ~40 ms: a real sshd or Apache on a LAN answers
/// in a millisecond or two, so the plateau was a fingerprint. False
/// when the option could not be set; the connection still works, only
/// slower, so callers do not refuse it over this.
inline bool set_tcp_nodelay(int descriptor) {
    const int one = 1;
    return descriptor >= 0 &&
           ::setsockopt(descriptor, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one)) == 0;
}

}  // namespace arapuca::util
