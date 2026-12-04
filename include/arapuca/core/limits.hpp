// Central bounds for every piece of attacker controlled input.
//
// Safety invariant S2: no attacker controlled buffer grows without a limit.
// Every limit lives here, and nowhere else, so the whole attack surface of the
// process can be reviewed by reading one file.
#pragma once

#include <cstddef>

namespace arapuca::limits {

// --- SSH -------------------------------------------------------------------

/// Longest username accepted in an authentication attempt. OpenSSH itself
/// caps this well below 256, so anything longer is an overflow probe and is
/// recorded truncated rather than rejected silently.
inline constexpr std::size_t kMaxUsername = 256;

/// Longest password recorded. Passwords are stored in full on purpose: they
/// are the product of the honeypot.
inline constexpr std::size_t kMaxPassword = 512;

/// Longest single command line accepted from the fake shell.
inline constexpr std::size_t kMaxCommandLine = 8192;

/// Longest SSH client version string recorded.
inline constexpr std::size_t kMaxClientVersion = 256;

/// Commands recorded per session. Past this the session keeps answering but
/// stops growing the transcript, so a bot in a loop cannot exhaust memory.
inline constexpr std::size_t kMaxCommandsPerSession = 2000;

/// Concurrent SSH sessions, process wide and per source address.
inline constexpr std::size_t kMaxSshSessions = 256;
inline constexpr std::size_t kMaxSshSessionsPerIp = 8;

// --- Telnet ----------------------------------------------------------------

/// Concurrent Telnet sessions, process wide and per source address.
inline constexpr std::size_t kMaxTelnetSessions = 256;
inline constexpr std::size_t kMaxTelnetSessionsPerIp = 8;

/// Bytes read from a Telnet client before a newline before the line is cut.
/// A client that never sends a newline cannot grow the buffer without bound.
inline constexpr std::size_t kMaxTelnetLine = 8192;

/// IAC negotiation commands answered in one session before the rest are
/// swallowed in silence. A peer that only negotiates is spending our memory,
/// not attacking, and past this there is nothing more to learn from it.
inline constexpr std::size_t kMaxTelnetNegotiations = 256;

// --- HTTP ------------------------------------------------------------------

inline constexpr std::size_t kMaxHttpUrl = 4096;
inline constexpr std::size_t kMaxHttpHeaderName = 256;
inline constexpr std::size_t kMaxHttpHeaderValue = 4096;
inline constexpr std::size_t kMaxHttpHeaders = 64;

/// Request body bytes kept in the event. Larger bodies are read and discarded,
/// and the event carries body_truncated true.
inline constexpr std::size_t kMaxHttpBodyRecorded = 8192;

/// Request body bytes read off the wire at all.
inline constexpr std::size_t kMaxHttpBodyRead = std::size_t{1024} * 1024;

// --- Capture ---------------------------------------------------------------

/// Largest sample downloaded. The transfer is aborted the moment this is
/// exceeded, it is not read and then discarded.
inline constexpr std::size_t kMaxSampleBytes = std::size_t{32} * 1024 * 1024;

/// Longest URL followed by the capture engine.
inline constexpr std::size_t kMaxCaptureUrl = 2048;

/// URLs one session may hand to the capture engine. A wget loop in a single
/// session is a relay job, not a honeypot observation, so the rest are logged
/// as refused and never fetched.
inline constexpr std::size_t kMaxCapturesPerSession = 8;

/// URLs one source address may hand to the capture engine in any hour. The
/// per session limit alone does not stop a bot reconnecting in a loop.
inline constexpr std::size_t kMaxCapturesPerSourcePerHour = 20;

/// URLs all source addresses together may hand to the capture engine in any
/// hour. The per address limit alone does not stop a botnet that spreads a
/// relay job across many addresses.
inline constexpr std::size_t kMaxCapturesPerHour = 100;

/// Sessions and source addresses the capture budget tracks at once. Beyond
/// this it refuses rather than grow, so the table cannot be used to exhaust
/// memory.
inline constexpr std::size_t kMaxCaptureBudgetEntries = 65536;

/// Redirects followed before giving up. Every hop is address checked again.
inline constexpr long kMaxRedirects = 3;

/// Wall clock budget for one download, in seconds.
inline constexpr long kDownloadTimeoutSeconds = 30;
inline constexpr long kConnectTimeoutSeconds = 10;

// --- Events ----------------------------------------------------------------

/// Longest value kept for any single free form string field in an event.
inline constexpr std::size_t kMaxEventStringField = 8192;

/// Events buffered between the producers and the writer thread. Past this,
/// events are dropped and counted, which degrades telemetry under a flood but
/// never memory.
inline constexpr std::size_t kEventBusCapacity = 8192;

}  // namespace arapuca::limits
