// Central bounds for every piece of attacker controlled input.
//
// Safety invariant S2: no attacker controlled buffer grows without a limit.
// Every limit lives here, and nowhere else, so the whole attack surface of the
// process can be reviewed by reading one file.
#pragma once

#include <cstddef>
#include <cstdint>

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

/// Gaps recorded per session, one per command after the first. The same
/// 2000 as the command cap: a session of N commands has N-1 gaps, so the
/// vector can never hold more than commands-1 entries, and this cap is the
/// explicit guard on the vector itself rather than a consequence of the
/// command cap. SessionSignals::record_gap enforces it.
inline constexpr std::size_t kMaxInterCommandGaps = kMaxCommandsPerSession;

/// Concurrent SSH sessions, process wide and per source address.
inline constexpr std::size_t kMaxSshSessions = 256;
inline constexpr std::size_t kMaxSshSessionsPerIp = 8;

// New SSH or Telnet connections one address may open per minute. The
// concurrent caps above bound what is open at once; this bounds how fast an
// address can churn through them. One every two seconds still lets a brute
// forcer leave tens of thousands of attempts a day in the log.
inline constexpr double kMaxConnectionsPerMinutePerIp = 30;
inline constexpr std::size_t kMaxConnectionRateKeys = 4096;

// Failed authentications one SSH connection may make before it is
// dropped: OpenSSH's default MaxAuthTries, which the persona's
// sshd_config story implies. A publickey query is not a failure; a
// signed key, a keyboard-interactive answer and a wrong password are.
inline constexpr std::size_t kMaxAuthAttemptsPerConnection = 6;

// Publickey queries (the unsigned "would this key do?" probe) an SSH
// connection may make before it is dropped. A query is not an auth
// failure, so MaxAuthTries does not bound it; without its own cap one
// connection could mint unbounded auth events. An agent offering more
// keys than this is not a login, it is a flood.
inline constexpr std::size_t kMaxPublickeyQueriesPerConnection = 32;

// Longest an SSH session may last, however active. The idle timeout in the
// configuration slides with every byte, so on its own a client that types
// one key a minute holds a session slot for ever.
inline constexpr long kMaxSshSessionSeconds = 3600;

// How long stop() waits for sessions to finish after their sockets were shut
// down. Past it the process logs and goes on shutting down rather than hang.
inline constexpr long kStopGraceSeconds = 10;

// How long the second wait in stop() lasts once the grace period is spent.
// A session woken by the socket shutdown normally finishes in well under a
// second; thirty seconds is for the one wedged in a write to a peer that
// never reads. Past it stop() returns and the session is left to finish on
// its own, because a shutdown that waits for ever on one client never
// finishes at all. The process exits right after, so the window where a
// straggler outlives its service is the teardown itself.
inline constexpr long kStopFinalWaitSeconds = 30;

// Wall clock budget for the whole shutdown sequence in main(): capture drain,
// HTTP, Telnet and SSH stops. Past it main logs and skips the stops that are
// left, rather than wait on a stop that already spent its own budget. Sized
// above the sum of the individual budgets (20 s capture drain, and 10 s
// grace + 30 s final wait for each of SSH and Telnet), so it only bites when
// a stop overruns its own bound.
inline constexpr long kShutdownDeadlineSeconds = 120;

// Ceilings for the idle and session timeouts and the flush interval a
// configuration file may set. A day of idling is already absurd for a
// honeypot session; above it the value is a mistake.
inline constexpr long kMaxConfigTimeoutSeconds = 86400;
inline constexpr long kMaxFlushIntervalMillis = 60000;

// --- Shell interpreter -----------------------------------------------------
//
// The fake shell parses and interprets a subset of POSIX sh. It never runs a
// process, but an interpreter on attacker input is still a way to spend CPU
// and memory, so every dimension of the work is bounded here. When a bound is
// reached the line stops where it is, the way a real shell stops when it is
// killed, and nothing past the bound is evaluated.
//
// The numbers are sized for the container this runs in: 400 MiB of memory
// and 0.8 of a CPU, shared by up to 512 concurrent sessions.

/// Longest script accepted in one go: an exec request, or the lines of an
/// interactive command still waiting for its closing keyword.
inline constexpr std::size_t kMaxScriptBytes = std::size_t{64} * 1024;

/// Deepest nesting the parser follows: brackets, if inside for inside while,
/// $( inside $(. The parser is recursive, so this is also its stack bound.
inline constexpr std::size_t kMaxParseDepth = 48;

/// Recursion inside one arithmetic expression. Each level of brackets costs
/// four frames of the evaluator, so this allows about thirty levels.
inline constexpr std::size_t kMaxArithmeticNesting = 128;

/// A variable whose value is itself an expression is evaluated in turn, as
/// bash does; this bounds the chain.
inline constexpr std::size_t kMaxArithmeticDepth = 8;

/// Syntax tree nodes one parse may produce. Real bot scripts use a few
/// hundred; a node is about 300 bytes.
inline constexpr std::size_t kMaxSyntaxNodes = 5000;

/// Units of work one line may spend: a command run, a loop iteration, a byte
/// expanded or matched. The real shell would run a `while true` loop forever;
/// this one stops when the budget is gone.
inline constexpr std::size_t kMaxShellWork = std::size_t{2} * 1000 * 1000;

/// Wall clock one line may take, and the interpreter time one session may
/// spend in total. Past the session total each line still gets the minimum,
/// enough for ordinary commands but not for loops.
inline constexpr long kMaxShellMillis = 200;
inline constexpr long kMaxSessionShellMillis = 10000;
inline constexpr long kMinShellMillis = 5;

/// Nested evaluation: function calls, eval, source, sh -c and command
/// substitution, all of which re-enter the interpreter.
inline constexpr std::size_t kMaxCallDepth = 16;

/// Recursion of the tree walk itself, across all of the above. This is the
/// interpreter's stack bound.
inline constexpr std::size_t kMaxExecutionDepth = 200;

/// Longest single word after expansion, and the most fields a word or a
/// command line may expand to.
inline constexpr std::size_t kMaxExpandedWord = std::size_t{64} * 1024;
inline constexpr std::size_t kMaxFields = 4096;

/// Shell variables, functions and aliases one session may define, and what
/// they may hold. Function bodies are counted in syntax tree nodes.
inline constexpr std::size_t kMaxShellVariables = 512;
inline constexpr std::size_t kMaxVariableBytes = std::size_t{128} * 1024;

/// Elements in one array. Each also costs kArrayElementCost against
/// kMaxVariableBytes, which bounds all arrays together to about 2000.
inline constexpr std::size_t kMaxArrayElements = 1024;

/// What one array element costs against kMaxVariableBytes beyond its value
/// and key: the map node that holds it. Without it many arrays of empty
/// elements would cost nothing.
inline constexpr std::size_t kArrayElementCost = 64;

/// Coprocesses one shell line may start. Each holds the output of its
/// command until the script reads it.
inline constexpr std::size_t kMaxCoprocs = 3;

/// Directories pushd keeps on the stack; the oldest goes when it is full.
inline constexpr std::size_t kMaxDirStack = 256;

/// Finished background jobs a shell remembers; the oldest goes first.
inline constexpr std::size_t kMaxBackgroundJobs = 64;
inline constexpr std::size_t kMaxShellFunctions = 128;
inline constexpr std::size_t kMaxFunctionNodes = 4000;
inline constexpr std::size_t kMaxAliases = 64;
inline constexpr std::size_t kMaxAliasBytes = 1024;

/// Text passed between the stages of a pipeline, or captured by a command
/// substitution, or held by one here document.
inline constexpr std::size_t kMaxPipeBytes = std::size_t{64} * 1024;

/// Largest file an attacker may write into the session's fake filesystem, and
/// the total bytes all such writes may add up to in one session.
inline constexpr std::size_t kMaxVfsFileBytes = std::size_t{64} * 1024;
inline constexpr std::size_t kMaxVfsWrittenBytes = std::size_t{512} * 1024;

/// What all sessions together may keep in written files, variables and
/// function bodies. Past it a write fails with "No space left on device", in
/// every session, until some end.
inline constexpr std::size_t kMaxShellMemoryProcess = std::size_t{96} * 1024 * 1024;

// One session's command history, in lines and in bytes. A thousand lines of
// up to kMaxCommandLine each was eight MiB per session outside the process
// memory cap above; the byte cap keeps it to a size that cap can ignore.
inline constexpr std::size_t kMaxHistoryLines = 1000;
inline constexpr std::size_t kMaxHistoryBytes = std::size_t{256} * 1024;

/// Interpreter runs at the same time, process wide, and how long a line
/// waits for a slot. This bounds the memory lines use while they run.
inline constexpr std::ptrdiff_t kMaxConcurrentShells = 16;
inline constexpr long kShellSlotWaitMillis = 5000;

/// What one text tool reads across all its operands, so `sort - - - -`
/// cannot multiply its input, and the files one tool may write.
inline constexpr std::size_t kMaxToolInputBytes = std::size_t{256} * 1024;
inline constexpr std::size_t kMaxToolOutputFiles = 16;

/// Bytes one awk program may keep in its variables and arrays together.
inline constexpr std::size_t kMaxAwkBytes = std::size_t{2} * 1024 * 1024;

/// Commands one xargs may run.
inline constexpr std::size_t kMaxXargsCalls = 256;

/// Paths one glob may expand to.
inline constexpr std::size_t kMaxGlobMatches = 1024;

/// How long a one shot SSH command waits for the client's standard input
/// before it runs: until the client closes stdin, or this long without data.
/// `ssh host sh < script` sends the script this way; a client with nothing
/// to send closes stdin at once, so the wait is usually zero.
inline constexpr long kExecStdinIdleMs = 300;
inline constexpr long kExecStdinTotalMs = 2000;

/// URLs one line may hand to the capture engine. The capture budget limits
/// what is fetched; this limits what one loop can queue for it to refuse.
inline constexpr std::size_t kMaxUrlsPerLine = 64;

// --- Telnet ----------------------------------------------------------------

/// Concurrent Telnet sessions, process wide and per source address.
inline constexpr std::size_t kMaxTelnetSessions = 256;
inline constexpr std::size_t kMaxTelnetSessionsPerIp = 8;

/// Pids one device session holds against the others: its shell, its
/// daemons and its background jobs. Times kMaxTelnetSessions it stays well
/// under the 32467 pids the camera hands out, so a free pid always remains.
inline constexpr std::size_t kMaxLeasedPids = 96;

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

// Decoy files read from disk at startup. A decoy is a small text file; the
// caps keep a mistaken or planted file from filling memory.
inline constexpr std::size_t kMaxDecoyFileBytes = std::size_t{1024} * 1024;
inline constexpr std::size_t kMaxDecoyFiles = 64;

/// Worker threads and queued connections behind them. Past the queue a new
/// connection is closed at once and counted in the lifecycle event.
inline constexpr std::size_t kHttpWorkers = 64;
inline constexpr std::size_t kHttpQueuedConnections = 64;

/// Open connections one source address may hold. With the worker count above,
/// a slow client needs eight addresses to fill the pool.
inline constexpr std::size_t kMaxHttpConnectionsPerIp = 8;

/// Concurrent HTTP connections, process wide. The per address cap alone does
/// not stop a botnet spreading a slow connection hold across many addresses;
/// past this a new connection is closed at once and counted, like the SSH
/// and Telnet session caps. The worker pool below is smaller, so in practice
/// the pool answers first and this is the backstop behind it.
inline constexpr std::size_t kMaxHttpSessions = 256;

/// Requests one HTTP connection may carry before the server closes it, and
/// how long it may sit idle between them. Apache's defaults for
/// MaxKeepAliveRequests and KeepAliveTimeout: the impersonated server
/// announces the first counting down in its Keep-Alive header, so the
/// bound and the announcement are the same number.
inline constexpr std::size_t kHttpKeepAliveMaxRequests = 100;
inline constexpr std::size_t kHttpKeepAliveTimeoutSeconds = 5;

/// Requests one source address may make per minute, refilled continuously.
/// The rest get a 429, are not recorded, and are counted.
inline constexpr double kHttpRequestsPerMinutePerIp = 60;

/// Source addresses the rate limiter tracks. When full, the address idle for
/// longest is forgotten, so a spray of addresses cannot lock out new ones.
inline constexpr std::size_t kMaxHttpRateBuckets = 4096;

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

/// How long a stop waits for queued captures. Past it, the transfer in flight
/// is aborted and the rest of the queue is dropped and counted, so a queue of
/// tarpit URLs cannot outlast the container's stop grace period.
inline constexpr long kCaptureDrainSeconds = 20;

/// Capture jobs waiting for the worker. Past this a URL is refused and counted.
inline constexpr std::size_t kCaptureQueueCapacity = 256;

/// Total quarantine budget and file count a configuration may ask for.
/// The shipped values are the ceiling: a file may keep fewer samples,
/// never more than the audited disk budget.
inline constexpr std::uint64_t kMaxQuarantineTotalBytes = std::uint64_t{2} * 1024 * 1024 * 1024;
inline constexpr std::size_t kMaxQuarantineFiles = 5000;

/// VirusTotal free tier allowances. A configuration may spend less of
/// the key's budget, never more than the tier grants.
inline constexpr std::size_t kMaxVtRequestsPerMinute = 4;
inline constexpr std::size_t kMaxVtRequestsPerDay = 500;

/// Hashes waiting for a VirusTotal lookup. The free tier answers four a
/// minute, so this is about a quarter of an hour of backlog; past it a hash
/// gets a rate_limited lookup event instead of a place in the queue.
inline constexpr std::size_t kVtQueueCapacity = 64;

/// Longest Content-Type kept from a download. The attacker's server chose it.
inline constexpr std::size_t kMaxCaptureContentType = 256;

// --- Events ----------------------------------------------------------------

/// Longest value kept for any single free form string field in an event.
inline constexpr std::size_t kMaxEventStringField = 8192;

/// Events buffered between the producers and the writer thread. Past this,
/// events are dropped and counted, which degrades telemetry under a flood but
/// never memory.
inline constexpr std::size_t kEventBusCapacity = 8192;

/// Bytes the event bus may hold, so a few huge events cannot use the memory
/// the count above allows for many small ones.
inline constexpr std::size_t kMaxEventBusBytes = std::size_t{32} * 1024 * 1024;

/// How long an authentication or capture event waits for room in a full bus
/// before it is dropped and counted. A stalled disk must not hang sessions.
inline constexpr long kEventPublishWaitMillis = 2000;

/// Bytes the event log file may reach before the sink rotates it
/// aside itself. logrotate's maxsize is the same 100M, but it runs on
/// a timer: a botnet flooding events between runs could fill the
/// volume first. The sink keeps one rotated file, so the log's disk
/// use is bounded by twice this, whatever the flood.
inline constexpr std::uint64_t kMaxEventLogBytes = std::uint64_t{100} * 1024 * 1024;

/// Event log text the sink holds while the disk refuses it (a full
/// volume, an I/O error). Past this, new events are dropped and counted
/// as write failures: memory must not grow with a flood the disk cannot
/// take.
inline constexpr std::size_t kMaxEventSinkPendingBytes = std::size_t{8} * 1024 * 1024;

/// Smallest event log cap a configuration may ask for. Below this a
/// cap is not a stricter limit but a self-inflicted denial of
/// telemetry: every few events rotate the log and discard the
/// previous rotated file, so the record of an attack destroys
/// itself as fast as it is written. A configuration below the floor
/// is raised to it, with a warning, as one above the ceiling is
/// lowered.
inline constexpr std::uint64_t kMinEventLogBytes = std::uint64_t{1024} * 1024;

/// Events between flushes of the event log. Flushing less often than the
/// bus holds is meaningless, and a huge value would leave the last
/// events in a stdio buffer through a crash.
inline constexpr std::size_t kMaxFlushEvery = kEventBusCapacity;

}  // namespace arapuca::limits
