#!/usr/bin/env python3
"""Copy the samples the sensor quarantined into a private Azul instance.

Azul is the malware analysis platform of the Australian Cyber Security Centre;
its dispatcher takes a file over HTTP, stores it and publishes an event to
Kafka for the analysis plugins. This tool feeds it the sensor's catch.

It pulls; the sensor never pushes. Safety invariant S4 says the sensor has no
upload path, and it still has none: this runs on the machine that hosts Azul,
copies the encrypted archives off the VPS over SSH, and only then opens them.
Two steps, each its own subcommand, so either can be run and checked alone:

    pull   rsync the quarantine (archives and their .zip.json sidecars) from
           the VPS into a local directory. The archives stay encrypted.
    push   for every archive not yet sent, decrypt it in memory, upload the
           bytes to the dispatcher and publish a "sourced" binary event.

    sync   pull, then push.

The plaintext of a sample is never written to disk here. It exists as bytes in
this process, between the archive and the HTTP body, and nowhere else.

The source address of the attacker is left out of the event. Azul gets what
the analysis needs: the sample, the URL it was fetched from, the sensor, the
session and the time.

A sample's identity is its content hash, deliberately. The same bytes
captured again, even with better provenance (a fuller URL, a named sensor),
are the same sample and are not sent again: Azul keys analysis on the hash,
and a second event would restate the first with different references. The
cost is real and accepted: the richer provenance of a recapture stays in
the local sidecar and never reaches Azul. Sending it would need Azul to
merge references per hash, which is a contract this tool does not assume.

Environment:
    ARAPUCA_QUARANTINE_PASSWORD   the archive password the sensor was given
    ARAPUCA_SSH_HOST              the VPS address, for pull (never committed)
"""

from __future__ import annotations

import argparse
import contextlib
import fcntl
import hashlib
import ipaddress
import json
import os
import pathlib
import re
import select
import shlex
import signal
import stat
import subprocess
import sys
import threading
import time
import unicodedata
import urllib.parse
import zlib
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, BinaryIO, NamedTuple

import pyzipper  # type: ignore[import-untyped]
import requests

SOURCE = "arapuca"
LABEL = "content"
AUTHOR = {"name": "arapuca-sync", "version": "1.0.0", "category": "loader"}
DEFAULT_DISPATCHER = "http://127.0.0.1:8111"
DEFAULT_REMOTE_DIR = "/var/lib/arapuca/quarantine"
# Samples stored before the quarantine password became configurable were
# written with this one, and with the legacy ZipCrypto cipher.
LEGACY_PASSWORD = "infected"
# The sensor caps a download well below this; anything bigger is not one of
# its archives and is not read into memory.
MAX_SAMPLE_BYTES = 64 * 1024 * 1024
# An archive holds one sample, compressed or not, plus a few hundred bytes of
# headers. Bigger than this, it is not one of the sensor's, and neither rsync
# nor push touches it.
MAX_ARCHIVE_BYTES = MAX_SAMPLE_BYTES + 1024 * 1024
# How much is inflated at a time. Reading the entry whole would let the
# decompressor build its full output before any cap could look at it.
READ_CHUNK_BYTES = 1024 * 1024
STATE_FILE = ".azul-sent.json"
LOCK_FILE = ".azul-sync.lock"
# Samples whose archive keeps failing: they no longer fail every run, and
# wait there until --retry-dead.
DEAD_LETTER_FILE = ".azul-dead-letter.json"
DEAD_LETTER_VERSION = 1
DEAD_AFTER_ATTEMPTS = 3
# A dispatcher answer is stream metadata or a pair of counters: kilobytes,
# not megabytes. The cap is read, not declared, so a slow drip or an endless
# body cannot hold the run lock while it arrives.
MAX_REPLY_BYTES = 256 * 1024
# Refusals of this sample that will be the same tomorrow: too large, or
# unprocessable. Retrying them every run fails the run forever and teaches
# the operator to ignore the alert, so the sample is set aside with the
# status recorded, like an archive failure, and --retry-dead is the way
# back once the cause is fixed.
PERMANENT_STATUSES = frozenset({413, 422})
# Refusals of the run, not of the sample: bad credentials or no such
# endpoint refuse every sample the same way. Setting samples aside for
# them quarantined the whole backlog in silence behind one wrong
# password, so these abort the run at the first one and set nothing aside.
CONFIGURATION_STATUSES = frozenset({401, 403, 404})
# Consecutive delivery failures that stop a run. A dispatcher that is down
# or misconfigured fails every sample the same way; trying them all burns
# the lock for hours and, for permanent refusals, would set the whole
# quarantine aside in one run before anyone saw the first error.
DELIVERY_FAILURE_LIMIT = 3
# A push run gives up after this long, naming what is left. One sample can
# hold the lock for its two request timeouts; a large backlog against a
# sick dispatcher must not hold it all day.
PUSH_DEADLINE_SECONDS = 3600
# The in-flight sample, journaled before it is sent. See push_samples.
JOURNAL_FILE = ".azul-journal.json"
JOURNAL_VERSION = 1
# Samples prune has deleted here. pull leaves them on the VPS, where the
# sensor's own budget evicts them in time; without this list rsync would copy
# them straight back.
PRUNED_FILE = ".azul-pruned.json"
# Version 2 records the pruned samples per dispatcher: a sample pruned
# after reaching one Azul must still be pullable for a different Azul
# that never received it. Version 1 was one global list; it is read as
# applying to every dispatcher, because which one it belonged to is not
# recorded and guessing would resurrect samples for the wrong Azul.
PRUNED_VERSION = 2
PRUNED_LEGACY_DESTINATION = "*"
DEFAULT_PRUNE_DAYS = 30
# rsync gives up after this long with no data moving either way, and ssh after
# this long without an answer to its keepalives: a VPS that stops answering
# ends the pull instead of holding it, and the lock, forever. The whole pull
# is capped too, well above what the quarantine's budget takes to copy.
RSYNC_IDLE_SECONDS = 120
SSH_CONNECT_SECONDS = 15
SSH_KEEPALIVE_SECONDS = 15
SSH_KEEPALIVE_MISSES = 4
PULL_TOTAL_SECONDS = 3600
STATE_VERSION = 3
# Accepted sends since the last compaction, one line each, appended and
# fsynced per sample. Rewriting and fsyncing the whole state per sample
# was O(N^2) in the backlog; the journal covers the in-flight sample and
# this log covers the accepted ones, so neither window needs the rewrite.
SENT_LOG_FILE = ".azul-sent.log"
# One pull never transfers more than this. The sensor's own quarantine
# budget is 2 GiB (config/arapuca.yaml), so a healthy pull fits; a
# compromised VPS offering more is refused before anything moves.
MAX_PULL_BYTES = 2 * 1024 * 1024 * 1024
# The dry-run listing is one short line per file and the quarantine
# holds at most a few thousand; past this the VPS is not describing a
# quarantine, and the listing is stopped instead of buffered whole.
MAX_LISTING_BYTES = 4 * 1024 * 1024
# How much of rsync's stderr is kept. The first bytes name the failure;
# the rest is drained and dropped, never written to disk.
MAX_STDERR_BYTES = 65536
SHA256 = re.compile(r"[0-9a-f]{64}")
# The control files hold one hash per sample, so even a large quarantine
# keeps them small. The cap is what lets them be read like a sidecar: a
# regular file, opened without following a symlink or blocking on a FIFO.
MAX_CONTROL_BYTES = 64 * 1024 * 1024
# Work factor for the dead-letter password fingerprint. It is deliberately
# slow: the fingerprint sits beside archives encrypted with that password,
# and a fast hash of it would be a cheaper way to guess the password than
# the archive itself is.
PASSWORD_FINGERPRINT_ITERATIONS = 100_000
# A sidecar the sensor writes is under half a kilobyte. Anything far past that
# was not written by it, and is not parsed.
MAX_SIDECAR_BYTES = 64 * 1024
MAX_NAME_CHARS = 255
MAX_URL_CHARS = 2048
# The sensor's own name and the session's ULID: plain tokens, nothing else.
TOKEN = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
RFC3339_UTC = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z")
URL_SCHEME = re.compile(r"[a-z][a-z0-9+.-]*")
# Control, format (bidi overrides, zero width), surrogate, private use,
# unassigned, and line or paragraph separators. None belongs in a file name
# or a URL, and in a terminal some of them are commands.
UNPRINTABLE = frozenset({"Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp"})


class SyncError(Exception):
    """A sample that could not be sent. The run reports it and goes on."""


class PermanentRefusal(SyncError):
    """The dispatcher refused this sample in a way retrying will not change."""

    def __init__(self, message: str, status: int) -> None:
        super().__init__(message)
        self.status = status


class ConfigurationRefusal(PermanentRefusal):
    """The dispatcher refused the run itself: credentials or endpoint.

    Every sample would meet the same answer, so the run aborts and no
    sample is set aside for a cause that is not its own."""


class AmbiguousReply(SyncError):
    """An answer that does not prove the event was refused.

    A success status with a body that cannot be read as acceptance may
    still have been accepted, so the journal stays and the run stops
    rather than erasing the only record and sending the sample again
    under a new timestamp."""


class JournalWriteError(SyncError):
    """The journal could not be advanced after the dispatcher answered.

    The older journal on disk is still the resume record, so it stays
    and the run stops; erasing it would resend what may already be in
    Azul."""


class QuotaExceeded(SyncError):
    """A pull refused or stopped by the transfer quota.

    Its own type so sync can still push what is already local instead
    of deadlocking: a backlog that never pushes never prunes, and the
    quota then refuses every later pull too."""


@dataclass(frozen=True)
class Sample:
    sha256: str
    archive: pathlib.Path
    metadata: dict[str, Any]


def now_rfc3339() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _json_loads(text: str | bytes) -> Any:
    """json.loads, with absurd nesting reported as the parse error it is.

    A sidecar or control file nested tens of thousands deep raised
    RecursionError out of the loaders, past every handler that expected
    ValueError, and took the whole run down with a traceback instead of
    the clean refusal the file deserved."""
    try:
        return json.loads(text)
    except RecursionError as error:
        raise ValueError("JSON nested too deeply") from error


def printable(text: str, limit: int = 300) -> str:
    """Text safe to print and to hand to Azul: no control or format
    characters, and no longer than limit. Applied to anything that came from
    the VPS, because the attacker chose the file name and the URL, and a
    compromised VPS chooses everything else."""
    kept = "".join(c for c in text if unicodedata.category(c) not in UNPRINTABLE)
    return kept[:limit]


def _clean_name(value: object) -> str | None:
    if not isinstance(value, str):
        return None
    # The last path component only: Azul shows it as a file name.
    base = printable(value.replace("\\", "/").rsplit("/", 1)[-1], MAX_NAME_CHARS)
    return None if base.strip() in ("", ".", "..") else base


def _clean_url(value: object) -> str | None:
    # Refused rather than cut down: a shortened or filtered URL would be a
    # different indicator. The exceptions are the userinfo, the query and
    # the fragment, which are stripped: each may carry a credential or a
    # token somebody reused (a signed download URL is mostly token), and
    # the indicator Azul needs is the host and path, not the secret
    # attached to them.
    if (
        not isinstance(value, str)
        or len(value) > MAX_URL_CHARS
        or printable(value, MAX_URL_CHARS) != value
    ):
        return None
    try:
        parts = urllib.parse.urlsplit(value)
        host = parts.hostname
        port = parts.port
    except ValueError:
        return None
    if not URL_SCHEME.fullmatch(parts.scheme) or not parts.netloc or not host:
        return None
    netloc = f"[{host}]" if ":" in host else host
    if port is not None:
        netloc = f"{netloc}:{port}"
    return urllib.parse.urlunsplit((parts.scheme, netloc, parts.path, "", ""))


def _clean_token(value: object) -> str | None:
    return value if isinstance(value, str) and TOKEN.fullmatch(value) else None


def _clean_timestamp(value: object) -> str | None:
    if not isinstance(value, str) or not RFC3339_UTC.fullmatch(value):
        return None
    try:
        datetime.fromisoformat(value)
    except ValueError:
        return None
    return value


def clean_metadata(raw: dict[str, Any]) -> tuple[dict[str, Any], list[str]]:
    """The sidecar fields this tool uses, each checked against the shape the
    sensor writes. A field that does not fit is dropped, not repaired, and
    named in the second value; the sample itself still goes. Fields the tool
    does not use (src_ip among them) are not carried at all."""
    cleaners: dict[str, Callable[[object], str | None]] = {
        "original_name": _clean_name,
        "url": _clean_url,
        "sensor": _clean_token,
        "session_id": _clean_token,
        "stored_at": _clean_timestamp,
    }
    clean: dict[str, Any] = {"sha256": raw["sha256"]}
    dropped: list[str] = []
    for key, cleaner in cleaners.items():
        if raw.get(key) is None:
            continue
        value = cleaner(raw[key])
        if value is None:
            dropped.append(key)
        else:
            clean[key] = value
    return clean, dropped


# ---------- pull ----------


def pull_command(
    host: str,
    port: int,
    key: pathlib.Path,
    remote_dir: str,
    local_dir: pathlib.Path,
    *,
    exclude_from_stdin: bool = False,
) -> list[str]:
    """The rsync that copies the quarantine down. Built apart from running it
    so the exact command can be tested and printed with --dry-run.

    The quarantine is root only on the VPS, so rsync runs there under sudo.
    Only archives and sidecars are copied: the budget file and anything else
    the sensor keeps beside them stay where they are."""
    # A leading dash would reach rsync as an option, not a host.
    if not re.fullmatch(r"[A-Za-z0-9\[_][A-Za-z0-9.:\-\[\]@_]*", host):
        raise SyncError(f"refusing an SSH host with unexpected characters: {host!r}")
    # The remote directory reaches a shell on the VPS (rsync runs there
    # under sudo), so it is validated as a plain absolute path, and
    # --protect-args below sends it as one argument besides: quoting it
    # by hand broke a directory with a space against a real rsync, which
    # split the quoted path anyway. Either layer alone would do today,
    # and neither is trusted to be the only one tomorrow, when a
    # scheduler may build these values.
    remote = remote_dir.rstrip("/")
    if (
        not remote.startswith("/")
        or not re.fullmatch(r"/[A-Za-z0-9 ._/-]*", remote)
        or ".." in remote.split("/")
    ):
        raise SyncError(
            f"refusing a remote directory that is not a plain absolute path: {remote_dir!r}"
        )
    # -F /dev/null: ~/.ssh/config is the operator's interactive setup and may
    # weaken checking or redirect the connection; this run states its own.
    # StrictHostKeyChecking=yes fails loudly on an unknown or changed host
    # key instead of trusting whoever answers first; the operator records
    # the VPS key in known_hosts once, by hand, before scheduling this.
    ssh = (
        f"ssh -F /dev/null -i {shlex.quote(str(key))} -p {port} -o BatchMode=yes"
        f" -o StrictHostKeyChecking=yes"
        f" -o ConnectTimeout={SSH_CONNECT_SECONDS}"
        f" -o ServerAliveInterval={SSH_KEEPALIVE_SECONDS}"
        f" -o ServerAliveCountMax={SSH_KEEPALIVE_MISSES}"
    )
    return [
        "rsync",
        "-a",
        # Size and mtime agreeing is not the same bytes: a copy corrupted
        # in place at the same size would never be recopied without this.
        "--checksum",
        # The remote path as one argument, spaces and all; see above.
        "--protect-args",
        "--chmod=D700,F600",
        "-e",
        ssh,
        "--rsync-path=sudo rsync",
        f"--timeout={RSYNC_IDLE_SECONDS}",
        # -a would copy a symlink as a symlink, and push would then read
        # through it to a file on this machine. Regular files only, and none
        # past the size an archive can have.
        "--no-links",
        "--no-devices",
        "--no-specials",
        f"--max-size={MAX_ARCHIVE_BYTES}",
        # What prune deleted, read from stdin. Before the includes: rsync
        # takes the first rule that matches.
        *(["--exclude-from=-"] if exclude_from_stdin else []),
        "--include=*.zip",
        "--include=*.zip.json",
        "--exclude=*",
        f"{host}:{remote}/",
        f"{local_dir}/",
    ]


def _pull_listing(command: list[str]) -> list[str]:
    """The same rsync as a dry run that only lists what would move, as
    "<bytes>\t<name>" lines. The listing runs first so the transfer can be
    refused whole, past the quota, instead of discovered halfway.
    --max-size is dropped for the listing only: with it, rsync does not
    list the oversized archives it skips, and they would stay invisible;
    the real pull keeps the cap."""
    rest = [part for part in command[1:] if not part.startswith("--max-size=")]
    return [command[0], "--dry-run", "--out-format=%l\t%n", *rest]


class PullResult(NamedTuple):
    returncode: int
    stdout: bytes
    stderr: str


def _directory_bytes(directory: pathlib.Path) -> int:
    total = 0
    with contextlib.suppress(OSError):
        for entry in directory.iterdir():
            with contextlib.suppress(OSError):
                if entry.is_file() and not entry.is_symlink():
                    total += entry.lstat().st_size
    return total


def _run_pull_process(
    command: list[str],
    *,
    input_bytes: bytes | None,
    env: dict[str, str],
    timeout: float,
    stdout_cap: int,
    watch_dir: pathlib.Path | None = None,
    watch_quota: int | None = None,
) -> PullResult:
    """Run rsync with its output and its footprint bounded while it runs.

    The listing was buffered whole, so a VPS describing a million files
    spent this machine's memory before the quota ever looked at it; and
    the quota was checked against the listing, then the transfer ran
    unwatched, so files that grew between the two moved past it. Here
    stdout is read under a cap and stopped past it, and the local
    directory's growth is watched against the quota and the transfer
    killed past it. The watch polls, so the overshoot is bounded by
    what arrives between polls, not by the whole quarantine.

    stderr is drained through a pipe under the same kind of cap: it used
    to land in a temporary file unbounded, so a VPS (or a broken rsync)
    writing errors forever filled the disk of the machine that hosts
    Azul while the pull held the lock. Only the first bytes are kept,
    which is where rsync names what failed; the rest is read and
    dropped so the writer never blocks on a full pipe.

    The child runs in its own session and a stop kills the whole
    group: killing rsync alone left its ssh child orphaned, still
    connected to the VPS and still able to write."""
    before = _directory_bytes(watch_dir) if watch_dir is not None else 0
    process = subprocess.Popen(
        command,
        stdin=subprocess.PIPE if input_bytes is not None else subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
        start_new_session=True,
    )
    assert process.stdout is not None and process.stderr is not None

    def stop() -> None:
        with contextlib.suppress(ProcessLookupError, PermissionError):
            os.killpg(process.pid, signal.SIGKILL)
        process.wait()

    def feed() -> None:
        if input_bytes is not None and process.stdin is not None:
            with contextlib.suppress(BrokenPipeError, OSError):
                process.stdin.write(input_bytes)
            with contextlib.suppress(OSError):
                process.stdin.close()

    stderr_chunks: list[bytes] = []
    stderr_total = 0

    def drain_stderr() -> None:
        nonlocal stderr_total
        assert process.stderr is not None
        while chunk := process.stderr.read(65536):
            if stderr_total < MAX_STDERR_BYTES:
                stderr_chunks.append(chunk[: MAX_STDERR_BYTES - stderr_total])
            stderr_total += len(chunk)

    writer = threading.Thread(target=feed, daemon=True)
    reader = threading.Thread(target=drain_stderr, daemon=True)
    writer.start()
    reader.start()
    chunks: list[bytes] = []
    total = 0
    deadline = time.monotonic() + timeout
    stdout_fd = process.stdout.fileno()
    os.set_blocking(stdout_fd, False)
    try:
        while True:
            if time.monotonic() > deadline:
                stop()
                raise subprocess.TimeoutExpired(command, timeout)
            if (
                watch_dir is not None
                and watch_quota is not None
                and _directory_bytes(watch_dir) - before > watch_quota
            ):
                stop()
                raise QuotaExceeded(
                    f"stopping the pull: the transfer grew past the {watch_quota} "
                    "byte quota (--max-pull-bytes) while it ran; what arrived "
                    "stays, and the next pull resumes by checksum"
                )
            ready, _, _ = select.select([stdout_fd], [], [], 0.2)
            if ready:
                try:
                    chunk = os.read(stdout_fd, 65536)
                except BlockingIOError:
                    continue
                if not chunk:
                    break
                total += len(chunk)
                if total > stdout_cap:
                    stop()
                    raise SyncError(
                        f"stopping the pull: the listing is over {stdout_cap} bytes, "
                        "which no quarantine this sensor keeps produces"
                    )
                chunks.append(chunk)
            elif process.poll() is not None:
                # Drain what is left, then finish. The descriptor is
                # non-blocking and the process being gone does not mean
                # data is waiting: an empty pipe raises BlockingIOError
                # here, which used to escape as a traceback.
                try:
                    chunk = os.read(stdout_fd, 65536)
                except BlockingIOError:
                    break
                if not chunk:
                    break
                total += len(chunk)
                if total > stdout_cap:
                    stop()
                    raise SyncError(
                        f"stopping the pull: the listing is over {stdout_cap} bytes, "
                        "which no quarantine this sensor keeps produces"
                    )
                chunks.append(chunk)
    finally:
        process.stdout.close()
    returncode = process.wait()
    writer.join(timeout=1)
    reader.join(timeout=5)
    process.stderr.close()
    stderr = b"".join(stderr_chunks).decode("utf-8", "replace")
    return PullResult(returncode, b"".join(chunks), stderr)


def pull(args: argparse.Namespace) -> int:
    host = args.host or os.environ.get("ARAPUCA_SSH_HOST", "")
    if not host:
        print("pull needs --host or ARAPUCA_SSH_HOST", file=sys.stderr)
        return 2
    local_dir: pathlib.Path = args.local_dir
    # A dry run creates nothing: it used to mkdir the local directory,
    # so checking a command left a directory behind. The pruned list is
    # read when the directory exists, and is empty when it does not.
    if not args.dry_run:
        local_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    destination = destination_key(getattr(args, "dispatcher", DEFAULT_DISPATCHER))
    pruned = (
        pruned_for(load_pruned(local_dir / PRUNED_FILE), destination)
        if local_dir.is_dir()
        else set()
    )
    command = pull_command(
        host, args.port, args.key, args.remote_dir, local_dir, exclude_from_stdin=bool(pruned)
    )
    if args.dry_run:
        # The key path is the operator's, not the command's business to
        # print into a log or a paste.
        shown = [part.replace(str(args.key), "<key>") for part in command]
        print(" ".join(shown))
        if pruned:
            print(f"(with {len(pruned)} pruned sample(s) excluded on stdin)")
        return 0
    excluded = "".join(f"/{sha}.zip\n/{sha}.zip.json\n" for sha in sorted(pruned))
    # A minimal environment: rsync and ssh need a PATH and a HOME (for
    # known_hosts), and nothing else this process holds. In particular the
    # quarantine password, which lives in this environment for push, is not
    # handed to a subprocess that talks to the network.
    environment = {
        name: os.environ[name]
        for name in ("PATH", "HOME", "LANG", "LC_ALL", "TZ")
        if name in os.environ
    }
    quota = getattr(args, "max_pull_bytes", MAX_PULL_BYTES)
    try:
        listing = _run_pull_process(
            _pull_listing(command),
            input_bytes=excluded.encode() if pruned else None,
            env=environment,
            timeout=PULL_TOTAL_SECONDS,
            stdout_cap=MAX_LISTING_BYTES,
        )
        if listing.returncode not in (0, 23, 24):
            sys.stderr.write(printable(listing.stderr, 2000))
            return listing.returncode
        transfer = 0
        oversized: list[str] = []
        oversized_count = 0
        for line in listing.stdout.decode("utf-8", "replace").splitlines():
            size_text, _, name = line.partition("\t")
            if not size_text.isdigit() or "/" in name:
                continue
            size = int(size_text)
            if size > MAX_ARCHIVE_BYTES and name.endswith((".zip", ".zip.json")):
                # --max-size keeps it on the VPS, sidecars included, so
                # it must not count against the quota either: an
                # oversized sidecar counted there refused pulls for
                # bytes that would never move. It is named here instead
                # of vanishing, because a file past the cap is either a
                # sensor bug or somebody else's file in the quarantine.
                oversized_count += 1
                if len(oversized) < 5:
                    oversized.append(printable(name))
                continue
            transfer += size
        if oversized_count:
            shown_names = ", ".join(oversized) + (
                ", ..." if oversized_count > len(oversized) else ""
            )
            print(
                f"note: {oversized_count} oversized file(s) past "
                f"{MAX_ARCHIVE_BYTES} bytes stay on the VPS: {shown_names}",
                file=sys.stderr,
            )
        if transfer > quota:
            raise QuotaExceeded(
                f"refusing the pull: {transfer} bytes would move, past the "
                f"{quota} byte quota (--max-pull-bytes); nothing was transferred"
            )
        # The listing is a promise the VPS can break by growing files
        # before the transfer; the watch holds the quota while it runs.
        result = _run_pull_process(
            command,
            input_bytes=excluded.encode() if pruned else None,
            env=environment,
            timeout=PULL_TOTAL_SECONDS,
            stdout_cap=MAX_LISTING_BYTES,
            watch_dir=local_dir,
            watch_quota=quota,
        )
        if result.stderr:
            sys.stderr.write(printable(result.stderr, 2000))
        return result.returncode
    except subprocess.TimeoutExpired as error:
        raise SyncError(f"pull still running after {PULL_TOTAL_SECONDS} s, stopped") from error


@contextlib.contextmanager
def run_lock(local_dir: pathlib.Path) -> Iterator[None]:
    """One run at a time per local directory. Two at once would publish two
    events for the same sample and race on the state file. The lock is the
    kernel's (flock), so a run that dies, however it dies, releases it; the
    file itself stays, since removing it would let a third run lock a new
    file while the second still holds the old one."""
    try:
        fd = os.open(local_dir / LOCK_FILE, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    except OSError as error:
        raise SyncError(f"cannot open the lock file in {local_dir}: {error.strerror}") from error
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise SyncError(f"another run is using {local_dir}; try again when it ends") from error
        yield
    finally:
        os.close(fd)


# ---------- push ----------


def open_regular(path: pathlib.Path, limit: int) -> BinaryIO:
    """Open path for reading only if it is a regular file no bigger than
    limit. A symlink is refused, not followed, whatever pulled it in; a FIFO
    is refused without blocking on it."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise SyncError(f"{path.name} is not a regular file")
        if info.st_size > limit:
            raise SyncError(f"{path.name} is {info.st_size} bytes, over {limit}")
        return os.fdopen(fd, "rb")
    except BaseException:
        os.close(fd)
        raise


def _note_ignored(local_dir: pathlib.Path) -> None:
    """Name what push will not look at, once, in aggregate.

    Only the top level is read, and only <sha256>.zip names. A sample copied
    into a subdirectory, renamed, or upper-cased by whatever moved it used
    to vanish without a word and the run still ended in success. Ordinary
    neighbours (the state files, sidecars) are not named: they are expected
    there, and a note about them every run would teach the operator to skip
    the notes that matter."""
    ignored: list[str] = []
    nested: list[str] = []
    for entry in sorted(local_dir.iterdir(), key=lambda item: item.name):
        if entry.is_dir() and not entry.is_symlink():
            for root, _dirs, files in os.walk(entry):
                for name in files:
                    if name.lower().endswith(".zip"):
                        nested.append(
                            printable(str(pathlib.Path(root, name).relative_to(local_dir)))
                        )
                if len(nested) > 100:
                    break
            continue
        if entry.name.lower().endswith(".zip") and not (
            entry.name.endswith(".zip") and SHA256.fullmatch(entry.name.removesuffix(".zip"))
        ):
            ignored.append(printable(entry.name))
    if ignored:
        shown = ", ".join(ignored[:5]) + (", ..." if len(ignored) > 5 else "")
        print(
            f"note: ignoring {len(ignored)} file(s) not named <sha256>.zip: {shown}",
            file=sys.stderr,
        )
    if nested:
        shown = ", ".join(nested[:5]) + (", ..." if len(nested) > 5 else "")
        print(
            f"note: ignoring {len(nested)} archive(s) in subdirectories, "
            f"only the top level is read: {shown}",
            file=sys.stderr,
        )


def find_samples(local_dir: pathlib.Path) -> tuple[list[Sample], list[tuple[str, str]]]:
    """Archives with a readable sidecar whose hash matches the file name, and
    the archives turned away, with why. One without such a sidecar is not
    sent: the sidecar is where the provenance lives, and a sample without
    provenance is not worth a guess. It still counts against the run, so a
    quarantine that cannot be read does not end in success."""
    samples = []
    rejected: list[tuple[str, str]] = []
    _note_ignored(local_dir)
    for archive in sorted(local_dir.glob("*.zip")):
        sha = archive.name.removesuffix(".zip")
        if not SHA256.fullmatch(sha):
            continue
        sidecar = archive.with_name(archive.name + ".json")
        try:
            with open_regular(sidecar, MAX_SIDECAR_BYTES) as handle:
                text = handle.read(MAX_SIDECAR_BYTES + 1)
            if len(text) > MAX_SIDECAR_BYTES:
                raise ValueError(f"over {MAX_SIDECAR_BYTES} bytes")
            metadata = _json_loads(text.decode("utf-8"))
        except (OSError, ValueError, SyncError) as error:
            reason = printable(str(error))
            rejected.append((sha, f"no readable sidecar ({reason})"))
            continue
        if not isinstance(metadata, dict) or metadata.get("sha256") != sha:
            rejected.append((sha, "sidecar does not name this hash"))
            continue
        clean, dropped = clean_metadata(metadata)
        if dropped:
            print(f"note {sha[:12]}: dropped malformed {', '.join(dropped)}", file=sys.stderr)
        samples.append(Sample(sha, archive, clean))
    return samples, rejected


def inflate(bundle: Any, entry: Any) -> bytes:
    """The entry's bytes, a chunk at a time, stopping at the cap. The header's
    declared size is checked before this, but it is the archive's word only:
    the cap holds on what actually comes out."""
    chunks: list[bytes] = []
    total = 0
    with bundle.open(entry) as stream:
        while chunk := stream.read(READ_CHUNK_BYTES):
            total += len(chunk)
            if total > MAX_SAMPLE_BYTES:
                raise SyncError(f"entry inflates past {MAX_SAMPLE_BYTES} bytes")
            chunks.append(chunk)
    return b"".join(chunks)


def read_sample(archive: pathlib.Path, sha256: str, passwords: Sequence[str]) -> bytes:
    """The one entry of a quarantine archive, decrypted in memory and checked
    against the hash it was stored under. AES and legacy ZipCrypto both open
    through pyzipper."""
    try:
        handle = open_regular(archive, MAX_ARCHIVE_BYTES)
    except OSError as error:
        raise SyncError(f"cannot open the archive: {error.strerror}") from error
    with handle:
        return _read_entry(handle, sha256, passwords)


def _read_entry(handle: BinaryIO, sha256: str, passwords: Sequence[str]) -> bytes:
    last_error: Exception | None = None
    for password in passwords:
        try:
            handle.seek(0)
            with pyzipper.AESZipFile(handle) as bundle:
                entries = [item for item in bundle.infolist() if not item.is_dir()]
                if len(entries) != 1:
                    raise SyncError(f"expected one entry, found {len(entries)}")
                if entries[0].file_size > MAX_SAMPLE_BYTES:
                    raise SyncError(f"entry is {entries[0].file_size} bytes, over the cap")
                bundle.setpassword(password.encode())
                data = inflate(bundle, entries[0])
        except SyncError:
            raise
        except (RuntimeError, ValueError, pyzipper.BadZipFile, zlib.error) as error:
            # A wrong password is a RuntimeError ("Bad password") or a failed
            # MAC; try the next one before giving up. ZipCrypto checks a
            # password against one byte only, so about one wrong password in
            # 256 gets past it and decrypts to garbage: the inflate then fails
            # with zlib.error, which is a wrong password too.
            last_error = error
            continue
        if hashlib.sha256(data).hexdigest() != sha256:
            raise SyncError("decrypted bytes do not match the archive's hash")
        return data
    raise SyncError(f"cannot decrypt: {last_error}")


def binary_event(sample: Sample, stream: dict[str, Any], timestamp: str) -> dict[str, Any]:
    """A "sourced" binary event in the dispatcher's model version 6, the shape
    its own loaders publish: who brought the file in, where from, and the
    stream metadata the upload returned."""
    meta = sample.metadata
    references = {key: str(meta[key]) for key in ("sensor", "session_id", "url") if meta.get(key)}
    captured = str(meta.get("stored_at") or timestamp)
    filename = str(meta.get("original_name") or sample.sha256)
    entity = {k: v for k, v in stream.items() if k not in ("label", "identify_version")}
    entity["datastreams"] = [stream]
    return {
        "model_version": 6,
        "kafka_key": sample.sha256[:32],
        "timestamp": timestamp,
        "author": AUTHOR,
        "action": "sourced",
        "flags": {},
        "source": {
            "name": SOURCE,
            "references": references,
            "path": [
                {
                    "author": AUTHOR,
                    "action": "sourced",
                    "sha256": sample.sha256,
                    "filename": filename,
                    "size": stream.get("size"),
                    "file_format": stream.get("file_format"),
                    "timestamp": captured,
                }
            ],
            "timestamp": captured,
        },
        "entity": entity,
    }


def check_dispatcher(dispatcher: str, allow_plain_http: bool) -> None:
    """Refuse a dispatcher URL that would carry malware in the clear across a
    network. Plain HTTP is fine to this machine's loopback, which is where
    the dispatcher runs; anywhere else it takes HTTPS, or the operator saying
    so with --allow-plain-http."""
    text = dispatcher.strip()
    if printable(text, len(text)) != text:
        raise SyncError(f"refusing a dispatcher URL with unprintable characters: {dispatcher!r}")
    parts = urllib.parse.urlsplit(text)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise SyncError(f"the dispatcher must be an http:// or https:// URL, not {dispatcher!r}")
    if parts.username or parts.password:
        raise SyncError("the dispatcher URL must not carry credentials")
    if parts.query or parts.fragment:
        # The destination is recorded in the state, the journal and the
        # dead-letter file and printed in notes; a token in the query
        # would be copied into all of them.
        raise SyncError("the dispatcher URL must not carry a query or fragment")
    if parts.scheme == "https" or allow_plain_http:
        return
    host = parts.hostname
    try:
        loopback = ipaddress.ip_address(host).is_loopback
    except ValueError:
        loopback = host == "localhost"
    if not loopback:
        raise SyncError(
            f"refusing plain HTTP to {host}: the samples would cross the network in the "
            "clear. Use https://, or pass --allow-plain-http if that network is yours"
        )


def _reply(
    response: requests.Response, what: str, *, deadline_seconds: float = 120.0
) -> tuple[int, dict[str, Any]]:
    """The dispatcher's JSON answer and its status, or a SyncError that says
    what came back instead. A redirect is not followed, so it lands here
    too: following one would send the sample a second time, to wherever the
    redirect pointed.

    The body is read under a cap, chunk by chunk: the answer is metadata,
    and a body that keeps arriving must not hold the run lock while it
    does. The cap is bytes and time both: a drip under the byte cap held
    the lock for as long as it dripped, so the whole answer has a
    deadline. 200, 201 and 204 are successes; 204 carries no body, and
    the caller decides whether an empty answer proves enough for its
    step. An error status is a refusal the dispatcher answered; a
    success status whose body cannot be read is ambiguous, because the
    event may have been taken before the answer broke."""
    try:
        if 300 <= response.status_code < 400:
            location = printable(response.headers.get("Location", ""), 200)
            raise SyncError(
                f"{what}: HTTP {response.status_code} redirect to {location!r} not followed"
            )
        chunks: list[bytes] = []
        total = 0
        deadline = time.monotonic() + deadline_seconds
        for chunk in response.iter_content(8192):
            if time.monotonic() > deadline:
                raise AmbiguousReply(
                    f"{what}: the answer did not finish within {deadline_seconds:g} s "
                    "(deadline); whether it was accepted is unknown"
                )
            total += len(chunk)
            if total > MAX_REPLY_BYTES:
                raise AmbiguousReply(f"{what}: the answer is over {MAX_REPLY_BYTES} bytes")
            chunks.append(chunk)
        raw = b"".join(chunks)
        if response.status_code not in (200, 201, 204):
            detail = printable(raw.decode("utf-8", "replace"), 200)
            message = f"{what}: HTTP {response.status_code} {detail}"
            if response.status_code in CONFIGURATION_STATUSES:
                raise ConfigurationRefusal(message, response.status_code)
            if response.status_code in PERMANENT_STATUSES:
                raise PermanentRefusal(message, response.status_code)
            raise SyncError(message)
        if not raw.strip():
            return response.status_code, {}
        try:
            body = _json_loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError) as error:
            raise AmbiguousReply(f"{what}: the answer is not JSON") from error
        if not isinstance(body, dict):
            raise AmbiguousReply(f"{what}: the answer is not a JSON object")
        return response.status_code, body
    finally:
        response.close()


def send(
    http: requests.Session,
    dispatcher: str,
    sample: Sample,
    data: bytes,
    timestamp: str,
    *,
    stream: dict[str, Any] | None = None,
    on_phase: Callable[[str, dict[str, Any]], None] | None = None,
) -> None:
    """Upload the sample (unless a journaled upload already stored it) and
    publish its event. on_phase is told "uploaded" once the dispatcher
    holds the bytes and "accepted" once it confirms the event, so the
    caller can journal each step before the next one risks it."""
    base = dispatcher.rstrip("/")
    if stream is None:
        upload = http.post(
            f"{base}/api/v3/stream/{SOURCE}/{LABEL}",
            data=data,
            timeout=120,
            allow_redirects=False,
            stream=True,
        )
        _, answer = _reply(upload, "upload refused", deadline_seconds=120)
        found = answer.get("data")
        if not isinstance(found, dict):
            raise AmbiguousReply("upload refused: the answer has no stream metadata")
        stream = found
        if stream.get("sha256") != sample.sha256:
            raise AmbiguousReply("the dispatcher stored a different hash than was sent")
        if stream.get("size") != len(data):
            raise AmbiguousReply(
                f"the dispatcher stored {stream.get('size')!r} bytes, {len(data)} were sent"
            )
        if on_phase is not None:
            on_phase("uploaded", stream)

    event = binary_event(sample, stream, timestamp)
    published = http.post(
        f"{base}/api/v2/event",
        params={"model": "binary", "sync": "true"},
        json=[event],
        timeout=60,
        allow_redirects=False,
        stream=True,
    )
    status, answer = _reply(published, "event refused", deadline_seconds=60)
    # An answer that counts a failure beside the success is not a success,
    # whatever total_ok says; and a bare 204, with no counters to contradict
    # it, is the dispatcher saying the event was taken.
    failures = answer.get("total_failures", 0)
    accepted = (status == 204 and not answer) or (
        type(answer.get("total_ok")) is int
        and answer["total_ok"] == 1
        and type(failures) is int
        and failures == 0
    )
    if not accepted:
        # Counters that count a failure are a refusal the dispatcher
        # answered. Counters that are absent or unreadable prove
        # nothing either way, and the journal stays for those.
        if type(failures) is int and failures > 0:
            raise SyncError(f"event not published: {printable(json.dumps(answer), 200)}")
        raise AmbiguousReply(f"event not confirmed: {printable(json.dumps(answer), 200)}")
    if on_phase is not None:
        on_phase("accepted", stream)


def destination_key(dispatcher: str) -> str:
    """The dispatcher as the state records it: scheme and host in lower case,
    no trailing slash, so one Azul is not taken for two.

    The key is written to control files and printed, so it is held to
    printable text with no credentials, query or fragment, the same
    refusal check_dispatcher makes: a destination that cannot be
    printed safely cannot be recorded safely either."""
    text = dispatcher.strip()
    if printable(text, len(text)) != text:
        raise SyncError(f"refusing a dispatcher URL with unprintable characters: {dispatcher!r}")
    parts = urllib.parse.urlsplit(text)
    if parts.username or parts.password or parts.query or parts.fragment:
        raise SyncError("the dispatcher URL must not carry credentials, a query or a fragment")
    return f"{parts.scheme.lower()}://{parts.netloc.lower()}{parts.path.rstrip('/')}"


def _hashes(value: object) -> set[str] | None:
    if not isinstance(value, list):
        return None
    if not all(isinstance(item, str) and SHA256.fullmatch(item) for item in value):
        return None
    return set(value)


def write_durably(path: pathlib.Path, text: str) -> None:
    """Replace path with text so that a crash or a power cut leaves either
    the old file or the new one, whole. The bytes are fsynced before the
    rename and the directory after it; the file is 0600 whatever the umask
    or an earlier copy said, and a symlink in the temporary's place is
    refused rather than written through."""
    staged = path.with_name(path.name + ".tmp")
    try:
        fd = os.open(staged, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8", closefd=False) as handle:
                handle.write(text)
                handle.flush()
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(staged, path)
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    except OSError as error:
        with contextlib.suppress(OSError):
            if staged.is_file() and not staged.is_symlink():
                staged.unlink()
        raise SyncError(f"cannot write {path}: {error.strerror or error}") from error


def _fsync_directory(directory: pathlib.Path) -> None:
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _unlink_durably(path: pathlib.Path) -> None:
    """Remove a control file and fsync the directory after it.

    Without the directory fsync a power cut can resurrect a journal or
    a sent log that was already acted on, and the resurrected record is
    then replayed as if the removal never happened."""
    try:
        path.unlink(missing_ok=True)
        _fsync_directory(path.parent)
    except OSError as error:
        raise SyncError(f"cannot remove {path}: {error.strerror or error}") from error


def _read_control(path: pathlib.Path, label: str, fix: str) -> str | None:
    """A control file's text, or None when there is none yet.

    Read the way a sidecar is: a regular file only, no symlink followed, no
    FIFO to block on, and bytes that are not UTF-8 are the same clean
    refusal as bytes that are not JSON, not a traceback."""
    try:
        with open_regular(path, MAX_CONTROL_BYTES) as handle:
            raw = handle.read(MAX_CONTROL_BYTES + 1)
    except FileNotFoundError:
        return None
    except (OSError, SyncError) as error:
        detail = getattr(error, "strerror", None) or str(error)
        raise SyncError(f"cannot read {label} {path}: {detail}; {fix}") from error
    if len(raw) > MAX_CONTROL_BYTES:
        raise SyncError(f"{label} {path} is over {MAX_CONTROL_BYTES} bytes; {fix}")
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as error:
        raise SyncError(f"{label} {path} is not UTF-8 text; {fix}") from error


def _is_version(value: object, version: int) -> bool:
    # Exactly the integer: 2.0 and true both compare equal to a version
    # number in Python, and neither is a file this tool wrote.
    return type(value) is int and value == version


def _load_state(
    path: pathlib.Path, destination: str, *, adopt_legacy: bool = False
) -> tuple[dict[str, set[str]], bool, dict[str, dict[str, str]]]:
    """What has been sent, per dispatcher, whether the file was legacy, and
    when each sample was sent (empty for records that predate it).

    A missing file is a first run. A file that cannot be read or does not
    parse stops the run: taken as empty, it would send everything again
    without a word.

    The first format was a bare list of hashes with no destination. It
    belongs to whichever dispatcher those samples went to, and only the
    operator knows which: the run that first reads it with a destination
    named adopts it for that destination. The adoption is written back in
    the v2 format before anything is skipped or deleted on its strength,
    because a provisional adoption that lives only in memory is re-decided
    by the next run, which may name a different dispatcher that never
    received the samples, and prune would delete the local copies on that
    guess. When the adoption cannot be recorded the run stops instead of
    acting on the guess."""
    fix = f"move it aside, or rerun with --resend to send everything to {destination} again"
    text = _read_control(path, "the state file", fix)
    if text is None:
        return {}, False, {}
    try:
        data = _json_loads(text)
    except ValueError as error:
        raise SyncError(f"the state file {path} is not valid JSON; {fix}") from error
    legacy = _hashes(data)
    if legacy is not None:
        state = {destination: legacy}
        if not adopt_legacy:
            print(
                f"note: state from before destinations were recorded, taken as "
                f"{destination} for this read only; it is not recorded yet"
            )
            return state, True, {}
        try:
            save_state(path, state)
        except SyncError as error:
            raise SyncError(
                f"the state file {path} predates destinations and its adoption as "
                f"{destination} could not be recorded, so nothing is skipped or "
                f"deleted on that guess: {error}"
            ) from error
        print(
            f"note: state from before destinations were recorded, taken as "
            f"{destination} and recorded as such"
        )
        return state, True, {}
    if isinstance(data, dict) and (
        _is_version(data.get("version"), STATE_VERSION) or _is_version(data.get("version"), 2)
    ):
        recorded = data.get("destinations")
        if isinstance(recorded, dict):
            parsed: dict[str, set[str] | None] = {
                key: _hashes(value) for key, value in recorded.items()
            }
            if None not in parsed.values():
                state = {key: value for key, value in parsed.items() if value is not None}
                return state, False, _sent_at(data.get("sent_at"))
    raise SyncError(f"the state file {path} is not in a format this tool wrote; {fix}")


def _sent_at(value: object) -> dict[str, dict[str, str]]:
    """The sent_at map of a state file, or empty when it predates it.

    A structurally malformed map is dropped whole rather than guessed
    at. A timestamp string that does not parse is kept as it stands:
    prune names it and keeps that sample, where dropping the map would
    fall back to capture age and delete on a record nobody can read."""
    if not isinstance(value, dict):
        return {}
    out: dict[str, dict[str, str]] = {}
    for destination, entries in value.items():
        if not isinstance(destination, str) or not isinstance(entries, dict):
            return {}
        clean = {
            sha: when
            for sha, when in entries.items()
            if isinstance(sha, str) and SHA256.fullmatch(sha) and isinstance(when, str)
        }
        if len(clean) != len(entries):
            return {}
        out[destination] = clean
    return out


def load_state(
    path: pathlib.Path, destination: str, *, adopt_legacy: bool = False
) -> dict[str, set[str]]:
    return _load_state(path, destination, adopt_legacy=adopt_legacy)[0]


def save_state(
    path: pathlib.Path,
    state: dict[str, set[str]],
    sent_at: dict[str, dict[str, str]] | None = None,
) -> None:
    document = {
        "version": STATE_VERSION,
        "destinations": {key: sorted(value) for key, value in sorted(state.items())},
        "sent_at": {
            key: dict(sorted(value.items())) for key, value in sorted((sent_at or {}).items())
        },
    }
    write_durably(path, json.dumps(document, indent=1) + "\n")


def load_sent_log(path: pathlib.Path) -> list[tuple[str, str, str]]:
    """Accepted sends not yet compacted into the state: (destination,
    sha256, when) per line. A torn final line, from a crash mid-append, is
    dropped with a note; any other malformed line stops the run, because
    taken as absent those samples would be sent again."""
    fix = "inspect it, then move it aside once its samples' fate is known"
    text = _read_control(path, "the sent log", fix)
    if text is None or not text:
        return []
    lines = text.split("\n")
    if lines[-1] == "":
        lines.pop()
    elif lines:
        print("note: dropping a torn final line from the sent log", file=sys.stderr)
        lines.pop()
    entries: list[tuple[str, str, str]] = []
    for line in lines:
        parts = line.split("\t")
        if len(parts) != 3 or not SHA256.fullmatch(parts[1]):
            raise SyncError(f"the sent log {path} has a malformed line; {fix}")
        entries.append((parts[0], parts[1], parts[2]))
    return entries


def append_sent_log(path: pathlib.Path, destination: str, sha256: str, when: str) -> None:
    """Record one accepted send durably, in O(1): append, fsync, done."""
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o600)
        try:
            os.fchmod(fd, 0o600)
            # os.write may write part of the line; the rest is not
            # optional, a torn record is a send the next run repeats.
            data = f"{destination}\t{sha256}\t{when}\n".encode()
            while data:
                data = data[os.write(fd, data) :]
            os.fsync(fd)
        finally:
            os.close(fd)
        # The append is durable; the directory entry that names the log
        # must be too, or a power cut loses the file the fsync covered.
        _fsync_directory(path.parent)
    except OSError as error:
        raise SyncError(f"cannot append to the sent log {path}: {error.strerror}") from error


def merge_sent_log(
    local_dir: pathlib.Path,
    state: dict[str, set[str]],
    sent_at: dict[str, dict[str, str]],
) -> None:
    for destination, sha256, when in load_sent_log(local_dir / SENT_LOG_FILE):
        state.setdefault(destination, set()).add(sha256)
        sent_at.setdefault(destination, {})[sha256] = when


def load_dead_letter(path: pathlib.Path) -> dict[str, dict[str, Any]]:
    """Archive failures per sample: attempts, the last error, when. Missing
    is empty; a file that does not parse stops the run, like the state."""
    fix = "move it aside, or rerun with --retry-dead"
    text = _read_control(path, "the dead-letter file", fix)
    if text is None:
        return {}
    try:
        data = _json_loads(text)
    except ValueError as error:
        raise SyncError(f"the dead-letter file {path} is not valid JSON; {fix}") from error
    is_ours = isinstance(data, dict) and _is_version(data.get("version"), DEAD_LETTER_VERSION)
    samples = data.get("samples") if is_ours else None
    if not isinstance(samples, dict):
        raise SyncError(f"the dead-letter file {path} is not in a format this tool wrote; {fix}")
    for sha, record in samples.items():
        attempts = record.get("attempts") if isinstance(record, dict) else None
        valid = (
            SHA256.fullmatch(sha)
            and isinstance(record, dict)
            and type(attempts) is int
            and attempts >= 1
            and isinstance(record.get("error"), str)
            and record.get("kind") in (None, "archive", "delivery-permanent")
            and ("status" not in record or type(record["status"]) is int)
            and all(
                isinstance(record[key], str)
                for key in ("first_at", "last_at", "input", "key", "destination")
                if key in record
            )
        )
        if not valid:
            raise SyncError(f"the dead-letter file {path} has a malformed entry; {fix}")
    return samples


def save_dead_letter(path: pathlib.Path, samples: dict[str, dict[str, Any]]) -> None:
    document = {"version": DEAD_LETTER_VERSION, "samples": dict(sorted(samples.items()))}
    write_durably(path, json.dumps(document, indent=1) + "\n")


def load_journal(path: pathlib.Path) -> dict[str, Any] | None:
    """The sample a previous run was sending when it stopped, or None.

    A file that does not parse stops the run, like the state: taken as
    absent, the sample it names would be sent again without a word."""
    fix = "inspect it, then move it aside once the sample's fate is known"
    text = _read_control(path, "the journal", fix)
    if text is None:
        return None
    try:
        data = _json_loads(text)
    except ValueError as error:
        raise SyncError(f"the journal {path} is not valid JSON; {fix}") from error
    stream = data.get("stream") if isinstance(data, dict) else None
    phase = data.get("phase") if isinstance(data, dict) else None
    # The stream is checked against the sample it claims to be: a
    # journal naming another hash, or a size the sample cannot have,
    # would publish an event for bytes Azul may not hold. The
    # timestamp is the event's identity on a repost, so it must be
    # the shape this tool writes.
    stream_valid = (stream is None and phase == "intent") or (
        isinstance(stream, dict)
        and phase in ("uploaded", "accepted")
        and stream.get("sha256") == data.get("sha256")
        and type(stream.get("size")) is int
        and 0 <= stream["size"] <= MAX_SAMPLE_BYTES
        and (stream.get("file_format") is None or isinstance(stream.get("file_format"), str))
    )
    valid = (
        isinstance(data, dict)
        and _is_version(data.get("version"), JOURNAL_VERSION)
        and isinstance(data.get("destination"), str)
        and isinstance(data.get("sha256"), str)
        and SHA256.fullmatch(data["sha256"]) is not None
        and phase in ("intent", "uploaded", "accepted")
        and isinstance(data.get("timestamp"), str)
        and _clean_timestamp(data["timestamp"]) is not None
        and stream_valid
    )
    if not valid:
        raise SyncError(f"the journal {path} is not in a format this tool wrote; {fix}")
    journal: dict[str, Any] = data
    return journal


def save_journal(path: pathlib.Path, record: dict[str, Any]) -> None:
    write_durably(path, json.dumps({"version": JOURNAL_VERSION, **record}, indent=1) + "\n")


def load_pruned(path: pathlib.Path) -> dict[str, dict[str, str]]:
    """The samples prune deleted, per dispatcher, and when. Missing is
    empty; a file that does not parse stops the run, since taken as
    empty it would let pull bring every pruned sample back.

    A version 1 file is one global list with no dispatcher recorded. It
    is read under PRUNED_LEGACY_DESTINATION, which every pull honours:
    the samples in it reached some Azul, and until the operator says
    which, excluding them everywhere is the only reading that does not
    guess."""
    fix = "move it aside to let pull bring those samples back"
    text = _read_control(path, "the pruned list", fix)
    if text is None:
        return {}
    try:
        data = _json_loads(text)
    except ValueError as error:
        raise SyncError(f"the pruned list {path} is not valid JSON; {fix}") from error

    def valid_samples(value: object) -> bool:
        return isinstance(value, dict) and all(
            isinstance(sha, str) and SHA256.fullmatch(sha) and isinstance(when, str)
            for sha, when in value.items()
        )

    if (
        isinstance(data, dict)
        and _is_version(data.get("version"), 1)
        and valid_samples(data.get("samples"))
    ):
        return {PRUNED_LEGACY_DESTINATION: data["samples"]}
    if isinstance(data, dict) and _is_version(data.get("version"), PRUNED_VERSION):
        destinations = data.get("destinations")
        if isinstance(destinations, dict) and all(
            isinstance(destination, str) and valid_samples(samples)
            for destination, samples in destinations.items()
        ):
            return destinations
    raise SyncError(f"the pruned list {path} is not in a format this tool wrote; {fix}")


def save_pruned(path: pathlib.Path, destinations: dict[str, dict[str, str]]) -> None:
    document = {
        "version": PRUNED_VERSION,
        "destinations": {
            key: dict(sorted(value.items())) for key, value in sorted(destinations.items())
        },
    }
    write_durably(path, json.dumps(document, indent=1) + "\n")


def pruned_for(destinations: dict[str, dict[str, str]], destination: str) -> set[str]:
    """The hashes pull must leave on the VPS for this dispatcher: its own
    pruned list, plus any legacy list whose dispatcher was not recorded."""
    return set(destinations.get(destination, {})) | set(
        destinations.get(PRUNED_LEGACY_DESTINATION, {})
    )


def _captured_at(sample: Sample) -> datetime:
    """When the sensor stored the sample, from the sidecar; the archive's
    modification time when the sidecar does not say."""
    stored_at = sample.metadata.get("stored_at")
    if isinstance(stored_at, str):
        return datetime.fromisoformat(stored_at)
    return datetime.fromtimestamp(sample.archive.lstat().st_mtime, UTC)


def prune_samples(
    local_dir: pathlib.Path,
    dispatcher: str,
    older_than_days: int,
    *,
    dry_run: bool = False,
    now: datetime | None = None,
) -> tuple[int, int]:
    """Delete local copies past an age. Returns (pruned, kept).

    A sent sample goes only when both its capture and its send are older
    than the cutoff: captured long ago but sent today, the local copy is
    still the freshest proof of what went. Records from before sent times
    were kept fall back to capture age alone.

    An archive turned away for its sidecar, and an orphan sidecar with no
    archive, are deleted too once they are older than the cutoff: kept
    forever they are a slow disk leak. Their deletion is not recorded in
    the pruned list unless the sample was sent: a never-sent sample whose
    sidecar is repaired on the VPS must be able to come back, and
    recording it blocked that return forever. A valid
    sample not yet sent is never deleted, however old: this copy may be
    the only one outside the VPS. Each deletion is recorded before the
    next."""
    if not local_dir.is_dir():
        raise SyncError(f"{local_dir} is not a directory; nothing to prune")
    if older_than_days < 1:
        raise SyncError("--older-than-days must be at least 1")
    destination = destination_key(dispatcher)
    # A real prune records a legacy adoption before deleting anything on
    # its strength; a dry run writes nothing, so its list stays conditional
    # and says so below.
    state, legacy, sent_at = _load_state(
        local_dir / STATE_FILE, destination, adopt_legacy=not dry_run
    )
    merge_sent_log(local_dir, state, sent_at)
    sent = state.get(destination, set())
    sent_when = sent_at.get(destination, {})
    pruned_path = local_dir / PRUNED_FILE
    pruned = load_pruned(pruned_path)
    # The journaled sample is mid-send: deleting its archive would leave
    # the journal naming a sample that no longer exists here, and the
    # next push would stop on it. It is kept whatever its age, in every
    # category below, until the push that owns it resolves it.
    journal = load_journal(local_dir / JOURNAL_FILE)
    journaled = journal["sha256"] if journal is not None else None
    cutoff = (now or datetime.now(UTC)) - timedelta(days=older_than_days)
    samples, rejected = find_samples(local_dir)
    done = kept = 0

    def delete(sha: str, label: str, *, record: bool = True) -> None:
        nonlocal done
        if dry_run:
            print(f"would prune {sha[:12]} {label}")
            done += 1
            return
        if record:
            pruned.setdefault(destination, {})[sha] = now_rfc3339()
            save_pruned(pruned_path, pruned)
        (local_dir / f"{sha}.zip").unlink(missing_ok=True)
        (local_dir / f"{sha}.zip.json").unlink(missing_ok=True)
        _fsync_directory(local_dir)
        print(f"pruned {sha[:12]} {label}")
        done += 1

    for sample in samples:
        when_sent = sent_when.get(sample.sha256)
        sent_old = True
        if when_sent:
            try:
                sent_old = datetime.fromisoformat(when_sent) <= cutoff
            except ValueError:
                # A sent time that does not parse is not an old sent
                # time: taken as old, it deleted the local copy on a
                # record nobody can read. Kept, and named.
                print(
                    f"note {sample.sha256[:12]}: malformed sent time {when_sent!r}; kept",
                    file=sys.stderr,
                )
                sent_old = False
        if (
            sample.sha256 == journaled
            or sample.sha256 not in sent
            or _captured_at(sample) > cutoff
            or not sent_old
        ):
            kept += 1
            continue
        delete(sample.sha256, str(sample.metadata.get("original_name", "")))
    for sha, _reason in rejected:
        if sha == journaled:
            kept += 1
            continue
        archive = local_dir / f"{sha}.zip"
        try:
            modified = datetime.fromtimestamp(archive.lstat().st_mtime, UTC)
        except OSError:
            kept += 1
            continue
        if modified > cutoff:
            kept += 1
            continue
        delete(sha, "(rejected archive, past the age cutoff)", record=sha in sent)
    for sidecar in sorted(local_dir.glob("*.zip.json")):
        sha = sidecar.name.removesuffix(".zip.json")
        if not SHA256.fullmatch(sha) or (local_dir / f"{sha}.zip").exists():
            continue
        if sha == journaled:
            kept += 1
            continue
        try:
            modified = datetime.fromtimestamp(sidecar.lstat().st_mtime, UTC)
        except OSError:
            continue
        if modified > cutoff:
            kept += 1
            continue
        delete(sha, "(orphan sidecar, past the age cutoff)", record=sha in sent)
    if dry_run and legacy and done:
        print(
            f"note: that list assumes the legacy state belongs to {destination}; "
            "a real prune records that adoption before deleting, and a push to "
            "the dispatcher those samples really went to records it too",
            file=sys.stderr,
        )
    return done, kept


def prune(args: argparse.Namespace) -> int:
    done, kept = prune_samples(
        args.local_dir, args.dispatcher, args.older_than_days, dry_run=args.dry_run
    )
    verb = "would be pruned" if args.dry_run else "pruned"
    print(f"{done} {verb}, {kept} kept")
    return 0


class Counts(NamedTuple):
    sent: int = 0
    skipped: int = 0
    failed: int = 0
    set_aside: int = 0


def push_samples(
    local_dir: pathlib.Path,
    dispatcher: str,
    passwords: Sequence[str],
    http: requests.Session,
    clock: Callable[[], str] = now_rfc3339,
    *,
    resend: bool = False,
    retry_dead: bool = False,
    deadline_seconds: float = PUSH_DEADLINE_SECONDS,
    monotonic: Callable[[], float] = time.monotonic,
) -> Counts:
    """Send what has not been sent to this dispatcher.

    A failure in the archive itself (no readable sidecar, no password that
    opens it, bytes that do not match the hash) will not fix itself on the
    next run. After DEAD_AFTER_ATTEMPTS of them the sample is set aside: it
    is counted and named as such and no longer fails the run. It is not
    forgotten, though: the record carries a fingerprint of the archive, the
    sidecar and the passwords tried, so fixing the sidecar or the password
    is noticed and the sample is tried again without retry_dead, which
    clears the list outright. A permanent refusal of the sample itself
    (PERMANENT_STATUSES) sets it aside at once, with the status and
    destination recorded; a different destination retries it, and
    retry_dead is the way back after fixing this one. A refusal of the
    run itself (CONFIGURATION_STATUSES: credentials, endpoint) aborts
    the run at the first sample and sets nothing aside. Other delivery
    failures never set one aside, but DELIVERY_FAILURE_LIMIT of them in a
    row, an unreachable dispatcher, or the run deadline ends the run
    instead of trying every sample the same way.

    Before a sample is sent its intent is journaled, then the upload, then
    the acceptance, each durably. A run that dies after acceptance but
    before the state is written is adopted from the journal on the next
    run and never republished. A run that dies after the upload but before
    the acceptance was confirmed reposts only the event, byte-identical
    (same timestamp, same stream metadata, same kafka_key): whether Azul
    took the first copy is unknowable from here without a server-side
    idempotency key or a query this tool does not invent, so that residue
    is a possible duplicate event for one sample, and dedup there is
    Azul's. A journal naming another dispatcher stops the run rather than
    being overwritten.

    Recording a failure is itself allowed to fail. A dead-letter file that
    cannot be written (a stray symlink in the temporary's place, a full
    disk) warns and the run goes on: one sample's bookkeeping must not take
    the healthy samples after it, or the summary, down with it.

    The state is written after every sample, so an interrupted run
    resumes where it stopped. It is kept per dispatcher: a new Azul gets everything. An Azul
    rebuilt at the same address cannot be told apart, so resend forgets what
    this one was sent and sends it all again. The forgetting is recorded
    before anything is sent, so a resend that fails halfway is still a
    resend on the next run. Resend and retry_dead are also the way past a
    control file that cannot be trusted, as their error messages say: the
    file is discarded, and said so, instead of refusing the very command
    the message told the operator to run."""
    if not local_dir.is_dir():
        raise SyncError(f"{local_dir} is not a directory; nothing to push (pull first?)")
    destination = destination_key(dispatcher)
    state_path = local_dir / STATE_FILE
    try:
        state, _legacy, sent_at = _load_state(state_path, destination, adopt_legacy=not resend)
    except SyncError as error:
        if not resend:
            raise
        print(
            f"note: discarding the unreadable state file for --resend ({error}); "
            "what other dispatchers were sent is forgotten with it",
            file=sys.stderr,
        )
        state, sent_at = {}, {}
    merge_sent_log(local_dir, state, sent_at)
    if resend:
        state[destination] = set()
        sent_at[destination] = {}
        try:
            save_state(state_path, state, sent_at)
            # The log is compacted into the state above; leaving it would
            # resurrect what --resend just forgot.
            _unlink_durably(local_dir / SENT_LOG_FILE)
        except SyncError as error:
            # Abort, do not proceed: sending with the forgetting only in
            # memory means a run that dies halfway leaves the rest
            # recorded as sent to an Azul that was rebuilt, and no later
            # run sends them.
            raise SyncError(
                f"refusing to --resend: the forgetting could not be recorded durably: {error}"
            ) from error
    sent = state.setdefault(destination, set())
    dead_path = local_dir / DEAD_LETTER_FILE
    try:
        dead = load_dead_letter(dead_path)
    except SyncError as error:
        if not retry_dead:
            raise
        print(
            f"note: discarding the unreadable dead-letter file for --retry-dead ({error})",
            file=sys.stderr,
        )
        dead = {}
        retry_dead = True
    if retry_dead and dead:
        dead.clear()
    if retry_dead:
        try:
            save_dead_letter(dead_path, dead)
        except SyncError as error:
            print(
                f"warning: the cleared dead-letter list could not be recorded: {error}; "
                "the next run may set the same samples aside again",
                file=sys.stderr,
            )
    counts = {"sent": 0, "skipped": 0, "failed": 0, "set_aside": 0}
    journal_path = local_dir / JOURNAL_FILE
    journal = load_journal(journal_path)
    pending: dict[str, Any] | None = None
    if journal is not None and resend:
        print(
            "note: discarding the journal for --resend; everything is sent again",
            file=sys.stderr,
        )
        _unlink_durably(journal_path)
        journal = None
    if journal is not None and journal["sha256"] in state.get(journal["destination"], set()):
        # Stale: the sample is recorded as sent to the journal's own
        # dispatcher, so the journal protects nothing. Left in place it
        # stopped every later run (or a prune) on a sample already in
        # Azul, with no way past it but deleting the file by hand.
        print(
            f"note {journal['sha256'][:12]}: journal left from a run whose send "
            "was recorded; clearing it",
            file=sys.stderr,
        )
        _unlink_durably(journal_path)
        journal = None
    if journal is not None:
        if journal["destination"] != destination:
            raise SyncError(
                f"the journal {journal_path} names a sample being sent to "
                f"{journal['destination']}, not {destination}; finish or resolve "
                "that run first, so its record is not overwritten"
            )
        if journal["phase"] == "accepted":
            # Azul confirmed the event; only the recording was lost.
            sent.add(journal["sha256"])
            sent_at.setdefault(destination, {})[journal["sha256"]] = str(journal["timestamp"])
            append_sent_log(
                local_dir / SENT_LOG_FILE,
                destination,
                journal["sha256"],
                str(journal["timestamp"]),
            )
            _unlink_durably(journal_path)
            print(
                f"note {journal['sha256'][:12]}: accepted by the dispatcher before "
                "the last run stopped; recorded from the journal, not resent",
                file=sys.stderr,
            )
        else:
            pending = journal
    started = monotonic()

    input_fingerprints: dict[str, str] = {}

    def input_fingerprint(sha: str) -> str:
        """What the failure was a failure of: the archive's bytes and the
        sidecar's bytes. Either changing is a reason to try again.

        The archive is hashed, not stamped size:mtime: a repaired archive
        copied back with rsync -a keeps its size and mtime, and the cure
        went unnoticed. Only samples with a dead-letter record are ever
        hashed, and once per run."""
        if sha in input_fingerprints:
            return input_fingerprints[sha]
        archive = local_dir / f"{sha}.zip"
        try:
            digest = hashlib.sha256()
            with open_regular(archive, MAX_ARCHIVE_BYTES) as handle:
                while chunk := handle.read(READ_CHUNK_BYTES):
                    digest.update(chunk)
            stamp = digest.hexdigest()
        except (OSError, SyncError):
            stamp = "unreadable"
        try:
            with open_regular(archive.with_name(archive.name + ".json"), MAX_SIDECAR_BYTES) as fh:
                sidecar = hashlib.sha256(fh.read(MAX_SIDECAR_BYTES + 1)).hexdigest()
        except (OSError, SyncError):
            sidecar = "unreadable"
        input_fingerprints[sha] = f"{stamp}:{sidecar}"
        return input_fingerprints[sha]

    key_fingerprint_value: str | None = None

    def key_fingerprint() -> str:
        """The passwords tried, fingerprinted slowly (see the work factor
        beside the constant). A corrected password is a different
        fingerprint, which is how a set-aside sample notices its cure.

        One fingerprint for the run, salted with a fixed string: the
        per-sample salt it replaces made every dead sample cost its own
        PBKDF2 before the deadline was even checked, so a large
        dead-letter list held the lock doing arithmetic. Records written
        with the old per-sample salt do not match and are treated as
        cured once: their attempts restart, which is the safe direction."""
        nonlocal key_fingerprint_value
        if key_fingerprint_value is None:
            key_fingerprint_value = hashlib.pbkdf2_hmac(
                "sha256",
                "\0".join(passwords).encode(),
                b"arapuca-azul-sync dead-letter v2",
                PASSWORD_FINGERPRINT_ITERATIONS,
                dklen=16,
            ).hex()
        return key_fingerprint_value

    dead_dirty = 0

    def record_dead(force: bool = False) -> None:
        """Persist the dead-letter list, batched.

        Rewriting and fsyncing the whole file per failure was O(N^2) in
        the backlog. The list is bookkeeping, not the journal: losing
        the last few attempt increments to a crash costs a retry, so it
        is written every 50 changes and once at the end of the run."""
        nonlocal dead_dirty
        dead_dirty += 1
        if not force and dead_dirty < 50:
            return
        dead_dirty = 0
        try:
            save_dead_letter(dead_path, dead)
        except SyncError as error:
            print(
                f"warning: the dead-letter list could not be recorded: {error}; "
                "the run goes on and the next run tries again",
                file=sys.stderr,
            )

    def archive_failed(sha: str, reason: str) -> None:
        reason = printable(reason)
        record = dead.setdefault(sha, {"attempts": 0, "error": "", "first_at": clock()})
        record["attempts"] += 1
        record["kind"] = "archive"
        record["error"] = reason
        record["last_at"] = clock()
        record["input"] = input_fingerprint(sha)
        record["key"] = key_fingerprint()
        record_dead()
        attempts = f"attempt {record['attempts']} of {DEAD_AFTER_ATTEMPTS}"
        print(f"fail {sha[:12]}: {reason} ({attempts})", file=sys.stderr)
        counts["failed"] += 1

    def cured(sha: str, record: dict[str, Any]) -> bool:
        """Whether the input or the password changed since the record."""
        recorded = (record.get("input"), record.get("key"))
        if None in recorded:
            return False
        return recorded != (input_fingerprint(sha), key_fingerprint())

    def is_set_aside(sha: str) -> bool:
        """Set aside for this dispatcher, without counting or printing:
        what the deadline and the circuit breaker leave behind is the
        work that would actually be tried, not samples already parked."""
        record = dead.get(sha)
        if record is None:
            return False
        if record.get("kind") == "delivery-permanent":
            return record.get("destination") == destination
        return record["attempts"] >= DEAD_AFTER_ATTEMPTS and not cured(sha, record)

    def set_aside(sha: str) -> bool:
        record = dead.get(sha)
        if record is None:
            return False
        if record.get("kind") == "delivery-permanent":
            if record.get("destination") != destination:
                print(
                    f"note {sha[:12]}: refused permanently by "
                    f"{record.get('destination')}; trying this dispatcher",
                    file=sys.stderr,
                )
                del dead[sha]
                record_dead()
                return False
            print(
                f"note {sha[:12]}: set aside after a permanent refusal "
                f"(HTTP {record.get('status')}): {printable(str(record['error']))}; "
                "fix the cause and pass --retry-dead",
                file=sys.stderr,
            )
            counts["set_aside"] += 1
            return True
        if cured(sha, record):
            # Checked at any attempt count, not only once set aside: a
            # cure after two failures used to keep those attempts, so
            # one post-cure failure parked the sample.
            print(
                f"note {sha[:12]}: the archive, its sidecar or the password changed "
                "since it was set aside; trying again with attempts restarted",
                file=sys.stderr,
            )
            del dead[sha]
            record_dead()
            return False
        if record["attempts"] < DEAD_AFTER_ATTEMPTS:
            return False
        if record.get("input") is None or record.get("key") is None:
            # A record from before fingerprints: stamp what stands now, so
            # the next cure is noticed, and keep the attempts it earned.
            record["input"] = input_fingerprint(sha)
            record["key"] = key_fingerprint()
            record_dead()
        print(
            f"note {sha[:12]}: set aside after {record['attempts']} archive "
            f"failure(s), last: {printable(str(record['error']))}; fix the cause "
            "and it is retried, or pass --retry-dead",
            file=sys.stderr,
        )
        counts["set_aside"] += 1
        return True

    samples, rejected = find_samples(local_dir)
    if pending is not None:
        # The journaled sample goes first, whatever order the rest sort
        # in: any other sample sent before it would overwrite the
        # journal and lose the pending event's timestamp and stream,
        # so its repost would no longer be the identical event. A
        # pending sample that is no longer here, or is set aside,
        # stops the run with the journal intact instead of being
        # silently overwritten by the next sample.
        pending_index = next(
            (i for i, sample in enumerate(samples) if sample.sha256 == pending["sha256"]),
            None,
        )
        if pending_index is None:
            raise SyncError(
                f"the journal {journal_path} names {str(pending['sha256'])[:12]}, which is "
                "not a readable sample here any more; restore it or resolve the journal "
                "by hand, so its record is not overwritten"
            )
        if pending["sha256"] in dead:
            raise SyncError(
                f"the journal {journal_path} names {str(pending['sha256'])[:12]}, which is "
                "also set aside in the dead-letter file; resolve one of the two records "
                "by hand, so neither is silently overwritten"
            )
        samples.insert(0, samples.pop(pending_index))
    for sha, reason in rejected:
        if sha in sent:
            # Already in Azul; a sidecar broken after the fact does not
            # un-send it, and it is counted rather than passed over.
            counts["skipped"] += 1
        elif not set_aside(sha):
            archive_failed(sha, reason)
    consecutive_failures = 0
    for index, sample in enumerate(samples):
        if sample.sha256 in sent:
            counts["skipped"] += 1
            continue
        # The deadline first: scanning the dead-letter list (hashing
        # archives, fingerprinting) before checking it let a backlog of
        # parked samples hold the lock past the deadline doing
        # bookkeeping for work that would not be tried.
        if monotonic() - started > deadline_seconds:
            remaining = sum(
                1
                for later in samples[index:]
                if later.sha256 not in sent and not is_set_aside(later.sha256)
            )
            print(
                f"stop: the run deadline of {deadline_seconds:g} s is past; "
                f"{remaining} sample(s) left for the next run",
                file=sys.stderr,
            )
            counts["failed"] += remaining
            break
        if set_aside(sample.sha256):
            continue
        try:
            data = read_sample(sample.archive, sample.sha256, passwords)
        except Exception as error:
            # The archive's own fault, whatever was raised; see the barrier
            # below for why nothing here ends the run.
            name = "" if isinstance(error, SyncError) else f"unexpected {type(error).__name__}: "
            archive_failed(sample.sha256, f"{name}{error}")
            continue
        # Journal the intent before anything is sent. A sample the journal
        # already names keeps its timestamp (and its uploaded stream), so a
        # retry after a crash reposts the identical event.
        resumed = pending if pending is not None and pending["sha256"] == sample.sha256 else None
        timestamp = str(resumed["timestamp"]) if resumed else clock()
        journal_record: dict[str, Any] = {
            "destination": destination,
            "sha256": sample.sha256,
            "phase": str(resumed["phase"]) if resumed else "intent",
            "timestamp": timestamp,
            "stream": resumed.get("stream") if resumed else None,
        }
        try:
            save_journal(journal_path, journal_record)
        except SyncError as error:
            raise SyncError(
                f"refusing to send {sample.sha256[:12]} without a journal to resume from: {error}"
            ) from error

        def on_phase(
            phase: str,
            stream: dict[str, Any],
            record: dict[str, Any] = journal_record,
            sha: str = sample.sha256,
        ) -> None:
            record["phase"] = phase
            record["stream"] = stream
            try:
                save_journal(journal_path, record)
            except SyncError as error:
                raise JournalWriteError(
                    f"the dispatcher answered for {sha[:12]} but the journal "
                    f"could not be advanced to {phase}: {error}"
                ) from error

        def delivery_failed(at: int = index) -> bool:
            """Count one delivery failure; True when the breaker trips."""
            nonlocal consecutive_failures
            consecutive_failures += 1
            counts["failed"] += 1
            if consecutive_failures < DELIVERY_FAILURE_LIMIT:
                return False
            remaining = sum(
                1
                for later in samples[at + 1 :]
                if later.sha256 not in sent and not is_set_aside(later.sha256)
            )
            print(
                f"stop: {consecutive_failures} delivery failures in a row; "
                f"the circuit breaker leaves {remaining} sample(s) for the next run",
                file=sys.stderr,
            )
            counts["failed"] += remaining
            return True

        stream = journal_record["stream"] if journal_record["phase"] == "uploaded" else None
        if stream is not None and stream.get("size") != len(data):
            raise SyncError(
                f"the journal {journal_path} records {stream.get('size')!r} bytes stored "
                f"for {sample.sha256[:12]}, but the archive holds {len(data)}; refusing "
                "to publish an event for bytes that do not match, journal left in place"
            )
        try:
            send(http, dispatcher, sample, data, timestamp, stream=stream, on_phase=on_phase)
        except ConfigurationRefusal as error:
            # Answered, and about the run, not the sample: the journal
            # has nothing to protect, nothing is set aside, and the
            # rest of the backlog is not tried against the same wall.
            _unlink_durably(journal_path)
            remaining = sum(
                1
                for later in samples[index:]
                if later.sha256 not in sent and not is_set_aside(later.sha256)
            )
            print(
                f"stop: the dispatcher refused the run itself "
                f"({printable(str(error))}); fix the credentials or the endpoint",
                file=sys.stderr,
            )
            print(f"stop: {remaining} sample(s) left for the next run", file=sys.stderr)
            counts["failed"] += remaining
            break
        except (AmbiguousReply, JournalWriteError) as error:
            # The event may be in Azul and the journal is the only
            # record of its identity, so it stays and the run stops:
            # the next sample would overwrite it.
            remaining = sum(
                1
                for later in samples[index:]
                if later.sha256 not in sent and not is_set_aside(later.sha256)
            )
            print(f"stop: {printable(str(error))}", file=sys.stderr)
            print(
                f"stop: the journal keeps {sample.sha256[:12]} for the next run; "
                f"{remaining} sample(s) left",
                file=sys.stderr,
            )
            counts["failed"] += remaining
            break
        except PermanentRefusal as error:
            _unlink_durably(journal_path)
            record = dead.setdefault(
                sample.sha256, {"attempts": 0, "error": "", "first_at": clock()}
            )
            record.update(
                attempts=DEAD_AFTER_ATTEMPTS,
                kind="delivery-permanent",
                status=error.status,
                destination=destination,
                error=printable(str(error)),
                last_at=clock(),
                input=input_fingerprint(sample.sha256),
                key=key_fingerprint(),
            )
            record_dead()
            print(
                f"fail {sample.sha256[:12]}: {printable(str(error))} "
                "(permanent; set aside, --retry-dead after fixing the cause)",
                file=sys.stderr,
            )
            if delivery_failed():
                break
            continue
        except (requests.ConnectionError, requests.Timeout) as error:
            # The journal stays: the event may have been accepted before the
            # connection dropped, and the next run reposts it identically.
            remaining = sum(
                1
                for later in samples[index:]
                if later.sha256 not in sent and not is_set_aside(later.sha256)
            )
            detail = printable(str(error))
            print(f"stop: the dispatcher cannot be reached ({detail})", file=sys.stderr)
            print(f"stop: {remaining} sample(s) left for the next run", file=sys.stderr)
            counts["failed"] += remaining
            break
        except (SyncError, requests.RequestException, ValueError) as error:
            # A refusal the dispatcher answered: the event was not accepted,
            # so the journal has nothing left to protect.
            _unlink_durably(journal_path)
            print(f"fail {sample.sha256[:12]}: {printable(str(error))}", file=sys.stderr)
            if delivery_failed():
                break
            continue
        except Exception as error:
            # The barrier: whatever one archive does, it fails alone. Without
            # this, an error nobody foresaw ends the run on the same sample
            # every time, and nothing after it in the list is ever sent. The
            # journal stays, since where it failed is by definition unknown,
            # and the run stops there: the next sample would overwrite it.
            name = type(error).__name__
            detail = printable(str(error))
            remaining = sum(
                1
                for later in samples[index:]
                if later.sha256 not in sent and not is_set_aside(later.sha256)
            )
            print(f"fail {sample.sha256[:12]}: unexpected {name}: {detail}", file=sys.stderr)
            print(f"stop: {remaining} sample(s) left for the next run", file=sys.stderr)
            counts["failed"] += remaining
            break
        finally:
            data = b""
        consecutive_failures = 0
        pending = None
        sent.add(sample.sha256)
        sent_at.setdefault(destination, {})[sample.sha256] = timestamp
        try:
            append_sent_log(local_dir / SENT_LOG_FILE, destination, sample.sha256, timestamp)
        except SyncError as error:
            # Going on would send more samples with nothing to remember them
            # by. This one is in Azul already and the journal says so, so
            # the next run records it from there instead of resending.
            raise SyncError(
                f"{sample.sha256[:12]} was sent but could not be recorded, so the run "
                f"stops here: {error}"
            ) from error
        _unlink_durably(journal_path)
        if dead.pop(sample.sha256, None) is not None:
            # The sample is in Azul and recorded there; a dead-letter list
            # that cannot be rewritten warns instead of killing the run
            # before the sent line and the samples after it.
            record_dead()
        print(f"sent {sample.sha256[:12]} {sample.metadata.get('original_name', '')}")
        counts["sent"] += 1
    record_dead(force=True)
    # Compact the sent log into the state once, however the loop ended. A
    # failure here loses nothing: the log stays and the next run merges it.
    try:
        save_state(state_path, state, sent_at)
        _unlink_durably(local_dir / SENT_LOG_FILE)
    except SyncError as error:
        print(
            f"warning: the state could not be compacted: {error}; "
            "the sent log keeps the record for the next run",
            file=sys.stderr,
        )
    return Counts(**counts)


def passwords_from_environment() -> list[str]:
    configured = os.environ.get("ARAPUCA_QUARANTINE_PASSWORD", "")
    return [p for p in dict.fromkeys([configured, LEGACY_PASSWORD]) if p]


def push(args: argparse.Namespace) -> int:
    with requests.Session() as http:
        # Nothing from the environment: no HTTP(S)_PROXY to route the samples
        # through, no .netrc credentials sent along with them.
        http.trust_env = False
        counts = push_samples(
            args.local_dir,
            args.dispatcher,
            passwords_from_environment(),
            http,
            resend=args.resend,
            retry_dead=args.retry_dead,
            deadline_seconds=args.deadline_seconds,
        )
    summary = f"{counts.sent} sent, {counts.skipped} already there, {counts.failed} failed"
    if counts.set_aside:
        summary += f", {counts.set_aside} set aside (see {DEAD_LETTER_FILE}; --retry-dead)"
    print(summary)
    return 1 if counts.failed else 0


def sync(args: argparse.Namespace) -> int:
    try:
        status = pull(args)
    except QuotaExceeded as error:
        # The quota refusing the pull must not deadlock the sync: what
        # is already local still pushes, which is what lets prune free
        # the space the next pull needs. The run still exits nonzero,
        # so the refused pull is not silent.
        print(f"note: {error}", file=sys.stderr)
        print("note: pushing what is already local", file=sys.stderr)
        return push(args) or 1
    if args.dry_run:
        return status
    # rsync 23/24 is a partial transfer: some files arrived, some did not.
    # What arrived is pushed now rather than held hostage to the rest, and
    # the run still exits nonzero so the partial pull is not silent.
    if status in (23, 24):
        print(
            f"note: the pull was partial (rsync {status}); pushing what arrived",
            file=sys.stderr,
        )
        return push(args) or 1
    if status != 0:
        return status
    return push(args)


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0] if __doc__ else "")
    parser.add_argument(
        "--local-dir",
        type=pathlib.Path,
        default=pathlib.Path.home() / ".local/share/arapuca/quarantine",
        help="where the archives are kept on this machine (default: %(default)s)",
    )
    commands = parser.add_subparsers(dest="command", required=True)

    def add_pull_options(command: argparse.ArgumentParser) -> None:
        command.add_argument("--host", help="user@address of the VPS (or ARAPUCA_SSH_HOST)")
        command.add_argument("--port", type=int, default=49222)
        command.add_argument(
            "--key", type=pathlib.Path, default=pathlib.Path.home() / ".ssh/arapuca_oci_ed25519"
        )
        command.add_argument("--remote-dir", default=DEFAULT_REMOTE_DIR)
        command.add_argument(
            "--max-pull-bytes",
            type=int,
            default=MAX_PULL_BYTES,
            help="refuse a pull that would transfer more than this (default: %(default)s)",
        )
        command.add_argument("--dry-run", action="store_true", help="print the rsync, run nothing")

    def add_push_options(command: argparse.ArgumentParser) -> None:
        command.add_argument("--dispatcher", default=DEFAULT_DISPATCHER)
        command.add_argument(
            "--resend",
            action="store_true",
            help="forget what this dispatcher was sent and send everything again "
            "(after rebuilding Azul at the same address)",
        )
        command.add_argument(
            "--retry-dead",
            action="store_true",
            help=f"try again the samples set aside after {DEAD_AFTER_ATTEMPTS} archive failures",
        )
        command.add_argument(
            "--deadline-seconds",
            type=float,
            default=PUSH_DEADLINE_SECONDS,
            help="give up the push after this long, naming what is left (default: %(default)s)",
        )
        command.add_argument(
            "--allow-plain-http",
            action="store_true",
            help="allow an http:// dispatcher that is not on this machine's loopback",
        )

    trim = commands.add_parser(
        "prune", help="delete local copies the dispatcher already has, past an age"
    )
    trim.add_argument("--dispatcher", default=DEFAULT_DISPATCHER)
    trim.add_argument(
        "--older-than-days",
        type=int,
        default=DEFAULT_PRUNE_DAYS,
        help="only samples captured longer ago than this (default: %(default)s)",
    )
    trim.add_argument("--dry-run", action="store_true", help="list, delete nothing")
    pull_parser = commands.add_parser("pull", help="copy the quarantine down")
    add_pull_options(pull_parser)
    pull_parser.add_argument(
        "--dispatcher",
        default=DEFAULT_DISPATCHER,
        help="the Azul these samples are for; prune records are per dispatcher, "
        "so a sample pruned for one Azul is still pulled for another",
    )
    add_push_options(commands.add_parser("push", help="send new samples to Azul"))
    both = commands.add_parser("sync", help="pull, then push")
    add_pull_options(both)
    add_push_options(both)
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        handler = {"pull": pull, "push": push, "sync": sync, "prune": prune}[args.command]
        if args.command in ("push", "sync"):
            check_dispatcher(args.dispatcher, args.allow_plain_http)
        local_dir: pathlib.Path = args.local_dir
        if getattr(args, "dry_run", False) and args.command != "prune":
            return handler(args)
        # A dry-run prune still reads the state, the journal and the
        # archives as one snapshot; without the lock it listed against
        # a push or prune changing them underneath it. It deletes
        # nothing, but what it lists must be one moment, not three.
        if args.command in ("push", "prune"):
            if not local_dir.is_dir():
                raise SyncError(
                    f"{local_dir} is not a directory; nothing to {args.command} (pull first?)"
                )
        else:
            local_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        # Held for the whole command, so sync is one run: its pull and its
        # push cannot be split by another run between them.
        with run_lock(local_dir):
            return handler(args)
    except SyncError as error:
        print(error, file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
