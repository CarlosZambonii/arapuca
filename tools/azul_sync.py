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
import stat
import subprocess
import sys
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
# Samples prune has deleted here. pull leaves them on the VPS, where the
# sensor's own budget evicts them in time; without this list rsync would copy
# them straight back.
PRUNED_FILE = ".azul-pruned.json"
PRUNED_VERSION = 1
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
STATE_VERSION = 2
SHA256 = re.compile(r"[0-9a-f]{64}")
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


@dataclass(frozen=True)
class Sample:
    sha256: str
    archive: pathlib.Path
    metadata: dict[str, Any]


def now_rfc3339() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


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
    # different indicator. The userinfo, if any, is kept: it is the
    # attacker's, and part of the indicator.
    if (
        not isinstance(value, str)
        or len(value) > MAX_URL_CHARS
        or printable(value, MAX_URL_CHARS) != value
    ):
        return None
    try:
        parts = urllib.parse.urlsplit(value)
    except ValueError:
        return None
    return value if URL_SCHEME.fullmatch(parts.scheme) and parts.netloc else None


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
    ssh = (
        f"ssh -i {key} -p {port} -o BatchMode=yes"
        f" -o ConnectTimeout={SSH_CONNECT_SECONDS}"
        f" -o ServerAliveInterval={SSH_KEEPALIVE_SECONDS}"
        f" -o ServerAliveCountMax={SSH_KEEPALIVE_MISSES}"
    )
    return [
        "rsync",
        "-a",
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
        f"{host}:{remote_dir.rstrip('/')}/",
        f"{local_dir}/",
    ]


def pull(args: argparse.Namespace) -> int:
    host = args.host or os.environ.get("ARAPUCA_SSH_HOST", "")
    if not host:
        print("pull needs --host or ARAPUCA_SSH_HOST", file=sys.stderr)
        return 2
    local_dir: pathlib.Path = args.local_dir
    local_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    pruned = load_pruned(local_dir / PRUNED_FILE)
    command = pull_command(
        host, args.port, args.key, args.remote_dir, local_dir, exclude_from_stdin=bool(pruned)
    )
    if args.dry_run:
        print(" ".join(command))
        if pruned:
            print(f"(with {len(pruned)} pruned sample(s) excluded on stdin)")
        return 0
    excluded = "".join(f"/{sha}.zip\n/{sha}.zip.json\n" for sha in sorted(pruned))
    try:
        return subprocess.run(
            command,
            check=False,
            timeout=PULL_TOTAL_SECONDS,
            input=excluded.encode() if pruned else None,
        ).returncode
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


def find_samples(local_dir: pathlib.Path) -> tuple[list[Sample], list[tuple[str, str]]]:
    """Archives with a readable sidecar whose hash matches the file name, and
    the archives turned away, with why. One without such a sidecar is not
    sent: the sidecar is where the provenance lives, and a sample without
    provenance is not worth a guess. It still counts against the run, so a
    quarantine that cannot be read does not end in success."""
    samples = []
    rejected: list[tuple[str, str]] = []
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
            metadata = json.loads(text.decode("utf-8"))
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
    parts = urllib.parse.urlsplit(dispatcher.strip())
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise SyncError(f"the dispatcher must be an http:// or https:// URL, not {dispatcher!r}")
    if parts.username or parts.password:
        raise SyncError("the dispatcher URL must not carry credentials")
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


def _reply(response: requests.Response, what: str) -> dict[str, Any]:
    """The dispatcher's JSON answer, or a SyncError that says what came back
    instead. A redirect is not followed, so it lands here too: following one
    would send the sample a second time, to wherever the redirect pointed."""
    if 300 <= response.status_code < 400:
        location = printable(response.headers.get("Location", ""), 200)
        raise SyncError(
            f"{what}: HTTP {response.status_code} redirect to {location!r} not followed"
        )
    if response.status_code != 200:
        raise SyncError(f"{what}: HTTP {response.status_code} {printable(response.text, 200)}")
    try:
        body = response.json()
    except ValueError as error:
        raise SyncError(f"{what}: the answer is not JSON") from error
    if not isinstance(body, dict):
        raise SyncError(f"{what}: the answer is not a JSON object")
    return body


def send(
    http: requests.Session, dispatcher: str, sample: Sample, data: bytes, timestamp: str
) -> None:
    base = dispatcher.rstrip("/")
    upload = http.post(
        f"{base}/api/v3/stream/{SOURCE}/{LABEL}",
        data=data,
        timeout=120,
        allow_redirects=False,
    )
    stream = _reply(upload, "upload refused").get("data")
    if not isinstance(stream, dict):
        raise SyncError("upload refused: the answer has no stream metadata")
    if stream.get("sha256") != sample.sha256:
        raise SyncError("the dispatcher stored a different hash than was sent")

    event = binary_event(sample, stream, timestamp)
    published = http.post(
        f"{base}/api/v2/event",
        params={"model": "binary", "sync": "true"},
        json=[event],
        timeout=60,
        allow_redirects=False,
    )
    if _reply(published, "event refused").get("total_ok") != 1:
        raise SyncError(f"event not published: {printable(published.text, 200)}")


def destination_key(dispatcher: str) -> str:
    """The dispatcher as the state records it: scheme and host in lower case,
    no trailing slash, so one Azul is not taken for two."""
    parts = urllib.parse.urlsplit(dispatcher.strip())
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


def load_state(path: pathlib.Path, destination: str) -> dict[str, set[str]]:
    """What has been sent, per dispatcher. A missing file is a first run. A
    file that cannot be read or does not parse stops the run: taken as empty,
    it would send everything again without a word.

    The first format was a bare list of hashes with no destination. It is
    taken as belonging to the dispatcher of the run that first reads it,
    which is where those samples went, and said so."""
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return {}
    except OSError as error:
        raise SyncError(f"cannot read the state file {path}: {error.strerror}") from error
    fix = f"move it aside, or rerun with --resend to send everything to {destination} again"
    try:
        data = json.loads(text)
    except ValueError as error:
        raise SyncError(f"the state file {path} is not valid JSON; {fix}") from error
    legacy = _hashes(data)
    if legacy is not None:
        print(f"note: state from before destinations were recorded, taken as {destination}")
        return {destination: legacy}
    if isinstance(data, dict) and data.get("version") == STATE_VERSION:
        recorded = data.get("destinations")
        if isinstance(recorded, dict):
            state = {key: _hashes(value) for key, value in recorded.items()}
            if all(isinstance(key, str) for key in state) and None not in state.values():
                return {key: value for key, value in state.items() if value is not None}
    raise SyncError(f"the state file {path} is not in a format this tool wrote; {fix}")


def save_state(path: pathlib.Path, state: dict[str, set[str]]) -> None:
    document = {
        "version": STATE_VERSION,
        "destinations": {key: sorted(value) for key, value in sorted(state.items())},
    }
    write_durably(path, json.dumps(document, indent=1) + "\n")


def load_dead_letter(path: pathlib.Path) -> dict[str, dict[str, Any]]:
    """Archive failures per sample: attempts, the last error, when. Missing
    is empty; a file that does not parse stops the run, like the state."""
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return {}
    except OSError as error:
        raise SyncError(f"cannot read the dead-letter file {path}: {error.strerror}") from error
    fix = "move it aside, or rerun with --retry-dead"
    try:
        data = json.loads(text)
    except ValueError as error:
        raise SyncError(f"the dead-letter file {path} is not valid JSON; {fix}") from error
    is_ours = isinstance(data, dict) and data.get("version") == DEAD_LETTER_VERSION
    samples = data.get("samples") if is_ours else None
    if not isinstance(samples, dict):
        raise SyncError(f"the dead-letter file {path} is not in a format this tool wrote; {fix}")
    for sha, record in samples.items():
        valid = (
            SHA256.fullmatch(sha)
            and isinstance(record, dict)
            and isinstance(record.get("attempts"), int)
            and isinstance(record.get("error"), str)
        )
        if not valid:
            raise SyncError(f"the dead-letter file {path} has a malformed entry; {fix}")
    return samples


def save_dead_letter(path: pathlib.Path, samples: dict[str, dict[str, Any]]) -> None:
    document = {"version": DEAD_LETTER_VERSION, "samples": dict(sorted(samples.items()))}
    write_durably(path, json.dumps(document, indent=1) + "\n")


def load_pruned(path: pathlib.Path) -> dict[str, str]:
    """The samples prune deleted, and when. Missing is empty; a file that
    does not parse stops the run, since taken as empty it would let pull
    bring every pruned sample back."""
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return {}
    except OSError as error:
        raise SyncError(f"cannot read the pruned list {path}: {error.strerror}") from error
    fix = "move it aside to let pull bring those samples back"
    try:
        data = json.loads(text)
    except ValueError as error:
        raise SyncError(f"the pruned list {path} is not valid JSON; {fix}") from error
    is_ours = isinstance(data, dict) and data.get("version") == PRUNED_VERSION
    samples = data.get("samples") if is_ours else None
    if not isinstance(samples, dict) or not all(
        SHA256.fullmatch(sha) and isinstance(when, str) for sha, when in samples.items()
    ):
        raise SyncError(f"the pruned list {path} is not in a format this tool wrote; {fix}")
    return samples


def save_pruned(path: pathlib.Path, samples: dict[str, str]) -> None:
    document = {"version": PRUNED_VERSION, "samples": dict(sorted(samples.items()))}
    write_durably(path, json.dumps(document, indent=1) + "\n")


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
    """Delete the local copies of samples this dispatcher already has and
    that were captured more than older_than_days ago. Returns (pruned,
    kept). A sample not yet sent there, set aside, or turned away is never
    deleted: this copy may be the only one outside the VPS. Each deletion is
    recorded before the next, so pull does not bring it back."""
    if not local_dir.is_dir():
        raise SyncError(f"{local_dir} is not a directory; nothing to prune")
    if older_than_days < 0:
        raise SyncError("--older-than-days cannot be negative")
    destination = destination_key(dispatcher)
    sent = load_state(local_dir / STATE_FILE, destination).get(destination, set())
    pruned_path = local_dir / PRUNED_FILE
    pruned = load_pruned(pruned_path)
    cutoff = (now or datetime.now(UTC)) - timedelta(days=older_than_days)
    samples, _ = find_samples(local_dir)
    done = kept = 0
    for sample in samples:
        if sample.sha256 not in sent or _captured_at(sample) > cutoff:
            kept += 1
            continue
        name = sample.metadata.get("original_name", "")
        if dry_run:
            print(f"would prune {sample.sha256[:12]} {name}")
            done += 1
            continue
        pruned[sample.sha256] = now_rfc3339()
        save_pruned(pruned_path, pruned)
        sample.archive.unlink()
        sample.archive.with_name(sample.archive.name + ".json").unlink(missing_ok=True)
        print(f"pruned {sample.sha256[:12]} {name}")
        done += 1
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
) -> Counts:
    """Send what has not been sent to this dispatcher.

    A failure in the archive itself (no readable sidecar, no password that
    opens it, bytes that do not match the hash) will not fix itself on the
    next run. After DEAD_AFTER_ATTEMPTS of them the sample is set aside: it
    is counted as such and no longer fails the run, until retry_dead clears
    the list. A failure to deliver (network, HTTP) never sets one aside; and
    a dispatcher that cannot be reached ends the run at once, rather than
    being tried once per sample.

    The state is written after every sample, so an interrupted run
    resumes where it stopped instead of publishing a second event for the
    same file. It is kept per dispatcher: a new Azul gets everything. An Azul
    rebuilt at the same address cannot be told apart, so resend forgets what
    this one was sent and sends it all again."""
    if not local_dir.is_dir():
        raise SyncError(f"{local_dir} is not a directory; nothing to push (pull first?)")
    destination = destination_key(dispatcher)
    state_path = local_dir / STATE_FILE
    state = load_state(state_path, destination)
    if resend:
        state.pop(destination, None)
    sent = state.setdefault(destination, set())
    dead_path = local_dir / DEAD_LETTER_FILE
    dead = load_dead_letter(dead_path)
    if retry_dead and dead:
        dead.clear()
        save_dead_letter(dead_path, dead)
    counts = {"sent": 0, "skipped": 0, "failed": 0, "set_aside": 0}

    def archive_failed(sha: str, reason: str) -> None:
        reason = printable(reason)
        record = dead.setdefault(sha, {"attempts": 0, "error": "", "first_at": clock()})
        record["attempts"] += 1
        record["error"] = reason
        record["last_at"] = clock()
        save_dead_letter(dead_path, dead)
        attempts = f"attempt {record['attempts']} of {DEAD_AFTER_ATTEMPTS}"
        print(f"fail {sha[:12]}: {reason} ({attempts})", file=sys.stderr)
        counts["failed"] += 1

    def set_aside(sha: str) -> bool:
        if sha in dead and dead[sha]["attempts"] >= DEAD_AFTER_ATTEMPTS:
            counts["set_aside"] += 1
            return True
        return False

    samples, rejected = find_samples(local_dir)
    for sha, reason in rejected:
        if sha not in sent and not set_aside(sha):
            archive_failed(sha, reason)
    for index, sample in enumerate(samples):
        if sample.sha256 in sent:
            counts["skipped"] += 1
            continue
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
        try:
            send(http, dispatcher, sample, data, clock())
        except (requests.ConnectionError, requests.Timeout) as error:
            remaining = sum(1 for later in samples[index:] if later.sha256 not in sent)
            detail = printable(str(error))
            print(f"stop: the dispatcher cannot be reached ({detail})", file=sys.stderr)
            print(f"stop: {remaining} sample(s) left for the next run", file=sys.stderr)
            counts["failed"] += remaining
            break
        except (SyncError, requests.RequestException, ValueError) as error:
            print(f"fail {sample.sha256[:12]}: {printable(str(error))}", file=sys.stderr)
            counts["failed"] += 1
            continue
        except Exception as error:
            # The barrier: whatever one archive does, it fails alone. Without
            # this, an error nobody foresaw ends the run on the same sample
            # every time, and nothing after it in the list is ever sent.
            name = type(error).__name__
            detail = printable(str(error))
            print(f"fail {sample.sha256[:12]}: unexpected {name}: {detail}", file=sys.stderr)
            counts["failed"] += 1
            continue
        finally:
            data = b""
        sent.add(sample.sha256)
        try:
            save_state(state_path, state)
        except SyncError as error:
            # Going on would send more samples with nothing to remember them
            # by. This one is in Azul already; the next run sends it again,
            # which the dispatcher takes as the same file.
            raise SyncError(
                f"{sample.sha256[:12]} was sent but could not be recorded, so the run "
                f"stops here: {error}"
            ) from error
        if dead.pop(sample.sha256, None) is not None:
            save_dead_letter(dead_path, dead)
        print(f"sent {sample.sha256[:12]} {sample.metadata.get('original_name', '')}")
        counts["sent"] += 1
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
        )
    summary = f"{counts.sent} sent, {counts.skipped} already there, {counts.failed} failed"
    if counts.set_aside:
        summary += f", {counts.set_aside} set aside (see {DEAD_LETTER_FILE}; --retry-dead)"
    print(summary)
    return 1 if counts.failed else 0


def sync(args: argparse.Namespace) -> int:
    status = pull(args)
    if status != 0 or args.dry_run:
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
    add_pull_options(commands.add_parser("pull", help="copy the quarantine down"))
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
        if getattr(args, "dry_run", False):
            return handler(args)
        local_dir: pathlib.Path = args.local_dir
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
