"""The Azul sync: archives read in memory, the upload and event it sends, the
state that keeps a rerun from sending twice, and the rsync it builds. No
network, no real dispatcher, and no malware: the samples are short strings."""

import hashlib
import io
import json
import os
import signal
import struct
import subprocess
import tracemalloc
import zipfile
import zlib

import pytest
import pyzipper

import azul_sync

PASSWORD = "correct horse"


def _zipcrypto_archive(path, name, content, password):
    """One deflated entry under the legacy PKWARE cipher, the way the sensor
    wrote samples before AES. Neither the standard library nor pyzipper can
    write ZipCrypto, so the archive is built by hand. The 11 header bytes are
    fixed, not random, so which wrong passwords get past the check byte is the
    same on every run."""

    def update(key, byte):
        return zlib.crc32(bytes([byte]), key ^ 0xFFFFFFFF) ^ 0xFFFFFFFF

    keys = [0x12345678, 0x23456789, 0x34567890]

    def feed(byte):
        keys[0] = update(keys[0], byte)
        keys[1] = ((keys[1] + (keys[0] & 0xFF)) * 134775813 + 1) & 0xFFFFFFFF
        keys[2] = update(keys[2], keys[1] >> 24)

    for byte in password.encode():
        feed(byte)

    crc = zlib.crc32(content)
    packer = zlib.compressobj(9, zlib.DEFLATED, -15)
    deflated = packer.compress(content) + packer.flush()
    encrypted = bytearray()
    for byte in bytes(range(11)) + bytes([crc >> 24]) + deflated:
        temp = keys[2] | 2
        encrypted.append(byte ^ (((temp * (temp ^ 1)) >> 8) & 0xFF))
        feed(byte)

    raw_name = name.encode()
    sizes = (crc, len(encrypted), len(content), len(raw_name))
    local = struct.pack("<4s5H3I2H", b"PK\x03\x04", 20, 1, 8, 0, 0x21, *sizes, 0) + raw_name
    central = (
        struct.pack("<4s6H3I5H2I", b"PK\x01\x02", 20, 20, 1, 8, 0, 0x21, *sizes, 0, 0, 0, 0, 0, 0)
        + raw_name
    )
    end = struct.pack(
        "<4s4H2IH", b"PK\x05\x06", 0, 0, 1, 1, len(central), len(local) + len(encrypted), 0
    )
    path.write_bytes(local + bytes(encrypted) + central + end)


def _store(
    tmp_path,
    content,
    *,
    password=PASSWORD,
    legacy=False,
    zipcrypto=False,
    name="kla.sh",
    extra=None,
):
    sha = hashlib.sha256(content).hexdigest()
    archive = tmp_path / f"{sha}.zip"
    if zipcrypto:
        _zipcrypto_archive(archive, f"{sha}.sh.sample", content, password)
    elif legacy:
        # An archive with no cipher at all. The sensor never wrote one, but
        # pyzipper opens it, and this pins down that it is accepted.
        with zipfile.ZipFile(archive, "w") as bundle:
            bundle.writestr(f"{sha}.sh.sample", content)
    else:
        with pyzipper.AESZipFile(
            archive, "w", compression=pyzipper.ZIP_DEFLATED, encryption=pyzipper.WZ_AES
        ) as bundle:
            bundle.setpassword(password.encode())
            bundle.writestr(f"{sha}.sh.sample", content)
    metadata = {
        "sha256": sha,
        "md5": hashlib.md5(content).hexdigest(),
        "original_name": name,
        "stored_at": "2026-12-05T10:00:00.000Z",
        "sensor": "arapuca-gru",
        "session_id": "01JBQ3ABCDEF",
        "src_ip": "203.0.113.7",
        "url": "http://198.51.100.9/kla.sh",
        **(extra or {}),
    }
    (tmp_path / f"{sha}.zip.json").write_text(json.dumps(metadata))
    return sha


class _Response:
    def __init__(self, status, body):
        self.status_code = status
        self._body = body
        self.text = json.dumps(body)
        self.headers = {}

    def json(self):
        return self._body

    def iter_content(self, chunk_size=8192):
        raw = b"" if self.text == "" else json.dumps(self._body).encode()
        for start in range(0, len(raw), chunk_size):
            yield raw[start : start + chunk_size]

    def close(self):
        pass


class _Dispatcher:
    """Answers like the real one: the upload echoes metadata under "data",
    the event POST counts what it accepted."""

    def __init__(self, store_hash=None, event_status=200):
        self.uploads = []
        self.events = []
        self.store_hash = store_hash
        self.event_status = event_status

    def post(self, url, **kwargs):
        if "/api/v3/stream/" in url:
            data = kwargs["data"]
            self.uploads.append((url, data))
            sha = self.store_hash or hashlib.sha256(data).hexdigest()
            return _Response(
                200,
                {
                    "data": {
                        "label": "content",
                        "identify_version": 2,
                        "sha256": sha,
                        "size": len(data),
                        "file_format": "text/shell",
                    }
                },
            )
        self.events.append((url, kwargs.get("params"), kwargs["json"]))
        return _Response(self.event_status, {"total_ok": 1, "total_failures": 0})


def _clock():
    return "2026-12-17T16:00:00Z"


def test_push_sends_the_decrypted_sample_and_a_sourced_event(tmp_path):
    sha = _store(tmp_path, b"#!/bin/sh\necho harmless\n")
    http = _Dispatcher()
    assert azul_sync.push_samples(tmp_path, "http://azul:8111/", [PASSWORD], http, _clock) == (
        1,
        0,
        0,
        0,
    )

    url, data = http.uploads[0]
    assert url == "http://azul:8111/api/v3/stream/arapuca/content"
    assert data == b"#!/bin/sh\necho harmless\n"

    url, params, events = http.events[0]
    assert url == "http://azul:8111/api/v2/event"
    assert params == {"model": "binary", "sync": "true"}
    event = events[0]
    assert event["action"] == "sourced"
    assert event["source"]["name"] == "arapuca"
    assert event["entity"]["sha256"] == sha
    assert "label" not in event["entity"]
    assert event["entity"]["datastreams"][0]["label"] == "content"
    assert event["source"]["path"][0]["filename"] == "kla.sh"
    assert event["source"]["timestamp"] == "2026-12-05T10:00:00.000Z"


def test_the_attackers_address_is_not_sent(tmp_path):
    _store(tmp_path, b"payload")
    http = _Dispatcher()
    azul_sync.push_samples(tmp_path, "http://azul", [PASSWORD], http, _clock)
    references = http.events[0][2][0]["source"]["references"]
    assert references == {
        "sensor": "arapuca-gru",
        "session_id": "01JBQ3ABCDEF",
        "url": "http://198.51.100.9/kla.sh",
    }
    assert "203.0.113.7" not in json.dumps(http.events)


def test_a_second_run_sends_nothing_again(tmp_path):
    _store(tmp_path, b"one")
    _store(tmp_path, b"two", name="loader.sh")
    first = _Dispatcher()
    assert azul_sync.push_samples(tmp_path, "http://azul", [PASSWORD], first, _clock)[0] == 2
    second = _Dispatcher()
    assert azul_sync.push_samples(tmp_path, "http://azul", [PASSWORD], second, _clock) == (
        0,
        2,
        0,
        0,
    )
    assert second.uploads == []


def test_a_failed_event_is_retried_on_the_next_run(tmp_path):
    _store(tmp_path, b"retry me")
    assert azul_sync.push_samples(
        tmp_path, "http://azul", [PASSWORD], _Dispatcher(event_status=500), _clock
    ) == (0, 0, 1, 0)
    assert azul_sync.push_samples(tmp_path, "http://azul", [PASSWORD], _Dispatcher(), _clock) == (
        1,
        0,
        0,
        0,
    )


def test_the_next_password_is_tried_when_the_first_is_wrong(tmp_path):
    _store(tmp_path, b"old sample", password="infected")
    http = _Dispatcher()
    assert azul_sync.push_samples(
        tmp_path, "http://azul", ["not it", "infected"], http, _clock
    ) == (1, 0, 0, 0)


def test_no_right_password_is_a_failure_not_a_crash(tmp_path):
    _store(tmp_path, b"locked")
    assert azul_sync.push_samples(tmp_path, "http://azul", ["wrong"], _Dispatcher(), _clock) == (
        0,
        0,
        1,
        0,
    )


def test_an_unencrypted_legacy_archive_still_opens(tmp_path):
    _store(tmp_path, b"legacy", legacy=True)
    assert (
        azul_sync.push_samples(tmp_path, "http://azul", [PASSWORD], _Dispatcher(), _clock)[0] == 1
    )


def test_a_zipcrypto_archive_opens_with_its_password(tmp_path):
    _store(tmp_path, b"legacy sample " * 50, password="infected", zipcrypto=True)
    http = _Dispatcher()
    assert azul_sync.push_samples(tmp_path, "http://azul", ["infected"], http, _clock) == (
        1,
        0,
        0,
        0,
    )
    assert http.uploads[0][1] == b"legacy sample " * 50


def _a_password_past_the_check_byte(archive):
    """A wrong password that ZipCrypto lets through, so the archive decrypts
    to garbage and the inflate fails. About one in 256 does."""
    for attempt in range(5000):
        candidate = f"configured-{attempt}"
        with pyzipper.AESZipFile(archive) as bundle:
            bundle.setpassword(candidate.encode())
            try:
                bundle.read(bundle.infolist()[0])
            except zlib.error:
                return candidate
            except (RuntimeError, pyzipper.BadZipFile):
                continue
    raise AssertionError("no wrong password got past the check byte")


def test_a_wrong_password_past_the_zipcrypto_check_tries_the_next_one(tmp_path):
    content = b"legacy sample " * 50
    sha = _store(tmp_path, content, password="infected", zipcrypto=True)
    impostor = _a_password_past_the_check_byte(tmp_path / f"{sha}.zip")
    http = _Dispatcher()
    assert azul_sync.push_samples(
        tmp_path, "http://azul", [impostor, "infected"], http, _clock
    ) == (1, 0, 0, 0)
    assert http.uploads[0][1] == content


def test_an_unforeseen_error_fails_one_sample_and_the_run_goes_on(tmp_path, monkeypatch):
    poisoned = _store(tmp_path, b"poisoned")
    healthy = _store(tmp_path, b"healthy")
    real_read = azul_sync.read_sample

    def read(archive, sha256, passwords):
        if sha256 == poisoned:
            raise LookupError("nobody saw this coming")
        return real_read(archive, sha256, passwords)

    monkeypatch.setattr(azul_sync, "read_sample", read)
    http = _Dispatcher()
    assert azul_sync.push_samples(tmp_path, "http://azul", [PASSWORD], http, _clock) == (1, 0, 1, 0)
    assert [data for _, data in http.uploads] == [b"healthy"]
    state = azul_sync.load_state(tmp_path / azul_sync.STATE_FILE, "http://azul")
    assert state == {"http://azul": {healthy}}


def test_bytes_that_do_not_match_the_name_are_refused(tmp_path):
    sha = _store(tmp_path, b"real")
    archive = tmp_path / f"{sha}.zip"
    forged = tmp_path / ("0" * 64 + ".zip")
    archive.rename(forged)
    (tmp_path / f"{sha}.zip.json").rename(tmp_path / ("0" * 64 + ".zip.json"))
    sidecar = tmp_path / ("0" * 64 + ".zip.json")
    sidecar.write_text(json.dumps({**json.loads(sidecar.read_text()), "sha256": "0" * 64}))
    http = _Dispatcher()
    assert azul_sync.push_samples(tmp_path, "http://azul", [PASSWORD], http, _clock) == (0, 0, 1, 0)
    assert http.uploads == []


def test_a_dispatcher_that_stores_another_hash_is_a_failure(tmp_path):
    _store(tmp_path, b"sample")
    http = _Dispatcher(store_hash="f" * 64)
    assert azul_sync.push_samples(tmp_path, "http://azul", [PASSWORD], http, _clock) == (0, 0, 1, 0)
    assert http.events == []


def test_an_archive_without_a_sidecar_is_skipped(tmp_path):
    sha = _store(tmp_path, b"orphan")
    (tmp_path / f"{sha}.zip.json").unlink()
    (tmp_path / "notes.zip").write_bytes(b"not a sample")
    assert azul_sync.find_samples(tmp_path)[0] == []


def test_pull_copies_only_archives_and_sidecars_under_sudo(tmp_path):
    command = azul_sync.pull_command(
        "ubuntu@203.0.113.10", 49222, tmp_path / "key", "/var/lib/arapuca/quarantine/", tmp_path
    )
    assert command[0] == "rsync"
    assert "--rsync-path=sudo rsync" in command
    assert command.index("--include=*.zip") < command.index("--exclude=*")
    assert "--include=*.zip.json" in command
    assert command[-2] == "ubuntu@203.0.113.10:/var/lib/arapuca/quarantine/"
    assert command[-1] == f"{tmp_path}/"


def test_pull_refuses_a_host_that_could_carry_an_option():
    with pytest.raises(azul_sync.SyncError):
        azul_sync.pull_command("-oProxyCommand=x", 22, "k", "/q", "/l")
    with pytest.raises(azul_sync.SyncError):
        azul_sync.pull_command("host; rm -rf /", 22, "k", "/q", "/l")


def test_the_configured_password_comes_first_then_the_legacy_one(monkeypatch):
    monkeypatch.setenv("ARAPUCA_QUARANTINE_PASSWORD", "s3cret")
    assert azul_sync.passwords_from_environment() == ["s3cret", "infected"]
    monkeypatch.delenv("ARAPUCA_QUARANTINE_PASSWORD")
    assert azul_sync.passwords_from_environment() == ["infected"]


def test_an_attacker_file_name_reaches_neither_terminal_nor_azul_as_a_path(tmp_path, capsys):
    hostile = "../../etc/\x1b]0;pwned\x07evil\u202egnp.sh\x1b[2J"
    _store(tmp_path, b"named", name=hostile)
    http = _Dispatcher()
    assert azul_sync.push_samples(tmp_path, "http://azul", [PASSWORD], http, _clock)[0] == 1
    filename = http.events[0][2][0]["source"]["path"][0]["filename"]
    assert filename == "]0;pwnedevilgnp.sh[2J"
    output = capsys.readouterr()
    assert "\x1b" not in output.out + output.err
    assert "\u202e" not in output.out + output.err


def test_a_name_that_is_only_a_path_falls_back_to_the_hash(tmp_path):
    sha = _store(tmp_path, b"dots", name="../..")
    http = _Dispatcher()
    azul_sync.push_samples(tmp_path, "http://azul", [PASSWORD], http, _clock)
    assert http.events[0][2][0]["source"]["path"][0]["filename"] == sha


def test_malformed_fields_are_dropped_and_the_sample_still_goes(tmp_path, capsys):
    _store(
        tmp_path,
        b"odd sidecar",
        extra={
            "url": "http://198.51.100.9/a\x1b[31m.sh",
            "sensor": "arapuca gru; rm",
            "session_id": ["not", "a", "string"],
            "stored_at": "yesterday",
        },
    )
    http = _Dispatcher()
    assert azul_sync.push_samples(tmp_path, "http://azul", [PASSWORD], http, _clock)[0] == 1
    event = http.events[0][2][0]
    assert event["source"]["references"] == {}
    assert event["source"]["timestamp"] == "2026-12-17T16:00:00Z"
    assert "dropped malformed url, sensor, session_id, stored_at" in capsys.readouterr().err


def test_a_url_with_userinfo_is_stripped_not_kept(tmp_path):
    # The userinfo may be a credential somebody reused; the indicator is the
    # host and path, so the credential never reaches Azul or its logs.
    _store(tmp_path, b"creds", extra={"url": "ftp://bot:hunter2@198.51.100.9/x"})
    http = _Dispatcher()
    azul_sync.push_samples(tmp_path, "http://azul", [PASSWORD], http, _clock)
    assert http.events[0][2][0]["source"]["references"]["url"] == "ftp://198.51.100.9/x"


def test_a_url_with_no_host_or_too_long_is_dropped():
    raw = {"sha256": "0" * 64}
    for url in ("javascript:alert(1)", "/relative/path", "http://h/" + "a" * 3000):
        clean, dropped = azul_sync.clean_metadata({**raw, "url": url})
        assert "url" not in clean and dropped == ["url"]


def test_an_oversized_sidecar_is_not_parsed(tmp_path):
    sha = _store(tmp_path, b"big sidecar")
    sidecar = tmp_path / f"{sha}.zip.json"
    padded = {**json.loads(sidecar.read_text()), "pad": "x" * azul_sync.MAX_SIDECAR_BYTES}
    sidecar.write_text(json.dumps(padded))
    assert azul_sync.find_samples(tmp_path)[0] == []


def test_only_the_fields_the_tool_uses_are_carried(tmp_path):
    _store(tmp_path, b"carried", extra={"anything": "else"})
    [sample], _ = azul_sync.find_samples(tmp_path)
    assert set(sample.metadata) == {
        "sha256",
        "original_name",
        "url",
        "sensor",
        "session_id",
        "stored_at",
    }


def test_pull_brings_regular_files_only_and_none_past_the_cap(tmp_path):
    command = azul_sync.pull_command("h", 22, tmp_path / "key", "/q", tmp_path)
    for flag in ("--no-links", "--no-devices", "--no-specials"):
        assert flag in command
    assert f"--max-size={azul_sync.MAX_ARCHIVE_BYTES}" in command
    assert command.index("--no-links") > command.index("-a")


def test_a_symlinked_archive_is_not_read_through(tmp_path):
    inbox = tmp_path / "inbox"
    inbox.mkdir()
    sha = _store(tmp_path, b"elsewhere")
    (tmp_path / f"{sha}.zip.json").rename(inbox / f"{sha}.zip.json")
    (inbox / f"{sha}.zip").symlink_to(tmp_path / f"{sha}.zip")
    http = _Dispatcher()
    assert azul_sync.push_samples(inbox, "http://azul", [PASSWORD], http, _clock) == (0, 0, 1, 0)
    assert http.uploads == []


def test_a_symlinked_sidecar_is_skipped(tmp_path):
    inbox = tmp_path / "inbox"
    inbox.mkdir()
    sha = _store(tmp_path, b"sidecar elsewhere")
    (tmp_path / f"{sha}.zip").rename(inbox / f"{sha}.zip")
    (inbox / f"{sha}.zip.json").symlink_to(tmp_path / f"{sha}.zip.json")
    assert azul_sync.find_samples(inbox)[0] == []


def test_a_fifo_sidecar_is_skipped_without_blocking(tmp_path):
    sha = _store(tmp_path, b"fifo")
    sidecar = tmp_path / f"{sha}.zip.json"
    sidecar.unlink()
    os.mkfifo(sidecar)

    def hung(signum, frame):
        raise AssertionError("opening the FIFO blocked")

    # Opening a FIFO with no writer blocks forever; a regression must fail
    # the test, not hang the whole run.
    previous = signal.signal(signal.SIGALRM, hung)
    signal.alarm(5)
    try:
        assert azul_sync.find_samples(tmp_path)[0] == []
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, previous)


def test_an_archive_past_the_size_cap_is_not_opened(tmp_path, monkeypatch):
    _store(tmp_path, os.urandom(4096))
    monkeypatch.setattr(azul_sync, "MAX_ARCHIVE_BYTES", 1024)
    http = _Dispatcher()
    assert azul_sync.push_samples(tmp_path, "http://azul", [PASSWORD], http, _clock) == (0, 0, 1, 0)
    assert http.uploads == []


def _bomb(path, inflated, declared):
    """A deflated entry that inflates to `inflated` bytes while its headers
    declare `declared`: the archive's word against what comes out."""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as bundle:
        bundle.writestr("x", b"\0" * inflated)
    raw = bytearray(buffer.getvalue())
    central = raw.rfind(b"PK\x01\x02")
    struct.pack_into("<I", raw, 22, declared)
    struct.pack_into("<I", raw, central + 24, declared)
    path.write_bytes(raw)


def test_a_zip_bomb_lying_about_its_size_stays_small_in_memory(tmp_path, monkeypatch):
    monkeypatch.setattr(azul_sync, "MAX_SAMPLE_BYTES", 1024 * 1024)
    monkeypatch.setattr(azul_sync, "READ_CHUNK_BYTES", 64 * 1024)
    archive = tmp_path / "bomb.zip"
    _bomb(archive, inflated=32 * 1024 * 1024, declared=1000)
    tracemalloc.start()
    try:
        with pytest.raises(azul_sync.SyncError):
            azul_sync.read_sample(archive, "0" * 64, ["infected"])
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert peak < 4 * 1024 * 1024


def test_the_cap_holds_on_what_comes_out_not_on_the_header():
    class Bundle:
        def open(self, entry):
            return io.BytesIO(b"x" * (azul_sync.MAX_SAMPLE_BYTES + 1))

    with pytest.raises(azul_sync.SyncError, match="inflates past"):
        azul_sync.inflate(Bundle(), None)


def _state(tmp_path):
    return json.loads((tmp_path / azul_sync.STATE_FILE).read_text())


def test_a_new_dispatcher_gets_everything_and_the_old_one_nothing(tmp_path):
    _store(tmp_path, b"one")
    _store(tmp_path, b"two")
    run = azul_sync.push_samples
    assert run(tmp_path, "http://old:8111", [PASSWORD], _Dispatcher(), _clock) == (2, 0, 0, 0)
    assert run(tmp_path, "http://new:8111", [PASSWORD], _Dispatcher(), _clock) == (2, 0, 0, 0)
    assert run(tmp_path, "HTTP://OLD:8111/", [PASSWORD], _Dispatcher(), _clock) == (0, 2, 0, 0)
    assert set(_state(tmp_path)["destinations"]) == {"http://old:8111", "http://new:8111"}


def test_resend_forgets_only_this_dispatcher(tmp_path):
    _store(tmp_path, b"rebuilt")
    run = azul_sync.push_samples
    run(tmp_path, "http://a", [PASSWORD], _Dispatcher(), _clock)
    run(tmp_path, "http://b", [PASSWORD], _Dispatcher(), _clock)
    assert run(tmp_path, "http://a", [PASSWORD], _Dispatcher(), _clock, resend=True) == (1, 0, 0, 0)
    assert run(tmp_path, "http://b", [PASSWORD], _Dispatcher(), _clock) == (0, 1, 0, 0)


def test_a_state_from_before_destinations_is_taken_as_this_dispatcher(tmp_path, capsys):
    sha = _store(tmp_path, b"old state")
    (tmp_path / azul_sync.STATE_FILE).write_text(json.dumps([sha]))
    http = _Dispatcher()
    assert azul_sync.push_samples(tmp_path, "http://azul", [PASSWORD], http, _clock) == (0, 1, 0, 0)
    assert "taken as http://azul and recorded" in capsys.readouterr().out
    # Recorded on the first read, before any new sample is sent: a later
    # run naming another dispatcher must not re-decide whose these were.
    assert _state(tmp_path) == {
        "version": azul_sync.STATE_VERSION,
        "destinations": {"http://azul": [sha]},
        "sent_at": {},
    }
    other = _store(tmp_path, b"new sample")
    azul_sync.push_samples(tmp_path, "http://azul", [PASSWORD], http, _clock)
    assert _state(tmp_path) == {
        "version": azul_sync.STATE_VERSION,
        "destinations": {"http://azul": sorted([sha, other])},
        "sent_at": {"http://azul": {other: "2026-12-17T16:00:00Z"}},
    }


@pytest.mark.parametrize(
    "content",
    [
        "{not json",
        json.dumps({"destinations": {}}),
        json.dumps({"version": 2, "destinations": {"http://azul": ["not a hash"]}}),
        json.dumps(["not a hash"]),
        # 2.0 compares equal to 2; it is still not a file this tool wrote.
        json.dumps({"version": 2.0, "destinations": {}}),
        json.dumps({"version": True, "destinations": {}}),
    ],
)
def test_a_state_that_cannot_be_trusted_stops_the_run(tmp_path, content):
    _store(tmp_path, b"would be resent")
    (tmp_path / azul_sync.STATE_FILE).write_text(content)
    http = _Dispatcher()
    with pytest.raises(azul_sync.SyncError, match="--resend"):
        azul_sync.push_samples(tmp_path, "http://azul", [PASSWORD], http, _clock)
    assert http.uploads == []
    assert (tmp_path / azul_sync.STATE_FILE).read_text() == content


def test_push_with_no_local_directory_fails(tmp_path, capsys):
    missing = tmp_path / "never-pulled"
    assert azul_sync.main(["--local-dir", str(missing), "push"]) == 2
    assert "is not a directory" in capsys.readouterr().err
    assert not missing.exists()


def test_an_archive_turned_away_for_its_sidecar_fails_the_run(tmp_path):
    _store(tmp_path, b"fine")
    orphan = _store(tmp_path, b"orphan")
    (tmp_path / f"{orphan}.zip.json").unlink()
    assert azul_sync.push_samples(tmp_path, "http://azul", [PASSWORD], _Dispatcher(), _clock) == (
        1,
        0,
        1,
        0,
    )


def test_pull_gives_up_on_a_silent_vps(tmp_path):
    command = azul_sync.pull_command("h", 22, tmp_path / "key", "/q", tmp_path)
    assert f"--timeout={azul_sync.RSYNC_IDLE_SECONDS}" in command
    ssh = command[command.index("-e") + 1]
    for option in ("ConnectTimeout=", "ServerAliveInterval=", "ServerAliveCountMax="):
        assert f"-o {option}" in ssh


def test_a_pull_past_its_total_time_is_stopped(tmp_path, monkeypatch, capsys):
    def hang(command, **kwargs):
        assert kwargs["timeout"] == azul_sync.PULL_TOTAL_SECONDS
        raise subprocess.TimeoutExpired(command, kwargs["timeout"])

    monkeypatch.setattr(azul_sync, "_run_pull_process", hang)
    assert azul_sync.main(["--local-dir", str(tmp_path), "pull", "--host", "h"]) == 2
    assert "stopped" in capsys.readouterr().err


def test_a_second_run_on_the_same_directory_is_refused(tmp_path, capsys):
    _store(tmp_path, b"not twice")
    with azul_sync.run_lock(tmp_path):
        assert azul_sync.main(["--local-dir", str(tmp_path), "push"]) == 2
    assert "another run" in capsys.readouterr().err
    assert not (tmp_path / azul_sync.STATE_FILE).exists()


def test_the_lock_is_released_however_the_run_ends(tmp_path):
    with pytest.raises(RuntimeError), azul_sync.run_lock(tmp_path):
        raise RuntimeError("run died")
    with azul_sync.run_lock(tmp_path):
        pass
    assert azul_sync.main(["--local-dir", str(tmp_path), "push"]) == 0
    assert azul_sync.main(["--local-dir", str(tmp_path), "push"]) == 0


def test_sync_holds_one_lock_across_pull_and_push(tmp_path, monkeypatch):
    calls = []

    def rsync(command, **kwargs):
        calls.append(command[0])
        return azul_sync.PullResult(0, b"", "")

    monkeypatch.setattr(azul_sync, "_run_pull_process", rsync)
    assert azul_sync.main(["--local-dir", str(tmp_path), "sync", "--host", "h"]) == 0
    # The listing dry run and the transfer itself, both under the one lock.
    assert calls == ["rsync", "rsync"]


def test_a_dry_run_needs_no_lock(tmp_path, capsys):
    with azul_sync.run_lock(tmp_path):
        assert (
            azul_sync.main(["--local-dir", str(tmp_path), "pull", "--host", "h", "--dry-run"]) == 0
        )
    assert capsys.readouterr().out.startswith("rsync ")


def test_a_symlinked_lock_file_is_refused(tmp_path, capsys):
    (tmp_path / azul_sync.LOCK_FILE).symlink_to(tmp_path / "elsewhere")
    assert azul_sync.main(["--local-dir", str(tmp_path), "push"]) == 2
    assert "lock file" in capsys.readouterr().err
    assert not (tmp_path / "elsewhere").exists()


@pytest.mark.parametrize(
    "url",
    [
        "http://127.0.0.1:8111",
        "http://127.8.0.1:8111/",
        "http://localhost:8111",
        "http://[::1]:8111",
        "https://azul.example.org",
    ],
)
def test_a_dispatcher_on_loopback_or_https_is_accepted(url):
    azul_sync.check_dispatcher(url, allow_plain_http=False)


@pytest.mark.parametrize(
    ("url", "reason"),
    [
        ("http://192.0.2.10:8111", "plain HTTP"),
        ("http://azul.example.org", "plain HTTP"),
        ("http://localhost.example.org", "plain HTTP"),
        ("ftp://127.0.0.1/", "http:// or https://"),
        ("127.0.0.1:8111", "http:// or https://"),
        ("https://user:pass@azul.example.org", "credentials"),
    ],
)
def test_a_dispatcher_that_would_expose_the_samples_is_refused(url, reason):
    with pytest.raises(azul_sync.SyncError, match=reason):
        azul_sync.check_dispatcher(url, allow_plain_http=False)


def test_plain_http_off_loopback_needs_the_operator_to_say_so(tmp_path, capsys):
    remote = ["--dispatcher", "http://192.0.2.10:8111"]
    assert azul_sync.main(["--local-dir", str(tmp_path), "push", *remote]) == 2
    assert "plain HTTP" in capsys.readouterr().err
    assert not (tmp_path / azul_sync.LOCK_FILE).exists()
    allowed = ["--local-dir", str(tmp_path), "push", *remote, "--allow-plain-http"]
    assert azul_sync.main(allowed) == 0


class _Answer:
    def __init__(self, status, text="", headers=None):
        self.status_code = status
        self.text = text
        self.headers = headers or {}

    def json(self):
        return json.loads(self.text)

    def iter_content(self, chunk_size=8192):
        raw = self.text.encode()
        for start in range(0, len(raw), chunk_size):
            yield raw[start : start + chunk_size]

    def close(self):
        pass


class _Scripted:
    """A dispatcher that gives one fixed answer to every POST and records
    what it was asked."""

    def __init__(self, answer):
        self.answer = answer
        self.calls = []

    def post(self, url, **kwargs):
        self.calls.append((url, kwargs))
        return self.answer


def test_a_redirect_is_not_followed(tmp_path, capsys):
    _store(tmp_path, b"stay here")
    http = _Scripted(_Answer(307, headers={"Location": "http://elsewhere/\x1b[2J"}))
    assert azul_sync.push_samples(tmp_path, "http://azul", [PASSWORD], http, _clock) == (0, 0, 1, 0)
    assert len(http.calls) == 1
    assert http.calls[0][1]["allow_redirects"] is False
    err = capsys.readouterr().err
    assert "redirect" in err and "\x1b" not in err


@pytest.mark.parametrize("text", ["not json", "[1, 2]", '{"data": "no"}', '{"other": 1}'])
def test_an_answer_of_the_wrong_shape_fails_the_sample_cleanly(tmp_path, capsys, text):
    _store(tmp_path, b"odd answer")
    http = _Scripted(_Answer(200, text))
    assert azul_sync.push_samples(tmp_path, "http://azul", [PASSWORD], http, _clock) == (0, 0, 1, 0)
    err = capsys.readouterr().err
    assert "upload refused" in err and "unexpected" not in err


def test_push_takes_nothing_from_the_environment(tmp_path, monkeypatch):
    sessions = []

    class Session:
        trust_env = True

        def __enter__(self):
            sessions.append(self)
            return self

        def __exit__(self, *exc):
            return False

    monkeypatch.setattr(azul_sync.requests, "Session", Session)
    assert azul_sync.main(["--local-dir", str(tmp_path), "push"]) == 0
    assert [session.trust_env for session in sessions] == [False]


def _dead(tmp_path):
    path = tmp_path / azul_sync.DEAD_LETTER_FILE
    return json.loads(path.read_text())["samples"] if path.exists() else {}


def test_an_archive_that_keeps_failing_is_set_aside(tmp_path):
    sha = _store(tmp_path, b"locked for good")
    run = azul_sync.push_samples
    for attempt in range(1, azul_sync.DEAD_AFTER_ATTEMPTS + 1):
        assert run(tmp_path, "http://azul", ["wrong"], _Dispatcher(), _clock) == (0, 0, 1, 0)
        assert _dead(tmp_path)[sha]["attempts"] == attempt
    http = _Dispatcher()
    assert run(tmp_path, "http://azul", ["wrong"], http, _clock) == (0, 0, 0, 1)
    assert http.uploads == []
    assert "cannot decrypt" in _dead(tmp_path)[sha]["error"]


def test_a_corrected_password_is_noticed_without_retry_dead(tmp_path, capsys):
    sha = _store(tmp_path, b"fixed later")
    run = azul_sync.push_samples
    for _ in range(azul_sync.DEAD_AFTER_ATTEMPTS):
        run(tmp_path, "http://azul", ["wrong"], _Dispatcher(), _clock)
    capsys.readouterr()
    assert run(tmp_path, "http://azul", [PASSWORD], _Dispatcher(), _clock) == (1, 0, 0, 0)
    assert "password changed since it was set aside" in capsys.readouterr().err
    assert sha not in _dead(tmp_path)


def test_retry_dead_tries_again_and_a_success_clears_the_record(tmp_path):
    sha = _store(tmp_path, b"fixed later")
    run = azul_sync.push_samples
    for _ in range(azul_sync.DEAD_AFTER_ATTEMPTS):
        run(tmp_path, "http://azul", ["wrong"], _Dispatcher(), _clock)
    # Same password, so nothing looks cured; the flag is what retries it,
    # and the attempts start over.
    assert run(tmp_path, "http://azul", ["wrong"], _Dispatcher(), _clock) == (0, 0, 0, 1)
    assert run(tmp_path, "http://azul", ["wrong"], _Dispatcher(), _clock, retry_dead=True) == (
        0,
        0,
        1,
        0,
    )
    assert _dead(tmp_path)[sha]["attempts"] == 1
    counts = run(tmp_path, "http://azul", [PASSWORD], _Dispatcher(), _clock, retry_dead=True)
    assert counts == (1, 0, 0, 0)
    assert sha not in _dead(tmp_path)


def test_a_delivery_failure_is_never_set_aside(tmp_path):
    _store(tmp_path, b"dispatcher says no")
    for _ in range(azul_sync.DEAD_AFTER_ATTEMPTS + 1):
        http = _Dispatcher(event_status=500)
        counts = azul_sync.push_samples(tmp_path, "http://azul", [PASSWORD], http, _clock)
        assert counts == (0, 0, 1, 0)
    assert _dead(tmp_path) == {}


def test_a_sidecar_that_stays_unreadable_is_set_aside_too(tmp_path):
    sha = _store(tmp_path, b"no provenance")
    (tmp_path / f"{sha}.zip.json").write_text("{broken")
    run = azul_sync.push_samples
    for _ in range(azul_sync.DEAD_AFTER_ATTEMPTS):
        assert run(tmp_path, "http://azul", [PASSWORD], _Dispatcher(), _clock) == (0, 0, 1, 0)
    assert run(tmp_path, "http://azul", [PASSWORD], _Dispatcher(), _clock) == (0, 0, 0, 1)


def test_an_unreachable_dispatcher_ends_the_run_at_once(tmp_path, capsys):
    for content in (b"first", b"second", b"third"):
        _store(tmp_path, content)

    class Down:
        calls = 0

        def post(self, url, **kwargs):
            Down.calls += 1
            raise azul_sync.requests.ConnectionError("connection refused")

    counts = azul_sync.push_samples(tmp_path, "http://azul", [PASSWORD], Down(), _clock)
    assert counts == (0, 0, 3, 0)
    assert Down.calls == 1
    assert "3 sample(s) left" in capsys.readouterr().err
    assert _dead(tmp_path) == {}


@pytest.mark.parametrize(
    "content",
    [
        "{nope",
        "[]",
        json.dumps({"version": 1, "samples": {"x": {"attempts": 1}}}),
        json.dumps({"version": 1.0, "samples": {}}),
        json.dumps({"version": 1, "samples": {"a" * 64: {"attempts": True, "error": "x"}}}),
        json.dumps({"version": 1, "samples": {"a" * 64: {"attempts": -100, "error": "x"}}}),
        json.dumps({"version": 1, "samples": {"a" * 64: {"attempts": 0, "error": "x"}}}),
    ],
)
def test_a_dead_letter_file_that_cannot_be_trusted_stops_the_run(tmp_path, content):
    _store(tmp_path, b"waiting")
    (tmp_path / azul_sync.DEAD_LETTER_FILE).write_text(content)
    with pytest.raises(azul_sync.SyncError, match="--retry-dead"):
        azul_sync.push_samples(tmp_path, "http://azul", [PASSWORD], _Dispatcher(), _clock)


def test_samples_set_aside_are_named_in_the_summary_and_do_not_fail_the_run(
    tmp_path, monkeypatch, capsys
):
    _store(tmp_path, b"never opens")
    monkeypatch.setenv("ARAPUCA_QUARANTINE_PASSWORD", "wrong")
    command = ["--local-dir", str(tmp_path), "push"]
    for _ in range(azul_sync.DEAD_AFTER_ATTEMPTS):
        assert azul_sync.main(command) == 1
    capsys.readouterr()
    assert azul_sync.main(command) == 0
    assert "1 set aside" in capsys.readouterr().out


_NOW = azul_sync.datetime(2027, 1, 30, tzinfo=azul_sync.UTC)


def _pruned(tmp_path):
    path = tmp_path / azul_sync.PRUNED_FILE
    if not path.exists():
        return {}
    document = json.loads(path.read_text())
    if "destinations" in document:
        merged = {}
        for samples in document["destinations"].values():
            merged.update(samples)
        return merged
    return document["samples"]


def test_prune_deletes_only_old_samples_the_dispatcher_already_has(tmp_path):
    old_sent = _store(tmp_path, b"old and sent")  # stored 2026-12-05
    new_sent = _store(tmp_path, b"new and sent", extra={"stored_at": "2027-01-20T00:00:00Z"})
    azul_sync.push_samples(tmp_path, "http://azul", [PASSWORD], _Dispatcher(), _clock)
    old_unsent = _store(tmp_path, b"old, never sent")
    assert azul_sync.prune_samples(tmp_path, "http://azul", 30, now=_NOW) == (1, 2)
    assert not (tmp_path / f"{old_sent}.zip").exists()
    assert not (tmp_path / f"{old_sent}.zip.json").exists()
    for kept in (new_sent, old_unsent):
        assert (tmp_path / f"{kept}.zip").exists()
    assert set(_pruned(tmp_path)) == {old_sent}


def test_prune_is_relative_to_one_dispatcher(tmp_path):
    sha = _store(tmp_path, b"sent elsewhere")
    azul_sync.push_samples(tmp_path, "http://other", [PASSWORD], _Dispatcher(), _clock)
    assert azul_sync.prune_samples(tmp_path, "http://azul", 30, now=_NOW) == (0, 1)
    assert (tmp_path / f"{sha}.zip").exists()


def test_a_dry_run_prune_deletes_nothing(tmp_path, capsys):
    sha = _store(tmp_path, b"listed only")
    azul_sync.push_samples(tmp_path, "http://azul", [PASSWORD], _Dispatcher(), _clock)
    assert azul_sync.prune_samples(tmp_path, "http://azul", 30, dry_run=True, now=_NOW) == (1, 0)
    assert (tmp_path / f"{sha}.zip").exists()
    assert _pruned(tmp_path) == {}
    assert "would prune" in capsys.readouterr().out


def test_without_stored_at_the_archive_age_decides(tmp_path):
    sha = _store(tmp_path, b"no date", extra={"stored_at": None})
    azul_sync.push_samples(tmp_path, "http://azul", [PASSWORD], _Dispatcher(), _clock)
    archive = tmp_path / f"{sha}.zip"
    recent = _NOW.timestamp() - 1 * 86400
    os.utime(archive, (recent, recent))
    assert azul_sync.prune_samples(tmp_path, "http://azul", 30, now=_NOW) == (0, 1)
    long_ago = _NOW.timestamp() - 40 * 86400
    os.utime(archive, (long_ago, long_ago))
    assert azul_sync.prune_samples(tmp_path, "http://azul", 30, now=_NOW) == (1, 0)


def test_pull_does_not_bring_pruned_samples_back(tmp_path, monkeypatch):
    sha = _store(tmp_path, b"pruned")
    azul_sync.push_samples(tmp_path, "http://azul", [PASSWORD], _Dispatcher(), _clock)
    azul_sync.prune_samples(tmp_path, "http://azul", 30, now=_NOW)
    seen = {}

    def rsync(command, **kwargs):
        seen["command"], seen["input"] = command, kwargs["input_bytes"]
        return azul_sync.PullResult(0, b"", "")

    monkeypatch.setattr(azul_sync, "_run_pull_process", rsync)
    assert (
        azul_sync.main(
            ["--local-dir", str(tmp_path), "pull", "--host", "h", "--dispatcher", "http://azul"]
        )
        == 0
    )
    command = seen["command"]
    assert command.index("--exclude-from=-") < command.index("--include=*.zip")
    assert seen["input"].decode().split() == [f"/{sha}.zip", f"/{sha}.zip.json"]


def test_pull_with_nothing_pruned_reads_no_exclusions(tmp_path, monkeypatch):
    seen = {}

    def rsync(command, **kwargs):
        seen["command"], seen["input"] = command, kwargs["input_bytes"]
        return azul_sync.PullResult(0, b"", "")

    monkeypatch.setattr(azul_sync, "_run_pull_process", rsync)
    assert azul_sync.main(["--local-dir", str(tmp_path), "pull", "--host", "h"]) == 0
    assert "--exclude-from=-" not in seen["command"]
    assert seen["input"] is None


def test_a_pruned_list_that_cannot_be_trusted_stops_pull_and_prune(tmp_path, capsys):
    (tmp_path / azul_sync.PRUNED_FILE).write_text("{broken")
    assert azul_sync.main(["--local-dir", str(tmp_path), "pull", "--host", "h"]) == 2
    assert azul_sync.main(["--local-dir", str(tmp_path), "prune"]) == 2
    assert capsys.readouterr().err.count("pruned list") == 2


def test_prune_through_main_needs_the_directory(tmp_path, capsys):
    assert azul_sync.main(["--local-dir", str(tmp_path / "none"), "prune"]) == 2
    assert "nothing to prune" in capsys.readouterr().err


def test_state_files_are_private_whatever_the_umask(tmp_path):
    state = tmp_path / azul_sync.STATE_FILE
    state.write_text("[]")
    state.chmod(0o644)
    previous = os.umask(0o002)
    try:
        _store(tmp_path, b"private")
        azul_sync.push_samples(tmp_path, "http://azul", [PASSWORD], _Dispatcher(), _clock)
        azul_sync.prune_samples(
            tmp_path, "http://azul", 30, now=azul_sync.datetime(2027, 2, 20, tzinfo=azul_sync.UTC)
        )
    finally:
        os.umask(previous)
    for name in (azul_sync.STATE_FILE, azul_sync.PRUNED_FILE):
        assert (tmp_path / name).stat().st_mode & 0o777 == 0o600
    assert not list(tmp_path.glob("*.tmp"))


def test_a_write_reaches_the_disk_before_and_after_the_rename(tmp_path, monkeypatch):
    synced = []
    real_fsync = os.fsync

    def fsync(fd):
        synced.append(os.path.basename(os.readlink(f"/proc/self/fd/{fd}")))
        real_fsync(fd)

    monkeypatch.setattr(azul_sync.os, "fsync", fsync)
    azul_sync.write_durably(tmp_path / "file.json", "{}\n")
    assert synced == ["file.json.tmp", tmp_path.name]
    assert (tmp_path / "file.json").read_text() == "{}\n"


def test_a_symlink_in_place_of_the_temporary_is_not_written_through(tmp_path):
    target = tmp_path / "elsewhere"
    (tmp_path / "file.json.tmp").symlink_to(target)
    with pytest.raises(azul_sync.SyncError, match="cannot write"):
        azul_sync.write_durably(tmp_path / "file.json", "{}\n")
    assert not target.exists()


@pytest.mark.skipif(os.geteuid() == 0, reason="root writes into a read-only directory")
def test_a_journal_that_cannot_be_written_stops_the_run_before_any_send(tmp_path, capsys):
    # The intent is journaled before the sample is sent, so a directory
    # that cannot be written refuses the send outright instead of sending
    # first and discovering afterwards that nothing can be recorded.
    _store(tmp_path, b"first")
    _store(tmp_path, b"second")
    http = _Dispatcher()
    tmp_path.chmod(0o500)
    try:
        with pytest.raises(azul_sync.SyncError, match="without a journal"):
            azul_sync.push_samples(tmp_path, "http://azul", [PASSWORD], http, _clock)
    finally:
        tmp_path.chmod(0o700)
    assert http.uploads == []
    assert not list(tmp_path.glob("*.tmp"))


def test_a_legacy_state_adopted_by_one_dispatcher_is_not_redecided_by_another(tmp_path):
    sha = _store(tmp_path, b"sent long ago")
    (tmp_path / azul_sync.STATE_FILE).write_text(json.dumps([sha]))
    first = _Dispatcher()
    assert azul_sync.push_samples(tmp_path, "http://a:8111", [PASSWORD], first, _clock) == (
        0,
        1,
        0,
        0,
    )
    assert first.uploads == []
    # The adoption is on disk, so the other dispatcher is a new Azul to
    # this sample and receives it instead of inheriting the guess.
    second = _Dispatcher()
    assert azul_sync.push_samples(tmp_path, "http://b:8111", [PASSWORD], second, _clock) == (
        1,
        0,
        0,
        0,
    )
    assert len(second.uploads) == 1


def test_prune_over_a_legacy_state_records_the_adoption_before_deleting(tmp_path):
    sha = _store(tmp_path, b"old, from before destinations")
    (tmp_path / azul_sync.STATE_FILE).write_text(json.dumps([sha]))
    assert azul_sync.prune_samples(tmp_path, "http://azul", 30, now=_NOW) == (1, 0)
    assert not (tmp_path / f"{sha}.zip").exists()
    assert _state(tmp_path) == {
        "version": azul_sync.STATE_VERSION,
        "destinations": {"http://azul": [sha]},
        "sent_at": {},
    }
    assert set(_pruned(tmp_path)) == {sha}


def test_a_dry_run_prune_over_a_legacy_state_deletes_and_records_nothing(tmp_path, capsys):
    sha = _store(tmp_path, b"old, from before destinations")
    (tmp_path / azul_sync.STATE_FILE).write_text(json.dumps([sha]))
    assert azul_sync.prune_samples(tmp_path, "http://azul", 30, dry_run=True, now=_NOW) == (1, 0)
    assert (tmp_path / f"{sha}.zip").exists()
    assert json.loads((tmp_path / azul_sync.STATE_FILE).read_text()) == [sha]
    assert "assumes the legacy state belongs to" in capsys.readouterr().err


def test_an_adoption_that_cannot_be_recorded_stops_push_and_prune(tmp_path):
    sha = _store(tmp_path, b"old, from before destinations")
    (tmp_path / azul_sync.STATE_FILE).write_text(json.dumps([sha]))
    # The temporary a save stages through, occupied by a symlink: the write
    # is refused, so the adoption cannot be recorded.
    (tmp_path / (azul_sync.STATE_FILE + ".tmp")).symlink_to(tmp_path / "elsewhere")
    http = _Dispatcher()
    with pytest.raises(azul_sync.SyncError, match="could not be recorded"):
        azul_sync.push_samples(tmp_path, "http://azul", [PASSWORD], http, _clock)
    assert http.uploads == []
    with pytest.raises(azul_sync.SyncError, match="could not be recorded"):
        azul_sync.prune_samples(tmp_path, "http://azul", 30, now=_NOW)
    assert (tmp_path / f"{sha}.zip").exists()
    assert json.loads((tmp_path / azul_sync.STATE_FILE).read_text()) == [sha]


def test_a_dead_letter_that_cannot_be_written_does_not_take_the_run_down(tmp_path, capsys):
    orphan = _store(tmp_path, b"no provenance")
    (tmp_path / f"{orphan}.zip.json").unlink()
    _store(tmp_path, b"healthy")
    (tmp_path / (azul_sync.DEAD_LETTER_FILE + ".tmp")).symlink_to(tmp_path / "elsewhere")
    http = _Dispatcher()
    counts = azul_sync.push_samples(tmp_path, "http://azul", [PASSWORD], http, _clock)
    assert counts == (1, 0, 1, 0)
    assert [data for _, data in http.uploads] == [b"healthy"]
    err = capsys.readouterr().err
    assert "dead-letter list could not be recorded" in err
    assert "fail" in err


def test_a_dead_letter_that_cannot_be_cleared_still_reports_the_send(tmp_path, capsys):
    sha = _store(tmp_path, b"recovered")
    _store(tmp_path, b"after it")
    run = azul_sync.push_samples
    assert run(tmp_path, "http://azul", ["wrong"], _Dispatcher(), _clock) == (0, 0, 2, 0)
    assert sha in _dead(tmp_path)
    (tmp_path / (azul_sync.DEAD_LETTER_FILE + ".tmp")).symlink_to(tmp_path / "elsewhere")
    http = _Dispatcher()
    assert run(tmp_path, "http://azul", [PASSWORD], http, _clock) == (2, 0, 0, 0)
    assert len(http.uploads) == 2
    captured = capsys.readouterr()
    assert captured.out.count("sent ") == 2
    assert "could not be recorded" in captured.err


def test_a_repaired_sidecar_is_noticed_without_retry_dead(tmp_path, capsys):
    sha = _store(tmp_path, b"sidecar fixed later")
    sidecar = tmp_path / f"{sha}.zip.json"
    good = sidecar.read_text()
    sidecar.write_text("{broken")
    run = azul_sync.push_samples
    for _ in range(azul_sync.DEAD_AFTER_ATTEMPTS):
        assert run(tmp_path, "http://azul", [PASSWORD], _Dispatcher(), _clock) == (0, 0, 1, 0)
    assert run(tmp_path, "http://azul", [PASSWORD], _Dispatcher(), _clock) == (0, 0, 0, 1)
    assert "set aside after" in capsys.readouterr().err
    sidecar.write_text(good)
    http = _Dispatcher()
    assert run(tmp_path, "http://azul", [PASSWORD], http, _clock) == (1, 0, 0, 0)
    assert len(http.uploads) == 1
    assert sha not in _dead(tmp_path)


def test_resend_gets_past_a_state_file_that_cannot_be_trusted(tmp_path, capsys):
    _store(tmp_path, b"waiting")
    (tmp_path / azul_sync.STATE_FILE).write_text("{not json")
    http = _Dispatcher()
    counts = azul_sync.push_samples(tmp_path, "http://azul", [PASSWORD], http, _clock, resend=True)
    assert counts == (1, 0, 0, 0)
    assert "discarding the unreadable state file" in capsys.readouterr().err
    assert _state(tmp_path)["destinations"].keys() == {"http://azul"}


def test_retry_dead_gets_past_a_dead_letter_file_that_cannot_be_trusted(tmp_path, capsys):
    _store(tmp_path, b"waiting")
    (tmp_path / azul_sync.DEAD_LETTER_FILE).write_text("{not json")
    http = _Dispatcher()
    counts = azul_sync.push_samples(
        tmp_path, "http://azul", [PASSWORD], http, _clock, retry_dead=True
    )
    assert counts == (1, 0, 0, 0)
    assert "discarding the unreadable dead-letter file" in capsys.readouterr().err


def test_a_state_file_that_is_not_utf8_is_a_clean_refusal(tmp_path, capsys):
    _store(tmp_path, b"waiting")
    (tmp_path / azul_sync.STATE_FILE).write_bytes(b"\xff\xfe\x00binary")
    assert azul_sync.main(["--local-dir", str(tmp_path), "push"]) == 2
    err = capsys.readouterr().err
    assert "not UTF-8" in err
    assert "Traceback" not in err


def test_archives_the_run_will_not_look_at_are_named(tmp_path, capsys):
    (tmp_path / "notes.zip").write_bytes(b"not a sample")
    sha = _store(tmp_path, b"upper cased")
    (tmp_path / f"{sha}.zip").rename(tmp_path / f"{sha.upper()}.ZIP")
    nested = tmp_path / "subdir"
    nested.mkdir()
    inner = _store(nested, b"nested sample")
    assert azul_sync.push_samples(tmp_path, "http://azul", [PASSWORD], _Dispatcher(), _clock) == (
        0,
        0,
        0,
        0,
    )
    err = capsys.readouterr().err
    assert "notes.zip" in err
    assert f"{sha.upper()}.ZIP" in err
    assert f"subdir/{inner}.zip" in err


def test_a_rejected_archive_already_sent_counts_as_skipped(tmp_path):
    sha = _store(tmp_path, b"already there")
    run = azul_sync.push_samples
    assert run(tmp_path, "http://azul", [PASSWORD], _Dispatcher(), _clock) == (1, 0, 0, 0)
    (tmp_path / f"{sha}.zip.json").write_text("{broken after the fact")
    assert run(tmp_path, "http://azul", [PASSWORD], _Dispatcher(), _clock) == (0, 1, 0, 0)


def test_pull_quotes_the_key_and_checks_the_host_key(tmp_path):
    key = tmp_path / "my key; rm -rf"
    command = azul_sync.pull_command("h", 22, key, "/var/lib/q", tmp_path)
    ssh = command[command.index("-e") + 1]
    assert f"-i '{key}'" in ssh
    assert "-o StrictHostKeyChecking=yes" in ssh
    assert "-F /dev/null" in ssh


@pytest.mark.parametrize(
    "remote_dir",
    ["relative/path", "/q; rm -rf /", "/q$(id)", "/q`id`", "/../etc", "/q/../etc", "", "/q\nx"],
)
def test_pull_refuses_a_remote_dir_that_is_not_a_plain_absolute_path(tmp_path, remote_dir):
    with pytest.raises(azul_sync.SyncError):
        azul_sync.pull_command("h", 22, tmp_path / "key", remote_dir, tmp_path)


def test_pull_quotes_a_remote_dir_with_a_space(tmp_path):
    # --protect-args carries the space; hand quoting broke against a
    # real rsync, which split the quoted path anyway.
    command = azul_sync.pull_command("h", 22, tmp_path / "key", "/var/lib/my dir", tmp_path)
    assert "--protect-args" in command
    assert command[-2] == "h:/var/lib/my dir/"


def test_pull_hands_rsync_a_minimal_environment(tmp_path, monkeypatch):
    monkeypatch.setenv("ARAPUCA_QUARANTINE_PASSWORD", "do-not-leak")
    monkeypatch.setenv("SOME_OTHER_SECRET", "do-not-leak-either")
    seen = {}

    def rsync(command, **kwargs):
        seen.update(kwargs)
        return azul_sync.PullResult(0, b"", "")

    monkeypatch.setattr(azul_sync, "_run_pull_process", rsync)
    assert azul_sync.main(["--local-dir", str(tmp_path), "pull", "--host", "h"]) == 0
    assert "ARAPUCA_QUARANTINE_PASSWORD" not in seen["env"]
    assert "SOME_OTHER_SECRET" not in seen["env"]
    assert set(seen["env"]) <= {"PATH", "HOME", "LANG", "LC_ALL", "TZ"}


def test_a_url_userinfo_is_stripped_before_it_reaches_azul(tmp_path):
    _store(tmp_path, b"creds2", extra={"url": "ftp://bot:hunter2@198.51.100.9:2121/x"})
    http = _Dispatcher()
    azul_sync.push_samples(tmp_path, "http://azul", [PASSWORD], http, _clock)
    assert http.events[0][2][0]["source"]["references"]["url"] == "ftp://198.51.100.9:2121/x"


class _Capped:
    """A dispatcher answer with a body far past any metadata reply."""

    def __init__(self, status=200, body=b"x" * (2 * 1024 * 1024)):
        self.status_code = status
        self.headers = {}
        self._body = body
        self.text = body.decode("utf-8", "replace")
        self.yielded = 0

    def iter_content(self, chunk_size=8192):
        for start in range(0, len(self._body), chunk_size):
            chunk = self._body[start : start + chunk_size]
            self.yielded += len(chunk)
            yield chunk

    def json(self):
        return json.loads(self.text)

    def close(self):
        pass


def test_an_oversized_dispatcher_reply_is_refused_without_reading_it_all(tmp_path, capsys):
    _store(tmp_path, b"slow drip")
    answer = _Capped()
    http = _Scripted(answer)
    assert azul_sync.push_samples(tmp_path, "http://azul", [PASSWORD], http, _clock) == (0, 0, 1, 0)
    assert answer.yielded <= azul_sync.MAX_REPLY_BYTES + 8192
    assert "over" in capsys.readouterr().err


def test_created_and_no_content_are_successes(tmp_path):
    _store(tmp_path, b"created")
    http = _Dispatcher()
    original = http.post

    def post(url, **kwargs):
        answer = original(url, **kwargs)
        if "/api/v3/stream/" in url:
            answer.status_code = 201
        else:
            answer.status_code = 204
            answer._body = {}
            answer.text = ""
        return answer

    http.post = post
    assert azul_sync.push_samples(tmp_path, "http://azul", [PASSWORD], http, _clock) == (1, 0, 0, 0)


def test_an_inconsistent_event_answer_is_not_a_success(tmp_path):
    _store(tmp_path, b"half accepted")
    http = _Dispatcher()
    original = http.post

    def post(url, **kwargs):
        answer = original(url, **kwargs)
        if "/api/v2/event" in url:
            answer._body = {"total_ok": 1, "total_failures": 5}
            answer.text = json.dumps(answer._body)
        return answer

    http.post = post
    assert azul_sync.push_samples(tmp_path, "http://azul", [PASSWORD], http, _clock) == (0, 0, 1, 0)


def test_a_stored_size_that_is_not_the_sent_size_is_refused(tmp_path):
    _store(tmp_path, b"size lies")
    http = _Dispatcher()
    original = http.post

    def post(url, **kwargs):
        answer = original(url, **kwargs)
        if "/api/v3/stream/" in url:
            answer._body["data"]["size"] += 1
        return answer

    http.post = post
    assert azul_sync.push_samples(tmp_path, "http://azul", [PASSWORD], http, _clock) == (0, 0, 1, 0)
    assert http.events == []


@pytest.mark.parametrize("status", [413, 422])
def test_a_permanent_refusal_is_set_aside_with_a_record(tmp_path, status):
    sha = _store(tmp_path, b"refused for good")
    http = _Dispatcher(event_status=status)
    assert azul_sync.push_samples(tmp_path, "http://azul", [PASSWORD], http, _clock) == (0, 0, 1, 0)
    record = _dead(tmp_path)[sha]
    assert record["kind"] == "delivery-permanent"
    assert record["status"] == status
    again = _Dispatcher(event_status=status)
    assert azul_sync.push_samples(tmp_path, "http://azul", [PASSWORD], again, _clock) == (
        0,
        0,
        0,
        1,
    )
    assert again.uploads == []


def test_a_permanent_refusal_for_one_dispatcher_does_not_block_another(tmp_path):
    _store(tmp_path, b"wrong azul")
    azul_sync.push_samples(
        tmp_path, "http://azul", [PASSWORD], _Dispatcher(event_status=422), _clock
    )
    assert azul_sync.push_samples(tmp_path, "http://other", [PASSWORD], _Dispatcher(), _clock) == (
        1,
        0,
        0,
        0,
    )


def test_consecutive_delivery_failures_trip_a_circuit_breaker(tmp_path, capsys):
    for index in range(6):
        _store(tmp_path, f"sample {index}".encode())
    http = _Dispatcher(event_status=500)
    counts = azul_sync.push_samples(tmp_path, "http://azul", [PASSWORD], http, _clock)
    assert counts.failed == 6
    assert len(http.uploads) == azul_sync.DELIVERY_FAILURE_LIMIT
    assert "circuit" in capsys.readouterr().err


def test_a_run_deadline_stops_the_push_and_names_what_is_left(tmp_path, capsys):
    for index in range(3):
        _store(tmp_path, f"deadline {index}".encode())
    ticks = iter([0.0, 0.0] + [10_000.0] * 20)
    counts = azul_sync.push_samples(
        tmp_path,
        "http://azul",
        [PASSWORD],
        _Dispatcher(),
        _clock,
        deadline_seconds=60,
        monotonic=lambda: next(ticks),
    )
    assert counts.sent == 1
    assert counts.failed == 2
    assert "deadline" in capsys.readouterr().err


def test_a_crash_after_acceptance_does_not_republish(tmp_path, monkeypatch, capsys):
    # The state compaction fails after the sample was accepted and logged:
    # the sent log, not a republication, is what the next run reads.
    _store(tmp_path, b"accepted then crash")
    real_save = azul_sync.save_state
    calls = {"n": 0}

    def flaky(path, state, sent_at=None):
        calls["n"] += 1
        if calls["n"] == 1:
            raise azul_sync.SyncError("disk went away")
        return real_save(path, state, sent_at)

    monkeypatch.setattr(azul_sync, "save_state", flaky)
    assert azul_sync.push_samples(tmp_path, "http://azul", [PASSWORD], _Dispatcher(), _clock) == (
        1,
        0,
        0,
        0,
    )
    assert "sent log keeps the record" in capsys.readouterr().err
    monkeypatch.setattr(azul_sync, "save_state", real_save)
    http = _Dispatcher()
    assert azul_sync.push_samples(tmp_path, "http://azul", [PASSWORD], http, _clock) == (0, 1, 0, 0)
    assert http.uploads == [] and http.events == []
    assert not (tmp_path / azul_sync.JOURNAL_FILE).exists()


def test_a_crash_after_upload_reposts_only_the_identical_event(tmp_path):
    sha = _store(tmp_path, b"uploaded then silence")
    http = _Dispatcher()
    original = http.post

    def post(url, **kwargs):
        if "/api/v2/event" in url:
            http.events.append((url, kwargs.get("params"), kwargs["json"]))
            raise azul_sync.requests.ConnectionError("connection dropped")
        return original(url, **kwargs)

    http.post = post
    counts = azul_sync.push_samples(tmp_path, "http://azul", [PASSWORD], http, _clock)
    assert counts.failed == 1
    journal = json.loads((tmp_path / azul_sync.JOURNAL_FILE).read_text())
    assert journal["sha256"] == sha and journal["phase"] == "uploaded"

    retry = _Dispatcher()
    assert azul_sync.push_samples(tmp_path, "http://azul", [PASSWORD], retry, _clock) == (
        1,
        0,
        0,
        0,
    )
    assert retry.uploads == []
    assert retry.events[0][2] == http.events[0][2]


def test_pull_compares_checksums_not_just_size_and_time(tmp_path):
    command = azul_sync.pull_command("h", 22, tmp_path / "key", "/q", tmp_path)
    assert "--checksum" in command


def _pull_with_listing(tmp_path, monkeypatch, listing, extra=()):
    calls = []

    def rsync(command, **kwargs):
        calls.append(command)
        if "--dry-run" in command:
            return azul_sync.PullResult(0, listing.encode(), "")
        return azul_sync.PullResult(0, b"", "")

    monkeypatch.setattr(azul_sync, "_run_pull_process", rsync)
    code = azul_sync.main(["--local-dir", str(tmp_path), "pull", "--host", "h", *extra])
    return code, calls


def test_pull_refuses_a_transfer_past_the_total_quota(tmp_path, monkeypatch, capsys):
    listing = f"900\t{'a' * 64}.zip\n900\t{'b' * 64}.zip\n"
    code, calls = _pull_with_listing(
        tmp_path, monkeypatch, listing, extra=("--max-pull-bytes", "1000")
    )
    assert code == 2
    assert len(calls) == 1  # the listing only; nothing was transferred
    assert "quota" in capsys.readouterr().err


def test_pull_names_oversized_archives_instead_of_skipping_them_silently(
    tmp_path, monkeypatch, capsys
):
    big = azul_sync.MAX_ARCHIVE_BYTES + 1
    listing = f"{big}\t{'c' * 64}.zip\n10\t{'d' * 64}.zip\n"
    code, calls = _pull_with_listing(tmp_path, monkeypatch, listing)
    assert code == 0
    assert len(calls) == 2
    err = capsys.readouterr().err
    assert "oversized" in err and "c" * 12 in err


def test_a_partial_pull_still_pushes_what_arrived(tmp_path, monkeypatch, capsys):
    _store(tmp_path, b"arrived despite the partial pull")

    def rsync(command, **kwargs):
        if "--dry-run" in command:
            return azul_sync.PullResult(0, b"", "")
        return azul_sync.PullResult(23, b"", "")

    monkeypatch.setattr(azul_sync, "_run_pull_process", rsync)
    monkeypatch.setenv("ARAPUCA_QUARANTINE_PASSWORD", PASSWORD)
    sent = []
    monkeypatch.setattr(
        azul_sync,
        "push_samples",
        lambda *a, **k: sent.append(True) or azul_sync.Counts(sent=1),
    )
    assert azul_sync.main(["--local-dir", str(tmp_path), "sync", "--host", "h"]) == 1
    assert sent == [True]
    assert "partial" in capsys.readouterr().err


def test_prune_does_not_delete_a_sample_sent_recently(tmp_path):
    # Captured long ago, sent today: the local copy is the only proof of
    # what went until the sent record itself is old.
    sha = _store(tmp_path, b"old capture, fresh send")
    azul_sync.push_samples(tmp_path, "http://azul", [PASSWORD], _Dispatcher(), _clock)
    soon = azul_sync.datetime(2027, 1, 10, tzinfo=azul_sync.UTC)
    assert azul_sync.prune_samples(tmp_path, "http://azul", 30, now=soon) == (0, 1)
    assert (tmp_path / f"{sha}.zip").exists()
    later = azul_sync.datetime(2027, 2, 1, tzinfo=azul_sync.UTC)
    assert azul_sync.prune_samples(tmp_path, "http://azul", 30, now=later) == (1, 0)


def test_prune_eventually_deletes_rejected_and_orphaned_files(tmp_path):
    rejected = _store(tmp_path, b"broken sidecar forever")
    (tmp_path / f"{rejected}.zip.json").write_text("{broken")
    orphan = "e" * 64
    (tmp_path / f"{orphan}.zip.json").write_text("{}")
    old = _NOW.timestamp() - 40 * 86400
    for name in (f"{rejected}.zip", f"{rejected}.zip.json", f"{orphan}.zip.json"):
        os.utime(tmp_path / name, (old, old))
    done, _kept = azul_sync.prune_samples(tmp_path, "http://azul", 30, now=_NOW)
    assert done == 2
    assert not (tmp_path / f"{rejected}.zip").exists()
    assert not (tmp_path / f"{orphan}.zip.json").exists()
    assert rejected not in _pruned(tmp_path)


def test_a_crash_mid_push_keeps_every_accepted_sample_recorded(tmp_path):
    for index in range(4):
        _store(tmp_path, f"log {index}".encode())
    http = _Dispatcher()
    original = http.post
    events = {"n": 0}

    def post(url, **kwargs):
        if "/api/v2/event" in url:
            events["n"] += 1
            if events["n"] == 4:
                raise azul_sync.requests.ConnectionError("dropped")
        return original(url, **kwargs)

    http.post = post
    counts = azul_sync.push_samples(tmp_path, "http://azul", [PASSWORD], http, _clock)
    assert counts.sent == 3
    again = _Dispatcher()
    counts = azul_sync.push_samples(tmp_path, "http://azul", [PASSWORD], again, _clock)
    assert counts.sent == 1
    assert len(again.uploads) == 0  # the fourth was journaled as uploaded
    assert len(again.events) == 1


def test_recording_sends_does_not_rewrite_the_whole_state_per_sample(tmp_path, monkeypatch):
    for index in range(10):
        _store(tmp_path, f"batch {index}".encode())
    real_save = azul_sync.save_state
    saves = {"n": 0}

    def counting(path, state, sent_at=None):
        saves["n"] += 1
        return real_save(path, state, sent_at)

    monkeypatch.setattr(azul_sync, "save_state", counting)
    assert (
        azul_sync.push_samples(tmp_path, "http://azul", [PASSWORD], _Dispatcher(), _clock).sent
        == 10
    )
    assert saves["n"] <= 2


def _journal(tmp_path, sha, phase="uploaded", stream=None, timestamp="2026-12-17T15:00:00Z"):
    azul_sync.save_journal(
        tmp_path / azul_sync.JOURNAL_FILE,
        {
            "destination": "http://azul",
            "sha256": sha,
            "phase": phase,
            "timestamp": timestamp,
            "stream": stream,
        },
    )


def _stream(sha, size):
    return {"label": "content", "sha256": sha, "size": size, "file_format": "text/plain"}


def test_a_pending_journal_is_resumed_before_a_sample_that_sorts_first(tmp_path):
    # The pending sample sorts after the new one; sending the new one first
    # would overwrite the journal and lose the pending event's identity.
    contents = [f"sample {index}".encode() for index in range(6)]
    shas = [_store(tmp_path, content) for content in contents]
    pending_sha = max(shas)
    pending_content = contents[shas.index(pending_sha)]
    _journal(tmp_path, pending_sha, stream=_stream(pending_sha, len(pending_content)))
    http = _Dispatcher()
    counts = azul_sync.push_samples(tmp_path, "http://azul", [PASSWORD], http, _clock)
    assert counts.sent == len(shas)
    # The pending event goes first, with its journaled timestamp, and its
    # bytes are not uploaded again.
    assert http.events[0][2][0]["entity"]["sha256"] == pending_sha
    assert http.events[0][2][0]["timestamp"] == "2026-12-17T15:00:00Z"
    assert pending_content not in [data for _url, data in http.uploads]


def test_a_pending_journal_whose_sample_is_gone_is_not_overwritten(tmp_path):
    _store(tmp_path, b"present")
    missing = "f" * 64
    _journal(tmp_path, missing, phase="intent")
    http = _Dispatcher()
    with pytest.raises(azul_sync.SyncError, match="journal"):
        azul_sync.push_samples(tmp_path, "http://azul", [PASSWORD], http, _clock)
    assert http.uploads == []
    assert azul_sync.load_journal(tmp_path / azul_sync.JOURNAL_FILE)["sha256"] == missing


def test_a_journal_stream_for_another_sample_is_refused(tmp_path):
    sha = _store(tmp_path, b"mine")
    _journal(tmp_path, sha, stream=_stream("a" * 64, 4))
    with pytest.raises(azul_sync.SyncError, match="journal"):
        azul_sync.push_samples(tmp_path, "http://azul", [PASSWORD], _Dispatcher(), _clock)


def test_a_journal_stream_with_the_wrong_size_is_refused(tmp_path):
    sha = _store(tmp_path, b"mine")
    _journal(tmp_path, sha, stream=_stream(sha, 999))
    http = _Dispatcher()
    with pytest.raises(azul_sync.SyncError, match="journal"):
        azul_sync.push_samples(tmp_path, "http://azul", [PASSWORD], http, _clock)
    assert http.events == []
    assert (tmp_path / azul_sync.JOURNAL_FILE).exists()


def test_a_journal_with_a_bad_timestamp_is_refused(tmp_path):
    sha = _store(tmp_path, b"mine")
    _journal(tmp_path, sha, phase="intent", timestamp="not-a-time")
    with pytest.raises(azul_sync.SyncError, match="journal"):
        azul_sync.push_samples(tmp_path, "http://azul", [PASSWORD], _Dispatcher(), _clock)


class _GarbageEvent(_Dispatcher):
    def post(self, url, **kwargs):
        if "/api/v2/event" in url:
            self.events.append((url, kwargs.get("params"), kwargs["json"]))
            return _Response(200, {"unexpected": True})
        return super().post(url, **kwargs)


def test_an_ambiguous_event_answer_keeps_the_journal_and_stops(tmp_path):
    _store(tmp_path, b"first sample")
    _store(tmp_path, b"second sample")
    http = _GarbageEvent()
    counts = azul_sync.push_samples(tmp_path, "http://azul", [PASSWORD], http, _clock)
    # The event may have been accepted; the journal stays, and no later
    # sample overwrites it.
    assert counts.failed == 2
    assert len(http.events) == 1
    journal = azul_sync.load_journal(tmp_path / azul_sync.JOURNAL_FILE)
    assert journal["phase"] == "uploaded"


def test_a_journal_write_failure_after_acceptance_keeps_the_old_journal(tmp_path, monkeypatch):
    sha = _store(tmp_path, b"accepted then unrecordable")
    real_save = azul_sync.save_journal

    def failing(path, record):
        if record.get("phase") == "accepted":
            raise azul_sync.SyncError("disk full")
        return real_save(path, record)

    monkeypatch.setattr(azul_sync, "save_journal", failing)
    counts = azul_sync.push_samples(tmp_path, "http://azul", [PASSWORD], _Dispatcher(), _clock)
    assert counts.failed == 1
    journal = azul_sync.load_journal(tmp_path / azul_sync.JOURNAL_FILE)
    assert journal["sha256"] == sha
    assert journal["phase"] == "uploaded"


@pytest.mark.parametrize("status", [401, 403, 404])
def test_a_configuration_refusal_aborts_without_setting_samples_aside(tmp_path, status):
    for index in range(3):
        _store(tmp_path, f"config {index}".encode())
    http = _Dispatcher(event_status=status)
    counts = azul_sync.push_samples(tmp_path, "http://azul", [PASSWORD], http, _clock)
    assert counts == (0, 0, 3, 0)
    assert len(http.events) == 1
    assert not (tmp_path / azul_sync.DEAD_LETTER_FILE).exists() or _dead(tmp_path) == {}
    assert not (tmp_path / azul_sync.JOURNAL_FILE).exists()


@pytest.mark.parametrize("status", [413, 422])
def test_a_sample_refusal_sets_only_that_sample_aside(tmp_path, status):
    _store(tmp_path, b"refused sample")
    http = _Dispatcher(event_status=status)
    counts = azul_sync.push_samples(tmp_path, "http://azul", [PASSWORD], http, _clock)
    assert counts == (0, 0, 1, 0)
    assert len(_dead(tmp_path)) == 1


def test_a_dripping_reply_hits_a_total_deadline(tmp_path):
    class Drip:
        status_code = 200

        def __init__(self):
            self.headers = {}

        def iter_content(self, chunk_size=8192):
            import time as _time

            for _ in range(100):
                _time.sleep(0.01)
                yield b"x"

        def close(self):
            pass

    with pytest.raises(azul_sync.SyncError, match="deadline"):
        azul_sync._reply(Drip(), "upload refused", deadline_seconds=0.05)


def test_append_sent_log_fsyncs_the_directory(tmp_path, monkeypatch):
    synced = []
    real_fsync = os.fsync

    def recording(fd):
        synced.append(os.fstat(fd).st_mode)
        return real_fsync(fd)

    monkeypatch.setattr(azul_sync.os, "fsync", recording)
    azul_sync.append_sent_log(tmp_path / azul_sync.SENT_LOG_FILE, "http://azul", "a" * 64, _clock())
    import stat as _stat

    assert any(_stat.S_ISDIR(mode) for mode in synced)


def test_pull_protects_a_remote_dir_with_a_space(tmp_path):
    command = azul_sync.pull_command("h", 22, tmp_path / "key", "/var/lib/my dir", tmp_path)
    assert "--protect-args" in command
    assert command[-2] == "h:/var/lib/my dir/"


def test_a_listing_past_the_cap_is_stopped_not_buffered(tmp_path):
    import sys as _sys

    with pytest.raises(azul_sync.SyncError, match="listing"):
        azul_sync._run_pull_process(
            [_sys.executable, "-c", "print('x' * 100000)"],
            input_bytes=None,
            env={},
            timeout=10,
            stdout_cap=1024,
        )


def test_a_transfer_growing_past_the_quota_is_stopped(tmp_path):
    import sys as _sys

    script = (
        "import pathlib, time; "
        f"pathlib.Path({str(tmp_path / 'big.zip')!r}).write_bytes(b'x' * 100000); "
        "time.sleep(30)"
    )
    with pytest.raises(azul_sync.QuotaExceeded):
        azul_sync._run_pull_process(
            [_sys.executable, "-c", script],
            input_bytes=None,
            env={},
            timeout=10,
            stdout_cap=1024,
            watch_dir=tmp_path,
            watch_quota=1000,
        )


def test_sync_pushes_what_is_local_when_the_pull_quota_refuses(tmp_path, monkeypatch, capsys):
    _store(tmp_path, b"already here")
    listing = f"900\t{'a' * 64}.zip\n900\t{'b' * 64}.zip\n"

    def fake_run(command, **kwargs):
        if "--dry-run" in command:
            return azul_sync.PullResult(0, listing.encode(), "")
        raise AssertionError("transfer must not start past the quota")

    monkeypatch.setattr(azul_sync, "_run_pull_process", fake_run)
    monkeypatch.setenv("ARAPUCA_QUARANTINE_PASSWORD", PASSWORD)
    pushed = []
    monkeypatch.setattr(
        azul_sync,
        "push_samples",
        lambda *a, **k: pushed.append(True) or azul_sync.Counts(sent=1),
    )
    code = azul_sync.main(
        ["--local-dir", str(tmp_path), "sync", "--host", "h", "--max-pull-bytes", "1000"]
    )
    assert code == 1
    assert pushed == [True]
    assert "quota" in capsys.readouterr().err


def test_prune_refuses_zero_days(tmp_path):
    with pytest.raises(azul_sync.SyncError, match="older-than-days"):
        azul_sync.prune_samples(tmp_path, "http://azul", 0, now=_NOW)


def test_prune_does_not_block_a_never_sent_sample_from_returning(tmp_path):
    rejected = _store(tmp_path, b"broken sidecar, maybe fixed on the vps")
    (tmp_path / f"{rejected}.zip.json").write_text("{broken")
    old = _NOW.timestamp() - 40 * 86400
    for name in (f"{rejected}.zip", f"{rejected}.zip.json"):
        os.utime(tmp_path / name, (old, old))
    done, _kept = azul_sync.prune_samples(tmp_path, "http://azul", 30, now=_NOW)
    assert done == 1
    assert rejected not in _pruned(tmp_path)


# ---------- round 2 ----------


def test_pruned_is_per_destination_so_a_new_azul_can_pull_it_back(tmp_path, monkeypatch):
    sha = _store(tmp_path, b"pruned for one azul only")
    azul_sync.push_samples(tmp_path, "http://azul", [PASSWORD], _Dispatcher(), _clock)
    azul_sync.prune_samples(tmp_path, "http://azul", 30, now=_NOW)
    seen = {}

    def rsync(command, **kwargs):
        seen["input"] = kwargs["input_bytes"]
        return azul_sync.PullResult(0, b"", "")

    monkeypatch.setattr(azul_sync, "_run_pull_process", rsync)
    # The same dispatcher: still excluded.
    assert (
        azul_sync.main(
            ["--local-dir", str(tmp_path), "pull", "--host", "h", "--dispatcher", "http://azul"]
        )
        == 0
    )
    assert seen["input"] is not None and sha.encode() in seen["input"]
    # A different Azul: the sample may come back, it was never sent there.
    assert (
        azul_sync.main(
            ["--local-dir", str(tmp_path), "pull", "--host", "h", "--dispatcher", "http://other"]
        )
        == 0
    )
    assert seen["input"] is None


def test_resend_aborts_when_the_forgetting_cannot_be_recorded(tmp_path, monkeypatch):
    _store(tmp_path, b"resend me")
    azul_sync.push_samples(tmp_path, "http://azul", [PASSWORD], _Dispatcher(), _clock)
    real_save = azul_sync.save_state

    def broken(path, state, sent_at=None):
        raise azul_sync.SyncError("disk full")

    monkeypatch.setattr(azul_sync, "save_state", broken)
    http = _Dispatcher()
    with pytest.raises(azul_sync.SyncError, match="resend"):
        azul_sync.push_samples(tmp_path, "http://azul", [PASSWORD], http, _clock, resend=True)
    assert http.uploads == []
    monkeypatch.setattr(azul_sync, "save_state", real_save)


def test_prune_keeps_the_journaled_sample(tmp_path):
    sha = _store(tmp_path, b"in flight")
    azul_sync.push_samples(tmp_path, "http://azul", [PASSWORD], _Dispatcher(), _clock)
    azul_sync.save_journal(
        tmp_path / azul_sync.JOURNAL_FILE,
        {
            "destination": "http://azul",
            "sha256": sha,
            "phase": "intent",
            "timestamp": "2026-12-05T00:00:00Z",
            "stream": None,
        },
    )
    done, kept = azul_sync.prune_samples(tmp_path, "http://azul", 30, now=_NOW)
    assert (done, kept) == (0, 1)
    assert (tmp_path / f"{sha}.zip").exists()


def test_deeply_nested_json_is_a_parse_error_not_a_crash(tmp_path):
    nested = "[" * 30000 + "]" * 30000
    sha = _store(tmp_path, b"nested sidecar")
    (tmp_path / f"{sha}.zip.json").write_text(nested)
    samples, rejected = azul_sync.find_samples(tmp_path)
    assert samples == [] and rejected and rejected[0][0] == sha
    for name, loader in (
        (azul_sync.STATE_FILE, lambda p: azul_sync.load_state(p, "http://azul")),
        (azul_sync.DEAD_LETTER_FILE, azul_sync.load_dead_letter),
        (azul_sync.JOURNAL_FILE, azul_sync.load_journal),
        (azul_sync.PRUNED_FILE, azul_sync.load_pruned),
    ):
        path = tmp_path / name
        path.write_text(nested)
        with pytest.raises(azul_sync.SyncError):
            loader(path)
        path.unlink()


def test_pull_stderr_is_drained_under_a_cap(tmp_path):
    result = azul_sync._run_pull_process(
        ["python3", "-c", "import sys; sys.stderr.write('x' * 5000000)"],
        input_bytes=None,
        env=dict(os.environ),
        timeout=30,
        stdout_cap=1024,
    )
    assert result.returncode == 0
    assert len(result.stderr) <= 65536


def test_pull_kills_the_whole_process_group(tmp_path):
    marker = tmp_path / "orphan-wrote"
    script = (
        "import subprocess, sys, time;"
        f"subprocess.Popen(['python3','-c',\"import time; time.sleep(2);"
        f" open({str(marker)!r},'w').write('x')\"]);"
        "time.sleep(30)"
    )
    with pytest.raises(subprocess.TimeoutExpired):
        azul_sync._run_pull_process(
            ["python3", "-c", script],
            input_bytes=None,
            env=dict(os.environ),
            timeout=1,
            stdout_cap=1024,
        )
    import time as _time

    _time.sleep(2.5)
    assert not marker.exists()


def test_a_malformed_sent_at_keeps_the_sample(tmp_path):
    sha = _store(tmp_path, b"sent at some point")
    azul_sync.push_samples(tmp_path, "http://azul", [PASSWORD], _Dispatcher(), _clock)
    state_path = tmp_path / azul_sync.STATE_FILE
    document = json.loads(state_path.read_text())
    document["sent_at"] = {"http://azul": {sha: "not-a-date"}}
    state_path.write_text(json.dumps(document))
    done, kept = azul_sync.prune_samples(tmp_path, "http://azul", 30, now=_NOW)
    assert (done, kept) == (0, 1)
    assert (tmp_path / f"{sha}.zip").exists()


def test_append_sent_log_writes_every_byte(tmp_path, monkeypatch):
    real_write = os.write

    def short_write(fd, data):
        return real_write(fd, data[:3])

    monkeypatch.setattr(azul_sync.os, "write", short_write)
    path = tmp_path / azul_sync.SENT_LOG_FILE
    azul_sync.append_sent_log(path, "http://azul", "a" * 64, "2026-12-05T00:00:00Z")
    assert azul_sync.load_sent_log(path) == [("http://azul", "a" * 64, "2026-12-05T00:00:00Z")]


def test_the_url_query_and_fragment_do_not_reach_azul(tmp_path):
    _store(
        tmp_path,
        b"token in url",
        extra={"url": "http://198.51.100.9/x.sh?token=sekrit#frag"},
    )
    http = _Dispatcher()
    azul_sync.push_samples(tmp_path, "http://azul", [PASSWORD], http, _clock)
    assert http.events[0][2][0]["source"]["references"]["url"] == "http://198.51.100.9/x.sh"


def test_a_dispatcher_url_with_a_query_or_controls_is_refused():
    for url in ("http://127.0.0.1:8111/?token=x", "http://127.0.0.1:8111/#f", "http://a\nb"):
        with pytest.raises(azul_sync.SyncError):
            azul_sync.check_dispatcher(url, True)
        with pytest.raises(azul_sync.SyncError):
            azul_sync.destination_key(url)


def test_pull_dry_run_creates_nothing_and_hides_the_key_path(tmp_path, capsys):
    target = tmp_path / "not-created"
    code = azul_sync.main(
        [
            "--local-dir",
            str(target),
            "pull",
            "--host",
            "h",
            "--key",
            "/home/op/.ssh/secret-key-name",
            "--dry-run",
        ]
    )
    assert code == 0
    assert not target.exists()
    assert "secret-key-name" not in capsys.readouterr().out


def test_prune_dry_run_takes_the_lock(tmp_path):
    _store(tmp_path, b"listed under lock")
    with azul_sync.run_lock(tmp_path):
        assert azul_sync.main(["--local-dir", str(tmp_path), "prune", "--dry-run"]) == 2


def test_attempts_restart_when_the_input_changes_before_set_aside(tmp_path):
    sha = _store(tmp_path, b"broken then fixed")
    run = azul_sync.push_samples
    for _ in range(azul_sync.DEAD_AFTER_ATTEMPTS - 1):
        run(tmp_path, "http://azul", ["wrong"], _Dispatcher(), _clock)
    assert _dead(tmp_path)[sha]["attempts"] == azul_sync.DEAD_AFTER_ATTEMPTS - 1
    # The password is corrected: the old attempts must not carry over, so
    # one more failure with another wrong password is attempt one, and a
    # success is not blocked either way.
    run(tmp_path, "http://azul", ["also-wrong"], _Dispatcher(), _clock)
    assert _dead(tmp_path)[sha]["attempts"] == 1


def test_a_journal_for_an_already_sent_sample_is_cleaned(tmp_path):
    sha = _store(tmp_path, b"already there")
    azul_sync.push_samples(tmp_path, "http://azul", [PASSWORD], _Dispatcher(), _clock)
    azul_sync.save_journal(
        tmp_path / azul_sync.JOURNAL_FILE,
        {
            "destination": "http://azul",
            "sha256": sha,
            "phase": "intent",
            "timestamp": "2026-12-05T00:00:00Z",
            "stream": None,
        },
    )
    counts = azul_sync.push_samples(tmp_path, "http://azul", [PASSWORD], _Dispatcher(), _clock)
    assert counts.skipped == 1
    assert not (tmp_path / azul_sync.JOURNAL_FILE).exists()
