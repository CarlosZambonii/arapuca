"""The Azul sync: archives read in memory, the upload and event it sends, the
state that keeps a rerun from sending twice, and the rsync it builds. No
network, no real dispatcher, and no malware: the samples are short strings."""

import hashlib
import json
import zipfile

import pytest
import pyzipper

import azul_sync

PASSWORD = "correct horse"


def _store(tmp_path, content, *, password=PASSWORD, legacy=False, name="kla.sh", extra=None):
    sha = hashlib.sha256(content).hexdigest()
    archive = tmp_path / f"{sha}.zip"
    if legacy:
        # The legacy cipher, as the sensor wrote it before AES. The standard
        # library cannot write ZipCrypto, so this one is stored plain and only
        # the AES path is exercised for encryption; pyzipper reads both.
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

    def json(self):
        return self._body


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
    assert azul_sync.push_samples(tmp_path, "http://azul", [PASSWORD], second, _clock) == (0, 2, 0)
    assert second.uploads == []


def test_a_failed_event_is_retried_on_the_next_run(tmp_path):
    _store(tmp_path, b"retry me")
    assert azul_sync.push_samples(
        tmp_path, "http://azul", [PASSWORD], _Dispatcher(event_status=500), _clock
    ) == (0, 0, 1)
    assert azul_sync.push_samples(tmp_path, "http://azul", [PASSWORD], _Dispatcher(), _clock) == (
        1,
        0,
        0,
    )


def test_the_next_password_is_tried_when_the_first_is_wrong(tmp_path):
    _store(tmp_path, b"old sample", password="infected")
    http = _Dispatcher()
    assert azul_sync.push_samples(
        tmp_path, "http://azul", ["not it", "infected"], http, _clock
    ) == (1, 0, 0)


def test_no_right_password_is_a_failure_not_a_crash(tmp_path):
    _store(tmp_path, b"locked")
    assert azul_sync.push_samples(tmp_path, "http://azul", ["wrong"], _Dispatcher(), _clock) == (
        0,
        0,
        1,
    )


def test_an_unencrypted_legacy_archive_still_opens(tmp_path):
    _store(tmp_path, b"legacy", legacy=True)
    assert (
        azul_sync.push_samples(tmp_path, "http://azul", [PASSWORD], _Dispatcher(), _clock)[0] == 1
    )


def test_bytes_that_do_not_match_the_name_are_refused(tmp_path):
    sha = _store(tmp_path, b"real")
    archive = tmp_path / f"{sha}.zip"
    forged = tmp_path / ("0" * 64 + ".zip")
    archive.rename(forged)
    (tmp_path / f"{sha}.zip.json").rename(tmp_path / ("0" * 64 + ".zip.json"))
    sidecar = tmp_path / ("0" * 64 + ".zip.json")
    sidecar.write_text(json.dumps({**json.loads(sidecar.read_text()), "sha256": "0" * 64}))
    http = _Dispatcher()
    assert azul_sync.push_samples(tmp_path, "http://azul", [PASSWORD], http, _clock) == (0, 0, 1)
    assert http.uploads == []


def test_a_dispatcher_that_stores_another_hash_is_a_failure(tmp_path):
    _store(tmp_path, b"sample")
    http = _Dispatcher(store_hash="f" * 64)
    assert azul_sync.push_samples(tmp_path, "http://azul", [PASSWORD], http, _clock) == (0, 0, 1)
    assert http.events == []


def test_an_archive_without_a_sidecar_is_skipped(tmp_path):
    sha = _store(tmp_path, b"orphan")
    (tmp_path / f"{sha}.zip.json").unlink()
    (tmp_path / "notes.zip").write_bytes(b"not a sample")
    assert azul_sync.find_samples(tmp_path) == []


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
