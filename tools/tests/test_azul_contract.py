"""Contract test against a real Azul dispatcher: skipped unless pointed at one.

Every other azul_sync test answers from a fake that mirrors the code's own
assumptions, so the assumptions themselves are never checked: the upload
endpoint and its "data" envelope, the stream fields (sha256, size,
file_format), the event endpoint accepting model_version 6 with
?model=binary&sync=true, and the total_ok/total_failures counters. If the
real dispatcher differs, the symptom in production is a permanent refusal
set aside in the dead-letter file, which is exactly what this exists to
catch before that.

To run it, the operator provides a throwaway Azul instance (never the one
holding real samples: this uploads a harmless file and publishes an event
for it) and:

    ARAPUCA_AZUL_CONTRACT_URL=http://127.0.0.1:8111 \
        python -m pytest tools/tests/test_azul_contract.py

The dispatcher must have the `arapuca` source configured, as in
production. Nothing here guesses at a contract beyond what azul_sync
already assumes; a failure means the assumption, not this test, is wrong.
"""

import hashlib
import os
import pathlib

import pytest
import requests

import azul_sync

CONTRACT_URL = os.environ.get("ARAPUCA_AZUL_CONTRACT_URL", "")

pytestmark = pytest.mark.skipif(
    not CONTRACT_URL,
    reason="set ARAPUCA_AZUL_CONTRACT_URL to a throwaway Azul dispatcher to run the contract test",
)


def test_the_dispatcher_honours_the_assumed_contract(tmp_path: pathlib.Path) -> None:
    content = b"arapuca contract test, harmless\n"
    sha = hashlib.sha256(content).hexdigest()
    sample = azul_sync.Sample(
        sha256=sha,
        archive=tmp_path / f"{sha}.zip",
        metadata={
            "sha256": sha,
            "original_name": "contract-test.txt",
            "sensor": "arapuca-contract-test",
            "session_id": "CONTRACTTEST",
            "stored_at": "2026-12-18T00:00:00Z",
        },
    )
    with requests.Session() as http:
        http.trust_env = False
        azul_sync.send(http, CONTRACT_URL, sample, content, azul_sync.now_rfc3339())
