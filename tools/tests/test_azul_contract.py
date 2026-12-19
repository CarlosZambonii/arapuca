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

This never runs in CI: no Azul dispatcher exists there, and a job
that always skips would be theatre. It also does not read the event
back: azul_sync assumes no read-back endpoint, so acceptance is the
dispatcher's counters, and whether the event is queryable afterwards
is not proven here. Both limits are stated rather than papered over.

The whole push path runs, not only send(): the archive is stored the way
the sensor stores it, pushed through the journal and the state, and
pushed again to prove the second run sends nothing. The content is
unique per run, so a dispatcher that already holds a previous run's
sample cannot make this one pass by deduplication. The URL goes through
check_dispatcher like a production one; a plain HTTP dispatcher off
loopback needs ARAPUCA_AZUL_CONTRACT_ALLOW_PLAIN_HTTP=1, said out loud.
"""

import hashlib
import json
import os
import pathlib
import uuid

import pytest
import pyzipper
import requests

import azul_sync

CONTRACT_URL = os.environ.get("ARAPUCA_AZUL_CONTRACT_URL", "")
ALLOW_PLAIN_HTTP = os.environ.get("ARAPUCA_AZUL_CONTRACT_ALLOW_PLAIN_HTTP", "") == "1"
PASSWORD = "contract-test-password"

pytestmark = pytest.mark.skipif(
    not CONTRACT_URL,
    reason="set ARAPUCA_AZUL_CONTRACT_URL to a throwaway Azul dispatcher to run the contract test",
)


def test_the_dispatcher_honours_the_assumed_contract(tmp_path: pathlib.Path) -> None:
    azul_sync.check_dispatcher(CONTRACT_URL, ALLOW_PLAIN_HTTP)
    content = f"arapuca contract test, harmless, {uuid.uuid4()}\n".encode()
    sha = hashlib.sha256(content).hexdigest()
    with pyzipper.AESZipFile(
        tmp_path / f"{sha}.zip",
        "w",
        compression=pyzipper.ZIP_DEFLATED,
        encryption=pyzipper.WZ_AES,
    ) as bundle:
        bundle.setpassword(PASSWORD.encode())
        bundle.writestr(f"{sha}.txt.sample", content)
    (tmp_path / f"{sha}.zip.json").write_text(
        json.dumps(
            {
                "sha256": sha,
                "original_name": "contract-test.txt",
                "sensor": "arapuca-contract-test",
                "session_id": "CONTRACTTEST",
                "stored_at": azul_sync.now_rfc3339(),
            }
        )
    )
    with requests.Session() as http:
        http.trust_env = False
        counts = azul_sync.push_samples(tmp_path, CONTRACT_URL, [PASSWORD], http)
        assert counts == azul_sync.Counts(sent=1)
        # The journal is gone and the state records the send, so the
        # second run is a no-op rather than a duplicate event.
        assert not (tmp_path / azul_sync.JOURNAL_FILE).exists()
        again = azul_sync.push_samples(tmp_path, CONTRACT_URL, [PASSWORD], http)
        assert again == azul_sync.Counts(skipped=1)
