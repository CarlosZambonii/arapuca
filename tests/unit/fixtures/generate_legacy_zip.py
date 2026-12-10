#!/usr/bin/env python3
"""Regenerate the legacy ZipCrypto fixture for the quarantine tests.

The fixture is a synthetic sample (repeated plain text, no real malware)
encrypted with the public sharing password and written by Info-ZIP's `zip`,
the canonical traditional-encryption writer. It stands in for the archives
the old minizip writer produced: same standard format, same cipher, so a
reader that opens it opens the old samples too.

Usage: generate_legacy_zip.py <password> <output-path>
The password is passed in, never stored here: it is the public convention
documented in SECURITY.md, and the tests read it from the quarantine config
they already build.
"""

import subprocess
import sys
import tempfile
from pathlib import Path

PLAINTEXT = b"legacy sample payload\n" * 64
ENTRY_NAME = "legacy-sample.bin"


def main(argv: list[str]) -> int:
    if len(argv) != 3:
        print(f"usage: {argv[0]} <password> <output-path>", file=sys.stderr)
        return 2
    password, output = argv[1], Path(argv[2])
    with tempfile.TemporaryDirectory() as tmp:
        sample = Path(tmp) / ENTRY_NAME
        sample.write_bytes(PLAINTEXT)
        subprocess.run(
            ["zip", "-q", "-j", "-P", password, str(output), str(sample)],
            check=True,
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
