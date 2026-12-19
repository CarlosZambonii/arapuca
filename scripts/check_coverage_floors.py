#!/usr/bin/env python3
"""Check per-file coverage floors against gcovr's Cobertura XML.

Usage: check_coverage_floors.py <coverage.xml> [floors.tsv]

Each line of the floors file is:

    <path> <min-line-%> <min-branch-%>

Paths are relative to the repository root, as gcovr reports them (src/...
or include/arapuca/...). A file missing from the XML is a failure: a
floor must not silently stop applying when a file is renamed or the
measurement stops covering it. A measured src/*.cpp with no floor is
also a failure: a new file used to arrive with no floor at all and
pass at any coverage. The one exemption is src/main.cpp, the daemon
entry point the test suite never executes (see coverage-floors.tsv).
Headers have no floors; the global floors cover them. Duplicated
floor or measurement entries are failures, not last-wins. Exit status
is 0 when every listed file meets both floors, 1 otherwise, and the
violations are printed one per line so CI shows exactly which file
dropped.
"""

import sys
import xml.etree.ElementTree as ET
from pathlib import Path


def load_floors(path: Path) -> dict[str, tuple[float, float]]:
    floors: dict[str, tuple[float, float]] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) != 3:
            raise ValueError(f"bad floors line: {line!r}")
        if parts[0] in floors:
            raise ValueError(f"duplicate floor for {parts[0]}")
        floors[parts[0]] = (float(parts[1]), float(parts[2]))
    return floors


EXEMPT = {"src/main.cpp"}


def main(argv: list[str]) -> int:
    if len(argv) not in (2, 3):
        print(__doc__, file=sys.stderr)
        return 2
    xml_path = Path(argv[1])
    floors_path = (
        Path(argv[2]) if len(argv) == 3 else Path(__file__).with_name("coverage-floors.tsv")
    )
    floors = load_floors(floors_path)

    root = ET.parse(xml_path).getroot()
    measured: dict[str, tuple[float, float]] = {}
    failures = 0
    for cls in root.iter("class"):
        filename = cls.get("filename", "")
        if filename in measured:
            print(f"FAIL {filename}: measured twice; refusing to take the last")
            failures += 1
            continue
        measured[filename] = (
            float(cls.get("line-rate", "0")) * 100.0,
            float(cls.get("branch-rate", "0")) * 100.0,
        )
    for filename in sorted(measured):
        if (
            filename.startswith("src/")
            and filename.endswith(".cpp")
            and filename not in floors
            and filename not in EXEMPT
        ):
            print(f"FAIL {filename}: no coverage floor; add one to coverage-floors.tsv")
            failures += 1
    for path in sorted(floors):
        min_line, min_branch = floors[path]
        if path not in measured:
            print(f"FAIL {path}: not measured (renamed, or dropped from coverage)")
            failures += 1
            continue
        line, branch = measured[path]
        if line < min_line or branch < min_branch:
            print(
                f"FAIL {path}: line {line:.1f}% (floor {min_line:.0f}%), "
                f"branch {branch:.1f}% (floor {min_branch:.0f}%)"
            )
            failures += 1
    if failures:
        print(f"{failures} per-file floor(s) below the floor")
        return 1
    print(f"all {len(floors)} per-file floors met")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
