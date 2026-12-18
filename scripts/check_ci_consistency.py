#!/usr/bin/env python3
"""Check the lists CI keeps in two places still agree.

Three drifts this exists to catch, all of which happened:

- a pin in tools/requirements*.txt moved without its .lock being
  regenerated, so the scheduled jobs install the old version with hashes
  and nobody notices;
- a workflow installing a package by an inline pin (gcovr was 8.8 in CI
  and 8.9 in the dev requirements) that disagrees with the requirements
  pin for the same package;
- a fuzz target added to tests/fuzz/CMakeLists.txt without joining the
  nightly campaign matrix, so the README promised a ten minute run the
  seven newest targets never got.

No dependencies beyond the standard library: static-checks runs it before
anything is installed.
"""

from __future__ import annotations

import pathlib
import re
import sys

PIN = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)==([^\s\\;]+)", re.MULTILINE)
INLINE_PIN = re.compile(r"pip install[^\n]*?\b([A-Za-z0-9][A-Za-z0-9._-]*)==([^\s]+)")


def _name(package: str) -> str:
    return package.lower().replace("_", "-")


def parse_pins(text: str) -> dict[str, str]:
    """package==version lines, names normalised the way pip normalises."""
    return {_name(package): version for package, version in PIN.findall(text)}


def check_python_pins(root: pathlib.Path) -> list[str]:
    problems: list[str] = []
    pinned: dict[str, str] = {}
    for requirements in sorted((root / "tools").glob("requirements*.txt")):
        lock = requirements.with_suffix(".lock")
        if not lock.exists():
            problems.append(f"{requirements.name} has no {lock.name} beside it")
            continue
        locked = parse_pins(lock.read_text(encoding="utf-8"))
        for package, version in parse_pins(requirements.read_text(encoding="utf-8")).items():
            pinned.setdefault(package, version)
            if locked.get(package) != version:
                problems.append(
                    f"{requirements.name} pins {package}=={version} but {lock.name} "
                    f"has {locked.get(package, 'nothing')}; regenerate the lock"
                )
    for workflow in sorted((root / ".github" / "workflows").glob("*.yml")):
        for package, version in INLINE_PIN.findall(workflow.read_text(encoding="utf-8")):
            expected = pinned.get(_name(package))
            if expected is not None and expected != version:
                problems.append(
                    f"{workflow.name} installs {package}=={version} but the "
                    f"requirements pin {expected}"
                )
    return problems


def fuzz_targets(root: pathlib.Path) -> list[str]:
    cmake = (root / "tests" / "fuzz" / "CMakeLists.txt").read_text(encoding="utf-8")
    block = re.search(r"set\(ARAPUCA_FUZZ_TARGETS(.*?)\)", cmake, re.DOTALL)
    if block is None:
        return []
    return re.findall(r"^\s+([a-z0-9_]+)\s*(?:#|$)", block.group(1), re.MULTILINE)


def nightly_targets(root: pathlib.Path) -> list[str]:
    workflow = (root / ".github" / "workflows" / "fuzz-nightly.yml").read_text(encoding="utf-8")
    block = re.search(r"target:\n((?:\s+- [a-z0-9_]+\n)+)", workflow)
    if block is None:
        return []
    return re.findall(r"- ([a-z0-9_]+)", block.group(1))


def check_fuzz_targets(root: pathlib.Path) -> list[str]:
    targets = fuzz_targets(root)
    nightly = nightly_targets(root)
    problems: list[str] = []
    if not targets:
        problems.append("no fuzz targets found in tests/fuzz/CMakeLists.txt")
    if not nightly:
        problems.append("no nightly fuzz matrix found in fuzz-nightly.yml")
    for target in sorted(set(targets) - set(nightly)):
        problems.append(f"fuzz target {target} is not in the nightly campaign")
    for target in sorted(set(nightly) - set(targets)):
        problems.append(f"nightly fuzz target {target} does not exist in CMakeLists.txt")
    return problems


def check(root: pathlib.Path) -> list[str]:
    return check_python_pins(root) + check_fuzz_targets(root)


def main() -> int:
    root = pathlib.Path(__file__).resolve().parent.parent
    problems = check(root)
    for problem in problems:
        print(f"inconsistent: {problem}", file=sys.stderr)
    if problems:
        return 1
    print("python pins, locks, workflow pins and fuzz target lists agree")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
