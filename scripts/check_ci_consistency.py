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
  seven newest targets never got;
- the cosign version moving in one of its three homes (the workflow
  that signs, the workflow that verifies the pinned image, and the
  playbook that verifies on the host) and not the others, so what
  signs and what verifies drift apart;
- a path the Dockerfile COPYs missing from the docker workflow's pull
  request filter, so a change confined to it is first built on the
  push to main, already publishing.

No dependencies beyond the standard library: static-checks runs it before
anything is installed.
"""

from __future__ import annotations

import fnmatch
import json
import pathlib
import re
import shlex
import sys

# Indented pins and extras are pins too: a requirements line the parser
# skipped was a pin no lock was checked against.
PIN = re.compile(r"^[ \t]*([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?==([^\s\\;#]+)", re.MULTILINE)
# pip, pip3 and python -m pip, then every pin on the rest of the line:
# the second pin on a line, and the pip3 spelling, used to be invisible.
INLINE_INSTALL = re.compile(r"\b(?:pip3?|python3?\s+-m\s+pip)\s+install\b([^\n]*)")
INLINE_PIN = re.compile(r"([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?==([^\s'\";]+)")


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
            if package in pinned and pinned[package] != version:
                problems.append(
                    f"{package} is pinned at {pinned[package]} and at {version} "
                    "in different requirements files"
                )
            pinned.setdefault(package, version)
            if locked.get(package) != version:
                problems.append(
                    f"{requirements.name} pins {package}=={version} but {lock.name} "
                    f"has {locked.get(package, 'nothing')}; regenerate the lock"
                )
    for workflow in sorted((root / ".github" / "workflows").glob("*.yml")):
        for segment in INLINE_INSTALL.findall(workflow.read_text(encoding="utf-8")):
            for package, version in INLINE_PIN.findall(segment):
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


# The cosign release checksum the Ansible playbook pins, recorded here
# from the release's checksums file so a version bump that forgets the
# sha, or a sha edited alone, is caught before a deploy verifies a
# binary against a checksum nobody checked. A new version adds its
# entry in the same commit that bumps the three homes.
COSIGN_SHA256 = {
    "v3.1.4": {
        "amd64": "424e2c97d0b45fd7a6b608a87f090f35633f4c23ece5f092d48bba11aaf4bbfa",
        "arm64": "ade83b7aac62e131cacfe96d958948b2150cc9efec46a570a2649b8e27dedad2",
    },
}


def check_cosign_version(root: pathlib.Path) -> list[str]:
    """One cosign version in three places, checked so they cannot drift.

    Every mention in each home must agree, not only the first: a second
    installer step added with a newer release was invisible while the
    first still matched. The Ansible sha is checked against the
    recorded release checksum above."""
    homes = {
        ".github/workflows/docker.yml": r"cosign-release:\s*(\S+)",
        ".github/workflows/ci.yml": r"cosign-release:\s*(\S+)",
        "deploy/ansible/site.yml": r"arapuca_cosign_version:\s*\"(\S+)\"",
    }
    problems: list[str] = []
    versions: dict[str, str] = {}
    for home, pattern in homes.items():
        path = root / home
        if not path.is_file():
            problems.append(f"no cosign version found in {home} (file missing)")
            continue
        found = re.findall(pattern, path.read_text(encoding="utf-8"))
        if not found:
            problems.append(f"no cosign version found in {home}")
            continue
        if len(set(found)) > 1:
            problems.append(f"cosign versions disagree within {home}: {sorted(set(found))}")
        versions[home] = found[0]
    if len(set(versions.values())) > 1:
        listed = ", ".join(f"{home} has {version}" for home, version in versions.items())
        problems.append(f"cosign versions disagree: {listed}")
    site = root / "deploy/ansible/site.yml"
    if site.is_file() and versions:
        version = next(iter(versions.values()))
        text = site.read_text("utf-8")
        recorded = COSIGN_SHA256.get(version)
        if recorded is None:
            problems.append(
                f"cosign {version} has no recorded release sha256 in "
                "scripts/check_ci_consistency.py; add it from the release checksums"
            )
        else:
            # Per architecture: the playbook installs the asset for the
            # host's arch, so each arch's sha is checked, and a single
            # scalar sha (the amd64 one, silently used everywhere) is
            # reported for the arch it does not cover.
            block = re.search(
                r'arapuca_cosign_sha256:\s*\n((?:\s+\w+:\s*"[0-9a-f]{64}"\n?)+)', text
            )
            found: dict[str, str] = {}
            if block is not None:
                found = dict(re.findall(r'(\w+):\s*"([0-9a-f]{64})"', block.group(1)))
            else:
                scalar = re.search(r'arapuca_cosign_sha256:\s*"([0-9a-f]{64})"', text)
                if scalar is not None:
                    found = {"amd64": scalar.group(1)}
            for arch, expected in sorted(recorded.items()):
                if arch not in found:
                    problems.append(
                        f"no arapuca_cosign_sha256 for {arch} in deploy/ansible/site.yml"
                    )
                elif found[arch] != expected:
                    problems.append(
                        f"arapuca_cosign_sha256 for {arch} does not match the "
                        f"recorded cosign {version} release sha256"
                    )
    return problems


# COPY/ADD flags that take a value, as --flag=value or --flag value.
# The separate form used to leave the value in the token list, where it
# was read as a source path.
_VALUE_FLAGS = {"--chown", "--chmod", "--from", "--exclude", "--checksum"}


def _dockerfile_copy_sources(dockerfile: str) -> set[str]:
    """The local sources of every COPY and ADD, in the shapes a Dockerfile uses.

    Flags (--chown, --chmod, --from, in both spellings), the JSON array
    form, comments, line continuations and heredocs each used to
    produce a false source or hide a real one: a commented COPY
    demanded a path filter for a directory nothing copies, a continued
    COPY's later sources were never checked, an ADD was never checked
    at all, and a heredoc body was read as instructions."""
    sources: set[str] = set()
    joined = re.sub(r"\\\n[ \t]*", " ", dockerfile)
    heredocs: list[str] = []
    for line in joined.splitlines():
        stripped = line.strip()
        if heredocs:
            if stripped == heredocs[0]:
                heredocs.pop(0)
            continue
        if not stripped or stripped.startswith("#"):
            continue
        match = re.match(r"(?i)(COPY|ADD)\s+(.*)$", stripped)
        if match is None:
            continue
        rest = match.group(2).strip()
        heredocs = re.findall(r"<<-?['\"]?([A-Za-z_][A-Za-z0-9_]*)", rest)
        if heredocs:
            # The heredoc body is file content, not a repository source.
            continue
        from_stage = False
        tokens: list[str]
        if rest.startswith("["):
            try:
                parts = json.loads(rest)
            except ValueError:
                continue
            if not isinstance(parts, list) or len(parts) < 2:
                continue
            tokens = [str(part) for part in parts]
        else:
            try:
                tokens = shlex.split(rest, comments=True)
            except ValueError:
                continue
        while tokens and tokens[0].startswith("--"):
            flag = tokens.pop(0)
            name = flag.split("=", 1)[0]
            from_stage = from_stage or name == "--from"
            if "=" not in flag and name in _VALUE_FLAGS and tokens:
                tokens.pop(0)
        if from_stage or len(tokens) < 2:
            continue
        for token in tokens[:-1]:
            # A variable, a URL or a git source is not a repository path.
            if "$" in token or "://" in token or token.startswith("git@"):
                continue
            sources.add(token)
    return sources


def _glob_match(pattern: str, path: str) -> bool:
    """GitHub path-filter matching: * stays inside one segment, ** crosses.

    fnmatch let * cross /, so src/* claimed to cover src/deep/nested
    and a change confined there skipped the image build."""
    pattern_parts = pattern.split("/")
    path_parts = path.split("/")

    def match_from(pi: int, si: int) -> bool:
        if pi == len(pattern_parts):
            return si == len(path_parts)
        part = pattern_parts[pi]
        if part == "**":
            return any(match_from(pi + 1, skip) for skip in range(si, len(path_parts) + 1))
        if si >= len(path_parts):
            return False
        return fnmatch.fnmatchcase(path_parts[si], part) and match_from(pi + 1, si + 1)

    return match_from(0, 0)


def _path_filter_covers(listed: set[str], source: str) -> bool:
    """Whether some pull request path pattern covers a COPY source.

    A directory copied without its trailing slash, and a glob source,
    are covered by the directory pattern above them; demanding the
    source spelled exactly as a pattern false-positived on both."""
    if source in listed:
        return True
    directory = source.rstrip("/")
    if f"{directory}/**" in listed:
        return True
    for pattern in listed:
        if pattern.endswith("/**"):
            prefix = pattern[:-3]
            if directory == prefix or directory.startswith(prefix + "/"):
                return True
        elif _glob_match(pattern, directory) or _glob_match(pattern, source):
            return True
    return False


def check_docker_paths(root: pathlib.Path) -> list[str]:
    """Every Dockerfile COPY source is in the pull request path filter."""
    dockerfile_path = root / "deploy/docker/Dockerfile"
    workflow_path = root / ".github/workflows/docker.yml"
    if not dockerfile_path.is_file() or not workflow_path.is_file():
        return ["Dockerfile or docker.yml missing; cannot check PR paths"]
    sources = _dockerfile_copy_sources(dockerfile_path.read_text(encoding="utf-8"))
    workflow = workflow_path.read_text(encoding="utf-8")
    block = re.search(r"pull_request:\n(?:.*\n)*?\s+paths:\n((?:\s+- \".*\"\n)+)", workflow)
    if block is None:
        return ["no pull_request paths found in docker.yml"]
    listed = set(re.findall(r'- "([^"]+)"', block.group(1)))
    return [
        f"Dockerfile COPYs {source} but docker.yml pull_request paths does not cover it"
        for source in sorted(sources)
        if not _path_filter_covers(listed, source)
    ]


def check(root: pathlib.Path) -> list[str]:
    return (
        check_python_pins(root)
        + check_fuzz_targets(root)
        + check_cosign_version(root)
        + check_docker_paths(root)
    )


def main() -> int:
    root = pathlib.Path(__file__).resolve().parent.parent
    problems = check(root)
    for problem in problems:
        print(f"inconsistent: {problem}", file=sys.stderr)
    if problems:
        return 1
    print("python pins, locks, workflow pins, fuzz targets, cosign and docker paths agree")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
