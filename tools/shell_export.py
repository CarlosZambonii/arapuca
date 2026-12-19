#!/usr/bin/env python3
"""Turn the honeypot's fake filesystem into the one the public page walks.

The page lets a visitor type `ls /root` and `cat /opt/app/.env` in a terminal
and answers with what the honeypot itself would have said. That claim is only
true while the two agree, so the page is not given a hand written copy: this
reads `config/filesystem.yaml`, the same file the daemon loads, and writes
`web/data/shell.json`.

A test regenerates it and compares, so a change to the fake filesystem that is
not carried over to the page fails the build rather than quietly making the
page a liar.

    python tools/shell_export.py --output web/data/shell.json
"""

from __future__ import annotations

import argparse
import json
import pathlib
import sys
from typing import Any

import yaml

# The defaults in include/arapuca/ssh/vfs.hpp. A node that does not say.
DEFAULT_OWNER = "root"
DEFAULT_GROUP = "root"
DEFAULT_MTIME = "Nov  2 14:30"
DIR_MODE = "drwxr-xr-x"
FILE_MODE = "-rw-r--r--"
LINK_MODE = "lrwxrwxrwx"

# The page is a web page, not a shell account: a single enormous decoy file
# would be paid for by every visitor on a phone. Nothing in the fake
# filesystem is near this today; when it bites the export says so on
# stderr and the entry keeps the file's real size, so ls on the page
# does not claim the truncated length is the file's.
MAX_FILE_BYTES = 8192
TRUNCATION_NOTE = "\n... truncated for the web terminal ...\n"


def walk(
    node: dict[str, Any],
    path: str,
    out: dict[str, Any],
    truncated: list[str] | None = None,
) -> None:
    """Flatten the YAML tree into {absolute path: entry}."""
    is_dir = node.get("type") == "dir"
    is_link = node.get("type") == "link"
    entry: dict[str, Any] = {
        "dir": is_dir,
        "mode": LINK_MODE if is_link else node.get("mode") or (DIR_MODE if is_dir else FILE_MODE),
        "owner": node.get("owner") or DEFAULT_OWNER,
        "group": node.get("group") or DEFAULT_GROUP,
        "mtime": node.get("mtime") or DEFAULT_MTIME,
    }

    if is_dir:
        children = node.get("children") or {}
        for name in children:
            # A name with a slash, or a dot name, flattens onto another
            # entry's path and silently overwrites it in the export
            # while the daemon serves both.
            if not name or "/" in name or name in (".", ".."):
                raise SystemExit(f"filesystem.yaml: invalid child name {name!r} under {path}")
        entry["children"] = sorted(children.keys())
        out[path] = entry
        for name, child in children.items():
            separator = "" if path.endswith("/") else "/"
            child_path = f"{path}{separator}{name}"
            if child_path in out:
                raise SystemExit(f"filesystem.yaml: {child_path} is defined twice")
            walk(child, child_path, out, truncated)
        return

    if is_link:
        target = str(node.get("target") or "")
        entry["link"] = target
        entry["content"] = ""
        entry["size"] = len(target.encode("utf-8"))
        out[path] = entry
        return

    # A program holds only its ELF header in the daemon. The page has no use
    # for binary bytes, so it keeps the size and leaves the content empty.
    # The cut is by bytes, not characters: the page is served as UTF-8, and a
    # character count would let a file of two byte characters through at twice
    # the budget. Decoding with errors="ignore" drops a multi byte character
    # the cut lands inside of, so the page never gets half a character.
    content = "" if node.get("elf") else node.get("content") or ""
    encoded = content.encode("utf-8")
    if len(encoded) > MAX_FILE_BYTES:
        content = encoded[:MAX_FILE_BYTES].decode("utf-8", errors="ignore") + TRUNCATION_NOTE
        if truncated is not None:
            truncated.append(path)
    entry["content"] = content
    # The real size, not the truncated one: ls on the page must agree
    # with ls in the honeypot about how big the file claims to be.
    entry["size"] = max(int(node.get("size") or 0), len(encoded))
    out[path] = entry


def build(tree: dict[str, Any], hostname: str | None = None) -> dict[str, Any]:
    root = tree.get("root")
    if not isinstance(root, dict):
        raise SystemExit("filesystem.yaml has no 'root' mapping")

    out: dict[str, Any] = {}
    truncated: list[str] = []
    walk({"type": "dir", "children": root}, "/", out, truncated)
    for path in truncated:
        print(
            f"note: {path} truncated to {MAX_FILE_BYTES} bytes for the web terminal",
            file=sys.stderr,
        )
    # The fake machine's own name, from its /etc/hostname: the page prompt
    # shows this host, so it has to be the name the honeypot itself
    # answers with, not a second copy kept in this script. A tree without
    # one keeps the daemon's default (ShellContext in
    # include/arapuca/ssh/shell.hpp), which is what a session answers
    # when the file is missing.
    shipped = _hostname_of(out)
    name = hostname or shipped
    if name != shipped:
        # A sensor configured as another host: the export renames it in
        # every file, as Vfs::rename_host does for the daemon, so the page
        # and the honeypot do not name different hosts.
        for entry in out.values():
            # Link targets name the host too; renaming only file content
            # left the page's links pointing at the shipped host.
            target = entry.get("link")
            if isinstance(target, str) and shipped and shipped in target:
                entry["link"] = target.replace(shipped, name)
                entry["size"] = len(entry["link"].encode("utf-8"))
            content = entry.get("content")
            if not isinstance(content, str) or not shipped or shipped not in content:
                continue
            replaced = content.replace(shipped, name)
            entry["content"] = replaced
            if entry.get("size") == len(content.encode("utf-8")):
                entry["size"] = len(replaced.encode("utf-8"))
    return {
        "note": "Generated by tools/shell_export.py from config/filesystem.yaml. Do not edit.",
        "hostname": name,
        "files": out,
    }


def _hostname_of(files: dict[str, Any]) -> str:
    entry = files.get("/etc/hostname")
    if isinstance(entry, dict):
        name = str(entry.get("content") or "").strip().split("\n", 1)[0].strip()
        if name:
            return name
    return "srv-web-03"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", default="config/filesystem.yaml")
    parser.add_argument("--output", default="web/data/shell.json")
    parser.add_argument(
        "--hostname",
        default=None,
        help="Name the export describes the host as. The default keeps the "
        "name the source file itself carries; pass the sensor's "
        "ssh.hostname when it answers as another host.",
    )
    arguments = parser.parse_args()

    source = pathlib.Path(arguments.source)
    tree = yaml.safe_load(source.read_text(encoding="utf-8"))
    payload = build(tree, hostname=arguments.hostname)

    path = pathlib.Path(arguments.output)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=1, sort_keys=True) + "\n", encoding="utf-8")

    files = payload["files"]
    directories = sum(1 for entry in files.values() if entry["dir"])
    print(
        f"wrote {path}: {len(files)} paths, {directories} directories, "
        f"{len(files) - directories} files",
        file=sys.stderr,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
