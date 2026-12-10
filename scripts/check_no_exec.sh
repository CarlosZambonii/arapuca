#!/usr/bin/env bash
# Safety invariant S1: Arapuca never executes attacker input.
#
# This check fails the build if any process spawning primitive appears in the
# C++ sources. It is intentionally blunt: there is no legitimate reason for this
# codebase to contain any of them, so there is no allowlist to argue about.
#
# Comments and string literals are stripped before matching, so prose that
# merely names these functions (such as the banner comment in main.cpp) does not
# trip the check, while real calls still do.

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

python3 - "$@" <<'PYEOF'
import pathlib
import re
import sys

FORBIDDEN = re.compile(
    r"\b(system|popen|execl|execlp|execle|execv|execvp|execvpe|execve"
    r"|posix_spawn|posix_spawnp|fork|vfork|wordexp)\s*\("
)

# One pass, earliest token first. Removing comments and then strings, as two
# passes, lets a "//" inside a string swallow the code after it, and a raw
# string such as R"HTML(...)HTML" has quotes that look like string boundaries.
# Scanning left to right, each token is consumed exactly once, whatever it
# contains. A digit separator (1'000) is not a character literal, hence the
# lookbehind.
TOKEN = re.compile(
    r'(?<![0-9A-Za-z_])R"(?P<delim>[^()\\\s"]{0,16})\((?:.*?)\)(?P=delim)"'  # raw string
    r"|/\*.*?\*/"  # block comment
    r"|//[^\n]*"  # line comment
    r'|"(?:\\.|[^"\\\n])*"'  # string literal
    r"|(?<![0-9A-Za-z_])'(?:\\.|[^'\\\n])*'",  # character literal
    re.DOTALL,
)


def blank_out(match: re.Match) -> str:
    """Replace a span with blanks, keeping newlines so line numbers survive."""
    return "".join(ch if ch == "\n" else " " for ch in match.group(0))


failed = False
checked = 0

# tests/ too: a test helper that spawned a process would run in CI with
# the same toolchain and the same fixtures as the daemon.
for root in ("src", "include", "tests"):
    for path in sorted(pathlib.Path(root).rglob("*")):
        if path.suffix not in (".cpp", ".hpp", ".cc", ".h", ".in"):
            continue
        checked += 1
        text = path.read_text(encoding="utf-8", errors="replace")
        code = TOKEN.sub(blank_out, text)
        for number, line in enumerate(code.splitlines(), start=1):
            if FORBIDDEN.search(line):
                print(f"FAIL: process execution primitive in {path}:{number}")
                print(f"    {text.splitlines()[number - 1].strip()}")
                failed = True

if failed:
    sys.exit(1)

print(f"OK: no process execution primitives in {checked} source files")
PYEOF

# Also inspect direct imports in the compiled daemon. Dependencies have their
# own imports and are outside this check.
FORBIDDEN_SYMBOLS='^(system|popen|execl|execlp|execle|execv|execvp|execvpe|execve|posix_spawn|posix_spawnp|fork|vfork|wordexp)$'
if [ -n "${ARAPUCA_BINARY:-}" ] && [ ! -f "$ARAPUCA_BINARY" ]; then
    echo "FAIL: daemon binary missing at $ARAPUCA_BINARY" >&2
    exit 1
fi
binary_checked=0
for binary in "${ARAPUCA_BINARY:-}" build/release/src/arapucad build/dev/src/arapucad; do
    [ -n "$binary" ] && [ -f "$binary" ] || continue
    binary_checked=1
    symbols=$(nm -D --undefined-only "$binary")
    imported=$(printf '%s\n' "$symbols" | awk '{print $NF}' | sed 's/@.*//' | grep -E "$FORBIDDEN_SYMBOLS" || true)
    if [ -n "$imported" ]; then
        echo "FAIL: $binary imports a process execution primitive:"
        echo "$imported" | sed 's/^/    /'
        exit 1
    fi
    echo "OK: $binary imports no process execution primitive"
    break
done

# With no binary at all the loop above runs zero times and used to say
# nothing, which read as a passed check. It is a skip, and it says so:
# the static-checks job runs this script before anything is built, while
# the build job sets ARAPUCA_BINARY and the check must run there.
if [ "${binary_checked:-0}" -eq 0 ]; then
    echo "SKIP: no daemon binary found, binary import check not run"
fi
