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

NAMES = (
    "system|popen|execl|execlp|execle|execv|execvp|execvpe|execve|execveat|fexecve"
    "|posix_spawn|posix_spawnp|fork|vfork|clone|clone3|syscall|dlsym|dlopen|wordexp"
)
FORBIDDEN = re.compile(r"\b(?:" + NAMES + r")\s*\(")
FORBIDDEN_SET = set(NAMES.split("|"))
# A token-pasting macro call: CAT(exec, ve)(...) or ex##ecve(...).
PASTE_CALL = re.compile(r"\b\w+\s*\(\s*([A-Za-z_]\w*)\s*,\s*([A-Za-z_]\w*)\s*\)\s*\(")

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
import os
ROOTS = os.environ.get("ARAPUCA_CHECK_ROOT", "").split(":") if os.environ.get("ARAPUCA_CHECK_ROOT") else ("src", "include", "tests")
for root in ROOTS:
    for path in sorted(pathlib.Path(root).rglob("*")):
        if path.suffix not in (".cpp", ".hpp", ".cc", ".h", ".in", ".cxx", ".hxx", ".tpp", ".C", ".hh"):
            continue
        checked += 1
        text = path.read_text(encoding="utf-8", errors="replace")
        # A line splice joins what the compiler joins: ex\
        # ecve( is one token there, two halves here without this.
        spliced = text.replace("\\\n", "")
        code = TOKEN.sub(blank_out, spliced)
        # Token pasting: ex##ecve( and CAT(exec, ve)( both build a
        # forbidden name the plain search cannot see.
        pasted = re.sub(r"\s*##\s*", "", code)
        has_paste_macro = "##" in code
        for number, line in enumerate(code.splitlines(), start=1):
            hit = FORBIDDEN.search(line) or FORBIDDEN.search(pasted.splitlines()[number - 1] if number - 1 < len(pasted.splitlines()) else "")
            if not hit and has_paste_macro:
                for call in PASTE_CALL.finditer(line):
                    if call.group(1) + call.group(2) in FORBIDDEN_SET:
                        hit = call
                        break
            if hit:
                print(f"FAIL: process execution primitive in {path}:{number}")
                print(f"    {text.splitlines()[min(number - 1, len(text.splitlines()) - 1)].strip()}")
                failed = True

if failed:
    sys.exit(1)

print(f"OK: no process execution primitives in {checked} source files")
PYEOF

# Also inspect direct imports in the compiled daemon. Dependencies have their
# own imports and are outside this check.
# Binary level: only the exec/spawn family. clone, syscall, dlsym
# and dlopen are ordinary imports of libssh and libcurl, so there
# they prove nothing; the source scan above covers them.
FORBIDDEN_SYMBOLS='^(system|popen|execl|execlp|execle|execv|execvp|execvpe|execve|execveat|fexecve|posix_spawn|posix_spawnp|fork|vfork|wordexp)$'
if [ -n "${ARAPUCA_BINARY:-}" ] && [ ! -f "$ARAPUCA_BINARY" ]; then
    echo "FAIL: daemon binary missing at $ARAPUCA_BINARY" >&2
    exit 1
fi

# A binary older than the sources says nothing about the sources. It used
# to pass anyway, and so did a file nm could not even load, because an
# empty symbol list looks exactly like a clean one. A binary named
# explicitly (CI, after its build) must be fresh and loadable or the
# check fails. A binary merely found in a build directory may be stale
# because verify.sh runs this script before it builds: a stale or
# unloadable one is skipped and named, never vouched for, and the fresh
# one beside it is still checked.
newest_source=$(find src include cmake CMakeLists.txt -type f -printf '%T@ %p\n' 2>/dev/null \
    | sort -nr | head -n 1)
newest_mtime=${newest_source%% *}
newest_path=${newest_source#* }

binary_checked=0
check_binary() {
    binary=$1
    explicit=$2
    binary_mtime=$(stat -c %Y "$binary")
    # Whole seconds: a binary linked in the same second as the last edit
    # is fresh enough, and nanosecond mtimes would fail checkouts whose
    # timestamps land after the build for no content reason.
    if [ "$binary_mtime" -lt "${newest_mtime%.*}" ]; then
        if [ "$explicit" -eq 1 ]; then
            echo "FAIL: $binary is older than $newest_path; rebuild before trusting it" >&2
            exit 1
        fi
        echo "SKIP: $binary is older than $newest_path, not checked"
        return
    fi
    if ! symbols=$(nm -D --undefined-only "$binary" 2>/dev/null); then
        if [ "$explicit" -eq 1 ]; then
            echo "FAIL: nm cannot load $binary" >&2
            exit 1
        fi
        echo "SKIP: nm cannot load $binary, not checked"
        return
    fi
    imported=$(printf '%s\n' "$symbols" | awk '{print $NF}' | sed 's/@.*//' | grep -E "$FORBIDDEN_SYMBOLS" || true)
    if [ -n "$imported" ]; then
        echo "FAIL: $binary imports a process execution primitive:"
        echo "$imported" | sed 's/^/    /'
        exit 1
    fi
    echo "OK: $binary imports no process execution primitive"
    binary_checked=1
}

if [ -n "${ARAPUCA_BINARY:-}" ]; then
    check_binary "$ARAPUCA_BINARY" 1
else
    for binary in build/release/src/arapucad build/dev/src/arapucad; do
        [ -f "$binary" ] || continue
        check_binary "$binary" 0
    done
fi

# With no binary at all the loop above runs zero times and used to say
# nothing, which read as a passed check. It is a skip, and it says so:
# the static-checks job runs this script before anything is built, while
# the build job sets ARAPUCA_BINARY and the check must run there.
if [ "$binary_checked" -eq 0 ]; then
    echo "SKIP: no fresh daemon binary found, binary import check not run"
fi
