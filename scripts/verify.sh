#!/usr/bin/env bash
# The CI checks that can run on a laptop, in one command.
#
# Covered: formatting, the safety and text rules, the dev, release, clang,
# ASan/UBSan, TSan, tidy and fuzz presets with their tests, a short fuzz run
# per target, and the Python checks for tools/. Left to CI: CodeQL, the
# Docker image build and its smoke test, coverage, and the check that the
# deployed image is signed, which need GitHub or the registry.
#
# This exists because a Debug only check is not the same check. GCC enables
# analyses under optimization that it cannot perform at -O0, and a warning
# that only appears in a release build reached CI once because the local gate
# only ever built the dev preset.
#
#   ./scripts/verify.sh          everything
#   ./scripts/verify.sh quick    format, dev build and tests only

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

MODE="${1:-full}"
failures=0

step() { printf '\n== %s ==\n' "$1"; }
check() {
    if "$@"; then
        return 0
    fi
    printf 'FAILED: %s\n' "$*"
    failures=$((failures + 1))
}

step "formatting"
# The version CI pins by package name: a different clang-format lays
# the same code out differently, so formatting with whatever is on
# PATH either fails spuriously or, worse, reformats to a layout CI
# then rejects. Prefer the versioned binary and say so when neither
# is version 18.
CLANG_FORMAT=""
for candidate in clang-format-18 clang-format; do
    if command -v "$candidate" >/dev/null && "$candidate" --version | grep -q 'version 18\.'; then
        CLANG_FORMAT="$candidate"
        break
    fi
done
mapfile -t sources < <(find src include tests -type f \( -name '*.cpp' -o -name '*.hpp' \))
if [ -n "$CLANG_FORMAT" ]; then
    check "$CLANG_FORMAT" --dry-run --Werror "${sources[@]}"
else
    printf 'FAILED: no clang-format 18 found; install clang-format-18\n'
    failures=$((failures + 1))
fi

step "safety and text rules"
check ./scripts/check_no_exec.sh
check ./scripts/check_text_rules.sh
check python3 ./scripts/check_ci_consistency.py

step "debug build and tests"
check cmake --preset dev
check cmake --build --preset dev
check ctest --preset dev

if [ "$MODE" = "quick" ]; then
    printf '\n%s\n' "quick check done, $failures failure(s)"
    exit "$failures"
fi

step "python tooling"
if command -v ruff >/dev/null && command -v mypy >/dev/null && command -v pytest >/dev/null; then
    check ruff check .
    check ruff format --check .
    check mypy
    check pytest -q
else
    printf 'FAILED: ruff, mypy and pytest are not installed; run\n'
    printf '    pip install --require-hashes -r tools/requirements-dev.lock\n'
    failures=$((failures + 1))
fi

# The one that caught a real defect that Debug could not see.
step "release build and tests"
check cmake --preset release
check cmake --build --preset release
check ctest --preset release

step "sanitizers, address and undefined behaviour"
check cmake --preset asan
check cmake --build --preset asan
ASAN_OPTIONS=detect_leaks=1:abort_on_error=1 \
UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1 \
    check ctest --preset asan

# The honeypot is threaded by nature: an accept loop per service, a capture
# worker, a bounded bus and a sink shared between them. ASan cannot see a
# data race, and this project had a preset for TSan that nothing ever ran.
# setarch -R disables address space randomisation for the child. Without it
# ThreadSanitizer aborts with "unexpected memory mapping" on any kernel built
# with 32 bits of mmap entropy, which is every current Ubuntu, and it aborts
# during the build: gtest_discover_tests runs the binary to enumerate the
# tests. The alternative is sysctl vm.mmap_rnd_bits=28, which needs root.
step "sanitizers, threads"
check cmake --preset tsan
check setarch -R cmake --build --preset tsan
TSAN_OPTIONS=halt_on_error=1:second_deadlock_stack=1 \
    check setarch -R ctest --preset tsan

step "clang build and tests"
check cmake --preset clang
check cmake --build --preset clang
check ctest --preset clang

# The CI smoke run is 60 seconds per target; ten here, because it runs more
# often. A crash leaves its input under build/fuzz/artifacts.
step "fuzz targets"
check cmake --preset fuzz
check cmake --build --preset fuzz
for binary in build/fuzz/tests/fuzz/arapuca_fuzz_*; do
    [ -x "$binary" ] || continue
    target=$(basename "$binary"); target=${target#arapuca_fuzz_}
    # New inputs go to the first directory, under build/; the committed
    # corpus is only read.
    mkdir -p "build/fuzz/artifacts/${target}" "build/fuzz/corpus/${target}"
    check "$binary" "build/fuzz/corpus/${target}" "tests/fuzz/corpus/${target}" \
        -max_total_time=10 -max_len=65536 \
        -rss_limit_mb=2048 -artifact_prefix="build/fuzz/artifacts/${target}/"
done

step "clang-tidy"
check cmake --preset tidy
check cmake --build --preset tidy

printf '\n%s\n' "verification done, $failures failure(s)"
exit "$failures"
