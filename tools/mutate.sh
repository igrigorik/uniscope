#!/usr/bin/env bash
# Show that a test fails when the thing it tests is broken.
#
# A test that is said to guard something should be shown to fail when that
# thing is broken. Doing this by hand is error-prone in a specific way:
#
#   grep 'FAILED'  -> a compile error also lacks it, and reads as SURVIVED
#   grep '^error'  -> matches cargo's "error: test failed", which means CAUGHT
#
# Both read the absence of a string as a result. The classification below is
# exhaustive and refuses to guess: an output it does not recognise is
# UNKNOWN, never SURVIVED.
#
# Usage:
#   tools/mutate.sh <file> <anchor> <replacement> [cargo-test-args...]
#
#   tools/mutate.sh src/history.rs '.get(&c.surface)' '.get("__nope__")' \
#       --test history_transitions
#
# Exit: 0 = CAUGHT (the test does its job) · 1 = SURVIVED · 2 = could not run.
set -uo pipefail
cd "$(dirname "$0")/.." || exit 2

FILE="${1:?usage: mutate.sh <file> <anchor> <replacement> [cargo-test-args...]}"
ANCHOR="${2:?anchor}"
REPLACEMENT="${3:?replacement}"
shift 3

[ -f "$FILE" ] || { echo "mutate: no such file: $FILE" >&2; exit 2; }

# The file under test is normally uncommitted work. Preserve its exact
# bytes rather than restoring from git, which would destroy that work.
# EXIT also runs after INT/TERM; SIGKILL is the one process state no shell
# can clean up after.
BACKUP="$(mktemp)" || { echo "mutate: could not create backup" >&2; exit 2; }
cp "$FILE" "$BACKUP" || { echo "mutate: could not back up $FILE" >&2; exit 2; }
restore() {
    original_status=$?
    # Returning from an EXIT trap does not replace the pending status. Disable
    # recursion and exit explicitly so a failed restore can never report the
    # mutation's earlier CAUGHT/SURVIVED result as if the tree were safe.
    trap - EXIT
    if ! cp "$BACKUP" "$FILE" || ! cmp -s "$BACKUP" "$FILE"; then
        echo "mutate: FAILED to restore $FILE; backup retained at $BACKUP" >&2
        exit 2
    fi
    rm -f "$BACKUP"
    exit "$original_status"
}
trap restore EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# The anchor must actually match. A silent no-op reports SURVIVED and looks like
# a test-quality finding when it is a typo in the mutation — this repo has a
# standing note about `cargo fmt` reflowing code out from under string anchors.
python3 - "$FILE" "$ANCHOR" "$REPLACEMENT" <<'PY' || exit 2
import sys, pathlib
path, anchor, repl = sys.argv[1], sys.argv[2], sys.argv[3]
p = pathlib.Path(path); s = p.read_text()
n = s.count(anchor)
if n == 0:
    print(f"mutate: anchor not found in {path} (fmt may have reflowed it):\n  {anchor[:100]}",
          file=sys.stderr)
    sys.exit(1)
if n > 1:
    print(f"mutate: anchor matches {n} times in {path}; make it unique", file=sys.stderr)
    sys.exit(1)
p.write_text(s.replace(anchor, repl, 1))
PY

OUT="$(cargo test "$@" 2>&1)"

# Exhaustive, ordered, and it never infers a result from a missing string.
if grep -q 'could not compile' <<<"$OUT"; then
    echo "INVALID  — the mutation does not compile, so nothing was tested"
    grep -m3 -E '^error(\[|:)' <<<"$OUT" | sed 's/^/    /'
    exit 2
elif grep -q 'test result: FAILED' <<<"$OUT"; then
    echo "CAUGHT   — a test fails when this is broken"
    grep -m2 -E 'panicked at|^assertion' <<<"$OUT" | sed 's/^/    /'
    exit 0
elif grep -qE 'test result: ok\. [1-9][0-9]* passed' <<<"$OUT"; then
    echo "SURVIVED — NO test fails when this is broken. The code is unpinned."
    exit 1
elif grep -q 'test result: ok\. 0 passed' <<<"$OUT"; then
    echo "INVALID  — zero tests ran (check test filter), so nothing was tested" >&2
    exit 2
else
    echo "UNKNOWN  — cargo produced no recognisable result; classify by hand" >&2
    tail -15 <<<"$OUT" | sed 's/^/    /' >&2
    exit 2
fi
