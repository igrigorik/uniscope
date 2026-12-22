#!/usr/bin/env bash
# Tests for tools/install.sh. No network: `curl` is replaced by a stub that
# serves a fake release from a local directory and logs every call.
#
#   tools/test-install.sh [path/to/install.sh]
set -euo pipefail
cd "$(dirname "$0")/.." || exit 2

SCRIPT="${1:-tools/install.sh}"
ROOT="$(mktemp -d)"
trap 'rm -rf "$ROOT"' EXIT
FAILED=0

case "$(uname -s)-$(uname -m)" in
  Darwin-arm64) TARGET=aarch64-apple-darwin ;;
  Darwin-x86_64) TARGET=x86_64-apple-darwin ;;
  Linux-aarch64 | Linux-arm64) TARGET=aarch64-unknown-linux-musl ;;
  Linux-x86_64) TARGET=x86_64-unknown-linux-musl ;;
  *) echo "test-install: unsupported host $(uname -s)-$(uname -m)" >&2; exit 2 ;;
esac
TAG=v9.9.9
NAME="uniscope-${TAG}-${TARGET}"

sha256() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | awk '{print $1}'
  else shasum -a 256 "$1" | awk '{print $1}'; fi
}

# A release directory: archive + checksum list. $1 = directory, $2 = what the
# archive's `uniscope` member is ("file" or "symlink").
make_release() {
  mkdir -p "$1/stage/${NAME}"
  if [ "$2" = symlink ]; then
    ln -s /etc/passwd "$1/stage/${NAME}/uniscope"
  else
    printf '#!/bin/sh\necho "fake uniscope"\n' >"$1/stage/${NAME}/uniscope"
    chmod +x "$1/stage/${NAME}/uniscope"
  fi
  echo "not wanted" >"$1/stage/${NAME}/extra.txt"
  tar -czf "$1/${NAME}.tar.gz" -C "$1/stage" "${NAME}"
  echo "$(sha256 "$1/${NAME}.tar.gz")  ${NAME}.tar.gz" >"$1/SHA256SUMS.txt"
}

# The stub: logs its arguments, answers the "latest" redirect probe with
# $FAKE_LATEST, and copies release files from $FAKE_RELEASE.
mkdir -p "$ROOT/bin"
cat >"$ROOT/bin/curl" <<'STUB'
#!/bin/sh
echo "$*" >>"$CURL_LOG"
out=""; url=""
while [ $# -gt 0 ]; do
  case "$1" in
    -o) out="$2"; shift ;;
    -w) shift ;;
    -*) ;;
    *) url="$1" ;;
  esac
  shift
done
case "$url" in
  */releases/latest) printf '%s' "$FAKE_LATEST"; exit 0 ;;
esac
[ -f "$FAKE_RELEASE/${url##*/}" ] || exit 22
cp "$FAKE_RELEASE/${url##*/}" "$out"
STUB
chmod +x "$ROOT/bin/curl"

# run <case-dir> <script> [VAR=value...]: runs the installer with the stub
# first on PATH. Leaves the exit code in $CODE and output in <case-dir>/out.
run() {
  local dir="$1" script="$2"; shift 2
  mkdir -p "$dir"; : >"$dir/curl.log"
  CODE=0
  env PATH="$ROOT/bin:$PATH" HOME="$dir/home" CURL_LOG="$dir/curl.log" \
    FAKE_RELEASE="${FAKE_RELEASE:-$ROOT/good}" \
    FAKE_LATEST="${FAKE_LATEST:-https://github.com/igrigorik/uniscope/releases/tag/${TAG}}" \
    UNISCOPE_INSTALL_DIR="$dir/bin" "$@" sh "$script" >"$dir/out" 2>&1 || CODE=$?
}

check() { # check <description> <condition...>
  local what="$1"; shift
  if "$@"; then echo "ok    $what"; else echo "FAIL  $what"; FAILED=1; fi
}
installed() { [ -e "$1/bin/uniscope" ]; }
not_installed() { [ ! -e "$1/bin/uniscope" ]; }
said() { grep -q -- "$2" "$1/out"; }
curl_calls() { [ "$(wc -l <"$1/curl.log" | tr -d ' ')" -eq "$2" ]; }

make_release "$ROOT/good" file

# 1. The ordinary case, resolving the tag from the "latest" redirect.
d="$ROOT/case-ok"; run "$d" "$SCRIPT"
check "installs from the latest release (exit $CODE)" [ "$CODE" -eq 0 ]
check "the installed file is the archive's binary" [ "$("$d/bin/uniscope" 2>/dev/null)" = "fake uniscope" ]
check "nothing else from the archive is installed" [ "$(find "$d/bin" -mindepth 1 | wc -l | tr -d ' ')" -eq 1 ]

# 2. A corrupted download is refused and nothing is installed.
cp -R "$ROOT/good" "$ROOT/corrupt"; echo tampered >>"$ROOT/corrupt/${NAME}.tar.gz"
d="$ROOT/case-corrupt"; FAKE_RELEASE="$ROOT/corrupt" run "$d" "$SCRIPT"
check "checksum mismatch exits non-zero (exit $CODE)" [ "$CODE" -ne 0 ]
check "checksum mismatch is reported" said "$d" "SHA-256 mismatch"
check "checksum mismatch installs nothing" not_installed "$d"

# 3. No release yet: the "latest" page does not redirect to a tag.
d="$ROOT/case-norelease"; FAKE_LATEST="https://github.com/igrigorik/uniscope/releases" run "$d" "$SCRIPT"
check "no release exits non-zero (exit $CODE)" [ "$CODE" -ne 0 ]
check "no release says what to do" said "$d" "UNISCOPE_VERSION"
check "no release downloads nothing" curl_calls "$d" 1

# 4. A tag that is not a version never reaches a URL or a path.
for bad in "../../etc" "v1/../../x" "latest" "v1 0"; do
  d="$ROOT/case-badtag"; rm -rf "$d"; run "$d" "$SCRIPT" UNISCOPE_VERSION="$bad"
  check "tag '$bad' is refused before any download" curl_calls "$d" 0
  check "tag '$bad' exits non-zero (exit $CODE)" [ "$CODE" -ne 0 ]
done

# 5. The binary in the archive must be a regular file.
make_release "$ROOT/symlink" symlink
d="$ROOT/case-symlink"; FAKE_RELEASE="$ROOT/symlink" run "$d" "$SCRIPT"
check "a symlink in place of the binary is refused (exit $CODE)" [ "$CODE" -ne 0 ]
check "a symlink in place of the binary installs nothing" not_installed "$d"

# 6. `curl | sh` with the connection cut: a prefix of the script must do
#    nothing at all. Every prefix is tried at a coarse stride, plus the last
#    few bytes, where only the call to `main` is missing.
size="$(wc -c <"$SCRIPT" | tr -d ' ')"
ran=0; tried=0
for n in $(seq 1 61 "$((size - 1))") "$((size - 12))" "$((size - 2))"; do
  head -c "$n" "$SCRIPT" >"$ROOT/prefix.sh"
  d="$ROOT/case-prefix"; rm -rf "$d"; run "$d" "$ROOT/prefix.sh"
  tried=$((tried + 1))
  if [ -s "$d/curl.log" ] || [ -e "$d/bin/uniscope" ]; then ran=$((ran + 1)); fi
done
check "no truncated copy of the script does anything ($tried prefixes, $ran acted)" [ "$ran" -eq 0 ]

if [ "$FAILED" -ne 0 ]; then
  echo "install.sh tests FAILED"
  exit 1
fi
echo "install.sh tests passed"
