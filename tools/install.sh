#!/usr/bin/env sh
# Install a prebuilt `uniscope` binary from GitHub Releases.
#
# Usage:
#   curl -LsSf https://github.com/igrigorik/uniscope/releases/latest/download/install.sh | sh
#
# Environment overrides:
#   UNISCOPE_VERSION      release tag (e.g. v1.0.0); defaults to the latest release
#   UNISCOPE_INSTALL_DIR  destination directory; defaults to $HOME/.local/bin
#
# What the checksum does and does not do: the archive is compared with the
# SHA-256 listed in the same release's SHA256SUMS.txt. That catches a corrupted
# or truncated download. It does not prove who built the archive, because the
# list comes from the same place as the archive.
#
# Everything runs inside `main`, which is called on the last line. A shell
# reading this from a pipe executes as it reads; without the wrapper, a
# connection cut mid-download would run the part that arrived.
set -eu

REPO="igrigorik/uniscope"

fail() {
  echo "uniscope install: $1" >&2
  exit 1
}

need_cmd() {
  command -v "$1" >/dev/null 2>&1 || fail "missing required command '$1'"
}

main() {
  install_dir="${UNISCOPE_INSTALL_DIR:-$HOME/.local/bin}"

  need_cmd curl
  need_cmd tar
  need_cmd awk

  os="$(uname -s)"
  arch="$(uname -m)"
  case "$os" in
    Darwin)
      case "$arch" in
        arm64|aarch64) target="aarch64-apple-darwin" ;;
        x86_64|amd64)  target="x86_64-apple-darwin" ;;
        *) fail "unsupported macOS architecture '$arch'" ;;
      esac
      ;;
    Linux)
      case "$arch" in
        aarch64|arm64) target="aarch64-unknown-linux-musl" ;;
        x86_64|amd64)  target="x86_64-unknown-linux-musl" ;;
        *) fail "unsupported Linux architecture '$arch'" ;;
      esac
      ;;
    *) fail "unsupported OS '$os' (use install.ps1 on Windows)" ;;
  esac

  if [ -n "${UNISCOPE_VERSION:-}" ]; then
    tag="$UNISCOPE_VERSION"
  else
    # The "latest" page redirects to the newest release's tag; no JSON parsing.
    latest_url="$(curl -fsSLI -o /dev/null -w '%{url_effective}' "https://github.com/${REPO}/releases/latest")" ||
      fail "could not reach https://github.com/${REPO}/releases/latest"
    tag="${latest_url##*/}"
  fi
  # The tag becomes part of a URL and a path, so accept only a version tag.
  case "$tag" in
    v[0-9]*) ;;
    *) fail "no release found (got '${tag}'); set UNISCOPE_VERSION to a tag such as v1.0.0" ;;
  esac
  case "$tag" in
    *[!A-Za-z0-9.+-]*) fail "unexpected characters in release tag '${tag}'" ;;
  esac

  name="uniscope-${tag}-${target}"
  archive="${name}.tar.gz"
  base_url="https://github.com/${REPO}/releases/download/${tag}"

  work="$(mktemp -d)" || fail "could not create a temporary directory"
  trap 'rm -rf "$work"' EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM

  echo "Downloading ${archive} (${tag})..."
  curl -fsSL "${base_url}/${archive}" -o "${work}/${archive}" ||
    fail "download failed: ${base_url}/${archive}"
  curl -fsSL "${base_url}/SHA256SUMS.txt" -o "${work}/SHA256SUMS.txt" ||
    fail "download failed: ${base_url}/SHA256SUMS.txt"

  expected="$(awk -v file="$archive" '$2 == file { print $1 }' "${work}/SHA256SUMS.txt")"
  [ -n "$expected" ] || fail "${archive} is not listed in SHA256SUMS.txt"

  if command -v sha256sum >/dev/null 2>&1; then
    actual="$(sha256sum "${work}/${archive}" | awk '{ print $1 }')"
  elif command -v shasum >/dev/null 2>&1; then
    actual="$(shasum -a 256 "${work}/${archive}" | awk '{ print $1 }')"
  else
    fail "neither sha256sum nor shasum is available to check the download"
  fi
  if [ "$actual" != "$expected" ]; then
    echo "uniscope install: SHA-256 mismatch for ${archive}" >&2
    echo "  expected: ${expected}" >&2
    echo "  actual:   ${actual}" >&2
    exit 1
  fi

  # Extract the one file that is wanted, by name, and nothing else.
  tar -xzf "${work}/${archive}" -C "$work" "${name}/uniscope" ||
    fail "${archive} does not contain ${name}/uniscope"
  [ -f "${work}/${name}/uniscope" ] && [ ! -L "${work}/${name}/uniscope" ] ||
    fail "${name}/uniscope is not a regular file"

  mkdir -p "$install_dir"
  install -m 0755 "${work}/${name}/uniscope" "${install_dir}/uniscope"

  echo "Installed uniscope (${tag}) to ${install_dir}/uniscope"
  case ":${PATH}:" in
    *":${install_dir}:"*) ;;
    *) echo "Note: add ${install_dir} to your PATH (e.g. export PATH=\"${install_dir}:\$PATH\")." ;;
  esac
  echo "Next steps: run 'uniscope skills add' and 'uniscope doctor'."
}

main "$@"
