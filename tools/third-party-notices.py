#!/usr/bin/env python3
"""Write the licence notices for every crate a release binary is built from.

    tools/third-party-notices.py --target x86_64-unknown-linux-musl --output THIRD-PARTY-NOTICES.txt

The licences of the crates this binary links (MIT, Apache-2.0, BSD, ISC,
Unicode and others) ask that their text travel with copies of the software.
A source checkout satisfies that through the registry; a release archive
holds only the binary, so the archive carries this file.

The crate list comes from `cargo metadata --locked` for one target: the
crates reachable from this package through normal and build dependencies.
Build-only crates are not linked into the binary; they are listed anyway,
because leaving one out by mistake costs more than listing one too many.

Every licence-named file in each crate is included, at any depth, because
vendored C code (zstd, aws-lc) keeps its notice below the crate root.
Identical texts are printed once, with the crates they came from.

Exits 1 without writing the file when a crate carries no licence file: an
incomplete notice must stop a release, not ship.
"""

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys

LICENCE_FILE = re.compile(r"^(LICEN[SC]E|COPYING|COPYRIGHT|NOTICE|UNLICENSE|PATENTS)", re.I)
# A licence text is small. Anything larger with a matching name is not one,
# and reading it would only bloat the archive.
MAX_BYTES = 256 * 1024


def closure(metadata):
    """Package ids reachable from the root through normal and build edges."""
    nodes = {node["id"]: node for node in metadata["resolve"]["nodes"]}
    seen, stack = set(), [metadata["resolve"]["root"]]
    while stack:
        package_id = stack.pop()
        if package_id in seen:
            continue
        seen.add(package_id)
        for dep in nodes[package_id]["deps"]:
            if any(kind["kind"] in (None, "build") for kind in dep["dep_kinds"]):
                stack.append(dep["pkg"])
    return seen - set(metadata["workspace_members"])


def licence_files(crate_dir):
    """Relative paths of the licence-named files in one crate, sorted."""
    found = []
    for root, dirs, files in os.walk(crate_dir):
        dirs.sort()
        for name in files:
            path = os.path.join(root, name)
            if LICENCE_FILE.match(name) and os.path.getsize(path) <= MAX_BYTES:
                # Forward slashes on every platform, so the file reads the same.
                found.append(os.path.relpath(path, crate_dir).replace(os.sep, "/"))
    return sorted(found)


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--target", required=True, help="the Rust target triple being built")
    parser.add_argument("--output", required=True, help="file to write the notices to")
    args = parser.parse_args()

    metadata = json.loads(
        subprocess.run(
            ["cargo", "metadata", "--format-version", "1", "--locked",
             "--filter-platform", args.target],
            check=True, capture_output=True, text=True,
        ).stdout
    )
    packages = {package["id"]: package for package in metadata["packages"]}
    crates = sorted(
        (packages[package_id] for package_id in closure(metadata)),
        key=lambda package: (package["name"], package["version"]),
    )
    if not crates:
        sys.exit(f"no dependencies found for target {args.target}: refusing to write an empty notice")

    texts = {}  # digest -> (text, [origin, ...])
    missing = []
    for crate in crates:
        crate_dir = os.path.dirname(crate["manifest_path"])
        label = f'{crate["name"]} {crate["version"]}'
        files = licence_files(crate_dir)
        if not files:
            missing.append(label)
            continue
        for relative in files:
            with open(os.path.join(crate_dir, relative), "rb") as handle:
                text = handle.read().decode("utf-8", errors="replace").strip()
            digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
            texts.setdefault(digest, (text, []))[1].append(f"{label}: {relative}")
    if missing:
        sys.exit("no licence file found in: " + ", ".join(missing))

    lines = [
        "Licence notices for the crates uniscope depends on.",
        f"Target: {args.target}. Crates: {len(crates)} (normal and build dependencies; some are",
        "used only while building and are not part of the binary).",
        "",
    ]
    for crate in crates:
        licence = crate.get("license") or "see its licence files"
        lines.append(f'  {crate["name"]} {crate["version"]}  ({licence})')
    for text, origins in sorted(texts.values(), key=lambda entry: entry[1][0]):
        lines += ["", "=" * 78, *origins, "=" * 78, "", text]
    # Written by this script, not by a shell redirect: a Windows shell would
    # re-encode the text on its way into the file.
    with open(args.output, "w", encoding="utf-8", newline="\n") as handle:
        handle.write("\n".join(lines) + "\n")
    print(f"{args.output}: {len(crates)} crates, {len(texts)} distinct licence texts")

if __name__ == "__main__":
    main()
