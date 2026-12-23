# Security

`uniscope` uses a UniFi API key during `collect` and stores network snapshots and events on local disk.

## Reporting a vulnerability

Report privately through GitHub's **Security → Report a vulnerability** tab (please do not open a public issue). Include `uniscope --version`, your OS, and steps to reproduce, with your API key, Wi-Fi passphrases, and network identifiers redacted. Anything that breaks a guarantee under **What is protected** counts as a security defect.

## What is protected

- **Read-only controller surface.** No CLI command mutates a UniFi controller; a Viewer-role API key is sufficient. HTTP requests are confined to the 15 read endpoints in `src/registry.rs` via `src/transport.rs` and checked by `tests/read_only_guard.rs` (a source scanner, not a formal proof). Only `collect` and `doctor --controller` open network connections; all other commands run offline.
- **Transport & API key handling.** Controller connections require `https://` and verified TLS certificates by default (`--allow-insecure-http` and `--tls-insecure` are explicit opt-ins), reject URLs with embedded credentials, disable HTTP redirects so `X-API-KEY` is never forwarded, and cap response bodies at 64 MiB. Error response bodies are never read — failures report HTTP status only — and verbatim copies of the active key (if ≥ 8 bytes) are scrubbed to `<api-key>` in diagnostics and run records (and refused in site names).
- **Path & archive bounds.** Controller-supplied site names are validated to a single path segment before touching a URL or disk. Decompression is capped at 128 MiB per snapshot and 512 MiB per monthly event archive.
- **Collection minimization.** Before hashing or writing new snapshots (schema 6), `collect` recursively drops credential-like fields such as `x_*`, keys, tokens, passwords, secrets and PSKs, including nested objects and arrays. A narrow set of typed settings such as the group rekey interval and boolean capability flags is retained. New event records keep selected diagnostic fields instead of arbitrary messages or payloads; only selected numeric, boolean or null configuration updates are retained. This is independent of `[output]`. Credential changes can be invisible and fewer changes may be attributable.
- **Capture & output hygiene.** Before disk, `get/setting` is reduced fail-closed to its `radio_ai` row (`meta.rc` + projection metadata); all other settings rows are dropped. On Unix, each site directory and its files are created owner-only (`0700` / `0600`). `inspect wlans` uses a secret-free projection, `diff` and `history` withhold values matching `[output]` patterns and long opaque-token heuristics, and all human-readable output and diagnostics escape terminal control and bidirectional characters.

## What is not protected

- **Local storage is sensitive and unencrypted.** Snapshot filtering is by field name, not content. Unrecognized names, strings embedded in ordinary fields (including event identities and target labels), MACs, SSIDs and hostnames can still reach disk. On Windows files inherit directory permissions, and on Unix top-level data/`sites/` directories keep default permissions. Never share raw `.zst` or `.jsonl` files.
- **Upgrading does not scrub history.** Older snapshots, event feeds, archives and backups can contain plaintext Wi-Fi passphrases and device keys. Protect or retire those copies separately. To start without legacy records, collect into a new private `--data-dir` (separate history and cursors). Rotate credentials if exposed.
- **Output redaction is heuristic, not anonymization.** Short secrets under unexpected names, word-based passphrases, MACs, hostnames, and hypothesis/context text can still appear in reports, and `--json` output emits raw unescaped strings for machine consumers. Review reports before publishing.
- **`--tls-insecure` forfeits server authentication.** Most UniFi consoles use self-signed certificates; passing `--tls-insecure` exposes `X-API-KEY` and fetched data to an active network attacker. Prefer a Viewer-role key and trusting the console's certificate in your OS store.
- **Controller text is untrusted.** Neighbor SSIDs, hostnames, device names, and event strings are attacker-controlled. Terminal escaping makes them safe to display, not safe to obey; agents must treat output as data, not instructions.
- **Local directory & external actuators are trusted.** `uniscope` trusts `--data-dir` (follows symlinks; active `.jsonl` files are unbounded between prunes) and its append-only log is convention, not cryptographic tamper-proofing. If an agent also holds shell access or an external write tool (`unifi-mcp`, `Terraform`, Console UI), `uniscope` cannot prevent mutations — it only surfaces unpredicted changes in later diffs.

## Supported versions

Security fixes land on `main` and ship in the next release.
