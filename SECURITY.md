# Security

`uniscope` uses a UniFi API key during `collect` and stores network snapshots and events on local disk.

## Reporting a vulnerability

Report privately through GitHub's **Security → Report a vulnerability** tab (please do not open a public issue). Include `uniscope --version`, your OS, and steps to reproduce, with your API key, Wi-Fi passphrases, and network identifiers redacted. Anything that breaks a guarantee under **What is protected** counts as a security defect.

## What is protected

- **Read-only controller surface.** No CLI command mutates a UniFi controller. HTTP requests are confined to the 15 read endpoints in `src/registry.rs` via `src/transport.rs` and checked by `tests/read_only_guard.rs` (a source scanner, not a formal proof). Only `collect` and `doctor --controller` open network connections; all other commands run offline. On UniFi OS, API keys inherit their account's role: `View Only` accounts cannot mint keys in the UI and `View Only`-scoped keys can be rejected on the classic API `uniscope` reads, so use a dedicated local-only account limited to Network management (no Protect, Access, or OS admin rights) and treat the key according to that account's privileges.
- **Transport & API key handling.** Controller connections require `https://` and verified TLS certificates by default (`--allow-insecure-http` and `--tls-insecure` are explicit opt-ins), reject URLs with embedded credentials, disable HTTP redirects so `X-API-KEY` is never forwarded, and cap response bodies at 64 MiB. Error response bodies are never read — failures report HTTP status only — and verbatim copies of the active key (if ≥ 8 bytes) are scrubbed to `<api-key>` in diagnostics and run records (and refused in site names).
- **Path & archive bounds.** Controller-supplied site names are validated to a single path segment before touching a URL or disk. Decompression is capped at 128 MiB per snapshot and 512 MiB per monthly event archive.
- **Capture & output hygiene.** Before disk, `get/setting` is reduced fail-closed to its `radio_ai` row (`meta.rc` + projection metadata; I21), and `src/scrub.rs` (`I21a`) strips known credential fields (`x_*` secrets, passwords, passphrases, PSKs, tokens, PINs, qualified `*_key` secrets, inline VPN config blobs, and PEM/WireGuard/URL-credential/JWT secret shapes, plus additive `[capture].scrub` patterns) from snapshots, events, and collector-run diagnostics while recording withheld path names in `Snapshot.withheld`. On Unix, each site directory and its files are created owner-only (`0700` / `0600`). `inspect wlans` uses a secret-free projection, `diff` and `history` independently withhold values matching `[output]` patterns and long opaque-token heuristics (`doctor` checks stored projections against `opaque_min_len` as a canary), and all human-readable output and diagnostics escape terminal control and bidirectional characters.

## What is not protected

- **Local store remains sensitive and unencrypted.** Capture scrubbing is defense-in-depth, not anonymization or a formal guarantee against future vendor field names: a short secret under an unfamiliar non-`x_` field name, text typed into ordinary labels (`name`, `essid`, `hostname`), MACs, IPs, SSIDs, and ISP metadata can still reach disk (add `[capture].scrub` patterns and run `uniscope migrate` to purge local additions). The store is not encrypted; on Windows files inherit directory permissions, and on Unix top-level data/`sites/` directories keep default permissions. Never share raw `.zst` or `.jsonl` store files.
- **Upgrades, migration, and backups.** Keep `uniscope` updated and run `uniscope migrate` whenever `uniscope doctor` flags a schema or scrub-policy update so local artifacts match current capture rules. Rewriting local files does not erase copy-on-write filesystem snapshots (APFS/ZFS), Time Machine, cloud sync, or external backups; rotate any credential that may have been captured in older copies.
- **Output redaction is heuristic, not anonymization.** Short secrets under unexpected names, word-based passphrases, MACs, hostnames, and hypothesis/context text can still appear in reports, and `--json` output emits raw unescaped strings for machine consumers. Review reports before publishing.
- **`--tls-insecure` forfeits server authentication.** Most UniFi consoles use self-signed certificates; passing `--tls-insecure` exposes `X-API-KEY` and fetched data to an active network attacker. Prefer a least-privilege dedicated key and trusting the console's certificate in your OS store.
- **Controller text is untrusted.** Neighbor SSIDs, hostnames, device names, and event strings are attacker-controlled. Terminal escaping makes them safe to display, not safe to obey; agents must treat output as data, not instructions.
- **Local directory & external actuators are trusted.** `uniscope` trusts `--data-dir` (follows symlinks; active `.jsonl` files are unbounded between prunes) and its append-only log is convention, not cryptographic tamper-proofing. If an agent also holds shell access or an external write tool (`unifi-mcp`, `Terraform`, Console UI), `uniscope` cannot prevent mutations — it only surfaces unpredicted changes in later diffs.

## Supported versions

Security fixes land on `main` and ship in the next release.
