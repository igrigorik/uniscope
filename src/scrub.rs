//! Mandatory capture-time credential scrubbing and operator `[capture].scrub` policy.
//!
//! `uniscope` is a Wi-Fi flight recorder, not a password vault. On UniFi OS,
//! `View Only` accounts cannot mint API keys in the UI, so nearly every
//! deployment collects with a Super Admin key whose responses carry cleartext
//! Wi-Fi passphrases (`x_passphrase`), device adoption/mesh keys (`x_authkey`,
//! `x_vwirekey`, `syslog_key`), and VPN private configurations.
//!
//! Three layers run before any snapshot or event reaches disk (and idempotently
//! during `uniscope migrate` and `log::config_projection`):
//! 1. **Vendor `x_*` secret convention:** non-boolean `x_*` / `x-*` fields
//!    (excluding public `*_fingerprint` strings).
//! 2. **Tokenized key-name segments & qualifiers:** camelCase / `snake_case` /
//!    `kebab-case` segments (`password`, `passphrase`, `psk`, `secret`, `token`,
//!    `pin`, qualified `*_key`, plus `ace.jar` inline VPN config blobs
//!    `openvpn_configuration` and `wireguard_*_configuration_file`).
//! 3. **Content-shape backstop:** PEM private keys (plain or base64-encoded),
//!    inline OpenVPN `<key>`/`<tls-auth>`/`<tls-crypt>` blocks, WireGuard
//!    `PrivateKey`/`PresharedKey` assignments, URL `userinfo@` credentials, and
//!    compact JWTs — regardless of what Ubiquiti named the field.
//!
//! Operators can extend scrubbing with additive `[capture].scrub` globs in
//! `config.toml` (never weaken built-in rules, and never strip structural join
//! or identity keys).

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use crate::registry::Endpoint;
use crate::ruleset::{Ruleset, glob_match};

/// Monotonic version of the built-in capture scrubber in this module.
///
/// Bumping this constant moves [`compute_scrub_fingerprint`], causing
/// `uniscope doctor` to flag existing `SCHEMA = 6` stores with `[WARN]` until
/// `uniscope migrate` purges newly matched fields from historical artifacts.
pub const SCRUB_POLICY_VERSION: u32 = 1;

/// Structural envelope, row-join, and event-routing keys that `[capture].scrub`
/// must never remove. Stripping any of these would break row identity (`diff`,
/// `history`, `fields`), envelope parsing, or event cursor deduplication.
const PROTECTED_KEYS: &[&str] = &[
    "_id",
    "id",
    "mac",
    "ap_mac",
    "port_idx",
    "ifname",
    "key",
    "name",
    "subsystem",
    "bssid",
    "time",
    "user",
    "ap",
    "timestamp",
    "data",
    "meta",
    "rc",
    "updates",
    "property_path",
    "old_value",
    "new_value",
    "uniscope_value_withheld",
    "uniscope_updates_withheld",
    "parameters",
    "admin",
    "actor",
    "object_id",
    "display_property_value",
    "uniscope_projection",
    "allowlist",
    "dropped_keys",
    "source_rows",
];

/// Typed row-list containers on `rest_wlanconf` whose elements carry non-secret
/// network/VLAN structure alongside a secret `.password` or `.psk` leaf
/// (`ace.jar`: `WLANPrivatePresharedKeys`, `WLANSaePsk`). Descending into their
/// object elements omits the secret leaf while keeping VLAN/network mappings.
const STRUCTURED_SECRET_ROW_LISTS: &[&str] = &["private_preshared_keys", "sae_psk"];

/// Single-segment tokens that denote credential material on non-boolean values.
const SECRET_TOKENS: &[&str] = &[
    "password",
    "passwd",
    "passphrase",
    "psk",
    "preshared",
    "secret",
    "cookie",
    "authorization",
    "bearer",
    "pin",
    "pincode",
];

/// Preceding token qualifiers that make `*_key` / `*_keys` secret material
/// while leaving `key`, `public_key`, `row_key`, `change_key`, and
/// `dropped_keys` untouched.
const KEY_QUALIFIERS: &[&str] = &[
    "private",
    "preshared",
    "auth",
    "api",
    "syslog",
    "mgmt",
    "iapp",
    "vwire",
    "ca",
    "server",
    "client",
    "dh",
    "encryption",
    "tls",
    "host",
    "ssh",
    "certificate",
    "session",
    "master",
    "signing",
    "webhook",
    "radius",
    "tacacs",
    "wpa",
    "wep",
];

/// Trailing tokens after `key`/`keys` that describe metadata/mode rather than
/// secret material (e.g. `ipsec_key_exchange`, `auth_key_id`, `private_key_mode`).
const NON_SECRET_KEY_SUFFIXES: &[&str] = &[
    "exchange",
    "id",
    "ids",
    "idx",
    "index",
    "mode",
    "type",
    "length",
    "len",
    "size",
    "count",
    "counts",
    "enabled",
    "required",
    "supported",
    "caps",
    "fingerprint",
];

/// Normalized (`_` joined) field names whose string payloads carry embedded
/// credentials despite lacking a secret keyword in the field name (`ace.jar`
/// `NetworkConf` VPN configuration files and SNMP community strings).
const EXACT_SECRET_BLOBS: &[&str] = &[
    "openvpn_configuration",
    "wireguard_client_configuration_file",
    "wireguard_server_configuration_file",
    "tls_auth",
    "tls_crypt",
    "tlsauth",
    "tlscrypt",
    "community",
    "snmp_community",
    "snmpcommunity",
    "community_string",
    "communitystring",
    "xpassphrase",
    "xpassword",
    "xauthkey",
    "xinformauthkey",
    "xvwirekey",
    "xiappkey",
    "xmgmtkey",
    "syslogkey",
    "apikey",
    "apitoken",
    "privatekey",
    "presharedkey",
];

/// Stable 12-hex fingerprint of `(SCRUB_POLICY_VERSION, sorted deduplicated omit)`.
///
/// Deliberately excludes `[thresholds]`, `[[quiet]]`, `[[context]]`, and
/// `[classify.*]` so routine threshold or mute edits never prompt the operator
/// to run `uniscope migrate`.
pub fn compute_scrub_fingerprint(extra_omit: &[String]) -> String {
    let mut sorted: Vec<&str> = extra_omit.iter().map(String::as_str).collect();
    sorted.sort_unstable();
    sorted.dedup();

    let mut buf = format!("v{SCRUB_POLICY_VERSION};");
    for pat in sorted {
        buf.push_str(&pat.len().to_string());
        buf.push(':');
        buf.push_str(pat);
        buf.push(';');
    }
    let digest = Sha256::digest(buf.as_bytes());
    digest.iter().take(6).map(|b| format!("{b:02x}")).collect()
}

/// Validated surface names accepted in `<surface>[*].<path>` `[capture].scrub` rules.
fn valid_scrub_surfaces() -> BTreeSet<&'static str> {
    let mut set: BTreeSet<&'static str> = Endpoint::all_names().iter().copied().collect();
    set.insert("events");
    set
}

/// Validate user-supplied `[capture].scrub` patterns (and custom `classify.*.row_key`
/// protection) at config load time.
pub fn validate_omit_patterns_with_row_keys(
    patterns: &[String],
    surface_row_keys: &BTreeMap<String, String>,
) -> Result<(), String> {
    let valid_surfaces = valid_scrub_surfaces();

    for raw in patterns {
        let pat = raw.trim();
        if pat.is_empty() {
            return Err("capture.scrub pattern must not be empty".to_string());
        }
        if raw.chars().any(char::is_control) {
            return Err(format!(
                "capture.scrub pattern {raw:?} must not contain control characters"
            ));
        }
        if raw != pat {
            return Err(format!(
                "capture.scrub pattern {raw:?} has leading or trailing whitespace"
            ));
        }

        // Check bracket balance on every pattern.
        let mut depth = 0usize;
        for ch in pat.chars() {
            match ch {
                '[' => depth += 1,
                ']' => {
                    if depth == 0 {
                        return Err(format!("capture.scrub pattern {pat:?} has unmatched ']'"));
                    }
                    depth -= 1;
                }
                _ => {}
            }
        }
        if depth != 0 {
            return Err(format!("capture.scrub pattern {pat:?} has unclosed '['"));
        }

        if pat.contains('.') || pat.contains('[') {
            // Surface-qualified form must be `<surface>[*].<path>` so typos
            // in surface names fail loudly instead of matching nothing (Rule 2a).
            let Some((surface, rest)) = pat.split_once("[*].") else {
                let hint = pat
                    .split_once('.')
                    .filter(|(s, _)| {
                        valid_surfaces.contains(s) || surface_row_keys.contains_key(*s)
                    })
                    .map(|(s, p)| format!("; did you mean \"{s}[*].{p}\"?"))
                    .unwrap_or_default();
                return Err(format!(
                    "capture.scrub pattern {pat:?}: path patterns must use \
                     \"<surface>[*].<path>\" spelling{hint}"
                ));
            };
            if !valid_surfaces.contains(surface) && !surface_row_keys.contains_key(surface) {
                let mut known: Vec<&str> = valid_surfaces.iter().copied().collect();
                known.sort_unstable();
                return Err(format!(
                    "capture.scrub pattern {pat:?}: unknown surface {surface:?} \
                     (valid surfaces: {})",
                    known.join(", ")
                ));
            }
            if rest.is_empty() {
                return Err(format!(
                    "capture.scrub pattern {pat:?}: missing field path after \"{surface}[*].\""
                ));
            }

            // Probe protected structural paths on this surface (including any
            // user-declared `row_key` on `[classify.<surface>]`).
            let mut probes = vec![
                format!("{surface}[*]._id"),
                format!("{surface}[*].id"),
                format!("{surface}[*].mac"),
                format!("{surface}[*].ap_mac"),
                format!("{surface}[*].key"),
                format!("{surface}[*].name"),
                format!("{surface}[*].subsystem"),
                format!("{surface}[*].bssid"),
                format!("{surface}[*].time"),
                format!("{surface}[*].user"),
                format!("{surface}[*].ap"),
                format!("{surface}[*].timestamp"),
                format!("{surface}[*].updates"),
                format!("{surface}[*].updates[*].property_path"),
                format!("{surface}[*].updates[*].old_value"),
                format!("{surface}[*].updates[*].new_value"),
                format!("{surface}[*].updates[*].uniscope_value_withheld"),
                format!("{surface}[*].uniscope_updates_withheld"),
                format!("{surface}[*].parameters"),
                format!("{surface}[*].admin"),
                format!("{surface}[*].meta.actor"),
                format!("{surface}[*].meta.object_id"),
                format!("{surface}[*].meta.display_property_value"),
                "stat_device[*].port_table[1].port_idx".to_string(),
                "stat_device[*].port_table[1].name".to_string(),
                "stat_device[*].radio_table[wifi0].name".to_string(),
                "stat_device[*].ethernet_overrides[eth0].ifname".to_string(),
            ];
            if let Some(rk) = surface_row_keys.get(surface) {
                probes.push(format!("{surface}[*].{rk}"));
            }
            for probe in &probes {
                if glob_match(pat, probe) {
                    return Err(format!(
                        "capture.scrub pattern {pat:?} matches protected identity/join path \
                         {probe:?}; stripping identity fields breaks row joins and event routing"
                    ));
                }
            }
        } else {
            // Bare field-name glob: check against every protected structural key
            // plus every configured `classify.<surface>.row_key`.
            for &protected in PROTECTED_KEYS {
                if glob_match(pat, protected) {
                    return Err(format!(
                        "capture.scrub pattern {pat:?} matches protected structural key \
                         {protected:?}; use a narrower pattern so row joins and envelopes stay intact"
                    ));
                }
            }
            for (surf, rk) in surface_row_keys {
                if glob_match(pat, rk) {
                    return Err(format!(
                        "capture.scrub pattern {pat:?} matches configured row_key {rk:?} on \
                         surface {surf:?}"
                    ));
                }
            }
        }
    }
    Ok(())
}

/// Validate `[capture].scrub` patterns against default structural keys.
pub fn validate_omit_patterns(patterns: &[String]) -> Result<(), String> {
    validate_omit_patterns_with_row_keys(patterns, &BTreeMap::new())
}

/// Split a camelCase, `snake_case`, or `kebab-case` key into lowercase ASCII
/// alphanumeric segments.
fn key_segments(key: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut prev_lower_or_digit = false;

    for ch in key.chars() {
        if ch.is_ascii_alphanumeric() {
            let is_upper = ch.is_ascii_uppercase();
            if is_upper && prev_lower_or_digit && !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
            cur.push(ch.to_ascii_lowercase());
            prev_lower_or_digit = ch.is_ascii_lowercase() || ch.is_ascii_digit();
        } else {
            if !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
            prev_lower_or_digit = false;
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// Built-in UniFi key-name sensitivity predicate (Layers 1 and 2).
///
/// Pure over the key name alone; callers separately exempt booleans (`bool`
/// describes capability/state, never secret key material) and descend into
/// structured PPSK/SAE row lists (`private_preshared_keys`, `sae_psk`).
pub fn is_builtin_secret_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    if lower.ends_with("_fingerprint") || lower.ends_with("-fingerprint") {
        return false;
    }
    // Layer 1: Ubiquiti's `x_*` / `x-*` legacy secret-field convention.
    if lower.starts_with("x_") || lower.starts_with("x-") {
        return true;
    }

    // Layer 2: Tokenized segment and qualifier matching.
    let parts = key_segments(key);
    if parts.is_empty() {
        return false;
    }
    let normalized = parts.join("_");
    let compact = parts.concat();
    if EXACT_SECRET_BLOBS.contains(&normalized.as_str())
        || EXACT_SECRET_BLOBS.contains(&compact.as_str())
    {
        return true;
    }

    for (idx, part) in parts.iter().enumerate() {
        let next = parts.get(idx + 1).map(String::as_str);
        if part.ends_with("passwd") {
            return true;
        }
        if part == "token" || part == "tokens" {
            if matches!(
                next,
                Some("count" | "counts" | "bucket" | "buckets" | "rate")
            ) {
                continue;
            }
            return true;
        }
        if part == "credential" || part == "credentials" {
            if matches!(next, Some("caps" | "required" | "enabled" | "supported")) {
                continue;
            }
            return true;
        }
        if SECRET_TOKENS.contains(&part.as_str()) {
            return true;
        }
    }

    // 2-gram qualified `*_key` / `*_keys` (e.g. `private_key`, `syslog_key`,
    // `wireguard_client_preshared_key`), excluding metadata suffixes like
    // `ipsec_key_exchange` or `auth_key_id`.
    for i in 0..parts.len().saturating_sub(1) {
        let left = parts[i].as_str();
        let right = parts[i + 1].as_str();
        let after = parts.get(i + 2).map(String::as_str);
        if matches!(right, "key" | "keys")
            && KEY_QUALIFIERS.contains(&left)
            && !after.is_some_and(|s| NON_SECRET_KEY_SUFFIXES.contains(&s))
        {
            return true;
        }
    }

    // 3-gram `pre_shared_key(s)`.
    for i in 0..parts.len().saturating_sub(2) {
        let after = parts.get(i + 3).map(String::as_str);
        if parts[i] == "pre"
            && parts[i + 1] == "shared"
            && matches!(parts[i + 2].as_str(), "key" | "keys")
            && !after.is_some_and(|s| NON_SECRET_KEY_SUFFIXES.contains(&s))
        {
            return true;
        }
    }

    false
}

/// Minimal standard base64 prefix decoder used solely to check whether a
/// `"LS0tLS1CRUdJTi..."` string decodes to a PEM `PRIVATE KEY` header.
fn decode_base64_prefix(input: &str, max_out: usize) -> Option<Vec<u8>> {
    fn val(b: u8) -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' | b'-' => Some(62),
            b'/' | b'_' => Some(63),
            _ => None,
        }
    }
    let mut out = Vec::with_capacity(max_out.min(128));
    let mut buf = 0u32;
    let mut bits = 0u8;
    for &b in input.as_bytes() {
        if b == b'=' || out.len() >= max_out {
            break;
        }
        if b.is_ascii_whitespace() {
            continue;
        }
        let v = val(b)?;
        buf = (buf << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xFF) as u8);
        }
    }
    Some(out)
}

/// Layer 3: Name-independent secret content detector on string leaves.
///
/// Catches private key blocks, inline VPN secret sections, WireGuard key
/// assignments, URL `userinfo@` credentials, and compact JWTs even when placed
/// under an unrecognized field name. Public certificates (`BEGIN CERTIFICATE`),
/// SSH public keys, and ordinary URLs without userinfo are left untouched.
pub fn has_secret_content(text: &str) -> bool {
    if text.len() < 12 {
        return false;
    }

    // 1. PEM private keys (plain or escaped newlines).
    if text.contains("-----BEGIN ") && text.contains("PRIVATE KEY-----") {
        return true;
    }

    // 2. Base64-encoded PEM ("-----BEGIN" encodes to "LS0tLS1CRUdJTi").
    if let Some(pos) = text.find("LS0tLS1CRUdJTi") {
        let tail = &text[pos..];
        let token_len = tail
            .bytes()
            .take_while(|b| {
                b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'-' | b'_')
            })
            .count();
        if let Some(decoded) = decode_base64_prefix(&tail[..token_len.min(128)], 96)
            && let Ok(s) = std::str::from_utf8(&decoded)
            && s.contains("PRIVATE KEY")
        {
            return true;
        }
    }

    // 3. Inline OpenVPN secret XML-like tags.
    for tag in [
        "<key>",
        "<tls-auth>",
        "<tls-crypt>",
        "<tls-crypt-v2>",
        "<secret>",
    ] {
        if text.contains(tag) {
            return true;
        }
    }

    // 4. Inline WireGuard `[Interface]` / `[Peer]` key assignments:
    //    `PrivateKey = <base64>` or `PresharedKey = <base64>`.
    if (text.contains("PrivateKey") || text.contains("PresharedKey"))
        && text.lines().any(|line| {
            let trimmed = line.trim();
            for prefix in ["PrivateKey", "PresharedKey"] {
                if let Some(rest) = trimmed.strip_prefix(prefix)
                    && let Some(rhs) = rest.trim_start().strip_prefix('=')
                {
                    let val = rhs.trim();
                    if val.len() >= 20 && !val.contains(' ') {
                        return true;
                    }
                }
            }
            false
        })
    {
        return true;
    }

    // 5. Embedded URL userinfo (`scheme://user:pass@host` or `scheme://token@host`),
    //    matched ASCII case-insensitively on scheme.
    let lower_text = text.to_ascii_lowercase();
    for scheme in [
        "https://", "http://", "rtsp://", "rtsps://", "mqtt://", "mqtts://", "ws://", "wss://",
        "ftp://", "sftp://",
    ] {
        let mut offset = 0usize;
        while let Some(rel) = lower_text[offset..].find(scheme) {
            let start = offset + rel + scheme.len();
            let after = &text[start..];
            let authority_end = after
                .find(['/', '?', '#', ' ', '"', '\'', ')', '>'])
                .unwrap_or(after.len());
            let authority = &after[..authority_end];
            if let Some((userinfo, host)) = authority.rsplit_once('@')
                && !userinfo.is_empty()
                && !host.is_empty()
            {
                return true;
            }
            offset = start + authority_end;
        }
    }

    // 6. Compact JWT (`eyJ<hdr>.<payload>.<sig>`).
    for token in
        text.split(|c: char| c.is_ascii_whitespace() || matches!(c, '"' | '\'' | ',' | ';'))
    {
        let token = token.trim_start_matches("Bearer ");
        if token.starts_with("eyJ") && token.len() >= 36 {
            let mut parts = token.split('.');
            let is_b64url = |s: &str| {
                !s.is_empty()
                    && s.chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
            };
            if let (Some(a), Some(b), Some(c), None) =
                (parts.next(), parts.next(), parts.next(), parts.next())
                && a.len() >= 8
                && b.len() >= 8
                && c.len() >= 8
                && is_b64url(a)
                && is_b64url(b)
                && is_b64url(c)
            {
                return true;
            }
        }
    }

    false
}

/// Sanitize dynamic hex IDs or MACs embedded in vendor stat key names before
/// recording a path in `Snapshot::withheld`.
fn sanitize_withheld_path(path: &str) -> String {
    path.split('.')
        .map(|seg| {
            let base = seg.split('[').next().unwrap_or(seg);
            let bracket_tail = &seg[base.len()..];
            let clean_base = if base.len() > 24 && base.contains('-') {
                // Dynamic per-WLAN counter keys (`user-wifi0-wifi0ap0-<24hex>-tx_bytes`).
                base.split('-')
                    .map(|tok| {
                        if tok.len() >= 12 && tok.chars().all(|c| c.is_ascii_hexdigit()) {
                            "<id>"
                        } else {
                            tok
                        }
                    })
                    .collect::<Vec<_>>()
                    .join("-")
            } else {
                base.to_string()
            };
            if bracket_tail.is_empty() {
                clean_base
            } else {
                format!("{clean_base}[]")
            }
        })
        .collect::<Vec<_>>()
        .join(".")
}

/// Does a user `[capture].scrub` rule match `(surface, key, vendor_rel_path)`?
fn matches_user_omit(
    surface: &str,
    key: &str,
    vendor_rel_path: &str,
    extra_omit: &[String],
) -> bool {
    if PROTECTED_KEYS.contains(&key) {
        return false;
    }
    let qualified = format!("{surface}[*].{vendor_rel_path}");
    for pat in extra_omit {
        if pat.contains('.') || pat.contains('[') {
            if glob_match(pat, &qualified) {
                return true;
            }
        } else if glob_match(pat, key) {
            return true;
        }
    }
    false
}

/// Should `(key, value)` at `vendor_rel_path` on `surface` be omitted as a whole?
fn should_omit_entry(
    surface: &str,
    key: &str,
    value: &Value,
    vendor_rel_path: &str,
    extra_omit: &[String],
) -> bool {
    // Never omit structural envelope or row-join keys.
    if PROTECTED_KEYS.contains(&key) {
        return false;
    }
    if matches_user_omit(surface, key, vendor_rel_path, extra_omit) {
        return true;
    }
    // Structured PPSK / SAE row tables keep their non-secret VLAN/MAC sibling
    // fields while their `.password` / `.psk` leaves are omitted on descent.
    if STRUCTURED_SECRET_ROW_LISTS.contains(&key)
        && value
            .as_array()
            .is_some_and(|arr| arr.iter().all(Value::is_object))
    {
        return false;
    }
    // Booleans describe capability/state (`x_aes_gcm`, `passphrase_autogenerated`),
    // never secret material; `null` under an un-named key stays `null`, while
    // `null` under a secret-named key is omitted so `""`/`"secret"`/`null`
    // transitions never invert into fake deletions.
    if !value.is_boolean() && is_builtin_secret_key(key) {
        return true;
    }
    if let Some(s) = value.as_str()
        && has_secret_content(s)
    {
        return true;
    }
    false
}

/// Recursive walker over one row or nested value on `surface`.
///
/// `vendor_path` uses the same indexed spelling as `diff` / `[[quiet]]`
/// (`radio_table[wifi0].channel`) so user `surface[*].path` patterns match
/// character-for-character; `anon_path` uses `[]` for `Snapshot::withheld` so
/// device names, SSIDs, and MACs never enter the withheld-field summary.
fn scrub_value_in_place(
    surface: &str,
    value: &mut Value,
    vendor_prefix: &str,
    anon_prefix: &str,
    extra_omit: &[String],
    withheld: &mut BTreeSet<String>,
) {
    match value {
        Value::Object(map) => {
            let keys: Vec<String> = map.keys().cloned().collect();
            for key in keys {
                let vendor_path = if vendor_prefix.is_empty() {
                    key.clone()
                } else {
                    format!("{vendor_prefix}.{key}")
                };
                let anon_path = if anon_prefix.is_empty() {
                    key.clone()
                } else {
                    format!("{anon_prefix}.{key}")
                };
                let omit = map.get(&key).is_some_and(|child| {
                    should_omit_entry(surface, &key, child, &vendor_path, extra_omit)
                });
                if omit {
                    map.remove(&key);
                    withheld.insert(sanitize_withheld_path(&anon_path));
                } else if let Some(child) = map.get_mut(&key) {
                    // Even on protected identity keys (`name`, `id`), never let
                    // recognizable Layer-3 secret material (PEM private key,
                    // URL userinfo, JWT) persist in cleartext.
                    if let Some(s) = child.as_str()
                        && has_secret_content(s)
                    {
                        *child = Value::String("<redacted: secret content>".to_string());
                        withheld.insert(sanitize_withheld_path(&anon_path));
                    } else {
                        scrub_value_in_place(
                            surface,
                            child,
                            &vendor_path,
                            &anon_path,
                            extra_omit,
                            withheld,
                        );
                    }
                }
            }
        }
        Value::Array(items) => {
            let anon_item = if anon_prefix.is_empty() {
                "[]".to_string()
            } else {
                format!("{anon_prefix}[]")
            };
            for (idx, item) in items.iter_mut().enumerate() {
                let row_id = crate::log::nested_row_key(item);
                let vendor_item = match (&row_id, vendor_prefix.is_empty()) {
                    (_, true) => String::new(),
                    (Some(id), false) => format!("{vendor_prefix}[{id}]"),
                    (None, false) => format!("{vendor_prefix}[{idx}]"),
                };
                if let Some(s) = item.as_str()
                    && has_secret_content(s)
                {
                    *item = Value::Null;
                    withheld.insert(sanitize_withheld_path(&anon_item));
                    continue;
                }
                scrub_value_in_place(
                    surface,
                    item,
                    &vendor_item,
                    &anon_item,
                    extra_omit,
                    withheld,
                );
            }
        }
        _ => {}
    }
}

/// Scrub all snapshot endpoint responses in place before hashing or writing to
/// disk, returning deduplicated per-surface withheld field paths.
pub fn scrub_snapshot_responses(
    responses: &mut Map<String, Value>,
    ruleset: &Ruleset,
) -> BTreeMap<String, Vec<String>> {
    let mut out: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let extra = &ruleset.capture.scrub;

    for (surface, body) in responses.iter_mut() {
        let mut withheld = BTreeSet::new();
        match body {
            Value::Object(env) => {
                // Scrub every envelope sibling recursively (`meta` preserving
                // `meta.rc`, `data` rows/scalars, and any unexpected vendor
                // top-level sibling keys outside `uniscope_projection`).
                let env_keys: Vec<String> = env.keys().cloned().collect();
                for ek in env_keys {
                    if ek == "uniscope_projection" && surface == "get_setting" {
                        continue;
                    }
                    if ek == "data" {
                        if let Some(data) = env.get_mut("data") {
                            match data {
                                Value::Array(rows) => {
                                    for row in rows.iter_mut() {
                                        if let Some(s) = row.as_str()
                                            && has_secret_content(s)
                                        {
                                            *row = Value::Null;
                                            withheld.insert("data[]".to_string());
                                        } else {
                                            scrub_value_in_place(
                                                surface,
                                                row,
                                                "",
                                                "",
                                                extra,
                                                &mut withheld,
                                            );
                                        }
                                    }
                                }
                                Value::String(s) if has_secret_content(s) => {
                                    *data = Value::Null;
                                    withheld.insert("data".to_string());
                                }
                                other => {
                                    scrub_value_in_place(
                                        surface,
                                        other,
                                        "data",
                                        "data",
                                        extra,
                                        &mut withheld,
                                    );
                                }
                            }
                        }
                        continue;
                    }
                    if ek == "meta" {
                        if let Some(meta_val) = env.get_mut("meta") {
                            scrub_value_in_place(
                                surface,
                                meta_val,
                                "meta",
                                "meta",
                                extra,
                                &mut withheld,
                            );
                        }
                        continue;
                    }
                    if env
                        .get(&ek)
                        .is_some_and(|v| should_omit_entry(surface, &ek, v, &ek, extra))
                    {
                        env.remove(&ek);
                        withheld.insert(sanitize_withheld_path(&ek));
                    } else if let Some(child) = env.get_mut(&ek) {
                        scrub_value_in_place(surface, child, &ek, &ek, extra, &mut withheld);
                    }
                }
            }
            Value::Array(rows) => {
                for row in rows.iter_mut() {
                    if let Some(s) = row.as_str()
                        && has_secret_content(s)
                    {
                        *row = Value::Null;
                        withheld.insert("[]".to_string());
                    } else {
                        scrub_value_in_place(surface, row, "", "", extra, &mut withheld);
                    }
                }
            }
            _ => {}
        }
        if !withheld.is_empty() {
            out.insert(surface.clone(), withheld.into_iter().collect());
        }
    }

    out
}

/// Apply the active `[capture]` scrub policy idempotently to a surface's projected row
/// value inside `log::config_projection`.
///
/// On up-to-date snapshots this is a no-op; across a minor-version scrub bump
/// or a new `[capture].scrub` entry in `config.toml`, it hides newly matched
/// fields from `diff`, `history`, and `predict` immediately even before the
/// operator runs `uniscope migrate`.
pub fn scrub_projected_surface(surface: &str, projected: &mut Value, ruleset: &Ruleset) {
    let mut unused = BTreeSet::new();
    match projected {
        Value::Array(rows) => {
            for row in rows.iter_mut() {
                scrub_value_in_place(surface, row, "", "", &ruleset.capture.scrub, &mut unused);
            }
        }
        other => {
            scrub_value_in_place(surface, other, "", "", &ruleset.capture.scrub, &mut unused);
        }
    }
}

/// Convert an indexed vendor path (`private_preshared_keys[0].password`) to its
/// bracket-anonymized form (`private_preshared_keys[].password`) for matching
/// against `Snapshot::withheld`.
fn anonymize_brackets(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    let mut in_bracket = false;
    for ch in path.chars() {
        match ch {
            '[' if !in_bracket => {
                in_bracket = true;
                out.push('[');
            }
            ']' if in_bracket => {
                in_bracket = false;
                out.push(']');
            }
            _ if in_bracket => {}
            _ => out.push(ch),
        }
    }
    out
}

/// True when `(surface, path)` was withheld in `snapshot_withheld` or is
/// matched by the active `[capture]` scrub policy.
pub fn is_path_withheld(
    surface: &str,
    path: &str,
    snapshot_withheld: &BTreeMap<String, Vec<String>>,
    ruleset: &Ruleset,
) -> bool {
    let anon = anonymize_brackets(path);
    if let Some(list) = snapshot_withheld.get(surface)
        && list.iter().any(|w| {
            w == path
                || w == &anon
                || anon.starts_with(&format!("{w}."))
                || anon.starts_with(&format!("{w}["))
        })
    {
        return true;
    }
    is_vendor_path_scrubbed(surface, path, ruleset)
}

/// True when a vendor path (`radio_table[wifi0].channel` or `x_passphrase`) on
/// `surface` matches `ruleset.capture.scrub` or a built-in secret key name.
///
/// Note: boolean capability flags (`x_aes_gcm`, `passphrase_autogenerated`)
/// carry secret-like prefixes while remaining un-scrubbed by value type; callers
/// with access to `Snapshot::withheld` should prefer [`is_path_withheld_in_snapshot`].
pub fn is_vendor_path_scrubbed(surface: &str, path: &str, ruleset: &Ruleset) -> bool {
    let segments: Vec<&str> = path.split('.').collect();
    let mut prefix = String::new();
    for (idx, seg) in segments.iter().enumerate() {
        let is_last = idx + 1 == segments.len();
        if !prefix.is_empty() {
            prefix.push('.');
        }
        let field = seg.split('[').next().unwrap_or(seg);
        let field_prefix = if idx == 0 {
            field.to_string()
        } else {
            let parent = &prefix[..prefix.len() - 1];
            format!("{parent}.{field}")
        };
        prefix.push_str(seg);

        if field.is_empty() || PROTECTED_KEYS.contains(&field) {
            continue;
        }
        // Check both the array-parent path (`radio_table`) and indexed element
        // path (`radio_table[wifi0]`) so `<surface>[*].radio_table` matches children.
        if matches_user_omit(surface, field, &field_prefix, &ruleset.capture.scrub)
            || matches_user_omit(surface, field, &prefix, &ruleset.capture.scrub)
        {
            return true;
        }
        // `STRUCTURED_SECRET_ROW_LISTS` (`private_preshared_keys`, `sae_psk`)
        // are exempted only as non-leaf row containers, never as scalar leaves.
        if (is_last || !STRUCTURED_SECRET_ROW_LISTS.contains(&field))
            && is_builtin_secret_key(field)
        {
            return true;
        }
    }
    false
}

/// True when `(surface, path)` was actually recorded in `snapshot_withheld` or
/// matches an explicit user `[capture].scrub` rule (without guessing value types
/// of retained booleans like `x_aes_gcm`).
pub fn is_path_withheld_in_snapshot(
    surface: &str,
    path: &str,
    snapshot_withheld: &BTreeMap<String, Vec<String>>,
    ruleset: &Ruleset,
) -> bool {
    let anon = anonymize_brackets(path);
    if let Some(list) = snapshot_withheld.get(surface)
        && list.iter().any(|w| {
            w == path
                || w == &anon
                || anon.starts_with(&format!("{w}."))
                || anon.starts_with(&format!("{w}["))
        })
    {
        return true;
    }
    // Also check explicit `[capture].scrub` rules (in case the snapshot predates
    // a Tier-2 `[capture].scrub` config edit).
    let segments: Vec<&str> = path.split('.').collect();
    let mut prefix = String::new();
    for (idx, seg) in segments.iter().enumerate() {
        if !prefix.is_empty() {
            prefix.push('.');
        }
        let field = seg.split('[').next().unwrap_or(seg);
        let field_prefix = if idx == 0 {
            field.to_string()
        } else {
            let parent = &prefix[..prefix.len() - 1];
            format!("{parent}.{field}")
        };
        prefix.push_str(seg);
        if field.is_empty() || PROTECTED_KEYS.contains(&field) {
            continue;
        }
        if matches_user_omit(surface, field, &field_prefix, &ruleset.capture.scrub)
            || matches_user_omit(surface, field, &prefix, &ruleset.capture.scrub)
        {
            return true;
        }
    }
    false
}

/// Check whether an `updates[]` value (`old_value` or `new_value`) at
/// `prop_path` on `target_surfaces` would be modified or omitted by the
/// snapshot scrubber.
fn update_side_would_scrub(
    target_surfaces: &[&str],
    prop_path: &str,
    side: &Value,
    extra_omit: &[String],
) -> bool {
    let leaf = prop_path
        .rsplit('.')
        .next()
        .unwrap_or(prop_path)
        .split('[')
        .next()
        .unwrap_or(prop_path);
    for &surf in target_surfaces {
        if should_omit_entry(surf, leaf, side, prop_path, extra_omit) {
            return true;
        }
        let mut probe = side.clone();
        let mut withheld = BTreeSet::new();
        scrub_value_in_place(
            surf,
            &mut probe,
            prop_path,
            prop_path,
            extra_omit,
            &mut withheld,
        );
        if !withheld.is_empty() {
            return true;
        }
    }
    false
}

/// Does an event field match either `"events[*].<path>"` or `"<event_surface>[*].<path>"`?
fn should_omit_event_entry(
    event_surface: &str,
    key: &str,
    value: &Value,
    vendor_rel_path: &str,
    extra_omit: &[String],
) -> bool {
    should_omit_entry("events", key, value, vendor_rel_path, extra_omit)
        || (event_surface != "events"
            && should_omit_entry(event_surface, key, value, vendor_rel_path, extra_omit))
}

fn scrub_event_subtree(
    event_surface: &str,
    value: &mut Value,
    prefix: &str,
    extra_omit: &[String],
    withheld: &mut BTreeSet<String>,
) {
    scrub_value_in_place("events", value, prefix, prefix, extra_omit, withheld);
    if event_surface != "events" {
        scrub_value_in_place(event_surface, value, prefix, prefix, extra_omit, withheld);
    }
}

/// Scrub one event `record` on `event_surface` (`system_log_all`,
/// `system_log_admin_activity`, `system_log_device_alert`, or
/// `system_log_client_connection`) in place, returning the number of withheld items.
///
/// Preserves 100% of event structure and RF telemetry (`parameters`, `meta`,
/// `admin`, `key`, `timestamp`, `id`). On `updates[]`, keeps `property_path`
/// and omits `old_value` / `new_value` (marking `"uniscope_value_withheld": true`)
/// ONLY when `property_path` or its values match the scrubber.
pub fn scrub_event_record_for_surface(
    event_surface: &str,
    record: &mut Value,
    ruleset: &Ruleset,
) -> usize {
    let Some(map) = record.as_object_mut() else {
        return 0;
    };
    let mut withheld_count = 0usize;
    let extra = &ruleset.capture.scrub;
    let canonical_event_surface = if event_surface == "all" {
        "system_log_all"
    } else if event_surface.starts_with("client_connection_") {
        "system_log_client_connection"
    } else {
        event_surface
    };

    // Infer target config surface from `meta.collection` when present so
    // surface-scoped `[capture].scrub` patterns apply strictly to their own
    // collection rather than suppressing unrelated same-named updates.
    let inferred_surface = match map
        .get("meta")
        .and_then(|m| m.get("collection"))
        .and_then(Value::as_str)
    {
        Some("wlanconf") => Some("rest_wlanconf"),
        Some("networkconf") => Some("rest_networkconf"),
        Some("device") => Some("stat_device"),
        Some("setting") => Some("get_setting"),
        _ => None,
    };
    let fallback_surfaces: &[&str] = &[
        "rest_wlanconf",
        "rest_networkconf",
        "stat_device",
        "get_setting",
    ];
    let single_surface: [&str; 1];
    let target_surfaces: &[&str] = match inferred_surface {
        Some(s) => {
            single_surface = [s];
            &single_surface
        }
        None => fallback_surfaces,
    };

    // 1. Scrub `updates[]` values selectively while keeping `property_path`.
    let mut sub_withheld = BTreeSet::new();
    if let Some(Value::Array(updates)) = map.get_mut("updates") {
        let orig_len = updates.len();
        updates.retain_mut(|u| {
            let Some(u_obj) = u.as_object_mut() else {
                withheld_count += 1;
                return false;
            };
            let Some(prop_path) = u_obj
                .get("property_path")
                .and_then(Value::as_str)
                .map(str::to_string)
            else {
                withheld_count += 1;
                return false;
            };
            if has_secret_content(&prop_path) {
                withheld_count += 1;
                return false;
            }
            // If BOTH present value sides are booleans (`x_aes_gcm: false -> true`)
            // and no explicit `[capture].scrub` matched, keep boolean state intact.
            let has_non_bool_side = ["old_value", "new_value"].iter().any(|k| {
                u_obj
                    .get(*k)
                    .is_some_and(|v| !v.is_boolean() && !v.is_null())
            }) || (!u_obj.contains_key("old_value")
                && !u_obj.contains_key("new_value"));
            let empty_withheld = BTreeMap::new();
            let explicit_omit_hit =
                is_path_withheld_in_snapshot("events", &prop_path, &empty_withheld, ruleset)
                    || is_path_withheld_in_snapshot(
                        canonical_event_surface,
                        &prop_path,
                        &empty_withheld,
                        ruleset,
                    )
                    || target_surfaces.iter().any(|s| {
                        is_path_withheld_in_snapshot(s, &prop_path, &empty_withheld, ruleset)
                    });
            let builtin_path_hit = has_non_bool_side
                && (is_vendor_path_scrubbed("events", &prop_path, ruleset)
                    || is_vendor_path_scrubbed(canonical_event_surface, &prop_path, ruleset)
                    || target_surfaces
                        .iter()
                        .any(|s| is_vendor_path_scrubbed(s, &prop_path, ruleset)));
            let val_hit = u_obj
                .get("old_value")
                .is_some_and(|v| update_side_would_scrub(target_surfaces, &prop_path, v, extra))
                || u_obj.get("new_value").is_some_and(|v| {
                    update_side_would_scrub(target_surfaces, &prop_path, v, extra)
                });

            if explicit_omit_hit || builtin_path_hit || val_hit {
                let removed_old = u_obj.remove("old_value").is_some();
                let removed_new = u_obj.remove("new_value").is_some();
                if removed_old
                    || removed_new
                    || u_obj.get("uniscope_value_withheld") != Some(&Value::Bool(true))
                {
                    u_obj.insert("uniscope_value_withheld".to_string(), Value::Bool(true));
                    if removed_old || removed_new {
                        withheld_count += 1;
                    }
                }
            }
            // Scrub any unexpected sibling keys on the update object itself —
            // both outer key and recursively inside nested sibling objects
            // (e.g. `updates[].details.password`).
            let u_keys: Vec<String> = u_obj.keys().cloned().collect();
            for uk in u_keys {
                if matches!(
                    uk.as_str(),
                    "property_path" | "old_value" | "new_value" | "uniscope_value_withheld"
                ) {
                    continue;
                }
                if uk == "type" {
                    // Only keep a clean scalar `type` (e.g. `"UPDATE"`); omit
                    // unexpected object/array payloads or secret-shaped strings.
                    let clean_scalar = match u_obj.get("type") {
                        Some(Value::String(s)) => !has_secret_content(s),
                        Some(Value::Bool(_) | Value::Number(_) | Value::Null) => true,
                        _ => false,
                    };
                    if clean_scalar {
                        continue;
                    }
                    u_obj.remove("type");
                    withheld_count += 1;
                    continue;
                }
                let u_rel = format!("updates[].{uk}");
                if u_obj.get(&uk).is_some_and(|v| {
                    should_omit_event_entry(canonical_event_surface, &uk, v, &u_rel, extra)
                }) {
                    u_obj.remove(&uk);
                    withheld_count += 1;
                } else if let Some(child) = u_obj.get_mut(&uk) {
                    if let Some(s) = child.as_str()
                        && has_secret_content(s)
                    {
                        u_obj.remove(&uk);
                        withheld_count += 1;
                    } else if child.is_object() || child.is_array() {
                        scrub_event_subtree(
                            canonical_event_surface,
                            child,
                            &u_rel,
                            extra,
                            &mut sub_withheld,
                        );
                    }
                }
            }
            true
        });
        if updates.len() != orig_len {
            map.insert("uniscope_updates_withheld".to_string(), Value::Bool(true));
        }
    } else if map.get("updates").is_some_and(|v| !v.is_null()) {
        // Non-array, non-null `updates` payload (`null` carries no content): withhold.
        map.remove("updates");
        map.insert("uniscope_updates_withheld".to_string(), Value::Bool(true));
        withheld_count += 1;
    }

    // 2. Scrub top-level and nested event fields (`parameters`, `meta`, `admin`,
    //    `message`, `message_raw`, etc.) while keeping structural keys intact.
    let keys: Vec<String> = map.keys().cloned().collect();
    for k in keys {
        if k == "updates" || k == "uniscope_updates_withheld" {
            continue;
        }
        if PROTECTED_KEYS.contains(&k.as_str()) {
            if let Some(child) = map.get_mut(&k) {
                if let Some(s) = child.as_str()
                    && has_secret_content(s)
                {
                    *child = Value::String("<redacted: secret content>".to_string());
                    withheld_count += 1;
                } else if child.is_object() || child.is_array() {
                    scrub_event_subtree(
                        canonical_event_surface,
                        child,
                        &k,
                        extra,
                        &mut sub_withheld,
                    );
                }
            }
            continue;
        }
        let omit = map
            .get(&k)
            .is_some_and(|v| should_omit_event_entry(canonical_event_surface, &k, v, &k, extra));
        if omit {
            map.remove(&k);
            withheld_count += 1;
        } else if let Some(child) = map.get_mut(&k) {
            scrub_event_subtree(canonical_event_surface, child, &k, extra, &mut sub_withheld);
        }
    }
    withheld_count += sub_withheld.len();
    withheld_count
}

/// Scrub one event `record` under the generic `"events"` surface.
pub fn scrub_event_record(record: &mut Value, ruleset: &Ruleset) -> usize {
    scrub_event_record_for_surface("events", record, ruleset)
}

/// Scrub free-text diagnostic strings (e.g. `collector_runs.jsonl` `error`)
/// if they contain Layer-3 secret shapes.
pub fn scrub_free_text(text: &str) -> Option<String> {
    has_secret_content(text).then(|| "<redacted: secret material in diagnostic>".to_string())
}

/// Scan a config projection (`surface -> [rows]`) for remaining string leaves
/// that trip `[output]`'s `opaque_min_len` backstop — used by `uniscope doctor`
/// as an independent canary for un-named opaque vendor tokens.
pub fn find_opaque_canary_hits(projection: &Value, ruleset: &Ruleset) -> Vec<(String, String)> {
    let mut hits = BTreeSet::new();
    let Some(surfaces) = projection.as_object() else {
        return Vec::new();
    };
    let floor = ruleset.output.opaque_floor();

    fn walk(
        surface: &str,
        v: &Value,
        prefix: &str,
        floor: usize,
        out: &mut BTreeSet<(String, String)>,
    ) {
        match v {
            Value::Object(map) => {
                for (k, child) in map {
                    if PROTECTED_KEYS.contains(&k.as_str()) {
                        continue;
                    }
                    let path = if prefix.is_empty() {
                        k.clone()
                    } else {
                        format!("{prefix}.{k}")
                    };
                    walk(surface, child, &path, floor, out);
                }
            }
            Value::Array(rows) => {
                let item_prefix = if prefix.is_empty() {
                    "[]".to_string()
                } else {
                    format!("{prefix}[]")
                };
                for row in rows {
                    walk(surface, row, &item_prefix, floor, out);
                }
            }
            Value::String(s) => {
                if crate::ruleset::is_opaque_secret_str(s, floor) {
                    out.insert((surface.to_string(), sanitize_withheld_path(prefix)));
                }
            }
            _ => {}
        }
    }

    for (surface, rows) in surfaces {
        if let Some(arr) = rows.as_array() {
            for row in arr {
                walk(surface, row, "", floor, &mut hits);
            }
        }
    }
    hits.into_iter().collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn builtin_key_classifier_catches_unifi_secrets_and_spares_metadata_with_controls() {
        // Rule 2a positive controls: real UniFi secrets across legacy, v2, and ace.jar.
        for secret_key in [
            "x_passphrase",
            "x_iapp_key",
            "x_wep",
            "x_authkey",
            "x_auth_key",
            "x_inform_authkey",
            "x_vwirekey",
            "x_adopt_password",
            "x_adopt_username",
            "x_ssh_password",
            "x_ssh_sha512passwd",
            "x_wan_password",
            "x_wireguard_private_key",
            "x_ipsec_pre_shared_key",
            "x_openvpn_password",
            "x_openvpn_shared_secret_key",
            "x_baresip_password",
            "syslog_key",
            "guest_token",
            "accessToken",
            "apiKey",
            "RADIUS-Secret",
            "wireguard_client_preshared_key",
            "openvpn_configuration",
            "wireguard_client_configuration_file",
            "lte_sim_pin",
            "lte_password",
            "snmp_community",
            "community",
            "password",
            "psk",
        ] {
            assert!(
                is_builtin_secret_key(secret_key),
                "positive control missed secret key: {secret_key}"
            );
        }

        // Rule 2a negative controls: non-secret UniFi keys and structural discriminators.
        for benign_key in [
            "key",
            "row_key",
            "dropped_keys",
            "change_key",
            "wireguard_public_key",
            "wireguard_client_peer_public_key",
            "ipsec_key_exchange",
            "group_rekey",
            "credential_caps",
            "credential_required",
            "x_ssh_hostkey_fingerprint",
            "speedtest_ping",
            "status_ping",
            "channel",
            "ht",
            "tx_power_mode",
            "x",
            "y",
        ] {
            assert!(
                !is_builtin_secret_key(benign_key),
                "negative control falsely flagged benign key: {benign_key}"
            );
        }
    }

    #[test]
    fn content_backstop_catches_pem_wireguard_openvpn_url_auth_and_jwt_with_controls() {
        // Split synthetic test tokens across `concat!` literals so static repo
        // secret scanners do not trip on test fixtures while runtime checks
        // exercise the exact byte sequences.
        let pem = concat!(
            "-----BEGIN OPENSSH ",
            "PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjE=\n-----END OPENSSH ",
            "PRIVATE KEY-----"
        );
        // Base64 of a PEM private-key header + body prefix.
        let b64_pem = concat!("LS0tLS1CRUdJTiBQ", "UklWQVRFIEtFWS0tLS0tCk1JSUI=");
        let wg_conf = concat!(
            "[Interface]\nAddress = 10.0.0.2/32\nPrivate",
            "Key = ",
            "cGFzc3dvcmRwYXNzd29yZHBhc3N3",
            "b3JkcGFzc3dvcmQ=\n"
        );
        let ovpn = "client\n<ca>\ncert\n</ca>\n<key>\nsecret-key-body\n</key>\n";
        let url_auth = concat!("rtsp://admin:", "testpass@192.0.2.50:554/s0");
        let upper_url_auth = concat!("HTTPS://admin:", "testpass@192.0.2.50/api");
        let jwt = concat!(
            "eyJhbGciOiJIUzI1NiJ9",
            ".eyJzdWIiOiJ1c2VyIn0",
            ".c2lnbmF0dXJlMTIz"
        );

        for pos in [pem, b64_pem, wg_conf, ovpn, url_auth, upper_url_auth, jwt] {
            assert!(has_secret_content(pos), "missed secret content: {pos}");
        }

        // Negative controls: public certs, ordinary URLs, hostnames, emails, versions.
        let cert = "-----BEGIN CERTIFICATE-----\nMIIB...\n-----END CERTIFICATE-----";
        for neg in [
            cert,
            "https://ping.ui.com/check",
            "user@example.com",
            "UDRULT.ipq5322.v6.0.19.7ffc2e2",
            "SHA256:abcdef0123456789abcdef0123456789abcdef01234",
            "auto",
        ] {
            assert!(
                !has_secret_content(neg),
                "falsely flagged benign text: {neg}"
            );
        }
    }

    #[test]
    fn omit_pattern_validator_guards_structural_identity_and_surface_typos() {
        assert!(
            validate_omit_patterns(&[
                "*radius*".to_string(),
                "stat_health[*].isp_name".to_string(),
                "stat_device[*].snmp_*".to_string(),
            ])
            .is_ok()
        );

        for bad in [
            "",
            " *radius* ",
            "bad\nline",
            "[unclosed",
            "*id*",
            "mac",
            "key",
            "stat_device.snmp_contact",
            "stat_devce[*].snmp_contact",
            "stat_device[*].mac",
            "stat_device[*].port_table[*].port_idx",
            "events[*].key",
        ] {
            assert!(
                validate_omit_patterns(&[bad.to_string()]).is_err(),
                "expected {bad:?} to be rejected"
            );
        }
    }

    #[test]
    fn snapshot_and_event_scrubbing_preserve_rf_telemetry_and_ppsk_structure() {
        let rs = Ruleset::parse_overlay_str(
            "[capture]\nscrub = [\"stat_health[*].isp_name\"]\n",
            "test.toml",
        )
        .unwrap();

        let mut responses = Map::new();
        responses.insert(
            "rest_wlanconf".to_string(),
            json!({
                "meta": {"rc": "ok", "accessToken": "LEAK-META"},
                "data": [{
                    "_id": "w1",
                    "name": "corp",
                    "x_passphrase": "LEAK-PSK",
                    "passphrase_autogenerated": false,
                    "group_rekey": 3600,
                    "private_preshared_keys_enabled": true,
                    "private_preshared_keys": [
                        {"networkconf_id": "net-iot", "password": "LEAK-PPSK"}
                    ],
                    "sae_psk": [
                        {"id": "iot", "mac": "02:00:00:00:00:01", "vlan": 20, "psk": "LEAK-SAE"}
                    ]
                }]
            }),
        );
        responses.insert(
            "stat_health".to_string(),
            json!({"data": [{"subsystem": "wan", "status": "ok", "isp_name": "LEAK-ISP"}]}),
        );
        responses.insert(
            "get_setting".to_string(),
            json!({
                "uniscope_projection": {"invariant": "I21", "allowlist": ["radio_ai"], "dropped_keys": ["mgmt"], "source_rows": 2},
                "data": [{"key": "radio_ai", "enabled": false, "x_future_secret": "LEAK-RADIO"}]
            }),
        );

        let withheld = scrub_snapshot_responses(&mut responses, &rs);
        let serialized = serde_json::to_string(&responses).unwrap();
        assert!(
            !serialized.contains("LEAK-"),
            "secret survived: {serialized}"
        );
        assert_eq!(
            responses["rest_wlanconf"]["data"][0]["private_preshared_keys"],
            json!([{"networkconf_id": "net-iot"}])
        );
        assert_eq!(
            responses["rest_wlanconf"]["data"][0]["sae_psk"],
            json!([{"id": "iot", "mac": "02:00:00:00:00:01", "vlan": 20}])
        );
        assert_eq!(responses["get_setting"]["data"][0]["key"], "radio_ai");
        assert_eq!(
            responses["get_setting"]["uniscope_projection"]["dropped_keys"],
            json!(["mgmt"])
        );
        assert_eq!(
            withheld["rest_wlanconf"],
            vec![
                "meta.accessToken",
                "private_preshared_keys[].password",
                "sae_psk[].psk",
                "x_passphrase",
            ]
        );
        assert_eq!(withheld["stat_health"], vec!["isp_name"]);

        // Events: keep string "auto" channels, string "80" widths, and non-RF
        // settings verbatim; withhold only credential values while keeping property_path.
        let mut ev = json!({
            "id": "e1",
            "timestamp": 1000,
            "key": "MADE_CHANGES_ONE_SETTING_OBJECT",
            "meta": {"actor": "API", "collection": "wlanconf", "request_group_id": "g1"},
            "parameters": {"PREVIOUS_CHANNEL": {"name": "149"}, "WLAN": {"name": "corp"}},
            "updates": [
                {"property_path": "radio_table[wifi0].channel", "old_value": "auto", "new_value": 6},
                {"property_path": "radio_table[wifi1].ht", "old_value": 40, "new_value": "80"},
                {"property_path": "roaming_assistant_na_enabled", "old_value": false, "new_value": true},
                {"property_path": "x_passphrase", "old_value": "LEAK-OLD", "new_value": "LEAK-NEW", "type": "UPDATE"}
            ]
        });
        let count = scrub_event_record(&mut ev, &rs);
        assert_eq!(count, 1);
        let ev_str = serde_json::to_string(&ev).unwrap();
        assert!(!ev_str.contains("LEAK-"), "{ev_str}");
        assert_eq!(ev["parameters"]["PREVIOUS_CHANNEL"]["name"], "149");
        assert_eq!(ev["meta"]["request_group_id"], "g1");
        assert_eq!(ev["updates"][0]["old_value"], "auto");
        assert_eq!(ev["updates"][1]["new_value"], "80");
        assert_eq!(ev["updates"][2]["new_value"], true);
        assert_eq!(
            ev["updates"][3],
            json!({"property_path": "x_passphrase", "type": "UPDATE", "uniscope_value_withheld": true})
        );
    }
}
