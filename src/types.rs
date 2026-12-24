//! Shared vocabulary types. This module knows about nothing else.

use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

/// Wall-clock unix millis; `None` when the clock predates the epoch — rule 3:
/// never coalesce an unobtainable value into a plausible-looking number. The
/// ONE clock implementation; everything that stamps time goes through it.
pub fn now_unix_millis() -> Option<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .map(|d| d.as_millis() as u64)
}

// ---------------------------------------------------------------------------
// Units (I3): never a bare numeric in a public struct. Each newtype exists
// because conflating it with a neighbor produced (or would produce) a wrong
// verdict, not for ceremony.
// ---------------------------------------------------------------------------

/// Absolute signal power in dBm. RX signal runs negative in practice (−30
/// loud … −90 faint); the same type also carries TX power, which is positive
/// (+20…+26 dBm across the corpus radios) — the type encodes the UNIT, not
/// a sign convention.
///
/// `Dbm − Dbm = Db`: the sticky-client rule's core quantity is a DIFFERENCE
/// of two absolute levels, which is a ratio in dB, not a level in dBm.
/// Addition of two absolute levels is physically meaningless, so it does not
/// compile:
///
/// ```compile_fail
/// use uniscope::types::Dbm;
/// let _ = Dbm::new(-41.0) + Dbm::new(-75.0); // no Add impl, on purpose (I3)
/// ```
#[derive(Debug, Clone, Copy, PartialEq, PartialOrd, serde::Serialize, serde::Deserialize)]
pub struct Dbm(f64);

impl Dbm {
    pub fn new(v: f64) -> Self {
        Dbm(v)
    }
    pub fn value(&self) -> f64 {
        self.0
    }
}

impl std::ops::Sub for Dbm {
    type Output = Db;
    fn sub(self, rhs: Dbm) -> Db {
        Db(self.0 - rhs.0)
    }
}

/// A relative level (ratio). UniFi's `stat/sta` carries BOTH `signal` (dBm,
/// negative) and `rssi` (conventionally signal-above-noise, positive dB) —
/// typing the latter as `Dbm` silently inverts every threshold comparison
/// (I3, Measured in the sta fixture: signal −41 / rssi 55 on the same row).
#[derive(Debug, Clone, Copy, PartialEq, PartialOrd, serde::Serialize, serde::Deserialize)]
pub struct Db(f64);

impl Db {
    pub fn new(v: f64) -> Self {
        Db(v)
    }
    pub fn value(&self) -> f64 {
        self.0
    }
}

/// 0–100 scale as the vendor reports it. Deliberately NOT clamped: a value
/// outside `[0, 100]` is evidence about the vendor, and clamping evidence is the
/// same lie as defaulting it (rule 3 family).
#[derive(Debug, Clone, Copy, PartialEq, PartialOrd, serde::Serialize, serde::Deserialize)]
pub struct Percent(f64);

impl Percent {
    pub fn new(v: f64) -> Self {
        Percent(v)
    }
    pub fn value(&self) -> f64 {
        self.0
    }
}

/// Link/PHY rate. The vendor wire unit is kbps (Measured: fixture tx rates
/// run 5500…1080900); the constructor names the conversion so a bare kbps
/// value cannot masquerade as Mbps.
#[derive(Debug, Clone, Copy, PartialEq, PartialOrd, serde::Serialize, serde::Deserialize)]
pub struct Mbps(f64);

impl Mbps {
    pub fn from_kbps(kbps: f64) -> Self {
        Mbps(kbps / 1000.0)
    }
    pub fn value(&self) -> f64 {
        self.0
    }
}

/// Epoch SECONDS, distinct from the millisecond timestamps used everywhere
/// else in this codebase. `stat/sta.assoc_time` is seconds (Measured:
/// 1787412478 ≈ 2026, ten digits); parsing epoch milliseconds as seconds is
/// an error class this project guards against, so the unit is a type.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
pub struct UnixSeconds(pub u64);

/// Measurement window (I4). Every non-instantaneous metric declares how it
/// was averaged — and "unknown" is legal, honest, and load-bearing: the
/// `radio_table_stats` trailing averages have an UNDOCUMENTED window and can
/// never be the sole basis for a verdict. Additional window shapes (e.g.
/// rectangular or non-rectangular decay) arrive only when a real surface
/// exhibits and constructs them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Window {
    Instant { at_ms: u64 },
    Unknown,
}

/// A site's controller-internal name (for example `"default"`), as resolved
/// from the controller's own site list.
///
/// The name is interpolated into request paths and used as a directory name
/// under the data root, and it arrives from the controller, so the type admits
/// only names that are safe in both places: 1–64 characters from
/// `[A-Za-z0-9._-]`, beginning and ending with a letter or digit, and not a
/// Windows device name (`CON`, `NUL`, `COM1`, …, with or without an
/// extension). That excludes path separators, `..`, URL query and fragment
/// delimiters, percent-escapes, whitespace, control characters, and names
/// that Windows would resolve to something other than a directory. UniFi's own internal names are `default` or a short
/// lowercase alphanumeric string (Sourced: observed on live controllers and in
/// community clients); a controller that returns anything else is refused
/// rather than trusted.
///
/// I12: no deployment identifier is ever a literal in a request path. The
/// constructor name makes provenance visible at the call site; `collect` (the
/// only network verb) owns the one legitimate resolution path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Site(String);

impl Site {
    /// Wrap a site name that was read back from the controller (I12), or that
    /// names an existing site directory in the local log.
    pub fn resolved(internal_name: impl Into<String>) -> Result<Self, String> {
        let name = internal_name.into();
        let edge_ok = |c: Option<char>| c.is_some_and(|c| c.is_ascii_alphanumeric());
        // Windows resolves these names to devices, whatever follows the dot.
        let stem = name
            .split('.')
            .next()
            .unwrap_or_default()
            .to_ascii_uppercase();
        let is_device_name = matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
            || (stem.len() == 4
                && (stem.starts_with("COM") || stem.starts_with("LPT"))
                && stem.ends_with(|c: char| c.is_ascii_digit()));
        let well_formed = (1..=64).contains(&name.len())
            && edge_ok(name.chars().next())
            && edge_ok(name.chars().last())
            && !is_device_name
            && name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'));
        if well_formed {
            Ok(Site(name))
        } else {
            // `{:?}` escapes control characters, so the refusal is safe to print.
            Err(format!(
                "invalid site name {name:?}: expected 1-64 characters from [A-Za-z0-9._-], beginning and ending with a letter or digit"
            ))
        }
    }

    /// The placeholder for the single fetch that happens BEFORE resolution
    /// exists: listing the controller's sites. Its value must never reach a
    /// request path — `SelfSites` is the one siteless endpoint, and
    /// `registry_contract::self_sites_path_is_siteless` proves the
    /// placeholder is inert. Any other use is a bug by definition.
    pub fn pre_resolution() -> Self {
        Site("(pre-resolution)".to_string())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Site {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A client MAC, normalized to lowercase colon-separated form.
///
/// Normalization exists because the same MAC arrives spelled differently
/// across endpoints and user input, and identity joins must not depend on
/// spelling. Validation is strict: anything that is not exactly six octets is
/// rejected rather than guessed at.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mac(String);

impl Mac {
    /// Parse `aa:bb:cc:dd:ee:ff`, `AA-BB-CC-DD-EE-FF`, or bare
    /// `aabbccddeeff` into canonical lowercase colon form.
    ///
    /// Exactly those three spellings: six two-digit groups with one separator
    /// used throughout, or twelve digits with none. Dropping separators
    /// wherever they fall would also accept `a:abbccddeeff` and
    /// `aa-bb:cc-dd:ee-ff`, which are typing mistakes, not addresses.
    pub fn parse(raw: &str) -> Result<Self, MacParseError> {
        let refused = || MacParseError {
            input: raw.to_string(),
        };
        let groups: Vec<&str> = if raw.contains(':') {
            raw.split(':').collect()
        } else if raw.contains('-') {
            raw.split('-').collect()
        } else if raw.len() == 12 && raw.is_ascii() {
            // ASCII is checked first: slicing by byte offset is only sound then.
            (0..6).map(|i| &raw[2 * i..2 * i + 2]).collect()
        } else {
            return Err(refused());
        };
        let is_octet = |g: &&str| g.len() == 2 && g.bytes().all(|b| b.is_ascii_hexdigit());
        if groups.len() != 6 || !groups.iter().all(is_octet) {
            return Err(refused());
        }
        Ok(Mac(groups.join(":").to_ascii_lowercase()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Mac {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MacParseError {
    pub input: String,
}

impl fmt::Display for MacParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "not a MAC address: {:?}", self.input)
    }
}

impl std::error::Error for MacParseError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn site_names_are_one_safe_path_and_url_segment() {
        for name in [
            "default",
            "abcd1234",
            "site-2",
            "a.b_c",
            "x",
            "console",
            "com",
            &"x".repeat(64),
        ] {
            assert!(Site::resolved(name).is_ok(), "refused {name:?}");
        }
        for name in [
            "",
            ".",
            "..",
            ".hidden",
            "a/b",
            "a\\b",
            "../x",
            "/abs",
            "x?y",
            "x#y",
            "x%2f",
            "a b",
            "a\u{0}b",
            "a\u{1b}[31m",
            "caf\u{e9}",
            "a\u{202e}b",
            "trailing.",
            "-flag",
            "under_",
            "CON",
            "nul",
            "Aux.log",
            "com1",
            "LPT9.x",
            &"x".repeat(65),
        ] {
            // The refusal quotes the name, so it must already be safe to
            // print: escaping it again changes nothing.
            let err = Site::resolved(name).unwrap_err();
            assert_eq!(
                crate::quiet::sanitize_terminal(&err),
                err,
                "refusal carries a raw control or bidi character"
            );
        }
    }

    #[test]
    fn mac_normalizes_case_and_separators() {
        for raw in ["AA:BB:CC:DD:EE:0A", "aa-bb-cc-dd-ee-0a", "AABBCCDDEE0A"] {
            assert_eq!(Mac::parse(raw).unwrap().as_str(), "aa:bb:cc:dd:ee:0a");
        }
    }

    #[test]
    fn mac_rejects_garbage() {
        for raw in [
            "",
            "aa:bb:cc:dd:ee",
            "aa:bb:cc:dd:ee:0a:ff",
            "not-a-mac",
            "9817gc6d490a",
            // Twelve hex digits, but not one of the three spellings.
            "a:abbccddeeff",
            "::aabbccddeeff::",
            "aa-bb:cc-dd:ee-ff",
            "aabb.ccdd.eeff",
            "aabbcc:ddeeff",
            "aa:bb:cc:dd:ee:f",
            " aa:bb:cc:dd:ee:ff",
            // Twelve bytes that are not twelve characters.
            "\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}",
            "aabbccddee\u{e9}",
            // ...with a character straddling a two-byte group boundary.
            "a\u{e9}bbccddeef",
        ] {
            assert!(Mac::parse(raw).is_err(), "accepted {raw:?}");
        }
    }
}
