//! The user-editable ruleset: what counts as configuration, which
//! values must never be printed, what to stay quiet about, and what the
//! operator knows that the controller cannot express.
//!
//! Why this is data and not code, stated once: no authoritative classification
//! of UniFi device fields exists, and none is coming. The vendor offers no
//! config-only device endpoint (`GET rest/device` → 404, measured) and no field
//! schema; unpoller models the device as one flat struct with settings and
//! readings interleaved and no distinction; the widely-used PHP client has no
//! field-level schema at all and instead ships one helper per intent
//! (`rename_ap`, `led_override`, …). So whatever classification we encode is
//! OUR OPINION, it will be wrong for somebody's firmware, and opinion that is
//! guaranteed to go stale belongs in a file the operator can edit — with strong
//! defaults shipped, which is where the tool's value actually lives.
//!
//! Determinism is preserved in the honest form: output is a pure function of
//! (log, ruleset). The ruleset's fingerprint AND its telemetry patterns travel
//! inside every snapshot's `drift_basis`, so an artifact still explains which
//! rules produced its drift hash years from now with no code available.

use std::collections::BTreeMap;
use std::path::Path;

use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};

/// The shipped default, embedded at build time so zero-config works. Kept as a
/// real file (`config/default.toml`) rather than a string literal so it is
/// reviewable, diffable, and copyable by users as a starting point.
pub const EMBEDDED_DEFAULT: &str = include_str!("../config/default.toml");

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    /// Every field of every row is configuration.
    All,
    /// Every field is configuration EXCEPT those matching `telemetry`.
    Exclude,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SurfaceRule {
    pub mode: Mode,
    /// Vendor field identifying a row, so rows join across snapshots by stable
    /// identity rather than array position.
    pub row_key: String,
    // CONFIG-DEFAULT-OK: user config, not a measurement — an unlisted telemetry
    // set is honestly empty, with no absent-vs-zero fact to destroy.
    #[serde(default)] // CONFIG-DEFAULT-OK
    pub telemetry: Vec<String>,
}

/// A mute. Ordered; last match wins. `quiet = false` on a later, narrower rule
/// un-mutes what a broader rule silenced — which is why there is no separate
/// "loud" section: loud is simply the default state.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuietRule {
    #[serde(rename = "match")]
    pub match_: String,
    #[serde(default = "yes")] // CONFIG-DEFAULT-OK: a [[quiet]] entry means quiet
    pub quiet: bool,
    #[serde(default)] // CONFIG-DEFAULT-OK: user config
    pub why: Option<String>,
    /// `YYYY-MM-DD`. Past this date the rule stops applying and changes are
    /// reported again — a mute that cannot rot into permanent blindness.
    /// Evaluated against the SNAPSHOT's own timestamp, never the wall
    /// clock, so a diff over old artifacts stays deterministic. Validated at
    /// load: an unparseable date is fatal, because the natural downstream
    /// reading of a bad date is "no expiry", which is exactly the rot this
    /// field exists to prevent.
    #[serde(default)] // CONFIG-DEFAULT-OK: user config
    pub expires: Option<String>,
}

/// Operator knowledge attached to a subject: the model of intent a
/// diagnosis needs.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContextRule {
    #[serde(rename = "match")]
    pub match_: String,
    /// Optional rule ID or `*` glob restricting this note/acceptance to
    /// matching `check` rule(s) (e.g. `"ap_health.uplink_speed_below_max"`),
    /// so accepting a known hardware ceiling on one rule does not silence
    /// unrelated faults on the same device.
    #[serde(default)] // CONFIG-DEFAULT-OK: user config
    pub rule: Option<String>,
    #[serde(default)] // CONFIG-DEFAULT-OK: user config
    pub text: Option<String>,
    /// Findings about this subject inform but never nag: severity is still
    /// shown, and excluded from the warn-or-above exit code.
    #[serde(default)] // CONFIG-DEFAULT-OK: user config
    pub accepted: bool,
}

/// Additional operator-declared capture scrubbing rules (`[capture]`).
///
/// Strictly additive over the built-in mandatory credential scrubber in
/// [`crate::scrub`]: user rules can scrub additional fields before local
/// storage (e.g. GeoIP/ISP metadata or a new vendor field), never weaken
/// built-in credential rules, and never strip structural identity/join keys.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaptureConfig {
    #[serde(default)] // CONFIG-DEFAULT-OK: user config
    pub scrub: Vec<String>,
}

/// Values that must never be printed in a report.
///
/// Exclude-mode classification means the whole device object is configuration
/// unless listed as telemetry — which newly admits secret-bearing vendor fields
/// (`syslog_key`, `guest_token`, the `x_*` family). An exhaustive redactor
/// over an unversioned vendor object is a standing leak the moment the
/// vendor adds a key (I21), so this is deliberately NOT just a list
/// of known names: `opaque_min_len` withholds any long opaque hex/base64 value
/// regardless of what the vendor calls it, which is the arm that survives a
/// field we have never seen.
///
/// The CHANGE is always still reported. Only the value is withheld.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutputRule {
    #[serde(default)] // CONFIG-DEFAULT-OK: user config
    pub redact: Vec<String>,
    /// Length floor for the name-independent backstop. Deliberately above
    /// Mongo-object-id length (24) so `_id`/`*_network_id` values — which the
    /// operator needs to SEE — stay visible. Measured against the live corpus:
    /// at 48 the backstop catches `syslog_key` (64 chars, all 7 devices) and
    /// nothing else.
    ///
    /// `Option` rather than a defaulted `usize` on purpose: an overlay that
    /// omits this key must NOT silently reset the floor to serde's default.
    /// Otherwise an `[output]` section containing only `redact` would replace
    /// the floor, losing coverage as a side effect of extending it. Absence
    /// propagating instead of defaulting is the rule I2 applies to
    /// measurements, and it matters for config too.
    #[serde(default)] // CONFIG-DEFAULT-OK: user config; absence must stay absent
    pub opaque_min_len: Option<usize>,
}

/// The shipped floor if no file names one. Not a serde default — see above.
pub const DEFAULT_OPAQUE_MIN_LEN: usize = 48;

impl OutputRule {
    pub fn opaque_floor(&self) -> usize {
        self.opaque_min_len.unwrap_or(DEFAULT_OPAQUE_MIN_LEN)
    }
}

fn yes() -> bool {
    true
}

/// Policy thresholds: numbers that decide whether something is BAD (I26).
///
/// Every field is an `Option` with a code-side fallback, so an overlay that
/// omits one cannot silently reset it (I26). Mechanism
/// constants (page sizes, clock-skew tolerances) are NOT here: no operator
/// disagreement exists about them and they assert nothing about the network.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Thresholds {
    #[serde(default)] // CONFIG-DEFAULT-OK: user config; absence must stay absent
    pub ap_retry_pct: Option<f64>,
    #[serde(default)] // CONFIG-DEFAULT-OK: user config; absence must stay absent
    pub client_signal_dbm: Option<f64>,
    #[serde(default)] // CONFIG-DEFAULT-OK: user config; absence must stay absent
    pub roaming_weak_signal_dbm: Option<f64>,
    #[serde(default)] // CONFIG-DEFAULT-OK: user config; absence must stay absent
    pub roaming_signal_delta_db: Option<f64>,
    #[serde(default)] // CONFIG-DEFAULT-OK: user config; absence must stay absent
    pub legacy_rate_kbps: Option<f64>,
    #[serde(default)] // CONFIG-DEFAULT-OK: user config; absence must stay absent
    pub legacy_rate_share: Option<f64>,
    #[serde(default)] // CONFIG-DEFAULT-OK: user config; absence must stay absent
    pub cpu_baseline_delta_pct: Option<f64>,
    #[serde(default)] // CONFIG-DEFAULT-OK: user config; absence must stay absent
    pub airtime_not_self_pct: Option<f64>,
    #[serde(default)] // CONFIG-DEFAULT-OK: user config; absence must stay absent
    pub band_power_delta_db: Option<f64>,
    #[serde(default)] // CONFIG-DEFAULT-OK: user config; absence must stay absent
    pub neighbor_cci_dbm: Option<f64>,
    #[serde(default)] // CONFIG-DEFAULT-OK: user config; absence must stay absent
    pub roam_ping_pong_count: Option<u64>,
    #[serde(default)] // CONFIG-DEFAULT-OK: user config; absence must stay absent
    pub client_tx_retry_pct: Option<f64>,
    #[serde(default)] // CONFIG-DEFAULT-OK: user config; absence must stay absent
    pub mesh_min_snr_db: Option<f64>,
    #[serde(default)] // CONFIG-DEFAULT-OK: user config; absence must stay absent
    pub device_temp_warn_c: Option<f64>,
    #[serde(default)] // CONFIG-DEFAULT-OK: user config; absence must stay absent
    pub wan_latency_ms: Option<f64>,
}

/// Fallbacks used when NO ruleset names a threshold at all — i.e. the
/// embedded default has been replaced wholesale. They deliberately DIFFER
/// from the values `config/default.toml` ships: a test asserting "an overlay
/// that omits a key does not reset it" proves nothing when the fallback and
/// the shipped value agree. 11 Mbps is the top of 802.11b, and 0.9 means
/// nine samples in ten.
const FALLBACK_LEGACY_RATE_KBPS: f64 = 11_000.0;
const FALLBACK_LEGACY_RATE_SHARE: f64 = 0.9;

/// The floor when no ruleset names one. Differs from the shipped value for the
/// reason above; -80 is well below every published figure, so a tool with no
/// ruleset at all names only the indisputable cases.
const FALLBACK_CLIENT_SIGNAL_DBM: f64 = -80.0;

/// Conservative no-ruleset fallbacks for the historical Roaming candidate.
/// Both differ from the shipped values and narrow rather than widen the list.
const FALLBACK_ROAMING_WEAK_SIGNAL_DBM: f64 = -85.0;
const FALLBACK_ROAMING_SIGNAL_DELTA_DB: f64 = 10.0;

/// 25.0 is the "red flag" end of published guidance — the most conservative
/// choice, so a tool running without any ruleset says less rather than more.
const FALLBACK_AP_RETRY_PCT: f64 = 25.0;

/// Conservative no-ruleset fallback for self-relative CPU elevation (percentage
/// points above the device's own baseline median). Differs from shipped 25.0 so
/// omit-does-not-reset tests cannot be vacuous.
const FALLBACK_CPU_BASELINE_DELTA_PCT: f64 = 35.0;

/// Conservative no-ruleset fallback for sustained non-self channel airtime (%).
/// Differs from shipped 40.0 so omit-does-not-reset tests cannot be vacuous.
const FALLBACK_AIRTIME_NOT_SELF_PCT: f64 = 60.0;

/// Conservative no-ruleset fallback for 5 GHz minus 2.4 GHz TX power delta (dB).
/// Differs from shipped 6.0 so omit-does-not-reset tests cannot be vacuous.
const FALLBACK_BAND_POWER_DELTA_DB: f64 = 3.0;

/// Conservative no-ruleset fallback for strong neighbor CCI signal floor (dBm).
/// Differs from shipped -72.0 so omit-does-not-reset tests cannot be vacuous.
const FALLBACK_NEIGHBOR_CCI_DBM: f64 = -65.0;

/// Conservative no-ruleset fallback for 1-hour roaming ping-pong alternation count.
/// Differs from shipped 4 so omit-does-not-reset tests cannot be vacuous.
const FALLBACK_ROAM_PING_PONG_COUNT: u64 = 6;

/// Conservative no-ruleset fallback for sustained per-client TX retry share (%).
/// Differs from shipped 20.0 so omit-does-not-reset tests cannot be vacuous.
const FALLBACK_CLIENT_TX_RETRY_PCT: f64 = 30.0;

/// Conservative no-ruleset fallback for wireless mesh backhaul minimum SNR (dB).
/// Differs from shipped 20.0 so omit-does-not-reset tests cannot be vacuous.
const FALLBACK_MESH_MIN_SNR_DB: f64 = 15.0;

/// Conservative no-ruleset fallback for device temperature warning ceiling (°C).
/// Differs from shipped 85.0 so omit-does-not-reset tests cannot be vacuous.
const FALLBACK_DEVICE_TEMP_WARN_C: f64 = 90.0;

/// Conservative no-ruleset fallback for WAN probe latency ceiling (ms).
/// Differs from shipped 50.0 so omit-does-not-reset tests cannot be vacuous.
const FALLBACK_WAN_LATENCY_MS: f64 = 100.0;

impl Thresholds {
    pub fn ap_retry_pct(&self) -> f64 {
        self.ap_retry_pct.unwrap_or(FALLBACK_AP_RETRY_PCT)
    }

    pub fn client_signal_dbm(&self) -> f64 {
        self.client_signal_dbm.unwrap_or(FALLBACK_CLIENT_SIGNAL_DBM)
    }

    pub fn roaming_weak_signal_dbm(&self) -> f64 {
        self.roaming_weak_signal_dbm
            .unwrap_or(FALLBACK_ROAMING_WEAK_SIGNAL_DBM)
    }

    pub fn roaming_signal_delta_db(&self) -> f64 {
        self.roaming_signal_delta_db
            .unwrap_or(FALLBACK_ROAMING_SIGNAL_DELTA_DB)
    }

    pub fn legacy_rate_kbps(&self) -> f64 {
        self.legacy_rate_kbps.unwrap_or(FALLBACK_LEGACY_RATE_KBPS)
    }

    pub fn legacy_rate_share(&self) -> f64 {
        self.legacy_rate_share.unwrap_or(FALLBACK_LEGACY_RATE_SHARE)
    }

    pub fn cpu_baseline_delta_pct(&self) -> f64 {
        self.cpu_baseline_delta_pct
            .unwrap_or(FALLBACK_CPU_BASELINE_DELTA_PCT)
    }

    pub fn airtime_not_self_pct(&self) -> f64 {
        self.airtime_not_self_pct
            .unwrap_or(FALLBACK_AIRTIME_NOT_SELF_PCT)
    }

    pub fn band_power_delta_db(&self) -> f64 {
        self.band_power_delta_db
            .unwrap_or(FALLBACK_BAND_POWER_DELTA_DB)
    }

    pub fn neighbor_cci_dbm(&self) -> f64 {
        self.neighbor_cci_dbm.unwrap_or(FALLBACK_NEIGHBOR_CCI_DBM)
    }

    pub fn roam_ping_pong_count(&self) -> u64 {
        self.roam_ping_pong_count
            .unwrap_or(FALLBACK_ROAM_PING_PONG_COUNT)
    }

    pub fn client_tx_retry_pct(&self) -> f64 {
        self.client_tx_retry_pct
            .unwrap_or(FALLBACK_CLIENT_TX_RETRY_PCT)
    }

    pub fn mesh_min_snr_db(&self) -> f64 {
        self.mesh_min_snr_db.unwrap_or(FALLBACK_MESH_MIN_SNR_DB)
    }

    pub fn device_temp_warn_c(&self) -> f64 {
        self.device_temp_warn_c
            .unwrap_or(FALLBACK_DEVICE_TEMP_WARN_C)
    }

    pub fn wan_latency_ms(&self) -> f64 {
        self.wan_latency_ms.unwrap_or(FALLBACK_WAN_LATENCY_MS)
    }

    fn named_values(&self) -> [(&'static str, f64); 15] {
        [
            ("ap_retry_pct", self.ap_retry_pct()),
            ("client_signal_dbm", self.client_signal_dbm()),
            ("roaming_weak_signal_dbm", self.roaming_weak_signal_dbm()),
            ("roaming_signal_delta_db", self.roaming_signal_delta_db()),
            ("legacy_rate_kbps", self.legacy_rate_kbps()),
            ("legacy_rate_share", self.legacy_rate_share()),
            ("cpu_baseline_delta_pct", self.cpu_baseline_delta_pct()),
            ("airtime_not_self_pct", self.airtime_not_self_pct()),
            ("band_power_delta_db", self.band_power_delta_db()),
            ("neighbor_cci_dbm", self.neighbor_cci_dbm()),
            ("roam_ping_pong_count", self.roam_ping_pong_count() as f64),
            ("client_tx_retry_pct", self.client_tx_retry_pct()),
            ("mesh_min_snr_db", self.mesh_min_snr_db()),
            ("device_temp_warn_c", self.device_temp_warn_c()),
            ("wan_latency_ms", self.wan_latency_ms()),
        ]
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct OverlaySurfaceRule {
    #[serde(default)] // CONFIG-DEFAULT-OK: overlay may omit mode to inherit default
    mode: Option<Mode>,
    #[serde(default)] // CONFIG-DEFAULT-OK: overlay may omit row_key to inherit default
    row_key: Option<String>,
    #[serde(default)] // CONFIG-DEFAULT-OK: None inherits, Some([]) clears
    telemetry: Option<Vec<String>>,
    #[serde(default)] // CONFIG-DEFAULT-OK: user config
    also_telemetry: Vec<String>,
    #[serde(default)] // CONFIG-DEFAULT-OK: user config
    also_config: Vec<String>,
}

/// `7d` / `36h` -> milliseconds. Days and hours only — snapshot cadence is
/// the resolution floor, so finer units would imply precision the log cannot
/// deliver.
pub fn parse_duration_ms(spec: &str) -> Option<u64> {
    // strip_suffix, not split_at: a multibyte final character (e.g. "7μ")
    // must be a clean None, never a byte-boundary panic.
    if let Some(num) = spec.strip_suffix('d') {
        return num
            .parse::<u64>()
            .ok()
            .and_then(|n| n.checked_mul(86_400_000));
    }
    if let Some(num) = spec.strip_suffix('h') {
        return num
            .parse::<u64>()
            .ok()
            .and_then(|n| n.checked_mul(3_600_000));
    }
    None
}

/// Shipped default snapshot retention horizon for `uniscope prune`.
pub const DEFAULT_RETENTION_SNAPSHOTS: &str = "365d";
/// Shipped default monthly event-archive retention horizon for `uniscope prune`.
pub const DEFAULT_RETENTION_EVENTS: &str = "365d";

/// Default local log retention horizons used by `uniscope prune` when
/// `--older-than` is omitted (I31).
///
/// `collect` never deletes data; retention runs only when the operator invokes
/// `uniscope prune --apply`. Intentionally excluded from
/// [`Ruleset::fingerprint`]: changing local retention policy never alters what
/// counts as configuration or what findings `check` emits.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RetentionConfig {
    #[serde(default)] // CONFIG-DEFAULT-OK: user config; absence inherits shipped default
    pub snapshots: Option<String>,
    #[serde(default)] // CONFIG-DEFAULT-OK: user config; absence inherits shipped default
    pub events: Option<String>,
}

impl RetentionConfig {
    pub fn snapshots_spec(&self) -> &str {
        self.snapshots
            .as_deref()
            .unwrap_or(DEFAULT_RETENTION_SNAPSHOTS)
    }

    pub fn events_spec(&self) -> &str {
        self.events.as_deref().unwrap_or(DEFAULT_RETENTION_EVENTS)
    }

    pub fn snapshots_ms(&self) -> u64 {
        parse_duration_ms(self.snapshots_spec())
            .expect("RetentionConfig::snapshots is validated at load")
    }

    pub fn events_ms(&self) -> u64 {
        parse_duration_ms(self.events_spec()).expect("RetentionConfig::events is validated at load")
    }
}

/// Optional `[controller]` defaults in a user's `config.toml` overlay.
///
/// Intentionally excluded from [`Ruleset::fingerprint`]: changing a controller
/// address or timeout must never move snapshot `drift_basis`. Secrets
/// (`api_key`) and plaintext HTTP (`allow_insecure_http`) are forbidden here
/// by `deny_unknown_fields`: API keys belong in `UNIFI_API_KEY` or the macOS
/// Keychain, and plaintext HTTP stays an explicit CLI flag.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ControllerConfig {
    pub url: Option<String>,
    pub platform: Option<String>,
    pub tls_insecure: Option<bool>,
    pub timeout_secs: Option<u64>,
    pub profile: Option<String>,
    pub site: Option<String>,
}

/// Wire shape of a user overlay config file. Differs from `FileShape` only in
/// allowing `[classify.<surface>]` to omit `mode`, `row_key`, and `telemetry`
/// when writing delta-only edits (`also_telemetry` / `also_config`), and to
/// distinguish omitted `telemetry` from an explicit `telemetry = []` reset.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct OverlayFileShape {
    #[serde(default)] // CONFIG-DEFAULT-OK: user config
    controller: Option<ControllerConfig>,
    #[serde(default)] // CONFIG-DEFAULT-OK: user config
    retention: Option<RetentionConfig>,
    #[serde(default)] // CONFIG-DEFAULT-OK: a file may omit whole sections
    classify: BTreeMap<String, OverlaySurfaceRule>,
    #[serde(default)] // CONFIG-DEFAULT-OK: user config
    quiet: Vec<QuietRule>,
    #[serde(default)] // CONFIG-DEFAULT-OK: user config
    context: Vec<ContextRule>,
    #[serde(default)] // CONFIG-DEFAULT-OK: user config
    capture: Option<CaptureConfig>,
    #[serde(default)] // CONFIG-DEFAULT-OK: user config
    output: Option<OutputRule>,
    #[serde(default)] // CONFIG-DEFAULT-OK: user config
    thresholds: Option<Thresholds>,
}

/// Wire shape of the embedded default config file. Both files enforce
/// `deny_unknown_fields` throughout: a typo'd key (`also_telemtry`) silently
/// ignored is precisely the tool lying about what it is watching.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileShape {
    #[serde(default)] // CONFIG-DEFAULT-OK: user config
    retention: Option<RetentionConfig>,
    #[serde(default)] // CONFIG-DEFAULT-OK: a file may omit whole sections
    classify: BTreeMap<String, SurfaceRule>,
    #[serde(default)] // CONFIG-DEFAULT-OK: user config
    quiet: Vec<QuietRule>,
    #[serde(default)] // CONFIG-DEFAULT-OK: user config
    context: Vec<ContextRule>,
    #[serde(default)] // CONFIG-DEFAULT-OK: user config
    capture: Option<CaptureConfig>,
    #[serde(default)] // CONFIG-DEFAULT-OK: user config
    output: Option<OutputRule>,
    #[serde(default)] // CONFIG-DEFAULT-OK: user config
    thresholds: Option<Thresholds>,
}

/// The effective ruleset: shipped defaults with a user overlay applied.
#[derive(Debug, Clone)]
pub struct Ruleset {
    pub controller: ControllerConfig,
    pub retention: RetentionConfig,
    pub classify: BTreeMap<String, SurfaceRule>,
    pub quiet: Vec<QuietRule>,
    pub context: Vec<ContextRule>,
    pub capture: CaptureConfig,
    pub output: OutputRule,
    pub thresholds: Thresholds,
    /// Where the overlay came from, for the artifact's own record.
    pub source: String,
    fingerprint: String,
    scrub_fingerprint: String,
}

#[derive(Debug)]
pub enum RulesetError {
    Parse { source: String, message: String },
    Io { path: String, message: String },
    Invalid { source: String, message: String },
}

impl std::fmt::Display for RulesetError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RulesetError::Parse { source, message } => write!(f, "ruleset {source}: {message}"),
            RulesetError::Io { path, message } => write!(f, "ruleset {path}: {message}"),
            RulesetError::Invalid { source, message } => {
                write!(f, "ruleset {source}: {message}")
            }
        }
    }
}

impl std::error::Error for RulesetError {}

impl Ruleset {
    /// The shipped defaults alone. A parse failure here is a build-time bug in
    /// `config/default.toml`, so it surfaces loudly rather than degrading to an
    /// empty ruleset — an empty classify map would make `diff` report nothing
    /// and look healthy, the exact silent-failure shape this project refuses.
    pub fn embedded() -> Result<Self, RulesetError> {
        let file: FileShape =
            toml::from_str(EMBEDDED_DEFAULT).map_err(|e| RulesetError::Parse {
                source: "embedded default".to_string(),
                message: e.to_string(),
            })?;
        Self::assemble(file, "embedded default".to_string())
    }

    /// Defaults with a user overlay from `path`, if it exists. A missing file
    /// is not an error (zero-config is the normal case); an unreadable,
    /// unparseable, or invalid one IS, because silently ignoring a config the
    /// operator believes is in force is how a tool lies about what it watches.
    pub fn load(path: Option<&Path>) -> Result<Self, RulesetError> {
        let base = Self::embedded()?;
        let Some(path) = path else {
            return Ok(base);
        };
        let text = match std::fs::read_to_string(path) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(base),
            Err(e) => {
                return Err(RulesetError::Io {
                    path: path.display().to_string(),
                    message: e.to_string(),
                });
            }
        };
        Self::parse_overlay_str_onto(base, &text, &path.display().to_string())
    }

    /// Parse and validate an overlay TOML document against the shipped
    /// defaults in memory without touching disk.
    pub fn parse_overlay_str(text: &str, source: &str) -> Result<Self, RulesetError> {
        let base = Self::embedded()?;
        Self::parse_overlay_str_onto(base, text, source)
    }

    fn parse_overlay_str_onto(base: Self, text: &str, source: &str) -> Result<Self, RulesetError> {
        // Use `e.message()` + line number rather than `e.to_string()`: `toml`'s
        // `Display` quotes the offending source line verbatim, which would echo
        // a mistakenly written `api_key = "..."` or URL password into stderr
        // and `doctor` output.
        let overlay: OverlayFileShape = toml::from_str(text).map_err(|e| {
            let location = e
                .span()
                .map(|span| {
                    let prefix = text.get(..span.start).unwrap_or("");
                    let line = prefix.bytes().filter(|&b| b == b'\n').count() + 1;
                    format!("line {line}: ")
                })
                .unwrap_or_default();
            RulesetError::Parse {
                source: source.to_string(),
                message: format!("{location}{}", e.message()),
            }
        })?;
        base.overlay(overlay, source.to_string())
    }

    fn assemble(file: FileShape, source: String) -> Result<Self, RulesetError> {
        let mut rs = Ruleset {
            controller: ControllerConfig::default(),
            retention: file.retention.unwrap_or_default(),
            classify: file.classify,
            quiet: file.quiet,
            context: file.context,
            capture: file.capture.unwrap_or_default(),
            output: file.output.unwrap_or_default(),
            thresholds: file.thresholds.unwrap_or_default(),
            source,
            fingerprint: String::new(),
            scrub_fingerprint: String::new(),
        };
        rs.validate()?;
        rs.scrub_fingerprint = crate::scrub::compute_scrub_fingerprint(&rs.capture.scrub);
        rs.fingerprint = rs.compute_fingerprint();
        Ok(rs)
    }

    /// Apply a user overlay. Deltas, never a copy: `classify` merges per
    /// surface (`also_telemetry` extends, `also_config` removes), and rules are
    /// APPENDED after the defaults so that last-match-wins gives the operator
    /// the final say without them having to restate ours.
    fn overlay(mut self, overlay: OverlayFileShape, source: String) -> Result<Self, RulesetError> {
        let overlay_source = format!("embedded default + {source}");
        for (surface, user) in overlay.classify {
            match self.classify.get_mut(&surface) {
                Some(base) => {
                    if let Some(telemetry) = user.telemetry {
                        // An explicit `telemetry` (including `[]`) REPLACES
                        // ours for that surface — the escape hatch when our
                        // list is wrong wholesale rather than at the edges.
                        base.telemetry = telemetry;
                    }
                    for t in user.also_telemetry {
                        if !base.telemetry.contains(&t) {
                            base.telemetry.push(t);
                        }
                    }
                    base.telemetry.retain(|t| !user.also_config.contains(t));
                    if let Some(mode) = user.mode {
                        base.mode = mode;
                    }
                    if let Some(row_key) = user.row_key {
                        base.row_key = row_key;
                    }
                }
                None => {
                    let (Some(mode), Some(row_key)) = (user.mode, user.row_key) else {
                        return Err(RulesetError::Invalid {
                            source: overlay_source,
                            message: format!(
                                "classify.{surface} is not in the shipped defaults and must \
                                 declare both `mode` and `row_key`"
                            ),
                        });
                    };
                    let mut telemetry = user.telemetry.unwrap_or_default();
                    for t in user.also_telemetry {
                        if !telemetry.contains(&t) {
                            telemetry.push(t);
                        }
                    }
                    telemetry.retain(|t| !user.also_config.contains(t));
                    self.classify.insert(
                        surface,
                        SurfaceRule {
                            mode,
                            row_key,
                            telemetry,
                        },
                    );
                }
            }
        }
        if let Some(controller) = overlay.controller {
            self.controller = controller;
        }
        if let Some(user_retention) = overlay.retention {
            // Only override keys the overlay explicitly names (I26).
            if let Some(snapshots) = user_retention.snapshots {
                self.retention.snapshots = Some(snapshots);
            }
            if let Some(events) = user_retention.events {
                self.retention.events = Some(events);
            }
        }
        self.quiet.extend(overlay.quiet);
        self.context.extend(overlay.context);
        if let Some(user) = overlay.thresholds {
            // Only overridden when the overlay NAMES it, same as the redaction
            // floor and for the same reason (I26).
            if let Some(v) = user.ap_retry_pct {
                self.thresholds.ap_retry_pct = Some(v);
            }
            if let Some(v) = user.client_signal_dbm {
                self.thresholds.client_signal_dbm = Some(v);
            }
            if let Some(v) = user.roaming_weak_signal_dbm {
                self.thresholds.roaming_weak_signal_dbm = Some(v);
            }
            if let Some(v) = user.roaming_signal_delta_db {
                self.thresholds.roaming_signal_delta_db = Some(v);
            }
            if let Some(v) = user.legacy_rate_kbps {
                self.thresholds.legacy_rate_kbps = Some(v);
            }
            if let Some(v) = user.legacy_rate_share {
                self.thresholds.legacy_rate_share = Some(v);
            }
            if let Some(v) = user.cpu_baseline_delta_pct {
                self.thresholds.cpu_baseline_delta_pct = Some(v);
            }
            if let Some(v) = user.airtime_not_self_pct {
                self.thresholds.airtime_not_self_pct = Some(v);
            }
            if let Some(v) = user.band_power_delta_db {
                self.thresholds.band_power_delta_db = Some(v);
            }
            if let Some(v) = user.neighbor_cci_dbm {
                self.thresholds.neighbor_cci_dbm = Some(v);
            }
            if let Some(v) = user.roam_ping_pong_count {
                self.thresholds.roam_ping_pong_count = Some(v);
            }
            if let Some(v) = user.client_tx_retry_pct {
                self.thresholds.client_tx_retry_pct = Some(v);
            }
            if let Some(v) = user.mesh_min_snr_db {
                self.thresholds.mesh_min_snr_db = Some(v);
            }
            if let Some(v) = user.device_temp_warn_c {
                self.thresholds.device_temp_warn_c = Some(v);
            }
            if let Some(v) = user.wan_latency_ms {
                self.thresholds.wan_latency_ms = Some(v);
            }
        }
        if let Some(user_capture) = overlay.capture {
            for pat in user_capture.scrub {
                if !self.capture.scrub.contains(&pat) {
                    self.capture.scrub.push(pat);
                }
            }
        }
        if let Some(user_output) = overlay.output {
            // Redaction patterns EXTEND ours: shrinking the secret list should
            // require deleting our shipped default explicitly, not happen as a
            // side effect of writing an [output] section. The floor is only
            // overridden when the overlay actually NAMES one, for the same
            // reason.
            self.output.redact.extend(user_output.redact);
            if let Some(floor) = user_output.opaque_min_len {
                self.output.opaque_min_len = Some(floor);
            }
        }
        self.source = overlay_source;
        self.validate()?;
        self.scrub_fingerprint = crate::scrub::compute_scrub_fingerprint(&self.capture.scrub);
        self.fingerprint = self.compute_fingerprint();
        Ok(self)
    }

    /// Reject a ruleset that would behave surprisingly rather than accepting it
    /// and misbehaving later.
    fn validate(&self) -> Result<(), RulesetError> {
        // Operator prose is echoed into the report, so a newline, CR, or ANSI
        // escape in it could forge a line that looks like the tool's own
        // finding.
        for (label, text) in self
            .quiet
            .iter()
            .map(|q| ("quiet.why", q.why.as_deref()))
            .chain(
                self.context
                    .iter()
                    .map(|c| ("context.text", c.text.as_deref())),
            )
        {
            if let Some(t) = text
                && (t.contains('\n') || t.contains('\r') || t.contains('\x1b'))
            {
                return Err(RulesetError::Invalid {
                    source: self.source.clone(),
                    message: format!(
                        "{label} contains a newline or terminal control character; operator text \
                         is echoed into reports, where control characters could forge tool \
                         output. Keep it to plain single-line text."
                    ),
                });
            }
        }
        let catalog = crate::check::rule_catalog();
        for c in &self.context {
            if let Some(ref pat) = c.rule {
                let trimmed = pat.trim();
                if trimmed.is_empty() || pat.chars().any(char::is_control) {
                    return Err(RulesetError::Invalid {
                        source: self.source.clone(),
                        message: format!(
                            "context rule {:?} has empty or control-character `rule` pattern {pat:?}",
                            c.match_
                        ),
                    });
                }
                if !catalog.iter().any(|r| glob_match(trimmed, r.id)) {
                    return Err(RulesetError::Invalid {
                        source: self.source.clone(),
                        message: format!(
                            "context rule {:?} has `rule = {pat:?}` which matches none of the {} \
                             implemented check rules (run `uniscope check --list-rules`)",
                            c.match_,
                            catalog.len()
                        ),
                    });
                }
            }
        }
        for q in &self.quiet {
            if let Some(exp) = &q.expires
                && parse_ymd(exp).is_none()
            {
                return Err(RulesetError::Invalid {
                    source: self.source.clone(),
                    message: format!(
                        "quiet rule {:?} has expires = {exp:?}, which is not a valid YYYY-MM-DD \
                         calendar date; an unparseable expiry would silently read as \"never \
                         expires\", the exact rot the field exists to prevent",
                        q.match_
                    ),
                });
            }
        }
        if self.output.opaque_floor() == 0 {
            return Err(RulesetError::Invalid {
                source: self.source.clone(),
                message: "output.opaque_min_len must be at least 1 (0 would redact every string)"
                    .to_string(),
            });
        }
        // Validate every threshold knob: non-finite values and wrong-scale
        // numbers (e.g. `legacy_rate_share = 80` instead of `0.8`) would
        // silently disable findings rather than failing loudly.
        for (name, value) in self.thresholds.named_values() {
            if !value.is_finite() {
                return Err(RulesetError::Invalid {
                    source: self.source.clone(),
                    message: format!("thresholds.{name} must be finite; got {value}"),
                });
            }
        }
        let retry = self.thresholds.ap_retry_pct();
        if !(0.0..=100.0).contains(&retry) {
            return Err(RulesetError::Invalid {
                source: self.source.clone(),
                message: format!("thresholds.ap_retry_pct must be within 0..=100; got {retry}"),
            });
        }
        let delta = self.thresholds.roaming_signal_delta_db();
        if delta < 0.0 {
            return Err(RulesetError::Invalid {
                source: self.source.clone(),
                message: format!(
                    "thresholds.roaming_signal_delta_db must be finite and non-negative; got \
                     {delta}"
                ),
            });
        }
        let kbps = self.thresholds.legacy_rate_kbps();
        if kbps <= 0.0 {
            return Err(RulesetError::Invalid {
                source: self.source.clone(),
                message: format!("thresholds.legacy_rate_kbps must be positive; got {kbps}"),
            });
        }
        let share = self.thresholds.legacy_rate_share();
        if share <= 0.0 || share > 1.0 {
            return Err(RulesetError::Invalid {
                source: self.source.clone(),
                message: format!(
                    "thresholds.legacy_rate_share must be a fraction in (0, 1]; got {share} \
                     (use 0.8 for 80%, not 80)"
                ),
            });
        }
        let cpu_delta = self.thresholds.cpu_baseline_delta_pct();
        if !cpu_delta.is_finite() || cpu_delta <= 0.0 || cpu_delta > 100.0 {
            return Err(RulesetError::Invalid {
                source: self.source.clone(),
                message: format!(
                    "thresholds.cpu_baseline_delta_pct must be finite and within (0, 100]; got \
                     {cpu_delta}"
                ),
            });
        }
        let airtime = self.thresholds.airtime_not_self_pct();
        if !airtime.is_finite() || !(0.0..=100.0).contains(&airtime) {
            return Err(RulesetError::Invalid {
                source: self.source.clone(),
                message: format!(
                    "thresholds.airtime_not_self_pct must be finite and within 0..=100; got \
                     {airtime}"
                ),
            });
        }
        let band_delta = self.thresholds.band_power_delta_db();
        if !band_delta.is_finite() || !(0.0..=30.0).contains(&band_delta) {
            return Err(RulesetError::Invalid {
                source: self.source.clone(),
                message: format!(
                    "thresholds.band_power_delta_db must be finite and within 0..=30; got \
                     {band_delta}"
                ),
            });
        }
        let neighbor_cci = self.thresholds.neighbor_cci_dbm();
        if !neighbor_cci.is_finite() || !(-95.0..=-30.0).contains(&neighbor_cci) {
            return Err(RulesetError::Invalid {
                source: self.source.clone(),
                message: format!(
                    "thresholds.neighbor_cci_dbm must be finite and within -95..=-30; got \
                     {neighbor_cci}"
                ),
            });
        }
        let ping_pong = self.thresholds.roam_ping_pong_count();
        if !(2..=100).contains(&ping_pong) {
            return Err(RulesetError::Invalid {
                source: self.source.clone(),
                message: format!(
                    "thresholds.roam_ping_pong_count must be within 2..=100; got {ping_pong}"
                ),
            });
        }
        let client_retry = self.thresholds.client_tx_retry_pct();
        if !client_retry.is_finite() || !(1.0..=100.0).contains(&client_retry) {
            return Err(RulesetError::Invalid {
                source: self.source.clone(),
                message: format!(
                    "thresholds.client_tx_retry_pct must be finite and within 1..=100; got \
                     {client_retry}"
                ),
            });
        }
        let mesh_snr = self.thresholds.mesh_min_snr_db();
        if !mesh_snr.is_finite() || !(5.0..=50.0).contains(&mesh_snr) {
            return Err(RulesetError::Invalid {
                source: self.source.clone(),
                message: format!(
                    "thresholds.mesh_min_snr_db must be finite and within 5..=50; got {mesh_snr}"
                ),
            });
        }
        let temp_warn = self.thresholds.device_temp_warn_c();
        if !temp_warn.is_finite() || !(50.0..=110.0).contains(&temp_warn) {
            return Err(RulesetError::Invalid {
                source: self.source.clone(),
                message: format!(
                    "thresholds.device_temp_warn_c must be finite and within 50..=110; got \
                     {temp_warn}"
                ),
            });
        }
        let wan_lat = self.thresholds.wan_latency_ms();
        if !wan_lat.is_finite() || !(5.0..=2000.0).contains(&wan_lat) {
            return Err(RulesetError::Invalid {
                source: self.source.clone(),
                message: format!(
                    "thresholds.wan_latency_ms must be finite and within 5..=2000; got {wan_lat}"
                ),
            });
        }
        if let Some(raw_url) = self.controller.url.as_deref() {
            // Plaintext `http://` is never allowed in `config.toml`; it remains
            // an explicit CLI-only flag (`--allow-insecure-http`).
            crate::transport::controller_base_url(raw_url, false).map_err(|e| {
                RulesetError::Invalid {
                    source: self.source.clone(),
                    message: format!("controller.url: {e}"),
                }
            })?;
        }
        if let Some(platform) = self.controller.platform.as_deref()
            && !matches!(platform, "unifi-os" | "classic")
        {
            return Err(RulesetError::Invalid {
                source: self.source.clone(),
                message: format!(
                    "controller.platform must be \"unifi-os\" or \"classic\"; got {platform:?}"
                ),
            });
        }
        if self.controller.timeout_secs == Some(0) {
            return Err(RulesetError::Invalid {
                source: self.source.clone(),
                message: "controller.timeout_secs must be at least 1".to_string(),
            });
        }
        for (field, value) in [
            ("controller.profile", self.controller.profile.as_deref()),
            ("controller.site", self.controller.site.as_deref()),
        ] {
            if let Some(text) = value {
                if text.trim().is_empty() {
                    return Err(RulesetError::Invalid {
                        source: self.source.clone(),
                        message: format!("{field} must not be empty"),
                    });
                }
                if text.chars().any(char::is_control) {
                    return Err(RulesetError::Invalid {
                        source: self.source.clone(),
                        message: format!("{field} must not contain control characters"),
                    });
                }
            }
        }
        for (field, spec) in [
            ("retention.snapshots", self.retention.snapshots_spec()),
            ("retention.events", self.retention.events_spec()),
        ] {
            match parse_duration_ms(spec) {
                None => {
                    return Err(RulesetError::Invalid {
                        source: self.source.clone(),
                        message: format!("{field} = {spec:?}: use forms like 365d or 72h"),
                    });
                }
                Some(0) => {
                    return Err(RulesetError::Invalid {
                        source: self.source.clone(),
                        message: format!("{field} must be at least 1h; got {spec:?}"),
                    });
                }
                Some(_) => {}
            }
        }
        let row_keys: BTreeMap<String, String> = self
            .classify
            .iter()
            .map(|(s, r)| (s.clone(), r.row_key.clone()))
            .collect();
        if let Err(msg) =
            crate::scrub::validate_omit_patterns_with_row_keys(&self.capture.scrub, &row_keys)
        {
            return Err(RulesetError::Invalid {
                source: self.source.clone(),
                message: msg,
            });
        }
        Ok(())
    }

    /// Stable 12-hex fingerprint of the EFFECTIVE ruleset, including the
    /// operator's prose (`why`/`text`), which reports render — two rulesets
    /// that produce different reports must not share a fingerprint. Field
    /// lengths are encoded so no separator can be forged by a pattern that
    /// happens to contain one.
    fn compute_fingerprint(&self) -> String {
        let mut buf = String::new();
        let mut put = |s: &str| {
            buf.push_str(&s.len().to_string());
            buf.push(':');
            buf.push_str(s);
            buf.push(';');
        };
        for (surface, rule) in &self.classify {
            put(surface);
            put(match rule.mode {
                Mode::All => "all",
                Mode::Exclude => "exclude",
            });
            put(&rule.row_key);
            let mut telemetry = rule.telemetry.clone();
            telemetry.sort();
            for t in &telemetry {
                put(t);
            }
        }
        for q in &self.quiet {
            put(&q.match_);
            put(if q.quiet { "q" } else { "loud" });
            put(q.why.as_deref().unwrap_or(""));
            put(q.expires.as_deref().unwrap_or(""));
        }
        for c in &self.context {
            put(&c.match_);
            put(c.rule.as_deref().unwrap_or(""));
            put(c.text.as_deref().unwrap_or(""));
            put(if c.accepted { "accepted" } else { "" });
        }
        put(&self.scrub_fingerprint);
        for r in &self.output.redact {
            put(r);
        }
        put(&self.output.opaque_floor().to_string());
        // Thresholds are part of the fingerprint: a finding's output depends on
        // them, so an artifact must record every value that was in force.
        for (_, value) in self.thresholds.named_values() {
            put(&value.to_string());
        }
        let digest = Sha256::digest(buf.as_bytes());
        digest.iter().take(6).map(|b| format!("{b:02x}")).collect()
    }

    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }

    /// Stable 12-hex fingerprint of the built-in capture scrubber version plus
    /// `[capture].scrub`. Independent of thresholds, mutes, and `[classify.*]` so
    /// routine analysis edits never prompt a store migration.
    pub fn scrub_fingerprint(&self) -> &str {
        &self.scrub_fingerprint
    }

    /// Is this endpoint config-bearing under the current ruleset?
    pub fn surface(&self, endpoint: &str) -> Option<&SurfaceRule> {
        self.classify.get(endpoint)
    }

    /// Is the NESTED path `path` configuration on `endpoint`?
    ///
    /// `path` is the vendor's own spelling, the same one the diff prints:
    /// `port_table[5].rx_bytes`. Patterns are written the same way with `[*]`
    /// for the index, so a rule can be produced by copying a report line — the
    /// principle `[[quiet]]` already uses, and the reason `glob_match` lets `*`
    /// cross `.` and `[`.
    ///
    /// Nested paths are matched EXPLICITLY rather than by leaf name at any
    /// depth. Leaf matching would have been shorter and would work on today's
    /// corpus (the four colliding names — `rx_bytes`, `tx_bytes`, `bytes-r`,
    /// `satisfaction` inside `port_table` — are all genuinely readings), but it
    /// decides those cases INVISIBLY: a future nested config field sharing a
    /// name with a top-level counter would vanish with no diff to notice. An
    /// explicit path list fails the other way, turning a new nested counter into
    /// visible noise, which is the direction I22 requires.
    pub fn is_config_path(&self, endpoint: &str, path: &str) -> bool {
        match self.classify.get(endpoint) {
            None => false,
            Some(rule) => match rule.mode {
                Mode::All => true,
                Mode::Exclude => !rule.telemetry.iter().any(|p| glob_match(p, path)),
            },
        }
    }

    /// Must this value be withheld from reports? Two independent arms, because
    /// a name list alone cannot survive a vendor field we have never seen:
    /// (1) the field path matches a redaction pattern, or (2) the value is a
    /// long opaque hex/base64 run whatever it is called.
    pub fn must_redact(&self, path: &str, value: Option<&Value>) -> bool {
        let name_hit = path.split(['.', '[']).any(|seg| {
            let seg = seg.trim_end_matches(']');
            self.output.redact.iter().any(|p| glob_match(p, seg))
        });
        if name_hit {
            return true;
        }
        // Also match KEYS inside the value, not just segments of the path. When
        // an array has no usable row identity the diff emits it as one whole-
        // array value under a bare path, and a short `x_authkey` nested inside
        // that dump matched no path segment and printed verbatim. Measured on
        // CONSTRUCTED input, not observed live: no such row exists in the
        // corpus. What is Sourced is the field name — `x_authkey` is the
        // vendor's own secret convention and is already on the redact list,
        // which is what made the miss worth closing. The value-shape arm could not catch it either, because a
        // short secret has no shape.
        if let Some(v) = value
            && self.value_has_secret_key(v)
        {
            return true;
        }
        // Recurse: a secret nested inside a benign-named object or array must
        // not print just because its PARENT is innocently named. This is not
        // hypothetical: a controller can materialize whole objects on a
        // console save (Measured: `ether_lighting` appeared as a fresh `{}`),
        // so an added container carrying a key is a shape the vendor has
        // already demonstrated.
        match value {
            Some(v) => contains_opaque(v, self.output.opaque_floor()),
            None => false,
        }
    }

    /// Does any KEY anywhere inside this value match a redaction pattern?
    fn value_has_secret_key(&self, value: &Value) -> bool {
        match value {
            Value::Object(map) => map.iter().any(|(k, v)| {
                self.output.redact.iter().any(|p| glob_match(p, k)) || self.value_has_secret_key(v)
            }),
            Value::Array(items) => items.iter().any(|v| self.value_has_secret_key(v)),
            _ => false,
        }
    }

    /// The self-describing basis recorded in each snapshot. Includes the actual
    /// telemetry patterns, not just their count: a snapshot read years from
    /// now with no code available must still be interpretable, and "47
    /// patterns" is not.
    pub fn basis_lines(&self) -> Vec<String> {
        let mut lines = vec![format!("ruleset: {} ({})", self.fingerprint, self.source)];
        for (surface, rule) in &self.classify {
            match rule.mode {
                Mode::All => lines.push(format!(
                    "{surface}: rows keyed by {}, all fields are config",
                    rule.row_key
                )),
                Mode::Exclude => {
                    let mut pats = rule.telemetry.clone();
                    pats.sort();
                    lines.push(format!(
                        "{surface}: rows keyed by {}, all fields except telemetry [{}]",
                        rule.row_key,
                        pats.join(" ")
                    ));
                }
            }
        }
        // The fingerprint hashes quiet/context too, so a mute edit moves it.
        // An artifact whose fingerprint changed with nothing in its basis to
        // explain why reads as "different classification" when the difference
        // was purely cosmetic. Counts, not the rules themselves: the rules affect only
        // presentation, so their text is not part of what produced the hash.
        if !self.quiet.is_empty() || !self.context.is_empty() {
            lines.push(format!(
                "presentation rules (affect reporting only, never the drift hash): \
                 {} quiet, {} context",
                self.quiet.len(),
                self.context.len()
            ));
        }
        let thresholds = self
            .thresholds
            .named_values()
            .map(|(name, value)| format!("{name} = {value}"))
            .join(", ");
        lines.push(format!("thresholds in force: {thresholds}"));
        if self.capture.scrub.is_empty() {
            lines.push(format!(
                "capture scrub: {} (policy v{})",
                self.scrub_fingerprint,
                crate::scrub::SCRUB_POLICY_VERSION
            ));
        } else {
            lines.push(format!(
                "capture scrub: {} (policy v{}, scrub [{}])",
                self.scrub_fingerprint,
                crate::scrub::SCRUB_POLICY_VERSION,
                self.capture.scrub.join(" ")
            ));
        }
        if !self.output.redact.is_empty() {
            lines.push(format!(
                "redacted in reports: [{}] plus opaque values >= {} chars",
                self.output.redact.join(" "),
                self.output.opaque_floor()
            ));
        }
        lines
    }
}

/// `YYYY-MM-DD` → days-since-epoch-ish comparable tuple. `None` when the shape
/// is wrong; no clock is consulted, so callers stay pure.
pub fn parse_ymd(s: &str) -> Option<(u16, u8, u8)> {
    let parts: Vec<&str> = s.split('-').collect();
    if parts.len() != 3 || parts[0].len() != 4 || parts[1].len() != 2 || parts[2].len() != 2 {
        return None;
    }
    let y: u16 = parts[0].parse().ok()?;
    let m: u8 = parts[1].parse().ok()?;
    let d: u8 = parts[2].parse().ok()?;
    let leap = (y.is_multiple_of(4) && !y.is_multiple_of(100)) || y.is_multiple_of(400);
    let max_day = match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if leap {
                29
            } else {
                28
            }
        }
        _ => return None,
    };
    if !(1..=max_day).contains(&d) {
        return None;
    }
    Some((y, m, d))
}

/// A long run of hex/base64 characters (or a three-segment JSON Web Token
/// `eyJ...<base64url>.<base64url>`) with no separators — the shape of a key or
/// bearer token, whatever the vendor named the field. Both base64 alphabets are
/// accepted for flat secrets: the corpus contains a 44-char standard-base64
/// value (`ids_ips_signature.sha_256`), so the `+/=` alphabet demonstrably
/// occurs in this vendor's payloads.
///
/// Measured at the shipped floor of 48 across all 9 collected surfaces: catches
/// `syslog_key` (64 chars, 7 of 7 devices) and nothing else. The JWT arm
/// (Reasoned: RFC 7519 compact JWS encodes a JSON header `{"...` as `eyJ...`
/// across three base64url segments with no `/`, `+`, or `=`) catches bearer
/// tokens without redacting scheme-less URLs or long hostnames.
pub(crate) fn is_opaque_secret_str(value: &str, min_len: usize) -> bool {
    is_opaque_secret(value, min_len)
}

fn is_opaque_secret(value: &str, min_len: usize) -> bool {
    if value.len() < min_len {
        return false;
    }
    let is_b64_char =
        |c: char| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '+' | '/' | '=');
    if value.chars().all(is_b64_char) {
        return true;
    }
    let is_b64url_char = |c: char| c.is_ascii_alphanumeric() || matches!(c, '-' | '_');
    // RFC 7519 compact JWT shape: exactly three non-empty base64url segments,
    // header beginning with `eyJ` (base64url of `{"`).
    let mut parts = value.split('.');
    matches!(
        (parts.next(), parts.next(), parts.next(), parts.next()),
        (Some(a), Some(b), Some(c), None)
            if a.starts_with("eyJ")
                && !b.is_empty()
                && !c.is_empty()
                && a.chars().all(is_b64url_char)
                && b.chars().all(is_b64url_char)
                && c.chars().all(is_b64url_char)
    )
}

/// `is_opaque_secret` applied to every string leaf of a value, however nested.
fn contains_opaque(value: &Value, min_len: usize) -> bool {
    match value {
        Value::String(s) => is_opaque_secret(s, min_len),
        Value::Array(items) => items.iter().any(|v| contains_opaque(v, min_len)),
        Value::Object(map) => map.values().any(|v| contains_opaque(v, min_len)),
        _ => false,
    }
}

/// Glob match where `*` is the only metacharacter and matches any run of
/// characters, `.` and `[` included. Deliberately one metacharacter: a config
/// file people hand-edit at 2 a.m. should not require a regex reference.
pub fn glob_match(pattern: &str, text: &str) -> bool {
    // Byte-slice matching is UTF-8 sound: ASCII `b'*'` (0x2A) never appears
    // inside any multi-byte UTF-8 sequence, and literal segments begin and end
    // on UTF-8 character boundaries (leading/ASCII bytes never match
    // continuation bytes 0x80..=0xBF).
    let p = pattern.as_bytes();
    let t = text.as_bytes();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star, mut mark) = (usize::MAX, 0usize);
    while ti < t.len() {
        if pi < p.len() && p[pi] == t[ti] {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star = pi;
            mark = ti;
            pi += 1;
        } else if star != usize::MAX {
            pi = star + 1;
            mark += 1;
            ti = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn glob_basics() {
        assert!(glob_match("uptime", "uptime"));
        assert!(!glob_match("uptime", "uptime_stats"));
        assert!(glob_match("*num_sta", "user-num_sta"));
        assert!(glob_match("*num_sta", "num_sta"));
        assert!(glob_match("led_override*", "led_override_color"));
        assert!(glob_match("*", "anything"));
        assert!(glob_match("a*c", "abbbc"));
        assert!(!glob_match("a*c", "abbb"));
        assert!(glob_match("*key*", "syslog_key"));
        assert!(glob_match(
            "stat_device[*].channel",
            "stat_device[aa:bb].channel"
        ));
        assert!(!glob_match(
            "stat_device[*].channel",
            "rest_wlanconf[x].channel"
        ));
    }

    #[test]
    fn glob_handles_multibyte_utf8() {
        assert!(glob_match(
            "stat_device[Café*].name",
            "stat_device[Café North].name"
        ));
        assert!(glob_match(
            "stat_device[Café*].name",
            "stat_device[Café].name"
        ));
        assert!(!glob_match(
            "stat_device[Café*].name",
            "stat_device[Cafe North].name"
        ));
        assert!(glob_match("*🔥*", "ap-🔥-lab"));
        assert!(glob_match("*🔥*", "🔥"));
        assert!(!glob_match("*🔥*", "ap-fire-lab"));
        assert!(glob_match("日本語*テスト", "日本語のテスト"));
        assert!(!glob_match("日本語*テスト", "日本語のテス"));
    }

    #[test]
    fn opaque_backstop_catches_keys_and_spares_ids() {
        // The arm that survives a vendor field we have never seen.
        assert!(is_opaque_secret(&"a".repeat(64), 48));
        assert!(is_opaque_secret(
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            48
        ));
        // Object ids (24 hex) and MACs must stay VISIBLE — they are what the
        // operator needs to read.
        assert!(!is_opaque_secret("65a1b2c3d4e5f60718293160", 48));
        assert!(!is_opaque_secret("02:00:00:00:79:3e", 48));
        // URLs are not opaque (separators), so long config strings survive.
        assert!(!is_opaque_secret(
            "https://192.168.1.1/inform/very/long/path/that/exceeds/48/chars",
            48
        ));
    }

    #[test]
    fn embedded_default_parses_and_classifies() {
        let rs = Ruleset::embedded().expect("shipped default must parse");
        assert!(!rs.is_config_path("stat_device", "uptime"));
        assert!(!rs.is_config_path("stat_device", "radio_table_stats"));
        assert!(!rs.is_config_path("stat_device", "user-num_sta"));
        // Device-class client counters are telemetry too: treating them as
        // configuration would fire the tool's loudest word (UNLOGGED) on
        // `num_mobile 1 → 2` over a quiet window.
        for counter in ["num_mobile", "num_desktop", "num_handheld"] {
            assert!(
                !rs.is_config_path("stat_device", counter),
                "{counter} must be telemetry"
            );
        }
        for f in [
            "name",
            "led_override",
            "led_override_color_brightness",
            "mgmt_network_id",
            "config_network",
        ] {
            assert!(rs.is_config_path("stat_device", f), "{f} not config");
        }
        assert!(rs.is_config_path("rest_wlanconf", "x_passphrase"));
        assert!(!rs.is_config_path("stat_sta", "anything"));
    }

    #[test]
    fn shipped_redaction_covers_the_corpus_secret_families() {
        let rs = Ruleset::embedded().unwrap();
        // Named families (exclude-mode admits these as config).
        for (path, val) in [
            ("syslog_key", "0".repeat(64)),
            ("guest_token", "t".repeat(32)),
            ("x_authkey", "k".repeat(32)),
            ("x_passphrase", "hunter2".to_string()),
            ("private_preshared_keys", "p".repeat(16)),
        ] {
            assert!(
                rs.must_redact(path, Some(&json!(val))),
                "{path} would print in a report"
            );
        }
        // And the values a reader needs must survive.
        for (path, val) in [
            ("mgmt_network_id", "65a1b2c3d4e5f60718293160"),
            ("name", "Switch A"),
            ("mac", "02:00:00:00:79:3e"),
        ] {
            assert!(!rs.must_redact(path, Some(&json!(val))), "{path} redacted");
        }
    }

    #[test]
    fn fingerprint_is_stable_and_moves_with_every_visible_rule() {
        let a = Ruleset::embedded().unwrap();
        assert_eq!(a.fingerprint(), Ruleset::embedded().unwrap().fingerprint());
        assert_eq!(a.fingerprint().len(), 12);

        // Even operator PROSE moves it: reports render `why`, so two rulesets
        // that produce different reports must not share a fingerprint.
        let with_why: OverlayFileShape =
            toml::from_str("[[quiet]]\nmatch = \"x\"\nwhy = \"reason one\"\n").unwrap();
        let other_why: OverlayFileShape =
            toml::from_str("[[quiet]]\nmatch = \"x\"\nwhy = \"reason two\"\n").unwrap();
        let f1 = a.clone().overlay(with_why, "t".into()).unwrap();
        let f2 = a.clone().overlay(other_why, "t".into()).unwrap();
        assert_ne!(a.fingerprint(), f1.fingerprint());
        assert_ne!(f1.fingerprint(), f2.fingerprint());
    }

    #[test]
    fn basis_lines_carry_the_actual_patterns_not_a_count() {
        // An artifact read years from now with no code available must still be
        // interpretable. "47 patterns" is not interpretable.
        let rs = Ruleset::embedded().unwrap();
        let lines = rs.basis_lines();
        assert!(lines[0].starts_with("ruleset: "));
        let device_line = lines
            .iter()
            .find(|l| l.starts_with("stat_device:"))
            .expect("device basis line");
        assert!(device_line.contains("uptime"), "{device_line}");
        assert!(device_line.contains("radio_table_stats"), "{device_line}");
        assert!(
            lines.iter().any(|l| l.starts_with("redacted in reports:")),
            "{lines:?}"
        );
    }
}
