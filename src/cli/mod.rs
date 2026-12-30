//! CLI dispatch, argument definitions, and shared helpers.

mod check;
mod collect;
mod config;
mod corpus;
mod diff;
mod doctor;
mod grade;
mod history;
mod inspect;
mod migrate;
mod predict;
mod progress;
mod prune;
mod series;
mod skills;

pub(crate) use progress::Progress;

/// Print a diagnostic to stderr with terminal control and bidi characters
/// escaped. Every diagnostic in the CLI goes through this, so an error path
/// cannot carry controller-, log- or filesystem-derived control sequences to
/// the terminal. `tests/terminal_safety.rs` checks that stderr writes exist
/// only here and in `src/cli/progress.rs` (static-label TTY progress).
macro_rules! diag {
    ($($arg:tt)*) => {
        ::std::eprintln!("{}", $crate::cli::diag_text(&::std::format!($($arg)*)))
    };
}
pub(crate) use diag;

/// A hint for one failure that is expensive to diagnose. Since macOS 15 a
/// program needs the Local Network permission to reach a LAN address. Tools
/// run from Terminal or over SSH, `launchd` daemons and root are allowed
/// without it, and the permission tracks a program by its code signature
/// (Sourced: Apple TN3179). So a command can work by hand and fail from a
/// scheduler, and replacing the binary can lose the permission (Measured on
/// macOS 27.2: the same command worked from a terminal and failed from cron
/// with "No route to host" until the binary carried the signing identifier
/// that had been allowed).
///
/// The error text is all there is to go on, so this is a hint and says so.
pub(crate) fn local_network_hint(error: &str, is_macos: bool) -> Option<&'static str> {
    (is_macos && error.contains("No route to host")).then_some(
        "hint: on macOS, \"No route to host\" from a scheduled job can mean this binary lacks \
         the Local Network permission (System Settings > Privacy & Security > Local Network). \
         The permission is tied to the binary's code signature and can be lost when the binary \
         is replaced. `uniscope doctor` shows when runs started failing.",
    )
}

/// A hint when `resolve_site` fails with HTTP 401 or HTTP 403 (even after
/// attempting the `/integration/v1/sites` fallback).
///
/// Common operator traps:
/// - an invalid, expired, or revoked key;
/// - a cloud Site Manager key from `unifi.ui.com` sent to a local console
///   instead of a console-local Integrations key;
/// - an account with `Network: None` (no Network permissions on this console).
pub(crate) fn site_auth_hint(error: &str) -> Option<&'static str> {
    (error.starts_with("site resolution:")
        && (error.contains("HTTP 401") || error.contains("HTTP 403")))
    .then_some(
        "hint: HTTP 401/403 on site discovery means the controller rejected this X-API-KEY \
         (tried both classic and /integration/v1/sites discovery). Check that the key is valid, \
         was created locally on this console (Integrations, not unifi.ui.com), and belongs to \
         a local account with Network access (View or Full).",
    )
}

/// A hint when `doctor --controller` resolved a site via the
/// `/integration/v1/sites` fallback, but the follow-up site-scoped classic
/// probe (`stat/sysinfo`) was rejected.
pub(crate) fn classic_probe_auth_hint(error: &str) -> Option<&'static str> {
    (error.contains("HTTP 401")
        || error.contains("HTTP 403")
        || error.contains("meta.rc = \"error\""))
    .then_some(
        "hint: site discovery succeeded via /integration/v1/sites, but this X-API-KEY was \
         rejected on site-scoped classic reads (`stat/sysinfo`). `uniscope` reads RF and event \
         telemetry from the controller's classic/v2 surfaces; check that this local account has \
         Network access (View or Full).",
    )
}

/// The API key this process was given, once it has one. A controller can send
/// the key back inside ordinary data (a site name or description), and a
/// message that quotes that data would carry the key into a cron log, the run
/// record, or a `doctor` report pasted into an issue.
static API_KEY: std::sync::OnceLock<String> = std::sync::OnceLock::new();

/// `text` with this process's API key replaced by `<api-key>`.
///
/// Applied to diagnostics, the run record and the `doctor` report. It does
/// not reach into snapshots or event logs: those hold what the controller
/// sent, unchanged. Only the key this process resolved is known to it: text
/// stored under a key that has since been replaced is left as it is.
pub(crate) fn without_api_key(text: &str) -> String {
    replace_secret(text, API_KEY.get().map(String::as_str))
}

/// Keys shorter than this many bytes are not replaced: replacing every
/// occurrence of a one-letter "key" would shred every message. The cost is
/// that a key this short gets no protection here, which SECURITY.md states.
/// The one key format measured is 32 characters; no shorter one has been seen.
const MIN_SECRET_LEN: usize = 8;

fn replace_secret(text: &str, secret: Option<&str>) -> String {
    match secret {
        Some(secret) if secret.len() >= MIN_SECRET_LEN => text.replace(secret, "<api-key>"),
        _ => text.to_string(),
    }
}

/// Escape a diagnostic for the terminal. Line breaks are kept, because parser
/// errors are multi-line, but every line after the first is indented: text
/// from a controller or a file cannot start a line at column zero and pass
/// itself off as a separate diagnostic.
pub(crate) fn diag_text(message: &str) -> String {
    without_api_key(message)
        .trim_end_matches('\n')
        .split('\n')
        .map(uniscope::quiet::sanitize_terminal)
        .collect::<Vec<_>>()
        .join("\n  ")
}

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use clap::{Args, CommandFactory, Parser, Subcommand, ValueEnum};

const TOP_HELP_TEMPLATE: &str = "\
{about}

Observe:
  uniscope collect [--snapshot] [--events]   Capture a snapshot or sync events (network)
  uniscope inspect <view>                    Show radios, neighbors, wlans, ports, clients, or wan

Diagnose:
  uniscope check [flags]                     Run deterministic rules and emit findings
  uniscope diff [flags]                      Net config changes between two snapshots, with attribution
  uniscope history [flags] [filter]          Every observed config transition across the log
  uniscope series [flags]                    Metric summary table or time series for one subject

Experiment:
  uniscope predict [flags]                   Record a falsifiable expectation before making a change
  uniscope grade [flags]                     Score recorded predictions against the log

Setup:
  uniscope config <init|path|defaults>       Create starter config, show its path, or print defaults
  uniscope doctor [--controller [url]]       Check config, credentials, log health, and controller access
  uniscope migrate [--dry-run]               Upgrade local store schema and apply [capture] scrub rules
  uniscope prune [--older-than <dur>]        Preview or delete local log artifacts past retention
  uniscope skills <list|show|add>            List, print, or install the bundled agent skill

Options:
{options}

Run `uniscope <command> --help` for flags, defaults, and exit codes.
";

#[derive(Parser)]
#[command(
    name = "uniscope",
    version,
    disable_help_subcommand = true,
    about = "uniscope \u{2014} read-only flight recorder and diagnostic CLI for UniFi Wi-Fi.",
    help_template = TOP_HELP_TEMPLATE
)]
struct Cli {
    /// Site internal name (or display name for `collect`); omit if single-site.
    #[arg(
        long,
        global = true,
        value_name = "SITE",
        help_heading = "Global Options"
    )]
    site: Option<String>,

    /// Log root ($XDG_DATA_HOME/uniscope or ~/.local/share/uniscope).
    #[arg(
        long,
        global = true,
        value_name = "PATH",
        help_heading = "Global Options"
    )]
    data_dir: Option<PathBuf>,

    #[command(subcommand)]
    command: Option<Command>,
}

pub(crate) struct GlobalArgs {
    pub(crate) site: Option<String>,
    pub(crate) data_dir: Option<PathBuf>,
}

/// Compile-time footer builder so every leaf command renders `Notes:`,
/// `Examples:`, and `EXIT CODES` in one identical layout.
macro_rules! cli_footer {
    (
        $(notes: $notes:literal,)?
        examples: [$($ex:literal),+ $(,)?],
        exit_0: $e0:literal,
        exit_1: $e1:literal,
        exit_2: $e2:literal
        $(, trailing: $tail:literal)? $(,)?
    ) => {
        concat!(
            $("Notes:\n", $notes, "\n\n",)?
            "Examples:\n",
            $("  ", $ex, "\n",)+
            "\nEXIT CODES\n",
            "  0  ", $e0, "\n",
            "  1  ", $e1, "\n",
            "  2  ", $e2,
            $("\n\n", $tail)?
        )
    };
}

/// Shared `--config <PATH>` argument flattened into ruleset-reading commands.
#[derive(Args, Clone, Debug, Default)]
pub(crate) struct RulesetConfigArg {
    /// Ruleset/config overlay ($XDG_CONFIG_HOME/uniscope/config.toml by default).
    #[arg(long, value_name = "PATH")]
    pub(crate) config: Option<PathBuf>,
}

/// Shared controller connection flags flattened into `collect` and `doctor`.
#[derive(Args, Clone, Debug, Default)]
pub(crate) struct ControllerConnArgs {
    /// Controller path layout (default: unifi-os).
    #[arg(
        long,
        value_name = "PLATFORM",
        value_parser = ["unifi-os", "classic"],
        help_heading = "Controller Options"
    )]
    pub(crate) platform: Option<String>,

    /// Per-request HTTP timeout in seconds >= 1 (default 30).
    #[arg(long, value_name = "SECS", help_heading = "Controller Options")]
    pub(crate) timeout_secs: Option<u64>,

    /// Keychain account prefix when UNIFI_API_KEY is unset (default: default).
    #[arg(long, value_name = "NAME", help_heading = "Controller Options")]
    pub(crate) profile: Option<String>,

    /// Accept self-signed/invalid TLS certs (printed loudly on every run).
    #[arg(long, help_heading = "Controller Options")]
    pub(crate) tls_insecure: bool,

    /// Allow plaintext http:// URLs (off by default to protect API key).
    #[arg(long, help_heading = "Controller Options")]
    pub(crate) allow_insecure_http: bool,
}

pub(crate) struct ResolvedControllerConn {
    pub(crate) platform: uniscope::transport::Platform,
    pub(crate) timeout_secs: u64,
    pub(crate) profile: String,
}

impl ControllerConnArgs {
    pub(crate) fn resolve(
        &self,
        ctrl: Option<&uniscope::ruleset::ControllerConfig>,
    ) -> Result<ResolvedControllerConn, String> {
        let timeout_secs = self
            .timeout_secs
            .or_else(|| ctrl.and_then(|c| c.timeout_secs))
            .unwrap_or(30);
        if timeout_secs == 0 {
            return Err("--timeout-secs must be at least 1".to_string());
        }
        let platform_str = self
            .platform
            .as_deref()
            .or_else(|| ctrl.and_then(|c| c.platform.as_deref()))
            .unwrap_or("unifi-os");
        let platform = match platform_str {
            "unifi-os" => uniscope::transport::Platform::UnifiOs,
            "classic" => uniscope::transport::Platform::Classic,
            other => return Err(format!("unsupported --platform {other:?}")),
        };
        let profile = self
            .profile
            .as_deref()
            .or_else(|| ctrl.and_then(|c| c.profile.as_deref()))
            .unwrap_or("default")
            .to_string();
        Ok(ResolvedControllerConn {
            platform,
            timeout_secs,
            profile,
        })
    }

    /// Only inherit `[controller].tls_insecure = true` when using `[controller].url`
    /// so an explicit `--controller <URL>` or `UNIFI_CONTROLLER` never silently
    /// drops certificate verification.
    pub(crate) fn tls_insecure(
        &self,
        used_config_url: bool,
        ctrl: Option<&uniscope::ruleset::ControllerConfig>,
    ) -> bool {
        self.tls_insecure || (used_config_url && ctrl.and_then(|c| c.tls_insecure).unwrap_or(false))
    }
}

/// Shared resolution of `(data_dir, ruleset, site, site_dir)` for offline
/// site-scoped commands (`inspect`, `check`, `diff`, `history`, `series`,
/// `predict`, `grade`, `prune`).
pub(crate) struct SiteContext {
    pub(crate) data_dir: PathBuf,
    pub(crate) ruleset: uniscope::ruleset::Ruleset,
    pub(crate) site: String,
    pub(crate) site_dir: PathBuf,
}

impl SiteContext {
    pub(crate) fn resolve(global: &GlobalArgs, config: Option<PathBuf>) -> Result<Self, ExitCode> {
        let data_dir = match global
            .data_dir
            .clone()
            .map(Ok)
            .unwrap_or_else(default_data_dir)
        {
            Ok(d) => d,
            Err(e) => {
                diag!("uniscope: {e}");
                return Err(ExitCode::from(2));
            }
        };
        let ruleset = match load_ruleset(config) {
            Ok(r) => r,
            Err(e) => {
                diag!("uniscope: {e}");
                return Err(ExitCode::from(2));
            }
        };
        let requested_site = global
            .site
            .as_deref()
            .or(ruleset.controller.site.as_deref());
        let site = match resolve_logged_site(&data_dir, requested_site) {
            Ok(s) => s,
            Err(e) => {
                diag!("uniscope: {e}");
                return Err(ExitCode::from(2));
            }
        };
        let site_dir = data_dir.join("sites").join(&site);
        {
            let _shared_lock = match uniscope::log::SiteLock::acquire_shared_if_exists(&site_dir) {
                Ok(lock) => lock,
                Err(e) => {
                    diag!("uniscope: acquiring shared site lock: {e}");
                    return Err(ExitCode::from(2));
                }
            };
            match uniscope::log::inspect_site_store_state(&site_dir, &ruleset) {
                uniscope::log::SiteStoreState::RequiresMigrate { reason } => {
                    diag!("uniscope: site {site}: {reason}");
                    return Err(ExitCode::from(2));
                }
                uniscope::log::SiteStoreState::FromTheFuture { found, supported } => {
                    diag!(
                        "uniscope: site {site}: store uses schema {found}, which is newer than \
                         supported {supported}; upgrade uniscope"
                    );
                    return Err(ExitCode::from(2));
                }
                uniscope::log::SiteStoreState::Empty
                | uniscope::log::SiteStoreState::Current(_)
                | uniscope::log::SiteStoreState::ScrubOutdated { .. } => {}
            }
        }
        Ok(SiteContext {
            data_dir,
            ruleset,
            site,
            site_dir,
        })
    }
}

/// Shared grouped catalog renderer used by `check --list-rules` and
/// `series --list-metrics` so discovery views match `TOP_HELP_TEMPLATE`.
pub(crate) struct CatalogRow<'a> {
    pub(crate) id: &'a str,
    pub(crate) meta: String,
    pub(crate) detail: String,
    pub(crate) summary: Option<String>,
}

pub(crate) struct CatalogGroup<'a> {
    pub(crate) heading: &'a str,
    pub(crate) rows: Vec<CatalogRow<'a>>,
}

pub(crate) fn render_catalog(title: &str, groups: &[CatalogGroup<'_>], footer: &str) -> String {
    let id_w = groups
        .iter()
        .flat_map(|g| g.rows.iter().map(|r| r.id.len()))
        .max()
        .unwrap_or(0);
    let meta_w = groups
        .iter()
        .flat_map(|g| g.rows.iter().map(|r| r.meta.len()))
        .max()
        .unwrap_or(0);

    let mut out = String::new();
    out.push_str(title);
    out.push('\n');
    for group in groups {
        if group.rows.is_empty() {
            continue;
        }
        out.push('\n');
        out.push_str(group.heading);
        out.push_str(":\n");
        for row in &group.rows {
            out.push_str(&format!(
                "  {:<id_w$}  {:<meta_w$}  {}\n",
                row.id, row.meta, row.detail
            ));
            if let Some(summary) = &row.summary {
                uniscope::quiet::push_hanging_wrapped(&mut out, "    ", "    ", summary, 100);
            }
        }
    }
    if !footer.is_empty() {
        out.push('\n');
        out.push_str(footer);
        if !footer.ends_with('\n') {
            out.push('\n');
        }
    }
    out
}

#[derive(Subcommand)]
enum Command {
    /// Read the controller and append snapshots or events to the local log.
    Collect(CollectArgs),
    /// Run deterministic rules over the log and emit evidenced findings.
    Check(CheckArgs),
    /// Endpoint net config difference between two snapshots, with attribution.
    Diff(DiffArgs),
    /// Observed config transitions across the readable clocked corpus.
    History(HistoryArgs),
    /// Render one metric over time for a single AP, client, or WAN subsystem.
    Series(SeriesArgs),
    /// Record a falsifiable pre-commitment before making a network change.
    Predict(PredictArgs),
    /// Score recorded predictions against the log and print the track record.
    Grade(GradeArgs),
    /// Inspect the newest snapshot as tables (radios, neighbors, wlans, ports, clients, wan).
    Inspect(InspectArgs),
    /// List, print, or install the bundled agent skill (`SKILL.md` and references).
    Skills(SkillsArgs),
    /// Show the config path, print embedded defaults, or write a starter `config.toml`.
    Config(ConfigArgs),
    /// Check config, credentials, local log health, and optional controller access.
    Doctor(DoctorArgs),
    /// Upgrade local store schema and scrub withheld fields across snapshots and events.
    Migrate(MigrateArgs),
    /// Preview or delete local log artifacts older than `[retention]` or `--older-than`.
    Prune(PruneArgs),
}

#[derive(Args)]
#[command(after_help = cli_footer!(
    notes: "  Blind to intervening states; use `history` for observed transitions.",
    examples: [
        "uniscope diff",
        "uniscope diff --since 7d --with-metrics",
    ],
    exit_0: "ran; `diff` found no loud change",
    exit_1: "ran; `diff` found at least one loud change \u{2014} this is a REPORT, not a failure",
    exit_2: "could not run: bad arguments, unreadable log, unparseable ruleset",
    trailing: "Exit 1 is report content. Read stdout."
))]
pub(crate) struct DiffArgs {
    #[command(flatten)]
    pub(crate) cfg: RulesetConfigArg,

    /// Baseline horizon (e.g. 7d or 36h). Refuses if the log does not reach it.
    #[arg(long, value_name = "DURATION")]
    pub(crate) since: Option<String>,

    /// Show changes muted by [[quiet]] rules (muted count always prints).
    #[arg(long)]
    pub(crate) all: bool,

    /// Attach correlational before/after series medians per device.
    #[arg(long)]
    pub(crate) with_metrics: bool,

    /// Emit versioned machine-readable JSON report.
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Args)]
#[command(after_help = cli_footer!(
    notes: "  Carries brackets, coverage, and controller-version header context.\n  No attribution; use `diff` for one attributed pair.",
    examples: [
        "uniscope history",
        "uniscope history --since 30d \"stat_device[*].radio_table[*].channel\"",
    ],
    exit_0: "ran; `history` found no moved address",
    exit_1: "ran; `history` found at least one moved address \u{2014} this is a REPORT, not a failure",
    exit_2: "could not run: bad arguments, unreadable log, unparseable ruleset (or unmatched filter)",
    trailing: "Exit 1 is report content. Read stdout."
))]
pub(crate) struct HistoryArgs {
    #[command(flatten)]
    pub(crate) cfg: RulesetConfigArg,

    /// Restrict analysis to trailing window (e.g. 30d or 72h).
    #[arg(long, value_name = "DURATION")]
    pub(crate) since: Option<String>,

    /// Address glob in diff spelling, e.g. "stat_device[*].radio_table[*].channel".
    #[arg(value_name = "FILTER")]
    pub(crate) filter: Option<String>,

    /// Emit versioned machine-readable JSON report.
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Args)]
#[command(after_help = cli_footer!(
    notes: "  Vendor buckets are selected by START label; instants cover no interval.",
    examples: [
        "uniscope series --list-metrics",
        "uniscope series --metric client.tx_retry_pct --since 7d",
        "uniscope series --metric ap.tx_retry_pct --subject aa:bb:cc:dd:ee:01 --since 7d",
    ],
    exit_0: "ran; printed metric catalog, subject summary table, or series",
    exit_1: "(unused)",
    exit_2: "could not run: bad arguments, unknown metric/subject, or empty window"
))]
pub(crate) struct SeriesArgs {
    #[command(flatten)]
    pub(crate) cfg: RulesetConfigArg,

    /// List every metric, unit, window kind, and subject field, then exit.
    #[arg(
        long,
        conflicts_with_all = ["config", "subject", "metric", "since", "json"]
    )]
    pub(crate) list_metrics: bool,

    /// Metric name (omit --subject to list subjects).
    #[arg(
        long,
        value_name = "METRIC",
        default_value = uniscope::series::METRIC_RETRY_PCT
    )]
    pub(crate) metric: String,

    /// Target AP/client MAC or subsystem (omit for subject stats).
    #[arg(long, value_name = "SUBJECT")]
    pub(crate) subject: Option<String>,

    /// Trailing start-label window ending at newest snapshot (e.g. 12h or 7d).
    #[arg(long, value_name = "DURATION", conflicts_with = "list_metrics")]
    pub(crate) since: Option<String>,

    /// Emit versioned machine-readable JSON (subject table or single Series).
    #[arg(long, conflicts_with = "list_metrics")]
    pub(crate) json: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub(crate) enum CheckSeverityFilter {
    Info,
    Warn,
}

#[derive(Args)]
#[command(after_help = cli_footer!(
    notes: "  Predicates read the newest snapshot; measurements read the log (or --since).",
    examples: [
        "uniscope check --since 7d --severity warn",
        "uniscope check --rule \"governance.channel_*\"",
        "uniscope check --explain governance.tx_power_band_imbalance",
        "uniscope check --list-rules",
    ],
    exit_0: "ran; no finding reached warn (or printed --list-rules / --explain)",
    exit_1: "ran; at least one finding reached warn \u{2014} this is a REPORT, not a failure",
    exit_2: "could not run: bad arguments, unknown --rule/--explain, unreadable log, bad ruleset",
    trailing: "Exit 1 is report content. Read stdout."
))]
pub(crate) struct CheckArgs {
    #[command(flatten)]
    pub(crate) cfg: RulesetConfigArg,

    /// Evaluate only rules matching ID or `*` glob (repeatable or `,`-separated).
    #[arg(long = "rule", value_name = "RULE", value_delimiter = ',')]
    pub(crate) rules: Vec<String>,

    /// Restrict measurement rules to trailing window (e.g. 7d or 36h).
    #[arg(long, value_name = "DURATION")]
    pub(crate) since: Option<String>,

    /// Human display filter (`warn` hides Info).
    #[arg(long, value_enum, value_name = "SEVERITY")]
    pub(crate) severity: Option<CheckSeverityFilter>,

    /// Emit versioned machine-readable JSON report.
    #[arg(long)]
    pub(crate) json: bool,

    /// Print the RF/protocol explainer and best practices for one rule, then exit.
    #[arg(
        long,
        value_name = "RULE",
        conflicts_with_all = ["config", "rules", "since", "severity", "json", "list_rules"]
    )]
    pub(crate) explain: Option<String>,

    /// List every rule this binary can run, grouped by domain, and exit.
    #[arg(
        long,
        conflicts_with_all = ["config", "rules", "since", "severity", "json", "explain"]
    )]
    pub(crate) list_rules: bool,
}

#[derive(Args)]
#[command(after_help = cli_footer!(
    notes: "  --events syncs both system-log/all and the admin-activity/device-alert sidecars.",
    examples: [
        "uniscope collect --snapshot --events",
        "uniscope collect --controller https://192.168.1.1 --tls-insecure --snapshot",
    ],
    exit_0: "artifact(s) written (per-endpoint errors are recorded inside the snapshot)",
    exit_1: "network or I/O failure before any artifact could be written",
    exit_2: "could not run: bad arguments, invalid URL, malformed config, or missing API key"
))]
pub(crate) struct CollectArgs {
    /// Capture full state snapshot (devices, clients, config, hourly reports).
    #[arg(long, help_heading = "Capture Options")]
    pub(crate) snapshot: bool,

    /// Sync site event feed + admin/alert sidecars (recommended for cron).
    #[arg(long, help_heading = "Capture Options")]
    pub(crate) events: bool,

    /// Sync admin-activity and device-alert sidecars only.
    #[arg(long, help_heading = "Capture Options")]
    pub(crate) backfill: bool,

    /// Sync on-demand connection/roaming log for one client MAC.
    #[arg(long, value_name = "MAC", help_heading = "Capture Options")]
    pub(crate) client_events: Option<String>,

    /// Controller base URL (or [controller].url).
    #[arg(
        long,
        env = "UNIFI_CONTROLLER",
        hide_env_values = true,
        value_name = "URL",
        help_heading = "Controller Options"
    )]
    pub(crate) controller: Option<String>,

    #[command(flatten)]
    pub(crate) conn: ControllerConnArgs,

    #[command(flatten)]
    pub(crate) cfg: RulesetConfigArg,

    /// Emit machine-readable JSON summary instead of human text.
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Args)]
#[command(
    override_usage = "uniscope predict [OPTIONS] --hypothesis <TEXT> --by <DURATION> --expect-*",
    group(clap::ArgGroup::new("bound").args(["expect_below", "expect_above"]).required(true).multiple(true)),
    after_help = cli_footer!(
        notes: "  Order: collect -> predict -> make change -> collect -> diff -> grade.\n  Dated from the LOG clock (never wall clock); ledger has no edit/delete path.\n  --claim-path is entity-relative (e.g. radio_table[wifi0].channel).",
        examples: [
            "uniscope predict --dry-run --json --hypothesis \"Pin ch 6\" --by 6h \\\n    --expect-metric ap.tx_retry_pct --expect-subject aa:bb:cc:dd:ee:01 \\\n    --expect-stat median --expect-below 10 --expect-min-samples 2",
        ],
        exit_0: "validated record (and appended to ledger.jsonl unless --dry-run)",
        exit_1: "(unused)",
        exit_2: "refused: invalid claim path, unknown metric/subject, or unreadable log"
    )
)]
pub(crate) struct PredictArgs {
    #[command(flatten)]
    pub(crate) cfg: RulesetConfigArg,

    /// Prose model of what you believe (`-` reads stdin) [required].
    #[arg(long, value_name = "TEXT")]
    pub(crate) hypothesis: String,

    /// Validate and print record without appending to ledger.jsonl.
    #[arg(long)]
    pub(crate) dry_run: bool,

    /// Emit record as JSON (pair with --dry-run before committing).
    #[arg(long)]
    pub(crate) json: bool,

    /// Entity-relative config path expected to change (repeatable).
    #[arg(long, value_name = "PATH", help_heading = "Claim Options")]
    pub(crate) claim_path: Vec<String>,

    /// Config surface for --claim-path (e.g. stat_device).
    #[arg(
        long,
        value_name = "SURFACE",
        requires = "claim_path",
        help_heading = "Claim Options"
    )]
    pub(crate) claim_surface: Option<String>,

    /// Scope claim to one MAC or name (omit for multi-AP plan, I18).
    #[arg(
        long,
        value_name = "ENTITY",
        requires = "claim_path",
        help_heading = "Claim Options"
    )]
    pub(crate) claim_entity: Option<String>,

    /// Metric from `series --list-metrics` [required].
    #[arg(long, value_name = "METRIC", help_heading = "Expectation Options")]
    pub(crate) expect_metric: String,

    /// Subject MAC or subsystem with existing data [required].
    #[arg(long, value_name = "SUBJECT", help_heading = "Expectation Options")]
    pub(crate) expect_subject: String,

    /// Statistic [required].
    #[arg(
        long,
        value_name = "STAT",
        value_parser = ["median", "p90", "p10", "min", "max"],
        help_heading = "Expectation Options"
    )]
    pub(crate) expect_stat: String,

    /// Upper bound to confirm (at least one bound required).
    #[arg(
        long,
        value_name = "VALUE",
        allow_negative_numbers = true,
        help_heading = "Expectation Options"
    )]
    pub(crate) expect_below: Option<f64>,

    /// Lower bound to confirm (combine with --expect-below for range).
    #[arg(
        long,
        value_name = "VALUE",
        allow_negative_numbers = true,
        help_heading = "Expectation Options"
    )]
    pub(crate) expect_above: Option<f64>,

    /// Minimum settled samples required to grade [required].
    #[arg(long, value_name = "N", help_heading = "Expectation Options")]
    pub(crate) expect_min_samples: usize,

    /// Claim validity and grading deadline from log clock (e.g. 24h) [required].
    #[arg(long, value_name = "DURATION", help_heading = "Expectation Options")]
    pub(crate) by: String,

    /// Link as a control-subject check for an existing prediction id.
    #[arg(long, value_name = "ID", help_heading = "Expectation Options")]
    pub(crate) control_of: Option<String>,
}

#[derive(Args)]
#[command(after_help = cli_footer!(
    notes: "  CONFIRMED means the pre-committed bound held (including no-change controls).\n  Refuted predictions exit 0 so the loop never penalizes falsifiable claims.",
    examples: [
        "uniscope grade",
        "uniscope grade --all --json",
        "uniscope grade --id pred-50cf50c66e43",
    ],
    exit_0: "ran and settled/listed predictions (even when verdicts are refuted)",
    exit_1: "(unused)",
    exit_2: "could not run: bad arguments, unknown --id, or unreadable log/ledger"
))]
pub(crate) struct GradeArgs {
    #[command(flatten)]
    pub(crate) cfg: RulesetConfigArg,

    /// Grade and show one prediction by id.
    #[arg(long, value_name = "ID")]
    pub(crate) id: Option<String>,

    /// Settled-prediction lookback window (pending records always show).
    #[arg(long, value_name = "DURATION", default_value = "30d")]
    pub(crate) since: String,

    /// Show every prediction in ledger.jsonl, ignoring --since.
    #[arg(long)]
    pub(crate) all: bool,

    /// Filter by verdict.
    #[arg(
        long,
        value_name = "STATUS",
        value_parser = ["pending", "confirmed", "refuted", "indeterminate"]
    )]
    pub(crate) status: Option<String>,

    /// Emit versioned machine-readable scorecard JSON.
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub(crate) enum InspectView {
    Radios,
    Neighbors,
    Wlans,
    Ports,
    Clients,
    Wan,
    All,
    Events,
}

impl InspectView {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            InspectView::Radios => "radios",
            InspectView::Neighbors => "neighbors",
            InspectView::Wlans => "wlans",
            InspectView::Ports => "ports",
            InspectView::Clients => "clients",
            InspectView::Wan => "wan",
            InspectView::All => "all",
            InspectView::Events => "events",
        }
    }
}

#[derive(Args)]
#[command(after_help = cli_footer!(
    examples: [
        "uniscope inspect radios",
        "uniscope inspect all --json",
        "uniscope inspect events --since 24h --limit 20",
        "uniscope inspect neighbors --device \"Office AP\"",
    ],
    exit_0: "rendered selected view from local store",
    exit_1: "(unused)",
    exit_2: "could not run: bad arguments, inapplicable flag, unknown --device, or empty log"
))]
pub(crate) struct InspectArgs {
    #[command(flatten)]
    pub(crate) cfg: RulesetConfigArg,

    /// Surface view.
    #[arg(value_name = "VIEW")]
    pub(crate) view: InspectView,

    /// Filter rows by device MAC or name (not on `wlans`/`wan`/`all`/`events`).
    #[arg(long, value_name = "MAC|NAME")]
    pub(crate) device: Option<String>,

    /// Filter rows by RF band `ng`, `na`, or `6e` (not on `ports`/`wan`/`all`/`events`).
    #[arg(long, value_name = "BAND")]
    pub(crate) band: Option<String>,

    /// Window back from newest event/poll clock, e.g. `24h`, `7d` (`events` only).
    #[arg(long, value_name = "DURATION")]
    pub(crate) since: Option<String>,

    /// Keep events strictly after UTC epoch milliseconds (`events` only).
    #[arg(long, value_name = "MS")]
    pub(crate) after_ms: Option<u64>,

    /// Cap displayed rows (total matching count is still shown).
    #[arg(long, value_name = "N")]
    pub(crate) limit: Option<usize>,

    /// Emit machine-readable JSON instead of human tables.
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Args)]
#[command(
    disable_help_subcommand = true,
    after_help = "Examples:\n  uniscope skills list\n  uniscope skills show references/commands.md\n  uniscope skills add\n\nRun `uniscope skills <command> --help` for flags and exit codes."
)]
pub(crate) struct SkillsArgs {
    #[command(subcommand)]
    pub(crate) command: SkillsCommand,
}

#[derive(Subcommand)]
pub(crate) enum SkillsCommand {
    /// List bundled skill files (`SKILL.md` and `references/*.md`) with line counts.
    List(SkillsListArgs),
    /// Print one bundled skill file to stdout (`SKILL.md` by default).
    Show(SkillsShowArgs),
    /// Install bundled `SKILL.md` and reference pages into agent skills dir.
    Add(SkillsAddArgs),
}

#[derive(Args)]
#[command(after_help = cli_footer!(
    examples: [
        "uniscope skills list",
        "uniscope skills list --json",
    ],
    exit_0: "listed bundled skill files",
    exit_1: "(unused)",
    exit_2: "bad CLI arguments"
))]
pub(crate) struct SkillsListArgs {
    /// Emit machine-readable JSON instead of human catalog text.
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Args)]
#[command(after_help = cli_footer!(
    notes: "  Run `uniscope skills list` to see all bundled files.",
    examples: [
        "uniscope skills show",
        "uniscope skills show references/commands.md",
    ],
    exit_0: "printed requested bundled skill file to stdout",
    exit_1: "(unused)",
    exit_2: "unknown file path (prints available bundled files)"
))]
pub(crate) struct SkillsShowArgs {
    /// Bundled file path (e.g. `references/commands.md`; default `SKILL.md`).
    #[arg(value_name = "FILE")]
    pub(crate) file: Option<String>,
}

#[derive(Args)]
#[command(after_help = cli_footer!(
    examples: [
        "uniscope skills add",
        "uniscope skills add --dir ~/.agents/skills --json",
    ],
    exit_0: "installed bundled skill files",
    exit_1: "filesystem write error",
    exit_2: "missing/relative home directory or bad arguments"
))]
pub(crate) struct SkillsAddArgs {
    /// Target skills directory (default: ~/.agents/skills).
    #[arg(long, value_name = "PATH")]
    pub(crate) dir: Option<PathBuf>,

    /// Emit machine-readable JSON instead of human text.
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Args)]
#[command(
    disable_help_subcommand = true,
    after_help = "Examples:\n  uniscope config init --controller https://192.168.1.1 --tls-insecure\n  uniscope config path\n  uniscope config defaults\n\nRun `uniscope config <command> --help` for flags and exit codes."
)]
pub(crate) struct ConfigArgs {
    #[command(subcommand)]
    pub(crate) command: ConfigCommand,
}

#[derive(Subcommand)]
pub(crate) enum ConfigCommand {
    /// Print the resolved path to `config.toml`.
    Path(ConfigPathArgs),
    /// Print the embedded default ruleset (`config/default.toml`) to stdout.
    Defaults(ConfigDefaultsArgs),
    /// Write a starter `config.toml` (optionally pre-populated with `[controller]`).
    Init(ConfigInitArgs),
}

#[derive(Args)]
#[command(after_help = cli_footer!(
    examples: [
        "uniscope config path",
        "uniscope config path --config ./custom.toml",
    ],
    exit_0: "printed resolved config path",
    exit_1: "(unused)",
    exit_2: "home/config environment unset or relative"
))]
pub(crate) struct ConfigPathArgs {
    /// Explicit config path to print instead of the platform default.
    #[arg(long, value_name = "PATH")]
    pub(crate) config: Option<PathBuf>,
}

#[derive(Args)]
#[command(after_help = cli_footer!(
    examples: [
        "uniscope config defaults",
    ],
    exit_0: "printed embedded default ruleset TOML to stdout",
    exit_1: "(unused)",
    exit_2: "bad arguments"
))]
pub(crate) struct ConfigDefaultsArgs {}

#[derive(Args)]
#[command(after_help = cli_footer!(
    examples: [
        "uniscope config init --controller https://192.168.1.1 --tls-insecure",
        "uniscope config init --force",
    ],
    exit_0: "wrote starter config.toml",
    exit_1: "filesystem error while writing config.toml",
    exit_2: "target already exists (without --force) or invalid controller URL"
))]
pub(crate) struct ConfigInitArgs {
    /// Target config path ($XDG_CONFIG_HOME/uniscope/config.toml by default).
    #[arg(long, value_name = "PATH")]
    pub(crate) config: Option<PathBuf>,

    /// Controller HTTPS base URL to save under `[controller].url`.
    #[arg(long, value_name = "URL")]
    pub(crate) controller: Option<String>,

    /// Controller path layout.
    #[arg(long, value_name = "PLATFORM", value_parser = ["unifi-os", "classic"])]
    pub(crate) platform: Option<String>,

    /// Save `tls_insecure = true` under `[controller]` (self-signed certs).
    #[arg(long)]
    pub(crate) tls_insecure: bool,

    /// Per-request HTTP timeout in seconds >= 1 for `[controller].timeout_secs`.
    #[arg(long, value_name = "SECS")]
    pub(crate) timeout_secs: Option<u64>,

    /// Keychain account prefix to save under `[controller].profile`.
    #[arg(long, value_name = "NAME")]
    pub(crate) profile: Option<String>,

    /// Overwrite an existing config file.
    #[arg(long)]
    pub(crate) force: bool,
}

#[derive(Args)]
#[command(after_help = cli_footer!(
    notes: "  Offline by default; contacts the controller only with --controller or UNIFI_CONTROLLER.",
    examples: [
        "uniscope doctor",
        "uniscope doctor --controller",
    ],
    exit_0: "all executed health checks passed (or warned without failure)",
    exit_1: "at least one health check failed",
    exit_2: "bad CLI arguments (e.g. --timeout-secs 0)"
))]
pub(crate) struct DoctorArgs {
    #[command(flatten)]
    pub(crate) cfg: RulesetConfigArg,

    /// Emit machine-readable health JSON instead of human text.
    #[arg(long)]
    pub(crate) json: bool,

    /// Probe controller read-only (bare uses env or [controller].url).
    #[arg(
        long,
        num_args = 0..=1,
        default_missing_value = "",
        value_name = "URL",
        help_heading = "Controller Options"
    )]
    pub(crate) controller: Option<String>,

    #[command(flatten)]
    pub(crate) conn: ControllerConnArgs,
}

#[derive(Args)]
#[command(after_help = cli_footer!(
    notes: "  Rewrites snapshots and event streams in a staged copy under site lock, preserving ledger.jsonl.\n  Without --site, migrates every site directory under --data-dir.",
    examples: [
        "uniscope migrate --dry-run",
        "uniscope migrate",
    ],
    exit_0: "migrated store(s) to current schema and [capture] scrub policy (or completed --dry-run)",
    exit_1: "unexpected serialization error",
    exit_2: "refused: bad config, missing site, corrupt/unrecognized artifact, or future schema"
))]
pub(crate) struct MigrateArgs {
    #[command(flatten)]
    pub(crate) cfg: RulesetConfigArg,

    /// Preview rewrite and withheld-field counts without modifying files.
    #[arg(long)]
    pub(crate) dry_run: bool,

    /// Emit machine-readable migration report JSON.
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Args)]
#[command(after_help = cli_footer!(
    notes: "  Dry-run by default; anchors cutoffs on newest clocked snapshot and protects ledger windows.",
    examples: [
        "uniscope prune",
        "uniscope prune --older-than 90d --keep-transitions --apply",
    ],
    exit_0: "ran (dry-run preview completed, or `--apply` succeeded)",
    exit_1: "`--apply` encountered an I/O error while removing files or updating the index",
    exit_2: "could not run safely: bad arguments, malformed config, missing site, or unreadable ledger"
))]
pub(crate) struct PruneArgs {
    #[command(flatten)]
    pub(crate) cfg: RulesetConfigArg,

    /// Override [retention] horizons (>= 1h, e.g. 90d or 720h).
    #[arg(long, value_name = "DURATION")]
    pub(crate) older_than: Option<String>,

    /// Keep boundary snapshots across config or controller-version changes.
    #[arg(long)]
    pub(crate) keep_transitions: bool,

    /// Allow deleting snapshots inside ledger.jsonl prediction windows.
    #[arg(long)]
    pub(crate) allow_ledger_loss: bool,

    /// Delete eligible artifacts under site lock (dry-run without --apply).
    #[arg(long)]
    pub(crate) apply: bool,

    /// Emit machine-readable prune report JSON.
    #[arg(long)]
    pub(crate) json: bool,
}

pub(crate) fn run() -> ExitCode {
    let cli = Cli::parse();
    let Some(command) = cli.command else {
        let _ = Cli::command().print_help();
        return ExitCode::SUCCESS;
    };
    let global = GlobalArgs {
        site: cli.site,
        data_dir: cli.data_dir,
    };
    match command {
        Command::Collect(args) => collect::run(args, global),
        Command::Check(args) => check::run(args, global),
        Command::Diff(args) => diff::run(args, global),
        Command::History(args) => history::run(args, global),
        Command::Series(args) => series::run(args, global),
        Command::Predict(args) => predict::run(args, global),
        Command::Grade(args) => grade::run(args, global),
        Command::Inspect(args) => inspect::run(args, global),
        Command::Skills(args) => skills::run(args),
        Command::Config(args) => config::run(args, global),
        Command::Doctor(args) => doctor::run(args, global),
        Command::Migrate(args) => migrate::run(args, global),
        Command::Prune(args) => prune::run(args, global),
    }
}

/// MAC -> display name, from whichever point-read surfaces the newest snapshot
/// carries. Best-effort by construction: absence means "not currently present",
/// never "unnamed", and the caller says so.
pub(crate) fn subject_labels(snapshots: &[uniscope::log::Snapshot]) -> BTreeMap<String, String> {
    let Some(newest) = snapshots.last() else {
        return BTreeMap::new();
    };
    let mut out = uniscope::fields::client_display_names(&newest.responses);
    out.extend(uniscope::fields::device_display_names(&newest.responses));
    if let Some(rows) = newest
        .responses
        .get("stat_device")
        .and_then(|b| b.get("data"))
        .and_then(|v| v.as_array())
    {
        for dev in rows {
            let Some(mac) = dev
                .get("mac")
                .and_then(|v| v.as_str())
                .filter(|s| !s.trim().is_empty())
            else {
                continue;
            };
            let dev_name = dev
                .get("name")
                .and_then(|v| v.as_str())
                .filter(|s| !s.trim().is_empty());
            if let Some(radios) = dev.get("radio_table_stats").and_then(|v| v.as_array()) {
                for r in radios {
                    let Some(rname) = r
                        .get("name")
                        .and_then(|v| v.as_str())
                        .filter(|s| !s.trim().is_empty())
                    else {
                        continue;
                    };
                    let band = r
                        .get("radio")
                        .and_then(|v| v.as_str())
                        .filter(|s| !s.trim().is_empty())
                        .or_else(|| {
                            dev.get("radio_table")
                                .and_then(|v| v.as_array())
                                .and_then(|cfg| {
                                    cfg.iter().find(|c| {
                                        c.get("name").and_then(|v| v.as_str()) == Some(rname)
                                    })
                                })
                                .and_then(|c| c.get("radio"))
                                .and_then(|v| v.as_str())
                                .filter(|s| !s.trim().is_empty())
                        });
                    let label = match (dev_name, band) {
                        (Some(dn), Some(b)) => Some(format!("{dn} ({b})")),
                        (Some(dn), None) => Some(dn.to_string()),
                        (None, Some(b)) => Some(format!("{rname} ({b})")),
                        (None, None) => None,
                    };
                    if let Some(lbl) = label {
                        out.insert(format!("{mac}:{rname}"), lbl);
                    }
                }
            }
        }
    }
    out
}

/// Resolve and load the effective ruleset: shipped defaults, overlaid by the
/// operator's file when one exists. A missing file is normal (zero-config); an
/// unparseable one is fatal, because silently ignoring a config the operator
/// believes is in force is a tool lying about what it watches.
pub(crate) fn resolve_config_path(explicit: Option<PathBuf>) -> Result<Option<PathBuf>, String> {
    match explicit {
        Some(p) => Ok(Some(p)),
        None => default_config_path(),
    }
}

pub(crate) fn load_ruleset(
    explicit: Option<PathBuf>,
) -> Result<uniscope::ruleset::Ruleset, String> {
    let path = resolve_config_path(explicit)?;
    uniscope::ruleset::Ruleset::load(path.as_deref()).map_err(|e| e.to_string())
}

/// `$XDG_CONFIG_HOME/uniscope/config.toml`, else (on Windows)
/// `%APPDATA%\uniscope\config.toml`, else `~/.config/...` (checking
/// `USERPROFILE` before `HOME` on Windows). `Ok(None)` when none of those
/// variables is set — the embedded defaults then stand alone.
/// Relative values are rejected so a typo'd relative path never silently falls
/// back to embedded defaults or depends on cwd.
#[cfg(not(windows))]
fn default_config_path() -> Result<Option<PathBuf>, String> {
    config_path_from(
        std::env::var("XDG_CONFIG_HOME").ok(),
        std::env::var("HOME").ok(),
    )
}

#[cfg(windows)]
fn default_config_path() -> Result<Option<PathBuf>, String> {
    config_path_from_windows(
        std::env::var("XDG_CONFIG_HOME").ok(),
        std::env::var("APPDATA").ok(),
        std::env::var("USERPROFILE").ok(),
        std::env::var("HOME").ok(),
    )
}

#[cfg(not(windows))]
fn config_path_from(xdg: Option<String>, home: Option<String>) -> Result<Option<PathBuf>, String> {
    if let Some(xdg) = xdg.filter(|v| !v.is_empty()) {
        if !Path::new(&xdg).is_absolute() {
            return Err(format!(
                "XDG_CONFIG_HOME must be an absolute path (got {xdg:?}); pass --config explicitly or set an absolute path"
            ));
        }
        return Ok(Some(
            PathBuf::from(xdg).join("uniscope").join("config.toml"),
        ));
    }
    match home.filter(|v| !v.is_empty()) {
        Some(home) => {
            if !Path::new(&home).is_absolute() {
                return Err(format!(
                    "HOME must be an absolute path (got {home:?}); pass --config explicitly or set an absolute path"
                ));
            }
            Ok(Some(
                PathBuf::from(home)
                    .join(".config")
                    .join("uniscope")
                    .join("config.toml"),
            ))
        }
        None => Ok(None),
    }
}

#[cfg(windows)]
fn config_path_from_windows(
    xdg: Option<String>,
    app_data: Option<String>,
    userprofile: Option<String>,
    home: Option<String>,
) -> Result<Option<PathBuf>, String> {
    if let Some(xdg) = xdg.filter(|v| !v.is_empty()) {
        if !Path::new(&xdg).is_absolute() {
            return Err(format!(
                "XDG_CONFIG_HOME must be an absolute path (got {xdg:?}); pass --config explicitly or set an absolute path"
            ));
        }
        return Ok(Some(
            PathBuf::from(xdg).join("uniscope").join("config.toml"),
        ));
    }
    if let Some(app_data) = app_data.filter(|v| !v.is_empty()) {
        if !Path::new(&app_data).is_absolute() {
            return Err(format!(
                "APPDATA must be an absolute path (got {app_data:?}); pass --config explicitly or set an absolute path"
            ));
        }
        return Ok(Some(
            PathBuf::from(app_data).join("uniscope").join("config.toml"),
        ));
    }
    for (var_name, val) in [("USERPROFILE", userprofile), ("HOME", home)] {
        if let Some(dir) = val.filter(|v| !v.is_empty()) {
            if !Path::new(&dir).is_absolute() {
                return Err(format!(
                    "{var_name} must be an absolute path (got {dir:?}); pass --config explicitly or set an absolute path"
                ));
            }
            return Ok(Some(
                PathBuf::from(dir)
                    .join(".config")
                    .join("uniscope")
                    .join("config.toml"),
            ));
        }
    }
    Ok(None)
}

/// `7d` / `36h` → milliseconds. Delegates to [`uniscope::ruleset::parse_duration_ms`]
/// so config validation and CLI flags share one grammar.
pub(crate) fn parse_duration_ms(spec: &str) -> Option<u64> {
    uniscope::ruleset::parse_duration_ms(spec)
}

/// Which site's log to read: exactly one site directory resolves itself; more
/// demand --site; none is an error. Refusal over guessing, same as collect.
pub(crate) fn resolve_logged_site(
    data_dir: &Path,
    requested: Option<&str>,
) -> Result<String, String> {
    let sites_dir = data_dir.join("sites");
    let mut sites = Vec::new();
    match std::fs::read_dir(&sites_dir) {
        Ok(entries) => {
            for entry in entries {
                // An erroring directory entry must not silently vanish: a
                // permission blip could make two sites look like one and
                // auto-resolve to the wrong log (silence is not absence).
                let entry = entry.map_err(|e| format!("reading {}: {e}", sites_dir.display()))?;
                if entry.path().is_dir() {
                    sites.push(entry.file_name().to_string_lossy().to_string());
                }
            }
        }
        Err(e) => {
            return Err(format!(
                "no log at {} ({e}) — run `collect --snapshot` first",
                sites_dir.display()
            ));
        }
    }
    sites.sort();
    match requested {
        Some(want) => sites
            .iter()
            .find(|s| s.as_str() == want)
            .cloned()
            .ok_or_else(|| format!("no logged site {want:?}; have: {}", sites.join(", "))),
        None => match sites.as_slice() {
            [only] => Ok(only.clone()),
            [] => Err("the log contains no sites yet — run `collect --snapshot` first".to_string()),
            many => Err(format!(
                "multiple logged sites; pass --site with one of: {}",
                many.join(", ")
            )),
        },
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ApiKeySource {
    Env,
    Keychain,
}

/// API key resolution: env first (explicit wins), then the macOS Keychain
/// entry the unifly CLI maintains (`security -s unifly -a
/// <profile>/api-key`). Every failure names
/// both paths so the fix is obvious. Env/keychain access is split from the
/// decision logic so the logic is unit-testable without touching either.
pub(crate) fn resolve_api_key(profile: &str) -> Result<String, String> {
    resolve_api_key_with_source(profile).map(|(key, _)| key)
}

pub(crate) fn resolve_api_key_with_source(profile: &str) -> Result<(String, ApiKeySource), String> {
    let resolved = api_key_from_with_source(
        std::env::var("UNIFI_API_KEY").ok(),
        profile,
        keychain_lookup,
    )?;
    // One key per process; a second resolution finds the same one.
    let _ = API_KEY.set(resolved.0.clone());
    Ok(resolved)
}

#[cfg(test)]
fn api_key_from(
    env_value: Option<String>,
    profile: &str,
    keychain: impl Fn(&str) -> Result<Option<String>, String>,
) -> Result<String, String> {
    api_key_from_with_source(env_value, profile, keychain).map(|(key, _)| key)
}

fn api_key_from_with_source(
    env_value: Option<String>,
    profile: &str,
    keychain: impl Fn(&str) -> Result<Option<String>, String>,
) -> Result<(String, ApiKeySource), String> {
    match env_value {
        Some(raw) => {
            let key = raw.trim().to_string();
            if key.is_empty() {
                // Set-but-empty is its own misconfiguration; falling through
                // and then claiming the var was absent would be a lie.
                return Err(
                    "UNIFI_API_KEY is set but empty; unset it to use the keychain, or fill it"
                        .to_string(),
                );
            }
            Ok((key, ApiKeySource::Env))
        }
        None => {
            let account = format!("{profile}/api-key");
            match keychain(&account)? {
                Some(key) => Ok((key, ApiKeySource::Keychain)),
                None => Err(format!(
                    "no UNIFI_API_KEY in env and no keychain entry `unifly`/`{account}`; \
                     set the env var or store the key with the unifly CLI"
                )),
            }
        }
    }
}

/// Run a command with a hard wall-clock cap: `Ok(Some(output))` on completion,
/// `Ok(None)` on timeout (process killed), `Err` if it could not run at all.
///
/// Both stdout and stderr pipes are drained concurrently in dedicated reader
/// threads so a command emitting more than the OS pipe buffer (~64 KB) cannot
/// deadlock waiting for the parent to read. On timeout or wait error, killing
/// and reaping the child closes its write ends so both reader threads finish
/// promptly and are joined cleanly.
fn run_with_watchdog(
    cmd: &str,
    args: &[&str],
    cap: Duration,
) -> Result<Option<std::process::Output>, String> {
    use std::io::Read;
    use std::process::Stdio;

    let mut child = std::process::Command::new(cmd)
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("could not run ({e})"))?;

    let mut stdout_pipe = child
        .stdout
        .take()
        .ok_or_else(|| "stdout pipe unavailable".to_string())?;
    let mut stderr_pipe = child
        .stderr
        .take()
        .ok_or_else(|| "stderr pipe unavailable".to_string())?;

    let stdout_thread = std::thread::spawn(move || -> std::io::Result<Vec<u8>> {
        let mut buf = Vec::new();
        stdout_pipe.read_to_end(&mut buf)?;
        Ok(buf)
    });
    let stderr_thread = std::thread::spawn(move || -> std::io::Result<Vec<u8>> {
        let mut buf = Vec::new();
        stderr_pipe.read_to_end(&mut buf)?;
        Ok(buf)
    });

    let started = std::time::Instant::now();
    let status = loop {
        match child.try_wait() {
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait(); // never orphan the child on a wait error
                let _ = stdout_thread.join();
                let _ = stderr_thread.join();
                return Err(format!("wait failed ({e})"));
            }
            Ok(Some(status)) => break status,
            Ok(None) if started.elapsed() >= cap => {
                let _ = child.kill();
                let _ = child.wait(); // reap; we are reporting the timeout
                let _ = stdout_thread.join();
                let _ = stderr_thread.join();
                return Ok(None);
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(50)),
        }
    };

    let stdout = stdout_thread
        .join()
        .map_err(|_| "stdout reader thread panicked".to_string())?
        .map_err(|e| format!("stdout unreadable ({e})"))?;
    let stderr = stderr_thread
        .join()
        .map_err(|_| "stderr reader thread panicked".to_string())?
        .map_err(|e| format!("stderr unreadable ({e})"))?;

    Ok(Some(std::process::Output {
        status,
        stdout,
        stderr,
    }))
}

const KEYCHAIN_CAP_SECS: u64 = 5;

/// Classify `security find-generic-password` output without conflating
/// "entry not found" with "keychain locked / ACL denied / broken" (AGENTS.md
/// rules 2a and 3a).
fn classify_keychain_output(
    status_code: Option<i32>,
    stdout: &[u8],
    stderr: &[u8],
    account: &str,
) -> Result<Option<String>, String> {
    if status_code == Some(0) {
        let key = std::str::from_utf8(stdout)
            .map_err(|_| format!("keychain entry `unifly`/`{account}` is not valid UTF-8"))?
            .trim()
            .to_string();
        if key.is_empty() {
            return Err(format!("keychain entry `unifly`/`{account}` is empty"));
        }
        return Ok(Some(key));
    }

    let stderr_text = String::from_utf8_lossy(stderr).trim().to_string();
    // macOS `security` exits 44 (`errSecItemNotFound`) when the entry is absent.
    if status_code == Some(44)
        || stderr_text
            .to_ascii_lowercase()
            .contains("could not be found")
    {
        return Ok(None);
    }

    let status_desc = match status_code {
        Some(code) => format!("exit code {code}"),
        None => "terminated by signal".to_string(),
    };
    let detail = if stderr_text.is_empty() {
        String::new()
    } else {
        let snippet: String = stderr_text.chars().take(200).collect();
        format!(": {snippet}")
    };
    Err(format!(
        "no UNIFI_API_KEY in env and keychain lookup for `unifly`/`{account}` failed \
         ({status_desc}{detail}); unlock the keychain or set UNIFI_API_KEY"
    ))
}

/// `Ok(None)` = entry not found; `Err` = lookup broken, key unusable, locked/denied,
/// or TIMED OUT. The watchdog exists because `security` can block indefinitely
/// on a locked-keychain GUI prompt (Measured: a lookup from an interactive
/// session hung for more than 180 s). A detached context such as cron fails
/// fast instead, so the watchdog guards the context that hangs without
/// penalizing the one that does not.
fn keychain_lookup(account: &str) -> Result<Option<String>, String> {
    let output = run_with_watchdog(
        "security",
        &["find-generic-password", "-s", "unifly", "-a", account, "-w"],
        Duration::from_secs(KEYCHAIN_CAP_SECS),
    )
    .map_err(|e| {
        format!(
            "no UNIFI_API_KEY in env and the keychain lookup {e}; \
             set UNIFI_API_KEY (or a key file the cron line sources)"
        )
    })?;
    let Some(output) = output else {
        return Err(format!(
            "no UNIFI_API_KEY in env and the keychain lookup timed out after {KEYCHAIN_CAP_SECS}s — the keychain \
             is likely locked or prompting; unlock it, or set UNIFI_API_KEY / a key file \
             (entry: `unifly`/`{account}`)"
        ));
    };
    classify_keychain_output(
        output.status.code(),
        &output.stdout,
        &output.stderr,
        account,
    )
}

/// `$XDG_DATA_HOME/uniscope`, else (on Windows)
/// `%LOCALAPPDATA%\uniscope`, defaulting to `~/.local/share/uniscope`
/// (checking `USERPROFILE` before `HOME` on Windows). With none of those
/// variables set there is no honest default — inventing a relative path would
/// scatter artifacts by cwd, so it errors loudly.
#[cfg(not(windows))]
pub(crate) fn default_data_dir() -> Result<PathBuf, String> {
    data_dir_from(
        std::env::var("XDG_DATA_HOME").ok(),
        std::env::var("HOME").ok(),
    )
}

#[cfg(windows)]
pub(crate) fn default_data_dir() -> Result<PathBuf, String> {
    data_dir_from_windows(
        std::env::var("XDG_DATA_HOME").ok(),
        std::env::var("LOCALAPPDATA").ok(),
        std::env::var("USERPROFILE").ok(),
        std::env::var("HOME").ok(),
    )
}

#[cfg(not(windows))]
fn data_dir_from(xdg: Option<String>, home: Option<String>) -> Result<PathBuf, String> {
    if let Some(xdg) = xdg.filter(|v| !v.is_empty()) {
        if !Path::new(&xdg).is_absolute() {
            return Err(format!(
                "XDG_DATA_HOME must be an absolute path (got {xdg:?}); pass --data-dir explicitly or set an absolute path"
            ));
        }
        return Ok(PathBuf::from(xdg).join("uniscope"));
    }
    match home.filter(|v| !v.is_empty()) {
        Some(home) => {
            if !Path::new(&home).is_absolute() {
                return Err(format!(
                    "HOME must be an absolute path (got {home:?}); pass --data-dir explicitly or set an absolute path"
                ));
            }
            Ok(PathBuf::from(home)
                .join(".local")
                .join("share")
                .join("uniscope"))
        }
        None => {
            Err("neither XDG_DATA_HOME nor HOME is set; pass --data-dir explicitly".to_string())
        }
    }
}

#[cfg(windows)]
fn data_dir_from_windows(
    xdg: Option<String>,
    local_app_data: Option<String>,
    userprofile: Option<String>,
    home: Option<String>,
) -> Result<PathBuf, String> {
    if let Some(xdg) = xdg.filter(|v| !v.is_empty()) {
        if !Path::new(&xdg).is_absolute() {
            return Err(format!(
                "XDG_DATA_HOME must be an absolute path (got {xdg:?}); pass --data-dir explicitly or set an absolute path"
            ));
        }
        return Ok(PathBuf::from(xdg).join("uniscope"));
    }
    if let Some(local_app_data) = local_app_data.filter(|v| !v.is_empty()) {
        if !Path::new(&local_app_data).is_absolute() {
            return Err(format!(
                "LOCALAPPDATA must be an absolute path (got {local_app_data:?}); pass --data-dir explicitly or set an absolute path"
            ));
        }
        return Ok(PathBuf::from(local_app_data).join("uniscope"));
    }
    for (var_name, val) in [("USERPROFILE", userprofile), ("HOME", home)] {
        if let Some(dir) = val.filter(|v| !v.is_empty()) {
            if !Path::new(&dir).is_absolute() {
                return Err(format!(
                    "{var_name} must be an absolute path (got {dir:?}); pass --data-dir explicitly or set an absolute path"
                ));
            }
            return Ok(PathBuf::from(dir)
                .join(".local")
                .join("share")
                .join("uniscope"));
        }
    }
    Err(
        "none of XDG_DATA_HOME, LOCALAPPDATA, USERPROFILE, or HOME is set; pass --data-dir explicitly"
            .to_string(),
    )
}

/// A `diff` headline pasted into `--claim-path`, split into the three flags it
/// should have been. `None` when the input is already entity-relative.
///
/// The discriminator is NOT the shape — `port_table[5].name` and
/// `stat_device[Office AP].port_table[5].name` are the same shape, so a shape
/// test would tell an operator to restructure a correct path. It is
/// whether the leading token is an ACTUAL SURFACE in this snapshot, which
/// is exact rather than a guess.
pub(crate) fn split_diff_headline(pasted: &str, surfaces: &BTreeSet<String>) -> Option<String> {
    let open = pasted.find('[')?;
    let (surface, rest) = pasted.split_at(open);
    if !surfaces.contains(surface) {
        return None;
    }
    // FIRST `].`, not last: the entity is the leading bracket group, and
    // `rfind` would match the `].` in `port_table[5].` instead.
    let close = rest.find("].")?;
    let entity = &rest[1..close];
    let path = &rest[close + 2..];
    if entity.is_empty() || path.is_empty() {
        return None;
    }
    Some(format!(
        "  That looks like a `diff` headline. It is one string on screen and three flags here:\n    \
         --claim-surface {surface} --claim-entity '{entity}' --claim-path '{path}'"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_network_hint_is_macos_only_and_keyed_on_the_refusal() {
        let refused = "site resolution: error sending request: client error (Connect): tcp \
                       connect error: No route to host (os error 65)";
        assert!(
            local_network_hint(refused, true)
                .is_some_and(|h| h.contains("Local Network") && h.starts_with("hint: "))
        );
        // Controls: other platforms, and other failures on macOS, get no hint.
        assert_eq!(local_network_hint(refused, false), None);
        for other in [
            "site resolution: HTTP 401 Unauthorized",
            "site resolution: error sending request: operation timed out",
            "site resolution: error sending request: Connection refused (os error 61)",
        ] {
            assert_eq!(local_network_hint(other, true), None, "{other}");
        }
    }

    #[test]
    fn site_auth_hint_is_keyed_on_site_resolution_401_and_403_with_controls() {
        for rejected in [
            "site resolution: HTTP 401 Unauthorized",
            "site resolution: HTTP 403 Forbidden",
            "site resolution: HTTP 401 Unauthorized (integration/v1/sites fallback: HTTP 404 Not Found)",
        ] {
            assert!(
                site_auth_hint(rejected).is_some_and(|h| {
                    h.starts_with("hint: ")
                        && h.contains("unifi.ui.com")
                        && h.contains("/integration/v1/sites")
                        && h.contains("View or Full")
                }),
                "{rejected}"
            );
        }
        // Negative controls: non-auth HTTP errors, transport errors, and
        // non-site-resolution errors must not emit the site auth hint.
        for control in [
            "site resolution: HTTP 404 Not Found",
            "site resolution: HTTP 500 Internal Server Error",
            "site resolution: error sending request: tcp connect error: No route to host",
            "site resolution: no site named \"401\"; controller has: default",
            "stat_device: HTTP 401 Unauthorized",
        ] {
            assert_eq!(site_auth_hint(control), None, "{control}");
        }

        // Classic site-scoped probe hint triggers on auth or meta.rc=error, not 404/500.
        for rejected in [
            "HTTP 401 Unauthorized",
            "HTTP 403 Forbidden",
            "classic API returned meta.rc = \"error\"",
        ] {
            assert!(
                classic_probe_auth_hint(rejected)
                    .is_some_and(|h| { h.starts_with("hint: ") && h.contains("stat/sysinfo") }),
                "{rejected}"
            );
        }
        for control in ["HTTP 404 Not Found", "HTTP 500 Internal Server Error"] {
            assert_eq!(classic_probe_auth_hint(control), None, "{control}");
        }
    }

    #[test]
    fn diagnostics_escape_controls_and_indent_continuation_lines() {
        assert_eq!(diag_text("uniscope: plain"), "uniscope: plain");
        assert_eq!(
            diag_text("uniscope: \u{1b}[31mred\u{1b}[0m \u{202e}rtl\rover\u{7}"),
            "uniscope: \\x1b[31mred\\x1b[0m \\u{202e}rtl\\x0dover\\x07"
        );
        // A parser error keeps its shape; an injected line cannot reach column zero.
        assert_eq!(
            diag_text("uniscope: bad config\n  |\n2 | x =\nuniscope: forged\n"),
            "uniscope: bad config\n    |\n  2 | x =\n  uniscope: forged"
        );
    }

    #[test]
    fn a_secret_is_replaced_wherever_it_appears_and_a_short_one_is_left_alone() {
        let key = "0123456789abcdef";
        assert_eq!(
            replace_secret(&format!("a ({key}), {key} (b)"), Some(key)),
            "a (<api-key>), <api-key> (b)"
        );
        // Controls: nothing to replace, no key yet, and a "key" too short to
        // be one, which would otherwise eat every `a` in the message.
        assert_eq!(replace_secret("plain text", Some(key)), "plain text");
        assert_eq!(
            replace_secret(&format!("has {key}"), None),
            format!("has {key}")
        );
        assert_eq!(replace_secret("a banana", Some("a")), "a banana");
        assert_eq!(replace_secret("1234567", Some("1234567")), "1234567");
        assert_eq!(replace_secret("12345678", Some("12345678")), "<api-key>");
    }

    #[test]
    fn api_key_env_wins_and_empty_env_is_an_error_not_a_fallthrough() {
        let no_keychain = |_: &str| panic!("keychain must not be consulted when env is set");
        assert_eq!(
            api_key_from(Some(" k1 ".into()), "default", no_keychain).unwrap(),
            "k1"
        );
        let err = api_key_from(Some("   ".into()), "default", no_keychain).unwrap_err();
        assert!(err.contains("set but empty"), "{err}");
    }

    #[test]
    fn api_key_falls_back_to_keychain_and_reports_both_paths() {
        let hit = |account: &str| {
            assert_eq!(account, "second/api-key");
            Ok(Some("kc".to_string()))
        };
        assert_eq!(api_key_from(None, "second", hit).unwrap(), "kc");

        let miss = |_: &str| Ok(None);
        let err = api_key_from(None, "second", miss).unwrap_err();
        assert!(
            err.contains("UNIFI_API_KEY") && err.contains("second/api-key"),
            "{err}"
        );
    }

    #[test]
    fn watchdog_kills_a_hanging_command_and_passes_a_fast_one() {
        // The locked-keychain hang, reproduced with a slow command: the
        // watchdog must return Ok(None) (timeout, killed) rather than blocking
        // a cron-driven collector forever.
        let started = std::time::Instant::now();
        #[cfg(not(windows))]
        let result = run_with_watchdog("sleep", &["10"], Duration::from_millis(300));
        #[cfg(windows)]
        let result = run_with_watchdog(
            "ping",
            &["-n", "11", "127.0.0.1"],
            Duration::from_millis(300),
        );
        assert!(matches!(result, Ok(None)), "{result:?}");
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "watchdog did not kill promptly"
        );

        #[cfg(not(windows))]
        let ok = run_with_watchdog("echo", &["hi"], Duration::from_secs(5))
            .unwrap()
            .expect("fast command completes");
        #[cfg(windows)]
        let ok = run_with_watchdog("cmd", &["/C", "echo", "hi"], Duration::from_secs(5))
            .unwrap()
            .expect("fast command completes");
        assert!(ok.status.success());

        assert!(run_with_watchdog("/nonexistent-cmd-xyz", &[], Duration::from_secs(1)).is_err());
    }

    #[test]
    fn watchdog_drains_large_output_without_deadlocking() {
        // Emit >128 KB on both stdout and stderr — well past the 64 KB OS pipe
        // buffer. Without concurrent draining, the child blocks in write() and
        // the watchdog falsely times out.
        let started = std::time::Instant::now();
        #[cfg(not(windows))]
        let (output, max_elapsed) = (
            run_with_watchdog(
                "sh",
                &[
                    "-c",
                    "head -c 150000 /dev/zero | tr '\\0' 'a'; head -c 150000 /dev/zero | tr '\\0' 'b' >&2",
                ],
                Duration::from_secs(5),
            )
            .unwrap()
            .expect("large-output command must complete without timing out"),
            Duration::from_secs(3),
        );
        #[cfg(windows)]
        let (output, max_elapsed) = (
            run_with_watchdog(
                "powershell",
                &[
                    "-NoProfile",
                    "-Command",
                    "[Console]::Out.Write('a' * 150000); [Console]::Error.Write('b' * 150000)",
                ],
                Duration::from_secs(15),
            )
            .unwrap()
            .expect("large-output command must complete without timing out"),
            Duration::from_secs(15),
        );
        assert!(output.status.success());
        assert_eq!(output.stdout.len(), 150_000);
        assert_eq!(output.stderr.len(), 150_000);
        assert!(
            started.elapsed() < max_elapsed,
            "took too long: {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn keychain_classifier_separates_not_found_from_locked_or_denied() {
        assert_eq!(
            classify_keychain_output(Some(0), b"secret-key\n", b"", "default/api-key").unwrap(),
            Some("secret-key".to_string())
        );
        assert!(
            classify_keychain_output(Some(0), b"  \n", b"", "default/api-key").is_err(),
            "empty secret must error"
        );

        // Absent item: exit 44 (errSecItemNotFound) or matching stderr phrase.
        assert_eq!(
            classify_keychain_output(Some(44), b"", b"", "default/api-key").unwrap(),
            None
        );
        assert_eq!(
            classify_keychain_output(
                Some(1),
                b"",
                b"security: SecKeychainSearchCopyNext: The specified item could not be found in the keychain.",
                "default/api-key",
            )
            .unwrap(),
            None
        );

        // Locked keychain / interaction not allowed (36) and ACL denied (51)
        // must surface as errors naming the status and stderr, never as absent.
        let err36 = classify_keychain_output(
            Some(36),
            b"",
            b"security: SecKeychainSearchCopyNext: User interaction is not allowed.",
            "default/api-key",
        )
        .unwrap_err();
        assert!(
            err36.contains("36") && err36.contains("User interaction is not allowed"),
            "{err36}"
        );

        let err51 = classify_keychain_output(
            Some(51),
            b"",
            b"security: SecKeychainSearchCopyNext: Access denied",
            "default/api-key",
        )
        .unwrap_err();
        assert!(
            err51.contains("51") && err51.contains("Access denied"),
            "{err51}"
        );

        let sig = classify_keychain_output(None, b"", b"", "default/api-key").unwrap_err();
        assert!(sig.contains("signal"), "{sig}");
    }

    #[cfg(not(windows))]
    #[test]
    fn data_dir_errors_rather_than_inventing_a_relative_path() {
        assert_eq!(
            data_dir_from(Some("/xdg".into()), Some("/home/u".into())).unwrap(),
            PathBuf::from("/xdg/uniscope")
        );
        assert_eq!(
            data_dir_from(None, Some("/home/u".into())).unwrap(),
            PathBuf::from("/home/u/.local/share/uniscope")
        );
        let err = data_dir_from(None, None).unwrap_err();
        assert!(err.contains("--data-dir"), "{err}");

        // Relative XDG_DATA_HOME or HOME must be rejected rather than scattering
        // artifacts by cwd (XDG Base Directory spec).
        let rel_xdg =
            data_dir_from(Some("relative/xdg".into()), Some("/home/u".into())).unwrap_err();
        assert!(
            rel_xdg.contains("XDG_DATA_HOME") && rel_xdg.contains("absolute"),
            "{rel_xdg}"
        );
        let dot_xdg = data_dir_from(Some(".".into()), None).unwrap_err();
        assert!(dot_xdg.contains("XDG_DATA_HOME"), "{dot_xdg}");

        let rel_home = data_dir_from(None, Some("relative/home".into())).unwrap_err();
        assert!(
            rel_home.contains("HOME") && rel_home.contains("absolute"),
            "{rel_home}"
        );
    }

    #[cfg(windows)]
    #[test]
    fn data_dir_errors_rather_than_inventing_a_relative_path() {
        assert_eq!(
            data_dir_from_windows(
                Some(r"C:\xdg".into()),
                Some(r"C:\Users\u\AppData\Local".into()),
                Some(r"C:\Users\u".into()),
                None,
            )
            .unwrap(),
            PathBuf::from(r"C:\xdg\uniscope")
        );
        assert_eq!(
            data_dir_from_windows(
                None,
                Some(r"C:\Users\u\AppData\Local".into()),
                Some(r"C:\Users\u".into()),
                None,
            )
            .unwrap(),
            PathBuf::from(r"C:\Users\u\AppData\Local\uniscope")
        );
        assert_eq!(
            data_dir_from_windows(None, None, Some(r"C:\Users\u".into()), None).unwrap(),
            PathBuf::from(r"C:\Users\u\.local\share\uniscope")
        );
        assert_eq!(
            data_dir_from_windows(None, None, None, Some(r"C:\Users\u".into())).unwrap(),
            PathBuf::from(r"C:\Users\u\.local\share\uniscope")
        );
        let err = data_dir_from_windows(None, None, None, None).unwrap_err();
        assert!(err.contains("--data-dir"), "{err}");

        let rel_xdg = data_dir_from_windows(
            Some(r"relative\xdg".into()),
            Some(r"C:\Users\u\AppData\Local".into()),
            None,
            None,
        )
        .unwrap_err();
        assert!(
            rel_xdg.contains("XDG_DATA_HOME") && rel_xdg.contains("absolute"),
            "{rel_xdg}"
        );
        let rel_local = data_dir_from_windows(
            None,
            Some(r"relative\local".into()),
            Some(r"C:\Users\u".into()),
            None,
        )
        .unwrap_err();
        assert!(
            rel_local.contains("LOCALAPPDATA") && rel_local.contains("absolute"),
            "{rel_local}"
        );
        let rel_profile =
            data_dir_from_windows(None, None, Some(r"relative\profile".into()), None).unwrap_err();
        assert!(
            rel_profile.contains("USERPROFILE") && rel_profile.contains("absolute"),
            "{rel_profile}"
        );
    }

    #[cfg(not(windows))]
    #[test]
    fn config_path_rejects_relative_xdg_and_home() {
        assert_eq!(
            config_path_from(Some("/xdg".into()), Some("/home/u".into())).unwrap(),
            Some(PathBuf::from("/xdg/uniscope/config.toml"))
        );
        assert_eq!(
            config_path_from(None, Some("/home/u".into())).unwrap(),
            Some(PathBuf::from("/home/u/.config/uniscope/config.toml"))
        );
        assert_eq!(
            config_path_from(Some(String::new()), Some("/home/u".into())).unwrap(),
            Some(PathBuf::from("/home/u/.config/uniscope/config.toml"))
        );
        assert_eq!(config_path_from(None, None).unwrap(), None);

        let rel_xdg =
            config_path_from(Some("relative/cfg".into()), Some("/home/u".into())).unwrap_err();
        assert!(
            rel_xdg.contains("XDG_CONFIG_HOME") && rel_xdg.contains("absolute"),
            "{rel_xdg}"
        );
        let rel_home = config_path_from(None, Some("relative/home".into())).unwrap_err();
        assert!(
            rel_home.contains("HOME") && rel_home.contains("absolute"),
            "{rel_home}"
        );
    }

    #[cfg(windows)]
    #[test]
    fn config_path_rejects_relative_xdg_and_home() {
        assert_eq!(
            config_path_from_windows(
                Some(r"C:\xdg".into()),
                Some(r"C:\Users\u\AppData\Roaming".into()),
                Some(r"C:\Users\u".into()),
                None,
            )
            .unwrap(),
            Some(PathBuf::from(r"C:\xdg\uniscope\config.toml"))
        );
        assert_eq!(
            config_path_from_windows(
                None,
                Some(r"C:\Users\u\AppData\Roaming".into()),
                Some(r"C:\Users\u".into()),
                None,
            )
            .unwrap(),
            Some(PathBuf::from(
                r"C:\Users\u\AppData\Roaming\uniscope\config.toml"
            ))
        );
        assert_eq!(
            config_path_from_windows(None, None, Some(r"C:\Users\u".into()), None).unwrap(),
            Some(PathBuf::from(r"C:\Users\u\.config\uniscope\config.toml"))
        );
        assert_eq!(
            config_path_from_windows(None, None, None, None).unwrap(),
            None
        );

        let rel_appdata = config_path_from_windows(
            None,
            Some(r"relative\roaming".into()),
            Some(r"C:\Users\u".into()),
            None,
        )
        .unwrap_err();
        assert!(
            rel_appdata.contains("APPDATA") && rel_appdata.contains("absolute"),
            "{rel_appdata}"
        );
        let rel_home =
            config_path_from_windows(None, None, None, Some(r"relative\home".into())).unwrap_err();
        assert!(
            rel_home.contains("HOME") && rel_home.contains("absolute"),
            "{rel_home}"
        );
    }

    #[test]
    fn top_level_help_lists_every_subcommand() {
        let mut cmd = Cli::command();
        let names: Vec<String> = cmd
            .get_subcommands()
            .map(|sc| sc.get_name().to_string())
            .collect();
        assert!(!names.is_empty());
        let rendered = cmd.render_help().to_string();
        for name in &names {
            let needle = format!("  uniscope {name}");
            assert!(
                rendered.contains(&needle),
                "subcommand {name:?} missing from TOP_HELP_TEMPLATE:\n{rendered}"
            );
        }
    }

    #[test]
    fn cli_contract_enforces_line_width_value_names_examples_and_exit_codes() {
        const MAX_HELP_COLS: usize = 108;
        const ALLOWED_VALUE_NAMES: &[&str] = &[
            "BAND", "DURATION", "ENTITY", "FILE", "FILTER", "ID", "MAC", "MAC|NAME", "METRIC",
            "MS", "N", "NAME", "PATH", "PLATFORM", "RULE", "SECS", "SEVERITY", "SITE", "STAT",
            "STATUS", "SUBJECT", "SURFACE", "TEXT", "URL", "VALUE", "VIEW",
        ];

        fn audit_command(cmd: &mut clap::Command, path: &str) {
            let short = cmd.render_help().to_string();
            let long = cmd.render_long_help().to_string();
            for (kind, text) in [("short (-h)", &short), ("long (--help)", &long)] {
                for (line_no, line) in text.lines().enumerate() {
                    let width = line.chars().count();
                    assert!(
                        width <= MAX_HELP_COLS,
                        "{path} {kind} line {} exceeds {MAX_HELP_COLS} cols ({width}): {line}",
                        line_no + 1
                    );
                }
            }

            if path != "uniscope" {
                assert!(
                    long.contains("\nExamples:\n"),
                    "{path} --help is missing `Examples:` section:\n{long}"
                );
                if !cmd.has_subcommands() {
                    assert!(
                        long.contains("\nEXIT CODES\n"),
                        "leaf command {path} --help is missing `EXIT CODES` section:\n{long}"
                    );
                }
            }

            for arg in cmd.get_arguments() {
                if matches!(arg.get_id().as_str(), "help" | "version")
                    || !arg.get_action().takes_values()
                {
                    continue;
                }
                let val_names = arg.get_value_names().unwrap_or_default();
                assert!(
                    !val_names.is_empty(),
                    "{path} --{} takes a value without an explicit value_name",
                    arg.get_id()
                );
                for vn in val_names {
                    assert!(
                        ALLOWED_VALUE_NAMES.contains(&vn.as_str()),
                        "{path} --{} uses non-canonical value_name <{vn}>; allowed: {ALLOWED_VALUE_NAMES:?}",
                        arg.get_id()
                    );
                }
            }

            let child_names: Vec<String> = cmd
                .get_subcommands()
                .map(|sc| sc.get_name().to_string())
                .collect();
            for name in child_names {
                let child = cmd
                    .find_subcommand_mut(&name)
                    .expect("subcommand just listed");
                audit_command(child, &format!("{path} {name}"));
            }
        }

        let mut root = Cli::command();
        audit_command(&mut root, "uniscope");
    }

    #[test]
    fn catalog_renderers_stay_within_width_and_cover_every_entry() {
        let rules_text = super::check::render_rules_catalog();
        for (i, line) in rules_text.lines().enumerate() {
            assert!(
                line.chars().count() <= 108,
                "check --list-rules line {} exceeds 108 cols: {line}",
                i + 1
            );
        }
        for r in uniscope::check::rule_catalog() {
            assert!(
                rules_text.contains(r.id),
                "rule {} missing from check --list-rules",
                r.id
            );
        }

        let metrics_text = super::series::render_metrics_catalog();
        for (i, line) in metrics_text.lines().enumerate() {
            assert!(
                line.chars().count() <= 108,
                "series --list-metrics line {} exceeds 108 cols: {line}",
                i + 1
            );
        }
        for m in uniscope::series::all_specs() {
            assert!(
                metrics_text.contains(m.name),
                "metric {} missing from series --list-metrics",
                m.name
            );
        }

        let skills_text = super::skills::render_skills_catalog();
        for (i, line) in skills_text.lines().enumerate() {
            assert!(
                line.chars().count() <= 108,
                "skills list line {} exceeds 108 cols: {line}",
                i + 1
            );
        }
        for f in super::skills::BUNDLED_SKILL {
            assert!(
                skills_text.contains(f.path),
                "bundled skill file {} missing from skills list",
                f.path
            );
        }
        assert_eq!(
            super::skills::BUNDLED_SKILL.last().map(|f| f.path),
            Some("SKILL.md"),
            "SKILL.md must remain last in BUNDLED_SKILL for crash-safe atomic install order"
        );
    }
}
