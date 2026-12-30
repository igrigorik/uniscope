//! `collect --snapshot` — the verb that reads the controller (T1), and it only
//! reads. Everything here converts fetch results into the append-only
//! artifact; nothing here interprets.
//!
//! Failure posture (I9): an endpoint failure is DATA, recorded into the
//! snapshot's reachability matrix, and collection continues. A snapshot
//! always lands unless the store itself cannot write — killing the network
//! mid-collect must produce a valid artifact that says what happened, not a
//! crash and not a partial file.

use std::collections::{BTreeSet, VecDeque};
use std::sync::Mutex;
use std::time::Instant;

use serde_json::{Value, json};

use crate::log::{
    ControllerInfo, FetchOutcome, FetchRecord, SCHEMA, Snapshot, SnapshotRef, SnapshotStore,
    StoreError, config_projection, drift_basis, drift_hash,
};
use crate::registry::Endpoint;
use crate::ruleset::Ruleset;
use crate::transport::{FetchOk, FetchResult, ReadOnlySession};
use crate::types::{Mac, Site};

/// The fetch capability `collect` needs — consumer-side trait so tests drive
/// the whole pipeline with canned results and no controller. The real
/// implementation is [`ReadOnlySession`]; the guard test keeps HTTP itself
/// confined to the transport module either way.
pub trait Fetcher {
    fn fetch(&self, endpoint: &Endpoint, site: &Site, body: Option<&Value>) -> FetchResult;

    fn list_sites(&self) -> FetchResult;

    /// Fallback site discovery via `integration/v1/sites?limit=200`, invoked
    /// only when `api/self/sites` rejects a key with HTTP 401/403.
    fn list_integration_sites(&self) -> FetchResult {
        self.fetch(&Endpoint::IntegrationSites, &Site::pre_resolution(), None)
    }
}

impl Fetcher for ReadOnlySession {
    fn fetch(&self, endpoint: &Endpoint, site: &Site, body: Option<&Value>) -> FetchResult {
        ReadOnlySession::fetch(self, endpoint, site, body)
    }

    fn list_sites(&self) -> FetchResult {
        ReadOnlySession::list_sites(self)
    }

    fn list_integration_sites(&self) -> FetchResult {
        ReadOnlySession::list_integration_sites(self)
    }
}

#[derive(Debug)]
pub enum CollectError {
    /// Site resolution failed — without a resolved site no sited path may be
    /// constructed (I12), so collection cannot proceed at all.
    SiteResolution(String),
    Store(StoreError),
}

impl std::fmt::Display for CollectError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CollectError::SiteResolution(e) => write!(f, "site resolution: {e}"),
            CollectError::Store(e) => write!(f, "store: {e}"),
        }
    }
}

impl std::error::Error for CollectError {}

/// What `collect --snapshot` reports to the operator (and to scripts —
/// stable fields, output contract).
#[derive(Debug)]
pub struct CollectReport {
    pub written: SnapshotRef,
    pub site: String,
    pub ok_endpoints: usize,
    pub total_endpoints: usize,
    /// Endpoint names that failed, for the operator's eye; full detail lives
    /// in the artifact's reachability matrix.
    pub failed_endpoints: Vec<String>,
    pub duration_ms: u64,
}

/// One site row from `api/self/sites` (`name` = internal name, `desc` =
/// display name; Measured). Parsing is defensive and
/// failure is loud.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SiteEntry {
    pub internal_name: String,
    pub description: Option<String>,
}

/// Parse the self/sites response body (v1 envelope) into site entries.
/// Pure and fixture-testable; rows missing `name` are reported as errors
/// rather than skipped — a site we cannot name is a site we cannot resolve.
pub fn parse_sites(body: &Value) -> Result<Vec<SiteEntry>, String> {
    let rows = body
        .get("data")
        .and_then(Value::as_array)
        .ok_or_else(|| "self/sites response has no data array".to_string())?;
    let mut entries = Vec::with_capacity(rows.len());
    for (i, row) in rows.iter().enumerate() {
        let internal_name = row
            .get("name")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("self/sites row {i} has no usable `name` field"))?
            .to_string();
        entries.push(SiteEntry {
            internal_name,
            description: row.get("desc").and_then(Value::as_str).map(String::from),
        });
    }
    Ok(entries)
}

/// Parse the `integration/v1/sites` response body into site entries.
///
/// Field mapping is inverted relative to `api/self/sites` (Measured on Network
/// 11.1.65; Sourced from UniFi Network OpenAPI v9.1..v11.1.61):
/// `internalReference` carries the classic site key (e.g. `"default"`), while
/// `name` is the human display label (`"Default"`) and `id` is the Integration
/// API UUID (never usable in classic/v2 paths).
///
/// Fail-closed on truncation (Rule 3a / I12): if the controller reports more
/// sites than arrived in this single verbatim page (`offset > 0` or
/// `data.len() < totalCount`), refuse rather than silently dropping sites or
/// hiding a display-name collision.
pub fn parse_integration_sites(body: &Value) -> Result<Vec<SiteEntry>, String> {
    let rows = body
        .get("data")
        .and_then(Value::as_array)
        .ok_or_else(|| "integration/v1/sites response has no data array".to_string())?;
    let offset = match body.get("offset") {
        None => 0,
        Some(v) => v
            .as_u64()
            .ok_or_else(|| "integration/v1/sites response has invalid `offset`".to_string())?,
    };
    if offset > 0 {
        return Err(format!(
            "integration/v1/sites started at non-zero offset {offset}; refusing truncated site list"
        ));
    }
    if let Some(total_val) = body.get("totalCount") {
        let total = total_val
            .as_u64()
            .ok_or_else(|| "integration/v1/sites response has invalid `totalCount`".to_string())?;
        if (rows.len() as u64) < total {
            return Err(format!(
                "integration/v1/sites returned {} of {total} sites; refusing truncated site list",
                rows.len()
            ));
        }
    }
    let mut entries = Vec::with_capacity(rows.len());
    for (i, row) in rows.iter().enumerate() {
        let internal_name = row
            .get("internalReference")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                format!("integration/v1/sites row {i} has no usable `internalReference` field")
            })?
            .to_string();
        entries.push(SiteEntry {
            internal_name,
            description: row.get("name").and_then(Value::as_str).map(String::from),
        });
    }
    Ok(entries)
}

fn is_auth_rejection(error: &str) -> bool {
    error.contains("HTTP 401") || error.contains("HTTP 403")
}

/// Choose the site (I12): match the operator's request against internal name
/// or description; with no request, a single-site controller resolves to its
/// one site and a multi-site controller is an error that lists the options.
/// An AMBIGUOUS request — matching more than one site — is refused the same
/// way: first-match would be a guess wearing a green checkmark.
pub fn choose_site(entries: &[SiteEntry], requested: Option<&str>) -> Result<Site, String> {
    match requested {
        Some(want) => {
            let matches: Vec<&SiteEntry> = entries
                .iter()
                .filter(|e| e.internal_name == want || e.description.as_deref() == Some(want))
                .collect();
            match matches.as_slice() {
                [one] => Site::resolved(&one.internal_name),
                [] => Err(format!(
                    "no site named {want:?}; controller has: {}",
                    render_options(entries)
                )),
                several => Err(format!(
                    "{want:?} is ambiguous — it matches {} sites: {}; use the internal name",
                    several.len(),
                    render_options(&several.iter().map(|e| (*e).clone()).collect::<Vec<_>>())
                )),
            }
        }
        None => match entries {
            [only] => Site::resolved(&only.internal_name),
            [] => Err("controller reports no sites".to_string()),
            many => Err(format!(
                "controller has {} sites; pass --site to choose one of: {}",
                many.len(),
                render_options(many)
            )),
        },
    }
}

/// Raw on purpose: this text is also stored in `collector_runs.jsonl` and
/// emitted as JSON. Escaping for a terminal happens where text is printed.
fn render_options(entries: &[SiteEntry]) -> String {
    entries
        .iter()
        .map(|e| match &e.description {
            Some(d) => format!("{} ({d})", e.internal_name),
            None => e.internal_name.clone(),
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// I21: the ONLY settings keys whose objects may reach the log. Everything
/// else in `get/setting` is dropped and the drop is recorded — the response
/// carries live credentials (a mesh PSK, Measured; RADIUS, IPsec and mail
/// secrets by inspection) in the same envelope as the optimizer's config
/// this tool exists to watch.
const SETTING_ALLOWLIST: [&str; 1] = ["radio_ai"];

/// Project a raw `get/setting` body per I21: keep allow-listed rows verbatim,
/// record which keys were dropped (and how many rows arrived), and return a
/// self-describing artifact. `None` when the shape defies projection — the
/// caller must then withhold the body entirely, because an unparseable
/// response could carry secrets anywhere and the safe direction is OFF DISK.
pub fn project_setting_body(body: &Value) -> Option<Value> {
    let rows = body.get("data")?.as_array()?;
    let mut kept = Vec::new();
    let mut dropped: Vec<String> = Vec::new();
    for row in rows {
        match row.get("key").and_then(Value::as_str) {
            Some(key) if SETTING_ALLOWLIST.contains(&key) => kept.push(row.clone()),
            Some(key) => dropped.push(key.to_string()),
            None => dropped.push("(unkeyed row)".to_string()),
        }
    }
    dropped.sort();
    let mut projected = serde_json::Map::new();
    projected.insert(
        "uniscope_projection".to_string(),
        json!({
            "invariant": "I21",
            "allowlist": SETTING_ALLOWLIST,
            "dropped_keys": dropped,
            "source_rows": rows.len(),
        }),
    );
    projected.insert("data".to_string(), Value::Array(kept));
    // Fail closed on `meta` too (I21): project ONLY `meta.rc` when it is a
    // string so arbitrary keys under `meta` cannot bypass the allowlist.
    if let Some(rc) = body
        .get("meta")
        .and_then(|m| m.get("rc"))
        .and_then(Value::as_str)
    {
        projected.insert("meta".to_string(), json!({ "rc": rc }));
    }
    Some(Value::Object(projected))
}

/// Surfaces whose request body needs a real wall clock, so they are skipped —
/// with a recorded reason — when one is unavailable. Spelled once so the plan
/// and the skip records cannot disagree.
pub fn clock_dependent_endpoints() -> [Endpoint; 2] {
    [Endpoint::ReportHourlyAp, Endpoint::ReportHourlyUser]
}

/// The snapshot fetch plan: every registry endpoint that declares
/// `in_snapshot_plan()` (an exhaustive match — a new registry variant does
/// not compile without deciding), with its body where one is needed. The
/// binding test asserts this list and that declaration agree in both
/// directions.
///
/// The hourly report window is [now-24h, now]. When the wall clock is
/// unavailable the endpoint is SKIPPED WITH A RECORDED REASON — a report
/// window built on a fabricated clock would be a lie with a timestamp on it
/// (rule 3). Event surfaces are deliberately absent: they belong to
/// `collect --events` with its own cursor discipline.
pub fn snapshot_plan(now_ms: Option<u64>) -> Vec<(Endpoint, Option<Value>)> {
    let mut plan: Vec<(Endpoint, Option<Value>)> = vec![
        (Endpoint::StatDevice, None),
        (Endpoint::StatSta, None),
        (Endpoint::StatHealth, None),
        (Endpoint::StatRogueAp, None),
        (Endpoint::RestWlanConf, None),
        (Endpoint::RestNetworkConf, None),
        (Endpoint::GetSetting, None),
        // Clock-independent: no report window, so it is NOT in
        // `clock_dependent_endpoints()`.
        (Endpoint::StatSysinfo, None),
    ];
    if let Some(now) = now_ms {
        let start = now.saturating_sub(24 * 3600 * 1000);
        // Attribute list Measured against Network 10.5.67.
        //
        // The vendor reportedly caps this response at 10 APs when no `macs`
        // are passed (Sourced: Art-of-WiFi/UniFi-API-client). The plan stays
        // pure/stateless here; `collect_snapshot_for_site` fetches `stat/device`
        // first and injects `"macs"` with all discovered wireless AP MACs
        // before posting, falling back to this unfiltered body if `stat/device`
        // failed or yielded zero AP MACs.
        plan.push((
            Endpoint::ReportHourlyAp,
            Some(json!({
                "attrs": ["bytes", "wifi_tx_dropped", "rx_errors", "tx_errors",
                          "tx_retries", "wifi_tx_attempts", "time", "satisfaction"],
                "start": start,
                "end": now,
            })),
        ));
        // The PER-CLIENT axis. `signal` is what makes "was this client weak
        // all afternoon?" answerable, and it is the reason this
        // endpoint is here rather than a second-best reconstruction from
        // successive `stat/sta` reads: an hourly aggregate the vendor computed
        // and an instantaneous point read are different measurements.
        //
        // Measured 2026-08-31: 87 clients x 24 hours = 1,981 rows, with
        // `signal` present on 1,855 of them. The absences are real — a client
        // with no traffic in an hour gets a row without signal — and they
        // propagate rather than being filled.
        plan.push((
            Endpoint::ReportHourlyUser,
            Some(json!({
                "attrs": ["time", "rx_bytes", "tx_bytes", "signal",
                          "rx_retries", "tx_retries", "wifi_tx_attempts", "satisfaction"],
                "start": start,
                "end": now,
            })),
        ));
    }
    plan
}

/// Convert one fetch result into (record, optional response body).
/// Ok and Failed both become records; only Ok contributes a response —
/// absence of a key in `responses` is itself the honest signal the
/// projection relies on (rules 3/3a).
fn into_record(result: FetchResult) -> (FetchRecord, Option<(String, Value)>) {
    match result {
        Ok(ok) => (
            FetchRecord {
                endpoint: ok.endpoint.to_string(),
                method: ok.method.as_str().to_string(),
                path: ok.path.clone(),
                outcome: FetchOutcome::Ok {
                    envelope: ok.envelope.as_str().to_string(),
                    rows: ok.rows,
                },
                latency_ms: ok.latency_ms,
                fetched_at_ms: ok.fetched_at_ms,
            },
            Some((ok.endpoint.to_string(), ok.body)),
        ),
        Err(fail) => (
            FetchRecord {
                endpoint: fail.endpoint.to_string(),
                method: fail.method.as_str().to_string(),
                path: fail.path.clone(),
                outcome: FetchOutcome::Failed { error: fail.error },
                latency_ms: fail.latency_ms,
                fetched_at_ms: fail.fetched_at_ms,
            },
            None,
        ),
    }
}

/// Assemble the artifact from fetch results. Pure given its inputs; the
/// drift hash is computed here and re-verified by the store on append, so a
/// bug in one of the two is a loud error, not a durable lie.
pub fn assemble_snapshot(
    controller: ControllerInfo,
    results: Vec<FetchResult>,
    skipped: Vec<FetchRecord>,
    collected_at_ms: Option<u64>,
    duration_ms: u64,
    ruleset: &Ruleset,
) -> Snapshot {
    let mut fetches = Vec::with_capacity(results.len() + skipped.len());
    let mut responses = serde_json::Map::new();
    for result in results {
        let (record, response) = into_record(result);
        fetches.push(record);
        if let Some((key, body)) = response {
            responses.insert(key, body);
        }
    }
    fetches.extend(skipped);

    // The CONTROLLER's own application version, from stat/sysinfo. `None` when
    // that endpoint failed or the field is absent — a header must not claim a
    // version it did not read (rule 3). This is NOT device firmware, which is a
    // different thing and lives per-device in stat/device.
    //
    // It is in the header rather than left in the response because a controller
    // upgrade changes WHICH FIELDS THE CONTROLLER SERVES: one upgrade
    // (10.5.67 -> 10.6.101) flipped five fields' presence and manufactured three
    // of the four changes in the window that surfaced the MIGRATION finding,
    // with no cause visible anywhere in the log. A version in the header lets
    // `diff` say so.
    let withheld = crate::scrub::scrub_snapshot_responses(&mut responses, ruleset);

    // Derive the controller version AFTER scrubbing `responses` so an operator
    // omitting `stat_sysinfo[*].version` never leaks it into the header/index.
    let controller = ControllerInfo {
        version: crate::fields::controller_version(&responses),
        ..controller
    };

    let projection = config_projection(&responses, ruleset);
    Snapshot {
        schema: SCHEMA,
        collector: crate::collector_id(),
        controller,
        collected_at_ms,
        duration_ms,
        drift_hash: drift_hash(&projection),
        drift_basis: drift_basis(ruleset),
        withheld,
        fetches,
        responses,
    }
}

/// Run one snapshot collection with the ambient wall clock.
pub fn collect_snapshot<F: Fetcher + Sync>(
    fetcher: &F,
    base_url: &str,
    requested_site: Option<&str>,
    store_root: &std::path::Path,
    ruleset: &Ruleset,
) -> Result<CollectReport, CollectError> {
    collect_snapshot_at(
        fetcher,
        base_url,
        requested_site,
        store_root,
        crate::types::now_unix_millis(),
        ruleset,
    )
}

/// Resolve the target site once via `api/self/sites` (I12), falling back to
/// `integration/v1/sites?limit=200` only when classic site discovery returns
/// HTTP 401/403 (reported with local `View Only` keys on Network 11.1.61;
/// Measured `?limit=200` on Network 11.1.65).
/// Returns both the resolved [`Site`] and the winning [`FetchOk`] so snapshot
/// collection records the exchange that resolved the site without issuing a
/// second request.
pub fn resolve_site<F: Fetcher>(
    fetcher: &F,
    requested_site: Option<&str>,
) -> Result<(Site, Box<FetchOk>), CollectError> {
    match fetcher.list_sites() {
        Ok(ok) => {
            let entries = parse_sites(&ok.body).map_err(CollectError::SiteResolution)?;
            let site =
                choose_site(&entries, requested_site).map_err(CollectError::SiteResolution)?;
            Ok((site, ok))
        }
        Err(primary_fail) if is_auth_rejection(&primary_fail.error) => {
            match fetcher.list_integration_sites() {
                Ok(ok) => {
                    let entries =
                        parse_integration_sites(&ok.body).map_err(CollectError::SiteResolution)?;
                    let site = choose_site(&entries, requested_site)
                        .map_err(CollectError::SiteResolution)?;
                    Ok((site, ok))
                }
                Err(fallback_fail) => Err(CollectError::SiteResolution(format!(
                    "{} (integration/v1/sites fallback: {})",
                    primary_fail.error, fallback_fail.error
                ))),
            }
        }
        Err(fail) => Err(CollectError::SiteResolution(fail.error)),
    }
}

/// Extract wireless AP MACs from a raw `stat/device` response body: every row
/// where `type == "uap"` OR `radio_table` is a non-empty JSON array,
/// normalized via [`Mac::parse`], deduplicated and sorted.
pub fn extract_ap_macs(stat_device_body: &Value) -> Vec<String> {
    let Some(rows) = stat_device_body.get("data").and_then(Value::as_array) else {
        return Vec::new();
    };
    let mut macs = BTreeSet::new();
    for row in rows {
        let is_uap = row.get("type").and_then(Value::as_str) == Some("uap");
        let has_radios = row
            .get("radio_table")
            .and_then(Value::as_array)
            .is_some_and(|radios| !radios.is_empty());
        if !(is_uap || has_radios) {
            continue;
        }
        if let Some(raw_mac) = row.get("mac").and_then(Value::as_str)
            && let Ok(mac) = Mac::parse(raw_mac)
        {
            macs.insert(mac.as_str().to_string());
        }
    }
    macs.into_iter().collect()
}

/// Maximum number of concurrent endpoint fetches in phase 2 of snapshot
/// collection. Bounded so a controller is never flooded by a burst of
/// simultaneous report/state queries.
const SNAPSHOT_FETCH_CONCURRENCY: usize = 4;

/// Execute up to `limit` blocking tasks concurrently on scoped worker threads,
/// preserving exact input order in the output vector. No async runtime is
/// needed for at most 4 parallel HTTP/1.1 fetches per snapshot.
fn run_bounded<T, F>(tasks: Vec<F>, limit: usize) -> Vec<T>
where
    T: Send,
    F: FnOnce() -> T + Send,
{
    let total = tasks.len();
    if total == 0 {
        return Vec::new();
    }
    let workers = limit.max(1).min(total);
    let queue: Mutex<VecDeque<(usize, F)>> = Mutex::new(tasks.into_iter().enumerate().collect());
    let outputs: Mutex<Vec<Option<T>>> = Mutex::new((0..total).map(|_| None).collect());

    std::thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| {
                loop {
                    let next = queue.lock().expect("task queue lock poisoned").pop_front();
                    let Some((idx, task)) = next else { break };
                    let value = task();
                    outputs.lock().expect("output slots lock poisoned")[idx] = Some(value);
                }
            });
        }
    });

    outputs
        .into_inner()
        .expect("output slots lock poisoned")
        .into_iter()
        .map(|opt| opt.expect("all bounded tasks completed"))
        .collect()
}

/// Fetch one planned endpoint and enforce the I21 `get/setting` projection
/// immediately before any raw response can reach `assemble_snapshot` or disk.
fn fetch_planned_endpoint<F: Fetcher>(
    fetcher: &F,
    endpoint: &Endpoint,
    site: &Site,
    body: Option<&Value>,
) -> FetchResult {
    let result = fetcher.fetch(endpoint, site, body);
    // I21 enforcement point: get/setting is secret-dense and its raw body
    // must never reach the log. Project on the way in; a shape that
    // defies projection is withheld entirely and recorded as a failure —
    // secrets stay off disk even when the vendor changes the envelope.
    if matches!(endpoint, Endpoint::GetSetting) {
        match result {
            // Note: the fetch record's `rows` stays the PRE-projection
            // source count on purpose — it describes the exchange, and it
            // cross-checks against uniscope_projection.source_rows.
            Ok(mut ok) => match project_setting_body(&ok.body) {
                Some(projected) => {
                    ok.body = projected;
                    Ok(ok)
                }
                None => Err(Box::new(crate::transport::FetchFailure {
                    endpoint: ok.endpoint,
                    method: ok.method,
                    path: ok.path.clone(),
                    latency_ms: ok.latency_ms,
                    fetched_at_ms: ok.fetched_at_ms,
                    error: "get/setting response shape defied projection; body withheld \
                            (I21 — secrets must not land unprojected)"
                        .to_string(),
                })),
            },
            failed => failed,
        }
    } else {
        result
    }
}

/// Run one snapshot collection with an injected clock reading — the seam
/// that makes the no-clock degradation path (rule 3) testable instead of
/// prose: `None` must yield a recorded skip, never a fabricated window.
/// Endpoint failures never abort; only an unwritable store or an
/// unresolvable site do.
pub fn collect_snapshot_at<F: Fetcher + Sync>(
    fetcher: &F,
    base_url: &str,
    requested_site: Option<&str>,
    store_root: &std::path::Path,
    collected_at_ms: Option<u64>,
    ruleset: &Ruleset,
) -> Result<CollectReport, CollectError> {
    // Site resolution (I12): the ONE fetch allowed before a Site exists.
    let (site, sites_ok) = resolve_site(fetcher, requested_site)?;
    collect_snapshot_for_site(
        fetcher,
        base_url,
        &site,
        Some(sites_ok),
        store_root,
        collected_at_ms,
        ruleset,
    )
}

/// Run one snapshot collection against a pre-resolved [`Site`], avoiding
/// redundant `list_sites()` round-trips when `--snapshot` is combined with
/// `--events`, `--backfill`, or `--client-events`.
///
/// Phase 1 fetches `Endpoint::StatDevice` first to discover all wireless AP
/// MACs and inject `"macs"` into `Endpoint::ReportHourlyAp` (closing the 10-AP
/// silent truncation cap). Phase 2 fetches all remaining planned endpoints with
/// bounded concurrency (up to 4 in flight) while preserving exact plan order
/// and I21 `get/setting` projection.
pub fn collect_snapshot_for_site<F: Fetcher + Sync>(
    fetcher: &F,
    base_url: &str,
    site: &Site,
    sites_fetch: Option<Box<FetchOk>>,
    store_root: &std::path::Path,
    collected_at_ms: Option<u64>,
    ruleset: &Ruleset,
) -> Result<CollectReport, CollectError> {
    let started = Instant::now();

    let mut results: Vec<FetchResult> = Vec::new();
    if let Some(ok) = sites_fetch {
        results.push(Ok(ok));
    }

    let mut skipped = Vec::new();
    let mut plan = snapshot_plan(collected_at_ms);
    if collected_at_ms.is_none() {
        // EVERY clock-dependent surface records its own skip. Derived from the
        // same predicate `snapshot_plan` uses rather than named again here, so
        // a clock-dependent surface added later cannot go silently absent from
        // the reachability matrix (I9).
        for endpoint in clock_dependent_endpoints() {
            skipped.push(FetchRecord {
                endpoint: endpoint.name().to_string(),
                method: endpoint.method().as_str().to_string(),
                path: endpoint.path(site),
                outcome: FetchOutcome::Failed {
                    error: "skipped: wall clock unavailable, cannot construct report window"
                        .to_string(),
                },
                latency_ms: None, // never happened — nothing to measure (rule 3)
                fetched_at_ms: None,
            });
        }
    }

    // Phase 1: fetch `StatDevice` first so we can discover every wireless AP
    // MAC and pass `"macs"` to `ReportHourlyAp`.
    let stat_device_idx = plan
        .iter()
        .position(|(ep, _)| matches!(ep, Endpoint::StatDevice));
    let mut phase1_result: Option<(usize, FetchResult)> = None;
    let mut ap_macs: Vec<String> = Vec::new();

    if let Some(idx) = stat_device_idx {
        let (endpoint, body) = &plan[idx];
        let res = fetch_planned_endpoint(fetcher, endpoint, site, body.as_ref());
        if let Ok(ref ok) = res {
            ap_macs = extract_ap_macs(&ok.body);
        }
        phase1_result = Some((idx, res));
    }

    // Inject discovered AP MACs into `ReportHourlyAp` when non-empty. When
    // `StatDevice` failed or yielded zero AP MACs, fall back cleanly to the
    // unfiltered body (no `"macs"` key).
    if !ap_macs.is_empty() {
        for (endpoint, body) in &mut plan {
            if matches!(endpoint, Endpoint::ReportHourlyAp)
                && let Some(Value::Object(map)) = body.as_mut()
            {
                map.insert("macs".to_string(), json!(ap_macs));
            }
        }
    }

    // Phase 2: fetch all remaining planned endpoints concurrently in bounded
    // batches of up to 4, preserving exact plan order.
    let remaining_indices: Vec<usize> = (0..plan.len())
        .filter(|&idx| Some(idx) != stat_device_idx)
        .collect();
    let remaining_results = run_bounded(
        remaining_indices
            .iter()
            .map(|&idx| {
                let (endpoint, body) = &plan[idx];
                move || fetch_planned_endpoint(fetcher, endpoint, site, body.as_ref())
            })
            .collect(),
        SNAPSHOT_FETCH_CONCURRENCY,
    );

    // Reassemble planned results in exact plan order.
    let mut ordered_plan_results: Vec<Option<FetchResult>> =
        (0..plan.len()).map(|_| None).collect();
    if let Some((idx, res)) = phase1_result {
        ordered_plan_results[idx] = Some(res);
    }
    for (idx, res) in remaining_indices.into_iter().zip(remaining_results) {
        ordered_plan_results[idx] = Some(res);
    }
    for res in ordered_plan_results {
        results.push(res.expect("every planned endpoint produced a result"));
    }

    let duration_ms = started.elapsed().as_millis() as u64;
    let controller = ControllerInfo {
        base_url: sanitize_base_url(base_url),
        site_internal_name: site.as_str().to_string(),
        // Filled in by `assemble_snapshot`, where the responses exist.
        version: None,
    };

    let ok_endpoints = results.iter().filter(|r| r.is_ok()).count();
    let failed_endpoints: Vec<String> = results
        .iter()
        .filter_map(|r| r.as_ref().err().map(|f| f.endpoint.to_string()))
        .chain(skipped.iter().map(|s| s.endpoint.clone()))
        .collect();
    let total_endpoints = results.len() + skipped.len();

    let snapshot = assemble_snapshot(
        controller,
        results,
        skipped,
        collected_at_ms,
        duration_ms,
        ruleset,
    );

    let store = SnapshotStore::open(store_root, site.as_str()).map_err(CollectError::Store)?;
    let written = store
        .append(&snapshot, ruleset)
        .map_err(CollectError::Store)?;

    Ok(CollectReport {
        written,
        site: site.as_str().to_string(),
        ok_endpoints,
        total_endpoints,
        failed_endpoints,
        duration_ms,
    })
}

/// Strip URL userinfo (`user:pass@`) before recording `controller.base_url` in
/// snapshot headers so credentials passed on the command line never land on disk.
fn sanitize_base_url(raw: &str) -> String {
    crate::transport::strip_uri_userinfo(raw)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn run_bounded_handles_empty_zero_limit_oversized_limit_and_preserves_order() {
        // Empty input returns empty without spawning workers.
        let empty: Vec<usize> = run_bounded(Vec::<fn() -> usize>::new(), 4);
        assert!(empty.is_empty());

        // limit == 0 clamps to 1 worker instead of stalling or dropping tasks.
        let clamped = run_bounded(vec![|| 10usize, || 20, || 30], 0);
        assert_eq!(clamped, vec![10, 20, 30]);

        // limit > total spawns at most `total` workers and preserves input order
        // even when later tasks finish earlier.
        let tasks: Vec<Box<dyn FnOnce() -> usize + Send>> = vec![
            Box::new(|| {
                std::thread::sleep(Duration::from_millis(30));
                0
            }),
            Box::new(|| 1),
        ];
        assert_eq!(run_bounded(tasks, 16), vec![0, 1]);
    }
}
