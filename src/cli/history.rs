//! `history`: observed config transitions across the readable clocked corpus.

use std::process::ExitCode;

use super::corpus::SnapshotCorpus;
use super::diag;
use super::{GlobalArgs, HistoryArgs, SiteContext, parse_duration_ms};

/// Exit 0 = ran, no matched address moved. 1 = ran, at least one matched
/// address moved. 2 = could not run, INCLUDING a filter that matched nothing.
///
/// That last case is the whole reason the refusal exists. A filter matching
/// nothing and a value genuinely absent throughout render identically, and only
/// one of them is a finding — a mistyped address printed as "absent in all 71
/// snapshots" reads as "this access point has no 5 GHz radio".
pub(crate) fn run(args: HistoryArgs, global: GlobalArgs) -> ExitCode {
    let since_ms = match args.since.as_deref() {
        None => None,
        Some(spec) => match parse_duration_ms(spec) {
            Some(ms) => Some(ms),
            None => {
                diag!("uniscope: --since {spec:?}: use forms like 30d or 72h");
                return ExitCode::from(2);
            }
        },
    };
    let SiteContext {
        data_dir,
        ruleset,
        site,
        ..
    } = match SiteContext::resolve(&global, args.cfg.config) {
        Ok(ctx) => ctx,
        Err(code) => return code,
    };
    let progress = super::Progress::new("loading snapshots", !args.json);
    let mut acc = uniscope::history::HistoryAccumulator::new(&ruleset);
    let mut clockless = 0usize;

    // Stream only classified config surfaces (`ruleset.classify.keys()`),
    // projecting inside worker threads and dropping raw snapshots immediately
    // while retaining only O(1) active `Arc<Value>` projections for bridging.
    let summary = match SnapshotCorpus::stream_mapped_since_with_progress(
        &data_dir,
        &site,
        since_ms,
        false,
        &|name| ruleset.classify.contains_key(name),
        &progress,
        &|_reference, snapshot, _is_newest| {
            snapshot
                .collected_at_ms
                .map(|at_ms| uniscope::history::project_snapshot(at_ms, &snapshot, &ruleset))
        },
        |batch| {
            for item in batch {
                match item {
                    Some(projected) => acc.push(projected),
                    None => clockless += 1,
                }
            }
        },
    ) {
        Ok(s) => s,
        Err(e) => {
            progress.finish();
            diag!("uniscope: {e}");
            return ExitCode::from(2);
        }
    };
    let excluded_before_since = summary.excluded_before_since;
    if acc.snapshots() < 2 {
        progress.finish();
        if let Some(spec) = args.since.as_deref() {
            diag!(
                "uniscope: need at least 2 clock-carrying snapshots inside --since {spec:?} to see a change; {} matched ({excluded_before_since} older snapshot(s) excluded)",
                acc.snapshots()
            );
        } else {
            diag!(
                "uniscope: need at least 2 clock-carrying snapshots to see a change; this log has {}",
                acc.snapshots()
            );
        }
        return ExitCode::from(2);
    }

    progress.phase("building history");
    let h = acc.finish();
    progress.finish();
    let shown: Vec<&uniscope::history::AddressHistory> = match &args.filter {
        None => h.addresses.iter().collect(),
        Some(f) => h
            .addresses
            .iter()
            .filter(|a| uniscope::history::matches(f, &a.address, a.entity_key.as_deref()))
            .collect(),
    };

    let stable_hits: Vec<&uniscope::history::AddressCoverage> = match &args.filter {
        None => Vec::new(), // unfiltered output is about what MOVED
        Some(filter) => h
            .stable
            .iter()
            .filter(|stable| {
                uniscope::history::matches(filter, &stable.address, stable.entity_key.as_deref())
            })
            .collect(),
    };
    let baseline_hits: Vec<&uniscope::history::AddressCoverage> = match &args.filter {
        None => Vec::new(),
        Some(filter) => h
            .baselines
            .iter()
            .filter(|baseline| {
                uniscope::history::matches(
                    filter,
                    &baseline.address,
                    baseline.entity_key.as_deref(),
                )
            })
            .collect(),
    };

    // The refusal must precede the JSON branch. It did not, so
    // `history --json 'typo[x].nope'` exited 0 with an empty address list —
    // making a mistyped filter indistinguishable from a real address that never
    // moved, in exactly the mode agents consume. Rule 2a: a probe that cannot
    // fail has not been run.
    if args.filter.is_some()
        && shown.is_empty()
        && stable_hits.is_empty()
        && baseline_hits.is_empty()
    {
        diag!(
            "uniscope: REFUSED. {:?} matched none of the {} watched addresses.",
            args.filter.as_deref().unwrap_or(""),
            h.stable.len() + h.baselines.len() + h.addresses.len()
        );
        diag!(
            "  A filter that matches nothing and a value that is genuinely absent print the same, \
             and only one of them is a finding."
        );
        diag!(
            "  `diff` prints the spelling of an address (e.g. \"stat_device[Office AP].port_table[*]\"); \
             `history` with no filter lists what moved."
        );
        return ExitCode::from(2);
    }

    let exit = if shown.is_empty() {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    };

    if args.json {
        // Named objects rather than tuple arrays: a machine contract should not
        // require a reader to remember whether index 0 is the address or key.
        let observation_json = |observation: &uniscope::history::AddressCoverage| {
            serde_json::json!({
                "address": observation.address,
                "entity_key": observation.entity_key,
                "observed_snapshots": observation.observed_snapshots,
                "first_observed_ms": observation.first_observed_ms,
                "last_observed_ms": observation.last_observed_ms,
                "longest_observation_interval_ms": observation.longest_observation_interval_ms,
            })
        };
        let stable: Vec<_> = stable_hits
            .iter()
            .map(|stable| observation_json(stable))
            .collect();
        let baselines: Vec<_> = baseline_hits
            .iter()
            .map(|baseline| observation_json(baseline))
            .collect();
        let mut payload = serde_json::json!({
            "schema": uniscope::history::HISTORY_SCHEMA,
            "filter": args.filter,
            "snapshots": h.snapshots,
            "first_ms": h.first_ms,
            "last_ms": h.last_ms,
            "median_interval_ms": h.median_interval_ms,
            "longest_interval_ms": h.longest_interval_ms,
            "controller_version_observation_runs": h.controller_version_observation_runs,
            "watched": h.stable.len() + h.baselines.len() + h.addresses.len(),
            "moved": h.addresses.len(),
            "moved_matched": shown.len(),
            "stable_matched": stable_hits.len(),
            "baseline_matched": baseline_hits.len(),
            "stable": stable,
            "baselines": baselines,
            "clockless_skipped": clockless,
            "addresses": shown,
            "notes": h.notes,
        });
        if let Some(dur_ms) = since_ms
            && let Some(obj) = payload.as_object_mut()
        {
            obj.insert("since_ms".to_string(), serde_json::json!(dur_ms));
            obj.insert(
                "excluded_before_since".to_string(),
                serde_json::json!(excluded_before_since),
            );
        }
        println!(
            "{}",
            serde_json::to_string_pretty(&payload).unwrap_or_default()
        );
        return exit;
    }

    let m = |ms: u64| format!("{}m", ms / 60_000);
    println!(
        "{} snapshots · {} .. {} · median gap {} · longest gap {}",
        h.snapshots,
        h.first_ms
            .map(uniscope::quiet::fmt_utc_ms)
            .unwrap_or_default(),
        h.last_ms
            .map(uniscope::quiet::fmt_utc_ms)
            .unwrap_or_default(),
        h.median_interval_ms.map(m).unwrap_or_else(|| "?".into()),
        h.longest_interval_ms.map(m).unwrap_or_else(|| "?".into()),
    );
    if let Some(spec) = args.since.as_deref() {
        println!(
            "window: --since {}  ·  {} older snapshot(s) excluded",
            uniscope::quiet::sanitize_terminal(spec),
            excluded_before_since
        );
    }
    let watched_total = h.stable.len() + h.baselines.len() + h.addresses.len();
    match &args.filter {
        None => println!(
            "watched {watched_total} addresses · {} moved",
            h.addresses.len()
        ),
        Some(f) => {
            // Four outcomes: moved, unchanged across comparisons, baseline
            // only, and refused. Collapsing either observed category into
            // refusal says a real address did not exist; collapsing baseline
            // into unchanged invents a comparison.
            println!(
                "watched {watched_total} addresses · {} moved · {} matches {} moved, {} unchanged across comparisons, {} baseline-only",
                h.addresses.len(),
                uniscope::quiet::sanitize_terminal(&format!("{f:?}")),
                shown.len(),
                stable_hits.len(),
                baseline_hits.len()
            );
        }
    }
    if clockless > 0 {
        println!("{clockless} snapshot(s) carry no clock and are not on this axis");
    }
    println!();

    // FLAT: one line per transition, address repeated. Grouping put the address
    // on a header and the change on an indented row, which reads as subordinate
    // detail — and it made the output unsortable. Flat rows sorted by time show
    // the whole network's chronology, which is what "did these two move
    // together?" actually needs.
    let mut rows: Vec<&uniscope::history::Transition> =
        shown.iter().flat_map(|a| a.transitions.iter()).collect();
    rows.sort_by_key(|t| t.before_ms);
    let render = |v: &Option<serde_json::Value>| match v {
        None => "—".to_string(),
        Some(x) => {
            let s = match x {
                serde_json::Value::String(raw) => {
                    format!("\"{}\"", uniscope::quiet::sanitize_terminal(raw))
                }
                other => uniscope::quiet::sanitize_terminal(&other.to_string()),
            };
            // Never truncate a redaction placeholder. Cutting
            // `"<redacted: secret value no longer reported; absence is not
            // deletion>"` down to `"<redacted: secret value no l…` deletes the
            // exact words that stop a reader concluding the key was cleared.
            if s.starts_with("\"<redacted") || s.chars().count() <= 30 {
                s
            } else {
                format!("{}…", s.chars().take(29).collect::<String>())
            }
        }
    };
    for t in &rows {
        let addr = uniscope::quiet::sanitize_terminal(&uniscope::history::format_address(
            &t.surface,
            t.entity.as_deref(),
            &t.path,
        ));
        let key = t
            .entity_key
            .as_ref()
            .map(|k| format!("  ({})", uniscope::quiet::sanitize_terminal(k)))
            .unwrap_or_default();
        // `within` is an upper bound on an unknown and rounds UP; `held` is a
        // measured span and never renders nonzero as zero. The gap qualifier
        // prevents a wide per-address lapse looking like ordinary cadence.
        let gap = match t.intervening_unobserved_snapshots {
            0 => String::new(),
            1 => " · 1 intervening snapshot did not carry this address".to_string(),
            n => format!(" · {n} intervening snapshots did not carry this address"),
        };
        println!(
            "{addr}{key}  {} → {}  within {} ending {}  (held {} sample(s), {}){gap}",
            render(&t.from),
            render(&t.to),
            uniscope::quiet::fmt_bound_ms(t.before_ms.saturating_sub(t.after_ms)),
            uniscope::quiet::fmt_utc_ms(t.before_ms),
            t.held_samples,
            // One sample spans no OBSERVED time. Printing "0m" asserts the
            // value was held for zero duration, which is false — it was held
            // for somewhere between zero and the surrounding brackets. Say what
            // is known and stop.
            if t.held_samples <= 1 {
                "span unobservable from one sample".to_string()
            } else {
                uniscope::quiet::fmt_span_ms(t.held_span_ms)
            },
        );
    }
    if rows.is_empty() && stable_hits.is_empty() && baseline_hits.is_empty() {
        println!("no address differed between any two comparable observations.");
    }
    // Printed AFTER transitions and scoped by its own observation coverage;
    // global corpus length is only the denominator, never a stability claim.
    if !stable_hits.is_empty() {
        if !rows.is_empty() {
            println!();
        }
        println!("watched and never observed to differ between recorded values:");
        for stable in stable_hits.iter().take(20) {
            let key = stable
                .entity_key
                .as_ref()
                .map(|key| format!("  ({})", uniscope::quiet::sanitize_terminal(key)))
                .unwrap_or_default();
            let interval = stable
                .longest_observation_interval_ms
                .map(uniscope::quiet::fmt_bound_ms)
                .unwrap_or_else(|| "no comparison available".to_string());
            println!(
                "  {}{} — observed in {} of {} snapshots, {} .. {}; longest observation interval {}{}",
                uniscope::quiet::sanitize_terminal(&stable.address),
                key,
                stable.observed_snapshots,
                h.snapshots,
                uniscope::quiet::fmt_utc_ms(stable.first_observed_ms),
                uniscope::quiet::fmt_utc_ms(stable.last_observed_ms),
                interval,
                if stable.observed_snapshots < h.snapshots {
                    "; coverage incomplete — intervals outside observations are unknown"
                } else {
                    ""
                }
            );
        }
        if stable_hits.len() > 20 {
            println!("  … and {} more", stable_hits.len() - 20);
        }
    }
    if !baseline_hits.is_empty() {
        if !rows.is_empty() || !stable_hits.is_empty() {
            println!();
        }
        println!("baseline only — no comparison available:");
        for baseline in baseline_hits.iter().take(20) {
            let key = baseline
                .entity_key
                .as_ref()
                .map(|key| format!("  ({})", uniscope::quiet::sanitize_terminal(key)))
                .unwrap_or_default();
            println!(
                "  {}{} — observed once at {} in a {}-snapshot corpus; intervals outside that observation are unknown",
                uniscope::quiet::sanitize_terminal(&baseline.address),
                key,
                uniscope::quiet::fmt_utc_ms(baseline.first_observed_ms),
                h.snapshots,
            );
        }
        if baseline_hits.len() > 20 {
            println!("  … and {} more", baseline_hits.len() - 20);
        }
    }
    println!(
        "\ncontroller application version observations (snapshot-header context, not attribution):"
    );
    for run in &h.controller_version_observation_runs {
        let version = run
            .recorded_version
            .as_deref()
            .map(|version| uniscope::quiet::sanitize_terminal(&format!("{version:?}")))
            .unwrap_or_else(|| "not recorded (unknown, not unchanged)".to_string());
        println!(
            "  {version} — recorded in {} consecutive readable clocked snapshot(s); first {}; last {}",
            run.snapshot_count,
            uniscope::quiet::fmt_utc_ms_exact(run.first_snapshot_ms),
            uniscope::quiet::fmt_utc_ms_exact(run.last_snapshot_ms),
        );
    }
    println!(
        "Adjacent rows show only what their endpoint snapshots recorded. They do not locate an upgrade, prove continuity between samples, or attribute configuration transitions."
    );

    for n in &h.notes {
        println!("\nnote: {}", uniscope::quiet::sanitize_terminal(n));
    }
    exit
}
