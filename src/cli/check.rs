//! `check`: deterministic rules over the local log -> findings + falsifiers.

use std::process::ExitCode;

use super::corpus::{LoadMode, SnapshotCorpus};
use super::diag;
use super::{
    CatalogGroup, CatalogRow, CheckArgs, CheckSeverityFilter, GlobalArgs, Progress, SiteContext,
    parse_duration_ms, render_catalog,
};

const CHECK_INTERVALS_SHOWN: usize = 5;

fn summarize_check_corpus(
    loaded: &[(uniscope::log::SnapshotRef, uniscope::log::Snapshot)],
    unreadable_snapshots: usize,
) -> uniscope::check::CheckCorpus {
    let first = loaded
        .first()
        .expect("check rejects an empty readable corpus");
    let last = loaded
        .last()
        .expect("check rejects an empty readable corpus");
    let stamps: Vec<u64> = loaded
        .iter()
        .filter_map(|(_, snapshot)| snapshot.collected_at_ms)
        .collect();
    // A missing artifact or clock means no complete time axis exists. Joining
    // the surrounding timestamps would claim nothing was recorded inside even
    // though the unplaceable artifact may be exactly there.
    let axis_complete = unreadable_snapshots == 0 && stamps.len() == loaded.len();
    let mut spacing: Vec<u64> = if axis_complete {
        stamps
            .windows(2)
            .map(|window| window[1].saturating_sub(window[0]))
            .collect()
    } else {
        Vec::new()
    };
    let mut ranked: Vec<uniscope::check::CorpusInterval> = if axis_complete {
        stamps
            .windows(2)
            .map(|window| uniscope::check::CorpusInterval {
                duration_ms: window[1].saturating_sub(window[0]),
                after_ms: window[0],
                before_ms: window[1],
            })
            .collect()
    } else {
        Vec::new()
    };
    // Rank, never classify. No cadence-independent threshold distinguishes a
    // normal sampling interval from a hole; the longest interval is the actual
    // resolution limit and the machine contract preserves exact milliseconds.
    ranked.sort_unstable_by(|a, b| {
        b.duration_ms
            .cmp(&a.duration_ms)
            .then_with(|| a.after_ms.cmp(&b.after_ms))
    });
    let median_interval_ms = uniscope::quiet::median_u64(&mut spacing);
    let longest_unshown_interval_ms = ranked
        .get(CHECK_INTERVALS_SHOWN)
        .map(|interval| interval.duration_ms);
    let intervals = axis_complete.then_some(ranked.len());
    ranked.truncate(CHECK_INTERVALS_SHOWN);
    let longest_intervals = axis_complete.then_some(ranked);

    uniscope::check::CheckCorpus {
        readable_snapshots: loaded.len(),
        unreadable_snapshots,
        first_snapshot_stamp: first.0.stamp.clone(),
        last_snapshot_stamp: last.0.stamp.clone(),
        clocked_snapshots: stamps.len(),
        first_clock_ms: stamps.first().copied(),
        last_clock_ms: stamps.last().copied(),
        intervals,
        median_interval_ms,
        longest_intervals,
        longest_unshown_interval_ms,
    }
}

fn print_check_corpus(corpus: &uniscope::check::CheckCorpus) {
    let unreadable = if corpus.unreadable_snapshots > 0 {
        format!(
            "  ·  {} unreadable snapshot(s) excluded",
            corpus.unreadable_snapshots
        )
    } else {
        String::new()
    };
    let clockless = if corpus.clocked_snapshots < corpus.readable_snapshots {
        format!("  ·  only {} carried a clock", corpus.clocked_snapshots)
    } else {
        String::new()
    };
    println!(
        "log: {} snapshot(s), {} .. {}{}{}{}",
        corpus.readable_snapshots,
        corpus.first_snapshot_stamp,
        corpus.last_snapshot_stamp,
        corpus
            .median_interval_ms
            .map(|interval| format!(
                "  ·  {} interval(s), ~{}m typical",
                corpus.intervals.unwrap_or(0),
                interval / 60_000
            ))
            .unwrap_or_default(),
        unreadable,
        clockless,
    );
    if let (Some(intervals), Some(longest)) = (corpus.intervals, corpus.longest_intervals.as_ref())
        && !longest.is_empty()
    {
        println!(
            "     longest {} of {} interval(s) between snapshots — nothing was recorded inside \
             these, so a value that changed and changed back within one left no trace:",
            longest.len(),
            intervals
        );
        for interval in longest {
            println!(
                "       {:>8}  {} .. {}",
                uniscope::quiet::fmt_span_ms(interval.duration_ms),
                uniscope::quiet::fmt_utc_ms(interval.after_ms),
                uniscope::quiet::fmt_utc_ms(interval.before_ms)
            );
        }
        if let Some(next) = corpus.longest_unshown_interval_ms {
            println!(
                "       … and {} more, none longer than {}",
                intervals.saturating_sub(longest.len()),
                uniscope::quiet::fmt_bound_ms(next)
            );
        }
    }
}

pub(crate) fn render_rules_catalog() -> String {
    let catalog = uniscope::check::rule_catalog();
    let sections: &[(&str, &[&str])] = &[
        ("Governance & WLAN", &["governance"]),
        ("Capacity & Interference", &["capacity"]),
        ("Coverage & Throughput", &["coverage", "throughput"]),
        ("Roaming", &["roaming"]),
        ("AP & Wired Health", &["ap_health"]),
        ("WAN", &["wan"]),
    ];

    let mut groups: Vec<CatalogGroup<'_>> = sections
        .iter()
        .map(|(heading, _)| CatalogGroup {
            heading,
            rows: Vec::new(),
        })
        .collect();
    let mut other_rows = Vec::new();

    for r in &catalog {
        let prefix = r.id.split('.').next().unwrap_or("");
        let kind = match r.kind {
            uniscope::check::RuleKind::Predicate => "predicate",
            uniscope::check::RuleKind::Measurement => "measurement",
        };
        let row = CatalogRow {
            id: r.id,
            meta: kind.to_string(),
            detail: format!("needs {}", r.needs),
            summary: None,
        };
        if let Some(idx) = sections
            .iter()
            .position(|(_, prefixes)| prefixes.contains(&prefix))
        {
            groups[idx].rows.push(row);
        } else {
            other_rows.push(row);
        }
    }
    if !other_rows.is_empty() {
        groups.push(CatalogGroup {
            heading: "Other",
            rows: other_rows,
        });
    }

    let title = format!(
        "uniscope check \u{2014} {} deterministic rules",
        catalog.len()
    );
    let footer = "\
Scope:
  predicate    reads the newest snapshot only
  measurement  reads the whole log (or --since window)

Static capability list (prints the same without a log). A listed rule may still
not run if the surface it needs was missing; read `rules_evaluated` in
`uniscope check --json` for what actually ran.";
    render_catalog(&title, &groups, footer)
}

struct RuleSelection {
    ids: std::collections::BTreeSet<&'static str>,
    ordered: Vec<&'static str>,
    all_predicates: bool,
}

fn resolve_rule_selection(
    patterns: &[String],
    catalog: &[uniscope::check::RuleInfo],
) -> Result<Option<RuleSelection>, String> {
    if patterns.is_empty() {
        return Ok(None);
    }
    let mut ids = std::collections::BTreeSet::new();
    for raw in patterns {
        let pat = raw.trim();
        if pat.is_empty() {
            return Err(
                "--rule: empty rule pattern; pass a rule id or `*` glob from `uniscope check --list-rules`"
                    .to_string(),
            );
        }
        let mut matched_any = false;
        for rule in catalog {
            if uniscope::ruleset::glob_match(pat, rule.id) {
                ids.insert(rule.id);
                matched_any = true;
            }
        }
        if !matched_any {
            return Err(format!(
                "--rule {pat:?} matched none of the {} rules in this build (run `uniscope check --list-rules`)",
                catalog.len()
            ));
        }
    }
    let mut ordered = Vec::with_capacity(ids.len());
    let mut all_predicates = true;
    for rule in catalog {
        if ids.contains(rule.id) {
            ordered.push(rule.id);
            if rule.kind != uniscope::check::RuleKind::Predicate {
                all_predicates = false;
            }
        }
    }
    Ok(Some(RuleSelection {
        ids,
        ordered,
        all_predicates,
    }))
}

/// Format an extracted Markdown rule explainer to `<= 100` columns on
/// paragraphs and list items while leaving headings, Markdown tables, and
/// fenced code blocks untouched.
fn format_explainer_for_terminal(section: &str) -> String {
    let mut out = String::new();
    let mut in_fence = false;
    for line in section.lines() {
        if line.starts_with("```") {
            in_fence = !in_fence;
            out.push_str(line);
            out.push('\n');
            continue;
        }
        if in_fence || line.is_empty() || line.starts_with('#') || line.starts_with('|') {
            out.push_str(line);
            out.push('\n');
            continue;
        }
        if let Some(rest) = line.strip_prefix("- ") {
            uniscope::quiet::push_hanging_wrapped(&mut out, "- ", "  ", rest, 100);
            continue;
        }
        // Numbered list item (`1. ...`, `2. ...`): keep hanging indent aligned.
        let digits = line.bytes().take_while(|b| b.is_ascii_digit()).count();
        if digits > 0 && line[digits..].starts_with(". ") {
            let prefix = &line[..digits + 2];
            let cont = " ".repeat(digits + 2);
            uniscope::quiet::push_hanging_wrapped(
                &mut out,
                prefix,
                &cont,
                &line[digits + 2..],
                100,
            );
            continue;
        }
        uniscope::quiet::push_hanging_wrapped(&mut out, "", "", line, 100);
    }
    out
}

/// Everything `check` decides, as data: the longitudinal rules over `corpus_data`
/// (newest snapshot last), the collector and event-stream rules, and the strict
/// selection boundary. `uniscope otel push` reports the same findings by calling
/// this, so a dashboard and `check` cannot disagree.
#[allow(clippy::too_many_arguments)]
pub(crate) fn evaluate_report(
    corpus_data: &SnapshotCorpus,
    unreadable: &[String],
    ruleset: &uniscope::ruleset::Ruleset,
    site_dir: &std::path::Path,
    since_ms: Option<u64>,
    selected_ids: Option<&std::collections::BTreeSet<&'static str>>,
    progress: &Progress,
    frames: &uniscope::frame::FrameStore,
) -> uniscope::check::CheckReport {
    let Some((_, snapshot)) = corpus_data.loaded.last() else {
        return uniscope::check::CheckReport::default();
    };
    let frame_arcs: Vec<Option<std::sync::Arc<uniscope::frame::HistoryFrame>>> = corpus_data
        .loaded
        .iter()
        .map(|(r, _)| frames.get(&r.integrity_hash))
        .collect();
    let history: Vec<uniscope::series::SeriesInput> = corpus_data
        .loaded
        .iter()
        .zip(&frame_arcs)
        .map(|((r, s), f)| uniscope::series::SeriesInput::of_framed(r, s, f.as_deref()))
        .collect();

    let want = |id: &str| selected_ids.is_none_or(|s| s.contains(id));

    progress.phase("evaluating rules");
    let mut report = uniscope::check::run_rules_over_log_selected(&history, ruleset, selected_ids);
    for u in unreadable {
        // Not a silent skip: on the healthy `load_newest` fast-path `unreadable`
        // is empty; it is non-empty only when the newest archive on disk failed
        // to load (falling back to an older snapshot) or when a historical
        // corpus load hit a corrupt archive. Either way, an unreadable archive
        // is a hole in the evidence and must be recorded (Rule 3a).
        report.indeterminate.push(uniscope::check::Indeterminate {
            rule: "check",
            subject: None,
            reason: format!(
                "a snapshot in this log could not be read and is missing from every measurement \
                 below — {u}"
            ),
        });
    }

    if want(uniscope::check::RULE_COLLECTOR_STALE) {
        let collector_finding = uniscope::check::collector_coverage(snapshot);
        report
            .rules_evaluated
            .insert(uniscope::check::RULE_COLLECTOR_STALE);
        if let Some(f) = collector_finding {
            report.findings.push(f);
        }
    }

    if want(uniscope::check::RULE_COLLECTOR_TRANSPORT_FAILURES) {
        match uniscope::events::read_collector_runs(site_dir) {
            Ok((runs, unparsable)) => {
                if !runs.is_empty() || unparsable > 0 {
                    report
                        .rules_evaluated
                        .insert(uniscope::check::RULE_COLLECTOR_TRANSPORT_FAILURES);
                    if let Some(f) = uniscope::check::collector_transport_health(&runs, unparsable)
                    {
                        report.findings.push(f);
                    }
                }
            }
            Err(e) => {
                progress.finish();
                diag!(
                    "note: could not read {} for collector transport health: {e}",
                    site_dir
                        .join(uniscope::events::COLLECTOR_RUNS_FILE)
                        .display()
                );
            }
        }
    }

    let want_dfs = want(uniscope::check::RULE_DFS_RADAR_RECURRING);
    let want_ping_pong = want(uniscope::check::RULE_ROAMING_CLIENT_PING_PONG);
    let want_sticky = want(uniscope::check::RULE_ROAMING_CLIENT_STICKY_OR_DEGRADED);
    let want_mesh = want(uniscope::check::RULE_MESH_BACKHAUL);
    let want_wan = want(uniscope::check::RULE_WAN_HEALTH);
    let any_event_rule = want_dfs || want_ping_pong || want_sticky || want_mesh || want_wan;
    let need_radar_corroboration = want(uniscope::check::RULE_CHANNEL_NOT_IN_EFFECT)
        && report
            .findings
            .iter()
            .any(|f| f.rule == uniscope::check::RULE_CHANNEL_NOT_IN_EFFECT);

    if any_event_rule || need_radar_corroboration {
        let events_dir = site_dir.join("events");
        let device_names = uniscope::fields::device_display_names(&snapshot.responses);
        let client_names = uniscope::fields::client_display_names(&snapshot.responses);
        // `corroborate_radar_events` always inspects the trailing 24 hours
        // (`RADAR_WINDOW_MS`), independent of `--since`. When both an event
        // measurement rule (`--since` window) and radar corroboration (24h
        // window) run together, scan from the wider of the two cutoffs and
        // slice `rule_stream` down to `rule_events_after_ms` so co-selecting
        // another rule under `--since < 24h` never alters
        // `governance.channel_not_in_effect`'s corroboration evidence.
        let radar_cutoff_ms = snapshot
            .collected_at_ms
            .map(|now| now.saturating_sub(24 * 3_600_000));
        let rule_events_after_ms = since_ms.and_then(|dur_ms| {
            snapshot
                .collected_at_ms
                .map(|now| now.saturating_sub(dur_ms))
        });
        let scan_after_ms = match (any_event_rule, need_radar_corroboration) {
            (true, true) => match (rule_events_after_ms, radar_cutoff_ms) {
                (Some(a), Some(b)) => Some(a.min(b)),
                _ => None,
            },
            (true, false) => rule_events_after_ms,
            (false, true) => radar_cutoff_ms,
            (false, false) => None,
        };
        let event_keys: &[&str] = if any_event_rule {
            &[
                "RADAR",
                "DFS",
                "CLIENT_ROAMED_2",
                "DEVICE_MESHED",
                "DEVICE_STOP_MESH",
                "ISP_PACKET_LOSS",
                "NETWORK_WAN_FAILED",
            ]
        } else {
            &["RADAR", "DFS"]
        };

        if uniscope::events::has_all_feed_on_disk(&events_dir) {
            match uniscope::events::scan_filtered_all_feed(&events_dir, event_keys, scan_after_ms) {
                Ok(mut stream) => {
                    if stream.anomalies > 0 {
                        progress.finish();
                        diag!(
                            "note: {} malformed line(s) or unrecognized archive(s) under {} (crash evidence, skipped)",
                            stream.anomalies,
                            events_dir.display()
                        );
                    }
                    // Run 24h radar corroboration BEFORE narrowing `stream` to
                    // `--since` (`rule_events_after_ms`) so zero cloning is needed.
                    if need_radar_corroboration {
                        uniscope::check::corroborate_radar_events(
                            &mut report,
                            &stream.events,
                            snapshot.collected_at_ms,
                        );
                    }
                    if any_event_rule {
                        if let Some(min_ms) = rule_events_after_ms
                            && scan_after_ms != Some(min_ms)
                        {
                            stream.events.retain(|ev| match ev {
                                uniscope::events::StreamLine::Event { ts_ms, .. } => {
                                    *ts_ms >= min_ms
                                }
                                uniscope::events::StreamLine::Gap { .. } => true,
                            });
                        }
                        if want_dfs {
                            uniscope::check::dfs_radar_recurring(
                                &mut report,
                                Some(&stream),
                                &device_names,
                            );
                        }
                        if want_ping_pong || want_sticky {
                            uniscope::check::roaming_event_rules(
                                &mut report,
                                Some(&stream),
                                ruleset,
                                &client_names,
                                &device_names,
                            );
                        }
                        if want_mesh {
                            uniscope::check::mesh_flap_events(
                                &mut report,
                                Some(&stream),
                                &device_names,
                            );
                        }
                        if want_wan {
                            uniscope::check::wan_event_health(&mut report, Some(&stream));
                        }
                    }
                }
                Err(e) => {
                    progress.finish();
                    diag!(
                        "note: could not read {} for event-stream analysis: {e}",
                        events_dir.display()
                    );
                    if want_dfs {
                        uniscope::check::dfs_radar_recurring(&mut report, None, &device_names);
                    }
                    if want_ping_pong || want_sticky {
                        uniscope::check::roaming_event_rules(
                            &mut report,
                            None,
                            ruleset,
                            &client_names,
                            &device_names,
                        );
                    }
                    if want_mesh {
                        uniscope::check::mesh_flap_events(&mut report, None, &device_names);
                    }
                    if want_wan {
                        uniscope::check::wan_event_health(&mut report, None);
                    }
                }
            }
        } else {
            if want_dfs {
                uniscope::check::dfs_radar_recurring(&mut report, None, &device_names);
            }
            if want_ping_pong || want_sticky {
                uniscope::check::roaming_event_rules(
                    &mut report,
                    None,
                    ruleset,
                    &client_names,
                    &device_names,
                );
            }
            if want_mesh {
                uniscope::check::mesh_flap_events(&mut report, None, &device_names);
            }
            if want_wan {
                uniscope::check::wan_event_health(&mut report, None);
            }
        }
    }

    // Enforce strict selection boundary (including shared two-rule helpers such
    // as `roaming_event_rules` when only one of the pair was requested).
    if let Some(sel) = selected_ids {
        report.findings.retain(|f| sel.contains(f.rule));
        report
            .indeterminate
            .retain(|i| i.rule == "check" || sel.contains(i.rule));
        report.rules_evaluated.retain(|r| sel.contains(r));
    }
    report
}

/// Exit contract for `check` (output contract v2): 0 = ran, nothing at Warn
/// or above; 1 = at least one Warn+ finding; 2 = could not run (no log, no
/// snapshot, ambiguous site, unreadable artifact). Indeterminate results do
/// NOT affect the exit code — they are honesty, not alarm.
pub(crate) fn run(args: CheckArgs, global: GlobalArgs) -> ExitCode {
    if args.list_rules {
        print!("{}", render_rules_catalog());
        return ExitCode::SUCCESS;
    }
    let catalog = uniscope::check::rule_catalog();
    if let Some(ref raw_rule) = args.explain {
        let wanted = raw_rule.trim();
        if wanted.is_empty() {
            diag!("uniscope: --explain requires a rule ID (run `uniscope check --list-rules`)");
            return ExitCode::from(2);
        }
        if let Some(section) = super::skills::find_rule_explainer(wanted) {
            print!("{}", format_explainer_for_terminal(section));
            return ExitCode::SUCCESS;
        }
        let needle = wanted.to_ascii_lowercase();
        let suggestions: Vec<&str> = catalog
            .iter()
            .map(|r| r.id)
            .filter(|id| {
                if wanted.contains('*') {
                    uniscope::ruleset::glob_match(wanted, id)
                } else {
                    id.to_ascii_lowercase().contains(&needle)
                }
            })
            .collect();
        if suggestions.is_empty() {
            diag!(
                "uniscope: unknown rule {:?} for --explain (run `uniscope check --list-rules` \
                 to see all {} rule IDs)",
                uniscope::quiet::sanitize_terminal(wanted),
                catalog.len()
            );
        } else {
            diag!(
                "uniscope: unknown rule {:?} for --explain; matching rule IDs: {}",
                uniscope::quiet::sanitize_terminal(wanted),
                suggestions.join(", ")
            );
        }
        return ExitCode::from(2);
    }
    let rule_selection = match resolve_rule_selection(&args.rules, &catalog) {
        Ok(sel) => sel,
        Err(e) => {
            diag!("uniscope: {e}");
            return ExitCode::from(2);
        }
    };
    let since_ms = match args.since.as_deref() {
        None => None,
        Some(spec) => match parse_duration_ms(spec) {
            Some(ms) => Some(ms),
            None => {
                diag!("uniscope: --since {spec:?}: use forms like 7d or 36h");
                return ExitCode::from(2);
            }
        },
    };
    let SiteContext {
        data_dir,
        ruleset,
        site,
        site_dir,
    } = match SiteContext::resolve(&global, args.cfg.config) {
        Ok(ctx) => ctx,
        Err(code) => return code,
    };

    let progress = Progress::new("loading snapshots", !args.json);
    let frames = uniscope::frame::FrameStore::new();
    // Predicate-only `--rule` selection without `--since` needs only the newest
    // snapshot (`O(1)` decompression regardless of corpus length). If the newest
    // archive on disk is corrupt (`Err`), fall back to `load_since_with_progress`
    // so the newest readable snapshot is selected and the corrupt file reported.
    let mut predicate_skipped_older: Option<usize> = None;
    let corpus_data = if since_ms.is_none()
        && rule_selection
            .as_ref()
            .is_some_and(|sel| sel.all_predicates)
        && let Ok(newest) = SnapshotCorpus::load_newest(&data_dir, &site)
    {
        match newest.latest {
            Some(pair) => {
                predicate_skipped_older = Some(newest.total_listed.saturating_sub(1));
                SnapshotCorpus {
                    loaded: vec![pair],
                    unreadable: Vec::new(),
                    anomalies: newest.anomalies,
                    excluded_before_since: 0,
                }
            }
            None => SnapshotCorpus {
                loaded: Vec::new(),
                unreadable: Vec::new(),
                anomalies: newest.anomalies,
                excluded_before_since: 0,
            },
        }
    } else {
        match SnapshotCorpus::load_since_with_progress(
            &data_dir,
            &site,
            since_ms,
            &progress,
            LoadMode::Frames(&frames),
        ) {
            Ok(c) => c,
            Err(e) => {
                progress.finish();
                diag!("uniscope: {e}");
                return ExitCode::from(2);
            }
        }
    };
    if !corpus_data.anomalies.is_empty() {
        progress.finish();
    }
    for anomaly in &corpus_data.anomalies {
        diag!(
            "note: {} — {}",
            uniscope::quiet::sanitize_terminal(&anomaly.path.display().to_string()),
            anomaly.reason
        );
    }
    if corpus_data.total_snapshots() == 0 {
        progress.finish();
        diag!(
            "uniscope: no snapshots for site {site:?} under {} — run `collect --snapshot` first",
            data_dir.display()
        );
        return ExitCode::from(2);
    }
    let unreadable: Vec<String> = corpus_data
        .unreadable
        .iter()
        .map(|(r, e)| format!("{}: {e}", r.stamp))
        .collect();
    let Some((latest, snapshot)) = corpus_data.loaded.last() else {
        progress.finish();
        diag!(
            "uniscope: no snapshot under {} could be read — {} unreadable",
            data_dir.display(),
            unreadable.len()
        );
        for u in &unreadable {
            diag!("  {u}");
        }
        return ExitCode::from(2);
    };
    let corpus = summarize_check_corpus(&corpus_data.loaded, unreadable.len());
    let selected_ids = rule_selection.as_ref().map(|s| &s.ids);
    let mut report = evaluate_report(
        &corpus_data,
        &unreadable,
        &ruleset,
        &site_dir,
        since_ms,
        selected_ids,
        &progress,
        &frames,
    );

    // Clear progress cleanly before printing any report output to stdout.
    progress.finish();
    if !args.json {
        if let Some(skipped_older) = predicate_skipped_older
            && skipped_older > 0
        {
            println!(
                "log: newest snapshot {}  \u{00b7}  {} older snapshot(s) skipped (predicate-only --rule)",
                latest.stamp, skipped_older
            );
        } else {
            print_check_corpus(&corpus);
            match uniscope::events::summarize_all_feed(&site_dir.join("events")) {
                Ok(Some(ev_sum)) => {
                    let span = match (ev_sum.oldest_event_ms, ev_sum.newest_event_ms) {
                        (Some(oldest), Some(newest)) => format!(
                            "{} .. {}",
                            uniscope::quiet::fmt_utc_ms(oldest),
                            uniscope::quiet::fmt_utc_ms(newest)
                        ),
                        _ => "none".to_string(),
                    };
                    let polled =
                        match uniscope::events::EventStore::read_cursor_stamp(&data_dir, &site) {
                            Some(ms) => {
                                format!(
                                    "  \u{00b7}  last polled {}",
                                    uniscope::quiet::fmt_utc_ms(ms)
                                )
                            }
                            None => String::new(),
                        };
                    println!(
                        "stored all events (full store): {span}  \u{00b7}  {} gap(s){polled}",
                        ev_sum.gaps
                    );
                }
                Ok(None) => {
                    let polled =
                        match uniscope::events::EventStore::read_cursor_stamp(&data_dir, &site) {
                            Some(ms) => uniscope::quiet::fmt_utc_ms(ms),
                            None => "unknown".to_string(),
                        };
                    println!(
                        "stored all events (full store): absent  \u{00b7}  last polled {polled}"
                    );
                }
                Err(e) => {
                    diag!(
                        "note: could not summarize {}: {e}",
                        site_dir.join("events").display()
                    );
                }
            }
        }
        if let Some(spec) = args.since.as_deref() {
            println!(
                "window: --since {}  \u{00b7}  {} older snapshot(s) excluded",
                uniscope::quiet::sanitize_terminal(spec),
                corpus_data.excluded_before_since
            );
        }
        if let Some(sel) = &rule_selection {
            let pat_display = args
                .rules
                .iter()
                .map(|p| uniscope::quiet::sanitize_terminal(p.trim()))
                .collect::<Vec<_>>()
                .join(", ");
            println!(
                "rules: {} of {} selected (--rule {})",
                sel.ordered.len(),
                catalog.len(),
                pat_display
            );
        }
    }

    // Which requested rules did not execute on this log, so "was X checked?" is
    // answerable from the run rather than from a static manifest.
    if !args.json {
        let ran = &report.rules_evaluated;
        let requested_ids: Vec<&str> = match &rule_selection {
            Some(sel) => sel.ordered.clone(),
            None => catalog.iter().map(|r| r.id).collect(),
        };
        let skipped: Vec<&str> = requested_ids
            .iter()
            .copied()
            .filter(|id| !ran.contains(id))
            .collect();
        if !skipped.is_empty() {
            let mut banner = String::new();
            let headline = format!(
                "not evaluated on this log ({} of {}): {}",
                skipped.len(),
                requested_ids.len(),
                skipped.join(", ")
            );
            uniscope::quiet::push_hanging_wrapped(&mut banner, "", "  ", &headline, 100);
            println!(
                "\n{}  \u{2014} the usable input each needs was absent or insufficient. See the INDET \
                 reasons; NOT the same as checked-and-clean.",
                banner
            );
        }
    }

    // The operator's knowledge, layered on AFTER the rules ran.
    uniscope::check::apply_context(&mut report, &ruleset);
    report.snapshot = Some(uniscope::check::SnapshotAnchor {
        stamp: latest.stamp.clone(),
        integrity_hash: latest.integrity_hash.clone(),
        site: site.clone(),
        collected_at_ms: snapshot.collected_at_ms,
    });
    report.corpus = Some(corpus);

    let exit_code = if uniscope::check::actionable(&report) > 0 {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    };

    if args.json {
        let rendered = if since_ms.is_none() && rule_selection.is_none() {
            serde_json::to_string_pretty(&report)
        } else {
            serde_json::to_value(&report).and_then(|mut val| {
                if let Some(dur_ms) = since_ms
                    && let Some(corpus_obj) = val.get_mut("corpus").and_then(|c| c.as_object_mut())
                {
                    corpus_obj.insert("since_ms".to_string(), serde_json::json!(dur_ms));
                    corpus_obj.insert(
                        "excluded_before_since".to_string(),
                        serde_json::json!(corpus_data.excluded_before_since),
                    );
                }
                if let Some(skipped_older) = predicate_skipped_older
                    && let Some(corpus_obj) = val.get_mut("corpus").and_then(|c| c.as_object_mut())
                {
                    corpus_obj.insert("predicate_only_newest".to_string(), serde_json::json!(true));
                    corpus_obj.insert(
                        "skipped_older_snapshots".to_string(),
                        serde_json::json!(skipped_older),
                    );
                }
                if let Some(sel) = &rule_selection
                    && let Some(root_obj) = val.as_object_mut()
                {
                    root_obj.insert("rules_selected".to_string(), serde_json::json!(sel.ordered));
                }
                serde_json::to_string_pretty(&val)
            })
        };
        match rendered {
            Ok(json) => println!("{json}"),
            Err(e) => {
                diag!("uniscope: rendering: {e}");
                return ExitCode::from(2);
            }
        }
    } else {
        println!("snapshot {}  ·  {}", latest.stamp, latest.integrity_hash);
        let min_severity = match args.severity {
            Some(CheckSeverityFilter::Warn) => Some(uniscope::check::Severity::Warn),
            Some(CheckSeverityFilter::Info) | None => None,
        };
        print!(
            "{}",
            uniscope::check::render_human_filtered(&report, min_severity)
        );
    }

    exit_code
}
