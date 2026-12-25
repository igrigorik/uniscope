//! `series`: metric over time for one subject.

use std::process::ExitCode;

use super::corpus::SnapshotCorpus;
use super::diag;
use super::{
    CatalogGroup, CatalogRow, GlobalArgs, SeriesArgs, SiteContext, parse_duration_ms,
    render_catalog, subject_labels,
};

pub(crate) fn render_metrics_catalog() -> String {
    let specs = uniscope::series::all_specs();
    let mut bucket_rows = Vec::new();
    let mut instant_rows = Vec::new();

    for spec in specs {
        let gist = spec
            .meaning
            .split_once(". ")
            .map(|(head, _)| head)
            .unwrap_or(spec.meaning);
        let subject_shape = if spec.nested.is_some() {
            format!("{}:radio", spec.subject_field)
        } else {
            spec.subject_field.to_string()
        };
        let row = CatalogRow {
            id: spec.name,
            meta: format!("unit:{}", spec.unit.trim()),
            detail: format!("subject:{subject_shape}  (needs {})", spec.surface),
            summary: Some(gist.to_string()),
        };
        match spec.source {
            uniscope::series::SourceKind::VendorBucketed => bucket_rows.push(row),
            uniscope::series::SourceKind::SnapshotSampled => instant_rows.push(row),
        }
    }

    let groups = [
        CatalogGroup {
            heading: "Vendor Buckets (hourly controller aggregates)",
            rows: bucket_rows,
        },
        CatalogGroup {
            heading: "Snapshot Instants (sampled once per snapshot)",
            rows: instant_rows,
        },
    ];
    let title = format!(
        "uniscope series \u{2014} {} time-series metrics",
        specs.len()
    );
    let footer = "\
An INSTANT is one reading at snapshot time (covers no interval). A VENDOR
BUCKET is the controller's aggregate over a stated span. Reading one as the
other is a measurement error.

Full caveats print with each series. Discover subjects via `check` or by
running `uniscope series --metric <METRIC>` without `--subject`.";
    render_catalog(&title, &groups, footer)
}

pub(crate) fn run(args: SeriesArgs, global: GlobalArgs) -> ExitCode {
    if args.list_metrics {
        print!("{}", render_metrics_catalog());
        return ExitCode::SUCCESS;
    }
    let Some(spec) = uniscope::series::all_specs()
        .iter()
        .copied()
        .find(|s| s.name == args.metric)
    else {
        // Refuse an unknown metric by NAME rather than returning an empty
        // series: a silent empty result reads as "measured, nothing there".
        diag!(
            "uniscope: unknown metric {:?}; implemented: {}",
            args.metric,
            uniscope::series::metrics().join(", ")
        );
        return ExitCode::from(2);
    };
    // Keep instant vs vendor-bucket language accurate across BOTH subject
    // listings AND refusal diagnostics: calling a snapshot-sampled instant
    // (`wan.latency_ms`, `device.cpu_pct`) an "hourly bucket" commits the
    // exact measurement error `--list-metrics` warns against.
    let (point_kind, empty_log_hint) = match spec.source {
        uniscope::series::SourceKind::VendorBucketed => (
            "hourly buckets",
            "the hourly endpoints are skipped when the wall clock is unavailable, or returned empty",
        ),
        uniscope::series::SourceKind::SnapshotSampled => (
            "per-snapshot samples",
            "the underlying snapshot surface was absent or carried no usable rows for this metric",
        ),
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
    let SiteContext { data_dir, site, .. } = match SiteContext::resolve(&global, args.cfg.config) {
        Ok(ctx) => ctx,
        Err(code) => return code,
    };
    let need_labels = args.subject.is_none();
    let target_subject = args.subject.as_deref();
    let progress = super::Progress::new("loading snapshots", !args.json);

    let mut acc = uniscope::series::SeriesAccumulator::new(spec);
    let mut anchor: Option<(u64, uniscope::log::SnapshotRef)> = None;
    let mut clockless_snapshots = 0usize;
    let mut newest_for_labels: Option<uniscope::log::Snapshot> = None;

    // A series is built from the WHOLE log: every sighting is needed to decide
    // whether a vendor bucket settled. Each worker parses ONLY `spec.surface`,
    // extracts compact readings, and drops the snapshot immediately (retaining
    // only the single newest snapshot when `--subject` is omitted so display
    // labels can still be joined).
    let summary = match SnapshotCorpus::stream_mapped_since_with_progress(
        &data_dir,
        &site,
        None,
        need_labels,
        &|name| name == spec.surface,
        &progress,
        &|reference, snapshot, is_newest| {
            let input = uniscope::series::SeriesInput::of(&reference, &snapshot);
            let rows = uniscope::series::extract_metric_rows_filtered(&input, spec, |id| {
                target_subject.is_none_or(|want| id == want)
            });
            let collected_at_ms = snapshot.collected_at_ms;
            let label_snap = (is_newest && need_labels).then_some(snapshot);
            (reference, collected_at_ms, rows, label_snap)
        },
        |batch| {
            for (reference, collected_at_ms, rows, label_snap) in batch {
                match collected_at_ms {
                    Some(ms) => {
                        let beats = anchor.as_ref().is_none_or(|(best_ms, best_ref)| {
                            (ms, &reference.integrity_hash) > (*best_ms, &best_ref.integrity_hash)
                        });
                        if beats {
                            anchor = Some((ms, reference));
                        }
                    }
                    None => clockless_snapshots += 1,
                }
                if let Some(snap) = label_snap {
                    newest_for_labels = Some(snap);
                }
                acc.push_extracted(rows);
            }
        },
    ) {
        Ok(s) => {
            progress.finish();
            s
        }
        Err(e) => {
            progress.finish();
            diag!("uniscope: {e}");
            return ExitCode::from(2);
        }
    };
    for anomaly in &summary.anomalies {
        diag!(
            "note: {} — {}",
            uniscope::quiet::sanitize_terminal(&anomaly.path.display().to_string()),
            anomaly.reason
        );
    }
    let total_snapshots =
        summary.total_loaded + summary.unreadable.len() + summary.excluded_before_since;
    if total_snapshots == 0 {
        diag!(
            "uniscope: no snapshots for site {site:?} under {} — run `collect --snapshot` first",
            data_dir.display()
        );
        return ExitCode::from(2);
    }
    if let Some((_, error)) = summary.unreadable.first() {
        diag!("uniscope: {error}");
        return ExitCode::from(2);
    }

    let selection = match since_ms {
        None => None,
        Some(duration_ms) => {
            let Some((anchor_ms, ref anchor_ref)) = anchor else {
                diag!(
                    "uniscope: --since cannot be anchored because no snapshot carries a body clock"
                );
                return ExitCode::from(2);
            };
            Some(uniscope::series::SeriesSelection::trailing(
                duration_ms,
                anchor_ms,
                anchor_ref,
                clockless_snapshots,
            ))
        }
    };

    let subjects: Vec<String> = acc.subjects().into_iter().map(str::to_string).collect();
    let Some(subject) = args.subject else {
        if subjects.is_empty() {
            diag!(
                "uniscope: no {point_kind} for metric {:?} (needs {}) anywhere in this log — \
                 {empty_log_hint}, so this is unobserved, not quiet",
                args.metric,
                spec.surface
            );
            return ExitCode::from(2);
        }
        let names = newest_for_labels
            .as_ref()
            .map(|snap| subject_labels(std::slice::from_ref(snap)))
            .unwrap_or_default();

        struct SubjectStatsRow {
            subject: String,
            label: Option<String>,
            points: usize,
            unorderable_point_labels: usize,
            summary: Option<uniscope::series::SeriesSummary>,
            last_point_at_ms: Option<u64>,
        }

        let mut rows = Vec::new();
        for s in &subjects {
            let ser = acc.build_selected(s, selection.clone());
            let unorderable = ser.unorderable_point_labels;
            if selection.is_some() && ser.points.is_empty() && unorderable == 0 {
                continue;
            }
            let last_point_at_ms = ser.points.last().map(|p| p.at_ms);
            rows.push(SubjectStatsRow {
                subject: s.clone(),
                label: names.get(s).cloned(),
                points: ser.points.len(),
                unorderable_point_labels: unorderable,
                summary: ser.summary,
                last_point_at_ms,
            });
        }

        if let Some(ref sel) = selection {
            if rows.is_empty() {
                diag!(
                    "uniscope: 0 of {} known subject(s) for metric {:?} have {point_kind} whose \
                     `at_ms` lies in {} .. {} (exact bounds {} .. {}) — this window is unobserved, \
                     not quiet; omit --since to inspect earlier history",
                    subjects.len(),
                    args.metric,
                    uniscope::quiet::fmt_utc_ms_exact(sel.start_inclusive_ms),
                    uniscope::quiet::fmt_utc_ms_exact(sel.anchor_ms),
                    sel.start_inclusive_ms,
                    sel.anchor_ms,
                );
                return ExitCode::from(2);
            }
            let total_points: usize = rows.iter().map(|r| r.points).sum();
            let total_unorderable: usize = rows.iter().map(|r| r.unorderable_point_labels).sum();
            if total_points == 0 && total_unorderable > 0 {
                diag!(
                    "uniscope: {} of {} known subject(s) for metric {:?} had {} point label(s) in \
                     the selected window, but competing sightings do not establish a unique \
                     latest value — this window is unresolved, not quiet; omit --since to inspect \
                     full history",
                    rows.len(),
                    subjects.len(),
                    args.metric,
                    total_unorderable,
                );
                return ExitCode::from(2);
            }
        }

        if args.json {
            let window_json = selection.as_ref().map(|sel| {
                serde_json::json!({
                    "since_ms": sel.since_ms,
                    "start_inclusive_ms": sel.start_inclusive_ms,
                    "anchor_ms": sel.anchor_ms,
                    "anchor_snapshot_stamp": sel.anchor_snapshot_stamp,
                    "anchor_snapshot_integrity_hash": sel.anchor_snapshot_integrity_hash,
                    "clockless_snapshots": sel.clockless_snapshots,
                })
            });
            let json_rows: Vec<serde_json::Value> = rows
                .iter()
                .map(|r| {
                    serde_json::json!({
                        "subject": r.subject,
                        "label": r.label,
                        "points": r.points,
                        "usable_points": r.summary.as_ref().map(|sm| sm.usable_points).unwrap_or(0),
                        "unorderable_point_labels": r.unorderable_point_labels,
                        "summary": r.summary,
                        "last_point_at_ms": r.last_point_at_ms,
                    })
                })
                .collect();
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "schema": 1,
                    "metric": spec.name,
                    "unit": spec.unit,
                    "source": spec.source,
                    "total_subjects_in_log": subjects.len(),
                    "window": window_json,
                    "subjects": json_rows,
                }))
                .unwrap_or_default()
            );
            return ExitCode::SUCCESS;
        }

        match (&selection, args.since.as_deref()) {
            (Some(sel), Some(since_str)) => println!(
                "subjects with {point_kind} for {} in {} .. {} (--since {}, {} of {} subject(s)):",
                args.metric,
                uniscope::quiet::fmt_utc_ms(sel.start_inclusive_ms),
                uniscope::quiet::fmt_utc_ms(sel.anchor_ms),
                uniscope::quiet::sanitize_terminal(since_str),
                rows.len(),
                subjects.len(),
            ),
            _ => println!(
                "subjects with {point_kind} for {} in this log ({} subject(s)):",
                args.metric,
                rows.len(),
            ),
        }

        struct SubjRow {
            subj: String,
            name: String,
            usable: String,
            q25: String,
            median: String,
            q75: String,
            p90: String,
            iqr: String,
            last_point: String,
        }
        let unit = spec.unit;
        let rendered_rows: Vec<SubjRow> = rows
            .iter()
            .map(|r| {
                let safe_s = uniscope::quiet::sanitize_terminal(&r.subject);
                let safe_n = r
                    .label
                    .as_deref()
                    .map(uniscope::quiet::sanitize_terminal)
                    .unwrap_or_else(|| "-".to_string());
                let (usable, q25, median, q75, p90, iqr) = match &r.summary {
                    Some(sm) => (
                        sm.usable_points.to_string(),
                        format!("{:.2}{unit}", sm.q25),
                        format!("{:.2}{unit}", sm.median),
                        format!("{:.2}{unit}", sm.q75),
                        format!("{:.2}{unit}", sm.p90),
                        format!("{:.2}{unit}", sm.iqr),
                    ),
                    None => (
                        "0".to_string(),
                        "\u{2014}".to_string(),
                        "\u{2014}".to_string(),
                        "\u{2014}".to_string(),
                        "\u{2014}".to_string(),
                        "\u{2014}".to_string(),
                    ),
                };
                let last_point = r
                    .last_point_at_ms
                    .map(uniscope::quiet::fmt_utc_ms)
                    .unwrap_or_else(|| "\u{2014}".to_string());
                SubjRow {
                    subj: safe_s,
                    name: safe_n,
                    usable,
                    q25,
                    median,
                    q75,
                    p90,
                    iqr,
                    last_point,
                }
            })
            .collect();

        let subj_w = rendered_rows
            .iter()
            .map(|r| r.subj.chars().count())
            .max()
            .unwrap_or(7)
            .max("SUBJECT".len());
        let name_w = rendered_rows
            .iter()
            .map(|r| r.name.chars().count())
            .max()
            .unwrap_or(4)
            .clamp("NAME".len(), 28);
        let usable_w = rendered_rows
            .iter()
            .map(|r| r.usable.chars().count())
            .max()
            .unwrap_or(6)
            .max("USABLE".len());
        let q25_w = rendered_rows
            .iter()
            .map(|r| r.q25.chars().count())
            .max()
            .unwrap_or(3)
            .max("Q25".len());
        let med_w = rendered_rows
            .iter()
            .map(|r| r.median.chars().count())
            .max()
            .unwrap_or(6)
            .max("MEDIAN".len());
        let q75_w = rendered_rows
            .iter()
            .map(|r| r.q75.chars().count())
            .max()
            .unwrap_or(3)
            .max("Q75".len());
        let p90_w = rendered_rows
            .iter()
            .map(|r| r.p90.chars().count())
            .max()
            .unwrap_or(3)
            .max("P90".len());
        let iqr_w = rendered_rows
            .iter()
            .map(|r| r.iqr.chars().count())
            .max()
            .unwrap_or(3)
            .max("IQR".len());

        println!(
            "  {:<subj_w$}  {:<name_w$}  {:>usable_w$}  {:>q25_w$}  {:>med_w$}  {:>q75_w$}  {:>p90_w$}  {:>iqr_w$}  LAST_POINT",
            "SUBJECT", "NAME", "USABLE", "Q25", "MEDIAN", "Q75", "P90", "IQR"
        );
        for r in &rendered_rows {
            let name_cell: String = if r.name.chars().count() > name_w {
                let mut s: String = r.name.chars().take(name_w - 1).collect();
                s.push('\u{2026}');
                s
            } else {
                r.name.clone()
            };
            let pad = |s: &str, w: usize, right: bool| {
                let n = s.chars().count();
                if n >= w {
                    s.to_string()
                } else if right {
                    format!("{}{s}", " ".repeat(w - n))
                } else {
                    format!("{s}{}", " ".repeat(w - n))
                }
            };
            println!(
                "  {}  {}  {}  {}  {}  {}  {}  {}  {}",
                pad(&r.subj, subj_w, false),
                pad(&name_cell, name_w, false),
                pad(&r.usable, usable_w, true),
                pad(&r.q25, q25_w, true),
                pad(&r.median, med_w, true),
                pad(&r.q75, q75_w, true),
                pad(&r.p90, p90_w, true),
                pad(&r.iqr, iqr_w, true),
                r.last_point,
            );
        }
        if !names.is_empty() {
            println!(
                "\n  (names come from stat_sta/stat_device rows at snapshot time; `-` means no \
                 display name or hostname was available in those snapshots)"
            );
        }
        return ExitCode::SUCCESS;
    };
    if !subjects.contains(&subject) {
        // Refuse with the list rather than printing an empty series.
        diag!(
            "uniscope: no {point_kind} for subject {:?} on metric {:?}. Known subjects:",
            uniscope::quiet::sanitize_terminal(&subject),
            args.metric
        );
        for s in &subjects {
            diag!("  {}", uniscope::quiet::sanitize_terminal(s));
        }
        return ExitCode::from(2);
    }

    let series = acc.build_selected(&subject, selection);
    if series.points.is_empty()
        && let Some(selection) = &series.selection
    {
        if selection.unorderable_point_labels > 0 {
            diag!(
                "uniscope: known subject {subject:?} has no usable points in the selected window: {} point label(s) were observed, but competing sightings do not establish a unique latest value — this is unresolved, not quiet; omit --since to inspect its full history",
                selection.unorderable_point_labels,
            );
        } else {
            diag!(
                "uniscope: known subject {subject:?} has no points whose `at_ms` lies in {} .. {} (exact bounds {} .. {}) — this window is unobserved, not quiet; omit --since to inspect its full history",
                uniscope::quiet::fmt_utc_ms_exact(selection.start_inclusive_ms),
                uniscope::quiet::fmt_utc_ms_exact(selection.anchor_ms),
                selection.start_inclusive_ms,
                selection.anchor_ms,
            );
        }
        return ExitCode::from(2);
    }
    if args.json {
        match serde_json::to_string_pretty(&series) {
            Ok(json) => println!("{json}"),
            Err(e) => {
                diag!("uniscope: rendering: {e}");
                return ExitCode::from(2);
            }
        }
    } else {
        print!("{}", uniscope::series::render_human(&series));
    }
    ExitCode::SUCCESS
}
