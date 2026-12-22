//! `grade`: settle recorded predictions against the log, and print the track record.

use std::process::ExitCode;

use super::corpus::SnapshotCorpus;
use super::diag;
use super::{GlobalArgs, GradeArgs, SiteContext, parse_duration_ms};

pub(crate) fn run(args: GradeArgs, global: GlobalArgs) -> ExitCode {
    let Some(since_ms) = parse_duration_ms(&args.since) else {
        diag!(
            "uniscope: --since {:?} not understood; use forms like 30d",
            args.since
        );
        return ExitCode::from(2);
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
    let (predictions, skipped) =
        match uniscope::attribute::read_ledger(&site_dir.join("ledger.jsonl")) {
            Ok(v) => v,
            Err(e) => {
                diag!("uniscope: {e}");
                return ExitCode::from(2);
            }
        };
    if let Some(id) = &args.id
        && !predictions.iter().any(|p| &p.id == id)
    {
        diag!("uniscope: REFUSED. no prediction with id {id:?} exists in the ledger.");
        return ExitCode::from(2);
    }
    if predictions.is_empty() {
        if args.json {
            let empty = uniscope::grade::Tally::default();
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "schema": 1,
                    "ledger_size": 0,
                    "unparsable_lines": skipped,
                    "graded_at_ms": serde_json::Value::Null,
                    "unreadable_snapshots": Vec::<String>::new(),
                    "window": {"since": args.since, "all": args.all},
                    "shown": Vec::<uniscope::grade::Graded>::new(),
                    "tally_window": empty,
                    "tally_lifetime": empty,
                }))
                .unwrap_or_default()
            );
        } else {
            println!(
                "ledger: empty. Nothing has been predicted, so there is no track record — which is \
                 not the same as a clean one."
            );
            if skipped > 0 {
                println!(
                    "  {skipped} line(s) unparsable and skipped — counted, not silently dropped"
                );
            }
        }
        return ExitCode::SUCCESS;
    }

    let corpus = match SnapshotCorpus::load(&data_dir, &site, !args.json) {
        Ok(c) => c,
        Err(e) => {
            diag!("uniscope: {e}");
            return ExitCode::from(2);
        }
    };
    let unreadable: Vec<String> = corpus
        .unreadable
        .iter()
        .map(|(r, e)| format!("{}: {e}", r.stamp))
        .collect();
    // The LOG's clock decides what is due, never the wall clock — so the same
    // log grades the same way on any day. Take the greatest readable body clock
    // across the sorted corpus rather than relying on filename order.
    let Some(now_ms) = corpus
        .loaded
        .iter()
        .filter_map(|(_, s)| s.collected_at_ms)
        .max()
    else {
        diag!("uniscope: no snapshot in this log carries a clock, so nothing can be judged due");
        return ExitCode::from(2);
    };

    let mut all: Vec<uniscope::grade::Graded> = {
        let history: Vec<uniscope::series::SeriesInput> = corpus
            .loaded
            .iter()
            .map(|(r, s)| uniscope::series::SeriesInput::of(r, s))
            .collect();
        predictions
            .iter()
            .map(|p| uniscope::grade::grade_one(p, &history, now_ms))
            .collect()
    };
    if predictions.iter().any(|p| !p.covers.is_empty()) {
        let clocked: Vec<(u64, uniscope::log::Snapshot)> = corpus
            .loaded
            .into_iter()
            .filter_map(|(_, s)| s.collected_at_ms.map(|t| (t, s)))
            .collect();
        if clocked.len() >= 2 {
            let hist = uniscope::history::build(&clocked, &ruleset);
            uniscope::grade::verify_claims(&mut all, Some(&hist), clocked.len());
        } else {
            uniscope::grade::verify_claims(&mut all, None, clocked.len());
        }
    }
    let lifetime = uniscope::grade::Tally::of(&all);

    let cutoff = now_ms.saturating_sub(since_ms);
    let shown: Vec<&uniscope::grade::Graded> = all
        .iter()
        .filter(|g| match &args.id {
            Some(id) => &g.id == id,
            // Pending is always listed: see --since's help.
            None => args.all || !g.verdict.settled() || g.recorded_at_ms >= cutoff,
        })
        .filter(|g| {
            args.status
                .as_deref()
                .is_none_or(|s| g.verdict.label().eq_ignore_ascii_case(s))
        })
        .collect();
    let windowed = uniscope::grade::Tally::of(shown.iter().copied());

    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "schema": 1,
                "ledger_size": predictions.len(),
                "unparsable_lines": skipped,
                "graded_at_ms": now_ms,
                "unreadable_snapshots": unreadable,
                "window": {"since": args.since, "all": args.all},
                "shown": shown,
                "tally_window": windowed,
                "tally_lifetime": lifetime,
            }))
            .unwrap_or_default()
        );
        return ExitCode::SUCCESS;
    }

    let span = |v: &[uniscope::grade::Graded]| match (
        v.iter().map(|g| g.recorded_at_ms).min(),
        v.iter().map(|g| g.recorded_at_ms).max(),
    ) {
        (Some(a), Some(b)) => format!(
            "{} .. {}",
            uniscope::quiet::fmt_utc_ms(a),
            uniscope::quiet::fmt_utc_ms(b)
        ),
        _ => "-".to_string(),
    };
    println!(
        "ledger: {} prediction(s), {}",
        predictions.len(),
        span(&all)
    );
    if skipped > 0 {
        println!("  {skipped} line(s) unparsable and skipped — counted, not silently dropped");
    }
    if !unreadable.is_empty() {
        println!(
            "  {} snapshot(s) unreadable and excluded from grading ({})",
            unreadable.len(),
            uniscope::quiet::sanitize_terminal(&unreadable.join("; "))
        );
    }
    println!();
    // Width from the data, not a guess: ids are content-addressed and a
    // hardcoded column silently ragged the whole listing.
    let idw = shown
        .iter()
        .map(|g| uniscope::quiet::sanitize_terminal(&g.id).len())
        .max()
        .unwrap_or(8);
    let indent = " ".repeat(idw + 2);
    for g in &shown {
        println!(
            "  {:<idw$} {:<13} {}",
            uniscope::quiet::sanitize_terminal(&g.id),
            g.verdict.label(),
            uniscope::quiet::sanitize_terminal(&g.detail),
            idw = idw
        );
        if let Some(h) = &g.hypothesis {
            println!(
                "{indent} {:<13} \"{}\"",
                "",
                uniscope::quiet::sanitize_terminal(h)
            );
        }
        if let Some(ref target) = g.control_of {
            println!(
                "{indent} {:<13} control of: {}",
                "",
                uniscope::quiet::sanitize_terminal(target)
            );
        }
        // The spec, echoed back: `--id` promises the record in full, and
        // without it a verdict cannot be re-derived.
        if let Some(e) = &g.expects {
            println!(
                "{indent} {:<13} {} {} on {} · min {} · due {}",
                "",
                uniscope::quiet::sanitize_terminal(&e.stat),
                uniscope::quiet::sanitize_terminal(&e.metric),
                uniscope::quiet::sanitize_terminal(&e.subject),
                e.min_samples,
                uniscope::quiet::fmt_utc_ms(e.deadline_ms)
            );
            if let Some(ref b) = e.baseline {
                let p10_part = b.p10.map(|v| format!(" · p10 {v:.1}")).unwrap_or_default();
                let p90_part = b.p90.map(|v| format!(" · p90 {v:.1}")).unwrap_or_default();
                let ratio = b
                    .band_to_iqr_ratio
                    .map(|r| format!(" · band/IQR {r:.2}x"))
                    .unwrap_or_default();
                println!(
                    "{indent} {:<13} baseline ({} settled): min {:.1}{p10_part} · q25 {:.1} · median {:.1} · q75 {:.1}{p90_part} · max {:.1} · IQR {:.1}{ratio}",
                    "", b.samples, b.min, b.q25, b.median, b.q75, b.max, b.iqr
                );
            }
        }
        if !g.covers.is_empty() {
            println!(
                "{indent} {:<13} claimed: {}",
                "",
                g.covers
                    .iter()
                    .map(|c| format!(
                        "{}:{}{}",
                        uniscope::quiet::sanitize_terminal(&c.surface),
                        uniscope::quiet::sanitize_terminal(&c.path),
                        c.entity
                            .as_ref()
                            .map(|e| format!(" @{}", uniscope::quiet::sanitize_terminal(e)))
                            .unwrap_or_default()
                    ))
                    .collect::<Vec<_>>()
                    .join(", ")
            );
        }
        match &g.claim_verification {
            uniscope::grade::ClaimVerification::NotApplicable => {}
            uniscope::grade::ClaimVerification::Observed {
                observed_paths,
                total_paths,
                transitions,
                first_bracket_start_ms,
                first_bracket_end_ms,
            } => {
                println!(
                    "{indent} {:<13} claim observed: {observed_paths}/{total_paths} claimed path(s), {transitions} transition(s), first bracket {} .. {}",
                    "",
                    uniscope::quiet::fmt_utc_ms(*first_bracket_start_ms),
                    uniscope::quiet::fmt_utc_ms(*first_bracket_end_ms),
                );
            }
            uniscope::grade::ClaimVerification::PartiallyObserved {
                observed_paths,
                total_paths,
                straddling_paths,
                first_bracket_start_ms,
                first_bracket_end_ms,
            } => {
                let straddle_note = if *straddling_paths > 0 {
                    format!(
                        " ({straddling_paths} with bracket straddling deadline — change may have occurred after expiry)"
                    )
                } else {
                    String::new()
                };
                println!(
                    "{indent} {:<13} claim PARTIALLY observed: {observed_paths}/{total_paths} claimed path(s) moved{straddle_note}, first bracket {} .. {}",
                    "",
                    uniscope::quiet::fmt_utc_ms(*first_bracket_start_ms),
                    uniscope::quiet::fmt_utc_ms(*first_bracket_end_ms),
                );
            }
            uniscope::grade::ClaimVerification::NotObserved { snapshots_checked } => {
                println!(
                    "{indent} {:<13} claim NOT observed in history ({snapshots_checked} snapshot(s) checked) — experiment may not have run",
                    ""
                );
            }
            uniscope::grade::ClaimVerification::Uncheckable { reason } => {
                println!(
                    "{indent} {:<13} claim check: {}",
                    "",
                    uniscope::quiet::sanitize_terminal(reason)
                );
            }
        }
        if !g.corpus.is_empty() {
            println!(
                "{indent} {:<13} {} sample(s) from {} snapshot(s)",
                "",
                g.samples,
                g.corpus.len()
            );
        }
    }
    let hidden = all.len() - shown.len();
    if hidden > 0 {
        println!("  … {hidden} more not shown (--all to list, --status to filter)");
    }
    println!();
    // Both windows, always, and each names its span. The windowed number is what
    // you act on; the lifetime number is the scorekeeping.
    let scope = if args.all {
        "all".to_string()
    } else {
        format!("last {}", args.since)
    };
    println!("  {:<10} {}", scope, windowed.line());
    println!(
        "  {:<10} {}   ({} settled of {})",
        "lifetime",
        lifetime.line(),
        lifetime.settled(),
        predictions.len()
    );
    // Exit 0 even on refuted: a refuted prediction is the loop working, and
    // making it an error would create pressure to predict safely.
    ExitCode::SUCCESS
}
