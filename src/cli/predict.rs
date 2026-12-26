//! `predict`: record a falsifiable pre-commitment before a change is made elsewhere.

use std::collections::BTreeSet;
use std::process::ExitCode;

use super::corpus::SnapshotCorpus;
use super::diag;
use super::{GlobalArgs, PredictArgs, SiteContext, parse_duration_ms, split_diff_headline};

pub(crate) fn run(args: PredictArgs, global: GlobalArgs) -> ExitCode {
    let hypothesis = if args.hypothesis == "-" {
        use std::io::Read;
        let mut buf = String::new();
        if let Err(e) = std::io::stdin().read_to_string(&mut buf) {
            diag!("uniscope: reading hypothesis from stdin: {e}");
            return ExitCode::from(2);
        }
        buf.trim().to_string()
    } else {
        args.hypothesis.clone()
    };
    if hypothesis.is_empty() {
        diag!("uniscope: --hypothesis is empty; a record with no stated belief is a diary entry");
        return ExitCode::from(2);
    }
    let Some(by_ms) = parse_duration_ms(&args.by) else {
        diag!(
            "uniscope: --by {:?} not understood; use forms like 24h or 7d",
            args.by
        );
        return ExitCode::from(2);
    };

    // A bound that is not a finite number is unfalsifiable by construction:
    // every comparison against NaN is false, so the prediction can never be
    // confirmed AND never be refuted. Infinities are the same defect with a
    // friendlier face.
    for (name, v) in [
        ("--expect-below", args.expect_below),
        ("--expect-above", args.expect_above),
    ] {
        if let Some(x) = v
            && !x.is_finite()
        {
            diag!(
                "uniscope: {name} {x} is not a finite number; every comparison against it is \
                 false, so this prediction could never be confirmed and never be refuted"
            );
            return ExitCode::from(2);
        }
    }

    // A claim that outlives any plausible experiment is the unbounded claim
    // a standing silencer wearing a number. 30 days is not a physical limit —
    // it is the point past which "I predicted this" stops being a
    // pre-commitment.
    const MAX_BY_MS: u64 = 30 * 24 * 60 * 60 * 1000;
    if by_ms > MAX_BY_MS {
        diag!(
            "uniscope: --by {} exceeds the 30-day ceiling. A claim live that long silences \
             its path's alarm for longer than anyone will remember making it, which is the \
             unbounded-claim hole with extra steps",
            args.by
        );
        return ExitCode::from(2);
    }
    if by_ms == 0 {
        diag!("uniscope: --by 0 records a claim that is already expired");
        return ExitCode::from(2);
    }

    // A prediction whose bounds cannot exclude anything is unfalsifiable.
    if let (Some(lo), Some(hi)) = (args.expect_above, args.expect_below)
        && lo >= hi
    {
        diag!(
            "uniscope: --expect-above {lo} and --expect-below {hi} leave no room; \
             nothing could satisfy this and nothing could refute it"
        );
        return ExitCode::from(2);
    }
    let Some(expect_spec) = uniscope::series::spec_for(&args.expect_metric) else {
        diag!(
            "uniscope: unknown metric {:?}; implemented: {}",
            args.expect_metric,
            uniscope::series::metrics().join(", ")
        );
        return ExitCode::from(2);
    };
    if args.expect_min_samples == 0 {
        diag!("uniscope: --expect-min-samples 0 means an empty corpus satisfies this prediction");
        return ExitCode::from(2);
    }

    // The log supplies the clock and the claimable-path set. Both must come
    // from the log, never the caller: the timestamp is the anti-retrofit guard,
    // and the path set is what makes a claim refusable.
    let SiteContext {
        data_dir,
        ruleset,
        site,
        site_dir,
    } = match SiteContext::resolve(&global, args.cfg.config) {
        Ok(ctx) => ctx,
        Err(code) => return code,
    };
    let progress = super::Progress::new("loading snapshots", !args.json);
    let mut series_acc = uniscope::series::SeriesAccumulator::new(expect_spec);
    let mut latest_pair: Option<(uniscope::log::SnapshotRef, uniscope::log::Snapshot)> = None;
    let mut earliest_clocked_ms: Option<u64> = None;
    let mut clockless_snapshots = 0usize;
    let target_subject = args.expect_subject.as_str();

    let summary = match SnapshotCorpus::stream_mapped_since_with_progress(
        &data_dir,
        &site,
        None,
        true,
        &|name| name == expect_spec.surface,
        &progress,
        &|reference, snapshot, is_newest| {
            let input = uniscope::series::SeriesInput::of(&reference, &snapshot);
            let rows = uniscope::series::extract_metric_rows_filtered(&input, expect_spec, |id| {
                id == target_subject
            });
            let collected_at_ms = snapshot.collected_at_ms;
            let newest = is_newest.then_some((reference, snapshot));
            (collected_at_ms, rows, newest)
        },
        |batch| {
            for (collected_at_ms, rows, newest) in batch {
                match collected_at_ms {
                    Some(ms) => {
                        earliest_clocked_ms = Some(earliest_clocked_ms.map_or(ms, |e| e.min(ms)));
                    }
                    None => clockless_snapshots += 1,
                }
                if let Some(pair) = newest {
                    latest_pair = Some(pair);
                }
                series_acc.push_extracted(rows);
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
    let total_snapshots =
        summary.total_loaded + summary.unreadable.len() + summary.excluded_before_since;
    if total_snapshots == 0 {
        diag!(
            "uniscope: no snapshot in this log, so a claim cannot be validated and the \
             record would have no clock — run `collect --snapshot` first"
        );
        return ExitCode::from(2);
    }
    if let Some((r, e)) = summary.unreadable.first() {
        diag!(
            "uniscope: unreadable snapshot {}: {e} — refusing to risk back-dating a \
             prediction against an older artifact",
            r.stamp
        );
        return ExitCode::from(2);
    }
    let Some((latest, snapshot)) = latest_pair else {
        diag!("uniscope: no readable snapshot in this log");
        return ExitCode::from(2);
    };
    let latest_stamp = latest.stamp.clone();
    let Some(recorded_at_ms) = snapshot.collected_at_ms else {
        diag!(
            "uniscope: the newest snapshot carries no clock, so this record could not be \
             dated from the log. Dating it from the wall clock would make the pre-commitment \
             unverifiable against the evidence"
        );
        return ExitCode::from(2);
    };

    // THE VERB'S JOB. A path or entity that matches nothing in the projection
    // can never attribute and can never fail — it reads as a claim and is not
    // one. Use `diff::claimable_addresses` so path AND entity validation share
    // the exact projection walker that `diff` and `attribute::covers()` use.
    let mut covers = Vec::new();
    if !args.claim_path.is_empty() {
        let Some(surface) = args.claim_surface.clone() else {
            diag!("uniscope: --claim-path requires --claim-surface");
            return ExitCode::from(2);
        };
        let addresses = uniscope::diff::claimable_addresses(&snapshot.responses, &ruleset);
        let claimable: BTreeSet<(String, String)> = addresses
            .iter()
            .map(|(s, _, _, p)| (s.clone(), p.clone()))
            .collect();
        let mut unknown = Vec::new();
        for path in &args.claim_path {
            if claimable.contains(&(surface.clone(), path.clone())) {
                covers.push(uniscope::attribute::Coverage {
                    surface: surface.clone(),
                    path: path.clone(),
                    entity: args.claim_entity.clone(),
                });
            } else {
                unknown.push(path.clone());
            }
        }
        if !unknown.is_empty() {
            diag!(
                "uniscope: REFUSED. {} claimed path(s) match nothing on surface {surface:?} in \
                 snapshot {}: {}",
                unknown.len(),
                latest_stamp,
                unknown.join(", ")
            );
            diag!(
                "  A claim that matches nothing attributes nothing, forever, while reading as a claim."
            );
            // Teach the split instead of leaving it to be discovered. `diff`'s
            // headline is `surface[entity].path` and it LOOKS pasteable, but the
            // flags want the three parts separately. The headline form cannot
            // change — it is the string a `[[quiet]]` rule matches character for
            // character — so the refusal is the right place to carry the mapping.
            let surfaces: BTreeSet<String> = snapshot.responses.keys().cloned().collect();
            let known_surface = surfaces.contains(&surface)
                || uniscope::collect::snapshot_plan(Some(0))
                    .iter()
                    .any(|(ep, _)| ep.name() == surface);
            if known_surface {
                if !ruleset.classify.contains_key(&surface) {
                    diag!(
                        "  surface {surface:?} is not tracked as configuration by this ruleset — \
                         `--claim-*` tracks controller settings only. For physical/external fixes \
                         (cables, placement), controls, or do-nothing predictions, omit \
                         `--claim-*` and grade on `--expect-*`."
                    );
                } else if surfaces.contains(&surface) {
                    let withheld_paths: Vec<&str> = unknown
                        .iter()
                        .map(String::as_str)
                        .filter(|u| {
                            uniscope::scrub::is_path_withheld_in_snapshot(
                                &surface,
                                u,
                                &snapshot.withheld,
                                &ruleset,
                            ) || uniscope::scrub::is_vendor_path_scrubbed(&surface, u, &ruleset)
                        })
                        .collect();
                    if !withheld_paths.is_empty() {
                        diag!(
                            "  {} on {surface:?} is withheld at capture by [capture] policy \
                             (credentials and scrubbed fields are not stored in snapshots and \
                             cannot be claimed).",
                            withheld_paths.join(", ")
                        );
                    }
                    let excluded_paths: Vec<&str> = unknown
                        .iter()
                        .map(String::as_str)
                        .filter(|u| is_pruned_by_ruleset(&ruleset, &surface, u))
                        .collect();
                    if !excluded_paths.is_empty() {
                        diag!(
                            "  {} on {surface:?} is excluded as telemetry by this ruleset (not \
                             tracked as configuration) — `--claim-*` tracks controller settings \
                             only. For physical/external fixes (cables, placement), controls, or \
                             do-nothing predictions, omit `--claim-*` and grade on `--expect-*`.",
                            excluded_paths.join(", ")
                        );
                    }
                }
            }
            for u in &unknown {
                if let Some(hint) = split_diff_headline(u, &surfaces) {
                    diag!("{hint}");
                }
            }
            diag!("  Otherwise check the spelling against `diff` output.");
            return ExitCode::from(2);
        }
        if let Some(e) = &args.claim_entity {
            // Scope entity validation strictly to the claimed surface and check
            // BOTH display entity AND stable entity_key (matching covers()).
            let surface_entities: BTreeSet<&str> = addresses
                .iter()
                .filter(|(s, _, _, _)| s == &surface)
                .flat_map(|(_, ent, key, _)| ent.as_deref().into_iter().chain(key.as_deref()))
                .collect();
            if !surface_entities.contains(e.as_str()) {
                diag!(
                    "uniscope: REFUSED. --claim-entity {e:?} names nothing on surface \
                     {surface:?} in snapshot {}. A claim scoped to an entity that does not exist \
                     matches nothing, forever, exactly like a misspelled path.",
                    latest_stamp
                );
                return ExitCode::from(2);
            }
            // Exact (surface, entity-or-key, path) tuple validation: every
            // claimed path must exist on THAT entity, not merely on a sibling
            // row on the same surface (e.g. an AP's radio_table path claimed
            // against a switch).
            let entity_paths: BTreeSet<&str> = addresses
                .iter()
                .filter(|(s, ent, key, _)| {
                    s == &surface
                        && (ent.as_deref() == Some(e.as_str())
                            || key.as_deref() == Some(e.as_str()))
                })
                .map(|(_, _, _, p)| p.as_str())
                .collect();
            let mismatched: Vec<&str> = args
                .claim_path
                .iter()
                .map(String::as_str)
                .filter(|p| !entity_paths.contains(*p))
                .collect();
            if !mismatched.is_empty() {
                diag!(
                    "uniscope: REFUSED. {} claimed path(s) do not exist on entity {e:?} \
                     (surface {surface:?}) in snapshot {}: {}",
                    mismatched.len(),
                    latest_stamp,
                    mismatched
                        .iter()
                        .map(|p| format!("({e}, {p})"))
                        .collect::<Vec<_>>()
                        .join(", ")
                );
                diag!(
                    "  A claim whose (entity, path) tuple exists nowhere on that entity matches \
                     nothing, forever."
                );
                return ExitCode::from(2);
            }
        }
    }

    let ledger = site_dir.join("ledger.jsonl");
    if let Some(ref target_id) = args.control_of {
        let (existing, _) = match uniscope::attribute::read_ledger(&ledger) {
            Ok(v) => v,
            Err(e) => {
                diag!("uniscope: {e}");
                return ExitCode::from(2);
            }
        };
        if !existing.iter().any(|p| p.id == *target_id) {
            diag!(
                "uniscope: REFUSED. --control-of {target_id:?} matches no existing prediction \
                 in the ledger."
            );
            return ExitCode::from(2);
        }
    }

    let baseline = {
        let s = series_acc.build(&args.expect_subject);
        let vals = uniscope::series::usable_values(&s);
        vals.first()
            .copied()
            .zip(vals.last().copied())
            .and_then(|(min, max)| {
                let p10 = uniscope::grade::quantile(&vals, 0.10)?;
                let q25 = uniscope::grade::quantile(&vals, 0.25)?;
                let median = uniscope::grade::quantile(&vals, 0.50)?;
                let q75 = uniscope::grade::quantile(&vals, 0.75)?;
                let p90 = uniscope::grade::quantile(&vals, 0.90)?;
                let iqr = q75 - q25;
                let band_to_iqr_ratio = match (args.expect_above, args.expect_below) {
                    (Some(lo), Some(hi)) if iqr > 0.0 => Some((hi - lo) / iqr),
                    _ => None,
                };
                Some(uniscope::attribute::BaselineDispersion {
                    samples: vals.len(),
                    min,
                    p10: Some(p10),
                    q25,
                    median,
                    q75,
                    p90: Some(p90),
                    max,
                    iqr,
                    band_to_iqr_ratio,
                })
            })
    };

    let subjects: Vec<String> = series_acc
        .subjects()
        .into_iter()
        .map(str::to_string)
        .collect();
    // Skipping validation when the metric's surface is absent would be a guard
    // that cannot fail: the subject is unverifiable AND the prediction is
    // ungradeable, which is a stronger reason to refuse, not a weaker one.
    if subjects.is_empty() {
        diag!(
            "uniscope: REFUSED. No subject in this log has data for metric {:?}, so this \
             prediction could never be graded. Collect the surface it needs first.",
            args.expect_metric
        );
        return ExitCode::from(2);
    }
    if !subjects.contains(&args.expect_subject) {
        diag!(
            "uniscope: REFUSED. --expect-subject {:?} has no data for metric {:?} in this \
             log. The prediction could never be graded.",
            args.expect_subject,
            args.expect_metric
        );
        return ExitCode::from(2);
    }

    let earliest_clocked_ms = earliest_clocked_ms.unwrap_or(recorded_at_ms);
    let full_window_precedes_anchor = recorded_at_ms.saturating_sub(earliest_clocked_ms) >= by_ms;
    let trailing_summary = {
        let sel = uniscope::series::SeriesSelection::trailing(
            by_ms,
            recorded_at_ms,
            &latest,
            clockless_snapshots,
        );
        Some(
            series_acc
                .build_selected(&args.expect_subject, Some(sel))
                .summary,
        )
    };
    match &trailing_summary {
        Some(None) => {
            diag!(
                "warning: subject {:?} had 0 usable sample(s) for {:?} in the trailing {} \
                 window ending {} — if this surface or subject is no longer reporting, `grade` \
                 will settle INDETERMINATE after {}",
                args.expect_subject,
                args.expect_metric,
                args.by,
                uniscope::quiet::fmt_utc_ms(recorded_at_ms),
                args.by,
            );
        }
        Some(Some(ts))
            if full_window_precedes_anchor && ts.usable_points < args.expect_min_samples =>
        {
            diag!(
                "warning: subject {:?} had only {} usable sample(s) (< --expect-min-samples {}) \
                 for {:?} across the trailing {} window ending {} — `grade` will settle \
                 INDETERMINATE unless sampling frequency or subject presence increases",
                args.expect_subject,
                ts.usable_points,
                args.expect_min_samples,
                args.expect_metric,
                args.by,
                uniscope::quiet::fmt_utc_ms(recorded_at_ms),
            );
        }
        _ => {}
    }

    let record = uniscope::attribute::Prediction {
        // Content-addressed, not clock-addressed: two materially different
        // predictions written against the same snapshot with the same `--by`
        // must not share an id in an append-only ledger.
        id: {
            use sha2::{Digest, Sha256};
            let mut h = Sha256::new();
            h.update(recorded_at_ms.to_le_bytes());
            h.update(by_ms.to_le_bytes());
            h.update(hypothesis.as_bytes());
            h.update(args.expect_metric.as_bytes());
            h.update(args.expect_subject.as_bytes());
            h.update(args.expect_stat.as_bytes());
            h.update((args.expect_min_samples as u64).to_le_bytes());
            h.update(format!("{:?}{:?}", args.expect_below, args.expect_above).as_bytes());
            if let Some(ref target_id) = args.control_of {
                h.update(b"control_of:");
                h.update(target_id.as_bytes());
            }
            for c in &covers {
                h.update(c.surface.as_bytes());
                h.update(c.path.as_bytes());
                h.update(c.entity.clone().unwrap_or_default().as_bytes());
            }
            format!("pred-{:x}", h.finalize())[..17].to_string()
        },
        recorded_at_ms,
        claim_valid_ms: Some(by_ms),
        covers,
        hypothesis: Some(hypothesis),
        expects: Some(uniscope::attribute::Expectation {
            metric: args.expect_metric.clone(),
            subject: args.expect_subject.clone(),
            stat: args.expect_stat.clone(),
            below: args.expect_below,
            above: args.expect_above,
            min_samples: args.expect_min_samples,
            deadline_ms: recorded_at_ms.saturating_add(by_ms),
            baseline,
        }),
        control_of: args.control_of.clone(),
    };

    if !args.dry_run
        && let Err(e) = uniscope::attribute::append_prediction(&ledger, &record)
    {
        diag!("uniscope: {e}");
        return ExitCode::from(2);
    }
    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&record).unwrap_or_default()
        );
    } else {
        // Human output only: the JSON arm above carries the values verbatim.
        let safe = uniscope::quiet::sanitize_terminal;
        println!(
            "{} {}\n  dated from the log, not the wall clock: {}\n  hypothesis: {}\n  claims ({}, live {}): {}\n  predicts {} {} on {} {}\n  min samples {}",
            if args.dry_run {
                "DRY RUN — nothing appended:"
            } else {
                "recorded"
            },
            record.id,
            uniscope::quiet::fmt_utc_ms(recorded_at_ms),
            safe(record.hypothesis.as_deref().unwrap_or("-")),
            record.covers.len(),
            args.by,
            if record.covers.is_empty() {
                "none (do-nothing, control, or physical/external prediction)".to_string()
            } else {
                record
                    .covers
                    .iter()
                    .map(|c| {
                        safe(&format!(
                            "{}:{}{}",
                            c.surface,
                            c.path,
                            c.entity
                                .as_ref()
                                .map(|e| format!(" @{e}"))
                                .unwrap_or_default()
                        ))
                    })
                    .collect::<Vec<_>>()
                    .join(", ")
            },
            safe(&args.expect_stat),
            safe(&args.expect_metric),
            safe(&args.expect_subject),
            match (args.expect_above, args.expect_below) {
                (Some(lo), Some(hi)) => format!("between {lo} and {hi}"),
                (None, Some(hi)) => format!("below {hi}"),
                (Some(lo), None) => format!("above {lo}"),
                (None, None) => unreachable!("clap group requires one"),
            },
            args.expect_min_samples
        );
        if let Some(ref target_id) = record.control_of {
            println!("  control of: {}", safe(target_id));
        }
        if let Some(b) = record.expects.as_ref().and_then(|e| e.baseline.as_ref()) {
            let p10_part = b.p10.map(|v| format!(" · p10 {v:.1}")).unwrap_or_default();
            let p90_part = b.p90.map(|v| format!(" · p90 {v:.1}")).unwrap_or_default();
            let ratio = b
                .band_to_iqr_ratio
                .map(|r| format!(" · band/IQR {r:.2}x"))
                .unwrap_or_default();
            println!(
                "  baseline ({} settled): min {:.1}{p10_part} · q25 {:.1} · median {:.1} · q75 {:.1}{p90_part} · max {:.1} · IQR {:.1}{ratio}",
                b.samples, b.min, b.q25, b.median, b.q75, b.max, b.iqr
            );
            if let Some(Some(ts)) = &trailing_summary
                && ts.usable_points != b.samples
            {
                println!(
                    "  trailing {} ({} settled): min {:.1} · p10 {:.1} · q25 {:.1} · median {:.1} · q75 {:.1} · p90 {:.1} · max {:.1} · IQR {:.1}",
                    safe(&args.by),
                    ts.usable_points,
                    ts.min,
                    ts.p10,
                    ts.q25,
                    ts.median,
                    ts.q75,
                    ts.p90,
                    ts.max,
                    ts.iqr
                );
            }
        }
    }
    ExitCode::SUCCESS
}

/// True when `log::config_projection` (`project_nested`) would prune `path` on
/// an already-classified `surface`. `project_nested` tests `is_config_path` at
/// every top-level `.`/`[` object-field boundary outside `[...]` row keys
/// (segments not ending with `]`), and never inside `[...]` row keys (e.g.
/// VLAN `ifname` `eth0.10`) or at `prefix[id]` array-row steps. Unbalanced
/// brackets return `false` so malformed strings withhold the hint.
fn is_pruned_by_ruleset(ruleset: &uniscope::ruleset::Ruleset, surface: &str, path: &str) -> bool {
    if path.is_empty() {
        return false;
    }
    let mut bracket_depth = 0usize;
    let mut pruned_prefix = false;
    for (idx, ch) in path.char_indices() {
        match ch {
            '[' => {
                if bracket_depth == 0
                    && idx > 0
                    && !path[..idx].ends_with(']')
                    && !ruleset.is_config_path(surface, &path[..idx])
                {
                    pruned_prefix = true;
                }
                bracket_depth += 1;
            }
            ']' => {
                if bracket_depth == 0 {
                    return false;
                }
                bracket_depth -= 1;
            }
            '.' if bracket_depth == 0 => {
                if idx > 0
                    && !path[..idx].ends_with(']')
                    && !ruleset.is_config_path(surface, &path[..idx])
                {
                    pruned_prefix = true;
                }
            }
            _ => {}
        }
    }
    bracket_depth == 0
        && (pruned_prefix || (!path.ends_with(']') && !ruleset.is_config_path(surface, path)))
}

#[cfg(test)]
mod tests {
    use super::is_pruned_by_ruleset;
    use uniscope::ruleset::Ruleset;

    #[test]
    fn is_pruned_by_ruleset_matches_project_nested_at_nested_array_boundaries() {
        // 1. Excluding `outer.ports` (object field holding an array) prunes
        //    `outer.ports[1].name` at the `[` boundary before entering rows.
        let rs_array_field = Ruleset::parse_overlay_str(
            r#"
            [classify.stat_device]
            also_telemetry = ["outer.ports"]
            "#,
            "test-array-field.toml",
        )
        .expect("overlay");
        assert!(is_pruned_by_ruleset(
            &rs_array_field,
            "stat_device",
            "outer.ports[1].name"
        ));
        assert!(
            !is_pruned_by_ruleset(&rs_array_field, "stat_device", "outer.ports[1"),
            "unbalanced brackets must withhold telemetry attribution even after a matching prefix"
        );

        // 2. Excluding `outer.ports[1]` (array-element prefix ending in `]`) is
        //    NOT checked by `project_nested`, so `outer.ports[1].name` is kept
        //    as config and must NOT be misattributed as pruned telemetry.
        let rs_row_prefix = Ruleset::parse_overlay_str(
            r#"
            [classify.stat_device]
            also_telemetry = ["outer.ports[1]"]
            "#,
            "test-row-prefix.toml",
        )
        .expect("overlay");
        assert!(!is_pruned_by_ruleset(
            &rs_row_prefix,
            "stat_device",
            "outer.ports[1].name"
        ));

        // 3. Dots inside `[...]` row keys (e.g. VLAN `ifname` `eth0.10`) are
        //    NOT object-field boundaries: `outer.ports*0` must NOT match an
        //    invented `outer.ports[eth0` prefix on `outer.ports[eth0.10].typo`.
        let rs_dotted_key = Ruleset::parse_overlay_str(
            r#"
            [classify.stat_device]
            also_telemetry = ["outer.ports*0"]
            "#,
            "test-dotted-key.toml",
        )
        .expect("overlay");
        assert!(!is_pruned_by_ruleset(
            &rs_dotted_key,
            "stat_device",
            "outer.ports[eth0.10].typo"
        ));
    }
}
