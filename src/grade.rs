//! Settle recorded predictions against the log.
//!
//! Its own module because it joins two things neither of which owns it: the
//! ledger lives in `attribute` (which is about diff) and the metrics live in
//! `series` (which is about measurement). Grading is the arithmetic between
//! them, and it is arithmetic — deciding what to expect is judgment and belongs
//! to the layer above.
//!
//! PURE. Nothing is written. Snapshots are immutable and append-only, so a
//! verdict over a closed window is stable and recomputable forever; persisting
//! it would create a second source of truth that could disagree with the log.

use crate::attribute::Prediction;
use crate::series::{Series, SeriesInput};

/// The outcome of settling one prediction.
///
/// FOUR, and `Pending` is deliberately not `Indeterminate`. A prediction that
/// is not yet due has not failed to be measured — it has not been measured yet,
/// and those send a reader to different places: one says wait, the other says
/// the evidence never arrived.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    /// The deadline has not passed, judged against the LOG's clock.
    Pending,
    /// The statistic landed inside the predicted bound.
    ///
    /// This means THE MODEL HELD, not that the network improved. Measured on
    /// real agent output: predictions are written as discriminators at least as
    /// often as success criteria — *"if this is a wired fault the retry median
    /// will NOT move"* is confirmed by nothing changing. Rendering this as
    /// "PASS" would invert its meaning half the time.
    Confirmed,
    /// The statistic landed outside the predicted bound.
    Refuted,
    /// The deadline passed and there were too few usable samples to say.
    Indeterminate,
}

impl Verdict {
    pub fn label(self) -> &'static str {
        match self {
            Verdict::Pending => "PENDING",
            Verdict::Confirmed => "CONFIRMED",
            Verdict::Refuted => "REFUTED",
            Verdict::Indeterminate => "INDETERMINATE",
        }
    }
    pub fn settled(self) -> bool {
        !matches!(self, Verdict::Pending)
    }
}

/// Whether a prediction's claimed config change(s) actually appeared in config
/// history during the prediction's window.
///
/// Strictly orthogonal to `Verdict`: `verify_claims` never mutates a verdict,
/// so `"refuted + not_observed"` makes an unrun experiment unmistakable rather
/// than conflating it with a falsified model.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum ClaimVerification {
    NotApplicable,
    Observed {
        observed_paths: usize,
        total_paths: usize,
        transitions: usize,
        first_bracket_start_ms: u64,
        first_bracket_end_ms: u64,
    },
    PartiallyObserved {
        observed_paths: usize,
        total_paths: usize,
        straddling_paths: usize,
        first_bracket_start_ms: u64,
        first_bracket_end_ms: u64,
    },
    NotObserved {
        snapshots_checked: usize,
    },
    Uncheckable {
        reason: String,
    },
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct Graded {
    pub id: String,
    pub verdict: Verdict,
    /// THE FALSIFIABLE SPEC, echoed back verbatim.
    ///
    /// `predict` prints the whole spec on the way in; `grade` returns it on
    /// the way out, so the graded metric, subject and bound can be recovered
    /// from the verdict alone — including which of two identically named APs
    /// it is about. A track record that cannot be re-derived is an assertion
    /// with a scoreboard on it.
    pub expects: Option<crate::attribute::Expectation>,
    /// The config paths this record claimed, so a reader can check whether the
    /// intervention it grades ever actually appeared in `diff`.
    pub covers: Vec<crate::attribute::Coverage>,
    pub hypothesis: Option<String>,
    /// Optional link to an existing prediction id when this record serves as a
    /// control-subject check for that experiment.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub control_of: Option<String>,
    /// History-backed verification of whether the claimed config path(s) moved.
    pub claim_verification: ClaimVerification,
    /// One line naming the number and what it was measured against, or the
    /// reason there is no number.
    pub detail: String,
    pub recorded_at_ms: u64,
    /// `None` for a record without an expectation: it has no deadline, and a
    /// zero here would read as a deadline of 1970-01-01.
    pub deadline_ms: Option<u64>,
    /// Samples that fell inside the grading window and carried a value.
    pub samples: usize,
    /// The distinct snapshots those samples came from. A verdict is a claim over
    /// history and must name its corpus like any other.
    pub corpus: Vec<String>,
}

/// Linear-interpolated quantile at `p * (n - 1)` over a slice sorted ascending.
///
/// For `p = 0.50` and even `n`, this is the exact average of the two middle
/// values. `None` when there is nothing to take a quantile of, or `p` is not
/// in `0.0..=1.0`: an empty sample has no median, and a number in its place
/// would be an invented one.
pub fn quantile(sorted: &[f64], p: f64) -> Option<f64> {
    if !(0.0..=1.0).contains(&p) {
        return None;
    }
    let last = sorted.len().checked_sub(1)?;
    let idx = p * last as f64;
    // `idx` is within `0.0..=last`, so both casts are in range.
    let (lo, hi) = (idx.floor() as usize, idx.ceil() as usize);
    let (below, above) = (*sorted.get(lo)?, *sorted.get(hi)?);
    Some(if lo == hi {
        below
    } else {
        below + (idx - lo as f64) * (above - below)
    })
}

/// Settle one prediction against the log.
///
/// `now_ms` is the LOG's clock — the newest snapshot's `collected_at_ms` — never
/// the wall clock, so the same log grades the same way on any day.
pub fn grade_one(p: &Prediction, history: &[SeriesInput], now_ms: u64) -> Graded {
    grade_one_with(p, now_ms, |subject, metric| {
        crate::series::build_named_from(history, subject, metric)
    })
}

/// Settle one prediction using a caller-supplied series lookup (e.g. a
/// streaming [`crate::series::SeriesAccumulator`]) without retaining snapshots.
pub fn grade_one_with(
    p: &Prediction,
    now_ms: u64,
    build_series: impl FnOnce(&str, &str) -> Option<Series>,
) -> Graded {
    let default_claim_verification = if p.covers.is_empty() {
        ClaimVerification::NotApplicable
    } else {
        ClaimVerification::Uncheckable {
            reason: "config history not checked".to_string(),
        }
    };
    let base = |verdict, detail: String, samples, corpus| Graded {
        id: p.id.clone(),
        verdict,
        expects: p.expects.clone(),
        covers: p.covers.clone(),
        hypothesis: p.hypothesis.clone(),
        control_of: p.control_of.clone(),
        claim_verification: default_claim_verification.clone(),
        detail,
        recorded_at_ms: p.recorded_at_ms,
        deadline_ms: p.expects.as_ref().map(|e| e.deadline_ms),
        samples,
        corpus,
    };
    let Some(e) = &p.expects else {
        return base(
            Verdict::Indeterminate,
            "this record carries no expectation, so there is nothing to settle. It is a claim of \
             authorship, not a prediction"
                .to_string(),
            0,
            Vec::new(),
        );
    };
    if !matches!(e.stat.as_str(), "median" | "p90" | "p10" | "min" | "max") {
        return base(
            Verdict::Indeterminate,
            format!(
                "statistic {:?} is not supported in this build, so the prediction cannot be \
                 settled — it is not wrong, it is unreadable",
                e.stat
            ),
            0,
            Vec::new(),
        );
    }
    if e.below.is_some_and(|v| !v.is_finite()) || e.above.is_some_and(|v| !v.is_finite()) {
        return base(
            Verdict::Indeterminate,
            "this record carries a non-finite bound, so nothing could confirm or refute it"
                .to_string(),
            0,
            Vec::new(),
        );
    }
    if let (Some(lo), Some(hi)) = (e.above, e.below)
        && lo >= hi
    {
        return base(
            Verdict::Indeterminate,
            format!(
                "this record carries crossed bounds ({lo} >= {hi}), leaving no room to confirm"
            ),
            0,
            Vec::new(),
        );
    }
    if e.below.is_none() && e.above.is_none() {
        return base(
            Verdict::Indeterminate,
            "this record states no bound, so nothing could confirm or refute it".to_string(),
            0,
            Vec::new(),
        );
    }
    if now_ms < e.deadline_ms {
        return base(
            Verdict::Pending,
            format!("due {}", crate::quiet::fmt_utc_ms(e.deadline_ms)),
            0,
            Vec::new(),
        );
    }

    let Some(series) = build_series(&e.subject, &e.metric) else {
        return base(
            Verdict::Indeterminate,
            format!(
                "metric {:?} is not implemented in this build, so the prediction cannot be \
                 settled — it is not wrong, it is unreadable",
                e.metric
            ),
            0,
            Vec::new(),
        );
    };
    // THE ANTI-RETROFIT WINDOW, and the crux of the whole verb. Only evidence
    // recorded AFTER the claim can settle it; grading over the window that
    // produced the hypothesis is fitting a story to the outcome.
    //
    // Strictly greater, not >=: for a vendor-bucketed metric `at_ms` is the
    // bucket START, so a bucket that opened before the claim describes
    // pre-claim time even if it closed after. The same rule is correct for a
    // snapshot-sampled metric, where `at_ms` is the sample instant.
    let windowed = window(&series, p.recorded_at_ms, e.deadline_ms);
    // Measure the evidence first. A shortfall prevents a verdict, but the
    // usable sample count and its source snapshots still belong in the grade.
    let m = match crate::series::measure(&windowed, 1, |_| false) {
        Ok(m) => m,
        Err(why) => {
            let reason = match why {
                crate::series::NotMeasurable::NoPoints => format!(
                    "no {} sample landed between the prediction and its deadline. The interval is \
                     unobserved, not quiet",
                    e.metric
                ),
                crate::series::NotMeasurable::NoValues { points } => {
                    format!("{points} point(s) in the window, none with a usable value")
                }
                crate::series::NotMeasurable::TooFew { .. } => {
                    unreachable!("one usable point suffices for measurement")
                }
            };
            return base(Verdict::Indeterminate, reason, 0, Vec::new());
        }
    };

    if m.n < e.min_samples {
        return base(
            Verdict::Indeterminate,
            format!(
                "{} of the {} required sample(s) in the window — too few to settle, \
                 which is not the same as the prediction being wrong",
                m.n, e.min_samples
            ),
            m.n,
            m.corpus,
        );
    }

    let vals = crate::series::usable_values(&windowed);
    debug_assert_eq!(vals.len(), m.n);
    let stat_val = match e.stat.as_str() {
        "median" => quantile(&vals, 0.50),
        "p90" => quantile(&vals, 0.90),
        "p10" => quantile(&vals, 0.10),
        "min" => vals.first().copied(),
        "max" => vals.last().copied(),
        _ => unreachable!("checked above"),
    };
    let Some(stat_val) = stat_val else {
        return base(
            Verdict::Indeterminate,
            "no usable value in the window to take the statistic of".to_string(),
            0,
            Vec::new(),
        );
    };

    let inside = e.below.is_none_or(|hi| stat_val < hi) && e.above.is_none_or(|lo| stat_val > lo);
    let bound = match (e.above, e.below) {
        (Some(lo), Some(hi)) => format!("between {lo} and {hi}"),
        (None, Some(hi)) => format!("below {hi}"),
        (Some(lo), None) => format!("above {lo}"),
        // `predict` requires one; a hand-edited ledger could omit both, and an
        // unfalsifiable record must not be scored as if it had held.
        (None, None) => {
            return base(
                Verdict::Indeterminate,
                "this record states no bound, so nothing could confirm or refute it".to_string(),
                m.n,
                m.corpus,
            );
        }
    };
    base(
        if inside {
            Verdict::Confirmed
        } else {
            Verdict::Refuted
        },
        format!("{} {:.1} vs \"{bound}\"", e.stat, stat_val),
        m.n,
        m.corpus,
    )
}

/// Cross-check each graded prediction's `covers` against config `history` to
/// separate "the model was wrong" from "the claimed change never happened".
///
/// Strictly annotative: NEVER mutates `g.verdict`.
pub fn verify_claims(
    graded: &mut [Graded],
    history: Option<&crate::history::History>,
    clocked_snapshots: usize,
) {
    let default_rules =
        crate::ruleset::Ruleset::embedded().expect("embedded default ruleset parses");
    verify_claims_with_ruleset(graded, history, clocked_snapshots, &default_rules);
}

/// Ruleset-aware claim verification so any legacy ledger claim naming a field
/// now withheld at capture by `[capture]` scrub rules reports `Uncheckable` rather than
/// `NotObserved`.
pub fn verify_claims_with_ruleset(
    graded: &mut [Graded],
    history: Option<&crate::history::History>,
    clocked_snapshots: usize,
    ruleset: &crate::ruleset::Ruleset,
) {
    verify_claims_with_withheld(graded, history, clocked_snapshots, ruleset, None);
}

/// Ruleset- and snapshot-`withheld`-aware claim verification.
///
/// `snapshot_withheld` is `Some(&map)` when snapshot `withheld` metadata was
/// collected across the loaded corpus (where an empty `map` means *nothing* was
/// withheld, so retained boolean flags such as `x_aes_gcm` stay checkable!) and
/// `None` when called without snapshot metadata.
pub fn verify_claims_with_withheld(
    graded: &mut [Graded],
    history: Option<&crate::history::History>,
    clocked_snapshots: usize,
    ruleset: &crate::ruleset::Ruleset,
    snapshot_withheld: Option<&std::collections::BTreeMap<String, Vec<String>>>,
) {
    for g in graded {
        if g.covers.is_empty() {
            g.claim_verification = ClaimVerification::NotApplicable;
            continue;
        }
        let withheld_claims: Vec<String> = g
            .covers
            .iter()
            .filter(|c| match snapshot_withheld {
                Some(withheld_map) => crate::scrub::is_path_withheld_in_snapshot(
                    &c.surface,
                    &c.path,
                    withheld_map,
                    ruleset,
                ),
                None => crate::scrub::is_vendor_path_scrubbed(&c.surface, &c.path, ruleset),
            })
            .map(|c| format!("{}:{}", c.surface, c.path))
            .collect();
        if !withheld_claims.is_empty() {
            g.claim_verification = ClaimVerification::Uncheckable {
                reason: format!(
                    "claimed path(s) withheld at capture by [capture] scrub policy ({})",
                    withheld_claims.join(", ")
                ),
            };
            continue;
        }
        let Some(hist) = history.filter(|_| clocked_snapshots >= 2) else {
            g.claim_verification = ClaimVerification::Uncheckable {
                reason: "fewer than 2 clocked snapshots to build config history".to_string(),
            };
            continue;
        };
        let Some(deadline_ms) = g.deadline_ms else {
            g.claim_verification = ClaimVerification::Uncheckable {
                reason: "prediction has no deadline".to_string(),
            };
            continue;
        };

        let total_paths = g.covers.len();
        let mut observed_paths = 0usize;
        let mut straddling_paths = 0usize;
        let mut first_strict_bracket: Option<(u64, u64)> = None;
        let mut first_any_bracket: Option<(u64, u64)> = None;

        let matches_cover =
            |t: &crate::history::Transition, c: &crate::attribute::Coverage| -> bool {
                t.surface == c.surface
                    && t.path == c.path
                    && match &c.entity {
                        None => true,
                        Some(want) => {
                            t.entity.as_deref() == Some(want.as_str())
                                || t.entity_key.as_deref() == Some(want.as_str())
                        }
                    }
            };

        for c in &g.covers {
            let mut saw_strict = false;
            let mut saw_straddling = false;
            for addr in &hist.addresses {
                for t in &addr.transitions {
                    // Reject pre-claim transitions (after_ms < recorded_at_ms) and
                    // post-deadline transitions (after_ms >= deadline_ms).
                    if t.after_ms < g.recorded_at_ms || t.after_ms >= deadline_ms {
                        continue;
                    }
                    if !matches_cover(t, c) {
                        continue;
                    }
                    let bracket = (t.after_ms, t.before_ms);
                    first_any_bracket = Some(match first_any_bracket {
                        Some(prev) => prev.min(bracket),
                        None => bracket,
                    });
                    if t.before_ms <= deadline_ms {
                        saw_strict = true;
                        first_strict_bracket = Some(match first_strict_bracket {
                            Some(prev) => prev.min(bracket),
                            None => bracket,
                        });
                    } else {
                        saw_straddling = true;
                    }
                }
            }
            if saw_strict {
                observed_paths += 1;
            } else if saw_straddling {
                observed_paths += 1;
                straddling_paths += 1;
            }
        }

        let strict_transitions = hist
            .addresses
            .iter()
            .flat_map(|addr| &addr.transitions)
            .filter(|t| {
                t.after_ms >= g.recorded_at_ms
                    && t.before_ms <= deadline_ms
                    && g.covers.iter().any(|c| matches_cover(t, c))
            })
            .count();

        g.claim_verification = if observed_paths == total_paths && straddling_paths == 0 {
            let (start_ms, end_ms) = first_strict_bracket
                .expect("every claimed path had a strict transition inside the deadline");
            ClaimVerification::Observed {
                observed_paths,
                total_paths,
                transitions: strict_transitions,
                first_bracket_start_ms: start_ms,
                first_bracket_end_ms: end_ms,
            }
        } else if observed_paths > 0 {
            let (start_ms, end_ms) =
                first_any_bracket.expect("at least one claimed path had an overlapping transition");
            ClaimVerification::PartiallyObserved {
                observed_paths,
                total_paths,
                straddling_paths,
                first_bracket_start_ms: start_ms,
                first_bracket_end_ms: end_ms,
            }
        } else if g.verdict == Verdict::Pending {
            ClaimVerification::Uncheckable {
                reason: "prediction is still pending".to_string(),
            }
        } else {
            ClaimVerification::NotObserved {
                snapshots_checked: clocked_snapshots,
            }
        };
    }
}

/// Points strictly after `after_ms` and bounded by `through_ms`.
///
/// For `VendorBucketed` series, `at_ms` is the bucket START and `window_secs`
/// is its width: a bucket must both open strictly after `after_ms` AND close
/// at or before `through_ms` (with a known width; `window_secs: None` is
/// excluded so unknown-width buckets cannot smuggle post-deadline data into a
/// verdict).
/// For `SnapshotSampled` series, `at_ms` is a point instant: strictly after
/// `after_ms` and at or before `through_ms`.
fn window(series: &Series, after_ms: u64, through_ms: u64) -> Series {
    let mut out = series.clone();
    match series.source {
        crate::series::SourceKind::VendorBucketed => {
            out.points.retain(|p| {
                p.at_ms > after_ms
                    && p.window_secs.is_some_and(|w| {
                        p.at_ms.saturating_add(w.saturating_mul(1000)) <= through_ms
                    })
            });
        }
        crate::series::SourceKind::SnapshotSampled => {
            out.points
                .retain(|p| p.at_ms > after_ms && p.at_ms <= through_ms);
        }
    }
    out
}

/// The scorecard over a set of graded predictions.
///
/// Counts, never a percentage. A ratio that only improves is what an agent
/// learning to predict SAFELY rather than accurately produces, and counts make
/// that visible — a rising confirmed rate against a falling total is the tell.
#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct Tally {
    pub confirmed: usize,
    pub refuted: usize,
    pub indeterminate: usize,
    pub pending: usize,
    /// Settled predictions whose claimed configuration paths were NOT observed
    /// moving in history (`ClaimVerification::NotObserved`). Highlighted so an
    /// unexecuted intervention never hides inside a `confirmed`/`refuted` count.
    pub claim_not_observed: usize,
}

impl Tally {
    pub fn of<'a>(graded: impl IntoIterator<Item = &'a Graded>) -> Self {
        let mut t = Tally::default();
        for g in graded {
            match g.verdict {
                Verdict::Confirmed => t.confirmed += 1,
                Verdict::Refuted => t.refuted += 1,
                Verdict::Indeterminate => t.indeterminate += 1,
                Verdict::Pending => t.pending += 1,
            }
            if g.verdict.settled()
                && matches!(g.claim_verification, ClaimVerification::NotObserved { .. })
            {
                t.claim_not_observed += 1;
            }
        }
        t
    }
    pub fn settled(&self) -> usize {
        self.confirmed + self.refuted + self.indeterminate
    }
    pub fn line(&self) -> String {
        let base = format!(
            "{} confirmed · {} refuted · {} indeterminate · {} pending",
            self.confirmed, self.refuted, self.indeterminate, self.pending
        );
        if self.claim_not_observed > 0 {
            format!(
                "{base}  ({} settled with claim NOT observed)",
                self.claim_not_observed
            )
        } else {
            base
        }
    }
}
