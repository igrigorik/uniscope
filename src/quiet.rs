//! Quiet and context: the two rules that read the operator's mind instead of
//! the controller's.
//!
//! Both are pure functions over `(subject, ruleset)`. Nothing here consults a
//! clock: `expires` is evaluated against the SNAPSHOT's own collection time, so
//! a diff over archived artifacts answers the same next year as it does today.
//!
//! ONE THING DELIBERATELY NOT BUILT: a warning when a ruleset silences a
//! "consequential" field class — channel, width, tx power. It would need a
//! hand-maintained table of which fields matter, wrong the day a new AP
//! generation ships. What replaces it costs one line and cannot go stale: the
//! summary always says HOW MANY changes were suppressed, and `--all` shows
//! them. The operator learns that something is hidden without this file
//! pretending to know which somethings deserve an alarm.

use crate::check::{Finding, Subject};
use crate::diff::ChangeEvent;
use crate::ruleset::{Ruleset, glob_match, parse_ymd};

/// Why a change is being withheld from the default view, kept so the summary
/// can explain itself and `--all` can annotate rather than merely reveal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuietVerdict {
    pub quiet: bool,
    /// The operator's own reason, when they wrote one. Surfaced under `--all`:
    /// a mute you cannot remember the reason for is a mute you cannot audit.
    pub why: Option<String>,
    /// Set when a rule matched but its expiry has passed. The change is LOUD
    /// again, and saying so is the point — an expired mute that silently
    /// resurfaces a change looks like new drift.
    pub expired: Option<String>,
}

/// The subject string a `[[quiet]]` rule matches against, and the string the
/// diff PRINTS as each change's headline: `stat_device[Office AP].led_override`.
///
/// Those being the same string is the feature: a rule can be written by
/// copying a headline out of the report. If the report printed the subject
/// in any other form, a rule an operator would reasonably write would match
/// nothing and produce output identical to having no config file at all.
pub fn change_subject(change: &ChangeEvent) -> String {
    match &change.entity {
        Some(e) => format!("{}[{}].{}", change.surface, e, change.path),
        None => format!("{}.{}", change.surface, change.path),
    }
}

/// Ordered evaluation, LAST MATCH WINS. A later narrower rule therefore
/// overrides an earlier broad one, which is what lets `quiet = false` exist
/// instead of a separate un-mute syntax.
///
/// `snapshot_date` is the target snapshot's own `YYYY-MM-DD`, never today's.
/// Not an `Option`: a caller without a snapshot clock cannot evaluate expiry at
/// all, and coalescing "no date" into "not expired" would make an expired mute
/// silent forever (rule 3). `diff` already refuses a clockless target snapshot,
/// so the caller proves the date before asking.
///
/// `matched` is incremented per rule index that fires, so the caller can report
/// rules that matched nothing — see `unmatched_rules`.
pub fn quiet_verdict(
    subject: &str,
    ruleset: &Ruleset,
    snapshot_date: (u32, u8, u8),
    matched: &mut [usize],
) -> QuietVerdict {
    let mut verdict = QuietVerdict {
        quiet: false,
        why: None,
        expired: None,
    };
    for (i, rule) in ruleset.quiet.iter().enumerate() {
        if !glob_match(&rule.match_, subject) {
            continue;
        }
        if let Some(slot) = matched.get_mut(i) {
            *slot += 1;
        }
        // An expiry in the past does not merely stop muting — it reports that
        // it stopped, because the alternative is a change reappearing with no
        // explanation and looking like something new.
        if let Some(exp) = &rule.expires
            && let Some(exp_ymd) = parse_ymd(exp)
            && snapshot_date > (u32::from(exp_ymd.0), exp_ymd.1, exp_ymd.2)
        {
            verdict.quiet = false;
            verdict.why = rule.why.clone();
            verdict.expired = Some(exp.clone());
            continue;
        }
        verdict.quiet = rule.quiet;
        verdict.why = rule.why.clone();
        verdict.expired = None;
    }
    verdict
}

/// Rules the operator wrote that matched NOTHING in this comparison.
///
/// The muted COUNT answers *how much am I not seeing*. The failure that
/// actually happens is different: *my rule does not do what I wrote*. A typo,
/// a missing `stat_device[*].` prefix, or a mute gone stale after a rename
/// all produce a rule that silently matches nothing — and in the
/// `quiet = false` direction that failure is silent AND makes the tool
/// quieter than the operator asked.
///
/// Reporting zero-match rules needs no domain knowledge and no table, so it
/// cannot go stale: it knows nothing about Wi-Fi, only about whether the
/// operator's own text did anything.
pub fn unmatched_rules(ruleset: &Ruleset, matched: &[usize]) -> Vec<String> {
    ruleset
        .quiet
        .iter()
        .enumerate()
        .filter(|(i, _)| matched.get(*i).copied().unwrap_or(0) == 0)
        .map(|(_, r)| r.match_.clone())
        .collect()
}

/// Operator knowledge for a subject, if any. Last match wins here too.
///
/// Operator knowledge attached to a subject, resolved from the ruleset.
///
/// A tool with no model of intent cannot tell *misconfigured* from
/// *configured differently on purpose*. This is that model, and it is
/// deliberately a TOML table and a glob match rather than anything cleverer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContextNote {
    pub text: Option<String>,
    /// Findings about this subject still print, with full severity, but stop
    /// driving the exit code. Informing without nagging.
    pub accepted: bool,
}

pub fn context_for(subject_keys: &[String], ruleset: &Ruleset) -> Option<ContextNote> {
    let mut found: Option<ContextNote> = None;
    for rule in &ruleset.context {
        // Rule-scoped `[[context]]` entries apply only to `check` findings,
        // never to `diff` field changes (which carry no `check` rule ID).
        if rule.rule.is_some() {
            continue;
        }
        if subject_keys.iter().any(|k| glob_match(&rule.match_, k)) {
            found = Some(ContextNote {
                text: rule.text.clone(),
                accepted: rule.accepted,
            });
        }
    }
    found
}

/// Resolve operator `[[context]]` for a `check` finding, honoring optional
/// `rule = "<ID_OR_GLOB>"` scoping with last-match-wins precedence.
pub fn context_for_finding(
    subject_keys: &[String],
    rule_id: &str,
    ruleset: &Ruleset,
) -> Option<ContextNote> {
    let mut found: Option<ContextNote> = None;
    for rule in &ruleset.context {
        if let Some(ref pat) = rule.rule
            && !glob_match(pat.trim(), rule_id)
        {
            continue;
        }
        if subject_keys.iter().any(|k| glob_match(&rule.match_, k)) {
            found = Some(ContextNote {
                text: rule.text.clone(),
                accepted: rule.accepted,
            });
        }
    }
    found
}

/// The strings a `[[context]]` rule may match on for a change: the full printed
/// subject, the surface, the display entity, AND the row's stable join identity.
///
/// The last one is load-bearing, not thoroughness. `entity` is a DISPLAY name,
/// which for a device is its `name` — so a context rule keyed on a MAC reached
/// findings but not changes, and worse, a rule keyed on a name breaks exactly
/// when the device is renamed, which is precisely the change an operator would
/// want their note attached to.
pub fn change_context_keys(change: &ChangeEvent) -> Vec<String> {
    let mut keys = vec![change_subject(change), change.surface.clone()];
    if let Some(e) = &change.entity {
        keys.push(e.clone());
    }
    if let Some(k) = &change.entity_key
        && Some(k) != change.entity.as_ref()
    {
        keys.push(k.clone());
    }
    keys
}

/// Same, for a finding. A finding's subject carries both the device MAC and its
/// name; both are offered because the operator will reach for whichever they
/// remember, and requiring the MAC would make this feature hostile.
///
/// Prefer the MAC in your own rules: it survives a rename, and a name does not.
pub fn finding_context_keys(finding: &Finding) -> Vec<String> {
    match &finding.subject {
        Subject::Radio {
            device_mac,
            device_name,
            radio,
            ..
        } => {
            let mut keys = vec![device_mac.clone()];
            if let Some(n) = device_name {
                keys.push(n.clone());
                if let Some(r) = radio {
                    keys.push(format!("{n}.{r}"));
                }
            }
            if let Some(r) = radio {
                keys.push(format!("{device_mac}.{r}"));
            }
            keys
        }
        // A site-scoped finding is matchable by its scope and by the literal
        // "site", so an operator can annotate the deployment as a whole without
        // naming every rule that might speak about it.
        Subject::Site { scope } => vec!["site".to_string(), scope.clone()],
        // A device answers to its MAC and its name — the SAME spellings a
        // Radio-subject finding on that device answers to. It deliberately does
        // NOT answer to "site": a deployment-wide `[[context]]` rule would then
        // accept per-AP warnings and change the exit code.
        Subject::Device { mac, name } | Subject::Client { mac, name } => {
            let mut keys = vec![mac.clone()];
            if let Some(n) = name {
                keys.push(n.clone());
            }
            keys
        }
    }
}

/// `(year, month, day)` in UTC from epoch milliseconds, via days-since-epoch
/// civil arithmetic (Howard Hinnant's algorithm). No dependency, no local
/// timezone, no clock.
///
/// Exact for every `u64`: the largest input lands in year 584,556,019, which
/// is why the year is a `u32`. A narrower year would wrap, and a snapshot with
/// a corrupt far-future clock would then read as an ordinary date.
pub fn date_of_ms(ms: u64) -> (u32, u8, u8) {
    let days = (ms / 86_400_000) as i64;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    (y as u32, m as u8, d as u8)
}

/// Epoch milliseconds as `YYYY-MM-DDTHH:MM:SSZ`.
///
/// A message such as "your coverage reaches only through `<t>` — run
/// collect" is not actionable if a person cannot read `<t>`, so reports
/// print this form rather than raw epoch milliseconds. UTC always, matching
/// every other timestamp this project prints.
pub fn fmt_utc_ms(ms: u64) -> String {
    let (y, mo, d) = date_of_ms(ms);
    let secs_of_day = (ms / 1000) % 86_400;
    let (h, mi, sec) = (
        secs_of_day / 3600,
        (secs_of_day % 3600) / 60,
        secs_of_day % 60,
    );
    format!("{y:04}-{mo:02}-{d:02}T{h:02}:{mi:02}:{sec:02}Z")
}

/// Epoch milliseconds without discarding sub-second boundary precision.
pub fn fmt_utc_ms_exact(ms: u64) -> String {
    let whole_second = fmt_utc_ms(ms);
    let remainder = ms % 1000;
    if remainder == 0 {
        whole_second
    } else {
        format!(
            "{}.{remainder:03}Z",
            whole_second
                .strip_suffix('Z')
                .expect("fmt_utc_ms always ends in Z")
        )
    }
}

/// An UPPER bound on an unknown, rendered so it is never printed smaller than
/// it is.
///
/// A bracket of 3_599_768 ms floored to "59m", and a reader reconstructing
/// `within 59m ending T` gets a window one minute short at its start — so a
/// genuine corroborating event in that first minute is wrongly excluded. For a
/// number whose only job is to bound an uncertainty, flooring is the one
/// direction that is never safe.
pub fn fmt_bound_ms(ms: u64) -> String {
    let mins = ms.div_ceil(60_000);
    if mins >= 60 {
        format!("{}h{:02}m", mins / 60, mins % 60)
    } else {
        format!("{mins}m")
    }
}

/// A measured span. Never renders a nonzero duration as `0`.
///
/// `held ... 0m` was printed for a hold genuinely somewhere in [0, 72s] — a
/// hard zero standing for an unknown, which is this project's rule 3 in a
/// costume ("`null` is never `0`").
pub fn fmt_span_ms(ms: u64) -> String {
    if ms == 0 {
        return "0m".to_string();
    }
    if ms < 60_000 {
        return format!("<1m ({}s)", ms.div_euclid(1000).max(1));
    }
    let mins = ms / 60_000;
    if mins >= 60 {
        format!("{}h{:02}m", mins / 60, mins % 60)
    } else {
        format!("{mins}m")
    }
}

/// Median of unsigned integers, or `None` for an empty slice. With an even
/// count this is the midpoint of the two middle values, rounded down, computed
/// without overflow. Sorts the slice in place.
///
/// `check` and `history` both print a median snapshot interval over the same
/// log; they share this function so the two reports cannot disagree.
pub fn median_u64(values: &mut [u64]) -> Option<u64> {
    values.sort_unstable();
    let upper = *values.get(values.len() / 2)?;
    if values.len().is_multiple_of(2) {
        let lower = values[values.len() / 2 - 1];
        Some(lower + (upper - lower) / 2)
    } else {
        Some(upper)
    }
}

/// Escape terminal-hostile control and Unicode bidirectional-override
/// characters for human-readable terminal output.
///
/// Normal printable ASCII and Unicode characters pass through unchanged.
/// ASCII control characters (`\x00..=\x1f`, `\x7f`) render as `\xNN`; C1
/// controls (`\u{0080}..=\u{009f}`) and Unicode bidi override/isolate marks
/// (`\u{202a}..=\u{202e}`, `\u{2066}..=\u{2069}`, `\u{200e}`, `\u{200f}`,
/// `\u{061c}`) render as `\u{XXXX}`. Machine-readable JSON output must NOT
/// call this so raw values survive verbatim.
pub fn sanitize_terminal(s: &str) -> String {
    use std::fmt::Write as _;

    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\x00'..='\x1f' | '\x7f' => {
                let _ = write!(out, "\\x{:02x}", c as u32);
            }
            '\u{0080}'..='\u{009f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2066}'..='\u{2069}'
            | '\u{200e}'
            | '\u{200f}'
            | '\u{061c}' => {
                let _ = write!(out, "\\u{{{:04x}}}", c as u32);
            }
            _ => out.push(c),
        }
    }
    out
}

/// Word-wrap `text` to `max_cols` Unicode scalar values, prefixing the first
/// emitted line with `first_prefix` and continuation lines with `cont_prefix`.
///
/// Counts `.chars().count()` rather than `.len()` so multibyte UTF-8 glyphs
/// (`—`, `·`, `↔`, `…`) do not prematurely wrap lines, and never splits a
/// single whitespace-free token even if it exceeds the column budget.
pub fn push_hanging_wrapped(
    out: &mut String,
    first_prefix: &str,
    cont_prefix: &str,
    text: &str,
    max_cols: usize,
) {
    let first_w = first_prefix.chars().count();
    let cont_w = cont_prefix.chars().count();
    let mut is_first = true;
    let mut line = String::new();
    let mut line_chars = 0usize;

    for word in text.split_whitespace() {
        let word_chars = word.chars().count();
        let prefix_w = if is_first { first_w } else { cont_w };
        let budget = max_cols.saturating_sub(prefix_w).max(20);
        if line_chars == 0 {
            line.push_str(word);
            line_chars = word_chars;
        } else if line_chars + 1 + word_chars <= budget {
            line.push(' ');
            line.push_str(word);
            line_chars += 1 + word_chars;
        } else {
            out.push_str(if is_first { first_prefix } else { cont_prefix });
            out.push_str(&line);
            out.push('\n');
            is_first = false;
            line.clear();
            line.push_str(word);
            line_chars = word_chars;
        }
    }
    if line_chars > 0 {
        out.push_str(if is_first { first_prefix } else { cont_prefix });
        out.push_str(&line);
        out.push('\n');
    } else {
        out.push_str(first_prefix.trim_end());
        out.push('\n');
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn median_u64_averages_the_middle_pair_and_cannot_overflow() {
        assert_eq!(median_u64(&mut []), None);
        assert_eq!(median_u64(&mut [7]), Some(7));
        assert_eq!(median_u64(&mut [9_000, 1_000]), Some(5_000));
        assert_eq!(median_u64(&mut [3, 1, 2]), Some(2));
        assert_eq!(median_u64(&mut [1, 2, 3, 10]), Some(2), "rounds down");
        assert_eq!(
            median_u64(&mut [u64::MAX, u64::MAX - 2]),
            Some(u64::MAX - 1)
        );
    }

    #[test]
    fn utc_render_matches_known_instants() {
        // Control points from `date -u -r <seconds>`, checked rather than
        // trusted because the civil-date math is copied.
        assert_eq!(fmt_utc_ms(0), "1970-01-01T00:00:00Z");
        assert_eq!(fmt_utc_ms(1_788_064_369_856), "2026-08-30T04:32:49Z");
        assert_eq!(fmt_utc_ms(1_788_087_512_443), "2026-08-30T10:58:32Z");
        assert_eq!(fmt_utc_ms(951_782_400_000), "2000-02-29T00:00:00Z");
        assert_eq!(fmt_utc_ms_exact(0), "1970-01-01T00:00:00Z");
        assert_eq!(
            fmt_utc_ms_exact(1_788_064_369_856),
            "2026-08-30T04:32:49.856Z"
        );
    }

    #[test]
    fn civil_dates_match_known_instants() {
        // Control points computed independently (date -u -r <s>): the algorithm
        // is copied, so it gets checked rather than trusted.
        assert_eq!(date_of_ms(0), (1970, 1, 1));
        assert_eq!(date_of_ms(1_788_064_369_856), (2026, 8, 30));
        assert_eq!(date_of_ms(951_782_400_000), (2000, 2, 29)); // leap day
        assert_eq!(date_of_ms(1_709_164_800_000), (2024, 2, 29)); // and another
        assert_eq!(date_of_ms(253_402_300_799_000), (9999, 12, 31));
    }

    #[test]
    fn civil_dates_stay_exact_far_beyond_any_real_clock() {
        // The Gregorian calendar repeats every 146,097 days, which is exactly
        // 400 years. That fact checks the far future without trusting the
        // algorithm under test to check itself.
        const CYCLE_MS: u64 = 146_097 * 86_400_000;
        for start in [0, 951_782_400_000, 1_788_064_369_856] {
            let (y, m, d) = date_of_ms(start);
            for cycles in [1u64, 10, 170, 1_000_000] {
                assert_eq!(
                    date_of_ms(start + cycles * CYCLE_MS),
                    (y + 400 * cycles as u32, m, d),
                    "{cycles} cycle(s) after {start}"
                );
            }
        }
        // The two spellings of a timestamp agree, at the edge of the type too.
        for ms in [0, 1_788_064_369_856, 2_146_000_000_000_000, u64::MAX] {
            assert_eq!(
                fmt_utc_ms(ms).replace(':', "-"),
                crate::log::iso_stamp(ms),
                "{ms}"
            );
        }
        assert_eq!(fmt_utc_ms(u64::MAX), "584556019-04-03T14:25:51Z");
    }

    #[test]
    fn sanitize_terminal_preserves_printable_and_escapes_controls_and_bidi() {
        // Normal printable ASCII + Unicode pass through untouched.
        let clean = "Office AP · café — 5 GHz → ✓ 😀";
        assert_eq!(sanitize_terminal(clean), clean);

        // ASCII C0 controls (ESC, NUL, CR, LF, TAB) and DEL escape to \xNN.
        assert_eq!(
            sanitize_terminal("\x1b[31mFAKE\n\r\t\x00\x7f"),
            "\\x1b[31mFAKE\\x0a\\x0d\\x09\\x00\\x7f"
        );

        // C1 controls (\u{0080}..=\u{009f}) escape to \u{XXXX}.
        assert_eq!(
            sanitize_terminal("a\u{0080}b\u{009b}31mc\u{009f}"),
            "a\\u{0080}b\\u{009b}31mc\\u{009f}"
        );

        // Unicode bidi override / isolate / directional mark characters escape.
        let bidi = "safe\u{202a}\u{202b}\u{202c}\u{202d}\u{202e}\u{2066}\u{2067}\u{2068}\u{2069}\u{200e}\u{200f}\u{061c}end";
        assert_eq!(
            sanitize_terminal(bidi),
            "safe\\u{202a}\\u{202b}\\u{202c}\\u{202d}\\u{202e}\\u{2066}\\u{2067}\\u{2068}\\u{2069}\\u{200e}\\u{200f}\\u{061c}end"
        );
    }

    #[test]
    fn hanging_wrap_counts_chars_aligns_continuations_and_keeps_overlong_tokens() {
        let mut out = String::new();
        push_hanging_wrapped(
            &mut out,
            "       falsifier: ",
            "                  ",
            "verify café — Office AP ↔ Hallway AP stays below 4 alternations in 1h across an unbroken token_0123456789_abcdefghijklmnopqrstuvwxyz",
            48,
        );
        let lines: Vec<&str> = out.lines().collect();
        assert!(lines.len() >= 3, "{out}");
        assert!(lines[0].starts_with("       falsifier: verify café —"));
        assert!(lines[1].starts_with("                  "));
        for l in &lines[..lines.len() - 1] {
            assert!(
                l.chars().count() <= 48,
                "wrapped line exceeded 48 chars ({}): {l:?}",
                l.chars().count()
            );
        }
        assert!(
            lines
                .last()
                .unwrap()
                .contains("token_0123456789_abcdefghijklmnopqrstuvwxyz")
        );
    }
}
