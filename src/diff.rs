//! `diff` — semantic config delta between two snapshots. Pure over the log
//! (T1); shares the config projection with the drift hash — one classifier,
//! two instruments. With nested named-array normalization in the projection
//! (SCHEMA 2), a moved drift hash implies a nameable diff OR a surface note
//! for same-era artifacts (a shape-defying surface is a note, not silence);
//! across collector eras, compare via diff, not hash equality.
//!
//! This module is DETECTION only: what changed, spelled the vendor's way
//! (I18a), and bounded by which snapshot pair. Attribution and corroboration
//! are I20 claims that need the ledger and the event stream, and live in
//! `attribute`. Nothing here claims an actor, and nothing here says
//! "unattributed": detection without the ledger check has no right to that
//! word.
//!
//! Two honesty rules with teeth:
//! - An endpoint ABSENT on one side is a surface note, never a pile of
//!   field-deletions — couldn't-check ≠ config-removed (rules 3/3a).
//! - Values of vendor secret-convention fields (`x_*`) are REDACTED in the
//!   report while the change itself is still reported: the signal is that it
//!   changed, and the log (local, the operator's own) retains the raw truth.

use serde::Serialize;
use serde_json::{Map, Value};

use crate::log::{Snapshot, config_projection};
use crate::ruleset::Ruleset;

pub const DIFF_SCHEMA: u32 = 1;

/// One observed config change, vendor-spelled path, snapshot-bounded.
#[derive(Debug, Clone, Serialize)]
pub struct ChangeEvent {
    /// Which config surface: `rest_wlanconf`, `rest_networkconf`,
    /// `get_setting`, or `stat_device` (its config subtree).
    pub surface: String,
    /// Row display identity within the surface, preferring human-readable
    /// spellings (name/ssid) over raw ids: a wlan name, a device name (mac
    /// when unnamed), a setting key. Always `Some` in v1; the Option is the
    /// output-contract slot for future surface-level events.
    pub entity: Option<String>,
    /// The row's STABLE join identity — the ruleset's `row_key` value, so a MAC
    /// for a device and an `_id` for a rest collection. Additive (DIFF_SCHEMA
    /// stays 1) and it exists because `entity` is a display name: a
    /// `[[context]]` rule keyed on a MAC could not reach a change, and one
    /// keyed on a name silently orphans itself the moment the device is
    /// renamed, which is exactly the change worth annotating.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub entity_key: Option<String>,
    /// Vendor spelling (I18a): `radio_table[wifi0].channel`,
    /// `minrate_ng_data_rate_kbps`, `(object added)`.
    pub path: String,
    /// `None` = absent on the older side (field/object did not exist).
    pub from: Option<Value>,
    /// `None` = absent on the newer side.
    pub to: Option<Value>,
}

/// Which artifact pair bounds these changes: everything in `changes`
/// happened AFTER `baseline` was taken and AT-OR-BEFORE `target` — the
/// resolution limit of causality is the snapshot cadence.
#[derive(Debug, Clone, Serialize)]
pub struct DiffAnchor {
    pub stamp: String,
    pub integrity_hash: String,
    pub collected_at_ms: Option<u64>,
}

/// Withhold secret VALUES from reports while still reporting the CHANGE.
///
/// The patterns live in the ruleset, not here, and there are two arms: field
/// names the vendor uses for secrets today, plus a name-independent backstop
/// for any long opaque hex/base64 value. That second arm is the point —
/// exclude-mode classification means the entire device object is now config,
/// and an exhaustive redactor over an unversioned vendor object is a
/// standing leak the moment the vendor adds a key (I21). A name list alone
/// fails in the unsafe direction: `syslog_key` (64 hex chars, on every
/// device in the corpus) and `guest_token` carry no `x_` prefix.
///
/// EVERY path segment is checked, not just the leaf, so a change nested inside
/// a secret object (`x_meta.url`) stays under the umbrella. If EITHER side of
/// a change triggers, BOTH are withheld: a rotation from a real key to `""`
/// would otherwise print the old key.
fn redact_pair(
    path: &str,
    from: Option<Value>,
    to: Option<Value>,
    ruleset: &Ruleset,
) -> (Option<Value>, Option<Value>) {
    let hit = ruleset.must_redact(path, from.as_ref()) || ruleset.must_redact(path, to.as_ref());
    if !hit {
        return (from, to);
    }
    // The mask must not assert MORE than the diff establishes. A change is only a
    // value change when BOTH sides are present; an absent side means the field
    // appeared or disappeared from the projection, which is a different fact and
    // frequently a reporting artifact rather than anything the operator did.
    //
    // Measured: `x_inform_authkey` was IDENTICAL before and after a ~23-hour
    // window in which the controller simply stopped reporting the field.
    // Rendering that as "secret value changed" would read as a credential
    // rotation. It was not one.
    let label = match (from.is_some(), to.is_some()) {
        (true, true) => "<redacted: secret value changed>",
        // Redaction still applies — the value never leaves — but the claim is
        // now only about presence, which is all the diff can see.
        (false, true) => {
            "<redacted: now reported; ABSENT from baseline, so whether it changed is UNKNOWN>"
        }
        (true, false) => "<redacted: secret value no longer reported; absence is not deletion>",
        (false, false) => "<redacted>",
    };
    let mask = |v: Option<Value>| v.map(|_| Value::String(label.to_string()));
    (mask(from), mask(to))
}

/// Diff two snapshots' config projections. Pure; the projection function is
/// the same one the drift hash uses (the classifier exists exactly once).
pub fn diff_snapshots(
    baseline: &Snapshot,
    target: &Snapshot,
    ruleset: &Ruleset,
) -> (Vec<ChangeEvent>, Vec<String>) {
    let old = config_projection(&baseline.responses, ruleset);
    let new = config_projection(&target.responses, ruleset);
    diff_snapshots_with_projections(baseline, &old, target, &new, ruleset)
}

/// Extract raw `get_setting.uniscope_projection` metadata from a snapshot's
/// responses so streaming `history` can check I21 metadata drift without
/// retaining raw `Snapshot` responses.
pub(crate) fn projection_meta_of(responses: &Map<String, Value>) -> Option<Value> {
    responses
        .get("get_setting")
        .and_then(|b| b.get("uniscope_projection"))
        .cloned()
}

pub(crate) fn projection_meta_moved_note_values(
    old_meta: Option<&Value>,
    new_meta: Option<&Value>,
) -> Option<String> {
    (old_meta.is_some() && new_meta.is_some() && old_meta != new_meta).then(|| {
        "get_setting: projection metadata moved (allowlist/dropped keys/source rows) — \
         vendor added or removed settings objects, or the collector's allowlist changed"
            .to_string()
    })
}

/// I21 wrapper metadata lives on the RAW `get_setting` response (the config
/// projection strips it); its movement is a note about the vendor's settings
/// inventory or our allowlist, never a field change.
pub(crate) fn projection_meta_moved_note(baseline: &Snapshot, target: &Snapshot) -> Option<String> {
    let old_meta = baseline
        .responses
        .get("get_setting")
        .and_then(|b| b.get("uniscope_projection"));
    let new_meta = target
        .responses
        .get("get_setting")
        .and_then(|b| b.get("uniscope_projection"));
    projection_meta_moved_note_values(old_meta, new_meta)
}

/// Diff two snapshots using pre-computed config projections, while still
/// comparing raw `get_setting.uniscope_projection` metadata.
pub(crate) fn diff_snapshots_with_projections(
    baseline: &Snapshot,
    old_projection: &Value,
    target: &Snapshot,
    new_projection: &Value,
    ruleset: &Ruleset,
) -> (Vec<ChangeEvent>, Vec<String>) {
    let mut notes = Vec::new();
    if let Some(note) = projection_meta_moved_note(baseline, target) {
        notes.push(note);
    }

    let (changes, surface_notes) = diff_projections(old_projection, new_projection, ruleset);
    notes.extend(surface_notes);
    (changes, notes)
}

/// Diff two already-computed config projections.
pub fn diff_projections(
    old_projection: &Value,
    new_projection: &Value,
    ruleset: &Ruleset,
) -> (Vec<ChangeEvent>, Vec<String>) {
    let mut changes = Vec::new();
    let mut notes = Vec::new();

    let empty = Map::new();
    let old_map = old_projection.as_object().unwrap_or(&empty);
    let new_map = new_projection.as_object().unwrap_or(&empty);

    let mut surfaces: Vec<&String> = old_map.keys().chain(new_map.keys()).collect();
    surfaces.sort();
    surfaces.dedup();

    for surface in surfaces {
        match (old_map.get(surface.as_str()), new_map.get(surface.as_str())) {
            // The projection normalizes every surface — get_setting included —
            // to a row array (its I21 wrapper is metadata handled above from
            // the RAW responses).
            (Some(o), Some(n)) => match (o.as_array(), n.as_array()) {
                (Some(old_rows), Some(new_rows)) => {
                    diff_rows(
                        surface,
                        old_rows,
                        new_rows,
                        &mut changes,
                        &mut notes,
                        ruleset,
                    );
                }
                // A shape-defying side (projected verbatim because row
                // extraction failed) is a NOTE: couldn't-parse ≠ config
                // removed, and silently comparing nothing would let the
                // drift hash move while the diff said 0 (the same-era hash⇒diff
                // implication depends on this arm existing).
                _ => notes.push(format!(
                    "{surface}: response shape defied row extraction on at least one side — \
                     rows not compared (NOT a config change; the raw bodies are in the \
                     snapshots for inspection)"
                )),
            },
            (Some(_), None) => notes.push(format!(
                "{surface}: absent from the target snapshot (endpoint not fetched or failed — \
                 see its reachability matrix; NOT a config deletion)"
            )),
            (None, Some(_)) => notes.push(format!(
                "{surface}: absent from the baseline snapshot (endpoint not fetched or failed — \
                 see its reachability matrix; NOT a config addition)"
            )),
            (None, None) => unreachable!("surface came from one of the two maps"),
        }
    }
    (changes, notes)
}

/// Row-identity key for a surface.
///
/// The RULESET's `row_key` is tried first, then the vendor's common spellings
/// as a fallback. A user-declared surface keyed on, say, `serial` must
/// join on that key; falling back first would render every field edit as
/// `(object removed)` + `(object added)` on an `(identity-less row)`.
fn row_identity(row: &Value, declared_key: Option<&str>) -> Option<String> {
    let candidates = declared_key
        .into_iter()
        .chain(["_id", "mac", "key", "name"]);
    for key in candidates {
        if let Some(v) = row.get(key).and_then(Value::as_str) {
            return Some(v.to_string());
        }
    }
    None
}

fn display_identity(row: &Value) -> String {
    for key in ["name", "ssid", "key", "mac", "_id"] {
        if let Some(v) = row.get(key).and_then(Value::as_str) {
            return v.to_string();
        }
    }
    "(identity-less row)".to_string()
}

fn diff_rows(
    surface: &str,
    old: &[Value],
    new: &[Value],
    changes: &mut Vec<ChangeEvent>,
    notes: &mut Vec<String>,
    ruleset: &Ruleset,
) {
    use std::collections::BTreeMap;
    // I24: match anonymous rows by the same canonical content as the drift
    // hash. Keep that fallback separate from real IDs and out of reports.
    let declared_key = ruleset.surface(surface).map(|r| r.row_key.as_str());
    let key_of = |row: &Value| match row_identity(row, declared_key) {
        Some(id) => (Some(id), None),
        None => (None, Some(crate::log::drift_hash(row))),
    };
    let old_by: BTreeMap<_, _> = old.iter().map(|r| (key_of(r), r)).collect();
    let new_by: BTreeMap<_, _> = new.iter().map(|r| (key_of(r), r)).collect();
    // Duplicate identities collapse last-wins in a map; the corpus never
    // exhibits duplicates, but silent row loss would be a 3a violation, so
    // the collapse is at least SAID when it happens.
    if old_by.len() != old.len() || new_by.len() != new.len() {
        notes.push(format!(
            "{surface}: duplicate row identities present — only the last of each duplicate \
             was compared ({}→{} baseline, {}→{} target rows)",
            old.len(),
            old_by.len(),
            new.len(),
            new_by.len()
        ));
    }

    for (key @ (id, _), old_row) in &old_by {
        match (new_by.get(key), id) {
            (Some(new_row), Some(id)) => {
                let entity = display_identity(old_row);
                diff_object(surface, &entity, id, "", old_row, new_row, changes, ruleset);
            }
            (Some(_), None) => {} // identical anonymous content
            (None, _) => changes.push(ChangeEvent {
                surface: surface.to_string(),
                entity: Some(display_identity(old_row)),
                entity_key: id.clone(),
                path: "(object removed)".to_string(),
                from: Some(Value::String(display_identity(old_row))),
                to: None,
            }),
        }
    }
    for (key @ (id, _), new_row) in &new_by {
        if !old_by.contains_key(key) {
            // Whole-row contents are deliberately NOT emitted: a new wlan row
            // carries its passphrase, and an add-event exists to say THAT it
            // appeared, not to echo it.
            changes.push(ChangeEvent {
                surface: surface.to_string(),
                entity: Some(display_identity(new_row)),
                entity_key: id.clone(),
                path: "(object added)".to_string(),
                from: None,
                to: Some(Value::String(display_identity(new_row))),
            });
        }
    }
}
/// Every `(surface, path)` an operator could truthfully claim, derived from the
/// projection by the SAME walk `diff_object` uses.
///
/// This exists because `covers()` is exact string equality: a claim naming
/// `radio_table[wifi0].chan` is accepted by any schema, matches nothing forever,
/// and silently never attributes. A claim that cannot fail is worse than no
/// claim, because it reads as one (rule 2a).
///
/// IT LIVES HERE, BESIDE `diff_object`, AND NOT IN `attribute`, because the two
/// must agree character for character and a second spelling of a path is this
/// project's most-repeated bug. `paths_agree_with_diff` pins the agreement by
/// running a real diff and asserting every path it emits is claimable.
pub fn claimable_paths(
    responses: &Map<String, Value>,
    ruleset: &Ruleset,
) -> std::collections::BTreeSet<(String, String)> {
    claimable_addresses(responses, ruleset)
        .into_iter()
        .map(|(surface, _, _, path)| (surface, path))
        .collect()
}

/// Every claimable address on a row we can match across snapshots.
///
/// `claimable_paths` derives from this rather than the reverse, so there is one
/// leaf walker. `history` needs the entity to answer "is this address watched?":
/// without it, a filter naming a real, stable address would be refused as
/// matching nothing watched.
///
/// Note this cannot be obtained by diffing against an empty baseline: `diff`
/// collapses a wholly-new row into one `(object added)` change, which is right
/// for `diff` and useless for enumeration.
pub fn claimable_addresses(
    responses: &Map<String, Value>,
    ruleset: &Ruleset,
) -> Vec<(String, Option<String>, Option<String>, String)> {
    let projection = crate::log::config_projection(responses, ruleset);
    claimable_addresses_from_projection(&projection, ruleset)
}

/// Claimable addresses from an already-computed config projection.
pub fn claimable_addresses_from_projection(
    projection: &Value,
    ruleset: &Ruleset,
) -> Vec<(String, Option<String>, Option<String>, String)> {
    let mut out = Vec::new();
    let Some(surfaces) = projection.as_object() else {
        return out;
    };
    for (surface, body) in surfaces {
        let Some(rows) = body.as_array() else {
            continue;
        };
        let declared = ruleset.classify.get(surface).map(|r| r.row_key.as_str());
        for row in rows {
            // An edit to an anonymous row produces only removal and addition.
            // No leaf can match a claim or establish stability (I28).
            let key = row_identity(row, declared);
            if key.is_none() {
                continue;
            }
            let mut leaves = std::collections::BTreeSet::new();
            walk_paths(surface, "", row, &mut leaves);
            let entity = Some(display_identity(row));
            for (_, path) in leaves {
                out.push((surface.clone(), entity.clone(), key.clone(), path));
            }
        }
    }
    out
}

/// Mirrors `diff_object`'s path construction exactly: `.` between object keys,
/// `[stable_id]` for array rows keyed by `nested_row_key`.
fn walk_paths(
    surface: &str,
    prefix: &str,
    v: &Value,
    out: &mut std::collections::BTreeSet<(String, String)>,
) {
    match v {
        Value::Object(o) => {
            for (key, vv) in o {
                let path = if prefix.is_empty() {
                    key.to_string()
                } else {
                    format!("{prefix}.{key}")
                };
                out.insert((surface.to_string(), path.clone()));
                walk_paths(surface, &path, vv, out);
            }
        }
        Value::Array(rows) if crate::log::rows_have_unique_identity(rows) => {
            for row in rows {
                if let Some(id) = crate::log::nested_row_key(row) {
                    let path = format!("{prefix}[{id}]");
                    out.insert((surface.to_string(), path.clone()));
                    walk_paths(surface, &path, row, out);
                }
            }
        }
        _ => {}
    }
}

/// Recursive field diff with vendor path spelling. Arrays of objects keyed by
/// `name` (the vendor's own index spelling: `radio_table[wifi0].channel`);
/// arrays without stable identity compare as one value — a whole-array event
/// beats invented element identities.
#[allow(clippy::too_many_arguments)] // a recursive walk with vantage: surface,
// entity, stable key, path prefix, both sides, sink, ruleset. Bundling them into
// a context struct would be one more type for the deletion test to reject.
fn diff_object(
    surface: &str,
    entity: &str,
    entity_key: &str,
    prefix: &str,
    old: &Value,
    new: &Value,
    changes: &mut Vec<ChangeEvent>,
    ruleset: &Ruleset,
) {
    match (old, new) {
        (Value::Object(o), Value::Object(n)) => {
            let mut keys: Vec<&String> = o.keys().chain(n.keys()).collect();
            keys.sort();
            keys.dedup();
            for key in keys {
                let path = if prefix.is_empty() {
                    key.to_string()
                } else {
                    format!("{prefix}.{key}")
                };
                match (o.get(key.as_str()), n.get(key.as_str())) {
                    (Some(ov), Some(nv)) => {
                        diff_object(surface, entity, entity_key, &path, ov, nv, changes, ruleset)
                    }
                    (Some(ov), None) => push_change(
                        surface,
                        entity,
                        entity_key,
                        &path,
                        Some(ov.clone()),
                        None,
                        changes,
                        ruleset,
                    ),
                    (None, Some(nv)) => push_change(
                        surface,
                        entity,
                        entity_key,
                        &path,
                        None,
                        Some(nv.clone()),
                        changes,
                        ruleset,
                    ),
                    (None, None) => unreachable!(),
                }
            }
        }
        (Value::Array(o), Value::Array(n))
            if crate::log::rows_have_unique_identity(o)
                && crate::log::rows_have_unique_identity(n) =>
        {
            use std::collections::BTreeMap;
            // Keyed by STABLE identity, shared with the projection. The first
            // version keyed on `name`, which on `port_table` is the mutable
            // label — so a port rename joined the wrong rows against each other
            // and rendered as 22 spurious field changes instead of one edit.
            let by_id = |rows: &[Value]| -> BTreeMap<String, Value> {
                rows.iter()
                    .filter_map(|r| crate::log::nested_row_key(r).map(|k| (k, r.clone())))
                    .collect()
            };
            let (ob, nb) = (by_id(o), by_id(n));
            let mut ids: Vec<&String> = ob.keys().chain(nb.keys()).collect();
            ids.sort();
            ids.dedup();
            for id in ids {
                let path = format!("{prefix}[{id}]");
                match (ob.get(id.as_str()), nb.get(id.as_str())) {
                    (Some(ov), Some(nv)) => {
                        diff_object(surface, entity, entity_key, &path, ov, nv, changes, ruleset)
                    }
                    (Some(_), None) => push_change(
                        surface,
                        entity,
                        entity_key,
                        &format!("{path} (removed)"),
                        None,
                        None,
                        changes,
                        ruleset,
                    ),
                    (None, Some(_)) => push_change(
                        surface,
                        entity,
                        entity_key,
                        &format!("{path} (added)"),
                        None,
                        None,
                        changes,
                        ruleset,
                    ),
                    (None, None) => unreachable!(),
                }
            }
        }

        (o, n) if o != n => push_change(
            surface,
            entity,
            entity_key,
            prefix,
            Some(o.clone()),
            Some(n.clone()),
            changes,
            ruleset,
        ),
        _ => {}
    }
}

#[allow(clippy::too_many_arguments)]
fn push_change(
    surface: &str,
    entity: &str,
    entity_key: &str,
    path: &str,
    from: Option<Value>,
    to: Option<Value>,
    changes: &mut Vec<ChangeEvent>,
    ruleset: &Ruleset,
) {
    let (from, to) = redact_pair(path, from, to, ruleset);
    changes.push(ChangeEvent {
        surface: surface.to_string(),
        entity: Some(entity.to_string()),
        entity_key: Some(entity_key.to_string()),
        path: path.to_string(),
        from,
        to,
    });
}
