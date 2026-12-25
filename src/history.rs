//! `history` — what a configuration address has done across the whole log.
//!
//! `diff` compares two snapshots, so it is structurally blind to a value that
//! changed and changed back between them. Measured on the live corpus:
//! `port_table[2].speed` went 10 → 1000 → 10 over three hours and appears
//! nowhere in `diff --since 79h`, because the endpoints agree. Without this
//! verb the only way to find it is to sweep `diff --since Nh` over many values
//! of N.
//!
//! # Why every comparison is still `diff`
//!
//! The verb runs [`crate::diff::diff_snapshots`] over adjacent snapshots and, after a
//! surface or stable-key entity lapse, over that carrier's consecutive
//! observations. Wider comparisons are filtered to the returning carrier.
//! Projection, exclusion, redaction, row joins, path spelling, and field-level
//! absence therefore remain `diff`'s rather than a second value walker to keep
//! in sync.
//!
//! - **Observation gaps widen; they never fill.** Unequal values around a lapse
//!   emit one gap-qualified bracket. Equal values emit no transition but cannot
//!   support uninterrupted-stability wording. A field absent beneath an
//!   observed carrier remains an observed `None`.
//! - **Surface-return asymmetry is explicit.** A row first seen when its surface
//!   returns establishes a separately reported baseline, not stability. A row
//!   observed before that lapse and absent on return is an observed removal.
//! - **One address grammar.** `surface[entity].path` with `entity_key` for
//!   disambiguation is exactly `diff`'s spelling.
//! - **Controller version is context.** Ordered header-observation runs retain
//!   explicit absence but never attach an upgrade story to a transition.
//! - **A bracket has strict limits.** It establishes the two endpoint values
//!   and nothing about timing, count, order, or non-occurrence inside.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};

use serde_json::Value;

use crate::diff::{
    ChangeEvent, claimable_addresses_from_projection, diff_projections,
    projection_meta_moved_note_values, projection_meta_of,
};
use crate::log::{Snapshot, config_projection};
use crate::ruleset::Ruleset;

/// Machine-readable `history --json` contract version.
///
/// Schema 3 adds ordered controller-version header observation runs.
/// Schema 2 added gap-qualified transitions and per-address observation coverage.
pub const HISTORY_SCHEMA: u32 = 3;

type WatchedAddress = (String, Option<String>, Option<String>, String);
type AddressKey = (String, Option<String>, String);
type CarrierKey = (String, String);

/// One observed change of one address, bracketed by the two snapshots that
/// caught it.
///
/// There is deliberately no "changed at" field. The change happened somewhere
/// inside `after_ms .. before_ms` and a single instant is not available at any
/// price; a lone timestamp on a line gets quoted as the moment of change
/// regardless of the prose around it.
#[derive(Debug, Clone, serde::Serialize)]
pub struct Transition {
    pub surface: String,
    pub entity: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub entity_key: Option<String>,
    pub path: String,
    pub from: Option<Value>,
    pub to: Option<Value>,
    /// Last snapshot observed holding `from`.
    pub after_ms: u64,
    /// First snapshot observed holding `to`. The change is somewhere between.
    pub before_ms: u64,
    /// Consecutive snapshots that held `from` before this change.
    pub held_samples: usize,
    /// Wall-clock span those samples covered. Reported beside the count because
    /// a count is not a duration when the cadence is irregular — one measured
    /// log has intervals from under a minute to 703 minutes.
    pub held_span_ms: u64,
    /// Snapshot instants strictly inside this bracket where the exact address
    /// was not comparable because its surface or stable entity was absent.
    /// Zero means the two observations came from adjacent snapshots; it never
    /// means continuous observation between them.
    pub intervening_unobserved_snapshots: usize,
}

/// Observation coverage for an address with no recorded value difference.
///
/// Two or more observations can support conditional stability; one is only a
/// baseline. The record carries the denominator so the two can be told
/// apart, and counts only snapshots that actually carried the address.
#[derive(Debug, Clone, serde::Serialize)]
pub struct AddressCoverage {
    pub address: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub entity_key: Option<String>,
    pub observed_snapshots: usize,
    pub first_observed_ms: u64,
    pub last_observed_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub longest_observation_interval_ms: Option<u64>,
}

/// One maximal run of consecutive snapshots recording the same controller
/// version header. This is observation context, not a validity interval:
/// timestamps locate snapshot endpoints and say nothing about continuity.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct ControllerVersionObservationRun {
    /// The header's exact opaque value. `None` is an observed absence, never an
    /// unchanged value, and therefore serializes explicitly as `null`.
    pub recorded_version: Option<String>,
    pub snapshot_count: usize,
    pub first_snapshot_ms: u64,
    pub last_snapshot_ms: u64,
}

/// Every transition for one address, plus what it settled on.
#[derive(Debug, Clone, serde::Serialize)]
pub struct AddressHistory {
    pub address: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub entity_key: Option<String>,
    pub transitions: Vec<Transition>,
    /// Newest recorded value. NOT the current value: nothing here reads the
    /// network, and the newest snapshot has an age the caller must state.
    pub last_recorded: Option<Value>,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct History {
    pub snapshots: usize,
    pub first_ms: Option<u64>,
    pub last_ms: Option<u64>,
    /// Median interval between snapshots — what the reader must divide a
    /// sample count by to get a duration.
    pub median_interval_ms: Option<u64>,
    /// The resolution limit. A value that changed and changed back inside an
    /// interval left no observation, so the longest one bounds what this verb
    /// can see at all.
    pub longest_interval_ms: Option<u64>,
    /// Ordered runs over this exact readable, clocked corpus. Adjacent runs
    /// expose only differing header observations; they neither locate an
    /// upgrade nor attribute a configuration transition.
    pub controller_version_observation_runs: Vec<ControllerVersionObservationRun>,
    /// Addresses that differed between comparable observations, most-stable
    /// first so a monotonic counter sinks and identifies itself by its own
    /// transition count rather than by a hand-maintained list of counter
    /// fields.
    pub addresses: Vec<AddressHistory>,
    /// Addresses with at least two comparable observations that never differed.
    /// Their own coverage travels with them: equal values around a lapse are
    /// not permission to say "across all snapshots". Trailing unobserved
    /// coverage does not erase an address that the log demonstrably carried.
    #[serde(skip_serializing)]
    pub stable: Vec<AddressCoverage>,
    /// Addresses with exactly one observation. They remain filterable, but are
    /// baselines rather than evidence of stability because no comparison exists.
    #[serde(skip_serializing)]
    pub baselines: Vec<AddressCoverage>,
    /// Surface-level notes from the underlying diffs, deduplicated. Carries the
    /// "endpoint not fetched" explanations that keep collector drift from
    /// reading as network change.
    pub notes: Vec<String>,
}

/// Render the one address grammar shared by stored, human, and JSON output.
pub fn format_address(surface: &str, entity: Option<&str>, path: &str) -> String {
    match entity {
        Some(entity) => format!("{surface}[{entity}].{path}"),
        None => format!("{surface}.{path}"),
    }
}

/// Render a diff event as the address accepted by `history` filters.
pub fn address_of(change: &ChangeEvent) -> String {
    format_address(&change.surface, change.entity.as_deref(), &change.path)
}

/// Identity for grouping: surface, STABLE key, path. Never the display name.
///
/// Two reasons, both Measured. Two devices shared one name, so a display name merges two
/// physical APs. And a display name can be the thing that CHANGED — a switch
/// was renamed and renamed back in 72 seconds, and
/// keying on the name split that one address into two half-histories, hiding
/// the round trip this verb exists to find.
fn group_key(c: &ChangeEvent) -> AddressKey {
    (c.surface.clone(), c.entity_key.clone(), c.path.clone())
}

/// Every address a pre-computed config projection carries, as
/// `(surface, entity, entity_key, path)`.
///
/// Enumerated by `diff`'s canonical claimable-address walker. Diffing against
/// an empty snapshot cannot do this: a whole row collapses to one object-add
/// event instead of exposing its leaves. A second path walker would fork the
/// spelling contract this function exists to share.
fn watched_addresses(projection: &Value, ruleset: &Ruleset) -> Vec<WatchedAddress> {
    claimable_addresses_from_projection(projection, ruleset)
}

/// Stable row carriers present in one snapshot. Identity-less rows cannot be
/// compared across an absence without guessing which row returned.
fn carrier_keys(addresses: &[WatchedAddress]) -> BTreeSet<CarrierKey> {
    addresses
        .iter()
        .filter_map(|(surface, _, entity_key, _)| {
            entity_key
                .as_ref()
                .map(|key| (surface.clone(), key.clone()))
        })
        .collect()
}

/// Config surfaces actually fetched in one snapshot, including a successful
/// empty response with no row from which `watched_addresses` could infer it.
/// Derived directly from the pre-computed projection, whose keyset is the exact
/// set of classified surfaces present in `snapshot.responses`.
fn surface_keys(projection: &Value) -> BTreeSet<String> {
    projection
        .as_object()
        .map(|surfaces| surfaces.keys().cloned().collect())
        .unwrap_or_default()
}

/// Record one carrier/surface observation into `(count, first, last,
/// longest_interval)` coverage state.
fn observe_coverage_entry(entry: &mut (usize, u64, u64, u64), at_ms: u64) {
    if entry.0 == 0 {
        *entry = (1, at_ms, at_ms, 0);
    } else {
        entry.3 = entry.3.max(at_ms.saturating_sub(entry.2));
        entry.2 = at_ms;
        entry.0 += 1;
    }
}

/// Compact projected snapshot produced on parallel worker threads so raw
/// `Snapshot` responses can be dropped immediately before entering
/// [`HistoryAccumulator`].
pub struct ProjectedSnapshot {
    at_ms: u64,
    controller_version: Option<String>,
    projection: Arc<Value>,
    get_setting_meta: Option<Arc<Value>>,
}

/// Project one clocked snapshot for [`HistoryAccumulator`].
pub fn project_snapshot(at_ms: u64, snapshot: &Snapshot, ruleset: &Ruleset) -> ProjectedSnapshot {
    ProjectedSnapshot {
        at_ms,
        controller_version: snapshot.controller.version.clone(),
        projection: Arc::new(config_projection(&snapshot.responses, ruleset)),
        get_setting_meta: projection_meta_of(&snapshot.responses).map(Arc::new),
    }
}

struct RetainedSnap {
    index: usize,
    at_ms: u64,
    projection: Arc<Value>,
    get_setting_meta: Option<Arc<Value>>,
}

struct PrevSnap {
    index: usize,
    at_ms: u64,
    projection: Arc<Value>,
    get_setting_meta: Option<Arc<Value>>,
    surfaces: BTreeSet<String>,
    carriers: BTreeSet<CarrierKey>,
    self_notes_emitted: bool,
}

/// Streaming single-pass configuration transition accumulator.
///
/// Retains `Arc<Value>` projections ONLY for the immediately preceding snapshot
/// and the snapshots currently referenced by `last_surface_seen` /
/// `last_carrier_seen` (O(1) projections in log length even when every snapshot's
/// `drift_hash` is distinct). Retrospective `held_samples` and `stable`/`baselines`
/// coverage are derived exactly from per-carrier runs plus the small set of
/// addresses that have transitioned at least once.
pub struct HistoryAccumulator<'r> {
    ruleset: &'r Ruleset,
    snapshots: usize,
    first_ms: Option<u64>,
    last_ms: Option<u64>,
    intervals: Vec<u64>,
    version_runs: Vec<ControllerVersionObservationRun>,
    grouped: BTreeMap<AddressKey, Vec<Transition>>,
    notes: Vec<String>,
    labels: BTreeMap<AddressKey, String>,
    carrier_coverage: BTreeMap<CarrierKey, (usize, u64, u64, u64)>,
    carrier_runs: BTreeMap<CarrierKey, (usize, u64, usize)>,
    changed_key_runs: HashMap<AddressKey, (usize, u64, usize)>,
    changed_keys_by_carrier: HashMap<CarrierKey, Vec<AddressKey>>,
    last_carrier_seen: BTreeMap<CarrierKey, Arc<RetainedSnap>>,
    last_surface_seen: BTreeMap<String, Arc<RetainedSnap>>,
    prev: Option<PrevSnap>,
}

impl<'r> HistoryAccumulator<'r> {
    pub fn new(ruleset: &'r Ruleset) -> Self {
        HistoryAccumulator {
            ruleset,
            snapshots: 0,
            first_ms: None,
            last_ms: None,
            intervals: Vec::new(),
            version_runs: Vec::new(),
            grouped: BTreeMap::new(),
            notes: Vec::new(),
            labels: BTreeMap::new(),
            carrier_coverage: BTreeMap::new(),
            carrier_runs: BTreeMap::new(),
            changed_key_runs: HashMap::new(),
            changed_keys_by_carrier: HashMap::new(),
            last_carrier_seen: BTreeMap::new(),
            last_surface_seen: BTreeMap::new(),
            prev: None,
        }
    }

    pub fn snapshots(&self) -> usize {
        self.snapshots
    }

    fn push_version_run(&mut self, at_ms: u64, version: Option<String>) {
        if let Some(last) = self.version_runs.last_mut()
            && last.recorded_version.as_deref() == version.as_deref()
        {
            last.snapshot_count += 1;
            last.last_snapshot_ms = at_ms;
            return;
        }
        self.version_runs.push(ControllerVersionObservationRun {
            recorded_version: version,
            snapshot_count: 1,
            first_snapshot_ms: at_ms,
            last_snapshot_ms: at_ms,
        });
    }

    fn push_note(&mut self, note: String) {
        if !self.notes.contains(&note) {
            self.notes.push(note);
        }
    }

    fn flush_prev_to_last_seen(&mut self) {
        let Some(prev) = self.prev.as_ref() else {
            return;
        };
        let retained = Arc::new(RetainedSnap {
            index: prev.index,
            at_ms: prev.at_ms,
            projection: Arc::clone(&prev.projection),
            get_setting_meta: prev.get_setting_meta.clone(),
        });
        for carrier in &prev.carriers {
            self.last_carrier_seen
                .insert(carrier.clone(), Arc::clone(&retained));
        }
        for surface in &prev.surfaces {
            self.last_surface_seen
                .insert(surface.clone(), Arc::clone(&retained));
        }
    }

    fn lookup_run(
        &self,
        key: &AddressKey,
        expected_index: usize,
        fallback_ms: u64,
    ) -> (u64, usize) {
        if !self.labels.contains_key(key) {
            return (fallback_ms, 1);
        }
        let run = self.changed_key_runs.get(key).copied().or_else(|| {
            let entity_key = key.1.as_ref()?;
            self.carrier_runs
                .get(&(key.0.clone(), entity_key.clone()))
                .copied()
        });
        run.filter(|(index, _, _)| *index == expected_index)
            .map(|(_, start_ms, samples)| (start_ms, samples))
            .unwrap_or((fallback_ms, 1))
    }

    /// Feed one chronologically ordered projected snapshot.
    pub fn push(&mut self, snap: ProjectedSnapshot) {
        let current_index = self.snapshots;
        let b_ms = snap.at_ms;
        self.snapshots += 1;
        if self.first_ms.is_none() {
            self.first_ms = Some(b_ms);
        }
        if let Some(prev_ms) = self.last_ms {
            self.intervals.push(b_ms.saturating_sub(prev_ms));
        }
        self.last_ms = Some(b_ms);
        self.push_version_run(b_ms, snap.controller_version);

        // First snapshot: seed labels, coverage, carrier runs, and prev.
        let Some(prev) = self.prev.as_mut() else {
            let watched = watched_addresses(&snap.projection, self.ruleset);
            let surfaces = surface_keys(&snap.projection);
            let carriers = carrier_keys(&watched);
            for (surface, entity, entity_key, path) in watched {
                self.labels.insert(
                    (surface.clone(), entity_key, path.clone()),
                    format_address(&surface, entity.as_deref(), &path),
                );
            }
            for carrier in &carriers {
                observe_coverage_entry(
                    self.carrier_coverage.entry(carrier.clone()).or_default(),
                    b_ms,
                );
                self.carrier_runs
                    .insert(carrier.clone(), (current_index, b_ms, 1));
            }
            self.prev = Some(PrevSnap {
                index: current_index,
                at_ms: b_ms,
                projection: snap.projection,
                get_setting_meta: snap.get_setting_meta,
                surfaces,
                carriers,
                self_notes_emitted: false,
            });
            return;
        };

        // Identical projection run: `changes` and `returning` are provably
        // empty (`surfaces` and `carriers` matched at `pair_index`). Still
        // check `get_setting.uniscope_projection` metadata and emit any
        // self-diff surface notes once per run.
        if *prev.projection == *snap.projection {
            let meta_note = projection_meta_moved_note_values(
                prev.get_setting_meta.as_deref(),
                snap.get_setting_meta.as_deref(),
            );
            let self_notes = if !prev.self_notes_emitted {
                let (self_changes, snotes) =
                    diff_projections(&prev.projection, &prev.projection, self.ruleset);
                debug_assert!(self_changes.is_empty());
                prev.self_notes_emitted = true;
                snotes
            } else {
                Vec::new()
            };

            prev.index = current_index;
            prev.at_ms = b_ms;
            prev.get_setting_meta = snap.get_setting_meta;

            // Advance active carrier coverage, carrier runs, and previously
            // changed keys on those carriers.
            for carrier in &prev.carriers {
                observe_coverage_entry(
                    self.carrier_coverage.entry(carrier.clone()).or_default(),
                    b_ms,
                );
                let (idx, _, samples) = self
                    .carrier_runs
                    .get_mut(carrier)
                    .expect("carrier in identical run was active at pair_index");
                *idx = current_index;
                *samples += 1;
                if let Some(keys) = self.changed_keys_by_carrier.get(carrier) {
                    for key in keys {
                        let (kidx, _, ksamples) = self
                            .changed_key_runs
                            .get_mut(key)
                            .expect("changed key run exists");
                        *kidx = current_index;
                        *ksamples += 1;
                    }
                }
            }
            if let Some(note) = meta_note {
                self.push_note(note);
            }
            for note in self_notes {
                self.push_note(note);
            }
            return;
        }

        // Distinct projection: flush the ended previous run into
        // `last_carrier_seen` / `last_surface_seen` before computing lapses.
        self.flush_prev_to_last_seen();

        let watched_next = watched_addresses(&snap.projection, self.ruleset);
        let surfaces_next = surface_keys(&snap.projection);
        let carriers_next = carrier_keys(&watched_next);
        // Insert new watched addresses into `labels` BEFORE diffing so a path
        // appearing for the first time (`None, None, value`) resolves its
        // retrospective carrier run identically to the two-pass vocabulary.
        for (surface, entity, entity_key, path) in watched_next {
            self.labels.insert(
                (surface.clone(), entity_key, path.clone()),
                format_address(&surface, entity.as_deref(), &path),
            );
        }

        // Surface/carrier lapse bridging.
        type ReturningGroup = (Arc<RetainedSnap>, BTreeSet<String>, BTreeSet<CarrierKey>);
        let mut returning: BTreeMap<usize, ReturningGroup> = BTreeMap::new();
        for surface in &surfaces_next {
            if let Some(prev_ret) = self.last_surface_seen.get(surface)
                && prev_ret.index + 1 < current_index
            {
                returning
                    .entry(prev_ret.index)
                    .or_insert_with(|| (Arc::clone(prev_ret), BTreeSet::new(), BTreeSet::new()))
                    .1
                    .insert(surface.clone());
            }
        }
        for carrier in &carriers_next {
            if let Some(prev_ret) = self.last_carrier_seen.get(carrier)
                && prev_ret.index + 1 < current_index
            {
                returning
                    .entry(prev_ret.index)
                    .or_insert_with(|| (Arc::clone(prev_ret), BTreeSet::new(), BTreeSet::new()))
                    .2
                    .insert(carrier.clone());
            }
        }
        for (previous_index, (prev_ret, surfaces, carriers)) in returning {
            let mut bridge_notes = Vec::new();
            if let Some(note) = projection_meta_moved_note_values(
                prev_ret.get_setting_meta.as_deref(),
                snap.get_setting_meta.as_deref(),
            ) {
                bridge_notes.push(note);
            }
            let (bridged, surf_notes) =
                diff_projections(&prev_ret.projection, &snap.projection, self.ruleset);
            bridge_notes.extend(surf_notes);

            for note in bridge_notes {
                let relevant = surfaces
                    .iter()
                    .any(|surface| note.starts_with(&format!("{surface}:")))
                    || carriers
                        .iter()
                        .any(|(surface, _)| note.starts_with(&format!("{surface}:")));
                if relevant {
                    self.push_note(note);
                }
            }
            for change in bridged {
                let by_surface =
                    surfaces.contains(&change.surface) && change.path != "(object added)";
                let by_carrier = change.entity_key.as_ref().is_some_and(|entity_key| {
                    carriers.contains(&(change.surface.clone(), entity_key.clone()))
                });
                if !by_surface && !by_carrier {
                    continue;
                }
                let key = group_key(&change);
                let (held_start_ms, held_samples) =
                    self.lookup_run(&key, previous_index, prev_ret.at_ms);
                record_transition(
                    &mut self.grouped,
                    &change,
                    prev_ret.at_ms,
                    b_ms,
                    held_start_ms,
                    held_samples,
                    current_index - previous_index - 1,
                );
            }
        }

        // Adjacent diff: prev -> snap.
        let prev_snap = self.prev.as_ref().expect("prev exists");
        let pair_index = prev_snap.index;
        let a_ms = prev_snap.at_ms;
        let meta_note = projection_meta_moved_note_values(
            prev_snap.get_setting_meta.as_deref(),
            snap.get_setting_meta.as_deref(),
        );
        let (changes, pair_notes) =
            diff_projections(&prev_snap.projection, &snap.projection, self.ruleset);
        if let Some(note) = meta_note {
            self.push_note(note);
        }
        for note in pair_notes {
            self.push_note(note);
        }

        let mut changed_now_keys: BTreeSet<AddressKey> = BTreeSet::new();
        for change in changes {
            let key = group_key(&change);
            let (started_ms, samples) = self.lookup_run(&key, pair_index, a_ms);
            record_transition(
                &mut self.grouped,
                &change,
                a_ms,
                b_ms,
                started_ms,
                samples,
                0,
            );
            if self.labels.contains_key(&key) {
                changed_now_keys.insert(key);
            }
        }

        // Update carrier coverage, carrier runs, and per-changed-key runs.
        for carrier in &carriers_next {
            observe_coverage_entry(
                self.carrier_coverage.entry(carrier.clone()).or_default(),
                b_ms,
            );
            let carrier_continues = self
                .carrier_runs
                .get(carrier)
                .is_some_and(|(idx, _, _)| idx + 1 == current_index);
            if carrier_continues {
                let (idx, _, samples) = self
                    .carrier_runs
                    .get_mut(carrier)
                    .expect("carrier run exists");
                *idx = current_index;
                *samples += 1;
            } else {
                self.carrier_runs
                    .insert(carrier.clone(), (current_index, b_ms, 1));
            }
            if let Some(keys) = self.changed_keys_by_carrier.get(carrier) {
                for key in keys {
                    if changed_now_keys.contains(key) {
                        continue;
                    }
                    let key_continues = self
                        .changed_key_runs
                        .get(key)
                        .is_some_and(|(idx, _, _)| idx + 1 == current_index);
                    if key_continues {
                        let (idx, _, samples) = self
                            .changed_key_runs
                            .get_mut(key)
                            .expect("changed key run exists");
                        *idx = current_index;
                        *samples += 1;
                    } else {
                        self.changed_key_runs
                            .insert(key.clone(), (current_index, b_ms, 1));
                    }
                }
            }
        }
        // Reset/register runs for keys that transitioned at `current_index`
        // (only if their carrier is present at `current_index`).
        for key in changed_now_keys {
            let Some(entity_key) = key.1.as_ref() else {
                continue;
            };
            let carrier = (key.0.clone(), entity_key.clone());
            if !carriers_next.contains(&carrier) {
                continue;
            }
            if !self.changed_key_runs.contains_key(&key) {
                self.changed_keys_by_carrier
                    .entry(carrier)
                    .or_default()
                    .push(key.clone());
            }
            self.changed_key_runs.insert(key, (current_index, b_ms, 1));
        }

        self.prev = Some(PrevSnap {
            index: current_index,
            at_ms: b_ms,
            projection: snap.projection,
            get_setting_meta: snap.get_setting_meta,
            surfaces: surfaces_next,
            carriers: carriers_next,
            self_notes_emitted: false,
        });
    }

    pub fn finish(mut self) -> History {
        let longest = self.intervals.iter().copied().max();
        let median = crate::quiet::median_u64(&mut self.intervals);

        let mut addresses = Vec::with_capacity(self.grouped.len());
        for ((_, entity_key, _), transitions) in self.grouped {
            if entity_key.is_some() {
                addresses.push(address_history(transitions));
            } else {
                // Anonymous additions/removals have no shared identity. Combining
                // them would label all of them with the last row's display name.
                for transition in transitions {
                    addresses.push(address_history(vec![transition]));
                }
            }
        }
        addresses.sort_by(|a, b| {
            a.transitions
                .len()
                .cmp(&b.transitions.len())
                .then_with(|| a.address.cmp(&b.address))
        });

        let moved_keys: BTreeSet<AddressKey> = addresses
            .iter()
            .flat_map(|a| a.transitions.iter())
            .map(|t| (t.surface.clone(), t.entity_key.clone(), t.path.clone()))
            .collect();

        let mut unchanged: Vec<AddressCoverage> = self
            .labels
            .into_iter()
            .filter(|(key, _)| !moved_keys.contains(key))
            .filter_map(|(key, address)| {
                let entity_key = key.1.as_ref()?;
                let &(observed_snapshots, first_observed_ms, last_observed_ms, longest_interval) =
                    self.carrier_coverage
                        .get(&(key.0.clone(), entity_key.clone()))?;
                (observed_snapshots > 0).then(|| AddressCoverage {
                    address,
                    entity_key: key.1,
                    observed_snapshots,
                    first_observed_ms,
                    last_observed_ms,
                    longest_observation_interval_ms: (observed_snapshots > 1)
                        .then_some(longest_interval),
                })
            })
            .collect();
        unchanged.sort_by(|a, b| a.address.cmp(&b.address));
        let (stable, baselines) = unchanged
            .into_iter()
            .partition(|address| address.observed_snapshots > 1);

        History {
            stable,
            baselines,
            snapshots: self.snapshots,
            first_ms: self.first_ms,
            last_ms: self.last_ms,
            median_interval_ms: median,
            longest_interval_ms: longest,
            controller_version_observation_runs: self.version_runs,
            addresses,
            notes: self.notes,
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn record_transition(
    grouped: &mut BTreeMap<AddressKey, Vec<Transition>>,
    change: &ChangeEvent,
    after_ms: u64,
    before_ms: u64,
    held_start_ms: u64,
    held_samples: usize,
    intervening_unobserved_snapshots: usize,
) {
    grouped
        .entry(group_key(change))
        .or_default()
        .push(Transition {
            surface: change.surface.clone(),
            entity: change.entity.clone(),
            entity_key: change.entity_key.clone(),
            path: change.path.clone(),
            from: change.from.clone(),
            to: change.to.clone(),
            after_ms,
            before_ms,
            held_samples,
            held_span_ms: after_ms.saturating_sub(held_start_ms),
            intervening_unobserved_snapshots,
        });
}

fn address_history(transitions: Vec<Transition>) -> AddressHistory {
    let last = transitions.last().expect("group is non-empty");
    AddressHistory {
        address: format_address(&last.surface, last.entity.as_deref(), &last.path),
        entity_key: last.entity_key.clone(),
        last_recorded: last.to.clone(),
        transitions,
    }
}

/// Compute `ProjectedSnapshot` across `snapshots` in parallel using bounded
/// scoped worker threads while preserving exact input order.
fn project_all_parallel(
    snapshots: &[(u64, Snapshot)],
    ruleset: &Ruleset,
) -> Vec<ProjectedSnapshot> {
    const MAX_PROJ_WORKERS: usize = 8;
    let total = snapshots.len();
    if total <= 1 {
        return snapshots
            .iter()
            .map(|(at_ms, s)| project_snapshot(*at_ms, s, ruleset))
            .collect();
    }
    let workers = std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(1)
        .min(MAX_PROJ_WORKERS)
        .min(total);
    let next_idx = AtomicUsize::new(0);
    let mut slots: Vec<Option<ProjectedSnapshot>> = (0..total).map(|_| None).collect();

    std::thread::scope(|scope| {
        let handles: Vec<_> = (0..workers)
            .map(|_| {
                scope.spawn(|| {
                    let mut local = Vec::new();
                    loop {
                        let i = next_idx.fetch_add(1, AtomicOrdering::Relaxed);
                        let Some((at_ms, snap)) = snapshots.get(i) else {
                            break;
                        };
                        local.push((i, project_snapshot(*at_ms, snap, ruleset)));
                    }
                    local
                })
            })
            .collect();

        for handle in handles {
            for (i, proj) in handle.join().expect("projection worker panicked") {
                slots[i] = Some(proj);
            }
        }
    });

    slots
        .into_iter()
        .map(|s| s.expect("every projection slot populated"))
        .collect()
}

/// Build the history. `snapshots` must be ordered oldest-first and each paired
/// with its own clock; a snapshot without one cannot be placed on the axis and
/// is the caller's problem to reject.
pub fn build(snapshots: &[(u64, Snapshot)], ruleset: &Ruleset) -> History {
    let mut acc = HistoryAccumulator::new(ruleset);
    for projected in project_all_parallel(snapshots, ruleset) {
        acc.push(projected);
    }
    acc.finish()
}

/// Glob match over a rendered address, `*` only.
///
/// Matched against BOTH the bare address and the `address  (key)` form the
/// output prints, because the round trip is the primary use: an agent copies an
/// address out of `history` and pastes it back. If the key were glued on
/// unconditionally, a pattern ENDING in the address could never match a row
/// that has one, and the tool would refuse the exact string it had just
/// printed.
///
/// Deliberately not a regex: a filter language is a thing to learn, and every
/// address a caller wants is already on their screen.
pub fn matches(pattern: &str, address: &str, entity_key: Option<&str>) -> bool {
    if matches_one(pattern, address) {
        return true;
    }
    match entity_key {
        // Match `<address>  (<key>)` (the exact printed line) AND `<key>  <address>`
        // so callers narrowing duplicate-named devices by MAC + path (for example
        // `"*aa:bb:cc:dd:ee:01*port_table*"` or `"*port_table*aa:bb:cc:dd:ee:01*"`)
        // succeed regardless of which token they write first.
        Some(k) => {
            matches_one(pattern, &format!("{address}  ({k})"))
                || matches_one(pattern, &format!("{k}  {address}"))
        }
        None => false,
    }
}

fn matches_one(pattern: &str, hay: &str) -> bool {
    // An empty pattern is not "match everything" — it is a caller mistake, and
    // silently matching all 2,600 addresses is the least useful reading of it.
    !pattern.is_empty() && crate::ruleset::glob_match(pattern, hay)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stored_entityless_address_uses_the_filter_spelling() {
        let history = address_history(vec![Transition {
            surface: "surface".to_string(),
            entity: None,
            entity_key: None,
            path: "path".to_string(),
            from: Some(Value::from(1)),
            to: Some(Value::from(2)),
            after_ms: 1,
            before_ms: 2,
            held_samples: 1,
            held_span_ms: 0,
            intervening_unobserved_snapshots: 0,
        }]);

        assert_eq!(history.address, "surface.path");
        assert!(matches(&history.address, &history.address, None));
    }

    #[test]
    fn matches_accepts_mac_and_path_globs_in_either_order() {
        let addr = "stat_device[U6 IW].port_table[2].speed";
        let mac_a = Some("02:00:00:e7:9b:e8");
        let mac_b = Some("02:00:00:f4:a2:e9");

        for pat in [
            "*port_table*02:00:00:e7:9b:e8*",
            "*02:00:00:e7:9b:e8*port_table*",
            "02:00:00:e7:9b:e8*port_table*",
            "stat_device[U6 IW].port_table[2].speed  (02:00:00:e7:9b:e8)",
        ] {
            assert!(matches(pat, addr, mac_a), "expected {pat:?} to match mac_a");
            assert!(
                !matches(pat, addr, mac_b),
                "expected {pat:?} NOT to match sibling duplicate-named AP mac_b"
            );
        }
        assert!(!matches("", addr, mac_a), "empty pattern must never match");
    }
}
