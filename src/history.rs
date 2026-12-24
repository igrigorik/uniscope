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
use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};

use serde_json::Value;

use crate::diff::{
    ChangeEvent, claimable_addresses_from_projection, diff_projections,
    diff_snapshots_with_projections, projection_meta_moved_note,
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

/// Exact paths are comparable whenever their carrier was observed, including
/// paths absent from that carrier. The global key set is retrospective on
/// purpose: `None, None, value` contains two observed `None`s even though the
/// path's spelling first appears in the last snapshot.
fn comparable_key_ids(
    all_keys: &[AddressKey],
    carriers: &BTreeSet<CarrierKey>,
    surfaces: &BTreeSet<String>,
) -> Vec<usize> {
    all_keys
        .iter()
        .enumerate()
        .filter_map(|(id, (surface, entity_key, _))| {
            let matches = match entity_key {
                Some(entity_key) => carriers.contains(&(surface.clone(), entity_key.clone())),
                None => surfaces.contains(surface),
            };
            matches.then_some(id)
        })
        .collect()
}

/// Record one address observation by dense key id. Tuple: `(count, first, last,
/// longest_interval)` with `count == 0` meaning never observed.
fn observe_coverage_ids(coverage: &mut [(usize, u64, u64, u64)], key_ids: &[usize], at_ms: u64) {
    for &id in key_ids {
        let entry = &mut coverage[id];
        if entry.0 == 0 {
            *entry = (1, at_ms, at_ms, 0);
        } else {
            entry.3 = entry.3.max(at_ms.saturating_sub(entry.2));
            entry.2 = at_ms;
            entry.0 += 1;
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

fn controller_version_observation_runs(
    snapshots: &[(u64, Snapshot)],
) -> Vec<ControllerVersionObservationRun> {
    let mut runs: Vec<ControllerVersionObservationRun> = Vec::new();
    for (at_ms, snapshot) in snapshots {
        let recorded = snapshot.controller.version.as_deref();
        if let Some(last) = runs.last_mut()
            && last.recorded_version.as_deref() == recorded
        {
            last.snapshot_count += 1;
            last.last_snapshot_ms = *at_ms;
            continue;
        }
        runs.push(ControllerVersionObservationRun {
            recorded_version: recorded.map(str::to_string),
            snapshot_count: 1,
            first_snapshot_ms: *at_ms,
            last_snapshot_ms: *at_ms,
        });
    }
    runs
}

/// Key under which [`reduce_to_projection`] leaves a snapshot's projection id.
const PROJECTION_KEY: &str = "__projection";

/// Config projections held compressed and shared by content. A projection is
/// tens of megabytes parsed and tens of kilobytes compressed, and `build`
/// only ever looks at a few at a time (adjacent pairs, and the occasional
/// earlier one when a carrier returns), so a long history stays small and
/// the one being worked on is decoded on demand.
#[derive(Default)]
pub struct ProjectionInterner {
    by_digest: std::sync::Mutex<std::collections::HashMap<String, std::sync::Arc<Vec<u8>>>>,
}

impl ProjectionInterner {
    pub fn new() -> Self {
        Self::default()
    }

    fn intern(&self, projection: &Value) -> String {
        use sha2::{Digest, Sha256};
        let bytes = serde_json::to_vec(projection).unwrap_or_default();
        let digest: String = Sha256::digest(&bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let mut map = self.by_digest.lock().expect("interner lock");
        if !map.contains_key(&digest) {
            let packed = zstd::encode_all(&bytes[..], 3).unwrap_or_default();
            map.insert(digest.clone(), std::sync::Arc::new(packed));
        }
        digest
    }

    fn get(&self, digest: &str) -> Option<std::sync::Arc<Value>> {
        let packed = self
            .by_digest
            .lock()
            .expect("interner lock")
            .get(digest)
            .cloned()?;
        let bytes = zstd::decode_all(&packed[..]).ok()?;
        serde_json::from_slice(&bytes).ok().map(std::sync::Arc::new)
    }
}

/// Replace a snapshot's raw responses with what [`build_interned`] reads from
/// them: its config projection (computed once, here, and shared through
/// `interner`) and `get_setting`, whose wrapper metadata the diff notes
/// consult. The result of building a history is the same as from the original.
pub fn reduce_to_projection(
    snapshot: &mut Snapshot,
    ruleset: &Ruleset,
    interner: &ProjectionInterner,
) {
    if snapshot.responses.contains_key(PROJECTION_KEY) {
        return; // already reduced
    }
    let digest = interner.intern(&config_projection(&snapshot.responses, ruleset));
    let mut kept = serde_json::Map::new();
    if let Some(settings) = snapshot.responses.remove("get_setting") {
        kept.insert("get_setting".to_string(), settings);
    }
    kept.insert(PROJECTION_KEY.to_string(), Value::String(digest));
    snapshot.responses = kept;
}

/// The config projection of each snapshot, in input order: computed up front,
/// or fetched on demand (and cached for a few at a time) when the snapshots
/// were reduced with a [`ProjectionInterner`].
struct Projections<'a> {
    eager: Vec<std::sync::Arc<Value>>,
    digests: Vec<String>,
    interner: Option<&'a ProjectionInterner>,
    cache: std::cell::RefCell<Vec<(usize, std::sync::Arc<Value>)>>,
}

impl<'a> Projections<'a> {
    fn new(
        snapshots: &[(u64, Snapshot)],
        ruleset: &Ruleset,
        interner: Option<&'a ProjectionInterner>,
    ) -> Self {
        let digests: Vec<String> = snapshots
            .iter()
            .filter_map(|(_, s)| match s.responses.get(PROJECTION_KEY) {
                Some(Value::String(d)) => Some(d.clone()),
                _ => None,
            })
            .collect();
        if let Some(interner) = interner
            && digests.len() == snapshots.len()
        {
            return Projections {
                eager: Vec::new(),
                digests,
                interner: Some(interner),
                cache: Default::default(),
            };
        }
        Projections {
            eager: project_all_parallel(snapshots, ruleset),
            digests: Vec::new(),
            interner: None,
            cache: Default::default(),
        }
    }

    fn len(&self) -> usize {
        if self.interner.is_some() {
            self.digests.len()
        } else {
            self.eager.len()
        }
    }

    fn same(&self, i: usize, j: usize) -> bool {
        match self.interner {
            Some(_) => self.digests[i] == self.digests[j],
            None => {
                std::sync::Arc::ptr_eq(&self.eager[i], &self.eager[j])
                    || *self.eager[i] == *self.eager[j]
            }
        }
    }

    fn get(&self, i: usize) -> std::sync::Arc<Value> {
        let Some(interner) = self.interner else {
            return self.eager[i].clone();
        };
        let mut cache = self.cache.borrow_mut();
        if let Some((_, hit)) = cache.iter().find(|(k, _)| *k == i) {
            return hit.clone();
        }
        let value = interner
            .get(&self.digests[i])
            .unwrap_or_else(|| std::sync::Arc::new(Value::Null));
        cache.push((i, value.clone()));
        if cache.len() > 4 {
            cache.remove(0);
        }
        value
    }
}

/// Compute `config_projection` across `snapshots` in parallel using bounded
/// scoped worker threads while preserving exact input order.
fn project_all_parallel(
    snapshots: &[(u64, Snapshot)],
    ruleset: &Ruleset,
) -> Vec<std::sync::Arc<Value>> {
    const MAX_PROJ_WORKERS: usize = 8;
    let total = snapshots.len();
    if total <= 1 {
        return snapshots
            .iter()
            .map(|(_, s)| std::sync::Arc::new(config_projection(&s.responses, ruleset)))
            .collect();
    }
    let workers = std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(1)
        .min(MAX_PROJ_WORKERS)
        .min(total);
    let next_idx = AtomicUsize::new(0);
    let mut slots: Vec<Option<std::sync::Arc<Value>>> = (0..total).map(|_| None).collect();

    std::thread::scope(|scope| {
        let handles: Vec<_> = (0..workers)
            .map(|_| {
                scope.spawn(|| {
                    let mut local = Vec::new();
                    loop {
                        let i = next_idx.fetch_add(1, AtomicOrdering::Relaxed);
                        let Some((_, snap)) = snapshots.get(i) else {
                            break;
                        };
                        local.push((
                            i,
                            std::sync::Arc::new(config_projection(&snap.responses, ruleset)),
                        ));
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
    build_interned(snapshots, ruleset, None)
}

/// [`build`] over snapshots reduced by [`reduce_to_projection`] with `interner`.
pub fn build_interned(
    snapshots: &[(u64, Snapshot)],
    ruleset: &Ruleset,
    interner: Option<&ProjectionInterner>,
) -> History {
    struct RunState {
        rep_index: usize,
        surfaces: BTreeSet<String>,
        carriers: BTreeSet<CarrierKey>,
        comparable_ids: Vec<usize>,
        self_notes_emitted: bool,
    }

    let mut intervals: Vec<u64> = snapshots
        .windows(2)
        .map(|w| w[1].0.saturating_sub(w[0].0))
        .collect();
    let longest = intervals.iter().copied().max();
    let median = crate::quiet::median_u64(&mut intervals);

    let mut grouped: BTreeMap<AddressKey, Vec<Transition>> = BTreeMap::new();
    let mut notes: Vec<String> = Vec::new();

    // 1. Project every snapshot in parallel across bounded std threads.
    let projections = Projections::new(snapshots, ruleset, interner);

    // 2. Collapse consecutive identical projections into shared `RunState`s.
    //    On real multi-month logs >98% of adjacent snapshots carry identical
    //    config projections, so address enumeration, carrier/surface sets, and
    //    `comparable_key_ids` run ~10-30x instead of thousands of times while
    //    preserving exact chronological `labels` overwrite order.
    let mut run_states: Vec<RunState> = Vec::new();
    // The finite address vocabulary, collected as each distinct state is
    // seen (a state's own addresses are not kept: with every snapshot distinct
    // that would be tens of thousands of addresses per snapshot).
    let mut labels: BTreeMap<AddressKey, String> = BTreeMap::new();
    let mut snap_state_id: Vec<usize> = Vec::with_capacity(snapshots.len());
    for i in 0..projections.len() {
        let same_as_prev = i > 0 && projections.same(i - 1, i);
        if same_as_prev {
            snap_state_id.push(run_states.len() - 1);
        } else {
            let proj = projections.get(i);
            let watched = watched_addresses(&proj, ruleset);
            let surfaces = surface_keys(&proj);
            let carriers = carrier_keys(&watched);
            for (surface, entity, entity_key, path) in &watched {
                labels.insert(
                    (surface.clone(), entity_key.clone(), path.clone()),
                    format_address(surface, entity.as_deref(), path),
                );
            }
            snap_state_id.push(run_states.len());
            run_states.push(RunState {
                rep_index: i,
                surfaces,
                carriers,
                comparable_ids: Vec::new(),
                self_notes_emitted: false,
            });
        }
    }

    // 3. Discover the finite address vocabulary and intern keys to `0..num_keys`
    //    so per-snapshot `runs` and `coverage` updates index flat `Vec`s in O(1)
    //    with zero String cloning.
    let all_keys: Vec<AddressKey> = labels.keys().cloned().collect();
    let key_to_id: HashMap<AddressKey, usize> = all_keys
        .iter()
        .enumerate()
        .map(|(id, k)| (k.clone(), id))
        .collect();
    let num_keys = all_keys.len();

    for state in &mut run_states {
        state.comparable_ids = comparable_key_ids(&all_keys, &state.carriers, &state.surfaces);
    }

    let mut coverage: Vec<(usize, u64, u64, u64)> = vec![(0, 0, 0, 0); num_keys];
    let mut runs: Vec<Option<(usize, u64, usize)>> = vec![None; num_keys];
    let mut last_carrier_seen: BTreeMap<CarrierKey, usize> = BTreeMap::new();
    let mut last_surface_seen: BTreeMap<String, usize> = BTreeMap::new();

    if let (Some((first_ms, _)), Some(first_state)) = (snapshots.first(), run_states.first()) {
        observe_coverage_ids(&mut coverage, &first_state.comparable_ids, *first_ms);
        for &id in &first_state.comparable_ids {
            runs[id] = Some((0, *first_ms, 1));
        }
        for carrier in &first_state.carriers {
            last_carrier_seen.insert(carrier.clone(), 0);
        }
        for surface in &first_state.surfaces {
            last_surface_seen.insert(surface.clone(), 0);
        }
    }

    for (pair_index, pair) in snapshots.windows(2).enumerate() {
        let current_index = pair_index + 1;
        let (a_ms, a) = &pair[0];
        let (b_ms, b) = &pair[1];
        let prev_state_id = snap_state_id[pair_index];
        let curr_state_id = snap_state_id[current_index];

        if prev_state_id == curr_state_id {
            // Identical projection run: `changes` and `returning` are provably
            // empty (`surfaces` and `carriers` matched at `pair_index`). Still
            // check raw `get_setting.uniscope_projection` metadata and emit any
            // self-diff surface notes (`duplicate row identities` / shape-defying)
            // once per run.
            if let Some(meta_note) = projection_meta_moved_note(a, b)
                && !notes.contains(&meta_note)
            {
                notes.push(meta_note);
            }
            let state = &mut run_states[curr_state_id];
            if !state.self_notes_emitted {
                let rep_proj = projections.get(state.rep_index);
                let (self_changes, self_notes) = diff_projections(&rep_proj, &rep_proj, ruleset);
                debug_assert!(self_changes.is_empty());
                for note in self_notes {
                    if !notes.contains(&note) {
                        notes.push(note);
                    }
                }
                state.self_notes_emitted = true;
            }
            for &id in &state.comparable_ids {
                let (index, _, samples) = runs[id]
                    .as_mut()
                    .expect("comparable key in identical run was active at pair_index");
                *index = current_index;
                *samples += 1;
            }
            observe_coverage_ids(&mut coverage, &state.comparable_ids, *b_ms);

            let is_run_end = current_index + 1 == snapshots.len()
                || snap_state_id[current_index + 1] != curr_state_id;
            if is_run_end {
                for carrier in &state.carriers {
                    last_carrier_seen.insert(carrier.clone(), current_index);
                }
                for surface in &state.surfaces {
                    last_surface_seen.insert(surface.clone(), current_index);
                }
            }
            continue;
        }

        let state = &run_states[curr_state_id];
        let carriers_next = &state.carriers;
        let surfaces_next = &state.surfaces;
        let watched_next = &state.comparable_ids;

        let mut returning: BTreeMap<usize, (BTreeSet<String>, BTreeSet<CarrierKey>)> =
            BTreeMap::new();
        for surface in surfaces_next {
            if let Some(previous_index) = last_surface_seen.get(surface)
                && previous_index + 1 < current_index
            {
                returning
                    .entry(*previous_index)
                    .or_default()
                    .0
                    .insert(surface.clone());
            }
        }
        for carrier in carriers_next {
            if let Some(previous_index) = last_carrier_seen.get(carrier)
                && previous_index + 1 < current_index
            {
                returning
                    .entry(*previous_index)
                    .or_default()
                    .1
                    .insert(carrier.clone());
            }
        }
        for (previous_index, (surfaces, carriers)) in returning {
            let (bridged, bridge_notes) = diff_snapshots_with_projections(
                &snapshots[previous_index].1,
                &projections.get(previous_index),
                b,
                &projections.get(current_index),
                ruleset,
            );
            for note in bridge_notes {
                let relevant = surfaces
                    .iter()
                    .any(|surface| note.starts_with(&format!("{surface}:")))
                    || carriers
                        .iter()
                        .any(|(surface, _)| note.starts_with(&format!("{surface}:")));
                if relevant && !notes.contains(&note) {
                    notes.push(note);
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
                let (held_start_ms, held_samples) = key_to_id
                    .get(&key)
                    .and_then(|&id| runs[id])
                    .filter(|(index, _, _)| *index == previous_index)
                    .map(|(_, start_ms, samples)| (start_ms, samples))
                    .unwrap_or((snapshots[previous_index].0, 1));
                record_transition(
                    &mut grouped,
                    &change,
                    snapshots[previous_index].0,
                    *b_ms,
                    held_start_ms,
                    held_samples,
                    current_index - previous_index - 1,
                );
            }
        }

        let (changes, pair_notes) = diff_snapshots_with_projections(
            a,
            &projections.get(pair_index),
            b,
            &projections.get(current_index),
            ruleset,
        );
        for note in pair_notes {
            if !notes.contains(&note) {
                notes.push(note);
            }
        }
        let changed_now_ids: BTreeSet<usize> = changes
            .iter()
            .filter_map(|c| key_to_id.get(&group_key(c)).copied())
            .collect();

        for change in changes {
            let key = group_key(&change);
            let (started_ms, samples) = key_to_id
                .get(&key)
                .and_then(|&id| runs[id])
                .filter(|(index, _, _)| *index == pair_index)
                .map(|(_, start_ms, samples)| (start_ms, samples))
                .unwrap_or((*a_ms, 1));
            record_transition(&mut grouped, &change, *a_ms, *b_ms, started_ms, samples, 0);
        }

        for &id in watched_next {
            let continues = !changed_now_ids.contains(&id)
                && runs[id].is_some_and(|(index, _, _)| index + 1 == current_index);
            if continues {
                let (index, _, samples) = runs[id].as_mut().expect("run exists");
                *index = current_index;
                *samples += 1;
            } else {
                runs[id] = Some((current_index, *b_ms, 1));
            }
        }

        observe_coverage_ids(&mut coverage, watched_next, *b_ms);

        let is_run_end = current_index + 1 == snapshots.len()
            || snap_state_id[current_index + 1] != curr_state_id;
        if is_run_end {
            for carrier in carriers_next {
                last_carrier_seen.insert(carrier.clone(), current_index);
            }
            for surface in surfaces_next {
                last_surface_seen.insert(surface.clone(), current_index);
            }
        }
    }

    let mut addresses: Vec<AddressHistory> = grouped.into_values().map(address_history).collect();
    addresses.sort_by(|a, b| {
        a.transitions
            .len()
            .cmp(&b.transitions.len())
            .then_with(|| a.address.cmp(&b.address))
    });

    let moved_ids: BTreeSet<usize> = addresses
        .iter()
        .flat_map(|a| a.transitions.iter())
        .filter_map(|t| {
            key_to_id
                .get(&(t.surface.clone(), t.entity_key.clone(), t.path.clone()))
                .copied()
        })
        .collect();
    let mut unchanged: Vec<AddressCoverage> = coverage
        .into_iter()
        .enumerate()
        .filter(|(id, (observed_snapshots, _, _, _))| {
            *observed_snapshots > 0 && !moved_ids.contains(id)
        })
        .map(
            |(id, (observed_snapshots, first_observed_ms, last_observed_ms, longest_interval))| {
                let key = &all_keys[id];
                let address = labels
                    .get(key)
                    .expect("every comparable key came from a watched address");
                AddressCoverage {
                    address: address.clone(),
                    entity_key: key.1.clone(),
                    observed_snapshots,
                    first_observed_ms,
                    last_observed_ms,
                    longest_observation_interval_ms: (observed_snapshots > 1)
                        .then_some(longest_interval),
                }
            },
        )
        .collect();
    unchanged.sort_by(|a, b| a.address.cmp(&b.address));
    let (stable, baselines) = unchanged
        .into_iter()
        .partition(|address| address.observed_snapshots > 1);

    History {
        stable,
        baselines,
        snapshots: snapshots.len(),
        first_ms: snapshots.first().map(|(t, _)| *t),
        last_ms: snapshots.last().map(|(t, _)| *t),
        median_interval_ms: median,
        longest_interval_ms: longest,
        controller_version_observation_runs: controller_version_observation_runs(snapshots),
        addresses,
        notes,
    }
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
