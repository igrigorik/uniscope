//! A snapshot reduced to what the longitudinal readers decode from it.
//!
//! `check` and `series` look at every snapshot in a window, but only through a
//! handful of typed decoders (`fields::devices`, `vaps`, `clients`, `radios`,
//! `health`), the metric specs in `series`, and the shape of a few bodies
//! (absent, malformed, empty). Decoding those once, when the snapshot is
//! loaded, and dropping the parsed JSON, makes the memory a snapshot costs the
//! size of its typed rows (hundreds of kilobytes) instead of its parsed
//! response (tens of megabytes).

use std::collections::BTreeMap;

use serde_json::{Map, Value};

use crate::fields::{ClientRf, DeviceHealth, HealthSummary, Radio, VapTelemetry};
use crate::series::{SpecRow, all_specs, spec_rows_of};

/// What a reader may ask about one response body without reading it.
#[derive(Debug, Clone, Copy, Default)]
pub struct SurfaceShape {
    /// The endpoint key exists in `responses`.
    pub present: bool,
    /// Length of `body.data` when it is an array.
    pub data_len: Option<usize>,
    /// `body.data`, or the body itself, is a non-empty array.
    pub nonempty: bool,
}

impl SurfaceShape {
    pub fn of(body: Option<&Value>) -> Self {
        let Some(body) = body else {
            return SurfaceShape::default();
        };
        let data = body.get("data").and_then(Value::as_array);
        SurfaceShape {
            present: true,
            data_len: data.map(Vec::len),
            nonempty: data
                .or_else(|| body.as_array())
                .is_some_and(|rows| !rows.is_empty()),
        }
    }
}

/// A decoded value kept as compressed JSON of its typed form. Decoding costs
/// a few milliseconds; holding it costs a tenth of the bytes of the typed
/// structs, which is what lets hundreds of snapshots sit in memory together.
#[derive(Debug)]
struct Packed(Vec<u8>);

impl Packed {
    fn pack<T: serde::Serialize>(value: &T) -> Self {
        let json = serde_json::to_vec(value).unwrap_or_default();
        Packed(zstd::encode_all(&json[..], 3).unwrap_or_default())
    }

    fn unpack<T: serde::de::DeserializeOwned>(&self) -> Option<T> {
        let json = zstd::decode_all(&self.0[..]).ok()?;
        serde_json::from_slice(&json).ok()
    }
}

/// What to decode into a frame.
#[derive(Debug, Clone, Copy, Default)]
pub enum Scope {
    /// Everything `check` consults.
    #[default]
    All,
    /// Only the rows of one metric (`series --metric`).
    Metric(&'static str),
}

/// See the module documentation.
#[derive(Debug, Default)]
pub struct HistoryFrame {
    surfaces: BTreeMap<String, SurfaceShape>,
    spec_rows: BTreeMap<&'static str, Packed>,
    devices: Option<Packed>,
    vaps: Option<Packed>,
    clients: Option<Packed>,
    radios: Option<Packed>,
    health: Option<Packed>,
}

impl HistoryFrame {
    pub fn from_responses(responses: &Map<String, Value>) -> Self {
        Self::from_responses_scoped(responses, Scope::All)
    }

    pub fn from_responses_scoped(responses: &Map<String, Value>, scope: Scope) -> Self {
        let mut frame = HistoryFrame {
            surfaces: responses
                .iter()
                .map(|(k, v)| (k.clone(), SurfaceShape::of(Some(v))))
                .collect(),
            ..Default::default()
        };
        if matches!(scope, Scope::All) {
            frame.devices = crate::fields::devices(responses).as_ref().map(Packed::pack);
            frame.vaps = crate::fields::vaps(responses).as_ref().map(Packed::pack);
            frame.clients = crate::fields::clients(responses).as_ref().map(Packed::pack);
            frame.radios = crate::fields::radios(responses).as_ref().map(Packed::pack);
            frame.health = crate::fields::health(responses).as_ref().map(Packed::pack);
        }
        for spec in all_specs() {
            if matches!(scope, Scope::Metric(name) if name != spec.name) {
                continue;
            }
            if let Some(rows) = spec_rows_of(responses, spec) {
                frame.spec_rows.insert(spec.name, Packed::pack(&rows));
            }
        }
        frame
    }

    pub fn shape(&self, surface: &str) -> SurfaceShape {
        self.surfaces.get(surface).copied().unwrap_or_default()
    }

    pub fn spec_rows(&self, metric: &str) -> Option<Vec<SpecRow>> {
        self.spec_rows.get(metric)?.unpack()
    }

    pub fn devices(&self) -> Option<Vec<DeviceHealth>> {
        self.devices.as_ref()?.unpack()
    }

    pub fn vaps(&self) -> Option<Vec<VapTelemetry>> {
        self.vaps.as_ref()?.unpack()
    }

    pub fn clients(&self) -> Option<Vec<ClientRf>> {
        self.clients.as_ref()?.unpack()
    }

    pub fn radios(&self) -> Option<Vec<Radio>> {
        self.radios.as_ref()?.unpack()
    }

    pub fn health(&self) -> Option<HealthSummary> {
        self.health.as_ref()?.unpack()
    }
}

/// Frames by snapshot integrity hash, filled in by loader threads.
#[derive(Default)]
pub struct FrameStore {
    pub scope: Scope,
    by_hash: std::sync::Mutex<std::collections::HashMap<String, std::sync::Arc<HistoryFrame>>>,
}

impl FrameStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// A store whose frames hold only what `scope` names.
    pub fn with_scope(scope: Scope) -> Self {
        FrameStore {
            scope,
            ..Default::default()
        }
    }

    pub fn insert(&self, integrity_hash: &str, frame: HistoryFrame) {
        self.by_hash
            .lock()
            .expect("frame store lock")
            .insert(integrity_hash.to_string(), std::sync::Arc::new(frame));
    }

    pub fn get(&self, integrity_hash: &str) -> Option<std::sync::Arc<HistoryFrame>> {
        self.by_hash
            .lock()
            .expect("frame store lock")
            .get(integrity_hash)
            .cloned()
    }
}
