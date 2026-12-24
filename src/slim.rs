//! Parse a stored snapshot keeping only what the longitudinal readers can use.
//!
//! `check` and `series` hold every snapshot in range at once, as parsed JSON.
//! Parsed JSON costs roughly twelve times its text, and most of it (neighbor
//! lists, WLAN and network configuration, per-device tables nothing reads) is
//! never touched for any snapshot but the newest. This module parses an older
//! snapshot through a filtering visitor instead: endpoints no longitudinal
//! reader consults are skipped without being materialised, and inside the rest
//! only object keys that appear as a string literal somewhere in this crate are
//! kept (`build.rs` generates the list, so it follows the code).
//!
//! The newest snapshot is always loaded in full; predicates read it.

use std::fmt;

use serde::de::{self, DeserializeSeed, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer};
use serde_json::{Map, Number, Value};

use crate::log::{ControllerInfo, FetchRecord, Snapshot};

include!(concat!(env!("OUT_DIR"), "/history_keys.rs"));

/// Endpoints a longitudinal reader (`series` specs, history rules) consults.
/// Every other endpoint is read from the newest snapshot only.
pub const HISTORY_ENDPOINTS: &[&str] = &[
    "report_hourly_ap",
    "report_hourly_user",
    "stat_device",
    "stat_health",
    "stat_sta",
];

/// Objects decoded into maps keyed by whatever the controller put there
/// (`fields::bar_chart`): their keys are data, not names the code mentions, so
/// they are parsed whole. Anything else read by iterating an object's keys
/// belongs here too.
const VERBATIM_KEYS: &[&str] = &["anomalies_bar_chart", "reasons_bar_chart"];

fn keep_key(key: &str) -> bool {
    HISTORY_KEYS.binary_search(&key).is_ok()
}

fn keep_endpoint(key: &str) -> bool {
    HISTORY_ENDPOINTS.contains(&key)
}

/// An object key and whether it survives the filter, decided without
/// allocating for the keys that do not.
struct Key {
    name: Option<String>,
}

/// Reads one object key through a predicate.
struct KeySeed(fn(&str) -> bool);

impl<'de> DeserializeSeed<'de> for KeySeed {
    type Value = Key;
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Key, D::Error> {
        struct V(fn(&str) -> bool);
        impl Visitor<'_> for V {
            type Value = Key;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("an object key")
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<Key, E> {
                Ok(Key {
                    name: (self.0)(v).then(|| v.to_owned()),
                })
            }
        }
        d.deserialize_str(V(self.0))
    }
}

/// A value with every object's keys filtered by `keep_key`.
struct Slim;

impl<'de> DeserializeSeed<'de> for Slim {
    type Value = Value;
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Value, D::Error> {
        d.deserialize_any(SlimVisitor)
    }
}

struct SlimVisitor;

impl<'de> Visitor<'de> for SlimVisitor {
    type Value = Value;
    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("any JSON value")
    }
    fn visit_bool<E>(self, v: bool) -> Result<Value, E> {
        Ok(Value::Bool(v))
    }
    fn visit_i64<E>(self, v: i64) -> Result<Value, E> {
        Ok(Value::Number(v.into()))
    }
    fn visit_u64<E>(self, v: u64) -> Result<Value, E> {
        Ok(Value::Number(v.into()))
    }
    fn visit_f64<E>(self, v: f64) -> Result<Value, E> {
        Ok(Number::from_f64(v).map_or(Value::Null, Value::Number))
    }
    fn visit_str<E>(self, v: &str) -> Result<Value, E> {
        Ok(Value::String(v.to_owned()))
    }
    fn visit_string<E>(self, v: String) -> Result<Value, E> {
        Ok(Value::String(v))
    }
    fn visit_none<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        let mut out = Vec::with_capacity(seq.size_hint().unwrap_or(0).min(4096));
        while let Some(v) = seq.next_element_seed(Slim)? {
            out.push(v);
        }
        Ok(Value::Array(out))
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        let mut out = Map::new();
        while let Some(key) = map.next_key_seed(KeySeed(keep_key))? {
            match key.name {
                Some(name) if VERBATIM_KEYS.contains(&name.as_str()) => {
                    out.insert(name, map.next_value::<Value>()?);
                }
                Some(name) => {
                    out.insert(name, map.next_value_seed(Slim)?);
                }
                None => {
                    map.next_value::<IgnoredAny>()?;
                }
            }
        }
        Ok(Value::Object(out))
    }
}

/// `responses`: only [`HISTORY_ENDPOINTS`], each filtered by [`keep_key`].
fn slim_responses<'de, D: Deserializer<'de>>(d: D) -> Result<Map<String, Value>, D::Error> {
    struct V;
    impl<'de> Visitor<'de> for V {
        type Value = Map<String, Value>;
        fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
            f.write_str("a responses object")
        }
        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
            let mut out = Map::new();
            while let Some(key) = map.next_key_seed(KeySeed(keep_endpoint))? {
                match key.name {
                    Some(name) => {
                        out.insert(name, map.next_value_seed(Slim)?);
                    }
                    None => {
                        map.next_value::<IgnoredAny>()?;
                    }
                }
            }
            Ok(out)
        }
    }
    d.deserialize_map(V)
}

#[derive(Deserialize)]
struct SlimSnapshot {
    schema: u32,
    collector: String,
    controller: ControllerInfo,
    collected_at_ms: Option<u64>,
    duration_ms: u64,
    drift_hash: String,
    drift_basis: Vec<String>,
    fetches: Vec<FetchRecord>,
    #[serde(deserialize_with = "slim_responses")]
    responses: Map<String, Value>,
}

/// Parse snapshot bytes for the longitudinal readers.
pub fn parse_for_history(bytes: &[u8]) -> serde_json::Result<Snapshot> {
    let s: SlimSnapshot = serde_json::from_slice(bytes)?;
    Ok(Snapshot {
        schema: s.schema,
        collector: s.collector,
        controller: s.controller,
        collected_at_ms: s.collected_at_ms,
        duration_ms: s.duration_ms,
        drift_hash: s.drift_hash,
        drift_basis: s.drift_basis,
        fetches: s.fetches,
        responses: s.responses,
    })
}
