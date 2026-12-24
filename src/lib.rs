//! uniscope — a flight recorder and differential-diagnosis engine for
//! UniFi WiFi. It observes, records, and grades; it never mutates.
//!
//! Layering (docs/ARCHITECTURE.md): data flows up, trust flows down. This
//! crate is the deterministic substrate — raw capture through findings.
//! Judgment lives outside, in a person or an agent using SKILL.md, and is
//! deliberately not representable here.
//!
//! The library exists so the binary and its integration tests can share
//! code. Its API is not a stable interface and may change in any release;
//! the command line, its JSON output and the on-disk log are the supported
//! surfaces.

pub mod attribute;
pub mod check;
pub mod collect;
pub mod diff;
pub mod events;
pub mod fields;
pub mod frame;
pub mod grade;
pub mod history;
pub mod log;
pub mod otel;
pub mod quiet;
pub mod registry;
pub mod ruleset;
pub mod series;
pub mod slim;
pub mod transport;
pub mod types;

/// Identifies the binary that wrote an artifact: crate version plus the git
/// revision it was built from. Stamped at build time by `build.rs`; `+gunknown`
/// when git was unavailable, never a fabricated SHA (rule 3).
pub fn collector_id() -> String {
    format!(
        "{}+g{}",
        env!("CARGO_PKG_VERSION"),
        env!("UNISCOPE_GIT_REV")
    )
}
