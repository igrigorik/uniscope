//! Minimal TTY-only progress indicator on stderr for slow local corpus reads.
//!
//! Security boundary (`tests/terminal_safety.rs`): every public method here
//! accepts ONLY `&'static str` labels and `usize` counters — never dynamic
//! strings derived from controller responses, logs, or filenames — so untrusted
//! bytes cannot reach stderr through this module.
//!
//! Behavior:
//! - Completely silent when disabled (e.g. `--json`) or when stderr is not an
//!   interactive terminal (pipes, cron, agents, tests).
//! - Waits [`PROGRESS_DELAY`] before drawing the first frame so fast runs never
//!   flicker, and throttles redraws to [`PROGRESS_INTERVAL`].
//! - Clears the line (`\r\x1b[2K`) on [`Progress::finish`] and on [`Drop`]
//!   before stdout prints.

use std::io::{IsTerminal, Write};
use std::sync::Mutex;
use std::time::{Duration, Instant};

const PROGRESS_DELAY: Duration = Duration::from_millis(300);
const PROGRESS_INTERVAL: Duration = Duration::from_millis(80);

struct ProgressState {
    total: usize,
    max_done: usize,
    shown: bool,
    last_draw: Option<Instant>,
}

pub(crate) struct Progress {
    label: &'static str,
    active: bool,
    started: Instant,
    state: Mutex<ProgressState>,
}

impl Progress {
    /// Start a progress tracker. Inert unless `enabled` is true and stderr is
    /// attached to an interactive terminal.
    pub(crate) fn new(label: &'static str, enabled: bool) -> Self {
        Self::new_with_tty(
            label,
            enabled,
            std::io::stderr().is_terminal(),
            Instant::now(),
        )
    }

    fn new_with_tty(label: &'static str, enabled: bool, is_tty: bool, started: Instant) -> Self {
        Self {
            label,
            active: enabled && is_tty,
            started,
            state: Mutex::new(ProgressState {
                total: 0,
                max_done: 0,
                shown: false,
                last_draw: None,
            }),
        }
    }

    /// Set the item count before starting a counted phase.
    pub(crate) fn set_total(&self, total: usize) {
        if let Ok(mut st) = self.state.lock() {
            st.total = total;
            st.max_done = 0;
        }
    }

    /// Update the completed count; draws only after [`PROGRESS_DELAY`] and at
    /// most once per [`PROGRESS_INTERVAL`] (or on reaching `total`).
    pub(crate) fn update(&self, done: usize) {
        if !self.active {
            return;
        }
        let mut err = std::io::stderr().lock();
        self.update_to(done, Instant::now(), &mut err);
    }

    fn update_to(&self, done: usize, now: Instant, out: &mut dyn Write) {
        if !self.active || now.duration_since(self.started) < PROGRESS_DELAY {
            return;
        }
        let Ok(mut st) = self.state.lock() else {
            return;
        };
        if st.total == 0 {
            return;
        }
        // Keep the displayed counter monotonic even if a preempted worker
        // calls `update` after a faster worker already drew a higher count.
        let shown_done = done.max(st.max_done).min(st.total);
        st.max_done = shown_done;
        if let Some(last) = st.last_draw
            && shown_done < st.total
            && now.duration_since(last) < PROGRESS_INTERVAL
        {
            return;
        }
        let _ = write!(out, "\r\x1b[2K{}: {}/{}…", self.label, shown_done, st.total);
        let _ = out.flush();
        st.shown = true;
        st.last_draw = Some(now);
    }

    /// Show an indeterminate static phase label (e.g. `"evaluating rules"`),
    /// only after [`PROGRESS_DELAY`] has elapsed so fast commands never flicker.
    pub(crate) fn phase(&self, label: &'static str) {
        if !self.active {
            return;
        }
        let mut err = std::io::stderr().lock();
        self.phase_to(label, Instant::now(), &mut err);
    }

    fn phase_to(&self, label: &'static str, now: Instant, out: &mut dyn Write) {
        if !self.active || now.duration_since(self.started) < PROGRESS_DELAY {
            return;
        }
        let Ok(mut st) = self.state.lock() else {
            return;
        };
        let _ = write!(out, "\r\x1b[2K{label}…");
        let _ = out.flush();
        st.shown = true;
        st.last_draw = Some(now);
    }

    /// Clear any rendered progress line immediately (idempotent).
    pub(crate) fn finish(&self) {
        if !self.active {
            return;
        }
        let mut err = std::io::stderr().lock();
        self.finish_to(&mut err);
    }

    fn finish_to(&self, out: &mut dyn Write) {
        let Ok(mut st) = self.state.lock() else {
            return;
        };
        if st.shown {
            let _ = write!(out, "\r\x1b[2K");
            let _ = out.flush();
            st.shown = false;
        }
    }
}

impl Drop for Progress {
    fn drop(&mut self) {
        self.finish();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disabled_and_non_tty_emit_nothing() {
        let t0 = Instant::now();
        let later = t0 + Duration::from_secs(1);

        for (enabled, is_tty) in [(false, true), (true, false), (false, false)] {
            let p = Progress::new_with_tty("loading snapshots", enabled, is_tty, t0);
            p.set_total(10);
            let mut buf = Vec::new();
            p.update_to(5, later, &mut buf);
            p.phase_to("evaluating rules", later, &mut buf);
            p.finish_to(&mut buf);
            assert!(
                buf.is_empty(),
                "expected silence for enabled={enabled} is_tty={is_tty}, got {:?}",
                String::from_utf8_lossy(&buf)
            );
        }
    }

    #[test]
    fn tty_progress_delays_throttles_stays_monotonic_and_clears_once() {
        let t0 = Instant::now();
        let p = Progress::new_with_tty("loading snapshots", true, true, t0);
        let mut buf = Vec::new();

        // While total == 0 (before set_total), update_to stays silent even past delay.
        p.update_to(1, t0 + Duration::from_secs(1), &mut buf);
        assert!(buf.is_empty(), "drew count when total == 0");

        p.set_total(10);

        // Before PROGRESS_DELAY: silent (no flicker on fast runs).
        p.update_to(2, t0 + Duration::from_millis(100), &mut buf);
        p.phase_to(
            "evaluating rules",
            t0 + Duration::from_millis(200),
            &mut buf,
        );
        assert!(buf.is_empty(), "drew before delay threshold");

        // After PROGRESS_DELAY: draws first frame.
        let t1 = t0 + Duration::from_millis(350);
        p.update_to(5, t1, &mut buf);
        assert_eq!(
            String::from_utf8_lossy(&buf),
            "\r\x1b[2Kloading snapshots: 5/10…"
        );
        buf.clear();

        // Within PROGRESS_INTERVAL: throttled.
        p.update_to(6, t1 + Duration::from_millis(20), &mut buf);
        assert!(buf.is_empty(), "redraw was not throttled");

        // Preempted older count after interval stays monotonic (max_done = 6).
        let t2 = t1 + Duration::from_millis(100);
        p.update_to(4, t2, &mut buf);
        assert_eq!(
            String::from_utf8_lossy(&buf),
            "\r\x1b[2Kloading snapshots: 6/10…"
        );
        buf.clear();

        // Final count bypasses throttle.
        p.update_to(10, t2 + Duration::from_millis(10), &mut buf);
        assert_eq!(
            String::from_utf8_lossy(&buf),
            "\r\x1b[2Kloading snapshots: 10/10…"
        );
        buf.clear();

        // Phase transition draws static phase label.
        p.phase_to("evaluating rules", t2 + Duration::from_millis(20), &mut buf);
        assert_eq!(String::from_utf8_lossy(&buf), "\r\x1b[2Kevaluating rules…");
        buf.clear();

        // Finish clears once and is idempotent on repeat calls.
        p.finish_to(&mut buf);
        assert_eq!(String::from_utf8_lossy(&buf), "\r\x1b[2K");
        buf.clear();
        p.finish_to(&mut buf);
        assert!(buf.is_empty(), "second finish() should be a no-op");
    }
}
