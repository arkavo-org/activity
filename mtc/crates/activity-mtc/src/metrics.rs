//! Prometheus text-format metrics for `activity-mtcd` operational readiness.
//!
//! Exports live gauges (`mtcd_committed_tree_size`, `mtcd_pending_tree_size`,
//! `mtcd_stored_entries`, `mtcd_latest_landmark`) and monotonic counters
//! (`mtcd_submissions_total`, `mtcd_rejected_transitions_total`).

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::Mutex;

/// Prometheus exposition format 0.0.4 content type.
pub const PROMETHEUS_CONTENT_TYPE: &str = "text/plain; version=0.0.4; charset=utf-8";

/// Point-in-time snapshot of live mirror gauges.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MirrorGaugeSnapshot {
    /// Committed cosigned checkpoint tree size.
    pub committed_tree_size: u64,
    /// Latest accepted pending checkpoint tree size.
    pub pending_tree_size: u64,
    /// Number of durably stored log entries.
    pub stored_entries: u64,
    /// Latest accepted landmark number (`0` when none published yet).
    pub latest_landmark: u64,
}

/// Thread-safe operational metrics registry for `activity-mtcd`.
#[derive(Debug, Default)]
pub struct MirrorMetrics {
    submissions: Mutex<BTreeMap<(&'static str, u16), u64>>,
    rejected_transitions: Mutex<BTreeMap<(&'static str, &'static str), u64>>,
}

impl MirrorMetrics {
    /// Creates an empty metrics registry.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Records a submission endpoint response by `(endpoint, status_code)`.
    pub fn record_submission(&self, endpoint: &'static str, status_code: u16) {
        let mut guard = self
            .submissions
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let entry = guard.entry((endpoint, status_code)).or_insert(0);
        *entry = entry.saturating_add(1);
    }

    /// Records a rejected state transition by `(endpoint, reason)`.
    pub fn record_rejected_transition(&self, endpoint: &'static str, reason: &'static str) {
        let mut guard = self
            .rejected_transitions
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let entry = guard.entry((endpoint, reason)).or_insert(0);
        *entry = entry.saturating_add(1);
    }

    /// Renders all gauges and counters in Prometheus text exposition format.
    #[must_use]
    pub fn render_prometheus(&self, gauges: MirrorGaugeSnapshot) -> String {
        let mut out = String::with_capacity(1024);

        out.push_str("# HELP mtcd_committed_tree_size Committed cosigned checkpoint tree size.\n");
        out.push_str("# TYPE mtcd_committed_tree_size gauge\n");
        let _ = writeln!(
            out,
            "mtcd_committed_tree_size {}",
            gauges.committed_tree_size
        );

        out.push_str(
            "# HELP mtcd_pending_tree_size Latest accepted pending checkpoint tree size.\n",
        );
        out.push_str("# TYPE mtcd_pending_tree_size gauge\n");
        let _ = writeln!(out, "mtcd_pending_tree_size {}", gauges.pending_tree_size);

        out.push_str("# HELP mtcd_stored_entries Number of durably stored log entries.\n");
        out.push_str("# TYPE mtcd_stored_entries gauge\n");
        let _ = writeln!(out, "mtcd_stored_entries {}", gauges.stored_entries);

        out.push_str("# HELP mtcd_latest_landmark Latest published landmark number.\n");
        out.push_str("# TYPE mtcd_latest_landmark gauge\n");
        let _ = writeln!(out, "mtcd_latest_landmark {}", gauges.latest_landmark);

        out.push_str(
            "# HELP mtcd_submissions_total Total submission requests handled by endpoint and HTTP status.\n",
        );
        out.push_str("# TYPE mtcd_submissions_total counter\n");
        {
            let guard = self
                .submissions
                .lock()
                .unwrap_or_else(|poison| poison.into_inner());
            for ((endpoint, status), count) in guard.iter() {
                let _ = writeln!(
                    out,
                    "mtcd_submissions_total{{endpoint=\"{endpoint}\",status=\"{status}\"}} {count}"
                );
            }
        }

        out.push_str(
            "# HELP mtcd_rejected_transitions_total Total rejected submission transitions by endpoint and reason.\n",
        );
        out.push_str("# TYPE mtcd_rejected_transitions_total counter\n");
        {
            let guard = self
                .rejected_transitions
                .lock()
                .unwrap_or_else(|poison| poison.into_inner());
            for ((endpoint, reason), count) in guard.iter() {
                let _ = writeln!(
                    out,
                    "mtcd_rejected_transitions_total{{endpoint=\"{endpoint}\",reason=\"{reason}\"}} {count}"
                );
            }
        }

        out
    }
}
