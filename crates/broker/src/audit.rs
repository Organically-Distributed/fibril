//! The audit trail: who did what to this broker.
//!
//! One log takes entries from the admin API and from client connections, so
//! a refused publish and a deleted queue end up in the same place. It lives
//! in this crate because both the protocol handler and the admin server
//! record into it and neither depends on the other.
//!
//! Every entry goes two ways. A bounded in-memory ring serves the admin API
//! and the dashboard, and is lost on restart. A log line under the
//! `fibril::audit` target is the durable copy: it goes wherever the broker's
//! log goes and can be routed or retained by that pipeline. Keeping the
//! durable copy in the ordinary log means the audit needs no configuration
//! and no storage of its own.

use std::collections::VecDeque;
use std::sync::Mutex;

use serde::Serialize;

/// Ring capacity. At a typical operator pace this holds days.
const CAPACITY: usize = 512;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditOutcome {
    /// The action happened.
    Done,
    /// The action was asked for and refused, by the access policy or by the
    /// limits of the caller's `access.edit`.
    Refused,
}

impl AuditOutcome {
    fn as_str(self) -> &'static str {
        match self {
            AuditOutcome::Done => "done",
            AuditOutcome::Refused => "refused",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct AuditEntry {
    pub at_ms: u64,
    /// Short kind slug, e.g. `queue_declared`, `drain`, `attention_raised`.
    pub kind: String,
    /// `info`, `warning`, or `critical` - drives the feed's color.
    pub severity: String,
    /// What the entry is about (a topic, a node id, a user name).
    pub subject: String,
    /// One plain sentence for the operator.
    pub detail: String,
    /// Who did it: a user name, or `operator` for the configured admin
    /// login. Absent for entries the broker derives itself, such as a node
    /// leaving the cluster.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actor: Option<String>,
    pub outcome: AuditOutcome,
}

/// The bounded feed. Cheap to record into from any route or connection.
#[derive(Default)]
pub struct AuditLog {
    entries: Mutex<VecDeque<AuditEntry>>,
}

impl AuditLog {
    /// Record something the broker observed itself, with no actor.
    pub fn record(
        &self,
        kind: &str,
        severity: &str,
        subject: impl Into<String>,
        detail: impl Into<String>,
    ) {
        self.push(None, AuditOutcome::Done, kind, severity, subject, detail);
    }

    /// Record an action that `actor` carried out.
    pub fn record_by(
        &self,
        actor: &str,
        kind: &str,
        severity: &str,
        subject: impl Into<String>,
        detail: impl Into<String>,
    ) {
        self.push(
            Some(actor),
            AuditOutcome::Done,
            kind,
            severity,
            subject,
            detail,
        );
    }

    /// Record an action that `actor` asked for and was refused.
    pub fn refused(
        &self,
        actor: &str,
        kind: &str,
        subject: impl Into<String>,
        detail: impl Into<String>,
    ) {
        self.push(
            Some(actor),
            AuditOutcome::Refused,
            kind,
            "warning",
            subject,
            detail,
        );
    }

    fn push(
        &self,
        actor: Option<&str>,
        outcome: AuditOutcome,
        kind: &str,
        severity: &str,
        subject: impl Into<String>,
        detail: impl Into<String>,
    ) {
        let entry = AuditEntry {
            at_ms: fibril_util::unix_millis(),
            kind: kind.to_string(),
            severity: severity.to_string(),
            subject: subject.into(),
            detail: detail.into(),
            actor: actor.map(str::to_string),
            outcome,
        };
        tracing::info!(
            target: "fibril::audit",
            kind = %entry.kind,
            actor = entry.actor.as_deref().unwrap_or("-"),
            outcome = outcome.as_str(),
            subject = %entry.subject,
            "{}",
            entry.detail
        );
        let mut entries = self.entries.lock().expect("audit ring poisoned");
        if entries.len() == CAPACITY {
            entries.pop_front();
        }
        entries.push_back(entry);
    }

    /// Newest first, ready to render.
    pub fn snapshot(&self) -> Vec<AuditEntry> {
        self.entries
            .lock()
            .expect("audit ring poisoned")
            .iter()
            .rev()
            .cloned()
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entries_carry_their_actor_and_outcome_newest_first() {
        let log = AuditLog::default();
        log.record("node_left", "warning", "node-2", "Unreachable");
        log.record_by(
            "alice",
            "queue_deleted",
            "warning",
            "orders.eu",
            "Queue deleted",
        );
        log.refused("bob", "client_refused", "payroll.q3", "`publish` denied");

        let entries = serde_json::to_value(log.snapshot()).unwrap();
        assert_eq!(entries[0]["actor"], "bob");
        assert_eq!(entries[0]["outcome"], "refused");
        assert_eq!(entries[0]["severity"], "warning");
        assert_eq!(entries[1]["actor"], "alice");
        assert_eq!(entries[1]["outcome"], "done");
        assert!(entries[2].get("actor").is_none());
    }

    #[test]
    fn the_ring_drops_the_oldest_entry_when_full() {
        let log = AuditLog::default();
        for n in 0..CAPACITY + 3 {
            log.record("test", "info", n.to_string(), "");
        }
        let entries = log.snapshot();
        assert_eq!(entries.len(), CAPACITY);
        assert_eq!(entries[0].subject, (CAPACITY + 2).to_string());
        assert_eq!(entries.last().unwrap().subject, "3");
    }
}
