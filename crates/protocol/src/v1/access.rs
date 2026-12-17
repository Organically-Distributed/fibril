//! Per-connection access checks.
//!
//! Every publish is checked, so the common case must be cheap. Allowed
//! decisions are remembered per topic and group and reused until the policy
//! or the user list changes, which makes a repeat check one map lookup by
//! borrowed topic name with no allocation. With no policy in effect a check
//! returns before touching the map at all.
//!
//! Refusals are not remembered. They are the rare path, each one needs its
//! explanation built for the reply, and not storing them means a client
//! probing many names cannot grow the map.

use std::collections::{HashMap, HashSet};

use fibril_broker::access::{Action, ActionSet, DEFAULT_GROUP, Resource};
use fibril_broker::access_store::{AccessGate, AccessGeneration};
use fibril_broker::auth_store::is_token_principal;

/// Topics remembered per connection before the map is dropped and rebuilt.
/// Far above what one connection uses, it only bounds memory against a
/// connection that walks through an unbounded set of allowed names.
const MAX_REMEMBERED_TOPICS: usize = 4096;

/// Distinct refusals one connection records in the audit. A refusal is
/// recorded once per action and resource, and this bounds what a client
/// that probes many names can add, so it cannot push everything else out of
/// the audit or flood the log.
const MAX_AUDITED_REFUSALS: usize = 32;

struct GroupDecisions {
    group: Box<str>,
    allowed: ActionSet,
}

pub(crate) struct ConnectionAccess {
    gate: Option<AccessGate>,
    generation: AccessGeneration,
    /// Topic to its groups. A topic rarely has more than a few groups on one
    /// connection, so the inner list is scanned.
    allowed: HashMap<String, Vec<GroupDecisions>>,
    /// Refusals already in the audit, as action and `topic/group`.
    audited: HashSet<(Action, String)>,
    /// When the service token this connection logged in with expires, known
    /// once a check has passed. Expiry changes nothing in the policy or the
    /// user list, so remembered decisions need a deadline of their own.
    token_expires_ms: Option<u64>,
}

impl ConnectionAccess {
    /// `gate` is `None` on paths that run without access control, such as
    /// protocol tests, where every check passes.
    pub(crate) fn new(gate: Option<AccessGate>) -> Self {
        let generation = gate
            .as_ref()
            .map(AccessGate::generation)
            .unwrap_or_default();
        Self {
            gate,
            generation,
            allowed: HashMap::new(),
            audited: HashSet::new(),
            token_expires_ms: None,
        }
    }

    /// Pick up a policy or user list change. Returns true when something
    /// changed, in which case remembered decisions are gone and the caller
    /// re-checks whatever it holds open, such as subscriptions.
    pub(crate) fn refresh(&mut self) -> bool {
        let Some(gate) = &self.gate else {
            return false;
        };
        let current = gate.generation();
        if current == self.generation {
            return self.token_expired();
        }
        self.generation = current;
        self.allowed.clear();
        // A refusal under the new policy is news again.
        self.audited.clear();
        true
    }

    /// Whether checks for this principal can refuse at all. False with no
    /// gate, and with no policy in effect unless the login is a token. Lets
    /// a caller skip work that only matters ahead of a possible refusal.
    pub(crate) fn enforces(&self, principal: Option<&str>) -> bool {
        self.gate.is_some()
            && (self.generation.enforcing() || principal.is_some_and(is_token_principal))
    }

    /// Drop remembered decisions when the connection's user changes.
    pub(crate) fn forget(&mut self) {
        self.allowed.clear();
        self.audited.clear();
        self.token_expires_ms = None;
    }

    /// Whether the connection's token just passed its expiry. True once:
    /// remembered decisions are dropped, and every later check goes to the
    /// gate, which refuses an expired token.
    fn token_expired(&mut self) -> bool {
        let expired = self
            .token_expires_ms
            .is_some_and(|at| fibril_util::unix_millis() >= at);
        if expired {
            self.token_expires_ms = None;
            self.allowed.clear();
        }
        expired
    }

    /// Put a refusal in the audit, once per action and resource for the
    /// life of the connection, the user and the policy version.
    fn audit_refusal(
        &mut self,
        principal: Option<&str>,
        action: Action,
        topic: &str,
        group: &str,
        message: &str,
    ) {
        let Some(audit) = self.gate.as_ref().and_then(AccessGate::audit) else {
            return;
        };
        if self.audited.len() >= MAX_AUDITED_REFUSALS {
            return;
        }
        let resource = if group == DEFAULT_GROUP {
            topic.to_string()
        } else {
            format!("{topic}/{group}")
        };
        if !self.audited.insert((action, resource.clone())) {
            return;
        }
        let actor = principal.unwrap_or("(no user)");
        audit.refused(actor, "client_refused", resource, message);
        if self.audited.len() == MAX_AUDITED_REFUSALS {
            audit.refused(
                actor,
                "client_refused",
                "(more)",
                format!(
                    "{MAX_AUDITED_REFUSALS} different refusals recorded for this connection, \
                     later ones are not listed"
                ),
            );
        }
    }

    /// Check a data action on a queue or stream. `group` is the group the
    /// client named. A queue without one is the default group, and streams,
    /// which have no groups, are checked as the default group too, so one
    /// pattern form covers both.
    ///
    /// The error is the message to return with `ERR_FORBIDDEN`.
    pub(crate) fn check(
        &mut self,
        principal: Option<&str>,
        action: Action,
        topic: &str,
        group: Option<&str>,
    ) -> Result<(), String> {
        let Some(gate) = &self.gate else {
            return Ok(());
        };
        // A token login is checked even with no policy in effect, since the
        // token itself can be revoked or expire.
        let token = principal.is_some_and(is_token_principal);
        if !self.generation.enforcing() && !token {
            return Ok(());
        }
        // Written out over the fields, since `gate` borrows `self` here.
        if token
            && self
                .token_expires_ms
                .is_some_and(|at| fibril_util::unix_millis() >= at)
        {
            self.token_expires_ms = None;
            self.allowed.clear();
        }
        let group = group.unwrap_or(DEFAULT_GROUP);
        if let Some(groups) = self.allowed.get(topic)
            && groups
                .iter()
                .any(|known| known.group.as_ref() == group && known.allowed.contains(action))
        {
            return Ok(());
        }

        if let Err(message) = gate.authorize(principal, action, Some(Resource::group(topic, group)))
        {
            self.audit_refusal(principal, action, topic, group, &message);
            return Err(message);
        }
        if token && self.token_expires_ms.is_none() {
            self.token_expires_ms = principal.and_then(|principal| gate.token_expiry(principal));
        }

        if self.allowed.len() >= MAX_REMEMBERED_TOPICS && !self.allowed.contains_key(topic) {
            self.allowed.clear();
        }
        let groups = self.allowed.entry(topic.to_string()).or_default();
        match groups
            .iter_mut()
            .find(|known| known.group.as_ref() == group)
        {
            Some(known) => known.allowed.insert(action),
            None => {
                let mut allowed = ActionSet::EMPTY;
                allowed.insert(action);
                groups.push(GroupDecisions {
                    group: group.into(),
                    allowed,
                });
            }
        }
        Ok(())
    }
}
