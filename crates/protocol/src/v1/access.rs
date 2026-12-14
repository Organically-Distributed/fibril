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

use std::collections::HashMap;

use fibril_broker::access::{Action, ActionSet, DEFAULT_GROUP, Resource};
use fibril_broker::access_store::{AccessGate, AccessGeneration};

/// Topics remembered per connection before the map is dropped and rebuilt.
/// Far above what one connection uses, it only bounds memory against a
/// connection that walks through an unbounded set of allowed names.
const MAX_REMEMBERED_TOPICS: usize = 4096;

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
            return false;
        }
        self.generation = current;
        self.allowed.clear();
        true
    }

    /// Drop remembered decisions when the connection's user changes.
    pub(crate) fn forget(&mut self) {
        self.allowed.clear();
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
        if !self.generation.enforcing() {
            return Ok(());
        }
        let group = group.unwrap_or(DEFAULT_GROUP);
        if let Some(groups) = self.allowed.get(topic)
            && groups
                .iter()
                .any(|known| known.group.as_ref() == group && known.allowed.contains(action))
        {
            return Ok(());
        }

        gate.authorize(principal, action, Some(Resource::group(topic, group)))?;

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
