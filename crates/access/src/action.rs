//! Actions a rule can allow or deny.

use std::fmt;

/// One permission. Data actions apply to a topic and group, administration
/// actions apply to the cluster as a whole.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Action {
    /// Publish and delayed publish.
    Publish = 0,
    /// Subscribe to an existing queue, group or stream and settle its
    /// deliveries.
    Consume,
    /// Create queues, groups and streams, and change their settings.
    Declare,
    /// Delete queues and streams.
    Delete,
    /// Empty a queue.
    Purge,
    /// Replay or move dead-lettered messages.
    Replay,
    /// See a topic's name, settings and metrics. Never shows payloads.
    View,
    /// Read stored payloads outside a subscription.
    Read,
    SettingsView,
    SettingsEdit,
    UsersEdit,
    /// Change roles and their assignment. With no resource it is root, with
    /// resources it is delegated administration over those resources.
    AccessEdit,
    ClusterManage,
    AttentionNote,
    /// See the state of the node and the cluster: overview, topology,
    /// connections and the activity feed. Added after the others, so it
    /// takes the last number.
    ClusterView,
}

impl Action {
    pub const ALL: [Action; 15] = [
        Action::Publish,
        Action::Consume,
        Action::Declare,
        Action::Delete,
        Action::Purge,
        Action::Replay,
        Action::View,
        Action::Read,
        Action::SettingsView,
        Action::SettingsEdit,
        Action::UsersEdit,
        Action::AccessEdit,
        Action::ClusterView,
        Action::ClusterManage,
        Action::AttentionNote,
    ];

    /// Name used in policy files and the API.
    pub fn as_str(self) -> &'static str {
        match self {
            Action::Publish => "publish",
            Action::Consume => "consume",
            Action::Declare => "declare",
            Action::Delete => "delete",
            Action::Purge => "purge",
            Action::Replay => "replay",
            Action::View => "view",
            Action::Read => "read",
            Action::SettingsView => "settings.view",
            Action::SettingsEdit => "settings.edit",
            Action::UsersEdit => "users.edit",
            Action::AccessEdit => "access.edit",
            Action::ClusterView => "cluster.view",
            Action::ClusterManage => "cluster.manage",
            Action::AttentionNote => "attention.note",
        }
    }

    /// Whether the action applies to a topic and group.
    pub fn is_data(self) -> bool {
        (self as u8) <= (Action::Read as u8)
    }

    pub fn parse(text: &str) -> Result<Action, UnknownAction> {
        Action::ALL
            .into_iter()
            .find(|action| action.as_str() == text)
            .ok_or_else(|| UnknownAction(text.to_string()))
    }
}

impl fmt::Display for Action {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("unknown action `{0}`")]
pub struct UnknownAction(pub String);

/// Set of actions, one bit each.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ActionSet(u16);

impl ActionSet {
    pub const EMPTY: ActionSet = ActionSet(0);
    /// Every action, data and administration.
    pub const ALL: ActionSet = ActionSet((1 << Action::ALL.len()) - 1);
    /// Every data action.
    pub const DATA: ActionSet = ActionSet((1 << (Action::Read as u8 + 1)) - 1);

    pub fn insert(&mut self, action: Action) {
        self.0 |= 1 << action as u8;
    }

    pub fn contains(self, action: Action) -> bool {
        self.0 & (1 << action as u8) != 0
    }

    pub fn is_empty(self) -> bool {
        self.0 == 0
    }

    pub fn is_subset_of(self, other: ActionSet) -> bool {
        self.0 & !other.0 == 0
    }

    pub fn without(self, other: ActionSet) -> ActionSet {
        ActionSet(self.0 & !other.0)
    }

    pub fn intersection(self, other: ActionSet) -> ActionSet {
        ActionSet(self.0 & other.0)
    }

    pub fn union(self, other: ActionSet) -> ActionSet {
        ActionSet(self.0 | other.0)
    }

    pub fn iter(self) -> impl Iterator<Item = Action> {
        Action::ALL
            .into_iter()
            .filter(move |action| self.contains(*action))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_round_trip_and_split_into_data_and_administration() {
        for action in Action::ALL {
            assert_eq!(Action::parse(action.as_str()), Ok(action));
            assert_eq!(
                ActionSet::DATA.contains(action),
                action.is_data(),
                "{action}"
            );
            assert!(ActionSet::ALL.contains(action));
        }
        assert!(Action::Read.is_data());
        assert!(!Action::SettingsView.is_data());
        assert!(Action::parse("Publish").is_err());
        assert!(Action::parse("subscribe").is_err());
    }
}
