//! Access policy management behind the admin API, over the local store
//! (standalone) or the cluster-authoritative document (cluster).

use std::sync::Arc;

use async_trait::async_trait;
use fibril_admin::{AccessAdmin, AccessPolicyUpdateError, AccessPolicyView};
use fibril_broker::access::{Policy, PolicyDocument};
use fibril_broker::access_store::{AccessPolicyManager, AccessSnapshot, AccessStoreError};
use fibril_broker::auth_store::UserStoreManager;
use fibril_coordination_ganglion::{
    ClusterAccessPolicy, ClusterAccessPolicyUpdateOutcome, GanglionCoordination,
};

fn view(
    version: u64,
    document: Option<&PolicyDocument>,
    policy: Option<&Policy>,
) -> AccessPolicyView {
    AccessPolicyView {
        version,
        policy: document.cloned(),
        root_editors: policy
            .map(|policy| {
                policy
                    .root_editors()
                    .into_iter()
                    .map(String::from)
                    .collect()
            })
            .unwrap_or_default(),
    }
}

fn snapshot_view(snapshot: &AccessSnapshot) -> AccessPolicyView {
    view(
        snapshot.version,
        snapshot.document.as_deref(),
        snapshot.policy.as_deref(),
    )
}

fn cluster_view(stored: &ClusterAccessPolicy) -> AccessPolicyView {
    // A document that reached coordination passed validation on the way in.
    // If it somehow does not compile, the view still shows it, with no
    // editors listed.
    let policy = stored
        .policy
        .as_ref()
        .and_then(|document| Policy::compile(document).ok());
    view(
        stored.cluster_version,
        stored.policy.as_ref(),
        policy.as_ref(),
    )
}

/// Validate a proposed policy and refuse one that would lock the cluster out
/// of its own policy.
///
/// A policy is only changeable by a holder of `access.edit` without a
/// resource. If none of the existing users would hold it, no one could ever
/// correct the policy again short of editing storage by hand. While no users
/// are defined, the loopback default user has every action, so nothing can
/// be locked out yet.
fn validate_proposal(
    proposal: Option<&PolicyDocument>,
    users: &UserStoreManager,
) -> Result<(), AccessPolicyUpdateError> {
    let Some(document) = proposal else {
        return Ok(());
    };
    let policy = Policy::compile(document).map_err(|errors| {
        AccessPolicyUpdateError::Invalid(errors.0.iter().map(ToString::to_string).collect())
    })?;
    let existing = users.snapshot();
    if existing.document.users.is_empty() {
        return Ok(());
    }
    let has_editor = policy
        .root_editors()
        .iter()
        .any(|editor| existing.document.users.contains_key(*editor));
    if has_editor {
        Ok(())
    } else {
        Err(AccessPolicyUpdateError::Lockout(
            "the policy would leave no existing user with `access.edit`, so nobody could \
             change it again. Give at least one existing user a role that allows \
             `access.edit` or `*` without resources"
                .to_string(),
        ))
    }
}

/// Access policy management over the local durable store (standalone mode).
pub struct LocalAccessAdmin {
    store: Arc<AccessPolicyManager>,
    users: Arc<UserStoreManager>,
}

impl LocalAccessAdmin {
    pub fn new(store: Arc<AccessPolicyManager>, users: Arc<UserStoreManager>) -> Self {
        Self { store, users }
    }
}

#[async_trait]
impl AccessAdmin for LocalAccessAdmin {
    async fn policy(&self) -> Result<AccessPolicyView, String> {
        Ok(snapshot_view(&self.store.snapshot()))
    }

    async fn replace_policy(
        &self,
        expected_version: u64,
        policy: Option<PolicyDocument>,
    ) -> Result<AccessPolicyView, AccessPolicyUpdateError> {
        validate_proposal(policy.as_ref(), &self.users)?;
        match self.store.replace(expected_version, policy).await {
            Ok(snapshot) => Ok(snapshot_view(&snapshot)),
            Err(AccessStoreError::Conflict { .. }) => Err(AccessPolicyUpdateError::Conflict(
                snapshot_view(&self.store.snapshot()),
            )),
            Err(AccessStoreError::Invalid(errors)) => Err(AccessPolicyUpdateError::Invalid(
                errors.0.iter().map(ToString::to_string).collect(),
            )),
            Err(error) => Err(AccessPolicyUpdateError::Failed(error.to_string())),
        }
    }
}

/// Access policy management through the cluster-authoritative document:
/// a write goes to coordination and applies locally at once, other nodes
/// adopt it through the access policy sync task.
pub struct GanglionAccessAdmin {
    coordination: Arc<GanglionCoordination>,
    local: Arc<AccessPolicyManager>,
    users: Arc<UserStoreManager>,
}

impl GanglionAccessAdmin {
    pub fn new(
        coordination: Arc<GanglionCoordination>,
        local: Arc<AccessPolicyManager>,
        users: Arc<UserStoreManager>,
    ) -> Self {
        Self {
            coordination,
            local,
            users,
        }
    }

    /// The cluster document when one exists. Before the first cluster write
    /// the local policy is shown at version 0, the version the first write
    /// must name.
    fn current(&self) -> Result<AccessPolicyView, String> {
        match self
            .coordination
            .access_policy_document()
            .map_err(|err| err.to_string())?
        {
            Some(stored) => Ok(cluster_view(&stored)),
            None => {
                let local = self.local.snapshot();
                Ok(view(0, local.document.as_deref(), local.policy.as_deref()))
            }
        }
    }
}

#[async_trait]
impl AccessAdmin for GanglionAccessAdmin {
    async fn policy(&self) -> Result<AccessPolicyView, String> {
        self.current()
    }

    async fn replace_policy(
        &self,
        expected_version: u64,
        policy: Option<PolicyDocument>,
    ) -> Result<AccessPolicyView, AccessPolicyUpdateError> {
        validate_proposal(policy.as_ref(), &self.users)?;
        let outcome = self
            .coordination
            .update_access_policy(expected_version, policy.as_ref())
            .await
            .map_err(|err| AccessPolicyUpdateError::Failed(err.to_string()))?;
        match outcome {
            ClusterAccessPolicyUpdateOutcome::Stored(stored) => {
                let view = cluster_view(&stored);
                // Apply on this node without waiting for the sync task, so a
                // read straight after the write sees the new policy.
                self.local
                    .adopt_document(stored.cluster_version, stored.policy)
                    .await
                    .map_err(|err| AccessPolicyUpdateError::Failed(err.to_string()))?;
                Ok(view)
            }
            ClusterAccessPolicyUpdateOutcome::Conflict(_) => {
                Err(AccessPolicyUpdateError::Conflict(
                    self.current().map_err(AccessPolicyUpdateError::Failed)?,
                ))
            }
        }
    }
}
