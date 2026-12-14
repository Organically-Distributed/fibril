//! Access policy store.
//!
//! The policy is cluster-shared data, held like the user document: one
//! document in the global store, replicated through coordination in cluster
//! mode. It is a separate document so that assigning roles never touches
//! password hashes, and so the policy can be read and shared without
//! exposing any secret.
//!
//! While no policy is set, every authenticated user may do everything. That
//! is the behavior before access control existed, so upgrading changes
//! nothing until a policy is written. The stored value distinguishes "no
//! policy" from "an empty policy", which denies everyone.

use std::sync::Arc;

use fibril_access::{Action, Policy, PolicyDocument, PolicyErrors, Resource};
use serde::{Deserialize, Serialize};
use stroma_core::{GlobalKey, GlobalStore, PutOutcome, StromaError};
use tokio::sync::watch;

use crate::auth_store::NODE_PRINCIPAL;

const ACCESS_NAMESPACE: &str = "fibril";
const ACCESS_KEY: &str = "access_policy";

#[derive(Debug, thiserror::Error)]
pub enum AccessStoreError {
    #[error("access policy storage error: {0}")]
    Storage(#[from] StromaError),
    #[error("access policy document could not be decoded: {0}")]
    Decode(String),
    #[error("access policy document could not be encoded: {0}")]
    Encode(String),
    #[error("invalid access policy: {0}")]
    Invalid(#[from] PolicyErrors),
    #[error("access policy changed since version {expected}, it is now at version {current}")]
    Conflict { expected: u64, current: u64 },
}

/// The stored form. `policy` is `None` when access control is off.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct StoredAccessPolicy {
    pub policy: Option<PolicyDocument>,
}

/// The policy in effect at one version.
#[derive(Debug, Clone)]
pub struct AccessSnapshot {
    /// Changes whenever the policy does. Enforcement caches decisions under
    /// this number and drops them when it moves.
    pub version: u64,
    /// The policy as written, for the API. `None` when access control is off.
    pub document: Option<Arc<PolicyDocument>>,
    /// The validated policy that answers checks. `None` when access control
    /// is off.
    pub policy: Option<Arc<Policy>>,
}

impl AccessSnapshot {
    fn build(version: u64, document: Option<PolicyDocument>) -> Result<Self, PolicyErrors> {
        let policy = document.as_ref().map(Policy::compile).transpose()?;
        Ok(Self {
            version,
            document: document.map(Arc::new),
            policy: policy.map(Arc::new),
        })
    }

    /// Whether a principal may perform an action. The node principal used
    /// between brokers is outside the policy, since replication and
    /// forwarding must keep working whatever the policy says.
    pub fn allows(&self, principal: &str, action: Action, resource: Option<Resource<'_>>) -> bool {
        if principal == NODE_PRINCIPAL {
            return true;
        }
        match &self.policy {
            None => true,
            Some(policy) => policy.check(principal, action, resource).is_allowed(),
        }
    }
}

/// Durable policy store with a watch snapshot for lock-free checks.
pub struct AccessPolicyManager {
    store: Arc<GlobalStore>,
    current: watch::Sender<AccessSnapshot>,
}

impl AccessPolicyManager {
    pub async fn load_from_stroma_engine(
        engine: &crate::queue_engine::StromaEngine,
    ) -> Result<Self, AccessStoreError> {
        Self::load_from_store(engine.global_store().await?).await
    }

    pub async fn load_from_store(store: Arc<GlobalStore>) -> Result<Self, AccessStoreError> {
        let snapshot = match store.get(&access_key()).await? {
            Some(value) => AccessSnapshot::build(value.version, decode(&value.bytes)?.policy)?,
            None => AccessSnapshot::build(0, None)?,
        };
        let (current, _) = watch::channel(snapshot);
        Ok(Self { store, current })
    }

    pub fn snapshot(&self) -> AccessSnapshot {
        self.current.borrow().clone()
    }

    /// Follow policy changes, to drop cached decisions and to re-check open
    /// subscriptions when the policy moves.
    pub fn subscribe(&self) -> watch::Receiver<AccessSnapshot> {
        self.current.subscribe()
    }

    /// Replace the policy if it is still at `expected_version`. `None` turns
    /// access control off. The document is validated before anything is
    /// written, so an invalid policy never becomes the stored one.
    pub async fn replace(
        &self,
        expected_version: u64,
        document: Option<PolicyDocument>,
    ) -> Result<AccessSnapshot, AccessStoreError> {
        // Validation result is discarded here and rebuilt with the stored
        // version below, since the version is only known after the write.
        AccessSnapshot::build(expected_version, document.clone())?;
        let bytes = encode(&StoredAccessPolicy {
            policy: document.clone(),
        })?;
        match self
            .store
            .put(access_key(), bytes, Some(expected_version))
            .await?
        {
            PutOutcome::Stored { version } => {
                let snapshot = AccessSnapshot::build(version, document)?;
                self.current.send_replace(snapshot.clone());
                Ok(snapshot)
            }
            PutOutcome::Conflict { current } => Err(AccessStoreError::Conflict {
                expected: expected_version,
                current: current.map(|value| value.version).unwrap_or(0),
            }),
        }
    }

    /// Replace the local snapshot with a policy decided elsewhere (the
    /// cluster-authoritative copy in coordination), persisting it locally.
    /// An invalid document is refused and the previous policy stays in
    /// effect, so a bad replicated value cannot open or close access.
    pub async fn adopt_document(
        &self,
        version: u64,
        document: Option<PolicyDocument>,
    ) -> Result<(), AccessStoreError> {
        let snapshot = AccessSnapshot::build(version, document.clone())?;
        let bytes = encode(&StoredAccessPolicy { policy: document })?;
        // Unconditional put: coordination owns the decision, local storage
        // is a durable cache of it.
        self.store.put(access_key(), bytes, None).await?;
        self.current.send_replace(snapshot);
        Ok(())
    }
}

fn access_key() -> GlobalKey {
    GlobalKey {
        namespace: ACCESS_NAMESPACE.to_string(),
        key: ACCESS_KEY.to_string(),
    }
}

fn encode(stored: &StoredAccessPolicy) -> Result<Vec<u8>, AccessStoreError> {
    serde_json::to_vec(stored).map_err(|err| AccessStoreError::Encode(err.to_string()))
}

fn decode(bytes: &[u8]) -> Result<StoredAccessPolicy, AccessStoreError> {
    serde_json::from_slice(bytes).map_err(|err| AccessStoreError::Decode(err.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use stroma_core::{
        KeratinConfig, SnapshotConfig, Stroma, StromaKeratinConfig, TempDir, test_dir,
    };

    async fn open_store(tag: &str) -> (Arc<GlobalStore>, TempDir) {
        let dir = test_dir!(tag);
        let stroma = Stroma::open(
            &dir.root,
            StromaKeratinConfig::from_message_log(KeratinConfig::test_default()),
            SnapshotConfig::default(),
        )
        .await
        .expect("open stroma");
        let store = stroma.global_store().await.expect("global store");
        (store, dir)
    }

    fn policy(json: &str) -> PolicyDocument {
        serde_json::from_str(json).expect("policy document parses")
    }

    const SUPPORT_ONLY: &str = r#"{
        "roles": { "support": { "allow": ["view: **"], "deny": ["view: payroll.**"] } },
        "users": { "bob": ["support"] }
    }"#;

    #[tokio::test]
    async fn everything_is_allowed_until_a_policy_is_written() {
        let (store, _dir) = open_store("access-open").await;
        let manager = AccessPolicyManager::load_from_store(store)
            .await
            .expect("load");
        let snapshot = manager.snapshot();
        assert_eq!(snapshot.version, 0);
        assert!(snapshot.document.is_none());
        assert!(snapshot.allows("anyone", Action::Purge, Some(Resource::topic("orders"))));
        assert!(snapshot.allows("anyone", Action::AccessEdit, None));
    }

    #[tokio::test]
    async fn a_written_policy_decides_and_survives_a_reload() {
        let (store, _dir) = open_store("access-write").await;
        let manager = AccessPolicyManager::load_from_store(store.clone())
            .await
            .expect("load");
        let stored = manager
            .replace(0, Some(policy(SUPPORT_ONLY)))
            .await
            .expect("store policy");
        assert!(stored.version > 0);

        let reloaded = AccessPolicyManager::load_from_store(store)
            .await
            .expect("reload")
            .snapshot();
        assert_eq!(reloaded.version, stored.version);
        assert!(reloaded.allows("bob", Action::View, Some(Resource::topic("orders"))));
        assert!(!reloaded.allows("bob", Action::View, Some(Resource::topic("payroll.eu"))));
        assert!(!reloaded.allows("bob", Action::Publish, Some(Resource::topic("orders"))));
        assert!(!reloaded.allows("stranger", Action::View, Some(Resource::topic("orders"))));
        // Brokers keep talking to each other whatever the policy says.
        assert!(reloaded.allows(
            NODE_PRINCIPAL,
            Action::Publish,
            Some(Resource::topic("orders"))
        ));
    }

    #[tokio::test]
    async fn stale_and_invalid_writes_leave_the_policy_untouched() {
        let (store, _dir) = open_store("access-refuse").await;
        let manager = AccessPolicyManager::load_from_store(store)
            .await
            .expect("load");
        let stored = manager
            .replace(0, Some(policy(SUPPORT_ONLY)))
            .await
            .expect("store policy");

        assert!(matches!(
            manager.replace(0, None).await,
            Err(AccessStoreError::Conflict { expected: 0, current }) if current == stored.version
        ));
        let invalid = policy(r#"{ "roles": { "r": { "allow": ["fly: **"] } } }"#);
        assert!(matches!(
            manager.replace(stored.version, Some(invalid.clone())).await,
            Err(AccessStoreError::Invalid(_))
        ));
        assert!(matches!(
            manager.adopt_document(99, Some(invalid)).await,
            Err(AccessStoreError::Invalid(_))
        ));
        assert_eq!(manager.snapshot().version, stored.version);
        assert!(!manager.snapshot().allows("bob", Action::Publish, None));
    }

    #[tokio::test]
    async fn removing_the_policy_turns_access_control_off_and_notifies_watchers() {
        let (store, _dir) = open_store("access-remove").await;
        let manager = AccessPolicyManager::load_from_store(store)
            .await
            .expect("load");
        let mut watcher = manager.subscribe();
        let stored = manager
            .replace(0, Some(policy(SUPPORT_ONLY)))
            .await
            .expect("store policy");
        assert!(watcher.has_changed().expect("sender alive"));
        watcher.borrow_and_update();

        let removed = manager.replace(stored.version, None).await.expect("remove");
        assert!(removed.version > stored.version);
        assert!(watcher.has_changed().expect("sender alive"));
        assert!(removed.allows("bob", Action::Publish, Some(Resource::topic("orders"))));

        // An empty policy is not the same as no policy: it denies everyone.
        let empty = manager
            .replace(removed.version, Some(PolicyDocument::default()))
            .await
            .expect("store empty policy");
        assert!(!empty.allows("bob", Action::View, Some(Resource::topic("orders"))));
    }
}
