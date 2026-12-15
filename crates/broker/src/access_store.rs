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

use crate::auth_store::{NODE_PRINCIPAL, TokenStanding, UserStoreManager, split_principal};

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

/// Earlier versions kept next to the policy. Enough to undo a bad day of
/// edits, small enough that the document stays cheap to replicate.
pub const HISTORY_LIMIT: usize = 20;

/// Who wrote a version of the policy, when, and what the write was.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyChange {
    /// Milliseconds since the Unix epoch, by the clock of the node that
    /// took the write.
    pub at_ms: u64,
    /// The user who made the change, or `operator` for the configured admin
    /// login.
    pub by: String,
    /// What the write did, such as `saved role orders-writer`.
    pub note: String,
}

impl PolicyChange {
    pub fn now(by: impl Into<String>, note: impl Into<String>) -> Self {
        let at_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|elapsed| elapsed.as_millis() as u64)
            .unwrap_or(0);
        Self {
            at_ms,
            by: by.into(),
            note: note.into(),
        }
    }
}

/// One earlier version of the policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyRevision {
    pub version: u64,
    /// `None` when access control was off at this version.
    pub policy: Option<PolicyDocument>,
    /// Absent for versions written before history was recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub change: Option<PolicyChange>,
}

/// The stored form. `policy` is `None` when access control is off.
///
/// The history travels inside the same document as the policy. A write then
/// replaces both in one compare-and-set, so the history can never disagree
/// with the policy it describes, and it replicates with no machinery of its
/// own.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct StoredAccessPolicy {
    pub policy: Option<PolicyDocument>,
    /// The write that produced `policy`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub change: Option<PolicyChange>,
    /// Earlier versions, oldest first, at most [`HISTORY_LIMIT`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub history: Vec<PolicyRevision>,
}

impl StoredAccessPolicy {
    /// The document that follows this one: `policy` becomes current, and
    /// what was current, at `version`, moves into the history. Version 0
    /// stands for "nothing stored yet" and leaves no revision behind.
    pub fn succeed(
        &self,
        version: u64,
        policy: Option<PolicyDocument>,
        change: PolicyChange,
    ) -> StoredAccessPolicy {
        let mut history = self.history.clone();
        if version > 0 {
            history.push(PolicyRevision {
                version,
                policy: self.policy.clone(),
                change: self.change.clone(),
            });
        }
        let excess = history.len().saturating_sub(HISTORY_LIMIT);
        history.drain(..excess);
        StoredAccessPolicy {
            policy,
            change: Some(change),
            history,
        }
    }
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
    /// The write that produced this version.
    pub change: Option<PolicyChange>,
    /// Earlier versions, oldest first.
    pub history: Arc<Vec<PolicyRevision>>,
}

impl AccessSnapshot {
    fn build(version: u64, stored: StoredAccessPolicy) -> Result<Self, PolicyErrors> {
        let policy = stored.policy.as_ref().map(Policy::compile).transpose()?;
        Ok(Self {
            version,
            document: stored.policy.map(Arc::new),
            policy: policy.map(Arc::new),
            change: stored.change,
            history: Arc::new(stored.history),
        })
    }

    /// The snapshot as it is stored.
    pub fn stored(&self) -> StoredAccessPolicy {
        StoredAccessPolicy {
            policy: self.document.as_deref().cloned(),
            change: self.change.clone(),
            history: self.history.as_ref().clone(),
        }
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
            Some(value) => AccessSnapshot::build(value.version, decode(&value.bytes)?)?,
            None => AccessSnapshot::build(0, StoredAccessPolicy::default())?,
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
    /// written, so an invalid policy never becomes the stored one. The
    /// version being replaced moves into the history.
    pub async fn replace(
        &self,
        expected_version: u64,
        document: Option<PolicyDocument>,
        change: PolicyChange,
    ) -> Result<AccessSnapshot, AccessStoreError> {
        // The history is built from the snapshot, so the snapshot must be
        // the version the caller means. The conditional put below settles
        // any race that slips past this check.
        let current = self.snapshot();
        if current.version != expected_version {
            return Err(AccessStoreError::Conflict {
                expected: expected_version,
                current: current.version,
            });
        }
        let next = current.stored().succeed(expected_version, document, change);
        // Validation result is discarded here and rebuilt with the stored
        // version below, since the version is only known after the write.
        AccessSnapshot::build(expected_version, next.clone())?;
        let bytes = encode(&next)?;
        match self
            .store
            .put(access_key(), bytes, Some(expected_version))
            .await?
        {
            PutOutcome::Stored { version } => {
                let snapshot = AccessSnapshot::build(version, next)?;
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
        stored: StoredAccessPolicy,
    ) -> Result<(), AccessStoreError> {
        let bytes = encode(&stored)?;
        let snapshot = AccessSnapshot::build(version, stored)?;
        // Unconditional put: coordination owns the decision, local storage
        // is a durable cache of it.
        self.store.put(access_key(), bytes, None).await?;
        self.current.send_replace(snapshot);
        Ok(())
    }
}

/// What decides a request on a connection: the policy, and the user list,
/// which the default user's standing depends on.
///
/// The decision rules, in order:
/// - with no policy, everything is allowed;
/// - the node principal is outside the policy;
/// - the built-in default user has every action while no users are defined.
///   It only exists in that state, and a fresh broker with a policy but no
///   users would otherwise be unusable from its own machine;
/// - a connection with no user is denied, since there is no one to hold a
///   role;
/// - everyone else is decided by the policy.
///
/// A connection that logged in with a service token is first checked for the
/// token still being valid, with or without a policy, so revoking a token
/// cuts off the connections that use it. Under a policy the token then
/// counts only the roles it is limited to.
#[derive(Clone)]
pub struct AccessGate {
    policy: Arc<AccessPolicyManager>,
    users: Arc<UserStoreManager>,
    /// Where connections record refused requests. `None` records nothing.
    audit: Option<Arc<crate::audit::AuditLog>>,
}

/// Identifies one state of everything a decision depends on. Cached decisions
/// are valid only while this stays equal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AccessGeneration {
    policy_version: u64,
    /// Part of the generation because defining the first user ends the
    /// default user's standing without touching the policy.
    any_users: bool,
    /// Part of the generation because revoking a token, or removing its
    /// user, changes the user document and not the policy.
    users_version: u64,
    /// Distinguishes "no policy at version n" from the initial state.
    enforcing: bool,
}

impl AccessGeneration {
    /// Whether a policy is in effect. When it is not, callers can skip
    /// checks entirely.
    pub fn enforcing(&self) -> bool {
        self.enforcing
    }
}

impl AccessGate {
    pub fn new(policy: Arc<AccessPolicyManager>, users: Arc<UserStoreManager>) -> Self {
        Self {
            policy,
            users,
            audit: None,
        }
    }

    pub fn with_audit(mut self, audit: Arc<crate::audit::AuditLog>) -> Self {
        self.audit = Some(audit);
        self
    }

    pub fn audit(&self) -> Option<&Arc<crate::audit::AuditLog>> {
        self.audit.as_ref()
    }

    pub fn generation(&self) -> AccessGeneration {
        let current = self.policy.current.borrow();
        AccessGeneration {
            policy_version: current.version,
            any_users: self.users.has_users(),
            users_version: self.users.version(),
            enforcing: current.policy.is_some(),
        }
    }

    /// Decide a request. The error is a message fit to return to the client:
    /// it names the action, the resource and the rule that decided.
    pub fn authorize(
        &self,
        principal: Option<&str>,
        action: Action,
        resource: Option<Resource<'_>>,
    ) -> Result<(), String> {
        let target = || match resource {
            Some(Resource {
                topic,
                group: Some(group),
            }) => format!(" on `{topic}/{group}`"),
            Some(Resource { topic, group: None }) => format!(" on `{topic}`"),
            None => String::new(),
        };
        let (user, token) = match principal.map(split_principal) {
            Some((user, token)) => (Some(user), token),
            None => (None, None),
        };
        let token_roles = match (user, token) {
            (Some(user), Some(id)) => match self.users.token_standing(user, id) {
                TokenStanding::Active { roles, .. } => roles,
                TokenStanding::Expired => {
                    return Err(format!(
                        "`{action}`{} denied, token `{id}` has expired",
                        target()
                    ));
                }
                TokenStanding::Gone => {
                    return Err(format!(
                        "`{action}`{} denied, token `{id}` was revoked",
                        target()
                    ));
                }
            },
            _ => None,
        };
        let Some(policy) = self.policy.current.borrow().policy.clone() else {
            return Ok(());
        };
        let Some(user) = user else {
            return Err(format!(
                "`{action}`{} denied, access control is on and this connection has no user",
                target()
            ));
        };
        if user == NODE_PRINCIPAL
            || (user == crate::auth_store::DEFAULT_USERNAME && !self.users.has_users())
        {
            return Ok(());
        }
        let only_roles: Option<Vec<&str>> = token_roles
            .as_ref()
            .map(|roles| roles.iter().map(String::as_str).collect());
        let decision = policy.check_with_roles(user, only_roles.as_deref(), action, resource);
        if decision.is_allowed() {
            Ok(())
        } else if let (Some(id), Some(roles)) = (token, &token_roles) {
            // The same request may be allowed to the user and refused to the
            // token, and the reply says which of the two was asked.
            Err(format!(
                "`{action}`{} {decision} (token `{id}` is limited to {})",
                target(),
                if roles.is_empty() {
                    "no roles".to_string()
                } else {
                    format!("roles {}", roles.join(", "))
                }
            ))
        } else {
            Err(format!("`{action}`{} {decision}", target()))
        }
    }

    /// When the token of a token login expires. `None` for any other
    /// principal and for a token that is gone already.
    pub fn token_expiry(&self, principal: &str) -> Option<u64> {
        let (user, token) = split_principal(principal);
        match self.users.token_standing(user, token?) {
            TokenStanding::Active { expires_ms, .. } => Some(expires_ms),
            _ => None,
        }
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

    fn change(note: &str) -> PolicyChange {
        PolicyChange::now("tester", note)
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
            .replace(0, Some(policy(SUPPORT_ONLY)), change("first"))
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
            .replace(0, Some(policy(SUPPORT_ONLY)), change("first"))
            .await
            .expect("store policy");

        assert!(matches!(
            manager.replace(0, None, change("stale")).await,
            Err(AccessStoreError::Conflict { expected: 0, current }) if current == stored.version
        ));
        let invalid = policy(r#"{ "roles": { "r": { "allow": ["fly: **"] } } }"#);
        assert!(matches!(
            manager
                .replace(stored.version, Some(invalid.clone()), change("invalid"))
                .await,
            Err(AccessStoreError::Invalid(_))
        ));
        assert!(matches!(
            manager
                .adopt_document(
                    99,
                    StoredAccessPolicy {
                        policy: Some(invalid),
                        ..Default::default()
                    }
                )
                .await,
            Err(AccessStoreError::Invalid(_))
        ));
        assert_eq!(manager.snapshot().version, stored.version);
        assert!(!manager.snapshot().allows("bob", Action::Publish, None));
    }

    #[tokio::test]
    async fn the_gate_applies_the_standing_exemptions_and_explains_refusals() {
        let (store, _dir) = open_store("access-gate").await;
        let users = Arc::new(
            UserStoreManager::load_from_store(store.clone(), &[])
                .await
                .expect("load users"),
        );
        let manager = Arc::new(
            AccessPolicyManager::load_from_store(store)
                .await
                .expect("load"),
        );
        let gate = AccessGate::new(manager.clone(), users.clone());
        let orders = Some(Resource::group("orders", "default"));

        // No policy: nothing is checked, with or without a user.
        let open = gate.generation();
        assert!(!open.enforcing());
        assert!(gate.authorize(None, Action::Publish, orders).is_ok());

        manager
            .replace(0, Some(policy(SUPPORT_ONLY)), change("first"))
            .await
            .expect("store policy");
        let enforcing = gate.generation();
        assert!(enforcing.enforcing());
        assert_ne!(open, enforcing);

        assert!(
            gate.authorize(Some(NODE_PRINCIPAL), Action::Publish, orders)
                .is_ok()
        );
        assert!(gate.authorize(Some("bob"), Action::View, orders).is_ok());
        assert_eq!(
            gate.authorize(Some("bob"), Action::Publish, orders),
            Err(
                "`publish` on `orders/default` denied, no rule in the user's roles allows it"
                    .to_string()
            )
        );
        assert_eq!(
            gate.authorize(
                Some("bob"),
                Action::View,
                Some(Resource::topic("payroll.eu"))
            ),
            Err(
                "`view` on `payroll.eu` denied by role support, rule deny 1 (`view: payroll.**`)"
                    .to_string()
            )
        );
        assert!(gate.authorize(None, Action::Publish, orders).is_err());

        // The default user stands in for an administrator only until the
        // first real user exists, and that moment changes the generation.
        let default_user = Some(crate::auth_store::DEFAULT_USERNAME);
        assert!(gate.authorize(default_user, Action::Purge, orders).is_ok());
        users
            .upsert_user("alice", "some-pass")
            .await
            .expect("create");
        assert!(gate.authorize(default_user, Action::Purge, orders).is_err());
        assert_ne!(enforcing, gate.generation());
    }

    #[tokio::test]
    async fn a_token_login_is_held_to_its_roles_and_to_its_own_validity() {
        use crate::auth_store::{TokenRecord, token_principal};

        let (store, _dir) = open_store("access-token").await;
        let users = Arc::new(
            UserStoreManager::load_from_store(store.clone(), &[])
                .await
                .expect("load users"),
        );
        let manager = Arc::new(
            AccessPolicyManager::load_from_store(store)
                .await
                .expect("load"),
        );
        let gate = AccessGate::new(manager.clone(), users.clone());
        let orders = Some(Resource::group("orders", "default"));
        users.add_service_user("svc").await.expect("create");

        let later = fibril_util::unix_millis() + 60_000;
        let mint = |roles: Option<&[&str]>| {
            TokenRecord::mint(
                "",
                roles.map(|roles| roles.iter().map(|role| role.to_string()).collect()),
                "tester",
                later,
            )
        };
        let reader = mint(Some(&["reader"]));
        let full = mint(None);
        let foreign = mint(Some(&["admin"]));
        for token in [&reader, &full, &foreign] {
            users
                .add_token("svc", &token.id, token.record.clone())
                .await
                .expect("add token");
        }
        let as_reader = token_principal("svc", &reader.id);
        let as_full = token_principal("svc", &full.id);
        let as_foreign = token_principal("svc", &foreign.id);

        // With no policy a valid token may do anything, as its user may.
        assert!(
            gate.authorize(Some(&as_reader), Action::Publish, orders)
                .is_ok()
        );
        assert_eq!(gate.token_expiry(&as_reader), Some(later));
        assert_eq!(gate.token_expiry("svc"), None);

        let before = gate.generation();
        manager
            .replace(
                0,
                Some(policy(
                    r#"{
                        "roles": {
                            "reader": { "allow": ["consume: **"] },
                            "writer": { "allow": ["publish: **"] },
                            "admin": { "allow": ["*"] }
                        },
                        "users": { "svc": ["reader", "writer"] }
                    }"#,
                )),
                change("first"),
            )
            .await
            .expect("store policy");
        assert_ne!(before, gate.generation());

        assert!(gate.authorize(Some("svc"), Action::Publish, orders).is_ok());
        assert!(
            gate.authorize(Some(&as_full), Action::Publish, orders)
                .is_ok()
        );
        assert!(
            gate.authorize(Some(&as_reader), Action::Consume, orders)
                .is_ok()
        );
        assert_eq!(
            gate.authorize(Some(&as_reader), Action::Publish, orders),
            Err(format!(
                "`publish` on `orders/default` denied, no rule in the user's roles allows it \
                 (token `{}` is limited to roles reader)",
                reader.id
            ))
        );
        // A token never does more than its user: a role the user does not
        // hold gives it nothing, whatever the token names.
        assert!(
            gate.authorize(Some(&as_foreign), Action::Consume, orders)
                .is_err()
        );
        assert!(
            gate.authorize(Some(&as_foreign), Action::Purge, orders)
                .is_err()
        );

        // Revoking changes the generation, so remembered decisions go, and
        // the token is refused from then on, policy or not.
        let before = gate.generation();
        users.revoke_token("svc", &reader.id).await.expect("revoke");
        assert_ne!(before, gate.generation());
        let refused = gate
            .authorize(Some(&as_reader), Action::Consume, orders)
            .expect_err("revoked");
        assert!(refused.contains("was revoked"), "{refused}");

        let version = manager.snapshot().version;
        manager
            .replace(version, None, change("off"))
            .await
            .expect("turn off");
        assert!(
            gate.authorize(Some(&as_full), Action::Purge, orders)
                .is_ok()
        );
        assert!(
            gate.authorize(Some(&as_reader), Action::Consume, orders)
                .is_err()
        );

        let stale = TokenRecord::mint("", None, "tester", fibril_util::unix_millis() - 1);
        users
            .add_token("svc", &stale.id, stale.record)
            .await
            .expect("add expired");
        let refused = gate
            .authorize(
                Some(&token_principal("svc", &stale.id)),
                Action::Consume,
                orders,
            )
            .expect_err("expired");
        assert!(refused.contains("has expired"), "{refused}");
    }

    #[tokio::test]
    async fn removing_the_policy_turns_access_control_off_and_notifies_watchers() {
        let (store, _dir) = open_store("access-remove").await;
        let manager = AccessPolicyManager::load_from_store(store)
            .await
            .expect("load");
        let mut watcher = manager.subscribe();
        let stored = manager
            .replace(0, Some(policy(SUPPORT_ONLY)), change("first"))
            .await
            .expect("store policy");
        assert!(watcher.has_changed().expect("sender alive"));
        watcher.borrow_and_update();

        let removed = manager
            .replace(stored.version, None, change("off"))
            .await
            .expect("remove");
        assert!(removed.version > stored.version);
        assert!(watcher.has_changed().expect("sender alive"));
        assert!(removed.allows("bob", Action::Publish, Some(Resource::topic("orders"))));

        // An empty policy is not the same as no policy: it denies everyone.
        let empty = manager
            .replace(
                removed.version,
                Some(PolicyDocument::default()),
                change("empty"),
            )
            .await
            .expect("store empty policy");
        assert!(!empty.allows("bob", Action::View, Some(Resource::topic("orders"))));
    }

    #[tokio::test]
    async fn each_write_moves_the_replaced_version_into_the_history() {
        let (store, _dir) = open_store("access-history").await;
        let manager = AccessPolicyManager::load_from_store(store.clone())
            .await
            .expect("load");
        let first = manager
            .replace(0, Some(policy(SUPPORT_ONLY)), change("first"))
            .await
            .expect("first write");
        // Nothing was stored before the first write, so nothing is kept.
        assert!(first.history.is_empty());
        assert_eq!(
            first.change.as_ref().map(|c| c.note.as_str()),
            Some("first")
        );

        let second = manager
            .replace(first.version, None, change("off"))
            .await
            .expect("second write");
        assert_eq!(second.history.len(), 1);
        assert_eq!(second.history[0].version, first.version);
        assert_eq!(second.history[0].policy, Some(policy(SUPPORT_ONLY)));
        assert_eq!(
            second.history[0].change.as_ref().map(|c| c.note.as_str()),
            Some("first")
        );

        let reloaded = AccessPolicyManager::load_from_store(store)
            .await
            .expect("reload")
            .snapshot();
        assert_eq!(reloaded.history, second.history);
        assert_eq!(reloaded.change, second.change);
    }

    #[test]
    fn the_history_keeps_only_the_newest_versions() {
        let mut stored = StoredAccessPolicy::default();
        for version in 0..(HISTORY_LIMIT as u64 + 5) {
            stored = stored.succeed(version, None, change("write"));
        }
        assert_eq!(stored.history.len(), HISTORY_LIMIT);
        assert_eq!(stored.history.first().map(|r| r.version), Some(5));
        assert_eq!(
            stored.history.last().map(|r| r.version),
            Some(HISTORY_LIMIT as u64 + 4)
        );
    }

    #[test]
    fn a_document_stored_before_history_existed_still_decodes() {
        let stored = decode(br#"{"policy":null}"#).expect("decode");
        assert_eq!(stored, StoredAccessPolicy::default());
    }
}
