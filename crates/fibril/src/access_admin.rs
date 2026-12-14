//! Access policy management behind the admin API.
//!
//! One service holds every rule about who may change what. It runs over a
//! backend that stores the document: the local store on a standalone broker,
//! or the cluster-authoritative document in coordination.

use std::sync::Arc;

use async_trait::async_trait;
use fibril_admin::{
    AccessAdmin, AccessCheckRequest, AccessCheckResult, AccessPolicyUpdateError, AccessPolicyView,
    AdminCaller,
};
use fibril_broker::access::{
    Action, DEFAULT_GROUP, Policy, PolicyDocument, Resource, RoleSpec, ScopeRefusal,
};
use fibril_broker::access_store::{AccessPolicyManager, AccessStoreError};
use fibril_broker::auth_store::UserStoreManager;
use fibril_coordination_ganglion::{ClusterAccessPolicyUpdateOutcome, GanglionCoordination};

/// Attempts at a read-modify-write of one role or one user's roles before
/// reporting the conflict to the caller.
const EDIT_RETRIES: usize = 8;

/// The stored policy and the version a write must name.
pub struct StoredPolicy {
    version: u64,
    document: Option<PolicyDocument>,
}

pub enum PolicyWriteError {
    /// The stored version moved since it was read.
    Conflict,
    Failed(String),
}

/// Where the policy document lives.
#[async_trait]
pub trait PolicyBackend: Send + Sync + 'static {
    fn read(&self) -> Result<StoredPolicy, String>;
    async fn write(
        &self,
        expected_version: u64,
        document: Option<PolicyDocument>,
    ) -> Result<StoredPolicy, PolicyWriteError>;
}

/// The standalone backend: the node's own durable store.
pub struct LocalPolicyBackend {
    store: Arc<AccessPolicyManager>,
}

#[async_trait]
impl PolicyBackend for LocalPolicyBackend {
    fn read(&self) -> Result<StoredPolicy, String> {
        let snapshot = self.store.snapshot();
        Ok(StoredPolicy {
            version: snapshot.version,
            document: snapshot.document.as_deref().cloned(),
        })
    }

    async fn write(
        &self,
        expected_version: u64,
        document: Option<PolicyDocument>,
    ) -> Result<StoredPolicy, PolicyWriteError> {
        match self.store.replace(expected_version, document).await {
            Ok(snapshot) => Ok(StoredPolicy {
                version: snapshot.version,
                document: snapshot.document.as_deref().cloned(),
            }),
            Err(AccessStoreError::Conflict { .. }) => Err(PolicyWriteError::Conflict),
            Err(error) => Err(PolicyWriteError::Failed(error.to_string())),
        }
    }
}

/// The cluster backend: a write goes to coordination and applies on this
/// node at once, other nodes adopt it through the access policy sync task.
pub struct GanglionPolicyBackend {
    coordination: Arc<GanglionCoordination>,
    local: Arc<AccessPolicyManager>,
}

#[async_trait]
impl PolicyBackend for GanglionPolicyBackend {
    /// The cluster document when one exists. Before the first cluster write
    /// the local policy is reported at version 0, the version the first
    /// write must name.
    fn read(&self) -> Result<StoredPolicy, String> {
        let stored = self
            .coordination
            .access_policy_document()
            .map_err(|err| err.to_string())?;
        Ok(match stored {
            Some(stored) => StoredPolicy {
                version: stored.cluster_version,
                document: stored.policy,
            },
            None => StoredPolicy {
                version: 0,
                document: self.local.snapshot().document.as_deref().cloned(),
            },
        })
    }

    async fn write(
        &self,
        expected_version: u64,
        document: Option<PolicyDocument>,
    ) -> Result<StoredPolicy, PolicyWriteError> {
        let outcome = self
            .coordination
            .update_access_policy(expected_version, document.as_ref())
            .await
            .map_err(|err| PolicyWriteError::Failed(err.to_string()))?;
        match outcome {
            ClusterAccessPolicyUpdateOutcome::Stored(stored) => {
                // Apply on this node without waiting for the sync task, so a
                // read straight after the write sees the new policy.
                self.local
                    .adopt_document(stored.cluster_version, stored.policy.clone())
                    .await
                    .map_err(|err| PolicyWriteError::Failed(err.to_string()))?;
                Ok(StoredPolicy {
                    version: stored.cluster_version,
                    document: stored.policy,
                })
            }
            ClusterAccessPolicyUpdateOutcome::Conflict(_) => Err(PolicyWriteError::Conflict),
        }
    }
}

/// Access policy management for the admin API over one backend.
pub struct AccessAdminService<B> {
    backend: B,
    users: Arc<UserStoreManager>,
}

pub type LocalAccessAdmin = AccessAdminService<LocalPolicyBackend>;
pub type GanglionAccessAdmin = AccessAdminService<GanglionPolicyBackend>;

impl LocalAccessAdmin {
    pub fn new(store: Arc<AccessPolicyManager>, users: Arc<UserStoreManager>) -> Self {
        Self {
            backend: LocalPolicyBackend { store },
            users,
        }
    }
}

impl GanglionAccessAdmin {
    pub fn new(
        coordination: Arc<GanglionCoordination>,
        local: Arc<AccessPolicyManager>,
        users: Arc<UserStoreManager>,
    ) -> Self {
        Self {
            backend: GanglionPolicyBackend {
                coordination,
                local,
            },
            users,
        }
    }
}

fn invalid(errors: fibril_broker::access::PolicyErrors) -> AccessPolicyUpdateError {
    AccessPolicyUpdateError::Invalid(errors.0.iter().map(ToString::to_string).collect())
}

fn view(stored: &StoredPolicy) -> AccessPolicyView {
    // A stored document passed validation on the way in. If it somehow does
    // not compile, the view still shows it, with no editors listed.
    let root_editors = stored
        .document
        .as_ref()
        .and_then(|document| Policy::compile(document).ok())
        .map(|policy| {
            policy
                .root_editors()
                .into_iter()
                .map(String::from)
                .collect()
        })
        .unwrap_or_default();
    AccessPolicyView {
        version: stored.version,
        policy: stored.document.clone(),
        root_editors,
    }
}

/// Whether a caller may create, change, remove or assign a role. The
/// operator may always. A user is decided by the policy in effect.
fn may_edit_role(
    caller: &AdminCaller,
    policy: &Policy,
    role: &str,
    spec: &RoleSpec,
) -> Result<(), AccessPolicyUpdateError> {
    match caller {
        AdminCaller::Operator => Ok(()),
        AdminCaller::User(user) => {
            policy
                .check_role_edit(user, spec)
                .map_err(|refusal: ScopeRefusal| {
                    AccessPolicyUpdateError::Forbidden(format!("role `{role}`: {refusal}"))
                })
        }
    }
}

impl<B: PolicyBackend> AccessAdminService<B> {
    fn stored(&self) -> Result<StoredPolicy, AccessPolicyUpdateError> {
        self.backend.read().map_err(AccessPolicyUpdateError::Failed)
    }

    /// The policy in effect, compiled. `None` while access control is off.
    fn current_policy(&self) -> Option<Policy> {
        let document = self.backend.read().ok()?.document?;
        Policy::compile(&document).ok()
    }

    /// Validate a proposed policy and refuse one that would lock the cluster
    /// out of its own policy. Returns the users who could edit it.
    ///
    /// A policy is only changeable by a holder of `access.edit` without a
    /// resource. If none of the existing users would hold it, the only way
    /// left to correct the policy would be the node's configured admin
    /// login, which a deployment may not have. While no users are defined,
    /// the loopback default user has every action, so nothing can be locked
    /// out yet.
    fn validate(
        &self,
        proposal: Option<&PolicyDocument>,
    ) -> Result<Vec<String>, AccessPolicyUpdateError> {
        let Some(document) = proposal else {
            return Ok(Vec::new());
        };
        let policy = Policy::compile(document).map_err(invalid)?;
        let editors: Vec<String> = policy
            .root_editors()
            .into_iter()
            .map(String::from)
            .collect();
        let existing = self.users.snapshot();
        if existing.document.users.is_empty()
            || editors
                .iter()
                .any(|editor| existing.document.users.contains_key(editor))
        {
            Ok(editors)
        } else {
            Err(AccessPolicyUpdateError::Lockout(
                "the policy would leave no existing user with `access.edit`, so nobody could \
                 change it again. Give at least one existing user a role that allows \
                 `access.edit` or `*` without resources"
                    .to_string(),
            ))
        }
    }

    /// Validate and write. The inner `Err` is a version conflict, which the
    /// caller either reports or retries.
    async fn store(
        &self,
        expected_version: u64,
        document: Option<PolicyDocument>,
    ) -> Result<Result<AccessPolicyView, ()>, AccessPolicyUpdateError> {
        self.validate(document.as_ref())?;
        match self.backend.write(expected_version, document).await {
            Ok(stored) => Ok(Ok(view(&stored))),
            Err(PolicyWriteError::Conflict) => Ok(Err(())),
            Err(PolicyWriteError::Failed(message)) => Err(AccessPolicyUpdateError::Failed(message)),
        }
    }

    /// Apply an edit to one part of the stored policy. The edit sees the
    /// current document and the compiled policy it must be authorized
    /// against, and is retried from a fresh read when another writer got in
    /// first, so edits to different roles do not collide for the caller.
    async fn edit<F>(&self, apply: F) -> Result<AccessPolicyView, AccessPolicyUpdateError>
    where
        F: Fn(&mut PolicyDocument, &Policy) -> Result<(), AccessPolicyUpdateError> + Send + Sync,
    {
        for _ in 0..EDIT_RETRIES {
            let stored = self.stored()?;
            let Some(mut document) = stored.document else {
                return Err(AccessPolicyUpdateError::NotFound(
                    "no access policy is set. Write one with PUT /admin/api/access first"
                        .to_string(),
                ));
            };
            let policy = Policy::compile(&document).map_err(invalid)?;
            apply(&mut document, &policy)?;
            if let Ok(view) = self.store(stored.version, Some(document)).await? {
                return Ok(view);
            }
        }
        Err(AccessPolicyUpdateError::Failed(
            "the access policy kept changing underneath this edit, try again".to_string(),
        ))
    }
}

#[async_trait]
impl<B: PolicyBackend> AccessAdmin for AccessAdminService<B> {
    async fn policy(&self) -> Result<AccessPolicyView, String> {
        self.backend.read().map(|stored| view(&stored))
    }

    async fn replace_policy(
        &self,
        caller: &AdminCaller,
        expected_version: u64,
        policy: Option<PolicyDocument>,
    ) -> Result<AccessPolicyView, AccessPolicyUpdateError> {
        // Replacing the whole document can change anything, so it needs the
        // unscoped permission. While no policy is in effect no user reaches
        // this point: users are only admitted under a policy.
        if let AdminCaller::User(user) = caller {
            let root = self
                .current_policy()
                .is_some_and(|current| current.check(user, Action::AccessEdit, None).is_allowed());
            if !root {
                return Err(AccessPolicyUpdateError::Forbidden(
                    "replacing the whole policy needs `access.edit` without resources. \
                     A delegated administrator edits single roles and assignments instead"
                        .to_string(),
                ));
            }
        }
        match self.store(expected_version, policy).await? {
            Ok(view) => Ok(view),
            Err(()) => Err(AccessPolicyUpdateError::Conflict(view(&self.stored()?))),
        }
    }

    async fn validate_policy(
        &self,
        policy: Option<&PolicyDocument>,
    ) -> Result<Vec<String>, AccessPolicyUpdateError> {
        self.validate(policy)
    }

    async fn put_role(
        &self,
        caller: &AdminCaller,
        role: &str,
        spec: RoleSpec,
    ) -> Result<AccessPolicyView, AccessPolicyUpdateError> {
        self.edit(|document, policy| {
            // Both the role as it is and as it would be must be inside the
            // caller's scope. Checking only the new one would let a
            // delegated administrator overwrite a role that reaches outside.
            if let Some(existing) = document.roles.get(role) {
                may_edit_role(caller, policy, role, existing)?;
            }
            may_edit_role(caller, policy, role, &spec)?;
            document.roles.insert(role.to_string(), spec.clone());
            Ok(())
        })
        .await
    }

    async fn delete_role(
        &self,
        caller: &AdminCaller,
        role: &str,
    ) -> Result<AccessPolicyView, AccessPolicyUpdateError> {
        self.edit(|document, policy| {
            let Some(existing) = document.roles.get(role) else {
                return Err(AccessPolicyUpdateError::NotFound(format!(
                    "role `{role}` is not defined"
                )));
            };
            may_edit_role(caller, policy, role, existing)?;
            document.roles.remove(role);
            Ok(())
        })
        .await
    }

    async fn set_user_roles(
        &self,
        caller: &AdminCaller,
        user: &str,
        roles: Vec<String>,
    ) -> Result<AccessPolicyView, AccessPolicyUpdateError> {
        self.edit(|document, policy| {
            let before = document.users.get(user).cloned().unwrap_or_default();
            // Only the roles being added or removed need authorizing. A
            // delegated administrator can then manage their own roles on a
            // user who also holds roles outside their scope.
            let changed = before
                .iter()
                .filter(|role| !roles.contains(role))
                .chain(roles.iter().filter(|role| !before.contains(role)));
            for role in changed {
                // An undefined role is reported by validation with its
                // location, so it is skipped here.
                if let Some(spec) = document.roles.get(role) {
                    may_edit_role(caller, policy, role, spec)?;
                }
            }
            if roles.is_empty() {
                document.users.remove(user);
            } else {
                document.users.insert(user.to_string(), roles.clone());
            }
            Ok(())
        })
        .await
    }

    async fn check(
        &self,
        request: AccessCheckRequest,
    ) -> Result<AccessCheckResult, AccessPolicyUpdateError> {
        let action = Action::parse(&request.action)
            .map_err(|error| AccessPolicyUpdateError::Invalid(vec![error.to_string()]))?;
        let policy = match &request.policy {
            Some(draft) => Some(Policy::compile(draft).map_err(invalid)?),
            None => self.current_policy(),
        };
        let Some(policy) = policy else {
            return Ok(AccessCheckResult {
                allowed: true,
                explanation: "allowed, no access policy is set".to_string(),
            });
        };
        let group = request.group.as_deref().unwrap_or(DEFAULT_GROUP);
        let resource = match (&request.topic, action.is_data()) {
            (Some(topic), true) => Some(Resource::group(topic, group)),
            (None, true) => {
                return Err(AccessPolicyUpdateError::Invalid(vec![format!(
                    "`{action}` applies to topics, so the check needs a topic"
                )]));
            }
            (Some(_), false) => {
                return Err(AccessPolicyUpdateError::Invalid(vec![format!(
                    "`{action}` is an administration action and takes no topic"
                )]));
            }
            (None, false) => None,
        };
        let decision = policy.check(&request.user, action, resource);
        Ok(AccessCheckResult {
            allowed: decision.is_allowed(),
            explanation: decision.to_string(),
        })
    }

    async fn authenticate_user(&self, username: &str, password: &str) -> bool {
        self.current_policy().is_some() && self.users.verify(username, password).await
    }

    async fn is_full_administrator(&self, user: &str) -> bool {
        self.current_policy().is_some_and(|policy| {
            Action::ALL
                .into_iter()
                .all(|action| policy.check(user, action, None).is_allowed())
        })
    }
}
