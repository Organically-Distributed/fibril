//! Access policy management behind the admin API.
//!
//! One service holds every rule about who may change what. It runs over a
//! backend that stores the document: the local store on a standalone broker,
//! or the cluster-authoritative document in coordination.

use std::sync::Arc;

use async_trait::async_trait;
use fibril_admin::{
    AccessAdmin, AccessCheckRequest, AccessCheckResult, AccessEffectiveRequest,
    AccessEffectiveResult, AccessPolicyHistory, AccessPolicyUpdateError, AccessPolicyView,
    AccessTopicActions, AdminCaller, CallerAccess,
};
use fibril_broker::access::{
    Action, DEFAULT_GROUP, Policy, PolicyDocument, Resource, RoleSpec, ScopeRefusal,
};
use fibril_broker::access_store::{
    AccessPolicyManager, AccessStoreError, PolicyChange, PolicyRevision,
};
use fibril_broker::auth_store::{
    TOKEN_PREFIX, TokenStanding, UserStoreManager, split_principal, token_principal,
};
use fibril_coordination_ganglion::{ClusterAccessPolicyUpdateOutcome, GanglionCoordination};

/// Attempts at a read-modify-write of one role or one user's roles before
/// reporting the conflict to the caller.
const EDIT_RETRIES: usize = 8;

/// Queues answered in one effective access request. Each costs one check per
/// data action, so the bound keeps a single request cheap.
const EFFECTIVE_TOPIC_LIMIT: usize = 5000;

/// The stored policy and the version a write must name.
pub struct StoredPolicy {
    version: u64,
    document: Option<PolicyDocument>,
    /// The write that produced this version.
    change: Option<PolicyChange>,
    /// Earlier versions, oldest first.
    history: Vec<PolicyRevision>,
}

impl StoredPolicy {
    fn of(snapshot: &fibril_broker::access_store::AccessSnapshot) -> Self {
        Self {
            version: snapshot.version,
            document: snapshot.document.as_deref().cloned(),
            change: snapshot.change.clone(),
            history: snapshot.history.as_ref().clone(),
        }
    }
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
        change: PolicyChange,
    ) -> Result<StoredPolicy, PolicyWriteError>;
}

/// The standalone backend: the node's own durable store.
pub struct LocalPolicyBackend {
    store: Arc<AccessPolicyManager>,
}

#[async_trait]
impl PolicyBackend for LocalPolicyBackend {
    fn read(&self) -> Result<StoredPolicy, String> {
        Ok(StoredPolicy::of(&self.store.snapshot()))
    }

    async fn write(
        &self,
        expected_version: u64,
        document: Option<PolicyDocument>,
        change: PolicyChange,
    ) -> Result<StoredPolicy, PolicyWriteError> {
        match self.store.replace(expected_version, document, change).await {
            Ok(snapshot) => Ok(StoredPolicy::of(&snapshot)),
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
                change: stored.change,
                history: stored.history,
            },
            // The local history stays out of it: its version numbers are
            // the local store's, not the cluster's.
            None => StoredPolicy {
                version: 0,
                document: self.local.snapshot().document.as_deref().cloned(),
                change: None,
                history: Vec::new(),
            },
        })
    }

    async fn write(
        &self,
        expected_version: u64,
        document: Option<PolicyDocument>,
        change: PolicyChange,
    ) -> Result<StoredPolicy, PolicyWriteError> {
        let outcome = self
            .coordination
            .update_access_policy(expected_version, document.as_ref(), change)
            .await
            .map_err(|err| PolicyWriteError::Failed(err.to_string()))?;
        match outcome {
            ClusterAccessPolicyUpdateOutcome::Stored(stored) => {
                // Apply on this node without waiting for the sync task, so a
                // read straight after the write sees the new policy.
                self.local
                    .adopt_document(stored.cluster_version, stored.stored())
                    .await
                    .map_err(|err| PolicyWriteError::Failed(err.to_string()))?;
                Ok(StoredPolicy {
                    version: stored.cluster_version,
                    document: stored.policy,
                    change: stored.change,
                    history: stored.history,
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

/// The name a change is recorded under.
fn author(caller: &AdminCaller) -> &str {
    match caller {
        AdminCaller::Operator => "operator",
        AdminCaller::User(user) => user,
    }
}

/// Who a signed-in principal acts as: the user, and the roles a service
/// token limits it to.
struct Acting<'a> {
    user: &'a str,
    token_roles: Option<Vec<String>>,
}

impl Acting<'_> {
    fn only_roles(&self) -> Option<Vec<&str>> {
        self.token_roles
            .as_ref()
            .map(|roles| roles.iter().map(String::as_str).collect())
    }

    fn check(&self, policy: &Policy, action: Action) -> bool {
        policy
            .check_with_roles(self.user, self.only_roles().as_deref(), action, None)
            .is_allowed()
    }
}

impl<B: PolicyBackend> AccessAdminService<B> {
    /// Resolve a principal. `None` for a token that was revoked or has
    /// expired, which then holds nothing.
    fn acting<'a>(&self, principal: &'a str) -> Option<Acting<'a>> {
        let (user, token) = split_principal(principal);
        let token_roles = match token {
            None => None,
            Some(id) => match self.users.token_standing(user, id) {
                TokenStanding::Active { roles, .. } => roles,
                TokenStanding::Expired | TokenStanding::Gone => return None,
            },
        };
        Some(Acting { user, token_roles })
    }

    /// Whether a caller may create, change, remove or assign a role. The
    /// operator may always. A user is decided by the policy in effect, and
    /// a token by the roles it carries.
    fn may_edit_role(
        &self,
        caller: &AdminCaller,
        policy: &Policy,
        role: &str,
        spec: &RoleSpec,
    ) -> Result<(), AccessPolicyUpdateError> {
        let AdminCaller::User(principal) = caller else {
            return Ok(());
        };
        let Some(acting) = self.acting(principal) else {
            return Err(AccessPolicyUpdateError::Forbidden(
                "the token this request signed in with is no longer valid".to_string(),
            ));
        };
        policy
            .check_role_edit_with_roles(acting.user, acting.only_roles().as_deref(), spec)
            .map_err(|refusal: ScopeRefusal| {
                AccessPolicyUpdateError::Forbidden(format!("role `{role}`: {refusal}"))
            })
    }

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
        // A service user does not count. It signs in with tokens only, and
        // every token expires, so a policy resting on one would lock itself
        // out in time.
        let can_sign_in = |editor: &String| {
            existing
                .document
                .users
                .get(editor)
                .is_some_and(|user| !user.password_hash.is_empty())
        };
        if existing.document.users.is_empty() || editors.iter().any(can_sign_in) {
            Ok(editors)
        } else {
            Err(AccessPolicyUpdateError::Lockout(
                "the policy would leave no existing user with `access.edit`, so nobody could \
                 change it again. Give at least one existing user who has a password a role \
                 that allows `access.edit` or `*` without resources"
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
        change: PolicyChange,
    ) -> Result<Result<AccessPolicyView, ()>, AccessPolicyUpdateError> {
        self.validate(document.as_ref())?;
        match self.backend.write(expected_version, document, change).await {
            Ok(stored) => Ok(Ok(view(&stored))),
            Err(PolicyWriteError::Conflict) => Ok(Err(())),
            Err(PolicyWriteError::Failed(message)) => Err(AccessPolicyUpdateError::Failed(message)),
        }
    }

    /// Replacing the whole document can change anything, so it needs the
    /// unscoped permission. While no policy is in effect no user reaches
    /// this point: users are only admitted under a policy.
    fn require_root(
        &self,
        caller: &AdminCaller,
        what: &str,
    ) -> Result<(), AccessPolicyUpdateError> {
        let AdminCaller::User(user) = caller else {
            return Ok(());
        };
        let root = self.current_policy().is_some_and(|current| {
            self.acting(user)
                .is_some_and(|acting| acting.check(&current, Action::AccessEdit))
        });
        if root {
            Ok(())
        } else {
            Err(AccessPolicyUpdateError::Forbidden(format!(
                "{what} needs `access.edit` without resources. \
                 A delegated administrator edits single roles and assignments instead"
            )))
        }
    }

    /// Apply an edit to one part of the stored policy. The edit sees the
    /// current document and the compiled policy it must be authorized
    /// against, and is retried from a fresh read when another writer got in
    /// first, so edits to different roles do not collide for the caller.
    async fn edit<F>(
        &self,
        caller: &AdminCaller,
        note: String,
        apply: F,
    ) -> Result<AccessPolicyView, AccessPolicyUpdateError>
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
            let change = PolicyChange::now(author(caller), note.clone());
            if let Ok(view) = self.store(stored.version, Some(document), change).await? {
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
        self.require_root(caller, "replacing the whole policy")?;
        let note = if policy.is_some() {
            "replaced the policy"
        } else {
            "turned access control off"
        };
        let change = PolicyChange::now(author(caller), note);
        match self.store(expected_version, policy, change).await? {
            Ok(view) => Ok(view),
            Err(()) => Err(AccessPolicyUpdateError::Conflict(view(&self.stored()?))),
        }
    }

    async fn history(&self) -> Result<AccessPolicyHistory, String> {
        let stored = self.backend.read()?;
        let mut revisions = stored.history;
        // Newest first, the order a person reads a history in.
        revisions.reverse();
        Ok(AccessPolicyHistory {
            version: stored.version,
            enabled: stored.document.is_some(),
            change: stored.change,
            revisions,
        })
    }

    async fn rollback(
        &self,
        caller: &AdminCaller,
        version: u64,
    ) -> Result<AccessPolicyView, AccessPolicyUpdateError> {
        self.require_root(caller, "rolling the policy back")?;
        for _ in 0..EDIT_RETRIES {
            let stored = self.stored()?;
            let Some(revision) = stored
                .history
                .iter()
                .find(|revision| revision.version == version)
            else {
                return Err(AccessPolicyUpdateError::NotFound(format!(
                    "version {version} is not in the history. \
                     The history keeps the last {} versions before the current one",
                    fibril_broker::access_store::HISTORY_LIMIT
                )));
            };
            // The old policy goes through the same checks as a new one: the
            // users it relied on may be gone since it was written. It is
            // stored as a new version, so the rollback itself can be undone.
            let change =
                PolicyChange::now(author(caller), format!("rolled back to version {version}"));
            if let Ok(view) = self
                .store(stored.version, revision.policy.clone(), change)
                .await?
            {
                return Ok(view);
            }
        }
        Err(AccessPolicyUpdateError::Failed(
            "the access policy kept changing underneath this rollback, try again".to_string(),
        ))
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
        self.edit(caller, format!("saved role {role}"), |document, policy| {
            // Both the role as it is and as it would be must be inside the
            // caller's scope. Checking only the new one would let a
            // delegated administrator overwrite a role that reaches outside.
            if let Some(existing) = document.roles.get(role) {
                self.may_edit_role(caller, policy, role, existing)?;
            }
            self.may_edit_role(caller, policy, role, &spec)?;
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
        self.edit(
            caller,
            format!("deleted role {role}"),
            |document, policy| {
                let Some(existing) = document.roles.get(role) else {
                    return Err(AccessPolicyUpdateError::NotFound(format!(
                        "role `{role}` is not defined"
                    )));
                };
                self.may_edit_role(caller, policy, role, existing)?;
                document.roles.remove(role);
                Ok(())
            },
        )
        .await
    }

    async fn set_user_roles(
        &self,
        caller: &AdminCaller,
        user: &str,
        roles: Vec<String>,
    ) -> Result<AccessPolicyView, AccessPolicyUpdateError> {
        let note = if roles.is_empty() {
            format!("removed {user} from the policy")
        } else {
            format!("set roles of {user} to {}", roles.join(", "))
        };
        self.edit(caller, note, |document, policy| {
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
                    self.may_edit_role(caller, policy, role, spec)?;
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

    async fn effective(
        &self,
        request: AccessEffectiveRequest,
    ) -> Result<AccessEffectiveResult, AccessPolicyUpdateError> {
        if request.topics.len() > EFFECTIVE_TOPIC_LIMIT {
            return Err(AccessPolicyUpdateError::Invalid(vec![format!(
                "at most {EFFECTIVE_TOPIC_LIMIT} topics can be answered in one request"
            )]));
        }
        let policy = match &request.policy {
            Some(draft) => Some(Policy::compile(draft).map_err(invalid)?),
            None => self.current_policy(),
        };
        let Some(policy) = policy else {
            return Ok(AccessEffectiveResult {
                enabled: false,
                access: None,
                topics: Vec::new(),
            });
        };
        let topics = request
            .topics
            .into_iter()
            .map(|entry| {
                let group = entry.group.unwrap_or_else(|| DEFAULT_GROUP.to_string());
                AccessTopicActions {
                    actions: policy.allowed_actions(&request.user, &entry.topic, &group),
                    topic: entry.topic,
                    group,
                }
            })
            .collect();
        Ok(AccessEffectiveResult {
            enabled: true,
            access: Some(policy.effective_access(&request.user)),
            topics,
        })
    }

    async fn authenticate_user(&self, username: &str, password: &str) -> Option<String> {
        self.current_policy()?;
        // As on a client connection: a token is tried first, and one that
        // does not verify falls through to the password check.
        if password.starts_with(TOKEN_PREFIX)
            && let Ok(token_id) = self.users.verify_token(username, password)
        {
            return Some(token_principal(username, &token_id));
        }
        self.users
            .verify(username, password)
            .await
            .then(|| username.to_string())
    }

    async fn authenticate_token(&self, token: &str) -> Option<String> {
        let user = self.users.token_owner(token)?;
        self.authenticate_user(&user, token).await
    }

    async fn still_valid(&self, principal: &str) -> bool {
        self.acting(principal).is_some_and(|acting| {
            self.users
                .snapshot()
                .document
                .users
                .contains_key(acting.user)
        })
    }

    async fn caller_access(&self, principal: &str) -> Option<CallerAccess> {
        let acting = self.acting(principal)?;
        let policy = self.current_policy()?;
        Some(CallerAccess::new(
            Arc::new(policy),
            acting.user.to_string(),
            acting.token_roles,
        ))
    }
}
