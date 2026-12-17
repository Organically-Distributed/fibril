//! Broker credential store.
//!
//! Users are cluster-shared data: one document (name to argon2 hash),
//! persisted in the global store the same way the runtime-settings document
//! is, and replicated through coordination in cluster mode. It is a separate
//! document rather than a settings section so password hashes never ride the
//! settings JSON surface (admin API, dashboard) and a settings update can
//! never clobber users. Node-to-node trust is deliberately NOT derived from
//! this store - nodes authenticate with the cluster secret, users are data
//! that replicates after membership trust exists.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};

use argon2::Argon2;
use argon2::password_hash::{
    PasswordHash, PasswordHasher, PasswordVerifier, SaltString,
    rand_core::{OsRng, RngCore},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use stroma_core::{GlobalKey, GlobalStore, PutOutcome, StromaError};
use tokio::sync::watch;

use fibril_util::unix_millis;

const USERS_NAMESPACE: &str = "fibril";
const USERS_KEY: &str = "auth_users";
/// Bounded CAS retries for concurrent user edits before reporting conflict.
const UPDATE_RETRIES: usize = 8;

#[derive(Debug, thiserror::Error)]
pub enum UserStoreError {
    #[error("user store storage error: {0}")]
    Storage(#[from] StromaError),
    #[error("user store document could not be decoded: {0}")]
    Decode(String),
    #[error("user store document could not be encoded: {0}")]
    Encode(String),
    #[error("password hashing failed: {0}")]
    Hash(String),
    #[error("user store update conflicted repeatedly, try again")]
    Conflict,
    #[error("unknown user `{0}`")]
    UnknownUser(String),
    #[error("invalid username: {0}")]
    InvalidUsername(String),
    #[error("user `{0}` already exists")]
    UserExists(String),
    #[error("user `{user}` has no token `{id}`")]
    UnknownToken { user: String, id: String },
    #[error(
        "user `{0}` already has {MAX_TOKENS_PER_USER} tokens, revoke one before creating another"
    )]
    TooManyTokens(String),
}

/// What every token starts with. It tells a token from a password at login,
/// and makes a leaked one recognizable to secret scanners.
pub const TOKEN_PREFIX: &str = "fbt_";
/// Tokens one user can hold. The user document is replicated whole, so its
/// size is kept bounded.
pub const MAX_TOKENS_PER_USER: usize = 32;
/// Marks a principal as a token login, see [`token_principal`].
const TOKEN_PRINCIPAL_MARK: &str = " token:";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserRecord {
    /// Argon2 hash in PHC string format. Never a plaintext password. Empty
    /// for a service user, which has no password and logs in with tokens or
    /// a client certificate only.
    pub password_hash: String,
    pub created_ms: u64,
    pub updated_ms: u64,
    /// Service tokens by id.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub tokens: BTreeMap<String, TokenRecord>,
}

/// One service token as stored. The token text itself is never kept.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenRecord {
    /// SHA-256 of the secret part, in hex. The secret is 32 random bytes,
    /// so there is nothing for a slow password hash to protect against
    /// guessing, and a fast hash keeps logins cheap.
    pub secret_hash: String,
    #[serde(default)]
    pub label: String,
    /// The roles the token is limited to. `None` carries every role of its
    /// user. A role the user no longer holds gives the token nothing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub roles: Option<Vec<String>>,
    pub created_ms: u64,
    /// Who created the token, as the admin API names its callers.
    #[serde(default)]
    pub created_by: String,
    pub expires_ms: u64,
}

/// A freshly made token. `text` is what the service presents as its
/// password, and this is the only time it exists outside the service.
pub struct NewToken {
    pub id: String,
    pub text: String,
    pub record: TokenRecord,
}

impl TokenRecord {
    /// Make a token. The id is public and names the token in listings, in
    /// the audit and when revoking. The secret is the proof.
    pub fn mint(
        label: &str,
        roles: Option<Vec<String>>,
        created_by: &str,
        expires_ms: u64,
    ) -> NewToken {
        let mut id = [0u8; 6];
        let mut secret = [0u8; 32];
        OsRng.fill_bytes(&mut id);
        OsRng.fill_bytes(&mut secret);
        let id = hex(&id);
        let secret = hex(&secret);
        NewToken {
            text: format!("{TOKEN_PREFIX}{id}_{secret}"),
            record: TokenRecord {
                secret_hash: hash_token_secret(&secret),
                label: label.to_string(),
                roles,
                created_ms: unix_millis(),
                created_by: created_by.to_string(),
                expires_ms,
            },
            id,
        }
    }
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes.iter().fold(String::new(), |mut out, byte| {
        let _ = write!(out, "{byte:02x}");
        out
    })
}

fn hash_token_secret(secret: &str) -> String {
    hex(&Sha256::digest(secret.as_bytes()))
}

/// The id and secret of a token text, or `None` when it is not shaped like
/// a token.
fn parse_token(text: &str) -> Option<(&str, &str)> {
    let (id, secret) = text.strip_prefix(TOKEN_PREFIX)?.split_once('_')?;
    (!id.is_empty() && !secret.is_empty()).then_some((id, secret))
}

/// The principal of a connection that logged in with a token: the user and
/// the token id in one string.
///
/// The id travels inside the principal because the principal is what every
/// access check, the audit and a forwarded session already carry. A check
/// can then apply the token's role limit and notice a revoked token wherever
/// it runs, including on another broker of the cluster, with no extra state
/// to keep in step. Usernames cannot contain whitespace, so the form is
/// never mistaken for a user.
pub fn token_principal(user: &str, token_id: &str) -> String {
    format!("{user}{TOKEN_PRINCIPAL_MARK}{token_id}")
}

/// The user of a principal, and the token id when it is a token login.
pub fn split_principal(principal: &str) -> (&str, Option<&str>) {
    match principal.split_once(TOKEN_PRINCIPAL_MARK) {
        Some((user, token_id)) => (user, Some(token_id)),
        None => (principal, None),
    }
}

/// Whether a principal is a token login. Cheap enough for the publish path.
pub fn is_token_principal(principal: &str) -> bool {
    principal.contains(TOKEN_PRINCIPAL_MARK)
}

/// Where a token stands right now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokenStanding {
    Active {
        roles: Option<Vec<String>>,
        expires_ms: u64,
    },
    Expired,
    /// Revoked, or its user was removed.
    Gone,
}

/// Why a token was not accepted at login.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenRefusal {
    /// Not a token of this user. Also the answer for a wrong secret, so a
    /// caller cannot learn which ids exist.
    Invalid,
    Expired,
}

/// Listing entry for a token: everything but the hash.
#[derive(Debug, Clone, Serialize)]
pub struct TokenInfo {
    pub id: String,
    pub label: String,
    pub roles: Option<Vec<String>>,
    pub created_ms: u64,
    pub created_by: String,
    pub expires_ms: u64,
    pub expired: bool,
    /// The last login with the token on the node that answers, since that
    /// node started. `None` when there was none.
    pub last_used_ms: Option<u64>,
}

impl UserDocument {
    /// Add a user with no password. Such a user logs in with tokens or a
    /// client certificate.
    pub fn add_service_user(&mut self, username: &str) -> Result<(), UserStoreError> {
        let username = validate_username(username)?;
        if self.users.contains_key(&username) {
            return Err(UserStoreError::UserExists(username));
        }
        let now = unix_millis();
        self.users.insert(
            username,
            UserRecord {
                password_hash: String::new(),
                created_ms: now,
                updated_ms: now,
                tokens: BTreeMap::new(),
            },
        );
        Ok(())
    }

    pub fn add_token(
        &mut self,
        username: &str,
        id: &str,
        record: TokenRecord,
    ) -> Result<(), UserStoreError> {
        let user = self
            .users
            .get_mut(username)
            .ok_or_else(|| UserStoreError::UnknownUser(username.to_string()))?;
        // Expired tokens are dropped here, so they do not count against the
        // limit and the document does not collect them forever.
        let now = unix_millis();
        user.tokens.retain(|_, token| token.expires_ms > now);
        if user.tokens.len() >= MAX_TOKENS_PER_USER {
            return Err(UserStoreError::TooManyTokens(username.to_string()));
        }
        user.tokens.insert(id.to_string(), record);
        Ok(())
    }

    pub fn revoke_token(&mut self, username: &str, id: &str) -> Result<(), UserStoreError> {
        let user = self
            .users
            .get_mut(username)
            .ok_or_else(|| UserStoreError::UnknownUser(username.to_string()))?;
        match user.tokens.remove(id) {
            Some(_) => Ok(()),
            None => Err(UserStoreError::UnknownToken {
                user: username.to_string(),
                id: id.to_string(),
            }),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct UserDocument {
    pub users: BTreeMap<String, UserRecord>,
}

/// Listing entry for admin surfaces: identity and timestamps, no hash.
#[derive(Debug, Clone, Serialize)]
pub struct UserInfo {
    pub username: String,
    pub created_ms: u64,
    pub updated_ms: u64,
    pub has_password: bool,
    /// Tokens that have not expired.
    pub tokens: usize,
}

#[derive(Debug, Clone)]
pub struct UserSnapshot {
    pub version: u64,
    pub document: Arc<UserDocument>,
}

/// Durable user store with a watch snapshot for lock-free verification.
pub struct UserStoreManager {
    store: Arc<GlobalStore>,
    current: watch::Sender<UserSnapshot>,
    /// Last login per user and token id. Kept in memory on each node: a
    /// write to the replicated document on every login would turn a
    /// reconnect storm into a write storm.
    token_last_used: Mutex<HashMap<(String, String), u64>>,
}

impl UserStoreManager {
    /// Load the user document, seeding it with the given plaintext
    /// credentials only when no document exists yet (first boot). After
    /// that the persisted document owns the users, matching runtime
    /// settings semantics.
    pub async fn load_from_stroma_engine(
        engine: &crate::queue_engine::StromaEngine,
        seed: &[(String, String)],
    ) -> Result<Self, UserStoreError> {
        let store = engine.global_store().await?;
        Self::load_from_store(store, seed).await
    }

    pub async fn load_from_store(
        store: Arc<GlobalStore>,
        seed: &[(String, String)],
    ) -> Result<Self, UserStoreError> {
        let key = users_key();
        let mut loaded = store.get(&key).await?;
        if loaded.is_none() && !seed.is_empty() {
            let mut document = UserDocument::default();
            let now = unix_millis();
            for (username, password) in seed {
                let username = validate_username(username)?;
                document.users.insert(
                    username,
                    UserRecord {
                        password_hash: hash_password(password)?,
                        created_ms: now,
                        updated_ms: now,
                        tokens: BTreeMap::new(),
                    },
                );
            }
            let bytes = encode_document(&document)?;
            match store.put(key.clone(), bytes, Some(0)).await? {
                PutOutcome::Stored { .. } => {}
                // Another loader seeded concurrently, adopt what it stored.
                PutOutcome::Conflict { .. } => {}
            }
            loaded = store.get(&key).await?;
        }

        let snapshot = match loaded {
            Some(value) => UserSnapshot {
                version: value.version,
                document: Arc::new(decode_document(&value.bytes)?),
            },
            None => UserSnapshot {
                version: 0,
                document: Arc::new(UserDocument::default()),
            },
        };
        let (current, _) = watch::channel(snapshot);
        Ok(Self {
            store,
            current,
            token_last_used: Mutex::new(HashMap::new()),
        })
    }

    pub fn snapshot(&self) -> UserSnapshot {
        self.current.borrow().clone()
    }

    /// The version of the user document, without cloning it.
    pub fn version(&self) -> u64 {
        self.current.borrow().version
    }

    /// The user a token belongs to, found by the token's id. A caller that
    /// presents a token alone, with no user name beside it, is identified
    /// this way before the token is verified as usual. The id is not a
    /// secret, so finding the user proves nothing by itself.
    pub fn token_owner(&self, text: &str) -> Option<String> {
        let (id, _) = parse_token(text)?;
        let current = self.current.borrow();
        current
            .document
            .users
            .iter()
            .find(|(_, user)| user.tokens.contains_key(id))
            .map(|(name, _)| name.clone())
    }

    /// Check a token presented as the password of `username`. Returns the
    /// token id.
    pub fn verify_token(&self, username: &str, text: &str) -> Result<String, TokenRefusal> {
        let (id, secret) = parse_token(text).ok_or(TokenRefusal::Invalid)?;
        let presented = hash_token_secret(secret);
        let (stored, expires_ms) = {
            let current = self.current.borrow();
            let token = current
                .document
                .users
                .get(username)
                .and_then(|user| user.tokens.get(id))
                .ok_or(TokenRefusal::Invalid)?;
            (token.secret_hash.clone(), token.expires_ms)
        };
        if !constant_time_eq(presented.as_bytes(), stored.as_bytes()) {
            return Err(TokenRefusal::Invalid);
        }
        let now = unix_millis();
        if expires_ms <= now {
            return Err(TokenRefusal::Expired);
        }
        if let Ok(mut used) = self.token_last_used.lock() {
            used.insert((username.to_string(), id.to_string()), now);
        }
        Ok(id.to_string())
    }

    /// Where a token stands, for checks on a connection that logged in with
    /// it earlier.
    pub fn token_standing(&self, username: &str, id: &str) -> TokenStanding {
        let current = self.current.borrow();
        match current
            .document
            .users
            .get(username)
            .and_then(|user| user.tokens.get(id))
        {
            None => TokenStanding::Gone,
            Some(token) if token.expires_ms <= unix_millis() => TokenStanding::Expired,
            Some(token) => TokenStanding::Active {
                roles: token.roles.clone(),
                expires_ms: token.expires_ms,
            },
        }
    }

    /// The tokens of a user, newest first, or `None` for an unknown user.
    pub fn list_tokens(&self, username: &str) -> Option<Vec<TokenInfo>> {
        let now = unix_millis();
        let used = self.token_last_used.lock().ok();
        let current = self.current.borrow();
        let user = current.document.users.get(username)?;
        let mut tokens: Vec<TokenInfo> = user
            .tokens
            .iter()
            .map(|(id, token)| TokenInfo {
                id: id.clone(),
                label: token.label.clone(),
                roles: token.roles.clone(),
                created_ms: token.created_ms,
                created_by: token.created_by.clone(),
                expires_ms: token.expires_ms,
                expired: token.expires_ms <= now,
                last_used_ms: used
                    .as_ref()
                    .and_then(|used| used.get(&(username.to_string(), id.clone())).copied()),
            })
            .collect();
        tokens.sort_by(|a, b| b.created_ms.cmp(&a.created_ms).then(a.id.cmp(&b.id)));
        Some(tokens)
    }

    pub async fn add_service_user(&self, username: &str) -> Result<(), UserStoreError> {
        let username = username.to_string();
        self.mutate(move |document| document.add_service_user(&username))
            .await
    }

    pub async fn add_token(
        &self,
        username: &str,
        id: &str,
        record: TokenRecord,
    ) -> Result<(), UserStoreError> {
        let (username, id) = (username.to_string(), id.to_string());
        self.mutate(move |document| document.add_token(&username, &id, record.clone()))
            .await
    }

    pub async fn revoke_token(&self, username: &str, id: &str) -> Result<(), UserStoreError> {
        let (username, id) = (username.to_string(), id.to_string());
        self.mutate(move |document| document.revoke_token(&username, &id))
            .await
    }

    /// Verify credentials against the current document. Argon2 verification
    /// is CPU-bound, so it runs on the blocking pool: authentication is a
    /// per-connection cold path and must not stall the runtime under a
    /// connection storm.
    pub async fn verify(&self, username: &str, password: &str) -> bool {
        let Some(record) = self.current.borrow().document.users.get(username).cloned() else {
            return false;
        };
        // A service user has no password, and nothing typed matches that.
        if record.password_hash.is_empty() {
            return false;
        }
        let password = password.to_string();
        tokio::task::spawn_blocking(move || {
            PasswordHash::new(&record.password_hash)
                .map(|hash| {
                    Argon2::default()
                        .verify_password(password.as_bytes(), &hash)
                        .is_ok()
                })
                .unwrap_or(false)
        })
        .await
        .unwrap_or(false)
    }

    /// Whether any users exist. Gates behavior like the loopback-only
    /// default-credentials rule.
    pub fn has_users(&self) -> bool {
        !self.current.borrow().document.users.is_empty()
    }

    pub fn list(&self) -> Vec<UserInfo> {
        let now = unix_millis();
        self.current
            .borrow()
            .document
            .users
            .iter()
            .map(|(username, record)| UserInfo {
                username: username.clone(),
                created_ms: record.created_ms,
                updated_ms: record.updated_ms,
                has_password: !record.password_hash.is_empty(),
                tokens: record
                    .tokens
                    .values()
                    .filter(|token| token.expires_ms > now)
                    .count(),
            })
            .collect()
    }

    /// Create or update a user (idempotent on the name, replaces the hash).
    pub async fn upsert_user(&self, username: &str, password: &str) -> Result<(), UserStoreError> {
        let username = validate_username(username)?;
        let password_hash = hash_password(password)?;
        self.mutate(move |document| {
            let now = unix_millis();
            document
                .users
                .entry(username.clone())
                .and_modify(|record| {
                    record.password_hash = password_hash.clone();
                    record.updated_ms = now;
                })
                .or_insert_with(|| UserRecord {
                    password_hash: password_hash.clone(),
                    created_ms: now,
                    updated_ms: now,
                    tokens: BTreeMap::new(),
                });
            Ok(())
        })
        .await
    }

    pub async fn remove_user(&self, username: &str) -> Result<(), UserStoreError> {
        let username = username.to_string();
        self.mutate(move |document| {
            if document.users.remove(&username).is_none() {
                return Err(UserStoreError::UnknownUser(username.clone()));
            }
            Ok(())
        })
        .await
    }

    /// Apply a document edit under CAS, retrying on concurrent writers.
    async fn mutate<F>(&self, edit: F) -> Result<(), UserStoreError>
    where
        F: Fn(&mut UserDocument) -> Result<(), UserStoreError>,
    {
        let key = users_key();
        for _ in 0..UPDATE_RETRIES {
            let current = self.store.get(&key).await?;
            let (version, mut document) = match &current {
                Some(value) => (value.version, decode_document(&value.bytes)?),
                None => (0, UserDocument::default()),
            };
            edit(&mut document)?;
            let bytes = encode_document(&document)?;
            match self.store.put(key.clone(), bytes, Some(version)).await? {
                PutOutcome::Stored { version } => {
                    self.current.send_replace(UserSnapshot {
                        version,
                        document: Arc::new(document),
                    });
                    return Ok(());
                }
                PutOutcome::Conflict { .. } => continue,
            }
        }
        Err(UserStoreError::Conflict)
    }

    /// Replace the local snapshot with a document decided elsewhere (the
    /// cluster-authoritative copy in coordination), persisting it locally.
    pub async fn adopt_document(
        &self,
        version: u64,
        document: UserDocument,
    ) -> Result<(), UserStoreError> {
        let key = users_key();
        let bytes = encode_document(&document)?;
        // Unconditional put: coordination owns the decision, local storage
        // is a durable cache of it.
        self.store.put(key, bytes, None).await?;
        self.current.send_replace(UserSnapshot {
            version,
            document: Arc::new(document),
        });
        Ok(())
    }
}

fn users_key() -> GlobalKey {
    GlobalKey {
        namespace: USERS_NAMESPACE.to_string(),
        key: USERS_KEY.to_string(),
    }
}

fn encode_document(document: &UserDocument) -> Result<Vec<u8>, UserStoreError> {
    serde_json::to_vec(document).map_err(|err| UserStoreError::Encode(err.to_string()))
}

fn decode_document(bytes: &[u8]) -> Result<UserDocument, UserStoreError> {
    serde_json::from_slice(bytes).map_err(|err| UserStoreError::Decode(err.to_string()))
}

pub fn hash_password(password: &str) -> Result<String, UserStoreError> {
    let salt = SaltString::generate(&mut OsRng);
    Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map(|hash| hash.to_string())
        .map_err(|err| UserStoreError::Hash(err.to_string()))
}

pub fn validate_username(username: &str) -> Result<String, UserStoreError> {
    let trimmed = username.trim();
    if trimmed.is_empty() {
        return Err(UserStoreError::InvalidUsername(
            "username must not be empty".to_string(),
        ));
    }
    if trimmed.len() > 128 {
        return Err(UserStoreError::InvalidUsername(
            "username must be at most 128 bytes".to_string(),
        ));
    }
    if trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(UserStoreError::InvalidUsername(
            "username must not contain whitespace or control characters".to_string(),
        ));
    }
    if trimmed.starts_with('@') {
        return Err(UserStoreError::InvalidUsername(
            "usernames starting with @ are reserved for node principals".to_string(),
        ));
    }
    Ok(trimmed.to_string())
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

    #[tokio::test]
    async fn seeds_only_an_empty_store_and_verifies() {
        let (store, _dir) = open_store("auth-seed").await;
        let manager = UserStoreManager::load_from_store(
            store.clone(),
            &[("admin".to_string(), "first-password".to_string())],
        )
        .await
        .expect("load");

        assert!(manager.verify("admin", "first-password").await);
        assert!(!manager.verify("admin", "wrong").await);
        assert!(!manager.verify("ghost", "first-password").await);

        // A reload with a different seed keeps the persisted document.
        let manager = UserStoreManager::load_from_store(
            store,
            &[("admin".to_string(), "other-password".to_string())],
        )
        .await
        .expect("reload");
        assert!(manager.verify("admin", "first-password").await);
        assert!(!manager.verify("admin", "other-password").await);
    }

    #[tokio::test]
    async fn upsert_and_remove_round_trip() {
        let (store, _dir) = open_store("auth-crud").await;
        let manager = UserStoreManager::load_from_store(store, &[])
            .await
            .expect("load");
        assert!(!manager.has_users());

        manager
            .upsert_user("worker", "secret-1")
            .await
            .expect("create");
        assert!(manager.has_users());
        assert!(manager.verify("worker", "secret-1").await);

        manager
            .upsert_user("worker", "secret-2")
            .await
            .expect("rotate");
        assert!(manager.verify("worker", "secret-2").await);
        assert!(!manager.verify("worker", "secret-1").await);
        assert_eq!(manager.list().len(), 1);

        manager.remove_user("worker").await.expect("remove");
        assert!(!manager.verify("worker", "secret-2").await);
        assert!(matches!(
            manager.remove_user("worker").await,
            Err(UserStoreError::UnknownUser(_))
        ));
    }

    #[tokio::test]
    async fn snapshot_and_list_never_expose_hashes() {
        let (store, _dir) = open_store("auth-list").await;
        let manager = UserStoreManager::load_from_store(store, &[])
            .await
            .expect("load");
        manager.upsert_user("ops", "hunter2").await.expect("create");

        let listed = serde_json::to_string(&manager.list()).expect("encode listing");
        assert!(!listed.contains("hash"), "{listed}");
        assert!(!listed.to_lowercase().contains("argon2"), "{listed}");
    }

    #[tokio::test]
    async fn a_token_logs_in_until_it_expires_or_is_revoked() {
        let (store, _dir) = open_store("auth-token").await;
        let manager = UserStoreManager::load_from_store(store.clone(), &[])
            .await
            .expect("load");
        manager.add_service_user("billing").await.expect("create");
        assert!(matches!(
            manager.add_service_user("billing").await,
            Err(UserStoreError::UserExists(_))
        ));
        // No password means no password login, whatever is typed.
        assert!(!manager.verify("billing", "").await);
        assert!(!manager.verify("billing", "anything").await);

        let far = unix_millis() + 60_000;
        let minted = TokenRecord::mint("ci", Some(vec!["reader".to_string()]), "operator", far);
        assert!(minted.text.starts_with(TOKEN_PREFIX));
        manager
            .add_token("billing", &minted.id, minted.record.clone())
            .await
            .expect("add token");

        assert_eq!(
            manager.verify_token("billing", &minted.text),
            Ok(minted.id.clone())
        );
        // The token belongs to one user, and a changed secret is refused
        // like an unknown id.
        assert_eq!(
            manager.verify_token("other", &minted.text),
            Err(TokenRefusal::Invalid)
        );
        assert_eq!(
            manager.verify_token("billing", &format!("{}0", minted.text)),
            Err(TokenRefusal::Invalid)
        );
        assert_eq!(
            manager.verify_token("billing", "fbt_nope"),
            Err(TokenRefusal::Invalid)
        );
        assert_eq!(
            manager.token_standing("billing", &minted.id),
            TokenStanding::Active {
                roles: Some(vec!["reader".to_string()]),
                expires_ms: far
            }
        );

        // The listing shows the use and never the hash or the text.
        let listed = manager.list_tokens("billing").expect("known user");
        assert_eq!(listed.len(), 1);
        assert!(listed[0].last_used_ms.is_some());
        let json = serde_json::to_string(&listed).expect("encode");
        assert!(!json.contains(&minted.record.secret_hash), "{json}");
        assert!(!json.contains("hash"), "{json}");
        assert!(manager.list_tokens("ghost").is_none());
        assert_eq!(manager.list()[0].tokens, 1);
        assert!(!manager.list()[0].has_password);

        // Tokens survive a reload and a password being set.
        manager
            .upsert_user("billing", "pw")
            .await
            .expect("password");
        let reloaded = UserStoreManager::load_from_store(store, &[])
            .await
            .expect("reload");
        assert!(reloaded.verify_token("billing", &minted.text).is_ok());

        let stale = TokenRecord::mint("old", None, "operator", unix_millis().saturating_sub(1));
        manager
            .add_token("billing", &stale.id, stale.record)
            .await
            .expect("add expired token");
        assert_eq!(
            manager.verify_token("billing", &stale.text),
            Err(TokenRefusal::Expired)
        );
        assert_eq!(
            manager.token_standing("billing", &stale.id),
            TokenStanding::Expired
        );

        manager
            .revoke_token("billing", &minted.id)
            .await
            .expect("revoke");
        assert_eq!(
            manager.verify_token("billing", &minted.text),
            Err(TokenRefusal::Invalid)
        );
        assert_eq!(
            manager.token_standing("billing", &minted.id),
            TokenStanding::Gone
        );
        assert!(matches!(
            manager.revoke_token("billing", &minted.id).await,
            Err(UserStoreError::UnknownToken { .. })
        ));
    }

    #[test]
    fn the_token_limit_does_not_count_expired_tokens() {
        let mut document = UserDocument::default();
        document.add_service_user("svc").expect("create");
        let now = unix_millis();
        let expired = TokenRecord::mint("", None, "operator", now.saturating_sub(1));
        document
            .add_token("svc", &expired.id, expired.record)
            .expect("add expired");
        for _ in 0..MAX_TOKENS_PER_USER {
            let token = TokenRecord::mint("", None, "operator", now + 60_000);
            document
                .add_token("svc", &token.id, token.record)
                .expect("under the limit");
        }
        assert_eq!(document.users["svc"].tokens.len(), MAX_TOKENS_PER_USER);
        let one_more = TokenRecord::mint("", None, "operator", now + 60_000);
        assert!(matches!(
            document.add_token("svc", &one_more.id, one_more.record),
            Err(UserStoreError::TooManyTokens(_))
        ));
    }

    #[test]
    fn a_stored_user_without_tokens_still_decodes() {
        let document = decode_document(
            br#"{"users":{"ops":{"password_hash":"x","created_ms":1,"updated_ms":2}}}"#,
        )
        .expect("decode");
        assert!(document.users["ops"].tokens.is_empty());
        // And encodes back without the field, so older nodes read it.
        let encoded = String::from_utf8(encode_document(&document).expect("encode")).expect("utf8");
        assert!(!encoded.contains("tokens"), "{encoded}");
    }

    #[test]
    fn a_token_principal_splits_back_into_user_and_token() {
        let principal = token_principal("billing", "ab12");
        assert!(is_token_principal(&principal));
        assert_eq!(split_principal(&principal), ("billing", Some("ab12")));
        assert!(!is_token_principal("billing"));
        assert_eq!(split_principal("billing"), ("billing", None));
        // The form can never be a username.
        assert!(validate_username(&principal).is_err());
    }

    #[test]
    fn usernames_are_validated() {
        assert!(validate_username("worker").is_ok());
        assert!(validate_username("  padded  ").is_ok());
        assert!(validate_username("").is_err());
        assert!(validate_username("two words").is_err());
        assert!(validate_username(&"x".repeat(200)).is_err());
    }
}

/// Reserved username for node-to-node connections, authenticated with the
/// cluster shared secret rather than a stored user. Real usernames cannot
/// start with `@`, so it can never collide.
pub const NODE_PRINCIPAL: &str = "@node";
/// Built-in default credentials, accepted from loopback only.
pub const DEFAULT_USERNAME: &str = "fibril";
pub const DEFAULT_PASSWORD: &str = "fibril";

/// Broker AUTH handler over the user store.
///
/// Decision order: the node principal against the cluster secret, then
/// stored users (from any peer), then the built-in default pair from
/// loopback only - the RabbitMQ guest model, so localhost development works
/// out of the box while remote access requires a real user.
#[derive(Clone)]
pub struct StoreAuthHandler {
    users: Arc<UserStoreManager>,
    allow_default_loopback: bool,
    cluster_secret: Option<Arc<str>>,
}

impl StoreAuthHandler {
    pub fn new(
        users: Arc<UserStoreManager>,
        allow_default_loopback: bool,
        cluster_secret: Option<Arc<str>>,
    ) -> Self {
        Self {
            users,
            allow_default_loopback,
            cluster_secret,
        }
    }
}

#[async_trait::async_trait]
impl fibril_util::AuthHandler for StoreAuthHandler {
    /// Context-free verification treats the peer as remote, so only stored
    /// users and the node principal can pass.
    async fn verify(&self, username: &str, password: &str) -> bool {
        matches!(
            self.decide(username, password, None).await,
            fibril_util::AuthDecision::Allow | fibril_util::AuthDecision::AllowAs { .. }
        )
    }

    async fn decide(
        &self,
        username: &str,
        password: &str,
        peer: Option<std::net::IpAddr>,
    ) -> fibril_util::AuthDecision {
        use fibril_util::AuthDecision;

        let deny = |message: &str| AuthDecision::Deny {
            message: message.to_string(),
        };

        if username == NODE_PRINCIPAL {
            return match &self.cluster_secret {
                Some(secret) if constant_time_eq(password.as_bytes(), secret.as_bytes()) => {
                    AuthDecision::Allow
                }
                Some(_) => deny("invalid node credentials"),
                None => deny(
                    "this node has no cluster secret configured. Generate one with \
                     fibrilctl secret generate and distribute the same secret to \
                     every node (FIBRIL_CLUSTER_SECRET, coordination.secret_path, \
                     or <data_dir>/node/cluster.secret)",
                ),
            };
        }

        // A token is presented as the password. One that does not verify
        // falls through to the password check, so a password that happens
        // to start like a token still works.
        if password.starts_with(TOKEN_PREFIX) {
            match self.users.verify_token(username, password) {
                Ok(token_id) => {
                    return AuthDecision::AllowAs {
                        principal: token_principal(username, &token_id),
                    };
                }
                Err(TokenRefusal::Expired) => {
                    return deny("this token has expired, create a new one for the service");
                }
                Err(TokenRefusal::Invalid) => {}
            }
        }

        if self.users.snapshot().document.users.contains_key(username) {
            return if self.users.verify(username, password).await {
                AuthDecision::Allow
            } else {
                deny("invalid credentials")
            };
        }

        if self.allow_default_loopback
            && username == DEFAULT_USERNAME
            && password == DEFAULT_PASSWORD
        {
            return match peer {
                Some(ip) if ip.is_loopback() => AuthDecision::Allow,
                _ => deny(
                    "default credentials are accepted from loopback only. Create a \
                     user for remote access: fibrilctl user add <name>, or the \
                     dashboard settings page",
                ),
            };
        }

        // Burn a hash verification for unknown users too, so response timing
        // does not reveal whether a username exists.
        dummy_verify(password).await;
        deny("invalid credentials")
    }

    /// A certificate identity authenticates as a user only when that user
    /// exists: the store stays the single authority on who exists, the
    /// certificate replaces the password proof. The node principal cannot
    /// be claimed this way (identity extraction already drops the @
    /// namespace; this guards the invariant even if a caller bypasses it).
    async fn decide_certificate(&self, identity: &str) -> fibril_util::AuthDecision {
        if !identity.starts_with('@') && self.users.snapshot().document.users.contains_key(identity)
        {
            return fibril_util::AuthDecision::Allow;
        }
        fibril_util::AuthDecision::Deny {
            message: format!("certificate identity `{identity}` does not name an existing user"),
        }
    }
}

/// Length-guarded constant-time byte comparison for the cluster secret.
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len()
        && a.iter()
            .zip(b.iter())
            .fold(0u8, |acc, (x, y)| acc | (x ^ y))
            == 0
}

async fn dummy_verify(password: &str) {
    static DUMMY_HASH: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    let hash = DUMMY_HASH
        .get_or_init(|| hash_password("fibril-timing-pad").unwrap_or_default())
        .clone();
    let password = password.to_string();
    let _ = tokio::task::spawn_blocking(move || {
        if let Ok(parsed) = PasswordHash::new(&hash) {
            let _ = Argon2::default().verify_password(password.as_bytes(), &parsed);
        }
    })
    .await;
}

#[cfg(test)]
mod handler_tests {
    use super::*;
    use fibril_util::{AuthDecision, AuthHandler};
    use std::net::{IpAddr, Ipv4Addr};
    use stroma_core::{KeratinConfig, SnapshotConfig, Stroma, StromaKeratinConfig, test_dir};

    const LOOPBACK: Option<IpAddr> = Some(IpAddr::V4(Ipv4Addr::LOCALHOST));
    const REMOTE: Option<IpAddr> = Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 9)));

    async fn handler(tag: &str, secret: Option<&str>) -> (StoreAuthHandler, stroma_core::TempDir) {
        let dir = test_dir!(tag);
        let stroma = Stroma::open(
            &dir.root,
            StromaKeratinConfig::from_message_log(KeratinConfig::test_default()),
            SnapshotConfig::default(),
        )
        .await
        .expect("open stroma");
        let store = stroma.global_store().await.expect("global store");
        let users = Arc::new(
            UserStoreManager::load_from_store(store, &[])
                .await
                .expect("load users"),
        );
        (
            StoreAuthHandler::new(users.clone(), true, secret.map(Arc::from)),
            dir,
        )
    }

    fn allowed(decision: &AuthDecision) -> bool {
        matches!(decision, AuthDecision::Allow)
    }

    #[tokio::test]
    async fn default_credentials_are_loopback_only_with_a_guide() {
        let (auth, _dir) = handler("decide-default", None).await;
        assert!(allowed(&auth.decide("fibril", "fibril", LOOPBACK).await));

        let denied = auth.decide("fibril", "fibril", REMOTE).await;
        let AuthDecision::Deny { message } = denied else {
            panic!("remote default credentials must be denied");
        };
        assert!(message.contains("loopback"), "{message}");
        assert!(message.contains("fibrilctl user add"), "{message}");

        // Unknown peer is treated as remote.
        assert!(!allowed(&auth.decide("fibril", "fibril", None).await));
    }

    #[tokio::test]
    async fn stored_users_work_from_anywhere_and_shadow_the_default_pair() {
        let (auth, _dir) = handler("decide-store", None).await;
        auth.users
            .upsert_user("ops", "real-password")
            .await
            .expect("create");
        assert!(allowed(&auth.decide("ops", "real-password", REMOTE).await));
        assert!(!allowed(&auth.decide("ops", "wrong", LOOPBACK).await));

        // A real user named like the default takes over completely: the
        // built-in pair stops working even from loopback.
        auth.users
            .upsert_user("fibril", "rotated")
            .await
            .expect("shadow");
        assert!(!allowed(&auth.decide("fibril", "fibril", LOOPBACK).await));
        assert!(allowed(&auth.decide("fibril", "rotated", REMOTE).await));
    }

    #[tokio::test]
    async fn node_principal_authenticates_with_the_cluster_secret_only() {
        let (auth, _dir) = handler("decide-node", Some("s3cret-value")).await;
        assert!(allowed(&auth.decide("@node", "s3cret-value", REMOTE).await));
        assert!(!allowed(&auth.decide("@node", "wrong", REMOTE).await));

        let (no_secret, _dir2) = handler("decide-node-none", None).await;
        let AuthDecision::Deny { message } = no_secret.decide("@node", "anything", REMOTE).await
        else {
            panic!("node principal without a secret must be denied");
        };
        assert!(message.contains("fibrilctl secret generate"), "{message}");
    }

    #[tokio::test]
    async fn a_token_is_accepted_as_the_password_and_names_itself_in_the_principal() {
        let (auth, _dir) = handler("decide-token", None).await;
        auth.users
            .add_service_user("billing")
            .await
            .expect("create");
        let minted = TokenRecord::mint("ci", None, "operator", unix_millis() + 60_000);
        auth.users
            .add_token("billing", &minted.id, minted.record)
            .await
            .expect("add token");

        let AuthDecision::AllowAs { principal } =
            auth.decide("billing", &minted.text, REMOTE).await
        else {
            panic!("a valid token must log in");
        };
        assert_eq!(
            split_principal(&principal),
            ("billing", Some(minted.id.as_str()))
        );
        assert!(auth.verify("billing", &minted.text).await);
        assert!(!allowed(
            &auth.decide("billing", "fbt_guess_guess", REMOTE).await
        ));
        assert!(!allowed(&auth.decide("billing", "", REMOTE).await));

        let stale = TokenRecord::mint("old", None, "operator", unix_millis().saturating_sub(1));
        auth.users
            .add_token("billing", &stale.id, stale.record)
            .await
            .expect("add expired");
        let AuthDecision::Deny { message } = auth.decide("billing", &stale.text, REMOTE).await
        else {
            panic!("an expired token must be denied");
        };
        assert!(message.contains("expired"), "{message}");

        // A password that starts like a token is still a password.
        auth.users
            .upsert_user("odd", "fbt_is_my_password")
            .await
            .expect("create");
        assert!(allowed(
            &auth.decide("odd", "fbt_is_my_password", REMOTE).await
        ));
    }

    #[test]
    fn real_usernames_cannot_claim_the_node_namespace() {
        assert!(validate_username("@node").is_err());
        assert!(validate_username("@anything").is_err());
    }
}
