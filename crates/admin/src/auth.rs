use axum::http::HeaderMap;
use base64::Engine;
use dashmap::DashMap;
use fibril_util::{AuthHandler, StaticAuthHandler};
use std::sync::Arc;

pub const ADMIN_SESSION_COOKIE: &str = "fibril_admin_session";

/// Who is calling the admin API.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdminCaller {
    /// The configured admin login, or anyone when admin auth is off. It is
    /// outside the access policy: the credential lives in the node's own
    /// configuration, so it stays usable whatever the policy says and is the
    /// way back in after a mistake.
    Operator,
    /// A broker user, limited by the access policy. The value is the
    /// principal: the user name, or the user with a token id for a caller
    /// who signed in with a service token.
    User(String),
}

impl AdminCaller {
    /// The name recorded as the author of a change: the user, or `operator`
    /// for the configured admin login, which has no user name of its own.
    pub fn name(&self) -> &str {
        match self {
            AdminCaller::Operator => "operator",
            AdminCaller::User(name) => name,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct AdminSessions {
    tokens: Arc<DashMap<String, AdminCaller>>,
}

impl AdminSessions {
    pub fn create(&self, caller: AdminCaller) -> String {
        let token = uuid::Uuid::now_v7().to_string();
        self.tokens.insert(token.clone(), caller);
        token
    }

    pub fn remove(&self, token: &str) {
        self.tokens.remove(token);
    }

    pub fn get(&self, token: &str) -> Option<AdminCaller> {
        self.tokens.get(token).map(|entry| entry.value().clone())
    }
}

/// The username and password of a `Basic` authorization header.
pub fn basic_credentials(headers: &HeaderMap) -> Option<(String, String)> {
    let value = headers.get("authorization")?.to_str().ok()?;
    let b64 = value.strip_prefix("Basic ")?;
    let decoded = base64::engine::general_purpose::STANDARD.decode(b64).ok()?;
    let decoded = String::from_utf8(decoded).ok()?;
    let (user, pass) = decoded.split_once(':')?;
    Some((user.to_string(), pass.to_string()))
}

/// Whether the credentials are the configured admin login.
pub async fn verify_operator(auth: &StaticAuthHandler, username: &str, password: &str) -> bool {
    auth.verify(username, password).await
}

pub fn session_cookie(headers: &HeaderMap) -> Option<&str> {
    let cookie = headers.get("cookie")?.to_str().ok()?;
    cookie.split(';').find_map(|entry| {
        let (name, value) = entry.trim().split_once('=')?;
        (name == ADMIN_SESSION_COOKIE).then_some(value)
    })
}

pub fn session_cookie_header(token: &str) -> String {
    format!("{ADMIN_SESSION_COOKIE}={token}; Path=/; HttpOnly; SameSite=Lax")
}

pub fn clear_session_cookie_header() -> String {
    format!("{ADMIN_SESSION_COOKIE}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0")
}
