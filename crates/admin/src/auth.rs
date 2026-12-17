use axum::http::HeaderMap;
use base64::Engine;
use dashmap::DashMap;
use fibril_broker::access::{Action, DEFAULT_GROUP, Policy, Resource};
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

/// What one signed-in user may do, by the policy in effect when the request
/// arrived. Built once per request, so a listing can be filtered topic by
/// topic without reading the policy again.
pub struct CallerAccess {
    policy: Arc<Policy>,
    user: String,
    /// The roles a service token limits the caller to.
    only_roles: Option<Vec<String>>,
}

impl CallerAccess {
    pub fn new(policy: Arc<Policy>, user: String, only_roles: Option<Vec<String>>) -> Self {
        Self {
            policy,
            user,
            only_roles,
        }
    }

    fn decide(&self, action: Action, resource: Option<Resource<'_>>) -> Result<(), String> {
        let only: Option<Vec<&str>> = self
            .only_roles
            .as_ref()
            .map(|roles| roles.iter().map(String::as_str).collect());
        let decision = self
            .policy
            .check_with_roles(&self.user, only.as_deref(), action, resource);
        if decision.is_allowed() {
            return Ok(());
        }
        let target = match resource {
            Some(Resource {
                topic,
                group: Some(group),
            }) => format!(" on `{topic}/{group}`"),
            Some(Resource { topic, group: None }) => format!(" on `{topic}`"),
            None => String::new(),
        };
        Err(format!("`{action}`{target} {decision}"))
    }

    fn somewhere(&self, action: Action) -> bool {
        let only: Option<Vec<&str>> = self
            .only_roles
            .as_ref()
            .map(|roles| roles.iter().map(String::as_str).collect());
        self.policy
            .allowed_somewhere(&self.user, only.as_deref(), action)
    }
}

/// An identified caller and what it may do. Every route asks this before
/// acting.
pub struct Permit {
    pub caller: AdminCaller,
    /// `None` for the operator, who is outside the policy.
    access: Option<CallerAccess>,
}

impl Permit {
    pub fn operator() -> Self {
        Self {
            caller: AdminCaller::Operator,
            access: None,
        }
    }

    /// A user. With no `access`, as for a token that is gone, the user may
    /// do nothing.
    pub fn user(principal: String, access: Option<CallerAccess>) -> Self {
        Self {
            caller: AdminCaller::User(principal),
            access,
        }
    }

    pub fn name(&self) -> &str {
        self.caller.name()
    }

    /// Decide an action. The error names the action, the resource and the
    /// rule that decided, fit to return to the caller.
    pub fn check(&self, action: Action, resource: Option<Resource<'_>>) -> Result<(), String> {
        match (&self.caller, &self.access) {
            (AdminCaller::Operator, _) => Ok(()),
            (AdminCaller::User(_), Some(access)) => access.decide(action, resource),
            (AdminCaller::User(_), None) => Err(format!(
                "`{action}` denied, this sign-in is no longer valid"
            )),
        }
    }

    pub fn allows(&self, action: Action) -> bool {
        self.check(action, None).is_ok()
    }

    /// Whether the caller may perform the action on at least one resource.
    /// The dashboard asks this before offering an operation whose topic is
    /// typed in later, such as declaring a queue.
    pub fn allows_somewhere(&self, action: Action) -> bool {
        match (&self.caller, &self.access) {
            (AdminCaller::Operator, _) => true,
            (AdminCaller::User(_), Some(access)) => access.somewhere(action),
            (AdminCaller::User(_), None) => false,
        }
    }

    /// Decide a data action on a queue or stream. As on a client
    /// connection, a queue without a group and a stream are the default
    /// group.
    pub fn check_topic(
        &self,
        action: Action,
        topic: &str,
        group: Option<&str>,
    ) -> Result<(), String> {
        let group = group
            .filter(|group| !group.is_empty())
            .unwrap_or(DEFAULT_GROUP);
        self.check(action, Some(Resource::group(topic, group)))
    }

    pub fn may_view(&self, topic: &str, group: Option<&str>) -> bool {
        self.check_topic(Action::View, topic, group).is_ok()
    }

    /// Whether listings need no filtering for this caller.
    pub fn views_everything(&self) -> bool {
        self.allows(Action::View)
    }

    /// Drop from a listing what the caller may not `view`. A listing is
    /// JSON built elsewhere, so this walks it: an object in an array that
    /// names a `topic` stays only if that topic, with its `group` when one
    /// is given, is viewable. Everything else is kept.
    pub fn filter_listing(&self, value: &mut serde_json::Value) {
        if self.views_everything() {
            return;
        }
        self.filter_value(value);
    }

    fn filter_value(&self, value: &mut serde_json::Value) {
        match value {
            serde_json::Value::Array(items) => {
                items.retain(|item| {
                    let Some(topic) = item.get("topic").and_then(|topic| topic.as_str()) else {
                        return true;
                    };
                    let group = item.get("group").and_then(|group| group.as_str());
                    self.may_view(topic, group)
                });
                for item in items {
                    self.filter_value(item);
                }
            }
            serde_json::Value::Object(fields) => {
                for (_, field) in fields.iter_mut() {
                    self.filter_value(field);
                }
            }
            _ => {}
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

/// The token of an `Authorization: Bearer` header. Clients that can send one
/// header but not a user name with it, as MCP clients do, sign in this way
/// with a service token.
pub fn bearer_token(headers: &HeaderMap) -> Option<&str> {
    let value = headers.get("authorization")?.to_str().ok()?;
    let (scheme, token) = value.split_once(' ')?;
    (scheme.eq_ignore_ascii_case("bearer") && !token.trim().is_empty()).then_some(token.trim())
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
