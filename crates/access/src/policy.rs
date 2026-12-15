//! The validated policy and the check function.

mod effective;

use std::collections::HashMap;
use std::fmt;

use crate::action::{Action, ActionSet, UnknownAction};
use crate::document::{PolicyDocument, RoleSpec, RuleSpec};
use crate::name::{NameError, validate_name};
use crate::pattern::{Pattern, PatternError};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Effect {
    Allow,
    Deny,
}

impl fmt::Display for Effect {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Effect::Allow => "allow",
            Effect::Deny => "deny",
        })
    }
}

/// Where in a policy document a problem sits. Rule numbers start at 1, as a
/// person counting entries in a file would.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Location {
    Role {
        role: String,
    },
    Rule {
        role: String,
        effect: Effect,
        index: usize,
    },
    User {
        user: String,
    },
}

impl fmt::Display for Location {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Location::Role { role } => write!(f, "role `{role}`"),
            Location::Rule {
                role,
                effect,
                index,
            } => {
                write!(f, "role `{role}`, {effect} rule {index}")
            }
            Location::User { user } => write!(f, "user `{user}`"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PolicyErrorKind {
    #[error("invalid role name: {0}")]
    RoleName(#[from] NameError),
    #[error("the rule names no actions")]
    NoActions,
    #[error(transparent)]
    UnknownAction(#[from] UnknownAction),
    #[error("invalid pattern `{pattern}`: {error}")]
    Pattern {
        pattern: String,
        error: PatternError,
    },
    #[error("`{0}` applies to topics, so the rule needs resources after a colon")]
    DataActionNeedsResource(Action),
    #[error("`{0}` is an administration action and takes no resources")]
    AdminActionTakesNoResource(Action),
    #[error("role `{0}` is assigned but not defined")]
    UndefinedRole(String),
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{location}: {kind}")]
pub struct PolicyError {
    pub location: Location,
    pub kind: PolicyErrorKind,
}

/// Every problem found in a policy document, in document order. All of them
/// are reported together so one review pass can fix the whole file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyErrors(pub Vec<PolicyError>);

impl fmt::Display for PolicyErrors {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (position, error) in self.0.iter().enumerate() {
            if position > 0 {
                f.write_str("; ")?;
            }
            write!(f, "{error}")?;
        }
        Ok(())
    }
}

impl std::error::Error for PolicyErrors {}

pub use effective::{AdministrationAccess, Denial, EditScope, EffectiveAccess, Grant};

/// What a data action is checked against.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Resource<'a> {
    pub topic: &'a str,
    /// `None` for an operation on the topic as a whole, such as deleting it.
    /// Operations on a queue pass the group, [`crate::DEFAULT_GROUP`] when the
    /// client named none.
    pub group: Option<&'a str>,
}

impl<'a> Resource<'a> {
    pub fn topic(topic: &'a str) -> Self {
        Resource { topic, group: None }
    }

    pub fn group(topic: &'a str, group: &'a str) -> Self {
        Resource {
            topic,
            group: Some(group),
        }
    }
}

#[derive(Debug, Clone)]
struct Rule {
    actions: ActionSet,
    /// Empty for a rule written without resources. Such a rule applies
    /// wherever its actions do.
    resources: Vec<Pattern>,
    /// The rule in normalized line form, for explanations.
    text: Box<str>,
}

impl Rule {
    fn compile(spec: &RuleSpec) -> Result<Rule, PolicyErrorKind> {
        let (action_names, resource_names) = spec.parts();
        if action_names.is_empty() {
            return Err(PolicyErrorKind::NoActions);
        }
        let mut actions = ActionSet::EMPTY;
        let mut every_action = false;
        for name in &action_names {
            if *name == "*" {
                every_action = true;
            } else {
                actions.insert(Action::parse(name)?);
            }
        }
        let resources = resource_names
            .iter()
            .map(|text| {
                Pattern::parse(text).map_err(|error| PolicyErrorKind::Pattern {
                    pattern: text.to_string(),
                    error,
                })
            })
            .collect::<Result<Vec<_>, _>>()?;

        if resources.is_empty() {
            if every_action {
                actions = ActionSet::ALL;
            } else if let Some(action) = actions.iter().find(|action| action.is_data()) {
                return Err(PolicyErrorKind::DataActionNeedsResource(action));
            }
        } else {
            // Administration actions have no resource to limit. Scoped
            // `access.edit` is the exception, and it must be named: `*` with
            // resources stands for the data actions only, so a wildcard never
            // hands out delegated administration by accident.
            if let Some(action) = actions
                .iter()
                .find(|action| !action.is_data() && *action != Action::AccessEdit)
            {
                return Err(PolicyErrorKind::AdminActionTakesNoResource(action));
            }
            if every_action {
                for action in ActionSet::DATA.iter() {
                    actions.insert(action);
                }
            }
        }

        let mut text = action_names.join(", ");
        if !resource_names.is_empty() {
            text.push_str(": ");
            text.push_str(&resource_names.join(", "));
        }
        Ok(Rule {
            actions,
            resources,
            text: text.into(),
        })
    }

    fn applies(&self, action: Action, resource: Option<Resource<'_>>) -> bool {
        if !self.actions.contains(action) {
            return false;
        }
        if self.resources.is_empty() {
            return true;
        }
        resource.is_some_and(|resource| {
            self.resources
                .iter()
                .any(|pattern| pattern.matches(resource.topic, resource.group))
        })
    }
}

#[derive(Debug, Clone)]
struct Role {
    name: Box<str>,
    allow: Vec<Rule>,
    deny: Vec<Rule>,
}

impl Role {
    fn rules(&self, effect: Effect) -> &[Rule] {
        match effect {
            Effect::Allow => &self.allow,
            Effect::Deny => &self.deny,
        }
    }
}

/// The rule behind a decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuleRef<'a> {
    pub role: &'a str,
    pub effect: Effect,
    /// Position within the role's allow or deny list, starting at 1.
    pub index: usize,
    /// The rule in line form.
    pub rule: &'a str,
}

impl fmt::Display for RuleRef<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "role {}, rule {} {} (`{}`)",
            self.role, self.effect, self.index, self.rule
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DenyReason<'a> {
    /// A deny rule applies. Deny wins over any allow.
    Rule(RuleRef<'a>),
    /// The user has roles, and none of their rules allows the request.
    NoMatchingRule,
    /// The user has no roles in the policy.
    NoRoles,
}

/// The outcome of a check, with the rule that produced it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision<'a> {
    Allowed(RuleRef<'a>),
    Denied(DenyReason<'a>),
}

impl Decision<'_> {
    pub fn is_allowed(&self) -> bool {
        matches!(self, Decision::Allowed(_))
    }
}

impl fmt::Display for Decision<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Decision::Allowed(rule) => write!(f, "allowed by {rule}"),
            Decision::Denied(DenyReason::Rule(rule)) => write!(f, "denied by {rule}"),
            Decision::Denied(DenyReason::NoMatchingRule) => {
                f.write_str("denied, no rule in the user's roles allows it")
            }
            Decision::Denied(DenyReason::NoRoles) => f.write_str("denied, the user has no roles"),
        }
    }
}

/// Why a delegated administrator may not create, change or assign a role.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ScopeRefusal {
    #[error("the user holds no `access.edit`")]
    NotAnEditor,
    #[error("{effect} rule {index} is invalid: {error}")]
    InvalidRule {
        effect: Effect,
        index: usize,
        error: PolicyErrorKind,
    },
    #[error(
        "rule `{rule}` names administration actions, and delegated `access.edit` can only \
         manage data actions"
    )]
    AdministrationAction { rule: String },
    #[error("`{pattern}` in rule `{rule}` is outside the resources the user may administer")]
    OutsideScope { rule: String, pattern: String },
    #[error(
        "`{pattern}` in rule `{rule}` reaches `{denied}`, which the user is denied from \
         administering"
    )]
    DeniedScope {
        rule: String,
        pattern: String,
        denied: String,
    },
}

/// A validated policy, ready to answer checks.
#[derive(Debug, Clone, Default)]
pub struct Policy {
    roles: Vec<Role>,
    /// User name to indexes into `roles`, in assignment order.
    users: HashMap<Box<str>, Vec<usize>>,
}

impl Policy {
    /// Validate a document. Every problem is reported, not only the first.
    pub fn compile(document: &PolicyDocument) -> Result<Policy, PolicyErrors> {
        let mut errors = Vec::new();
        let mut roles = Vec::with_capacity(document.roles.len());
        for (name, spec) in &document.roles {
            if let Err(error) = validate_name(name) {
                errors.push(PolicyError {
                    location: Location::Role { role: name.clone() },
                    kind: error.into(),
                });
            }
            let mut compile_rules = |effect: Effect, specs: &[RuleSpec]| {
                let mut rules = Vec::with_capacity(specs.len());
                for (position, spec) in specs.iter().enumerate() {
                    match Rule::compile(spec) {
                        Ok(rule) => rules.push(rule),
                        Err(kind) => errors.push(PolicyError {
                            location: Location::Rule {
                                role: name.clone(),
                                effect,
                                index: position + 1,
                            },
                            kind,
                        }),
                    }
                }
                rules
            };
            let allow = compile_rules(Effect::Allow, &spec.allow);
            let deny = compile_rules(Effect::Deny, &spec.deny);
            roles.push(Role {
                name: name.as_str().into(),
                allow,
                deny,
            });
        }

        let mut users = HashMap::with_capacity(document.users.len());
        for (user, assigned) in &document.users {
            let mut indexes = Vec::with_capacity(assigned.len());
            for role in assigned {
                match roles.iter().position(|known| known.name.as_ref() == role) {
                    Some(index) if !indexes.contains(&index) => indexes.push(index),
                    Some(_) => {}
                    None => errors.push(PolicyError {
                        location: Location::User { user: user.clone() },
                        kind: PolicyErrorKind::UndefinedRole(role.clone()),
                    }),
                }
            }
            users.insert(user.as_str().into(), indexes);
        }

        if errors.is_empty() {
            Ok(Policy { roles, users })
        } else {
            Err(PolicyErrors(errors))
        }
    }

    /// Decide whether a user may perform an action.
    ///
    /// Data actions pass the topic, and the group for operations on a queue.
    /// Administration actions pass `None`. A data action checked with `None`
    /// asks whether the user holds it without any resource limit.
    pub fn check(
        &self,
        user: &str,
        action: Action,
        resource: Option<Resource<'_>>,
    ) -> Decision<'_> {
        self.check_with_roles(user, None, action, resource)
    }

    /// As [`Policy::check`], considering only the user's roles that are also
    /// in `only_roles`. A service token carries a subset of its user's roles,
    /// so it can never do more than the user and may do less.
    pub fn check_with_roles(
        &self,
        user: &str,
        only_roles: Option<&[&str]>,
        action: Action,
        resource: Option<Resource<'_>>,
    ) -> Decision<'_> {
        let roles = || self.roles_in_effect(user, only_roles);
        if roles().next().is_none() {
            return Decision::Denied(DenyReason::NoRoles);
        }
        let find = |effect: Effect| {
            roles().find_map(|role| {
                role.rules(effect)
                    .iter()
                    .position(|rule| rule.applies(action, resource))
                    .map(|position| RuleRef {
                        role: &role.name,
                        effect,
                        index: position + 1,
                        rule: &role.rules(effect)[position].text,
                    })
            })
        };
        // Deny is searched across every role before any allow counts, so the
        // outcome does not depend on the order roles are assigned in.
        if let Some(rule) = find(Effect::Deny) {
            return Decision::Denied(DenyReason::Rule(rule));
        }
        match find(Effect::Allow) {
            Some(rule) => Decision::Allowed(rule),
            None => Decision::Denied(DenyReason::NoMatchingRule),
        }
    }

    fn roles_in_effect<'p, 'r>(
        &'p self,
        user: &str,
        only_roles: Option<&'r [&'r str]>,
    ) -> impl Iterator<Item = &'p Role> + use<'p, 'r> {
        self.users
            .get(user)
            .map(Vec::as_slice)
            .unwrap_or_default()
            .iter()
            .map(|index| &self.roles[*index])
            .filter(move |role| only_roles.is_none_or(|only| only.contains(&role.name.as_ref())))
    }

    /// Whether a user may perform an action on at least some resource: an
    /// allow rule names it for a pattern that no deny rule covers whole. A
    /// pattern removed piece by piece by several deny rules still counts,
    /// so this can answer yes where every single resource would be refused.
    /// It is meant for deciding whether to offer an operation at all, with
    /// [`Policy::check`] deciding each attempt.
    pub fn allowed_somewhere(
        &self,
        user: &str,
        only_roles: Option<&[&str]>,
        action: Action,
    ) -> bool {
        let everything = Pattern::parse("**").expect("`**` is a valid pattern");
        let rules = |effect: Effect| {
            self.roles_in_effect(user, only_roles)
                .flat_map(move |role| role.rules(effect))
                .filter(move |rule| rule.actions.contains(action))
        };
        // A rule without resources applies everywhere.
        let patterns = |rule: &'_ Rule| -> Vec<Pattern> {
            if rule.resources.is_empty() {
                vec![everything.clone()]
            } else {
                rule.resources.clone()
            }
        };
        let denied: Vec<Pattern> = rules(Effect::Deny).flat_map(&patterns).collect();
        rules(Effect::Allow)
            .flat_map(&patterns)
            .any(|allowed| !denied.iter().any(|deny| allowed.is_inside(deny)))
    }

    /// Names of the roles assigned to a user.
    pub fn roles_of(&self, user: &str) -> impl Iterator<Item = &str> {
        self.roles_in_effect(user, None)
            .map(|role| role.name.as_ref())
    }

    /// Users who hold `access.edit` without a resource and can therefore
    /// change any part of the policy, sorted by name. A policy with none
    /// cannot be changed by anyone it governs.
    pub fn root_editors(&self) -> Vec<&str> {
        let mut editors: Vec<&str> = self
            .users
            .keys()
            .map(|user| user.as_ref())
            .filter(|user| self.check(user, Action::AccessEdit, None).is_allowed())
            .collect();
        editors.sort_unstable();
        editors
    }

    /// Decide whether a user may create, change or assign the given role.
    ///
    /// A holder of bare `access.edit` may do anything. A delegated
    /// administrator, holding `access.edit` on some resources, may only
    /// handle roles made of data actions whose every pattern lies inside
    /// those resources. Changing an existing role needs this check on both
    /// the old and the new definition, since otherwise a delegated
    /// administrator could rewrite a role that reaches outside their scope.
    pub fn check_role_edit(&self, editor: &str, role: &RoleSpec) -> Result<(), ScopeRefusal> {
        self.check_role_edit_with_roles(editor, None, role)
    }

    /// As [`Policy::check_role_edit`], considering only the editor's roles
    /// that are also in `only_roles`, for an editor signed in with a
    /// service token.
    pub fn check_role_edit_with_roles(
        &self,
        editor: &str,
        only_roles: Option<&[&str]>,
        role: &RoleSpec,
    ) -> Result<(), ScopeRefusal> {
        if self
            .check_with_roles(editor, only_roles, Action::AccessEdit, None)
            .is_allowed()
        {
            return Ok(());
        }

        let scopes = |effect: Effect| {
            self.roles_in_effect(editor, only_roles)
                .flat_map(move |role| role.rules(effect))
                .filter(|rule| rule.actions.contains(Action::AccessEdit))
        };
        // A deny without resources removes `access.edit` entirely.
        if scopes(Effect::Deny).any(|rule| rule.resources.is_empty()) {
            return Err(ScopeRefusal::NotAnEditor);
        }
        let allowed: Vec<&Pattern> = scopes(Effect::Allow)
            .flat_map(|rule| &rule.resources)
            .collect();
        if allowed.is_empty() {
            return Err(ScopeRefusal::NotAnEditor);
        }
        let denied: Vec<&Pattern> = scopes(Effect::Deny)
            .flat_map(|rule| &rule.resources)
            .collect();

        let lists = [(Effect::Allow, &role.allow), (Effect::Deny, &role.deny)];
        for (effect, specs) in lists {
            for (position, spec) in specs.iter().enumerate() {
                let rule = Rule::compile(spec).map_err(|error| ScopeRefusal::InvalidRule {
                    effect,
                    index: position + 1,
                    error,
                })?;
                if rule.resources.is_empty() || !rule.actions.is_subset_of(ActionSet::DATA) {
                    return Err(ScopeRefusal::AdministrationAction {
                        rule: rule.text.into(),
                    });
                }
                for pattern in &rule.resources {
                    if !allowed.iter().any(|scope| pattern.is_inside(scope)) {
                        return Err(ScopeRefusal::OutsideScope {
                            rule: rule.text.to_string(),
                            pattern: pattern.to_string(),
                        });
                    }
                    // Any shared name is enough to refuse: a pattern that
                    // only partly reaches a denied area still reaches it.
                    if let Some(denied) = denied.iter().find(|scope| pattern.overlaps(scope)) {
                        return Err(ScopeRefusal::DeniedScope {
                            rule: rule.text.to_string(),
                            pattern: pattern.to_string(),
                            denied: denied.to_string(),
                        });
                    }
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The example policy from the design document, in its JSON form.
    const EXAMPLE: &str = r#"{
        "roles": {
            "ops": { "allow": ["*"] },
            "billing-app": {
                "allow": ["publish, consume: billing.**"],
                "deny": ["delete, purge: **"]
            },
            "support": {
                "allow": ["view: **", "settings.view"],
                "deny": ["view: payroll.**"]
            },
            "payments-team": {
                "allow": [
                    "publish, consume, declare, view: payments.**",
                    "consume: billing.invoices/payments"
                ]
            },
            "payments-admin": { "allow": ["access.edit: payments.**"] },
            "no-payroll": { "deny": ["*: payroll.**"] }
        },
        "users": {
            "alice": ["ops"],
            "bob": ["support"],
            "billing-svc": ["billing-app"],
            "payments-svc": ["payments-team"],
            "pat": ["payments-admin", "payments-team"],
            "olga": ["ops", "no-payroll"],
            "nobody": []
        }
    }"#;

    fn document(json: &str) -> PolicyDocument {
        serde_json::from_str(json).expect("policy document parses")
    }

    fn example() -> Policy {
        Policy::compile(&document(EXAMPLE)).expect("example policy compiles")
    }

    fn role(allow: &[&str], deny: &[&str]) -> RoleSpec {
        RoleSpec {
            allow: allow.iter().map(|line| RuleSpec::from(*line)).collect(),
            deny: deny.iter().map(|line| RuleSpec::from(*line)).collect(),
        }
    }

    fn allowed(policy: &Policy, user: &str, action: Action, resource: &str) -> bool {
        let resource = match resource.split_once('/') {
            _ if resource.is_empty() => None,
            Some((topic, group)) => Some(Resource::group(topic, group)),
            None => Some(Resource::topic(resource)),
        };
        policy.check(user, action, resource).is_allowed()
    }

    #[test]
    fn allow_only_roles_grant_what_they_name_and_nothing_else() {
        let policy = example();
        assert!(allowed(
            &policy,
            "payments-svc",
            Action::Publish,
            "payments.eu/default"
        ));
        assert!(allowed(
            &policy,
            "payments-svc",
            Action::Declare,
            "payments.eu"
        ));
        assert!(allowed(
            &policy,
            "payments-svc",
            Action::Consume,
            "billing.invoices/payments"
        ));
        assert!(!allowed(
            &policy,
            "payments-svc",
            Action::Consume,
            "billing.invoices/default"
        ));
        assert!(!allowed(
            &policy,
            "payments-svc",
            Action::Delete,
            "payments.eu"
        ));
        assert!(!allowed(&policy, "payments-svc", Action::SettingsView, ""));
    }

    #[test]
    fn a_bare_star_grants_every_action_everywhere() {
        let policy = example();
        for action in Action::ALL {
            let resource = if action.is_data() {
                "any.topic/group"
            } else {
                ""
            };
            assert!(allowed(&policy, "alice", action, resource), "{action}");
        }
        assert!(allowed(&policy, "alice", Action::Delete, "any.topic"));
    }

    #[test]
    fn deny_wins_within_a_role_and_across_roles() {
        let policy = example();
        assert!(allowed(&policy, "bob", Action::View, "billing.invoices"));
        assert!(!allowed(&policy, "bob", Action::View, "payroll.salaries"));
        assert!(allowed(
            &policy,
            "billing-svc",
            Action::Publish,
            "billing.invoices/default"
        ));
        assert!(!allowed(
            &policy,
            "billing-svc",
            Action::Purge,
            "billing.invoices/default"
        ));

        // An allow-everything role does not survive another role's deny,
        // whatever the order the roles are assigned in.
        assert!(allowed(
            &policy,
            "olga",
            Action::Publish,
            "billing.invoices/default"
        ));
        assert!(!allowed(
            &policy,
            "olga",
            Action::Publish,
            "payroll.salaries/default"
        ));
        assert!(!allowed(&policy, "olga", Action::View, "payroll.salaries"));
        assert!(allowed(&policy, "olga", Action::SettingsEdit, ""));
    }

    #[test]
    fn users_without_roles_are_denied_everything() {
        let policy = example();
        for user in ["nobody", "stranger"] {
            assert_eq!(
                policy.check(user, Action::View, Some(Resource::topic("billing"))),
                Decision::Denied(DenyReason::NoRoles),
                "{user}"
            );
        }
    }

    #[test]
    fn view_and_read_are_separate_and_replay_does_not_purge() {
        let policy = Policy::compile(&document(
            r#"{
                "roles": {
                    "looker": { "allow": ["view: **"] },
                    "reader": { "allow": ["view, read: **"] },
                    "retrier": { "allow": ["replay, publish: **"] }
                },
                "users": { "lee": ["looker"], "rae": ["reader"], "rio": ["retrier"] }
            }"#,
        ))
        .expect("compiles");
        assert!(allowed(&policy, "lee", Action::View, "orders"));
        assert!(!allowed(&policy, "lee", Action::Read, "orders"));
        assert!(allowed(&policy, "rae", Action::Read, "orders"));
        assert!(allowed(
            &policy,
            "rio",
            Action::Replay,
            "orders.dlq/default"
        ));
        assert!(!allowed(
            &policy,
            "rio",
            Action::Purge,
            "orders.dlq/default"
        ));
    }

    #[test]
    fn decisions_explain_themselves() {
        let policy = example();
        let denied = policy.check(
            "bob",
            Action::View,
            Some(Resource::topic("payroll.salaries")),
        );
        assert_eq!(
            denied.to_string(),
            "denied by role support, rule deny 1 (`view: payroll.**`)"
        );
        let granted = policy.check("bob", Action::SettingsView, None);
        assert_eq!(
            granted.to_string(),
            "allowed by role support, rule allow 2 (`settings.view`)"
        );
        let unmatched = policy.check("bob", Action::Publish, Some(Resource::topic("orders")));
        assert_eq!(unmatched, Decision::Denied(DenyReason::NoMatchingRule));
    }

    #[test]
    fn a_role_subset_can_only_narrow_what_the_user_may_do() {
        let policy = example();
        let check = |only: &[&str], action, topic| {
            policy
                .check_with_roles("pat", Some(only), action, Some(Resource::topic(topic)))
                .is_allowed()
        };
        assert!(check(&["payments-team"], Action::View, "payments.eu"));
        assert!(!check(&["payments-admin"], Action::View, "payments.eu"));
        // A role the user does not hold adds nothing.
        assert!(!check(&["ops"], Action::View, "payments.eu"));
        assert!(!check(&[], Action::View, "payments.eu"));
    }

    #[test]
    fn a_star_with_resources_covers_data_actions_only() {
        let policy = Policy::compile(&document(
            r#"{
                "roles": { "team": { "allow": ["*: payments.**"] } },
                "users": { "tess": ["team"] }
            }"#,
        ))
        .expect("compiles");
        assert!(allowed(
            &policy,
            "tess",
            Action::Purge,
            "payments.eu/default"
        ));
        assert!(!allowed(
            &policy,
            "tess",
            Action::Purge,
            "billing.eu/default"
        ));
        assert!(!allowed(&policy, "tess", Action::SettingsView, ""));
        assert!(!allowed(&policy, "tess", Action::AccessEdit, ""));
        assert_eq!(
            policy.check_role_edit("tess", &role(&["view: payments.eu"], &[])),
            Err(ScopeRefusal::NotAnEditor)
        );
    }

    #[test]
    fn table_rules_behave_like_line_rules() {
        let policy = Policy::compile(&document(
            r#"{
                "roles": {
                    "generated": {
                        "allow": [
                            { "actions": ["publish", "consume"], "resources": ["billing.**"] },
                            { "actions": ["settings.view"] }
                        ]
                    }
                },
                "users": { "gen": ["generated"] }
            }"#,
        ))
        .expect("compiles");
        let decision = policy.check("gen", Action::Publish, Some(Resource::topic("billing.eu")));
        assert_eq!(
            decision.to_string(),
            "allowed by role generated, rule allow 1 (`publish, consume: billing.**`)"
        );
        assert!(allowed(&policy, "gen", Action::SettingsView, ""));
    }

    #[test]
    fn invalid_documents_report_every_problem_with_its_location() {
        let errors = Policy::compile(&document(
            r#"{
                "roles": {
                    "Bad Name": { "allow": ["view: **"] },
                    "broken": {
                        "allow": ["publish", "subscribe: orders", "view: team-*-*"],
                        "deny": ["settings.edit: orders"]
                    }
                },
                "users": { "bob": ["broken", "missing"] }
            }"#,
        ))
        .expect_err("document is invalid");
        let rendered: Vec<String> = errors.0.iter().map(ToString::to_string).collect();
        assert_eq!(
            rendered,
            [
                "role `Bad Name`: invalid role name: must contain only lowercase ASCII letters, \
                 digits, '.', '_', or '-'",
                "role `broken`, allow rule 1: `publish` applies to topics, so the rule needs \
                 resources after a colon",
                "role `broken`, allow rule 2: unknown action `subscribe`",
                "role `broken`, allow rule 3: invalid pattern `team-*-*`: more than one `*` \
                 inside a segment",
                "role `broken`, deny rule 1: `settings.edit` is an administration action and \
                 takes no resources",
                "user `bob`: role `missing` is assigned but not defined",
            ]
        );
    }

    #[test]
    fn misspelled_fields_are_refused() {
        assert!(
            serde_json::from_str::<PolicyDocument>(r#"{"roles":{"r":{"alow":["*"]}}}"#).is_err()
        );
        assert!(serde_json::from_str::<PolicyDocument>(r#"{"role":{}}"#).is_err());
    }

    #[test]
    fn documents_round_trip_unchanged() {
        let original = document(EXAMPLE);
        let encoded = serde_json::to_string(&original).expect("encodes");
        assert_eq!(document(&encoded), original);
    }

    #[test]
    fn a_role_edit_counts_only_the_roles_a_token_carries() {
        let policy = Policy::compile(&document(
            r#"{
                "roles": {
                    "ops": { "allow": ["*"] },
                    "payments-admin": { "allow": ["access.edit: payments.**"] },
                    "reader": { "allow": ["consume: **"] }
                },
                "users": { "ann": ["ops", "payments-admin", "reader"] }
            }"#,
        ))
        .expect("compiles");
        let inside = RoleSpec {
            allow: vec!["publish: payments.eu".into()],
            deny: Vec::new(),
        };
        let outside = RoleSpec {
            allow: vec!["publish: orders.eu".into()],
            deny: Vec::new(),
        };
        assert!(policy.check_role_edit("ann", &outside).is_ok());
        // Limited to the delegated role, the scope applies.
        let scoped = Some(&["payments-admin"][..]);
        assert!(
            policy
                .check_role_edit_with_roles("ann", scoped, &inside)
                .is_ok()
        );
        assert!(matches!(
            policy.check_role_edit_with_roles("ann", scoped, &outside),
            Err(ScopeRefusal::OutsideScope { .. })
        ));
        // Limited to a role without `access.edit`, nothing is editable.
        assert!(matches!(
            policy.check_role_edit_with_roles("ann", Some(&["reader"]), &inside),
            Err(ScopeRefusal::NotAnEditor)
        ));
    }

    #[test]
    fn allowed_somewhere_asks_whether_any_resource_would_do() {
        let policy = Policy::compile(&document(
            r#"{
                "roles": {
                    "writer": { "allow": ["publish, declare: orders.**"] },
                    "no-declare": { "deny": ["declare: **"] },
                    "no-eu": { "deny": ["publish: orders.eu"] }
                },
                "users": {
                    "ann": ["writer", "no-eu"],
                    "bob": ["writer", "no-declare"]
                }
            }"#,
        ))
        .expect("compiles");
        // Held on some topics only, so the plain check refuses it.
        assert!(!policy.check("ann", Action::Publish, None).is_allowed());
        assert!(policy.allowed_somewhere("ann", None, Action::Publish));
        assert!(policy.allowed_somewhere("ann", None, Action::Declare));
        assert!(!policy.allowed_somewhere("ann", None, Action::Delete));
        // A deny rule covering the whole allowed pattern leaves nothing.
        assert!(!policy.allowed_somewhere("bob", None, Action::Declare));
        assert!(policy.allowed_somewhere("bob", None, Action::Publish));
        // Only the roles a token carries count.
        assert!(!policy.allowed_somewhere("ann", Some(&["no-eu"]), Action::Publish));
        assert!(!policy.allowed_somewhere("nobody", None, Action::Publish));
    }

    #[test]
    fn root_editors_are_the_holders_of_bare_access_edit() {
        assert_eq!(example().root_editors(), ["alice", "olga"]);

        let locked = Policy::compile(&document(
            r#"{
                "roles": {
                    "ops": { "allow": ["*"] },
                    "frozen": { "deny": ["access.edit"] },
                    "scoped": { "allow": ["access.edit: payments.**"] }
                },
                "users": { "ann": ["ops", "frozen"], "sam": ["scoped"] }
            }"#,
        ))
        .expect("compiles");
        assert!(locked.root_editors().is_empty());
    }

    #[test]
    fn delegated_administration_stays_inside_its_scope() {
        let policy = example();

        // Root may define anything.
        assert_eq!(policy.check_role_edit("alice", &role(&["*"], &[])), Ok(()));

        // Scoped to payments.**.
        assert_eq!(
            policy.check_role_edit(
                "pat",
                &role(
                    &["publish, consume: payments.eu.**"],
                    &["purge: payments.eu.audit"]
                )
            ),
            Ok(())
        );
        assert!(matches!(
            policy.check_role_edit("pat", &role(&["view: billing.**"], &[])),
            Err(ScopeRefusal::OutsideScope { pattern, .. }) if pattern == "billing.**"
        ));
        assert!(matches!(
            policy.check_role_edit("pat", &role(&["view: payments.eu, **.dlq"], &[])),
            Err(ScopeRefusal::OutsideScope { pattern, .. }) if pattern == "**.dlq"
        ));
        assert!(matches!(
            policy.check_role_edit("pat", &role(&["settings.view"], &[])),
            Err(ScopeRefusal::AdministrationAction { .. })
        ));
        assert!(matches!(
            policy.check_role_edit("pat", &role(&["access.edit: payments.eu"], &[])),
            Err(ScopeRefusal::AdministrationAction { .. })
        ));
        assert!(matches!(
            policy.check_role_edit("pat", &role(&["*"], &[])),
            Err(ScopeRefusal::AdministrationAction { .. })
        ));
        assert!(matches!(
            policy.check_role_edit("pat", &role(&["view: Payments"], &[])),
            Err(ScopeRefusal::InvalidRule { index: 1, .. })
        ));

        // No access.edit at all.
        assert_eq!(
            policy.check_role_edit("bob", &role(&["view: payments.eu"], &[])),
            Err(ScopeRefusal::NotAnEditor)
        );
    }

    #[test]
    fn a_denied_scope_cuts_a_hole_in_delegated_administration() {
        let policy = Policy::compile(&document(
            r#"{
                "roles": {
                    "payments-admin": {
                        "allow": ["access.edit: payments.**"],
                        "deny": ["access.edit: payments.cards.**"]
                    }
                },
                "users": { "pat": ["payments-admin"] }
            }"#,
        ))
        .expect("compiles");
        assert_eq!(
            policy.check_role_edit("pat", &role(&["view: payments.eu.**"], &[])),
            Ok(())
        );
        assert!(matches!(
            policy.check_role_edit("pat", &role(&["view: payments.cards.visa"], &[])),
            Err(ScopeRefusal::DeniedScope { .. })
        ));
        // A broad pattern that includes the denied area is refused too.
        assert!(matches!(
            policy.check_role_edit("pat", &role(&["view: payments.**"], &[])),
            Err(ScopeRefusal::DeniedScope { denied, .. }) if denied == "payments.cards.**"
        ));
    }
}
