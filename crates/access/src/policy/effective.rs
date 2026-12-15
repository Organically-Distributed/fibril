//! What a user can do, worked out from every rule in their roles at once.
//!
//! [`Policy::check`] answers one question about one topic. Reviewing a user
//! needs the opposite direction: the areas they reach and what they may do
//! in each, with deny rules already applied. The summary is built from the
//! same compiled rules as the check, so the two cannot disagree about which
//! rules exist, and [`Policy::allowed_actions`] answers for a named topic by
//! calling the check itself.

use serde::Serialize;

use super::{Policy, Role};
use crate::{Action, ActionSet, Pattern, Resource};

/// Everything a user may do under a policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EffectiveAccess {
    /// Roles assigned to the user, in assignment order.
    pub roles: Vec<String>,
    /// One entry per administration action, allowed or not.
    pub administration: Vec<AdministrationAccess>,
    /// The resources the user may administer when they hold `access.edit`
    /// on some resources only. `None` when they hold it everywhere, which
    /// `administration` reports, or not at all.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub edit_scope: Option<EditScope>,
    /// Data actions by resource pattern, in the order the rules grant them.
    pub grants: Vec<Grant>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AdministrationAccess {
    pub action: &'static str,
    pub allowed: bool,
    /// The rule that decided, in words.
    pub explanation: String,
}

/// Delegated administration: roles made of data actions on these resources.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EditScope {
    pub patterns: Vec<String>,
    /// Resources a deny rule takes back out of the scope.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub except: Vec<String>,
}

/// The data actions a user holds on one resource pattern.
///
/// Two grants can cover the same topic, for example `orders.**` and
/// `orders.eu`. A user then holds the actions of both there. The grants are
/// kept apart because merging them would need the patterns to be split into
/// non-overlapping pieces, which reads worse than the rules themselves.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Grant {
    pub pattern: String,
    /// Actions that hold on the whole pattern, apart from `except`.
    pub actions: Vec<&'static str>,
    /// Roles with an allow rule for this pattern.
    pub roles: Vec<String>,
    /// Actions an allow rule names here that a deny rule removes on the
    /// whole pattern. They are listed so that a role which appears to grant
    /// something shows why it does not.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub denied: Vec<Denial>,
    /// Deny rules that remove actions on part of the pattern.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub except: Vec<Denial>,
}

/// A deny rule acting on a grant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Denial {
    pub actions: Vec<&'static str>,
    /// The denied resources. `None` for a deny rule without resources, which
    /// applies everywhere.
    pub pattern: Option<String>,
    /// The role holding the deny rule.
    pub role: String,
}

struct Deny<'a> {
    role: &'a str,
    actions: ActionSet,
    pattern: Option<&'a Pattern>,
}

fn names(actions: ActionSet) -> Vec<&'static str> {
    actions.iter().map(Action::as_str).collect()
}

impl Policy {
    /// Summarize what a user may do. A user without roles gets an empty
    /// summary with every administration action refused.
    pub fn effective_access(&self, user: &str) -> EffectiveAccess {
        let roles: Vec<&Role> = self.roles_in_effect(user, None).collect();

        let administration = Action::ALL
            .into_iter()
            .filter(|action| !action.is_data())
            .map(|action| {
                let decision = self.check(user, action, None);
                AdministrationAccess {
                    action: action.as_str(),
                    allowed: decision.is_allowed(),
                    explanation: decision.to_string(),
                }
            })
            .collect();

        let denies: Vec<Deny<'_>> = roles
            .iter()
            .flat_map(|role| role.deny.iter().map(move |rule| (role, rule)))
            .flat_map(|(role, rule)| {
                let deny = move |pattern| Deny {
                    role: &role.name,
                    actions: rule.actions,
                    pattern,
                };
                if rule.resources.is_empty() {
                    vec![deny(None)]
                } else {
                    rule.resources.iter().map(|p| deny(Some(p))).collect()
                }
            })
            .collect();

        // A bare `*` grants the data actions on every topic and group, which
        // is what this pattern covers.
        let everything = Pattern::parse("**").expect("`**` is a valid pattern");
        let mut allowed: Vec<(&Pattern, ActionSet, Vec<&str>)> = Vec::new();
        for role in &roles {
            for rule in &role.allow {
                let actions = rule.actions.intersection(ActionSet::DATA);
                if actions.is_empty() {
                    continue;
                }
                let patterns: Vec<&Pattern> = if rule.resources.is_empty() {
                    vec![&everything]
                } else {
                    rule.resources.iter().collect()
                };
                for pattern in patterns {
                    match allowed
                        .iter_mut()
                        .find(|(known, _, _)| known.as_str() == pattern.as_str())
                    {
                        Some((_, known_actions, known_roles)) => {
                            *known_actions = known_actions.union(actions);
                            if !known_roles.contains(&role.name.as_ref()) {
                                known_roles.push(&role.name);
                            }
                        }
                        None => allowed.push((pattern, actions, vec![&role.name])),
                    }
                }
            }
        }

        let grants = allowed
            .into_iter()
            .map(|(pattern, actions, roles)| {
                let denial = |deny: &Deny<'_>, actions: ActionSet| Denial {
                    actions: names(actions),
                    pattern: deny.pattern.map(Pattern::to_string),
                    role: deny.role.to_string(),
                };
                let covers = |deny: &Deny<'_>| deny.pattern.is_none_or(|p| pattern.is_inside(p));

                let mut remaining = actions;
                let mut denied = Vec::new();
                for deny in denies.iter().filter(|deny| covers(deny)) {
                    let hit = deny.actions.intersection(actions);
                    if !hit.is_empty() {
                        remaining = remaining.without(hit);
                        denied.push(denial(deny, hit));
                    }
                }
                // Only actions that survive on the whole pattern can have an
                // exception. One already removed everywhere has none left.
                let except = denies
                    .iter()
                    .filter(|deny| !covers(deny))
                    .filter(|deny| deny.pattern.is_some_and(|p| pattern.overlaps(p)))
                    .filter_map(|deny| {
                        let hit = deny.actions.intersection(remaining);
                        (!hit.is_empty()).then(|| denial(deny, hit))
                    })
                    .collect();
                Grant {
                    pattern: pattern.to_string(),
                    actions: names(remaining),
                    roles: roles.into_iter().map(String::from).collect(),
                    denied,
                    except,
                }
            })
            .collect();

        EffectiveAccess {
            roles: roles.iter().map(|role| role.name.to_string()).collect(),
            administration,
            edit_scope: self.edit_scope(user, &roles),
            grants,
        }
    }

    fn edit_scope(&self, user: &str, roles: &[&Role]) -> Option<EditScope> {
        if self.check(user, Action::AccessEdit, None).is_allowed() {
            return None;
        }
        let scopes = |deny: bool| {
            roles
                .iter()
                .flat_map(move |role| if deny { &role.deny } else { &role.allow })
                .filter(|rule| rule.actions.contains(Action::AccessEdit))
        };
        // A deny without resources removes `access.edit` entirely, as it
        // does in `check_role_edit`.
        if scopes(true).any(|rule| rule.resources.is_empty()) {
            return None;
        }
        let allowed: Vec<&Pattern> = scopes(false).flat_map(|rule| &rule.resources).collect();
        if allowed.is_empty() {
            return None;
        }
        let except = scopes(true)
            .flat_map(|rule| &rule.resources)
            .filter(|denied| allowed.iter().any(|scope| scope.overlaps(denied)))
            .map(Pattern::to_string)
            .collect();
        Some(EditScope {
            patterns: allowed.into_iter().map(Pattern::to_string).collect(),
            except,
        })
    }

    /// The data actions a user may perform on one group of one topic, by
    /// asking [`Policy::check`] for each. Exact where the summary by
    /// pattern is only a reading aid.
    pub fn allowed_actions(&self, user: &str, topic: &str, group: &str) -> Vec<&'static str> {
        ActionSet::DATA
            .iter()
            .filter(|action| {
                self.check(user, *action, Some(Resource::group(topic, group)))
                    .is_allowed()
            })
            .map(Action::as_str)
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::PolicyDocument;

    const POLICY: &str = r#"{
        "roles": {
            "ops": { "allow": ["*"] },
            "no-payroll": { "deny": ["*: payroll.**"] },
            "billing-app": {
                "allow": ["publish, consume: billing.**"],
                "deny": ["delete, purge: **"]
            },
            "owner": { "allow": ["*: billing.**"] },
            "support": {
                "allow": ["view: **", "settings.view"],
                "deny": ["view: payroll.**"]
            },
            "payments-team": {
                "allow": [
                    "publish, view: payments.**",
                    "consume: payments.**, billing.invoices/payments"
                ]
            },
            "payments-admin": {
                "allow": ["access.edit: payments.**"],
                "deny": ["access.edit: payments.cards.**, orders.**"]
            }
        },
        "users": {
            "alice": ["ops"],
            "olga": ["ops", "no-payroll"],
            "bob": ["support"],
            "billing-svc": ["billing-app", "owner"],
            "pat": ["payments-admin", "payments-team"],
            "nobody": []
        }
    }"#;

    fn policy() -> Policy {
        let document: PolicyDocument = serde_json::from_str(POLICY).expect("document parses");
        Policy::compile(&document).expect("policy compiles")
    }

    fn admin(access: &EffectiveAccess) -> Vec<&'static str> {
        access
            .administration
            .iter()
            .filter(|entry| entry.allowed)
            .map(|entry| entry.action)
            .collect()
    }

    #[test]
    fn a_bare_star_shows_as_every_action_everywhere() {
        let access = policy().effective_access("alice");
        assert_eq!(access.roles, ["ops"]);
        assert_eq!(admin(&access).len(), 6);
        assert_eq!(access.edit_scope, None);
        assert_eq!(access.grants.len(), 1);
        assert_eq!(access.grants[0].pattern, "**");
        assert_eq!(access.grants[0].actions.len(), 8);
        assert!(access.grants[0].except.is_empty());
    }

    #[test]
    fn a_deny_on_part_of_a_grant_shows_as_an_exception() {
        let access = policy().effective_access("olga");
        let grant = &access.grants[0];
        assert_eq!(grant.actions.len(), 8);
        assert_eq!(
            grant.except,
            [Denial {
                actions: names(ActionSet::DATA),
                pattern: Some("payroll.**".to_string()),
                role: "no-payroll".to_string(),
            }]
        );
        // The deny names data actions only, so administration is untouched.
        assert_eq!(admin(&access).len(), 6);

        let bob = policy().effective_access("bob");
        assert_eq!(admin(&bob), ["settings.view"]);
        assert_eq!(bob.grants[0].actions, ["view"]);
        assert_eq!(bob.grants[0].except[0].actions, ["view"]);
    }

    #[test]
    fn a_deny_covering_a_grant_removes_the_action_and_says_why() {
        let access = policy().effective_access("billing-svc");
        assert_eq!(access.grants.len(), 1);
        let grant = &access.grants[0];
        assert_eq!(grant.pattern, "billing.**");
        assert_eq!(grant.roles, ["billing-app", "owner"]);
        assert_eq!(
            grant.actions,
            ["publish", "consume", "declare", "replay", "view", "read"]
        );
        assert_eq!(
            grant.denied,
            [Denial {
                actions: vec!["delete", "purge"],
                pattern: Some("**".to_string()),
                role: "billing-app".to_string(),
            }]
        );
        assert!(grant.except.is_empty());
    }

    #[test]
    fn rules_for_one_pattern_merge_and_delegated_scope_is_reported() {
        let access = policy().effective_access("pat");
        let patterns: Vec<&str> = access.grants.iter().map(|g| g.pattern.as_str()).collect();
        assert_eq!(patterns, ["payments.**", "billing.invoices/payments"]);
        assert_eq!(access.grants[0].actions, ["publish", "consume", "view"]);
        assert_eq!(access.grants[1].actions, ["consume"]);
        assert!(admin(&access).is_empty());
        // The deny on `orders.**` touches nothing pat may administer.
        assert_eq!(
            access.edit_scope,
            Some(EditScope {
                patterns: vec!["payments.**".to_string()],
                except: vec!["payments.cards.**".to_string()],
            })
        );
    }

    #[test]
    fn a_user_without_roles_holds_nothing() {
        for user in ["nobody", "stranger"] {
            let access = policy().effective_access(user);
            assert!(access.roles.is_empty());
            assert!(access.grants.is_empty());
            assert!(admin(&access).is_empty());
        }
    }

    #[test]
    fn the_summary_agrees_with_the_check_on_named_topics() {
        let policy = policy();
        assert_eq!(
            policy.allowed_actions("pat", "payments.cards", "default"),
            ["publish", "consume", "view"]
        );
        assert_eq!(
            policy.allowed_actions("pat", "billing.invoices", "payments"),
            ["consume"]
        );
        assert!(
            policy
                .allowed_actions("pat", "billing.invoices", "default")
                .is_empty()
        );
        assert!(
            policy
                .allowed_actions("olga", "payroll.q3", "default")
                .is_empty()
        );
        assert_eq!(
            policy.allowed_actions("olga", "orders.eu", "default").len(),
            8
        );
        assert_eq!(
            policy.allowed_actions("billing-svc", "billing.invoices", "default"),
            ["publish", "consume", "declare", "replay", "view", "read"]
        );
    }
}
