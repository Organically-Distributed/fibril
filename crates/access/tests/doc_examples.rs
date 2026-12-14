//! The policies on the access control docs page are checked here, so an
//! example cannot drift into something the broker would refuse or decide
//! differently from what the page says.

use fibril_access::{Action, Policy, PolicyDocument, Resource};

const PAGE: &str = include_str!("../../../website/src/content/docs/deployment/access-control.md");

/// Every fenced `json` block on the page that holds a policy.
fn policies() -> Vec<Policy> {
    PAGE.split("```json")
        .skip(1)
        .filter_map(|rest| rest.split("```").next())
        .filter(|block| block.contains("\"roles\""))
        .map(|block| {
            let document: PolicyDocument = serde_json::from_str(block)
                .unwrap_or_else(|error| panic!("docs policy does not parse: {error}\n{block}"));
            Policy::compile(&document)
                .unwrap_or_else(|errors| panic!("docs policy is invalid: {errors}\n{block}"))
        })
        .collect()
}

fn allowed(policy: &Policy, user: &str, action: Action, topic: &str, group: &str) -> bool {
    policy
        .check(user, action, Some(Resource::group(topic, group)))
        .is_allowed()
}

#[test]
fn every_policy_on_the_page_is_valid_and_keeps_an_editor() {
    let policies = policies();
    assert_eq!(
        policies.len(),
        6,
        "the page's examples changed, update this test"
    );
    for policy in &policies {
        assert_eq!(policy.root_editors(), ["alice"]);
    }
}

#[test]
fn the_outcome_tables_match_the_check_function() {
    let policies = policies();
    let (writer_and_worker, team, except_one_area, guard_rail) =
        (&policies[0], &policies[1], &policies[2], &policies[3]);
    use Action::{Consume, Declare, Publish};

    assert!(allowed(
        writer_and_worker,
        "checkout-svc",
        Publish,
        "orders.new",
        "default"
    ));
    assert!(!allowed(
        writer_and_worker,
        "checkout-svc",
        Consume,
        "orders.new",
        "default"
    ));
    assert!(allowed(
        writer_and_worker,
        "fulfilment-svc",
        Consume,
        "orders.new",
        "default"
    ));
    assert!(!allowed(
        writer_and_worker,
        "fulfilment-svc",
        Publish,
        "orders.new",
        "default"
    ));
    assert!(!allowed(
        writer_and_worker,
        "checkout-svc",
        Publish,
        "billing.invoices",
        "default"
    ));

    assert!(allowed(
        team,
        "payments-svc",
        Declare,
        "payments.refunds",
        "default"
    ));
    assert!(allowed(
        team,
        "payments-svc",
        Publish,
        "payments.eu.cards",
        "default"
    ));
    assert!(allowed(
        team,
        "payments-svc",
        Consume,
        "billing.invoices",
        "payments"
    ));
    assert!(!allowed(
        team,
        "payments-svc",
        Consume,
        "billing.invoices",
        "default"
    ));
    assert!(!allowed(
        team,
        "payments-svc",
        Publish,
        "billing.invoices",
        "default"
    ));

    assert!(allowed(
        except_one_area,
        "omar",
        Publish,
        "orders.new",
        "default"
    ));
    assert!(!allowed(
        except_one_area,
        "omar",
        Consume,
        "payroll.salaries",
        "default"
    ));
    assert!(allowed(
        except_one_area,
        "alice",
        Consume,
        "payroll.salaries",
        "default"
    ));

    assert!(allowed(
        guard_rail,
        "report-svc",
        Consume,
        "app.events",
        "default"
    ));
    assert!(!allowed(
        guard_rail,
        "report-svc",
        Consume,
        "app.audit",
        "default"
    ));
    assert!(!allowed(
        guard_rail,
        "report-svc",
        Consume,
        "billing.eu.audit",
        "default"
    ));
    assert!(allowed(
        guard_rail,
        "web-svc",
        Consume,
        "app.audit",
        "default"
    ));
}

#[test]
fn the_delegated_administration_table_matches_the_scope_check() {
    use fibril_access::{RoleSpec, RuleSpec, ScopeRefusal};

    let policies = policies();
    let delegated = &policies[4];
    let role = |line: &str| RoleSpec {
        allow: vec![RuleSpec::from(line)],
        deny: Vec::new(),
    };
    assert_eq!(
        delegated.check_role_edit("pat", &role("consume: payments.eu.**")),
        Ok(())
    );
    assert!(matches!(
        delegated.check_role_edit("pat", &role("consume: billing.**")),
        Err(ScopeRefusal::OutsideScope { .. })
    ));
    for administration in ["settings.view", "*", "access.edit: payments.**"] {
        assert!(matches!(
            delegated.check_role_edit("pat", &role(administration)),
            Err(ScopeRefusal::AdministrationAction { .. })
        ));
    }
    assert!(
        !delegated
            .check("pat", Action::AccessEdit, None)
            .is_allowed()
    );
    assert_eq!(delegated.check_role_edit("alice", &role("*")), Ok(()));
}

#[test]
fn the_quoted_refusal_matches_what_the_check_function_says() {
    let policies = policies();
    let decision = policies[2].check(
        "omar",
        Action::Consume,
        Some(Resource::group("payroll.salaries", "default")),
    );
    assert_eq!(
        decision.to_string(),
        "denied by role operator, rule deny 1 (`*: payroll.**`)"
    );
    assert!(PAGE.contains(&format!(
        "`consume` on `payroll.salaries/default` {decision}"
    )));
}
