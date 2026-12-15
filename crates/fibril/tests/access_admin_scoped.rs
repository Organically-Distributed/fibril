//! Who may change the access policy through the admin API, end to end against
//! a booted standalone broker with admin auth on: the configured admin login
//! is unrestricted, broker users are admitted only while a policy is in
//! effect, a holder of unscoped `access.edit` may change anything, and a
//! delegated administrator may change only roles inside their resources.

use reqwest::StatusCode;
use serde_json::{Value, json};

#[allow(dead_code)]
mod common;

const OPERATOR: (&str, &str) = ("root", "root-pass");
const PASSWORD: &str = "some-pass";

struct Api {
    http: reqwest::Client,
    base: String,
}

impl Api {
    async fn call(
        &self,
        who: (&str, &str),
        method: reqwest::Method,
        path: &str,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let mut request = self
            .http
            .request(method, format!("{}{path}", self.base))
            .basic_auth(who.0, Some(who.1));
        if let Some(body) = body {
            request = request.json(&body);
        }
        let response = request.send().await.expect("request");
        let status = response.status();
        let text = response.text().await.expect("body");
        (status, serde_json::from_str(&text).unwrap_or(Value::Null))
    }

    async fn get(&self, who: (&str, &str), path: &str) -> (StatusCode, Value) {
        self.call(who, reqwest::Method::GET, path, None).await
    }

    async fn put(&self, who: (&str, &str), path: &str, body: Value) -> (StatusCode, Value) {
        self.call(who, reqwest::Method::PUT, path, Some(body)).await
    }

    async fn post(&self, who: (&str, &str), path: &str, body: Value) -> (StatusCode, Value) {
        self.call(who, reqwest::Method::POST, path, Some(body))
            .await
    }

    async fn delete(&self, who: (&str, &str), path: &str) -> (StatusCode, Value) {
        self.call(who, reqwest::Method::DELETE, path, None).await
    }
}

fn policy() -> Value {
    json!({
        "roles": {
            "ops": { "allow": ["*"] },
            "payments-admin": { "allow": ["access.edit: payments.**"] },
            "support": { "allow": ["view: **"], "deny": ["view: payroll.**"] }
        },
        "users": { "alice": ["ops"], "pat": ["payments-admin"], "bob": ["support"] }
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn policy_edits_are_limited_by_the_callers_access_edit() {
    let server = common::boot_server("fibril-access-scoped", "api", true, |config| {
        config.admin.auth.enabled = true;
        config.admin.auth.username = OPERATOR.0.to_string();
        config.admin.auth.password = Some(OPERATOR.1.to_string());
    })
    .await;
    let api = Api {
        http: reqwest::Client::new(),
        base: format!("http://{}/admin/api", server.admin_addr),
    };
    let alice = ("alice", PASSWORD);
    let pat = ("pat", PASSWORD);
    let bob = ("bob", PASSWORD);

    for user in ["alice", "pat", "bob", "carol"] {
        let (status, body) = api
            .post(
                OPERATOR,
                "/users",
                json!({ "username": user, "password": PASSWORD }),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }

    // Without a policy the admin API stays with the configured login.
    assert_eq!(api.get(alice, "/access").await.0, StatusCode::UNAUTHORIZED);
    // Role edits need a policy to edit.
    let (status, body) = api
        .put(OPERATOR, "/access/roles/ops", json!({ "allow": ["*"] }))
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");

    // A draft is checked without being stored.
    let (status, body) = api
        .post(
            OPERATOR,
            "/access/validate",
            json!({ "policy": { "roles": { "r": { "allow": ["fly: **"] } } } }),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["code"], "invalid_access_policy");
    let (status, body) = api
        .post(OPERATOR, "/access/validate", json!({ "policy": policy() }))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body, json!({ "valid": true, "root_editors": ["alice"] }));
    assert!(api.get(OPERATOR, "/access").await.1["policy"].is_null());

    // The check answers from a draft too.
    let (status, body) = api
        .post(
            OPERATOR,
            "/access/check",
            json!({ "user": "bob", "action": "view", "topic": "payroll.eu", "policy": policy() }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body,
        json!({
            "allowed": false,
            "explanation": "denied by role support, rule deny 1 (`view: payroll.**`)"
        })
    );

    let (status, body) = api
        .put(
            OPERATOR,
            "/access",
            json!({ "expected_version": 0, "policy": policy() }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    // Users are admitted now, with their own password only.
    assert_eq!(api.get(bob, "/access").await.0, StatusCode::OK);
    assert_eq!(
        api.get(("bob", "wrong"), "/access").await.0,
        StatusCode::UNAUTHORIZED
    );
    let (status, body) = api
        .post(
            bob,
            "/access/check",
            json!({ "user": "bob", "action": "settings.view" }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["allowed"], false);

    // Routes outside the access API are open only to users who hold every
    // action, so admitting users gives none of them more than their roles.
    assert_eq!(api.get(alice, "/users").await.0, StatusCode::OK);
    assert_eq!(api.get(pat, "/users").await.0, StatusCode::FORBIDDEN);
    assert_eq!(api.get(bob, "/users").await.0, StatusCode::FORBIDDEN);

    // A user without access.edit changes nothing.
    let (status, body) = api
        .put(
            bob,
            "/access/roles/support",
            json!({ "allow": ["view: **"] }),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["code"], "access_forbidden");

    // The delegated administrator creates and assigns roles inside
    // payments.** and nowhere else.
    let (status, body) = api
        .put(
            pat,
            "/access/roles/payments-reader",
            json!({ "allow": ["consume: payments.eu.**"] }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body["policy"]["roles"]["payments-reader"],
        json!({ "allow": ["consume: payments.eu.**"] })
    );
    let (status, body) = api
        .put(
            pat,
            "/access/roles/billing-reader",
            json!({ "allow": ["consume: billing.**"] }),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert!(
        body["message"]
            .as_str()
            .is_some_and(|message| message.contains("`billing.**`")),
        "{body}"
    );
    // Not an administration action, not their own scope, not a role that
    // already reaches outside it, and not the whole document.
    for (path, body) in [
        (
            "/access/roles/helper",
            json!({ "allow": ["settings.view"] }),
        ),
        (
            "/access/roles/payments-admin",
            json!({ "allow": ["access.edit: **"] }),
        ),
        (
            "/access/roles/ops",
            json!({ "allow": ["view: payments.**"] }),
        ),
        (
            "/access",
            json!({ "expected_version": 2, "policy": policy() }),
        ),
    ] {
        let (status, reply) = api.put(pat, path, body).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{path}: {reply}");
    }

    let (status, body) = api
        .put(
            pat,
            "/access/users/carol",
            json!({ "roles": ["payments-reader"] }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["policy"]["users"]["carol"], json!(["payments-reader"]));
    let (status, body) = api
        .put(
            pat,
            "/access/users/carol",
            json!({ "roles": ["payments-reader", "ops"] }),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    // Nor may they take a role outside their scope away from someone.
    let (status, body) = api
        .put(pat, "/access/users/alice", json!({ "roles": [] }))
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");

    // A role still assigned cannot be deleted, an unassigned one can.
    let (status, body) = api.delete(pat, "/access/roles/payments-reader").await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["code"], "invalid_access_policy");
    let (status, body) = api
        .put(pat, "/access/users/carol", json!({ "roles": [] }))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body["policy"]["users"].get("carol").is_none(), "{body}");
    let (status, body) = api.delete(pat, "/access/roles/payments-reader").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        api.delete(pat, "/access/roles/payments-reader").await.0,
        StatusCode::NOT_FOUND
    );

    // The unscoped editor may change anything, except lock everyone out.
    let (status, body) = api
        .put(
            alice,
            "/access/roles/support",
            json!({ "allow": ["view: **", "settings.view"] }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = api
        .put(alice, "/access/users/alice", json!({ "roles": [] }))
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["code"], "access_policy_lockout");

    // The audit holds each change under its author, and the attempts that
    // reached past a delegated scope as refused. It is open only to callers
    // who hold every action.
    let (status, audit) = api.get(alice, "/audit").await;
    assert_eq!(status, StatusCode::OK, "{audit}");
    let entries = audit["entries"].as_array().expect("entries");
    let any = |actor: &str, outcome: &str, subject: &str| {
        entries.iter().any(|entry| {
            entry["kind"] == "access_changed"
                && entry["actor"] == actor
                && entry["outcome"] == outcome
                && entry["subject"] == subject
        })
    };
    assert!(any("alice", "done", "role support"), "{audit}");
    assert!(
        entries.iter().any(|entry| entry["actor"] == "pat"
            && entry["outcome"] == "refused"
            && entry["kind"] == "access_changed"),
        "{audit}"
    );
    assert!(
        entries
            .iter()
            .any(|entry| entry["actor"] == "pat" && entry["outcome"] == "done"),
        "{audit}"
    );
    let (status, _) = api.get(pat, "/audit").await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Effective access: the summary by pattern, the delegated scope, and
    // an exact answer for each queue the caller names.
    let question = json!({
        "user": "bob",
        "topics": [{ "topic": "orders.eu" }, { "topic": "payroll.q3", "group": "audit" }]
    });
    let (status, body) = api.post(pat, "/access/effective", question).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["enabled"], true);
    assert_eq!(body["access"]["roles"], json!(["support"]));
    assert_eq!(body["access"]["grants"][0]["pattern"], "**");
    assert_eq!(body["access"]["grants"][0]["actions"], json!(["view"]));
    let admin = body["access"]["administration"]
        .as_array()
        .expect("administration");
    let allowed: Vec<&Value> = admin.iter().filter(|a| a["allowed"] == true).collect();
    assert_eq!(allowed.len(), 1, "{body}");
    assert_eq!(allowed[0]["action"], "settings.view");
    assert_eq!(body["topics"][0]["group"], "default");
    assert_eq!(body["topics"][0]["actions"], json!(["view"]));
    assert_eq!(body["topics"][1]["group"], "audit");

    let (_, body) = api
        .post(alice, "/access/effective", json!({ "user": "pat" }))
        .await;
    assert_eq!(
        body["access"]["edit_scope"]["patterns"],
        json!(["payments.**"]),
        "{body}"
    );
    assert_eq!(body["access"]["grants"], json!([]));

    // A draft answers in place of the stored policy.
    let draft = json!({
        "user": "bob",
        "topics": [{ "topic": "payroll.q3" }],
        "policy": {
            "roles": {
                "ops": { "allow": ["*"] },
                "support": { "allow": ["view: **"], "deny": ["view: payroll.**"] }
            },
            "users": { "alice": ["ops"], "bob": ["support"] }
        }
    });
    let (status, body) = api.post(alice, "/access/effective", draft).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["topics"][0]["actions"], json!([]));
    assert_eq!(
        body["access"]["grants"][0]["except"][0]["pattern"],
        "payroll.**"
    );

    // Every write is in the history under its author. Anyone admitted may
    // read it, and only the unscoped editor may roll back.
    let (status, history) = api.get(pat, "/access/history").await;
    assert_eq!(status, StatusCode::OK, "{history}");
    assert_eq!(history["change"]["by"], "alice", "{history}");
    assert_eq!(history["change"]["note"], "saved role support");
    let revisions = history["revisions"].as_array().expect("revisions");
    let authors: Vec<&str> = revisions
        .iter()
        .filter_map(|revision| revision["change"]["by"].as_str())
        .collect();
    assert!(authors.contains(&"pat"), "{authors:?}");
    assert!(authors.contains(&"operator"), "{authors:?}");
    // Newest first: the first revision is the policy before the last write.
    let previous = revisions[0].clone();
    assert!(previous["version"].as_u64() < history["version"].as_u64());

    let rollback = json!({ "version": previous["version"] });
    let (status, body) = api.post(pat, "/access/rollback", rollback.clone()).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    let (status, body) = api.post(alice, "/access/rollback", rollback).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["policy"], previous["policy"]);
    assert!(body["version"].as_u64() > history["version"].as_u64());
    let (_, after) = api.get(alice, "/access/history").await;
    assert_eq!(
        after["change"]["note"],
        format!("rolled back to version {}", previous["version"])
    );
    // The version rolled away from is itself kept, so a rollback can be undone.
    assert_eq!(after["revisions"][0]["version"], history["version"]);
    let (status, body) = api
        .post(alice, "/access/rollback", json!({ "version": 999_999 }))
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");

    // A service token signs in like a password and is held to its roles.
    let version = api.get(alice, "/access").await.1["version"].clone();
    let mut with_tokens = policy();
    with_tokens["users"]["alice"] = json!(["ops", "payments-admin"]);
    let (status, body) = api
        .put(
            alice,
            "/access",
            json!({ "expected_version": version, "policy": with_tokens }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let mint = |by: (&'static str, &'static str), body: Value| {
        let api = &api;
        async move {
            let (status, created) = api.post(by, "/users/alice/tokens", body).await;
            assert_eq!(status, StatusCode::OK, "{created}");
            (
                created["id"].as_str().expect("id").to_string(),
                created["token"].as_str().expect("token").to_string(),
            )
        }
    };
    // A full administrator makes tokens with their own login too.
    let (full_id, full) = mint(alice, json!({ "label": "automation" })).await;
    let (scoped_id, scoped) = mint(OPERATOR, json!({ "roles": ["payments-admin"] })).await;
    let (_, brief) = mint(OPERATOR, json!({ "expires_in_secs": 2 })).await;
    let full = ("alice", full.as_str());
    let scoped = ("alice", scoped.as_str());

    // The token belongs to alice alone.
    assert_eq!(
        api.get(("bob", full.1), "/access").await.0,
        StatusCode::UNAUTHORIZED
    );
    // With every role of a full administrator, everything is open, and the
    // change is recorded under the user and the token.
    assert_eq!(api.get(full, "/users").await.0, StatusCode::OK);
    let (status, body) = api
        .put(
            full,
            "/access/roles/orders-reader",
            json!({ "allow": ["consume: orders.**"] }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (_, history) = api.get(alice, "/access/history").await;
    assert_eq!(
        history["change"]["by"],
        format!("alice token:{full_id}"),
        "{history}"
    );

    // Limited to the delegated role, the same user is a delegated
    // administrator and nothing more.
    assert_eq!(api.get(scoped, "/access").await.0, StatusCode::OK);
    assert_eq!(api.get(scoped, "/users").await.0, StatusCode::FORBIDDEN);
    assert_eq!(api.get(scoped, "/audit").await.0, StatusCode::FORBIDDEN);
    assert_eq!(
        api.post(scoped, "/users/alice/tokens", json!({})).await.0,
        StatusCode::FORBIDDEN
    );
    let (status, body) = api
        .put(
            scoped,
            "/access/roles/payments-reader",
            json!({ "allow": ["consume: payments.**"] }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = api
        .put(
            scoped,
            "/access/roles/orders-reader",
            json!({ "allow": ["consume: orders.**", "publish: orders.**"] }),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    let version = api.get(alice, "/access").await.1["version"].clone();
    let (status, body) = api
        .put(
            scoped,
            "/access",
            json!({ "expected_version": version, "policy": null }),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");

    // A dashboard session opened with a token ends when the token does.
    let no_redirect = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .expect("client");
    let login = no_redirect
        .post(format!("http://{}/login", server.admin_addr))
        .header("content-type", "application/x-www-form-urlencoded")
        .body(format!("username=alice&password={}", scoped.1))
        .send()
        .await
        .expect("login");
    assert_eq!(login.status(), StatusCode::SEE_OTHER);
    let cookie = login.headers()["set-cookie"]
        .to_str()
        .expect("cookie")
        .split(';')
        .next()
        .expect("cookie pair")
        .to_string();
    let with_session = || {
        no_redirect
            .get(format!("{}/access", api.base))
            .header("cookie", &cookie)
            .send()
    };
    assert_eq!(with_session().await.expect("get").status(), StatusCode::OK);

    let (status, body) = api
        .delete(alice, &format!("/users/alice/tokens/{scoped_id}"))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(api.get(scoped, "/access").await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(
        with_session().await.expect("get").status(),
        StatusCode::UNAUTHORIZED
    );
    tokio::time::sleep(std::time::Duration::from_secs(3)).await;
    assert_eq!(
        api.get(("alice", brief.as_str()), "/access").await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(api.get(full, "/access").await.0, StatusCode::OK);

    // Removing the policy ends the users' admission, and the configured
    // login still works.
    let version = api.get(alice, "/access").await.1["version"].clone();
    let (status, body) = api
        .put(
            alice,
            "/access",
            json!({ "expected_version": version, "policy": null }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(api.get(alice, "/access").await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(api.get(OPERATOR, "/access").await.0, StatusCode::OK);

    server.handle.abort();
}
