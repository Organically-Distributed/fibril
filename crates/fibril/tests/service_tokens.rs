//! Service tokens end to end against a booted standalone broker: a service
//! user with no password logs in with a token, the token is held to the
//! roles it was limited to, an expired token stops working on an open
//! connection, and revoking a token closes the subscriptions that use it.

use std::time::Duration;

use fibril_client::{Client, ClientOptions, CloseReason, FibrilError, NewMessage, SubEvent};

#[allow(dead_code)]
mod common;

async fn connect(broker: &str, user: &str, secret: &str) -> Result<Client, FibrilError> {
    ClientOptions::new()
        .auth(user, secret)
        .connect(broker)
        .await
}

async fn publish(client: &Client, topic: &str) -> Result<u64, FibrilError> {
    client
        .publisher(topic)
        .expect("publisher")
        .publish_confirmed(NewMessage::text("payload"))
        .await
}

fn assert_forbidden<T: std::fmt::Debug>(result: Result<T, FibrilError>, mentions: &str) {
    match result {
        Err(FibrilError::Failure { code: 403, msg }) => {
            assert!(
                msg.contains(mentions),
                "`{msg}` should mention `{mentions}`"
            );
        }
        other => panic!("expected a 403 mentioning `{mentions}`, got {other:?}"),
    }
}

async fn create_token(
    http: &reqwest::Client,
    admin: &str,
    user: &str,
    body: serde_json::Value,
) -> reqwest::Response {
    http.post(format!("http://{admin}/admin/api/users/{user}/tokens"))
        .json(&body)
        .send()
        .await
        .expect("create token")
}

async fn created(response: reqwest::Response) -> (String, String) {
    assert!(response.status().is_success(), "{}", response.status());
    let body: serde_json::Value = response.json().await.expect("token json");
    (
        body["id"].as_str().expect("id").to_string(),
        body["token"].as_str().expect("token").to_string(),
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_service_logs_in_with_a_token_and_is_held_to_it() {
    let server = common::boot_server("fibril-service-tokens", "protocol", true, |_| {}).await;
    let broker = server.broker_addr.to_string();
    let admin = server.admin_addr.to_string();
    let http = reqwest::Client::new();
    let users_url = format!("http://{admin}/admin/api/users");

    let saved = http
        .post(&users_url)
        .json(&serde_json::json!({ "username": "alice", "password": "some-pass" }))
        .send()
        .await
        .expect("create alice");
    assert!(saved.status().is_success());
    let saved = http
        .post(&users_url)
        .json(&serde_json::json!({ "username": "billing", "service": true }))
        .send()
        .await
        .expect("create service user");
    assert!(saved.status().is_success(), "{}", saved.status());
    // A service user is created once, and never by giving it a password in
    // the same call.
    for body in [
        serde_json::json!({ "username": "billing", "service": true }),
        serde_json::json!({ "username": "other", "service": true, "password": "x" }),
    ] {
        let again = http
            .post(&users_url)
            .json(&body)
            .send()
            .await
            .expect("post");
        assert_eq!(again.status(), 400);
    }
    // It has no password to log in with.
    assert!(connect(&broker, "billing", "").await.is_err());
    assert!(connect(&broker, "billing", "some-pass").await.is_err());

    let policy = serde_json::json!({
        "roles": {
            "ops": { "allow": ["*"] },
            "producer": { "allow": ["publish, declare: billing.**"] },
            "worker": { "allow": ["consume: billing.**"] }
        },
        "users": { "alice": ["ops"], "billing": ["producer", "worker"] }
    });
    // A service user cannot sign in to the admin API, so a policy that
    // leaves only it with `access.edit` would lock everyone out.
    let lockout = http
        .put(format!("http://{admin}/admin/api/access"))
        .json(&serde_json::json!({
            "expected_version": 0,
            "policy": {
                "roles": { "ops": { "allow": ["*"] } },
                "users": { "billing": ["ops"] }
            }
        }))
        .send()
        .await
        .expect("put lockout policy");
    assert!(!lockout.status().is_success(), "{}", lockout.status());
    assert!(
        lockout
            .text()
            .await
            .unwrap_or_default()
            .contains("has a password")
    );

    let stored = http
        .put(format!("http://{admin}/admin/api/access"))
        .json(&serde_json::json!({ "expected_version": 0, "policy": policy }))
        .send()
        .await
        .expect("put policy");
    assert!(stored.status().is_success(), "{}", stored.status());

    // A token can be limited to roles of its user only, and has a bounded
    // lifetime.
    for body in [
        serde_json::json!({ "roles": ["ops"] }),
        serde_json::json!({ "expires_in_secs": 0 }),
        serde_json::json!({ "label": "x".repeat(65) }),
    ] {
        let refused = create_token(&http, &admin, "billing", body).await;
        assert_eq!(refused.status(), 400);
    }
    let unknown = create_token(&http, &admin, "ghost", serde_json::json!({})).await;
    assert_eq!(unknown.status(), 400);

    let (full_id, full) = created(
        create_token(
            &http,
            &admin,
            "billing",
            serde_json::json!({ "label": "invoice writer" }),
        )
        .await,
    )
    .await;
    let (worker_id, worker) = created(
        create_token(
            &http,
            &admin,
            "billing",
            serde_json::json!({ "label": "worker", "roles": ["worker"] }),
        )
        .await,
    )
    .await;
    let (_, brief) = created(
        create_token(
            &http,
            &admin,
            "billing",
            serde_json::json!({ "label": "brief", "expires_in_secs": 3 }),
        )
        .await,
    )
    .await;
    assert!(full.starts_with("fbt_"), "{full}");

    // The token is the password of its own user and of nobody else.
    assert!(connect(&broker, "alice", &full).await.is_err());
    let writer = connect(&broker, "billing", &full)
        .await
        .expect("token login");
    publish(&writer, "billing.invoices")
        .await
        .expect("the full token publishes");

    let limited = connect(&broker, "billing", &worker)
        .await
        .expect("limited token login");
    assert_forbidden(
        publish(&limited, "billing.invoices").await,
        &format!("(token `{worker_id}` is limited to roles worker)"),
    );
    let mut sub = limited
        .subscribe("billing.invoices")
        .unwrap()
        .prefetch(4)
        .sub()
        .await
        .expect("the limited token consumes");
    match tokio::time::timeout(Duration::from_secs(20), sub.recv()).await {
        Ok(SubEvent::Delivery(_)) => {}
        other => panic!("the worker token should receive a delivery, got {other:?}"),
    }

    // An expired token stops working on the connection that logged in with
    // it, and cannot log in again.
    let short = connect(&broker, "billing", &brief)
        .await
        .expect("brief login");
    publish(&short, "billing.invoices")
        .await
        .expect("publish before expiry");
    tokio::time::sleep(Duration::from_secs(4)).await;
    assert_forbidden(publish(&short, "billing.invoices").await, "has expired");
    match connect(&broker, "billing", &brief).await {
        Err(err) => assert!(format!("{err:?}").contains("expired"), "{err:?}"),
        Ok(_) => panic!("an expired token must not log in"),
    }
    short.shutdown().await;

    // The listing shows each token and its use, never the token itself.
    let listing = http
        .get(format!("http://{admin}/admin/api/users/billing/tokens"))
        .send()
        .await
        .expect("list tokens")
        .text()
        .await
        .expect("listing text");
    assert!(!listing.contains("hash"), "{listing}");
    assert!(!listing.contains(&full), "{listing}");
    let tokens: serde_json::Value = serde_json::from_str(&listing).expect("listing json");
    let tokens = tokens.as_array().expect("array");
    assert_eq!(tokens.len(), 3);
    let of = |id: &str| {
        tokens
            .iter()
            .find(|token| token["id"] == id)
            .unwrap_or_else(|| panic!("token {id} listed"))
    };
    assert_eq!(of(&worker_id)["roles"], serde_json::json!(["worker"]));
    assert_eq!(of(&worker_id)["created_by"], "operator");
    assert!(of(&worker_id)["last_used_ms"].is_u64());
    assert!(of(&full_id)["roles"].is_null());
    assert!(tokens.iter().any(|token| token["expired"] == true));

    let users: serde_json::Value = http
        .get(&users_url)
        .send()
        .await
        .expect("list users")
        .json()
        .await
        .expect("users json");
    let billing = users
        .as_array()
        .expect("users")
        .iter()
        .find(|user| user["username"] == "billing")
        .expect("billing listed");
    assert_eq!(billing["has_password"], false);
    assert_eq!(billing["tokens"], 2);

    // Revoking closes the open subscription without a request from the
    // client, and the token no longer logs in. The other token is untouched.
    let revoke_url = format!("http://{admin}/admin/api/users/billing/tokens/{worker_id}");
    let revoked = http.delete(&revoke_url).send().await.expect("revoke");
    assert!(revoked.status().is_success(), "{}", revoked.status());
    let closed = tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            if let SubEvent::Closed(reason) = sub.recv().await {
                break reason;
            }
        }
    })
    .await
    .expect("the subscription closes after the token is revoked");
    assert!(
        matches!(&closed, CloseReason::Forbidden { message } if message.contains("was revoked")),
        "{closed:?}"
    );
    assert!(connect(&broker, "billing", &worker).await.is_err());
    assert_eq!(
        http.delete(&revoke_url)
            .send()
            .await
            .expect("revoke again")
            .status(),
        404
    );
    publish(&writer, "billing.invoices")
        .await
        .expect("the other token still works");

    // The audit names the token that was refused and who managed tokens.
    let audit: serde_json::Value = http
        .get(format!("http://{admin}/admin/api/audit"))
        .send()
        .await
        .expect("get audit")
        .json()
        .await
        .expect("audit json");
    let entries = audit["entries"].as_array().expect("entries");
    let count = |kind: &str, actor: &str| {
        entries
            .iter()
            .filter(|entry| entry["kind"] == kind && entry["actor"] == actor)
            .count()
    };
    assert_eq!(count("token_created", "operator"), 3, "{entries:#?}");
    assert_eq!(count("token_revoked", "operator"), 1);
    assert!(
        count("client_refused", &format!("billing token:{worker_id}")) >= 1,
        "{entries:#?}"
    );
    assert!(
        entries
            .iter()
            .all(|entry| !entry.to_string().contains(&full)),
        "the audit must not hold a token"
    );

    writer.shutdown().await;
    limited.shutdown().await;
    server.handle.abort();
}
