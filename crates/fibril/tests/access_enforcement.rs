//! The access policy enforced on client connections, end to end against a
//! booted standalone broker: nothing is restricted until a policy is written,
//! each user can then do only what their roles allow, a policy change closes
//! a subscription that lost its `consume`, and removing the policy lifts every
//! restriction again.

use std::time::Duration;

use fibril_client::{
    Client, ClientOptions, CloseReason, FibrilError, NewMessage, QueueConfig, SubEvent,
};

#[allow(dead_code)]
mod common;

async fn connect(broker: &str, user: &str) -> Client {
    ClientOptions::new()
        .auth(user, "some-pass")
        .connect(broker)
        .await
        .unwrap_or_else(|err| panic!("{user} connects: {err:?}"))
}

async fn put_policy(admin: &str, policy: serde_json::Value) {
    let http = reqwest::Client::new();
    let url = format!("http://{admin}/admin/api/access");
    let current: serde_json::Value = http
        .get(&url)
        .send()
        .await
        .expect("get policy")
        .json()
        .await
        .expect("policy json");
    let response = http
        .put(&url)
        .json(&serde_json::json!({ "expected_version": current["version"], "policy": policy }))
        .send()
        .await
        .expect("put policy");
    assert!(
        response.status().is_success(),
        "put policy: {} {}",
        response.status(),
        response.text().await.unwrap_or_default()
    );
}

fn policy(worker_consumes: &str) -> serde_json::Value {
    serde_json::json!({
        "roles": {
            "ops": { "allow": ["*"] },
            "producer": { "allow": ["publish, declare: billing.**"] },
            "worker": { "allow": [format!("consume: {worker_consumes}")] }
        },
        "users": { "alice": ["ops"], "pat": ["producer"], "wes": ["worker"] }
    })
}

async fn publish(client: &Client, topic: &str) -> Result<u64, FibrilError> {
    client
        .publisher(topic)
        .expect("publisher")
        .publish_confirmed(NewMessage::text("payload"))
        .await
}

/// Asserts a request was refused by the access policy, with the reason named.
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_policy_decides_what_each_connection_may_do() {
    let server = common::boot_server("fibril-access-enforce", "protocol", true, |_| {}).await;
    let broker = server.broker_addr.to_string();
    let admin = server.admin_addr.to_string();

    let http = reqwest::Client::new();
    for user in ["alice", "pat", "wes"] {
        let created = http
            .post(format!("http://{admin}/admin/api/users"))
            .json(&serde_json::json!({ "username": user, "password": "some-pass" }))
            .send()
            .await
            .expect("create user");
        assert!(created.status().is_success(), "{}", created.status());
    }

    let pat = connect(&broker, "pat").await;
    let wes = connect(&broker, "wes").await;

    // No policy yet: any authenticated user may do anything.
    publish(&pat, "orders.new").await.expect("open publish");
    publish(&wes, "billing.invoices")
        .await
        .expect("open publish");

    put_policy(&admin, policy("billing.**")).await;

    // The producer publishes and declares inside its namespace only, and
    // cannot consume even there.
    publish(&pat, "billing.invoices")
        .await
        .expect("allowed publish");
    // Refused twice on one connection, to be found once in the audit.
    for _ in 0..2 {
        assert_forbidden(
            publish(&pat, "orders.new").await,
            "`publish` on `orders.new/default`",
        );
    }
    pat.declare_queue(QueueConfig::new("billing.refunds").unwrap())
        .await
        .expect("allowed declare");
    assert_forbidden(
        pat.declare_queue(QueueConfig::new("orders.returns").unwrap())
            .await,
        "`declare` on `orders.returns/default`",
    );
    assert_forbidden(
        pat.subscribe("billing.invoices")
            .unwrap()
            .sub()
            .await
            .map(|_| ()),
        "`consume` on `billing.invoices/default`",
    );

    // The worker consumes there and cannot publish.
    assert_forbidden(publish(&wes, "billing.invoices").await, "`publish`");
    let mut sub = wes
        .subscribe("billing.invoices")
        .unwrap()
        .prefetch(4)
        .sub()
        .await
        .expect("allowed subscribe");
    match tokio::time::timeout(Duration::from_secs(20), sub.recv()).await {
        Ok(SubEvent::Delivery(_)) => {}
        other => panic!("the worker should receive a delivery, got {other:?}"),
    }

    // Moving the worker's `consume` elsewhere closes the open subscription
    // with the typed reason, without a request from the client.
    put_policy(&admin, policy("orders.**")).await;
    let closed = tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            if let SubEvent::Closed(reason) = sub.recv().await {
                break reason;
            }
        }
    })
    .await
    .expect("the subscription closes after the policy change");
    assert!(
        matches!(&closed, CloseReason::Forbidden { message } if message.contains("`consume`")),
        "{closed:?}"
    );
    assert_forbidden(
        wes.subscribe("billing.invoices")
            .unwrap()
            .sub()
            .await
            .map(|_| ()),
        "`consume` on `billing.invoices/default`",
    );
    // The same change opened another namespace to it.
    pat.shutdown().await;
    let alice = connect(&broker, "alice").await;
    publish(&alice, "orders.new").await.expect("ops publish");
    let mut orders = wes
        .subscribe("orders.new")
        .unwrap()
        .sub()
        .await
        .expect("newly allowed subscribe");
    match tokio::time::timeout(Duration::from_secs(20), orders.recv()).await {
        Ok(SubEvent::Delivery(_)) => {}
        other => panic!("the worker should receive from orders, got {other:?}"),
    }

    // The audit names who was refused what, once per connection, action and
    // resource, next to the changes made through the admin API.
    let audit: serde_json::Value = http
        .get(format!("http://{admin}/admin/api/audit"))
        .send()
        .await
        .expect("get audit")
        .json()
        .await
        .expect("audit json");
    let entries = audit["entries"].as_array().expect("entries");
    let found = |kind: &str, actor: &str, subject: &str| {
        entries
            .iter()
            .filter(|entry| {
                entry["kind"] == kind && entry["actor"] == actor && entry["subject"] == subject
            })
            .collect::<Vec<_>>()
    };
    let refused = found("client_refused", "pat", "orders.new");
    assert_eq!(refused.len(), 1, "{entries:#?}");
    assert_eq!(refused[0]["outcome"], "refused");
    assert!(
        refused[0]["detail"]
            .as_str()
            .is_some_and(|detail| detail.contains("`publish`")),
        "{refused:?}"
    );
    assert_eq!(found("client_refused", "pat", "orders.returns").len(), 1);
    // The worker has two: its `publish`, and its `consume` under the second
    // policy, where the forced close of the open subscription and the retry
    // after it count as one.
    assert_eq!(found("client_refused", "wes", "billing.invoices").len(), 2);
    assert_eq!(found("user_saved", "operator", "pat").len(), 1);
    assert_eq!(found("access_changed", "operator", "policy").len(), 2);

    // Removing the policy lifts every restriction.
    put_policy(&admin, serde_json::Value::Null).await;
    publish(&wes, "billing.invoices")
        .await
        .expect("open publish after the policy is removed");

    alice.shutdown().await;
    wes.shutdown().await;
    server.handle.abort();
}

/// A standalone broker creates a queue or group on first use. Under a policy
/// that first use needs `declare` too, while a queue that exists needs only
/// the action being performed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn using_a_queue_that_does_not_exist_needs_declare() {
    let server = common::boot_server("fibril-access-create", "protocol", true, |_| {}).await;
    let broker = server.broker_addr.to_string();
    let admin = server.admin_addr.to_string();

    let http = reqwest::Client::new();
    for user in ["ada", "uma", "dee"] {
        let created = http
            .post(format!("http://{admin}/admin/api/users"))
            .json(&serde_json::json!({ "username": user, "password": "some-pass" }))
            .send()
            .await
            .expect("create user");
        assert!(created.status().is_success(), "{}", created.status());
    }

    // Created by use while nothing is restricted.
    let uma = connect(&broker, "uma").await;
    publish(&uma, "jobs.old").await.expect("open publish");
    uma.shutdown().await;

    put_policy(
        &admin,
        serde_json::json!({
            "roles": {
                "ops": { "allow": ["*"] },
                "user": { "allow": ["publish, consume: jobs.**"] },
                "owner": { "allow": ["declare: jobs.**"] }
            },
            "users": { "ada": ["ops"], "uma": ["user"], "dee": ["owner"] }
        }),
    )
    .await;

    // A fresh connection, so nothing about `jobs.old` is remembered.
    let uma = connect(&broker, "uma").await;
    publish(&uma, "jobs.old")
        .await
        .expect("publish to an existing queue");
    uma.subscribe("jobs.old")
        .unwrap()
        .sub()
        .await
        .expect("subscribe to an existing queue");

    assert_forbidden(publish(&uma, "jobs.new").await, "does not exist yet");
    assert_forbidden(
        publish(&uma, "jobs.new").await,
        "`declare` on `jobs.new/default`",
    );
    assert_forbidden(
        uma.subscribe("jobs.new").unwrap().sub().await.map(|_| ()),
        "`declare` on `jobs.new/default`",
    );
    // A new group on an existing topic is a new queue as well.
    assert_forbidden(
        uma.subscribe("jobs.old")
            .unwrap()
            .group("audit")
            .unwrap()
            .sub()
            .await
            .map(|_| ()),
        "`declare` on `jobs.old/audit`",
    );

    let dee = connect(&broker, "dee").await;
    dee.declare_queue(QueueConfig::new("jobs.new").unwrap())
        .await
        .expect("declare");
    publish(&uma, "jobs.new")
        .await
        .expect("publish once declared");
    uma.subscribe("jobs.new")
        .unwrap()
        .sub()
        .await
        .expect("subscribe once declared");

    uma.shutdown().await;
    dee.shutdown().await;
    server.handle.abort();
}
