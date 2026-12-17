//! The admin API checked action by action, end to end against a booted
//! standalone broker with admin auth on: each route asks for the action it
//! needs, listings show only the topics the caller may `view`, and holding
//! one action opens nothing else.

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
        who: &str,
        method: reqwest::Method,
        path: &str,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let password = if who == OPERATOR.0 {
            OPERATOR.1
        } else {
            PASSWORD
        };
        let mut request = self
            .http
            .request(method, format!("{}{path}", self.base))
            .basic_auth(who, Some(password));
        if let Some(body) = body {
            request = request.json(&body);
        }
        let response = request.send().await.expect("request");
        let status = response.status();
        let text = response.text().await.expect("body");
        (status, serde_json::from_str(&text).unwrap_or(Value::Null))
    }

    async fn get(&self, who: &str, path: &str) -> (StatusCode, Value) {
        self.call(who, reqwest::Method::GET, path, None).await
    }

    async fn post(&self, who: &str, path: &str, body: Value) -> (StatusCode, Value) {
        self.call(who, reqwest::Method::POST, path, Some(body))
            .await
    }
}

/// Topics named anywhere in a listing, as `topic` fields or as map keys of
/// the queue listing.
fn topics(listing: &Value) -> Vec<String> {
    fn walk(value: &Value, found: &mut Vec<String>) {
        match value {
            Value::Array(items) => items.iter().for_each(|item| walk(item, found)),
            Value::Object(fields) => {
                if let Some(topic) = fields.get("topic").and_then(Value::as_str) {
                    found.push(topic.to_string());
                }
                fields.values().for_each(|field| walk(field, found));
            }
            _ => {}
        }
    }
    let mut found = Vec::new();
    walk(listing, &mut found);
    if let Some(queues) = listing.get("queues").and_then(Value::as_object) {
        found.extend(queues.keys().cloned());
    }
    found.sort();
    found.dedup();
    found
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn each_admin_route_asks_for_its_own_action() {
    let server = common::boot_server("fibril-access-routes", "api", true, |config| {
        config.admin.auth.enabled = true;
        config.admin.auth.username = OPERATOR.0.to_string();
        config.admin.auth.password = Some(OPERATOR.1.to_string());
    })
    .await;
    let api = Api {
        http: reqwest::Client::new(),
        base: format!("http://{}/admin/api", server.admin_addr),
    };

    for user in ["alice", "vera", "dana", "sam", "una", "olaf", "nobody"] {
        let (status, body) = api
            .post(
                OPERATOR.0,
                "/users",
                json!({ "username": user, "password": PASSWORD }),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }
    for topic in ["orders.eu", "orders.us", "billing.invoices"] {
        let (status, body) = api
            .post(OPERATOR.0, "/queues", json!({ "topic": topic }))
            .await;
        assert!(status.is_success(), "{status} {body}");
        let (status, body) = api
            .post(
                OPERATOR.0,
                "/publish",
                json!({ "topic": topic, "text": "hello" }),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }
    let (status, body) = api
        .call(
            OPERATOR.0,
            reqwest::Method::PUT,
            "/access",
            Some(json!({
                "expected_version": 0,
                "policy": {
                    "roles": {
                        "ops": { "allow": ["*"] },
                        "orders-viewer": { "allow": ["view: orders.**"] },
                        "orders-owner": {
                            "allow": ["view, read, declare, delete, publish: orders.**"]
                        },
                        "settings-reader": { "allow": ["settings.view"] },
                        "user-admin": { "allow": ["users.edit"] },
                        "observer": { "allow": ["cluster.view"] }
                    },
                    "users": {
                        "alice": ["ops"],
                        "vera": ["orders-viewer"],
                        "dana": ["orders-owner"],
                        "sam": ["settings-reader"],
                        "una": ["user-admin"],
                        "olaf": ["observer"]
                    }
                }
            })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    // Listings show a caller the topics they may view and nothing else.
    for path in ["/queues", "/queues_debug"] {
        let (status, all) = api.get("alice", path).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            topics(&all),
            ["billing.invoices", "orders.eu", "orders.us"],
            "{path}: {all}"
        );
        let (status, some) = api.get("vera", path).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(topics(&some), ["orders.eu", "orders.us"], "{path}: {some}");
        let (status, none) = api.get("nobody", path).await;
        assert_eq!(status, StatusCode::OK);
        assert!(topics(&none).is_empty(), "{path}: {none}");
        assert!(!none.to_string().contains("billing"), "{path}: {none}");
    }
    let (_, debug) = api.get("vera", "/queues_debug").await;
    assert_eq!(debug["queue_count"], 2, "{debug}");
    // The node-wide sections of the snapshot are not for a topic viewer.
    assert!(debug.get("command_metrics").is_none(), "{debug}");
    assert!(api.get("alice", "/queues_debug").await.1["command_metrics"].is_object());

    // Viewing opens nothing else.
    for path in ["/overview", "/topology", "/connections", "/audit", "/users"] {
        assert_eq!(
            api.get("vera", path).await.0,
            StatusCode::FORBIDDEN,
            "{path}"
        );
    }
    assert_eq!(
        api.get("vera", "/runtime-settings").await.0,
        StatusCode::FORBIDDEN
    );
    let (status, body) = api
        .post("vera", "/queues", json!({ "topic": "orders.new" }))
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert!(
        body["message"]
            .as_str()
            .is_some_and(|message| message.contains("`declare` on `orders.new/default`")),
        "{body}"
    );
    // Stored messages can be listed with `view`, their payloads need `read`.
    let (status, body) = api.get("vera", "/messages?topic=orders.eu").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = api
        .get("vera", "/messages?topic=orders.eu&include_payload=true")
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(
        api.get("vera", "/messages?topic=billing.invoices").await.0,
        StatusCode::FORBIDDEN
    );

    // Data actions work inside their resources only.
    let (status, body) = api
        .get("dana", "/messages?topic=orders.eu&include_payload=true")
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = api
        .post("dana", "/queues", json!({ "topic": "orders.new" }))
        .await;
    assert!(status.is_success(), "{status} {body}");
    let (status, body) = api
        .post(
            "dana",
            "/publish",
            json!({ "topic": "orders.new", "text": "x" }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = api
        .post("dana", "/queues/delete", json!({ "topic": "orders.new" }))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    for (path, body) in [
        ("/queues", json!({ "topic": "billing.new" })),
        (
            "/publish",
            json!({ "topic": "billing.invoices", "text": "x" }),
        ),
        ("/queues/delete", json!({ "topic": "billing.invoices" })),
        ("/streams", json!({ "topic": "billing.feed" })),
    ] {
        let (status, answer) = api.post("dana", path, body).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{path}: {answer}");
    }
    assert_eq!(
        api.post("dana", "/drain", json!({})).await.0,
        StatusCode::FORBIDDEN
    );

    // Each administration action opens its own routes.
    assert_eq!(api.get("sam", "/runtime-settings").await.0, StatusCode::OK);
    assert_eq!(api.get("sam", "/startup-config").await.0, StatusCode::OK);
    let (_, settings) = api.get("alice", "/runtime-settings").await;
    let (status, _) = api
        .call(
            "sam",
            reqwest::Method::PUT,
            "/runtime-settings",
            Some(json!({
                "expected_version": settings["version"],
                "settings": settings["settings"]
            })),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(api.get("sam", "/overview").await.0, StatusCode::FORBIDDEN);

    for path in [
        "/overview",
        "/topology",
        "/connections",
        "/audit",
        "/attention",
    ] {
        assert_eq!(api.get("olaf", path).await.0, StatusCode::OK, "{path}");
    }
    assert_eq!(
        api.post("olaf", "/drain", json!({})).await.0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(api.get("olaf", "/users").await.0, StatusCode::FORBIDDEN);

    // `users.edit` manages users, but not the credentials of someone who
    // can change the whole policy: that would be a way to become them.
    assert_eq!(api.get("una", "/users").await.0, StatusCode::OK);
    let (status, body) = api
        .post(
            "una",
            "/users",
            json!({ "username": "newcomer", "password": PASSWORD }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = api
        .post("una", "/users/vera/tokens", json!({ "label": "ok" }))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = api
        .post(
            "una",
            "/users",
            json!({ "username": "alice", "password": "taken-over" }),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(
        api.post("una", "/users/alice/tokens", json!({})).await.0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        api.call("una", reqwest::Method::DELETE, "/users/alice", None)
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(api.get("alice", "/access").await.0, StatusCode::OK);

    // A client can ask what it may do before offering it.
    let (status, me) = api.get("sam", "/access/me").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(me["caller"], "sam");
    assert_eq!(me["operator"], false);
    assert_eq!(me["actions"]["settings.view"], true);
    assert_eq!(me["actions"]["settings.edit"], false);
    assert_eq!(api.get(OPERATOR.0, "/access/me").await.1["operator"], true);

    // An action held on some topics is false in `actions`, which means
    // everywhere, and true in `somewhere`.
    let (_, me) = api.get("dana", "/access/me").await;
    assert_eq!(me["actions"]["declare"], false);
    assert_eq!(me["somewhere"]["declare"], true);
    assert_eq!(me["somewhere"]["purge"], false);
    assert_eq!(me["somewhere"]["users.edit"], false);

    // The same question, asked per topic. A topic that does not exist is
    // answered like any other, the policy speaks of names.
    let asked = json!({ "resources": ["orders.eu", "orders.new/workers", "billing.invoices"] });
    let (status, held) = api.post("dana", "/access/held", asked.clone()).await;
    assert_eq!(status, StatusCode::OK, "{held}");
    assert_eq!(held["resources"]["orders.eu"]["delete"], true);
    assert_eq!(held["resources"]["orders.eu"]["purge"], false);
    assert_eq!(held["resources"]["orders.new/workers"]["declare"], true);
    assert_eq!(held["resources"]["billing.invoices"]["view"], false);
    let (_, held) = api.post("vera", "/access/held", asked.clone()).await;
    assert_eq!(held["resources"]["orders.eu"]["view"], true);
    assert_eq!(held["resources"]["orders.eu"]["delete"], false);
    let (_, held) = api.post(OPERATOR.0, "/access/held", asked).await;
    assert_eq!(held["resources"]["billing.invoices"]["purge"], true);

    // Refused changes are in the audit, refused reads are not.
    let (_, audit) = api.get("alice", "/audit").await;
    let entries = audit["entries"].as_array().expect("entries");
    let refused = |actor: &str, subject: &str| {
        entries.iter().any(|entry| {
            entry["kind"] == "admin_refused"
                && entry["outcome"] == "refused"
                && entry["actor"] == actor
                && entry["subject"] == subject
        })
    };
    assert!(refused("vera", "orders.new"), "{entries:#?}");
    assert!(refused("dana", "cluster.manage"), "{entries:#?}");
    assert!(refused("una", "alice"), "{entries:#?}");
    assert!(!refused("vera", "cluster.view"), "{entries:#?}");

    server.handle.abort();
}

/// A replay writes back to the queue each dead letter came from, so it asks
/// `publish` there as well as `replay` on the dead-letter queue.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_replay_needs_publish_on_the_queue_it_writes_to() {
    use fibril_client::{ClientOptions, NewMessage, SubEvent};
    use std::time::Duration;

    let server = common::boot_server("fibril-access-replay", "api", true, |config| {
        config.admin.auth.enabled = true;
        config.admin.auth.username = OPERATOR.0.to_string();
        config.admin.auth.password = Some(OPERATOR.1.to_string());
    })
    .await;
    let api = Api {
        http: reqwest::Client::new(),
        base: format!("http://{}/admin/api", server.admin_addr),
    };

    for user in ["rae", "kit", "wren"] {
        let (status, body) = api
            .post(
                OPERATOR.0,
                "/users",
                json!({ "username": user, "password": PASSWORD }),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }
    let (status, body) = api
        .call(
            OPERATOR.0,
            reqwest::Method::PUT,
            "/global-dlq",
            Some(json!({ "expected_version": 0, "target": { "topic": "dead.letters" } })),
        )
        .await;
    assert!(status.is_success(), "{status} {body}");
    let (status, body) = api
        .post(
            OPERATOR.0,
            "/queues",
            json!({ "topic": "work.jobs", "policy": "global", "max_retries": 0 }),
        )
        .await;
    assert!(status.is_success(), "{status} {body}");

    // One message fails its only attempt and lands in the dead-letter queue.
    let client = ClientOptions::new()
        .auth("wren", PASSWORD)
        .connect(server.broker_addr.to_string())
        .await
        .expect("connect");
    client
        .publisher("work.jobs")
        .expect("publisher")
        .publish_confirmed(NewMessage::text("poison"))
        .await
        .expect("publish");
    let mut sub = client
        .subscribe("work.jobs")
        .unwrap()
        .sub()
        .await
        .expect("subscribe");
    match tokio::time::timeout(Duration::from_secs(20), sub.recv()).await {
        Ok(SubEvent::Delivery(delivery)) => {
            delivery.retry().await.expect("retry");
        }
        other => panic!("expected a delivery, got {other:?}"),
    }
    let mut offset = None;
    for _ in 0..100 {
        let (status, body) = api.get(OPERATOR.0, "/messages?topic=dead.letters").await;
        if status == StatusCode::OK
            && let Some(first) = body["items"].as_array().and_then(|items| items.first())
        {
            offset = first["state"]["offset"].as_u64();
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let offset = offset.expect("the message reaches the dead-letter queue");

    let (status, body) = api
        .call(
            OPERATOR.0,
            reqwest::Method::PUT,
            "/access",
            Some(json!({
                "expected_version": 0,
                "policy": {
                    "roles": {
                        "ops": { "allow": ["*"] },
                        "dlq-only": { "allow": ["replay, view, read: dead.**"] },
                        "dlq-and-work": {
                            "allow": ["replay, view, read: dead.**", "publish: work.**"]
                        }
                    },
                    "users": { "wren": ["ops"], "rae": ["dlq-only"], "kit": ["dlq-and-work"] }
                }
            })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let replay = json!({ "dlq_topic": "dead.letters", "dlq_group": null, "offsets": [offset] });
    let (status, body) = api.post("rae", "/dlq/replay", replay.clone()).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert!(
        body["message"]
            .as_str()
            .is_some_and(|message| message.contains("`publish` on `work.jobs/default`")),
        "{body}"
    );

    let (status, body) = api.post("kit", "/dlq/replay", replay).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["replayed"], 1, "{body}");

    client.shutdown().await;
    server.handle.abort();
}
