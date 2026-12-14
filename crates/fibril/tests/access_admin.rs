//! The access policy through the admin API, end to end against a booted
//! standalone broker: read the empty state, write a policy, and have invalid,
//! stale and self-locking writes refused without changing what is stored.

mod common;

const POLICY: &str = r#"{
    "roles": {
        "ops": { "allow": ["*"] },
        "support": { "allow": ["view: **", "settings.view"], "deny": ["view: payroll.**"] }
    },
    "users": { "alice": ["ops"], "bob": ["support"] }
}"#;

fn policy() -> serde_json::Value {
    serde_json::from_str(POLICY).expect("policy json")
}

async fn put(
    http: &reqwest::Client,
    url: &str,
    expected_version: u64,
    policy: serde_json::Value,
) -> (reqwest::StatusCode, serde_json::Value) {
    let response = http
        .put(url)
        .json(&serde_json::json!({ "expected_version": expected_version, "policy": policy }))
        .send()
        .await
        .expect("put request");
    let status = response.status();
    (status, response.json().await.expect("put response json"))
}

async fn get(http: &reqwest::Client, url: &str) -> serde_json::Value {
    http.get(url)
        .send()
        .await
        .expect("get request")
        .json()
        .await
        .expect("get json")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn admin_api_reads_writes_and_guards_the_access_policy() {
    let server = common::boot_server("fibril-access-admin", "api", true, |_| {}).await;
    let http = reqwest::Client::new();
    let url = format!("http://{}/admin/api/access", server.admin_addr);
    let users_url = format!("http://{}/admin/api/users", server.admin_addr);

    // Nothing is written yet: access control is off.
    let initial = get(&http, &url).await;
    assert_eq!(initial["version"], 0, "{initial}");
    assert!(initial["policy"].is_null(), "{initial}");

    for username in ["alice", "bob"] {
        let created = http
            .post(&users_url)
            .json(&serde_json::json!({ "username": username, "password": "some-pass" }))
            .send()
            .await
            .expect("create user");
        assert!(created.status().is_success(), "{}", created.status());
    }

    // An invalid policy is refused with every problem named.
    let (status, body) = put(
        &http,
        &url,
        0,
        serde_json::json!({
            "roles": { "broken": { "allow": ["fly: **", "view: team-*-*"] } },
            "users": { "alice": ["missing"] }
        }),
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["code"], "invalid_access_policy", "{body}");
    assert_eq!(body["problems"].as_array().map(Vec::len), Some(3), "{body}");

    // A policy that leaves no existing user able to edit it is refused.
    let (status, body) = put(
        &http,
        &url,
        0,
        serde_json::json!({
            "roles": { "support": { "allow": ["view: **"] } },
            "users": { "bob": ["support"] }
        }),
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["code"], "access_policy_lockout", "{body}");

    // So is one whose only editor is not an existing user.
    let (status, body) = put(
        &http,
        &url,
        0,
        serde_json::json!({
            "roles": { "ops": { "allow": ["*"] } },
            "users": { "ghost": ["ops"] }
        }),
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["code"], "access_policy_lockout", "{body}");
    assert!(get(&http, &url).await["policy"].is_null());

    // A valid policy is stored and comes back unchanged.
    let (status, stored) = put(&http, &url, 0, policy()).await;
    assert_eq!(status, reqwest::StatusCode::OK, "{stored}");
    let version = stored["version"].as_u64().expect("version");
    assert!(version > 0);
    assert_eq!(stored["policy"], policy());
    assert_eq!(stored["root_editors"], serde_json::json!(["alice"]));
    assert_eq!(get(&http, &url).await, stored);

    // A write based on a stale version is refused and returns the current
    // policy.
    let (status, conflict) = put(&http, &url, 0, serde_json::Value::Null).await;
    assert_eq!(status, reqwest::StatusCode::CONFLICT, "{conflict}");
    assert_eq!(conflict, stored);

    // Writing null turns access control off again.
    let (status, removed) = put(&http, &url, version, serde_json::Value::Null).await;
    assert_eq!(status, reqwest::StatusCode::OK, "{removed}");
    assert!(removed["policy"].is_null(), "{removed}");
    assert!(removed["version"].as_u64().expect("version") > version);

    server.handle.abort();
}
