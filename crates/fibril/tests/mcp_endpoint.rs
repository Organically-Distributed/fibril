//! The MCP endpoint end to end against a booted standalone broker: both
//! protocol eras, tools answering from the admin API, and sign-in and
//! permissions that follow the access policy exactly as the admin API does.

use reqwest::StatusCode;
use serde_json::{Value, json};

#[allow(dead_code)]
mod common;

const OPERATOR: (&str, &str) = ("root", "root-pass");

struct Mcp {
    http: reqwest::Client,
    url: String,
}

impl Mcp {
    fn post(&self, body: &Value) -> reqwest::RequestBuilder {
        self.http
            .post(&self.url)
            .header("accept", "application/json, text/event-stream")
            .json(body)
    }

    /// A handshake-era request, signed in as given.
    async fn call(&self, auth: Option<&str>, method: &str, params: Value) -> (StatusCode, Value) {
        let mut request = self.post(&json!({
            "jsonrpc": "2.0", "id": 1, "method": method, "params": params
        }));
        if let Some(token) = auth {
            request = request.bearer_auth(token);
        }
        let response = request.send().await.expect("request");
        let status = response.status();
        let text = response.text().await.expect("body");
        (status, serde_json::from_str(&text).unwrap_or(Value::Null))
    }

    /// A tool call, returning whether it failed and its decoded text.
    async fn tool(
        &self,
        auth: Option<&str>,
        name: &str,
        arguments: Value,
    ) -> (bool, Value, String) {
        let (status, body) = self
            .call(
                auth,
                "tools/call",
                json!({ "name": name, "arguments": arguments }),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let result = &body["result"];
        let text = result["content"][0]["text"]
            .as_str()
            .expect("text")
            .to_string();
        let decoded = serde_json::from_str(&text).unwrap_or(Value::Null);
        (result["isError"] == true, decoded, text)
    }
}

async fn admin(base: &str, method: reqwest::Method, path: &str, body: Value) -> Value {
    let response = reqwest::Client::new()
        .request(method, format!("{base}/admin/api{path}"))
        .basic_auth(OPERATOR.0, Some(OPERATOR.1))
        .json(&body)
        .send()
        .await
        .expect("admin request");
    let status = response.status();
    let text = response.text().await.expect("body");
    assert!(status.is_success(), "{path}: {status} {text}");
    serde_json::from_str(&text).unwrap_or(Value::Null)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tools_answer_in_both_protocol_eras() {
    let server = common::boot_server("fibril-mcp-open", "api", true, |_| {}).await;
    let base = format!("http://{}", server.admin_addr);
    let mcp = Mcp {
        http: reqwest::Client::new(),
        url: format!("{base}/mcp"),
    };
    for topic in ["orders.eu", "orders.us", "billing.invoices"] {
        let created = mcp
            .http
            .post(format!("{base}/admin/api/queues"))
            .json(&json!({ "topic": topic }))
            .send()
            .await
            .expect("create queue");
        assert!(created.status().is_success());
        mcp.http
            .post(format!("{base}/admin/api/publish"))
            .json(&json!({ "topic": topic, "text": "hello" }))
            .send()
            .await
            .expect("publish");
    }

    // The handshake: a version this server has is echoed, an unknown one is
    // answered with the newest handshake version.
    let (status, body) = mcp
        .call(
            None,
            "initialize",
            json!({ "protocolVersion": "2025-06-18", "capabilities": {} }),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["result"]["protocolVersion"], "2025-06-18");
    assert_eq!(body["result"]["serverInfo"]["name"], "fibril");
    assert!(body["result"]["capabilities"]["tools"].is_object());
    let (_, body) = mcp
        .call(
            None,
            "initialize",
            json!({ "protocolVersion": "1999-01-01" }),
        )
        .await;
    assert_eq!(body["result"]["protocolVersion"], "2025-11-25");

    // A notification is accepted without a body, and there is no stream.
    let notified = mcp
        .post(&json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }))
        .send()
        .await
        .expect("notification");
    assert_eq!(notified.status(), StatusCode::ACCEPTED);
    let get = mcp.http.get(&mcp.url).send().await.expect("get");
    assert_eq!(get.status(), StatusCode::METHOD_NOT_ALLOWED);

    let (_, body) = mcp.call(None, "tools/list", json!({})).await;
    let tools = body["result"]["tools"].as_array().expect("tools");
    assert!(tools.iter().any(|tool| tool["name"] == "attention"));
    assert!(
        tools
            .iter()
            .all(|tool| tool["annotations"]["readOnlyHint"] == true)
    );
    // A handshake client gets the result as its revision defines it.
    assert!(body["result"].get("resultType").is_none());
    let (_, body) = mcp.call(None, "ping", json!({})).await;
    assert_eq!(body["result"], json!({}));

    // Tools answer from the admin API.
    let (failed, attention, text) = mcp.tool(None, "attention", json!({})).await;
    assert!(!failed, "{text}");
    let kinds: Vec<&str> = attention["data"]["items"]
        .as_array()
        .expect("items")
        .iter()
        .filter_map(|item| item["kind"].as_str())
        .collect();
    assert!(kinds.contains(&"no_consumer"), "{text}");
    assert!(
        attention["dashboard"]
            .as_str()
            .is_some_and(|url| url.starts_with(&base))
    );
    assert!(attention["observed_at_unix_ms"].as_u64().is_some());

    let (failed, queues, text) = mcp
        .tool(None, "list_queues", json!({ "topic": "orders.**" }))
        .await;
    assert!(!failed, "{text}");
    assert!(
        text.contains("orders.eu") && text.contains("orders.us"),
        "{text}"
    );
    assert!(!text.contains("billing.invoices"), "{text}");
    assert!(queues["data"].is_object());

    let (failed, _, text) = mcp
        .tool(
            None,
            "inspect_messages",
            json!({ "topic": "orders.eu", "limit": 5 }),
        )
        .await;
    assert!(!failed, "{text}");
    assert!(text.contains("\"offset\""), "{text}");
    assert!(
        !text.contains("payload_base64\":\""),
        "payloads stay out: {text}"
    );

    let (failed, _, text) = mcp.tool(None, "inspect_messages", json!({})).await;
    assert!(failed && text.contains("`topic`"), "{text}");
    let (failed, _, text) = mcp
        .tool(None, "list_queues", json!({ "topic": "bad pattern!" }))
        .await;
    assert!(failed && text.contains("pattern"), "{text}");
    let (status, body) = mcp
        .call(None, "tools/call", json!({ "name": "delete_everything" }))
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["error"]["code"], -32602);
    let (status, body) = mcp.call(None, "resources/list", json!({})).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["error"]["code"], -32601);

    let (_, body) = mcp
        .call(
            None,
            "prompts/get",
            json!({ "name": "diagnose_queue", "arguments": { "topic": "orders.eu" } }),
        )
        .await;
    let prompt = body["result"]["messages"][0]["content"]["text"]
        .as_str()
        .expect("prompt");
    assert!(
        prompt.contains("`orders.eu`") && !prompt.contains("{topic}"),
        "{prompt}"
    );

    // The stateless era: no handshake, the version in each request's own
    // metadata, and headers that repeat what the body says.
    let meta = json!({
        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
        "io.modelcontextprotocol/clientCapabilities": {}
    });
    let stateless = |method: &str, name: Option<&str>, params: Value| {
        let mut request = mcp
            .post(&json!({ "jsonrpc": "2.0", "id": 9, "method": method, "params": params }))
            .header("MCP-Protocol-Version", "2026-07-28")
            .header("Mcp-Method", method.to_string());
        if let Some(name) = name {
            request = request.header("Mcp-Name", name.to_string());
        }
        async move {
            let response = request.send().await.expect("request");
            let status = response.status();
            let body: Value = response.json().await.expect("json");
            (status, body)
        }
    };
    let (status, body) = stateless("server/discover", None, json!({ "_meta": meta })).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let discovered = &body["result"];
    assert_eq!(discovered["resultType"], "complete");
    assert!(
        discovered["supportedVersions"]
            .as_array()
            .is_some_and(|versions| versions.contains(&json!("2026-07-28"))),
        "{body}"
    );
    assert_eq!(
        discovered["_meta"]["io.modelcontextprotocol/serverInfo"]["name"],
        "fibril"
    );
    assert!(discovered["ttlMs"].as_u64().is_some() && discovered["cacheScope"].is_string());

    let (status, body) = stateless("tools/list", None, json!({ "_meta": meta })).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["result"]["resultType"], "complete");
    assert!(body["result"]["ttlMs"].as_u64().is_some());

    let (status, body) = stateless(
        "tools/call",
        Some("attention"),
        json!({ "name": "attention", "arguments": {}, "_meta": meta }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["result"]["resultType"], "complete");
    assert_eq!(body["result"]["isError"], false);

    // The header names another tool than the body.
    let (status, body) = stateless(
        "tools/call",
        Some("settings"),
        json!({ "name": "attention", "arguments": {}, "_meta": meta }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"]["code"], -32020, "{body}");

    // A version this server lacks is answered with the ones it has.
    let future = json!({
        "io.modelcontextprotocol/protocolVersion": "2031-01-01",
        "io.modelcontextprotocol/clientCapabilities": {}
    });
    let (status, body) = stateless("tools/list", None, json!({ "_meta": future })).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"]["code"], -32022, "{body}");
    assert_eq!(body["error"]["data"]["requested"], "2031-01-01");
    assert!(body["error"]["data"]["supported"].as_array().is_some());

    // Removed from this revision, and unknown methods are a 404 here.
    let (status, body) = stateless("ping", None, json!({ "_meta": meta })).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body["error"]["code"], -32601);

    // A browser page on another site is turned away.
    let cross_site = mcp
        .post(&json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }))
        .header("origin", "https://evil.example")
        .send()
        .await
        .expect("request");
    assert_eq!(cross_site.status(), StatusCode::FORBIDDEN);

    server.handle.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_token_signs_in_and_the_policy_limits_what_tools_show() {
    let server = common::boot_server("fibril-mcp-auth", "api", true, |config| {
        config.admin.auth.enabled = true;
        config.admin.auth.username = OPERATOR.0.to_string();
        config.admin.auth.password = Some(OPERATOR.1.to_string());
    })
    .await;
    let base = format!("http://{}", server.admin_addr);
    let mcp = Mcp {
        http: reqwest::Client::new(),
        url: format!("{base}/mcp"),
    };
    for topic in ["orders.eu", "billing.invoices"] {
        admin(
            &base,
            reqwest::Method::POST,
            "/queues",
            json!({ "topic": topic }),
        )
        .await;
    }
    admin(
        &base,
        reqwest::Method::POST,
        "/users",
        json!({ "username": "ada", "password": "some-pass" }),
    )
    .await;
    for user in ["agent", "narrow"] {
        admin(
            &base,
            reqwest::Method::POST,
            "/users",
            json!({ "username": user, "service": true }),
        )
        .await;
    }
    admin(
        &base,
        reqwest::Method::PUT,
        "/access",
        json!({
            "expected_version": 0,
            "policy": {
                "roles": {
                    "ops": { "allow": ["*"] },
                    "diagnostics": { "allow": ["view: **", "cluster.view", "settings.view"] },
                    "orders-viewer": { "allow": ["view: orders.**"] }
                },
                "users": {
                    "ada": ["ops"],
                    "agent": ["diagnostics"],
                    "narrow": ["orders-viewer"]
                }
            }
        }),
    )
    .await;
    let mut tokens = Vec::new();
    for user in ["agent", "narrow"] {
        let created = admin(
            &base,
            reqwest::Method::POST,
            &format!("/users/{user}/tokens"),
            json!({ "label": "mcp" }),
        )
        .await;
        tokens.push(created["token"].as_str().expect("token").to_string());
    }
    let (agent, narrow) = (tokens[0].as_str(), tokens[1].as_str());

    // No credentials, and a token that is not one.
    let (status, _) = mcp.call(None, "tools/list", json!({})).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let unsigned = mcp
        .post(&json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }))
        .send()
        .await
        .expect("request");
    assert!(
        unsigned
            .headers()
            .get("www-authenticate")
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| value.starts_with("Bearer")),
    );
    let (status, _) = mcp
        .call(Some("fbt_nope_nope"), "tools/list", json!({}))
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // The diagnostics role reads everything and can change nothing.
    let (failed, me, text) = mcp.tool(Some(agent), "whoami", json!({})).await;
    assert!(!failed, "{text}");
    assert!(
        me["data"]["caller"]
            .as_str()
            .is_some_and(|caller| caller.starts_with("agent token:")),
        "{text}"
    );
    for tool in [
        "attention",
        "cluster_overview",
        "settings",
        "recent_activity",
        "topology",
    ] {
        let (failed, _, text) = mcp.tool(Some(agent), tool, json!({})).await;
        assert!(!failed, "{tool}: {text}");
    }
    let (failed, _, text) = mcp.tool(Some(agent), "list_queues", json!({})).await;
    assert!(
        !failed && text.contains("orders.eu") && text.contains("billing.invoices"),
        "{text}"
    );
    // The token works for MCP only as far as the policy lets it anywhere:
    // the same token is refused a change on the admin API.
    let refused = mcp
        .http
        .post(format!("{base}/admin/api/queues"))
        .bearer_auth(agent)
        .json(&json!({ "topic": "made.by.agent" }))
        .send()
        .await
        .expect("request");
    assert_eq!(refused.status(), StatusCode::FORBIDDEN);

    // A narrower user sees its own topics and is told what it lacks.
    let (failed, _, text) = mcp.tool(Some(narrow), "list_queues", json!({})).await;
    assert!(!failed && text.contains("orders.eu"), "{text}");
    assert!(!text.contains("billing.invoices"), "{text}");
    let (failed, _, text) = mcp.tool(Some(narrow), "settings", json!({})).await;
    assert!(failed && text.contains("403"), "{text}");
    let (failed, _, text) = mcp
        .tool(
            Some(narrow),
            "inspect_messages",
            json!({ "topic": "billing.invoices" }),
        )
        .await;
    assert!(
        failed && text.contains("`view` on `billing.invoices"),
        "{text}"
    );

    // Calls are in the activity feed under the token's principal, once per
    // tool however often it was called.
    mcp.tool(Some(agent), "attention", json!({})).await;
    let audit = admin(&base, reqwest::Method::GET, "/audit", Value::Null).await;
    let calls: Vec<&Value> = audit["entries"]
        .as_array()
        .expect("entries")
        .iter()
        .filter(|entry| entry["kind"] == "mcp_call" && entry["subject"] == "attention")
        .collect();
    assert_eq!(calls.len(), 1, "{audit:#}");
    assert!(
        calls[0]["actor"]
            .as_str()
            .is_some_and(|actor| actor.starts_with("agent token:")),
        "{calls:?}"
    );

    // Revoking the token ends its access at once.
    let listed = admin(
        &base,
        reqwest::Method::GET,
        "/users/agent/tokens",
        Value::Null,
    )
    .await;
    let id = listed[0]["id"].as_str().expect("token id").to_string();
    admin(
        &base,
        reqwest::Method::DELETE,
        &format!("/users/agent/tokens/{id}"),
        Value::Null,
    )
    .await;
    let (status, _) = mcp.call(Some(agent), "tools/list", json!({})).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    server.handle.abort();
}
