//! The Model Context Protocol endpoint, `POST /mcp`.
//!
//! An agent diagnosing a cluster needs what the dashboard shows: attention
//! items, queues, replication, recent activity, settings. This endpoint
//! offers those as MCP tools so the agent reads them directly.
//!
//! Every tool is one request to an existing admin API route, sent through
//! the same router with the caller's own credentials. Two things follow.
//! The agent and the dashboard cannot disagree, because there is no second
//! code path. And a tool can do exactly what its route allows the caller:
//! the access policy, token limits and listing filters apply unchanged, with
//! nothing to keep in step here.
//!
//! All tools read. The one `POST` among them, the access check, answers a
//! question and stores nothing. Nothing reachable from here changes the
//! cluster.
//!
//! The transport is Streamable HTTP without server-initiated messages: each
//! request is answered with one JSON response, and nothing is remembered
//! between requests. Clients of the handshake revisions call `initialize`
//! first, which needs no state to answer. Clients of the stateless revision
//! skip it and call `server/discover` when they want the same facts.

use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};

use axum::{
    body::{Body, Bytes},
    extract::State,
    http::{HeaderMap, HeaderValue, Method, Request, StatusCode, header},
    response::{IntoResponse, Response},
};
use fibril_broker::access::Pattern;
use serde_json::{Value, json};
use tower::ServiceExt;

use crate::server::AdminServer;

/// Handshake revisions answered by `initialize`, newest first.
const HANDSHAKE_VERSIONS: [&str; 4] = ["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];
/// The stateless revision, where each request names its version itself.
const STATELESS_VERSION: &str = "2026-07-28";

/// A result larger than this is cut down before it is returned. An agent
/// pays for every byte it reads, and a listing of thousands of queues would
/// crowd out the rest of its context.
const MAX_RESULT_BYTES: usize = 48 * 1024;
/// Array and map sizes tried in turn until a result fits.
const ITEM_LIMITS: [usize; 4] = [200, 50, 15, 5];

/// How often one caller's use of one tool is written to the activity feed.
/// An agent calls tools in bursts, and the feed holds a few hundred entries,
/// so recording every call would push everything else out of it.
const AUDIT_EVERY: Duration = Duration::from_secs(300);

const JSONRPC_PARSE_ERROR: i64 = -32700;
const JSONRPC_INVALID_REQUEST: i64 = -32600;
const JSONRPC_METHOD_NOT_FOUND: i64 = -32601;
const JSONRPC_INVALID_PARAMS: i64 = -32602;
/// The stateless revision's codes. They are sent only to stateless
/// requests: a handshake client that saw one would take this server for a
/// stateless one and never fall back to `initialize`.
const HEADER_MISMATCH: i64 = -32020;
const UNSUPPORTED_VERSION: i64 = -32022;

const META_PROTOCOL_VERSION: &str = "io.modelcontextprotocol/protocolVersion";
const META_CLIENT_CAPABILITIES: &str = "io.modelcontextprotocol/clientCapabilities";
const META_SERVER_INFO: &str = "io.modelcontextprotocol/serverInfo";

/// How long a stateless client may keep the tool and prompt lists.
const LIST_TTL_MS: u64 = 3_600_000;

const INSTRUCTIONS: &str = "Read-only view of a Fibril message broker, the same data its \
admin dashboard shows. Start with `attention`, which lists what the broker itself considers \
wrong, then `cluster_overview`. Results are capped in size: narrow a listing with `topic` \
when it reports truncation. A refusal names the permission the signed-in user lacks. \
Nothing here changes the broker.";

/// How a tool's arguments reach its route.
#[derive(Clone, Copy)]
enum Call {
    /// `GET` with the named arguments as the query string.
    Get(&'static [&'static str]),
    /// `POST` with the named arguments as a JSON object.
    Post(&'static [&'static str]),
}

struct Tool {
    name: &'static str,
    title: &'static str,
    description: &'static str,
    path: &'static str,
    call: Call,
    /// Arguments the tool accepts, as JSON Schema properties.
    properties: fn() -> Value,
    required: &'static [&'static str],
    /// Whether the result lists queues or streams and can be narrowed by a
    /// `topic` pattern after the route answers.
    topic_filter: bool,
    /// The dashboard page showing the same thing.
    page: &'static str,
}

fn no_properties() -> Value {
    json!({})
}

fn topic_filter_properties() -> Value {
    json!({
        "topic": {
            "type": "string",
            "description": "Only entries whose topic matches this pattern, in the access \
                            policy syntax: `orders.eu` for one topic, `orders.*` for one more \
                            segment, `orders.**` for everything below."
        }
    })
}

fn message_properties() -> Value {
    json!({
        "topic": { "type": "string", "description": "Queue or stream topic." },
        "group": { "type": "string", "description": "Consumer group, when the queue has one." },
        "partition": { "type": "integer", "minimum": 0, "description": "Partition to read. Offsets are per partition. Default 0." },
        "from": { "type": "integer", "minimum": 0, "description": "First offset to return. Default 0." },
        "limit": { "type": "integer", "minimum": 1, "maximum": 50, "description": "Messages to return. Default 20." },
        "status": { "type": "string", "description": "Only messages in this state, for example `ready` or `inflight`." },
        "include_settled": { "type": "boolean", "description": "Also list messages already acknowledged." },
        "include_payload": { "type": "boolean", "description": "Return payloads as base64, truncated. Needs the `read` permission on the topic. Off by default: metadata alone usually answers the question." }
    })
}

fn access_check_properties() -> Value {
    json!({
        "user": { "type": "string", "description": "User name to check." },
        "action": { "type": "string", "description": "Action, for example `publish`, `consume`, `declare`, `view` or `settings.edit`." },
        "topic": { "type": "string", "description": "Topic, required for data actions such as `publish`." },
        "group": { "type": "string", "description": "Consumer group. Absent means the default group." }
    })
}

const TOOLS: &[Tool] = &[
    Tool {
        name: "attention",
        title: "What needs attention",
        description: "Conditions the broker itself rates as needing an operator: quarantined \
                      partitions, a backlog nobody consumes, a growing backlog, stalled \
                      replication, low disk, an expiring certificate. Each item has a \
                      severity, the subject it is about and where it is resolved. Start here.",
        path: "/admin/api/attention",
        call: Call::Get(&[]),
        properties: no_properties,
        required: &[],
        topic_filter: false,
        page: "/",
    },
    Tool {
        name: "cluster_overview",
        title: "Cluster overview",
        description: "Totals for this broker: messages published, delivered, acknowledged, \
                      redelivered and expired, connections, storage operations and disk use \
                      per queue, memory and CPU.",
        path: "/admin/api/overview",
        call: Call::Get(&[]),
        properties: no_properties,
        required: &[],
        topic_filter: false,
        page: "/",
    },
    Tool {
        name: "recent_history",
        title: "Recent trends",
        description: "Time series for roughly the last 30 minutes at 5 second steps: \
                      throughput, backlog, connections, memory and CPU. Use it to tell a \
                      steady state from a change. The series start empty after a restart.",
        path: "/admin/api/history",
        call: Call::Get(&[]),
        properties: no_properties,
        required: &[],
        topic_filter: false,
        page: "/",
    },
    Tool {
        name: "recent_activity",
        title: "Recent activity",
        description: "The activity feed, newest first: queues declared and deleted, settings \
                      and access policy changes with who made them, requests the access \
                      policy refused, nodes joining and leaving, attention items raised and \
                      resolved. Held in memory, so it starts empty after a restart.",
        path: "/admin/api/audit",
        call: Call::Get(&[]),
        properties: no_properties,
        required: &[],
        topic_filter: false,
        page: "/admin/activity",
    },
    Tool {
        name: "topology",
        title: "Cluster topology",
        description: "Nodes with their liveness and roles, the coordination leader, and which \
                      node owns and which nodes follow each queue and stream partition. On a \
                      standalone broker this shows the single node.",
        path: "/admin/api/topology",
        call: Call::Get(&[]),
        properties: no_properties,
        required: &[],
        topic_filter: false,
        page: "/admin/topology",
    },
    Tool {
        name: "list_queues",
        title: "Queues",
        description: "Queues loaded on this broker with ready and in-flight counts per \
                      partition, their settings, and replication state in a cluster. Only \
                      queues the signed-in user may view are listed. Narrow with `topic`.",
        path: "/admin/api/queues",
        call: Call::Get(&[]),
        properties: topic_filter_properties,
        required: &[],
        topic_filter: true,
        page: "/admin/queues",
    },
    Tool {
        name: "list_streams",
        title: "Streams",
        description: "Streams on this broker with their partitions, retention, subscribers \
                      and lag recoveries. Narrow with `topic`.",
        path: "/admin/api/streams",
        call: Call::Get(&[]),
        properties: topic_filter_properties,
        required: &[],
        topic_filter: true,
        page: "/admin/streams",
    },
    Tool {
        name: "queue_internals",
        title: "Queue internals",
        description: "Storage-level state per queue partition: offsets, loaded or unloaded, \
                      pending work and broker activity. More detail than `list_queues`, for \
                      when a queue looks stuck. Narrow with `topic`.",
        path: "/admin/api/queues_debug",
        call: Call::Get(&[]),
        properties: topic_filter_properties,
        required: &[],
        topic_filter: true,
        page: "/admin/diagnostics",
    },
    Tool {
        name: "inspect_messages",
        title: "Messages in a queue",
        description: "Messages stored in one queue partition: offset, state, delivery \
                      attempts, headers and size. Dead-lettered messages carry the reason \
                      and the queue they came from in their headers. Payloads are left out \
                      unless asked for.",
        path: "/admin/api/messages",
        call: Call::Get(&[
            "topic",
            "group",
            "partition",
            "from",
            "limit",
            "status",
            "include_settled",
            "include_payload",
        ]),
        properties: message_properties,
        required: &["topic"],
        topic_filter: false,
        page: "/admin/messages",
    },
    Tool {
        name: "connections",
        title: "Client connections",
        description: "Open client connections: address, user, how long connected, and \
                      messages published.",
        path: "/admin/api/connections",
        call: Call::Get(&[]),
        properties: no_properties,
        required: &[],
        topic_filter: false,
        page: "/admin/connections",
    },
    Tool {
        name: "subscriptions",
        title: "Subscriptions",
        description: "Open subscriptions: which connection consumes which queue or stream, \
                      with its prefetch and in-flight count. A queue with a backlog and no \
                      entry here has no consumer.",
        path: "/admin/api/subscriptions",
        call: Call::Get(&[]),
        properties: topic_filter_properties,
        required: &[],
        topic_filter: true,
        page: "/admin/subscriptions",
    },
    Tool {
        name: "recovery_status",
        title: "Recovery and quarantine",
        description: "Partitions quarantined by recovery, with the evidence for each and \
                      the policy that decides whether a mismatch stops the broker from \
                      serving.",
        path: "/admin/api/quarantine",
        call: Call::Get(&[]),
        properties: no_properties,
        required: &[],
        topic_filter: false,
        page: "/admin/diagnostics",
    },
    Tool {
        name: "settings",
        title: "Runtime settings",
        description: "Runtime settings in effect, their version, which are locked by \
                      startup configuration, and whether the stored settings loaded. Needs \
                      the `settings.view` permission.",
        path: "/admin/api/runtime-settings",
        call: Call::Get(&[]),
        properties: no_properties,
        required: &[],
        topic_filter: false,
        page: "/admin/settings",
    },
    Tool {
        name: "access_check",
        title: "Explain an access decision",
        description: "Whether a user may perform an action, and which rule of the access \
                      policy decides. Use it when a client reports a 403. Stores nothing.",
        path: "/admin/api/access/check",
        call: Call::Post(&["user", "action", "topic", "group"]),
        properties: access_check_properties,
        required: &["user", "action"],
        topic_filter: false,
        page: "/admin/access",
    },
    Tool {
        name: "whoami",
        title: "This sign-in",
        description: "Who the MCP connection is signed in as and which actions it holds. \
                      Explains why another tool was refused.",
        path: "/admin/api/access/me",
        call: Call::Get(&[]),
        properties: no_properties,
        required: &[],
        topic_filter: false,
        page: "/admin/access",
    },
];

struct Prompt {
    name: &'static str,
    title: &'static str,
    description: &'static str,
    argument: Option<(&'static str, &'static str)>,
    text: &'static str,
}

const PROMPTS: &[Prompt] = &[
    Prompt {
        name: "diagnose_queue",
        title: "Diagnose a queue",
        description: "Find out why a queue is slow, growing or stuck.",
        argument: Some(("topic", "The queue's topic.")),
        text: "Diagnose the Fibril queue `{topic}`.\n\n\
               1. Call `attention` and note any item about this topic.\n\
               2. Call `list_queues` with topic `{topic}`: ready and in-flight counts per \
               partition, and replication state.\n\
               3. Call `subscriptions` with topic `{topic}`. No subscription with a backlog \
               means no consumer. In-flight near the total prefetch means consumers are \
               saturated or not acknowledging.\n\
               4. Call `recent_history` to see whether the backlog is growing or steady.\n\
               5. If messages are redelivered or dead-lettered, call `inspect_messages` on \
               the queue and on its dead-letter queue and read the reason headers.\n\
               6. Call `recent_activity` for changes around the time the problem began.\n\n\
               Report the most likely cause, the evidence for it, and what remains unknown.",
    },
    Prompt {
        name: "diagnose_node",
        title: "Diagnose this broker",
        description: "Check a broker's health, resources and recent changes.",
        argument: None,
        text: "Diagnose this Fibril broker.\n\n\
               1. Call `attention` for what the broker itself rates as wrong.\n\
               2. Call `cluster_overview` for message totals, memory, CPU and disk use.\n\
               3. Call `recent_history` and look for a change in throughput, backlog or \
               memory.\n\
               4. Call `topology` and `recovery_status`: nodes that are not live, \
               partitions without an owner, anything quarantined.\n\
               5. Call `recent_activity` for restarts, settings changes and refusals.\n\n\
               Report what is healthy, what is not, the evidence, and what remains unknown.",
    },
    Prompt {
        name: "explain_attention",
        title: "Explain the attention items",
        description: "Explain every raised attention item and what to do about it.",
        argument: None,
        text: "Call `attention`. For each item explain in plain words what it means, why \
               it matters, and the next step, using other tools to add evidence, for \
               example `subscriptions` for a backlog with no consumer or `recovery_status` \
               for a quarantined partition. Say so when nothing is raised.",
    },
];

fn tool_json(tool: &Tool) -> Value {
    json!({
        "name": tool.name,
        "title": tool.title,
        "description": tool.description,
        "inputSchema": {
            "type": "object",
            "properties": (tool.properties)(),
            "required": tool.required,
            "additionalProperties": false
        },
        "annotations": {
            "title": tool.title,
            "readOnlyHint": true,
            "destructiveHint": false,
            "idempotentHint": true,
            "openWorldHint": false
        }
    })
}

fn prompt_json(prompt: &Prompt) -> Value {
    let arguments: Vec<Value> = prompt
        .argument
        .iter()
        .map(|(name, description)| json!({ "name": name, "description": description, "required": true }))
        .collect();
    json!({
        "name": prompt.name,
        "title": prompt.title,
        "description": prompt.description,
        "arguments": arguments
    })
}

fn server_info() -> Value {
    json!({
        "name": "fibril",
        "title": "Fibril broker",
        "version": env!("CARGO_PKG_VERSION")
    })
}

fn capabilities() -> Value {
    json!({ "tools": {}, "prompts": {} })
}

fn json_response(status: StatusCode, body: Value) -> Response {
    (
        status,
        [(header::CONTENT_TYPE, "application/json")],
        body.to_string(),
    )
        .into_response()
}

fn rpc_result(id: &Value, result: Value) -> Response {
    json_response(
        StatusCode::OK,
        json!({ "jsonrpc": "2.0", "id": id, "result": result }),
    )
}

fn rpc_error(status: StatusCode, id: &Value, code: i64, message: impl Into<String>) -> Response {
    json_response(
        status,
        json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message.into() } }),
    )
}

/// A browser page on another site must not reach this endpoint with the
/// user's dashboard cookie. Clients that are not browsers send no `Origin`.
/// A browser always does, and it has to name the host the request was sent
/// to.
fn origin_allowed(headers: &HeaderMap) -> bool {
    let Some(origin) = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) else {
        return true;
    };
    let Some(host) = headers.get(header::HOST).and_then(|v| v.to_str().ok()) else {
        return false;
    };
    origin
        .split_once("://")
        .is_some_and(|(_, origin_host)| origin_host.eq_ignore_ascii_case(host))
}

/// `GET` and `DELETE /mcp`. There is no server-initiated stream to open and
/// no session to end.
pub async fn mcp_not_allowed() -> Response {
    (
        StatusCode::METHOD_NOT_ALLOWED,
        [(header::ALLOW, "POST")],
        "The Fibril MCP endpoint answers POST only.",
    )
        .into_response()
}

/// `POST /mcp`: one JSON-RPC message in, one JSON response out.
pub async fn mcp(
    State(server): State<Arc<AdminServer>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if !origin_allowed(&headers) {
        return rpc_error(
            StatusCode::FORBIDDEN,
            &Value::Null,
            JSONRPC_INVALID_REQUEST,
            "the Origin header names another site",
        );
    }
    let message: Value = match serde_json::from_slice(&body) {
        Ok(message) => message,
        Err(err) => {
            return rpc_error(
                StatusCode::BAD_REQUEST,
                &Value::Null,
                JSONRPC_PARSE_ERROR,
                format!("the body is not JSON: {err}"),
            );
        }
    };
    let Some(object) = message.as_object() else {
        return rpc_error(
            StatusCode::BAD_REQUEST,
            &Value::Null,
            JSONRPC_INVALID_REQUEST,
            "send one JSON-RPC message per request, batches are not supported",
        );
    };
    let id = object.get("id").cloned().unwrap_or(Value::Null);
    let Some(method) = object.get("method").and_then(Value::as_str) else {
        // A response from the client to a request this server never sends.
        return StatusCode::ACCEPTED.into_response();
    };
    if !object.contains_key("id") {
        // A notification, such as `notifications/initialized`.
        return StatusCode::ACCEPTED.into_response();
    }

    // Signed in the same way as the admin API. Who may do what is decided by
    // each route a tool calls.
    let permit = match server.permit(&headers).await {
        Ok(permit) => permit,
        Err(_) => {
            let mut response = rpc_error(
                StatusCode::UNAUTHORIZED,
                &id,
                JSONRPC_INVALID_REQUEST,
                "sign in with `Authorization: Bearer <service token>`, or with the admin \
                 login as basic credentials",
            );
            response.headers_mut().insert(
                header::WWW_AUTHENTICATE,
                HeaderValue::from_static("Bearer realm=\"fibril\""),
            );
            return response;
        }
    };

    let params = object.get("params").cloned().unwrap_or_else(|| json!({}));
    // The two eras are told apart by how a request presents itself: a
    // stateless request names its protocol version in its own metadata,
    // and a handshake client never does.
    let stateless_version = params
        .get("_meta")
        .and_then(|meta| meta.get(META_PROTOCOL_VERSION))
        .and_then(Value::as_str)
        .filter(|_| method != "initialize");
    let era = match stateless_version {
        Some(version) => {
            if let Err(refusal) = validate_stateless(version, method, &params, &headers, &id) {
                return refusal;
            }
            Era::Stateless
        }
        None => {
            // The header alone claiming the stateless revision is a
            // stateless request with its required metadata missing.
            if method != "initialize"
                && headers
                    .get("mcp-protocol-version")
                    .and_then(|value| value.to_str().ok())
                    == Some(STATELESS_VERSION)
            {
                return rpc_error(
                    StatusCode::BAD_REQUEST,
                    &id,
                    JSONRPC_INVALID_PARAMS,
                    format!(
                        "a {STATELESS_VERSION} request carries `{META_PROTOCOL_VERSION}` in `params._meta`"
                    ),
                );
            }
            Era::Handshake
        }
    };

    match (method, era) {
        ("initialize", _) => {
            let requested = params.get("protocolVersion").and_then(Value::as_str);
            let version = requested
                .filter(|version| HANDSHAKE_VERSIONS.contains(version))
                .unwrap_or(HANDSHAKE_VERSIONS[0]);
            rpc_result(
                &id,
                json!({
                    "protocolVersion": version,
                    "capabilities": capabilities(),
                    "serverInfo": server_info(),
                    "instructions": INSTRUCTIONS
                }),
            )
        }
        ("server/discover", Era::Stateless) => rpc_result(
            &id,
            era.cacheable(json!({
                "supportedVersions": supported_versions(),
                "capabilities": capabilities(),
                "instructions": INSTRUCTIONS
            })),
        ),
        // Removed from the stateless revision, where no connection exists
        // to keep alive.
        ("ping", Era::Handshake) => rpc_result(&id, json!({})),
        ("tools/list", _) => rpc_result(
            &id,
            era.cacheable(json!({ "tools": TOOLS.iter().map(tool_json).collect::<Vec<_>>() })),
        ),
        ("prompts/list", _) => rpc_result(
            &id,
            era.cacheable(
                json!({ "prompts": PROMPTS.iter().map(prompt_json).collect::<Vec<_>>() }),
            ),
        ),
        ("prompts/get", _) => match get_prompt(&params) {
            Ok(result) => rpc_result(&id, era.complete(result)),
            Err(message) => rpc_error(era.params_status(), &id, JSONRPC_INVALID_PARAMS, message),
        },
        ("tools/call", _) => {
            let name = params.get("name").and_then(Value::as_str).unwrap_or("");
            let Some(tool) = TOOLS.iter().find(|tool| tool.name == name) else {
                return rpc_error(
                    era.params_status(),
                    &id,
                    JSONRPC_INVALID_PARAMS,
                    format!("Unknown tool: {name}"),
                );
            };
            let arguments = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            record_call(&server, permit.name(), tool.name);
            let outcome = call_tool(&server, &headers, tool, &arguments).await;
            rpc_result(&id, era.complete(outcome))
        }
        (other, _) => rpc_error(
            match era {
                Era::Stateless => StatusCode::NOT_FOUND,
                Era::Handshake => StatusCode::OK,
            },
            &id,
            JSONRPC_METHOD_NOT_FOUND,
            format!("Method not found: {other}"),
        ),
    }
}

/// Which revision family a request belongs to. The answers differ only in
/// what the stateless revision adds to every result and in the HTTP status
/// of some errors, so one set of tools serves both.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Era {
    /// Revisions that open with `initialize`.
    Handshake,
    /// The revision where every request stands alone.
    Stateless,
}

impl Era {
    /// Mark a result finished and name the server, as the stateless
    /// revision asks of every result. Handshake clients get the result
    /// as their revisions define it.
    fn complete(self, mut result: Value) -> Value {
        if self == Era::Stateless {
            result["resultType"] = json!("complete");
            result["_meta"] = json!({ META_SERVER_INFO: server_info() });
        }
        result
    }

    /// A finished result a client may keep for a while. The tool and prompt
    /// lists are compiled in and the same for every caller, so they change
    /// only with the broker version.
    fn cacheable(self, result: Value) -> Value {
        let mut result = self.complete(result);
        if self == Era::Stateless {
            result["ttlMs"] = json!(LIST_TTL_MS);
            result["cacheScope"] = json!("public");
        }
        result
    }

    /// The HTTP status of an invalid-params error.
    fn params_status(self) -> StatusCode {
        match self {
            Era::Stateless => StatusCode::BAD_REQUEST,
            Era::Handshake => StatusCode::OK,
        }
    }
}

fn supported_versions() -> Vec<&'static str> {
    std::iter::once(STATELESS_VERSION)
        .chain(HANDSHAKE_VERSIONS)
        .collect()
}

/// The value of a header that mirrors part of the body. `Mcp-Name` may
/// arrive wrapped as `=?base64?...?=` when the name has characters a header
/// cannot carry.
fn mirrored_header(headers: &HeaderMap, name: &str) -> Option<String> {
    let value = headers.get(name)?.to_str().ok()?;
    match value
        .strip_prefix("=?base64?")
        .and_then(|rest| rest.strip_suffix("?="))
    {
        Some(encoded) => {
            use base64::Engine as _;
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(encoded)
                .ok()?;
            String::from_utf8(bytes).ok()
        }
        None => Some(value.to_string()),
    }
}

/// Check what the stateless revision requires of every request: a version
/// this server has, the client's capabilities, and headers that repeat the
/// version, the method and the tool or prompt name, so that a proxy can
/// route on them and the body cannot say something else.
fn validate_stateless(
    version: &str,
    method: &str,
    params: &Value,
    headers: &HeaderMap,
    id: &Value,
) -> Result<(), Response> {
    if version != STATELESS_VERSION {
        return Err(json_response(
            StatusCode::BAD_REQUEST,
            json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": {
                    "code": UNSUPPORTED_VERSION,
                    "message": "Unsupported protocol version",
                    "data": { "supported": supported_versions(), "requested": version }
                }
            }),
        ));
    }
    if params
        .get("_meta")
        .and_then(|meta| meta.get(META_CLIENT_CAPABILITIES))
        .is_none()
    {
        return Err(rpc_error(
            StatusCode::BAD_REQUEST,
            id,
            JSONRPC_INVALID_PARAMS,
            format!("`params._meta` lacks `{META_CLIENT_CAPABILITIES}`"),
        ));
    }
    let mut mirrored = vec![
        ("MCP-Protocol-Version", Some(version)),
        ("Mcp-Method", Some(method)),
    ];
    if matches!(method, "tools/call" | "prompts/get") {
        mirrored.push(("Mcp-Name", params.get("name").and_then(Value::as_str)));
    }
    for (name, body_value) in mirrored {
        let header_value = mirrored_header(headers, name);
        if header_value.is_none() || header_value.as_deref() != body_value {
            return Err(rpc_error(
                StatusCode::BAD_REQUEST,
                id,
                HEADER_MISMATCH,
                format!(
                    "Header mismatch: {name} header value '{}' does not match body value '{}'",
                    header_value.unwrap_or_default(),
                    body_value.unwrap_or_default()
                ),
            ));
        }
    }
    Ok(())
}

fn get_prompt(params: &Value) -> Result<Value, String> {
    let name = params.get("name").and_then(Value::as_str).unwrap_or("");
    let prompt = PROMPTS
        .iter()
        .find(|prompt| prompt.name == name)
        .ok_or_else(|| format!("Unknown prompt: {name}"))?;
    let mut text = prompt.text.to_string();
    if let Some((argument, _)) = prompt.argument {
        let value = params
            .get("arguments")
            .and_then(|arguments| arguments.get(argument))
            .and_then(Value::as_str)
            .filter(|value| !value.trim().is_empty())
            .ok_or_else(|| format!("prompt `{name}` needs the argument `{argument}`"))?;
        // The value lands inside backticks in the prompt text.
        let value = value.replace('`', "'");
        text = text.replace(&format!("{{{argument}}}"), &value);
    }
    Ok(json!({
        "description": prompt.description,
        "messages": [{ "role": "user", "content": { "type": "text", "text": text } }]
    }))
}

/// Note a tool call in the activity feed, at most once per caller and tool
/// in each `AUDIT_EVERY`.
fn record_call(server: &AdminServer, caller: &str, tool: &'static str) {
    static LAST: LazyLock<Mutex<HashMap<(String, &'static str), Instant>>> =
        LazyLock::new(|| Mutex::new(HashMap::new()));
    let now = Instant::now();
    {
        let mut last = LAST.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        last.retain(|_, at| now.duration_since(*at) < AUDIT_EVERY);
        if last.contains_key(&(caller.to_string(), tool)) {
            return;
        }
        last.insert((caller.to_string(), tool), now);
    }
    server.audit.record_by(
        caller,
        "mcp_call",
        "info",
        tool.to_string(),
        "Read through MCP. Repeats within five minutes are not listed",
    );
}

fn tool_error(text: impl Into<String>) -> Value {
    json!({ "content": [{ "type": "text", "text": text.into() }], "isError": true })
}

fn argument_text(value: &Value) -> Option<String> {
    match value {
        Value::String(text) => Some(text.clone()),
        Value::Number(number) => Some(number.to_string()),
        Value::Bool(flag) => Some(flag.to_string()),
        _ => None,
    }
}

/// Percent-encode one query component.
fn encode_component(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for byte in text.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char)
            }
            other => out.push_str(&format!("%{other:02X}")),
        }
    }
    out
}

/// Run one tool: send its request through the admin router as the caller,
/// then shape the answer for an agent.
async fn call_tool(
    server: &Arc<AdminServer>,
    headers: &HeaderMap,
    tool: &Tool,
    arguments: &Value,
) -> Value {
    for required in tool.required {
        if arguments.get(required).is_none_or(Value::is_null) {
            return tool_error(format!("`{}` needs the argument `{required}`", tool.name));
        }
    }
    let filter = if tool.topic_filter {
        match arguments.get("topic").and_then(Value::as_str) {
            Some(text) => match Pattern::parse(text) {
                Ok(pattern) => Some(pattern),
                Err(err) => return tool_error(format!("`topic` is not a valid pattern: {err}")),
            },
            None => None,
        }
    } else {
        None
    };

    let (method, uri, body) = match tool.call {
        Call::Get(names) => {
            let query: Vec<String> = names
                .iter()
                .filter_map(|name| {
                    let value = argument_text(arguments.get(name)?)?;
                    Some(format!("{name}={}", encode_component(&value)))
                })
                .collect();
            let uri = if query.is_empty() {
                tool.path.to_string()
            } else {
                format!("{}?{}", tool.path, query.join("&"))
            };
            (Method::GET, uri, Body::empty())
        }
        Call::Post(names) => {
            let fields: serde_json::Map<String, Value> = names
                .iter()
                .filter_map(|name| {
                    let value = arguments.get(name).filter(|value| !value.is_null())?;
                    Some((name.to_string(), value.clone()))
                })
                .collect();
            (
                Method::POST,
                tool.path.to_string(),
                Body::from(Value::Object(fields).to_string()),
            )
        }
    };

    let mut request = Request::builder().method(method).uri(uri);
    for name in [header::AUTHORIZATION, header::COOKIE] {
        if let Some(value) = headers.get(&name) {
            request = request.header(name, value);
        }
    }
    let request = match request
        .header(header::CONTENT_TYPE, "application/json")
        .body(body)
    {
        Ok(request) => request,
        Err(err) => return tool_error(format!("could not build the request: {err}")),
    };
    let response = match AdminServer::router(server.clone()).oneshot(request).await {
        Ok(response) => response,
        Err(err) => match err {},
    };
    let status = response.status();
    let bytes = match axum::body::to_bytes(response.into_body(), 64 * 1024 * 1024).await {
        Ok(bytes) => bytes,
        Err(err) => return tool_error(format!("could not read the answer: {err}")),
    };
    let mut data: Value = serde_json::from_slice(&bytes)
        .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()));

    if !status.is_success() {
        let reason = data
            .get("message")
            .and_then(Value::as_str)
            .map(str::to_string)
            .unwrap_or_else(|| match status {
                StatusCode::FORBIDDEN => {
                    "the signed-in user lacks the permission this needs, see `whoami`".to_string()
                }
                StatusCode::NOT_FOUND | StatusCode::NOT_IMPLEMENTED => {
                    "not available on this broker".to_string()
                }
                _ => data.to_string(),
            });
        return tool_error(format!("{} ({}): {reason}", tool.name, status.as_u16()));
    }

    if let Some(pattern) = &filter {
        keep_matching(&mut data, pattern);
    }
    let truncated = fit(&mut data);
    let scheme = if server.config.tls.is_some() {
        "https"
    } else {
        "http"
    };
    let dashboard = headers
        .get(header::HOST)
        .and_then(|host| host.to_str().ok())
        .map(|host| format!("{scheme}://{host}{}", tool.page));
    let mut envelope = json!({
        "tool": tool.name,
        "observed_at_unix_ms": fibril_util::unix_millis(),
        "data": data
    });
    if let Some(dashboard) = dashboard {
        envelope["dashboard"] = Value::String(dashboard);
    }
    if !truncated.is_empty() {
        envelope["truncated"] = json!({
            "note": "Lists were cut to fit. Narrow the request, for example with `topic`.",
            "lists": truncated
        });
    }
    let mut text = envelope.to_string();
    if text.len() > MAX_RESULT_BYTES {
        // Nothing left to drop by structure, so cut the text itself.
        let mut end = MAX_RESULT_BYTES;
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        text.truncate(end);
        text.push_str("\n[cut: the result exceeded the size limit and is not valid JSON]");
    }
    json!({ "content": [{ "type": "text", "text": text }], "isError": false })
}

/// Drop entries about other topics from a listing. An object in an array
/// that names a `topic` stays only when the pattern matches it, and so does
/// an entry of a map called `queues`, which is keyed by topic. Everything
/// else is kept, since a listing also carries totals and summaries.
fn keep_matching(value: &mut Value, pattern: &Pattern) {
    match value {
        Value::Array(items) => {
            items.retain(|item| {
                item.get("topic")
                    .and_then(Value::as_str)
                    .is_none_or(|topic| pattern.matches(topic, None))
            });
            for item in items {
                keep_matching(item, pattern);
            }
        }
        Value::Object(fields) => {
            for (key, field) in fields.iter_mut() {
                if key == "queues"
                    && let Value::Object(by_topic) = field
                {
                    by_topic.retain(|topic, _| pattern.matches(topic, None));
                }
                keep_matching(field, pattern);
            }
        }
        _ => {}
    }
}

/// Cut arrays and large maps until the value fits `MAX_RESULT_BYTES`.
/// Returns what was cut, as path, kept and total, so the agent knows the
/// listing is partial and by how much.
fn fit(value: &mut Value) -> Vec<Value> {
    if value.to_string().len() <= MAX_RESULT_BYTES {
        return Vec::new();
    }
    let original = value.clone();
    let mut cuts = Vec::new();
    for limit in ITEM_LIMITS {
        *value = original.clone();
        cuts.clear();
        cut(value, limit, "data", &mut cuts);
        if value.to_string().len() <= MAX_RESULT_BYTES {
            break;
        }
    }
    cuts
}

fn cut(value: &mut Value, limit: usize, path: &str, cuts: &mut Vec<Value>) {
    match value {
        Value::Array(items) => {
            if items.len() > limit {
                cuts.push(json!({ "path": path, "kept": limit, "total": items.len() }));
                items.truncate(limit);
            }
            for (index, item) in items.iter_mut().enumerate() {
                cut(item, limit, &format!("{path}[{index}]"), cuts);
            }
        }
        Value::Object(fields) => {
            if fields.len() > limit.max(50) {
                let total = fields.len();
                let keep: Vec<String> = fields.keys().take(limit).cloned().collect();
                fields.retain(|key, _| keep.contains(key));
                cuts.push(json!({ "path": path, "kept": limit, "total": total }));
            }
            for (key, field) in fields.iter_mut() {
                cut(field, limit, &format!("{path}.{key}"), cuts);
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tool_names_are_unique_and_arguments_are_declared() {
        let mut names: Vec<&str> = TOOLS.iter().map(|tool| tool.name).collect();
        names.sort_unstable();
        let count = names.len();
        names.dedup();
        assert_eq!(names.len(), count);
        for tool in TOOLS {
            let properties = (tool.properties)();
            let (Call::Get(sent) | Call::Post(sent)) = tool.call;
            for name in sent.iter().chain(tool.required) {
                assert!(
                    properties.get(name).is_some(),
                    "{} sends `{name}` without declaring it",
                    tool.name
                );
            }
            if tool.topic_filter {
                assert!(properties.get("topic").is_some(), "{}", tool.name);
            }
        }
    }

    #[test]
    fn a_large_listing_is_cut_with_a_note() {
        let mut value = json!({
            "queues": (0..5000)
                .map(|n| json!({ "topic": format!("orders.{n}"), "ready": n, "note": "x".repeat(40) }))
                .collect::<Vec<_>>(),
            "queue_count": 5000
        });
        let cuts = fit(&mut value);
        assert!(value.to_string().len() <= MAX_RESULT_BYTES);
        assert_eq!(value["queue_count"], 5000);
        assert_eq!(cuts.len(), 1);
        assert_eq!(cuts[0]["path"], "data.queues");
        assert_eq!(cuts[0]["total"], 5000);
        assert_eq!(cuts[0]["kept"], value["queues"].as_array().unwrap().len());

        let mut small = json!({ "queues": [{ "topic": "a" }] });
        assert!(fit(&mut small).is_empty());
    }

    #[test]
    fn a_topic_pattern_narrows_lists_and_topic_keyed_maps() {
        let pattern = Pattern::parse("orders.**").unwrap();
        let mut value = json!({
            "queues": { "orders.eu": {}, "billing.invoices": {} },
            "partitions": [
                { "topic": "orders.eu", "ready": 1 },
                { "topic": "billing.invoices", "ready": 2 },
                { "summary": true }
            ],
            "total": 3
        });
        keep_matching(&mut value, &pattern);
        assert_eq!(
            value,
            json!({
                "queues": { "orders.eu": {} },
                "partitions": [{ "topic": "orders.eu", "ready": 1 }, { "summary": true }],
                "total": 3
            })
        );
    }

    #[test]
    fn a_browser_origin_must_name_the_requested_host() {
        let mut headers = HeaderMap::new();
        assert!(origin_allowed(&headers));
        headers.insert(header::HOST, HeaderValue::from_static("broker:8081"));
        headers.insert(
            header::ORIGIN,
            HeaderValue::from_static("https://broker:8081"),
        );
        assert!(origin_allowed(&headers));
        headers.insert(
            header::ORIGIN,
            HeaderValue::from_static("https://evil.example"),
        );
        assert!(!origin_allowed(&headers));
    }

    #[test]
    fn query_components_are_percent_encoded() {
        assert_eq!(encode_component("orders.eu"), "orders.eu");
        assert_eq!(encode_component("a b&c=d/é"), "a%20b%26c%3Dd%2F%C3%A9");
    }
}
