use axum::{
    Json,
    extract::{Query, State},
    http::StatusCode,
    response::IntoResponse,
    response::Response,
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use fibril_broker::PartitionKind;
use fibril_broker::coordination::ReplicationDurabilityPolicy;
use fibril_broker::queue_engine::{
    DLQDiscardPolicyWire, DeclareMeta, DestroyOutcome, GlobalDLQ, GlobalDlqSnapshot,
    GlobalDlqUpdateOutcome, InspectMode, MessageHeaders, MessageInspectionStatus,
    QueueInspectionState, RecoveryMismatchPolicy, RetentionConfig, StromaError,
};
use fibril_broker::runtime_settings::{
    RuntimeSettings, RuntimeSettingsError, RuntimeSettingsLoadIssue, RuntimeSettingsLocks,
    RuntimeSettingsSnapshot, RuntimeSettingsUpdateOutcome,
};
use fibril_broker::stream::StreamDurability;
use fibril_metrics::{BrokerStatsSnapshot, StorageStatsSnapshot, SystemSnapshot, TcpStatsSnapshot};
use serde::{Deserialize, Serialize};
use std::sync::Arc;

use fibril_broker::access::Action;

use crate::auth::{AdminCaller, Permit};
use crate::server::{AdminServer, RuntimeSettingsClusterUpdateOutcome};

/// Require a data action on a topic, or answer 403 with the reason. For
/// routes that return `Result<Response, StatusCode>`.
macro_rules! need {
    ($server:expr, $permit:expr, $action:expr, $topic:expr, $group:expr) => {
        if let Err(message) = $permit.check_topic($action, $topic, $group) {
            let subject = match $group {
                Some(group) if !group.is_empty() && group != "default" => {
                    format!("{}/{group}", $topic)
                }
                _ => $topic.to_string(),
            };
            $server
                .audit
                .refused($permit.name(), "admin_refused", subject, message.clone());
            return Ok(admin_error(StatusCode::FORBIDDEN, "forbidden", message));
        }
    };
}

#[derive(Serialize)]
pub struct OverviewResponse {
    pub broker: BrokerStatsSnapshot,
    pub storage: StorageStatsSnapshot,
    pub tcp: TcpStatsSnapshot,
    pub stroma: serde_json::Value,
    pub sys: SystemSnapshot,
    pub storage_used: u64,
    pub storage_usage: crate::storage_usage::StorageUsageSnapshot,
    /// Per-queue disk footprint (largest first), the segments behind
    /// `storage_used`.
    pub storage_breakdown: Vec<fibril_broker::queue_engine::DiskUsedBreakdownEntry>,
}

#[derive(Serialize)]
pub struct RuntimeSettingsResponse {
    /// Authority that persists this document. Worker adoption can lag this revision.
    pub scope: &'static str,
    pub version: u64,
    pub settings: RuntimeSettings,
    pub locks: RuntimeSettingsLocks,
    pub load_issue: Option<RuntimeSettingsLoadIssue>,
    pub local_application: Option<fibril_broker::runtime_settings::RuntimeSettingsApplication>,
}

/// Unknown fields in the ENVELOPE are rejected (a typo should be named, not
/// ignored), but the inner RuntimeSettings stays permissive on purpose: the
/// settings document is cluster-replicated and must tolerate fields written
/// by newer broker versions.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateRuntimeSettingsRequest {
    pub expected_version: u64,
    pub settings: RuntimeSettings,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateGlobalDlqRequest {
    pub expected_version: u64,
    pub target: Option<QueueDlqTargetRequest>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QueueDlqPolicyRequest {
    Discard,
    Global,
    Custom,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QueueDlqTargetRequest {
    pub topic: String,
    pub group: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateQueueDlqRequest {
    pub topic: String,
    pub group: Option<String>,
    pub policy: QueueDlqPolicyRequest,
    pub target: Option<QueueDlqTargetRequest>,
    pub max_retries: Option<u32>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateQueueRequest {
    pub topic: String,
    pub group: Option<String>,
    /// Partition count for the new queue (defaults to 1).
    pub partition_count: Option<u32>,
    /// Optional dead-letter policy. Absent leaves the queue without one.
    pub policy: Option<QueueDlqPolicyRequest>,
    pub target: Option<QueueDlqTargetRequest>,
    pub max_retries: Option<u32>,
    /// Optional per-queue default message TTL (ms): messages without their own
    /// TTL drop after this age. Not queue expiration.
    pub default_message_ttl_ms: Option<u64>,
    /// `durable` or `buffered`. Only the first declare sets it. Absent uses
    /// the cluster default for a new queue.
    pub durability: Option<fibril_broker::queue_engine::QueueDurability>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeleteQueueRequest {
    pub topic: String,
    pub group: Option<String>,
    /// Partition count to tear down (defaults to 1). Partitions 0..count are
    /// destroyed.
    pub partition_count: Option<u32>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplayDeadLettersRequest {
    pub dlq_topic: String,
    pub dlq_group: Option<String>,
    pub offsets: Vec<u64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AddCoordinationVotingMemberRequest {
    pub id: u64,
    pub addr: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemoveCoordinationVotingMemberRequest {
    pub id: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RepartitionQueueRequest {
    pub topic: String,
    #[serde(default)]
    pub group: Option<String>,
    pub partition_count: u32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryResourceRequest {
    pub kind: crate::server::RecoveryResourceKind,
    pub topic: String,
    pub partition: u32,
    #[serde(default)]
    pub group: Option<String>,
    /// Required `true` for accepting owner loss, which can drop confirmed
    /// writes. Ignored by withdraw.
    #[serde(default)]
    pub confirm_data_loss: bool,
}

#[derive(Serialize)]
pub struct QueueDlqResponse {
    pub status: &'static str,
}

/// Admin-API view of the global dead-letter snapshot. The storage layer spells
/// the topic `tp` (a persisted field name); the HTTP API presents it as `topic`
/// like every other admin surface, so this view translates rather than leaking
/// the internal name.
#[derive(Serialize)]
pub struct GlobalDlqTargetView {
    pub topic: String,
    pub part: u32,
    pub group: Option<String>,
}

#[derive(Serialize)]
pub struct GlobalDlqView {
    pub version: u64,
    pub target: Option<GlobalDlqTargetView>,
}

impl From<GlobalDlqSnapshot> for GlobalDlqView {
    fn from(snapshot: GlobalDlqSnapshot) -> Self {
        GlobalDlqView {
            version: snapshot.version,
            target: snapshot.target.map(|t| GlobalDlqTargetView {
                topic: t.tp,
                part: t.part,
                group: t.group,
            }),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InspectMessagesQuery {
    pub topic: String,
    pub group: Option<String>,
    /// Which partition to read (offsets are per partition). Defaults to 0,
    /// which was previously the only partition the endpoint could see.
    #[serde(default)]
    pub partition: u32,
    #[serde(default)]
    pub from: u64,
    pub limit: Option<usize>,
    #[serde(default)]
    pub include_settled: bool,
    #[serde(default)]
    pub include_payload: bool,
    pub payload_limit_bytes: Option<usize>,
    pub status: Option<String>,
}

#[derive(Serialize)]
pub struct InspectMessagesResponse {
    pub next_offset_hint: u64,
    pub limit: usize,
    pub items: Vec<InspectMessageItemResponse>,
}

#[derive(Serialize)]
pub struct InspectMessageItemResponse {
    pub state: QueueInspectionState,
    pub headers: Option<MessageHeaders>,
    pub payload_len: Option<usize>,
    pub payload_base64: Option<String>,
    pub payload_truncated: bool,
}

#[derive(Serialize)]
pub struct AdminErrorResponse {
    pub code: String,
    pub message: String,
}

const MESSAGE_INSPECTION_DEFAULT_LIMIT: usize = 50;
const MESSAGE_INSPECTION_MAX_LIMIT: usize = 5_000;
const MESSAGE_INSPECTION_DEFAULT_PAYLOAD_LIMIT_BYTES: usize = 4096;
const MESSAGE_INSPECTION_MAX_PAYLOAD_LIMIT_BYTES: usize = 1024 * 1024;
const DLQ_REPLAY_MAX_OFFSETS: usize = 100;

fn normalize_group(group: Option<String>) -> Option<String> {
    group.and_then(|group| {
        let group = group.trim().to_string();
        if group.is_empty() || group == "default" {
            None
        } else {
            Some(group)
        }
    })
}

fn parse_status_filter(
    status: Option<String>,
) -> Result<Option<Vec<MessageInspectionStatus>>, String> {
    let Some(status) = status else {
        return Ok(None);
    };
    let mut filters = Vec::new();
    for raw in status.split(',') {
        let raw = raw.trim();
        if raw.is_empty() {
            continue;
        }
        let status = match raw {
            "ready" => MessageInspectionStatus::Ready,
            "inflight" => MessageInspectionStatus::Inflight,
            "delayed" => MessageInspectionStatus::Delayed,
            "pending_dlq" => MessageInspectionStatus::PendingDlq,
            "settled" => MessageInspectionStatus::Settled,
            other => return Err(format!("unknown message status filter: {other}")),
        };
        if !filters.contains(&status) {
            filters.push(status);
        }
    }
    Ok((!filters.is_empty()).then_some(filters))
}

impl RuntimeSettingsResponse {
    fn new(
        cluster_authority: bool,
        snapshot: RuntimeSettingsSnapshot,
        locks: RuntimeSettingsLocks,
        manager: &fibril_broker::runtime_settings::RuntimeSettingsManager,
    ) -> Self {
        let local_application = manager.application_for(&snapshot.settings);
        Self {
            scope: if cluster_authority { "cluster" } else { "node" },
            version: snapshot.version,
            settings: snapshot.settings,
            locks,
            load_issue: manager.load_issue(),
            local_application,
        }
    }
}

/// Request body for declaring a Plexus stream from the admin UI.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateStreamRequest {
    pub topic: String,
    pub partition_count: Option<u32>,
    /// "ephemeral" | "speculative" | "durable" (defaults to durable).
    pub durability: Option<String>,
    pub max_age_ms: Option<u64>,
    pub max_bytes: Option<u64>,
    pub max_records: Option<u64>,
}

/// GET /admin/api/streams: stream channels this broker hosts, with per-partition
/// position plus declared durability and retention.
pub async fn streams(
    State(server): State<Arc<AdminServer>>,
    headers: axum::http::HeaderMap,
) -> Result<Json<serde_json::Value>, StatusCode> {
    let caller = identify(&server, &headers).await?;
    let Some(streams) = &server.streams else {
        return Ok(Json(serde_json::json!({ "streams": [] })));
    };
    let stats = streams.stream_stats().await;
    let mut listing =
        serde_json::json!({ "streams": serde_json::to_value(stats).unwrap_or_default() });
    caller.filter_listing(&mut listing);
    Ok(Json(listing))
}

/// POST /admin/api/streams: declare a Plexus stream.
pub async fn create_stream(
    State(server): State<Arc<AdminServer>>,
    headers: axum::http::HeaderMap,
    Json(request): Json<CreateStreamRequest>,
) -> Result<Response, StatusCode> {
    let caller = identify(&server, &headers).await?;
    need!(server, caller, Action::Declare, request.topic.trim(), None::<&str>);

    if request.topic.trim().is_empty() {
        return Ok(admin_error(
            StatusCode::BAD_REQUEST,
            "invalid_topic",
            "topic must not be empty",
        ));
    }
    let Some(streams) = &server.streams else {
        return Ok(admin_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "streams_unavailable",
            "this broker does not host streams",
        ));
    };

    let durability = match request.durability.as_deref() {
        None | Some("durable") => StreamDurability::Durable,
        Some("speculative") => StreamDurability::Speculative,
        Some("ephemeral") => StreamDurability::Ephemeral,
        Some(other) => {
            return Ok(admin_error(
                StatusCode::BAD_REQUEST,
                "invalid_durability",
                format!("unknown durability tier `{other}`"),
            ));
        }
    };

    let retention = if request.max_age_ms.is_some()
        || request.max_bytes.is_some()
        || request.max_records.is_some()
    {
        Some(RetentionConfig {
            max_age_ms: request.max_age_ms,
            max_bytes: request.max_bytes,
            max_records: request.max_records,
        })
    } else {
        None
    };

    let partition_count = request.partition_count.unwrap_or(1).max(1);
    // Same two-step as queues: coordination first in cluster mode, so the
    // stream's config and every partition land in the catalogue.
    let partition_count = match &server.declare_stream_coordinator {
        Some(coordinator) => {
            match coordinator(
                request.topic.clone(),
                partition_count,
                durability.as_u8(),
                retention.clone(),
            )
            .await
            {
                Ok(count) => count,
                Err(message) => {
                    return Ok(admin_error(
                        StatusCode::CONFLICT,
                        "declare_conflict",
                        message,
                    ));
                }
            }
        }
        None => partition_count,
    };
    match streams
        .declare_stream(&request.topic, partition_count, durability, retention)
        .await
    {
        Ok(()) => {
            server.audit.record_by(
                caller.name(),
                "stream_declared",
                "info",
                request.topic.clone(),
                format!("Stream declared with {partition_count} partitions"),
            );
            Ok(Json(serde_json::json!({ "status": "created" })).into_response())
        }
        Err(StromaError::InvalidArgument(message)) => Ok(admin_error(
            StatusCode::BAD_REQUEST,
            "invalid_argument",
            message,
        )),
        Err(err) => {
            tracing::error!("create stream failed: {err}");
            Ok(admin_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "create_stream_failed",
                "create stream failed",
            ))
        }
    }
}

fn admin_error(status: StatusCode, code: &str, message: impl Into<String>) -> Response {
    (
        status,
        Json(AdminErrorResponse {
            code: code.into(),
            message: message.into(),
        }),
    )
        .into_response()
}

fn locked_status() -> StatusCode {
    StatusCode::from_u16(423).unwrap_or(StatusCode::CONFLICT)
}

/// Admit a caller who holds an administration action, and say who it is for
/// the audit. Anyone else gets a 403.
///
/// A refused change is recorded. A refused read is not: the dashboard polls,
/// and a page open in front of a user without the action would fill the
/// audit by itself.
pub(crate) async fn check_auth(
    server: &AdminServer,
    headers: &axum::http::HeaderMap,
    action: Action,
) -> Result<Permit, StatusCode> {
    let permit = server.permit(headers).await?;
    match permit.check(action, None) {
        Ok(()) => Ok(permit),
        Err(message) => {
            if !matches!(action, Action::ClusterView | Action::SettingsView) {
                server
                    .audit
                    .refused(permit.name(), "admin_refused", action.as_str(), message);
            }
            Err(StatusCode::FORBIDDEN)
        }
    }
}

/// Identify the caller of a route that decides per topic, or filters what
/// it lists.
pub(crate) async fn identify(
    server: &AdminServer,
    headers: &axum::http::HeaderMap,
) -> Result<Permit, StatusCode> {
    server.permit(headers).await
}


/// A buffered queue counts written copies instead of synced ones, so its
/// policy shows as the `_buffered` form with the same node count.
fn durability_policy_json(policy: ReplicationDurabilityPolicy, buffered: bool) -> serde_json::Value {
    let suffix = if buffered { "buffered" } else { "durable" };
    match policy {
        ReplicationDurabilityPolicy::LocalDurable => {
            serde_json::json!({ "mode": format!("local_{suffix}") })
        }
        // Deprecated alias that has always behaved as replica_durable.
        ReplicationDurabilityPolicy::ReplicaAccepted { nodes }
        | ReplicationDurabilityPolicy::ReplicaDurable { nodes } => {
            serde_json::json!({ "mode": format!("replica_{suffix}"), "nodes": nodes })
        }
        ReplicationDurabilityPolicy::MajorityDurable => {
            serde_json::json!({ "mode": format!("majority_{suffix}") })
        }
    }
}

pub async fn overview(
    State(server): State<Arc<AdminServer>>,
    headers: axum::http::HeaderMap,
) -> Result<Json<OverviewResponse>, StatusCode> {
    check_auth(&server, &headers, Action::ClusterView).await?;

    Ok(Json(overview_payload(&server).await))
}

/// The overview data bundle, shared by the GET route and the events stream.
pub(crate) async fn overview_payload(server: &AdminServer) -> OverviewResponse {
    // One walk serves both the total and its per-queue segments.
    let storage_breakdown = server
        .storage
        .estimate_disk_used_breakdown()
        .await
        .unwrap_or_default();
    let storage_used = storage_breakdown
        .iter()
        .map(|entry| entry.message_bytes + entry.event_bytes)
        .sum();

    OverviewResponse {
        broker: server.metrics.broker().snapshot(),
        storage: server.metrics.storage().snapshot(),
        tcp: server.metrics.tcp().snapshot(),
        stroma: stroma_overview(server),
        sys: server.metrics.system().snapshot(),
        storage_used,
        storage_usage: server.storage_usage.read(server.storage.clone()),
        storage_breakdown,
    }
}

fn stroma_overview(server: &AdminServer) -> serde_json::Value {
    let command = server.stroma_metrics.command_snapshot();
    let log = server.stroma_metrics.log_snapshot();
    let snapshot = server.stroma_metrics.snapshot.snapshot();
    let recovery = server.stroma_metrics.recovery.snapshot();
    let depths = server.stroma_metrics.cmd_queue_depths_snapshot();

    serde_json::json!({
        "command": command,
        "log": log,
        "snapshot": snapshot,
        "recovery": recovery,
        "queue_depths": depths,
    })
}

pub async fn connections(
    State(server): State<Arc<AdminServer>>,
    headers: axum::http::HeaderMap,
) -> Result<Json<serde_json::Value>, StatusCode> {
    check_auth(&server, &headers, Action::ClusterView).await?;

    Ok(Json(server.metrics.connections().snapshot()))
}

pub async fn subscriptions(
    State(server): State<Arc<AdminServer>>,
    headers: axum::http::HeaderMap,
) -> Result<Json<serde_json::Value>, StatusCode> {
    let caller = identify(&server, &headers).await?;

    let mut listing = server.metrics.connections().snapshot_subs();
    caller.filter_listing(&mut listing);
    Ok(Json(listing))
}

pub async fn queues(
    State(server): State<Arc<AdminServer>>,
    headers: axum::http::HeaderMap,
) -> Result<Response, StatusCode> {
    let caller = identify(&server, &headers).await?;

    let queues = match server.storage.queue_stats_snapshot().await {
        Ok(queues) => queues,
        Err(err) => {
            tracing::error!("Error fetching queue stats: {err}");
            return Ok(admin_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "queue_stats_failed",
                err.to_string(),
            ));
        }
    };

    let mut queues = queues;
    queues
        .queues
        .retain(|key, _| caller.may_view(&key.topic, key.group.as_deref()));
    Ok(Json(serde_json::to_value(queues).unwrap_or_default()).into_response())
}

/// Build the partition debug payload for one channel kind. A stream reuses the
/// queue handle, so [`debug_snapshot`](fibril_broker::queue_engine::QueueEngine::debug_snapshot)
/// returns both kinds; this filters to one (`keep_streams` selects which),
/// recomputes the counts, then merges the same broker observability. Queues and
/// streams get a symmetric shape so each admin page reads exactly its resource.
pub(crate) async fn partition_debug_value(
    server: &AdminServer,
    keep_streams: bool,
) -> Result<serde_json::Value, Response> {
    let snapshot = match server.storage.debug_snapshot().await {
        Ok(snapshot) => snapshot,
        Err(err) => {
            tracing::error!("Error fetching partition debug info: {err}");
            return Err(admin_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "debug_snapshot_failed",
                err.to_string(),
            ));
        }
    };

    let mut snapshot = snapshot;
    snapshot
        .queues
        .retain(|q| matches!(q.kind, PartitionKind::Stream) == keep_streams);
    snapshot.queue_count = snapshot.queues.len();
    snapshot.materialized_queue_count = snapshot.queues.iter().filter(|q| q.materialized).count();

    let mut value = serde_json::to_value(snapshot).unwrap_or_default();
    if let Some(observability) = &server.broker_queue_observability
        && let Some(object) = value.as_object_mut()
    {
        let observability = observability();
        if let Some(queues) = observability.get("queues") {
            object.insert("broker_activity".into(), queues.clone());
        } else {
            object.insert("broker_activity".into(), observability.clone());
        }
        if let Some(summary) = observability.get("summary") {
            object.insert("broker_activity_summary".into(), summary.clone());
        }
        if let Some(replication_followers) = observability.get("replication_followers") {
            object.insert(
                "replication_followers".into(),
                replication_followers.clone(),
            );
        }
        if let Some(replication_summary) = observability.get("replication_summary") {
            object.insert("replication_summary".into(), replication_summary.clone());
        }
        if let Some(owned_replicas) = observability.get("owned_replicas") {
            object.insert("owned_replicas".into(), owned_replicas.clone());
        }
        if let Some(owned_replica_summary) = observability.get("owned_replica_summary") {
            object.insert(
                "owned_replica_summary".into(),
                owned_replica_summary.clone(),
            );
        }
        if let Some(replication_timing) = observability.get("replication_timing") {
            object.insert("replication_timing".into(), replication_timing.clone());
        }
        object.insert(
            "broker_cleanup_metrics".into(),
            serde_json::to_value(server.metrics.broker().snapshot().queue_cleanup)
                .unwrap_or_default(),
        );
    }
    Ok(value)
}

/// The debug snapshot as one caller may see it. A caller who views
/// everything gets it whole. Anyone else gets the partitions of the topics
/// they may `view`, with the counts redone, and none of the node-wide
/// sections: those describe the node across every topic, which is what
/// `cluster.view` is for.
fn limited_debug(caller: &Permit, mut value: serde_json::Value) -> serde_json::Value {
    if caller.views_everything() {
        return value;
    }
    caller.filter_listing(&mut value);
    let node_wide = caller.allows(Action::ClusterView);
    if let Some(object) = value.as_object_mut() {
        let (count, materialized) = match object.get("queues").and_then(|q| q.as_array()) {
            Some(queues) => (
                queues.len(),
                queues
                    .iter()
                    .filter(|queue| queue["materialized"] == true)
                    .count(),
            ),
            None => (0, 0),
        };
        object.insert("queue_count".into(), count.into());
        object.insert("materialized_queue_count".into(), materialized.into());
        if !node_wide {
            object.retain(|key, _| {
                matches!(
                    key.as_str(),
                    "queues"
                        | "queue_count"
                        | "materialized_queue_count"
                        | "broker_activity"
                        | "replication_followers"
                        | "owned_replicas"
                )
            });
        }
    }
    value
}

pub async fn queues_debug(
    State(server): State<Arc<AdminServer>>,
    headers: axum::http::HeaderMap,
) -> Result<Response, StatusCode> {
    let caller = identify(&server, &headers).await?;
    match partition_debug_value(&server, false).await {
        Ok(value) => Ok(Json(limited_debug(&caller, value)).into_response()),
        Err(response) => Ok(response),
    }
}

/// Stream counterpart to [`queues_debug`]: the same debug snapshot filtered to
/// Plexus stream partitions (role, epoch, applied offsets, replication state).
pub async fn streams_debug(
    State(server): State<Arc<AdminServer>>,
    headers: axum::http::HeaderMap,
) -> Result<Response, StatusCode> {
    let caller = identify(&server, &headers).await?;
    match partition_debug_value(&server, true).await {
        Ok(value) => Ok(Json(limited_debug(&caller, value)).into_response()),
        Err(response) => Ok(response),
    }
}

pub async fn inspect_messages(
    State(server): State<Arc<AdminServer>>,
    headers: axum::http::HeaderMap,
    Query(query): Query<InspectMessagesQuery>,
) -> Result<Response, StatusCode> {
    let caller = identify(&server, &headers).await?;
    // Listing what is stored shows offsets, states and sizes, which is
    // `view`. The payloads themselves are `read`.
    let needed = if query.include_payload {
        Action::Read
    } else {
        Action::View
    };
    need!(server, caller, needed, query.topic.trim(), query.group.as_deref());
    let group = normalize_group(query.group);
    let status_filter = match parse_status_filter(query.status) {
        Ok(filter) => filter,
        Err(err) => {
            return Ok(admin_error(
                StatusCode::BAD_REQUEST,
                "invalid_message_status_filter",
                err,
            ));
        }
    };

    let limit = query
        .limit
        .unwrap_or(MESSAGE_INSPECTION_DEFAULT_LIMIT)
        .clamp(1, MESSAGE_INSPECTION_MAX_LIMIT);
    let payload_limit_bytes = query
        .payload_limit_bytes
        .unwrap_or(MESSAGE_INSPECTION_DEFAULT_PAYLOAD_LIMIT_BYTES)
        .min(MESSAGE_INSPECTION_MAX_PAYLOAD_LIMIT_BYTES);
    let mode = if query.include_settled {
        InspectMode::IncludeSettled
    } else {
        InspectMode::ActiveOnly
    };

    match server
        .storage
        .inspect_messages(
            &query.topic,
            query.partition,
            group.as_deref(),
            query.from,
            limit,
            mode,
            query.include_payload,
            payload_limit_bytes,
        )
        .await
    {
        Ok(page) => Ok((
            StatusCode::OK,
            Json(InspectMessagesResponse {
                next_offset_hint: page.next_offset_hint,
                limit,
                items: page
                    .items
                    .into_iter()
                    .filter(|item| {
                        status_filter
                            .as_ref()
                            .is_none_or(|filter| filter.contains(&item.state.status))
                    })
                    .map(|item| InspectMessageItemResponse {
                        state: item.state,
                        headers: item.headers,
                        payload_len: item.payload_len,
                        payload_base64: item.payload.map(|payload| STANDARD.encode(payload)),
                        payload_truncated: item.payload_truncated,
                    })
                    .collect(),
            }),
        )
            .into_response()),
        Err(err @ StromaError::InvalidArgument(_)) => Ok(admin_error(
            StatusCode::BAD_REQUEST,
            "invalid_message_inspection_request",
            err.to_string(),
        )),
        Err(err) => {
            tracing::error!("message inspection failed: {err}");
            Ok(admin_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "message_inspection_failed",
                "message inspection failed",
            ))
        }
    }
}

/// Cluster topology: the committed coordination snapshot (nodes, assignments
/// with owner/followers/epoch, generation) plus an optional consensus-internals
/// block when an embedded provider is active. This JSON is the contract for
/// `fibrilctl topology` and the admin diagram.
pub async fn topology(
    State(server): State<Arc<AdminServer>>,
    headers: axum::http::HeaderMap,
) -> Result<Json<serde_json::Value>, StatusCode> {
    check_auth(&server, &headers, Action::ClusterView).await?;

    let coordination = match &server.coordination {
        Some(coordination) => {
            let snapshot = coordination.snapshot();
            // Registration survives a crash; the heartbeat does not. The
            // liveness provider separates the two so the diagram can show a
            // dead broker instead of silently pretending it is fine.
            let live = server.liveness.as_ref().map(|provider| provider());
            let raft_ids = server
                .node_raft_ids
                .as_ref()
                .map(|provider| provider())
                .unwrap_or_default();
            let rates = server
                .node_rates
                .as_ref()
                .map(|provider| provider())
                .unwrap_or_default();
            let meta = server
                .node_meta
                .as_ref()
                .map(|provider| provider())
                .unwrap_or_default();
            let mut nodes: Vec<serde_json::Value> = snapshot
                .nodes
                .values()
                .map(|node| {
                    serde_json::json!({
                        "node_id": node.node_id,
                        "broker_addr": node.broker_addr.to_string(),
                        "admin_addr": node.admin_addr.clone(),
                        "live": live
                            .as_ref()
                            .is_none_or(|set| set.contains(&node.node_id)),
                        "raft_id": raft_ids.get(&node.node_id),
                        "rate_pub": rates.get(&node.node_id).map(|rate| rate.0),
                        "rate_dlv": rates.get(&node.node_id).map(|rate| rate.1),
                        "runtime": meta.get(&node.node_id),
                    })
                })
                .collect();
            nodes.sort_by(|a, b| a["node_id"].as_str().cmp(&b["node_id"].as_str()));

            let mut assignments: Vec<serde_json::Value> = snapshot
                .assignments
                .values()
                .map(|assignment| {
                    let mode = coordination
                        .queue_durability(&assignment.queue.topic, assignment.queue.group.as_deref())
                        .unwrap_or_default();
                    serde_json::json!({
                        "topic": assignment.queue.topic,
                        "partition": assignment.queue.partition,
                        "group": assignment.queue.group,
                        "owner": assignment.owner,
                        "followers": assignment.followers,
                        "epoch": assignment.epoch,
                        "queue_durability": mode,
                        "durability": durability_policy_json(
                            assignment.durability,
                            mode == fibril_broker::queue_engine::QueueDurability::Buffered,
                        ),
                    })
                })
                .collect();
            assignments.sort_by(|a, b| {
                (a["topic"].as_str(), a["partition"].as_u64())
                    .cmp(&(b["topic"].as_str(), b["partition"].as_u64()))
            });

            let mut stream_assignments: Vec<serde_json::Value> = snapshot
                .stream_assignments
                .values()
                .map(|assignment| {
                    serde_json::json!({
                        "topic": assignment.stream.topic,
                        "partition": assignment.stream.partition,
                        "owner": assignment.owner,
                        "followers": assignment.followers,
                        "epoch": assignment.epoch,
                        // What a durable stream confirms by. The express
                        // tiers stay owner-only and confirm locally.
                        "durability": durability_policy_json(assignment.confirm_policy(), false),
                    })
                })
                .collect();
            stream_assignments.sort_by(|a, b| {
                (a["topic"].as_str(), a["partition"].as_u64())
                    .cmp(&(b["topic"].as_str(), b["partition"].as_u64()))
            });

            // Private brokers with no live public broker: clients get no
            // route to partitions those brokers own.
            let no_live_public_broker = server
                .gateway_gap
                .as_ref()
                .is_some_and(|provider| provider());
            serde_json::json!({
                "node_id": coordination.node_id(),
                "generation": snapshot.generation,
                "no_live_public_broker": no_live_public_broker,
                "nodes": nodes,
                "assignments": assignments,
                "stream_assignments": stream_assignments,
            })
        }
        None => serde_json::Value::Null,
    };

    let consensus = match &server.consensus_topology {
        Some(provider) => provider(),
        None => serde_json::Value::Null,
    };

    Ok(Json(serde_json::json!({
        "coordination": coordination,
        "consensus": consensus,
    })))
}

/// This broker's local exclusive-cohort view (per-cohort members and targets).
/// Cohort assignment is broker-local runtime state, so this is node-scoped.
pub async fn cohorts(
    State(server): State<Arc<AdminServer>>,
    headers: axum::http::HeaderMap,
) -> Result<Json<serde_json::Value>, StatusCode> {
    check_auth(&server, &headers, Action::ClusterView).await?;

    let cohorts = match &server.cohorts {
        Some(provider) => provider(),
        None => serde_json::Value::Null,
    };
    Ok(Json(serde_json::json!({ "cohorts": cohorts })))
}

pub async fn add_coordination_voting_member(
    State(server): State<Arc<AdminServer>>,
    headers: axum::http::HeaderMap,
    Json(request): Json<AddCoordinationVotingMemberRequest>,
) -> Result<Response, StatusCode> {
    let caller = check_auth(&server, &headers, Action::ClusterManage).await?;

    if request.addr.parse::<std::net::SocketAddr>().is_err() {
        return Ok(admin_error(
            StatusCode::BAD_REQUEST,
            "invalid_coordination_member_addr",
            "addr must be a socket address",
        ));
    }

    let Some(manager) = &server.coordination_membership else {
        return Ok(admin_error(
            StatusCode::NOT_FOUND,
            "coordination_membership_unavailable",
            "coordination membership management is not available",
        ));
    };

    let member_id = request.id;
    match manager.add_voting_member(request.id, request.addr).await {
        Ok(coordination) => {
            server.audit.record_by(
                caller.name(),
                "voting_member_added",
                "warning",
                format!("node {member_id}"),
                "Added as a coordination voting member",
            );
            Ok(Json(serde_json::json!({ "coordination": coordination })).into_response())
        }
        Err(error) => Ok(admin_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "coordination_membership_update_failed",
            error,
        )),
    }
}

pub async fn remove_coordination_voting_member(
    State(server): State<Arc<AdminServer>>,
    headers: axum::http::HeaderMap,
    Json(request): Json<RemoveCoordinationVotingMemberRequest>,
) -> Result<Response, StatusCode> {
    let caller = check_auth(&server, &headers, Action::ClusterManage).await?;

    let Some(manager) = &server.coordination_membership else {
        return Ok(admin_error(
            StatusCode::NOT_FOUND,
            "coordination_membership_unavailable",
            "coordination membership management is not available",
        ));
    };

    match manager.remove_voting_member(request.id).await {
        Ok(coordination) => {
            server.audit.record_by(
                caller.name(),
                "voting_member_removed",
                "warning",
                format!("node {}", request.id),
                "Removed from the coordination voting members",
            );
            Ok(Json(serde_json::json!({ "coordination": coordination })).into_response())
        }
        Err(error) => Ok(admin_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "coordination_membership_update_failed",
            error,
        )),
    }
}

/// Trigger a live repartition (grow or shrink) of a queue to `partition_count`.
pub async fn repartition_queue(
    State(server): State<Arc<AdminServer>>,
    headers: axum::http::HeaderMap,
    Json(request): Json<RepartitionQueueRequest>,
) -> Result<Response, StatusCode> {
    let caller = identify(&server, &headers).await?;
    need!(server, caller, Action::Declare, request.topic.trim(), request.group.as_deref());

    if request.partition_count == 0 {
        return Ok(admin_error(
            StatusCode::BAD_REQUEST,
            "invalid_partition_count",
            "partition_count must be at least 1",
        ));
    }

    let Some(manager) = &server.queue_repartition else {
        return Ok(admin_error(
            StatusCode::NOT_FOUND,
            "repartition_unavailable",
            "live repartitioning is not available (requires ganglion coordination)",
        ));
    };

    let topic = request.topic.clone();
    match manager
        .repartition(
            request.topic,
            normalize_group(request.group),
            request.partition_count,
        )
        .await
    {
        Ok(partitioning) => {
            server.audit.record_by(
                caller.name(),
                "queue_repartitioned",
                "warning",
                topic,
                format!("Repartitioned to {} partitions", request.partition_count),
            );
            Ok(Json(serde_json::json!({ "partitioning": partitioning })).into_response())
        }
        Err(error) => Ok(admin_error(
            StatusCode::BAD_REQUEST,
            "repartition_failed",
            error,
        )),
    }
}

/// POST /admin/api/recovery/withdraw: remove a pending recovery that no
/// automatic stage has acted on (for example a stream request the recovery
/// driver never resolves).
pub async fn withdraw_pending_recovery(
    State(server): State<Arc<AdminServer>>,
    headers: axum::http::HeaderMap,
    Json(request): Json<RecoveryResourceRequest>,
) -> Result<Response, StatusCode> {
    recovery_override(server, headers, request, false).await
}

/// POST /admin/api/recovery/accept-owner-loss: let a resource held on a
/// missing owner move. Requires `confirm_data_loss: true`.
pub async fn accept_owner_loss(
    State(server): State<Arc<AdminServer>>,
    headers: axum::http::HeaderMap,
    Json(request): Json<RecoveryResourceRequest>,
) -> Result<Response, StatusCode> {
    recovery_override(server, headers, request, true).await
}

async fn recovery_override(
    server: Arc<AdminServer>,
    headers: axum::http::HeaderMap,
    request: RecoveryResourceRequest,
    accept_loss: bool,
) -> Result<Response, StatusCode> {
    let caller = check_auth(&server, &headers, Action::ClusterManage).await?;
    if accept_loss && !request.confirm_data_loss {
        return Ok(admin_error(
            StatusCode::BAD_REQUEST,
            "confirmation_required",
            "accepting owner loss can drop confirmed writes; resend with confirm_data_loss set to true",
        ));
    }
    let Some(manager) = &server.recovery_overrides else {
        return Ok(admin_error(
            StatusCode::NOT_FOUND,
            "recovery_overrides_unavailable",
            "recovery overrides are not available (requires ganglion coordination)",
        ));
    };
    let group = normalize_group(request.group);
    let target = format!(
        "{:?} {}/{}{}",
        request.kind,
        request.topic,
        request.partition,
        group.as_deref().map(|g| format!(" group {g}")).unwrap_or_default()
    );
    let result = if accept_loss {
        manager
            .accept_owner_loss(request.kind, request.topic, request.partition, group)
            .await
    } else {
        manager
            .withdraw_pending_recovery(request.kind, request.topic, request.partition, group)
            .await
    };
    let action = if accept_loss {
        "accept_owner_loss"
    } else {
        "withdraw_pending_recovery"
    };
    match result {
        Ok(value) => {
            server.audit.record_by(
                caller.name(),
                action,
                "warning",
                target,
                format!("{action} committed"),
            );
            Ok(Json(serde_json::json!({ action: value })).into_response())
        }
        Err(error) => Ok(admin_error(StatusCode::CONFLICT, "recovery_override_refused", error)),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DrainRequest {
    /// How long the broker will hold sessions before it stops serving, so
    /// clients know their window to settle and reconnect. Defaults to 30s.
    #[serde(default = "default_drain_grace_ms")]
    pub grace_ms: u64,
    /// Human-readable reason surfaced to clients and logs.
    #[serde(default = "default_drain_message")]
    pub message: String,
}

fn default_drain_grace_ms() -> u64 {
    30_000
}

fn default_drain_message() -> String {
    "broker draining for a planned restart".to_string()
}

/// POST /admin/api/drain: announce a planned restart or upgrade to connected
/// clients so they settle in-flight work and reconnect. Does not stop the
/// broker; the operator restarts it after the grace window.
/// Re-read the TLS certificate and key from their configured paths and
/// serve the new pair to subsequent handshakes. Invalid material is
/// rejected with the old material still serving.
pub async fn reload_tls(
    State(server): State<Arc<AdminServer>>,
    headers: axum::http::HeaderMap,
) -> Result<Response, StatusCode> {
    let caller = check_auth(&server, &headers, Action::SettingsEdit).await?;
    let Some(reload) = &server.tls_reload else {
        return Ok(admin_error(
            StatusCode::NOT_FOUND,
            "tls_reload_unavailable",
            "TLS is not enabled on this broker",
        ));
    };
    match reload() {
        Ok(fingerprint) => {
            server.audit.record_by(
                caller.name(),
                "tls_reloaded",
                "info",
                "tls",
                format!("Certificate reloaded, leaf {fingerprint}"),
            );
            Ok(Json(serde_json::json!({
                "reloaded": true,
                "leaf_sha256": fingerprint,
            }))
            .into_response())
        }
        Err(message) => Ok(admin_error(
            StatusCode::BAD_REQUEST,
            "tls_reload_rejected",
            message,
        )),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TestPublishRequest {
    pub topic: String,
    #[serde(default)]
    pub group: Option<String>,
    /// Text body of the test message, published with a text content type
    /// unless `content_type` says otherwise.
    pub text: String,
    /// Optional content type for the message headers: the shorthands `text`,
    /// `json`, and `xml`, or any MIME string. Lets demo and debugging traffic
    /// exercise the content types real producers use.
    #[serde(default)]
    pub content_type: Option<String>,
}

/// Expand the request shorthands to the MIME strings the broker stores.
fn normalize_test_content_type(raw: &str) -> Option<String> {
    let raw = raw.trim();
    match raw {
        "" => None,
        "text" => Some("text/plain; charset=utf-8".to_string()),
        "json" => Some("application/json".to_string()),
        "xml" => Some("application/xml".to_string()),
        other => Some(other.to_string()),
    }
}

pub async fn publish_test_message(
    State(server): State<Arc<AdminServer>>,
    headers: axum::http::HeaderMap,
    Json(request): Json<TestPublishRequest>,
) -> Result<Response, StatusCode> {
    let caller = identify(&server, &headers).await?;
    need!(server, caller, Action::Publish, request.topic.trim(), request.group.as_deref());

    let Some(publisher) = &server.test_publisher else {
        return Ok(admin_error(
            StatusCode::NOT_FOUND,
            "publish_unavailable",
            "test publish is not available on this broker",
        ));
    };

    let topic = request.topic.trim();
    if topic.is_empty() {
        return Ok(admin_error(
            StatusCode::BAD_REQUEST,
            "topic_required",
            "topic must not be empty",
        ));
    }
    let group = request
        .group
        .as_deref()
        .map(str::trim)
        .filter(|g| !g.is_empty());

    let content_type = request
        .content_type
        .as_deref()
        .and_then(normalize_test_content_type);

    match publisher
        .publish_text(topic, group, request.text, content_type)
        .await
    {
        Ok(outcome) => {
            server.audit.record_by(
                caller.name(),
                "test_publish",
                "info",
                topic.to_string(),
                format!("Operator test message confirmed on partition {}", outcome.partition),
            );
            Ok(Json(serde_json::to_value(&outcome).unwrap_or_default()).into_response())
        }
        Err(message) => Ok(admin_error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "publish_failed",
            message,
        )),
    }
}

pub async fn drain(
    State(server): State<Arc<AdminServer>>,
    headers: axum::http::HeaderMap,
    Json(request): Json<DrainRequest>,
) -> Result<Response, StatusCode> {
    let caller = check_auth(&server, &headers, Action::ClusterManage).await?;

    let Some(controller) = &server.drain else {
        return Ok(admin_error(
            StatusCode::NOT_FOUND,
            "drain_unavailable",
            "drain is not available on this broker",
        ));
    };

    let message = request.message.clone();
    let outcome = controller
        .announce_drain(request.grace_ms, request.message)
        .await;
    server.audit.record_by(
        caller.name(),
        "drain",
        "warning",
        message,
        format!(
            "Drain announced to {} connections, {} partitions still owned",
            outcome.connections_notified, outcome.owned_partitions_remaining
        ),
    );
    Ok(Json(serde_json::to_value(&outcome).unwrap_or_default()).into_response())
}

pub async fn runtime_settings(
    State(server): State<Arc<AdminServer>>,
    headers: axum::http::HeaderMap,
) -> Result<Response, StatusCode> {
    check_auth(&server, &headers, Action::SettingsView).await?;

    let Some(runtime_settings) = &server.runtime_settings else {
        return Err(StatusCode::NOT_FOUND);
    };

    let snapshot = match &server.runtime_settings_cluster {
        Some(cluster) => match cluster.current_runtime_settings().await {
            Ok(Some(snapshot)) => snapshot,
            Ok(None) => RuntimeSettingsSnapshot {
                version: 0,
                settings: runtime_settings.current().settings,
            },
            Err(error) => {
                tracing::warn!(%error, "cluster runtime settings read failed");
                return Ok(admin_error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "cluster_runtime_settings_unavailable",
                    "cluster runtime settings are unavailable",
                ));
            }
        },
        None => runtime_settings.current(),
    };

    Ok(Json(RuntimeSettingsResponse::new(
        server.runtime_settings_cluster.is_some(),
        snapshot,
        runtime_settings.locks().clone(),
        runtime_settings,
    )))
    .map(IntoResponse::into_response)
}

pub async fn local_storage_settings(
    State(server): State<Arc<AdminServer>>,
    headers: axum::http::HeaderMap,
) -> Result<Response, StatusCode> {
    check_auth(&server, &headers, Action::SettingsView).await?;
    let settings = server
        .local_storage_settings
        .as_ref()
        .ok_or(StatusCode::NOT_FOUND)?;
    Ok(Json(settings.status().await).into_response())
}

pub async fn update_local_storage_settings(
    State(server): State<Arc<AdminServer>>,
    headers: axum::http::HeaderMap,
    Json(request): Json<fibril_broker::local_storage_settings::LocalStorageUpdate>,
) -> Result<Response, StatusCode> {
    use fibril_broker::local_storage_settings::LocalStorageError;
    let caller = check_auth(&server, &headers, Action::SettingsEdit).await?;
    let settings = server
        .local_storage_settings
        .as_ref()
        .ok_or(StatusCode::NOT_FOUND)?;
    Ok(match settings.update(request).await {
        Ok(status) => {
            server.audit.record_by(
                caller.name(),
                "local_storage_settings",
                "info",
                format!("Node {} storage settings accepted", status.node_id),
                format!(
                    "Revision {}; {} logs awaiting segment rollover",
                    status.version, status.pending_logs
                ),
            );
            Json(status).into_response()
        }
        Err(LocalStorageError::Conflict) => {
            (StatusCode::CONFLICT, Json(settings.status().await)).into_response()
        }
        Err(LocalStorageError::WrongNode) => admin_error(
            StatusCode::BAD_REQUEST,
            "wrong_node",
            "This endpoint edits only its serving node. Reload settings on the intended node.",
        ),
        Err(LocalStorageError::Invalid(error)) => admin_error(
            StatusCode::BAD_REQUEST,
            "invalid_local_storage_settings",
            error,
        ),
        Err(error) => {
            tracing::error!(%error, "node-local storage settings update failed");
            admin_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "local_storage_settings_failed",
                "Storage settings could not be persisted or applied. Reload status before retrying.",
            )
        }
    })
}

pub async fn startup_config(
    State(server): State<Arc<AdminServer>>,
    headers: axum::http::HeaderMap,
) -> Result<Json<crate::server::StartupConfigSummary>, StatusCode> {
    check_auth(&server, &headers, Action::SettingsView).await?;

    server
        .startup_config
        .clone()
        .map(Json)
        .ok_or(StatusCode::NOT_FOUND)
}

pub async fn update_runtime_settings(
    State(server): State<Arc<AdminServer>>,
    headers: axum::http::HeaderMap,
    Json(request): Json<UpdateRuntimeSettingsRequest>,
) -> Result<Response, StatusCode> {
    let caller = check_auth(&server, &headers, Action::SettingsEdit).await?;

    let Some(runtime_settings) = &server.runtime_settings else {
        return Err(StatusCode::NOT_FOUND);
    };

    let locks = runtime_settings.locks().clone();
    if let Some(cluster) = &server.runtime_settings_cluster {
        if let Err(err) = request.settings.validate() {
            return Ok(match err {
                RuntimeSettingsError::Invalid(message) => {
                    admin_error(StatusCode::BAD_REQUEST, "invalid_runtime_settings", message)
                }
                other => {
                    tracing::error!("runtime settings validation failed unexpectedly: {other}");
                    admin_error(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "runtime_settings_update_failed",
                        "runtime settings update failed",
                    )
                }
            });
        }

        match cluster
            .update_runtime_settings(request.expected_version, request.settings)
            .await
        {
            Ok(RuntimeSettingsClusterUpdateOutcome::Stored(snapshot)) => {
                if let Err(error) = runtime_settings
                    .apply_cluster_settings(snapshot.settings.clone())
                    .await
                {
                    tracing::warn!(
                        %error,
                        cluster_version = snapshot.version,
                        "cluster runtime settings committed but local cache update failed"
                    );
                }
                server.audit.record_by(
                    caller.name(),
                    "settings_changed",
                    "info",
                    "runtime settings",
                    format!("Runtime settings stored as version {}", snapshot.version),
                );
                return Ok((
                    StatusCode::OK,
                    Json(RuntimeSettingsResponse::new(
                        server.runtime_settings_cluster.is_some(),
                        snapshot,
                        locks,
                        runtime_settings,
                    )),
                )
                    .into_response());
            }
            Ok(RuntimeSettingsClusterUpdateOutcome::Conflict(snapshot)) => {
                return Ok((
                    StatusCode::CONFLICT,
                    Json(RuntimeSettingsResponse::new(
                        server.runtime_settings_cluster.is_some(),
                        snapshot,
                        locks,
                        runtime_settings,
                    )),
                )
                    .into_response());
            }
            Err(error) => {
                tracing::warn!(%error, "cluster runtime settings update failed");
                return Ok(admin_error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "cluster_runtime_settings_update_failed",
                    "cluster runtime settings update failed",
                ));
            }
        }
    }

    match runtime_settings
        .update(request.expected_version, request.settings)
        .await
    {
        Ok(RuntimeSettingsUpdateOutcome::Stored(snapshot)) => {
            server.audit.record_by(
                caller.name(),
                "settings_changed",
                "info",
                "runtime settings",
                format!("Runtime settings stored as version {}", snapshot.version),
            );
            Ok((
                StatusCode::OK,
                Json(RuntimeSettingsResponse::new(
                    server.runtime_settings_cluster.is_some(),
                    snapshot,
                    locks,
                    runtime_settings,
                )),
            )
                .into_response())
        }
        Ok(RuntimeSettingsUpdateOutcome::Conflict(snapshot)) => Ok((
            StatusCode::CONFLICT,
            Json(RuntimeSettingsResponse::new(
                server.runtime_settings_cluster.is_some(),
                snapshot,
                locks,
                runtime_settings,
            )),
        )
            .into_response()),
        Err(RuntimeSettingsError::Invalid(err)) => Ok(admin_error(
            StatusCode::BAD_REQUEST,
            "invalid_runtime_settings",
            err,
        )),
        Err(RuntimeSettingsError::Locked(err)) => {
            Ok(admin_error(locked_status(), "setting_locked", err))
        }
        Err(err) => {
            tracing::error!("runtime settings update failed: {err}");
            Ok(admin_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "runtime_settings_update_failed",
                "runtime settings update failed",
            ))
        }
    }
}

#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpsertUserRequest {
    pub username: String,
    #[serde(default)]
    pub password: String,
    /// Create a service user: no password, logs in with tokens.
    #[serde(default)]
    pub service: bool,
}

/// Lifetime of a token when the request names none.
const TOKEN_DEFAULT_LIFETIME_SECS: u64 = 90 * 24 * 3600;
/// Longest lifetime a token can be given. A token is meant to be rotated,
/// and a bound keeps a forgotten one from living forever.
const TOKEN_MAX_LIFETIME_SECS: u64 = 2 * 365 * 24 * 3600;
const TOKEN_LABEL_MAX: usize = 64;

#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateTokenRequest {
    #[serde(default)]
    pub label: String,
    /// Roles to limit the token to, each one a role of the user. Absent
    /// carries every role of the user, now and as they change.
    #[serde(default)]
    pub roles: Option<Vec<String>>,
    /// Seconds until the token expires.
    #[serde(default)]
    pub expires_in_secs: Option<u64>,
}

/// A lifetime in its largest whole unit, for the audit.
fn lifetime_text(secs: u64) -> String {
    let (count, unit) = match secs {
        s if s >= 86_400 => (s / 86_400, "day"),
        s if s >= 3_600 => (s / 3_600, "hour"),
        s if s >= 60 => (s / 60, "minute"),
        s => (s, "second"),
    };
    format!("{count} {unit}{}", if count == 1 { "" } else { "s" })
}

/// Refuse a credential change on a user who can change the whole policy,
/// unless the caller can as well.
///
/// Setting a password or making a token for a user is a way to act as that
/// user. Without this, `users.edit` alone would reach `access.edit`, and
/// with it everything, through any user who holds it.
async fn guard_credentials(
    server: &AdminServer,
    caller: &Permit,
    username: &str,
) -> Result<(), Response> {
    if caller.allows(Action::AccessEdit) {
        return Ok(());
    }
    let root_editors = match &server.access {
        Some(access) => access
            .policy()
            .await
            .map(|view| view.root_editors)
            .unwrap_or_default(),
        None => Vec::new(),
    };
    if !root_editors.iter().any(|editor| editor == username) {
        return Ok(());
    }
    let message = format!(
        "user `{username}` holds `access.edit` without resources. Changing that user's \
         password, tokens or existence needs the same"
    );
    server
        .audit
        .refused(caller.name(), "admin_refused", username, message.clone());
    Err(admin_error(StatusCode::FORBIDDEN, "forbidden", message))
}

pub async fn list_tokens(
    State(server): State<Arc<AdminServer>>,
    headers: axum::http::HeaderMap,
    axum::extract::Path(username): axum::extract::Path<String>,
) -> Result<Response, StatusCode> {
    check_auth(&server, &headers, Action::UsersEdit).await?;
    let Some(users) = &server.users else {
        return Err(StatusCode::NOT_FOUND);
    };
    Ok(match users.list_tokens(&username).await {
        Ok(tokens) => Json(tokens).into_response(),
        Err(message) => admin_error(StatusCode::NOT_FOUND, "unknown_user", message),
    })
}

pub async fn create_token(
    State(server): State<Arc<AdminServer>>,
    headers: axum::http::HeaderMap,
    axum::extract::Path(username): axum::extract::Path<String>,
    Json(request): Json<CreateTokenRequest>,
) -> Result<Response, StatusCode> {
    let caller = check_auth(&server, &headers, Action::UsersEdit).await?;
    let Some(users) = &server.users else {
        return Err(StatusCode::NOT_FOUND);
    };
    if let Err(refused) = guard_credentials(&server, &caller, &username).await {
        return Ok(refused);
    }
    let invalid = |message: String| admin_error(StatusCode::BAD_REQUEST, "invalid_token", message);

    let label = request.label.trim().to_string();
    if label.chars().count() > TOKEN_LABEL_MAX || label.chars().any(char::is_control) {
        return Ok(invalid(format!(
            "the label must be at most {TOKEN_LABEL_MAX} characters on one line"
        )));
    }
    let lifetime = request
        .expires_in_secs
        .unwrap_or(TOKEN_DEFAULT_LIFETIME_SECS);
    if lifetime == 0 || lifetime > TOKEN_MAX_LIFETIME_SECS {
        return Ok(invalid(format!(
            "expires_in_secs must be between 1 and {TOKEN_MAX_LIFETIME_SECS} (two years)"
        )));
    }
    // A token is limited to roles its user holds. Naming any other role is
    // most likely a typo, and a token silently without the role it was
    // made for would only show up as refusals in the service.
    if let Some(roles) = &request.roles {
        let policy = match &server.access {
            Some(access) => access.policy().await.ok().and_then(|view| view.policy),
            None => None,
        };
        let held = policy
            .as_ref()
            .and_then(|policy| policy.users.get(&username))
            .cloned()
            .unwrap_or_default();
        if let Some(missing) = roles.iter().find(|role| !held.contains(role)) {
            return Ok(invalid(if policy.is_none() {
                "no access policy is set, so there are no roles to limit a token to".to_string()
            } else {
                format!(
                    "user `{username}` does not hold role `{missing}`. A token can only be \
                     limited to roles of its user"
                )
            }));
        }
    }

    let expires_ms = fibril_util::unix_millis().saturating_add(lifetime.saturating_mul(1000));
    let spec = crate::server::NewTokenSpec {
        label: label.clone(),
        roles: request.roles.clone(),
        expires_ms,
        created_by: caller.name().to_string(),
    };
    Ok(match users.create_token(&username, spec).await {
        Ok(created) => {
            let roles = match &request.roles {
                Some(roles) if roles.is_empty() => "no roles".to_string(),
                Some(roles) => format!("roles {}", roles.join(", ")),
                None => "all roles of the user".to_string(),
            };
            server.audit.record_by(
                caller.name(),
                "token_created",
                "warning",
                username.clone(),
                format!(
                    "Token {}{} created with {roles}, valid for {}",
                    created.id,
                    if label.is_empty() {
                        String::new()
                    } else {
                        format!(" ({label})")
                    },
                    lifetime_text(lifetime)
                ),
            );
            Json(created).into_response()
        }
        Err(message) => admin_error(StatusCode::BAD_REQUEST, "token_create_failed", message),
    })
}

pub async fn revoke_token(
    State(server): State<Arc<AdminServer>>,
    headers: axum::http::HeaderMap,
    axum::extract::Path((username, id)): axum::extract::Path<(String, String)>,
) -> Result<Response, StatusCode> {
    let caller = check_auth(&server, &headers, Action::UsersEdit).await?;
    let Some(users) = &server.users else {
        return Err(StatusCode::NOT_FOUND);
    };
    if let Err(refused) = guard_credentials(&server, &caller, &username).await {
        return Ok(refused);
    }
    Ok(match users.revoke_token(&username, &id).await {
        Ok(()) => {
            server.audit.record_by(
                caller.name(),
                "token_revoked",
                "warning",
                username.clone(),
                format!("Token {id} revoked"),
            );
            Json(serde_json::json!({ "status": "revoked", "username": username, "id": id }))
                .into_response()
        }
        Err(message) => admin_error(StatusCode::NOT_FOUND, "token_revoke_failed", message),
    })
}

pub async fn list_users(
    State(server): State<Arc<AdminServer>>,
    headers: axum::http::HeaderMap,
) -> Result<Json<Vec<crate::server::AdminUserInfo>>, StatusCode> {
    check_auth(&server, &headers, Action::UsersEdit).await?;
    let Some(users) = &server.users else {
        return Err(StatusCode::NOT_FOUND);
    };
    users.list_users().await.map(Json).map_err(|err| {
        tracing::error!("user listing failed: {err}");
        StatusCode::INTERNAL_SERVER_ERROR
    })
}

pub async fn upsert_user(
    State(server): State<Arc<AdminServer>>,
    headers: axum::http::HeaderMap,
    Json(request): Json<UpsertUserRequest>,
) -> Result<Response, StatusCode> {
    let caller = check_auth(&server, &headers, Action::UsersEdit).await?;
    let Some(users) = &server.users else {
        return Err(StatusCode::NOT_FOUND);
    };
    if let Err(refused) = guard_credentials(&server, &caller, &request.username).await {
        return Ok(refused);
    }
    if request.service && !request.password.is_empty() {
        return Ok(admin_error(
            StatusCode::BAD_REQUEST,
            "invalid_user",
            "a service user has no password, leave it out",
        ));
    }
    if !request.service && request.password.trim().is_empty() {
        return Ok(admin_error(
            StatusCode::BAD_REQUEST,
            "invalid_user",
            "password must not be empty",
        ));
    }
    let saved = if request.service {
        users.add_service_user(&request.username).await
    } else {
        users
            .upsert_user(&request.username, &request.password)
            .await
    };
    match saved {
        Ok(()) => {
            // Creating a user and changing a password are one call, and the
            // store does not say which it was.
            server.audit.record_by(
                caller.name(),
                "user_saved",
                "warning",
                request.username.clone(),
                if request.service {
                    "Service user created"
                } else {
                    "User created or password changed"
                },
            );
            Ok((
                StatusCode::OK,
                Json(serde_json::json!({ "status": "ok", "username": request.username })),
            )
                .into_response())
        }
        Err(message) => Ok(admin_error(
            StatusCode::BAD_REQUEST,
            "user_update_failed",
            message,
        )),
    }
}

pub async fn remove_user(
    State(server): State<Arc<AdminServer>>,
    headers: axum::http::HeaderMap,
    axum::extract::Path(username): axum::extract::Path<String>,
) -> Result<Response, StatusCode> {
    let caller = check_auth(&server, &headers, Action::UsersEdit).await?;
    let Some(users) = &server.users else {
        return Err(StatusCode::NOT_FOUND);
    };
    if let Err(refused) = guard_credentials(&server, &caller, &username).await {
        return Ok(refused);
    }
    match users.remove_user(&username).await {
        Ok(()) => {
            server.audit.record_by(
                caller.name(),
                "user_removed",
                "warning",
                username.clone(),
                "User removed",
            );
            Ok((
                StatusCode::OK,
                Json(serde_json::json!({ "status": "removed", "username": username })),
            )
                .into_response())
        }
        Err(message) => Ok(admin_error(
            StatusCode::BAD_REQUEST,
            "user_remove_failed",
            message,
        )),
    }
}

#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplaceAccessPolicyRequest {
    /// Version from the last read, so a write based on a stale policy is
    /// refused instead of silently undoing someone else's change.
    pub expected_version: u64,
    /// The whole new policy. `null` turns access control off.
    pub policy: Option<fibril_broker::access::PolicyDocument>,
}

/// The access routes identify the caller themselves instead of using
/// `check_auth`: a delegated administrator, who holds `access.edit` on some
/// resources and little else, must be able to reach them.
async fn access_caller<'a>(
    server: &'a AdminServer,
    headers: &axum::http::HeaderMap,
) -> Result<(AdminCaller, &'a Arc<dyn crate::server::AccessAdmin>), StatusCode> {
    let caller = server.caller(headers).await?;
    let access = server.access.as_ref().ok_or(StatusCode::NOT_FOUND)?;
    Ok((caller, access))
}

/// Answer a policy write and put it in the audit. A change the caller's
/// `access.edit` does not cover is recorded as refused, since an attempt to
/// reach past a delegated scope is worth seeing. Invalid input and version
/// conflicts are ordinary editing and are left out.
fn access_update_response(
    server: &AdminServer,
    caller: &crate::auth::AdminCaller,
    subject: &str,
    done: &str,
    result: Result<crate::server::AccessPolicyView, crate::server::AccessPolicyUpdateError>,
) -> Response {
    match result {
        Ok(view) => {
            server.audit.record_by(
                caller.name(),
                "access_changed",
                "warning",
                subject,
                format!("{done}, policy version {}", view.version),
            );
            (StatusCode::OK, Json(view)).into_response()
        }
        Err(error) => {
            if let crate::server::AccessPolicyUpdateError::Forbidden(message) = &error {
                server
                    .audit
                    .refused(caller.name(), "access_changed", subject, message.clone());
            }
            access_error_response(error)
        }
    }
}

fn access_error_response(error: crate::server::AccessPolicyUpdateError) -> Response {
    use crate::server::AccessPolicyUpdateError;
    match error {
        AccessPolicyUpdateError::Invalid(problems) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "code": "invalid_access_policy",
                "message": problems.join("; "),
                "problems": problems,
            })),
        )
            .into_response(),
        AccessPolicyUpdateError::Conflict(current) => {
            (StatusCode::CONFLICT, Json(current)).into_response()
        }
        AccessPolicyUpdateError::Lockout(message) => {
            admin_error(StatusCode::BAD_REQUEST, "access_policy_lockout", message)
        }
        AccessPolicyUpdateError::Forbidden(message) => {
            admin_error(StatusCode::FORBIDDEN, "access_forbidden", message)
        }
        AccessPolicyUpdateError::NotFound(message) => {
            admin_error(StatusCode::NOT_FOUND, "access_not_found", message)
        }
        AccessPolicyUpdateError::Failed(message) => {
            tracing::error!("access policy update failed: {message}");
            admin_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "access_policy_update_failed",
                message,
            )
        }
    }
}

/// GET /admin/api/access/me: who the caller is and which administration
/// actions it holds, so a client can leave out what would be refused.
pub async fn access_me(
    State(server): State<Arc<AdminServer>>,
    headers: axum::http::HeaderMap,
) -> Result<Json<serde_json::Value>, StatusCode> {
    let permit = server.permit(&headers).await?;
    let actions: serde_json::Map<String, serde_json::Value> = Action::ALL
        .into_iter()
        .map(|action| (action.as_str().to_string(), permit.allows(action).into()))
        .collect();
    let somewhere: serde_json::Map<String, serde_json::Value> = Action::ALL
        .into_iter()
        .map(|action| {
            (
                action.as_str().to_string(),
                permit.allows_somewhere(action).into(),
            )
        })
        .collect();
    Ok(Json(serde_json::json!({
        "caller": permit.name(),
        "operator": matches!(permit.caller, AdminCaller::Operator),
        // For a data action, true means on every topic. A caller limited to
        // some topics has it false here and is answered per topic.
        "actions": actions,
        // Whether the action is held on at least one topic. It differs from
        // `actions` for the data actions and for a delegated `access.edit`.
        "somewhere": somewhere,
    })))
}

/// The most resources one `access/held` request may name. A listing page
/// asks in batches below this.
const MAX_CHECKED_RESOURCES: usize = 500;

#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccessHeldRequest {
    /// Each entry is `topic` or `topic/group`, as in a policy rule.
    pub resources: Vec<String>,
}

/// POST /admin/api/access/held: the data actions the caller holds on each
/// named resource. The dashboard uses it to leave out the controls of a row
/// the caller may see but not change. It is a POST because the list can be
/// long, it changes nothing.
pub async fn access_held(
    State(server): State<Arc<AdminServer>>,
    headers: axum::http::HeaderMap,
    Json(request): Json<AccessHeldRequest>,
) -> Result<Json<serde_json::Value>, StatusCode> {
    let permit = server.permit(&headers).await?;
    if request.resources.len() > MAX_CHECKED_RESOURCES {
        return Err(StatusCode::PAYLOAD_TOO_LARGE);
    }
    let resources: serde_json::Map<String, serde_json::Value> = request
        .resources
        .into_iter()
        .map(|resource| {
            let (topic, group) = match resource.split_once('/') {
                Some((topic, group)) => (topic, Some(group)),
                None => (resource.as_str(), None),
            };
            let actions: serde_json::Map<String, serde_json::Value> = Action::ALL
                .into_iter()
                .filter(|action| action.is_data())
                .map(|action| {
                    (
                        action.as_str().to_string(),
                        permit.check_topic(action, topic, group).is_ok().into(),
                    )
                })
                .collect();
            (resource, actions.into())
        })
        .collect();
    Ok(Json(serde_json::json!({ "resources": resources })))
}

pub async fn access_policy(
    State(server): State<Arc<AdminServer>>,
    headers: axum::http::HeaderMap,
) -> Result<Json<crate::server::AccessPolicyView>, StatusCode> {
    let (_, access) = access_caller(&server, &headers).await?;
    access.policy().await.map(Json).map_err(|err| {
        tracing::error!("access policy fetch failed: {err}");
        StatusCode::INTERNAL_SERVER_ERROR
    })
}

pub async fn replace_access_policy(
    State(server): State<Arc<AdminServer>>,
    headers: axum::http::HeaderMap,
    Json(request): Json<ReplaceAccessPolicyRequest>,
) -> Result<Response, StatusCode> {
    let (caller, access) = access_caller(&server, &headers).await?;
    let done = if request.policy.is_some() {
        "Policy replaced"
    } else {
        "Access control turned off"
    };
    let result = access
        .replace_policy(&caller, request.expected_version, request.policy)
        .await;
    Ok(access_update_response(
        &server, &caller, "policy", done, result,
    ))
}

pub async fn access_history(
    State(server): State<Arc<AdminServer>>,
    headers: axum::http::HeaderMap,
) -> Result<Json<crate::server::AccessPolicyHistory>, StatusCode> {
    let (_, access) = access_caller(&server, &headers).await?;
    access.history().await.map(Json).map_err(|err| {
        tracing::error!("access policy history fetch failed: {err}");
        StatusCode::INTERNAL_SERVER_ERROR
    })
}

#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RollbackAccessPolicyRequest {
    /// A version from the history.
    pub version: u64,
}

pub async fn rollback_access_policy(
    State(server): State<Arc<AdminServer>>,
    headers: axum::http::HeaderMap,
    Json(request): Json<RollbackAccessPolicyRequest>,
) -> Result<Response, StatusCode> {
    let (caller, access) = access_caller(&server, &headers).await?;
    let result = access.rollback(&caller, request.version).await;
    Ok(access_update_response(
        &server,
        &caller,
        "policy",
        &format!("Rolled back to version {}", request.version),
        result,
    ))
}

#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ValidateAccessPolicyRequest {
    pub policy: Option<fibril_broker::access::PolicyDocument>,
}

pub async fn validate_access_policy(
    State(server): State<Arc<AdminServer>>,
    headers: axum::http::HeaderMap,
    Json(request): Json<ValidateAccessPolicyRequest>,
) -> Result<Response, StatusCode> {
    let (_, access) = access_caller(&server, &headers).await?;
    Ok(
        match access.validate_policy(request.policy.as_ref()).await {
            Ok(root_editors) => (
                StatusCode::OK,
                Json(serde_json::json!({ "valid": true, "root_editors": root_editors })),
            )
                .into_response(),
            Err(error) => access_error_response(error),
        },
    )
}

pub async fn check_access(
    State(server): State<Arc<AdminServer>>,
    headers: axum::http::HeaderMap,
    Json(request): Json<crate::server::AccessCheckRequest>,
) -> Result<Response, StatusCode> {
    let (_, access) = access_caller(&server, &headers).await?;
    Ok(match access.check(request).await {
        Ok(result) => (StatusCode::OK, Json(result)).into_response(),
        Err(error) => access_error_response(error),
    })
}

pub async fn effective_access(
    State(server): State<Arc<AdminServer>>,
    headers: axum::http::HeaderMap,
    Json(request): Json<crate::server::AccessEffectiveRequest>,
) -> Result<Response, StatusCode> {
    let (_, access) = access_caller(&server, &headers).await?;
    Ok(match access.effective(request).await {
        Ok(result) => (StatusCode::OK, Json(result)).into_response(),
        Err(error) => access_error_response(error),
    })
}

pub async fn put_access_role(
    State(server): State<Arc<AdminServer>>,
    headers: axum::http::HeaderMap,
    axum::extract::Path(role): axum::extract::Path<String>,
    Json(spec): Json<fibril_broker::access::RoleSpec>,
) -> Result<Response, StatusCode> {
    let (caller, access) = access_caller(&server, &headers).await?;
    let result = access.put_role(&caller, &role, spec).await;
    Ok(access_update_response(
        &server,
        &caller,
        &format!("role {role}"),
        "Role saved",
        result,
    ))
}

pub async fn delete_access_role(
    State(server): State<Arc<AdminServer>>,
    headers: axum::http::HeaderMap,
    axum::extract::Path(role): axum::extract::Path<String>,
) -> Result<Response, StatusCode> {
    let (caller, access) = access_caller(&server, &headers).await?;
    let result = access.delete_role(&caller, &role).await;
    Ok(access_update_response(
        &server,
        &caller,
        &format!("role {role}"),
        "Role deleted",
        result,
    ))
}

#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SetAccessUserRolesRequest {
    pub roles: Vec<String>,
}

pub async fn set_access_user_roles(
    State(server): State<Arc<AdminServer>>,
    headers: axum::http::HeaderMap,
    axum::extract::Path(user): axum::extract::Path<String>,
    Json(request): Json<SetAccessUserRolesRequest>,
) -> Result<Response, StatusCode> {
    let (caller, access) = access_caller(&server, &headers).await?;
    let done = if request.roles.is_empty() {
        "Removed from the policy".to_string()
    } else {
        format!("Roles set to {}", request.roles.join(", "))
    };
    let result = access.set_user_roles(&caller, &user, request.roles).await;
    Ok(access_update_response(
        &server,
        &caller,
        &format!("user {user}"),
        &done,
        result,
    ))
}

pub async fn global_dlq(
    State(server): State<Arc<AdminServer>>,
    headers: axum::http::HeaderMap,
) -> Result<Json<GlobalDlqView>, StatusCode> {
    check_auth(&server, &headers, Action::SettingsView).await?;

    server
        .storage
        .global_dlq()
        .await
        .map(|snapshot| Json(GlobalDlqView::from(snapshot)))
        .map_err(|err| {
            tracing::error!("global dlq fetch failed: {err}");
            StatusCode::INTERNAL_SERVER_ERROR
        })
}

pub async fn update_global_dlq(
    State(server): State<Arc<AdminServer>>,
    headers: axum::http::HeaderMap,
    Json(request): Json<UpdateGlobalDlqRequest>,
) -> Result<Response, StatusCode> {
    let caller = check_auth(&server, &headers, Action::SettingsEdit).await?;

    let described = match &request.target {
        Some(target) => format!("Global dead-letter target set to {}", target.topic),
        None => "Global dead-letter target cleared".to_string(),
    };
    let target = match request.target {
        Some(target) => {
            let group = normalize_group(target.group);
            match GlobalDLQ::new(&target.topic, 0, group.as_deref()).await {
                Ok(target) => Some(target),
                Err(err) => {
                    return Ok(admin_error(
                        StatusCode::BAD_REQUEST,
                        "invalid_global_dlq",
                        err.to_string(),
                    ));
                }
            }
        }
        None => None,
    };

    match server
        .storage
        .set_global_dlq(target, request.expected_version)
        .await
    {
        Ok(GlobalDlqUpdateOutcome::Stored(snapshot)) => {
            server.audit.record_by(
                caller.name(),
                "global_dlq_changed",
                "info",
                "global dlq",
                described,
            );
            Ok((StatusCode::OK, Json(GlobalDlqView::from(snapshot))).into_response())
        }
        Ok(GlobalDlqUpdateOutcome::Conflict(snapshot)) => {
            Ok((StatusCode::CONFLICT, Json(GlobalDlqView::from(snapshot))).into_response())
        }
        Err(err @ StromaError::InvalidArgument(_)) => Ok(admin_error(
            StatusCode::BAD_REQUEST,
            "invalid_global_dlq",
            err.to_string(),
        )),
        Err(err) => {
            tracing::error!("global dlq update failed: {err}");
            Ok(admin_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "global_dlq_update_failed",
                "global dlq update failed",
            ))
        }
    }
}

pub async fn update_queue_dlq(
    State(server): State<Arc<AdminServer>>,
    headers: axum::http::HeaderMap,
    Json(request): Json<UpdateQueueDlqRequest>,
) -> Result<Response, StatusCode> {
    let caller = identify(&server, &headers).await?;
    need!(server, caller, Action::Declare, request.topic.trim(), request.group.as_deref());

    let policy = match request.policy {
        QueueDlqPolicyRequest::Discard => DLQDiscardPolicyWire::Discard,
        QueueDlqPolicyRequest::Global => DLQDiscardPolicyWire::GlobalDQL,
        QueueDlqPolicyRequest::Custom => {
            let Some(target) = request.target else {
                return Ok(admin_error(
                    StatusCode::BAD_REQUEST,
                    "missing_queue_dlq_target",
                    "custom queue DLQ policy requires a target",
                ));
            };
            let target_group = normalize_group(target.group);
            let target = match GlobalDLQ::new(&target.topic, 0, target_group.as_deref()).await {
                Ok(target) => target,
                Err(err) => {
                    return Ok(admin_error(
                        StatusCode::BAD_REQUEST,
                        "invalid_queue_dlq_target",
                        err.to_string(),
                    ));
                }
            };
            DLQDiscardPolicyWire::CustomDQL {
                tp: target.tp.into_boxed_str(),
                part: target.part,
                group: target.group.map(String::into_boxed_str),
            }
        }
    };

    let meta = DeclareMeta {
        dlq_policy: Some(policy),
        dlq_max_retries: request.max_retries,
        default_message_ttl_ms: None,
    };

    let group = normalize_group(request.group);
    match server
        .storage
        .declare_queue(&request.topic, 0, group.as_deref(), meta)
        .await
    {
        Ok(()) => {
            server.audit.record_by(
                caller.name(),
                "queue_dlq_changed",
                "info",
                request.topic.clone(),
                "Dead-letter policy changed",
            );
            Ok((StatusCode::OK, Json(QueueDlqResponse { status: "stored" })).into_response())
        }
        Err(err @ StromaError::InvalidArgument(_)) => Ok(admin_error(
            StatusCode::BAD_REQUEST,
            "invalid_queue_dlq",
            err.to_string(),
        )),
        Err(err) => {
            tracing::error!("queue DLQ update failed: {err}");
            Ok(admin_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "queue_dlq_update_failed",
                "queue DLQ update failed",
            ))
        }
    }
}

/// Create a queue from the admin UI. Declares partitions 0..partition_count
/// locally with an optional dead-letter policy. In cluster mode the catalogue
/// sync loop then registers them with coordination and the controller spreads
/// ownership - the same path the client DeclareQueue handler uses (which also
/// declares locally per partition). partition_count defaults to 1.
///
/// First cut: does not yet go through declare_partitioning (authoritative count
/// + conflict detection). See the queue-lifecycle plan in FOLLOWUPS.md.
pub async fn create_queue(
    State(server): State<Arc<AdminServer>>,
    headers: axum::http::HeaderMap,
    Json(request): Json<CreateQueueRequest>,
) -> Result<Response, StatusCode> {
    let caller = identify(&server, &headers).await?;
    need!(server, caller, Action::Declare, request.topic.trim(), request.group.as_deref());

    if request.topic.trim().is_empty() {
        return Ok(admin_error(
            StatusCode::BAD_REQUEST,
            "invalid_topic",
            "topic must not be empty",
        ));
    }
    let partition_count = request.partition_count.unwrap_or(1).max(1);

    // Optional dead-letter policy (same mapping as update_queue_dlq).
    let dlq_policy = match &request.policy {
        None => None,
        Some(QueueDlqPolicyRequest::Discard) => Some(DLQDiscardPolicyWire::Discard),
        Some(QueueDlqPolicyRequest::Global) => Some(DLQDiscardPolicyWire::GlobalDQL),
        Some(QueueDlqPolicyRequest::Custom) => {
            let Some(target) = &request.target else {
                return Ok(admin_error(
                    StatusCode::BAD_REQUEST,
                    "missing_queue_dlq_target",
                    "custom queue DLQ policy requires a target",
                ));
            };
            let target_group = normalize_group(target.group.clone());
            let target = match GlobalDLQ::new(&target.topic, 0, target_group.as_deref()).await {
                Ok(target) => target,
                Err(err) => {
                    return Ok(admin_error(
                        StatusCode::BAD_REQUEST,
                        "invalid_queue_dlq_target",
                        err.to_string(),
                    ));
                }
            };
            Some(DLQDiscardPolicyWire::CustomDQL {
                tp: target.tp.into_boxed_str(),
                part: target.part,
                group: target.group.map(String::into_boxed_str),
            })
        }
    };

    let meta = DeclareMeta {
        dlq_policy,
        dlq_max_retries: request.max_retries,
        default_message_ttl_ms: request.default_message_ttl_ms,
    };

    let group = normalize_group(request.group.clone());
    // Cluster mode records the partitioning with coordination first - the
    // returned count is authoritative and the controller places every
    // partition. Standalone materializes the requested count directly.
    let mut mode = fibril_broker::queue_engine::QueueDurability::Durable;
    let partition_count = match &server.declare_queue_coordinator {
        Some(coordinator) => {
            match coordinator(
                request.topic.clone(),
                group.clone(),
                partition_count,
                fibril_broker::queue_engine::QueueDeclaration::new(
                    meta.clone(),
                    request.durability,
                ),
            )
            .await
            {
                Ok((count, declared)) => {
                    mode = declared;
                    count
                }
                Err(message) => {
                    return Ok(admin_error(
                        StatusCode::CONFLICT,
                        "declare_conflict",
                        message,
                    ));
                }
            }
        }
        None => partition_count,
    };
    if server.declare_queue_coordinator.is_none() {
        for partition in 0..partition_count {
            match fibril_broker::queue_engine::declare_local_queue_partition(
                server.storage.as_ref(),
                &request.topic,
                partition,
                group.as_deref(),
                meta.clone(),
                request.durability,
            )
            .await
            {
                Ok(declared) => mode = declared,
                Err(fibril_broker::queue_engine::LocalDeclareError::DurabilityConflict(message)) => {
                    return Ok(admin_error(StatusCode::CONFLICT, "declare_conflict", message));
                }
                Err(fibril_broker::queue_engine::LocalDeclareError::Storage(
                    err @ StromaError::InvalidArgument(_),
                )) => {
                    return Ok(admin_error(
                        StatusCode::BAD_REQUEST,
                        "invalid_queue",
                        err.to_string(),
                    ));
                }
                Err(fibril_broker::queue_engine::LocalDeclareError::Storage(err)) => {
                    tracing::error!("create queue failed: {err}");
                    return Ok(admin_error(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "create_queue_failed",
                        "create queue failed",
                    ));
                }
            }
        }
    }

    server.audit.record_by(
        caller.name(),
        "queue_declared",
        "info",
        request.topic.clone(),
        format!("Queue declared with {partition_count} partitions"),
    );
    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({
            "status": "created",
            "partition_count": partition_count,
            "durability": mode,
        })),
    )
        .into_response())
}

/// Delete a queue from the admin UI. Destroys partitions 0..partition_count
/// locally (drops each from the registry AND deletes its on-disk storage).
/// partition_count defaults to 1.
///
/// Single-node only. In cluster mode this is refused (501) because a real
/// teardown has to deregister the queue from coordination and destroy every
/// replica, otherwise the catalogue-sync loop re-materializes it. That
/// coordinated path is the multi-node follow-up in FOLLOWUPS.md.
///
/// A partition with inflight (leased, un-acked) work is not destroyed - the
/// whole request returns 409 so callers drain or wait for lease expiry first.
pub async fn delete_queue(
    State(server): State<Arc<AdminServer>>,
    headers: axum::http::HeaderMap,
    Json(request): Json<DeleteQueueRequest>,
) -> Result<Response, StatusCode> {
    let caller = identify(&server, &headers).await?;
    need!(server, caller, Action::Delete, request.topic.trim(), request.group.as_deref());

    if request.topic.trim().is_empty() {
        return Ok(admin_error(
            StatusCode::BAD_REQUEST,
            "invalid_topic",
            "topic must not be empty",
        ));
    }

    if server.cluster_mode {
        return Ok(admin_error(
            StatusCode::NOT_IMPLEMENTED,
            "cluster_delete_unsupported",
            "deleting a queue in cluster mode is not supported yet (coordinated teardown is pending)",
        ));
    }

    let partition_count = request.partition_count.unwrap_or(1).max(1);
    let group = normalize_group(request.group.clone());

    for partition in 0..partition_count {
        match server
            .storage
            .destroy_partition(&request.topic, partition, group.as_deref())
            .await
        {
            Ok(DestroyOutcome::Destroyed) => {}
            Ok(DestroyOutcome::HasInflight) => {
                return Ok(admin_error(
                    StatusCode::CONFLICT,
                    "queue_has_inflight",
                    format!(
                        "partition {partition} still has inflight work - drain or wait for lease expiry before deleting"
                    ),
                ));
            }
            Err(err @ StromaError::InvalidArgument(_)) => {
                return Ok(admin_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_queue",
                    err.to_string(),
                ));
            }
            Err(err) => {
                tracing::error!("delete queue failed: {err}");
                return Ok(admin_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "delete_queue_failed",
                    "delete queue failed",
                ));
            }
        }
    }

    // Close any live consumers so their connections get a typed close instead
    // of waiting silently on a queue whose storage is gone.
    if let Some(closer) = &server.queue_consumer_closer {
        closer(&request.topic, group.as_deref());
    }

    server.audit.record_by(
        caller.name(),
        "queue_deleted",
        "warning",
        request.topic.clone(),
        format!("Queue deleted ({partition_count} partitions)"),
    );
    Ok((
        StatusCode::OK,
        Json(serde_json::json!({
            "status": "deleted",
            "partition_count": partition_count,
        })),
    )
        .into_response())
}

pub async fn replay_dead_letters(
    State(server): State<Arc<AdminServer>>,
    headers: axum::http::HeaderMap,
    Json(request): Json<ReplayDeadLettersRequest>,
) -> Result<Response, StatusCode> {
    let caller = identify(&server, &headers).await?;
    need!(server, caller, Action::Replay, request.dlq_topic.trim(), request.dlq_group.as_deref());

    if request.offsets.is_empty() {
        return Ok(admin_error(
            StatusCode::BAD_REQUEST,
            "missing_dlq_replay_offsets",
            "provide at least one DLQ offset to replay",
        ));
    }
    if request.offsets.len() > DLQ_REPLAY_MAX_OFFSETS {
        return Ok(admin_error(
            StatusCode::BAD_REQUEST,
            "too_many_dlq_replay_offsets",
            format!("DLQ replay accepts at most {DLQ_REPLAY_MAX_OFFSETS} offsets per request"),
        ));
    }

    let dlq_group = normalize_group(request.dlq_group);

    // A replay writes each message back to the queue it was dead-lettered
    // from, which is a publish there. `replay` on the dead-letter queue alone
    // would let its holder write to any queue that ever dead-lettered into
    // it, so `publish` is asked on each target as well. The target is known
    // only from the message's own headers, hence the read ahead of the
    // replay. An offset that cannot be read is left to the replay, which
    // skips it with its reason.
    if caller.caller != AdminCaller::Operator {
        for &offset in &request.offsets {
            let page = match server
                .storage
                .inspect_messages(
                    &request.dlq_topic,
                    0,
                    dlq_group.as_deref(),
                    offset,
                    1,
                    InspectMode::ActiveOnly,
                    false,
                    0,
                )
                .await
            {
                Ok(page) => page,
                Err(err) => {
                    tracing::error!("DLQ replay could not read offset {offset}: {err}");
                    return Ok(admin_error(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "dlq_replay_failed",
                        "DLQ replay failed",
                    ));
                }
            };
            let Some(headers) = page
                .items
                .into_iter()
                .find(|item| item.state.offset == offset)
                .and_then(|item| item.headers)
            else {
                continue;
            };
            let Some(target) = headers.extra.get("stroma.dlq.source_topic") else {
                continue;
            };
            let target_group = headers
                .extra
                .get("stroma.dlq.source_group")
                .map(String::as_str);
            need!(server, caller, Action::Publish, target.as_str(), target_group);
        }
    }

    match server
        .storage
        .replay_dead_letters(&request.dlq_topic, dlq_group.as_deref(), &request.offsets)
        .await
    {
        Ok(report) => {
            server.audit.record_by(
                caller.name(),
                "dlq_replayed",
                "warning",
                request.dlq_topic.clone(),
                format!("Replay of {} dead letters requested", request.offsets.len()),
            );
            Ok((StatusCode::OK, Json(report)).into_response())
        }
        Err(err @ StromaError::InvalidArgument(_)) => Ok(admin_error(
            StatusCode::BAD_REQUEST,
            "invalid_dlq_replay_request",
            err.to_string(),
        )),
        Err(err) => {
            tracing::error!("DLQ replay failed: {err}");
            Ok(admin_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "dlq_replay_failed",
                "DLQ replay failed",
            ))
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RepairPartitionQuery {
    pub topic: String,
    #[serde(default)]
    pub partition: u32,
    pub group: Option<String>,
}

/// List partitions quarantined by recovery (a dangling event->message reference)
/// plus the active policy, so the admin UI can show "X must be resolved before
/// this queue continues" and offer a repair.
/// `GET /admin/api/tls`: presentation metadata for the served certificate
/// (fingerprint, validity window, subject), or null when TLS is not enabled.
pub async fn tls_info(
    State(server): State<Arc<AdminServer>>,
    headers: axum::http::HeaderMap,
) -> Result<Json<serde_json::Value>, StatusCode> {
    check_auth(&server, &headers, Action::SettingsView).await?;
    let info = match &server.cert_info {
        Some(provider) => provider(),
        None => serde_json::Value::Null,
    };
    Ok(Json(info))
}

pub async fn quarantine(
    State(server): State<Arc<AdminServer>>,
    headers: axum::http::HeaderMap,
) -> Result<Json<serde_json::Value>, StatusCode> {
    check_auth(&server, &headers, Action::ClusterView).await?;
    let quarantined = server.storage.quarantined_partitions();
    Ok(Json(serde_json::json!({
        "policy": format!("{:?}", server.storage.recovery_mismatch_policy()),
        "quarantined": quarantined,
    })))
}

/// Repair a quarantined partition (truncate-to-valid) and clear it. The next
/// access re-recovers the valid prefix. Operator-triggered.
pub async fn repair_partition(
    State(server): State<Arc<AdminServer>>,
    headers: axum::http::HeaderMap,
    Query(query): Query<RepairPartitionQuery>,
) -> Result<Response, StatusCode> {
    let caller = check_auth(&server, &headers, Action::ClusterManage).await?;
    let group = normalize_group(query.group);
    match server
        .storage
        .repair_partition(&query.topic, query.partition, group.as_deref())
        .await
    {
        Ok(()) => {
            server.audit.record_by(
                caller.name(),
                "partition_repaired",
                "warning",
                format!("{}/{}", query.topic, query.partition),
                "Quarantined partition repaired",
            );
            Ok(Json(serde_json::json!({
                "repaired": true,
                "topic": query.topic,
                "partition": query.partition,
            }))
            .into_response())
        }
        Err(err) => Ok(admin_error(
            StatusCode::BAD_REQUEST,
            "repair_failed",
            err.to_string(),
        )),
    }
}

/// Readiness probe: whether to send this broker traffic, and whether an
/// orchestrator restarting brokers one at a time may go on to the next.
///
/// Not ready (503) while the broker is draining, since it is about to go
/// away, and after a start until it has joined the cluster and the
/// partitions it follows have caught up once, see
/// [`crate::server::StartupCatchUp`].
///
/// A quarantined partition means something needs an operator. Under the
/// Quarantine policy the broker keeps serving the healthy partitions, so it
/// stays ready (200) but reports `degraded`; under Refuse it fails readiness
/// (503) so the problem cannot be missed.
///
/// A broker with nothing to report answers a plain `ok`.
pub async fn readyz(State(server): State<Arc<AdminServer>>) -> Response {
    let not_ready = |reason: &str, detail: serde_json::Value| {
        let mut body = serde_json::json!({ "ready": false, "reason": reason });
        if let (Some(body), Some(detail)) = (body.as_object_mut(), detail.as_object()) {
            body.extend(detail.clone());
        }
        (StatusCode::SERVICE_UNAVAILABLE, Json(body)).into_response()
    };

    if server
        .draining_flag
        .as_ref()
        .is_some_and(|flag| flag.load(std::sync::atomic::Ordering::Relaxed))
    {
        return not_ready("draining", serde_json::json!({}));
    }

    let quarantined = server.storage.quarantined_partitions();
    if !quarantined.is_empty()
        && matches!(
            server.storage.recovery_mismatch_policy(),
            RecoveryMismatchPolicy::Refuse
        )
    {
        return not_ready(
            "quarantined",
            serde_json::json!({ "degraded": true, "quarantined": quarantined }),
        );
    }

    let catch_up = server
        .startup_catch_up
        .as_ref()
        .map(crate::server::StartupCatchUp::state);
    let behind = match catch_up {
        Some(crate::server::CatchUpState::Waiting(progress)) => {
            return not_ready(
                if progress.joined { "catching_up" } else { "joining" },
                serde_json::json!({
                    "followed": progress.followed,
                    "caught_up": progress.caught_up,
                }),
            );
        }
        Some(crate::server::CatchUpState::TimedOut(progress)) => Some(progress),
        _ => None,
    };

    if quarantined.is_empty() && behind.is_none() {
        return (StatusCode::OK, "ok").into_response();
    }
    let mut body = serde_json::json!({ "ready": true, "degraded": true });
    if !quarantined.is_empty() {
        body["quarantined"] = serde_json::json!(quarantined);
    }
    if let Some(progress) = behind {
        // The wait ran out with followers still behind.
        body["catch_up_timed_out"] = serde_json::json!({
            "followed": progress.followed,
            "caught_up": progress.caught_up,
        });
    }
    (StatusCode::OK, Json(body)).into_response()
}
