use poem_openapi::{
    ApiResponse, Object, SecurityScheme, auth::Bearer, payload::Json, payload::PlainText,
};
use serde::{Deserialize, Serialize};
use std::net::Ipv4Addr;

// Реэкспортируем общие DTO-структуры из anet-common
pub use anet_common::dto::{
    CheckAccessRequest, CheckAccessResponse, NodeCommand, NodeCommandResultRequest,
    NodeHeartbeatRequest, NodeSessionCountItem, NodeTrafficReport,
};

/// [ VPN Server Management Area ]
#[derive(Object, Debug, Clone, Serialize, Deserialize)]
pub struct ServerDto {
    pub id: uuid::Uuid,
    pub name: String,
    pub address: String,
    pub public_key: String,
    pub quic_port: Option<i32>,
    pub ssh_port: Option<i32>,
    pub vnc_port: Option<i32>,
    pub websocket_url: Option<String>,
    pub ahttp_url: Option<String>,
    pub wrtc_url: Option<String>,
    pub wrtc_mode: Option<String>,
    pub doh_url: Option<String>,
    pub doh_mode: Option<String>,
    pub ssh_user: Option<String>,
    pub is_active: bool,
    pub has_control_credential: bool,
    pub runtime: Option<NodeRuntimeDto>,
}

#[derive(Object, Debug, Clone, Serialize, Deserialize)]
pub struct NodeRuntimeDto {
    pub status: String,
    pub last_seen_at: String,
    pub version: String,
    pub uptime_seconds: i64,
    pub active_connections: i64,
    pub accepting_connections: bool,
}

#[derive(ApiResponse)]
pub enum NodeHeartbeatResponse {
    #[oai(status = 204)]
    Accepted,
    #[oai(status = 400)]
    BadRequest(Json<String>),
    #[oai(status = 401)]
    Unauthorized(Json<String>),
    #[oai(status = 404)]
    NotFound(Json<String>),
    #[oai(status = 500)]
    Error(Json<String>),
}

#[derive(Object, Debug, Clone, Serialize, Deserialize)]
pub struct CreateAdmissionCommandRequest {
    pub accepting_connections: bool,
}

#[derive(ApiResponse)]
pub enum CreateNodeCommandResponse {
    #[oai(status = 201)]
    Created(Json<NodeCommand>),
    #[oai(status = 401)]
    Unauthorized(Json<String>),
    #[oai(status = 404)]
    NotFound(Json<String>),
    #[oai(status = 500)]
    Error(Json<String>),
}

#[derive(Object, Debug, Clone, Serialize, Deserialize)]
pub struct NodeCommandStatusDto {
    pub command_id: uuid::Uuid,
    pub server_id: uuid::Uuid,
    pub command_type: String,
    pub status: String,
    pub accepting_connections: Option<bool>,
    pub created_at: String,
    pub started_at: Option<String>,
    pub completed_at: Option<String>,
    pub error: Option<String>,
}

#[derive(ApiResponse)]
pub enum GetNodeCommandStatusResponse {
    #[oai(status = 200)]
    Ok(Json<NodeCommandStatusDto>),
    #[oai(status = 401)]
    Unauthorized(Json<String>),
    #[oai(status = 404)]
    NotFound(Json<String>),
    #[oai(status = 500)]
    Error(Json<String>),
}

#[derive(ApiResponse)]
pub enum GetNodeCommandsResponse {
    #[oai(status = 200)]
    Ok(Json<Vec<NodeCommand>>),
    #[oai(status = 400)]
    BadRequest(Json<String>),
    #[oai(status = 401)]
    Unauthorized(Json<String>),
    #[oai(status = 404)]
    NotFound(Json<String>),
    #[oai(status = 500)]
    Error(Json<String>),
}

#[derive(ApiResponse)]
pub enum NodeCommandResultResponse {
    #[oai(status = 204)]
    Accepted,
    #[oai(status = 400)]
    BadRequest(Json<String>),
    #[oai(status = 401)]
    Unauthorized(Json<String>),
    #[oai(status = 404)]
    NotFound(Json<String>),
    #[oai(status = 409)]
    Conflict(Json<String>),
    #[oai(status = 500)]
    Error(Json<String>),
}

#[derive(ApiResponse)]
pub enum TrafficReportResponse {
    #[oai(status = 204)]
    Accepted,
    #[oai(status = 400)]
    BadRequest(Json<String>),
    #[oai(status = 401)]
    Unauthorized(Json<String>),
    #[oai(status = 404)]
    NotFound(Json<String>),
    #[oai(status = 500)]
    Error(Json<String>),
}

#[derive(Object, Debug, Clone, Serialize, Deserialize)]
pub struct NodeCredentialDto {
    pub node_id: uuid::Uuid,
    pub token: String,
}

#[derive(ApiResponse)]
pub enum RotateNodeCredentialResponse {
    #[oai(status = 200)]
    Ok(Json<NodeCredentialDto>),
    #[oai(status = 401)]
    Unauthorized(Json<String>),
    #[oai(status = 404)]
    NotFound(Json<String>),
    #[oai(status = 500)]
    Error(Json<String>),
}

#[derive(Object, Debug, Clone, Serialize, Deserialize)]
pub struct NodeTrafficStatDto {
    pub node_id: uuid::Uuid,
    pub name: String,
    pub rx_bytes: i64,
    pub tx_bytes: i64,
}

#[derive(Object, Debug, Clone, Serialize, Deserialize)]
pub struct UserTrafficStatDto {
    pub user_id: Option<uuid::Uuid>,
    pub uid: Option<String>,
    pub fingerprint: String,
    pub rx_bytes: i64,
    pub tx_bytes: i64,
}

#[derive(ApiResponse)]
pub enum GetNodeTrafficStatsResponse {
    #[oai(status = 200)]
    Ok(Json<Vec<NodeTrafficStatDto>>),
    #[oai(status = 401)]
    Unauthorized(Json<String>),
    #[oai(status = 500)]
    Error(Json<String>),
}

#[derive(ApiResponse)]
pub enum GetUserTrafficStatsResponse {
    #[oai(status = 200)]
    Ok(Json<Vec<UserTrafficStatDto>>),
    #[oai(status = 401)]
    Unauthorized(Json<String>),
    #[oai(status = 500)]
    Error(Json<String>),
}

#[derive(Object, Debug, Clone, Serialize, Deserialize)]
pub struct TrafficHistoryPointDto {
    pub bucket_start: String,
    pub rx_bytes: i64,
    pub tx_bytes: i64,
}

#[derive(ApiResponse)]
pub enum GetTrafficHistoryResponse {
    #[oai(status = 200)]
    Ok(Json<Vec<TrafficHistoryPointDto>>),
    #[oai(status = 401)]
    Unauthorized(Json<String>),
    #[oai(status = 500)]
    Error(Json<String>),
}

#[derive(Object, Debug, Clone, Serialize, Deserialize)]
pub struct CreateServerRequest {
    pub name: String,
    pub address: String,
    pub public_key: String,
    pub quic_port: Option<i32>,
    pub ssh_port: Option<i32>,
    pub vnc_port: Option<i32>,
    pub websocket_url: Option<String>,
    pub ahttp_url: Option<String>,
    pub wrtc_url: Option<String>,
    pub wrtc_mode: Option<String>,
    pub doh_url: Option<String>,
    pub doh_mode: Option<String>,
    pub ssh_user: Option<String>,
    pub is_active: Option<bool>,
}

#[derive(ApiResponse)]
pub enum GetServersResponse {
    #[oai(status = 200, content_type = "application/json")]
    Ok(Json<Vec<ServerDto>>),
    #[oai(status = 401, content_type = "application/json")]
    Unauthorized(Json<String>),
    #[oai(status = 500, content_type = "application/json")]
    Error(Json<String>),
}

#[derive(Object, Debug, Clone, Serialize, Deserialize)]
pub struct UpdateServerRequest {
    pub name: Option<String>,
    pub address: Option<String>,
    pub public_key: Option<String>,
    pub quic_port: Option<Option<i32>>,
    pub ssh_port: Option<Option<i32>>,
    pub vnc_port: Option<Option<i32>>,
    pub websocket_url: Option<Option<String>>,
    pub ahttp_url: Option<Option<String>>,
    pub wrtc_url: Option<Option<String>>,
    pub wrtc_mode: Option<Option<String>>,
    pub doh_url: Option<Option<String>>,
    pub doh_mode: Option<Option<String>>,
    pub ssh_user: Option<Option<String>>,
    pub is_active: Option<bool>,
}

#[derive(ApiResponse)]
pub enum UpdateServerApiResult {
    #[oai(status = 200)]
    Ok(Json<ServerDto>),
    #[oai(status = 400)]
    BadRequest(Json<String>),
    #[oai(status = 401)]
    Unauthorized(Json<String>),
    #[oai(status = 404)]
    NotFound(Json<String>),
    #[oai(status = 500)]
    Error(Json<String>),
}

#[derive(Object)]
pub struct LoginRequest {
    #[oai(validator(max_length = 100))]
    pub login: String,
    pub password: String,
}

#[derive(Object)]
pub struct AuthTokens {
    pub access_token: String,
}

#[derive(ApiResponse)]
pub enum LoginResponse {
    #[oai(status = 200)]
    Ok(Json<AuthTokens>),
    #[oai(status = 401)]
    Unauthorized(Json<String>),
    #[oai(status = 500)]
    Error,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Claims {
    pub jti: String,
    pub sub: String,
    pub exp: usize,
}

#[derive(SecurityScheme)]
#[oai(ty = "bearer", bearer_format = "jwt")]
pub struct AdminToken(pub Bearer);

#[derive(Object, Debug, Serialize, Deserialize, Clone)]
pub struct RateReqDto {
    pub sessions: i32,
    pub date_end: String,
    #[oai(default)]
    pub traffic_limit: Option<i64>,
    #[oai(default)]
    pub speed_limit: Option<i32>,
}

#[derive(Object, Debug, Serialize, Deserialize, Clone)]
pub struct RateDto {
    pub id: uuid::Uuid,
    pub sessions: i32,
    pub date_end: String,
    pub traffic_limit: i64,
    pub speed_limit: i32,
}

#[derive(Object)]
pub struct VpnUserDto {
    pub id: uuid::Uuid,
    pub fingerprint: String,
    pub uid: Option<String>,
    pub is_active: bool,
    pub created_at: String,
    pub rate: Option<RateDto>,
    pub static_ip: Option<Ipv4Addr>,
    pub group_id: Option<uuid::Uuid>,
    pub email: Option<String>,
    pub has_password: bool,
    pub telegram_id: Option<i64>,
    pub balance: f64,
    pub activated_at: Option<String>,
    pub expires_at: Option<String>,
}

#[derive(Object)]
pub struct PaginatedUsers {
    pub total: i64,
    pub items: Vec<VpnUserDto>,
}

#[derive(ApiResponse)]
pub enum GetUsersResponse {
    #[oai(status = 200)]
    Ok(Json<PaginatedUsers>),
    #[oai(status = 401)]
    Unauthorized(Json<String>),
    #[oai(status = 500)]
    Error(Json<String>),
}

#[derive(ApiResponse)]
pub enum GetUserApiResult {
    #[oai(status = 200)]
    Ok(Json<VpnUserDto>),
    #[oai(status = 401)]
    Unauthorized(Json<String>),
    #[oai(status = 404)]
    NotFound(Json<String>),
    #[oai(status = 500)]
    Error(Json<String>),
}

#[derive(Object)]
pub struct AddUserRequest {
    pub uid: String,
    pub rate: Option<RateReqDto>,
    pub group_id: Option<uuid::Uuid>,
    pub email: Option<String>,
    pub password: Option<String>,
}

#[derive(Object)]
pub struct AddUserResponse {
    pub id: uuid::Uuid,
    pub uid: String,
    pub fingerprint: String,
    pub private_key: String,
    pub public_key: String,
    pub rate: Option<RateDto>,
}

#[derive(ApiResponse)]
pub enum AddUserApiResult {
    #[oai(status = 200)]
    Ok(Json<AddUserResponse>),
    #[oai(status = 400)]
    BadRequest(Json<String>),
    #[oai(status = 401)]
    Unauthorized(Json<String>),
    #[oai(status = 500)]
    Error(Json<String>),
}

#[derive(Object)]
pub struct UpdateUserRequest {
    pub uid: Option<String>,
    pub is_active: Option<bool>,
    pub static_ip: Option<String>,
    pub group_id: Option<uuid::Uuid>,
    pub clear_group: Option<bool>,
    pub email: Option<String>,
    pub clear_email: Option<bool>,
    pub password: Option<String>,
    pub clear_password: Option<bool>,
}

#[derive(Object, Debug, Clone, Serialize, Deserialize)]
pub struct RouteRuleDto {
    pub id: Option<uuid::Uuid>,
    pub position: i32,
    pub match_type: String,
    pub match_value: String,
    pub action: String,
}

#[derive(Object, Debug, Clone, Serialize, Deserialize)]
pub struct RouteMapDto {
    pub id: uuid::Uuid,
    pub name: String,
    pub description: String,
    pub default_action: String,
    pub is_active: bool,
    pub revision: i64,
    pub rules: Vec<RouteRuleDto>,
}

#[derive(Object, Debug, Clone, Serialize, Deserialize)]
pub struct SaveRouteMapRequest {
    pub name: String,
    pub description: String,
    pub default_action: String,
    pub is_active: Option<bool>,
    pub rules: Vec<RouteRuleDto>,
}

#[derive(ApiResponse)]
pub enum GetRouteMapsResponse {
    #[oai(status = 200)]
    Ok(Json<Vec<RouteMapDto>>),
    #[oai(status = 401)]
    Unauthorized(Json<String>),
    #[oai(status = 500)]
    Error(Json<String>),
}

#[derive(ApiResponse)]
pub enum SaveRouteMapResponse {
    #[oai(status = 200)]
    Ok(Json<RouteMapDto>),
    #[oai(status = 400)]
    BadRequest(Json<String>),
    #[oai(status = 401)]
    Unauthorized(Json<String>),
    #[oai(status = 404)]
    NotFound(Json<String>),
    #[oai(status = 500)]
    Error(Json<String>),
}

#[derive(ApiResponse)]
pub enum DeleteRouteMapResponse {
    #[oai(status = 204)]
    Deleted,
    #[oai(status = 401)]
    Unauthorized(Json<String>),
    #[oai(status = 404)]
    NotFound(Json<String>),
    #[oai(status = 500)]
    Error(Json<String>),
}

#[derive(Object, Debug, Clone, Default, Serialize, Deserialize)]
pub struct ImapPoolConfigDto {
    #[oai(default)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_batch_kb: Option<i32>,
    #[oai(default)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub batch_coalesce_ms: Option<i64>,
    #[oai(default)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub idle_active_poll_ms: Option<i64>,
    #[oai(default)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub idle_active_window_ms: Option<i64>,
    #[oai(default)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub idle_refresh_interval_ms: Option<i64>,
    #[oai(default)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expunge_batch_size: Option<i32>,
    #[oai(default)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expunge_idle_delay_ms: Option<i64>,
    #[oai(default)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_inflight_batches: Option<i32>,
    #[oai(default)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tx_queue_capacity: Option<i32>,
    #[oai(default)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub literal_plus_auto: Option<bool>,
}

impl ImapPoolConfigDto {
    pub fn is_empty(&self) -> bool {
        self.max_batch_kb.is_none()
            && self.batch_coalesce_ms.is_none()
            && self.idle_active_poll_ms.is_none()
            && self.idle_active_window_ms.is_none()
            && self.idle_refresh_interval_ms.is_none()
            && self.expunge_batch_size.is_none()
            && self.expunge_idle_delay_ms.is_none()
            && self.max_inflight_batches.is_none()
            && self.tx_queue_capacity.is_none()
            && self.literal_plus_auto.is_none()
    }

    pub fn validate(&self) -> std::result::Result<(), String> {
        if let Some(v) = self.max_batch_kb {
            if !(8..=512).contains(&v) {
                return Err("IMAP max_batch_kb must be between 8 and 512".to_string());
            }
        }
        if let Some(v) = self.batch_coalesce_ms {
            if !(5..=100).contains(&v) {
                return Err("IMAP batch_coalesce_ms must be between 5 and 100".to_string());
            }
        }
        if let Some(v) = self.idle_active_poll_ms {
            if !(150..=5000).contains(&v) {
                return Err("IMAP idle_active_poll_ms must be between 150 and 5000".to_string());
            }
        }
        if let Some(v) = self.idle_active_window_ms {
            if !(1000..=60_000).contains(&v) {
                return Err("IMAP idle_active_window_ms must be between 1000 and 60000".to_string());
            }
        }
        if let Some(v) = self.idle_refresh_interval_ms {
            if !(2000..=300_000).contains(&v) {
                return Err("IMAP idle_refresh_interval_ms must be between 2000 and 300000".to_string());
            }
        }
        if let Some(v) = self.expunge_batch_size {
            if !(5..=200).contains(&v) {
                return Err("IMAP expunge_batch_size must be between 5 and 200".to_string());
            }
        }
        if let Some(v) = self.expunge_idle_delay_ms {
            if !(250..=30_000).contains(&v) {
                return Err("IMAP expunge_idle_delay_ms must be between 250 and 30000".to_string());
            }
        }
        if let Some(v) = self.max_inflight_batches {
            if !(5..=250).contains(&v) {
                return Err("IMAP max_inflight_batches must be between 5 and 250".to_string());
            }
        }
        if let Some(v) = self.tx_queue_capacity {
            if !(32..=2048).contains(&v) {
                return Err("IMAP tx_queue_capacity must be between 32 and 2048".to_string());
            }
        }
        Ok(())
    }

    pub fn to_query_params(&self) -> Vec<String> {
        let mut params = Vec::new();
        if let Some(v) = self.max_batch_kb {
            params.push(format!("max_batch_kb={v}"));
        }
        if let Some(v) = self.batch_coalesce_ms {
            params.push(format!("batch_coalesce_ms={v}"));
        }
        if let Some(v) = self.idle_active_poll_ms {
            params.push(format!("idle_active_poll_ms={v}"));
        }
        if let Some(v) = self.idle_active_window_ms {
            params.push(format!("idle_active_window_ms={v}"));
        }
        if let Some(v) = self.idle_refresh_interval_ms {
            params.push(format!("idle_refresh_interval_ms={v}"));
        }
        if let Some(v) = self.expunge_batch_size {
            params.push(format!("expunge_batch_size={v}"));
        }
        if let Some(v) = self.expunge_idle_delay_ms {
            params.push(format!("expunge_idle_delay_ms={v}"));
        }
        if let Some(v) = self.max_inflight_batches {
            params.push(format!("max_inflight_batches={v}"));
        }
        if let Some(v) = self.tx_queue_capacity {
            params.push(format!("tx_queue_capacity={v}"));
        }
        if let Some(v) = self.literal_plus_auto {
            params.push(format!("literal_plus_auto={}", if v { 1 } else { 0 }));
        }
        params
    }
}

#[derive(Object, Debug, Clone, Serialize, Deserialize)]
pub struct NodePoolMemberDto {
    pub server_id: uuid::Uuid,
    #[oai(default = "default_protocol")]
    pub protocol: crate::entities::ProtocolType,
    #[oai(default)]
    pub port_or_url: Option<String>,
    #[oai(default)]
    pub wrtc_mode: Option<String>,
    #[oai(default)]
    pub imap_config: Option<ImapPoolConfigDto>,
    #[oai(default)]
    pub doh_mode: Option<String>,
    #[oai(default = "default_member_weight")]
    pub weight: i32,
}

fn default_protocol() -> crate::entities::ProtocolType {
    crate::entities::ProtocolType::Quic
}

fn default_member_weight() -> i32 {
    1
}

#[derive(Object, Debug, Clone, Serialize, Deserialize)]
pub struct NodePoolDto {
    pub id: uuid::Uuid,
    pub name: String,
    pub strategy: String,
    pub is_active: bool,
    pub members: Vec<NodePoolMemberDto>,
}

#[derive(Object, Debug, Clone, Serialize, Deserialize)]
pub struct SaveNodePoolRequest {
    pub name: String,
    pub strategy: String,
    pub is_active: Option<bool>,
    pub members: Vec<NodePoolMemberDto>,
}

#[derive(ApiResponse)]
pub enum GetNodePoolsResponse {
    #[oai(status = 200)]
    Ok(Json<Vec<NodePoolDto>>),
    #[oai(status = 401)]
    Unauthorized(Json<String>),
    #[oai(status = 500)]
    Error(Json<String>),
}

#[derive(ApiResponse)]
pub enum SaveNodePoolResponse {
    #[oai(status = 200)]
    Ok(Json<NodePoolDto>),
    #[oai(status = 400)]
    BadRequest(Json<String>),
    #[oai(status = 401)]
    Unauthorized(Json<String>),
    #[oai(status = 404)]
    NotFound(Json<String>),
    #[oai(status = 500)]
    Error(Json<String>),
}

#[derive(ApiResponse)]
pub enum DeleteNodePoolResponse {
    #[oai(status = 204)]
    Deleted,
    #[oai(status = 401)]
    Unauthorized(Json<String>),
    #[oai(status = 404)]
    NotFound(Json<String>),
    #[oai(status = 500)]
    Error(Json<String>),
}

#[derive(ApiResponse)]
pub enum UpdateUserApiResult {
    #[oai(status = 200)]
    Ok(Json<VpnUserDto>),
    #[oai(status = 400)]
    BadRequest(Json<String>),
    #[oai(status = 401)]
    Unauthorized(Json<String>),
    #[oai(status = 404)]
    NotFound(Json<String>),
    #[oai(status = 500)]
    Error(Json<String>),
}

#[derive(Object)]
pub struct UpdateRateRequest {
    pub sessions: Option<i32>,
    pub date_end: Option<String>,
    pub traffic_limit: Option<i64>,
    pub speed_limit: Option<i32>,
}

#[derive(ApiResponse)]
pub enum UpdateRateApiResult {
    #[oai(status = 200)]
    Ok(Json<RateDto>),
    #[oai(status = 400)]
    BadRequest(Json<String>),
    #[oai(status = 401)]
    Unauthorized(Json<String>),
    #[oai(status = 404)]
    NotFound(Json<String>),
    #[oai(status = 500)]
    Error(Json<String>),
}

#[derive(Object)]
pub struct AddRateRequest {
    pub sessions: Option<i32>,
    pub date_end: Option<String>,
    pub traffic_limit: Option<i64>,
    pub speed_limit: Option<i32>,
}

#[derive(ApiResponse)]
pub enum AddRateApiResult {
    #[oai(status = 200)]
    Ok(Json<RateDto>),
    #[oai(status = 400)]
    BadRequest(Json<String>),
    #[oai(status = 401)]
    Unauthorized(Json<String>),
    #[oai(status = 404)]
    NotFound(Json<String>),
    #[oai(status = 500)]
    Error(Json<String>),
}

#[derive(ApiResponse)]
pub enum DeleteRateApiResult {
    #[oai(status = 200)]
    Ok(Json<bool>),
    #[oai(status = 401)]
    Unauthorized(Json<String>),
    #[oai(status = 404)]
    NotFound(Json<String>),
    #[oai(status = 500)]
    Error(Json<String>),
}

#[derive(Object)]
pub struct RegenerateUserResponse {
    pub id: uuid::Uuid,
    pub uid: Option<String>,
    pub fingerprint: String,
    pub private_key: String,
    pub public_key: String,
}

#[derive(ApiResponse)]
pub enum RegenerateUserApiResult {
    #[oai(status = 200)]
    Ok(Json<RegenerateUserResponse>),
    #[oai(status = 401)]
    Unauthorized(Json<String>),
    #[oai(status = 404)]
    NotFound(Json<String>),
    #[oai(status = 500)]
    Error(Json<String>),
}

#[derive(ApiResponse)]
pub enum DownloadConfigResponse {
    #[oai(status = 200, content_type = "application/octet-stream")]
    Ok(
        PlainText<String>,
        #[oai(header = "Content-Disposition")] String,
    ),
    #[oai(status = 404, content_type = "application/json")]
    NotFound(Json<String>),
    #[oai(status = 500, content_type = "application/json")]
    Error(Json<String>),
}

#[derive(ApiResponse)]
pub enum QrPageResponse {
    #[oai(status = 200, content_type = "text/html")]
    Ok(PlainText<String>),
    #[oai(status = 404, content_type = "application/json")]
    NotFound(Json<String>),
    #[oai(status = 500, content_type = "application/json")]
    Error(Json<String>),
}

#[derive(Object, Debug, Clone, Serialize, Deserialize)]
pub struct ActiveConnectionDto {
    pub user_id: uuid::Uuid,
    pub username: String,
    pub server_id: uuid::Uuid,
    pub server_name: String,
    pub rx_bytes: i64,
    pub tx_bytes: i64,
    pub connection_count: i32,
    pub protocol: String,
    pub fingerprint: String,
}

#[derive(Object, Debug, Clone, Serialize, Deserialize)]
pub struct GroupDto {
    pub id: uuid::Uuid,
    pub name: String,
    #[oai(default)]
    pub is_default: bool,
    pub traffic_limit: i64,
    pub speed_limit: i32,
    pub sessions_limit: i32,
    pub duration_days: i32,
    pub user_count: i64,
    #[oai(default)]
    pub pool_ids: Vec<uuid::Uuid>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Object, Debug, Clone, Serialize, Deserialize)]
pub struct AddGroupMemberRequest {
    pub user_id: uuid::Uuid,
}

#[derive(Object, Debug, Clone, Serialize, Deserialize)]
pub struct SaveGroupRequest {
    pub name: String,
    #[oai(default)]
    pub is_default: Option<bool>,
    pub traffic_limit: i64,
    pub speed_limit: i32,
    pub sessions_limit: i32,
    pub duration_days: i32,
    #[oai(default)]
    pub pool_ids: Option<Vec<uuid::Uuid>>,
}

#[derive(Object, Debug, Clone, Serialize, Deserialize)]
pub struct SetGroupPoolsRequest {
    pub pool_ids: Vec<uuid::Uuid>,
}

#[derive(ApiResponse)]
pub enum GetGroupPoolsResponse {
    #[oai(status = 200)]
    Ok(Json<Vec<NodePoolDto>>),
    #[oai(status = 401)]
    Unauthorized(Json<String>),
    #[oai(status = 404)]
    NotFound(Json<String>),
    #[oai(status = 500)]
    Error(Json<String>),
}

#[derive(ApiResponse)]
pub enum SetGroupPoolsResponse {
    #[oai(status = 200)]
    Ok(Json<Vec<uuid::Uuid>>),
    #[oai(status = 401)]
    Unauthorized(Json<String>),
    #[oai(status = 404)]
    NotFound(Json<String>),
    #[oai(status = 500)]
    Error(Json<String>),
}

#[derive(ApiResponse)]
pub enum GetGroupsResponse {
    #[oai(status = 200)]
    Ok(Json<Vec<GroupDto>>),
    #[oai(status = 401)]
    Unauthorized(Json<String>),
    #[oai(status = 500)]
    Error(Json<String>),
}

#[derive(ApiResponse)]
pub enum SaveGroupResponse {
    #[oai(status = 200)]
    Ok(Json<GroupDto>),
    #[oai(status = 400)]
    BadRequest(Json<String>),
    #[oai(status = 401)]
    Unauthorized(Json<String>),
    #[oai(status = 404)]
    NotFound(Json<String>),
    #[oai(status = 500)]
    Error(Json<String>),
}

#[derive(ApiResponse)]
pub enum DeleteGroupResponse {
    #[oai(status = 204)]
    Deleted,
    #[oai(status = 401)]
    Unauthorized(Json<String>),
    #[oai(status = 404)]
    NotFound(Json<String>),
    #[oai(status = 500)]
    Error(Json<String>),
}


#[derive(Object, Debug, Clone, Serialize, Deserialize)]
pub struct DisconnectMemberRequest {
    pub server_id: uuid::Uuid,
    pub fingerprint: String,
}
