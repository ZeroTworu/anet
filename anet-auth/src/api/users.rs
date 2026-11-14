use crate::api::api::{compiled_routes_for_user, resolve_client_servers, validate_admin_session};
use crate::api::dto::{
    AddRateApiResult, AddRateRequest, AddUserApiResult, AddUserRequest, AddUserResponse,
    AdminToken, DeleteRateApiResult, DownloadConfigResponse, GetUserApiResult, GetUsersResponse, PaginatedUsers,
    QrPageResponse, RateDto, RegenerateUserApiResult, RegenerateUserResponse, UpdateRateApiResult,
    UpdateRateRequest, UpdateUserApiResult, UpdateUserRequest, VpnUserDto,
};
use crate::crypto::DbEncryptor;
use crate::entities::{
    group_node_pools, groups, node_pool_members, node_pools, servers, users, ProtocolType,
};
use bcrypt::{hash, DEFAULT_COST};
use crate::route_compiler::toml_string_array;
use chrono::{NaiveDateTime, Utc};
use log::{error, info, warn};
use poem_openapi::{param::Query, payload::Json, payload::PlainText, OpenApi};
use sea_orm::{
    ActiveModelTrait, ColumnTrait, DatabaseConnection, EntityTrait, IntoActiveModel, Set,
    QueryFilter, QueryOrder, PaginatorTrait, QuerySelect
};
use uuid::Uuid;

fn url_encode(input: &str) -> String {
    let mut encoded = String::with_capacity(input.len());
    for byte in input.bytes() {
        match byte {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                encoded.push(byte as char);
            }
            _ => {
                use std::fmt::Write;
                let _ = write!(encoded, "%{:02X}", byte);
            }
        }
    }
    encoded
}


/// Общий генератор готового `client.toml` для пользователя (используется в `/config/:id` и `/user/config`).
pub async fn build_client_toml_for_user(
    db: &DatabaseConnection,
    client_template_path: &str,
    user_id: Uuid,
    effective_host: Option<&str>,
    scheme: &str,
) -> Result<(String, String), (poem::http::StatusCode, String)> {
    let (user_opt, assigned_servers) = match users::Entity::find_by_id(user_id)
        .find_with_related(servers::Entity)
        .all(db)
        .await
    {
        Ok(mut list) => {
            if list.is_empty() {
                warn!("[CONFIG] Client download failed: ID {} not found", user_id);
                return Err((poem::http::StatusCode::NOT_FOUND, "Client not found".to_string()));
            }
            list.remove(0)
        }
        Err(e) => {
            error!(
                "[DB ERROR] Failed to fetch user and assigned servers: {}",
                e
            );
            return Err((poem::http::StatusCode::INTERNAL_SERVER_ERROR, "Database error".to_string()));
        }
    };

    if !user_opt.is_active {
        warn!(
            "[CONFIG] Blocked download attempt for inactive/banned client: {}",
            user_id
        );
        return Err((poem::http::StatusCode::NOT_FOUND,
            "Client is inactive or banned".to_string(),
        ));
    }

    let compiled_routes = match compiled_routes_for_user(db, user_opt.id).await {
        Ok(routes) => routes,
        Err(e) => {
            error!(
                "[CONFIG] Failed to compile route map for user {}: {}",
                user_id, e
            );
            return Err((poem::http::StatusCode::INTERNAL_SERVER_ERROR,
                "Failed to compile route map".to_string(),
            ));
        }
    };

    let encryptor = DbEncryptor::new();

    let decrypted_private_key = match user_opt.private_key {
        Some(ref enc_pk) => match encryptor.decrypt(enc_pk) {
            Ok(pk) => pk,
            Err(e) => {
                error!(
                    "[DECRYPTION ERROR] Failed to decrypt user private key for {}: {}",
                    user_id, e
                );
                return Err((poem::http::StatusCode::INTERNAL_SERVER_ERROR,
                    "Failed to decrypt user credentials".to_string(),
                ));
            }
        },
        None => {
            error!(
                "[CONFIG ERROR] Private key is missing in database for user {}",
                user_id
            );
            return Err((poem::http::StatusCode::INTERNAL_SERVER_ERROR,
                "Private key is missing in DB".to_string(),
            ));
        }
    };

    // Логика формирования конфигурации:
    // 1. Пользователь состоит в "группе"?
    // 2. К ней привязаны "группы серверов"?
    // Если оба условия выполнены: генерируем конфиг из этих серверов + только те схемы, которые были выбраны в настройках группы серверов.
    // Если хотя бы одно условие не удовлетворено: фаллбак на "старый" (текущий) вариант.

    let mut group_based_servers_toml: Option<String> = None;
    let mut group_fallback_pub_key: Option<String> = None;

    if let Some(user_group_id) = user_opt.group_id {
        let linked_pool_ids: Vec<Uuid> = group_node_pools::Entity::find()
            .filter(group_node_pools::Column::GroupId.eq(user_group_id))
            .all(db)
            .await
            .unwrap_or_default()
            .into_iter()
            .map(|gp| gp.pool_id)
            .collect();

        if !linked_pool_ids.is_empty() {
            let active_pools = node_pools::Entity::find()
                .filter(node_pools::Column::Id.is_in(linked_pool_ids))
                .filter(node_pools::Column::IsActive.eq(true))
                .all(db)
                .await
                .unwrap_or_default();

            if !active_pools.is_empty() {
                let pool_map: std::collections::HashMap<Uuid, node_pools::Model> =
                    active_pools.iter().map(|p| (p.id, p.clone())).collect();
                let active_pool_ids: Vec<Uuid> = active_pools.iter().map(|p| p.id).collect();
                let mut members = node_pool_members::Entity::find()
                    .filter(node_pool_members::Column::PoolId.is_in(active_pool_ids))
                    .all(db)
                    .await
                    .unwrap_or_default();

                if !members.is_empty() {
                    members.sort_by(|a, b| b.weight.cmp(&a.weight));

                    let imap_member_box_ids: Vec<Uuid> = members
                        .iter()
                        .filter(|m| m.protocol == ProtocolType::Imap)
                        .filter_map(|m| m.port_or_url.as_deref())
                        .flat_map(|s| s.split(','))
                        .filter_map(|s| Uuid::parse_str(s.trim()).ok())
                        .collect();

                    let imap_mailbox_map: std::collections::HashMap<Uuid, crate::entities::imap_mailboxes::Model> =
                        if !imap_member_box_ids.is_empty() {
                            crate::entities::imap_mailboxes::Entity::find()
                                .filter(crate::entities::imap_mailboxes::Column::Id.is_in(imap_member_box_ids))
                                .filter(crate::entities::imap_mailboxes::Column::IsActive.eq(true))
                                .all(db)
                                .await
                                .unwrap_or_default()
                                .into_iter()
                                .map(|m| (m.id, m))
                                .collect()
                        } else {
                            std::collections::HashMap::new()
                        };

                    let member_server_ids: Vec<Uuid> =
                        members.iter().map(|m| m.server_id).collect();
                    let pool_servers = servers::Entity::find()
                        .filter(servers::Column::Id.is_in(member_server_ids))
                        .filter(servers::Column::IsActive.eq(true))
                        .all(db)
                        .await
                        .unwrap_or_default();

                    let server_map: std::collections::HashMap<Uuid, servers::Model> =
                        pool_servers.into_iter().map(|s| (s.id, s)).collect();

                    let mut toml_str = String::new();
                    let mut fallback_key = String::new();
                    let mut emitted: std::collections::HashSet<(Uuid, Uuid, ProtocolType, String)> =
                        std::collections::HashSet::new();

                    for member in members {
                        let Some(server) = server_map.get(&member.server_id) else {
                            continue;
                        };
                        if server.address.trim().is_empty() {
                            continue;
                        }

                        let custom_endpoint = member
                            .port_or_url
                            .as_deref()
                            .map(str::trim)
                            .filter(|s| !s.is_empty());

                        let (proto_str, port_or_url) = match member.protocol {
                            ProtocolType::Quic => {
                                let port = custom_endpoint
                                    .map(|s| s.to_string())
                                    .or_else(|| {
                                        server
                                            .quic_port
                                            .filter(|&p| p > 0)
                                            .map(|p| p.to_string())
                                    });
                                ("quic", port)
                            }
                            ProtocolType::Ssh => {
                                let port = custom_endpoint
                                    .map(|s| s.to_string())
                                    .or_else(|| {
                                        server
                                            .ssh_port
                                            .filter(|&p| p > 0)
                                            .map(|p| p.to_string())
                                    });
                                ("ssh", port)
                            }
                            ProtocolType::Vnc => {
                                let port = custom_endpoint
                                    .map(|s| s.to_string())
                                    .or_else(|| {
                                        server
                                            .vnc_port
                                            .filter(|&p| p > 0)
                                            .map(|p| p.to_string())
                                    });
                                ("vnc", port)
                            }
                            ProtocolType::Ws => {
                                let url = custom_endpoint.map(|s| s.to_string()).or_else(|| {
                                    server
                                        .websocket_url
                                        .clone()
                                        .filter(|u| !u.trim().is_empty())
                                });
                                let proto = match url.as_deref() {
                                    Some(u) if u.starts_with("ws://") => "ws",
                                    _ => "wss",
                                };
                                (proto, url)
                            }
                            ProtocolType::Ahttp => {
                                let url = custom_endpoint.map(|s| s.to_string()).or_else(|| {
                                    server.ahttp_url.clone().filter(|u| !u.trim().is_empty())
                                });
                                let proto = match url.as_deref() {
                                    Some(u) if u.starts_with("http://") => "http",
                                    _ => "https",
                                };
                                (proto, url)
                            }
                            ProtocolType::Wrtc => {
                                let url = custom_endpoint.map(|s| s.to_string()).or_else(|| {
                                    server.wrtc_url.clone().filter(|u| !u.trim().is_empty())
                                });
                                ("wrtc", url)
                            }
                            ProtocolType::Imap => {
                                let dsn = if let Some(custom) = custom_endpoint {
                                    if custom.starts_with("imap://") {
                                        Some(custom.to_string())
                                    } else {
                                        let ids: Vec<Uuid> = custom
                                            .split(',')
                                            .filter_map(|s| Uuid::parse_str(s.trim()).ok())
                                            .collect();
                                        let boxes: Vec<&crate::entities::imap_mailboxes::Model> = ids
                                            .iter()
                                            .filter_map(|id| imap_mailbox_map.get(id))
                                            .collect();
                                        if let Some(first_box) = boxes.first() {
                                            let mut acc_params = Vec::new();
                                            for mb in &boxes {
                                                if let Ok(decrypted_pwd) = encryptor.decrypt(&mb.client_password_encrypted) {
                                                    acc_params.push(format!(
                                                        "acc={}:{}",
                                                        url_encode(&mb.email),
                                                        url_encode(&decrypted_pwd)
                                                    ));
                                                }
                                            }
                                            if !acc_params.is_empty() {
                                                Some(format!(
                                                    "imap://{}:{}?{}&batch_ms=250",
                                                    first_box.host,
                                                    first_box.port,
                                                    acc_params.join("&")
                                                ))
                                            } else {
                                                None
                                            }
                                        } else {
                                            None
                                        }
                                    }
                                } else {
                                    None
                                };
                                ("imap", dsn)
                            },
                            _ => ("", None)
                        };

                        let Some(port_or_url) = port_or_url else {
                            continue;
                        };

                        let dsn = if port_or_url.contains("://") {
                            port_or_url
                        } else {
                            format!("{}://{}:{}", proto_str, server.address, port_or_url)
                        };

                        let pool_name = pool_map
                            .get(&member.pool_id)
                            .map(|p| p.name.as_str())
                            .unwrap_or("Default Pool");
                        let pool_id = member.pool_id;
                        let weight = member.weight.max(1);

                        if emitted.insert((member.pool_id, server.id, member.protocol, dsn.clone())) {
                            if fallback_key.is_empty() {
                                fallback_key = server.public_key.clone();
                            }

                            let ssh_user = server
                                .ssh_user
                                .as_deref()
                                .map(|u| format!("ssh_user = \"{}\"\n", u))
                                .unwrap_or_default();

                            let wrtc_mode_line = if member.protocol == ProtocolType::Wrtc {
                                let mode = member
                                    .wrtc_mode
                                    .as_deref()
                                    .or_else(|| server.wrtc_mode.as_deref())
                                    .unwrap_or("media_video");
                                format!("wrtc_mode = \"{}\"\n", mode)
                            } else {
                                String::new()
                            };

                            let display_name = format!(
                                "{} [{}]",
                                server.name.trim(),
                                member.protocol.as_str().to_uppercase()
                            );

                            toml_str.push_str(&format!(
                                "[[servers]]\nname = \"{}\"\ndsn = \"{}\"\n{}{}timeout_secs = 8\nserver_pub_key = \"{}\"\ngroup_name = \"{}\"\ngroup_id = \"{}\"\nweight = {}\n\n",
                                display_name, dsn, ssh_user, wrtc_mode_line, server.public_key, pool_name, pool_id, weight
                            ));
                        }
                    }

                    if !toml_str.is_empty() {
                        group_based_servers_toml = Some(toml_str);
                        group_fallback_pub_key = Some(fallback_key);
                    }
                }
            }
        }
    }

    let (servers_toml, fallback_pub_key) = if let (Some(toml), Some(fb_key)) =
        (group_based_servers_toml, group_fallback_pub_key)
    {
        info!(
            "[CONFIG] Generated configuration from server group(s) for user {} (group ID: {:?})",
            user_opt.id, user_opt.group_id
        );
        let mut header = String::new();
        header.push_str(
            "\n# =========================================================================\n",
        );
        header.push_str("# ANET Client: Group-based Entry Point Nodes\n");
        header.push_str(
            "# =========================================================================\n",
        );
        header.push_str(&toml);
        (header, fb_key)
    } else {
        // Фаллбак на "старый" (текущий) вариант:
        info!(
            "[CONFIG] Falling back to default/direct assigned servers for user {}",
            user_opt.id
        );

        let fallback_assigned_servers =
            match resolve_client_servers(db, user_opt.id, assigned_servers).await {
                Ok(servers) => servers,
                Err(e) => {
                    error!(
                        "[CONFIG] Failed to resolve node pools for user {}: {}",
                        user_id, e
                    );
                    return Err((poem::http::StatusCode::INTERNAL_SERVER_ERROR,
                        "Failed to resolve node pools".to_string(),
                    ));
                }
            };

        if fallback_assigned_servers.is_empty() {
            warn!(
                "[CONFIG] Download cancelled: No servers assigned to user {}",
                user_id
            );
            return Err((poem::http::StatusCode::INTERNAL_SERVER_ERROR,
                "No available servers for this user".to_string(),
            ));
        }

        let mut servers_toml = String::new();
        servers_toml.push_str(
            "\n# =========================================================================\n",
        );
        servers_toml.push_str("# ANET Client: Load-balanced Entry Point + Failover Nodes\n");
        servers_toml.push_str(
            "# =========================================================================\n",
        );

        let mut fallback_pub_key = String::new();

        for server in fallback_assigned_servers {
            if !server.is_active {
                continue;
            }

            if fallback_pub_key.is_empty() {
                fallback_pub_key = server.public_key.clone();
            }

            if server.address.trim().is_empty() {
                continue;
            }

            let ssh_user = server
                .ssh_user
                .as_deref()
                .map(|user| format!("ssh_user = \"{}\"\n", user))
                .unwrap_or_default();

            let mut write_server_block = |protocol: &str, port_or_url: &str, extra_lines: &str| {
                let dsn = if port_or_url.contains("://") {
                    port_or_url.to_string()
                } else {
                    format!("{}://{}:{}", protocol, server.address, port_or_url)
                };

                let display_name =
                    format!("{} [{}]", server.name.trim(), protocol.to_uppercase());

                servers_toml.push_str(&format!(
                    "[[servers]]\nname = \"{}\"\ndsn = \"{}\"\n{}{}timeout_secs = 8\nserver_pub_key = \"{}\"\n\n",
                    display_name, dsn, ssh_user, extra_lines, server.public_key
                ));
            };

            if let Some(ref ahttp) = server.ahttp_url {
                if !ahttp.trim().is_empty() {
                    let proto = if ahttp.starts_with("http://") {
                        "http"
                    } else {
                        "https"
                    };
                    write_server_block(proto, ahttp, "");
                }
            }

            if let Some(ref wrtc) = server.wrtc_url {
                if !wrtc.trim().is_empty() {
                    let mode = server.wrtc_mode.as_deref().unwrap_or("media_video");
                    let wrtc_extra = format!("wrtc_mode = \"{}\"\n", mode);
                    write_server_block("wrtc", wrtc, &wrtc_extra);
                }
            }

            if let Some(quic) = server.quic_port {
                if quic > 0 {
                    write_server_block("quic", &quic.to_string(), "");
                }
            }

            if let Some(ref ws) = server.websocket_url {
                if !ws.trim().is_empty() {
                    let proto = if ws.starts_with("ws://") { "ws" } else { "wss" };
                    write_server_block(proto, ws, "");
                }
            }

            if let Some(ssh) = server.ssh_port {
                if ssh > 0 {
                    write_server_block("ssh", &ssh.to_string(), "");
                }
            }

            if let Some(vnc) = server.vnc_port {
                if vnc > 0 {
                    write_server_block("vnc", &vnc.to_string(), "");
                }
            }
        }

        (servers_toml, fallback_pub_key)
    };

    let template_content = match tokio::fs::read_to_string(client_template_path).await {
        Ok(content) => content,
        Err(e) => {
            error!(
                "[CONFIG TEMPLATE ERROR] Failed to read {}: {}",
                client_template_path, e
            );
            return Err((poem::http::StatusCode::INTERNAL_SERVER_ERROR,
                "Base configuration template is missing on server".to_string(),
            ));
        }
    };

    let base_auth_url = std::env::var("ANET_PUBLIC_URL")
        .ok()
        .filter(|u| !u.trim().is_empty())
        .or_else(|| {
            let cfg_domain = crate::config::get().cabinet.web.public_domain.trim();
            if !cfg_domain.is_empty() && cfg_domain != "https://service.example.com" {
                Some(cfg_domain.to_string())
            } else {
                None
            }
        })
        .or_else(|| {
            effective_host
                .map(|h| h.trim())
                .filter(|h| !h.is_empty())
                .map(|h| format!("{}://{}", scheme, h))
        });

    let computed_rules_url = base_auth_url
        .as_ref()
        .map(|base| {
            let clean_base = base.trim_end_matches('/');
            if let Some(rm_id) = user_opt.route_map_id {
                format!("{}/api/v1/routing/compiled-rules/{}", clean_base, rm_id)
            } else {
                format!("{}/api/v1/routing/compiled-rules", clean_base)
            }
        })
        .unwrap_or_default();

    let mut config_output = template_content;
    if !config_output.contains("{{RULES_URL}}") && !config_output.contains("[routing]") {
        config_output.push_str(&format!(
            "\n[routing]\nrules_url = \"{}\"\n",
            computed_rules_url
        ));
    }
    config_output.push_str(&servers_toml);

    let final_output = config_output
        .replace("{{PRIVATE_KEY}}", &decrypted_private_key)
        .replace("{{SERVER_PUB_KEY}}", &fallback_pub_key)
        .replace("{{RULES_URL}}", &computed_rules_url);
    let final_output = if let Some(routes) = compiled_routes {
        final_output
            .replace("{{ROUTE_FOR}}", &toml_string_array(&routes.route_for))
            .replace(
                "{{EXCLUDE_ROUTE_FOR}}",
                &toml_string_array(&routes.exclude_route_for),
            )
            .replace("{{PER_APP}}", &toml_string_array(&routes.per_app))
            .replace("{{PER_APP_MODE}}", &routes.per_app_mode)
    } else {
        final_output
            .replace("{{ROUTE_FOR}}", "[]")
            .replace("{{EXCLUDE_ROUTE_FOR}}", "[\"192.168.1.0/24\"]")
            .replace("{{PER_APP}}", "[]")
            .replace("{{PER_APP_MODE}}", "all")
    };

    let client_name = user_opt.uid.unwrap_or_else(|| "client".to_string());

    Ok((final_output, client_name))
}

pub(crate) fn rate_model_to_dto(r: crate::entities::rates::Model) -> RateDto {
    RateDto {
        id: r.id,
        sessions: r.sessions,
        date_end: r.date_end.format("%Y-%m-%d-%H:%M").to_string(),
        traffic_limit: r.traffic_limit,
        speed_limit: r.speed_limit,
    }
}

pub(crate) fn user_model_to_dto(
    u: users::Model,
    r: Option<crate::entities::rates::Model>,
) -> VpnUserDto {
    let has_password = u.password_hash.is_some();
    VpnUserDto {
        id: u.id,
        fingerprint: u.fingerprint,
        uid: u.uid,
        is_active: u.is_active,
        created_at: u.created_at.format("%Y-%m-%d %H:%M:%S").to_string(),
        rate: r.map(rate_model_to_dto),
        static_ip: u.static_ip.and_then(|ip| ip.parse().ok()),
        group_id: u.group_id,
        email: u.email,
        has_password,
        telegram_id: u.telegram_id,
        balance: u.balance,
        activated_at: u.activated_at.map(|dt| dt.to_rfc3339()),
        expires_at: u.expires_at.map(|dt| dt.to_rfc3339()),
    }
}

fn validate_and_normalize_email(raw: &str) -> Result<String, String> {
    let email = raw.trim().to_lowercase();
    if email.len() < 5 || !email.contains('@') || !email.contains('.') || email.contains(' ') {
        return Err("Некорректный формат Email".to_string());
    }
    Ok(email)
}

fn validate_and_hash_password(raw: &str) -> Result<String, String> {
    let min_len = crate::config::get().cabinet.web.min_password_length;
    if raw.chars().count() < min_len {
        return Err(format!("Минимальная длина пароля: {} символов", min_len));
    }
    hash(raw, DEFAULT_COST).map_err(|e| format!("Ошибка хэширования пароля: {}", e))
}

pub struct UsersApi {
    pub db: DatabaseConnection,
    pub client_template_path: String,
}

#[OpenApi]
impl UsersApi {

    /// Получить список всех пользователей (с поиском, фильтром групп и сортировкой)
    #[oai(path = "/users", method = "get")]
    async fn get_users(
        &self,
        auth: AdminToken,
        from: Query<Option<i64>>,
        limit: Query<Option<i64>>,
        search: Query<Option<String>>,
        group_ids: Query<Option<String>>,
        sort_by: Query<Option<String>>,
        descending: Query<Option<bool>>,
    ) -> GetUsersResponse {
        if let Err(deny_reason) = validate_admin_session(&self.db, &auth.0.token).await {
            return GetUsersResponse::Unauthorized(Json(deny_reason));
        }

        let offset = from.0.unwrap_or(0) as u64;
        let page_size = limit.0.unwrap_or(50) as u64;

        let mut query = users::Entity::find()
            .find_also_related(crate::entities::rates::Entity);

        if let Some(ref s) = search.0 {
            if !s.trim().is_empty() {
                let pattern = format!("%{}%", s.trim());
                query = query.filter(
                    sea_orm::Condition::any()
                        .add(users::Column::Uid.ilike(&pattern))
                        .add(users::Column::Fingerprint.ilike(&pattern))
                        .add(users::Column::Email.ilike(&pattern)),
                );
            }
        }

        if let Some(ref g_ids) = group_ids.0 {
            if !g_ids.trim().is_empty() {
                let parsed_ids: Vec<Uuid> = g_ids
                    .split(',')
                    .filter_map(|s| Uuid::parse_str(s).ok())
                    .collect();
                if !parsed_ids.is_empty() {
                    query = query.filter(users::Column::GroupId.is_in(parsed_ids));
                }
            }
        }

        let count = match query.clone().count(&self.db).await {
            Ok(c) => c as i64,
            Err(e) => return GetUsersResponse::Error(Json(e.to_string())),
        };

        // Логика динамической сортировки Sea-ORM
        let order_col = match sort_by.0.as_deref() {
            Some("uid") => users::Column::Uid,
            Some("email") => users::Column::Email,
            Some("id") => users::Column::Id,
            Some("is_active") => users::Column::IsActive,
            _ => users::Column::CreatedAt, // По умолчанию
        };

        query = if descending.0.unwrap_or(false) {
            query.order_by_desc(order_col)
        } else {
            query.order_by_asc(order_col)
        };

        let users = match query
            .offset(offset)
            .limit(page_size)
            .all(&self.db)
            .await
        {
            Ok(list) => list,
            Err(e) => return GetUsersResponse::Error(Json(e.to_string())),
        };

        let mut dto_list = Vec::new();
        for (m, r) in users {
            dto_list.push(user_model_to_dto(m, r));
        }

        GetUsersResponse::Ok(Json(PaginatedUsers {
            total: count,
            items: dto_list,
        }))
    }

    /// Получение профиля пользователя по ID
    #[oai(path = "/user/:id", method = "get")]
    async fn get_user(&self, auth: AdminToken, id: poem_openapi::param::Path<Uuid>) -> GetUserApiResult {
        if let Err(err) = validate_admin_session(&self.db, &auth.0.token).await {
            return GetUserApiResult::Unauthorized(Json(err));
        }

        let result = match users::Entity::find_by_id(id.0)
            .find_also_related(crate::entities::rates::Entity)
            .one(&self.db)
            .await
        {
            Ok(Some((u, r))) => (u, r),
            Ok(None) => {
                return GetUserApiResult::NotFound(Json("VPN клиент не найден".to_string()));
            }
            Err(e) => return GetUserApiResult::Error(Json(e.to_string())),
        };

        GetUserApiResult::Ok(Json(user_model_to_dto(result.0, result.1)))
    }

    /// Создание нового VPN-Клиента
    #[oai(path = "/add", method = "post")]
    async fn add_user(&self, auth: AdminToken, req: Json<AddUserRequest>) -> AddUserApiResult {
        if let Err(err) = validate_admin_session(&self.db, &auth.0.token).await {
            return AddUserApiResult::Unauthorized(Json(err));
        }

        let email_opt = match req.0.email.as_deref().map(str::trim).filter(|e| !e.is_empty()) {
            Some(raw) => {
                let norm = match validate_and_normalize_email(raw) {
                    Ok(e) => e,
                    Err(msg) => return AddUserApiResult::BadRequest(Json(msg)),
                };
                match users::Entity::find()
                    .filter(users::Column::Email.eq(&norm))
                    .one(&self.db)
                    .await
                {
                    Ok(Some(_)) => {
                        return AddUserApiResult::BadRequest(Json(
                            "Email уже используется другим пользователем".to_string(),
                        ));
                    }
                    Ok(None) => Some(norm),
                    Err(e) => return AddUserApiResult::Error(Json(e.to_string())),
                }
            }
            None => None,
        };

        let password_hash_opt = match req.0.password.as_deref().filter(|p| !p.is_empty()) {
            Some(raw_pwd) => match validate_and_hash_password(raw_pwd) {
                Ok(h) => Some(h),
                Err(msg) => return AddUserApiResult::BadRequest(Json(msg)),
            },
            None => None,
        };

        let explicit_rate_date = if let Some(ref r) = req.0.rate {
            match chrono::NaiveDateTime::parse_from_str(&r.date_end, "%Y-%m-%d-%H:%M") {
                Ok(d) => Some(d),
                Err(_) => {
                    return AddUserApiResult::BadRequest(Json(
                        "Неверный формат даты тарифа. Ожидается YYYY-MM-DD-HH:MM".to_string(),
                    ));
                }
            }
        } else {
            None
        };

        let identity = crate::keygen::generate_identity();
        let user_id = Uuid::new_v4();
        let encryptor = DbEncryptor::new();

        let encrypted_private_key = match encryptor.encrypt(&identity.private_key) {
            Ok(k) => k,
            Err(e) => return AddUserApiResult::Error(Json(e.to_string())),
        };
        let encrypted_public_key = match encryptor.encrypt(&identity.public_key) {
            Ok(k) => k,
            Err(e) => return AddUserApiResult::Error(Json(e.to_string())),
        };

        let new_user = users::ActiveModel {
            id: Set(user_id),
            fingerprint: Set(identity.fingerprint.clone()),
            uid: Set(Some(req.0.uid.clone())),
            is_active: Set(true),
            created_at: Set(Utc::now().naive_utc()),
            updated_at: Set(Utc::now().naive_utc()),
            static_ip: Set(None),
            private_key: Set(Some(encrypted_private_key)),
            public_key: Set(Some(encrypted_public_key)),
            route_map_id: Set(None),
            group_id: Set(req.0.group_id),
            email: Set(email_opt),
            password_hash: Set(password_hash_opt),
            telegram_id: Set(None),
            balance: Set(0.0),
            activated_at: Set(None),
            expires_at: Set(None),
        };

        if let Err(e) = new_user.insert(&self.db).await {
            error!("Failed to create user: {}", e);
            return AddUserApiResult::Error(Json("Ошибка записи в БД".to_string()));
        }

        let mut created_rate_dto: Option<RateDto> = None;
        if let (Some(rate_req), Some(date_end)) = (&req.0.rate, explicit_rate_date) {
            let now = Utc::now().naive_utc();
            let new_rate = crate::entities::rates::ActiveModel {
                id: Set(Uuid::new_v4()),
                user_id: Set(user_id),
                sessions: Set(rate_req.sessions),
                traffic_limit: Set(rate_req.traffic_limit.unwrap_or(0)),
                speed_limit: Set(rate_req.speed_limit.unwrap_or(0)),
                date_end: Set(date_end),
                created_at: Set(now),
                updated_at: Set(now),
            };
            if let Ok(inserted_rate) = new_rate.insert(&self.db).await {
                created_rate_dto = Some(rate_model_to_dto(inserted_rate));
            }
        } else if let Some(group_id) = req.0.group_id {
            if let Ok(Some(group)) = groups::Entity::find_by_id(group_id).one(&self.db).await {
                let now = Utc::now().naive_utc();
                let date_end = now + chrono::Duration::days(group.duration_days as i64);

                let new_rate = crate::entities::rates::ActiveModel {
                    id: Set(Uuid::new_v4()),
                    user_id: Set(user_id),
                    sessions: Set(group.sessions_limit),
                    traffic_limit: Set(group.traffic_limit),
                    speed_limit: Set(group.speed_limit),
                    date_end: Set(date_end),
                    created_at: Set(now),
                    updated_at: Set(now),
                };
                if let Ok(inserted_rate) = new_rate.insert(&self.db).await {
                    created_rate_dto = Some(rate_model_to_dto(inserted_rate));
                }
            }
        }

        AddUserApiResult::Ok(Json(AddUserResponse {
            id: user_id,
            uid: req.0.uid.clone(),
            fingerprint: identity.fingerprint,
            private_key: identity.private_key,
            public_key: identity.public_key,
            rate: created_rate_dto,
        }))
    }

    /// Редактировать настройки профиля, Email, пароль и группу (PATCH)
    #[oai(path = "/user/:id", method = "patch")]
    async fn update_user(
        &self,
        auth: AdminToken,
        id: poem_openapi::param::Path<Uuid>,
        req: Json<UpdateUserRequest>,
    ) -> UpdateUserApiResult {
        if let Err(err) = validate_admin_session(&self.db, &auth.0.token).await {
            return UpdateUserApiResult::Unauthorized(Json(err));
        }

        let (user_model, rate_model) = match users::Entity::find_by_id(id.0)
            .find_also_related(crate::entities::rates::Entity)
            .one(&self.db)
            .await
        {
            Ok(Some((u, r))) => (u, r),
            Ok(None) => {
                return UpdateUserApiResult::NotFound(Json("VPN клиент не найден".to_string()));
            }
            Err(e) => return UpdateUserApiResult::Error(Json(e.to_string())),
        };

        let existing_snapshot = user_model.clone();
        let mut editable_user = user_model.into_active_model();
        let mut something_changed = false;

        if let Some(new_uid) = req.0.uid {
            editable_user.uid = Set(Some(new_uid));
            something_changed = true;
        }
        if let Some(activation_flag) = req.0.is_active {
            editable_user.is_active = Set(activation_flag);
            something_changed = true;
        }
        if let Some(static_ip) = req.0.static_ip {
            let trimmed = static_ip.trim();
            if trimmed.is_empty() {
                editable_user.static_ip = Set(None);
            } else {
                editable_user.static_ip = Set(Some(trimmed.to_string()));
            }
            something_changed = true;
        }

        if req.0.clear_group.unwrap_or(false) {
            editable_user.group_id = Set(None);
            something_changed = true;
        } else if let Some(group_id) = req.0.group_id {
            editable_user.group_id = Set(Some(group_id));
            something_changed = true;
        }

        if req.0.clear_email.unwrap_or(false)
            || matches!(&req.0.email, Some(e) if e.trim().is_empty())
        {
            editable_user.email = Set(None);
            something_changed = true;
        } else if let Some(ref raw_email) = req.0.email {
            let norm = match validate_and_normalize_email(raw_email) {
                Ok(e) => e,
                Err(msg) => return UpdateUserApiResult::BadRequest(Json(msg)),
            };
            match users::Entity::find()
                .filter(users::Column::Email.eq(&norm))
                .filter(users::Column::Id.ne(id.0))
                .one(&self.db)
                .await
            {
                Ok(Some(_)) => {
                    return UpdateUserApiResult::BadRequest(Json(
                        "Этот Email уже используется другим пользователем".to_string(),
                    ));
                }
                Ok(None) => {
                    editable_user.email = Set(Some(norm));
                    something_changed = true;
                }
                Err(e) => return UpdateUserApiResult::Error(Json(e.to_string())),
            }
        }

        if req.0.clear_password.unwrap_or(false) {
            editable_user.password_hash = Set(None);
            something_changed = true;
        } else if let Some(ref raw_pwd) = req.0.password {
            if !raw_pwd.is_empty() {
                let hashed = match validate_and_hash_password(raw_pwd) {
                    Ok(h) => h,
                    Err(msg) => return UpdateUserApiResult::BadRequest(Json(msg)),
                };
                editable_user.password_hash = Set(Some(hashed));
                something_changed = true;
            }
        }

        if something_changed {
            editable_user.updated_at = Set(Utc::now().naive_utc());

            match editable_user.update(&self.db).await {
                Ok(updated_data) => {
                    return UpdateUserApiResult::Ok(Json(user_model_to_dto(
                        updated_data,
                        rate_model,
                    )));
                }
                Err(e) => {
                    error!("[DB CRASH] Editing user payload: {}", e);
                    return UpdateUserApiResult::Error(Json("DB Update failed".to_string()));
                }
            }
        }

        UpdateUserApiResult::Ok(Json(user_model_to_dto(existing_snapshot, rate_model)))
    }

    /// Обнулить конфиг: (Удаление старых ключей) по ID клиента
    #[oai(path = "/regenerate/:id", method = "post")]
    async fn regenerate_keys(
        &self,
        auth: AdminToken,
        id: poem_openapi::param::Path<Uuid>,
    ) -> RegenerateUserApiResult {
        if let Err(err) = validate_admin_session(&self.db, &auth.0.token).await {
            return RegenerateUserApiResult::Unauthorized(Json(err));
        }

        let user_model = match users::Entity::find_by_id(id.0).one(&self.db).await {
            Ok(Some(u)) => u,
            Ok(None) => {
                return RegenerateUserApiResult::NotFound(Json(
                    "Клиент с таким ID не обнаружен.".to_string(),
                ));
            }
            Err(e) => {
                log::error!("[REGEN FAIL] {}", e);
                return RegenerateUserApiResult::Error(Json("Ошибка поиска".to_string()));
            }
        };

        let new_crypto_core = crate::keygen::generate_identity();
        let encryptor = DbEncryptor::new();

        let encrypted_private_key = match encryptor.encrypt(&new_crypto_core.private_key) {
            Ok(k) => k,
            Err(_) => return RegenerateUserApiResult::Error(Json("Encryption error".to_string())),
        };
        let encrypted_public_key = match encryptor.encrypt(&new_crypto_core.public_key) {
            Ok(k) => k,
            Err(_) => return RegenerateUserApiResult::Error(Json("Encryption error".to_string())),
        };

        let mut updated_usr = user_model.into_active_model();
        updated_usr.fingerprint = Set(new_crypto_core.fingerprint.clone());
        updated_usr.private_key = Set(Some(encrypted_private_key));
        updated_usr.public_key = Set(Some(encrypted_public_key));
        updated_usr.updated_at = Set(Utc::now().naive_utc());

        let final_model = match updated_usr.update(&self.db).await {
            Ok(saved) => saved,
            Err(e) => {
                error!("[REGEN DB ERROR]: {}", e);
                return RegenerateUserApiResult::Error(Json(
                    "Ошибка базы данных, operation aborted.".to_string(),
                ));
            }
        };

        RegenerateUserApiResult::Ok(Json(RegenerateUserResponse {
            id: final_model.id,
            uid: final_model.uid,
            fingerprint: new_crypto_core.fingerprint,
            private_key: new_crypto_core.private_key,
            public_key: new_crypto_core.public_key,
        }))
    }

    /// Настройки индивидуального тарифа: обновление сессий, даты окончания, лимита трафика и скорости
    #[oai(path = "/rate/:id", method = "patch")]
    async fn update_rate(
        &self,
        auth: AdminToken,
        id: poem_openapi::param::Path<Uuid>,
        req: Json<UpdateRateRequest>,
    ) -> UpdateRateApiResult {
        if let Err(err) = validate_admin_session(&self.db, &auth.0.token).await {
            return UpdateRateApiResult::Unauthorized(Json(err));
        }

        let rate_model = match crate::entities::rates::Entity::find_by_id(id.0)
            .one(&self.db)
            .await
        {
            Ok(Some(r)) => r,
            Ok(None) => {
                return UpdateRateApiResult::NotFound(Json("Тариф не найден в базе!".to_string()));
            }
            Err(e) => {
                error!("[DB CRASH] Searching rate by ID: {}", e);
                return UpdateRateApiResult::Error(Json("Ошибка поиска тарифа".to_string()));
            }
        };

        let snapshot = rate_model.clone();
        let mut editable_rate = rate_model.into_active_model();
        let mut something_changed = false;

        if let Some(new_sessions) = req.0.sessions {
            editable_rate.sessions = Set(new_sessions);
            something_changed = true;
        }

        if let Some(new_date_str) = &req.0.date_end {
            let date_parsed =
                match chrono::NaiveDateTime::parse_from_str(new_date_str, "%Y-%m-%d-%H:%M") {
                    Ok(d) => d,
                    Err(_) => {
                        return UpdateRateApiResult::BadRequest(Json(
                            "Неверный формат даты. Ожидается YYYY-MM-DD-HH:MM".to_string(),
                        ));
                    }
                };
            editable_rate.date_end = Set(date_parsed);
            something_changed = true;
        }

        if let Some(new_traffic_limit) = req.0.traffic_limit {
            editable_rate.traffic_limit = Set(new_traffic_limit);
            something_changed = true;
        }

        if let Some(new_speed_limit) = req.0.speed_limit {
            editable_rate.speed_limit = Set(new_speed_limit);
            something_changed = true;
        }

        if something_changed {
            editable_rate.updated_at = Set(Utc::now().naive_utc());

            match editable_rate.update(&self.db).await {
                Ok(updated_data) => {
                    return UpdateRateApiResult::Ok(Json(rate_model_to_dto(updated_data)));
                }
                Err(e) => {
                    error!("[DB CRASH] Editing rate payload: {}", e);
                    return UpdateRateApiResult::Error(Json(
                        "Ошибка обновления тарифа в БД!".to_string(),
                    ));
                }
            }
        }

        UpdateRateApiResult::Ok(Json(rate_model_to_dto(snapshot)))
    }

    /// Создание индивидуального тарифа (rate) для пользователя
    #[oai(path = "/addrate", method = "post")]
    async fn add_rate(
        &self,
        auth: AdminToken,
        user_id: Query<Uuid>,
        req: Json<AddRateRequest>,
    ) -> AddRateApiResult {
        if let Err(err) = validate_admin_session(&self.db, &auth.0.token).await {
            return AddRateApiResult::Unauthorized(Json(err));
        }

        match users::Entity::find_by_id(user_id.0).one(&self.db).await {
            Ok(Some(_)) => {}
            Ok(None) => {
                return AddRateApiResult::BadRequest(Json("Пользователь не найден".to_string()));
            }
            Err(e) => {
                error!("[DB ERROR] Get User By ID: {}", e);
                return AddRateApiResult::Error(Json("Ошибка поиска пользователя".to_string()));
            }
        }

        let rate_id = Uuid::new_v4();

        let date_parsed: NaiveDateTime = if let Some(new_date_str) = &req.0.date_end {
            let date_parsed =
                match chrono::NaiveDateTime::parse_from_str(new_date_str, "%Y-%m-%d-%H:%M") {
                    Ok(d) => d,
                    Err(_) => {
                        return AddRateApiResult::BadRequest(Json(
                            "Неверный формат даты. Ожидается YYYY-MM-DD-HH:MM".to_string(),
                        ));
                    }
                };
            date_parsed
        } else {
            return AddRateApiResult::BadRequest(Json("Нет даты".to_string()));
        };

        let new_sessions = req.0.sessions.unwrap_or(0);
        let new_traffic_limit = req.0.traffic_limit.unwrap_or(0);
        let new_speed_limit = req.0.speed_limit.unwrap_or(0);
        let now = Utc::now().naive_utc();

        if let Ok(Some(existing_rate)) = crate::entities::rates::Entity::find()
            .filter(crate::entities::rates::Column::UserId.eq(user_id.0))
            .one(&self.db)
            .await
        {
            let mut editable = existing_rate.into_active_model();
            editable.sessions = Set(new_sessions);
            editable.date_end = Set(date_parsed);
            editable.traffic_limit = Set(new_traffic_limit);
            editable.speed_limit = Set(new_speed_limit);
            editable.updated_at = Set(now);

            return match editable.update(&self.db).await {
                Ok(updated) => AddRateApiResult::Ok(Json(rate_model_to_dto(updated))),
                Err(e) => {
                    error!("[DB ERROR] Update existing rate failed: {}", e);
                    AddRateApiResult::Error(Json("Ошибка обновления тарифа в БД!".to_string()))
                }
            };
        }

        let new_rate = crate::entities::rates::ActiveModel {
            id: Set(rate_id),
            user_id: Set(user_id.0),
            sessions: Set(new_sessions),
            date_end: Set(date_parsed),
            traffic_limit: Set(new_traffic_limit),
            speed_limit: Set(new_speed_limit),
            created_at: Set(now),
            updated_at: Set(now),
        };

        match new_rate.insert(&self.db).await {
            Ok(added_data) => AddRateApiResult::Ok(Json(rate_model_to_dto(added_data))),
            Err(e) => {
                error!("[DB ERROR] Add rate failed: {}", e);
                AddRateApiResult::Error(Json("Ошибка добавления тарифа в БД!".to_string()))
            }
        }
    }

    /// Удаление индивидуального тарифа (сброс на ограничения группы пользователя)
    #[oai(path = "/rate/:id", method = "delete")]
    async fn delete_rate(
        &self,
        auth: AdminToken,
        id: poem_openapi::param::Path<Uuid>,
    ) -> DeleteRateApiResult {
        if let Err(err) = validate_admin_session(&self.db, &auth.0.token).await {
            return DeleteRateApiResult::Unauthorized(Json(err));
        }

        match crate::entities::rates::Entity::delete_by_id(id.0)
            .exec(&self.db)
            .await
        {
            Ok(res) if res.rows_affected == 0 => {
                DeleteRateApiResult::NotFound(Json("Тариф не найден в базе!".to_string()))
            }
            Ok(_) => DeleteRateApiResult::Ok(Json(true)),
            Err(e) => {
                error!("[DB CRASH] Deleting rate payload: {}", e);
                DeleteRateApiResult::Error(Json("Ошибка удаления тарифа из БД!".to_string()))
            }
        }
    }

    /// ПУБЛИЧНЫЙ ЭНДПОИНТ: Скачать готовый client.toml
    #[oai(path = "/config/:id", method = "get")]
    async fn download_config(
        &self,
        id: poem_openapi::param::Path<Uuid>,
        #[oai(name = "Host")] host: poem_openapi::param::Header<Option<String>>,
        #[oai(name = "X-Forwarded-Proto")] forwarded_proto: poem_openapi::param::Header<Option<String>>,
        #[oai(name = "X-Forwarded-Host")] forwarded_host: poem_openapi::param::Header<Option<String>>,
    ) -> DownloadConfigResponse {
        let (user_opt, assigned_servers) = match users::Entity::find_by_id(id.0)
            .find_with_related(servers::Entity)
            .all(&self.db)
            .await
        {
            Ok(mut list) => {
                if list.is_empty() {
                    warn!("[CONFIG] Client download failed: ID {} not found", id.0);
                    return DownloadConfigResponse::NotFound(Json("Client not found".to_string()));
                }
                list.remove(0)
            }
            Err(e) => {
                error!(
                    "[DB ERROR] Failed to fetch user and assigned servers: {}",
                    e
                );
                return DownloadConfigResponse::Error(Json("Database error".to_string()));
            }
        };

        if !user_opt.is_active {
            warn!(
                "[CONFIG] Blocked download attempt for inactive/banned client: {}",
                id.0
            );
            return DownloadConfigResponse::NotFound(Json(
                "Client is inactive or banned".to_string(),
            ));
        }

        let compiled_routes = match compiled_routes_for_user(&self.db, user_opt.id).await {
            Ok(routes) => routes,
            Err(e) => {
                error!(
                    "[CONFIG] Failed to compile route map for user {}: {}",
                    id.0, e
                );
                return DownloadConfigResponse::Error(Json(
                    "Failed to compile route map".to_string(),
                ));
            }
        };

        let encryptor = DbEncryptor::new();

        let decrypted_private_key = match user_opt.private_key {
            Some(ref enc_pk) => match encryptor.decrypt(enc_pk) {
                Ok(pk) => pk,
                Err(e) => {
                    error!(
                        "[DECRYPTION ERROR] Failed to decrypt user private key for {}: {}",
                        id.0, e
                    );
                    return DownloadConfigResponse::Error(Json(
                        "Failed to decrypt user credentials".to_string(),
                    ));
                }
            },
            None => {
                error!(
                    "[CONFIG ERROR] Private key is missing in database for user {}",
                    id.0
                );
                return DownloadConfigResponse::Error(Json(
                    "Private key is missing in DB".to_string(),
                ));
            }
        };

        // Логика формирования конфигурации:
        // 1. Пользователь состоит в "группе"?
        // 2. К ней привязаны "группы серверов"?
        // Если оба условия выполнены: генерируем конфиг из этих серверов + только те схемы, которые были выбраны в настройках группы серверов.
        // Если хотя бы одно условие не удовлетворено: фаллбак на "старый" (текущий) вариант.

        let mut group_based_servers_toml: Option<String> = None;
        let mut group_fallback_pub_key: Option<String> = None;

        if let Some(user_group_id) = user_opt.group_id {
            let linked_pool_ids: Vec<Uuid> = group_node_pools::Entity::find()
                .filter(group_node_pools::Column::GroupId.eq(user_group_id))
                .all(&self.db)
                .await
                .unwrap_or_default()
                .into_iter()
                .map(|gp| gp.pool_id)
                .collect();

            if !linked_pool_ids.is_empty() {
                let active_pools = node_pools::Entity::find()
                    .filter(node_pools::Column::Id.is_in(linked_pool_ids))
                    .filter(node_pools::Column::IsActive.eq(true))
                    .all(&self.db)
                    .await
                    .unwrap_or_default();

                if !active_pools.is_empty() {
                    let pool_map: std::collections::HashMap<Uuid, node_pools::Model> =
                        active_pools.iter().map(|p| (p.id, p.clone())).collect();
                    let active_pool_ids: Vec<Uuid> = active_pools.iter().map(|p| p.id).collect();
                    let mut members = node_pool_members::Entity::find()
                        .filter(node_pool_members::Column::PoolId.is_in(active_pool_ids))
                        .all(&self.db)
                        .await
                        .unwrap_or_default();

                    if !members.is_empty() {
                        members.sort_by(|a, b| b.weight.cmp(&a.weight));

                        let imap_member_box_ids: Vec<Uuid> = members
                            .iter()
                            .filter(|m| m.protocol == ProtocolType::Imap)
                            .filter_map(|m| m.port_or_url.as_deref())
                            .flat_map(|s| s.split(','))
                            .filter_map(|s| Uuid::parse_str(s.trim()).ok())
                            .collect();

                        let imap_mailbox_map: std::collections::HashMap<Uuid, crate::entities::imap_mailboxes::Model> =
                            if !imap_member_box_ids.is_empty() {
                                crate::entities::imap_mailboxes::Entity::find()
                                    .filter(crate::entities::imap_mailboxes::Column::Id.is_in(imap_member_box_ids))
                                    .filter(crate::entities::imap_mailboxes::Column::IsActive.eq(true))
                                    .all(&self.db)
                                    .await
                                    .unwrap_or_default()
                                    .into_iter()
                                    .map(|m| (m.id, m))
                                    .collect()
                            } else {
                                std::collections::HashMap::new()
                            };

                        let member_server_ids: Vec<Uuid> =
                            members.iter().map(|m| m.server_id).collect();
                        let pool_servers = servers::Entity::find()
                            .filter(servers::Column::Id.is_in(member_server_ids))
                            .filter(servers::Column::IsActive.eq(true))
                            .all(&self.db)
                            .await
                            .unwrap_or_default();

                        let server_map: std::collections::HashMap<Uuid, servers::Model> =
                            pool_servers.into_iter().map(|s| (s.id, s)).collect();

                        let mut toml_str = String::new();
                        let mut fallback_key = String::new();
                        let mut emitted: std::collections::HashSet<(Uuid, Uuid, ProtocolType, String)> =
                            std::collections::HashSet::new();

                        for member in members {
                            let Some(server) = server_map.get(&member.server_id) else {
                                continue;
                            };
                            if server.address.trim().is_empty() {
                                continue;
                            }

                            let custom_endpoint = member
                                .port_or_url
                                .as_deref()
                                .map(str::trim)
                                .filter(|s| !s.is_empty());

                            let (proto_str, port_or_url) = match member.protocol {
                                ProtocolType::Quic => {
                                    let port = custom_endpoint
                                        .map(|s| s.to_string())
                                        .or_else(|| {
                                            server
                                                .quic_port
                                                .filter(|&p| p > 0)
                                                .map(|p| p.to_string())
                                        });
                                    ("quic", port)
                                }
                                ProtocolType::Ssh => {
                                    let port = custom_endpoint
                                        .map(|s| s.to_string())
                                        .or_else(|| {
                                            server
                                                .ssh_port
                                                .filter(|&p| p > 0)
                                                .map(|p| p.to_string())
                                        });
                                    ("ssh", port)
                                }
                                ProtocolType::Vnc => {
                                    let port = custom_endpoint
                                        .map(|s| s.to_string())
                                        .or_else(|| {
                                            server
                                                .vnc_port
                                                .filter(|&p| p > 0)
                                                .map(|p| p.to_string())
                                        });
                                    ("vnc", port)
                                }
                                ProtocolType::Ws => {
                                    let url = custom_endpoint.map(|s| s.to_string()).or_else(|| {
                                        server
                                            .websocket_url
                                            .clone()
                                            .filter(|u| !u.trim().is_empty())
                                    });
                                    let proto = match url.as_deref() {
                                        Some(u) if u.starts_with("ws://") => "ws",
                                        _ => "wss",
                                    };
                                    (proto, url)
                                }
                                ProtocolType::Ahttp => {
                                    let url = custom_endpoint.map(|s| s.to_string()).or_else(|| {
                                        server.ahttp_url.clone().filter(|u| !u.trim().is_empty())
                                    });
                                    let proto = match url.as_deref() {
                                        Some(u) if u.starts_with("http://") => "http",
                                        _ => "https",
                                    };
                                    (proto, url)
                                }
                                ProtocolType::Wrtc => {
                                    let url = custom_endpoint.map(|s| s.to_string()).or_else(|| {
                                        server.wrtc_url.clone().filter(|u| !u.trim().is_empty())
                                    });
                                    ("wrtc", url)
                                }
                                ProtocolType::Imap => {
                                    let dsn = if let Some(custom) = custom_endpoint {
                                        if custom.starts_with("imap://") {
                                            Some(custom.to_string())
                                        } else {
                                            let ids: Vec<Uuid> = custom
                                                .split(',')
                                                .filter_map(|s| Uuid::parse_str(s.trim()).ok())
                                                .collect();
                                            let boxes: Vec<&crate::entities::imap_mailboxes::Model> = ids
                                                .iter()
                                                .filter_map(|id| imap_mailbox_map.get(id))
                                                .collect();
                                            if let Some(first_box) = boxes.first() {
                                                let mut acc_params = Vec::new();
                                                for mb in &boxes {
                                                    if let Ok(decrypted_pwd) = encryptor.decrypt(&mb.client_password_encrypted) {
                                                        acc_params.push(format!(
                                                            "acc={}:{}",
                                                            url_encode(&mb.email),
                                                            url_encode(&decrypted_pwd)
                                                        ));
                                                    }
                                                }
                                                if !acc_params.is_empty() {
                                                    if let Some(cfg_json) = &member.imap_config {
                                                        if let Ok(cfg) = serde_json::from_value::<crate::api::dto::ImapPoolConfigDto>(cfg_json.clone()) {
                                                            acc_params.extend(cfg.to_query_params());
                                                        }
                                                    }
                                                    Some(format!(
                                                        "imap://{}:{}?{}",
                                                        first_box.host,
                                                        first_box.port,
                                                        acc_params.join("&")
                                                    ))
                                                } else {
                                                    None
                                                }
                                            } else {
                                                None
                                            }
                                        }
                                    } else {
                                        None
                                    };
                                    ("imap", dsn)
                                },
                                _ => ("", None)
                            };

                            let Some(port_or_url) = port_or_url else {
                                continue;
                            };

                            let dsn = if port_or_url.contains("://") {
                                port_or_url
                            } else {
                                format!("{}://{}:{}", proto_str, server.address, port_or_url)
                            };

                            let pool_name = pool_map
                                .get(&member.pool_id)
                                .map(|p| p.name.as_str())
                                .unwrap_or("Default Pool");
                            let pool_id = member.pool_id;
                            let weight = member.weight.max(1);

                            if emitted.insert((member.pool_id, server.id, member.protocol, dsn.clone())) {
                                if fallback_key.is_empty() {
                                    fallback_key = server.public_key.clone();
                                }

                                let ssh_user = server
                                    .ssh_user
                                    .as_deref()
                                    .map(|u| format!("ssh_user = \"{}\"\n", u))
                                    .unwrap_or_default();

                                let wrtc_mode_line = if member.protocol == ProtocolType::Wrtc {
                                    let mode = member
                                        .wrtc_mode
                                        .as_deref()
                                        .or_else(|| server.wrtc_mode.as_deref())
                                        .unwrap_or("media_video");
                                    format!("wrtc_mode = \"{}\"\n", mode)
                                } else {
                                    String::new()
                                };

                                let display_name = format!(
                                    "{} [{}]",
                                    server.name.trim(),
                                    member.protocol.as_str().to_uppercase()
                                );

                                toml_str.push_str(&format!(
                                    "[[servers]]\nname = \"{}\"\ndsn = \"{}\"\n{}{}timeout_secs = 8\nserver_pub_key = \"{}\"\ngroup_name = \"{}\"\ngroup_id = \"{}\"\nweight = {}\n\n",
                                    display_name, dsn, ssh_user, wrtc_mode_line, server.public_key, pool_name, pool_id, weight
                                ));
                            }
                        }

                        if !toml_str.is_empty() {
                            group_based_servers_toml = Some(toml_str);
                            group_fallback_pub_key = Some(fallback_key);
                        }
                    }
                }
            }
        }

        let (servers_toml, fallback_pub_key) = if let (Some(toml), Some(fb_key)) =
            (group_based_servers_toml, group_fallback_pub_key)
        {
            info!(
                "[CONFIG] Generated configuration from server group(s) for user {} (group ID: {:?})",
                user_opt.id, user_opt.group_id
            );
            let mut header = String::new();
            header.push_str(
                "\n# =========================================================================\n",
            );
            header.push_str("# ANET Client: Group-based Entry Point Nodes\n");
            header.push_str(
                "# =========================================================================\n",
            );
            header.push_str(&toml);
            (header, fb_key)
        } else {
            // Фаллбак на "старый" (текущий) вариант:
            info!(
                "[CONFIG] Falling back to default/direct assigned servers for user {}",
                user_opt.id
            );

            let fallback_assigned_servers =
                match resolve_client_servers(&self.db, user_opt.id, assigned_servers).await {
                    Ok(servers) => servers,
                    Err(e) => {
                        error!(
                            "[CONFIG] Failed to resolve node pools for user {}: {}",
                            id.0, e
                        );
                        return DownloadConfigResponse::Error(Json(
                            "Failed to resolve node pools".to_string(),
                        ));
                    }
                };

            if fallback_assigned_servers.is_empty() {
                warn!(
                    "[CONFIG] Download cancelled: No servers assigned to user {}",
                    id.0
                );
                return DownloadConfigResponse::Error(Json(
                    "No available servers for this user".to_string(),
                ));
            }

            let mut servers_toml = String::new();
            servers_toml.push_str(
                "\n# =========================================================================\n",
            );
            servers_toml.push_str("# ANET Client: Load-balanced Entry Point + Failover Nodes\n");
            servers_toml.push_str(
                "# =========================================================================\n",
            );

            let mut fallback_pub_key = String::new();

            for server in fallback_assigned_servers {
                if !server.is_active {
                    continue;
                }

                if fallback_pub_key.is_empty() {
                    fallback_pub_key = server.public_key.clone();
                }

                if server.address.trim().is_empty() {
                    continue;
                }

                let ssh_user = server
                    .ssh_user
                    .as_deref()
                    .map(|user| format!("ssh_user = \"{}\"\n", user))
                    .unwrap_or_default();

                let mut write_server_block = |protocol: &str, port_or_url: &str, extra_lines: &str| {
                    let dsn = if port_or_url.contains("://") {
                        port_or_url.to_string()
                    } else {
                        format!("{}://{}:{}", protocol, server.address, port_or_url)
                    };

                    let display_name =
                        format!("{} [{}]", server.name.trim(), protocol.to_uppercase());

                    servers_toml.push_str(&format!(
                        "[[servers]]\nname = \"{}\"\ndsn = \"{}\"\n{}{}timeout_secs = 8\nserver_pub_key = \"{}\"\n\n",
                        display_name, dsn, ssh_user, extra_lines, server.public_key
                    ));
                };

                if let Some(ref ahttp) = server.ahttp_url {
                    if !ahttp.trim().is_empty() {
                        let proto = if ahttp.starts_with("http://") {
                            "http"
                        } else {
                            "https"
                        };
                        write_server_block(proto, ahttp, "");
                    }
                }

                if let Some(ref wrtc) = server.wrtc_url {
                    if !wrtc.trim().is_empty() {
                        let mode = server.wrtc_mode.as_deref().unwrap_or("media_video");
                        let wrtc_extra = format!("wrtc_mode = \"{}\"\n", mode);
                        write_server_block("wrtc", wrtc, &wrtc_extra);
                    }
                }

                if let Some(quic) = server.quic_port {
                    if quic > 0 {
                        write_server_block("quic", &quic.to_string(), "");
                    }
                }

                if let Some(ref ws) = server.websocket_url {
                    if !ws.trim().is_empty() {
                        let proto = if ws.starts_with("ws://") { "ws" } else { "wss" };
                        write_server_block(proto, ws, "");
                    }
                }

                if let Some(ssh) = server.ssh_port {
                    if ssh > 0 {
                        write_server_block("ssh", &ssh.to_string(), "");
                    }
                }

                if let Some(vnc) = server.vnc_port {
                    if vnc > 0 {
                        write_server_block("vnc", &vnc.to_string(), "");
                    }
                }
            }

            (servers_toml, fallback_pub_key)
        };

        let template_content = match tokio::fs::read_to_string(&self.client_template_path).await {
            Ok(content) => content,
            Err(e) => {
                error!(
                    "[CONFIG TEMPLATE ERROR] Failed to read {}: {}",
                    self.client_template_path, e
                );
                return DownloadConfigResponse::Error(Json(
                    "Base configuration template is missing on server".to_string(),
                ));
            }
        };

        let effective_host = forwarded_host
            .0
            .filter(|h| !h.trim().is_empty())
            .or_else(|| host.0.filter(|h| !h.trim().is_empty()));
        let scheme = forwarded_proto
            .0
            .filter(|p| !p.trim().is_empty())
            .unwrap_or_else(|| "http".to_string());

        match build_client_toml_for_user(
            &self.db,
            &self.client_template_path,
            id.0,
            effective_host.as_deref(),
            &scheme,
        )
        .await
        {
            Ok((final_output, client_name)) => {
                let filename_header = format!("attachment; filename=\"{}.toml\"", client_name);
                info!(
                    "[CONFIG] Successfully generated and served client.toml for user: {}",
                    client_name
                );
                DownloadConfigResponse::Ok(PlainText(final_output), filename_header)
            }
            Err((status, msg)) => {
                if status == poem::http::StatusCode::NOT_FOUND {
                    DownloadConfigResponse::NotFound(Json(msg))
                } else {
                    DownloadConfigResponse::Error(Json(msg))
                }
            }
        }
    }

    /// ПУБЛИЧНЫЙ ЭНДПОИНТ: QR-код для настройки мобильного
    #[oai(path = "/config/qr/:id", method = "get")]
    async fn download_config_qr(
        &self,
        id: poem_openapi::param::Path<Uuid>,
        #[oai(name = "Host")] host: poem_openapi::param::Header<Option<String>>,
    ) -> QrPageResponse {
        let user_opt = match users::Entity::find_by_id(id.0).one(&self.db).await {
            Ok(Some(u)) => u,
            Ok(None) => {
                warn!("[QR] Download failed: ID {} not found", id.0);
                return QrPageResponse::NotFound(Json("Client not found".to_string()));
            }
            Err(e) => {
                error!("[DB ERROR] Failed to fetch user for QR config: {}", e);
                return QrPageResponse::Error(Json("Database error".to_string()));
            }
        };

        if !user_opt.is_active {
            warn!(
                "[QR] Blocked download attempt for inactive/banned client: {}",
                id.0
            );
            return QrPageResponse::NotFound(Json("Client is inactive or banned".to_string()));
        }

        let host_str = host.0.unwrap_or_else(|| "127.0.0.1:3000".to_string());
        let config_url = format!("http://{}/api/v1/config/{}", host_str, id.0);

        let html_page = crate::api::api::get_qr_html_page(
            &config_url,
            user_opt
                .uid
                .unwrap_or_else(|| "client".to_string())
                .as_str(),
        );

        info!(
            "[QR] Successfully served QR setup page for user ID: {}",
            id.0
        );

        QrPageResponse::Ok(PlainText(html_page))
    }
}




