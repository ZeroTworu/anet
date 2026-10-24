pub mod api;
pub mod auth;
pub mod compiled_rules;
pub mod custom_overrides;
pub mod doh_resolvers;
pub mod dto;
pub mod groups;
pub mod pools;
pub mod route_maps;
pub mod rule_providers;
pub mod servers;
pub mod statistics;
pub mod users;
pub mod admin_billing;
pub mod freekassa;
pub mod imap_mailboxes;
pub mod user_auth;
pub mod user_cabinet;

use poem_openapi::OpenApi;
use sea_orm::DatabaseConnection;

/// Собирает все доменные контроллеры API в единый кортеж для Poem OpenAPI
pub fn get_api(
    db: DatabaseConnection,
    client_template_path: String,
) -> impl OpenApi {
    (
        auth::AuthApi { db: db.clone() },
        users::UsersApi {
            db: db.clone(),
            client_template_path: client_template_path.clone(),
        },
        servers::ServersApi { db: db.clone() },
        pools::PoolsApi { db: db.clone() },
        route_maps::RouteMapsApi { db: db.clone() },
        groups::GroupsApi { db: db.clone() },
        statistics::StatisticsApi { db: db.clone() },
        compiled_rules::CompiledRulesApi { db: db.clone() },
        rule_providers::RuleProvidersApi { db: db.clone() },
        custom_overrides::CustomOverridesApi { db: db.clone() },
        imap_mailboxes::ImapMailboxesApi { db: db.clone() },
        user_auth::UserAuthApi { db: db.clone() },
        user_cabinet::UserCabinetApi::new(db.clone(), client_template_path),
        admin_billing::AdminBillingApi::new(db.clone()),
        doh_resolvers::DohResolversApi { db },
    )
}

#[cfg(test)]
mod tests;
