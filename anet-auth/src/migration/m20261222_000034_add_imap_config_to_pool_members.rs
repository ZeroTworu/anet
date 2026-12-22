//! Миграция: добавление nullable JSONB-колонки `imap_config` в `node_pool_members`.

use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .get_connection()
            .execute_unprepared(
                "ALTER TABLE node_pool_members ADD COLUMN IF NOT EXISTS imap_config JSONB;",
            )
            .await?;
        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .get_connection()
            .execute_unprepared(
                "ALTER TABLE node_pool_members DROP COLUMN IF EXISTS imap_config;",
            )
            .await?;
        Ok(())
    }
}
