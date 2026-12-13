use chrono::NaiveDateTime;
use diesel::prelude::*;

use crate::{
    api::EmptyResult,
    db::{DbConn, schema::dadi_item_usage},
    error::MapResult,
};

use super::CipherId;

/// When, by whom and how a cipher's secret was last used (dadi's `/v1` `lastUsed`). One row per
/// cipher, last writer wins. Deliberately not a cipher column and never touches a revision date.
#[derive(Queryable)]
pub struct ItemUsage {
    pub cipher_uuid: CipherId,
    pub used_at: NaiveDateTime,
    pub used_by: Option<String>,
    pub used_how: String,
}

impl ItemUsage {
    /// Insert or replace the cipher's usage row.
    pub async fn record(
        cipher_uuid: &CipherId,
        used_at: NaiveDateTime,
        used_by: Option<&str>,
        used_how: &str,
        conn: &DbConn,
    ) -> EmptyResult {
        db_run! { conn:
            mysql {
                diesel::insert_into(dadi_item_usage::table)
                    .values((
                        dadi_item_usage::cipher_uuid.eq(cipher_uuid),
                        dadi_item_usage::used_at.eq(used_at),
                        dadi_item_usage::used_by.eq(used_by),
                        dadi_item_usage::used_how.eq(used_how),
                    ))
                    .on_conflict(diesel::dsl::DuplicatedKeys)
                    .do_update()
                    .set((
                        dadi_item_usage::used_at.eq(used_at),
                        dadi_item_usage::used_by.eq(used_by),
                        dadi_item_usage::used_how.eq(used_how),
                    ))
                    .execute(conn)
                    .map_res("Error saving item usage")
            }
            postgresql, sqlite {
                diesel::insert_into(dadi_item_usage::table)
                    .values((
                        dadi_item_usage::cipher_uuid.eq(cipher_uuid),
                        dadi_item_usage::used_at.eq(used_at),
                        dadi_item_usage::used_by.eq(used_by),
                        dadi_item_usage::used_how.eq(used_how),
                    ))
                    .on_conflict(dadi_item_usage::cipher_uuid)
                    .do_update()
                    .set((
                        dadi_item_usage::used_at.eq(used_at),
                        dadi_item_usage::used_by.eq(used_by),
                        dadi_item_usage::used_how.eq(used_how),
                    ))
                    .execute(conn)
                    .map_res("Error saving item usage")
            }
        }
    }

    /// Every usage row, for listing items in one query.
    pub async fn find_all(conn: &DbConn) -> Result<Vec<ItemUsage>, crate::Error> {
        conn.run(move |conn| dadi_item_usage::table.load::<ItemUsage>(conn).map_res("Error loading item usage")).await
    }

    pub async fn find_by_cipher(cipher_uuid: &CipherId, conn: &DbConn) -> Result<Option<ItemUsage>, crate::Error> {
        conn.run(move |conn| {
            dadi_item_usage::table
                .find(cipher_uuid)
                .first::<ItemUsage>(conn)
                .optional()
                .map_res("Error loading item usage")
        })
        .await
    }

    pub async fn delete_by_cipher(cipher_uuid: &CipherId, conn: &DbConn) -> EmptyResult {
        conn.run(move |conn| {
            diesel::delete(dadi_item_usage::table.filter(dadi_item_usage::cipher_uuid.eq(cipher_uuid)))
                .execute(conn)
                .map_res("Error deleting item usage")
        })
        .await
    }
}
