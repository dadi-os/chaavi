//! Last use of each vault item: recorded server-side whenever a secret is consumed, served as
//! `lastUsed` on items, and announced on `/v1/events`. Usage lives in its own table, so a use
//! never touches a cipher, the account's revision date or a Bitwarden sync push.

use std::{collections::HashMap, convert::Infallible, sync::LazyLock};

use chrono::{NaiveDateTime, SecondsFormat, Utc};
use rocket::{
    Request,
    request::{FromRequest, Outcome},
    tokio::sync::broadcast,
};
use serde_json::{Value, json};

use super::{error::ApiResult, schemas};
use crate::db::{
    DbConn,
    models::{CipherId, ItemUsage},
};

/// A use just recorded, as `/v1/events` announces it.
#[derive(Clone, Debug)]
pub struct UsedEvent {
    pub id: String,
    pub at: String,
}

static USED: LazyLock<broadcast::Sender<UsedEvent>> = LazyLock::new(|| broadcast::channel(256).0);

/// A receiver for every use recorded from now on.
pub fn subscribe() -> broadcast::Receiver<UsedEvent> {
    USED.subscribe()
}

fn iso(at: NaiveDateTime) -> String {
    at.and_utc().to_rfc3339_opts(SecondsFormat::Millis, true)
}

/// The item contract's `lastUsed`: `{ at, by, how }`.
fn last_used_json(at: NaiveDateTime, by: Option<&str>, how: &str) -> Value {
    json!({ "at": iso(at), "by": by, "how": how })
}

/// Who is calling: the optional `X-Dadi-Actor` header, validated when a use is recorded.
pub struct Caller {
    actor: ApiResult<Option<String>>,
}

#[rocket::async_trait]
impl<'r> FromRequest<'r> for Caller {
    type Error = Infallible;

    async fn from_request(request: &'r Request<'_>) -> Outcome<Self, Self::Error> {
        let actor = schemas::actor(request.headers().get_one("X-Dadi-Actor"));
        Outcome::Success(Caller {
            actor,
        })
    }
}

impl Caller {
    /// Record that the secret of `cipher` was used (`how` is one of `schemas::USED_HOW`) and
    /// announce it. Fails with 422 for a malformed actor header and with `vault_unreachable`
    /// when the row cannot be written. Returns the item's new `lastUsed`.
    pub async fn record(&self, cipher: &CipherId, how: &str, conn: &DbConn) -> ApiResult<Value> {
        debug_assert!(schemas::USED_HOW.contains(&how));
        let by = match &self.actor {
            Ok(by) => by.as_deref(),
            Err(e) => return Err(e.clone()),
        };
        let at = Utc::now().naive_utc();
        ItemUsage::record(cipher, at, by, how, conn).await?;
        // No subscriber is not an error: nobody has the UI open.
        USED.send(UsedEvent {
            id: cipher.to_string(),
            at: iso(at),
        })
        .ok();
        Ok(last_used_json(at, by, how))
    }
}

/// Set `lastUsed` on every listed item that has a usage row; the rest stay null.
pub fn attach_all(items: &mut [Value], usage: Vec<ItemUsage>) {
    let by_id: HashMap<String, ItemUsage> = usage.into_iter().map(|u| (u.cipher_uuid.to_string(), u)).collect();
    for item in items {
        if let Some(u) = item["id"].as_str().and_then(|id| by_id.get(id)) {
            item["lastUsed"] = last_used_json(u.used_at, u.used_by.as_deref(), &u.used_how);
        }
    }
}

/// Set `lastUsed` on one item from its usage row, if any.
pub fn attach(item: &mut Value, usage: Option<ItemUsage>) {
    if let Some(u) = usage {
        item["lastUsed"] = last_used_json(u.used_at, u.used_by.as_deref(), &u.used_how);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(id: &str, by: Option<&str>) -> ItemUsage {
        ItemUsage {
            cipher_uuid: CipherId::from(id.to_owned()),
            used_at: chrono::DateTime::from_timestamp_millis(1_790_000_000_123).unwrap().naive_utc(),
            used_by: by.map(str::to_owned),
            used_how: "login".to_owned(),
        }
    }

    #[test]
    fn last_used_serializes_at_by_how() {
        let mut items = vec![json!({ "id": "a", "lastUsed": null }), json!({ "id": "b", "lastUsed": null })];
        attach_all(&mut items, vec![row("a", Some("browser-helper:x")), row("zzz", None)]);
        assert_eq!(
            items[0]["lastUsed"],
            json!({ "at": "2026-09-21T14:13:20.123Z", "by": "browser-helper:x", "how": "login" })
        );
        assert_eq!(items[1]["lastUsed"], Value::Null);
        let mut one = json!({ "id": "b", "lastUsed": null });
        attach(&mut one, Some(row("b", None)));
        assert_eq!(one["lastUsed"]["by"], Value::Null);
    }
}
