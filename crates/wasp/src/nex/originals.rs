//! Originals' records (`crate::originals`), in a content site of their own
//! beside the account directory (`wasp-originals`, or
//! `wasp-originals-<realm>` for a realm of its own), one entry per
//! original at `/<sha256 hex>`: the blob its bytes are kept as (`blob`),
//! its size (`bytes`), type (`type`), when it was added (`at`, Unix ms),
//! by whom (`by`), and when it was deleted (`deleted`, empty when it is
//! not).

use nex_db::{Entity, Patch};

use super::{NexAuth, nex};
use crate::blob::BlobId;
use crate::originals::{Original, OriginalKey, OriginalRecords, OriginalType};

const ORIGINALS: &str = "wasp-originals";
const ORIGINAL_KIND: &str = "original";

impl NexAuth {
    /// The content site the realm's originals' records are kept in.
    fn originals_site(&self) -> String {
        match self.directory.strip_prefix(super::DIRECTORY) {
            Some(rest) => format!("{ORIGINALS}{rest}"),
            None => ORIGINALS.to_owned(),
        }
    }

    /// The entity of original `key`'s record, when it is there.
    fn original_entity(&self, key: &OriginalKey) -> Result<Option<nex_db::EntityId>, String> {
        let content = self.db.db().content();
        let Some(route) = content
            .resolve(&self.originals_site(), &format!("/{key}"))
            .map_err(|e| nex(e).to_string())?
        else {
            return Ok(None);
        };
        // A route can outlive its entity: deleted is deleted.
        if content
            .get(route.entity())
            .map_err(|e| nex(e).to_string())?
            .is_none()
        {
            return Ok(None);
        }
        Ok(Some(route.entity()))
    }
}

fn fields(o: &Original) -> [(&'static str, String); 6] {
    [
        ("blob", o.blob.to_string()),
        ("bytes", o.bytes.to_string()),
        ("type", o.kind.name().to_owned()),
        ("at", o.at_ms.to_string()),
        ("by", o.by.map(|a| format!("{a:032x}")).unwrap_or_default()),
        (
            "deleted",
            o.deleted_ms.map(|d| d.to_string()).unwrap_or_default(),
        ),
    ]
}

/// The record an entry holds, when it is a whole one.
fn read(key: OriginalKey, field: impl Fn(&str) -> String) -> Option<Original> {
    Some(Original {
        key,
        blob: field("blob").parse::<BlobId>().ok()?,
        bytes: field("bytes").parse().ok()?,
        kind: OriginalType::parse(&field("type"))?,
        at_ms: field("at").parse().ok()?,
        by: u128::from_str_radix(&field("by"), 16).ok(),
        deleted_ms: field("deleted").parse().ok(),
    })
}

impl OriginalRecords for NexAuth {
    fn put_original(&self, o: &Original) -> Result<(), String> {
        let content = self.db.db().content();
        if let Some(id) = self.original_entity(&o.key)? {
            let mut patch = Patch::new();
            for (k, v) in fields(o) {
                patch = patch.set(k, v);
            }
            content
                .save_draft(id, patch)
                .map_err(|e| nex(e).to_string())?;
            content.publish(id).map_err(|e| nex(e).to_string())?;
            return Ok(());
        }
        let mut entity = Entity::new(ORIGINAL_KIND)
            .site(self.originals_site().as_str())
            .path(format!("/{}", o.key));
        for (k, v) in fields(o) {
            entity = entity.field(k, v);
        }
        match content.put(entity) {
            Ok(_) => Ok(()),
            // The same original kept at once by two requests: the other
            // wrote the same record.
            Err(e) => match self.original_entity(&o.key)? {
                Some(_) => self.put_original(o),
                None => Err(nex(e).to_string()),
            },
        }
    }

    fn original(&self, key: &OriginalKey) -> Result<Option<Original>, String> {
        let Some(id) = self.original_entity(key)? else {
            return Ok(None);
        };
        let Some(entry) = self
            .db
            .db()
            .content()
            .get(id)
            .map_err(|e| nex(e).to_string())?
        else {
            return Ok(None);
        };
        Ok(read(*key, |k| {
            entry
                .field(k)
                .and_then(nex_db::Value::as_text)
                .unwrap_or("")
                .to_owned()
        }))
    }

    fn remove_original(&self, key: &OriginalKey) -> Result<bool, String> {
        let Some(id) = self.original_entity(key)? else {
            return Ok(false);
        };
        self.db
            .db()
            .content()
            .delete(id)
            .map_err(|e| nex(e).to_string())?;
        Ok(true)
    }

    fn originals(&self) -> Result<Vec<Original>, String> {
        let content = self.db.db().content();
        let mut page = content
            .list(
                &nex_db::Listing::latest(ORIGINAL_KIND)
                    .site(self.originals_site().as_str())
                    .limit(1000),
            )
            .map_err(|e| nex(e).to_string())?;
        let mut out = Vec::new();
        loop {
            for item in page.items() {
                let Some(key) = item
                    .route()
                    .and_then(|(_, p)| p.strip_prefix('/'))
                    .and_then(|h| h.parse::<OriginalKey>().ok())
                else {
                    continue;
                };
                if let Some(o) = read(key, |k| {
                    item.field(k)
                        .and_then(nex_db::Value::as_text)
                        .unwrap_or("")
                        .to_owned()
                }) {
                    out.push(o);
                }
            }
            let Some(next) = page.next().cloned() else {
                break;
            };
            page = content.next_page(&next).map_err(|e| nex(e).to_string())?;
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::blob::MemoryObjects;
    use crate::originals::{Originals, tests::jpeg};

    #[test]
    fn records_round_trip_through_the_database() {
        let auth = NexAuth::new(super::super::NexDb::open_temporary().expect("db"));
        let records: Arc<dyn OriginalRecords> = Arc::new(auth.clone());
        let o = Originals::new(
            Arc::new(MemoryObjects::default()),
            None,
            records.clone(),
            "users",
        )
        .expect("store");
        assert!(records.originals().expect("none").is_empty());
        let a = o
            .put(&mut jpeg(5000).as_slice(), Some(3))
            .expect("a")
            .original;
        let b = o.put(&mut jpeg(6000).as_slice(), None).expect("b").original;
        assert_eq!(records.original(&a.key).expect("a"), Some(a.clone()));
        assert!(!o.put(&mut jpeg(5000).as_slice(), None).expect("again").new);
        assert!(o.delete(&b.key).expect("deleted"));
        let back = records.original(&b.key).expect("b").expect("there");
        assert!(back.deleted_ms.is_some());
        assert!(o.restore(&b.key).expect("restored"));
        assert_eq!(records.original(&b.key).expect("b"), Some(b.clone()));
        let mut all = records.originals().expect("all");
        all.sort_by_key(|x| x.bytes);
        assert_eq!(all, vec![a.clone(), b.clone()]);
        assert!(records.remove_original(&a.key).expect("removed"));
        assert!(!records.remove_original(&a.key).expect("gone"));
        assert_eq!(records.original(&a.key).expect("a"), None);
        // Kept again after its record went: a record of its own again.
        assert!(o.put(&mut jpeg(5000).as_slice(), None).expect("again").new);
        assert_eq!(records.originals().expect("all").len(), 2);
    }
}
