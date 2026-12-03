//! Messages from a site's contact form, kept in a content site of their own
//! beside the account directory (`wasp-contact`, or `wasp-contact-<realm>`)
//! until an admin marks them done. At most [`CONTACT_MAX`] wait at once.

use nex_db::Entity;

use super::{NexAuth, StoreError, nex};

/// The most messages waiting at once; past it the form takes no more.
pub const CONTACT_MAX: usize = 500;

const CONTACT: &str = "wasp-contact";
const CONTACT_KIND: &str = "contact";

/// One message from the contact form.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ContactMessage {
    /// Its id.
    pub id: u128,
    /// When it came, in Unix milliseconds.
    pub at_ms: u64,
    /// The name it gives.
    pub name: String,
    /// The email it gives, or empty.
    pub email: String,
    /// The account that sent it, when one was signed in.
    pub account: Option<u128>,
    /// What it says.
    pub text: String,
}

impl NexAuth {
    /// The content site the realm's contact messages are kept in.
    fn contact_site(&self) -> String {
        match self.directory.strip_prefix(super::DIRECTORY) {
            Some(rest) => format!("{CONTACT}{rest}"),
            None => CONTACT.to_owned(),
        }
    }

    /// Keeps `m` for the admins: `false`, and nothing kept, when
    /// [`CONTACT_MAX`] are waiting already.
    pub fn add_contact(&self, m: &ContactMessage) -> Result<bool, StoreError> {
        if self.contacts(CONTACT_MAX)?.len() >= CONTACT_MAX {
            return Ok(false);
        }
        let mut entity = Entity::new(CONTACT_KIND)
            .site(self.contact_site().as_str())
            .path(format!("/{:032x}", m.id))
            .field("at", m.at_ms.to_string())
            .field("name", m.name.clone())
            .field("email", m.email.clone())
            .field("text", m.text.clone());
        if let Some(a) = m.account {
            entity = entity.field("account", format!("{a:032x}"));
        }
        self.db.db().content().put(entity).map_err(nex)?;
        Ok(true)
    }

    /// The messages waiting, the newest first, at most `limit` (at most
    /// [`CONTACT_MAX`]).
    pub fn contacts(&self, limit: usize) -> Result<Vec<ContactMessage>, StoreError> {
        let site = self.contact_site();
        let content = self.db.db().content();
        let page = content
            .list(
                &nex_db::Listing::latest(CONTACT_KIND)
                    .site(site.as_str())
                    .limit(CONTACT_MAX + 1),
            )
            .map_err(nex)?;
        let mut out = Vec::new();
        for item in page.items() {
            let Some(id) = item
                .route()
                .and_then(|(_, p)| p.strip_prefix('/'))
                .and_then(|h| u128::from_str_radix(h, 16).ok())
            else {
                continue;
            };
            let text = |k: &str| {
                item.field(k)
                    .and_then(nex_db::Value::as_text)
                    .unwrap_or("")
                    .to_owned()
            };
            out.push(ContactMessage {
                id,
                at_ms: text("at").parse().unwrap_or(0),
                name: text("name"),
                email: text("email"),
                account: u128::from_str_radix(&text("account"), 16).ok(),
                text: text("text"),
            });
        }
        out.sort_by(|a, b| b.at_ms.cmp(&a.at_ms).then(b.id.cmp(&a.id)));
        out.truncate(limit.min(CONTACT_MAX));
        Ok(out)
    }

    /// Deletes message `id`: `false` when it is not there.
    pub fn remove_contact(&self, id: u128) -> Result<bool, StoreError> {
        let content = self.db.db().content();
        let Some(route) = content
            .resolve(&self.contact_site(), &format!("/{id:032x}"))
            .map_err(nex)?
        else {
            return Ok(false);
        };
        // A route can outlive its entity: deleted is deleted.
        if content.get(route.entity()).map_err(nex)?.is_none() {
            return Ok(false);
        }
        content.delete(route.entity()).map_err(nex)?;
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn messages_wait_newest_first_until_done_and_no_more_than_the_most() {
        let auth = NexAuth::new(super::super::NexDb::open_temporary().expect("db"));
        assert!(auth.contacts(10).expect("none").is_empty());
        let one = ContactMessage {
            id: 1,
            at_ms: 5,
            name: "Ann".to_owned(),
            email: "ann@example.com".to_owned(),
            account: None,
            text: "Hello,\nis this on?".to_owned(),
        };
        let two = ContactMessage {
            id: 2,
            at_ms: 9,
            name: "Bob".to_owned(),
            email: String::new(),
            account: Some(7),
            text: "Hi".to_owned(),
        };
        assert!(auth.add_contact(&one).expect("add"));
        assert!(auth.add_contact(&two).expect("add"));
        assert_eq!(
            auth.contacts(10).expect("list"),
            vec![two.clone(), one.clone()]
        );
        assert!(auth.remove_contact(2).expect("remove"));
        assert!(!auth.remove_contact(2).expect("gone"));
        assert_eq!(auth.contacts(10).expect("list"), vec![one]);
        for id in 10..(10 + CONTACT_MAX as u128) {
            let m = ContactMessage {
                id,
                at_ms: 100,
                ..ContactMessage::default()
            };
            let _ = auth.add_contact(&m).expect("add");
        }
        assert_eq!(auth.contacts(CONTACT_MAX).expect("list").len(), CONTACT_MAX);
        assert!(
            !auth
                .add_contact(&ContactMessage {
                    id: 9999,
                    ..ContactMessage::default()
                })
                .expect("full"),
            "the most are waiting"
        );
    }
}
