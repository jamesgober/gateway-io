//! Submissions of a site's declared forms (`crate::forms`), each form's in
//! a content site of its own beside the account directory
//! (`wasp-form-<form>`, or `wasp-form-<form>-<realm>` for a realm of its
//! own). Each field's value is kept as `f_<name>`; a submission starts
//! `new` (or [`UNCONFIRMED`] on a form that asks the sender to confirm
//! their address), and an administrator moves it on.

use nex_db::{Entity, Patch};

use super::{NexAuth, StoreError, nex};
use crate::content::FIELD_PREFIX;

const FORM: &str = "wasp-form-";
const SUBMISSION_KIND: &str = "submission";

/// What an administrator says about a submission: where it starts, then
/// the steps it moves through.
/// [`UNCONFIRMED`] is last: a submission waiting for its sender.
pub const STATUSES: &[&str] = &["new", "contacted", "onboarded", "closed", UNCONFIRMED];

/// Where a submission waits until its sender opens the link mailed to
/// them, on a form with `opt_in`.
pub const UNCONFIRMED: &str = "unconfirmed";

/// One kept submission.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Submission {
    /// Its id.
    pub id: u128,
    /// When it came, in Unix milliseconds.
    pub at_ms: u64,
    /// The account that sent it, when one was signed in.
    pub account: Option<u128>,
    /// One of [`STATUSES`].
    pub status: String,
    /// Each field's value, as the form keeps it.
    pub values: Vec<(String, String)>,
}

impl NexAuth {
    /// The content site form `form`'s submissions are kept in.
    fn form_site(&self, form: &str) -> String {
        match self.directory.strip_prefix(super::DIRECTORY) {
            Some(rest) => format!("{FORM}{form}{rest}"),
            None => format!("{FORM}{form}"),
        }
    }

    /// Keeps submission `s` of form `form`.
    pub fn add_submission(&self, form: &str, s: &Submission) -> Result<(), StoreError> {
        let mut entity = Entity::new(SUBMISSION_KIND)
            .site(self.form_site(form).as_str())
            .path(format!("/{:032x}", s.id))
            .field("at", s.at_ms.to_string())
            .field("status", s.status.clone());
        if let Some(a) = s.account {
            entity = entity.field("account", format!("{a:032x}"));
        }
        for (name, value) in &s.values {
            entity = entity.field(format!("{FIELD_PREFIX}{name}"), value.clone());
        }
        self.db.db().content().put(entity).map_err(nex)?;
        Ok(())
    }

    /// Form `form`'s submissions, the newest first, at most `limit`.
    pub fn submissions(&self, form: &str, limit: usize) -> Result<Vec<Submission>, StoreError> {
        let site = self.form_site(form);
        let content = self.db.db().content();
        let page = content
            .list(
                &nex_db::Listing::latest(SUBMISSION_KIND)
                    .site(site.as_str())
                    .limit(limit.saturating_add(1)),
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
            let mut values: Vec<(String, String)> = item
                .fields()
                .filter_map(|(k, v)| {
                    let name = k.strip_prefix(FIELD_PREFIX)?;
                    Some((name.to_owned(), v.as_text().unwrap_or("").to_owned()))
                })
                .collect();
            values.sort();
            out.push(Submission {
                id,
                at_ms: text("at").parse().unwrap_or(0),
                account: u128::from_str_radix(&text("account"), 16).ok(),
                status: text("status"),
                values,
            });
        }
        out.sort_by(|a, b| b.at_ms.cmp(&a.at_ms).then(b.id.cmp(&a.id)));
        out.truncate(limit);
        Ok(out)
    }

    /// The entity of submission `id` of form `form`, when it is there.
    fn submission_entity(
        &self,
        form: &str,
        id: u128,
    ) -> Result<Option<nex_db::EntityId>, StoreError> {
        let content = self.db.db().content();
        let Some(route) = content
            .resolve(&self.form_site(form), &format!("/{id:032x}"))
            .map_err(nex)?
        else {
            return Ok(None);
        };
        // A route can outlive its entity: deleted is deleted.
        if content.get(route.entity()).map_err(nex)?.is_none() {
            return Ok(None);
        }
        Ok(Some(route.entity()))
    }

    /// Moves submission `id` of form `form` to `status` (one of
    /// [`STATUSES`]): `false` when it is not there.
    pub fn set_submission_status(
        &self,
        form: &str,
        id: u128,
        status: &str,
    ) -> Result<bool, StoreError> {
        debug_assert!(STATUSES.contains(&status));
        let Some(rid) = self.submission_entity(form, id)? else {
            return Ok(false);
        };
        let content = self.db.db().content();
        content
            .save_draft(rid, Patch::new().set("status", status))
            .map_err(nex)?;
        content.publish(rid).map_err(nex)?;
        Ok(true)
    }

    /// Moves submission `id` of form `form` from [`UNCONFIRMED`] to `new`:
    /// the submission when it did, `None` when it isn't there or isn't
    /// waiting (confirmed already, or moved on by an administrator).
    pub fn confirm_submission(
        &self,
        form: &str,
        id: u128,
    ) -> Result<Option<Submission>, StoreError> {
        let Some(rid) = self.submission_entity(form, id)? else {
            return Ok(None);
        };
        let content = self.db.db().content();
        let Some(entry) = content.get(rid).map_err(nex)? else {
            return Ok(None);
        };
        let text = |k: &str| {
            entry
                .field(k)
                .and_then(nex_db::Value::as_text)
                .unwrap_or("")
                .to_owned()
        };
        if text("status") != UNCONFIRMED {
            return Ok(None);
        }
        let mut values: Vec<(String, String)> = entry
            .fields()
            .filter_map(|(k, v)| {
                let name = k.strip_prefix(FIELD_PREFIX)?;
                Some((name.to_owned(), v.as_text().unwrap_or("").to_owned()))
            })
            .collect();
        values.sort();
        content
            .save_draft(rid, Patch::new().set("status", STATUSES[0]))
            .map_err(nex)?;
        content.publish(rid).map_err(nex)?;
        Ok(Some(Submission {
            id,
            at_ms: text("at").parse().unwrap_or(0),
            account: u128::from_str_radix(&text("account"), 16).ok(),
            status: STATUSES[0].to_owned(),
            values,
        }))
    }

    /// Deletes submission `id` of form `form`: `false` when it is not there.
    pub fn remove_submission(&self, form: &str, id: u128) -> Result<bool, StoreError> {
        let Some(rid) = self.submission_entity(form, id)? else {
            return Ok(false);
        };
        self.db.db().content().delete(rid).map_err(nex)?;
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn submissions_are_kept_per_form_newest_first() {
        let auth = NexAuth::new(super::super::NexDb::open_temporary().expect("db"));
        assert!(auth.submissions("dealer", 10).expect("none").is_empty());
        let one = Submission {
            id: 1,
            at_ms: 5,
            account: None,
            status: "new".to_owned(),
            values: vec![
                ("brands".to_owned(), "MTI\nOther".to_owned()),
                ("business".to_owned(), "Fast Boats".to_owned()),
            ],
        };
        let two = Submission {
            id: 2,
            at_ms: 9,
            account: Some(7),
            status: "new".to_owned(),
            values: vec![("business".to_owned(), "Wet Ones".to_owned())],
        };
        auth.add_submission("dealer", &one).expect("add");
        auth.add_submission("dealer", &two).expect("add");
        auth.add_submission(
            "seller",
            &Submission {
                id: 3,
                ..one.clone()
            },
        )
        .expect("add");
        assert_eq!(
            auth.submissions("dealer", 10).expect("list"),
            vec![two.clone(), one]
        );
        assert_eq!(auth.submissions("dealer", 1).expect("list"), vec![two]);
        assert_eq!(auth.submissions("seller", 10).expect("list").len(), 1);
        assert!(
            auth.set_submission_status("dealer", 1, "contacted")
                .expect("moved")
        );
        assert!(
            !auth
                .set_submission_status("dealer", 99, "contacted")
                .expect("none")
        );
        let now = auth.submissions("dealer", 10).expect("list");
        assert_eq!((now[1].id, now[1].status.as_str()), (1, "contacted"));
        assert_eq!(now[1].values.len(), 2, "the values stay");
        assert!(
            auth.confirm_submission("dealer", 1)
                .expect("not waiting")
                .is_none()
        );
        assert!(
            auth.set_submission_status("dealer", 1, UNCONFIRMED)
                .expect("moved")
        );
        let confirmed = auth
            .confirm_submission("dealer", 1)
            .expect("confirmed")
            .expect("it");
        assert_eq!(
            (confirmed.status.as_str(), confirmed.values.len()),
            ("new", 2)
        );
        assert!(
            auth.confirm_submission("dealer", 1)
                .expect("once")
                .is_none()
        );
        assert!(auth.remove_submission("dealer", 2).expect("removed"));
        assert!(!auth.remove_submission("dealer", 2).expect("gone"));
        assert_eq!(auth.submissions("dealer", 10).expect("list").len(), 1);
    }
}
