//! Submissions of a site's declared forms (`crate::forms`), each form's in
//! a content site of its own beside the account directory
//! (`wasp-form-<form>`, or `wasp-form-<form>-<realm>` for a realm of its
//! own). Each field's value is kept as `f_<name>`; a submission starts
//! `new`, and an administrator moves it on.

use nex_db::Entity;

use super::{NexAuth, StoreError, nex};
use crate::content::FIELD_PREFIX;

const FORM: &str = "wasp-form-";
const SUBMISSION_KIND: &str = "submission";

/// What an administrator says about a submission: where it starts, then
/// the steps it moves through.
pub const STATUSES: &[&str] = &["new", "contacted", "onboarded", "closed"];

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
    }
}
