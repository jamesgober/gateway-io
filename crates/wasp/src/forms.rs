//! Forms a site declares in its configuration: each one a page with typed
//! fields, whose submissions are kept for the site's administrators.
//!
//! ```toml
//! [form.dealer]                 # or [host.<name>.form.dealer] per profile
//! path = "/dealers/apply"       # default: /form/<name>
//! title = "Dealer early access" # default: the form's name
//! intro = "Tell us about your dealership."
//! submit = "Request access"     # the button; default: Send
//! thanks = "Thank you. We'll be in touch within two business days."
//! template = "form-dealer"      # the theme's template; default: form
//! per_address = 5               # submissions an hour from one address
//! per_hour = 30                 # submissions an hour for the whole form
//! keep = 2000                   # the most submissions kept at once
//!
//! [form.dealer.fields.business]
//! type = "text"                 # the types of [content.fields.*], and
//! label = "Business name"       # email, tel, and multi (several options)
//! required = true
//! order = 1
//!
//! [form.dealer.fields.brands]
//! type = "multi"
//! options = ["MTI", "Cigarette", "Other"]
//! ```
//!
//! A theme shows a form with its `form` template (or the one `template`
//! names), and the built-in page stands in when it has none. The form posts
//! each field as `f_<name>`; a `multi` posts one `f_<name>` per option
//! picked.

use std::sync::Arc;

use wasp_core::suite::config::Config;

use crate::content::{FieldDecl, FieldType, MAX_FIELDS, field_decl, field_value};

/// The most forms one site declares.
pub const MAX_FORMS: usize = 16;
/// The most submissions a form keeps, whatever `keep` says.
pub const KEEP_MAX: usize = 10_000;
/// The longest form name.
const NAME_MAX: usize = 32;

/// The most addresses a form's `notify` names.
pub const NOTIFY_MAX: usize = 5;

const FORM_KEYS: &[&str] = &[
    "confirm",
    "confirmed",
    "fields",
    "intro",
    "keep",
    "notify",
    "opt_in",
    "path",
    "per_address",
    "per_hour",
    "submit",
    "template",
    "thanks",
    "title",
];

/// One declared form.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FormDecl {
    /// Its name (`[form.<name>]`).
    pub name: String,
    /// Where it is.
    pub path: String,
    /// Its heading.
    pub title: String,
    /// A paragraph above the fields, or empty.
    pub intro: String,
    /// The button's words.
    pub submit: String,
    /// What the page says once a submission is kept.
    pub thanks: String,
    /// The theme template that shows it.
    pub template: String,
    /// Submissions an hour from one client address.
    pub per_address: u32,
    /// Submissions an hour for the whole form.
    pub per_hour: u32,
    /// The most submissions kept at once.
    pub keep: usize,
    /// Who is mailed about each submission kept (`notify`, at most
    /// [`NOTIFY_MAX`]).
    pub notify: Vec<String>,
    /// The `email` field whose address is mailed a receipt (`confirm`).
    pub confirm: Option<String>,
    /// Whether a submission waits, unconfirmed, until its sender opens the
    /// link in the receipt (`opt_in`, needs `confirm`).
    pub opt_in: bool,
    /// What the page says once the sender confirmed (`confirmed`).
    pub confirmed: String,
    /// The fields, in the page's order.
    pub fields: Vec<FieldDecl>,
}

/// A site's forms, in name order.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Forms {
    forms: Vec<Arc<FormDecl>>,
}

impl Forms {
    /// The forms.
    #[must_use]
    pub fn all(&self) -> &[Arc<FormDecl>] {
        &self.forms
    }

    /// Whether the site has none.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.forms.is_empty()
    }

    /// The form `name`.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&Arc<FormDecl>> {
        self.forms.iter().find(|f| f.name == name)
    }

    /// The forms under `[<at>]` (`form`, or `host.<name>.form`). A bad
    /// declaration is refused with its key.
    pub fn from_config(config: &Config, at: &str) -> Result<Forms, String> {
        let e = |e: wasp_core::suite::Error| e.to_string();
        let names = config.keys(at);
        if names.len() > MAX_FORMS {
            return Err(format!("[{at}]: at most {MAX_FORMS} forms"));
        }
        let mut forms: Vec<Arc<FormDecl>> = Vec::new();
        for name in names {
            let key = format!("{at}.{name}");
            let name_ok = name.len() <= NAME_MAX
                && name.starts_with(|c: char| c.is_ascii_lowercase())
                && name
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
            if !name_ok {
                return Err(format!(
                    "[{key}]: a form name is lower case letters, digits and `-`, starting with a letter, at most {NAME_MAX} characters"
                ));
            }
            if let Some(k) = config
                .keys(&key)
                .into_iter()
                .find(|k| !FORM_KEYS.contains(k))
            {
                return Err(format!(
                    "unknown key `{key}.{k}`: the keys of a form are {}",
                    FORM_KEYS.join(", ")
                ));
            }
            let path: String = config
                .get_or(&format!("{key}.path"), format!("/form/{name}"))
                .map_err(e)?;
            if !path_ok(&path) {
                return Err(format!(
                    "{key}.path is `{path}`: a path of lower case letters, digits, `-`, `_` and `/`, starting with `/`, not under /admin, /account, /static or /api"
                ));
            }
            if let Some(other) = forms.iter().find(|f| f.path == path) {
                return Err(format!(
                    "{key}.path: `{path}` is [{at}.{}]'s path too",
                    other.name
                ));
            }
            let line = |k: &str, default: String, max: usize| -> Result<String, String> {
                let v: String = config.get_or(&format!("{key}.{k}"), default).map_err(e)?;
                let v = v.trim().to_owned();
                if v.chars().count() > max || v.chars().any(|c| c.is_control() && c != '\n') {
                    return Err(format!("{key}.{k}: at most {max} characters"));
                }
                Ok(v)
            };
            let title = line("title", name.to_owned(), 200)?;
            let intro = line("intro", String::new(), 2000)?;
            let submit = line("submit", "Send".to_owned(), 60)?;
            let thanks = line("thanks", "Thank you: we have it.".to_owned(), 2000)?;
            if title.is_empty() || submit.is_empty() || thanks.is_empty() {
                return Err(format!("[{key}]: title, submit and thanks can't be empty"));
            }
            let template = line("template", "form".to_owned(), 64)?;
            let template_ok = template == "form"
                || template.strip_prefix("form-").is_some_and(|t| {
                    !t.is_empty()
                        && t.bytes()
                            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                });
            if !template_ok {
                return Err(format!(
                    "{key}.template is `{template}`: `form`, or `form-` and lower case letters, digits and `-` (a theme without it shows the form with `form`)"
                ));
            }
            let per_address: u32 = config.get_or(&format!("{key}.per_address"), 5).map_err(e)?;
            let per_hour: u32 = config.get_or(&format!("{key}.per_hour"), 30).map_err(e)?;
            if !(1..=1000).contains(&per_address) || !(1..=10_000).contains(&per_hour) {
                return Err(format!(
                    "[{key}]: per_address is 1 to 1000 and per_hour 1 to 10000"
                ));
            }
            let keep: usize = config.get_or(&format!("{key}.keep"), 2000).map_err(e)?;
            if !(1..=KEEP_MAX).contains(&keep) {
                return Err(format!("{key}.keep is 1 to {KEEP_MAX}"));
            }
            let field_names = config.keys(&format!("{key}.fields"));
            if field_names.is_empty() || field_names.len() > MAX_FIELDS {
                return Err(format!(
                    "[{key}.fields]: a form has 1 to {MAX_FIELDS} fields"
                ));
            }
            let mut fields = Vec::new();
            for f in field_names {
                let decl = field_decl(config, &format!("{key}.fields.{f}"), f, &[])?;
                if matches!(decl.kind, FieldType::Media | FieldType::MediaList) {
                    return Err(format!(
                        "{key}.fields.{f}.type: a form takes no `{}` field yet",
                        decl.kind.as_str()
                    ));
                }
                fields.push(decl);
            }
            fields.sort_by(|a, b| a.order.cmp(&b.order).then_with(|| a.name.cmp(&b.name)));
            let notify: Vec<String> = config
                .get_or(&format!("{key}.notify"), Vec::<String>::new())
                .map_err(e)?
                .into_iter()
                .map(|a| a.trim().to_ascii_lowercase())
                .collect();
            if notify.len() > NOTIFY_MAX
                || notify
                    .iter()
                    .any(|a| !crate::content::email_like(a) || a.chars().any(char::is_control))
            {
                return Err(format!("{key}.notify: up to {NOTIFY_MAX} email addresses"));
            }
            let confirm: Option<String> = config.get(&format!("{key}.confirm")).map_err(e)?;
            if let Some(c) = &confirm
                && !fields
                    .iter()
                    .any(|f| f.name == *c && f.kind == FieldType::Email)
            {
                return Err(format!(
                    "{key}.confirm is `{c}`: it names one of the form's `email` fields, whose address gets the receipt"
                ));
            }
            let opt_in: bool = config.get_or(&format!("{key}.opt_in"), false).map_err(e)?;
            if opt_in && confirm.is_none() {
                return Err(format!(
                    "{key}.opt_in mails a link to confirm to the `confirm` field's address: set confirm too"
                ));
            }
            let confirmed = line(
                "confirmed",
                "Thank you: your address is confirmed.".to_owned(),
                2000,
            )?;
            if confirmed.is_empty() {
                return Err(format!("{key}.confirmed can't be empty"));
            }
            let mail = config
                .get::<String>("mail.from")
                .ok()
                .flatten()
                .is_some_and(|f| !f.trim().is_empty());
            if (!notify.is_empty() || confirm.is_some()) && !mail {
                return Err(format!(
                    "[{key}]: notify and confirm send mail, so they need [mail] from"
                ));
            }
            forms.push(Arc::new(FormDecl {
                name: name.to_owned(),
                path,
                title,
                intro,
                submit,
                thanks,
                template,
                per_address,
                per_hour,
                keep,
                notify,
                confirm,
                opt_in,
                confirmed,
                fields,
            }));
        }
        forms.sort_by(|a, b| a.name.cmp(&b.name));
        let nex = cfg!(feature = "store-nex")
            && config
                .get_or("auth.store", crate::DEFAULT_AUTH_STORE.to_owned())
                .is_ok_and(|s| s == "nex");
        if !forms.is_empty() && !nex {
            return Err(format!(
                "[{at}.*] keeps submissions in the nex-db database: it needs [auth] store = \"nex\""
            ));
        }
        Ok(Forms { forms })
    }
}

/// Whether `path` can be a form's: `/` and lower case letters, digits, `-`,
/// `_` and `/`, no empty segment, at most 100 bytes, and not where the
/// site's own pages are.
fn path_ok(path: &str) -> bool {
    let Some(rest) = path.strip_prefix('/') else {
        return false;
    };
    let reserved = [
        "admin", "account", "static", "api", "sign-in", "sign-out", "register", "contact", "ready",
        "health",
    ];
    path.len() <= 100
        && !rest.is_empty()
        && rest.split('/').all(|s| {
            !s.is_empty()
                && s.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
        })
        && !reserved.contains(&rest.split('/').next().unwrap_or(""))
}

/// Field names with a value (or a reason) each, in the form's order.
pub type Values = Vec<(String, String)>;

/// What a submission says, checked against `form`: each field's value as
/// kept (a `multi`'s options in the declared order, one a line), or each
/// field's reason in words. `posted` is every `f_<name>` value in the order
/// it came.
pub fn check(form: &FormDecl, posted: &[(String, String)]) -> Result<Values, Values> {
    let mut kept = Vec::new();
    let mut errors = Vec::new();
    for f in &form.fields {
        let values: Vec<&str> = posted
            .iter()
            .filter(|(n, _)| *n == f.name)
            .map(|(_, v)| v.as_str())
            .collect();
        let result = if f.kind == FieldType::Multi {
            let mut picked = Vec::new();
            let mut bad = None;
            for v in &values {
                let v = v.trim();
                if v.is_empty() {
                    continue;
                }
                if f.options.iter().any(|o| o == v) {
                    picked.push(v);
                } else {
                    bad = Some(format!("must be among: {}", f.options.join(", ")));
                }
            }
            match bad {
                Some(why) => Err(why),
                None if f.required && picked.is_empty() => Err("pick at least one".to_owned()),
                None => Ok(f
                    .options
                    .iter()
                    .filter(|o| picked.contains(&o.as_str()))
                    .cloned()
                    .collect::<Vec<_>>()
                    .join("\n")),
            }
        } else if values.len() > 1 {
            Err("was sent more than once".to_owned())
        } else {
            field_value(f, values.first().copied().unwrap_or(""))
                .and_then(|v| crate::content::field_limits(f, &v).map(|()| v))
                .and_then(|v| {
                    let missing = v.is_empty() || (f.kind == FieldType::Bool && v == "false");
                    if f.required && missing {
                        Err(if f.kind == FieldType::Bool {
                            "must be checked".to_owned()
                        } else {
                            "is required".to_owned()
                        })
                    } else {
                        Ok(v)
                    }
                })
        };
        match result {
            Ok(v) => kept.push((f.name.clone(), v)),
            Err(why) => errors.push((f.name.clone(), why)),
        }
    }
    if errors.is_empty() {
        Ok(kept)
    } else {
        Err(errors)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn forms(text: &str) -> Result<Forms, String> {
        let text = format!("[auth]\nstore = \"nex\"\n{text}");
        Forms::from_config(&Config::from_text(&text).expect("toml"), "form")
    }

    const DEALER: &str = "[form.dealer]\npath = \"/dealers/apply\"\ntitle = \"Dealer early access\"\n\
        [form.dealer.fields.business]\ntype = \"text\"\nrequired = true\norder = 1\n\
        [form.dealer.fields.email]\ntype = \"email\"\nrequired = true\norder = 2\n\
        [form.dealer.fields.phone]\ntype = \"tel\"\norder = 3\n\
        [form.dealer.fields.brands]\ntype = \"multi\"\noptions = [\"MTI\", \"Cigarette\", \"Other\"]\nrequired = true\norder = 4\n\
        [form.dealer.fields.consent]\ntype = \"bool\"\nrequired = true\norder = 5\n";

    #[test]
    fn a_form_is_declared_with_its_fields_in_order() {
        let f = forms(DEALER).expect("forms");
        let d = f.get("dealer").expect("dealer");
        assert_eq!(d.path, "/dealers/apply");
        assert_eq!(d.submit, "Send");
        assert_eq!(d.template, "form");
        assert_eq!((d.per_address, d.per_hour, d.keep), (5, 30, 2000));
        let names: Vec<&str> = d.fields.iter().map(|f| f.name.as_str()).collect();
        assert_eq!(names, ["business", "email", "phone", "brands", "consent"]);
        assert!(d.notify.is_empty() && d.confirm.is_none());
        let mailed = forms(
            "[mail]\nfrom = \"Site <no-reply@example.com>\"\n[form.w]\nnotify = [\"Sales@Example.com\"]\nconfirm = \"email\"\n[form.w.fields.email]\ntype = \"email\"\n",
        )
        .expect("mailed");
        let w = mailed.get("w").expect("w");
        assert_eq!(w.notify, ["sales@example.com"]);
        assert_eq!(w.confirm.as_deref(), Some("email"));
        let plain = forms("[form.waitlist.fields.email]\ntype = \"email\"\n").expect("plain");
        assert_eq!(
            plain.get("waitlist").expect("waitlist").path,
            "/form/waitlist"
        );
    }

    #[test]
    fn bad_declarations_are_refused_with_their_key() {
        for (text, says) in [
            ("[form.Dealer.fields.a]\ntype = \"text\"\n", "form name"),
            ("[form.d]\ntitle = \"x\"\n", "1 to 32 fields"),
            (
                "[form.d]\ncolor = \"red\"\n[form.d.fields.a]\ntype = \"text\"\n",
                "unknown key `form.d.color`",
            ),
            (
                "[form.d]\nnotify = [\"sales@example.com\"]\n[form.d.fields.a]\ntype = \"text\"\n",
                "need [mail] from",
            ),
            (
                "[mail]\nfrom = \"x@example.com\"\n[form.d]\nnotify = [\"not an address\"]\n[form.d.fields.a]\ntype = \"text\"\n",
                "up to 5 email addresses",
            ),
            (
                "[mail]\nfrom = \"x@example.com\"\n[form.d]\nconfirm = \"a\"\n[form.d.fields.a]\ntype = \"text\"\n",
                "one of the form's `email` fields",
            ),
            (
                "[mail]\nfrom = \"x@example.com\"\n[form.d]\nopt_in = true\n[form.d.fields.a]\ntype = \"email\"\n",
                "set confirm too",
            ),
            (
                "[form.d]\npath = \"/admin/x\"\n[form.d.fields.a]\ntype = \"text\"\n",
                "not under /admin",
            ),
            (
                "[form.d]\npath = \"x\"\n[form.d.fields.a]\ntype = \"text\"\n",
                "starting with `/`",
            ),
            (
                "[form.d]\npath = \"/a//b\"\n[form.d.fields.a]\ntype = \"text\"\n",
                "path",
            ),
            (
                "[form.a]\npath = \"/x\"\n[form.a.fields.a]\ntype = \"text\"\n[form.b]\npath = \"/x\"\n[form.b.fields.a]\ntype = \"text\"\n",
                "path too",
            ),
            (
                "[form.d]\nkeep = 0\n[form.d.fields.a]\ntype = \"text\"\n",
                "keep is 1 to",
            ),
            ("[form.d.fields.a]\ntype = \"multi\"\n", "1 to 100 options"),
            (
                "[form.d.fields.a]\ntype = \"multi\"\noptions = [\"x\", \"x\"]\n",
                "twice",
            ),
            ("[form.d.fields.a]\ntype = \"media\"\n", "no `media`"),
            (
                "[form.d]\ntemplate = \"dealer\"\n[form.d.fields.a]\ntype = \"text\"\n",
                "`form-`",
            ),
        ] {
            let e = forms(text).expect_err(text);
            assert!(e.contains(says), "{text}: {e}");
        }
        let memory =
            Config::from_text("[auth]\nstore = \"memory\"\n[form.d.fields.a]\ntype = \"text\"\n")
                .expect("toml");
        let e = Forms::from_config(&memory, "form").expect_err("memory accounts");
        assert!(e.contains("store = \"nex\""), "{e}");
    }

    #[test]
    fn a_submission_is_checked_field_by_field() {
        let f = forms(DEALER).expect("forms");
        let d = f.get("dealer").expect("dealer");
        let p = |pairs: &[(&str, &str)]| -> Vec<(String, String)> {
            pairs
                .iter()
                .map(|(a, b)| ((*a).to_owned(), (*b).to_owned()))
                .collect()
        };
        let kept = check(
            d,
            &p(&[
                ("business", "  Fast  Boats "),
                ("email", "Sales@Example.COM"),
                ("brands", "Other"),
                ("brands", "MTI"),
                ("consent", "true"),
            ]),
        )
        .expect("kept");
        assert_eq!(
            kept,
            p(&[
                ("business", "Fast Boats"),
                ("email", "sales@example.com"),
                ("phone", ""),
                ("brands", "MTI\nOther"),
                ("consent", "true"),
            ])
        );
        let errors = check(
            d,
            &p(&[
                ("email", "not-an-email"),
                ("phone", "call me"),
                ("brands", "Yamaha"),
                ("business", "a"),
                ("business", "b"),
            ]),
        )
        .expect_err("refused");
        let fields: Vec<&str> = errors.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(fields, ["business", "email", "phone", "brands", "consent"]);
        assert!(errors[4].1.contains("checked"), "{errors:?}");
        let none = check(
            d,
            &p(&[("business", "x"), ("email", "a@b.co"), ("consent", "on")]),
        )
        .expect_err("no brand");
        assert_eq!(none, p(&[("brands", "pick at least one")]));
    }
}
