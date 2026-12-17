//! The pages of the forms a site declares (`crate::forms`): `GET <path>`
//! shows one, `POST <path>` checks and keeps a submission, then sends the
//! visitor to `<path>?sent=1`, where the form's thanks stand in for it.
//!
//! What keeps a form from being abused is what keeps the contact form
//! (`crate::site_contact`): `per_address` submissions an hour from one
//! client address (an IPv6 address counts by its /64) and `per_hour` for
//! the whole form; a field people never see and a sealed ticket that says
//! when the form was shown, so a bot is thanked and nothing kept; at most
//! `keep` submissions kept; an audit line for each one kept and each
//! refusal past the typos.
//!
//! Administrators read what came in at `/admin/forms`:
//!
//! | Path | What |
//! |---|---|
//! | `GET /admin/forms` | each form, with how many submissions it keeps and how many are new |
//! | `GET /admin/forms/<name>?status=` | its submissions, the newest first, all or one status |
//! | `POST /admin/forms/<name>/status` | `submission`, `status`: moves one on |
//! | `POST /admin/forms/<name>/delete` | `submission`: deletes it |
//! | `GET /admin/forms/<name>/export.csv?status=` | the same list as CSV |

use std::collections::HashSet;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime};

use web_net::form_net;
use web_net::{get, post};

use crate::forms::{FormDecl, check};
use crate::nex::{PRE_COOKIE, STATUSES, Submission};
use crate::site_account::{ADMINING, Accounts, guard, me, now_secs, open, seal, store, when};
use crate::site_nex::{Attempts, NexCx, NexRoute, Pace};
use crate::site_register::address_key;
use crate::theme::{
    Cell, Choice, DeclaredForm, FormAdmin, FormField, FormSummary, StatusCount, SubmissionView,
};

/// A form sent back sooner than this after it was shown is a bot's.
const TICKET_MIN: u64 = 3;
/// A form older than this has expired.
const TICKET_MAX: u64 = 2 * 3600;
/// The window for submissions from one client address.
const HOUR: Duration = Duration::from_secs(3600);
/// The most values one submission carries.
const MAX_VALUES: usize = 400;

/// A name the router keeps for the life of the process, kept once however
/// often the site is built again.
fn interned(text: String) -> &'static str {
    static NAMES: OnceLock<Mutex<HashSet<&'static str>>> = OnceLock::new();
    let mut names = NAMES
        .get_or_init(Mutex::default)
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(n) = names.get(text.as_str()) {
        return n;
    }
    let n: &'static str = Box::leak(text.into_boxed_str());
    names.insert(n);
    n
}

/// A submission as posted: the ticket, the field people never see, and
/// each `f_<name>` value in order.
#[derive(Default)]
struct Posted {
    ticket: String,
    website: String,
    values: Vec<(String, String)>,
}

#[derive(Default)]
struct PostedBuilder {
    form: Posted,
    seen: HashSet<String>,
}

impl form_net::FormBuilder for PostedBuilder {
    type Output = Posted;

    fn text(&mut self, name: &str, value: &str) -> Result<(), form_net::FormError> {
        use form_net::{ExtractError, FormError};
        let refuse = |reason| FormError::Extract {
            reason,
            field: None,
        };
        match name {
            "csrf_token" => {}
            "ticket" | "website" => {
                if !self.seen.insert(name.to_owned()) {
                    return Err(refuse(ExtractError::Duplicate));
                }
                if name == "ticket" {
                    value.clone_into(&mut self.form.ticket);
                } else {
                    value.clone_into(&mut self.form.website);
                }
            }
            _ => {
                let Some(field) = name.strip_prefix(crate::content::FIELD_PREFIX) else {
                    return Err(refuse(ExtractError::Unknown));
                };
                if self.form.values.len() >= MAX_VALUES {
                    return Err(refuse(ExtractError::Invalid("too many values")));
                }
                self.form.values.push((field.to_owned(), value.to_owned()));
            }
        }
        Ok(())
    }

    fn file(
        &mut self,
        _name: &str,
        _file: form_net::FileValue<'_>,
    ) -> Result<(), form_net::FormError> {
        Err(form_net::FormError::Extract {
            reason: form_net::ExtractError::WrongKind,
            field: None,
        })
    }

    fn finish(self) -> Result<Posted, form_net::FormError> {
        Ok(self.form)
    }
}

impl form_net::FromForm for Posted {
    type Builder = PostedBuilder;
}

/// One form's state: its limits, and how many submissions it keeps (read
/// from the store at the first submission, then counted).
struct FormState {
    decl: Arc<FormDecl>,
    aad: Vec<u8>,
    per_address: Attempts,
    pace: Pace,
    kept: Mutex<Option<usize>>,
}

impl FormState {
    fn ticket(&self, acc: &Accounts) -> Option<String> {
        seal(acc.keys.ticket_key(), &self.aad, &now_secs().to_be_bytes())
    }

    fn ticket_age(&self, acc: &Accounts, text: &str) -> Option<u64> {
        let plain = open(acc.keys.ticket_key(), &self.aad, text.trim())?;
        let shown = u64::from_be_bytes(<[u8; 8]>::try_from(&plain[..]).ok()?);
        Some(now_secs().saturating_sub(shown))
    }
}

/// The page, with what was typed and what was wrong.
fn page(
    acc: &Accounts,
    form: &FormState,
    cx: &mut NexCx<'_>,
    typed: &[(String, String)],
    errors: &[(String, String)],
    error: &str,
) -> web_net::Result {
    let d = &form.decl;
    cx.set_header("cache-control", "no-store");
    let sent = cx.query("sent")?.is_some();
    if !sent && web_net::Identity::csrf_binding(cx.identity()).is_none() {
        if cx.query("cookies")?.is_some() {
            cx.status(400);
            return cx.render(&acc.pages.declared_page(DeclaredForm {
                name: d.name.clone(),
                title: d.title.clone(),
                error: "Sending this form needs cookies. Please allow cookies for this site, then try again."
                    .to_owned(),
                ..DeclaredForm::default()
            }));
        }
        // The first visit: the pre-session cookie the form's token is bound
        // to, then the same page.
        let pre = crypt_io::generate_key().map_err(|_| web_net::Error::internal("random"))?;
        let pre: String = pre[..16].iter().map(|b| format!("{b:02x}")).collect();
        cx.set_header(
            "set-cookie",
            format!("{PRE_COOKIE}={pre}; Path=/; Secure; HttpOnly; SameSite=Lax"),
        );
        return cx.redirect(303, &format!("{}?cookies=1", d.path));
    }
    let fields = d
        .fields
        .iter()
        .map(|f| {
            let values: Vec<&str> = typed
                .iter()
                .filter(|(n, _)| *n == f.name)
                .map(|(_, v)| v.as_str())
                .collect();
            Arc::new(FormField {
                name: f.name.clone(),
                label: f.label.clone(),
                kind: f.kind.as_str().to_owned(),
                value: values.first().map_or_else(String::new, |v| (*v).to_owned()),
                required: f.required,
                help: f.help.clone(),
                error: errors
                    .iter()
                    .find(|(n, _)| *n == f.name)
                    .map_or_else(String::new, |(_, e)| e.clone()),
                options: f
                    .options
                    .iter()
                    .map(|o| Choice {
                        value: o.clone(),
                        selected: values.iter().any(|v| v.trim() == o),
                    })
                    .collect(),
            })
        })
        .collect();
    let view = DeclaredForm {
        name: d.name.clone(),
        title: d.title.clone(),
        intro: d.intro.clone(),
        action: cx.url(&d.path)?,
        csrf: if sent {
            String::new()
        } else {
            cx.csrf_token()?
        },
        ticket: if sent {
            String::new()
        } else {
            form.ticket(acc)
                .ok_or_else(|| web_net::Error::internal("form.seal"))?
        },
        submit: d.submit.clone(),
        error: error.to_owned(),
        sent,
        thanks: d.thanks.clone(),
        fields: Arc::new(fields),
    };
    cx.render(&acc.pages.declared_page(view))
}

/// The routes of every form the site declares.
pub(crate) fn routes(acc: &Accounts) -> Vec<NexRoute> {
    let mut out = Vec::new();
    for decl in acc.forms.all() {
        let state = Arc::new(FormState {
            aad: format!("wasp form ticket v1 {}", decl.name).into_bytes(),
            decl: decl.clone(),
            per_address: Attempts::default(),
            pace: Pace::default(),
            kept: Mutex::new(None),
        });
        let template = interned(decl.template.clone());

        let (s, f) = (acc.clone(), state.clone());
        out.push(
            get(decl.path.clone(), move |cx: &mut NexCx<'_>| {
                page(&s, &f, cx, &[], &[], "")
            })
            .public()
            .template(template)
            .name(interned(format!("form-{}", decl.name))),
        );

        let (s, f) = (acc.clone(), state);
        out.push(
            post(decl.path.clone(), move |cx: &mut NexCx<'_>| {
                submit(&s, &f, cx)
            })
            .public()
            .template(template)
            .name(interned(format!("form-{}-post", decl.name))),
        );
    }
    out
}

/// `POST <path>`.
fn submit(s: &Accounts, f: &FormState, cx: &mut NexCx<'_>) -> web_net::Result {
    let d = &f.decl;
    let posted: Posted = cx.form()?;
    let client = cx.request().client().addr();
    let from = client.map_or_else(|| "-".to_owned(), |a| a.to_string());
    let audit = |what: &'static str, detail: &str| {
        let detail = if detail.is_empty() {
            d.name.clone()
        } else {
            format!("{} {detail}", d.name)
        };
        crate::events::audit(s.auth.realm(), &from, what, &detail);
    };
    let now = Instant::now();
    if let Some(c) = client.map(address_key)
        && !f.per_address.admit(c, now, d.per_address, HOUR)
    {
        let wait = f.per_address.wait(c, now, HOUR).as_secs().max(1);
        cx.status(429);
        cx.set_header("retry-after", wait.to_string());
        audit("form_refused_address", "");
        return page(
            s,
            f,
            cx,
            &posted.values,
            &[],
            "Too many submissions from your address. Please try again later.",
        );
    }
    match f.ticket_age(s, &posted.ticket) {
        Some(age) if posted.website.is_empty() && age >= TICKET_MIN => {
            if age > TICKET_MAX {
                cx.status(422);
                return page(
                    s,
                    f,
                    cx,
                    &posted.values,
                    &[],
                    "The form was open too long. Please send it again.",
                );
            }
        }
        // A bot: thanked like a person, and nothing is kept.
        _ => {
            audit("form_refused_bot", "");
            return cx.redirect(303, &format!("{}?sent=1", d.path));
        }
    }
    let values = match check(d, &posted.values) {
        Ok(v) => v,
        Err(errors) => {
            cx.status(422);
            let n = errors.len();
            let error = if n == 1 {
                "One field needs a look.".to_owned()
            } else {
                format!("{n} fields need a look.")
            };
            return page(s, f, cx, &posted.values, &errors, &error);
        }
    };
    if let Err(wait) = f.pace.take(now, d.per_hour) {
        let secs = wait.as_secs().max(1);
        cx.status(503);
        cx.set_header("retry-after", secs.to_string());
        audit("form_refused_busy", "");
        let minutes = secs.div_ceil(60);
        return page(
            s,
            f,
            cx,
            &posted.values,
            &[],
            &format!(
                "Many submissions are coming in right now. Please try again in {minutes} minute{}.",
                if minutes == 1 { "" } else { "s" }
            ),
        );
    }
    let mut kept = f
        .kept
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let count = match *kept {
        Some(n) => n,
        None => s.auth.submissions(&d.name, d.keep).map_err(store)?.len(),
    };
    if count >= d.keep {
        *kept = Some(count);
        drop(kept);
        cx.status(503);
        audit("form_refused_full", "");
        return page(
            s,
            f,
            cx,
            &posted.values,
            &[],
            "This form can't take more submissions right now. Please try again later.",
        );
    }
    let id = crypt_io::generate_key().map_err(|_| web_net::Error::internal("random"))?;
    let submission = Submission {
        id: u128::from_be_bytes(<[u8; 16]>::try_from(&id[..16]).unwrap_or_default()),
        at_ms: SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX)),
        account: me(cx).ok().map(|u| u.0),
        status: crate::nex::STATUSES[0].to_owned(),
        values,
    };
    s.auth.add_submission(&d.name, &submission).map_err(store)?;
    *kept = Some(count + 1);
    drop(kept);
    audit("form_received", &format!("{:032x}", submission.id));
    cx.redirect(303, &format!("{}?sent=1", d.path))
}

form_net::form! {
    /// A status button or a delete button on one submission.
    struct SubmissionForm {
        submission: String,
        status: String,
    }
    ignore = ["csrf_token"];
}

/// The submission id a button posts: 32 hex digits.
fn submission_id(text: &str) -> Result<u128, web_net::Error> {
    let t = text.trim();
    u128::from_str_radix(t, 16)
        .ok()
        .filter(|_| t.len() == 32)
        .ok_or_else(|| web_net::Error::unprocessable("admin.form"))
}

/// The status a page or an export asks for: one of [`STATUSES`], or empty
/// for all.
fn status_asked(cx: &NexCx<'_>) -> Result<String, web_net::Error> {
    let asked = cx.query("status")?.unwrap_or_default();
    Ok(if STATUSES.contains(&asked.as_ref()) {
        asked.into_owned()
    } else {
        String::new()
    })
}

/// A CSV cell: quoted when it must be, and a value a spreadsheet would run
/// as a formula (`=`, `+`, `-`, `@`, a tab or a carriage return first) kept
/// as text with a leading `'`.
fn csv_cell(v: &str) -> String {
    let v = if v.starts_with(['=', '+', '-', '@', '\t', '\r']) {
        format!("'{v}")
    } else {
        v.to_owned()
    };
    if v.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", v.replace('"', "\"\""))
    } else {
        v
    }
}

/// The CSV of `rows`: a header of when, status, account and each field's
/// label, then a line each; a `multi`'s options joined by `; `.
fn csv(decl: &FormDecl, rows: &[(Submission, String)]) -> String {
    let mut out = String::new();
    let mut header = vec!["when".to_owned(), "status".to_owned(), "account".to_owned()];
    header.extend(decl.fields.iter().map(|f| f.label.clone()));
    out.push_str(
        &header
            .iter()
            .map(|h| csv_cell(h))
            .collect::<Vec<_>>()
            .join(","),
    );
    out.push_str("\r\n");
    for (sub, account) in rows {
        let mut line = vec![
            csv_cell(&when(
                SystemTime::UNIX_EPOCH + Duration::from_millis(sub.at_ms),
            )),
            csv_cell(&sub.status),
            csv_cell(account),
        ];
        for f in &decl.fields {
            let v = sub
                .values
                .iter()
                .find(|(n, _)| *n == f.name)
                .map_or("", |(_, v)| v.as_str());
            line.push(csv_cell(&v.replace('\n', "; ")));
        }
        out.push_str(&line.join(","));
        out.push_str("\r\n");
    }
    out
}

/// What a form's admin page or export lists.
struct Listed {
    /// The submissions shown, each with who sent it in words.
    rows: Vec<(Submission, String)>,
    /// Each status with how many submissions are in it.
    counts: Vec<(String, usize)>,
    /// Submissions kept, whatever their status.
    total: usize,
}

/// Form `decl`'s submissions with `status` (all when empty), each with who
/// sent it in words, and the count of each status.
fn listed(acc: &Accounts, decl: &FormDecl, status: &str) -> Result<Listed, web_net::Error> {
    let all = acc.auth.submissions(&decl.name, decl.keep).map_err(store)?;
    let counts = STATUSES
        .iter()
        .map(|s| {
            (
                (*s).to_owned(),
                all.iter().filter(|x| x.status == *s).count(),
            )
        })
        .collect();
    let total = all.len();
    let mut rows = Vec::new();
    // One look-up for each account, however many it sent.
    let mut names: std::collections::HashMap<u128, String> = std::collections::HashMap::new();
    for sub in all {
        if !status.is_empty() && sub.status != status {
            continue;
        }
        let account = match sub.account {
            Some(a) => match names.get(&a) {
                Some(n) => n.clone(),
                None => {
                    let n = crate::site_admin::who(acc, a)?;
                    names.insert(a, n.clone());
                    n
                }
            },
            None => String::new(),
        };
        rows.push((sub, account));
    }
    Ok(Listed {
        rows,
        counts,
        total,
    })
}

/// The admin routes, when the site declares forms.
pub(crate) fn admin_routes(acc: &Accounts) -> Vec<NexRoute> {
    if acc.forms.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    let s = acc.clone();
    out.push(
        get("/admin/forms", move |cx: &mut NexCx<'_>| {
            let user = me(cx)?;
            guard(cx);
            let mut list = Vec::new();
            for d in s.forms.all() {
                let all = s.auth.submissions(&d.name, d.keep).map_err(store)?;
                list.push(Arc::new(FormSummary {
                    name: d.name.clone(),
                    title: d.title.clone(),
                    path: cx.url(&d.path)?,
                    admin: cx.url(&format!("/admin/forms/{}", d.name))?,
                    total: i64::try_from(all.len()).unwrap_or(i64::MAX),
                    new: i64::try_from(all.iter().filter(|x| x.status == STATUSES[0]).count())
                        .unwrap_or(i64::MAX),
                }));
            }
            let view = crate::theme::Security {
                form_list: Arc::new(list),
                ..s.view(cx, user)?
            };
            cx.render_named("admin/forms", &s.pages.security_page("Forms", view))
        })
        .allow(ADMINING)
        .template("admin/forms")
        .name("admin-forms"),
    );
    for decl in acc.forms.all() {
        let base = format!("/admin/forms/{}", decl.name);

        let (s, d) = (acc.clone(), decl.clone());
        out.push(
            get(base.clone(), move |cx: &mut NexCx<'_>| {
                let user = me(cx)?;
                guard(cx);
                let status = status_asked(cx)?;
                let Listed {
                    rows,
                    counts,
                    total,
                } = listed(&s, &d, &status)?;
                let base = format!("/admin/forms/{}", d.name);
                let rows = rows
                    .into_iter()
                    .map(|(sub, account)| SubmissionView {
                        id: format!("{:032x}", sub.id),
                        when: when(SystemTime::UNIX_EPOCH + Duration::from_millis(sub.at_ms)),
                        account,
                        statuses: STATUSES
                            .iter()
                            .map(|x| Choice {
                                value: (*x).to_owned(),
                                selected: *x == sub.status,
                            })
                            .collect(),
                        cells: d
                            .fields
                            .iter()
                            .map(|f| Cell {
                                value: sub
                                    .values
                                    .iter()
                                    .find(|(n, _)| *n == f.name)
                                    .map_or_else(String::new, |(_, v)| v.clone()),
                            })
                            .collect(),
                        status: sub.status,
                    })
                    .collect();
                let export = if status.is_empty() {
                    cx.url(&format!("{base}/export.csv"))?
                } else {
                    cx.url(&format!("{base}/export.csv?status={status}"))?
                };
                let admin = FormAdmin {
                    name: d.name.clone(),
                    title: d.title.clone(),
                    filters: counts
                        .into_iter()
                        .map(|(value, count)| StatusCount {
                            selected: value == status,
                            value,
                            count: i64::try_from(count).unwrap_or(i64::MAX),
                        })
                        .collect(),
                    columns: d
                        .fields
                        .iter()
                        .map(|f| Cell {
                            value: f.label.clone(),
                        })
                        .collect(),
                    rows,
                    total: i64::try_from(total).unwrap_or(i64::MAX),
                    set_status: cx.url(&format!("{base}/status"))?,
                    delete: cx.url(&format!("{base}/delete"))?,
                    export,
                    here: cx.url(&base)?,
                    status,
                };
                let view = crate::theme::Security {
                    form_admin: Some(Arc::new(admin)),
                    ..s.view(cx, user)?
                };
                cx.render_named(
                    "admin/form-submissions",
                    &s.pages.security_page(&d.title, view),
                )
            })
            .allow(ADMINING)
            .template("admin/form-submissions")
            .name(interned(format!("admin-form-{}", decl.name))),
        );

        let (s, d) = (acc.clone(), decl.clone());
        out.push(
            get(format!("{base}/export.csv"), move |cx: &mut NexCx<'_>| {
                let user = me(cx)?;
                let status = status_asked(cx)?;
                let rows = listed(&s, &d, &status)?.rows;
                crate::events::audit(
                    s.auth.realm(),
                    &format!("{:032x}", user.0),
                    "form_exported",
                    &format!("{} {}", d.name, rows.len()),
                );
                cx.set_header("cache-control", "no-store");
                cx.set_header(
                    "content-disposition",
                    format!("attachment; filename=\"{}.csv\"", d.name),
                );
                let body = csv(&d, &rows);
                cx.bytes(200, "text/csv; charset=utf-8", body.as_bytes())
            })
            .allow(ADMINING)
            .name(interned(format!("admin-form-{}-export", decl.name))),
        );

        let (s, d) = (acc.clone(), decl.clone());
        out.push(
            post(format!("{base}/status"), move |cx: &mut NexCx<'_>| {
                let user = me(cx)?;
                let form: SubmissionForm = cx.form()?;
                let id = submission_id(&form.submission)?;
                let status = form.status.trim();
                if !STATUSES.contains(&status) {
                    return Err(web_net::Error::unprocessable("admin.form.status"));
                }
                if s.auth
                    .set_submission_status(&d.name, id, status)
                    .map_err(store)?
                {
                    crate::events::audit(
                        s.auth.realm(),
                        &format!("{:032x}", user.0),
                        "form_status",
                        &format!("{} {id:032x} {status}", d.name),
                    );
                }
                cx.redirect(303, &format!("/admin/forms/{}", d.name))
            })
            .allow(ADMINING)
            .template("admin/form-submissions")
            .name(interned(format!("admin-form-{}-status", decl.name))),
        );

        let (s, d) = (acc.clone(), decl.clone());
        out.push(
            post(format!("{base}/delete"), move |cx: &mut NexCx<'_>| {
                let user = me(cx)?;
                let form: SubmissionForm = cx.form()?;
                let id = submission_id(&form.submission)?;
                if s.auth.remove_submission(&d.name, id).map_err(store)? {
                    crate::events::audit(
                        s.auth.realm(),
                        &format!("{:032x}", user.0),
                        "form_deleted",
                        &format!("{} {id:032x}", d.name),
                    );
                }
                cx.redirect(303, &format!("/admin/forms/{}", d.name))
            })
            .allow(ADMINING)
            .template("admin/form-submissions")
            .name(interned(format!("admin-form-{}-delete", decl.name))),
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn csv_cells_are_quoted_and_never_run_as_formulas() {
        assert_eq!(csv_cell("Fast Boats"), "Fast Boats");
        assert_eq!(csv_cell("a, b"), "\"a, b\"");
        assert_eq!(csv_cell("say \"hi\""), "\"say \"\"hi\"\"\"");
        assert_eq!(csv_cell("=HYPERLINK(1)"), "'=HYPERLINK(1)");
        assert_eq!(csv_cell("-1+2"), "'-1+2");
        assert_eq!(csv_cell("@x"), "'@x");
        assert_eq!(csv_cell("two\nlines"), "\"two\nlines\"");
    }
}
