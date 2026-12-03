//! The admin pages of a site with a messenger (G-116): what people
//! reported, with a button to dismiss each report or ban the account.
//!
//! | Path | What |
//! |---|---|
//! | `GET /admin/reports` | the reports waiting, the newest first |
//! | `POST /admin/reports/dismiss` | `report`: closes it, nothing done |
//! | `POST /admin/reports/ban` | `report`, `confirm`: bans the account from the whole site and closes every report on it |
//!
//! Every change is an audit line. A report on an account that was removed
//! since leaves nothing to decide, and goes when the page is next shown.

use std::sync::Arc;
use std::time::{Duration, SystemTime};

use wasp_core::UserId;
use web_net::form_net;
use web_net::{get, post};

use crate::chat::{Banned, Chat};
use crate::site_account::{ADMINING, Accounts, guard, me, store, when};
use crate::site_nex::{NexCx, NexRoute};
use crate::theme::ReportView;

form_net::form! {
    /// A button on one report.
    struct ReportForm {
        report: String,
        confirm: bool,
    }
    ignore = ["csrf_token"];
}

/// An account in words: its name and email, or its id when the site no
/// longer knows it.
fn who(s: &Accounts, account: u128) -> Result<String, web_net::Error> {
    let user = UserId(account);
    let email = s.auth.identifier_of(user).map_err(store)?;
    let name = s.auth.display_name(user).map_err(store)?;
    Ok(match (name, email) {
        (Some(n), Some(e)) if !n.is_empty() => format!("{n} ({e})"),
        (_, Some(e)) => e,
        _ => format!("a removed account ({account:032x})"),
    })
}

fn page(
    s: &Accounts,
    chat: &Chat,
    cx: &mut NexCx<'_>,
    user: UserId,
    error: &str,
    notice: &str,
) -> web_net::Result {
    guard(cx);
    let mut reports = Vec::new();
    for r in chat.reports().map_err(store)? {
        if s.auth
            .identifier_of(UserId(r.account))
            .map_err(store)?
            .is_none()
        {
            chat.drop_report(r.id).map_err(store)?;
            continue;
        }
        reports.push(Arc::new(ReportView {
            id: format!("{:032x}", r.id),
            when: when(SystemTime::UNIX_EPOCH + Duration::from_millis(r.at_ms)),
            by: who(s, r.by)?,
            account: who(s, r.account)?,
            place: r.conversation.map(|c| chat.place(&c)).unwrap_or_default(),
            excerpt: r.excerpt,
            reason: r.reason,
            admin: chat.is_admin(r.account),
        }));
    }
    let view = crate::theme::Security {
        error: error.to_owned(),
        notice: notice.to_owned(),
        reports: Arc::new(reports),
        dismiss: cx.url("/admin/reports/dismiss")?,
        ban: cx.url("/admin/reports/ban")?,
        ..s.view(cx, user)?
    };
    cx.render_named("admin/reports", &s.pages.security_page("Reports", view))
}

/// The report a form names.
fn report_id(form: &ReportForm) -> Result<u128, web_net::Error> {
    let id = form.report.trim();
    u128::from_str_radix(id, 16)
        .ok()
        .filter(|_| id.len() == 32)
        .ok_or_else(|| web_net::Error::unprocessable("admin.report"))
}

/// The reports routes, when the site has a messenger.
pub(crate) fn routes(acc: &Accounts) -> Vec<NexRoute> {
    let Some(chat) = acc.chat.clone() else {
        return Vec::new();
    };
    let (s, c) = (acc.clone(), chat.clone());
    let list: NexRoute = get("/admin/reports", move |cx: &mut NexCx<'_>| {
        let user = me(cx)?;
        page(&s, &c, cx, user, "", "")
    })
    .allow(ADMINING)
    .template("admin/reports")
    .name("admin-reports");

    let c = chat.clone();
    let dismiss: NexRoute = post("/admin/reports/dismiss", move |cx: &mut NexCx<'_>| {
        let user = me(cx)?;
        let form: ReportForm = cx.form()?;
        let id = report_id(&form)?;
        c.dismiss_report(user.0, id).map_err(store)?;
        cx.redirect(303, "/admin/reports")
    })
    .allow(ADMINING)
    .template("admin/reports")
    .name("admin-reports-dismiss");

    let (s, c) = (acc.clone(), chat);
    let ban: NexRoute = post("/admin/reports/ban", move |cx: &mut NexCx<'_>| {
        let user = me(cx)?;
        let form: ReportForm = cx.form()?;
        let id = report_id(&form)?;
        if !form.confirm {
            cx.status(422);
            return page(&s, &c, cx, user, "Tick the box to confirm the ban.", "");
        }
        let error = match c.ban_reported(user.0, id).map_err(store)? {
            Banned::Done | Banned::NoReport => return cx.redirect(303, "/admin/reports"),
            Banned::Admin => "An admin is never banned from here.",
            Banned::Failed => "The account could not be banned now. Try again shortly.",
        };
        cx.status(422);
        page(&s, &c, cx, user, error, "")
    })
    .allow(ADMINING)
    .template("admin/reports")
    .name("admin-reports-ban");

    vec![list, dismiss, ban]
}
