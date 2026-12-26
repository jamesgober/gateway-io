//! The admin pages for watching a site: the audit log on every site with
//! accounts (G-118), and on a site with a messenger what people reported
//! (G-116) and the files it keeps (G-118). Administrators only.
//!
//! | Path | What |
//! |---|---|
//! | `GET /admin/audit?user=..&action=..&from=..` | the site's audit lines, the newest first, 100 a page |
//! | `GET /admin/reports` | the reports waiting, the newest first |
//! | `POST /admin/reports/dismiss` | `report`: closes it, nothing done |
//! | `POST /admin/reports/ban` | `report`, `confirm`: bans the account from the whole site and closes every report on it |
//! | `GET /admin/files` | the realm's blob store: files, bytes, waiting to be swept |
//! | `GET /admin/messages?account=..` | one account's latest messages in the rooms, the newest first; never private messages or groups |
//!
//! Every change is an audit line. A report on an account that was removed
//! since leaves nothing to decide, and goes when the page is next shown.
//! The audit page reads only the lines that name this site's realm, so on
//! a process serving several sites no admin sees another's.

use std::sync::Arc;
use std::time::{Duration, SystemTime};

use wasp_core::UserId;
use web_net::form_net;
use web_net::{get, post};

use crate::chat::{Banned, Chat};
use crate::site_account::{ADMINING, Accounts, guard, me, store, when};
use crate::site_nex::{NexCx, NexRoute};
use crate::theme::{AuditView, Choice, ReportView};

/// Audit lines on one page.
const AUDIT_PAGE: usize = 100;

/// The longest `user` filter read.
const USER_MAX: usize = 200;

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
pub(crate) fn who(s: &Accounts, account: u128) -> Result<String, web_net::Error> {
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
            account_id: format!("{:032x}", r.account),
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

/// An audit line's `by` or `account` in words: an account id becomes its
/// name and email when the site knows it; anything else stays as written.
fn named(s: &Accounts, text: &str) -> Result<String, web_net::Error> {
    match u128::from_str_radix(text, 16) {
        Ok(id) if text.len() == 32 => {
            let user = UserId(id);
            let email = s.auth.identifier_of(user).map_err(store)?;
            let name = s.auth.display_name(user).map_err(store)?;
            Ok(match (name, email) {
                (Some(n), Some(e)) if !n.is_empty() => format!("{n} ({e})"),
                (_, Some(e)) => e,
                _ => text.to_owned(),
            })
        }
        _ => Ok(text.to_owned()),
    }
}

/// `text` for a URL's query.
fn query_value(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for b in text.bytes() {
        if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn audit_page(s: &Accounts, cx: &mut NexCx<'_>, user: UserId) -> web_net::Result {
    guard(cx);
    let query = |cx: &mut NexCx<'_>, k: &str| -> Result<String, web_net::Error> {
        Ok(cx
            .query(k)?
            .map(|v| v.trim().chars().take(USER_MAX).collect())
            .unwrap_or_default())
    };
    let who = query(cx, "user")?;
    let action = query(cx, "action")?;
    let from = query(cx, "from")?.parse().ok();
    let paged = from.is_some();
    // An email the site knows also finds the lines that name its id.
    let mut ids = Vec::new();
    if who.contains('@')
        && let Some(id) = s.auth.known(&who).map_err(store)?
    {
        ids.push(format!("{:032x}", id.0));
    }
    let found = match crate::events::audit_folder() {
        Some(folder) => crate::audit::read_back(
            folder,
            &crate::audit::Query {
                realm: s.auth.realm().to_owned(),
                user: who.clone(),
                ids,
                action: action.clone(),
                from,
                limit: AUDIT_PAGE,
            },
        )
        .map_err(|e| {
            let _ = e;
            web_net::Error::internal("admin.audit_files")
        })?,
        None => crate::audit::Found::default(),
    };
    let mut lines = Vec::with_capacity(found.entries.len());
    for e in found.entries {
        lines.push(Arc::new(AuditView {
            when: when(SystemTime::UNIX_EPOCH + Duration::from_secs(e.at)),
            by: named(s, &e.by)?,
            action: e.action,
            account: named(s, &e.account)?,
            detail: e.detail,
            from: e.from,
        }));
    }
    let mut actions: Vec<Arc<Choice>> = found
        .actions
        .iter()
        .map(|a| {
            Arc::new(Choice {
                value: a.clone(),
                selected: *a == action,
            })
        })
        .collect();
    if !action.is_empty() && !found.actions.contains(&action) {
        actions.push(Arc::new(Choice {
            value: action.clone(),
            selected: true,
        }));
    }
    let base = cx.url("/admin/audit")?;
    let filter = format!("user={}&action={}", query_value(&who), query_value(&action));
    let view = crate::theme::Security {
        audit: Arc::new(lines),
        audit_user: who,
        audit_action: action,
        audit_actions: Arc::new(actions),
        audit_older: found
            .more
            .map(|c| format!("{base}?{filter}&from={}", query_value(&c.to_string())))
            .unwrap_or_default(),
        audit_newest: if paged {
            format!("{base}?{filter}")
        } else {
            String::new()
        },
        ..s.view(cx, user)?
    };
    cx.render_named("admin/audit", &s.pages.security_page("Audit log", view))
}

/// Bytes in words: `512 bytes`, `3.4 KB`, `12.0 MB`, `1.2 GB`.
fn bytes(n: u64) -> String {
    #[allow(clippy::cast_precision_loss)]
    let f = n as f64;
    if n < 1024 {
        format!("{n} bytes")
    } else if n < 1024 * 1024 {
        format!("{:.1} KB", f / 1024.0)
    } else if n < 1024 * 1024 * 1024 {
        format!("{:.1} MB", f / (1024.0 * 1024.0))
    } else {
        format!("{:.1} GB", f / (1024.0 * 1024.0 * 1024.0))
    }
}

fn files_page(s: &Accounts, chat: &Chat, cx: &mut NexCx<'_>, user: UserId) -> web_net::Result {
    guard(cx);
    let usage = chat.file_usage().map_err(|e| {
        let _ = e;
        web_net::Error::internal("admin.files")
    })?;
    let settings = &chat.settings().files;
    let mut view = crate::theme::Security {
        ..s.view(cx, user)?
    };
    if let Some((usage, waiting)) = usage {
        view.files_on = true;
        view.file_count = i64::try_from(usage.blobs).unwrap_or(i64::MAX);
        view.file_bytes = bytes(usage.bytes);
        view.file_waiting = i64::try_from(waiting).unwrap_or(i64::MAX);
        view.file_max = bytes(settings.max_bytes);
        view.file_quota = bytes(settings.quota_bytes);
    }
    cx.render_named("admin/files", &s.pages.security_page("Files", view))
}

/// `/admin/status`: this site's people online and the process's numbers.
/// It reloads itself every ten seconds.
fn status_page(s: &Accounts, cx: &mut NexCx<'_>, user: UserId) -> web_net::Result {
    guard(cx);
    cx.set_header("refresh", "10");
    let mut view = crate::theme::Security {
        ..s.view(cx, user)?
    };
    if let Some(chat) = &s.chat {
        let (people, conns) = chat.online_now();
        view.status_online = format!(
            "{people} {} with the chat open ({conns} {})",
            if people == 1 { "person" } else { "people" },
            if conns == 1 {
                "connection"
            } else {
                "connections"
            }
        );
    }
    if let Some(n) = crate::status::snapshot() {
        view.status_on = true;
        view.status_requests = n.per_minute.map_or_else(
            || "measuring: a minute of readings is not in yet".to_owned(),
            |r| format!("{r} a minute"),
        );
        view.status_served = match (n.total, n.times) {
            (Some(t), Some((p50, p99))) => format!(
                "{t} since it started; typically {} ms, the slowest 1% over {} ms",
                p50.as_millis().max(1),
                p99.as_millis().max(1)
            ),
            (Some(t), None) => format!("{t} since it started"),
            _ => "not yet".to_owned(),
        };
        view.status_memory = match (n.memory, n.peak) {
            (Some(m), Some(p)) => format!("{} now, {} at most", bytes(m), bytes(p)),
            (Some(m), None) => bytes(m),
            _ => "the system does not say".to_owned(),
        };
        view.status_uptime = format!(
            "{} (since {})",
            crate::status::words(n.uptime),
            crate::site_account::when(n.started)
        );
        view.status_restart = n.last_start;
    }
    view.status_build = crate::format::build();
    view.status_formats = crate::format::readout()
        .into_iter()
        .map(|(name, state)| format!("{name}: {state}"))
        .collect::<Vec<_>>()
        .join("; ");
    if let Some(mail) = &s.mail {
        let (bad, said) = crate::mail_health::report(&mail.from, mail.bounces.as_deref());
        let (near, resets) = s.reset_mail.status();
        view.status_mail = format!("{said} {resets}");
        view.status_mail_bad = bad || near;
    }
    cx.render_named("admin/status", &s.pages.security_page("Status", view))
}

/// The audit log and status routes, on every site with accounts.
pub(crate) fn audit_routes(acc: &Accounts) -> Vec<NexRoute> {
    let s = acc.clone();
    let audit: NexRoute = get("/admin/audit", move |cx: &mut NexCx<'_>| {
        let user = me(cx)?;
        audit_page(&s, cx, user)
    })
    .allow(ADMINING)
    .template("admin/audit")
    .name("admin-audit");
    let s = acc.clone();
    let status: NexRoute = get("/admin/status", move |cx: &mut NexCx<'_>| {
        let user = me(cx)?;
        status_page(&s, cx, user)
    })
    .allow(ADMINING)
    .template("admin/status")
    .name("admin-status");
    vec![audit, status]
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

    let (s, c) = (acc.clone(), chat.clone());
    let files: NexRoute = get("/admin/files", move |cx: &mut NexCx<'_>| {
        let user = me(cx)?;
        files_page(&s, &c, cx, user)
    })
    .allow(ADMINING)
    .template("admin/files")
    .name("admin-files");

    let (s, c) = (acc.clone(), chat.clone());
    let ban: NexRoute = post("/admin/reports/ban", move |cx: &mut NexCx<'_>| {
        let user = me(cx)?;
        let form: ReportForm = cx.form()?;
        let id = report_id(&form)?;
        if !form.confirm {
            cx.status(422);
            return page(&s, &c, cx, user, "Tick the box to confirm the ban.", "");
        }
        // Decided on the caller's rights as the store has them now, held
        // until the ban is written.
        let _admin = crate::nex::AdminChanges::take();
        if !s.auth.may_admin(user).map_err(store)? {
            return Err(web_net::Error::forbidden("admin.not_allowed"));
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

    let (s, c) = (acc.clone(), chat);
    let messages: NexRoute = get("/admin/messages", move |cx: &mut NexCx<'_>| {
        let user = me(cx)?;
        messages_page(&s, &c, cx, user)
    })
    .allow(ADMINING)
    .template("admin/messages")
    .name("admin-messages");

    vec![list, dismiss, ban, files, messages]
}

/// `/admin/messages?account=<id>`: one account's latest messages in the
/// chat's rooms, to help an admin decide about a report. Never private
/// messages or groups.
fn messages_page(s: &Accounts, chat: &Chat, cx: &mut NexCx<'_>, user: UserId) -> web_net::Result {
    guard(cx);
    let asked = cx.query("account")?.unwrap_or_default();
    let asked = asked.trim();
    let account = u128::from_str_radix(asked, 16)
        .ok()
        .filter(|_| asked.len() == 32)
        .ok_or_else(|| web_net::Error::not_found("admin.messages"))?;
    let (found, complete) = chat.recent_by(account).map_err(store)?;
    let at = |ms: u64| when(SystemTime::UNIX_EPOCH + Duration::from_millis(ms));
    let mut recent = Vec::with_capacity(found.len());
    for (room, m) in found {
        let earlier = chat
            .earlier(&m)
            .map_err(store)?
            .into_iter()
            .map(|(ms, text)| Arc::new(crate::theme::EarlierView { when: at(ms), text }))
            .collect();
        recent.push(Arc::new(crate::theme::RecentView {
            when: at(m.at_ms),
            room,
            text: m.body.iter().map(|x| x.text.as_str()).collect(),
            edited: m.edited_ms > 0,
            earlier: Arc::new(earlier),
        }));
    }
    let view = crate::theme::Security {
        recent_who: who(s, account)?,
        recent: Arc::new(recent),
        recent_more: !complete,
        ..s.view(cx, user)?
    };
    cx.render_named(
        "admin/messages",
        &s.pages.security_page("Room messages", view),
    )
}
