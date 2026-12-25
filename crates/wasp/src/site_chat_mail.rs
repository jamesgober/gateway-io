//! Mail about chat messages someone missed (G-145): the site's side of
//! [`crate::chat::missed`]. It knows the address, whether the account
//! wants the mail, the switch on the account page, and the one-click
//! link in every mail that turns it off without signing in.

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use wasp_core::UserId;
use web_net::form_net;
use web_net::{get, post};

use crate::chat::Chat;
use crate::chat::missed::{Mailer, Missed};
use crate::nex::NexAuth;
use crate::site::{Mail, SiteSettings};
use crate::site_account::{Accounts, CookieKeys, SIGNED_IN, open, seal, store};
use crate::site_nex::{NexCx, NexRoute};
use crate::theme::Form;

/// The off link's AAD, with the realm after it: nothing else sealed with
/// the same key opens as one.
const OFF_AAD: &[u8] = b"wasp chat mail off v1 ";

/// How long an off link works: long enough for an old mail.
const OFF_MS: u64 = 180 * 24 * 3_600_000;

/// Where an off link goes.
const OFF_PATH: &str = "/chat-mail/off";

/// What a dead off link says.
const OFF_DEAD: &str =
    "That link is too old or isn't right. You can turn email alerts off on your account page.";

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

fn off_aad(realm: &str) -> Vec<u8> {
    let mut aad = OFF_AAD.to_vec();
    aad.extend_from_slice(realm.as_bytes());
    aad
}

/// An off link's token for `user`, made at `made`.
fn off_token(keys: &CookieKeys, realm: &str, user: UserId, made: u64) -> Option<String> {
    let mut plain = [0u8; 24];
    plain[..16].copy_from_slice(&user.0.to_be_bytes());
    plain[16..].copy_from_slice(&made.to_be_bytes());
    seal(keys.ticket_key(), &off_aad(realm), &plain)
}

/// The account an off link is for, when it is one of this realm's and not
/// too old at `now`.
fn read_off(keys: &CookieKeys, realm: &str, text: &str, now: u64) -> Option<UserId> {
    let plain = open(keys.ticket_key(), &off_aad(realm), text.trim())?;
    if plain.len() != 24 {
        return None;
    }
    let user = UserId(u128::from_be_bytes(plain[..16].try_into().ok()?));
    let made = u64::from_be_bytes(plain[16..].try_into().ok()?);
    (made <= now.saturating_add(60_000) && now.saturating_sub(made) < OFF_MS).then_some(user)
}

/// Mails an account of the realm through the site's `sendmail`.
struct SiteMailer {
    auth: NexAuth,
    keys: CookieKeys,
    mail: Mail,
    /// The site's name, for the subject.
    site: String,
    /// `https://<host><base>`.
    origin: String,
    /// Where the chat page is, from the origin.
    chat: String,
}

/// The longest name put in a mail line.
const NAME_MAX: usize = 64;

/// `name` as one plain line: no control characters, not too long.
fn line(name: &str) -> String {
    let clean: String = name
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let clean = clean.trim();
    if clean.chars().count() > NAME_MAX {
        let mut short: String = clean.chars().take(NAME_MAX).collect();
        short.push_str("...");
        short
    } else {
        clean.to_owned()
    }
}

/// The mail's body for `name`, who missed `missed`; `off` turns these mails
/// off in one click.
fn body(name: &str, site: &str, chat: &str, off: &str, missed: &[Missed]) -> String {
    let mut out = format!(
        "Hi {},\n\nWhile you were away on {}:\n\n",
        line(name),
        line(site)
    );
    for m in missed {
        let l = match m {
            Missed::Direct(who) => format!("- {} sent you a message", line(who)),
            Missed::Group(group) => format!("- New messages in the group {}", line(group)),
            Missed::Mention(room) => format!("- You were mentioned in the room {}", line(room)),
        };
        out.push_str(&l);
        out.push('\n');
    }
    out.push_str(&format!(
        "\nRead them here: {chat}\n\nWe mail you at most once until you come back. To stop these mails: {off}\n(You can also turn them off or on again on your account page.)\n"
    ));
    out
}

impl Mailer for SiteMailer {
    fn mail(&self, account: u128, missed: &[Missed]) -> bool {
        let user = UserId(account);
        if !self.auth.chat_mail_on(user).unwrap_or(false) {
            return false;
        }
        let Ok(Some(to)) = self.auth.identifier_of(user) else {
            return false;
        };
        let name = self
            .auth
            .display_name(user)
            .ok()
            .flatten()
            .unwrap_or_else(|| "there".to_owned());
        let subject = format!("New messages on {}", line(&self.site));
        let Some(token) = off_token(&self.keys, self.auth.realm(), user, now_ms()) else {
            return false;
        };
        let off = format!("{}{OFF_PATH}?t={token}", self.origin);
        let text = crate::site_email::mail_text(
            &self.mail,
            &to,
            &subject,
            &body(&name, &self.site, &self.chat, &off, missed),
        );
        let Some(text) = text else {
            return false;
        };
        // One click, as mail providers ask of bulk senders (RFC 8058).
        let text = format!(
            "List-Unsubscribe: <{off}>\nList-Unsubscribe-Post: List-Unsubscribe=One-Click\n{text}"
        );
        match crate::site_forgot::send(&self.mail, &text) {
            Ok(()) => {
                let who = format!("{account:032x}");
                crate::events::audit_with(
                    self.auth.realm(),
                    "chat",
                    "chat_mail_sent",
                    &who,
                    &missed.len().to_string(),
                );
                true
            }
            Err(why) => {
                crate::events::warn(format!("a chat mail to {to} was not sent: {why}"));
                false
            }
        }
    }
}

/// Whether the site mails about missed messages: it has mail, a host to
/// link to, and the messenger with `chat.mail_after_minutes` above 0.
pub(crate) fn offered(settings: &SiteSettings, chat: Option<&Arc<Chat>>) -> bool {
    settings.mail.is_some()
        && !settings.hosts.is_empty()
        && chat.is_some_and(|c| c.settings().mail_after_minutes > 0)
}

/// Starts the mail for `chat` from this site, when [`offered`]. The first
/// site of a realm that offers it is the one the mail links to.
pub(crate) fn start(
    auth: &NexAuth,
    keys: &CookieKeys,
    settings: &SiteSettings,
    chat: Option<&Arc<Chat>>,
    chat_path: &str,
) {
    let (Some(chat), Some(mail), Some(host)) = (chat, &settings.mail, settings.hosts.first())
    else {
        return;
    };
    if !offered(settings, Some(chat)) {
        return;
    }
    let name = crate::hosts::normalize(host);
    let scheme = if name == "localhost" || name.ends_with(".localhost") {
        "http"
    } else {
        "https"
    };
    let origin = format!("{scheme}://{host}{}", settings.base.trim_end_matches('/'));
    chat.mail_missed(Arc::new(SiteMailer {
        auth: auth.clone(),
        keys: keys.clone(),
        mail: mail.clone(),
        site: settings.name.clone(),
        chat: format!("{origin}{chat_path}"),
        origin,
    }));
}

form_net::form! {
    /// The switch: `on` is `1` or `0`.
    struct SwitchForm {
        on: String,
    }
    ignore = ["csrf_token"];
}

/// The off link's page: `notice` once done, else a button that posts the
/// link (a mail scanner opening the link changes nothing), or `error`.
fn off_page(
    acc: &Accounts,
    cx: &mut NexCx<'_>,
    action: &str,
    notice: &str,
    error: &str,
) -> web_net::Result {
    cx.set_header("cache-control", "no-store");
    cx.set_header("referrer-policy", "no-referrer");
    let form = Form {
        action: action.to_owned(),
        notice: notice.to_owned(),
        error: error.to_owned(),
        ..Form::default()
    };
    cx.render(&acc.pages.page("Email alerts", None, "", Some(form)))
}

/// `POST /account/chat-mail` (`on=1` or `on=0`), and the off link:
/// `GET /chat-mail/off?t=` shows a button, `POST` turns the mail off (a
/// mail program's one click posts it).
pub(crate) fn routes(acc: &Accounts) -> Vec<NexRoute> {
    if acc.chat.is_none() || acc.mail.is_none() {
        return Vec::new();
    }
    let s = acc.clone();
    let switch: NexRoute = post("/account/chat-mail", move |cx: &mut NexCx<'_>| {
        let user = match cx.identity().identity.subject() {
            wasp_core::Subject::User(u) => u,
            _ => return Err(web_net::Error::internal("account: not signed in")),
        };
        let form: SwitchForm = cx.form()?;
        let on = form.on == "1";
        s.auth.set_chat_mail(user, on).map_err(store)?;
        let who = s.who(user);
        crate::events::audit_with(
            s.auth.realm(),
            &who,
            "chat_mail_changed",
            &who,
            if on { "on" } else { "off" },
        );
        cx.redirect(
            303,
            if on {
                "/account?mail=1"
            } else {
                "/account?mail=0"
            },
        )
    })
    .allow(SIGNED_IN)
    .name("account-chat-mail");

    let s = acc.clone();
    let ask: NexRoute = get(OFF_PATH, move |cx: &mut NexCx<'_>| {
        let tok = cx.query("t")?.unwrap_or_default().into_owned();
        if read_off(&s.keys, s.auth.realm(), &tok, now_ms()).is_none() {
            cx.status(410);
            return off_page(&s, cx, "", "", OFF_DEAD);
        }
        let action = format!("{}?t={tok}", cx.url(OFF_PATH)?);
        off_page(&s, cx, &action, "", "")
    })
    .public()
    .template("email-alerts")
    .name("chat-mail-off-ask");

    let s = acc.clone();
    let off: NexRoute = post(OFF_PATH, move |cx: &mut NexCx<'_>| {
        let tok = cx.query("t")?.unwrap_or_default().into_owned();
        let Some(user) = read_off(&s.keys, s.auth.realm(), &tok, now_ms()) else {
            cx.status(410);
            return off_page(&s, cx, "", "", OFF_DEAD);
        };
        if s.auth.exists(user).map_err(store)? {
            s.auth.set_chat_mail(user, false).map_err(store)?;
            let who = s.who(user);
            crate::events::audit_with(s.auth.realm(), "link", "chat_mail_changed", &who, "off");
        }
        off_page(
            &s,
            cx,
            "",
            "Email alerts are off. You can turn them on again on your account page.",
            "",
        )
    })
    .public()
    .csrf_exempt("the sealed link from the mail is the credential, and it can only turn mail off")
    .template("email-alerts")
    .name("chat-mail-off");
    vec![switch, ask, off]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_mail_says_who_and_where_and_never_breaks_a_line() {
        let b = body(
            "Ann\r\nBcc: x@example.com",
            "wchat",
            "https://chat.example/chat",
            "https://chat.example/chat-mail/off?t=ab",
            &[
                Missed::Direct("Bob".to_owned()),
                Missed::Group("Team\nX".to_owned()),
                Missed::Mention("Lobby".to_owned()),
            ],
        );
        assert!(b.starts_with("Hi Ann  Bcc: x@example.com,\n"), "{b}");
        assert!(b.contains("- Bob sent you a message\n"));
        assert!(b.contains("- New messages in the group Team X\n"));
        assert!(b.contains("- You were mentioned in the room Lobby\n"));
        assert!(b.contains("Read them here: https://chat.example/chat\n"));
        assert!(b.contains("To stop these mails: https://chat.example/chat-mail/off?t=ab\n"));
        assert_eq!(line(&"x".repeat(100)).chars().count(), NAME_MAX + 3);
    }

    #[test]
    fn an_off_link_is_for_its_account_and_realm_and_grows_old() {
        use crypt_io::Zeroizing;
        let k = CookieKeys::new(
            Zeroizing::new([7u8; 32]),
            Zeroizing::new([9u8; 32]),
            Zeroizing::new([5u8; 32]),
        );
        let t = off_token(&k, "users", UserId(42), 1_000_000).expect("token");
        assert_eq!(read_off(&k, "users", &t, 1_000_000), Some(UserId(42)));
        assert_eq!(
            read_off(&k, "users", &t, 1_000_000 + OFF_MS - 1),
            Some(UserId(42))
        );
        assert!(
            read_off(&k, "users", &t, 1_000_000 + OFF_MS).is_none(),
            "too old"
        );
        assert!(
            read_off(&k, "users", &t, 1_000_000 - 120_000).is_none(),
            "from the future"
        );
        assert!(
            read_off(&k, "staff", &t, 1_000_000).is_none(),
            "another realm"
        );
        let other = CookieKeys::new(
            Zeroizing::new([8u8; 32]),
            Zeroizing::new([9u8; 32]),
            Zeroizing::new([5u8; 32]),
        );
        assert!(
            read_off(&other, "users", &t, 1_000_000).is_none(),
            "another key"
        );
        let mut bad = t.clone().into_bytes();
        bad[40] = if bad[40] == b'0' { b'1' } else { b'0' };
        let bad = String::from_utf8(bad).expect("hex");
        assert!(read_off(&k, "users", &bad, 1_000_000).is_none(), "changed");
        assert!(read_off(&k, "users", "zz", 1_000_000).is_none());
    }
}
