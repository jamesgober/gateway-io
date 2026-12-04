//! Mail about chat messages someone missed (G-145): the site's side of
//! [`crate::chat::missed`]. It knows the address, whether the account
//! wants the mail, and the switch on the account page.

use std::sync::Arc;

use wasp_core::UserId;
use web_net::form_net;
use web_net::post;

use crate::chat::Chat;
use crate::chat::missed::{Mailer, Missed};
use crate::nex::NexAuth;
use crate::site::{Mail, SiteSettings};
use crate::site_account::{Accounts, SIGNED_IN, store};
use crate::site_nex::{NexCx, NexRoute};

/// Mails an account of the realm through the site's `sendmail`.
struct SiteMailer {
    auth: NexAuth,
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

/// The mail's body for `name`, who missed `missed`.
fn body(name: &str, site: &str, chat: &str, account: &str, missed: &[Missed]) -> String {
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
        "\nRead them here: {chat}\n\nWe mail you at most once until you come back. To stop these mails, turn them off on your account page: {account}\n"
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
        let account_page = format!("{}/account", self.origin);
        let text = crate::site_email::mail_text(
            &self.mail,
            &to,
            &subject,
            &body(&name, &self.site, &self.chat, &account_page, missed),
        );
        let Some(text) = text else {
            return false;
        };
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

/// `POST /account/chat-mail`: `on=1` or `on=0`.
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
    vec![switch]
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
            "https://chat.example/account",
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
        assert!(b.contains("https://chat.example/account\n"));
        assert_eq!(line(&"x".repeat(100)).chars().count(), NAME_MAX + 3);
    }
}
