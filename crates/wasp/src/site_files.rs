//! Files in chat, over HTTP (`crate::chat::files`): the upload a chat page
//! makes before it sends a file, and the address a file is fetched from.
//!
//! | Path | Who | What |
//! |---|---|---|
//! | `POST /chat/files` | a member, signed in | `conversation` and `file`: `{"id","name","type","size"}`, or `{"error":{"code","message"}}` (with `retry_ms` and `Retry-After` on a 429) |
//! | `GET /chat/files/:id` | a member, signed in | the file, to whoever may read where it was sent |
//!
//! A script posts with the page's `X-CSRF-Token`.

use std::sync::Arc;

use wasp_core::Subject;
use web_net::form_net;
use web_net::{get, post};

use crate::api::Obj;
use crate::chat::Chat;
use crate::chat::files::Refused;
use crate::site_nex::{MEMBER_PAGE, NexCx, NexRoute};
use web_net::Body;

form_net::form! {
    struct Upload { conversation: String, file: form_net::FileData }
    ignore = ["csrf_token"];
}

/// The signed-in account.
/// The largest upload body for files of at most `max` bytes: the form
/// takes one a little over the largest, so one just over it is told so in
/// words. The gateway lets `/chat/files` carry this much.
pub(crate) fn body_max(max: u64) -> u64 {
    2 * max + 16 * 1024
}

fn user_of(cx: &NexCx<'_>) -> web_net::Result<u128> {
    match cx.identity().identity.subject() {
        Subject::User(u) => Ok(u.0),
        _ => Err(web_net::Error::internal("chat files: not signed in")),
    }
}

fn refused(cx: &mut NexCx<'_>, chat: &Chat, why: &Refused) -> web_net::Result {
    cx.set_header("cache-control", "no-store");
    let (body, retry_after) = refusal(why, &why.words(chat.file_settings()));
    if let Some(secs) = retry_after {
        cx.set_header("retry-after", &secs);
    }
    cx.bytes(why.status(), "application/json", body.as_bytes())
}

/// A refusal's JSON, and for one that asks to wait, `Retry-After` in whole
/// seconds: the wait is in the JSON too, as `retry_ms`, so a page sending
/// several files waits just long enough.
fn refusal(why: &Refused, words: &str) -> (String, Option<String>) {
    let mut e = Obj::new().str("code", why.code()).str("message", words);
    let mut retry_after = None;
    if let Refused::SlowDown(ms) = why {
        e = e.num("retry_ms", *ms);
        retry_after = Some(ms.div_ceil(1000).max(1).to_string());
    }
    (Obj::new().raw("error", &e.end()).end(), retry_after)
}

/// `Content-Disposition` for a download named `name`: an ASCII name for
/// old browsers and the whole name, percent-encoded, for the rest.
fn attachment(name: &str) -> String {
    let plain: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_graphic() || c == ' ' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let mut encoded = String::new();
    for b in name.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            encoded.push(char::from(b));
        } else {
            encoded.push_str(&format!("%{b:02X}"));
        }
    }
    format!("attachment; filename=\"{plain}\"; filename*=UTF-8''{encoded}")
}

/// The routes, when the site takes files in chat.
pub(crate) fn routes(chat: &Arc<Chat>) -> Vec<NexRoute> {
    let max = chat.file_settings().max_bytes;
    if !chat.file_settings().on() {
        return Vec::new();
    }
    // One file, a little over the largest, so one just over it is told so
    // in words rather than refused by the parser.
    let limits = form_net::Limits::DEFAULT
        .with_max_files(1)
        .with_max_fields(4)
        .with_max_file_bytes(2 * max)
        .with_max_body_bytes(body_max(max));
    let c = Arc::clone(chat);
    let upload: NexRoute = post("/chat/files", move |cx: &mut NexCx<'_>| {
        let user = user_of(cx)?;
        let perms = cx.identity().identity.perms();
        let form: Upload = match cx.form() {
            Ok(f) => f,
            Err(e) if e.status_hint() == 413 => return refused(cx, &c, &Refused::Size),
            Err(e) => return Err(e.into()),
        };
        let name = form.file.filename().unwrap_or("");
        match c.upload(user, perms, &form.conversation, name, form.file.bytes()) {
            Ok(f) => {
                cx.set_header("cache-control", "no-store");
                let body = Obj::new()
                    .str("id", &format!("{:032x}", f.id))
                    .str("name", &f.name)
                    .str("type", &f.media)
                    .num("size", f.size)
                    .end();
                cx.bytes(201, "application/json", body.as_bytes())
            }
            Err(why) => refused(cx, &c, &why),
        }
    })
    .allow(MEMBER_PAGE)
    .form_limits(limits)
    .name("chat-file-upload");

    let c = Arc::clone(chat);
    let serve: NexRoute = get("/chat/files/:id", move |cx: &mut NexCx<'_>| {
        let user = user_of(cx)?;
        let perms = cx.identity().identity.perms();
        let id = cx.param("id")?;
        let none = || web_net::Error::not_found("chat.no_file");
        let id = match (id.len(), u128::from_str_radix(&id, 16)) {
            (32, Ok(a)) => a,
            _ => return Err(none()),
        };
        let found = c
            .download(user, perms, id)
            .map_err(|_| web_net::Error::internal("chat files: the store failed"))?;
        let Some(found) = found else {
            return Err(none());
        };
        // Never sniffed, never run: a picture is shown, anything else only
        // downloaded.
        cx.set_header("x-content-type-options", "nosniff");
        cx.set_header("content-security-policy", "default-src 'none'; sandbox");
        if found.image {
            cx.set_header("content-disposition", "inline");
        } else {
            cx.set_header("content-disposition", attachment(&found.file.name));
        }
        // A file never changes; who may see it can, so only the reader's
        // own browser keeps it, and not for long.
        cx.set_header("cache-control", "private, max-age=600");
        if cx.not_modified(&format!("f{id:x}")) {
            return Ok(());
        }
        // Sent as the client takes it, through one small buffer, never
        // whole in memory; a Range request gets only its part (a video
        // seeks, a download resumes), read from that point.
        let size = found.file.size;
        cx.stream(
            200,
            &found.file.media,
            Body::from_seekable(found.body, size),
        )
    })
    .allow(MEMBER_PAGE)
    .name("chat-file");
    vec![upload, serve]
}

#[cfg(test)]
mod tests {
    use super::{Refused, attachment, refusal};

    #[test]
    fn a_refusal_that_asks_to_wait_says_how_long() {
        let (body, after) = refusal(&Refused::SlowDown(1500), "Too many at once.");
        assert_eq!(
            body,
            r#"{"error":{"code":"chat.slow_down","message":"Too many at once.","retry_ms":1500}}"#
        );
        assert_eq!(after.as_deref(), Some("2"));
        assert_eq!(refusal(&Refused::SlowDown(0), "x").1.as_deref(), Some("1"));
        let (body, after) = refusal(&Refused::Size, "Too big.");
        assert_eq!(
            body,
            r#"{"error":{"code":"chat.file_size","message":"Too big."}}"#
        );
        assert_eq!(after, None);
    }

    #[test]
    fn a_download_names_the_file_safely() {
        assert_eq!(
            attachment("report 1.pdf"),
            "attachment; filename=\"report 1.pdf\"; filename*=UTF-8''report%201.pdf"
        );
        assert_eq!(
            attachment("caf\u{e9}.txt"),
            "attachment; filename=\"caf_.txt\"; filename*=UTF-8''caf%C3%A9.txt"
        );
    }
}
