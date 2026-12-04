//! Forwarding a message to another conversation (G-147).
//!
//! | The client sends | The server answers |
//! |---|---|
//! | `{"op":"forward","conversation":..,"number":n,"to":..,"nonce":..}` | `{"op":"forwarded","conversation":<to>,"number":n,"nonce":..}` |
//!
//! The server copies the message itself, so a forward is always what was
//! written: the caller must be able to read it now (as for a saved
//! message) and write where it goes (as for a send, with that place's
//! rules: presence and mutes in a room, its word filter, slow mode, blocks
//! in a private conversation, the send budget). The copy starts with an
//! empty span marked `forward` whose `account` is who wrote the original,
//! and a forward of a forward names the first author. Mentions become
//! plain text, so nobody is called again, and marks the new place doesn't
//! allow are dropped.
//!
//! The copy never says where the original was, so a private room's name or
//! who a private conversation was with is never shown to the new readers:
//! only who wrote it. A file in it is shared, not copied: a new record of
//! the caller's in the new place points at the same bytes, so it is read
//! by that place's rules, counts against the caller's quota as an upload
//! does, and stays when the original is edited or deleted. Editing or
//! deleting the original never changes a forward of it.

use super::{
    ChatConn, ConvId, FORWARD, MARKS, MENTION, Obj, Span, Value, conv_of, error, number_of,
};

fn bad_forward(message: &str) -> String {
    error("chat.bad_forward", message, None)
}

/// `body` with only the marks `advanced` allows.
pub(super) fn allowed(mut body: Vec<Span>, advanced: bool) -> Vec<Span> {
    if !advanced {
        let strip = MARKS
            .iter()
            .filter(|m| m.advanced)
            .fold(0u16, |bits, m| bits | m.bit);
        for s in &mut body {
            s.marks &= !strip;
        }
    }
    body
}

/// What a forward of `body` (written by `author`) says: the `forward` span
/// naming the first author, then the text, its mentions made plain.
fn forwarded(body: &[Span], author: u128) -> Vec<Span> {
    let first = body
        .iter()
        .find(|s| s.marks & FORWARD != 0)
        .and_then(|s| s.from)
        .unwrap_or(author);
    let mut out = Vec::with_capacity(body.len() + 1);
    out.push(Span {
        marks: FORWARD,
        from: Some(first),
        ..Span::default()
    });
    for s in body.iter().filter(|s| s.marks & FORWARD == 0) {
        let mut s = s.clone();
        if s.marks & MENTION != 0 {
            s.marks &= !MENTION;
            s.mention = None;
        }
        out.push(s);
    }
    out
}

impl ChatConn {
    pub(super) fn forward(&self, v: &Value, nonce: Option<&str>) -> Result<String, String> {
        let (Some(from), Some(number)) = (conv_of(v), number_of(v, "number")) else {
            return Err(bad_forward(
                "`forward` needs a conversation, a number and where it goes.",
            ));
        };
        let to: ConvId = v
            .get("to")
            .and_then(Value::as_str)
            .and_then(|t| t.parse().ok())
            .ok_or_else(|| bad_forward("`to` is the conversation it goes to."))?;
        if to == from {
            return Err(bad_forward("That message is already here."));
        }
        let Some((m, _)) = self.readable_message(&from, number)? else {
            return Err(super::edit::no_message());
        };
        if m.poll.is_some() {
            return Err(bad_forward("A poll stays where it was asked."));
        }
        // Somewhere the caller may write, before any file is shared there.
        self.chat.access(&to, self.account, self.rank)?;
        let (body, copies) =
            self.chat
                .share_files(self.account, &to, forwarded(&m.body, m.author))?;
        // The answer to a send, named for what it was.
        let sent = match self.send_to(&to, &Value::Null, nonce, Some(body)) {
            Ok(sent) => sent,
            Err(e) => {
                self.chat.unshare(&copies);
                return Err(e);
            }
        };
        let n = super::json::parse(&sent)
            .ok()
            .and_then(|f| number_of(&f, "number"))
            .ok_or_else(super::unavailable)?;
        let o = Obj::new()
            .str("op", "forwarded")
            .str("conversation", &to.to_string())
            .num("number", n);
        Ok(match nonce {
            Some(x) => o.str("nonce", x).end(),
            None => o.end(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn span(text: &str, marks: u16) -> Span {
        Span {
            text: text.to_owned(),
            marks,
            ..Span::default()
        }
    }

    #[test]
    fn a_forward_names_the_first_author_and_calls_nobody() {
        let mut at = span("@ann", MENTION);
        at.mention = Some(7);
        let once = forwarded(&[span("hi ", 1), at], 5);
        assert_eq!(once[0].marks, FORWARD);
        assert_eq!(once[0].from, Some(5));
        assert_eq!(once[2].marks, 0);
        assert_eq!(once[2].mention, None);
        assert_eq!(once[2].text, "@ann");
        let twice = forwarded(&once, 9);
        assert_eq!(twice.len(), once.len(), "one forward line, never two");
        assert_eq!(twice[0].from, Some(5), "still the first author");
        // Kept and read back as a store does.
        let json = super::super::spans_json(&once);
        assert_eq!(super::super::spans_from_json(&json), Some(once));
    }

    #[test]
    fn marks_the_place_does_not_allow_are_dropped() {
        let body = allowed(vec![span("x", 1 | 8 | 32)], false);
        assert_eq!(body[0].marks, 1);
        let body = allowed(vec![span("x", 1 | 8)], true);
        assert_eq!(body[0].marks, 1 | 8);
    }
}
