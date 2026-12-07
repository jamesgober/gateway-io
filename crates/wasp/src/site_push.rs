//! Notifications in a closed tab, the site's side (G-156): the service
//! worker a push wakes, and what its notification says.
//!
//! - `GET /chat-sw.js`: the worker, at the site's root so it may serve the
//!   whole site, and never cached long, so a new one is taken at once.
//! - `GET /chat/push`: `{"title":..,"body":..,"url":..}` for the signed-in
//!   reader: who wrote and where since they were last here, never what.

use std::sync::Arc;

use wasp_core::Subject;
use web_net::get;

use crate::api::Obj;
use crate::chat::Chat;
use crate::chat::missed::push_words;
use crate::site_nex::{MEMBER_PAGE, NexCx, NexRoute};

/// The service worker.
pub const WORKER: &str = include_str!("chat/sw.js");

/// The worker's and the summary's routes.
pub(crate) fn routes(chat: &Arc<Chat>) -> Vec<NexRoute> {
    let worker: NexRoute = get("/chat-sw.js", move |cx: &mut NexCx<'_>| {
        cx.set_header("cache-control", "no-cache");
        cx.set_header("x-content-type-options", "nosniff");
        cx.bytes(200, "text/javascript; charset=utf-8", WORKER.as_bytes())
    })
    .public()
    .name("chat-worker");

    let c = Arc::clone(chat);
    let summary: NexRoute = get("/chat/push", move |cx: &mut NexCx<'_>| {
        let Subject::User(user) = cx.identity().identity.subject() else {
            return Err(web_net::Error::internal("chat push: not signed in"));
        };
        let missed = c.push_summary(user.0);
        let body = Obj::new()
            .str("title", "New messages")
            .str("body", &push_words(&missed))
            .str("url", &cx.url("/chat")?)
            .end();
        cx.set_header("cache-control", "no-store");
        cx.bytes(200, "application/json", body.as_bytes())
    })
    .allow(MEMBER_PAGE)
    .name("chat-push");
    vec![worker, summary]
}
