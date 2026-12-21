//! The site behind nex-db (`auth.store = "nex"`): accounts and sessions are
//! durable, the core authenticates with [`NexAuth`], and web-net authorizes
//! routes through the core's access gate and checks every form's CSRF token
//! with its own engine.
//!
//! A guest's first visit to the sign-in page sets a pre-session cookie and
//! comes back to it, so the sign-in form's token is bound to that visitor;
//! a signed-in visitor's tokens are bound to the session.
//!
//! The content editor is here too, for accounts with the `editor` role:
//!
//! | Path | What |
//! |---|---|
//! | `GET /admin` | every entry, with links to edit it and to write a new one |
//! | `GET /admin/new/post`, `/admin/new/page` | an empty entry form (a post is dated today) |
//! | `GET /admin/edit/:slug` | the entry form, filled in |
//! | `POST /admin/save` | saves (422 with the form again when a rule is broken), then 303 to the entry |
//! | `POST /admin/delete` | removes the entry, then 303 to `/admin` |
//!
//! Every form carries web-net's CSRF token; the editor's pages are never
//! cached (`Cache-Control: no-store`).

use std::sync::Arc;

use gateway_io::{Caller, WebGate};
use wasp_core::{Access, Decision, Identity, PermSet, Rule};
use web_net::form_net;
use web_net::{App, Context, Denial, Gate, Request, Route, get, post};

use crate::content::{Content, Draft, Entry, Invalid, Kind, Meta, SaveError, StoreError};
use crate::nex::{NexAuth, NexToken, PRE_COOKIE, SESSION, SESSION_COOKIE, Via, cookie};
use crate::site::{Pages, SiteSettings, configure, content_routes, query_value};
use crate::site_account::{Accounts, CookieKeys, SIGNED_IN};
use crate::theme::{Choice, Editor, FieldInput, Form, SiteEngine};

/// The permission the account page needs (the `member` role's bit).
pub const MEMBER: PermSet = PermSet(1);

/// The permission the content editor needs (the `editor` role's bit).
pub const EDITOR: PermSet = PermSet(2);

/// The permission the accounts page needs (the `admin` role's bit).
pub const ADMIN: PermSet = PermSet(4);

/// The editor's rule.
const EDITING: Rule = Rule::needs(4, PermSet(EDITOR.0 | SESSION.0));

/// The account page's rule: a member, signed in with a session cookie.
pub(crate) const MEMBER_PAGE: Rule = Rule::needs(2, PermSet(MEMBER.0 | SESSION.0));

/// Who a request is from, as web-net sees it on this site.
#[derive(Clone, Copy, Debug)]
pub struct NexWho {
    /// The core's identity stamp.
    pub identity: Identity,
    token: NexToken,
}

impl NexWho {
    /// How the caller came in: a browser, or a program with an API key.
    #[must_use]
    pub fn via(&self) -> Via {
        self.token.via()
    }
}

impl web_net::Identity for NexWho {
    fn is_guest(&self) -> bool {
        self.identity.is_guest()
    }

    fn csrf_binding(&self) -> Option<&[u8]> {
        let b = self.token.binding();
        (!b.is_empty()).then_some(b)
    }
}

/// web-net's gate for the site: the core authenticated (with [`NexAuth`]);
/// routes are authorized by the core's access gate.
#[derive(Clone, Debug)]
pub struct NexGate {
    access: Access,
}

impl Gate for NexGate {
    type Identity = NexWho;
    type Rule = Rule;

    fn authenticate(&self, _req: &Request<'_>) -> Result<NexWho, Denial> {
        Err(Denial::with_status(500, "gateway.authenticates_in_core"))
    }

    fn authorize(&self, who: &NexWho, rule: &Rule, _req: &Request<'_>) -> Result<(), Denial> {
        match self.access.check(&who.identity, rule) {
            Decision::Allow => Ok(()),
            Decision::Deny(refusal) => Err(match refusal.status {
                401 => Denial::sign_in("access.sign_in"),
                404 => Denial::hidden("access.hidden"),
                _ => Denial::forbidden("access.forbidden"),
            }),
        }
    }
}

impl WebGate for NexGate {
    fn with_identity<R>(caller: &Caller<'_>, f: impl FnOnce(&NexWho) -> R) -> Option<R> {
        let token = caller
            .token::<NexToken>()
            .copied()
            .unwrap_or_else(NexToken::empty);
        Some(f(&NexWho {
            identity: *caller.identity(),
            token,
        }))
    }
}

/// A handler's context on this site.
pub type NexCx<'a> = Context<'a, NexWho, SiteEngine>;

/// The site's app type.
pub type NexApp = App<NexGate, SiteEngine>;

/// A route on this site.
pub type NexRoute = Route<NexWho, Rule, SiteEngine>;

/// The entry form (web-net checked its `csrf_token` before the handler):
/// the built-in fields, the search and sharing fields, and the declared
/// custom fields (`f_<name>`), each at most once. Written by hand so the
/// custom fields, which the configuration declares, come through; any other
/// name is refused.
#[derive(Debug, Default)]
struct EntryForm {
    kind: String,
    slug: String,
    was: String,
    title: String,
    summary: String,
    date: String,
    body: String,
    /// `draft` or `live` (G-151).
    status: String,
    publish_at: String,
    meta: Meta,
    fields: Vec<(String, String)>,
    /// A picture to add to the body (G-155), and its alt text.
    picture: Option<form_net::FileData>,
    picture_alt: String,
    /// `true` when the picture is only decoration (no alt text).
    picture_decorative: String,
    /// `true` when an owner ticked that they agree to the kind's terms.
    terms: String,
}

/// The most custom fields one save carries.
const FORM_FIELDS: usize = 2 * crate::content::MAX_FIELDS;

#[derive(Default)]
struct EntryFormBuilder {
    form: EntryForm,
    seen: std::collections::HashSet<String>,
}

impl form_net::FormBuilder for EntryFormBuilder {
    type Output = EntryForm;

    fn text(&mut self, name: &str, value: &str) -> Result<(), form_net::FormError> {
        use form_net::{ExtractError, FormError};
        let refuse = |reason| FormError::Extract {
            reason,
            field: None,
        };
        if name == "csrf_token" {
            return Ok(());
        }
        if !self.seen.insert(name.to_owned()) {
            return Err(refuse(ExtractError::Duplicate));
        }
        let f = &mut self.form;
        let slot = match name {
            "kind" => &mut f.kind,
            "slug" => &mut f.slug,
            "was" => &mut f.was,
            "title" => &mut f.title,
            "summary" => &mut f.summary,
            "date" => &mut f.date,
            "body" => &mut f.body,
            "status" => &mut f.status,
            "publish_at" => &mut f.publish_at,
            "picture_alt" => &mut f.picture_alt,
            "picture_decorative" => &mut f.picture_decorative,
            "terms" => &mut f.terms,
            other => {
                if let Some(m) = f.meta.get_mut(other) {
                    m
                } else if let Some(custom) = other.strip_prefix(crate::content::FIELD_PREFIX) {
                    if f.fields.len() >= FORM_FIELDS {
                        return Err(refuse(ExtractError::Invalid("too many fields")));
                    }
                    f.fields.push((custom.to_owned(), value.to_owned()));
                    return Ok(());
                } else {
                    return Err(refuse(ExtractError::Unknown));
                }
            }
        };
        value.clone_into(slot);
        Ok(())
    }

    fn file(
        &mut self,
        name: &str,
        file: form_net::FileValue<'_>,
    ) -> Result<(), form_net::FormError> {
        use form_net::{ExtractError, FormError, FromField, ValueError};
        // One picture, the only file the form has.
        if name != "picture" {
            return Err(FormError::Extract {
                reason: ExtractError::WrongKind,
                field: None,
            });
        }
        let mut slot = (self.form.picture.is_some(), None);
        form_net::FileData::accept_file(&mut slot, file).map_err(|e| FormError::Extract {
            reason: match e {
                ValueError::Duplicate => ExtractError::Duplicate,
                _ => ExtractError::Invalid("the picture could not be read"),
            },
            field: Some("picture"),
        })?;
        if slot.1.is_some() {
            self.form.picture = slot.1;
        }
        Ok(())
    }

    fn finish(self) -> Result<EntryForm, form_net::FormError> {
        for required in ["kind", "slug", "title", "body"] {
            if !self.seen.contains(required) {
                return Err(form_net::FormError::Extract {
                    reason: form_net::ExtractError::Missing,
                    field: Some(match required {
                        "kind" => "kind",
                        "slug" => "slug",
                        "title" => "title",
                        _ => "body",
                    }),
                });
            }
        }
        Ok(self.form)
    }
}

impl form_net::FromForm for EntryForm {
    type Builder = EntryFormBuilder;
}

impl EntryForm {
    /// The search and sharing fields as typed.
    fn meta(&self) -> Meta {
        self.meta.clone()
    }

    /// Draft or live, and when, as typed; for a kind with owners the
    /// status as typed (the owner is the save's to set).
    fn publish(&self) -> crate::content::Publish {
        crate::content::Publish {
            draft: self.status == "draft",
            at: self.publish_at.trim().to_owned(),
            owner: String::new(),
            status: self.status.trim().to_owned(),
            kept: crate::content::Kept::default(),
            agreed: String::new(),
        }
    }
}

form_net::form! {
    /// The delete button.
    struct DeleteForm {
        slug: String,
    }
    ignore = ["csrf_token"];
}

/// The signed-in editor's account (the editor's routes need a session).
fn editor_of(cx: &NexCx<'_>) -> u128 {
    match cx.identity().identity.subject() {
        wasp_core::Subject::User(u) => u.0,
        _ => 0,
    }
}

/// The editor's view for this request: the form's addresses and the
/// token; the entry fields empty. The list of every entry is made only if
/// the page reads it ([`EditorEntries`](crate::theme::EditorEntries)).
fn editor(cx: &mut NexCx<'_>, pages: &Pages) -> Result<Editor, web_net::Error> {
    // Never kept by a browser or a cache in front of the site, and held to
    // the admin pages' own content security policy.
    cx.set_header("cache-control", "no-store");
    cx.set_header("content-security-policy", crate::theme::ADMIN_CSP);
    Ok(Editor {
        entries: crate::theme::EditorEntries::of(pages.content.snapshot()),
        save: cx.url("/admin/save")?,
        delete: cx.url("/admin/delete")?,
        new_post: cx.url("/admin/new/post")?,
        new_page: cx.url("/admin/new/page")?,
        new_kinds: {
            let snapshot = pages.content.snapshot();
            let mut kinds = Vec::new();
            for k in snapshot.fields().declared() {
                kinds.push(crate::theme::NewKind {
                    name: k.as_str().to_owned(),
                    label: k.label().to_owned(),
                    url: cx.url(&format!("/admin/new/{}", k.as_str()))?,
                });
            }
            kinds
        },
        csrf: cx.csrf_token()?,
        admin: cx.identity().identity.perms().contains(ADMIN),
        // The home page's text: its editor, or a new page with its slug.
        home: if pages.content.snapshot().contains(crate::content::HOME) {
            cx.url(&format!("/admin/edit/{}", crate::content::HOME))?
        } else {
            format!(
                "{}?slug={}",
                cx.url("/admin/new/page")?,
                crate::content::HOME
            )
        },
        chat: pages.chat,
        contact: pages.contact,
        forms: pages.forms,
        picture_kb: if pages.picture_bytes > 0 {
            (pages.picture_bytes / 1024).to_string()
        } else {
            String::new()
        },
        ..Editor::default()
    })
}

/// The editor with the declared fields of `kind`, filled from `values`,
/// or for a `new` entry with each field's default.
fn with_fields(
    editor: Editor,
    pages: &Pages,
    kind: Kind,
    values: &[(String, String)],
    new: bool,
) -> Editor {
    let snapshot = pages.content.snapshot();
    let inputs: Vec<Arc<FieldInput>> = snapshot
        .fields()
        .of(kind)
        .iter()
        .map(|d| {
            let value = values
                .iter()
                .find(|(n, _)| *n == d.name)
                .map(|(_, v)| v.clone())
                .unwrap_or_else(|| {
                    if new {
                        d.default.clone()
                    } else {
                        String::new()
                    }
                });
            let options: Vec<String> = if d.kind == crate::content::FieldType::State {
                crate::content::STATES
                    .iter()
                    .map(|s| (*s).to_owned())
                    .collect()
            } else {
                d.options.clone()
            };
            Arc::new(FieldInput {
                name: format!("{}{}", crate::content::FIELD_PREFIX, d.name),
                label: d.label.clone(),
                kind: d.kind.as_str().to_owned(),
                options: options
                    .into_iter()
                    .map(|o| Choice {
                        selected: o == value,
                        value: o,
                    })
                    .collect(),
                value,
                required: d.required,
                help: if d.owner_only && d.help.is_empty() {
                    "Only editors see this.".to_owned()
                } else if d.owner_only {
                    format!("{} Only editors see this.", d.help)
                } else {
                    d.help.clone()
                },
            })
        })
        .collect();
    let slug_from = match kind {
        Kind::Declared(d) => d
            .slug_from
            .iter()
            .map(|name| {
                snapshot
                    .fields()
                    .of(kind)
                    .iter()
                    .find(|f| &f.name == name)
                    .map_or(name.as_str(), |f| f.label.as_str())
            })
            .collect::<Vec<_>>()
            .join(", "),
        _ => String::new(),
    };
    let statuses = if crate::content::owned(kind) {
        let current = if editor.status.is_empty() {
            "draft"
        } else {
            editor.status.as_str()
        };
        crate::content::STATUSES
            .iter()
            .map(|s| Choice {
                value: (*s).to_owned(),
                selected: *s == current,
            })
            .collect()
    } else {
        Vec::new()
    };
    Editor {
        fields: Arc::new(inputs),
        slug_from,
        statuses,
        ..editor
    }
}

/// The editor's form filled in from a stored entry.
fn filled(editor: Editor, entry: &Entry) -> Editor {
    Editor {
        existing: true,
        kind: entry.kind.clone(),
        slug: entry.slug.clone(),
        was: entry.slug.clone(),
        title: entry.title.clone(),
        summary: entry.summary.clone(),
        date: entry.date.clone(),
        draft: entry.draft,
        publish_at: entry.publish_at.clone(),
        body: entry.text.clone(),
        meta: entry.meta.clone(),
        status: entry.status.clone(),
        ..editor
    }
}

/// A store failure as the editor sees it: 503 when it may pass, else 500.
fn store_failed(e: &StoreError) -> web_net::Error {
    if e.is_retryable() {
        web_net::Error::unavailable("content.unavailable")
    } else {
        web_net::Error::internal("content.store")
    }
}

/// The site path of an entry, for the redirect after a save.
fn path_of(kind: Kind, slug: &str) -> String {
    match kind {
        Kind::Post => format!("/posts/{slug}"),
        Kind::Page if slug == crate::content::HOME => "/".to_owned(),
        Kind::Page => format!("/{slug}"),
        Kind::Declared(d) => format!("{}{slug}", d.path),
    }
}

/// The editor's preview of an entry, whatever its state.
fn preview_of(kind: Kind, slug: &str) -> String {
    match kind {
        Kind::Post => format!("/admin/preview/posts/{slug}"),
        Kind::Page => format!("/admin/preview/{slug}"),
        Kind::Declared(d) => format!("/admin/preview/{}/{slug}", d.name),
    }
}

/// The previews of the kinds the site declares, in each kind's template.
fn kind_preview_routes(pages: &Pages) -> Vec<NexRoute> {
    let snapshot = pages.content.snapshot();
    snapshot
        .fields()
        .declared()
        .filter_map(|kind| match kind {
            Kind::Declared(d) => Some((kind, d)),
            _ => None,
        })
        .map(|(kind, d)| {
            let p = pages.clone();
            NexRoute::at(format!("/admin/preview/{}/:slug", d.name))
                .get(move |cx: &mut NexCx<'_>| {
                    let slug = cx.param("slug")?.into_owned();
                    let Some(entry) = p
                        .content
                        .snapshot()
                        .find_any(&slug)
                        .filter(|e| e.kind == kind.as_str())
                    else {
                        return Err(web_net::Error::not_found("admin.unknown"));
                    };
                    cx.set_header("cache-control", "no-store");
                    cx.set_header("x-robots-tag", "noindex");
                    let view = p.preview(&entry);
                    cx.render_named(&d.template, &view)
                })
                .allow(EDITING)
                // Made once at start, for at most MAX_KINDS kinds.
                .name(Box::leak(
                    format!("admin-preview-{}", d.name).into_boxed_str(),
                ))
        })
        .collect()
}

/// The owners' pages of each kind with owners (G-179), at
/// `/account/<kind>`: an account holding the kind's role lists, makes and
/// changes its own entries, and never another account's (those are 404).
/// An owner picks from [`OWNER_PICKS`](crate::content::OWNER_PICKS) and never
/// puts an entry on the site past an editor's review. Rendered by the admin
/// theme, never kept by a cache.
fn owner_routes(pages: &Pages, pictures: Option<crate::site_media::Pictures>) -> Vec<NexRoute> {
    let snapshot = pages.content.snapshot();
    let limits = pictures.as_ref().map(|pics| {
        let max = pics.max_bytes();
        form_net::Limits::DEFAULT
            .with_max_files(1)
            .with_max_file_bytes(2 * max)
            .with_max_body_bytes(crate::site_media::save_body_max(max))
    });
    let roles = snapshot.fields().owner_roles();
    let mut out = Vec::new();
    for kind in snapshot.fields().declared() {
        let Kind::Declared(d) = kind else { continue };
        if !d.owners {
            continue;
        }
        let Some(n) = roles.iter().position(|r| *r == d.role) else {
            continue;
        };
        let Some(bit) = crate::nex::owner_perm(n) else {
            continue;
        };
        let rule = Rule::needs(16 + n as u32, PermSet(bit.0 | SESSION.0));
        let base = format!("/account/{}", d.name);
        // Made once at start, for at most MAX_KINDS kinds.
        let name = |what: &str| -> &'static str {
            Box::leak(format!("own-{what}-{}", d.name).into_boxed_str())
        };

        let p = pages.clone();
        let b = base.clone();
        out.push(
            NexRoute::at(base.clone())
                .get(move |cx: &mut NexCx<'_>| {
                    let me = editor_of(cx).to_string();
                    let snapshot = p.content.snapshot();
                    let mut entries = Vec::new();
                    for e in snapshot.all_any() {
                        if e.kind != d.name || e.owner != me {
                            continue;
                        }
                        let url = if snapshot.find(&e.slug).is_some() {
                            path_of(kind, &e.slug)
                        } else {
                            String::new()
                        };
                        entries.push(Arc::new(crate::theme::OwnEntry {
                            edit: cx.url(&format!("{b}/edit/{}", e.slug))?,
                            slug: e.slug.clone(),
                            title: e.title.clone(),
                            status: e.status.clone(),
                            url,
                        }));
                    }
                    entries.reverse();
                    let view = crate::theme::Own {
                        entries: Arc::new(entries),
                        ..own_view(cx, &b, d)?
                    };
                    cx.render(&p.own_page(&format!("Your {}", d.label), view))
                })
                .allow(rule)
                .template("admin/own")
                .name(name("list")),
        );

        let p = pages.clone();
        let b = base.clone();
        out.push(
            NexRoute::at(format!("{base}/new"))
                .get(move |cx: &mut NexCx<'_>| {
                    let view = own_form(&p, own_view_pics(cx, &p, &b, d)?, kind, None, &[], true);
                    cx.render(&p.own_page(&format!("New {}", d.label), view))
                })
                .allow(rule)
                .template("admin/own-edit")
                .name(name("new")),
        );

        let p = pages.clone();
        let b = base.clone();
        out.push(
            NexRoute::at(format!("{base}/edit/:slug"))
                .get(move |cx: &mut NexCx<'_>| {
                    let slug = cx.param("slug")?.into_owned();
                    let me = editor_of(cx).to_string();
                    let Some(e) = p
                        .content
                        .snapshot()
                        .find_any(&slug)
                        .filter(|e| e.kind == d.name && e.owner == me)
                    else {
                        return Err(web_net::Error::not_found("own.unknown"));
                    };
                    let values: Vec<(String, String)> = e
                        .all_fields
                        .iter()
                        .map(|f| (f.name.clone(), f.value.clone()))
                        .collect();
                    let view = crate::theme::Own {
                        existing: true,
                        slug: e.slug.clone(),
                        title: e.title.clone(),
                        summary: e.summary.clone(),
                        body: e.text.clone(),
                        status: e.status.clone(),
                        ..own_view_pics(cx, &p, &b, d)?
                    };
                    let view = own_form(&p, view, kind, Some(&e.status), &values, false);
                    cx.render(&p.own_page(&format!("Edit {}", e.title), view))
                })
                .allow(rule)
                .template("admin/own-edit")
                .name(name("edit")),
        );

        let p = pages.clone();
        let b = base.clone();
        let pics = pictures.clone();
        let save = NexRoute::at(format!("{base}/save"))
            .post(move |cx: &mut NexCx<'_>| {
                let mut form: EntryForm = cx.form()?;
                if form.kind != d.name {
                    return Err(web_net::Error::unprocessable("own.kind"));
                }
                let me = editor_of(cx).to_string();
                // A photo first, kept against the owner's own budget,
                // then named where the kind keeps photos.
                let mut refused = None;
                let mut slow_down = None;
                if let Some(file) = form.picture.take() {
                    let alt = form.picture_alt.trim().to_owned();
                    match &pics {
                        None => refused = Some("This site doesn't keep pictures.".to_owned()),
                        Some(_) if alt.is_empty() => {
                            refused =
                                Some("Describe the photo for people who can't see it.".to_owned());
                        }
                        Some(pics) => match pics.keep(editor_of(cx), file.bytes()) {
                            Ok(name) => {
                                add_picture(&p, kind, &mut form, &alt, &name);
                                form.picture_alt.clear();
                            }
                            Err(why) => {
                                if let crate::site_media::Refused::SlowDown(ms) = why {
                                    slow_down = Some(ms);
                                }
                                refused = Some(why.words());
                            }
                        },
                    }
                }
                let snapshot = p.content.snapshot();
                let was = form.was.trim();
                let current = if was.is_empty() {
                    None
                } else {
                    match snapshot
                        .find_any(was)
                        .filter(|e| e.kind == d.name && e.owner == me)
                    {
                        Some(e) => Some(e),
                        None => return Err(web_net::Error::not_found("own.unknown")),
                    }
                };
                let status = crate::content::owner_status(
                    d,
                    current.as_ref().map(|e| e.status.as_str()),
                    form.status.trim(),
                );
                // To review or the site from anywhere else: a new send.
                let sends = matches!(status, Ok("review" | "live"))
                    && !current.as_ref().is_some_and(|e| sent(&e.status));
                // Its slug is fixed once it exists; a new one's is typed
                // or made from its fields.
                let slug = match &current {
                    Some(e) => e.slug.clone(),
                    None if form.slug.trim().is_empty() && !d.slug_from.is_empty() => {
                        crate::content::slug_from(d, &form.fields, |s| snapshot.contains(s))
                            .unwrap_or_default()
                    }
                    None => form.slug.trim().to_owned(),
                };
                let today = crate::content::today();
                let draft = Draft {
                    kind,
                    slug: &slug,
                    title: form.title.trim(),
                    summary: form.summary.trim(),
                    body: &form.body,
                    date: current.as_ref().map_or(today.as_str(), |e| e.date.as_str()),
                    meta: current.as_ref().map(|e| e.meta.clone()).unwrap_or_default(),
                    fields: form.fields.clone(),
                    publish: crate::content::Publish {
                        draft: !status.is_ok_and(crate::content::status_public),
                        at: current
                            .as_ref()
                            .map(|e| e.publish_at.clone())
                            .unwrap_or_default(),
                        owner: me.clone(),
                        status: status.unwrap_or_default().to_owned(),
                        kept: crate::content::Kept::default(),
                        agreed: if sends && !d.terms.is_empty() {
                            me.clone()
                        } else {
                            String::new()
                        },
                    },
                };
                // Sending it to review or the site takes the kind's terms.
                let refused = refused.or_else(|| {
                    (sends && !d.terms.is_empty() && form.terms != "true")
                        .then(|| "Tick that you agree to the terms.".to_owned())
                });
                let saved = match (refused, status) {
                    (Some(why), _) => Err(SaveError::Invalid(Invalid(why))),
                    (None, Err(why)) => Err(SaveError::Invalid(Invalid(why.to_owned()))),
                    (None, Ok(_)) => p.content.save(&draft, current.as_ref().map(|_| was)),
                };
                match saved {
                    Ok(()) => cx.redirect(303, &b),
                    Err(SaveError::Invalid(why)) => {
                        let view = crate::theme::Own {
                            error: why.0,
                            existing: current.is_some(),
                            slug: form.slug.clone(),
                            title: form.title.clone(),
                            summary: form.summary.clone(),
                            body: form.body.clone(),
                            ..own_view_pics(cx, &p, &b, d)?
                        };
                        let now = current.as_ref().map(|e| e.status.as_str());
                        let view = own_form(&p, view, kind, now, &form.fields, false);
                        match slow_down {
                            Some(ms) => {
                                cx.status(429);
                                cx.set_header("retry-after", ms.div_ceil(1000).max(1).to_string());
                            }
                            None => {
                                cx.status(422);
                            }
                        }
                        cx.render(&p.own_page("Not saved", view))
                    }
                    Err(SaveError::Store(e)) => Err(store_failed(&e)),
                }
            })
            .allow(rule)
            .template("admin/own-edit")
            .name(name("save"))
            .work(serve_net::WorkClass::Cpu);
        out.push(match limits {
            Some(limits) => save.form_limits(limits),
            None => save,
        });
    }
    out
}

/// The field of `kind` an owner's photo goes in: its first media list,
/// else its first single media field; `None` for the description.
fn picture_field(pages: &Pages, kind: Kind) -> Option<(String, String, bool)> {
    let snapshot = pages.content.snapshot();
    let decls = snapshot.fields().of(kind);
    decls
        .iter()
        .find(|f| f.kind == crate::content::FieldType::MediaList)
        .map(|f| (f.name.clone(), f.label.clone(), true))
        .or_else(|| {
            decls
                .iter()
                .find(|f| f.kind == crate::content::FieldType::Media)
                .map(|f| (f.name.clone(), f.label.clone(), false))
        })
}

/// Names the kept picture `file` in `form`: a line of the kind's media
/// list, its single media field when that is empty, or else the
/// description.
fn add_picture(pages: &Pages, kind: Kind, form: &mut EntryForm, alt: &str, file: &str) {
    let path = format!("{}{file}", crate::content::PICTURES);
    match picture_field(pages, kind) {
        Some((name, _, list)) => {
            let at = form.fields.iter().position(|(n, _)| *n == name);
            let slot = match at {
                Some(i) => &mut form.fields[i].1,
                None => {
                    form.fields.push((name, String::new()));
                    let last = form.fields.len() - 1;
                    &mut form.fields[last].1
                }
            };
            if list {
                let alt: String = alt
                    .chars()
                    .filter(|c| *c != '|' && !c.is_control())
                    .take(200)
                    .collect();
                if !slot.trim().is_empty() {
                    slot.push('\n');
                }
                slot.push_str(&format!("{path} | {}", alt.trim()));
            } else if slot.trim().is_empty() {
                *slot = path;
            } else {
                let markup = crate::content::picture_markup(alt, file);
                form.body = crate::content::place_picture(&form.body, &markup);
            }
        }
        None => {
            let markup = crate::content::picture_markup(alt, file);
            form.body = crate::content::place_picture(&form.body, &markup);
        }
    }
}

/// Whether an entry with `status` was sent already: in review, or on the
/// site.
fn sent(status: &str) -> bool {
    matches!(status, "review" | "live" | "pending" | "sold")
}

/// The parts of an owner's page every one of them has.
fn own_view(
    cx: &mut NexCx<'_>,
    base: &str,
    d: &'static crate::content::KindDecl,
) -> Result<crate::theme::Own, web_net::Error> {
    cx.set_header("cache-control", "no-store");
    cx.set_header("content-security-policy", crate::theme::ADMIN_CSP);
    Ok(crate::theme::Own {
        kind: d.name.clone(),
        label: d.label.clone(),
        list: cx.url(base)?,
        new: cx.url(&format!("{base}/new"))?,
        save: cx.url(&format!("{base}/save"))?,
        csrf: cx.csrf_token()?,
        review: d.review,
        terms: d.terms.clone(),
        ..crate::theme::Own::default()
    })
}

/// [`own_view`] with the photo part of the form when the site keeps
/// pictures.
fn own_view_pics(
    cx: &mut NexCx<'_>,
    pages: &Pages,
    base: &str,
    d: &'static crate::content::KindDecl,
) -> Result<crate::theme::Own, web_net::Error> {
    let own = own_view(cx, base, d)?;
    Ok(crate::theme::Own {
        picture_kb: if pages.picture_bytes > 0 {
            (pages.picture_bytes / 1024).to_string()
        } else {
            String::new()
        },
        picture_to: picture_field(pages, Kind::Declared(d))
            .map(|(_, label, _)| label)
            .unwrap_or_default(),
        ..own
    })
}

/// An owner's form with the kind's fields from `values` (each field's
/// default for a `new` one) and the statuses the owner may pick for an
/// entry whose status is `now`.
fn own_form(
    pages: &Pages,
    own: crate::theme::Own,
    kind: Kind,
    now: Option<&str>,
    values: &[(String, String)],
    new: bool,
) -> crate::theme::Own {
    let Kind::Declared(d) = kind else {
        return own;
    };
    let editor = with_fields(Editor::default(), pages, kind, values, new);
    let snapshot = pages.content.snapshot();
    let owner_only: Vec<&str> = snapshot
        .fields()
        .of(kind)
        .iter()
        .filter(|f| f.owner_only)
        .map(|f| f.name.as_str())
        .collect();
    let fields = editor
        .fields
        .iter()
        .map(|f| {
            let bare = f
                .name
                .strip_prefix(crate::content::FIELD_PREFIX)
                .unwrap_or(&f.name);
            if owner_only.contains(&bare) {
                let help = f
                    .help
                    .replace("Only editors see this.", "Only you and editors see this.");
                Arc::new(FieldInput {
                    help,
                    ..(**f).clone()
                })
            } else {
                f.clone()
            }
        })
        .collect();
    crate::theme::Own {
        terms_asked: !now.is_some_and(sent),
        fields: Arc::new(fields),
        slug_from: editor.slug_from,
        statuses: Arc::new(
            crate::content::owner_picks(d, now)
                .into_iter()
                .map(|(value, label, selected)| {
                    Arc::new(crate::theme::OwnChoice {
                        value: value.to_owned(),
                        label: label.to_owned(),
                        selected,
                    })
                })
                .collect(),
        ),
        ..own
    }
}

/// The editor's preview routes (G-151): an entry as the site would show it,
/// draft or scheduled, for editors only, never kept by a cache and never
/// indexed.
fn preview_routes(pages: &Pages) -> [NexRoute; 2] {
    let route = |path: &'static str, kind: Kind, template: &'static str, name: &'static str| {
        let p = pages.clone();
        get(path, move |cx: &mut NexCx<'_>| {
            let slug = cx.param("slug")?.into_owned();
            let Some(entry) = p
                .content
                .snapshot()
                .find_any(&slug)
                .filter(|e| e.kind == kind.as_str())
            else {
                return Err(web_net::Error::not_found("admin.unknown"));
            };
            cx.set_header("cache-control", "no-store");
            cx.set_header("x-robots-tag", "noindex");
            let view = p.preview(&entry);
            cx.render(&view)
        })
        .allow(EDITING)
        .template(template)
        .name(name)
    };
    [
        route(
            "/admin/preview/posts/:slug",
            Kind::Post,
            "post",
            "admin-preview-post",
        ),
        route(
            "/admin/preview/:slug",
            Kind::Page,
            "page",
            "admin-preview-page",
        ),
    ]
}

/// The content editor's routes.
fn editor_routes(pages: &Pages, pictures: Option<crate::site_media::Pictures>) -> [NexRoute; 5] {
    let p = pages.clone();
    let list: NexRoute = get("/admin", move |cx: &mut NexCx<'_>| {
        let view = editor(cx, &p)?;
        cx.render(&p.editor_page("Content", view))
    })
    .allow(EDITING)
    .template("admin/list")
    .name("admin");

    let p = pages.clone();
    let new_entry: NexRoute = get("/admin/new/:kind", move |cx: &mut NexCx<'_>| {
        let kind = cx.param("kind")?.into_owned();
        let Some(of) = p.content.snapshot().fields().kind(&kind) else {
            return Err(web_net::Error::not_found("admin.kind"));
        };
        let title = format!("New {}", of.label());
        let date = if of == Kind::Post {
            crate::content::today()
        } else {
            String::new()
        };
        // `?slug=home` starts the home page's text, its slug filled in.
        let home = of == Kind::Page && cx.query("slug")?.as_deref() == Some(crate::content::HOME);
        let view = with_fields(
            Editor {
                kind,
                date,
                slug: if home {
                    crate::content::HOME.to_owned()
                } else {
                    String::new()
                },
                title: if home {
                    "Home".to_owned()
                } else {
                    String::new()
                },
                ..editor(cx, &p)?
            },
            &p,
            of,
            &[],
            true,
        );
        cx.render(&p.editor_page(&title, view))
    })
    .allow(EDITING)
    .template("admin/edit")
    .name("admin-new");

    let p = pages.clone();
    let edit: NexRoute = get("/admin/edit/:slug", move |cx: &mut NexCx<'_>| {
        let slug = cx.param("slug")?.into_owned();
        let Some(entry) = p.content.snapshot().find_any(&slug) else {
            return Err(crate::site::fail(
                cx,
                404,
                "admin.unknown",
                "No post or page has that slug. It may have been renamed or removed.",
            ));
        };
        let values: Vec<(String, String)> = entry
            .all_fields
            .iter()
            .map(|f| (f.name.clone(), f.value.clone()))
            .collect();
        let Some(of) = p.content.snapshot().fields().kind(&entry.kind) else {
            return Err(web_net::Error::not_found("admin.kind"));
        };
        let view = with_fields(filled(editor(cx, &p)?, &entry), &p, of, &values, false);
        cx.render(&p.editor_page(&format!("Edit {}", entry.title), view))
    })
    .allow(EDITING)
    .template("admin/edit")
    .name("admin-edit");

    let p = pages.clone();
    let pics = pictures.clone();
    // A picture comes with the form: room for one a little over the largest
    // (it is told so in words), and the text.
    let limits = pictures.as_ref().map(|pics| {
        let max = pics.max_bytes();
        form_net::Limits::DEFAULT
            .with_max_files(1)
            .with_max_file_bytes(2 * max)
            .with_max_body_bytes(crate::site_media::save_body_max(max))
    });
    let save: NexRoute = post("/admin/save", move |cx: &mut NexCx<'_>| {
        let mut form: EntryForm = cx.form()?;
        // A picture first (G-155): kept, then named in the body where the
        // writer asked, so a form refused for anything else comes back with
        // it in place.
        let mut refused = None;
        let mut slow_down = None;
        if let Some(file) = form.picture.take() {
            // Words for people who can't see it, unless it is only
            // decoration, said so.
            let decorative = form.picture_decorative == "true";
            let alt = form.picture_alt.trim();
            match &pics {
                None => refused = Some("This site doesn't keep pictures.".to_owned()),
                Some(_) if alt.is_empty() && !decorative => {
                    refused = Some(
                        "Describe the picture for people who can't see it, or tick that it is only decoration."
                            .to_owned(),
                    );
                }
                Some(pics) => match pics.keep(editor_of(cx), file.bytes()) {
                    Ok(name) => {
                        let alt = if decorative { "" } else { alt };
                        let markup = crate::content::picture_markup(alt, &name);
                        form.body = crate::content::place_picture(&form.body, &markup);
                        form.picture_alt.clear();
                        form.picture_decorative.clear();
                    }
                    Err(why) => {
                        if let crate::site_media::Refused::SlowDown(ms) = why {
                            slow_down = Some(ms);
                        }
                        refused = Some(why.words());
                    }
                },
            }
        }
        let Some(kind) = p.content.snapshot().fields().kind(&form.kind) else {
            return Err(web_net::Error::unprocessable("admin.kind"));
        };
        // A new entry of a declared kind with a `slug` rule and no slug
        // typed gets one made from its fields.
        let made = match kind {
            Kind::Declared(d)
                if form.slug.trim().is_empty() && form.was.trim().is_empty() && !d.slug_from.is_empty() =>
            {
                let snapshot = p.content.snapshot();
                crate::content::slug_from(d, &form.fields, |s| snapshot.contains(s))
            }
            _ => None,
        };
        let draft = Draft {
            kind,
            slug: made.as_deref().unwrap_or(form.slug.trim()),
            title: form.title.trim(),
            summary: form.summary.trim(),
            body: &form.body,
            date: form.date.trim(),
            meta: form.meta(),
            fields: form.fields.clone(),
            publish: crate::content::Publish {
                // A kind with owners keeps the account that made the entry;
                // a new one is the signed-in editor's.
                owner: if crate::content::owned(kind) {
                    let was = form.was.trim();
                    let kept = (!was.is_empty())
                        .then(|| p.content.snapshot().find_any(was))
                        .flatten()
                        .map(|e| e.owner.clone())
                        .filter(|o| !o.is_empty());
                    kept.unwrap_or_else(|| editor_of(cx).to_string())
                } else {
                    String::new()
                },
                ..form.publish()
            },
        };
        let was = form.was.trim();
        let saved = match refused {
            Some(why) => Err(SaveError::Invalid(Invalid(why))),
            None => p.content.save(&draft, (!was.is_empty()).then_some(was)),
        };
        match saved {
            // A draft or a scheduled entry isn't on the site yet: its
            // preview instead.
            Ok(()) => {
                let live = p.content.snapshot().find(draft.slug).is_some();
                if live {
                    cx.redirect(303, &path_of(kind, draft.slug))
                } else {
                    cx.redirect(303, &preview_of(kind, draft.slug))
                }
            }
            Err(SaveError::Invalid(why)) => {
                // The form again, as it was typed, with the reason.
                let view = Editor {
                    error: why.0,
                    existing: !was.is_empty(),
                    kind: form.kind.clone(),
                    slug: form.slug.clone(),
                    was: form.was.clone(),
                    title: form.title.clone(),
                    summary: form.summary.clone(),
                    date: form.date.clone(),
                    draft: form.status == "draft",
                    publish_at: form.publish_at.clone(),
                    body: form.body.clone(),
                    meta: form.meta(),
                    status: form.status.clone(),
                    ..editor(cx, &p)?
                };
                let view = with_fields(view, &p, kind, &form.fields, false);
                match slow_down {
                    Some(ms) => {
                        cx.status(429);
                        cx.set_header("retry-after", ms.div_ceil(1000).max(1).to_string());
                    }
                    None => {
                        cx.status(422);
                    }
                }
                cx.render(&p.editor_page("Not saved", view))
            }
            Err(SaveError::Store(e)) => Err(store_failed(&e)),
        }
    })
    .allow(EDITING)
    .template("admin/edit")
    .name("admin-save")
    // A save makes the listing, feed and sitemap again: on the CPU pool,
    // so a reactor worker never waits on it while pages queue.
    .work(serve_net::WorkClass::Cpu);
    let save = match limits {
        Some(limits) => save.form_limits(limits),
        None => save,
    };

    let p = pages.clone();
    let delete: NexRoute = post("/admin/delete", move |cx: &mut NexCx<'_>| {
        let form: DeleteForm = cx.form()?;
        p.content
            .remove(form.slug.trim())
            .map_err(|e| store_failed(&e))?;
        cx.redirect(303, "/admin")
    })
    .allow(EDITING)
    .name("admin-delete")
    .work(serve_net::WorkClass::Cpu);

    [list, new_entry, edit, save, delete]
}

/// Client addresses tracked at once; past it the stalest entries go.
const TRACKED: usize = 10_000;

/// The memory password hashing may hold at once by default
/// (`auth.hash_memory`): 256 MiB.
pub const HASH_MEMORY: u64 = 256 * 1024 * 1024;

/// What one password hash holds while it runs, in bytes: the Argon2id
/// memory cost nex-db hashes with (crypt-io's parameters, 19 MiB today),
/// read from crypt-io so the limit follows it, and 1 MiB for the rest of
/// the work.
#[must_use]
pub fn hash_cost() -> u64 {
    u64::from(crypt_io::kdf::Argon2Params::default().m_cost) * 1024 + 1024 * 1024
}

/// The smallest and largest `auth.hash_memory`: one hash, and 16 GiB.
#[must_use]
pub fn hash_memory_range() -> (u64, u64) {
    (hash_cost(), 16 * 1024 * 1024 * 1024)
}

/// How often a note says sign-ins were answered busy.
const BUSY_NOTE: std::time::Duration = std::time::Duration::from_secs(60);

/// Sign-in attempts per client address (`auth.lockout.address_attempts`
/// per `address_window`): past it the address waits, before any password is
/// hashed.
#[derive(Debug, Default)]
pub(crate) struct Attempts(
    std::sync::Mutex<std::collections::HashMap<std::net::IpAddr, (std::time::Instant, u32)>>,
);

impl Attempts {
    /// Counts one attempt from `client`: `false` when it is over `limit`
    /// within `window`.
    pub(crate) fn admit(
        &self,
        client: std::net::IpAddr,
        now: std::time::Instant,
        limit: u32,
        window: std::time::Duration,
    ) -> bool {
        let mut map = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if map.len() >= TRACKED && !map.contains_key(&client) {
            map.retain(|_, (since, _)| now.duration_since(*since) < window);
            if map.len() >= TRACKED {
                let stalest = map
                    .iter()
                    .min_by_key(|(_, (since, _))| *since)
                    .map(|(a, _)| *a);
                if let Some(a) = stalest {
                    map.remove(&a);
                }
            }
        }
        let entry = map.entry(client).or_insert((now, 0));
        if now.duration_since(entry.0) >= window {
            *entry = (now, 0);
        }
        entry.1 = entry.1.saturating_add(1);
        entry.1 <= limit
    }

    /// How long until `client`'s count starts again, for `Retry-After`.
    pub(crate) fn wait(
        &self,
        client: std::net::IpAddr,
        now: std::time::Instant,
        window: std::time::Duration,
    ) -> std::time::Duration {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&client)
            .map_or(std::time::Duration::ZERO, |(since, _)| {
                window.saturating_sub(now.duration_since(*since))
            })
    }
}

/// A pace for a whole site: `per_hour` at most an hour, taken evenly once a
/// burst of that many is spent, so a wave of sign-ups slows to a trickle
/// instead of shutting the door for an hour.
#[derive(Debug, Default)]
pub(crate) struct Pace(std::sync::Mutex<Option<(std::time::Instant, f64)>>);

impl Pace {
    /// Takes one: `Err` with how long until the next one when there is
    /// none left.
    pub(crate) fn take(
        &self,
        now: std::time::Instant,
        per_hour: u32,
    ) -> Result<(), std::time::Duration> {
        let full = f64::from(per_hour.max(1));
        let per_sec = full / 3600.0;
        let mut state = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (at, tokens) = state.get_or_insert((now, full));
        let have = (*tokens + now.duration_since(*at).as_secs_f64() * per_sec).min(full);
        *at = now;
        if have >= 1.0 {
            *tokens = have - 1.0;
            Ok(())
        } else {
            *tokens = have;
            Err(std::time::Duration::from_secs_f64((1.0 - have) / per_sec))
        }
    }
}

/// Passwords hashed at once, for the whole process: every realm's site
/// shares one. Argon2id takes CPU and memory both, so the limit is the
/// smaller of the CPU pool's threads less a quarter kept for other work
/// (saves), and `auth.hash_memory` over [`hash_cost`]; at least one. A
/// sign-in past it answers 503 at once, and a note says how many did, once a
/// minute while it lasts.
#[derive(Debug)]
pub struct Hashing {
    busy: std::sync::atomic::AtomicUsize,
    limit: usize,
    refused: std::sync::atomic::AtomicU64,
    /// When the last note went out, and the count it gave.
    noted: std::sync::Mutex<(Option<std::time::Instant>, u64)>,
}

impl Hashing {
    /// The limit for a CPU pool of `cpu_threads` (0 for none: the workers
    /// hash, two at once) and `memory` bytes for hashing.
    #[must_use]
    pub fn new(cpu_threads: u16, memory: u64) -> Hashing {
        let n = usize::from(cpu_threads);
        let cpu = if n == 0 { 2 } else { n - n / 4 };
        let by_memory = usize::try_from(memory / hash_cost()).unwrap_or(usize::MAX);
        Hashing {
            busy: std::sync::atomic::AtomicUsize::new(0),
            limit: cpu.min(by_memory).max(1),
            refused: std::sync::atomic::AtomicU64::new(0),
            noted: std::sync::Mutex::new((None, 0)),
        }
    }

    /// Passwords hashed at once, at most.
    #[must_use]
    pub fn limit(&self) -> usize {
        self.limit
    }

    /// Sign-ins (and other password checks) answered busy since the start.
    #[must_use]
    pub fn refused(&self) -> u64 {
        self.refused.load(std::sync::atomic::Ordering::Relaxed)
    }

    fn refuse(&self) {
        let total = self
            .refused
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            + 1;
        // One note a minute at most; a refusal that finds another noting
        // leaves it to that one.
        let Ok(mut noted) = self.noted.try_lock() else {
            return;
        };
        let now = std::time::Instant::now();
        if noted.0.is_some_and(|t| now.duration_since(t) < BUSY_NOTE) {
            return;
        }
        let since = total - noted.1;
        *noted = (Some(now), total);
        drop(noted);
        crate::events::warn(format!(
            "password hashing is at its limit of {} at once: {since} answered busy (503) since the last note, {total} since the start; auth.hash_memory or gateway.cpu_threads raise it",
            self.limit
        ));
    }
}

impl Default for Hashing {
    fn default() -> Hashing {
        Hashing::new(2, HASH_MEMORY)
    }
}

/// A slot for hashing one password, given back when dropped.
pub(crate) struct HashSlot<'a>(&'a Hashing);

pub(crate) fn hash_slot(h: &Hashing) -> Option<HashSlot<'_>> {
    use std::sync::atomic::Ordering;
    let mut n = h.busy.load(Ordering::Acquire);
    while n < h.limit {
        match h
            .busy
            .compare_exchange_weak(n, n + 1, Ordering::AcqRel, Ordering::Acquire)
        {
            Ok(_) => return Some(HashSlot(h)),
            Err(now) => n = now,
        }
    }
    h.refuse();
    None
}

impl Drop for HashSlot<'_> {
    fn drop(&mut self) {
        self.0
            .busy
            .fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
    }
}

fn random_hex() -> Result<String, web_net::Error> {
    let bytes = crypt_io::generate_key().map_err(|_| web_net::Error::internal("random"))?;
    Ok(bytes[..16].iter().map(|b| format!("{b:02x}")).collect())
}

/// The keys the nex-db site derives from the master secret, and its boot
/// account.
#[derive(Debug)]
pub struct SiteKeys {
    /// The forms' CSRF key.
    pub csrf: crypt_io::Zeroizing<[u8; 32]>,
    /// The push key's scalar (VAPID, G-156), derived like the others.
    pub push: crypt_io::Zeroizing<[u8; 32]>,
    /// The sealed sign-in cookies' keys.
    pub cookies: CookieKeys,
    /// The boot account (`auth.admin`), never disabled or removed from the
    /// accounts page.
    pub boot: Option<String>,
}

/// Builds the site behind nex-db's accounts; `chat` is its realm's
/// messenger, when the site has one, for the chat page's file uploads.
#[allow(clippy::too_many_arguments)]
pub fn build(
    auth: NexAuth,
    access: Access,
    content: Content,
    engine: SiteEngine,
    settings: &SiteSettings,
    keys: SiteKeys,
    chat: Option<Arc<crate::chat::Chat>>,
    pictures: Option<crate::site_media::Pictures>,
    hashing: Arc<Hashing>,
    ready: impl Fn() -> bool + Send + Sync + 'static,
) -> Result<NexApp, String> {
    let csrf_key = keys.csrf;
    let boot = keys.boot;
    // A theme without the messenger's page still serves the socket.
    let chat_page = web_net::Render::template(&engine, "chat").is_some();
    let mut pages = Pages::new(settings, content);
    pages.picture_bytes = pictures
        .as_ref()
        .map_or(0, crate::site_media::Pictures::max_bytes);
    pages.chat_mail = crate::site_chat_mail::offered(settings, chat.as_ref());
    crate::site_chat_mail::start(
        &auth,
        &keys.cookies,
        settings,
        chat.as_ref(),
        if settings.chat.is_some() && chat_page {
            "/chat"
        } else {
            "/"
        },
    );
    #[cfg(feature = "push")]
    crate::site_push::start(chat.as_ref(), &keys.push, settings);
    // A declared kind needs its template before anything is served.
    crate::site::check_kind_templates(&engine, &pages)?;
    // The key outlives a restart (`crate::secret`): a form opened before it
    // still posts after it. web-net checks each request against the origin
    // it came in on, one of the site's hosts.
    let builder = configure(
        App::with_gate(NexGate { access })
            .render(engine)
            .csrf(*csrf_key),
        settings,
        ready,
    );

    let p = pages.clone();
    let a = auth.clone();
    let verify = settings.signup.verify;
    let account: NexRoute = get("/account", move |cx: &mut NexCx<'_>| {
        let notice = if cx.query("saved")?.is_some() {
            "Your profile is saved."
        } else if cx.query("confirmed")?.is_some() {
            "Your email is confirmed. You can post now."
        } else if let Some(m) = cx.query("mail")? {
            if m == "0" {
                "You won't get mail about messages you miss."
            } else {
                "You'll get mail about messages you miss while away."
            }
        } else if cx.query("sent")?.is_some() {
            "A new link is on its way to your email. It works for two days."
        } else if let Some(p) = cx.query("picture")? {
            if p == "0" {
                "Your picture is taken away."
            } else {
                "Your picture is saved."
            }
        } else {
            ""
        };
        crate::site_profile::account_page(&p, &a, verify, cx, None, "", notice)
    })
    .allow(MEMBER_PAGE)
    .template("account")
    .name("account");

    let https_sign_in = settings.https_sign_in;
    let sign_in_form = {
        let p = pages.clone();
        move |cx: &mut NexCx<'_>, error: &str, email: &str| -> web_net::Result {
            // The form posts back here, keeping where to go after.
            let mut back = "/sign-in".to_owned();
            if let Some(next) = cx.next_path()? {
                back.push_str("?next=");
                back.push_str(&query_value(&cx.url(&next)?));
            }
            if https_sign_in && cx.request().scheme().as_str() != "https" {
                // The browser keeps no Secure cookie from a plain http page:
                // signing in works over https only.
                let url = format!("https://{}{}", cx.request().host(), cx.url(&back)?);
                return cx.redirect_external(303, &url);
            }
            if web_net::Identity::csrf_binding(cx.identity()).is_none() {
                if cx.query("cookies")?.is_some() {
                    // Came back without the cookie: the browser refuses it.
                    cx.status(400);
                    let form = Form {
                        error: "Signing in needs cookies. Please allow cookies for this site, then try again."
                            .to_owned(),
                        ..Form::default()
                    };
                    return cx.render(&p.page("Sign in", None, "", Some(form)));
                }
                // The first visit: a pre-session cookie, then the same page
                // (marked, so a browser that refuses the cookie is told
                // instead of sent round again), so the form's token is bound
                // to this visitor.
                let pre = random_hex()?;
                cx.set_header(
                    "set-cookie",
                    format!("{PRE_COOKIE}={pre}; Path=/; Secure; HttpOnly; SameSite=Lax"),
                );
                let again = if back.contains('?') {
                    format!("{back}&cookies=1")
                } else {
                    format!("{back}?cookies=1")
                };
                return cx.redirect(303, &again);
            }
            let action = cx.url(&back)?;
            let form = Form {
                action,
                csrf: cx.csrf_token()?,
                error: error.to_owned(),
                email: email.to_owned(),
                ..Form::default()
            };
            // Back from signing up: the same words whether or not an
            // account was made.
            let notice = if !error.is_empty() {
                ""
            } else if cx.query("registered")?.is_some() {
                match cx.query("confirm")?.as_deref() {
                    Some("email") => {
                        "If that email was new here, your account is made and a link to confirm it is on its way. Sign in below: you can read now, and post once you follow the link. Not in your inbox in a few minutes? Look in spam or junk; your account page sends it again."
                    }
                    Some("admin") => {
                        "If that email was new here, your account is made. Sign in below: you can read now, and post once an administrator approves it."
                    }
                    _ => "If that email was new here, your account is ready: sign in below.",
                }
            } else if cx.query("reset")?.is_some() {
                "Your password is changed. Sign in with the new one."
            } else {
                ""
            };
            cx.render(&p.page("Sign in", None, notice, Some(form)))
        }
    };

    let show = sign_in_form.clone();
    let sign_in: NexRoute = get("/sign-in", move |cx: &mut NexCx<'_>| {
        if !cx.identity().identity.is_guest() {
            let next = cx.next_path()?.unwrap_or_else(|| "/account".to_owned());
            return cx.redirect(303, &next);
        }
        show(cx, "", "")
    })
    .public()
    .template("sign-in")
    .name("sign-in");

    let accounts = Accounts {
        auth: auth.clone(),
        pages: pages.clone(),
        keys: keys.cookies,
        attempts: Arc::new(Attempts::default()),
        failures: Arc::default(),
        hashing,
        boot,
        show: Arc::new(sign_in_form),
        spent: Arc::default(),
        api: settings.api.enabled,
        register: settings.register,
        contact: settings.contact,
        forms: settings.forms.clone(),
        contacts: Arc::new(Attempts::default()),
        contact_pace: Arc::default(),
        signup: settings.signup,
        busy_logged: Arc::default(),
        pace: Arc::default(),
        signups: Arc::new(Attempts::default()),
        resets: Arc::new(Attempts::default()),
        pictures: Arc::new(Attempts::default()),
        mail: settings.mail.clone(),
        welcome: if settings.chat.is_some() && chat_page {
            "/chat".to_owned()
        } else {
            "/account".to_owned()
        },
        chat: chat.clone(),
    };
    let a = auth;
    let sign_out: NexRoute = post("/sign-out", move |cx: &mut NexCx<'_>| {
        if let Some(token) = cx
            .header("cookie")
            .and_then(|h| cookie(h, SESSION_COOKIE))
            .map(str::to_owned)
        {
            let clear = a
                .sign_out(&token)
                .map_err(|_| web_net::Error::unavailable("auth.unavailable"))?;
            if let wasp_core::Subject::User(user) = cx.identity().identity.subject() {
                let who = a
                    .identifier_of(user)
                    .ok()
                    .flatten()
                    .unwrap_or_else(|| format!("{:032x}", user.0));
                crate::events::audit_from(
                    a.realm(),
                    &who,
                    "signed_out",
                    &who,
                    "",
                    cx.request().client().addr(),
                );
            }
            cx.set_header("set-cookie", clear);
            cx.set_header(
                "set-cookie",
                crate::site_device::clear(crate::site_device::BOUND_COOKIE),
            );
        }
        cx.redirect(303, "/")
    })
    .allow(Rule::needs(3, SESSION))
    .name("sign-out");

    let [
        home,
        older,
        post_page,
        about,
        page,
        search,
        feed,
        sitemap,
        robots,
    ] = content_routes::<NexWho, Rule>(&pages, settings.private.then_some(SIGNED_IN));
    let [list, new_entry, edit, save, delete] = editor_routes(&pages, pictures.clone());
    let [preview_post, preview_page] = preview_routes(&pages);
    let kinds =
        crate::site::kind_routes::<NexWho, Rule>(&pages, settings.private.then_some(SIGNED_IN));
    let kind_previews = kind_preview_routes(&pages);
    let owners = owner_routes(&pages, pictures.clone());
    let mut builder = builder
        .route(search)
        .route(feed)
        .route(sitemap)
        .route(robots)
        .route(home)
        .route(older)
        .route(post_page)
        .route(about)
        .route(page)
        .route(list)
        .route(new_entry)
        .route(edit)
        .route(save)
        .route(delete)
        .route(preview_post)
        .route(preview_page)
        .route(account)
        .route(sign_in)
        .route(sign_out);
    for route in kinds.into_iter().chain(kind_previews).chain(owners) {
        builder = builder.route(route);
    }
    for route in crate::site_account::routes(&accounts) {
        builder = builder.route(route);
    }
    for route in crate::site_admin::audit_routes(&accounts)
        .into_iter()
        .chain(crate::site_admin::routes(&accounts))
        .chain(crate::site_contact::admin_routes(&accounts))
        .chain(crate::site_forms::admin_routes(&accounts))
    {
        builder = builder.route(route);
    }
    if settings.api.enabled {
        for route in crate::api::routes(&settings.api, &pages, &accounts.auth) {
            builder = builder.route(route);
        }
    }
    // The messenger's page, when the messenger is on and the theme has one.
    if let Some(socket) = settings.chat.as_ref().filter(|_| chat_page) {
        let socket = format!("{}{socket}", settings.base.trim_end_matches('/'));
        let p = pages.clone();
        let files = chat.as_ref().is_some_and(|c| c.file_settings().on());
        let chat_page: NexRoute = get("/chat", move |cx: &mut NexCx<'_>| {
            let mut view = p.page("Messages", None, "", None);
            view.chat.clone_from(&socket);
            if files {
                view.chat_files = cx.url("/chat/files")?;
                view.chat_csrf = cx.csrf_token()?;
            }
            cx.set_header("cache-control", "no-store");
            cx.render(&view)
        })
        .allow(MEMBER_PAGE)
        .template("chat")
        .name("chat");
        builder = builder.route(chat_page);
        if let Some(chat) = &chat {
            for route in crate::site_files::routes(chat) {
                builder = builder.route(route);
            }
            for route in crate::site_push::routes(chat) {
                builder = builder.route(route);
            }
        }
    }
    // Sessions bound to the browser that signed in, once the database is
    // ready for them.
    #[cfg(feature = "devices")]
    for route in crate::site_device::routes(&accounts.auth) {
        builder = builder.route(route);
    }
    // The pictures entries show (G-155), swept of those none shows.
    if let Some(pictures) = &pictures {
        pictures.sweeper().watch(&pages.content);
        for route in crate::site_media::routes(pictures, &pages.content, settings.private) {
            builder = builder.route(route);
        }
    }
    builder.build().map_err(|e| format!("site: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;
    use std::time::{Duration, Instant};

    #[test]
    fn an_address_gets_its_attempts_per_window_and_no_more() {
        let a = Attempts::default();
        let ip: IpAddr = "198.51.100.7".parse().expect("ip");
        let other: IpAddr = "198.51.100.8".parse().expect("ip");
        let t = Instant::now();
        let window = Duration::from_secs(600);
        for _ in 0..10 {
            assert!(a.admit(ip, t, 10, window));
        }
        assert!(!a.admit(ip, t, 10, window), "over the limit");
        assert!(
            a.admit(other, t, 10, window),
            "another address is not affected"
        );
        assert!(
            a.admit(ip, t + window + Duration::from_secs(1), 10, window),
            "a new window"
        );
    }

    #[test]
    fn hashing_slots_are_bounded_and_given_back() {
        let h = Hashing::default();
        assert_eq!(h.limit(), 2);
        let held: Vec<_> = (0..h.limit())
            .map(|_| hash_slot(&h).expect("slot"))
            .collect();
        assert!(hash_slot(&h).is_none(), "all slots in use");
        assert_eq!(h.refused(), 1);
        drop(held);
        assert!(hash_slot(&h).is_some());
    }

    #[test]
    fn the_hashing_limit_follows_the_cpu_pool_and_the_memory_budget() {
        let mib = 1024 * 1024;
        // Argon2id's memory cost, as crypt-io hashes today, and 1 MiB.
        assert_eq!(hash_cost(), 20 * mib);
        // A quarter of the pool is kept for saves and other work.
        assert_eq!(Hashing::new(8, HASH_MEMORY).limit(), 6);
        assert_eq!(Hashing::new(4, HASH_MEMORY).limit(), 3);
        assert_eq!(Hashing::new(2, HASH_MEMORY).limit(), 2);
        assert_eq!(Hashing::new(1, HASH_MEMORY).limit(), 1);
        // No pool: the workers hash, two at once.
        assert_eq!(Hashing::new(0, HASH_MEMORY).limit(), 2);
        // Memory binds before CPU: room for five hashes holds five.
        assert_eq!(Hashing::new(32, 5 * hash_cost() + mib).limit(), 5);
        assert_eq!(Hashing::new(32, HASH_MEMORY).limit(), 12);
        // Always at least one.
        assert_eq!(Hashing::new(8, mib).limit(), 1);
    }
}
