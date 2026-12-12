//! The account page's profile form on the nex-db site: the name an account
//! shows others and the realm's profile fields (`crate::profile`).
//!
//! | Path | Who | What |
//! |---|---|---|
//! | `GET /account` | signed in | the account page, with the profile form |
//! | `POST /account/profile` | signed in | saves the name and every field at once |
//! | `POST /account/picture` | signed in | a new picture (PNG, JPEG, WebP; `PICTURE_MAX`) |
//! | `POST /account/picture/remove` | signed in | takes the picture away |
//! | `GET /account/picture/:id` | signed in | a member's picture, by account id |

use std::sync::Arc;

use wasp_core::{Subject, UserId};
use web_net::form_net;
use web_net::{get, post};

use crate::content::FIELD_PREFIX;
use crate::nex::{NexAuth, PICTURE_MAX, PictureRefused};
use crate::profile::{AVATAR, Visible};
use crate::site::Pages;
use crate::site_account::{Accounts, SIGNED_IN, store};
use crate::site_nex::{EDITOR, NexCx, NexRoute};
use crate::site_register::email_key;
use crate::theme::{Choice, FieldInput, Form, ProfileView};

/// The most fields one save carries.
const FORM_FIELDS: usize = 2 * crate::content::MAX_FIELDS;

/// The profile form as posted: the name, and each `f_<name>` value.
#[derive(Default)]
struct ProfileForm {
    name: String,
    fields: Vec<(String, String)>,
}

#[derive(Default)]
struct ProfileFormBuilder {
    form: ProfileForm,
    seen: std::collections::HashSet<String>,
}

impl form_net::FormBuilder for ProfileFormBuilder {
    type Output = ProfileForm;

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
        if name == "name" {
            value.clone_into(&mut self.form.name);
        } else if let Some(field) = name.strip_prefix(FIELD_PREFIX) {
            if self.form.fields.len() >= FORM_FIELDS {
                return Err(refuse(ExtractError::Invalid("too many fields")));
            }
            self.form.fields.push((field.to_owned(), value.to_owned()));
        } else {
            return Err(refuse(ExtractError::Unknown));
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

    fn finish(self) -> Result<ProfileForm, form_net::FormError> {
        Ok(self.form)
    }
}

impl form_net::FromForm for ProfileForm {
    type Builder = ProfileFormBuilder;
}

/// Who sees a field, in words for its help line.
fn who_sees(visible: Visible, in_chat: bool) -> &'static str {
    match (visible, in_chat) {
        (Visible::Me, _) | (_, false) => "Only you see this.",
        (Visible::Members, true) => "Members see this on your profile.",
        (Visible::Everyone, true) => "Everyone sees this on your profile.",
    }
}

/// The signed-in account.
fn user_of(cx: &NexCx<'_>) -> web_net::Result<UserId> {
    match cx.identity().identity.subject() {
        Subject::User(u) => Ok(u),
        _ => Err(web_net::Error::internal("account: not signed in")),
    }
}

/// The account page for `user`: the profile form filled from `shown` (the
/// name and values a refused save posted) or the store, with `error` or
/// `notice` over it.
pub(crate) fn account_page(
    pages: &Pages,
    auth: &NexAuth,
    verify: crate::site::Verify,
    cx: &mut NexCx<'_>,
    shown: Option<(String, Vec<String>)>,
    error: &str,
    notice: &str,
) -> web_net::Result {
    let user = user_of(cx)?;
    let csrf = cx.csrf_token()?;
    let (name, values) = match shown {
        Some(s) => s,
        None => auth.profile_of(user).map_err(store)?.unwrap_or_default(),
    };
    let picture = if auth.profile_fields().avatar() {
        auth.profile_fields()
            .all()
            .iter()
            .position(|f| f.decl.name == AVATAR)
            .and_then(|i| values.get(i).cloned())
            .unwrap_or_default()
    } else {
        String::new()
    };
    let fields = auth
        .profile_fields()
        .all()
        .iter()
        .enumerate()
        .filter(|(_, f)| f.decl.name != AVATAR)
        .map(|(i, f)| {
            let value = values.get(i).cloned().unwrap_or_default();
            let help = if f.decl.help.is_empty() {
                who_sees(f.visible, f.in_chat).to_owned()
            } else {
                format!("{} {}", f.decl.help, who_sees(f.visible, f.in_chat))
            };
            Arc::new(FieldInput {
                name: f.key(),
                label: f.decl.label.clone(),
                kind: f.decl.kind.as_str().to_owned(),
                options: f
                    .decl
                    .options
                    .iter()
                    .map(|o| Choice {
                        value: o.clone(),
                        selected: *o == value,
                    })
                    .collect(),
                value,
                required: f.decl.required,
                help,
            })
        })
        .collect();
    let form = Form {
        action: cx.url("/sign-out")?,
        csrf: csrf.clone(),
        // The email the account signs in with.
        user: auth
            .identifier_of(user)
            .map_err(store)?
            .unwrap_or_else(|| format!("{:032x}", user.0)),
        editor: cx.identity().identity.perms().contains(EDITOR),
        ..Form::default()
    };
    let profile = ProfileView {
        action: cx.url("/account/profile")?,
        csrf,
        name,
        fields: Arc::new(fields),
        error: error.to_owned(),
        notice: notice.to_owned(),
        pictures: auth.profile_fields().avatar(),
        picture,
        picture_action: cx.url("/account/picture")?,
        picture_remove: cx.url("/account/picture/remove")?,
        picture_max_kb: (PICTURE_MAX / 1024) as u64,
        // Held after sign-up: how it gets to post. A site that turned
        // email off since leaves it to an administrator.
        confirm: if auth.is_held(user).map_err(store)? {
            match verify {
                crate::site::Verify::Email => "email",
                _ => "admin",
            }
            .to_owned()
        } else {
            String::new()
        },
        confirm_send: cx.url("/account/confirm/send")?,
        chat_mail: if !pages.chat_mail {
            String::new()
        } else if auth.chat_mail_on(user).map_err(store)? {
            "on".to_owned()
        } else {
            "off".to_owned()
        },
        chat_mail_action: cx.url("/account/chat-mail")?,
    };
    let mut page = pages.page("Account", None, "", Some(form));
    page.profile = Some(Arc::new(profile));
    cx.render(&page)
}

/// `POST /account/profile`.
pub(crate) fn routes(acc: &Accounts) -> Vec<NexRoute> {
    let s = acc.clone();
    let save: NexRoute = post("/account/profile", move |cx: &mut NexCx<'_>| {
        let user = user_of(cx)?;
        let form: ProfileForm = cx.form()?;
        let fields = s.auth.profile_fields();
        if let Some((n, _)) = form.fields.iter().find(|(n, _)| fields.get(n).is_none()) {
            cx.status(422);
            let why = format!("There is no field `{n}`.");
            return account_page(&s.pages, &s.auth, s.signup.verify, cx, None, &why, "");
        }
        let values: Vec<String> = fields
            .all()
            .iter()
            .map(|f| {
                form.fields
                    .iter()
                    .find(|(n, _)| *n == f.decl.name)
                    .map(|(_, v)| v.clone())
                    .unwrap_or_default()
            })
            .collect();
        match s
            .auth
            .set_profile(user, &form.name, &values)
            .map_err(store)?
        {
            Ok(()) => {
                let by = s.who(user);
                crate::events::audit_with(s.auth.realm(), &by, "profile_changed", &by, "");
                cx.redirect(303, "/account?saved=1")
            }
            Err(why) => {
                cx.status(422);
                account_page(
                    &s.pages,
                    &s.auth,
                    s.signup.verify,
                    cx,
                    Some((form.name.trim().to_owned(), values)),
                    &why,
                    "",
                )
            }
        }
    })
    .allow(SIGNED_IN)
    .template("account")
    .name("account-profile");
    let mut routes = vec![save];
    routes.extend(picture_routes(acc));
    routes
}

form_net::form! {
    struct PictureForm { image: form_net::FileData }
    ignore = ["csrf_token"];
}

/// Picture uploads one account may make in a day, kept or refused.
const PICTURES_PER_DAY: u32 = 20;

/// The picture routes: upload, remove, and serve.
/// The largest picture upload body; the gateway lets `/account/picture`
/// carry this much.
pub(crate) const PICTURE_BODY: u64 = 2 * PICTURE_MAX as u64 + 16 * 1024;

fn picture_routes(acc: &Accounts) -> Vec<NexRoute> {
    // One file, a little over the largest picture, so a picture just over
    // it is told so in words rather than refused by the parser.
    let limits = form_net::Limits::DEFAULT
        .with_max_files(1)
        .with_max_fields(4)
        .with_max_file_bytes(2 * PICTURE_MAX as u64)
        .with_max_body_bytes(PICTURE_BODY);
    let s = acc.clone();
    let upload: NexRoute = post("/account/picture", move |cx: &mut NexCx<'_>| {
        let user = user_of(cx)?;
        if !s.auth.profile_fields().avatar() {
            return Err(web_net::Error::not_found("account.no_picture"));
        }
        let refuse = |cx: &mut NexCx<'_>, why: &str| {
            cx.status(422);
            account_page(&s.pages, &s.auth, s.signup.verify, cx, None, why, "")
        };
        let too_big = format!(
            "That picture is too big: the largest is {} KB.",
            PICTURE_MAX / 1024
        );
        let form: PictureForm = match cx.form() {
            Ok(f) => f,
            Err(e) if e.status_hint() == 413 => return refuse(cx, &too_big),
            Err(e) => return Err(e.into()),
        };
        let day = std::time::Duration::from_secs(86_400);
        if !s.pictures.admit(
            email_key(&format!("picture {:032x}", user.0)),
            std::time::Instant::now(),
            PICTURES_PER_DAY,
            day,
        ) {
            return refuse(
                cx,
                "That is a lot of new pictures for one day. Try again tomorrow.",
            );
        }
        // Where it was taken and the camera's details are taken out before
        // it is kept; within the size only, so nothing big is parsed.
        let sent = form.image.bytes();
        let clean = if !sent.is_empty() && sent.len() <= PICTURE_MAX {
            match crate::site_media::strip_metadata(sent) {
                Some(clean) => clean,
                None => return refuse(cx, "That file is not a PNG, JPEG or WebP picture."),
            }
        } else {
            sent.to_vec()
        };
        match s.auth.set_picture(user, &clean).map_err(store)? {
            Ok(_) => {
                let by = s.who(user);
                crate::events::audit_with(s.auth.realm(), &by, "picture_changed", &by, "");
                cx.redirect(303, "/account?picture=1")
            }
            Err(PictureRefused::Size) if form.image.bytes().is_empty() => {
                refuse(cx, "Choose a picture to upload first.")
            }
            Err(PictureRefused::Size) => refuse(cx, &too_big),
            Err(PictureRefused::Type) => {
                refuse(cx, "That file is not a PNG, JPEG or WebP picture.")
            }
        }
    })
    .allow(SIGNED_IN)
    .template("account")
    .form_limits(limits)
    .name("account-picture");

    let s = acc.clone();
    let remove: NexRoute = post("/account/picture/remove", move |cx: &mut NexCx<'_>| {
        let user = user_of(cx)?;
        s.auth.remove_picture(user).map_err(store)?;
        let by = s.who(user);
        crate::events::audit_with(s.auth.realm(), &by, "picture_removed", &by, "");
        cx.redirect(303, "/account?picture=0")
    })
    .allow(SIGNED_IN)
    .template("account")
    .name("account-picture-remove");

    let s = acc.clone();
    let serve: NexRoute = get("/account/picture/:id", move |cx: &mut NexCx<'_>| {
        let id = cx.param("id")?;
        let account = match (id.len(), u128::from_str_radix(&id, 16)) {
            (32, Ok(a)) => a,
            _ => return Err(web_net::Error::not_found("account.no_picture")),
        };
        if !s.auth.profile_fields().avatar() {
            return Err(web_net::Error::not_found("account.no_picture"));
        }
        let Some((kind, bytes, at)) = s.auth.picture(account).map_err(store)? else {
            return Err(web_net::Error::not_found("account.no_picture"));
        };
        // Only ever shown as an image: never sniffed, never run.
        cx.set_header("x-content-type-options", "nosniff");
        cx.set_header("content-security-policy", "default-src 'none'; sandbox");
        cx.set_header("content-disposition", "inline");
        // The address carries the version, so a copy never goes stale; it
        // is a member's, so only the member's own browser keeps it.
        cx.set_header("cache-control", "private, max-age=31536000, immutable");
        if cx.not_modified(&format!("p{at:x}")) {
            return Ok(());
        }
        // Cleaned again as it goes out: a picture kept before uploads were
        // cleaned is served without where it was taken, and the stored
        // file stays as it is. One that doesn't add up isn't served.
        let Some(clean) = crate::site_media::strip_metadata(&bytes) else {
            return Err(web_net::Error::not_found("account.no_picture"));
        };
        cx.bytes(200, kind.media_type(), &clean)
    })
    .allow(SIGNED_IN)
    .name("account-picture-file");
    vec![upload, remove, serve]
}
