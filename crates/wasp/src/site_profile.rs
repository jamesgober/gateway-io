//! The account page's profile form on the nex-db site: the name an account
//! shows others and the realm's profile fields (`crate::profile`).
//!
//! | Path | Who | What |
//! |---|---|---|
//! | `GET /account` | signed in | the account page, with the profile form |
//! | `POST /account/profile` | signed in | saves the name and every field at once |

use std::sync::Arc;

use wasp_core::{Subject, UserId};
use web_net::form_net;
use web_net::post;

use crate::content::FIELD_PREFIX;
use crate::nex::NexAuth;
use crate::profile::Visible;
use crate::site::Pages;
use crate::site_account::{Accounts, SIGNED_IN, store};
use crate::site_nex::{EDITOR, NexCx, NexRoute};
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
    let fields = auth
        .profile_fields()
        .all()
        .iter()
        .enumerate()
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
        user: format!("{:032x}", user.0),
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
            return account_page(&s.pages, &s.auth, cx, None, &why, "");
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
                crate::events::audit_with(&by, "profile_changed", &by, "");
                cx.redirect(303, "/account?saved=1")
            }
            Err(why) => {
                cx.status(422);
                account_page(
                    &s.pages,
                    &s.auth,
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
    vec![save]
}
