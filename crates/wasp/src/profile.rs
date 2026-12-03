//! Profile fields: what an account says about itself beside its name.
//!
//! A realm declares them in `[account.fields.<name>]` (the shared realm) or
//! `[host.<name>.account.fields.<name>]` (a realm of its own), with the
//! types and checks of `[content.fields.*]`, and two keys of their own:
//!
//! - `visible`: who sees the value: `everyone`, `members` (the default), or
//!   `me` (only the account itself, on its account page).
//! - `show`: where others see it: `["chat"]` (the default) is the profile
//!   card a name opens in the messenger; `[]` keeps it on the account page.
//!
//! `[account] avatar = true` adds the standard picture field: the address
//! of an image (`https://` or a site path), shown to members in the card.
//! Each value is kept in the account's directory entry as `f_<name>`.

use std::sync::Arc;

use wasp_core::suite::config::Config;

use crate::content::{FIELD_PREFIX, FieldDecl, FieldType, MAX_FIELDS, field_decl};

/// Who sees a profile field's value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Visible {
    /// Anyone who can see the account's name.
    Everyone,
    /// Signed-in members of the realm.
    Members,
    /// Only the account itself.
    Me,
}

impl Visible {
    /// Its name, as declared.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Visible::Everyone => "everyone",
            Visible::Members => "members",
            Visible::Me => "me",
        }
    }
}

/// One declared profile field.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProfileField {
    /// Its declaration: name, label, type, checks.
    pub decl: FieldDecl,
    /// Who sees it.
    pub visible: Visible,
    /// Others see it on the messenger's profile card.
    pub in_chat: bool,
}

impl ProfileField {
    /// Where its value is kept in the directory entry.
    #[must_use]
    pub fn key(&self) -> String {
        format!("{FIELD_PREFIX}{}", self.decl.name)
    }

    /// Whether another member sees it on the messenger's card.
    #[must_use]
    pub fn others_see(&self) -> bool {
        self.in_chat && self.visible != Visible::Me
    }
}

/// The name of the standard picture field.
pub const AVATAR: &str = "avatar";

/// A realm's profile fields, in the account page's order.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProfileFields {
    fields: Vec<ProfileField>,
}

impl ProfileFields {
    /// The fields, in order.
    #[must_use]
    pub fn all(&self) -> &[ProfileField] {
        &self.fields
    }

    /// Whether the realm has the picture field.
    #[must_use]
    pub fn avatar(&self) -> bool {
        self.fields.iter().any(|f| f.decl.name == AVATAR)
    }

    /// The field `name`, when declared.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&ProfileField> {
        self.fields.iter().find(|f| f.decl.name == name)
    }

    /// The fields declared under `[<at>]` (`account`, or
    /// `host.<name>.account`). A bad declaration is refused with its key.
    pub fn from_config(config: &Config, at: &str) -> Result<Arc<ProfileFields>, String> {
        let e = |e: wasp_core::suite::Error| e.to_string();
        if let Some(k) = config
            .keys(at)
            .into_iter()
            .find(|k| !matches!(*k, "avatar" | "fields"))
        {
            return Err(format!(
                "unknown key `{at}.{k}`: the keys of [{at}] are avatar, fields"
            ));
        }
        let mut fields = Vec::new();
        let avatar: bool = config.get_or(&format!("{at}.avatar"), false).map_err(e)?;
        let names = config.keys(&format!("{at}.fields"));
        if names.len() > MAX_FIELDS {
            return Err(format!("{at}.fields: at most {MAX_FIELDS} fields"));
        }
        for name in names {
            let key = format!("{at}.fields.{name}");
            if avatar && name == AVATAR {
                return Err(format!(
                    "{key}: `avatar` is the picture field `{at}.avatar = true` adds"
                ));
            }
            let decl = field_decl(config, &key, name, &["show", "visible"])?;
            let visible = match config
                .get_or(&format!("{key}.visible"), "members".to_owned())
                .map_err(e)?
                .as_str()
            {
                "everyone" => Visible::Everyone,
                "members" => Visible::Members,
                "me" => Visible::Me,
                other => {
                    return Err(format!(
                        "{key}.visible is `{other}`: everyone, members, or me"
                    ));
                }
            };
            let show: Vec<String> = config
                .get_or(&format!("{key}.show"), vec!["chat".to_owned()])
                .map_err(e)?;
            if let Some(s) = show.iter().find(|s| *s != "chat") {
                return Err(format!(
                    "{key}.show: `{s}`: the places a field shows are `chat` (the messenger's profile card)"
                ));
            }
            fields.push(ProfileField {
                decl,
                visible,
                in_chat: !show.is_empty(),
            });
        }
        fields.sort_by(|a, b| {
            a.decl
                .order
                .cmp(&b.decl.order)
                .then_with(|| a.decl.name.cmp(&b.decl.name))
        });
        if avatar {
            fields.insert(
                0,
                ProfileField {
                    decl: FieldDecl {
                        name: AVATAR.to_owned(),
                        label: "Picture".to_owned(),
                        kind: FieldType::Media,
                        required: false,
                        help: "The address of an image: https:// or a path on this site."
                            .to_owned(),
                        options: Vec::new(),
                        order: i64::MIN,
                    },
                    visible: Visible::Members,
                    in_chat: true,
                },
            );
        }
        Ok(Arc::new(ProfileFields { fields }))
    }
}

/// Checks `value` for `field`: the value as kept, or the reason in words.
#[cfg_attr(not(feature = "store-nex"), allow(dead_code))]
pub(crate) fn check(field: &ProfileField, value: &str) -> Result<String, String> {
    let v = crate::content::field_value(&field.decl, value)?;
    if field.decl.required && (v.is_empty() || (field.decl.kind == FieldType::Bool && v == "false"))
    {
        return Err("is required".to_owned());
    }
    // A picture is shown as an image: never a plain http address on an
    // https page, never another scheme.
    if field.decl.name == AVATAR
        && !v.is_empty()
        && !(v.starts_with("https://") || v.starts_with('/'))
    {
        return Err("must be an https:// address or a path on this site".to_owned());
    }
    Ok(v)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fields(text: &str) -> Result<Arc<ProfileFields>, String> {
        ProfileFields::from_config(&Config::from_text(text).expect("toml"), "account")
    }

    #[test]
    fn fields_are_read_in_order_with_their_visibility() {
        let f = fields(
            "[account]\navatar = true\n\
             [account.fields.city]\ntype = \"text\"\nlabel = \"City\"\norder = 2\n\
             [account.fields.about]\ntype = \"textarea\"\nvisible = \"everyone\"\norder = 1\n\
             [account.fields.phone]\ntype = \"text\"\nvisible = \"me\"\nshow = []\norder = 3\n",
        )
        .expect("ok");
        let names: Vec<_> = f.all().iter().map(|x| x.decl.name.as_str()).collect();
        assert_eq!(names, ["avatar", "about", "city", "phone"]);
        assert!(f.avatar());
        let phone = f.get("phone").expect("phone");
        assert_eq!(phone.visible, Visible::Me);
        assert!(!phone.others_see());
        assert!(f.get("city").expect("city").others_see());
        assert_eq!(f.get("city").expect("city").key(), "f_city");
        assert_eq!(fields("").expect("none").all().len(), 0);
    }

    #[test]
    fn bad_declarations_are_refused() {
        for (text, says) in [
            (
                "[account]\npicture = true\n",
                "unknown key `account.picture`",
            ),
            (
                "[account.fields.city]\ntype = \"text\"\nvisible = \"friends\"\n",
                "everyone, members, or me",
            ),
            (
                "[account.fields.city]\ntype = \"text\"\nshow = [\"home\"]\n",
                "`home`",
            ),
            (
                "[account.fields.city]\ntype = \"txt\"\n",
                "account.fields.city.type",
            ),
            (
                "[account.fields.city]\ntype = \"text\"\nwho = 1\n",
                "show, type, visible",
            ),
            (
                "[account]\navatar = true\n[account.fields.avatar]\ntype = \"media\"\n",
                "picture field",
            ),
        ] {
            let err = fields(text).expect_err(text);
            assert!(err.contains(says), "{text}: {err}");
        }
    }

    #[test]
    fn values_are_checked() {
        let f = fields(
            "[account]\navatar = true\n[account.fields.age]\ntype = \"number\"\n\
             [account.fields.ok]\ntype = \"bool\"\nrequired = true\n",
        )
        .expect("ok");
        let avatar = f.get("avatar").expect("avatar");
        assert_eq!(
            check(avatar, " https://x.test/a.png ").as_deref(),
            Ok("https://x.test/a.png")
        );
        assert_eq!(check(avatar, "/media/a.png").as_deref(), Ok("/media/a.png"));
        assert!(check(avatar, "http://x.test/a.png").is_err());
        assert!(check(avatar, "javascript:alert(1)").is_err());
        assert!(check(f.get("age").expect("age"), "ten").is_err());
        assert!(check(f.get("ok").expect("ok"), "").is_err());
        assert_eq!(check(f.get("ok").expect("ok"), "on").as_deref(), Ok("true"));
    }
}
