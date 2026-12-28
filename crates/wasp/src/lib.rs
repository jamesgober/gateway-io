//! The platform process's wiring: which services the core declares, which
//! profile uses which, the theme, and the web site attached to the gateway.
//! `main` boots it; the tests open the same wiring on a loopback port.

#[cfg(all(unix, feature = "store-nex"))]
pub mod admin_socket;
pub mod api;
#[cfg(feature = "apps")]
pub mod app;
#[cfg(feature = "store-nex")]
pub mod audit;
#[cfg(feature = "gatekeeper")]
pub mod auth;
#[cfg(feature = "store-nex")]
pub mod backup;
#[cfg(feature = "store-nex")]
pub mod chat;
#[doc(hidden)]
pub mod cli;
#[cfg(feature = "store-nex")]
pub mod close;
pub mod content;
#[cfg(all(unix, feature = "store-nex"))]
pub mod cpanel;
mod drop_later;
pub mod events;
#[cfg(feature = "store-nex")]
pub mod format;
pub mod forms;
pub mod hosts;
pub mod import;
#[cfg(feature = "store-nex")]
pub mod install;
#[cfg(feature = "store-nex")]
pub mod json;
#[cfg(feature = "store-nex")]
pub mod mail_health;
#[cfg(feature = "store-nex")]
pub mod nex;
#[cfg(feature = "outbound")]
pub mod outbound;
#[cfg(feature = "store-nex")]
pub mod upgrade_mark;
// Used by the chat for now; any map filled from a store should use it.
#[cfg(feature = "store-nex")]
mod read_through;
mod save_stats;
mod shards;
#[cfg(feature = "store-nex")]
mod site_chat_mail;
#[cfg(feature = "store-nex")]
mod site_confirm;
#[cfg(feature = "store-nex")]
mod site_contact;
#[cfg(feature = "store-nex")]
mod site_device;
#[cfg(feature = "store-nex")]
mod site_email;
#[cfg(feature = "store-nex")]
mod site_forgot;
#[cfg(feature = "store-nex")]
mod site_forms;
#[cfg(feature = "store-nex")]
mod site_open;
#[cfg(feature = "store-nex")]
mod site_register;
#[cfg(feature = "store-nex")]
mod site_reset_mail;
#[cfg(feature = "store-nex")]
mod site_seen;
pub mod status;
#[cfg(all(unix, feature = "store-nex"))]
pub mod whm;
// Read by the nex-db site; other builds only refuse its tables.
#[cfg_attr(not(feature = "store-nex"), allow(dead_code))]
pub mod policy;
pub mod profile;
#[cfg(any(feature = "gatekeeper", feature = "store-nex"))]
pub mod secret;
// The parts both sites share are unused in a build with neither.
#[cfg(feature = "store-nex")]
pub mod blob;
#[cfg(feature = "store-nex")]
pub mod originals;
#[cfg_attr(
    not(any(feature = "gatekeeper", feature = "store-nex")),
    allow(dead_code)
)]
pub mod site;
#[cfg(feature = "store-nex")]
pub mod site_account;
#[cfg(feature = "store-nex")]
mod site_admin;
mod site_assets;
#[cfg_attr(
    not(any(feature = "gatekeeper", feature = "store-nex")),
    allow(dead_code)
)]
mod site_feeds;
#[cfg(feature = "store-nex")]
mod site_files;
#[cfg(feature = "store-nex")]
pub mod site_media;
#[cfg(feature = "store-nex")]
pub mod site_nex;
#[cfg(feature = "store-nex")]
mod site_profile;
#[cfg(feature = "store-nex")]
mod site_push;
pub mod site_schema;
#[cfg_attr(
    not(any(feature = "gatekeeper", feature = "store-nex")),
    allow(dead_code)
)]
mod site_search;
pub mod theme;
pub mod ws;

use std::sync::Arc;

// How a stop spends its time, counted from the first stop signal. The
// Passenger shim (deploy/passenger/app.js) sends SIGKILL `WASP_STOP_TIMEOUT`
// seconds after its SIGTERM, 20 s by default, so everything ends before that:
//
//   0 s   the stop signal; the gateway drains (up to `gateway.drain`)
//   8 s   backups end: a running pass stops at its next safe point
//  13 s   the database is closed (`STOP_TIME - STOP_RESERVE`)
//  15 s   the last steps (audit sync, logging) are done: `STOP_TIME`
//  20 s   the shim's SIGKILL, never reached by a stop that keeps to this

/// How long a stop may take, from the first stop signal, in all.
pub const STOP_TIME: std::time::Duration = std::time::Duration::from_secs(15);

/// The end of [`STOP_TIME`] kept for the last steps after the subsystems
/// (the audit sync, logging): the subsystems, the database's close among
/// them, are done by `STOP_TIME - STOP_RESERVE`.
pub const STOP_RESERVE: std::time::Duration = std::time::Duration::from_secs(2);

/// The end of the subsystems' part kept for closing the database: backups
/// end by `STOP_TIME - STOP_RESERVE - CLOSE_RESERVE`.
pub const CLOSE_RESERVE: std::time::Duration = std::time::Duration::from_secs(5);

/// The commit this binary was built from (`GIT_COMMIT` at build time, 7 to
/// 40 hex digits), or empty when the build named none.
pub const COMMIT: &str = env!("WASP_COMMIT");

/// What `wasp --version` prints: `wasp <version> (<commit>)`, or
/// `(no commit named)`.
#[must_use]
pub fn version_line() -> String {
    let commit = Some(COMMIT)
        .filter(|c| !c.is_empty())
        .unwrap_or("no commit named");
    format!("wasp {} ({commit})", env!("CARGO_PKG_VERSION"))
}

/// Whether two commit names are the same commit: one starts with the
/// other, and neither is empty.
#[must_use]
pub fn same_commit(a: &str, b: &str) -> bool {
    let (a, b) = (a.to_ascii_lowercase(), b.to_ascii_lowercase());
    !a.is_empty() && !b.is_empty() && (a.starts_with(&b) || b.starts_with(&a))
}

#[cfg(feature = "gatekeeper")]
use gateway_io::gatekeeper::GatekeeperAuth;
#[cfg(feature = "gatekeeper")]
use gateway_io::gatekeeper::gatekeeper_io::Gatekeeper;
use wasp_core::Core;

/// The environment variable that holds the boot account's password.
pub const ADMIN_PASSWORD_ENV: &str = "WASP_ADMIN_PASSWORD";
use wasp_core::stub::Hello;
use wasp_core::suite::config::Config;

/// The core, the site, and the theme watcher, ready for the gateway.
pub struct Wiring {
    /// The loaded core (phases 1 to 3).
    pub core: Arc<Core>,
    /// The web site, attached to the core's external service `web`.
    pub site: Box<dyn gateway_io::WebService>,
    /// The gatekeeper, when `auth.store = "gatekeeper"`.
    #[cfg(feature = "gatekeeper")]
    pub gatekeeper: Option<Arc<Gatekeeper>>,
    /// The nex-db database, when content or accounts are kept in it.
    #[cfg(feature = "store-nex")]
    pub nex: Option<nex::NexDb>,
    /// The theme watcher (a kernel subsystem; start it before the gateway).
    pub theme: theme::ThemeWatcher,
    /// The other host profiles' theme watchers, started the same way.
    pub more_themes: Vec<theme::ThemeWatcher>,
    /// The sign-in settings' reload (a kernel subsystem), with nex-db
    /// accounts.
    pub auth_policy: Option<policy::PolicyReload>,
    /// The core's guest output cache, purged whenever the content changes.
    pub guest_pages: Arc<wasp_core::GuestPages>,
    /// How many times the site rendered a page or an error page.
    pub renders: Arc<theme::RenderCounts>,
    /// Stage timing (`gateway.stage_timing`), shared by the gateway and the
    /// render engine.
    pub stages: Arc<gateway_io::StageTimes>,
    /// Things the operator should know about the boot (written to the log
    /// as warnings).
    pub notices: Vec<String>,
    /// The API's budget per caller, for the gateway (`None` when no site has
    /// the API or `api.rate = 0`).
    pub api_budget: Option<gateway_io::LaneRate>,
    /// The upload paths that take a bigger body than `gateway.max_body`,
    /// with how much each takes, for the gateway.
    pub large_bodies: Vec<(&'static str, u64)>,
    /// Ends open WebSockets on account events; attach it to the gateway
    /// once it is open.
    pub revoker: gateway_io::Revoker,
    /// Backups of the running site (`[backup]`), when configured: start it
    /// before the door, so its last backup comes after the door closed.
    #[cfg(feature = "store-nex")]
    pub backups: Option<backup::Backups>,
    /// The admin socket (`admin.socket`), with nex-db accounts on Unix.
    #[cfg(all(unix, feature = "store-nex"))]
    pub admin_socket: Option<admin_socket::AdminSocket>,
}

impl std::fmt::Debug for Wiring {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Wiring").field("core", &self.core).finish()
    }
}

/// Why `nex` is refused in a build without nex-db.
#[cfg(not(feature = "store-nex"))]
const NO_NEX: &str = "this build has no nex-db store: build wasp with the `store-nex` feature";

/// Backends opened once and shared by everything kept in them.
#[derive(Default)]
struct Shared {
    #[cfg(feature = "store-nex")]
    nex: Option<nex::NexDb>,
    /// No data folder: a database without a configured path lasts for this
    /// run only.
    #[cfg(feature = "store-nex")]
    temporary: bool,
}

/// The site's keys, derived from the master secret (`auth.secret`, default
/// `gate.key` in the folder that holds the database: beside `nex.path`,
/// else the data folder), so a form or a half-done sign-in from before a
/// restart still works after it, and a remembered device stays remembered;
/// with neither (tests, tools), for this run only.
#[cfg(feature = "store-nex")]
fn site_keys(
    config: &Config,
    secret_dir: Option<&std::path::Path>,
    boot: Option<String>,
) -> Result<site_nex::SiteKeys, String> {
    let master = match settled_secret_path(config, secret_dir)? {
        Some(path) => secret::read_or_create(&path)?,
        None => secret::fresh()?,
    };
    Ok(site_nex::SiteKeys {
        csrf: secret::derive(&master, "wasp csrf v1")?,
        push: secret::derive(&master, "wasp push v1")?,
        cookies: site_account::CookieKeys::new(
            secret::derive(&master, "wasp sign-in step v1")?,
            secret::derive(&master, "wasp device v1")?,
            secret::derive(&master, "wasp signed in here v1")?,
        ),
        boot,
    })
}

/// `wasp secret export <file>`: the master secret written to a new
/// owner-only file outside the data and database folders, for keeping
/// offline; what to tell the operator (never the key).
///
/// # Errors
///
/// When the site has no master secret file, or the export is refused (see
/// [`secret::export`]).
#[cfg(feature = "store-nex")]
pub fn export_secret(
    config: &Config,
    data: &std::path::Path,
    to: &std::path::Path,
) -> Result<String, String> {
    let Some(path) = settled_secret_path(config, Some(data))? else {
        return Err("this site keeps no master secret file".to_owned());
    };
    let database: Option<std::path::PathBuf> = config.get("nex.path").map_err(|e| e.to_string())?;
    let mut inside: Vec<&std::path::Path> = vec![data];
    if let Some(db) = database.as_deref() {
        inside.push(db);
    }
    if let Some(folder) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        inside.push(folder);
    }
    secret::export(&path, to, &inside)?;
    Ok(format!(
        "master secret exported to {} (owner-only). Keep it offline and apart from the backups: a restore needs it.",
        to.display()
    ))
}

/// For `wasp check`: why the master secret should be exported, when the
/// configuration names where it is (`auth.secret`, or beside `nex.path`).
#[cfg(feature = "store-nex")]
#[must_use]
pub fn secret_export_warning(config: &Config) -> Option<String> {
    let path = master_secret_path(config, None).ok().flatten()?;
    secret::export_warning(&path)
}

/// For `wasp check`: the backups put aside before a one-way change to the
/// database's files (content sealed, say) still hold what it hid, for as
/// long as they are kept.
#[cfg(feature = "store-nex")]
#[must_use]
pub fn before_change_warning(config: &Config) -> Option<String> {
    let settings = backup::BackupSettings::from_config(config).ok().flatten()?;
    backup::before_change_warning(&settings.path)
}

/// Where the master secret lives: `auth.secret`, else its default place
/// (see [`default_secret_path`]).
#[cfg(feature = "store-nex")]
fn master_secret_path(
    config: &Config,
    secret_dir: Option<&std::path::Path>,
) -> Result<Option<std::path::PathBuf>, String> {
    let named: Option<std::path::PathBuf> = config.get("auth.secret").map_err(|e| e.to_string())?;
    Ok(named.or(default_secret_path(config, secret_dir)?))
}

/// The master secret's default place: `gate.key` beside the database
/// (next to `nex.path`), else in `secret_dir`.
#[cfg(feature = "store-nex")]
fn default_secret_path(
    config: &Config,
    secret_dir: Option<&std::path::Path>,
) -> Result<Option<std::path::PathBuf>, String> {
    let database: Option<std::path::PathBuf> = config.get("nex.path").map_err(|e| e.to_string())?;
    let beside = database.map(|db| {
        db.parent()
            .unwrap_or_else(|| std::path::Path::new(""))
            .join("gate.key")
    });
    Ok(beside.or_else(|| secret_dir.map(|d| d.join("gate.key"))))
}

/// [`master_secret_path`], after moving the secret there from its default
/// place when `auth.secret` names another one and only the default place
/// has it (a site that set `auth.secret` to keep the secret out of its data
/// folder). See [`secret::settle`].
#[cfg(feature = "store-nex")]
fn settled_secret_path(
    config: &Config,
    secret_dir: Option<&std::path::Path>,
) -> Result<Option<std::path::PathBuf>, String> {
    let Some(path) = master_secret_path(config, secret_dir)? else {
        return Ok(None);
    };
    if let Some(old) = default_secret_path(config, secret_dir)?
        && old != path
        && let Some(said) = secret::settle(&old, &path)?
    {
        crate::events::warn(said);
    }
    Ok(Some(path))
}

/// Where files sent in chat and pictures are kept (G-113): `[blobs]
/// path`, else `blobs` in the audit folder of `data_dir`.
///
/// # Errors
///
/// When `blobs.path` is not a path.
#[cfg(feature = "store-nex")]
pub fn blob_root(
    config: &Config,
    data_dir: &std::path::Path,
) -> Result<std::path::PathBuf, String> {
    let named: Option<std::path::PathBuf> = config
        .get("blobs.path")
        .map_err(|e| format!("blobs.path: {e}"))?;
    Ok(named.unwrap_or_else(|| audit::folder(config, data_dir).join("blobs")))
}

/// Each blob store's folder in `root`: one per realm for its files sent in
/// chat (`<realm>`), one per realm for its pictures (`<realm>.pictures`).
#[cfg(feature = "store-nex")]
fn blob_folders(root: &std::path::Path) -> Vec<std::path::PathBuf> {
    let mut folders: Vec<std::path::PathBuf> = std::fs::read_dir(root)
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_dir())
        .collect();
    folders.sort();
    folders
}

/// Each blob store in `root`, opened.
#[cfg(feature = "store-nex")]
fn blob_stores_in(root: &std::path::Path) -> Result<Vec<blob::LocalFiles>, String> {
    blob_folders(root)
        .iter()
        .map(|f| blob::LocalFiles::open(f).map_err(|e| e.to_string()))
        .collect()
}

/// The keys files sent in chat and pictures are sealed with, from the
/// master secret at `path`.
#[cfg(feature = "store-nex")]
fn blob_keys_at(path: &std::path::Path) -> Result<blob::BlobKeys, String> {
    blob::BlobKeys::from_master(&*secret::read_or_create(path)?)
}

/// A blob store's files in `dir`, opened; a new one (nothing in it yet)
/// is marked sealed at once when its blobs are sealed (`keys`), so it
/// never reads a plain one.
#[cfg(feature = "store-nex")]
fn open_blob_files(
    dir: &std::path::Path,
    keys: Option<&Arc<blob::BlobKeys>>,
) -> Result<Arc<blob::LocalFiles>, String> {
    use blob::{Objects as _, ReadObjects as _};
    let files = blob::LocalFiles::open(dir).map_err(|e| e.to_string())?;
    if keys.is_some()
        && !files.sealed().map_err(|e| e.to_string())?
        && files.list().map_err(|e| e.to_string())?.is_empty()
    {
        files.set_sealed(true).map_err(|e| e.to_string())?;
    }
    Ok(Arc::new(files))
}

/// Seals the files sent in chat and the pictures again, from the master
/// secret at `from` to the one at `to` (a rotation): what was done, if
/// anything.
#[cfg(feature = "store-nex")]
fn reseal_files(
    config: &Config,
    data_dir: &std::path::Path,
    from: &std::path::Path,
    to: &std::path::Path,
) -> Result<Option<String>, String> {
    let stores = blob_stores_in(&blob_root(config, data_dir)?)?;
    if stores.is_empty() {
        return Ok(None);
    }
    let (old, new) = (blob_keys_at(from)?, blob_keys_at(to)?);
    // Each file takes a new name under the new secret: the next backup is
    // told first, so it doesn't hold the copies under the old names as
    // files gone at once. They leave the backup a week after it.
    if let Some(settings) = backup::BackupSettings::from_config(config)? {
        let names: Vec<String> = stores
            .iter()
            .filter_map(|s| Some(s.root().file_name()?.to_string_lossy().into_owned()))
            .collect();
        backup::expect_renamed(&settings.path, &names)?;
    }
    let mut n = 0;
    for store in &stores {
        n += blob::convert(store, Some(&old), &new, false)
            .map_err(|e| format!("sealing {} again: {e}", store.root().display()))?
            .resealed;
    }
    Ok((n > 0)
        .then(|| format!("the {n} files sent in chat and pictures are sealed again under it")))
}

/// Unseals the files sent in chat and the pictures in place, for going
/// back to a build from before they were sealed (`wasp rollback`): how
/// many.
///
/// # Errors
///
/// When there is no master secret, or a store fails.
#[cfg(feature = "store-nex")]
pub fn unseal_files(config: &Config, data_dir: &std::path::Path) -> Result<usize, String> {
    let stores = blob_stores_in(&blob_root(config, data_dir)?)?;
    if stores.is_empty() {
        return Ok(0);
    }
    let path = master_secret_path(config, Some(data_dir))?
        .filter(|p| p.exists())
        .ok_or("the files are sealed with the master secret, and there is none")?;
    let keys = blob_keys_at(&path)?;
    let mut n = 0;
    for store in &stores {
        n += blob::unseal_all(store, &keys)
            .map_err(|e| format!("unsealing {}: {e}", store.root().display()))?;
    }
    Ok(n)
}

/// For `wasp check`: why the master secret's place is a poor one, when it
/// is inside the database's folder (a copy of the folder, or a backup of
/// it, carries the key with the data).
#[cfg(feature = "store-nex")]
#[must_use]
pub fn secret_place_warning(config: &Config) -> Option<String> {
    let path = master_secret_path(config, None).ok().flatten()?;
    let database: std::path::PathBuf = config.get("nex.path").ok().flatten()?;
    let folder = database.parent()?;
    let inside = |p: &std::path::Path| {
        let p = p.parent().unwrap_or(p);
        p.canonicalize()
            .ok()
            .zip(folder.canonicalize().ok())
            .is_some_and(|(p, f)| p.starts_with(f))
    };
    inside(&path).then(|| {
        format!(
            "the master secret {} is in the database's folder, so a copy of that folder carries the key with the data: set auth.secret to a file outside it (wasp moves the secret there at its next start)",
            path.display()
        )
    })
}

/// Moves a realm's messages still kept one per entity into buckets
/// (G-134), once: first a backup of the whole database, beside it in
/// `before-message-buckets` (kept from a run that stopped halfway, never
/// written over), then the move, which a stop halfway leaves safe to run
/// again.
#[cfg(feature = "store-nex")]
fn bucket_messages(
    store: &nex::chat::NexChat,
    db: &nex::NexDb,
    config: &Config,
    secret_dir: Option<&std::path::Path>,
    notices: &mut Vec<String>,
) -> Result<(), String> {
    if !store.has_unbucketed_messages().map_err(|e| e.to_string())? {
        return Ok(());
    }
    let folder: Option<std::path::PathBuf> = config.get("nex.path").map_err(|e| e.to_string())?;
    let mut saved = None;
    if let Some(folder) = folder.or_else(|| secret_dir.map(|d| d.join("nex"))) {
        let to = folder
            .parent()
            .unwrap_or_else(|| std::path::Path::new("."))
            .join("before-message-buckets");
        if !to.join("nex").exists() {
            backup::make(db, &to)
                .map_err(|e| format!("chat: the backup before moving messages: {e}"))?;
        }
        saved = Some(to);
    }
    let started = std::time::Instant::now();
    let moved = store
        .bucket_messages()
        .map_err(|e| format!("chat: moving messages into buckets: {e}"))?;
    notices.push(format!(
        "chat: {moved} messages moved into buckets in {} ms{}",
        started.elapsed().as_millis(),
        saved.map_or(String::new(), |to| format!(
            "; the database as it was is backed up in {}",
            to.display()
        ))
    ));
    Ok(())
}

/// The nex-db database (`[nex] path`, default `<data_dir>/nex`), opened once
/// and shared by everything kept in it.
/// Opens the site's database in `db_dir` with its root key derived from
/// the master secret ("wasp nex-db v1"), so neither the database folder
/// nor its backups hold the key; without a master secret file (tests and
/// tools on a temporary database), with nex-db's own key file. A database
/// that already exists and has moved off its own key file needs the secret
/// it was moved with: a missing secret is refused, never made new. A
/// rotation cut short (`gate.key.next` beside the secret, the database
/// already on its key) is finished here.
#[cfg(feature = "store-nex")]
fn open_site_db(
    config: &Config,
    secret_dir: Option<&std::path::Path>,
    db_dir: &std::path::Path,
    wait: std::time::Duration,
) -> Result<nex::NexDb, String> {
    let Some(path) = settled_secret_path(config, secret_dir)? else {
        return nex::NexDb::open_keyed(db_dir, wait, None).map_err(|e| e.to_string());
    };
    // An existing database (`core/`) no longer on its own key file.
    if !path.exists() && db_dir.join("core").is_dir() && !db_dir.join("auth").join("keys").exists()
    {
        return Err(format!(
            "the master secret {} is missing, and the database {} opens only with it: put it back from the file `wasp secret export` wrote",
            path.display(),
            db_dir.display()
        ));
    }
    let key = secret::derive(&*secret::read_or_create(&path)?, secret::DATABASE_KEY)?;
    match nex::NexDb::open_keyed(db_dir, wait, Some(&key)) {
        Err(e) if e.message().contains(nex::SECRET_REFUSED) && next_secret(&path).exists() => {
            let next = next_secret(&path);
            let key = secret::derive(&*secret::read_or_create(&next)?, secret::DATABASE_KEY)?;
            let db = nex::NexDb::open_keyed(db_dir, wait, Some(&key)).map_err(|e| e.to_string())?;
            if let Some(dir) = secret_dir {
                reseal_files(config, dir, &path, &next)?;
            }
            std::fs::rename(&next, &path).map_err(|e| format!("{}: {e}", path.display()))?;
            secret::forget_export(&path)?;
            crate::events::warn(format!(
                "finished a rotation of the master secret {} that stopped halfway: export the new one (`wasp secret export`)",
                path.display()
            ));
            Ok(db)
        }
        other => other.map_err(|e| e.to_string()),
    }
}

/// Where `wasp secret rotate` keeps the new secret until the database is
/// on its key.
#[cfg(feature = "store-nex")]
fn next_secret(path: &std::path::Path) -> std::path::PathBuf {
    let mut name = path.file_name().unwrap_or_default().to_owned();
    name.push(".next");
    path.with_file_name(name)
}

/// `wasp secret rotate [--stop]`: a new master secret, with the site
/// stopped (with `stop`, the running wasp is asked to stop first). The new
/// one is written beside the old, the database is re-keyed to it and the
/// files sent in chat and the pictures are sealed again under it, and only
/// then does it take the old one's place: a rotation a crash cuts short is
/// finished at the next start. What it did, never the key.
///
/// # Errors
///
/// When the site has no master secret or database, the database can't be
/// opened (the site still runs), or a file can't be written.
#[cfg(feature = "store-nex")]
pub fn rotate_secret(
    config: &Config,
    data_dir: &std::path::Path,
    stop: bool,
) -> Result<String, String> {
    let Some(path) = settled_secret_path(config, Some(data_dir))? else {
        return Err("this site keeps no master secret file".to_owned());
    };
    if !path.exists() {
        return Err(format!(
            "there is no master secret at {} to rotate",
            path.display()
        ));
    }
    let db_path: Option<std::path::PathBuf> = config.get("nex.path").map_err(|e| e.to_string())?;
    let dir = db_path.unwrap_or_else(|| data_dir.join("nex"));
    if !dir.join("core").is_dir() {
        return Err(format!("no nex-db database in {}", dir.display()));
    }
    let wait: std::time::Duration = config
        .get_or("nex.lock_wait", nex::LOCK_WAIT)
        .map_err(|e| e.to_string())?;
    let mut said = Vec::new();
    #[cfg(unix)]
    if stop && let Some((pid, took)) = nex::stop_holder(&dir, wait)? {
        said.push(format!(
            "stopped the running wasp (pid {pid}) in {:.1} s",
            took.as_secs_f64()
        ));
    }
    #[cfg(not(unix))]
    let _ = stop;
    let next = next_secret(&path);
    let resumed = next.exists();
    // Opened with the old secret, or, after a rotation a crash cut short
    // once the database was on the new key, with the new one (and that
    // rotation finished).
    let db = open_site_db(config, Some(data_dir), &dir, wait)?;
    if resumed && !next.exists() {
        db.close(std::time::Duration::from_secs(5))
            .map_err(|n| format!("{n} handles to the database were still held"))?;
        said.push(format!(
            "finished the rotation that stopped halfway: the new master secret is in {}. Export it now (`wasp secret export <file>`)",
            path.display()
        ));
        return Ok(said.join("; "));
    }
    if !next.exists() {
        secret::create(&next)?;
    }
    let key = secret::derive(&*secret::read_or_create(&next)?, secret::DATABASE_KEY)?;
    db.rekey(&key).map_err(|e| e.to_string())?;
    db.close(std::time::Duration::from_secs(5))
        .map_err(|n| format!("{n} handles to the database were still held"))?;
    // While both secrets are there: a rotation stopped here is finished at
    // the next start, files and all.
    let resealed = reseal_files(config, data_dir, &path, &next)?;
    std::fs::rename(&next, &path).map_err(|e| format!("{}: {e}", path.display()))?;
    secret::forget_export(&path)?;
    said.extend(resealed);
    said.push(format!(
        "a new master secret in {}, and the database is on its key. Export it now (`wasp secret export <file>`) and keep it offline: the old export no longer opens the database. Open forms are refused once, and chat notifications come back when each browser next opens the chat",
        path.display()
    ));
    Ok(said.join("; "))
}

#[cfg(feature = "store-nex")]
fn nex_db(
    config: &Config,
    data_dir: &std::path::Path,
    shared: &mut Shared,
) -> Result<nex::NexDb, String> {
    if let Some(db) = &shared.nex {
        return Ok(db.clone());
    }
    let path: Option<std::path::PathBuf> = config.get("nex.path").map_err(|e| e.to_string())?;
    let wait: std::time::Duration = config
        .get_or("nex.lock_wait", nex::LOCK_WAIT)
        .map_err(|e| e.to_string())?;
    let secret_dir = (!shared.temporary).then_some(data_dir);
    let dir = match path {
        Some(path) => Some(path),
        None if shared.temporary => None,
        None => Some(data_dir.join("nex")),
    };
    let Some(dir) = dir else {
        let db = nex::NexDb::open_temporary().map_err(|e| e.to_string())?;
        shared.nex = Some(db.clone());
        return Ok(db);
    };
    let db = open_site_db(config, secret_dir, &dir, wait)?;
    // A one-way change to the database's files `wasp db upgrade` has not
    // made already (content sealed at rest, say). A failure is no reason to
    // stop: the marker it leaves has the next start finish it.
    match finish_changes(config, &db, secret_dir) {
        Ok(Some(said)) => crate::events::warn(format!("database files: {said}")),
        Ok(None) => {}
        Err(e) => crate::events::warn(format!("database files: {e}; the next start finishes it")),
    }
    shared.nex = Some(db.clone());
    Ok(db)
}

/// Makes the one-way changes to the database's files its nex-db asks for,
/// and to the files sent in chat and the pictures in `data_dir` (a site
/// with a master secret), each to the end (see [`format`](mod@crate::format)): what was done,
/// or `None` when there was nothing to do.
#[cfg(feature = "store-nex")]
fn finish_changes(
    config: &Config,
    db: &nex::NexDb,
    data_dir: Option<&std::path::Path>,
) -> Result<Option<String>, String> {
    let mut said = Vec::new();
    let due = db.compact_due();
    // Content stored in plaintext (written before content was encrypted at
    // rest): sealed, then the store files rewritten.
    let sealing = db.content_sealing();
    if let Some(s) = finish_change(config, db, &format::SEALING, sealing, || {
        let n = db
            .seal_content()
            .map_err(|e| format!("sealing {}: {e}", format::SEALING.says))?;
        Ok((n > 0).then(|| format!("sealed {} ({n} values)", format::SEALING.says)))
    })? {
        said.push(s);
    }
    // Store keys held in the clear (written before nex-db keyed them):
    // nex-db moved them to keyed digests at the open. A build on nex-db
    // 0.9.21 or 0.9.22 left a record once it had rewritten the files after
    // that, which nex-db 0.9.23 cannot know at its first open.
    let record = format::record(db.path(), &format::KEYING);
    let keying = due.keyed() && !record.exists();
    if let Some(s) = finish_change(config, db, &format::KEYING, keying, || {
        db.compact()
            .map_err(|e| format!("rewriting the store files: {e}"))?;
        Ok(Some(format!(
            "moved {} to keyed digests",
            format::KEYING.says
        )))
    })? {
        said.push(s);
    }
    // What is still due was done before, as far as wasp knows (a database
    // nex-db 0.9.23 opens for the first time reports both): the files are
    // rewritten so nex-db knows too, and no backup is put aside.
    if db.compact_due().any() {
        let started = std::time::Instant::now();
        db.compact()
            .map_err(|e| format!("rewriting the store files: {e}"))?;
        said.push(format!(
            "rewrote the store files once more, as nex-db asked, in {:.1} s",
            started.elapsed().as_secs_f64()
        ));
    }
    // The record stays, and a database without one gets it, so a build
    // that still goes by it (one put back by `wasp rollback`) finds the
    // store keys moved and doesn't put the backups aside again.
    if !db.compact_due().keyed() {
        format::write_record(db.path(), &format::KEYING)?;
    }
    // Files sent in chat and pictures kept in the clear (put before files
    // were sealed at rest): sealed, store by store.
    if let Some(dir) = data_dir
        && let Some(path) = master_secret_path(config, Some(dir))?
        && path.exists()
    {
        use blob::ReadObjects as _;
        let stores = blob_stores_in(&blob_root(config, dir)?)?;
        let unmarked = stores.iter().any(|s| !s.sealed().unwrap_or(false));
        let keys = blob_keys_at(&path)?;
        if let Some(s) = finish_change(config, db, &format::FILE_SEALING, unmarked, || {
            let mut did = blob::Converted::default();
            for store in &stores {
                let d = blob::convert(store, None, &keys, true)
                    .map_err(|e| format!("sealing {}: {e}", store.root().display()))?;
                did.sealed += d.sealed;
                did.left += d.left;
            }
            let left = if did.left > 0 {
                format!(", and left {} files that are not ones wasp kept", did.left)
            } else {
                String::new()
            };
            Ok((did.sealed > 0).then(|| {
                format!(
                    "sealed {} ({} files{left})",
                    format::FILE_SEALING.says,
                    did.sealed
                )
            }))
        })? {
            said.push(s);
        }
    }
    // Devices bound to accounts: made only by `wasp db devices`, but a pass
    // of it stopped halfway is finished here.
    if let Some(s) = finish_change(config, db, &format::DEVICE_BINDING, false, || {
        ready_for_devices(db)
    })? {
        said.push(s);
    }
    Ok((!said.is_empty()).then(|| said.join("; ")))
}

/// The pass that makes the database ready for devices: the store files
/// rewritten, then the record nothing binds a device without.
#[cfg(feature = "store-nex")]
fn ready_for_devices(db: &nex::NexDb) -> Result<Option<String>, String> {
    db.compact()
        .map_err(|e| format!("rewriting the store files: {e}"))?;
    format::write_record(db.path(), &format::DEVICE_BINDING)?;
    Ok(Some(format!("made {}", format::DEVICE_BINDING.says)))
}

/// `wasp db devices [--stop]`: makes the database ready for devices bound
/// to accounts (see [`format::DEVICE_BINDING`]), offline, as `wasp db
/// upgrade` opens it: what it did. The first device bound is what no build
/// from before can read, so this comes first, puts the backups from before
/// aside, and marks the build in `previous/`. A step of its own, never
/// made by an upgrade or a start, so no setting is left that a build put
/// back by `wasp rollback` would not know.
///
/// # Errors
///
/// When the database cannot be opened or the change made.
#[cfg(feature = "store-nex")]
pub fn ready_devices(
    config: &Config,
    data_dir: &std::path::Path,
    stop: bool,
) -> Result<String, String> {
    if !cfg!(feature = "devices") {
        return Err("this build cannot bind devices: build wasp with the `devices` feature".into());
    }
    let path: Option<std::path::PathBuf> = config.get("nex.path").map_err(|e| e.to_string())?;
    let dir = path.unwrap_or_else(|| data_dir.join("nex"));
    if format::devices_ready(&dir) {
        return Ok("the database is ready for devices already: nothing to do".to_owned());
    }
    let wait: std::time::Duration = config
        .get_or("nex.lock_wait", nex::LOCK_WAIT)
        .map_err(|e| e.to_string())?;
    if !dir.join("core").is_dir() {
        return Err(format!("no nex-db database in {}", dir.display()));
    }
    let marker = nex::Upgrading::begin(&dir)?;
    let mut said = Vec::new();
    #[cfg(unix)]
    if stop && let Some((pid, took)) = nex::stop_holder(&dir, wait)? {
        said.push(format!(
            "stopped the running wasp (pid {pid}) in {:.1} s",
            took.as_secs_f64()
        ));
    }
    #[cfg(not(unix))]
    let _ = stop;
    let db = open_site_db(config, Some(data_dir), &dir, wait)?;
    // Anything owed first, as an upgrade would.
    let owed = finish_changes(config, &db, Some(data_dir))?;
    let made = finish_change(config, &db, &format::DEVICE_BINDING, true, || {
        ready_for_devices(&db)
    })?;
    db.close(std::time::Duration::from_secs(5))
        .map_err(|n| format!("{n} handles to the database were still held"))?;
    drop(marker);
    said.extend(owed);
    said.extend(made);
    Ok(said.join("; "))
}

/// Marks the build in `previous/` beside the running one so it is never
/// put back by itself on what `change` made: a change a start makes, not
/// `wasp upgrade` (which marks it too), such as one a setting turned on.
#[cfg(feature = "store-nex")]
fn mark_previous(change: &format::Change) {
    let Some(previous) = std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(|d| d.join("previous")))
    else {
        return;
    };
    if previous.is_dir() && !previous.join(change.mark).exists() {
        let _ = std::fs::write(previous.join(change.mark), change.why_not_previous());
    }
}

/// Makes the one-way `change` when `needed` (or when a pass of it stopped
/// halfway): `run` makes it and says what it did, `None` when it found
/// nothing to change. Then every backup from before is put aside
/// (`backup.path/<aside>`) so the next backup begins a new one. A marker
/// beside the database (`<db>.<name>`) is there from the start to the end,
/// so a pass stopped anywhere is finished by the next one, though `run`
/// then finds nothing left.
#[cfg(feature = "store-nex")]
fn finish_change(
    config: &Config,
    db: &nex::NexDb,
    change: &format::Change,
    needed: bool,
    run: impl FnOnce() -> Result<Option<String>, String>,
) -> Result<Option<String>, String> {
    let marker = format::marker(db.path(), change);
    let resumed = marker.exists();
    if !resumed && !needed {
        return Ok(None);
    }
    if !resumed {
        std::fs::File::create(&marker)
            .and_then(|f| f.sync_all())
            .map_err(|e| format!("{}: {e}", marker.display()))?;
    }
    let started = std::time::Instant::now();
    let did = run()?;
    // A new database records once that there is nothing to change.
    let Some(did) = did.or_else(|| {
        resumed.then(|| {
            format!(
                "finished {} {} (a pass stopped halfway)",
                change.name, change.says
            )
        })
    }) else {
        let _ = std::fs::remove_file(&marker);
        return Ok(None);
    };
    let took = started.elapsed().as_secs_f64();
    let mut said = if change.files {
        format!("{did} in {took:.1} s")
    } else {
        format!("{did} and rewrote the store files in {took:.1} s")
    };
    if change.files
        && let Some(settings) = backup::BackupSettings::from_config(config)?
    {
        match backup::set_aside_files_before(&settings.path, change) {
            Ok(Some(aside)) => said.push_str(&format!(
                "; the backups' copies of the files still hold {}, so they are put aside in {} (destroy it once you no longer need the backups from before) and the next backup copies the files again, sealed",
                change.holds,
                aside.display()
            )),
            Ok(None) => {}
            Err(e) => {
                return Err(format!(
                    "{said}, but the backups' copies of the files, which still hold {}, could not be put aside ({e}): move {} into {} yourself",
                    change.holds,
                    settings.path.join("blobs").display(),
                    settings.path.join(change.aside).display()
                ));
            }
        }
    } else if let Some(settings) = backup::BackupSettings::from_config(config)? {
        // Where the backup made just before goes is noted in the marker
        // first, so a pass stopped after moving it still knows.
        let note = |into: &std::path::Path| {
            let name = into.file_name().unwrap_or_default().to_string_lossy();
            std::fs::File::create(&marker)
                .and_then(|mut f| {
                    std::io::Write::write_all(&mut f, name.as_bytes())?;
                    f.sync_all()
                })
                .map_err(|e| format!("{}: {e}", marker.display()))
        };
        let moved = backup::set_aside_before(&settings.path, change, &note);
        if let Ok(Some(aside)) = &moved {
            // The backup that undoes this upgrade, for `wasp upgrade` and
            // `wasp rollback --restore-before-upgrade`.
            let noted = std::fs::read_to_string(&marker).unwrap_or_default();
            let restore = if noted.trim().is_empty() {
                "none"
            } else {
                noted.trim()
            };
            std::fs::write(aside.join(backup::RESTORE), format!("{restore}\n"))
                .map_err(|e| format!("{}: {e}", aside.join(backup::RESTORE).display()))?;
        }
        match moved {
            Ok(Some(aside)) => said.push_str(&format!(
                "; the backups from before still hold {}, so they are put aside in {} (restore from it to go back, and destroy it once you no longer need to) and the next backup begins a new one",
                change.holds,
                aside.display()
            )),
            Ok(None) => {}
            Err(e) => {
                return Err(format!(
                    "{said}, but the backups from before, which still hold {}, could not be put aside ({e}): move nex and every nex.<time>.old in {} into {} yourself",
                    change.holds,
                    settings.path.display(),
                    settings.path.join(change.aside).display()
                ));
            }
        }
    }
    // Before the marker goes: a start stopped between the two makes the
    // change again and marks it then.
    mark_previous(change);
    let _ = std::fs::remove_file(&marker);
    Ok(Some(said))
}

/// Words that what `wasp db upgrade` says holds when its pass sealed
/// content: from then on no build from before opens the database, so
/// `wasp upgrade` reads it to keep the previous files from being put back.
#[cfg(feature = "store-nex")]
pub const SEALED: &str = format::SEALING.says;

/// The content store `[content]` names, opened.
fn open_store(
    config: &Config,
    data_dir: &std::path::Path,
    notices: &mut Vec<String>,
    shared: &mut Shared,
) -> Result<Arc<dyn content::ContentStore>, String> {
    open_store_for(config, data_dir, notices, shared, DEFAULT_CONTENT)
}

/// The content site the site had before host profiles: `content =
/// "default"` in a profile keeps using it.
pub const DEFAULT_CONTENT: &str = "default";

/// The content store `[content]` names, for the content site `label`: nex-db
/// keeps each in its own content site, bison-db in its own file
/// (`content-<label>.bison` beside `content.path`), memory in its own map.
fn open_store_for(
    config: &Config,
    data_dir: &std::path::Path,
    notices: &mut Vec<String>,
    shared: &mut Shared,
    label: &str,
) -> Result<Arc<dyn content::ContentStore>, String> {
    let e = |e: wasp_core::suite::Error| e.to_string();
    let store_kind: String = config
        .get_or("content.store", "memory".to_owned())
        .map_err(e)?;
    let store: Arc<dyn content::ContentStore> = match store_kind.as_str() {
        "memory" => Arc::new(content::MemoryStore::new()),
        #[cfg(feature = "store-nex")]
        "nex" => {
            let store = nex::NexStore::new(nex_db(config, data_dir, shared)?).with_kinds(
                config
                    .keys("content.kind")
                    .into_iter()
                    .map(String::from)
                    .collect(),
            );
            let store = if label == DEFAULT_CONTENT {
                store
            } else {
                store.on_site(label)
            };
            nex::register_content(label, &store);
            Arc::new(store)
        }
        #[cfg(not(feature = "store-nex"))]
        "nex" => {
            let _ = (shared, label);
            return Err(NO_NEX.to_owned());
        }
        "bison" => {
            // Bison keeps no status or owner: a kind with owners would come
            // back from every restart without them.
            if let Some(kind) = content::Fields::from_config(config)?.owned_kinds().next() {
                return Err(format!(
                    "[content.kind.{kind}] has owners = true, which needs content.store = \"nex\": the bison store doesn't keep an entry's status or owner"
                ));
            }
            let path: std::path::PathBuf = config
                .get_or("content.path", data_dir.join("content.bison"))
                .map_err(e)?;
            let path = if label == DEFAULT_CONTENT {
                path
            } else {
                let stem = path.file_stem().map_or_else(
                    || "content".to_owned(),
                    |s| s.to_string_lossy().into_owned(),
                );
                path.with_file_name(format!("{stem}-{label}.bison"))
            };
            let recovery: String = config
                .get_or("content.recovery", "strict".to_owned())
                .map_err(e)?;
            let recovery = match recovery.as_str() {
                "strict" => content::Recovery::Strict,
                "salvage" => content::Recovery::Salvage,
                other => {
                    return Err(format!(
                        "content.recovery must be `strict` or `salvage`, not `{other}`"
                    ));
                }
            };
            let store =
                content::BisonStore::open_with(&path, recovery).map_err(|e| e.to_string())?;
            if store.discarded() > 0 {
                notices.push(format!(
                    "content store {}: {} bytes discarded at open (a torn last record, or what a salvage skipped); check the content",
                    path.display(),
                    store.discarded()
                ));
            }
            Arc::new(store)
        }
        other => {
            return Err(format!(
                "content.store must be `memory`, `bison`, or `nex`, not `{other}`"
            ));
        }
    };
    Ok(store)
}

/// Imports the posts and pages in `from` into the content store `[content]`
/// names (see [the import module](mod@import)), with the data folder `data_dir`. The store must be
/// durable, and no running instance may hold it (stop the server first).
pub fn import(
    config: &Config,
    data_dir: &std::path::Path,
    from: &std::path::Path,
) -> Result<import::Report, String> {
    let kind: String = config
        .get_or("content.store", "memory".to_owned())
        .map_err(|e| e.to_string())?;
    if kind == "memory" {
        return Err(
            "content.store is `memory`: an import would be lost at exit; set content.store = \"bison\""
                .to_owned(),
        );
    }
    let mut notices = Vec::new();
    let store = open_store(config, data_dir, &mut notices, &mut Shared::default())?;
    let settings = site::SiteSettings::from_config(config)?;
    let fields = content::Fields::from_config(config)?;
    let mut manifest = content::Manifest::open_with(store.clone(), &settings.base, false, fields)
        .map_err(|e| e.to_string())?;
    let report = import::import_into(&mut manifest, from)?;
    store.flush().map_err(|e| e.0)?;
    Ok(report)
}

/// `wasp db upgrade [--stop]`: opens the nex-db database and closes it
/// again, so what this build writes at its first open (nex-db 0.9.6 writes
/// every published entity's listing rows, and 0.9.9 its unique values, its
/// place under its parent and its schedules) is done now, offline, rather than
/// in a start that a front end times. With `stop` (Unix), the wasp holding
/// the database is asked to stop first. While it works, a wasp that starts
/// waits for it (`nex.lock_wait`). Says what it did and how long it took.
///
/// # Errors
///
/// When the database can't be opened, or the wasp holding it won't stop.
#[cfg(feature = "store-nex")]
pub fn upgrade_database(
    config: &Config,
    data_dir: &std::path::Path,
    stop: bool,
    reauthenticate: bool,
) -> Result<String, String> {
    let path: Option<std::path::PathBuf> = config.get("nex.path").map_err(|e| e.to_string())?;
    let dir = path.unwrap_or_else(|| data_dir.join("nex"));
    let wait: std::time::Duration = config
        .get_or("nex.lock_wait", nex::LOCK_WAIT)
        .map_err(|e| e.to_string())?;
    // Not `LOCK`: a database restored from a backup has none until its
    // first open.
    if !dir.join("core").is_dir() {
        return Err(format!("no nex-db database in {}", dir.display()));
    }
    let marker = nex::Upgrading::begin(&dir)?;
    let mut said = Vec::new();
    #[cfg(unix)]
    if stop && let Some((pid, took)) = nex::stop_holder(&dir, wait)? {
        said.push(format!(
            "stopped the running wasp (pid {pid}) in {:.1} s",
            took.as_secs_f64()
        ));
    }
    #[cfg(not(unix))]
    let _ = stop;
    // Asked for by the person upgrading, never on a refusal alone: before
    // the open, with the database closed.
    let mut early = None;
    if reauthenticate {
        let key = match settled_secret_path(config, Some(data_dir))? {
            Some(path) if path.exists() => Some(secret::derive(
                &*secret::read_or_create(&path)?,
                secret::DATABASE_KEY,
            )?),
            _ => None,
        };
        match nex::reauthenticate(&dir, key.as_deref()) {
            Ok(done) => said.push(done),
            // Not closed cleanly, but with the record an earlier run left
            // when it had accepted the database: that run was killed in the
            // open after it, and the database opens as it is, as after any
            // crash. Without the record nothing is opened: refused.
            Err(e)
                if nex::refused_unclean(&e)
                    && upgrade_mark::accepted(
                        &dir,
                        key.as_deref(),
                        std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .map_or(0, |d| d.as_secs()),
                    )
                    .is_some() =>
            {
                let started = std::time::Instant::now();
                let db = open_site_db(config, Some(data_dir), &dir, wait).map_err(|open| {
                    let open = open.to_string();
                    // The record was written, but nex-db had not accepted
                    // it yet when the step stopped: the refusal's way out
                    // holds.
                    if open.contains("NEX-1021") || open.contains("NEX-1022") {
                        e.to_string()
                    } else {
                        format!(
                            "the database {} was not closed cleanly; it was accepted before, so it was opened as it is, and that open failed: {open}",
                            dir.display()
                        )
                    }
                })?;
                said.push(format!(
                    "the database {} was not closed cleanly, but opens as it is: accepted before, nothing to reauthenticate",
                    dir.display()
                ));
                early = Some((db, started.elapsed()));
            }
            Err(e) => return Err(e.to_string()),
        }
    }
    let (db, opened) = match early {
        Some(done) => done,
        None => {
            let started = std::time::Instant::now();
            let db = open_site_db(config, Some(data_dir), &dir, wait)?;
            (db, started.elapsed())
        }
    };
    let changed = finish_changes(config, &db, Some(data_dir))?;
    let closing = std::time::Instant::now();
    db.close(std::time::Duration::from_secs(5))
        .map_err(|n| format!("{n} handles to the database were still held"))?;
    drop(marker);
    said.push(format!(
        "opened the database in {:.1} s and closed it in {:.1} s",
        opened.as_secs_f64(),
        closing.elapsed().as_secs_f64()
    ));
    said.extend(changed);
    Ok(said.join("; "))
}

/// `wasp db log-cut <scratch>`: for a database that refuses to open with a
/// damaged record in its commit log (NEX-1016), shows what cutting the log
/// at the damage would drop, and whether that is safe against the newest
/// backup. The log is copied to `scratch` (a new folder) and only the copy
/// is cut; the database is only read, and wasp must be stopped. Nothing is
/// cut: that takes [`cut_log`], with the cut point this names.
///
/// # Errors
///
/// When there is no database, a wasp still holds it, `scratch` exists, or
/// the log can't be read or copied.
#[cfg(feature = "store-nex")]
pub fn preview_log_cut(
    config: &Config,
    data_dir: &std::path::Path,
    scratch: &std::path::Path,
) -> Result<String, String> {
    let cut = log_cut(config, data_dir, scratch)?;
    let mut said = cut.said;
    said.push(format!(
        "nothing is cut yet. To cut, with a new scratch folder on the same disk as the database: wasp db log-cut <scratch> --cut-at {}",
        cut.kept
    ));
    Ok(said.join("\n"))
}

/// `wasp db log-cut <scratch> --cut-at <commit>`: the cut itself. The
/// preview is made again (into `scratch`, a new folder on the same disk as
/// the database) and shown; the cut goes ahead only when the last commit it
/// keeps is `cut_at`, the one the preview named, and no backup holds
/// commits past it. The log from before the cut is kept whole beside the
/// database folder (`<database>.log-before-cut-<seconds>`), the removed
/// tail with it, and the cut copy takes its place.
///
/// # Errors
///
/// What the preview refuses, a cut point other than the preview's, a backup
/// that holds more than the cut keeps, or a failed move (the log is then
/// where it was).
#[cfg(feature = "store-nex")]
pub fn cut_log(
    config: &Config,
    data_dir: &std::path::Path,
    scratch: &std::path::Path,
    cut_at: u64,
) -> Result<String, String> {
    let cut = log_cut(config, data_dir, scratch)?;
    let shown = cut.said.join("\n");
    let refuse = |why: String| {
        let _ = std::fs::remove_dir_all(scratch);
        Err(format!("{shown}\nnothing was cut: {why}"))
    };
    if cut.kept != cut_at {
        return refuse(format!(
            "the cut keeps commits up to {}, not {cut_at}",
            cut.kept
        ));
    }
    if cut.backup_holds_more {
        return refuse(
            "the newest backup holds commits past the cut: restore it instead".to_owned(),
        );
    }
    if let Some(pid) = nex::holder_pid(&cut.dir) {
        return refuse(format!("wasp (pid {pid}) holds the database"));
    }
    let log = cut.dir.join("core").join("log");
    let incoming = cut.dir.join("core").join("log.cut");
    let name = cut
        .dir
        .file_name()
        .map_or_else(|| "nex".into(), |n| n.to_string_lossy().into_owned());
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let aside = cut
        .dir
        .with_file_name(format!("{name}.log-before-cut-{secs}"));
    if aside.exists() || incoming.exists() {
        return refuse(format!(
            "{} or {} is in the way",
            aside.display(),
            incoming.display()
        ));
    }
    // First the cut copy beside the log: a scratch folder on another disk
    // fails here, with nothing changed.
    if let Err(e) = std::fs::rename(scratch, &incoming) {
        return refuse(format!(
            "moving the cut copy next to the log: {e} (the scratch folder must be on the same disk)"
        ));
    }
    if let Err(e) = std::fs::rename(&log, &aside) {
        let _ = std::fs::remove_dir_all(&incoming);
        return Err(format!(
            "{shown}\nnothing was cut: moving the log aside: {e}"
        ));
    }
    if let Err(e) = std::fs::rename(&incoming, &log) {
        let back = std::fs::rename(&aside, &log);
        return Err(format!(
            "{shown}\nthe cut failed putting the copy in place ({e}); the log {}",
            match back {
                Ok(()) => "is back where it was".to_owned(),
                Err(b) => format!("is in {} and could not be put back: {b}", aside.display()),
            }
        ));
    }
    Ok(format!(
        "{shown}\ncut: the log now keeps commits up to {cut_at}. The log from before the cut, with the removed tail, is in {}: keep it until the site is checked. Start wasp; if it refuses with NEX-1007, the stores hold commits the cut dropped: put that log back as {} and restore the newest backup",
        aside.display(),
        log.display()
    ))
}

#[cfg(feature = "store-nex")]
struct LogCut {
    dir: std::path::PathBuf,
    said: Vec<String>,
    kept: u64,
    backup_holds_more: bool,
}

/// The preview both [`preview_log_cut`] and [`cut_log`] show.
#[cfg(feature = "store-nex")]
fn log_cut(
    config: &Config,
    data_dir: &std::path::Path,
    scratch: &std::path::Path,
) -> Result<LogCut, String> {
    let path: Option<std::path::PathBuf> = config.get("nex.path").map_err(|e| e.to_string())?;
    let dir = path.unwrap_or_else(|| data_dir.join("nex"));
    if !dir.join("core").is_dir() {
        return Err(format!("no nex-db database in {}", dir.display()));
    }
    if let Some(pid) = nex::holder_pid(&dir) {
        return Err(format!(
            "wasp (pid {pid}) still holds {}: stop it first",
            dir.display()
        ));
    }
    let cut = nex::preview_log_cut(&dir, scratch)?;
    let mut said = vec![match cut.damaged_at {
        Some(at) => format!(
            "the log of {} has a damaged record at byte {at}; the cut removes {} byte(s) and keeps {} record(s)",
            dir.display(),
            cut.cut_bytes,
            cut.kept_records
        ),
        None => format!(
            "the log of {} has no damaged record; the cut removes {} byte(s) of an unfinished last record and keeps {} record(s)",
            dir.display(),
            cut.cut_bytes,
            cut.kept_records
        ),
    }];
    let kept = cut.last_kept.unwrap_or(0);
    said.push(format!("the last commit the cut keeps: {kept}"));
    let backups: Option<std::path::PathBuf> =
        config.get("backup.path").map_err(|e| e.to_string())?;
    let secret = settled_secret_path(config, Some(data_dir))?.filter(|p| p.exists());
    let mut backup_holds_more = false;
    match backups.filter(|b| b.join("nex").join("BACKUP").exists()) {
        None => said.push(
            "no backup to compare with: treat the cut as dropping saved commits, and restore instead".to_owned(),
        ),
        Some(b) => match backup::newest_position_from_copy(&b, secret.as_deref(), scratch) {
            Ok((held, how)) if kept >= held => said.push(format!(
                "the newest backup ({how}) holds commits up to {held}: the cut keeps all of them. Commits saved after that backup are lost only if the damage is to the files rather than a power cut"
            )),
            Ok((held, _)) => {
                backup_holds_more = true;
                said.push(format!(
                    "the newest backup holds commits up to {held}, past what the cut keeps: do not cut, restore the newest backup instead"
                ));
            }
            Err(why) => said.push(format!(
                "the newest backup could not be read ({why}): treat the cut as dropping saved commits"
            )),
        },
    }
    said.push(format!(
        "the cut copy is in {}; if a start after the cut refuses with NEX-1007, the stores hold commits the cut dropped: put the log back and restore the newest backup",
        scratch.display()
    ));
    Ok(LogCut {
        dir,
        said,
        kept,
        backup_holds_more,
    })
}

/// `wasp password <account> [realm]`: sets an account's password in the
/// nex-db database, for someone who has lost it. A running site does it
/// through its admin socket (`admin_socket`, on Unix); this is the way for a
/// stopped one: the database takes one process at a time, and this waits
/// `nex.lock_wait` for it like a start does. `realm` is a host profile's
/// realm; without it, the site's own.
///
/// On a new install, before the first start, the boot account (`auth.admin`,
/// or a host profile's `admin` for its realm) is made by its first password
/// this way, so the password never has to sit in the environment.
///
/// # Errors
///
/// When the site does not keep its accounts in nex-db, the database cannot
/// be opened (the site still running, say), there is no such account, or
/// the password breaks the account's rules.
#[cfg(feature = "store-nex")]
pub fn reset_password(
    config: &Config,
    data_dir: &std::path::Path,
    identifier: &str,
    realm: Option<&str>,
    password: &str,
) -> Result<(), String> {
    let kind: String = config
        .get_or("auth.store", DEFAULT_AUTH_STORE.to_owned())
        .map_err(|e| e.to_string())?;
    if kind != "nex" {
        return Err(format!(
            "auth.store is `{kind}`: `wasp password` is for nex-db accounts"
        ));
    }
    let db = nex_db(config, data_dir, &mut Shared::default())?;
    let cell = policy::PolicyCell::new(policy::Policy::from_config(config, cfg!(feature = "mfa"))?);
    let mut auth = nex::NexAuth::new(db).with_policy(cell);
    if let Some(realm) = realm {
        auth = auth.in_realm(realm).map_err(|e| e.to_string())?;
    }
    let e = |e: content::StoreError| e.to_string();
    if let Some((key, env)) = boot_setting(config, identifier, realm)?
        && auth.known(identifier).map_err(e)?.is_none()
        && auth.boot_user().map_err(e)?.is_none()
    {
        return boot_account(
            &auth,
            identifier,
            Some(password),
            &key,
            &env,
            &mut Vec::new(),
        );
    }
    auth.reset_password(identifier, password)
        .map_err(|e| e.to_string())?
}

/// When `identifier` is the boot account the configuration names for
/// `realm` (`auth.admin`, or the host profile's `admin`): the setting's key
/// and the environment variable its first password would come from.
#[cfg(feature = "store-nex")]
fn boot_setting(
    config: &Config,
    identifier: &str,
    realm: Option<&str>,
) -> Result<Option<(String, String)>, String> {
    let same = |admin: &str| admin.trim().eq_ignore_ascii_case(identifier.trim());
    let get = |key: &str| -> Result<Option<String>, String> {
        config.get(key).map_err(|e| e.to_string())
    };
    let Some(realm) = realm else {
        return Ok(get("auth.admin")?
            .filter(|a| same(a))
            .map(|_| ("auth.admin".to_owned(), ADMIN_PASSWORD_ENV.to_owned())));
    };
    for name in config.keys("host") {
        let at = format!("host.{name}");
        if get(&format!("{at}.realm"))?.as_deref() == Some(realm)
            && get(&format!("{at}.admin"))?.is_some_and(|a| same(&a))
        {
            return Ok(Some((format!("{at}.admin"), admin_password_env(realm))));
        }
    }
    Ok(None)
}

/// `wasp account email <account> <new> [realm]` on a stopped site: as
/// [`reset_password`], giving the account the email `new`.
///
/// # Errors
///
/// As [`reset_password`], and when another account has `new`.
#[cfg(feature = "store-nex")]
pub fn change_email(
    config: &Config,
    data_dir: &std::path::Path,
    identifier: &str,
    new: &str,
    realm: Option<&str>,
) -> Result<String, String> {
    let kind: String = config
        .get_or("auth.store", DEFAULT_AUTH_STORE.to_owned())
        .map_err(|e| e.to_string())?;
    if kind != "nex" {
        return Err(format!(
            "auth.store is `{kind}`: `wasp account email` is for nex-db accounts"
        ));
    }
    let db = nex_db(config, data_dir, &mut Shared::default())?;
    let mut auth = nex::NexAuth::new(db);
    if let Some(realm) = realm {
        auth = auth.in_realm(realm).map_err(|e| e.to_string())?;
    }
    change_email_with(&auth, identifier, new)
}

/// Sets `identifier`'s password in `auth`'s realm: what to tell the
/// operator, or why not.
#[cfg(all(unix, feature = "store-nex"))]
pub(crate) fn set_password_with(
    auth: &nex::NexAuth,
    identifier: &str,
    password: &str,
) -> Result<String, String> {
    auth.reset_password(identifier, password)
        .map_err(|e| e.to_string())??;
    Ok(format!(
        "password set for {}: every session it had is signed out",
        identifier.trim()
    ))
}

/// Gives `identifier`'s account in `auth`'s realm the email `new`: what to
/// tell the operator, or why not.
#[cfg(feature = "store-nex")]
pub(crate) fn change_email_with(
    auth: &nex::NexAuth,
    identifier: &str,
    new: &str,
) -> Result<String, String> {
    let e = |e: content::StoreError| e.to_string();
    let Some(user) = auth.known(identifier).map_err(e)? else {
        return Err(format!("there is no account `{}`", identifier.trim()));
    };
    let new = new.trim().to_lowercase();
    match auth.change_email(user, &new).map_err(e)? {
        nex::EmailChange::Changed { old } => {
            if auth.is_boot(user).map_err(e)? {
                Ok(format!(
                    "{old} is now {new}. It is the boot account: set its setting (auth.admin, or the host profile's admin) to \"{new}\" in the configuration; until then each start says so, and the account keeps its roles"
                ))
            } else {
                Ok(format!("{old} is now {new}"))
            }
        }
        nex::EmailChange::Same => Ok(format!("{new} has that email already")),
        nex::EmailChange::Taken => Err(format!("another account has {new}")),
        nex::EmailChange::Invalid => Err(format!("`{new}` is not an email address")),
    }
}

/// The sign-in store when `auth.store` is not set: the gatekeeper when the
/// build has it, else nex-db, else none (the build refuses to wire a site).
pub(crate) const DEFAULT_AUTH_STORE: &str = if cfg!(feature = "gatekeeper") {
    "gatekeeper"
} else if cfg!(feature = "store-nex") {
    "nex"
} else {
    ""
};

/// The site's lanes: health and readiness first, then the content editor,
/// then signing in and out; everything else is browsing. Under load the
/// browsing lanes are refused first (`Shed`), and they cannot take the
/// passports held back for these (`gateway.reserve`).
/// The messenger's WebSocket route at `path`: a member signed in by
/// cookie, or an API key with the `chat` scope, gets a connection of its own.
#[cfg(feature = "store-nex")]
fn chat_route(path: String, chat: Arc<chat::Chat>) -> ws::WsRoute {
    /// The route's rule: a signed-in member.
    const CHATTING: wasp_core::Rule = wasp_core::Rule::needs(11, site_nex::MEMBER);
    ws::WsRoute {
        path,
        rule: CHATTING,
        make: Arc::new(move |caller| {
            if let Some(token) = caller.token::<nex::NexToken>()
                && let nex::Via::Key(scopes) = token.via()
                && !scopes.has("chat")
            {
                return Err(403);
            }
            let wasp_core::Subject::User(user) = caller.identity().subject() else {
                return Err(401);
            };
            Ok(Arc::new(chat.connection(user.0, caller.identity().perms()))
                as Arc<dyn gateway_io::ws::WebSocketService>)
        }),
    }
}

fn site_lanes(
    base: &str,
    apis: &[api::ApiSettings],
    chat: &[Option<String>],
) -> Vec<wasp_core::LaneRule> {
    use wasp_core::{Lane, LaneRule};
    let at = |path: &str| format!("{base}{path}");
    let mut lanes = vec![
        LaneRule::exact(&at("/health"), Lane::CRITICAL),
        LaneRule::exact(&at("/ready"), Lane::CRITICAL),
        LaneRule::under(&at("/admin"), Lane::ADMIN),
        LaneRule::exact(&at("/sign-in"), Lane::AUTH),
        LaneRule::exact(&at("/sign-in/code"), Lane::AUTH),
        LaneRule::exact(&at("/sign-in/setup"), Lane::AUTH),
        LaneRule::exact(&at("/sign-out"), Lane::AUTH).method("POST"),
    ];
    // The chat socket: a signed-in member's writes. A shed of browsing
    // under load would close every open chat socket at its next message
    // (1013) and send every member to reconnect at once; on the write
    // lane they stay. Each account's message budget still bounds them.
    for path in chat.iter().flatten() {
        let rule = LaneRule::exact(path, Lane::WRITE);
        if !lanes.contains(&rule) {
            lanes.push(rule);
        }
    }
    // The API: programs, refused before people's page views under load, and
    // each caller charged its own budget.
    for a in apis.iter().filter(|a| a.enabled) {
        let rule = LaneRule::under(&at(&a.prefix), Lane::BULK);
        if !lanes.contains(&rule) {
            lanes.push(rule);
        }
    }
    lanes
}

/// Makes the boot account `admin` in `auth`'s realm with the password from
/// the environment, when there is none yet, and gives it back any of its
/// roles it lacks. `key` names the setting in a refusal.
///
/// The boot account is found by the mark the first boot left on it, not by
/// its email: when the setting changes, the account takes the new email
/// (password and roles kept, nothing made twice); when its email was
/// changed while the setting stayed (`wasp account email`), it keeps its
/// roles and a notice says to change the setting. An account someone else
/// holds under the setting's email never gets the boot account's roles.
#[cfg(feature = "store-nex")]
fn boot_account(
    auth: &nex::NexAuth,
    admin: &str,
    password: Option<&str>,
    key: &str,
    env: &str,
    notices: &mut Vec<String>,
) -> Result<(), String> {
    let roles = [nex::MEMBER_ROLE, nex::EDITOR_ROLE, nex::ADMIN_ROLE];
    let setting = admin.trim().to_lowercase();
    if !crate::site_register::real_address(&setting) {
        notices.push(format!(
            "{key} `{admin}` is not a real address, so the forgot-password page will not reset that account: use one you read mail at (`wasp password` works either way)"
        ));
    }
    let e = |e: content::StoreError| e.to_string();
    if let Some((user, started_as)) = auth.boot_user().map_err(e)? {
        let email = auth.identifier_of(user).map_err(e)?.unwrap_or_default();
        if email != setting && started_as != setting {
            // The setting changed since the last start: the account follows.
            match auth.change_email(user, &setting).map_err(e)? {
                nex::EmailChange::Changed { old } => {
                    notices.push(format!("the boot account {old} is now {setting} ({key})"));
                }
                nex::EmailChange::Same => {}
                nex::EmailChange::Taken => {
                    return Err(format!(
                        "{key} is `{admin}`, which another account has; the boot account is `{email}`"
                    ));
                }
                nex::EmailChange::Invalid => {
                    return Err(format!("{key} `{admin}` is not an email address"));
                }
            }
            auth.mark_boot(user, &setting).map_err(e)?;
        } else if email != setting {
            notices.push(format!(
                "the boot account's email is {email}, but {key} still says {setting}: set {key} = \"{email}\""
            ));
        } else if started_as != setting {
            auth.mark_boot(user, &setting).map_err(e)?;
        }
        return auth.grant_roles(user, &roles).map_err(e);
    }
    // The boot account is there but can't be read (a damaged slot in the
    // data key file): the site starts without it, and never makes another
    // in its place unless the setting names a new email with a password.
    if let Some(damaged) = auth.damaged_boot().map_err(e)?
        && (damaged == setting || password.is_none())
    {
        notices.push(format!(
            "the boot account {damaged} can't be read: the slot of its data key in the database's key file is damaged, so it can't sign in. \
             The site starts without it and makes no other account in its place. Keep the site running and taking backups, and don't copy an older \
             key file over the live one (nex-db's docs/RECOVERY.md). If it was your only admin: set {key} to another email you read mail at, \
             put a password for it in {env}, and start the site once; that makes a new boot account"
        ));
        return Ok(());
    }
    // The password is needed only to make the account: once it exists, a
    // boot without it starts as usual.
    match password {
        Some(password) => {
            auth.ensure_account(admin, password, &roles)
                .map_err(|e| e.to_string())?;
        }
        None if auth
            .ensure_roles(admin, &roles)
            .map_err(|e| e.to_string())? => {}
        None => {
            return Err(format!(
                "{key} `{admin}` has no account yet: put its password in {env} for the start that makes it"
            ));
        }
    }
    if let Some(user) = auth.known(admin).map_err(e)? {
        auth.mark_boot(user, &setting).map_err(e)?;
    }
    Ok(())
}

/// The gates the site signs in through.
#[derive(Clone)]
enum Gates {
    #[cfg(feature = "gatekeeper")]
    Keeper(Arc<Gatekeeper>),
    #[cfg(feature = "store-nex")]
    Nex(nex::NexAuth),
}

/// Phases 1 to 3 from configuration, for tests and tools: a bison content
/// store defaults to `./content.bison`, the gates' master secret and a nex-db
/// database last for this run only (unless `auth.secret` or `nex.path` names
/// one), and no boot account is made from the environment.
pub fn wire(config: &Config) -> Result<Wiring, String> {
    wire_with(config, std::path::Path::new("."), None, None, &|_| None)
}

/// [`wire`], with the boot accounts' passwords: `main` for `auth.admin`, and
/// `realm(name)` for the boot account of a realm of its own (what
/// [`admin_password_env`] names in the process). For tests and tools.
pub fn wire_with_passwords(
    config: &Config,
    main: Option<&str>,
    realm: &dyn Fn(&str) -> Option<String>,
) -> Result<Wiring, String> {
    wire_with(config, std::path::Path::new("."), None, main, realm)
}

/// The environment variable that holds the boot account's password of the
/// realm `realm` (`WASP_ADMIN_PASSWORD_BLOG` for `blog`): each realm's own,
/// so one leaked password never opens another realm.
#[must_use]
pub fn admin_password_env(realm: &str) -> String {
    format!("{ADMIN_PASSWORD_ENV}_{}", realm.to_ascii_uppercase())
}

/// Phases 1 to 3 for the process: the data folder holds the content store
/// and the gates' master secret, and the boot account's password comes from
/// `WASP_ADMIN_PASSWORD`.
pub fn wire_in(config: &Config, data_dir: &std::path::Path) -> Result<Wiring, String> {
    let password = std::env::var(ADMIN_PASSWORD_ENV).ok();
    // Typos first: `hots = [...]` is named as the typo it is, not as an
    // empty host list.
    check_keys(config)?;
    check_hosts(config, gateway_io::settings::behind_front_end())?;
    wire_with(
        config,
        data_dir,
        Some(data_dir),
        password.as_deref(),
        &|realm| std::env::var(admin_password_env(realm)).ok(),
    )
}

/// On a build with glibc's allocator, why `MALLOC_ARENA_MAX` should be set
/// when it isn't: glibc keeps a memory pool per thread that ran malloc and
/// gives little of it back, so a busy site grows by tens of MB over a day.
/// Two pools hold it flat. The shipped service file and cPanel start file
/// set it; the musl build doesn't need it. Said at start and by `wasp check`.
#[must_use]
pub fn malloc_arenas_warning() -> Option<String> {
    arenas_warning(
        cfg!(all(target_os = "linux", target_env = "gnu")),
        std::env::var_os("MALLOC_ARENA_MAX").as_deref(),
    )
}

fn arenas_warning(glibc: bool, set: Option<&std::ffi::OsStr>) -> Option<String> {
    (glibc && set.is_none_or(std::ffi::OsStr::is_empty)).then(|| {
        concat!(
            "this build uses glibc and MALLOC_ARENA_MAX is not set, so its memory grows over ",
            "time. Start it with MALLOC_ARENA_MAX=2 (the service file and the cPanel app.js ",
            "wasp ships set it), or use the musl build."
        )
        .to_owned()
    })
}

/// `wasp check`: the configuration read as a start would read it (a key
/// this build does not know, a bad value), without opening anything.
///
/// # Errors
///
/// What a start would refuse, in words.
pub fn check_config(config: &Config) -> Result<(), String> {
    check_keys(config)?;
    check_hosts(config, false)?;
    site::SiteSettings::from_config(config)?;
    profile::ProfileFields::from_config(config, "account")?;
    Ok(())
}

/// Behind an application server (`port`), `site.hosts` must name the site:
/// with none it answers only `localhost`, so every visitor would get 421.
/// `site.development = true` allows it (a local run behind a front end).
fn check_hosts(config: &Config, port: bool) -> Result<(), String> {
    let development: bool = config
        .get_or("site.development", false)
        .map_err(|e| e.to_string())?;
    if port && !development && site::SiteSettings::from_config(config)?.hosts.is_empty() {
        return Err(
            "PORT is set (an application server starts this process) but site.hosts is empty, so every visitor would be refused: set site.hosts to the site's names (or site.development = true for a local run)"
                .to_owned(),
        );
    }
    Ok(())
}

/// The keys of the sections the site reads.
const KNOWN_KEYS: &[(&str, &[&str])] = &[
    (
        "site",
        &[
            "assets",
            "base",
            "development",
            "faq_pages",
            "hosts",
            "logo",
            "name",
            "per_page",
            "picture_max_kb",
            "picture_quota_mb",
            "private",
            "same_as",
            "search_path",
            "service",
            "theme",
            "theme_poll",
            "ws_echo",
        ],
    ),
    ("content", &["fields", "kind", "path", "recovery", "store"]),
    (
        "auth",
        &[
            "admin",
            "hash_memory",
            "lockout",
            "mfa",
            "origin",
            "password",
            "role",
            "secret",
            "session",
            "store",
        ],
    ),
    ("nex", &["lock_wait", "path"]),
    ("admin", &["custom_theme", "socket", "theme"]),
    ("api", &["burst", "enabled", "prefix", "rate"]),
    ("apps", &["keys"]),
    ("audit_log", &["keep", "max_size"]),
    ("backup", &["every", "path", "prune_after_start"]),
    ("blobs", &["path"]),
    (
        "chat",
        &[
            "burst",
            "delete_minutes",
            "edit_minutes",
            "enabled",
            "fanout",
            "files",
            "group",
            "mail_after_minutes",
            "max_conversations",
            "max_length",
            "max_messages",
            "path",
            "push",
            "rate",
            "role",
            "rooms",
        ],
    ),
    ("jobs", &["queue", "threads"]),
    (
        "mail",
        &[
            "bounces",
            "from",
            "per_hour",
            "reset_known_per_hour",
            "reset_most_per_hour",
            "reset_per_hour",
            "sendmail",
        ],
    ),
    ("hello", &["slow_route"]),
];

/// The foundation's own sections (it checks their keys itself).
const SUITE_SECTIONS: &[&str] = &[
    "audit", "crash", "guard", "ids", "kernel", "log", "metrics", "secrets",
];

/// Refuses a section nothing reads and a key the site or the gateway does
/// not know in theirs: a typo in the configuration never leaves a setting
/// at its default without a word.
fn check_keys(config: &Config) -> Result<(), String> {
    gateway_io::settings::check_section_keys(config, KNOWN_KEYS)?;
    gateway_io::settings::check_section_keys(config, gateway_io::settings::KNOWN_KEYS)?;
    if let wasp_core::suite::config::backend::Value::Table(root) = config.backend().as_value() {
        let known = |k: &str| {
            // `[errors]` checks its own keys (a status or a class each).
            k == "errors"
                // `[account]` (profile::ProfileFields checks it).
                || k == "account"
                // `[host.<name>]` (hosts::HostProfiles checks it).
                || k == "host"
                // `[form.<name>]` (forms::Forms checks it).
                || k == "form"
                // `[log_rule.<name>]` too (gateway_io::rules).
                || k == "log_rule"
                || SUITE_SECTIONS.contains(&k)
                || KNOWN_KEYS.iter().any(|(s, _)| *s == k)
                || gateway_io::settings::KNOWN_KEYS
                    .iter()
                    .any(|(s, _)| *s == k)
        };
        if let Some(unknown) = root.keys().find(|k| !known(k)) {
            return Err(format!(
                "unknown section or key `{unknown}` in the configuration: check the spelling"
            ));
        }
    }
    Ok(())
}

/// Phases 1 to 3 from configuration.
///
/// Gates: one gatekeeper (`[auth]`, see [`auth`]) authenticates in the core
/// and authorizes in the site; accounts and sessions are in memory.
///
/// Providers: the content store (`[content] store`: `memory`, the default,
/// or `bison`, a bison-db file at `[content] path`, default
/// `<data_dir>/content.bison`; one process at a time; `[content] recovery =
/// "salvage"` opens a damaged file), owned by the core and flushed at
/// shutdown.
/// Jobs: an in-process runner (`[jobs] threads`, default 2; `[jobs] queue`,
/// default 1024).
///
/// Two services are declared: `web` (external: the web site on web-net) and
/// `hello` (a passport service, the step-2 stub, with its slow route when
/// `hello.slow_route` is on, for drain tests). `[site] service` picks the one
/// the `site` profile uses; the default is `web`. The theme is compiled here,
/// so a broken theme refuses to start.
#[cfg_attr(
    not(any(feature = "gatekeeper", feature = "store-nex")),
    allow(
        unreachable_code,
        unused_variables,
        unused_assignments,
        clippy::never_loop
    )
)]
fn wire_with(
    config: &Config,
    data_dir: &std::path::Path,
    secret_dir: Option<&std::path::Path>,
    admin_password: Option<&str>,
    realm_password: &dyn Fn(&str) -> Option<String>,
) -> Result<Wiring, String> {
    // Realms of their own are nex-db's.
    #[cfg(not(feature = "store-nex"))]
    let _ = realm_password;
    check_keys(config)?;
    let e = |e: wasp_core::suite::Error| e.to_string();
    let mut notices = Vec::new();
    let mut shared = Shared::default();
    #[cfg(feature = "store-nex")]
    {
        shared.temporary = secret_dir.is_none();
    }
    // The host profiles, and one content store per content site they name.
    let profiles = hosts::HostProfiles::from_config(config)?;
    let mut labels: Vec<String> = match &profiles {
        None => vec![DEFAULT_CONTENT.to_owned()],
        Some(p) => p.profiles.iter().map(|x| x.content.clone()).collect(),
    };
    labels.sort();
    labels.dedup();
    let mut stores: Vec<(String, Arc<dyn content::ContentStore>)> = Vec::new();
    for label in &labels {
        stores.push((
            label.clone(),
            open_store_for(config, data_dir, &mut notices, &mut shared, label)?,
        ));
    }
    let threads: u64 = config.get_or("jobs.threads", 2_u64).map_err(e)?;
    let queue: u64 = config.get_or("jobs.queue", 1024_u64).map_err(e)?;
    let jobs = wasp_core::InProcessJobs::new(
        usize::try_from(threads.clamp(1, 64)).unwrap_or(2),
        usize::try_from(queue.clamp(1, 1 << 20)).unwrap_or(1024),
    )
    .map_err(|e| format!("jobs: {e}"))?;
    let slow: bool = config
        .get_or("hello.slow_route", false)
        .map_err(|e| e.to_string())?;
    if slow {
        // The slow route holds a worker for up to 30 s per request: a drain
        // test switch, never on an address others can reach.
        let listen: String = config
            .get_or("gateway.listen", "127.0.0.1:8080".to_owned())
            .map_err(|e| e.to_string())?;
        let loopback = listen
            .parse::<std::net::SocketAddr>()
            .map(|a| a.ip().is_loopback())
            .unwrap_or_else(|_| listen.starts_with("localhost:"));
        if !loopback {
            return Err(format!(
                "hello.slow_route is for drain tests on a loopback address, not `{listen}`"
            ));
        }
    }
    let service: String = config
        .get_or("site.service", "web".to_owned())
        .map_err(|e| e.to_string())?;
    if service != "web" && service != "hello" {
        return Err(format!(
            "site.service must be `web` or `hello`, not `{service}`"
        ));
    }
    let settings = site::SiteSettings::from_config(config)?;
    // Password hashing at once, for every realm together.
    #[cfg(feature = "store-nex")]
    let hashing = Arc::new(hashing_from_config(config)?);
    #[cfg(feature = "store-nex")]
    status::hashing(&hashing);
    // Each site's API: `[api]`, or a host profile's `[host.<name>.api]`.
    let apis: Vec<api::ApiSettings> = match &profiles {
        None => vec![settings.api.clone()],
        Some(p) => p
            .profiles
            .iter()
            .map(|x| api::ApiSettings::read(config, &format!("host.{}.api", x.name), &settings.api))
            .collect::<Result<_, _>>()?,
    };
    let nex_accounts = config
        .get_or("auth.store", DEFAULT_AUTH_STORE.to_owned())
        .map_err(|e| e.to_string())?
        == "nex";
    if !nex_accounts && apis.iter().any(|a| a.enabled) {
        return Err(
            "a host profile's api.enabled needs nex-db accounts (auth.store = \"nex\"): the API's keys are kept there"
                .to_owned(),
        );
    }
    let api_budget = api::ApiBudget::from_config(config)?;
    // The messenger: off unless `[chat] enabled`, or a host profile's
    // `[host.<name>.chat] enabled`, and only with nex-db accounts. Each
    // site's socket path, or none where it is off.
    #[cfg(feature = "store-nex")]
    let chat_settings = chat::ChatSettings::from_config(config, nex_accounts)?;
    #[cfg(feature = "store-nex")]
    let (chat_on, chat_path) = (chat_settings.enabled, chat_settings.path.clone());
    #[cfg(not(feature = "store-nex"))]
    let (chat_on, chat_path) = (
        config
            .get_or("chat.enabled", false)
            .map_err(|e| e.to_string())?,
        "/ws/chat".to_owned(),
    );
    let chat_paths: Vec<Option<String>> = match &profiles {
        None => vec![chat_on.then(|| chat_path.clone())],
        Some(p) => p
            .profiles
            .iter()
            .map(|x| -> Result<Option<String>, String> {
                let at = format!("host.{}.chat", x.name);
                let on: bool = config
                    .get_or(&format!("{at}.enabled"), chat_on)
                    .map_err(|e| e.to_string())?;
                let path: String = config
                    .get_or(&format!("{at}.path"), chat_path.clone())
                    .map_err(|e| e.to_string())?;
                let path = api::checked_path(&path, &format!("{at}.path"))?;
                Ok(on.then_some(path))
            })
            .collect::<Result<_, _>>()?,
    };
    if chat_paths.iter().any(Option::is_some) {
        if cfg!(not(feature = "store-nex")) {
            return Err(
                "chat.enabled needs nex-db accounts: build wasp with the `store-nex` feature"
                    .to_owned(),
            );
        }
        if !nex_accounts {
            return Err(
                "chat.enabled needs nex-db accounts (auth.store = \"nex\"): conversations are kept with them"
                    .to_owned(),
            );
        }
    }
    // Account events end open WebSockets through it, once the gateway is open.
    let revoker = gateway_io::Revoker::new();
    #[cfg(not(feature = "gatekeeper"))]
    let _ = secret_dir;
    #[cfg(not(any(feature = "gatekeeper", feature = "store-nex")))]
    let _ = admin_password;
    let auth_store: String = config
        .get_or("auth.store", DEFAULT_AUTH_STORE.to_owned())
        .map_err(|e| e.to_string())?;
    let builder = Core::builder();
    // Set by the arm that does not return.
    let auth_policy: Option<policy::PolicyReload>;
    #[cfg(feature = "store-nex")]
    let boot: Option<String>;
    // One authenticator per host profile, when a profile has a realm of its
    // own (empty otherwise).
    #[cfg(feature = "store-nex")]
    let nex_realms: Vec<nex::NexAuth>;
    let (builder, gates): (wasp_core::CoreBuilder, Gates) = match auth_store.as_str() {
        #[cfg(feature = "gatekeeper")]
        "gatekeeper" => {
            auth_policy = None;
            #[cfg(feature = "store-nex")]
            {
                boot = None;
                nex_realms = Vec::new();
            }
            if profiles
                .as_ref()
                .is_some_and(|p| p.profiles.iter().any(|x| x.realm != "shared"))
            {
                return Err(
                    "a host profile's realm of its own needs nex-db accounts: set auth.store = \"nex\""
                        .to_owned(),
                );
            }
            if policy::any_set(config) {
                return Err(
                    "[auth.password], [auth.mfa], [auth.session], [auth.lockout] and [auth.role] are for nex-db accounts: set auth.store = \"nex\", or remove them"
                        .to_owned(),
                );
            }
            let auth_settings =
                auth::AuthSettings::from_config(config, secret_dir, &settings.hosts)?;
            let gk = auth::gatekeeper(&auth_settings, admin_password)?;
            (
                builder.authenticator(GatekeeperAuth(gk.clone())),
                Gates::Keeper(gk),
            )
        }
        #[cfg(feature = "store-nex")]
        "nex" => {
            let db = nex_db(config, data_dir, &mut shared)?;
            let cell = policy::PolicyCell::new(policy::Policy::from_config(
                config,
                cfg!(feature = "mfa"),
            )?);
            let a = nex::NexAuth::new(db.clone())
                .with_policy(cell.clone())
                .with_revoker(revoker.clone())
                .with_profile(profile::ProfileFields::from_config(config, "account")?);
            // A host profile with a realm of its own signs in there: one
            // authenticator per profile, picked by host in the core.
            nex_realms = match &profiles {
                Some(p) if p.profiles.iter().any(|x| x.realm != "shared") => p
                    .profiles
                    .iter()
                    .map(|x| {
                        if x.realm == "shared" {
                            return a.clone().in_realm(nex::DEFAULT_REALM);
                        }
                        a.clone()
                            .in_realm(&x.realm)
                            .map(|n| n.with_profile(x.profile.clone()))
                    })
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(|e| e.to_string())?,
                _ => Vec::new(),
            };
            let every: Vec<nex::NexAuth> = std::iter::once(a.clone())
                .chain(nex_realms.iter().cloned())
                .collect();
            for auth in &every {
                auth.apply_lockout().map_err(|e| e.to_string())?;
            }
            auth_policy = Some(policy::PolicyReload::new(
                cell,
                cfg!(feature = "mfa"),
                move |_| {
                    for auth in &every {
                        if let Err(e) = auth.apply_lockout() {
                            events::warn(format!(
                                "the new lockout settings were not written to realm {}: {e}",
                                auth.realm()
                            ));
                        }
                    }
                },
            ));
            let admin: Option<String> = config.get("auth.admin").map_err(|e| e.to_string())?;
            boot = admin.clone();
            if let Some(admin) = &admin {
                boot_account(
                    &a,
                    admin,
                    admin_password,
                    "auth.admin",
                    ADMIN_PASSWORD_ENV,
                    &mut notices,
                )?;
            }
            if let Some(p) = &profiles {
                for (x, auth) in p.profiles.iter().zip(&nex_realms) {
                    if let Some(admin) = &x.admin {
                        // The realm's own password, never the main one: one
                        // leaked password must not open every realm.
                        let password = realm_password(&x.realm);
                        boot_account(
                            auth,
                            admin,
                            password.as_deref(),
                            &format!("host.{}.admin", x.name),
                            &admin_password_env(&x.realm),
                            &mut notices,
                        )?;
                    }
                }
            }
            let builder = if nex_realms.is_empty() {
                builder.authenticator(a.clone())
            } else {
                builder.authenticator(hosts::HostAuth::new(
                    profiles.clone().ok_or("host profiles")?,
                    nex_realms
                        .iter()
                        .map(|r| Arc::new(r.clone()) as Arc<dyn wasp_core::Authenticator>)
                        .collect(),
                ))
            };
            (builder.provider(Arc::new(db)), Gates::Nex(a))
        }
        #[cfg(not(feature = "store-nex"))]
        "nex" => return Err(NO_NEX.to_owned()),
        #[cfg(not(feature = "gatekeeper"))]
        "gatekeeper" => {
            return Err(
                "this build has no gatekeeper: build wasp with the `gatekeeper` feature".to_owned(),
            );
        }
        "" => {
            return Err(
                "this build has no sign-in store: build wasp with the `gatekeeper` or `store-nex` feature"
                    .to_owned(),
            );
        }
        other => {
            return Err(format!(
                "auth.store must be `gatekeeper` or `nex`, not `{other}`"
            ));
        }
    };
    // The picture stores of the realms, filled as the sites are made: their
    // sweeps, for the admin socket.
    #[cfg(feature = "store-nex")]
    let picture_sweeps = site_media::PictureSweeps::default();
    // Each realm's originals, filled as the sites are made: for the admin
    // socket, the backups and the hourly sweep.
    #[cfg(feature = "store-nex")]
    let original_stores = originals::OriginalStores::default();
    // The admin socket changes accounts in every realm the site has.
    #[cfg(all(unix, feature = "store-nex"))]
    let admin_socket = match (&gates, admin_socket::path(config)?) {
        (Gates::Nex(a), Some(path)) => {
            let socket = admin_socket::AdminSocket::new(
                path,
                std::iter::once(a.clone())
                    .chain(nex_realms.iter().cloned())
                    .collect(),
            )
            .with_pictures(picture_sweeps.clone())
            .with_originals(original_stores.clone());
            // The sites' keys, when they are kept in a file: a run without
            // one makes fresh keys for each site, and a token made with
            // another set would not open.
            Some(if master_secret_path(config, secret_dir)?.is_some() {
                socket.with_keys(site_keys(config, secret_dir, None)?.cookies)
            } else {
                socket
            })
        }
        _ => None,
    };
    let guest_pages = Arc::new(wasp_core::GuestPages::default());
    let builder = stores
        .iter()
        .fold(builder, |b, (_, store)| b.provider(store.clone()));
    let core = builder
        .guest_cache(guest_pages.clone())
        .jobs(Arc::new(jobs))
        .external("web")
        .service("hello", move |ctx| {
            if slow {
                Hello::with_slow_route(ctx)
            } else {
                Hello::new(ctx)
            }
        })
        .profile("site", &service, |p| {
            p.lanes = site_lanes(&settings.base, &apis, &chat_paths);
        })
        .load()
        .map_err(|e| e.0)?;
    let core = Arc::new(core);
    let timing: bool = config
        .get_or("gateway.stage_timing", false)
        .map_err(|e| e.to_string())?;
    let stages = Arc::new(gateway_io::StageTimes::new(timing));
    let fields = content::Fields::from_config(config)?;
    for kind in fields.owned_kinds() {
        let line = format!(
            "[content.kind.{kind}] has owners = true: this build keeps owners and statuses but has no rules for them yet, so any editor can change any entry and its status"
        );
        #[cfg(feature = "store-nex")]
        crate::events::warn_always(line);
        #[cfg(not(feature = "store-nex"))]
        crate::errln!("warning: {line}");
    }
    // `/ready`: 503 while any provider (a content store, the database)
    // cannot serve, for the front end and the supervisor.
    let ready_core = core.clone();
    let ready: Arc<dyn Fn() -> bool + Send + Sync> =
        Arc::new(move || ready_core.providers().iter().all(|p| p.healthy()));
    #[cfg(feature = "gatekeeper")]
    let gatekeeper = match &gates {
        Gates::Keeper(gk) => Some(gk.clone()),
        #[allow(unreachable_patterns)]
        _ => None,
    };
    // One site per host profile, or the one site `[site]` describes: its
    // settings, its content site, and its own `[host.<name>.errors]` table
    // when it has one.
    let plans: Vec<(site::SiteSettings, String, Option<String>, Option<String>)> = match &profiles {
        None => vec![(
            site::SiteSettings {
                chat: chat_paths[0].clone(),
                ..settings.clone()
            },
            DEFAULT_CONTENT.to_owned(),
            None,
            None,
        )],
        Some(p) => p
            .profiles
            .iter()
            .enumerate()
            .map(|(i, x)| {
                let mut s = settings.clone();
                s.hosts.clone_from(&x.exact);
                // A wildcard, or the default profile, answers names its
                // list does not hold: the router chose it for them.
                s.any_host = !x.wildcards.is_empty() || p.default == Some(i);
                if let Some(n) = &x.site_name {
                    s.name.clone_from(n);
                }
                if let Some(t) = &x.theme {
                    s.theme.clone_from(t);
                }
                s.api = apis.get(i).cloned().unwrap_or_default();
                s.chat = chat_paths.get(i).cloned().flatten();
                s.register = x.register;
                s.contact = x.contact;
                s.forms.clone_from(&x.forms);
                s.signup = x.signup;
                s.lobby.clone_from(&x.lobby);
                if let Some(private) = x.private {
                    s.private = private;
                }
                if let Some(schema) = &x.schema {
                    s.schema.clone_from(schema);
                }
                (
                    s,
                    x.content.clone(),
                    Some(format!("host.{}.errors", x.name)),
                    x.admin.clone(),
                )
            })
            .collect(),
    };
    // The API reads pages for anyone who asks: a private site has none.
    if let Some((s, ..)) = plans.iter().find(|(s, ..)| s.private && s.api.enabled) {
        return Err(format!(
            "`{}` is private, so the API must be off there: it answers pages to anyone",
            s.name
        ));
    }
    let mut sites: Vec<Box<dyn gateway_io::WebService>> = Vec::new();
    // The messenger of each realm, made with the first site in it.
    #[cfg(feature = "store-nex")]
    let mut chats: std::collections::HashMap<String, Arc<chat::Chat>> =
        std::collections::HashMap::new();
    // Where files sent in chat are kept (G-113): `[blobs] path`, else
    // `blobs` beside the database; one store per realm. A database kept
    // only in memory keeps them in it.
    #[cfg(feature = "store-nex")]
    let blob_root: Option<std::path::PathBuf> = match config
        .get::<std::path::PathBuf>("blobs.path")
        .map_err(|e| format!("blobs.path: {e}"))?
    {
        Some(p) => Some(p),
        None => secret_dir.map(|d| audit::folder(config, d).join("blobs")),
    };
    // What they are sealed with (a site with a master secret: every site
    // but a temporary one).
    #[cfg(feature = "store-nex")]
    let blob_keys: Option<Arc<blob::BlobKeys>> = match (&blob_root, secret_dir) {
        (Some(_), Some(dir)) => match master_secret_path(config, Some(dir))? {
            Some(path) if path.exists() => Some(Arc::new(blob_keys_at(&path)?)),
            _ => None,
        },
        _ => None,
    };
    #[cfg(feature = "store-nex")]
    let mut blob_stores: backup::Blobs = Vec::new();
    // The largest picture any site's editor takes (G-155).
    #[cfg(feature = "store-nex")]
    let mut picture_max = 0u64;
    let mut watchers = Vec::new();
    let mut renders = None;
    for (i, (s, label, own_errors, own_admin)) in plans.into_iter().enumerate() {
        #[cfg(not(feature = "store-nex"))]
        let _ = (i, &own_admin);
        let store = stores
            .iter()
            .find(|(l, _)| *l == label)
            .map(|(_, st)| st.clone())
            .ok_or_else(|| format!("no content store for `{label}`"))?;
        let theme = theme::load(&s.theme).map_err(|e| e.0)?;
        let section = own_errors
            .clone()
            .filter(|sec| config.contains(sec))
            .unwrap_or_else(|| "errors".to_owned());
        let error_rules = theme::ErrorRules::from_section(config, &section)?;
        error_rules.check(theme.error_pages())?;
        let error_rules: theme::ErrorRulesCell =
            Arc::new(std::sync::RwLock::new(Arc::new(error_rules)));
        let purge = guest_pages.clone();
        watchers.push(
            theme::ThemeWatcher::new(theme.clone(), s.theme.clone(), s.theme_poll)
                .named(&if i == 0 {
                    "theme".to_owned()
                } else {
                    format!("theme-{}", i + 1)
                })
                .on_change(move || purge.purge())
                .with_rules(error_rules.clone())
                .with_own_errors(own_errors),
        );
        #[allow(unused_mut)]
        let mut manifest = content::Manifest::open_with(store, &s.base, true, fields.clone())
            .map_err(|e| e.to_string())?;
        // An app's seed content, each file once (G-115).
        if let Some(x) = profiles.as_ref().and_then(|p| p.profiles.get(i))
            && let Some(seeds) = &x.seeds
        {
            let marker = data_dir.join("apps").join(format!("{}.seeded", x.name));
            // The version before an upgrade sits beside it, as `<app>.previous`.
            let previous = seeds.parent().and_then(|app| {
                let name = app.file_name()?.to_string_lossy();
                Some(app.with_file_name(format!("{name}.previous")).join("seeds"))
            });
            let report = import::seed(&mut manifest, seeds, previous.as_deref(), &marker)
                .map_err(|e| format!("host.{}.seeds: {e}", x.name))?;
            if !report.saved.is_empty() {
                notices.push(format!(
                    "host.{}: seeded {}",
                    x.name,
                    report.saved.join(", ")
                ));
            }
            if !report.updated.is_empty() {
                notices.push(format!(
                    "host.{}: brought up to the app's version: {}",
                    x.name,
                    report.updated.join(", ")
                ));
            }
            if !report.kept.is_empty() {
                notices.push(format!(
                    "host.{}: kept your edited pages (the app has a new version of them): {}",
                    x.name,
                    report.kept.join(", ")
                ));
            }
            // What `wasp app upgrade` shows after its restart.
            let mut lines = String::new();
            for slug in &report.updated {
                lines.push_str(&format!("updated {slug}\n"));
            }
            for slug in &report.kept {
                lines.push_str(&format!("kept {slug}\n"));
            }
            let _ = std::fs::write(
                data_dir
                    .join("apps")
                    .join(format!("{}.seed-report", x.name)),
                lines,
            );
            for (file, why) in &report.refused {
                notices.push(format!("host.{}: seed {file} refused: {why}", x.name));
            }
        }
        let purge = guest_pages.clone();
        let manifest = content::Content::new(manifest).on_change(move || purge.purge());
        let admin = theme::load_admin(&s.admin_theme).map_err(|e| e.0)?;
        // Once the database was made ready for devices, every page loads
        // the script that keeps a session bound to its browser.
        #[cfg(feature = "devices")]
        let device_script = matches!(&gates, Gates::Nex(a) if a.devices_ready());
        #[cfg(not(feature = "devices"))]
        let device_script = false;
        let engine = theme::Timed::new(
            theme::SiteRender::new(theme, admin)
                .with_rules(error_rules)
                .with_device_script(device_script),
            stages.clone(),
        );
        if renders.is_none() {
            renders = Some(engine.counts().clone());
        }
        let ready = ready.clone();
        let ready = move || ready();
        let site: Box<dyn gateway_io::WebService> = match gates.clone() {
            #[cfg(feature = "gatekeeper")]
            Gates::Keeper(gk) => Box::new(site::build(gk, manifest, engine, &s, ready)?),
            #[cfg(feature = "store-nex")]
            Gates::Nex(a) => {
                // The profile's realm, and its boot account when it has one
                // of its own.
                let realm = nex_realms.get(i).cloned();
                let own = realm
                    .as_ref()
                    .is_some_and(|r| r.realm() != nex::DEFAULT_REALM);
                // One messenger per realm, shared by the profiles in it.
                let realm_auth = realm.clone().unwrap_or_else(|| a.clone());
                let realm_name = realm_auth.realm().to_owned();
                if s.chat.is_some() && !chats.contains_key(&realm_name) {
                    let store = realm_auth.chat_store();
                    if let Some(db) = &shared.nex {
                        bucket_messages(&store, db, config, secret_dir, &mut notices)?;
                    }
                    chats.insert(
                        realm_name.clone(),
                        chat::Chat::new(
                            Arc::new(store),
                            Arc::new(realm_auth.clone()),
                            &realm_name,
                            chat_settings.clone(),
                        ),
                    );
                    if let (Some(chat), Some(root)) = (chats.get(&realm_name), &blob_root)
                        && chat.file_settings().on()
                    {
                        if !realm_name
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
                        {
                            return Err(format!(
                                "realm `{realm_name}` can't name a folder for its files"
                            ));
                        }
                        let files = open_blob_files(&root.join(&realm_name), blob_keys.as_ref())
                            .map_err(|e| format!("the files of realm `{realm_name}`: {e}"))?;
                        let store = blob::over(files.clone(), blob_keys.as_ref())
                            .map_err(|e| format!("the files of realm `{realm_name}`: {e}"))?;
                        chat.use_blobs(store);
                        blob_stores.push((realm_name.clone(), files));
                    }
                }
                if let (Some(lobby), Some(chat)) = (&s.lobby, chats.get(&realm_name)) {
                    chat.keep_lobby(lobby)
                        .map_err(|e| format!("the lobby room `{lobby}`: {e}"))?;
                }
                // Pictures in entries (G-155) and members' profile pictures:
                // `<blobs>/<realm>.pictures`, beside the realm's chat files (a
                // realm's name has no dot), one store and one sweep per realm.
                // A temporary site keeps profile pictures in memory.
                let avatar = realm_auth.profile_fields().avatar();
                let known = picture_sweeps
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .iter()
                    .find(|(r, _)| *r == realm_name)
                    .map(|(_, sweep)| sweep.clone());
                let sweep = match (&blob_root, known) {
                    (_, Some(sweep)) => Some(sweep),
                    (Some(root), None) if s.picture_max_bytes > 0 || avatar => {
                        if !realm_name
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
                        {
                            return Err(format!(
                                "realm `{realm_name}` can't name a folder for its pictures"
                            ));
                        }
                        let dir = format!("{realm_name}.pictures");
                        let files = open_blob_files(&root.join(&dir), blob_keys.as_ref())
                            .map_err(|e| format!("the pictures of realm `{realm_name}`: {e}"))?;
                        let store = blob::over(files.clone(), blob_keys.as_ref())
                            .map_err(|e| format!("the pictures of realm `{realm_name}`: {e}"))?;
                        blob_stores.push((dir, files));
                        Some(site_media::PictureSweep::new(store))
                    }
                    (None, None) if avatar => Some(site_media::PictureSweep::new(Arc::new(
                        blob::PlainBlobs::new(Arc::new(blob::MemoryObjects::default())),
                    ))),
                    _ => None,
                };
                if let Some(sweep) = &sweep {
                    let mut sweeps = picture_sweeps
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    if !sweeps.iter().any(|(r, _)| *r == realm_name) {
                        sweeps.push((realm_name.clone(), sweep.clone()));
                    }
                }
                if let (Some(sweep), true) = (&sweep, avatar) {
                    // The sweep never takes a file a profile picture names.
                    sweep.watch_shows(&realm_auth.use_picture_files(sweep.store()));
                    match realm_auth.move_pictures_to_files() {
                        Ok(0) => {}
                        Ok(n) => notices.push(format!(
                            "realm `{realm_name}`: {n} profile pictures moved from the database into the picture store"
                        )),
                        Err(e) => notices.push(format!(
                            "realm `{realm_name}`: profile pictures not moved into the picture store yet ({e}); they are served from the database meanwhile"
                        )),
                    }
                }
                let pictures = match (&sweep, &blob_root) {
                    (Some(sweep), Some(_)) if s.picture_max_bytes > 0 => {
                        picture_max = picture_max.max(s.picture_max_bytes);
                        Some(
                            site_media::Pictures::new(
                                sweep.store(),
                                s.picture_max_bytes,
                                s.picture_quota_bytes,
                            )
                            .sharing(sweep),
                        )
                    }
                    _ => None,
                };
                // Its originals (photos and videos byte for byte):
                // `<blobs>/<realm>.originals`, one store per realm, records in
                // the realm's database.
                let known = originals::find(&original_stores, &realm_name).is_some();
                if let (Some(root), false) = (&blob_root, known) {
                    if !realm_name
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
                    {
                        return Err(format!(
                            "realm `{realm_name}` can't name a folder for its originals"
                        ));
                    }
                    let dir = format!("{realm_name}.originals");
                    let files = open_blob_files(&root.join(&dir), blob_keys.as_ref())
                        .map_err(|e| format!("the originals of realm `{realm_name}`: {e}"))?;
                    let store = originals::Originals::new(
                        files.clone(),
                        blob_keys.clone(),
                        Arc::new(realm_auth.clone()),
                        &realm_name,
                    )
                    .map_err(|e| format!("the originals of realm `{realm_name}`: {e}"))?
                    .with_disk(originals::DiskGuard::new(&root.join(&dir)));
                    blob_stores.push((dir, files));
                    original_stores
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .push((realm_name.clone(), store));
                }
                let boot = if own { own_admin } else { boot.clone() };
                let app: Box<dyn gateway_io::WebService> = Box::new(site_nex::build(
                    realm.unwrap_or(a),
                    core.access().clone(),
                    manifest,
                    engine,
                    &s,
                    site_keys(config, secret_dir, boot)?,
                    chats.get(&realm_name).cloned(),
                    pictures,
                    hashing.clone(),
                    ready,
                )?);
                // Its WebSocket routes, when it declares any: the echo route,
                // and the messenger of its realm.
                #[allow(unused_mut)]
                let mut routes = ws::routes(&s);
                if let (Some(path), Some(chat)) = (&s.chat, chats.get(&realm_name)) {
                    routes.push(chat_route(
                        format!("{}{path}", s.base.trim_end_matches('/')),
                        chat.clone(),
                    ));
                }
                if routes.is_empty() {
                    app
                } else {
                    Box::new(ws::WsSite::new(app, routes, core.access().clone(), &s))
                }
            }
        };
        sites.push(site);
    }
    let site: Box<dyn gateway_io::WebService> = match profiles {
        None => sites.pop().ok_or_else(|| "no site was built".to_owned())?,
        Some(p) => Box::new(hosts::HostRouter::new(p, sites)),
    };
    let mut watchers = watchers.into_iter();
    let theme = watchers
        .next()
        .ok_or_else(|| "no theme was loaded".to_owned())?;
    // Backups need the database they back up; the audit files go with it.
    #[cfg(feature = "store-nex")]
    audit::AuditSettings::from_config(config)?;
    #[cfg(not(feature = "store-nex"))]
    if config.contains("audit_log") {
        return Err("[audit_log] needs nex-db: build wasp with the `store-nex` feature".to_owned());
    }
    // Every start says so while the master secret has no export newer
    // than itself.
    #[cfg(feature = "store-nex")]
    if shared.nex.is_some()
        && let Some(path) = master_secret_path(config, secret_dir)?
        && let Some(why) = secret::export_warning(&path)
    {
        notices.push(why);
    }
    #[cfg(feature = "store-nex")]
    originals::start_sweeps(&original_stores);
    // How full the disks are, in the status: the database's, the files',
    // the backups'.
    #[cfg(feature = "store-nex")]
    {
        if let Some(db) = &shared.nex {
            status::watch_disk("data", db.path());
        }
        if let Some(root) = &blob_root {
            status::watch_disk("files", root);
        }
        if let Some(b) = backup::BackupSettings::from_config(config)? {
            status::watch_disk("backup", &b.path);
        }
    }
    #[cfg(feature = "store-nex")]
    let backups = match (backup::BackupSettings::from_config(config)?, &shared.nex) {
        (None, None) => None,
        (Some(settings), Some(db)) => Some({
            format::know_paths(db.path(), Some(&settings.path));
            backup::Backups::new(settings, db.clone())
                .with_audit(secret_dir.map(|d| audit::folder(config, d)))
                .with_blobs(blob_stores)
                .with_originals(original_stores.clone())
        }),
        (None, Some(db)) => {
            format::know_paths(db.path(), None);
            None
        }
        (Some(_), None) => {
            return Err(
                "backup.path backs up the nex-db database: set content.store or auth.store to \"nex\""
                    .to_owned(),
            );
        }
    };
    #[cfg(not(feature = "store-nex"))]
    if config.contains("backup.path") {
        return Err("backup.path needs nex-db: build wasp with the `store-nex` feature".to_owned());
    }
    // Uploads are bigger than the gateway's usual body: the picture and the
    // messenger's files paths take what their forms do, nothing else does.
    #[allow(unused_mut)]
    let mut large_bodies = Vec::new();
    #[cfg(feature = "store-nex")]
    {
        if matches!(gates, Gates::Nex(_)) {
            large_bodies.push(("/account/picture", site_profile::PICTURE_BODY));
        }
        if let Some(max) = chats
            .values()
            .map(|c| c.file_settings())
            .filter(|f| f.on())
            .map(|f| f.max_bytes)
            .max()
        {
            large_bodies.push(("/chat/files", site_files::body_max(max)));
        }
        if picture_max > 0 {
            large_bodies.push(("/admin/save", site_media::save_body_max(picture_max)));
        }
    }
    Ok(Wiring {
        core,
        site,
        #[cfg(feature = "gatekeeper")]
        gatekeeper,
        #[cfg(feature = "store-nex")]
        nex: shared.nex,
        #[cfg(feature = "store-nex")]
        backups,
        #[cfg(all(unix, feature = "store-nex"))]
        admin_socket,
        theme,
        more_themes: watchers.collect(),
        auth_policy,
        guest_pages,
        renders: renders.unwrap_or_default(),
        stages,
        notices,
        revoker,
        large_bodies,
        api_budget: (api_budget.per_second > 0 && apis.iter().any(|a| a.enabled)).then_some(
            gateway_io::LaneRate {
                lane: wasp_core::Lane::BULK,
                per_second: api_budget.per_second,
                burst: api_budget.burst,
            },
        ),
    })
}

#[cfg(feature = "store-nex")]
/// The password hashing limit: `gateway.cpu_threads` (the gateway's
/// default when unset) and `auth.hash_memory` (bytes, 256 MiB by default).
fn hashing_from_config(config: &Config) -> Result<site_nex::Hashing, String> {
    let e = |e: wasp_core::suite::Error| e.to_string();
    let threads: Option<u16> = config.get("gateway.cpu_threads").map_err(e)?;
    let threads = threads.unwrap_or_else(|| gateway_io::Settings::default().cpu_threads);
    let memory: Option<u64> = config.get("auth.hash_memory").map_err(e)?;
    let memory = memory.unwrap_or(site_nex::HASH_MEMORY);
    let (low, high) = site_nex::hash_memory_range();
    if !(low..=high).contains(&memory) {
        let mib = 1024 * 1024;
        return Err(format!(
            "auth.hash_memory must be {low} to {high} bytes ({} MiB, one password check, to {} GiB)",
            low / mib,
            high / (1024 * mib)
        ));
    }
    Ok(site_nex::Hashing::new(threads, memory))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_glibc_build_without_capped_arenas_is_told_so() {
        use std::ffi::OsStr;
        assert!(arenas_warning(true, None).is_some());
        assert!(arenas_warning(true, Some(OsStr::new(""))).is_some());
        assert!(arenas_warning(true, Some(OsStr::new("2"))).is_none());
        assert!(arenas_warning(false, None).is_none());
    }

    fn conf(text: &str) -> Config {
        Config::from_text(text).expect("config")
    }

    #[test]
    fn unknown_keys_and_sections_are_refused() {
        let err = check_keys(&conf("[site]\nhots = [\"example.com\"]\n")).expect_err("typo");
        assert!(err.contains("site.hots"), "{err}");
        let err = check_keys(&conf("[gateway]\nacess_log = true\n")).expect_err("typo");
        assert!(err.contains("gateway.acess_log"), "{err}");
        let err = check_keys(&conf("[sitee]\nhosts = []\n")).expect_err("section");
        assert!(err.contains("sitee"), "{err}");
        assert!(
            check_keys(&conf(
                "[log]\nlevel = \"info\"\n[site]\nhosts = [\"example.com\"]\n[gateway]\naccess_log = true\n[door]\nban = []\n[nex]\npath = \"data/nex\"\n"
            ))
            .is_ok()
        );
        // The mail budgets are known keys on every system.
        assert!(
            check_keys(&conf(
                "[mail]\nfrom = \"a@example.com\"\nper_hour = 1000\nreset_per_hour = 60\nreset_most_per_hour = 240\nreset_known_per_hour = 20\n"
            ))
            .is_ok()
        );
        // Every table the policy reads is a known one.
        for table in crate::policy::TABLES {
            assert!(
                check_keys(&conf(&format!("[auth.{table}]\n"))).is_ok(),
                "auth.{table}"
            );
        }
    }

    #[test]
    fn the_example_configuration_passes_the_checks() {
        let example = conf(include_str!("../../../deploy/wasp.conf.example"));
        check_keys(&example).expect("known keys");
        check_hosts(&example, true).expect("hosts named");
        let gateway = gateway_io::Settings::from_config(&example).expect("gateway settings");
        assert_eq!((gateway.workers, gateway.passports), (2, 64));
    }

    #[test]
    fn behind_port_the_hosts_must_be_named() {
        let empty = conf("[site]\n");
        assert!(
            check_hosts(&empty, false).is_ok(),
            "no PORT: localhost only"
        );
        let err = check_hosts(&empty, true).expect_err("PORT with no hosts");
        assert!(err.contains("site.hosts"), "{err}");
        assert!(check_hosts(&conf("[site]\nhosts = [\"example.com\"]\n"), true).is_ok());
        assert!(check_hosts(&conf("[site]\ndevelopment = true\n"), true).is_ok());
    }
}
