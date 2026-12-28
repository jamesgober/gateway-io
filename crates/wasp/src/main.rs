//! The platform process: boot in phases, run, stop in order.
//!
//! ```text
//!  PHASE 0  foundation   config, log, error, kernel (signals hooked, urgent line)
//!  PHASE 1  core boot    the core's seams: authenticator, authorizer, customs, cache
//!  PHASE 2  core load    services register, profiles compile (invalid: refuse to start)
//!  PHASE 3  post-load    services built with their context; the theme compiled, its
//!                        watcher started; the web site built
//!  PHASE 4  open         the gateway binds and opens the door: last
//!
//!  stop: 1-2 gateway (door closes, drain)  3-6 core  7 kernel (last)
//! ```
//!
//! A stop is a signal (SIGTERM, SIGINT, Ctrl-C) or, behind an application
//! server (`PORT` set, on Unix), the server letting go: standard input
//! closing when it is a pipe or a socket (how Passenger stops a process, and
//! what the start shim's pipe does when the shim exits), or the parent
//! process going away.

use std::process::ExitCode;

use gateway_io::Gateway;
use wasp_core::CoreSubsystem;
use wasp_core::suite::System;
use wasp_core::suite::log;

fn main() -> ExitCode {
    // The parent that started this process, read before anything else: a
    // front end that dies while the boot runs must still be noticed.
    #[cfg(unix)]
    let parent = std::os::unix::process::parent_id();

    // Run by cPanel as the plugin's page (`wasp/index.live.cgi`): one
    // visit, then out.
    #[cfg(all(unix, feature = "store-nex"))]
    if wasp::cpanel::is_page() {
        return wasp::cpanel::page();
    }

    // `wasp whm list` (root, from the WHM page) and `wasp whm probe <home>`
    // (as the account it reads): before the not-as-root rule, which the
    // list alone is exempt from.
    #[cfg(all(unix, feature = "store-nex"))]
    if std::env::args().nth(1).as_deref() == Some("whm") {
        let args: Vec<String> = std::env::args().skip(2).collect();
        return wasp::whm::command(&args);
    }

    let mut args: Vec<String> = std::env::args().skip(1).collect();
    // `--allow-root`, anywhere: the one way to run the site as root.
    let allow_root = args.iter().any(|a| a == "--allow-root");
    args.retain(|a| a != "--allow-root");

    // `wasp --version`: the version and the commit it was built from.
    if matches!(args.first().map(String::as_str), Some("--version" | "-V")) {
        wasp::outln!("{}", wasp::version_line());
        return ExitCode::SUCCESS;
    }

    // The site and every command that opens its data run as the account
    // that owns it, never as root: a file root makes there is one the site
    // can't open again. install, upgrade, rollback and uninstall start as root and run
    // wasp as the account; check opens nothing.
    #[cfg(unix)]
    if !allow_root
        && !matches!(
            args.first().map(String::as_str),
            Some("install" | "upgrade" | "rollback" | "uninstall" | "check" | "app")
        )
        && wasp_core::suite::sys::process::is_elevated().unwrap_or(false)
    {
        let owner = owner_of_this_install();
        wasp::errln!(
            "wasp: not starting as root. Run it as {owner} (for example `runuser -u {owner} -- ./wasp ...`), or pass --allow-root if you mean it."
        );
        return ExitCode::from(REFUSED);
    }
    #[cfg(not(unix))]
    let _ = allow_root;

    // `wasp restore <backup folder> <data folder> [--secret <file>]` needs
    // no site: it runs before anything boots, and exits. The master secret
    // comes from the file `wasp secret export` wrote.
    #[cfg(feature = "store-nex")]
    if args.first().map(String::as_str) == Some("restore") {
        let mut rest: Vec<&str> = args[1..].iter().map(String::as_str).collect();
        // `--trust-unmarked-copy`: a backup neither nex-db nor wasp can
        // vouch for is taken as it is, on the operator's word.
        let trust = match rest.iter().position(|a| *a == "--trust-unmarked-copy") {
            Some(i) => {
                rest.remove(i);
                true
            }
            None => false,
        };
        // `--up-to <commit>`: a backup whose log ends short of its mark is
        // taken up to the commit it reaches, as the refusal names; never by
        // default, and never for a check.
        let up_to = match rest.iter().position(|a| *a == "--up-to") {
            None => None,
            Some(i) => match rest.get(i + 1).and_then(|n| n.parse::<u64>().ok()) {
                Some(n) if !rest.contains(&"--verify") => {
                    rest.drain(i..=i + 1);
                    Some(n)
                }
                Some(_) => {
                    wasp::errln!("--up-to is for a restore, not a check");
                    return ExitCode::from(64);
                }
                None => {
                    wasp::errln!("--up-to needs the commit the refusal named");
                    return ExitCode::from(64);
                }
            },
        };
        // `--verify`: restores into a temporary folder, opens and reads it,
        // and removes it; nothing is kept and no key is written.
        let check = match rest.as_slice() {
            ["--verify", from] => Some((*from, None)),
            ["--verify", from, "--secret", file] => {
                Some((*from, Some(std::path::Path::new(*file))))
            }
            _ => None,
        };
        if let Some((from, secret)) = check {
            return match wasp::backup::verify_with(std::path::Path::new(from), secret, trust) {
                Ok(done) => {
                    wasp::outln!("{done}");
                    ExitCode::SUCCESS
                }
                Err(reason) => {
                    wasp::errln!("backup check failed: {reason}");
                    ExitCode::FAILURE
                }
            };
        }
        // `--secret-in-place`: the secret is read where it is and no copy
        // is written; the new folder opens with `[auth] secret` naming it.
        if let [from, into, "--secret-in-place", file] = rest.as_slice() {
            let (from, into, file) = (
                std::path::Path::new(from),
                std::path::Path::new(into),
                std::path::Path::new(file),
            );
            let made = wasp::backup::restore_with(from, into, Some(file), true, up_to, trust);
            return match made {
                Ok(done) => restored(&done),
                Err(reason) => {
                    wasp::errln!("restore refused: {reason}");
                    ExitCode::from(REFUSED)
                }
            };
        }
        let (from, into, secret) = match rest.as_slice() {
            [from, into] => (*from, *into, None),
            [from, into, "--secret", file] => (*from, *into, Some(std::path::Path::new(*file))),
            _ => {
                wasp::errln!(
                    "usage: wasp restore <backup folder> <new data folder> [--secret <exported master secret>] [--up-to <commit>] [--trust-unmarked-copy]\n       wasp restore <backup folder> <new data folder> --secret-in-place <master secret> [--up-to <commit>] [--trust-unmarked-copy]\n       wasp restore --verify <backup folder> [--secret <master secret>] [--trust-unmarked-copy]"
                );
                return ExitCode::from(64);
            }
        };
        let (from, into) = (std::path::Path::new(from), std::path::Path::new(into));
        let made = wasp::backup::restore_with(from, into, secret, false, up_to, trust);
        return match made {
            Ok(done) => restored(&done),
            Err(reason) => {
                wasp::errln!("restore refused: {reason}");
                ExitCode::from(REFUSED)
            }
        };
    }

    // `wasp install`, `wasp upgrade <bundle>`, `wasp rollback`, `wasp
    // uninstall`: putting the site on a host, keeping it current, and taking
    // it off again (see `wasp::install`).
    #[cfg(all(unix, feature = "store-nex"))]
    {
        let done = |r: Result<String, String>| match r {
            Ok(said) => {
                wasp::outln!("{said}");
                ExitCode::SUCCESS
            }
            Err(why) => {
                wasp::errln!("{why}");
                ExitCode::from(REFUSED)
            }
        };
        match args.first().map(String::as_str) {
            Some("install") => return done(wasp::install::install(&args[1..])),
            Some("upgrade") => return done(wasp::install::upgrade(&args[1..])),
            Some("rollback") => return done(wasp::install::rollback(&args[1..])),
            Some("uninstall") => return done(wasp::install::uninstall(&args[1..])),
            #[cfg(feature = "apps")]
            Some("app") => return done(wasp::app::command(&args[1..])),
            _ => {}
        }
    }

    // `wasp check`: reads the configuration (`WASP_CONFIG`, or `wasp.conf`
    // here) as a start would, opens nothing, and says what it refuses.
    if args.first().map(String::as_str) == Some("check") {
        let path = std::env::var("WASP_CONFIG").unwrap_or_else(|_| "wasp.conf".to_owned());
        let checked = std::fs::read_to_string(&path)
            .map_err(|e| format!("{path}: {e}"))
            .and_then(|text| {
                wasp_core::suite::config::Config::from_text(&text)
                    .map_err(|e| format!("{path}: {e}"))
            })
            .and_then(|config| wasp::check_config(&config));
        // With mail, whether other servers will take it: a warning only.
        #[cfg(all(unix, feature = "store-nex"))]
        if let Ok(text) = std::fs::read_to_string(&path)
            && text.lines().any(|l| l.trim() == "[mail]")
            && let Some(why) = wasp::mail_health::reverse_dns()
        {
            wasp::errln!("warning: mail: {why}");
        }
        if let Some(why) = wasp::malloc_arenas_warning() {
            wasp::errln!("warning: memory: {why}");
        }
        #[cfg(feature = "store-nex")]
        if let Ok(text) = std::fs::read_to_string(&path)
            && let Ok(config) = wasp_core::suite::config::Config::from_text(&text)
        {
            for why in [
                wasp::secret_export_warning(&config),
                wasp::secret_place_warning(&config),
            ]
            .into_iter()
            .flatten()
            {
                wasp::errln!("warning: secret: {why}");
            }
            if let Some(why) = wasp::before_change_warning(&config) {
                wasp::errln!("warning: backup: {why}");
            }
        }
        return match checked {
            Ok(()) => {
                wasp::outln!("{path}: ok");
                ExitCode::SUCCESS
            }
            Err(why) => {
                wasp::errln!("{path}: {why}");
                ExitCode::from(REFUSED)
            }
        };
    }

    // A word this build has no command for never starts the site: an older
    // binary asked to `rollback` would otherwise boot where it was run.
    if let Some(first) = args.first() {
        let mut commands = vec!["check", "import"];
        if cfg!(feature = "store-nex") {
            commands.extend(["password", "account", "restore", "db", "secret", "backup"]);
        }
        if cfg!(all(unix, feature = "store-nex")) {
            commands.extend([
                "install",
                "upgrade",
                "rollback",
                "uninstall",
                "pictures",
                "originals",
            ]);
        }
        if cfg!(all(unix, feature = "apps")) {
            commands.push("app");
        }
        if !commands.contains(&first.as_str()) {
            wasp::errln!(
                "wasp: no command `{first}` in this build; it has: {}. With no command, wasp starts the site.",
                commands.join(", ")
            );
            return ExitCode::from(64);
        }
    }

    // PHASE 0: the foundation and the kernel. Nothing is open yet.
    // No single-instance lock: a restart behind an application server
    // overlaps the old process's drain, and the database has its own lock.
    let mut boot = match System::builder("wasp")
        .build_info(wasp_core::suite::build_info!())
        .single_instance(false)
        // The whole stop fits before the shim's SIGKILL (see `STOP_TIME`).
        .shutdown_deadline(wasp::STOP_TIME)
        .member_reserve(wasp::STOP_RESERVE)
        .boot()
    {
        Ok(boot) => boot,
        Err(error) => {
            say_how_to_fix_a_folder(&error);
            return error.report();
        }
    };

    // `wasp backup confirm-gone [<realm or store>...]`: files a backup held
    // because many went from the site at once are confirmed gone; they then
    // leave the backup a week after the next backup. Works with the site
    // running or stopped: it writes a note the next backup reads.
    #[cfg(feature = "store-nex")]
    if args.first().map(String::as_str) == Some("backup") {
        let rest: Vec<&str> = args[1..].iter().map(String::as_str).collect();
        let config = boot.foundation().config();
        let settings = match wasp::backup::BackupSettings::from_config(&config) {
            Ok(Some(settings)) => settings,
            Ok(None) => {
                wasp::errln!("backup.path is not set: there are no backups");
                return ExitCode::from(REFUSED);
            }
            Err(why) => {
                wasp::errln!("backup: {why}");
                return ExitCode::from(REFUSED);
            }
        };
        let done = match rest.as_slice() {
            ["held"] => wasp::backup::held_stores(&settings.path).map(|held| {
                if held.is_empty() {
                    "no files are held".to_owned()
                } else {
                    held.iter()
                        .map(|h| {
                            let can = if h.named == 0 {
                                "; nothing to confirm: it stays held until the site's files can be listed and their records read"
                            } else {
                                ""
                            };
                            format!("{}: {} files held ({}){can}", h.store, h.files, h.why)
                        })
                        .collect::<Vec<_>>()
                        .join("\n")
                }
            }),
            ["confirm-gone", "--all"] => wasp::backup::confirm_gone(&settings.path, &[]),
            ["confirm-gone", which @ ..] if !which.is_empty() => {
                wasp::backup::confirm_gone(&settings.path, which)
            }
            _ => {
                wasp::errln!(
                    "usage: wasp backup held, or wasp backup confirm-gone <realm or store>... | --all"
                );
                return ExitCode::from(64);
            }
        };
        return match done {
            Ok(said) => {
                wasp::outln!("{said}");
                ExitCode::SUCCESS
            }
            Err(why) => {
                wasp::errln!("backup: {why}");
                ExitCode::from(REFUSED)
            }
        };
    }

    // `wasp db upgrade [--stop]`: the database opened and closed by this
    // build, offline (see `wasp::upgrade_database`); `wasp upgrade` runs it
    // before the restart.
    #[cfg(feature = "store-nex")]
    if args.first().map(String::as_str) == Some("db") {
        let rest: Vec<&str> = args[1..].iter().map(String::as_str).collect();
        // `wasp db log-cut <scratch>`: what cutting a damaged commit log
        // would drop, on a copy of the log (see `wasp::preview_log_cut`);
        // nothing is cut. `... --cut-at <commit>`: the cut, only at the
        // point the preview names (see `wasp::cut_log`).
        let cut = match rest.as_slice() {
            ["log-cut", scratch] => Some((*scratch, None)),
            ["log-cut", scratch, "--cut-at", at] => match at.parse::<u64>() {
                Ok(at) => Some((*scratch, Some(at))),
                Err(_) => {
                    wasp::errln!("--cut-at takes the commit number the preview names, not {at:?}");
                    return ExitCode::from(64);
                }
            },
            _ => None,
        };
        if let Some((scratch, at)) = cut {
            let data = boot.foundation().paths().data().to_path_buf();
            let config = boot.foundation().config();
            let scratch = std::path::Path::new(scratch);
            let done = match at {
                None => wasp::preview_log_cut(&config, &data, scratch),
                Some(at) => wasp::cut_log(&config, &data, scratch, at),
            };
            return match done {
                Ok(said) => {
                    wasp::outln!("{said}");
                    ExitCode::SUCCESS
                }
                Err(why) => {
                    wasp::errln!(
                        "{}: {why}",
                        if at.is_some() {
                            "no log cut"
                        } else {
                            "no log cut previewed"
                        }
                    );
                    ExitCode::from(REFUSED)
                }
            };
        }
        let (devices, stop, reauthenticate) = match rest.as_slice() {
            ["upgrade", flags @ ..]
                if flags
                    .iter()
                    .all(|f| matches!(*f, "--stop" | "--reauthenticate")) =>
            {
                (
                    false,
                    flags.contains(&"--stop"),
                    flags.contains(&"--reauthenticate"),
                )
            }
            ["devices"] => (true, false, false),
            ["devices", "--stop"] => (true, true, false),
            _ => {
                wasp::errln!(
                    "usage: wasp db upgrade [--stop] [--reauthenticate], wasp db devices [--stop], or wasp db log-cut <new scratch folder> [--cut-at <commit>]"
                );
                return ExitCode::from(64);
            }
        };
        let data = boot.foundation().paths().data().to_path_buf();
        // `wasp db devices [--stop]`: the database made ready for devices
        // bound to accounts, a one-way step of its own.
        if devices {
            return match wasp::ready_devices(&boot.foundation().config(), &data, stop) {
                Ok(said) => {
                    wasp::outln!("{said}");
                    ExitCode::SUCCESS
                }
                Err(why) => {
                    wasp::errln!("not made ready for devices: {why}");
                    ExitCode::from(REFUSED)
                }
            };
        }
        return match wasp::upgrade_database(
            &boot.foundation().config(),
            &data,
            stop,
            reauthenticate,
        ) {
            Ok(said) => {
                wasp::outln!("{said}");
                ExitCode::SUCCESS
            }
            Err(why) => {
                wasp::errln!("database not upgraded: {why}");
                ExitCode::from(REFUSED)
            }
        };
    }

    // `wasp secret export <file>`: the master secret into a new owner-only
    // file, for keeping offline. `wasp secret rotate [--stop]`: a new
    // master secret, the database re-keyed to it. The key goes to the
    // export file only, never to the terminal or a log.
    #[cfg(feature = "store-nex")]
    if args.first().map(String::as_str) == Some("secret") {
        let data = boot.foundation().paths().data().to_path_buf();
        let config = boot.foundation().config();
        let words: Vec<&str> = args[1..].iter().map(String::as_str).collect();
        let (done, failed) = match words.as_slice() {
            ["export", to] => (
                wasp::export_secret(&config, &data, std::path::Path::new(to)),
                "not exported",
            ),
            ["rotate"] => (wasp::rotate_secret(&config, &data, false), "not rotated"),
            ["rotate", "--stop"] => (wasp::rotate_secret(&config, &data, true), "not rotated"),
            _ => {
                wasp::errln!(
                    "usage: wasp secret export <new file outside the data folder>\n       wasp secret rotate [--stop]"
                );
                return ExitCode::from(64);
            }
        };
        return match done {
            Ok(said) => {
                wasp::outln!("{said}");
                ExitCode::SUCCESS
            }
            Err(why) => {
                wasp::errln!("{failed}: {why}");
                ExitCode::from(REFUSED)
            }
        };
    }

    // `wasp import <folder>`: content into the store, then exit.
    if args.first().map(String::as_str) == Some("import") {
        let Some(from) = args.get(1) else {
            wasp::errln!("usage: wasp import <folder with posts/ and pages/>");
            return ExitCode::from(64);
        };
        let data = boot.foundation().paths().data().to_path_buf();
        return match wasp::import(
            &boot.foundation().config(),
            &data,
            std::path::Path::new(from),
        ) {
            Ok(report) => {
                for slug in &report.saved {
                    wasp::outln!("saved    {slug}");
                }
                for (file, why) in &report.refused {
                    wasp::outln!("refused  {file}: {why}");
                }
                wasp::outln!(
                    "{} saved, {} refused",
                    report.saved.len(),
                    report.refused.len()
                );
                if report.refused.is_empty() {
                    ExitCode::SUCCESS
                } else {
                    ExitCode::from(65)
                }
            }
            Err(reason) => {
                wasp::errln!("import refused: {reason}");
                ExitCode::from(78)
            }
        };
    }

    // `wasp password <account> [realm]`: a new password for an account,
    // read from WASP_NEW_PASSWORD or the first line of standard input, never
    // from the command line (other accounts can read that). A running site
    // takes it through its admin socket; a stopped one, in its database.
    #[cfg(feature = "store-nex")]
    if args.first().map(String::as_str) == Some("password") {
        let Some(account) = args.get(1) else {
            wasp::errln!("usage: wasp password <account email> [realm]");
            return ExitCode::from(64);
        };
        let password = match new_password() {
            Ok(p) => p,
            Err(why) => {
                wasp::errln!("password not set: {why}");
                return ExitCode::from(64);
            }
        };
        #[cfg(unix)]
        if let Some(done) = ask_running(
            &boot.foundation().config(),
            &wasp::admin_socket::password_request(
                account,
                args.get(2).map(String::as_str),
                &password,
            ),
            "password not set",
        ) {
            return done;
        }
        let data = boot.foundation().paths().data().to_path_buf();
        return match wasp::reset_password(
            &boot.foundation().config(),
            &data,
            account,
            args.get(2).map(String::as_str),
            &password,
        ) {
            Ok(()) => {
                keep_audit(
                    &boot.foundation().config(),
                    &data,
                    args.get(2).map(String::as_str),
                    "password_reset_by_operator",
                    account,
                    "",
                );
                wasp::outln!("password set for {account}: every session it had is signed out");
                ExitCode::SUCCESS
            }
            Err(why) => {
                wasp::errln!("password not set: {why}");
                ExitCode::from(REFUSED)
            }
        };
    }

    // `wasp pictures sweep [realm]`: on a running site, through its admin
    // socket, removes the pictures no entry shows that have gone unshown for
    // a day.
    #[cfg(all(unix, feature = "store-nex"))]
    if args.first().map(String::as_str) == Some("pictures") {
        if args.get(1).map(String::as_str) != Some("sweep") || args.len() > 3 {
            wasp::errln!("usage: wasp pictures sweep [realm]");
            return ExitCode::from(64);
        }
        let request = wasp::admin_socket::pictures_sweep_request(args.get(2).map(String::as_str));
        if let Some(done) = ask_running(&boot.foundation().config(), &request, "not swept") {
            return done;
        }
        wasp::errln!("not swept: no running site answered on its admin socket");
        return ExitCode::from(REFUSED);
    }

    // `wasp originals add <file> [realm]`, `list [realm]`, `delete <key>
    // [realm]`, `restore <key> [realm]`, `sweep [realm]` and `check
    // [--sample n] [--since ms] [realm]`: on a running site, through its
    // admin socket.
    #[cfg(all(unix, feature = "store-nex"))]
    if args.first().map(String::as_str) == Some("originals") {
        return originals_command(&boot.foundation().config(), &args[1..]);
    }

    // `wasp account device bind <email> <key hex> [realm]`, `wasp account
    // device list <email> [realm]` and `wasp account device remove <email>
    // <device id> [realm]`: on a running site, through its admin socket. A
    // device is bound only once the database was made ready for devices.
    #[cfg(all(unix, feature = "store-nex"))]
    if args.first().map(String::as_str) == Some("account")
        && args.get(1).map(String::as_str) == Some("device")
    {
        let usage = "usage: wasp account device bind <email> <key hex> [realm], wasp account device list <email> [realm], or wasp account device remove <email> <device id> [realm]";
        let (op, arg, realm) = match (args.get(2).map(String::as_str), args.get(3)) {
            (Some("bind"), Some(_)) if args.len() >= 5 => ("device_bind", args.get(4), args.get(5)),
            (Some("remove"), Some(_)) if args.len() >= 5 => {
                ("device_remove", args.get(4), args.get(5))
            }
            (Some("list"), Some(_)) => ("device_list", None, args.get(4)),
            _ => {
                wasp::errln!("{usage}");
                return ExitCode::from(64);
            }
        };
        let request = wasp::admin_socket::device_request(
            op,
            &args[3],
            arg.map(String::as_str),
            realm.map(String::as_str),
        );
        if let Some(done) = ask_running(&boot.foundation().config(), &request, "not done") {
            return done;
        }
        wasp::errln!("not done: no running site answered on its admin socket");
        return ExitCode::from(REFUSED);
    }

    // `wasp content list [site]`: every entry the running site's content
    // store keeps, read only, through its admin socket.
    #[cfg(all(unix, feature = "store-nex"))]
    if args.first().map(String::as_str) == Some("content")
        && args.get(1).map(String::as_str) == Some("list")
    {
        let request = wasp::admin_socket::content_list_request(args.get(2).map(String::as_str));
        if let Some(done) = ask_running(&boot.foundation().config(), &request, "no list") {
            return done;
        }
        wasp::errln!("no list: no running site answered on its admin socket");
        return ExitCode::from(REFUSED);
    }

    // `wasp account add <email> [name] [realm] [level]`, `wasp account
    // remove <email> [realm]`, `wasp account held [realm]`, `wasp account
    // approve <email> [realm]` and `wasp account cleanup [realm] [--clear]
    // [--many]`: on a running site, through its admin socket. The password
    // is read as `wasp password` reads it.
    #[cfg(all(unix, feature = "store-nex"))]
    if args.first().map(String::as_str) == Some("account")
        && matches!(
            args.get(1).map(String::as_str),
            Some("add" | "remove" | "list" | "held" | "approve" | "cleanup" | "repair")
        )
    {
        if args.get(1).map(String::as_str) == Some("cleanup") {
            let rest = &args[2..];
            let clear = rest.iter().any(|a| a == "--clear");
            let many = rest.iter().any(|a| a == "--many");
            let mut realms = rest.iter().filter(|a| *a != "--clear" && *a != "--many");
            let realm = realms.next();
            if realm.is_some_and(|r| r.starts_with('-')) || realms.next().is_some() {
                wasp::errln!("usage: wasp account cleanup [realm] [--clear] [--many]");
                return ExitCode::from(64);
            }
            let request =
                wasp::admin_socket::cleanup_request(realm.map(String::as_str), clear, many);
            if let Some(done) = ask_running(&boot.foundation().config(), &request, "not cleared") {
                return done;
            }
            wasp::errln!("not cleared: no running site answered on its admin socket");
            return ExitCode::from(REFUSED);
        }
        if args.get(1).map(String::as_str) == Some("held") {
            let request = wasp::admin_socket::held_request(args.get(2).map(String::as_str));
            if let Some(done) = ask_running(&boot.foundation().config(), &request, "no list") {
                return done;
            }
            wasp::errln!("no list: no running site answered on its admin socket");
            return ExitCode::from(REFUSED);
        }
        if args.get(1).map(String::as_str) == Some("list") {
            let matching = args.get(2).map_or("", String::as_str);
            let request =
                wasp::admin_socket::list_request(matching, args.get(3).map(String::as_str));
            if let Some(done) = ask_running(&boot.foundation().config(), &request, "no list") {
                return done;
            }
            wasp::errln!("no list: no running site answered on its admin socket");
            return ExitCode::from(REFUSED);
        }
        let adding = args.get(1).map(String::as_str) == Some("add");
        let approving = args.get(1).map(String::as_str) == Some("approve");
        let repairing = args.get(1).map(String::as_str) == Some("repair");
        let Some(account) = args.get(2) else {
            wasp::errln!(
                "usage: wasp account add <email> [name] [realm] [level], wasp account remove <email> [realm], wasp account approve <email> [realm], wasp account repair <email> [realm], wasp account held [realm], wasp account cleanup [realm] [--clear] [--many], or wasp account list <text> [realm]"
            );
            return ExitCode::from(64);
        };
        let (refused, request) = if repairing {
            (
                "account not repaired",
                wasp::admin_socket::repair_request(account, args.get(3).map(String::as_str)),
            )
        } else if approving {
            (
                "account not approved",
                wasp::admin_socket::approve_request(account, args.get(3).map(String::as_str)),
            )
        } else if adding {
            let password = match new_password() {
                Ok(p) => p,
                Err(why) => {
                    wasp::errln!("account not made: {why}");
                    return ExitCode::from(64);
                }
            };
            let name = args.get(3).map_or("", String::as_str);
            let realm = args.get(4).map(String::as_str);
            let level = args.get(5).map(String::as_str);
            (
                "account not made",
                wasp::admin_socket::add_request(account, name, level, realm, &password),
            )
        } else {
            let realm = args.get(3).map(String::as_str);
            (
                "account not removed",
                wasp::admin_socket::remove_request(account, realm),
            )
        };
        if let Some(done) = ask_running(&boot.foundation().config(), &request, refused) {
            return done;
        }
        wasp::errln!(
            "{refused}: no running site answered on its admin socket; start the site, or use the admin page"
        );
        return ExitCode::from(REFUSED);
    }

    // `wasp account email <account> <new> [realm]`: the email an account
    // signs in with. Through the admin socket when the site runs.
    #[cfg(feature = "store-nex")]
    if args.first().map(String::as_str) == Some("account") {
        let (Some("email"), Some(account), Some(new)) =
            (args.get(1).map(String::as_str), args.get(2), args.get(3))
        else {
            wasp::errln!(
                "usage: wasp account email <account email> <new email> [realm], wasp account add <email> [name] [realm] [level], wasp account remove <email> [realm], or wasp account list <text> [realm]"
            );
            return ExitCode::from(64);
        };
        let realm = args.get(4).map(String::as_str);
        #[cfg(unix)]
        if let Some(done) = ask_running(
            &boot.foundation().config(),
            &wasp::admin_socket::email_request(account, new, realm),
            "email not changed",
        ) {
            return done;
        }
        let data = boot.foundation().paths().data().to_path_buf();
        return match wasp::change_email(&boot.foundation().config(), &data, account, new, realm) {
            Ok(done) => {
                keep_audit(
                    &boot.foundation().config(),
                    &data,
                    realm,
                    "email_changed",
                    new,
                    account,
                );
                wasp::outln!("{done}");
                ExitCode::SUCCESS
            }
            Err(why) => {
                wasp::errln!("email not changed: {why}");
                ExitCode::from(REFUSED)
            }
        };
    }

    // PHASES 1 to 3: the core, its services and profiles, the site.
    wasp::events::connect(boot.foundation());
    let data = boot.foundation().paths().data().to_path_buf();
    #[cfg_attr(not(feature = "store-nex"), allow(unused_mut))]
    let mut wiring = match wasp::wire_in(&boot.foundation().config(), &data) {
        Ok(wiring) => {
            refusal_record(None, "");
            wiring
        }
        Err(reason) => {
            #[cfg(feature = "store-nex")]
            let kind = wasp::nex::refusal().unwrap_or("refused-to-load");
            #[cfg(not(feature = "store-nex"))]
            let kind = "refused-to-load";
            log::error!(
                boot.foundation().log(),
                "refused to load",
                reason = reason.as_str(),
                refusal = kind,
                exit_code = u64::from(REFUSED)
            );
            refusal_record(Some(kind), &reason);
            return ExitCode::from(REFUSED);
        }
    };
    for notice in &wiring.notices {
        log::warn!(
            boot.foundation().log(),
            "boot notice",
            notice = notice.as_str()
        );
    }
    // Why this run started (for /admin/status), from what the last one
    // left beside the database (where the audit file is).
    #[cfg(feature = "store-nex")]
    let kept = wasp::audit::folder(&boot.foundation().config(), &data);
    #[cfg(not(feature = "store-nex"))]
    let kept = data.clone();
    wasp::status::began(&kept);
    // Started first, so it stops last: the database closes as the stop's
    // last subsystem step, once everything else let go of it.
    #[cfg(feature = "store-nex")]
    let closer = wasp::close::CloseAtStop::new(wiring.nex.take());
    #[cfg(feature = "store-nex")]
    let close_state = closer.state();
    #[cfg(feature = "store-nex")]
    if let Err(error) = boot.start(closer) {
        return failed(boot.foundation(), &error);
    }
    if let Err(error) = boot.start(CoreSubsystem::new(wiring.core.clone())) {
        return failed(boot.foundation(), &error);
    }
    if let Err(error) = boot.start(wiring.theme) {
        return failed(boot.foundation(), &error);
    }
    for theme in wiring.more_themes {
        if let Err(error) = boot.start(theme) {
            return failed(boot.foundation(), &error);
        }
    }
    if let Some(policy) = wiring.auth_policy
        && let Err(error) = boot.start(policy)
    {
        return failed(boot.foundation(), &error);
    }

    watch_providers(boot.foundation(), &wiring.core);

    // Backups start before the door, so they stop after it: the last one
    // is made when nothing more is written.
    #[cfg(feature = "store-nex")]
    if let Some(backups) = wiring.backups
        && let Err(error) = boot.start(backups)
    {
        return failed(boot.foundation(), &error);
    }

    // The admin socket: account changes while the site runs.
    #[cfg(all(unix, feature = "store-nex"))]
    if let Some(admin) = wiring.admin_socket
        && let Err(error) = boot.start(admin)
    {
        return failed(boot.foundation(), &error);
    }

    // With mail: a server without a reverse name that points back to it
    // has its mail turned away by the large services. Said once, in the
    // background (a name server may be slow).
    #[cfg(all(unix, feature = "store-nex"))]
    if boot
        .foundation()
        .config()
        .get::<String>("mail.from")
        .ok()
        .flatten()
        .is_some()
    {
        std::thread::spawn(|| {
            if let Some(why) = wasp::mail_health::reverse_dns() {
                wasp::events::warn(format!("mail: {why}"));
            }
        });
    }

    if let Some(why) = wasp::malloc_arenas_warning() {
        #[cfg(feature = "store-nex")]
        wasp::events::warn(format!("memory: {why}"));
        #[cfg(not(feature = "store-nex"))]
        log::warn!(boot.foundation().log(), "memory", reason = why.as_str());
    }

    // PHASE 4: the door opens last.
    let gateway = Gateway::new(wiring.core)
        .web("web", wiring.site)
        .stages(wiring.stages)
        .lane_rates(wiring.api_budget.into_iter().collect())
        .revoker(wiring.revoker);
    let gateway = wiring
        .large_bodies
        .iter()
        .fold(gateway, |g, (path, max)| g.large_body(path, *max));
    wasp::status::watch(gateway.server_time());
    if let Err(error) = boot.start(gateway) {
        return failed(boot.foundation(), &error);
    }

    #[cfg(unix)]
    if gateway_io::settings::behind_front_end() {
        stop_with_front_end(boot.foundation(), parent);
    }

    let system = match boot.ready() {
        Ok(system) => system,
        Err(error) => return error.report(),
    };
    // Parked until a stop signal; then the shutdown order runs in reverse of
    // the start order: gateway, core, members, kernel.
    let code = system.run();
    // The stop is clean only once the database has closed: a process killed
    // while closing it says so at the next start. It is noted where the
    // close happens, in the stop or here.
    #[cfg(feature = "store-nex")]
    close_state.after_run();
    #[cfg(not(feature = "store-nex"))]
    wasp::status::stopped();
    code
}

/// An audit line for a change made on a stopped site, by this command.
/// A line that can't be kept is said, not fatal: the change is made.
#[cfg(feature = "store-nex")]
fn keep_audit(
    config: &wasp_core::suite::config::Config,
    data: &std::path::Path,
    realm: Option<&str>,
    action: &str,
    account: &str,
    detail: &str,
) {
    let file = wasp::audit::folder(config, data).join(wasp::events::AUDIT_FILE);
    let realm = realm.unwrap_or(wasp::nex::DEFAULT_REALM);
    if let Err(why) =
        wasp::events::append_audit(&file, realm, "command line", action, account, detail)
    {
        wasp::errln!("wasp: the audit line was not kept: {why}");
    }
}

/// The account that owns the folder this binary is in, by name when
/// `/etc/passwd` has it: who the site should run as.
#[cfg(unix)]
fn owner_of_this_install() -> String {
    use std::os::unix::fs::MetadataExt;
    let Some(uid) = std::env::current_exe()
        .ok()
        .and_then(|exe| std::fs::metadata(exe.parent()?).ok())
        .map(|m| m.uid())
    else {
        return "the account that owns the site's folder".to_owned();
    };
    if uid == 0 {
        // A systemd install: root owns the binary; the service runs as the
        // unit's `User=`, wasp unless it was changed.
        return "wasp".to_owned();
    }
    std::fs::read_to_string("/etc/passwd")
        .ok()
        .and_then(|text| {
            text.lines().find_map(|l| {
                let f: Vec<&str> = l.split(':').collect();
                (f.len() > 2 && f[2] == uid.to_string()).then(|| f[0].to_owned())
            })
        })
        .unwrap_or_else(|| format!("the account with uid {uid}"))
}

/// The exit code when the configuration names something that cannot be
/// loaded (`EX_CONFIG`).
const REFUSED: u8 = 78;

/// `wasp restore`'s exit code when the database is restored but originals
/// it names have no file in the backup (whether or not its marks name
/// them), or couldn't be checked.
#[cfg(feature = "store-nex")]
const RESTORED_SHORT: u8 = 65;

/// What `wasp restore` says and exits with, for a restore that ran.
#[cfg(feature = "store-nex")]
fn restored(done: &wasp::backup::Restored) -> ExitCode {
    wasp::outln!("{}", done.said);
    if !done.kept.is_empty() {
        wasp::outln!("kept as it was: {}", done.kept.join(", "));
    }
    if done.whole() {
        return ExitCode::SUCCESS;
    }
    if let Some(why) = &done.not_opened {
        wasp::errln!(
            "the restored database did not open here, so nothing in it was checked: {why}"
        );
    }
    for m in &done.missing {
        wasp::errln!("missing: {m}");
    }
    for m in &done.named_missing {
        wasp::errln!("missing, as the backup's marks say: {m}");
    }
    for why in &done.unchecked {
        wasp::errln!("not checked: {why}");
    }
    if let Some(short) = &done.short {
        wasp::errln!("not in it: {short}");
    }
    let what = if done.not_opened.is_some() {
        "the database did not open here, so nothing in it was checked; run `wasp restore --verify` on the backup before the site starts on it"
    } else if done.short.is_some()
        && done.missing.is_empty()
        && done.named_missing.is_empty()
        && done.unchecked.is_empty()
    {
        "it stops short of the backup's last commits, as asked"
    } else if done.missing.is_empty() && done.named_missing.is_empty() {
        "the originals were not all checked"
    } else {
        "bring the files named above back from another copy"
    };
    wasp::errln!("the restore is in place but incomplete: {what}");
    ExitCode::from(RESTORED_SHORT)
}

/// The record a refused start leaves for its front end, at the path in
/// `WASP_REFUSED_FILE` (the Passenger start shim sets it): the kind of
/// refusal on the first line (`database-log-damaged`, `database-sync-failed`,
/// `database-store-damaged`, `database-not-authenticated`, or
/// `refused-to-load`), the reason on the second.
/// The shim then answers 503 with the kind in `x-wasp-refused` instead of
/// starting wasp again and again. A start that loads removes it.
fn refusal_record(kind: Option<&str>, reason: &str) {
    let Some(path) = std::env::var_os("WASP_REFUSED_FILE") else {
        return;
    };
    let path = std::path::PathBuf::from(path);
    match kind {
        None => {
            let _ = std::fs::remove_file(&path);
        }
        Some(kind) => {
            let reason: String = reason
                .chars()
                .map(|c| if c.is_control() { ' ' } else { c })
                .take(1000)
                .collect();
            let mut options = std::fs::OpenOptions::new();
            options.write(true).create(true).truncate(true);
            #[cfg(unix)]
            std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
            if let Ok(mut f) = options.open(&path) {
                use std::io::Write;
                let _ = writeln!(f, "{kind}\n{reason}");
            }
        }
    }
}

/// `wasp originals ...` (see [`main`]).
#[cfg(all(unix, feature = "store-nex"))]
fn originals_command(config: &wasp_core::suite::config::Config, args: &[String]) -> ExitCode {
    let usage = "usage: wasp originals add <file> [realm], list [realm], delete <key> [realm], restore <key> [realm], sweep [realm], or check [--sample n] [--since ms] [realm]";
    let what = args.first().map_or("", String::as_str);
    let mut fields: Vec<(&str, String)> = Vec::new();
    let mut rest: Vec<&String> = args.iter().skip(1).collect();
    match what {
        "add" => {
            let Some(file) = rest.first() else {
                wasp::errln!("{usage}");
                return ExitCode::from(64);
            };
            // The site reads it from where it runs: give it the whole path.
            let path = match std::fs::canonicalize(file.as_str()) {
                Ok(p) => p.display().to_string(),
                Err(e) => {
                    wasp::errln!("not kept: {file}: {e}");
                    return ExitCode::from(REFUSED);
                }
            };
            fields.push(("path", path));
            rest.remove(0);
        }
        "delete" | "restore" => {
            let Some(key) = rest.first() else {
                wasp::errln!("{usage}");
                return ExitCode::from(64);
            };
            fields.push(("key", (*key).clone()));
            rest.remove(0);
        }
        "check" => {
            while let Some(flag) = rest.first().map(|s| s.as_str()) {
                let name = match flag {
                    "--sample" => "sample",
                    "--since" => "since_ms",
                    _ => break,
                };
                let Some(value) = rest.get(1).filter(|v| v.parse::<u64>().is_ok()) else {
                    wasp::errln!("{usage}");
                    return ExitCode::from(64);
                };
                fields.push((name, (*value).clone()));
                rest.drain(..2);
            }
        }
        "list" | "sweep" => {}
        _ => {
            wasp::errln!("{usage}");
            return ExitCode::from(64);
        }
    }
    if rest.len() > 1 {
        wasp::errln!("{usage}");
        return ExitCode::from(64);
    }
    let borrowed: Vec<(&str, &str)> = fields.iter().map(|(k, v)| (*k, v.as_str())).collect();
    let request =
        wasp::admin_socket::originals_request(what, &borrowed, rest.first().map(|r| r.as_str()));
    let Some(path) = wasp::admin_socket::path(config).ok().flatten() else {
        wasp::errln!("not done: this site has no admin socket");
        return ExitCode::from(REFUSED);
    };
    // Keeping a large file, or checking many, takes a while.
    match wasp::admin_socket::ask_within(&path, &request, std::time::Duration::from_secs(30 * 60)) {
        Some((true, message)) => {
            wasp::outln!("{message}");
            ExitCode::SUCCESS
        }
        Some((false, message)) => {
            wasp::errln!("not done: {message}");
            ExitCode::from(REFUSED)
        }
        None => {
            wasp::errln!("not done: no running site answered on its admin socket");
            ExitCode::from(REFUSED)
        }
    }
}

/// Sends `request` to the running site's admin socket and says what it
/// answered: `None` when no site answers there (it is stopped), so the
/// command works on the database itself.
#[cfg(all(unix, feature = "store-nex"))]
fn ask_running(
    config: &wasp_core::suite::config::Config,
    request: &str,
    refused: &str,
) -> Option<ExitCode> {
    let path = wasp::admin_socket::path(config).ok()??;
    let (ok, message) = wasp::admin_socket::ask(&path, request)?;
    if ok {
        wasp::outln!("{message}");
        Some(ExitCode::SUCCESS)
    } else {
        wasp::errln!("{refused}: {message}");
        Some(ExitCode::from(REFUSED))
    }
}

/// A subsystem that did not start, in the log as well as on standard error.
fn failed(foundation: &wasp_core::suite::Foundation, error: &wasp_core::suite::Error) -> ExitCode {
    let message = error.to_string();
    log::error!(
        foundation.log(),
        "did not start",
        error = message.as_str(),
        action = error.action()
    );
    error.report()
}

/// When the boot refused a folder others can reach, says which and the
/// command that fixes it, ahead of the suite's report: an install made by
/// an older build may have its folders at mode 0755.
/// The new password for `wasp password`: `WASP_NEW_PASSWORD`, or else the
/// first line of standard input (asked for when it is a terminal).
#[cfg(feature = "store-nex")]
fn new_password() -> Result<String, String> {
    use std::io::{BufRead, IsTerminal, Write};
    if let Ok(p) = std::env::var("WASP_NEW_PASSWORD") {
        return Ok(p);
    }
    let stdin = std::io::stdin();
    if !stdin.is_terminal() {
        let mut line = String::new();
        stdin
            .lock()
            .read_line(&mut line)
            .map_err(|e| format!("reading it: {e}"))?;
        let p = line.trim_end_matches(['\r', '\n']);
        if p.is_empty() {
            return Err("no password given: set WASP_NEW_PASSWORD or type it".to_owned());
        }
        return Ok(p.to_owned());
    }
    let first = wasp::install::read_hidden("New password: ")?;
    if first.is_empty() {
        return Err("no password given".to_owned());
    }
    if wasp::install::read_hidden("The same again: ")? != first {
        return Err("the two did not match".to_owned());
    }
    let _ = std::io::stderr().flush();
    Ok(first)
}

fn say_how_to_fix_a_folder(error: &wasp_core::suite::Error) {
    use wasp_core::suite::path::Error as PathError;

    if error.kind() != wasp_core::suite::ErrorKind::DirectoryInsecure {
        return;
    }
    let mut cause: Option<&(dyn std::error::Error + 'static)> = std::error::Error::source(error);
    while let Some(e) = cause {
        if let Some(PathError::Refused { path, .. }) = e.downcast_ref::<PathError>() {
            let shown = path.display();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if let Ok(meta) = std::fs::metadata(path) {
                    let mode = meta.permissions().mode() & 0o777;
                    wasp::errln!(
                        "wasp: {shown} can be reached by other users (mode {mode:o}); run: chmod 700 {shown}"
                    );
                    return;
                }
            }
            wasp::errln!(
                "wasp: {shown} can be reached by other users; make it private to this account"
            );
            return;
        }
        cause = e.source();
    }
}

/// Logs a warning when a provider (the content store, the database) stops
/// serving, and a line when it serves again: what `/ready` answering 503
/// means. A database that went read-only (a full disk) serves again only
/// after a restart.
fn watch_providers(
    foundation: &wasp_core::suite::Foundation,
    core: &std::sync::Arc<wasp_core::Core>,
) {
    // Weak: the core (and the database it holds) closes at the stop, and
    // this thread ends with it.
    let core = std::sync::Arc::downgrade(core);
    let f = foundation.clone();
    let _ = std::thread::Builder::new()
        .name("wasp-providers".into())
        .spawn(move || {
            let mut down: Vec<String> = Vec::new();
            loop {
                std::thread::sleep(std::time::Duration::from_secs(5));
                let Some(core) = core.upgrade() else {
                    return;
                };
                for p in core.providers() {
                    let name = p.name().to_owned();
                    let was_down = down.contains(&name);
                    match (p.healthy(), was_down) {
                        (false, false) => {
                            log::warn!(f.log(), "store not serving", provider = name.as_str());
                            down.push(name);
                        }
                        (true, true) => {
                            log::info!(f.log(), "store serving again", provider = name.as_str());
                            down.retain(|n| *n != name);
                        }
                        _ => {}
                    }
                }
            }
        });
}

/// Behind an application server: asks for the same clean stop a SIGTERM
/// would when standard input closes (only when it is a pipe or a socket: a
/// terminal or `/dev/null` is not a front end) or when the parent process
/// is gone (the process was handed to another parent). `parent` is the one
/// read when the process started, so a parent that died during the boot
/// stops it too.
#[cfg(unix)]
fn stop_with_front_end(foundation: &wasp_core::suite::Foundation, parent: u32) {
    use std::io::Read;
    use std::os::fd::AsFd;
    use std::os::unix::fs::FileTypeExt;

    // Asked of the open handle itself (fstat on a copy of descriptor 0),
    // not by looking up `/dev/stdin`, so the answer can't depend on the
    // path resolving.
    let stdin_kind = match std::io::stdin()
        .as_fd()
        .try_clone_to_owned()
        .and_then(|fd| std::fs::File::from(fd).metadata())
    {
        Ok(m) => {
            let t = m.file_type();
            if t.is_fifo() {
                "a pipe"
            } else if t.is_socket() {
                "a socket"
            } else if t.is_char_device() {
                "a terminal or device"
            } else if t.is_file() {
                "a file"
            } else {
                "something else"
            }
        }
        Err(_) => "not open",
    };
    let piped = matches!(stdin_kind, "a pipe" | "a socket");
    log::info!(
        foundation.log(),
        "front end",
        stdin = stdin_kind,
        stdin_watched = piped,
        parent_watched = parent > 1
    );
    if piped {
        let f = foundation.clone();
        let spawned = std::thread::Builder::new()
            .name("wasp-stdin".into())
            .spawn(move || {
                let mut sink = [0u8; 256];
                let mut stdin = std::io::stdin().lock();
                loop {
                    match stdin.read(&mut sink) {
                        Ok(0) => break,
                        Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                        Err(_) => break,
                        Ok(_) => {}
                    }
                }
                f.kernel()
                    .request_supervisor_stop("standard input closed (the front end let go)");
            });
        if let Err(e) = spawned {
            log::warn!(
                foundation.log(),
                "standard input not watched",
                reason = e.to_string().as_str()
            );
        }
    }
    if parent > 1 {
        let f = foundation.clone();
        let spawned = std::thread::Builder::new()
            .name("wasp-parent".into())
            .spawn(move || {
                while std::os::unix::process::parent_id() == parent {
                    std::thread::sleep(std::time::Duration::from_millis(500));
                }
                f.kernel()
                    .request_supervisor_stop("the parent process is gone");
            });
        if let Err(e) = spawned {
            log::warn!(
                foundation.log(),
                "parent process not watched",
                reason = e.to_string().as_str()
            );
        }
    }
}
