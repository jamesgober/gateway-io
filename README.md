# gateway-io

The front door of WASP, my platform for web applications and services, with the part of its core that requests are handed to and the binary that boots both. It is a working skeleton: it answers real requests, signs people in and out, renders themed pages, and keeps content across restarts.

**Source-available, not open source.** The code is public so it can be read. It is not licensed for use, copying, or distribution; see [LICENSE](LICENSE).

| Crate | What it holds |
|---|---|
| `crates/wasp-core` | the passport and its stage types, the passport pool, customs, the gates seam (authentication, authorization), the service seam, the core, the hello stub |
| `crates/gateway-io` | serve-net wiring: the bouncer door and egress, admission on the passport pool, the request and response pipelines, the urgent line as the transport's control line, server-time metrics; the gatekeeper adapter (feature `gatekeeper`) |
| `crates/wasp` | the process: boot phases 0 to 4, shutdown in reverse; the first web site (web-net, Luminess themes, a content store), behind the gatekeeper |
| `crates/wasp-search` | an in-memory index for finding entries by declared fields: filters, ranges, sorts and pages that hold their place while entries change; copied cheaply for each publish, std only; the site's listing searches run on it |

## The path of a request

```text
 net-io accept ─▶ bouncer door (address only, before any byte) ─▶ http-net parse (serve-net)
 head complete ─▶ admission: reserve a passport, or 503 with nothing taken
 Passport<Arrived> ─▶ customs head ─▶ Passport<Inspected> ─▶ checkpoint
 core: authenticate (gatekeeper) ─▶ Passport<Identified> ─▶ guest cache ─▶ the profile's service
 passport service: route ─▶ authorize ─▶ Passport<Cleared> ─▶ reply ─▶ Exit
 web service (web-net): Handoff ─▶ site, url, route, 405 ─▶ authorize (gatekeeper) ─▶ handler ─▶ serve-net's reply
 customs export ─▶ last checkpoint ─▶ encode ─▶ passport wiped and returned ─▶ net-io write (bouncer egress)
```

For passport services, skipping a gate does not compile: only the core can produce `Identified`, only the core's `Access` (a service cannot make its own) can produce `Cleared`, and only `Cleared` can write a reply (see the `compile_fail` tests in `crates/wasp-core/src/passport.rs`). Web services answer on serve-net's own types after the core identified the request: there the per-route guarantee is web-net's (a handler's context exists only after its gate authorized the route), not the passport's.

## Build

Rust 1.89 or newer. On Windows, set `AWS_LC_SYS_PREBUILT_NASM=1` so the crypto dependency builds without a NASM install.

```bash
cargo build --release -p wasp
```

Two-step sign-in (TOTP) for nex-db accounts is the `mfa` feature. It is pure Rust, so the static musl build has it too:

```bash
cargo build --release -p wasp --no-default-features --features store-nex,mfa
```

HTTPS served by wasp itself is the `tls` feature, in the default build. The static musl build leaves it out: on cPanel, Apache serves HTTPS in front of wasp.

Notifications in a closed chat tab are the `push` feature: wasp makes HTTPS requests of its own to the browsers' push services (the `outbound` feature, which `push` brings) and signs them with a P-256 key derived from the master secret, so the key lives in `gate.key` (see [The master secret](#the-master-secret)). Turn them off with `chat.push = false`. Outbound HTTPS uses `ring`, which has C in it, so a static musl build with it needs musl's C compiler (`musl-tools`, and `CC_x86_64_unknown_linux_musl=musl-gcc`); the binary stays fully static. See `deploy/README.md`.

A build for glibc (the usual Linux target) should run with `MALLOC_ARENA_MAX=2`. Without it glibc keeps a memory pool for each thread that allocated and gives little back, so a busy site's memory grows over the day. The systemd service file and the cPanel `app.js` set it, and wasp warns at start and in `wasp check` when it is missing. The musl build doesn't need it.

## Run

```bash
cargo run -p wasp
```

It reads `wasp.conf` from the working directory (or the file named by `WASP_CONFIG`) and listens on `127.0.0.1:8080` by default. Run as root or administrator, it reads only the file `WASP_CONFIG` names: a working directory is easy for someone else to plant a file in. With no file found it starts on the defaults and says so in a warning. Ctrl+C (or SIGTERM) closes the door first, drains, then stops the core and the kernel. Last, it closes the database, which writes a checkpoint so the next start has nothing to replay, and says `wasp: the database closed cleanly` on standard error. A process killed outright (SIGKILL, a crash) skips that step; the next start replays the database's log.

To sign in, name a boot account and give its password in the environment (never in the configuration):

```toml
[auth]
admin = "admin@example.com"
```

```bash
WASP_ADMIN_PASSWORD='a long password' cargo run -p wasp
```

Accounts and sessions are in memory: a restart signs everyone out, and the boot account is made again on every start, so `WASP_ADMIN_PASSWORD` is needed each time. The gates' master secret is `<data folder>/gate.key`, made on the first run.

With nex-db (below) accounts are kept: `WASP_ADMIN_PASSWORD` is needed only for the start that makes the boot account. Once it exists, a start without the variable boots as usual; a start that names an account not made yet refuses with that reason.

A lost password, with nex-db: set a new one from the command line, in the folder wasp runs from. The site can keep running.

```bash
./wasp password you@example.com
```

It asks for the new password twice without showing it (or reads `WASP_NEW_PASSWORD`, or the first line of its input), checks it against the sign-in settings, signs out every session the account had, forgets its remembered devices, revokes its API keys, and lifts a lockout. A realm's account takes the realm after it: `./wasp password you@example.com blog`.

On a new install, before the first start, the same command makes the boot account (`auth.admin`, or a host profile's `admin` with its realm after it), so its password never has to sit in the environment.

To change the email an account signs in with:

```bash
./wasp account email old@example.com new@example.com [realm]
```

The account keeps its password, roles and sessions. Another account's email is refused, even when two changes to it come at the same moment: nex-db checks it inside the commit that makes the change.

The boot account (`auth.admin`, or a host profile's `admin`) is known by a mark the first start leaves on it, not by its email. Change its email either way:

- Change the setting and restart: the same account takes the new email, with its password and roles.
- Or change it on the account's own security page (`/account/security`, with `[mail]`): it takes the password, mails a link to the new address and tells the old one. An administrator may only move to a real address (see `/forgot` below). Then change the setting to match.
- Or run `wasp account email` while the site runs, then change the setting to match. Until you do, each start says so in the log. The account keeps its roles, and nothing is made under the old email: someone who later signs up with it gets a member account, never the boot account's roles.

On Unix, a running site takes both commands through its admin socket (`admin.socket`, default `run/admin.sock`), in a folder only the site's own account may open. The site refuses to open the socket when the folder is open to other accounts. Without a running site, both commands open the database themselves.

A running site can also make and remove accounts from the command line, which is handy for test accounts that should not go through the public sign-up page:

```bash
./wasp account add check-1@example.com "Check One" [realm] [level]
./wasp account remove check-1@example.com [realm]
./wasp account list check- [realm]
./wasp account cleanup [realm] [--clear] [--many]
./wasp account repair check-1@example.com [realm]
```

`add` reads the password as `wasp password` does and makes a member account, or an `editor` or `admin` one when the level says so. `remove` does what the admin page's **Remove** does, in one step: the account goes with its sessions and where they signed in from, its API keys, its devices, its profile picture and its directory entry, and what it wrote stays. The records of where its sessions signed in go 1,000 at a time after the rest; if any are left over, `remove` and the admin page say how many, and so does the `account_removed` audit line, and `cleanup --clear` clears them. In chat it is no longer a member of any group (a group it owned passes on as when an owner leaves), nothing is mailed or pushed to it, and its messages show as from a "Deleted user"; one of them that was deleted and has no replies is not shown at all. The boot account is never removed this way. `list` shows the emails that hold its text (every account with `""`). `cleanup` counts the session, key, picture and directory records of accounts that no longer exist, such as those removed by an older wasp, and changes nothing. With `--clear` it clears them too, up to 10,000 a run, says when to run it again, and writes an `accounts_cleaned` audit line (counts only). A realm opened with the wrong auth store, or an empty one, would show every account as missing, so `--clear` clears nothing when no directory entry has an account (a real realm always has its boot account), nor when that would clear more than 20 directory entries that are also more than a tenth of the realm's; check the counts, then add `--many` if they are right. If an older version stopped while making an account, its email can be taken while the account is missing from the admin page and from `list`; `repair` puts it back, so you can remove it or give it a password. All of these need the running site's admin socket.

`./wasp content list [site]` reads every entry the running site's content store keeps and changes nothing. The first line counts the entries, the entries that share a title or a slug with another, and the entries with a saved draft that was never published. Then comes one line per entry: kind, path, status, whether a draft differs, and title.

The stores are cargo features of `wasp`: `gatekeeper` (on by default) and `store-nex` (off). A site on nex-db alone, with durable accounts and no C dependency:

```bash
cargo run -p wasp --no-default-features --features store-nex
```

A build asked for a store it was built without refuses to boot and names the feature.

```bash
curl -i http://127.0.0.1:8080/
curl -i http://127.0.0.1:8080/posts/hello-world
curl -i http://127.0.0.1:8080/account
```

The site: `/`, `/posts/:slug`, `/about` and every other page at `/:slug` (from the content store: in memory by default, or a bison-db file that survives restarts), `/account` (signed in only: guests get a 303 to `/sign-in?next=/account`), `/sign-in` (the form, and `POST` to sign in), `/sign-out` (`POST`), `/search` (below), `/feed.xml`, `/sitemap.xml` and `/robots.txt` (below), `/admin` (the content editor, below), `/health`, `/ready` (503 while a store cannot serve), `/theme/site.css`. Pages and error pages (404, 405, 500) are rendered by Luminess from `themes/default`; edit a template while the server runs and the next request has it (a template that does not compile is refused and the running theme stays).

### Install, upgrade, roll back

On a cPanel server, unpack the bundle and run, as root, from its folder:

```bash
./wasp install --account <cPanel account> --domain example.com --admin you@example.com
```

Add `--domain` again for each more domain the same site serves (they share one process and one database). It says what it found (the cPanel version, the newest Node from 18 on, whether nginx is in front, each domain's document root and Force HTTPS) and what it will do, asks for the admin password twice without showing it, and asks before changing anything. Then it lays out `~/wasp` (owner-only), writes `wasp.conf`, makes the admin account, registers the Passenger application with that Node, keeps one instance running, sends nginx's `/ws/` to the start shim, turns on Force HTTPS, checks that AutoSSL's challenge files are still served, sets the folders private, starts the site and checks `/ready`, the sign-in page and a WebSocket. Every file it changes is copied to `/root/wasp-install-backups/<time>/` first, each step is a line in `~/wasp/install.log`, and running it again does only what is not done yet. `--dry-run` says what it would do and changes nothing.

On a Linux server without cPanel, the same command sets wasp up as a systemd service:

```bash
./wasp install --domain example.com --admin you@example.com --listen 127.0.0.1:8080
```

It makes the system user `wasp`, puts the binary and the themes in `/opt/wasp` (owned by root), writes `/etc/wasp/wasp.conf` with full paths, the listen address and the admin socket in `/run/wasp`, keeps the data in `/var/lib/wasp`, installs the unit from the bundle, starts it, and checks `/ready`. Put your web server in front of the listen address for HTTPS. On a loopback address wasp trusts that server (`gateway.ingress = "proxy"`), so it must send `X-Forwarded-For` and `X-Forwarded-Proto`. `--systemd` picks this on a cPanel server too.

To take it off again:

```bash
./wasp uninstall
```

Each install writes down what it changed in `manifest.txt` in its backups folder, before changing it. `wasp uninstall` reads those lists, newest first, and undoes them: the files it changed are put back, the includes and the unit it added are taken away, the Passenger applications it registered are unregistered, and Force HTTPS is turned off where it turned it on. Then Apache, nginx or systemd is reloaded once. It never deletes the application folder, the data, `wasp.conf` or the user; it lists them, for you to delete when you no longer need them. `--dry-run` says what it would undo, and `--from <backups folder>` undoes one install only.

To put a new build in, with the bundle and its `.sha256` beside it:

```bash
./wasp upgrade wasp-<commit>-x86_64-linux-musl.tar.gz --dir ~/wasp
```

It checks the checksum, has the new binary read `wasp.conf` first (`wasp check`), checks that the new binary is built from the commit the bundle is named for (or the one `--commit` gives) and refuses it, changing nothing, when it isn't, keeps the running files in `previous/`, puts the new ones in, restarts the application (Passenger, or the systemd unit for an install made with `wasp install`, or `--service <unit>`) and waits for every site's `/ready`. A site that does not answer puts the previous files back by itself. `./wasp rollback` does that by hand; run it again to go forward. Before it puts anything back, the wasp in `previous/` reads `wasp.conf` (`wasp check`), and a configuration it refuses stops the rollback with nothing changed. The configuration is strict, so a typo is refused, and so is a setting an older build doesn't know. Add a setting the new build brought only once you no longer expect to roll back, or check first that `./previous/wasp check` still reads it. A one-way step that has to be turned on comes as a command of its own (`wasp db devices`), never as a setting. After the upgrade that sealed the database's content or keyed its store keys, both go back on the backup from before it (see The master secret). `wasp check` alone reads the configuration as a start would and opens nothing. `wasp --version` prints the version and the commit the binary was built from: a release build sets `GIT_COMMIT` (`deploy/bundle.sh` refuses to pack a binary under a commit name that isn't its own), and a build without it says `no commit named`. On Unix, wasp doesn't start the site, or any command that opens its data, as root: it names the account that owns its folder and stops, unless you pass `--allow-root`. `install`, `upgrade`, `rollback` and `uninstall` start as root and run wasp as that account. A word wasp has no command for is refused, never taken as a start: an older binary asked to `rollback` says so instead of booting where it was run.

On a server with several installs, a live site and a test site say, `deploy/roll.sh` rolls a build to one install at a time, with a lock and a record for each. An install can take only builds that ran clean on another first. See [deploy/ROLL.md](deploy/ROLL.md).

### Upgrading an install

A start can now refuse a folder that other users of the machine can read, such as a log folder an older build made at mode 0755. The message names the folder and the fix, for example `run: chmod 700 /home/you/.local/share/wasp/logs`. Run it (or delete the folder so it is made again, private) and start again.

The configuration file is checked the same way: one that other accounts can change is refused. On Windows a file on a drive that keeps no permissions (FAT or exFAT, often a second drive or a USB disk) still loads, with a warning to move it to an NTFS drive.

A custom admin theme (`admin.custom_theme`) now needs five more pages: `security`, `two-factor`, `codes`, `code` and `accounts`. Copy them from `crates/wasp/admin/pages/`.

A stop signal that was already ignored when wasp started stays ignored: SIGHUP under `nohup`, and SIGINT for a job a shell script started in the background with `&`. A script that stops wasp with `kill -INT` should send SIGTERM instead.

### Start at boot

On a server you run yourself, the service manager starts wasp at boot, restarts it after a crash, and stops it cleanly. `deploy/` has a file for each. On a cPanel host, Passenger starts it instead (see [deploy/CPANEL.md](deploy/CPANEL.md)), through the start shim `deploy/passenger/app.js`. The shim tells wasp each request came over https; set `WASP_SCHEME=http` in the application's variables only on a site that serves plain http.

**Linux (systemd).** [deploy/systemd/wasp.service](deploy/systemd/wasp.service) runs wasp as its own user, with the binary and theme in `/opt/wasp`, the configuration in `/etc/wasp/wasp.conf` and the data in `/var/lib/wasp`. Its standard error goes to the journal.

```bash
sudo useradd --system --home-dir /var/lib/wasp --shell /usr/sbin/nologin wasp
sudo mkdir -p /opt/wasp /etc/wasp
sudo cp wasp /opt/wasp/ && sudo cp -R themes /opt/wasp/
sudo cp wasp.conf.example /etc/wasp/wasp.conf      # then edit it: see below
sudo chown root:wasp /etc/wasp/wasp.conf && sudo chmod 640 /etc/wasp/wasp.conf
sudo cp deploy/systemd/wasp.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now wasp
```

In `/etc/wasp/wasp.conf`, name the folders in full: `theme = "/opt/wasp/themes/default"`, `nex.path = "/var/lib/wasp/nex"`, and `log.file = false` (the journal keeps the log). For the first start only, put `WASP_ADMIN_PASSWORD=...` in `/etc/wasp/wasp.env` (owned by root, mode 600), and delete the file once the boot account exists.

wasp tells systemd when it is ready (`Type=notify`), so `systemctl start` returns once the site serves. Then:
- `systemctl reload wasp` sends SIGHUP, which reloads the configuration;
- `systemctl stop wasp` sends SIGTERM, which drains, then stops;
- `journalctl -u wasp` shows the log.

A crash restarts it after two seconds. A configuration it refuses (exit 78) or a folder others can read (exit 77) doesn't restart, since a restart can't fix either: `journalctl -u wasp` says why. systemd makes every folder wasp uses, private to the service. The unit also keeps wasp away from the rest of the system (read-only system folders, no home folders, no devices, no new privileges). To listen on port 80 or 443 without root, uncomment the two capability lines in the unit.

**macOS (launchd).** [deploy/launchd/com.example.wasp.plist](deploy/launchd/com.example.wasp.plist) runs `/usr/local/wasp/wasp` with `WASP_CONFIG=/usr/local/wasp/wasp.conf`. Change the label to your own reverse domain name, and the paths to where wasp is.
- **As a launch agent** (starts when you log in, runs as you), copy it to `~/Library/LaunchAgents/` and run `launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/com.example.wasp.plist`.
- **As a launch daemon** (starts at boot, no login), add a `UserName` key with the account to run as, copy it to `/Library/LaunchDaemons/` (owned by root, mode 644), and run `sudo launchctl bootstrap system /Library/LaunchDaemons/com.example.wasp.plist`.

First make its log folder, private to the account: `mkdir -m 700 -p /usr/local/var/log/wasp`. launchd starts it again after a crash or a failed start (every 30 seconds while it keeps failing), and not after a clean stop.

### HTTPS

Behind Apache or nginx, the server in front serves HTTPS and wasp needs nothing. To run wasp on its own, give it the certificate and key:

```toml
[gateway]
listen = "0.0.0.0:443"

[tls]
enabled = true
cert = "/etc/wasp/tls/site.pem"   # the chain, PEM
key = "/etc/wasp/tls/site.key"    # PEM, readable by wasp's account only
redirect_from = "0.0.0.0:80"      # optional: plain HTTP sent to https://
hsts = "max-age=31536000"         # optional: once you're sure of HTTPS
```

wasp speaks TLS 1.3 and 1.2 (1.3 whenever the browser can), and HTTP/2 or HTTP/1.1 as the browser asks. A key that other accounts can read refuses to start, so `chown wasp /etc/wasp/tls/site.key && chmod 600 /etc/wasp/tls/site.key`. With Let's Encrypt, a renewal hook that copies the new pair there does it, since certbot's own copy is root's alone.

wasp checks both files every minute and loads a new pair when they change, with no restart. `systemctl reload wasp` loads them right away. A pair that doesn't load leaves the old one serving and says why in the log. Each load logs the certificate's last day, and a warning in its last 14 days.

The redirect answers every request with 308 to the same path on `https://`, naming the request's host only when it is one of the site's hosts (`site.hosts` and the host profiles' names), and the first of them otherwise. It serves nothing else.

## Host profiles

One wasp can serve several sites, each chosen by the request's `Host`:

```toml
[host]
default = "main"                 # a host no profile names (else 421)

[host.main]
hosts = ["example.com", "www.example.com"]
content = "default"              # the content the site had before profiles

[host.blog]
hosts = ["blog.example.com", "*.blog.example.com"]
name = "The Blog"
theme = "themes/blog"
content = "blog"

[host.blog.errors.404]
message = "No such post."

[host.blog.log_rule.misses]
codes = ["404"]
fields = ["path", "referrer"]
```

| Key | Default | Meaning |
|---|---|---|
| `hosts` | required | exact names, and `*.example.com` for one more label (`a.example.com`, never `example.com` or `a.b.example.com`) |
| `name` | `site.name` | the site's name |
| `theme` | `site.theme` | its theme |
| `content` | the profile's name | its content: a site of its own in nex-db, its own file with bison-db; `default` is the content from before profiles |
| `realm` | `shared` | the accounts and sessions: `shared` (the site's realm, with `auth.admin`), or a name for a realm of its own; profiles naming the same realm share it |
| `api` | `[api]` | the profile's own API, `[host.<name>.api]` with `enabled` and `prefix`; the budget is the process's |
| `chat` | `[chat]` | the profile's own messenger switch, `[host.<name>.chat]` with `enabled`, `path` and `lobby` (a public room the site keeps, by name, for everyone to meet in); the limits are the process's |
| `register` | false | anyone may make an account at `/register`, for a realm of its own only. See [Sign-up](#sign-up) |
| `contact` | false | a contact form at `/contact`, whose messages wait at `/admin/contact`. See [Contact form](#contact-form) |
| `private` | `site.private` | only people signed in see this site, as `site.private` describes |
| `logo`, `same_as`, `faq_pages`, `search_path` | `[site]`'s | what this site's structured data says, as `site.logo`, `site.same_as`, `site.faq_pages` and `site.search_path` describe. See [Structured data](#structured-data) |
| `register_verify` | `email` with `[mail]`, else `none` | how a new account waits before it may post: `email` (it follows a link mailed to it), `admin` (an administrator approves it) or `none`. See [Sign-up](#sign-up) |
| `register_per_address` | 5 | sign-ups an hour from one client address; an IPv6 address counts by its /64 |
| `register_per_hour` | 60 | sign-ups an hour for the whole site, a burst of that many, then evenly |
| `admin` | none | the boot account of a realm of its own. Its password comes from the realm's own variable, `WASP_ADMIN_PASSWORD_<REALM>` (`WASP_ADMIN_PASSWORD_BLOG` for `blog`), needed until it exists. It never takes `WASP_ADMIN_PASSWORD`, so one leaked password never opens another realm |
| `seeds` | none | a folder of `pages/` and `posts/` (as `wasp import` reads them) put in the profile's content site at the start. A new file goes in once; a changed file replaces its page only if nobody edited the page since it went in, and a page deleted by hand stays deleted. `wasp app` sets it for an app that brings content |

An exact name wins over a wildcard, and the longest wildcard wins. A host belongs to one profile only. A host no profile names gets `[host] default`, or 421 when there is none, and never another profile's pages. A profile's `[host.<name>.errors.*]` and `[host.<name>.log_rule.*]` replace the top-level tables for its hosts; without them it uses `[errors]` and `[log_rule]`. The guest cache keeps every host's pages apart. A realm of its own has its own accounts, sessions, keys and account directory: a session of one realm is no one on a profile of another, and an account of one cannot sign in on the other. Without any `[host.*]` the site is the one `[site]` describes, as before.

## Apps

A product built on wasp, such as the wchat chatroom, ships as one signed file, an app bundle (`wchat-1.0.0.wasp`), and goes on an install as a host profile:

```bash
./wasp app install wchat-1.0.0.wasp --host chat.example.com --admin you@example.com
./wasp app upgrade wchat-1.1.0.wasp
./wasp app adopt wchat-1.0.0.wasp            # a [host.wchat] written by hand
./wasp app list
./wasp app remove wchat
```

A bundle holds a theme, the settings of its host profile, content to start with and migrations for later versions. It holds nothing that runs: no program, script or hook. So an app can only do what wasp's own settings allow, and only for its own profile. wasp opens a bundle only when it is signed by a key the site trusts (`apps.keys`, a list of public keys in hex), every file in it is in its signed manifest with a matching checksum, and every path is one a bundle may have. A changed or unsigned bundle is refused before anything is touched.

`install` writes the profile into `wasp.conf` between two marker lines (`# >>> app wchat ...` and `# <<< app wchat`), with the names from `--host`, the theme from the bundle and the bundle's settings. It checks the new configuration as a start would, restarts the site and waits for every site to answer. If one doesn't, the configuration and files go back as they were. With `--admin`, the app's realm gets that admin account (the password is typed twice, hidden, or read from `WASP_NEW_PASSWORD`). A site that served one site from `[site]` gets a `[host.main]` with its own names first, so adding an app never takes them away.

Change the app's settings in its block as you would any other. `upgrade` keeps every value you changed there, and a comment line just above one, takes the new version's defaults for the rest, and applies the bundle's migrations (renamed or removed settings). Its pages follow the same rule: a page from the app that nobody edited takes the new version's text, and one you edited is kept. The upgrade lists both (`updated   page help: no one had changed it`, `kept      your edited page: welcome`). The previous version stays in `apps/<name>.previous/`. `remove` takes the block out, restarts, and keeps the app's files in `apps/<name>.removed/`. Its accounts and content stay in the database. Each of these writes an audit line (`app_installed`, `app_upgraded`, `app_removed`).

On a cPanel server, the plugin in `deploy/cpanel/` adds **Software > WASP** to each account's cPanel: each install's status, its sites, its apps and its audit log, and a restart button. See [deploy/cpanel/README.md](deploy/cpanel/README.md).

A profile you wrote by hand before it was an app (`[host.wchat]` and its `[host.wchat.*]` tables, wherever they are in the file) is taken over with `adopt`. Its tables become the app's block with every value as it was, apart from the theme, which becomes the bundle's. The bundle goes in `apps/wchat/` as an install puts it, and the site restarts and is checked, or goes back as it was. Nothing in the database changes: the realm, its accounts and its content stay. From then on `upgrade` keeps every value that differs from this bundle's. A comment line just above a setting stays with it; other comments inside the profile's tables are not kept, and comments above other tables stay where they are. `--check` shows the block it would write and changes nothing. It writes an `app_adopted` audit line.

To make an app, put its manifest head in `apps/<name>/app` (`name`, `version`, `title`, `theme`, and `needs-wasp` when it needs a newer wasp), its settings in `config/host.toml` (`key = value` lines and `[section]` lines, each value on one line, as under `[host.<name>]`), its content in `seeds/pages/` and `seeds/posts/`, and migrations in `migrations/<version>.txt` (`rename chat.lobby chat.room`, `remove account.avatar`). Then sign it:

```bash
./wasp app key maker.key                      # once; prints the public key for apps.keys
deploy/app-bundle.sh ./wasp wchat maker.key dist
```

A site runs the app it installed, not the theme in this repository, so a change to an app's folder or its theme reaches a site only as a new version. CI holds a pull request to that: `dev/ci/app-versions.sh` fails one that changes what an app carries without raising its `version`.

Keep the key file to yourself: whoever holds it can make bundles every site that trusts it will install. App bundles are a cargo feature, `apps`. Their signatures are pure Rust, so the static musl build has them: `--no-default-features --features store-nex,mfa,apps,push`.

## Edit content

On a site signed in through nex-db (`auth.store = "nex"`), an account with the `editor` role writes the content in the browser: `/admin` lists every post and page, with links to edit each one and to write a new post or page. A save is checked and escaped like an import, and a refused save shows the form again with what was typed and the reason. Renaming an entry (changing its slug) moves it; a slug another entry has is refused. The page with the slug `home` is the home page's own text: its title and body are shown at `/` above the posts, and `/home` sends you to `/`. The list's **Home page** link edits it, or starts it when there is none. The boot account (`auth.admin`) is given the `member`, `editor` and `admin` roles at every start. The editor's pages are never cached, and every form carries a CSRF token.

Each entry also has optional search and sharing fields, under "Search and sharing" in the editor:

| Field | Left empty |
|---|---|
| Search title (`seo_title`) | the title |
| Meta description (`description`) | the summary |
| Canonical address (`canonical`): a site path or an `https://` address | the entry's own address |
| Robots (`robots`): `noindex`, `nofollow`, both, or their `index`/`follow` opposites | none (search engines index and follow) |
| Sharing title (`og_title`) and description (`og_description`) | the search title and the meta description |
| Sharing image (`og_image`): a site path or an `https://` address | none |
| Card (`twitter_card`): `summary` or `summary_large_image` | the large card with an image, else `summary` |

A site path is under the site's base, and becomes absolute (`https://` and the first of `site.hosts`) in the page. The search title, the two descriptions and the sharing title are the text a reader sees, so they will be translated with the title and summary when translations arrive; the others stay the same in every language.

### Drafts and scheduled posts

Each entry has a **Status** and a **Publish at** time in the editor. A draft is seen only in the editor: the site answers 404 for it, and it isn't on the home page, in search, in the feed, in the sitemap or in the API. A published entry with a publish time still to come stays off the site the same way until that time, then goes up by itself, with no save, and search, the feed, the sitemap and the cached pages follow. Times are in UTC, to the minute. Left empty, a published entry is on the site as soon as it is saved.

The editor's list says which entries are drafts and which are scheduled, and when. **Preview** shows such an entry as the site would show it, to editors only, never cached and marked `noindex`. Saving a draft or a scheduled entry opens its preview, and saving a live one opens its page. A draft still holds its slug, so no other entry can take it. Both survive a restart, and an entry saved before drafts existed is live as it was.

### Custom fields

A site can give posts and pages fields of its own, declared in the configuration:

```toml
[content.fields.post.author]
type = "text"
label = "Author"
required = true
help = "As it should appear under the title"
order = 1

[content.fields.post.size]
type = "select"
options = ["small", "large"]
```

| Key | Default | Meaning |
|---|---|---|
| `type` | required | `text` (one line), `textarea`, `url`, `number`, `bool`, `date` (`YYYY-MM-DD`), `select`, `media` (a site path or an `https://` address, for now), `state` (a US state or DC by its two-letter code), or `media_list` (files in order, one per line, each a site path, an `https://` address or an originals key, then optionally `\|` and alt text up to 125 characters; the first is the lead) |
| `label` | the name | what the editor shows |
| `required` | false | a save without a value is refused (a `bool` must be checked) |
| `help` | none | a line under the field in the editor |
| `options` | none | a `select`'s choices (needed there, refused elsewhere) |
| `order` | 0 | where the editor shows it, then by name |
| `min`, `max` | none | a `number`'s least and most, or how few and how many items a filled `media_list` holds (up to 100) |
| `whole` | false | a `number` must be whole |
| `max_len` | none | the longest a `text` (up to 500) or `textarea` (up to 20,000) may be, in characters |
| `default` | none | what the editor puts in it for a new entry; checked like a value |
| `visible` | `everyone` | `owner`: only editors see it, never the public site, the feed, the sitemap, structured data, search or the API |

A name is lower case letters, digits and `_`, starting with a letter. Each kind (`post`, `page`) takes up to 32 fields. Every save and every load checks each value against its type, as for the built-in fields. A required field and the limits (`min`, `max`, `whole`, `max_len`) are checked only at save, so adding one to a site with content doesn't stop the boot. Declarations are read at start.

The editor shows the fields of the entry's kind. A theme reads them in `page.entry.fields`, each with `name`, `label`, `kind` and `value`, in the declared order, without the `owner` ones. A `media_list` also has `items`, each with `src`, `key` (the originals key, when `src` is one) and `alt`. The default theme lists the filled ones under the body. Stores keep them as `f_<name>`, and an older record reads them as empty.

### Kinds of your own

Besides posts and pages, a site can declare kinds of entry of its own, such as listings, each at its own path with its own template and fields:

```toml
[content.kind.listing]
label = "Boat listing"
path = "/boat/"
slug = ["year", "make", "model"]

[content.fields.listing.year]
type = "number"
min = 1960
whole = true
required = true
```

| Key | Default | Meaning |
|---|---|---|
| `label` | the name | what the editor calls one ("New Boat listing") |
| `path` | `/<name>/` | where its entries are: `/boat/<slug>`. Lower case letters, digits, `-` and `/`, starting and ending with `/`, and not under the site's own paths (`/posts/`, `/admin/`, `/account/` and the like) |
| `template` | the name | the theme template its entries use. The site won't start if the theme doesn't have it |
| `slug` | none | fields whose values make a new entry's slug when the editor leaves it empty: `2021-cigarette-racing-nighthawk`, with `-2`, `-3` and on when one is taken |
| `owners` | `false` | entries record the account that made them and have a status in place of draft or published (below) |

A name is lower case letters, digits and `_`, not `post` or `page`. A site declares up to 8 kinds. Its fields are declared like the others, under `[content.fields.<name>]`.

The editor's list has a **New** link for each kind. An entry of a declared kind has drafts, publish times and previews like a post. It is in search and the sitemap, but not on the home page, in the feed or in the API. A kind can also have a search page of its own; see [Listing search](#listing-search). Slugs are shared by every kind, so no two entries have the same one. Stores keep an entry under its kind. A store holding entries of a kind that is no longer declared won't open until the declaration is back, so nothing is dropped by mistake.

A kind with `owners = true` gives each entry a status in place of draft or published:

| Status | On the site | Meaning |
|---|---|---|
| `draft` | no | its owner's, still being written |
| `review` | no | waiting for an editor to make it live |
| `live` | yes | |
| `pending` | yes | under contract, still listed |
| `sold` | yes | the page stays up |
| `removed` | no | the address answers 410 Gone |

The editor picks the status from a list, and the list of entries shows it. A theme reads it in `page.entry.status`. A save that names no status keeps the entry's, and a new entry starts as a draft. A word that isn't one of the six is refused, and so is any of them but draft and published on a kind without owners.

Each entry records the account that made it. Edits never change that, and an entry from before owners were on stays without one. It isn't shown to anyone yet.

Owners and statuses need `content.store = "nex"`: with the bison store, wasp won't start. Taking `owners = true` out leaves each entry's status and owner where they are, and they come back when it is set again. A custom admin theme has to offer the whole list of statuses; one with only Published and Draft would turn every entry it saves into one of those.

This isn't ready for a live site yet: there are no rules for owners or admins, so any editor can change any entry and its status. wasp warns at start for each kind with `owners = true`. Owners editing their own entries, and those rules, come next.

### Older posts

The home page lists the newest 10 posts (`site.per_page`, 1 to 100), and `/page/2`, `/page/3` and on list the older ones, with **Newer posts** and **Older posts** links between them. A page after the first has the home page's title but not its text, and its own canonical address. `/page/1` sends you to the home page, and a page past the last is 404. The pages are cached for guests like the home page and change as soon as a post is published or deleted.

A theme reads one page of posts in `page.posts`, and `page.paging` when there is more than one page: `number`, `pages`, and the `newer` and `older` addresses, each empty at its end. Pages other than the listing get the first page of posts.

### Pictures

The post editor has an **Add a picture** box. Pick a PNG, JPEG, WebP or GIF, describe it for people who can't see it, and save. The description is required; for a picture that is only decoration, tick the box that says so and it gets an empty alt text. The picture goes where you typed `[picture]` in the body, or at the end, as a line of its own:

```text
![A red bicycle by the door](/media/3f9a...e1.jpg)
```

That line shows the picture on the page, and in the feed. Move it, copy it into another post, or delete it like any other text. A line that names an address anywhere else stays text: the site shows only pictures it keeps.

Only editors can add pictures, from the editor's own form. A picture is judged by its bytes, never by its name, so an SVG (which can carry script) or anything else renamed to `.png` is refused. Camera details are taken out when it is kept: only the parts that make up the picture are kept, with its colour profile and which way up it goes (written new). Everything else goes: EXIF, XMP and IPTC data (where the photo was taken, the camera, the date), comments, text chunks, anything unknown, and the extra pictures phones store after the end of a JPEG. Nothing is decoded or re-encoded, so the picture itself is unchanged. Profile pictures (`avatar = true`) are cleaned the same way.

Its address is the hash of its bytes: it never changes what it shows, browsers and caches keep it for a year, and nobody finds a picture in a draft by guessing. `/media/` lists nothing. It is sent with the type its bytes have, `nosniff`, and a policy that runs nothing.

Pictures are at most 4,096 KB each (`site.picture_max_kb`, up to 16,384; `0` turns the box off), and all of a site's pictures together at most 1,024 MB (`site.picture_quota_mb`). The same picture saved twice is kept once and counted once. Each editor may add 20 pictures at once, then one every 3 seconds; past that the form comes back as typed and says how long to wait. Pictures are kept beside chat files, in `<realm>.pictures` under `blobs.path`. Backups copy them with the rest.

A picture no post or page shows (live, scheduled or a draft) is removed once a day has passed since it was last added. The day gives time to save a form a picture was just added in. Adding the same picture again starts its day over, on any server that shares the picture folder, since the day is counted from the time the folder keeps for the file. A picture several posts show stays until none of them does. The site looks once an hour. To look now, on a running site:

```bash
./wasp pictures sweep [realm]
```

It goes through the admin socket, removes what has waited its day, says how many pictures it removed, how many are shown and how many are waiting, and writes a `pictures_swept` audit line when it removed any. A removed picture's address stops working, including where it was linked from outside the site.

### Originals

Photos and videos can be kept as they came, byte for byte, next to whatever smaller copies a page shows. Those copies can always be made again from the original; the original is the one copy that can't, so wasp treats it that way:

- An original is named by the SHA-256 of its bytes and never changed. Its bytes are written to a temporary file, synced to disk and only then renamed into place, so a half-written file never shows up under a real name. Its record, with the SHA-256, size and type, is written to the database after that. A crash in between leaves a file with no record, which is removed a day later; there is never a record without its file.
- Reading one checks the bytes against the SHA-256.
- Deleting one hides it at once. For 30 days it can be brought back; after that the hourly sweep removes the file and the record, and writes each removal to the audit file (`original_removed`).
- A new original is refused while the disk it would go on is 95% full or more, with a warning in the log from 80%, so a full disk doesn't take the database and the backups down with it.
- JPEG, PNG, WebP, GIF, TIFF, HEIC and AVIF pictures and MP4, QuickTime and WebM videos are kept, judged by their first bytes. Anything else is refused. Up to 2 GB each.

They are kept in `<realm>.originals` under `blobs.path`, sealed like chat files on a site with a master secret, so the folder and its backups hold no file in the clear. Originals keep everything the camera wrote, location included, so they are never served to visitors; pages show copies made from them.

Every backup copies new originals with the realm's other files, then reads each one back from the backup and checks it against its SHA-256. A copy that is missing or not right fails the backup (`backup failed` in the log), so a bad copy is found when it is made, not at a restore. Each original is checked once; `originals-verified/` in the backup folder lists the ones that passed.

On a running site, through the admin socket:

```bash
./wasp originals add <file> [realm]       # keep a file (read by the site's own account)
./wasp originals list [realm]             # key, type, bytes, when added, when deleted
./wasp originals delete <key> [realm]     # hide now, remove after 30 days
./wasp originals restore <key> [realm]    # bring back within the 30 days
./wasp originals sweep [realm]            # remove what has waited its 30 days now
./wasp originals check [--sample n] [--since ms] [realm]
```

`check` makes sure every original's file is there and reads byte for byte the ones added since `--since` (Unix milliseconds) plus `--sample` more picked at random. It prints counts only, and fails when a file is missing or not right. Adding, deleting and bringing back each write an audit line.

The admin socket's `status` also says how full the disks are, in whole percent: `disk_data_pct` (the database), `disk_files_pct` (`blobs.path`) and `disk_backup_pct` (`backup.path`).

`db_compaction_failures` counts the database's background compactions that failed since it opened. Each one is also logged as a warning naming its store. Nothing is lost, and the store tries again at its next flush, but a count that keeps rising means a store can't compact (a full disk, a damaged file) and its reads slow down: look at any count above 0.

`chat_list_read_failures` counts the chat's reads of a block or mute list that failed since the start. While a list can't be read, what it could stop is not sent to that person. A message stays in its conversation and shows at their next load of it; in a room that isn't `persistent` there is nothing to load, so they never see it. Missed-message mail and notifications for it are left out, not sent later. The chat asks the store for that list again at most once a second. At most one warning a minute goes to the log, with the count. A count that keeps rising means the database needs a look.

### Search

Every page of the default theme has a search box, and `/search?q=` lists the posts and pages whose title, summary or text hold every word you typed, in any case. A word of two letters or more also finds the words it starts, so `pass` finds `passport`. A title match comes first, then a summary match, then one in the text; among equals the newest post comes first. A result shows its summary, or the words around the match when it has none. It shows at most 50 results and says when there are more.

Search reads a word index the site keeps beside its content and updates whenever a post or page is saved, edited or deleted, so a search costs about the same however many posts there are. The index leaves out the home page's text and any page or post whose robots field says `noindex`. One address may search 60 times a minute. The search page itself is marked `noindex` and is never kept in the guest cache, since every question is its own page. A theme without a `search` page gets the admin theme's.

### Listing search

A kind of your own can have a search page of its own, where visitors narrow the entries down by their fields: make, price from and to, newest first. It is declared under `[content.search.<kind>]`:

```toml
[content.search.listing]
path = "/boats/"                     # where the search page is
filters = ["make", "status"]         # fields a visitor picks values of
ranges = ["price", "year"]           # whole-number or date fields, from and to
sorts = ["price", "-price", "newest=-year"]   # the first is the default
found = ["live", "pending"]          # statuses it holds (kinds with owners)
template = "listings"                # the theme's page for it

[content.search.listing.defaults]
status = "live"                      # a filter's value when none is asked

[content.search.listing.aliases.make]
merc = "mercury"                     # a value asked under another name

[content.search.listing.params]
most = "price.max"                   # a name of your own in the address
```

| Key | Default | What it is |
|---|---|---|
| `path` | required | the page's address, like `/boats/`. It can't be a kind's path or under one, or start like a page the site has itself (`/about`, `/sign-in`, `/media`, `/static` and the rest) |
| `filters` | none | fields of the kind a visitor picks values of: text (with `max_len` of at most 100), select, bool, number or state, and `status` on a kind with owners |
| `ranges` | none | whole-number (`whole = true`) or date fields, asked as `price.min` and `price.max` |
| `sorts` | none | ranges to sort on, `-` for highest first, optionally named (`newest=-year`) |
| `found` | `["live"]` | for a kind with owners: the statuses it holds, out of `live`, `pending` and `sold` |
| `template` | `listings` | the theme page that shows it |
| `defaults`, `aliases` | none | per filter: its value when none is asked, and other names for a value |
| `params` | none | names of your own for a filter or a range's `.min` or `.max`. `sort`, `after`, `n` and `q` keep their names |

The page is at the path without its last `/` (`/boats`), under the site's base like every page. It holds only what the public site shows: a draft, a scheduled entry, one whose status isn't in `found`, and owner-only fields are never in it. Each save changes it before the save answers. An entry it can't hold (a value too long, or a range that isn't a whole number after the fields changed) is refused when saved, with the reason. One stored before the rules changed is left out, listed under **Not in search** on the editor's list (the first 50, with how many in all), and its edit page says why. `wasp status` counts them.

A theme reads the page in `page.listings`: `hits` (entries, in order), `total`, `next` (the next page's address, empty on the last), `sorts` (each with `value`, `selected` and its `url`, which keeps the filters picked), `picked`, `bounds`, `left_out`, `path`, and `busy`, `limited` and `no_words`. The default theme's `listings.html` shows them. A page holds 24 entries unless the address asks for up to 48 (`n=`). `next` holds its place while entries change: the next page carries on from the last entry shown.

Searching never takes the site from everyone else. At most half the gateway's connection workers search at once, so at least one never searches. A connection stays on the worker it was given, though, so a save or a page on a connection whose worker is searching waits for the searches ahead of it there, each at most 50 ms. With every search taking 40 ms, pages waited 40 ms at the 99th percentile and 80 ms at most; with no limit on searches they waited a quarter of a second at the median and nearly a second at the 99th. A search that finds no place, or takes longer than 50 ms, answers `503` with `Retry-After: 1` and a page that says to try again, never an empty "nothing found". A query longer than 4,096 bytes answers `414` and is not read. The sort and next-page links repeat only what the search used. A site with a single worker searches one at a time, each held to 10 ms, and its other pages wait for that search. One address may search `site.listing_searches_per_minute` times a minute (10 to 100,000, default 120), counted as the other limits count it (an IPv6 address by its /64), and gets `429` past that. Words (`q=`) aren't searched yet; the page says so.

A full page is sent with `Cache-Control: no-cache` and a tag that changes with each publish, the theme and a restart, so a browser asks again and gets `304` when nothing changed. A busy or limited answer, and every page of a private site, is `no-store` and has no tag. A page asked with a query says `noindex, follow` to search engines.

`wasp status` reports `listing_entries`, `listing_refused` and `listing_refused_first` (the first 10 left out) from the start, and `listing_searches`, `listing_search_us`, `listing_search_us_max`, `listing_too_much` (out of time), `listing_lane_full` (no place free), `listing_limited`, `listing_missing`, `listing_rebuilds` and `listing_rebuild_failed`, with `publish_listings_us` for the time publishes spend on it.

### Feed, sitemap and robots.txt

`/feed.xml` is an Atom feed of the 20 newest posts, each with its title, date, summary and text. `/sitemap.xml` lists the site's root and every post and page. Both hold only what search holds: the home page's text and anything whose robots field says `noindex` stay out, and the root does too when the home page says `noindex`. The sitemap also leaves out an entry whose canonical address points somewhere else. Both are made ahead, never per request. A save doesn't wait for them: they are brought up to date about half a second later, together with any other saves in that time, and only the parts a save changed are made again (editing a post's text leaves the sitemap as it was). A request for either in between gets them as they were last made, so reading them never waits on that work.

Every address in them is a full `https://` address made from the first of `site.hosts`, whatever host the request came in on. A development site has no hosts to make one from, so it serves neither and its pages don't link to a feed.

`/robots.txt` asks crawlers to stay out of search results, the editor, the account and sign-in pages, chat and the API, and names the sitemap. The rules end each path with `$`, `/` or `?`, so a page called `admin-tips` is still crawled. A site installed in a folder serves these under its folder, where crawlers only find the feed and sitemap through the links to them; the robots file that counts is the one at the host's root.

All three are made when the site starts and again whenever a post or page is saved, edited or deleted, never per request. Each has an `ETag`, and a client that sends it back gets `304 Not Modified`. Every page of the default theme links to the feed in its `<head>` (`page.site.feed`, empty when there is none).

### Structured data

A public site's home page carries a JSON-LD block that tells search engines who runs the site (`Organization`: its name, its address, and the logo and other profiles below when set) and what it is (`WebSite`, with its search). wasp puts it just before the page's `</head>`, so a theme needs nothing for it.

```toml
[site]
logo = "/static/logo.png"                        # a site path or an https:// address
same_as = ["https://www.instagram.com/example"]  # the organization's other profiles
faq_pages = ["dealers"]                          # pages whose questions are listed
search_path = "/boats/"                          # where search lives, if not the site's /search
```

A page named in `faq_pages` also lists its questions (`FAQPage`). A question is a paragraph whose first line ends with `?`; the lines under it are its answer:

```
What does it cost?
Nothing during early access.
```

The page shows the questions as written, so what search engines read is what visitors see. A paragraph without lines under its question isn't one.

The `WebSite` entry says the site searches at its own `/search`. A site whose search lives somewhere else names it with `search_path`, a path from the host's root; the words go in `?q=`.

A private site and a development site (no hosts, so no full addresses) carry none. Every value is escaped, so nothing a page says can end the block early.

### How long browsers keep files

A page is kept a minute at most (`public, max-age=60` for guests; never for people signed in). The theme's `site.css` and `favicon.svg` are linked at `/_v/<hash>/site.css` and `/_v/<hash>/favicon.svg`, where `<hash>` names the file's bytes, and are sent with `Cache-Control: public, max-age=31536000, immutable`. A browser keeps them for a year without asking again; a change to a file gives it a new address, which pages link within one `site.theme_poll`. An older address still gets the file, but with `no-cache`. A file over 1 MB keeps its plain address.

Everything else, under `/theme/` and `/static/`, is sent with `no-cache` and its `ETag`: the browser keeps it and checks it each time, and an unchanged file answers `304 Not Modified`. A theme that wants other files kept longer gives them names that change with their content.

## Accounts

With nex-db, every signed-in account has `/account/security`:

- **Password.** Change it with the current one. Every other session ends, and the account's API keys are revoked.
- **Email.** With `[mail]` set, change the email you sign in with. It takes your password and mails a link to the new address; nothing changes until you open the link signed in to the same account and press the button. The link works once, for an hour, and dies with a password change. The answer is the same whether or not another account has the address, and the change itself is refused if another account has it by then. The old address gets a note that it changed. Three requests an hour per account.
- **Sessions.** Every session of the account, with the device and address it signed in from, when it signed in and when it was last used. Sign out any one of them, or all but this one.
- **Sign out everywhere.** Ends every session of the account, this one too, forgets its remembered devices, and revokes its API keys.
- **API keys.** With the API on, make a key for a program, with a label, its scopes and an expiry, and revoke it. See [API](#api).
- **Two-step sign-in.** Turn it on with an authenticator app and your password. You get the key to type in and its setup link, then a code to confirm, then recovery codes shown once. With it on, signing in asks for a code, or a recovery code, on a second page. "Don't ask on this device" skips the code for `auth.mfa.remember_device`. A password change, turning two-step off, signing out everywhere and "Forget remembered devices" undo that.

An account with the `admin` role has `/admin/accounts`. It lists the accounts with their email, name, level and standing, 50 to a page, can show one level at a time, and finds accounts by part of the email or name. From there an administrator:

- **Adds an account** with an email, a name, a level and a password. With `[mail]` set, leave the password empty and the account gets a link to choose its own, which works once, for three days.
- **Changes an account's** name, level or email. A new email is refused when another account has it, and that check holds when two changes race.
- **Disables, enables or removes** one. Disabling ends its sessions; a ban stays. Removing asks you to confirm.

An administrator also has `/admin/audit`, the site's audit lines (see below). On a site with chat, there is `/admin/reports`, what people reported (see [Reports](#reports)), and `/admin/files`, how many files the chat keeps, their size, how many wait to be swept, and the limits per file and per account.

`/admin/status` is a small live page that reloads every ten seconds: how many people have the chat open on the site (and their connections), requests answered in the last minute, how many since the start and how long they took, memory now and at most, uptime, and why the process last started. The request, memory and uptime numbers are for the whole process, which may serve more than one site. The start reason comes from a small `last-run` file beside the database (where `audit.log` is) and the installer's `install.log`: a first start, a start after a clean stop, a start after a stop that was not clean (a crash or a kill), and the installer step that put a new binary in when there is one near the stop.

Under **This install** it names the build (wasp's version and commit, and nex-db's version) and where the data's format stands with each one-way change (sealing, keying, file sealing, device binding): made and when, being made, or not made. The time comes from `backup.path`, so without backups a change shows as made or not known. The admin socket's `status` answers the same as `build` and `format_sealing`, `format_keying`, `format_file_sealing` and `format_device_binding`, so a script can tell which build each install runs.

The levels are `member`, `editor` (edits the content) and `admin` (manages the accounts too). A level change keeps any other roles the account has and ends its chat connections. A lower level also signs the account out everywhere at once; a higher one takes effect at its next request. Neither your own account nor the boot account can be changed there.

Every one of these writes an audit line: who, what, and which account. The record is `audit.log` in the folder that holds the database (beside `nex.path`, where `gate.key` is; the data folder when `nex.path` isn't set), one JSON line each (`{"at":..,"realm":..,"by":..,"action":..,"account":..}`, `at` in seconds since 1970, `realm` the realm of the site it happened on), owner-only, kept whatever the log's level and never dropped when the site is busy. The log gets a copy as an `audit` info line. `wasp password`, `wasp account email`, `wasp account add` and `wasp account remove` add theirs there too, from the admin socket while the site runs (`by` is `admin socket`) or straight from the command when it is stopped (`command line`). `wasp install`, `upgrade`, `rollback` and `uninstall` add `wasp_installed`, `wasp_upgraded`, `wasp_upgrade_rolled_back`, `wasp_rolled_back` and `wasp_uninstalled` lines (`by` is `installer`).

Signing in and out writes audit lines too, each with the client's address as `from`: `signed_in`, `sign_in_failed` (a wrong password or code), `sign_in_refused` (too many attempts from the address), `signed_out`, `signed_out_everywhere`, `other_sessions_revoked`, `session_revoked` and `password_changed`. With browser devices on there are `device_bound` (a new device, at a sign-in or a password change), `device_unbound` (a sign-in from a browser that sent no device key) and `device_proof_failed` (a session ended because its device's key was not proved). A failed sign-in names the account only when there is one with that email; otherwise it says `unknown`, and what was typed is never written. One address writes at most 10 failure lines in ten minutes; the rest are counted, and the next line from it says how many were not written, so a flood of wrong passwords can't fill the file.

A slow or full disk never holds a request: a line waits at most 20 ms for room, then goes to an overflow of 4096 lines that is written as soon as the disk catches up. A line even that has no room for is counted, and the count is written as an `audit_lines_lost` line, so nothing goes missing without a trace. When `audit.log` reaches `audit_log.max_size` it is set aside as `audit-<seconds>.log` and a new one begun. The newest `audit_log.keep` files set aside stay; an older one is removed only once the backup (`[backup]`) holds a copy of it, and with no backup set none is ever removed. Every backup copies the audit files, and `wasp restore` puts them back.

An administrator reads them at `/admin/audit`: the site's own lines, the newest first, 100 a page with **Older** for the next. **Who** takes part of a name, an email or an account id, and an email also finds the lines that name its account by id; **Action** picks one action from those seen. A page reads at most 4 MB of the files, so a quiet filter over a large log shows what it found so far and **Older** goes on from there. Only the lines that name this site's realm are shown, so on a process that serves several sites no administrator sees another site's. The installer's lines, and lines written before the realm was kept, name no site and stay in the files only.

```toml
[audit_log]
max_size = 10485760   # bytes, 64 KiB to 1 GiB (10 MiB)
keep = 10             # 1 to 1000
```

These pages come from the admin theme, so a site theme can't change them, and they are never cached.

### Profiles

`/account` has a profile form: the name others see, and the fields the realm declares. The shared realm declares them in `[account]`, and a profile with a realm of its own in `[host.<name>.account]`. A field takes the same types and checks as a [custom field](#custom-fields), plus two keys:

- `visible`: who sees it. `everyone`, `members` (the default), or `me`, which keeps it on your own account page.
- `show`: where others see it. `["chat"]` (the default) is the card that opens from a name in the messenger; `[]` shows it nowhere else.

`avatar = true` adds a picture each account uploads on its account page: a PNG, JPEG or WebP of up to 512 KB, up to 20 uploads a day. The type is read from the file's first bytes, never from its name or what the browser says, and a file that is anything else is refused. Where the photo was taken, the camera and any other details in the file are taken out before it is kept, as for pictures in posts, and again as it is served, so a picture kept before this goes out clean too. Each account has one picture. Its bytes are a file in the realm's picture store, the same one pictures in posts use (`<blobs>/<realm>.pictures`, sealed on a site with a master secret and backed up with the database), and the database records which file it is. The database keeps no copy of the image; one an older wasp left there is taken out the first time the site starts. A picture no account uses any more, a removed account's too, is removed by the store's hourly sweep a day later, and a removed account's picture is not served from the moment it is removed. Pictures from before this are copied into the store the first time the site starts. Pictures are served only to signed-in members of the realm, with their own content type, `nosniff`, and a content policy that lets nothing run. A new picture gets a new address, so browsers can keep the old one as long as they like. The form says under each field who sees it, a bad value is refused with what was typed kept, and every save is an `audit` line. In the messenger, a name in the online list or on a message opens that person's card, with what they share and a button to message them.

```toml
[host.chat.account]
avatar = true

[host.chat.account.fields.location]
type = "text"
label = "Location"

[host.chat.account.fields.phone]
type = "text"
label = "Phone"
visible = "me"
show = []
```

### Sign-up

A profile with a realm of its own and `register = true` has `/register`: a name others see, an email to sign in with, and a password under the realm's rules. The new account is a member and signs in like any other. To keep it from being abused:

- Five sign-ups an hour from one address (`register_per_address`; an IPv6 address counts by its /64, which one machine usually holds whole), and three a day for one email. Past it, the form says so with `429` and `Retry-After` set to when the hour runs out.
- 60 sign-ups an hour for the whole site (`register_per_hour`), so a wave from many addresses can't make thousands of accounts. A burst of that many goes through at once, and after it one at a time, evenly over the hour. Past it, the form says how many minutes to wait, with `503` and `Retry-After`, and the audit log gets one `register_refused_busy` line a minute at most.
- A new account waits before it may post (`register_verify`). It signs in and reads chat like anyone, but it can't send, react, edit, open a private conversation, make a room or group, invite, pin or send a file, and the chat page says why, with a link to the account page. With `email`, the default on a server with `[mail]`, sign-up mails it a link. The link works for two days, only signed in to the same account (so a mail scanner, or someone who signed up with another person's address, confirms nothing), and only while the account still has that email. The account page shows **Confirm your email** and **Send the link again**, three an hour at most. With `admin`, the account page says an administrator approves new accounts, and `/admin/accounts` has **Approve** beside each waiting one (its standing reads `pending`). Either way an administrator can approve one there, or on the server `wasp account held` lists the waiting accounts and `wasp account approve <email>` lets one post. `none` lets a new account post at once; switching to it later doesn't release the accounts already waiting, so approve those. Every step is an `audit` line (`email_confirmed`, `confirm_link_sent`, `account_approved`).
- A bot check that never leaves the server: a field people don't see, which form-filling bots fill in, and a sealed ticket saying when the form was shown. A form sent back in under three seconds is a bot's, and one older than two hours has expired.
- The same answer whether or not the email has an account, so the form never tells anyone who is here. The password is hashed either way, so the answer takes as long.
- The realm's boot account can't be signed up for, and names like `admin` or `support` are refused.
- An `audit` line for every account made and every refusal.

With `[mail]` set, with or without open sign-up, the sign-in page links to `/forgot`. It mails a link to set a new password, through the server's own `sendmail`. The answer is the same whether or not the email has an account, and the mail goes out after the answer. A link works for an hour, and only once: setting the password, here or anywhere else, ends every older link. It also ends the account's sessions and open sockets. Five requests an hour from one address. One email gets at most three mails within an hour from browsers that haven't signed in to the account before, and three more from browsers that have. Only a mail `sendmail` takes counts, and `sendmail` gets 30 seconds to take one before it is stopped and the mail counted as not sent. Each count rolls over the hour a link works, so when an email's count is full, a link from an earlier mail still works, and the page says so to everyone. The whole site's reset mail has a budget too, one for the whole process whatever its host profiles: `mail.reset_per_hour` for an email's second and third mails, `mail.reset_most_per_hour` for all of them, each email's first in the hour included, and `mail.reset_known_per_hour` for browsers that have signed in before, which other browsers never use. When that one is full, a known browser's request is counted with other browsers', under their rules. At 80% of `mail.reset_per_hour` `/admin/status` shows it on the **Mail** line, and a `warn` line says so, once an hour at most; reaching `mail.reset_most_per_hour` is a `warn` line at once, and filling `mail.reset_known_per_hour` once an hour at most. Past a budget, a request gets the same page and no mail. Every request and reset is an `audit` line. The boot account gets a link only when its email is a real address: not a domain kept for examples and tests (`example.com`, `.example`, `.test`, `.invalid`, `.localhost`) or a private one (`.local`, `.internal`, `.lan`), since a made-up domain may one day be someone else's. Otherwise `wasp password` on the server sets it, and each start says so in the log. A theme without `forgot.html` or `reset.html` gets the admin theme's; the sign-in page links to `/forgot` through `page.site.forgot`, empty without mail.

```toml
[mail]
from = "Chat <no-reply@chat.example.com>"
# sendmail = "/usr/sbin/sendmail"
# bounces = "/home/chat/mail"
```

A mail that doesn't arrive should never leave someone stuck without anyone knowing. `/admin/status` has a **Mail** line: the last mail sent, or **Mail is failing** with the reason when `sendmail` refused one or a mail came back. Bounces are read from the mailbox the sender's bounces go to (`mail.bounces`, a Maildir; on a cPanel account `~/mail` is found by itself), only the ones for this site's own mail, from the last seven days. A few minutes after each mail the box is looked at once more, and a new bounce is a warning in the log. The check-your-email notice and the account page tell people to look in spam, and that the site's admins can approve them. `wasp check`, and the boot, warn when the server's address has no reverse DNS name, or a name that doesn't point back to it, since big mail providers refuse mail from such a server.

### Contact form

A profile with `contact = true` has `/contact`: a name, an optional email for an answer, and a message of up to 5,000 characters. Nothing is mailed. The message waits on the site, and an administrator reads it at `/admin/contact` (linked from the admin pages), the newest first, with who sent it if they were signed in, and marks it **Done**, which deletes it. It has the same protections as sign-up:

- Five messages an hour from one address (an IPv6 address counts by its /64), and 30 an hour for the whole site, a burst of that many and then one at a time. Past either, the form says so with `429` or `503` and `Retry-After`, and keeps what was typed.
- The same bot check as sign-up. A bot is thanked like a person and nothing is kept.
- At most 500 messages wait at once; past that the form says the site can't take messages now.
- An `audit` line for every message kept (`contact_received`), every refusal past the typos, and every one marked done (`contact_done`).

A theme without `pages/contact.html` gets the admin theme's form; `themes/default` has its own.

### Forms

A site can declare its own forms, a waitlist or an application, each with the fields it needs. On a site without host profiles they go in `[form.<name>]`; with profiles, in the profile as `[host.<name>.form.<name>]`. Submissions are kept in the nex-db database, so a form needs `[auth] store = "nex"`.

```toml
[form.dealer]
path = "/dealers/apply"        # default: /form/<name>
title = "Dealer early access"  # default: the form's name
intro = "Tell us about your dealership."
submit = "Request access"      # the button; default: Send
thanks = "Thank you. We'll be in touch within two business days."
template = "form-dealer"       # default: form
per_address = 5                # submissions an hour from one address
per_hour = 30                  # submissions an hour for the whole form
keep = 2000                    # the most submissions kept (up to 10,000)
notify = ["sales@example.com"] # mailed about each submission (up to 5)
confirm = "email"              # the email field that gets a receipt
opt_in = false                 # true: held until the sender confirms

[form.dealer.fields.business]
type = "text"
label = "Business name"
required = true
order = 1

[form.dealer.fields.email]
type = "email"
required = true
order = 2

[form.dealer.fields.brands]
type = "multi"
label = "Brands you carry"
options = ["MTI", "Cigarette", "Outerlimits", "Other"]
order = 3

[form.dealer.fields.consent]
type = "bool"
label = "You may contact me about the program"
required = true
order = 4
```

Fields take the types of `[content.fields.*]` (text, textarea, url, number, bool, date, select) and three more: `email`, `tel`, and `multi`, any number of its options. A required `bool` must be checked. Up to 16 forms a site and 32 fields a form.

The page shows the form with the theme's `form` template, or the one `template` names (`form-<name>`). A theme without it falls back to its own `form`, then to the built-in page. The template reads `page.declared`: `title`, `intro`, `action`, `csrf`, `ticket`, `submit`, `error`, `sent`, `thanks`, and `fields`, each with `name`, `label`, `kind`, `value`, `required`, `help`, `error` and `options`. Fields post as `f_<name>`, and a `multi` posts one `f_<name>` for each option picked.

A submission is checked field by field. A field that's wrong says why next to it, and everything typed stays. A good one is kept and the visitor lands on `<path>?sent=1`, where the thanks stand in for the form. It has the contact form's protections: the per-address and per-form limits above, the same bot check (a bot is thanked and nothing is kept), the `keep` cap, and an `audit` line for each submission kept (`form_received`) and each refusal past the typos.

With `[mail]` set up, `notify` mails each submission kept to the addresses it lists, every field in the order the form shows them, with a link to the form's admin page. `confirm` names one of the form's `email` fields, and that address gets a receipt: the form's title as the subject and its `thanks` as the text. The receipt never holds what the visitor typed, so nobody can use the form to send their own words to someone else. Both are refused at the start without `mail.from`.

`opt_in = true` (with `confirm`) asks the sender to confirm their address. The submission is kept as `unconfirmed`, and the receipt carries a link that works for seven days. The link opens a page with a **Confirm my address** button, so a mail scanner that opens links confirms nothing. The button moves the submission to `new`, sends the `notify` mail, and shows `confirmed` (default "Thank you: your address is confirmed."). Until then the team isn't mailed. A theme's form template shows the button when `page.declared.confirm` is set (post it as `t`, with `csrf_token`, to `<action>/confirm`) and the `confirmed` text when `page.declared.confirmed` is.

Administrators read submissions at `/admin/forms` (linked from the admin pages): each form with how many it keeps and how many are new, then a form's own page, the newest first, which can show all of them or one status. Each submission has a status, `new` when it comes in (`unconfirmed` first on an `opt_in` form), then `contacted`, `onboarded` or `closed`, set from the list, and a delete button. **Download CSV** gives the list as shown, one column for each field, with a `multi`'s options joined by `; `. A cell a spreadsheet would read as a formula starts with `'`. Every status change, delete and download leaves an `audit` line (`form_status`, `form_deleted`, `form_exported`), and so does each confirmation (`form_confirmed`).

### Sign-in settings

Every key here is read again on a reload. A value under its floor stops the boot, or refuses the reload (the running settings stay).

| Key | Default | Meaning |
|---|---|---|
| `auth.password.min_length` | 12 | the shortest password (at least 8) |
| `auth.password.max_length` | 128 | the longest password (the minimum to 1024) |
| `auth.password.require_upper`, `require_lower`, `require_digit`, `require_symbol` | false | a password must hold that kind of character |
| `auth.mfa.enabled` | false | two-step sign-in is offered (needs the `mfa` feature) |
| `auth.mfa.mode` | `optional` | `off` (not offered), `optional`, or `required` (set up at the next sign-in; needs `enabled`) |
| `auth.mfa.methods` | `["totp"]` | the second steps; `totp` is the only one |
| `auth.mfa.remember_device` | `30d` | how long "don't ask on this device" lasts; `0` never offers it (at most `400d`) |
| `auth.mfa.every_login` | false | a code at every sign-in, even on a remembered device |
| `auth.mfa.recovery_codes` | 10 | recovery codes shown when two-step sign-in is turned on (0 to 10) |
| `auth.session.idle` | `7d` | a session ends after this long unused; `0` for no idle limit (else at least `1m`) |
| `auth.session.absolute` | `30d` | a session ends this long after sign-in (`1m` to `400d`) |
| `auth.session.max_concurrent` | 50 | the most sessions an account holds; a new sign-in past it ends the oldest (0: no cap) |
| `auth.session.recheck` | `1m` | how often a member's session reads its roles and standing again (`1s` to `1h`); an editor's or administrator's session reads them on every request, and a change made here holds at once |
| `auth.session.page_sessions` | 100 | the most sessions the security page lists, newest first, then how many more there are (1 to 1000) |
| `auth.session.page_keys` | 100 | the most API keys the security page lists, then how many more there are (1 to 1000) |
| `auth.hash_memory` | 268435456 (256 MiB) | the memory password checks may hold at once, in bytes (one check's worth to 16 GiB). Each check (Argon2id) holds its memory cost and a little more, about 20 MiB, so this and `gateway.cpu_threads` together set how many run at once: the pool's threads less a quarter kept for saves, and no more than this holds. A sign-in past the limit is answered 503 at once, and a `warn` line says how many were, once a minute while it lasts |
| `auth.lockout.attempts` | 10 | wrong passwords or codes for one account within `window` that lock it (1 to 20; never off). From 3 up, wrong passwords are counted per email first, in two counts: one shared by browsers that haven't signed in to the account, and one shared by the browsers that have (and its signed-in pages), the two together one short of `attempts`; with the default 10, five and four. A wrong app code counts in the second. A wrong one counts for `window` and a minute more. Past its count a password or code is answered as a wrong one |
| `auth.lockout.window` | `15m` | the window `attempts` are counted in (at least `1m`) |
| `auth.lockout.duration` | `15m` | how long a lockout lasts (at least `1m`) |
| `auth.lockout.address_attempts` | 10 | sign-in attempts (and password changes) one address may make within `address_window`; an IPv6 address counts by its /64 |
| `auth.lockout.address_window` | `10m` | the window `address_attempts` are counted in |
| `auth.lockout.account_sign_ins` | 30 | sign-ins one account may complete within `account_window` (1 to 100000). Only a sign-in with the right password (and the right code, with two-step sign-in) counts; past it, the answer is 429 until the window ends |
| `auth.lockout.account_window` | `1h` | the window `account_sign_ins` are counted in (`1m` to `1d`) |
| `auth.lockout.password_changes` | 5 | password changes one account may try within `password_window` (1 to 1000); each one counts toward `address_attempts` too. A change answered busy, or refused while sign-in to the account is locked, doesn't count |
| `auth.lockout.password_window` | `1h` | the window `password_changes` are counted in (`1m` to `1d`) |
| `auth.lockout.security_loads` | 20 | loads of the security page (which lists the sessions and API keys) one account may make a minute (1 to 10000); past it, a load is answered 429 |

A browser remembers which accounts it has signed in to (at most four) in a sealed cookie, `__Host-nexseen`. It only picks which count a wrong password goes to, and never skips a password or a code. An entry stops counting once the account's password, two-step setting or sessions change elsewhere (a password change, a reset, signing out everywhere), and the browser that made the change gets a fresh one.

The counts behind these limits are kept in memory, so a restart starts them again. A lockout already in force stays through a restart, and ends when its time is up or when the account's password is set (a reset, or `wasp password`).

A role can have its own password, two-step and session keys (all but `recheck`, `page_sessions` and `page_keys`) in `[auth.role.<role>]`, for `member`, `editor` and `admin`. An account with several roles gets the strictest value of each:

```toml
[auth.mfa]
enabled = true

[auth.role.admin.mfa]
mode = "required"
remember_device = "0"

[auth.role.admin.session]
idle = "1h"
```

Times take `s`, `m`, `h` or `d`. With `auth.store = "gatekeeper"` these tables stop the boot: they are for nex-db accounts.

Guests' copies of the content pages (`/`, posts and pages) are kept in memory and answered before the site runs, for up to 60 seconds, and every save, rename or removal, and every theme reload, drops them at once. A page that was being made while the content changed is never kept, so cached pages follow a publish at once. Signed-in visitors, queries and pages with a form are always served fresh.

Saves go through the content store, so use a durable one (`content.store = "nex"` or `"bison"`) or the edits end with the process.

### The master secret

`gate.key` is the site's master secret: 32 bytes, owner-only, made on the first run. The sign-in keys, the forms' CSRF key and the chat's notification key come from it. With nex-db, so does the database's root key, which seals the account records and the sign-in data in the database. The database folder and the backups hold no key of their own, so the database doesn't open without the master secret. **Lose it and the accounts are lost, and the content with them.** Pages, posts and chat messages are sealed in the database too, under keys from the same root key. A database written before that is sealed at its first start or by `wasp db upgrade`, which says how many values it sealed; the pass then rewrites the database's files and overwrites the ones it replaces, so the database folder keeps no copy from before (a copy-on-write file system, an SSD or a snapshot can still keep old blocks), and a pass stopped halfway is finished by the next start. The paths records are kept under (a page's address, and in chat who is in which conversation, who blocks whom), the values of unique fields and the groups lists are read by (type, author) are kept as keyed digests, under a key from the same root key: a copy of the files shows which records share one, not what it is. A database from before that is moved over at the first start of this version. What stays readable: ids, the dates lists are sorted by, and sizes and counts. Files sent in chat and the pictures in posts are sealed too, each under a key of its own from the master secret, in a file whose name says nothing of it (see Messenger): a copy of `blobs.path`, its backups or a remote store behind it hold no file in the clear, and don't show which files are the same as one someone already has. Files kept before that are sealed at the first start of this version or by `wasp db upgrade`. Each of these is a one-way change to the database's files, made the same way. The pass rewrites the database's files, as above. The backup in `backup.path` from before still holds what the change hid, and so do the older ones kept beside it (`nex.<time>.old`), so the pass puts them all aside in `backup.path/before-sealing` or `backup.path/before-keying` and the next backup begins a new one. A database once changed opens only with this version or later. So after the upgrade that changes it, the previous build goes back only on the database the backup from before holds: a `wasp upgrade` whose restart fails does that by itself, and `wasp rollback --restore-before-upgrade` does it by hand (plain `wasp rollback` refuses; `--restore-before-sealing` still works). Either one puts that backup in place of the database, keeps the changed database beside it as `<nex>.sealed-<time>` or `<nex>.keyed-<time>`, and says loudly that what was written since the upgrade is lost. The `RESTORE` file in the folder names the backup that undoes the last upgrade. To go back by hand on another machine, `wasp restore <backup.path>/before-keying <new data folder> --secret <file>` (or `before-sealing`). Destroy those folders once you no longer need to (`wasp check` warns while they are kept). nex-db says when the files still hold what a change hid, and a backup carries that, so a database restored from one is finished at its first start too. When nex-db asks for a rewrite wasp has no reason for (the first start on this version reports it for every database that holds content), the files are rewritten once and no backup is put aside. Sealing the files sent in chat and the pictures is the same kind of change, with two differences. It puts aside the backup's copies of the files (`backup.path/blobs`, into `backup.path/before-file-sealing`), not the database's backups, which hold no files. And going back loses nothing: `wasp rollback` (no flag needed) and a `wasp upgrade` whose restart fails unseal the files in place for the previous build. `wasp secret rotate` seals every file again under the new secret before the new one takes the old one's place.

Devices bound to accounts are this kind of change too, made ahead of time. A device bound to an account is a public key the device keeps the private half of (P-256 or Ed25519), and once a database holds one, only this version or later opens it. So it is off until a site asks for it, in a build with the `devices` feature: `wasp db devices --stop` makes the database ready for devices before any is bound. An upgrade or a start never does it, and there is no setting for it, so a build put back by `wasp rollback` finds nothing in `wasp.conf` it doesn't know. That pass stops the running wasp, rewrites the files, puts the backups from before aside in `backup.path/before-device-binding` (with its `RESTORE` file), and marks the previous build so it isn't put back by itself. Nothing binds a device before it. Going back works as it does after sealing: `wasp rollback --restore-before-upgrade` puts the backup from before in place, keeps the database as it was beside it as `<nex>.readied-<time>`, and what was written since is lost. On a running site, `wasp account device bind <email> <key hex>`, `wasp account device list <email>` and `wasp account device remove <email> <device id>` bind, list and remove an account's devices; removing one ends the sessions bound to it.

Once the database is ready for devices, every page of the site loads `/_device.js`, and a browser that signs in is bound to itself. On a page with a password field the script makes a P-256 key with WebCrypto, one that can't be read out of the browser, keeps it in IndexedDB, and sends its public half with the sign-in. The session that sign-in opens holds only while the browser signs a fresh challenge with that key. The script does that right after signing in and every few minutes after, and the person never sees it. Each proof also replaces the session's token, and the old one is refused from then on, so a copy of the session cookie taken somewhere else stops working at the browser's next proof, a few minutes at most, even while the browser stays open. Forms already open keep working, since they belong to the session and not to its token, and chat moves to a new connection without a notice. A proof that fails while none holds ends the session, and the browser is shown a page that says so. A browser without WebCrypto signs in as before, unbound, and the audit file says `device_unbound`. Signing in again from the same browser keeps its device; an account keeps 32 devices at most, and past that its oldest goes.

Keep a copy offline:

```bash
./wasp secret export /home/you/site-secret.key
```

This writes the secret to a new owner-only file and prints nothing of it. It refuses a place inside the data folder or the database's folder, and (on Unix) a folder other accounts can open. Copy the file off the server, to a password manager or a drive you keep somewhere safe, then delete it from the server. `wasp check` warns until there has been an export, and again once the secret is newer than its last export. It keeps only the time of the export, never the key.

By default the secret sits beside the database. Set `auth.secret` to a place outside the data folder (`/home/you/.config/wasp/gate.key`, say) and wasp moves it there the next time it starts, so a copy of the data folder, or a backup, has no key in it. `wasp check` warns while the secret is in the database's folder. An old backup made before the move still has the secret in it: destroy it once a new backup has been made.

To replace the secret, for example after someone may have seen it:

```bash
./wasp secret rotate --stop
```

`--stop` stops the running site first (Unix); without it, stop the site yourself. The new secret is written beside the old one, the database is re-keyed to it, and only then does it take the old one's place. If the command is cut short after the re-key, the next start finishes the job. Sessions stay signed in. A device remembered for two-step sign-in is asked for a code once more, forms opened before are refused once, and browsers with chat notifications on get them again the next time they open the chat. Export the new secret straight away: the old export no longer opens the database.

What it doesn't protect against: anyone who can read the server's disk as the site's account, or as root, can read the secret as well. A full disk image, or a hosting backup of the whole account, holds the secret and the database together. The master secret keeps a copy of the data folder or of wasp's own backups from opening the accounts on its own, and nothing more.

## Import content

With a durable store (`content.store = "bison"`), posts and pages come in from files. Stop the server first: the store allows one process at a time.

```text
<folder>/posts/<slug>.md     title, date (YYYY-MM-DD), summary; a blank line; the body
<folder>/pages/<slug>.md     title, summary; a blank line; the body
```

The search and sharing fields are header lines too, by the names above (`description: One line for search results.`), and so are the custom fields, with `f_` in front of the name (`f_author: Ann`).

```bash
cargo run -p wasp -- import ./content
```

Each file is validated and escaped like any save (the body is plain text, blank lines between paragraphs); a file that does not pass is reported and skipped, and a slug already in the store is replaced.

```text
themes/default/pages/    base, home, post, page, sign-in, account   (view: page)
themes/default/errors/   error, error/404         (view: error)
themes/default/static/   site.css, favicon.svg    (served under /theme/; these two also under /_v/<hash>/)
```

Every page view has `page.head`, with the search and sharing fields already filled in from their fallbacks: `title`, `description`, `canonical`, `robots`, `og_type` (`article` for a post), `og_title`, `og_description`, `og_image` and `twitter_card`. A theme writes each one into its `<head>` as it is, and leaves out the empty ones. The default theme's `base.html` shows how.

The admin pages (`/admin` and below) have their own theme, built into the binary, so they work whatever the site theme is, and a site theme can neither restyle them nor put anything into them. They are sent with a stricter content security policy than the site's (nothing inline, nothing from another origin, never framed). An install that wants its own admin theme sets `[admin] custom_theme = true` and names a folder in `[admin] theme`, shaped like the built-in one (`crates/wasp/admin/`: `pages/` with `base`, `list`, `edit`, and `static/`, served under `/admin/static/`). The sign-in form and the account page stay with the site theme: every visitor sees them. The security pages (password, two-step sign-in, the second sign-in step) use the admin theme.

## Error pages

A theme's error pages are `errors/error.html` and `errors/error/<status>.html` (`errors/error/404.html`). An error page reads `error`:
- `status`, `title`, `message` and `reference` (what a visitor quotes when they report it);
- `base`;
- `code`, the application's error code (`admin.unknown`, `content.unavailable`).

`[errors]` sets, per status, the message a visitor reads and the template that shows it:

```toml
[errors.404]
message = "Nothing lives at this address."
template = "error/gone"          # themes/<theme>/errors/error/gone.html

[errors.5xx]
message = "Something broke on our side. Please try again in a minute."
```

A key is a status from 400 to 599, or `4xx` or `5xx`, and a status's own entry wins over its class. A key for any other code, an unknown setting, or a template the theme doesn't have stops the boot, or refuses the reload. The table is read again on every reload.

A request under `/admin` always gets the admin theme's error page (built in, or `errors/` in a custom admin theme), never the site theme's.

A handler sends any status from 400 to 599 with its own message in one call. The message replaces the configured one for that request, and the code and message go to the log:

```rust
return Err(site::fail(cx, 410, "content.gone", "This post was taken down."));
```

A status outside 400 to 599 there is a 500 with the code `site.bad_status`.

## Log rules

`[log_rule.<name>]` writes a line for the requests that end with chosen statuses, with chosen fields, to the log or a file of its own:

```toml
[log_rule.server_errors]
codes = ["5xx"]
fields = ["client", "method", "path", "status", "code", "message", "user", "request"]

[log_rule.broken_links]
codes = ["404"]
fields = ["path", "referrer"]
destination = "file:/var/log/wasp/404.log"
rate = 20
```

| Key | Default | Meaning |
|---|---|---|
| `codes` | required | statuses (`"404"`) or classes (`"5xx"`), from 100 to 599 |
| `fields` | `client`, `method`, `path`, `status`, `code`, `request` | any of `client`, `method`, `path`, `query`, `status`, `code`, `message`, `user`, `user_agent`, `referrer`, `request` |
| `include_query` | false | the query is written only when this is true, whatever `fields` says |
| `destination` | `log` | `log` (info for 1xx to 4xx, warn for 5xx) or `file:<path>` (one JSON line per request, owner-only) |
| `max_size` | 10485760 | a file's size before it is rotated (to `<path>.1`, `<path>.2`, ...), in bytes: 64 KiB to 1 GiB |
| `keep` | 5 | rotated files kept, 0 to 100 |
| `rate` | 100 | lines a second at most, `0` for no cap |

`client` is the address the door judges: the peer, or the forwarded address only when the peer is one of `gateway.trusted_proxies`. A forwarded header from anyone else is never written. `code` and `message` are what the site said (`site::fail`, or web-net's error code), `request` is the reference the visitor's error page shows, and `user` is the account id, never an email. The user agent and referrer are cut to 256 bytes and the query to 512.

Lines are written by the access log's thread, never by the worker serving the request. A line that can't be written in time is dropped and counted, and the rule's next line says how many were dropped (`dropped`). That covers a full queue, a rule over its rate, and a file that can't be written or rotated. The rules are read again on every reload, and a bad rule stops the boot or refuses the reload.

## API

With nex-db accounts, a site can have a JSON API under `/api/v1`. It is off until `[api] enabled = true`, so a site that doesn't use it doesn't expose it:

| Request | Who | Answer |
|---|---|---|
| `GET /api/v1/me` | signed in; a key needs `account:read` | the account: `id`, `email`, `roles`, `signed_in_with` (`session` or `key`), and a key's `scopes` |
| `GET /api/v1/posts` | anyone | the live posts, newest first (never a draft or a post scheduled for later): `posts`, `total`, `limit` (1 to 100, default 20) and `offset` |
| `GET /api/v1/posts/<slug>` | anyone | a post: title, summary, date, address, the body as HTML and as written, the search and sharing fields, the custom fields |
| `GET /api/v1/pages/<slug>` | anyone | a page, the same way |

A browser is signed in by its session cookie. A program sends a key:

```bash
curl -H "Authorization: Bearer <key>" https://example.com/api/v1/me
```

Keys are made and revoked on `/account/security`, with your password. A key has a label, its scopes and an expiry of 30, 90 or 365 days. Its text is shown once, on the page that made it. wasp never logs it or keeps it, and nex-db keeps only a keyed digest. A key acts with its account's roles cut down to its scopes, so it reads only what it was made for. It never reaches the account pages, the content editor or the admin pages, even when its account could, and it can't make more keys. Public content needs no scope. An account holds at most 20 keys. Changing the password or signing out everywhere revokes them all.

A request with a key is judged by the key alone. A key that is malformed, unknown, revoked or expired gets 401 `api.bad_key` on every API request, so a program knows at once that its key stopped working. A key whose account is disabled gets 403 `api.account_disabled`, from the very next request; a ban stops it the same way. A lockout from wrong passwords does not, so no one can break your programs by failing to sign in as you.

Errors are JSON, with the same code, message and reference an error page shows, and they go to the log the same way:

```json
{"status":404,"code":"post.unknown","message":"There is nothing at this address.","reference":"fa6e3a6d3ffd6269"}
```

An unknown address under the prefix is 404 `api.not_found`, and any method but `GET` is 405 `api.method`. What the gateway refuses before the site runs (429, 503) is a plain answer.

API requests run in the bulk lane, so under load they are refused before page views. Each caller has a budget of its own, `api.rate` requests a second in bursts of `api.burst`: an account (all its keys and its browser sessions share one), or a guest's address. Over it the answer is 429 with `Retry-After`, and no other caller slows down.

`[api] enabled = true` turns the API on and `[api] prefix` moves it. A host profile sets its own in `[host.<name>.api]`. With the gatekeeper there is no API.

## WebSockets

A site can hold WebSocket connections through the gateway. Only a route the site declares upgrades; any other request that asks to upgrade is an ordinary request. No route is declared by default. The messenger (below) declares one, and there is an echo route for tests and trials, in a build with the `ws-echo` feature:

```toml
[site]
ws_echo = "/ws/echo"
```

The caller is signed in as for a page: the session cookie, or `Authorization: Bearer <key>` for a program, in the realm the host picks, with the same standing checks. The route's rule is checked before the switch (the echo route takes a signed-in member; a key needs `account:read`), and a refusal is the HTTP status (401, 403), with nothing switched. A page may open one only from the site's own hosts (`Origin`); a request without `Origin` is not a browser and is judged by its credential alone.

While a connection is open it stays held to those rules. Disabling, banning or removing the account, a lower level, a password change and signing out everywhere end its connections at once, even idle ones; so do revoking one session or one API key. A connection is checked once more as it opens, so one whose session ended just before is closed then (1008). If the same visitor is still let in, but now with other rights, it closes with 1012 instead and the chat page simply connects again. After a first 1008 the chat page also tries once more at once before it goes to the sign-in page, because a session token replaced by a device check while the connection opens ends it the same way. Every `ws.recheck` the caller is checked again, so an expired session or key, or a role given or taken away, ends it too.

Each account may hold `ws.per_account` connections (then 429) and send `ws.rate` messages a second across all of them, in bursts of `ws.burst` (then the connection that went over closes with 1008), and a frame or message over its size is refused by the protocol (1009). The connection is pinged after `ws.ping` of quiet and closed if a second interval passes without a byte. It works through the Unix socket behind the start shim too.

## Messenger

With nex-db accounts, members can send each other direct messages, talk in groups, and meet in rooms. It is off until `[chat] enabled = true`. Then the site has a WebSocket route at `/ws/chat` and a page at `/chat` that uses it (the default theme has one; a theme without `pages/chat.html` gets the route only).

Files go in two steps. The page posts the file to `POST /chat/files` (multipart, `conversation` and `file`, with the page's `X-CSRF-Token`) and gets back `{"id","name","type","size"}`, then sends it as a span: `{"text":"<name>","marks":["file"],"file":"<id>"}`. A file is known by its first bytes, never by its name or the type the browser sent, and only the kinds in `chat.files.types` are taken. An upload must be to a conversation you can read, costs a send from the budgets, and counts toward your `quota_mb` until the message that sent it is deleted, which deletes the file too. Only the person who uploaded a file may send it, and only where they uploaded it (`chat.bad_file`). `GET /chat/files/<id>` serves it to whoever may read that conversation, never across a block they made: a picture as itself, shown in the page, and anything else only as a download (`Content-Disposition: attachment`), always with `nosniff` and a sandbox. A file in the blob store is sent as the client takes it, through one 64 KiB buffer, so a slow download of a large file never sits whole in memory, and with its length (`Content-Length`), so a browser shows its progress. Refusals answer `{"error":{"code","message"}}`: `chat.file_size` (413), `chat.file_type` (415), `chat.file_quota` (507), `chat.slow_down` (429, with `"retry_ms"` in the error and `Retry-After` in seconds), and 404 for a conversation that isn't yours or a site without files. On the chat page it's the paperclip (several files at once), files dropped anywhere on the page, or a picture pasted into the box. Up to ten go at a time, one after another, each with a line above the box that shows its progress and can cancel it; past the budget a file waits as long as `retry_ms` says and tries again. Each goes to the conversation it was sent from, even if another is open by the time it is done. Without this, a browser opens a dropped file itself and leaves the chat. The page makes a photo smaller before it goes, in the browser: at most 2048 pixels on its long side. A JPEG (or a phone's HEIC, where the browser reads it) is always written again as a JPEG, which leaves out what the camera kept in it, such as where it was taken. A PNG or WebP is only written again when it's larger than that. A GIF, and anything the browser can't read, goes as it is. Whatever sent it, the site also takes out where a photo was taken, the camera and other details from every PNG, JPEG and WebP it keeps, as for pictures in posts; any other file is kept exactly as it was sent. Pictures show in the conversation at most 320 by 260 pixels, and open whole in a new tab. Web addresses in a message are links (`nofollow`, opened in a new tab); the site never fetches them.

A file's bytes are kept apart from the database, under `blobs.path`, one file per distinct content (the same bytes sent twice are kept once). The database keeps the file's record and how many records point at each set of bytes; bytes nothing points at are deleted an hour later. Each file is sealed: encrypted under a key of its own, derived from the master secret and a random salt, in 64 KiB chunks that each open on their own, with its id sealed at the end so a file put in another's place refuses to open. A file changed on disk (a byte, a chunk dropped, moved or taken from another file) fails at the first chunk that doesn't open. When that chunk is past the start, the download has already begun: what was sent before it is the file's own bytes, and the connection is closed there, so the client gets less than the length it was promised and treats the download as failed. A file's name on disk is a keyed hash of its id. A `Range` request (a video seeking, a download resuming) reads only the chunks it covers, and gets `206` with its part. Sealing adds 112 bytes to each file and 16 to each 64 KiB, and quotas count what is kept. Backups copy only the ones they don't have yet, sealed as they are, into `blobs/` in the backup folder, and `wasp restore` puts them back beside the database: they open with the master secret, like the database. Files sent before this move there the first time they are read.

`search` looks for `q` (2 to 100 characters, case ignored) in the text of what you can read on this site: your private conversations and groups, and the rooms that keep their messages and that you may enter, only as far back as you could scroll in each, never a deleted message and never one by someone you blocked. `conversation` narrows it to one. It reads at most 5,000 messages, the most recently active conversations first and at most 1,000 in one, and says `"complete":false` when there was more it didn't read. A search costs a send from the budgets below. On the chat page it's **Search messages**; a match opens where it was said.

`save` keeps a message on your own saved list (at most 200), and `saves` lists them, the latest saved first, each with where it was said and when you saved it. Only a message you can read now is saved, and the list leaves out what you can no longer read (deleted, past the history you could scroll, by someone you blocked, or in a conversation you left) without dropping it, so it comes back if you can read it again. Nobody else sees your list. `locate` is how a link to one message opens (`/chat?m=<conversation>.<number>` on the chat page): it answers only someone who can read that message. On the chat page, **Save** and **Link** sit with a message's other buttons, and **Saved messages** in the side panel opens the list.

On the chat page, Ctrl+K (Cmd+K on a Mac), or **Jump to a room or person** in the side panel, opens a box that finds a room you're in, a private conversation or someone in your rooms by name (those that begin with what you type first, then unread ones). Someone you blocked shows greyed and opens their profile, never a conversation. It searches only what the page already has and sends nothing until you pick one.

**Forward** under a message's menu sends a copy to another room you're in or one of your private messages, with a "Forwarded from" line naming who wrote it first. It never says where the message came from. Mentions in it don't call anyone again, a file in it goes along (shared, not stored twice, and counted toward the forwarder's files), and changing or deleting the original leaves the copy as it was.

**Polls.** A send with `"poll":{"options":[..],"multi":false,"minutes":60}` asks the message's text (up to 300 characters) as a question with 2 to 10 answers (each up to 80 characters), one choice or several, ending after `minutes` (up to 30 days) or when it is ended. `vote` (`"choices":[0,2]`, or none to take the vote back) gives each account that can read the poll now one vote it may change until the poll ends (the end is checked under the conversation's lock, so a vote that arrives as it ends is refused), and `close_poll` ends it early (its author, or whoever moderates the place). Every message carries the counts, and the reader's own choices; nobody is ever told who chose what, and the poll says it is anonymous. The counts go out to everyone at most every half second for each poll, however many votes come in, so votes can't flood a room, and a removed account's vote stops counting. A poll goes through everything a send does (presence, mutes, slow mode, the word filter on the question and the answers, blocks, budgets and quotas), a vote costs a send, a poll holds at most 1,000 voters, and a poll is never edited, forwarded, a reply in a thread or in a room that keeps no messages. The chat page has a 📊 button beside the message box.

**Set a status** in the side panel (or on your own profile card) shows a few words and an emoji beside your name to the people in your rooms: in the room's list, under Recently here and on your profile card. Quick picks fill it in, and it clears itself after the time you choose (30 minutes up to this week) or stays until you clear it. Someone you blocked, or who blocked you, never sees it.

In a room, whoever a message mentions hears it wherever they are: `{"op":"mentioned","conversation":..,"name":..,"message":..}` on each of their connections, unless they blocked the writer or may not enter the room. A room that keeps its messages keeps the count for them too, and their next connection gets `{"op":"mentions","items":[{"conversation":..,"name":..,"count":n,"last":n}]}` after its conversations; `read` on the room clears it. The pushes come out of the writer's budget below. On the chat page, typing `@` offers the people in the room (or the other side of a private conversation), a mention of you is highlighted, and a room where you were mentioned shows `@n` until you open it.

Whoever keeps a room (its owner, its moderators, and a site admin outside private rooms) can call on everyone with `@here` (whoever is in the room now) or `@room` (also everyone on a private room's list and its moderators, there or not), written as a word in the message's plain text. Each person called gets the same `mentioned` push with `"everyone":"here"` or `"room"`, and a room that keeps its messages keeps the count, as for a mention. It's at most once a minute per room; a second call within the minute is sent as a message and calls nobody. From anyone else, `@room` and `@here` are only words. Blocks hold, and someone the message also names is told once. On the chat page, `@` offers `@room` and `@here` to whoever keeps the room.

The chat page shows how many new messages wait beside each room and private conversation, and `@n` beside a room where you were mentioned. Under **Alerts** you can also have what's addressed to you, private messages and mentions of you (not every line in a room), counted in the tab's title, like `(3) The chatroom` (**Title**), a short chime when one arrives while you're looking elsewhere (**Sound**), and with **Desktop** (the browser asks first, and a first notification shows it works) a notification for each while the tab is in the background or the window is behind another. If the browser blocks notifications for the site, **Desktop** shows as struck through and says how to allow them again; a permission taken back in the browser's settings turns it off the next time you come back to the page. All three start off, and the choices stay in the browser. **Look** picks light, dark, or as the device is set (the default), for the sign-in pages too.

Beside **Leave**, each conversation has its own alerts: **All**, **Mentions** (a room's default: only what names you) or **Off**; a private conversation starts on **All**. Opening a conversation with new messages puts a **New** line above the first one, and while that line is above the screen a button jumps up to it, fetching older pages when needed. What you started to write stays in the box per conversation, through a switch or a reload of the tab. In an empty box the up arrow edits your last message.

With `[mail]` set up and a host to link to, people also get email about what they miss. A private message or a group message to someone with no chat connection open, or their name in a room that keeps its messages, waits `chat.mail_after_minutes` (15). If they still haven't read it by then and still aren't back, one short email goes out saying who wrote and where, never what, with a link to the chat. There's no second email until they've been back, and never two within an hour. A conversation they muted (the `mute` op), someone they blocked or muted, and an account that turned **Email alerts** off on its account page (`POST /account/chat-mail`, `on=1` or `on=0`) send none. It's on for every account until they turn it off. Every email also has a one-click way out: a `List-Unsubscribe` header with an https link and `List-Unsubscribe-Post: List-Unsubscribe=One-Click` (RFC 8058), and the same link in the text. Opening the link (`GET /chat-mail/off?t=`) only shows a button, so a mail scanner changes nothing. A POST to it, from that button or a mail program, turns the emails off without signing in. A link works for 180 days and only turns emails off. Set `mail_after_minutes = 0` to send none at all, for example until the server's mail passes the big providers' checks (reverse DNS, SPF, DKIM). What waits is kept in memory: a restart forgets it, and they still see it all in the chat. Each email sent is an audit line, `chat_mail_sent`, and each switch `chat_mail_changed`.

Under **Online**, **Recently here** lists who wrote in the room lately but isn't in it now, with when they were last on the site. wchat also brings a **Help** page (`/help`), linked from the chat, that an admin can change in the editor like any page.

While you write, the others in the conversation see `Ann is typing…` above the box: the page says so at most every few seconds, and the line goes after six quiet seconds or with the message. After five minutes with no key, click or touch on the page, or with the tab hidden that long, the people in your rooms see you as away (a hollow dot beside your name) until you're back.

```toml
[chat]
enabled = true
max_length = 4000      # characters in one message
max_conversations = 500  # conversations one account may start
max_messages = 100000  # messages one account may keep sent; 0 for no cap
rate = 5               # sends a second, per account
fanout = 2000          # deliveries a second, per account
edit_minutes = 15      # how long its author may edit a message; 0 for never
delete_minutes = 0     # how long its author may delete one; 0 for any time
mail_after_minutes = 15  # mail someone away about what they missed; 0 for never

[chat.files]
max_kb = 4096          # the largest file; 0 turns files off
quota_mb = 100         # files one account keeps
types = ["image", "pdf", "zip", "text"]

[chat.group]
max_members = 200
invite_days = 14

[chat.rooms]
categories = ["general", "help"]
filter = []            # words no room allows
max_present = 1000     # people in one room at once

[chat.role.member]
page = 50              # messages in one page of history
history = 1000         # how far back a member can page; 0 for all
groups = true          # whether members may start groups
```

With host profiles, each profile takes `[chat]`'s switch and path unless its own `[host.<name>.chat]` sets `enabled` or `path`, so one profile can have the messenger and another not. Profiles in the same realm share its conversations.

`[chat.role.editor]` and `[chat.role.admin]` take the same keys. By default a member pages 50 at a time and 1,000 messages back, and editors and admins 100 at a time with no limit. An account gets the most its roles allow.

A browser connects with its session cookie. A program connects with `Authorization: Bearer <key>`, and the key needs the `chat` scope (made on `/account/security` like any other key). A guest gets 401 and a key without the scope 403, before anything is switched.

Every frame is one JSON object with an `op`. Account and conversation ids are 32 hex characters.

| Send | Answer |
|---|---|
| `{"op":"conversations","after":".."}` | `{"op":"conversations","me":..,"after":..,"items":[..],"more":".."}`, 50 at a time, the most recent first; each item has `id`, `members`, `last`, `at`, `read`, `unread` and `muted`. `more` is the `after` for the next page, or `null`. The first page is sent on connect too, so a member who was away sees what is new |
| `{"op":"open","with":"<account>"}` | `{"op":"conversation","id":..,"members":[..]}`; two accounts have one conversation, so opening it again gives the same id. It shows in the other's list once it has a message |
| `{"op":"history","conversation":..,"before":n,"limit":n}` | `{"op":"history","conversation":..,"messages":[..],"more":n}`, oldest first; `before` and `limit` are optional, and `more` is the `before` for the next page back, or `null` |
| `{"op":"send","conversation":..,"body":[..],"nonce":".."}` | `{"op":"sent","nonce":..,"conversation":..,"number":n}` |
| `{"op":"edit","conversation":..,"number":n,"body":[..],"nonce":".."}` | `{"op":"saved","conversation":..,"number":n,"nonce":..}` |
| `{"op":"delete","conversation":..,"number":n}` | `{"op":"removed","conversation":..,"number":n}` |
| `{"op":"react","conversation":..,"number":n,"emoji":"👍","on":true}` | `{"op":"reacted","conversation":..,"number":n,"emoji":..,"on":true,"count":n}` |
| `{"op":"send","conversation":..,"thread":n,"body":[..],"nonce":".."}` | a reply in the thread under message `n`: `{"op":"sent",..}`, as any send |
| `{"op":"thread","conversation":..,"parent":n,"before":k,"limit":n}` | `{"op":"thread","conversation":..,"parent":n,"message":..,"replies":[..],"more":k,"following":true}`, oldest first; without `before` it also follows the thread and marks it read |
| `{"op":"follow","conversation":..,"parent":n,"on":false}` | `{"op":"follow","conversation":..,"parent":n,"on":false}` |
| `{"op":"thread_read","conversation":..,"parent":n}` | `{"op":"thread_read","conversation":..,"parent":n}` |
| `{"op":"read","conversation":..,"number":n}` | `{"op":"read","conversation":..,"member":..,"number":n}`, with the marker as it stands (it never goes back) |
| `{"op":"search","q":"..","conversation":..}` | `{"op":"found","q":..,"items":[{"conversation":..,"kind":..,"name":..,"message":..}],"complete":true}`, newest first, at most 50 |
| `{"op":"save","conversation":..,"number":n,"on":true}` | `{"op":"save","conversation":..,"number":n,"on":true}`; `"on":false` takes it off. At most 200 (`chat.full`), only a message you can read (`chat.no_message`) |
| `{"op":"saves"}` | `{"op":"saves","items":[{"conversation":..,"kind":..,"name":..,"message":..,"at":ms}]}`, the latest saved first |
| `{"op":"locate","conversation":..,"number":n}` | `{"op":"located","conversation":..,"kind":..,"name":..,"message":..}` when you can read it, else `chat.no_message` or `chat.not_a_member` |
| `{"op":"mute","conversation":..,"on":true}` | `{"op":"muted","conversation":..,"on":true}` |
| `{"op":"block","account":..,"on":true}` | `{"op":"blocked","account":..,"on":true}` |
| `{"op":"report","account":..,"reason":".."}` or `{"op":"report","conversation":..,"number":n,"reason":".."}` | `{"op":"reported","account":..}`: sent to the site's admins (see [Reports](#reports)) |
| `{"op":"typing","conversation":..}` | no answer; the others in it with a connection open get `{"op":"typing","conversation":..,"account":..}`, at most once in 3 seconds from one account in one conversation |
| `{"op":"away","on":true}` | no answer; everyone in a room with you gets `{"op":"away","account":..,"on":true}`. Away ends with your last connection |
| `{"op":"names","accounts":[..]}` | `{"op":"names","items":[{"account":..,"name":..}]}`: the names accounts show others (the one they signed up with, else the part of the email before `@`), up to 100 at a time; an account it does not know is left out |
| `{"op":"seen","accounts":[..]}` | `{"op":"seen","items":[{"account":..,"online":true}, {"account":..,"at":ms}]}`: who of them has the chat open, and when the others last closed it, up to 100 at a time; an account never here, gone, or that blocked you is left out |
| `{"op":"profile","account":".."}` | `{"op":"profile","account":..,"name":..,"fields":[{"name":..,"label":..,"type":..,"value":..}]}`: a member's card, with only the [profile fields](#profiles) that have a value and that others may see (your own card has them all); `chat.no_account` for anyone others can't write to |

Chat settings take effect at once: after the answer to a block, a mute, a status or a change to a group, every later message, list and look follows it.

A message is `{"conversation","number","author","at","body"}`: messages are numbered from 1 in each conversation and `at` is milliseconds since 1970. An edited message also has `edited`, when it was last edited, and a deleted one has `deleted` (`"author"` or `"moderator"`) and an empty body: it keeps its number and its place, and its text is gone from the database. Every open connection of each member gets `{"op":"message","message":..}` when one is sent, `{"op":"edited","message":..}` when one is edited, and `{"op":"deleted","conversation":..,"number":n,"by":"author"}` (or `"moderator"`) when one is deleted.

Only its author edits a message, within `chat.edit_minutes` of sending it, under the same rules as a send: the same marks and length, a room's mutes and words, and no edit across a block. Its author may delete it within `chat.delete_minutes` (any time by default). In a room its owner and moderators delete any message, and so does a site admin in a room that is not private; in a group, its owner and moderators. Every one of those deletes is an audit line, `chat.message_deleted`, with who did it, whose message it was, and where. An ephemeral room keeps nothing to change (`chat.not_kept`).

In a room, what an edit replaces is kept for the site's admins: `/admin/messages` shows each edited message's earlier versions under it, the oldest first, up to the last ten. So a message changed after it did harm still shows what it said. Private messages and groups keep no earlier versions, and deleting a message deletes them too.

Anyone who can read a message can react to it with any one emoji, one of each, and take it off again with `"on":false`. One emoji means a single picture, maybe with a skin tone, people or things joined into one (a family, a rainbow flag), a country's flag, or a keycap; text, or two emoji side by side, is `chat.bad_reaction`. A single emoji joins at most four pictures and takes at most 40 bytes. The same emoji with or without its variation selector (U+FE0F) is one reaction, kept in the form it was first given. A message holds at most 20 different reactions, and a 21st kind is `chat.reactions_full`. One person gives one message at most 5 of them; a sixth is `chat.reactions_mine_full`. A message with reactions has `"reactions":[{"emoji":..,"count":n}]`, in the order they were first given, and in history `"mine":true` on the ones the reader gave. Reactions from an account that was removed no longer count. On the chat page, **React** offers six (👍 ❤️ 😂 😮 😢 🎉) and **+** for the whole emoji picker. The six are stored as before, so an earlier build still reads them; it leaves the others out. The `reacted` answer goes to every connection of the person who reacted. Everyone who would hear a new message there gets the counts in batches, as with polls: `{"op":"reactions","conversation":..,"number":n,"reactions":[{"emoji":..,"count":n}]}`, at most once every half second for a message however many reactions come in. A reaction follows a send's rules (a room's mutes, no reaction across a block in a direct conversation) and costs a send; one that changes nothing costs nothing and tells no one. One emoji on one message holds at most 1,000 people (`chat.reactions_full`). A deleted message has none. Too late is `chat.too_late`, someone else's message `chat.not_yours`, and with `edit_minutes = 0` every edit is `chat.no_edits`. An edit or a delete costs a send from the budgets below. The other member gets `{"op":"read",..}` when your read marker moves, but not across a block. A member who muted a conversation gets no pushes from it, but its history is the same. A connection that stops reading its pushes misses them: it is closed with 1013 at once, with the close handshake, and catches up when it connects again.

A reply goes in a thread under the message it answers: a send with `"thread":n`. It is a message like any other in the conversation, numbered with the rest, with `"thread":n` on it, and it follows every rule a send does: the budgets, the quotas, blocks, mutes, a room's words and its moderators. A reply to a reply goes in the same thread. The message it answers gets `"replies":n` and `"reply_at"` (when the last came) in history, and each new reply is pushed as `{"op":"message","message":..,"replies":n}` to everyone who would hear a message there. `thread` pages the replies like `history`. Whoever wrote the message, everyone who replied and everyone who opened the thread follows it (up to 100 people), until they turn it off with `follow`; a follower who did not write the reply gets `{"op":"thread_unread","conversation":..,"parent":n,"count":n,"last":n}`, and their next connection gets `{"op":"threads","items":[..]}` after the mentions, until they open the thread or send `thread_read`. Deleting a message leaves its thread readable under it. A thread holds at most 2,000 replies (`chat.thread_full`), and an ephemeral room keeps none (`chat.not_kept`). On the chat page, **Reply** opens the thread beside the conversation (over the whole screen on a phone). The modern layout shows the count under the message; the classic layout shows each reply where it came, with a link to its thread.

A body is a list of spans, never HTML: `{"text":"hello","marks":["bold"]}`, with `href` for a link. Members may use `bold`, `italic` and `link` (an `http(s)://` address or one on the site, never with a backslash). Editors and admins may also use `code`, `pre`, `quote` and `strike`. Anyone may mention someone: `{"text":"@Ann","marks":["mention"],"account":"<account>"}`, where the text starts with `@` and is at most 64 characters, and at most 20 people per message. A body holds at most 64 spans and `chat.max_length` characters, and no control characters but newlines. The page puts every span on the screen as text.

Each frame is checked on its own: the caller must be a member of the conversation (`chat.not_a_member`). You can write only to an active member of the realm, and a block in either direction stops opening and sending both ways. All of these get the same answer, `chat.cannot_write`, so it never tells whether an account exists or who blocked whom. Past a quota the answer is `chat.quota`. An error is `{"op":"error","code":..,"message":..}`, with the `nonce` when the frame had one. The `[ws]` budgets apply to the connection, and so do the standing checks: a disabled or banned account, a password change or a revoked key ends the connection at once, and a change of roles ends it at the next recheck, so the new limits apply when it connects again.

### Groups

A group is a conversation with a name, one owner, moderators and members. People join by invite only. The roles are the group's own: owning a group gives nothing on the site, and a site admin gets nothing special in someone else's group.

| Send | Who | Answer |
|---|---|---|
| `{"op":"create","name":".."}` | a role with `groups` (members, by default) | `{"op":"group","id":..,"name":..,"owner":..,"moderators":[..],"count":n,"settings":{..}}`; it counts as a conversation started |
| `{"op":"invite","conversation":..,"account":..}` | the owner and moderators, or any member with `members_invite` | `{"op":"invite",..}`; the account gets `{"op":"invited","conversation","name","by"}` |
| `{"op":"invites"}` | anyone | `{"op":"invites","items":[{"conversation","name","by","until"}]}` |
| `{"op":"join","conversation":..}` / `decline` | the one invited | the group's record / `{"op":"declined"}` |
| `{"op":"leave","conversation":..}` | a member | `{"op":"left"}`; an owner who leaves hands the group to the longest-standing moderator, else member, and the last one out deletes the group and its messages |
| `{"op":"kick","conversation":..,"account":..,"ban":true}` | the owner (anyone), a moderator (members) | `{"op":"kicked",..}`; the account gets `{"op":"removed"}`. A ban keeps it from being invited again until `unban` |
| `{"op":"role","conversation":..,"account":..,"role":"moderator"}` | the owner | `{"op":"role",..}`; `member` takes it back |
| `{"op":"transfer","conversation":..,"account":..}` | the owner | the group's record; the old owner stays as a moderator |
| `{"op":"settings","conversation":..,"name":..,"cap":n,"marks":"advanced","history":n,"before_join":true,"members_invite":true}` | the owner | the group's record, pushed to every member too; any key may be left out |
| `{"op":"members","conversation":..,"after":n}` | a member | `{"op":"members","items":[{"account","role","joined"}],"more":n}`, 100 at a time |
| `{"op":"group","conversation":..}` | a member | the group's record |

`history`, `send`, `read` and `mute` work in a group as in a direct conversation. A group's `cap` counts members and open invites together (50 by default, at most `chat.group.max_members`). With `marks = "advanced"`, an author may use the advanced marks only as far as their site role allows. A reader pages back as far as the smaller of the group's `history` and their role's, and a new member sees only what came after they joined unless the group sets `before_join`. Every member's connections get `{"op":"member","conversation","account","event","by"}` when someone joins, leaves, is kicked, changes role or becomes owner. Groups send no read receipts.

An invite is refused with the same `chat.cannot_write` as everywhere else when the account isn't an active member of the realm, is banned from the group, or has a block either way with whoever invites it. A block never takes anyone out of a group, but the blocker gets none of the blocked account's messages, live or in history. Kicks, bans, role changes, transfers and settings go to the log as audit lines, with account ids and never message text. Group ops on a direct conversation answer `chat.not_a_group`, and an op the caller's place doesn't allow answers `chat.not_allowed`.

Every send is charged to two budgets of the account, across all its connections: `chat.rate` sends a second (bursts of `chat.burst`), and `chat.fanout` deliveries a second (bursts of twice that), where a message costs one delivery for each other member. Over either, the answer is `chat.slow_down` with `retry_ms`, and nothing is kept.

### Rooms

A room is a place people walk into, and it's about who is in it right now. A connection enters a room and exits it, and closing the socket exits every room. Everyone inside hears `{"op":"entered","room","account"}` (with `"admin":true` for a site admin) and `{"op":"exited",..}` when someone comes or goes, and a message reaches the connections in the room at that moment. Who is in a room is never shown outside it, and it's never stored. Rooms aren't in the conversation list.

A room is `public` (listed in the directory, open to anyone signed in whose site role reaches the room's `role`, members by default), `unlisted` (the same, but entered by id and never listed) or `private` (entered only by the owner, its moderators and the accounts on its list). It's `persistent` (it keeps its messages, and people page back up to its `scroll`, while it keeps its last `keep`) or ephemeral (it keeps nothing, and `history` is empty). Who may make rooms is per role: `[chat.role.<role>] rooms` is `none`, `private` (private and unlisted rooms) or `public` (any). Members get `private` and editors and admins get `public` by default.

In `themes/wchat`, the list of who is in the room shows each one's part: the room's owner, the site's admins and the room's moderators come first, each with a small badge, then everyone else by name.

In `themes/wchat`, the owner or a moderator of a private room has an Invite button over it. It lists who is invited, with Remove, and who is in the chatroom now, with Invite; a profile card offers "Invite to" the room on screen too. An invite shows up under Invitations, now or the next time the person connects, with Join and No thanks.

Under a room's name, the page shows its topic and **About and pinned**, with the count of pinned messages. It opens what the room is about and its pinned messages, the latest first. Whoever keeps the room has **Edit** there for the topic and the about text, **Pin** and **Unpin** on its messages, and **Unpin** in the list. Every pin and unpin is an audit line (`chat.pin`, `chat.unpin`).

| Send | Who | Answer |
|---|---|---|
| `{"op":"rooms","category":..,"q":..,"after":n}` | anyone | `{"op":"rooms","items":[{"id","name","topic","category","persistent","people"}],"more":n}`: the public rooms open to you, the busiest first, 50 a page; `q` searches the name and topic. With `"invited":true`, the private rooms whose list has you instead, and the answer says `"invited":true` |
| `{"op":"categories"}` | anyone | `{"op":"categories","items":[{"name","rooms"}]}` |
| `{"op":"create_room","name":..,"topic":..,"about":..,"category":..,"access":"public","role":"member","persistent":true}` | by `rooms` | the room's record; it counts as a conversation started |
| `{"op":"room","room":..}` | who may enter | `{"op":"room","id","name","topic","category","access","role","owner","moderators","persistent","scroll","keep","marks","slow","people","about","pins"}`, with `words` for its moderators, and `list` (who may come in) for the owner and moderators of a private room. `topic` is one line (200 characters), `about` what the room is for and its rules (1,000 characters), `pins` the numbers of its pinned messages |
| `{"op":"enter","room":..}` / `exit` | who may enter | the room's record / `{"op":"exited"}` |
| `{"op":"who","room":..,"after":n}` | someone in the room | `{"op":"who","items":[accounts],"away":[accounts],"admins":[accounts],"more":n}`, 200 a page; `away` is who on the page said they are away, `admins` the site's admins on it |
| `{"op":"send","conversation":<room>,..}` | someone in the room | as for any conversation |
| `{"op":"room_mute","room":..,"account":..,"minutes":n}` / `room_unmute` | moderators | `{"op":"muted","until":ms}`; muted, they stay in the room but can't write |
| `{"op":"room_kick","room":..,"account":..,"minutes":5}` | moderators | out now, and back after `minutes` |
| `{"op":"room_ban","room":..,"account":..,"minutes":n}` / `room_unban` | moderators | out, and kept out until it ends; `minutes` 0 (the default for mutes and bans) is until lifted |
| `{"op":"room_role","room":..,"account":..,"role":"moderator"}` | the owner | the room's record; `member` takes it back |
| `{"op":"room_invite","room":..,"account":..}` / `room_uninvite` | moderators of a private room | onto or off its list; the account gets `{"op":"room_invited"}`. Anyone may take themselves off a list, which is how an invite is turned down |
| `{"op":"room_settings","room":..,..}` | the owner: any of `name`, `category`, `access`, `role`, `persistent`, `scroll`, `keep`, `marks`; moderators too: `topic`, `about`, `slow`, `words` | the room's record |
| `{"op":"pin","room":..,"number":n,"on":true}` | the owner and moderators, in a room that keeps its messages | `{"op":"pinned","room":..,"number":n,"on":true,"by":..}`, also pushed to everyone in the room; `"on":false` unpins. At most 25 at once (`chat.full`), never a deleted message (`chat.no_message`), and an ephemeral room has nothing to pin (`chat.not_kept`). A pinned message deleted since gives up its place |
| `{"op":"pins","room":..}` | who may enter | `{"op":"pins","room":..,"items":[messages]}`, the latest pinned first, without deleted ones or ones by someone you blocked |
| `{"op":"delete_room","room":..}` | the owner, or a site admin (any room) | `{"op":"room_closed"}`, also pushed to everyone in it |
| `{"op":"ban_account","account":..,"room":..}` | a site admin | `{"op":"account_banned"}`: the account is banned from the whole site, and its sessions, keys and connections end. Never another admin. `room`, when given, goes in the audit line |

The target of a mute, kick or ban hears `muted`, `kicked` or `banned` with its end. It has to be someone: in the room, on its list, or an account there to write to. A room holds at most 200 bans and 200 mutes. None of it ever reaches the owner, and a moderator never acts on another moderator. A banned moderator is a moderator no more, and stays out like anyone banned. When a room's access, role, list, moderators or bans change, anyone in it who may no longer enter is put out at once and hears `room_left`. A site admin acts as a moderator in every public and unlisted room, and like a moderator may change only the topic, the about text, slow mode and words, and pin; the rest of a room's settings are its owner's. In a private room they can't enter or read anything, but they can close the room and ban an account from the whole site, so abuse there is never out of reach. Every step they take goes to the log as a `staff` audit line. Every moderation step goes to the log, with account ids and never message text. `slow` is slow mode: one message per person per that many seconds, counted from their last one (moderators don't wait). A message that holds a word from the site's `chat.rooms.filter` or the room's `words` (up to 100) as a whole word, ignoring case, is refused with `chat.filtered`, even when the word is split over two spans. A refused message still costs a send, and the log notes a refusal at most once a minute per account, never with the text. A room you can't enter answers the same `chat.not_a_member` as a conversation that isn't yours, whether it exists or not. Blocks hold in rooms too: you don't see the messages, history or comings and goings of someone you blocked.

A room holds up to `chat.rooms.max_present` people at once, and a private room's list holds up to the same. One connection is in at most 10 rooms at once, and one account in at most 20. An account owns at most `chat.rooms.max_per_account` rooms, and the site holds at most `chat.rooms.max` public ones. A message costs the sender one delivery from `chat.fanout` for each connection that hears it, and the whole realm shares `chat.rooms.fanout` deliveries a second, so no number of senders can flood the process. Entering a room is a send too, paid by whoever enters: a send and a delivery for each connection told. Entered and exited notices, typing and away also have a realm budget of their own (`chat.rooms.presence`), so people coming and going never slow anyone's messages, and they are dropped, never queued, when it is spent. Typing and away never cross a block, and nobody muted in a room is shown typing there. `who` costs a send. Over any of these, the answer is `chat.slow_down`. Lowering `keep` deletes what is past it at once, and turning a room ephemeral deletes what it kept. Rooms live on the process their people connect to for now; one room across several nodes is still to come.

Messages are kept in nex-db, in a content site of their own for each realm, so they survive a restart. A conversation's messages are kept 64 to a record, by number, and at most 256 KiB to a record (a message that doesn't fit gets a record of its own), so what the database holds in memory grows with the number of conversations, not with every message ever sent. A message is written once: its number is taken only if it is free, so nothing is ever written over, even after a crash in the middle of a send. One process sends at a time per conversation for now; several nodes sharing one store is still to come.

A site from before this layout, with one record per message, moves its messages into the new layout on its first start and says so in the log: how many moved, and where the backup is. Before it moves anything it backs up the whole database to `before-message-buckets`, beside the database folder; `wasp restore` puts it back. Message numbers stay the same, so links to messages keep working, and a stop halfway through is safe: the next start carries on.

### Reports

Anyone can report an account from its profile card, or a message of someone else's that they can read, with a reason of up to 500 characters (or none). A reported message is kept with its report as it read then, cut at 500 characters, so editing or deleting it afterwards changes nothing. The same report twice is one report. At most 10 of one account's reports wait at once (`chat.reports_waiting`), and at most 1,000 in all (`chat.reports_full`): past either, a report is refused in words, never queued. Every report is an audit line, `chat.report`.

An admin sees them at `/admin/reports`, the newest first: who reported whom, where, the message and the reason. **Dismiss** closes a report with nothing done (`chat.report_dismissed`). **Ban** bans the account from the whole site, as `ban_account` does, and closes every report on it (`chat.report_ban`); it asks you to confirm, and an admin is never banned from there. A report on an account that was removed since goes the next time the page is shown. **Their room messages** opens `/admin/messages`, the account's latest messages in the rooms, the newest first, so you can see the report in its setting; the accounts page links to it too. It never shows private messages or groups.

The first page of `conversations` also carries `blocked`, the accounts you blocked, and `admin`, whether you are one of the site's admins, so a page knows which buttons to show. On the chat page a name opens the card, with **Block** and **Report** for anyone, **Mute 10 minutes**, **Put out 10 minutes** and **Ban from the room** in a room you keep, and **Ban from the site** for an admin; every message of someone else's has **Report**.

## Configuration

A key wasp does not know, in any section, refuses the boot with its name, so a typo never leaves a setting at its default.

| Key | Default | Meaning |
|---|---|---|
| `gateway.listen` | `127.0.0.1:8080` | the listening address, or `unix:<path>` for a Unix socket (owner-only, and only this user's processes may connect); `WASP_SOCKET`, set by the start shim, takes its place, and so does `PORT` |
| `gateway.workers` | logical CPUs, at most 64 (at most 4 when `PORT` or `WASP_SOCKET` is set) | reactor workers (1 to 256); with `blocking`, the connections served at once |
| `gateway.passports` | 256 | passports per worker (requests in flight) |
| `gateway.reserve` | an eighth of `gateway.passports` | passports per worker held back for health checks, the content editor, and sign-in: browsing cannot take them, so a flood of page views never locks those out |
| `gateway.shed_passports` | 90 | the gateway sheds browsing on its own when this share of the passports (percent) is in use; 0 turns it off |
| `gateway.shed_slow` | `1s` | the gateway sheds browsing on its own when browsing replies take this long on average; `0s` turns it off |
| `gateway.shed_check` | `250ms` | how often the load is read (10 ms to 60 s) |
| `gateway.drain` | `10s` | the longest a drain may take |
| `gateway.head_timeout` | `10s` | the head deadline |
| `gateway.max_body` | 1 MiB | the largest buffered body (at most 64 MiB). The upload paths take what their own limits need, whatever this is: `/account/picture` a little over 1 MiB, `/chat/files` a little over twice `chat.files.max_kb` |
| `gateway.keep_alive_requests` | 1000 | requests per connection |
| `gateway.driver` | `reactor` | net-io's driver; `blocking` (one thread per connection: `workers` connections, plus a few threads that answer the ones over the cap) halves server time on a Windows development machine |
| `gateway.access_log` | false | one `access` line per request in the log: method, path (never the query), status, how it ended, bytes, server time, client; written off the worker, and dropped (and counted) rather than waited for when the log falls behind |
| `gateway.cpu_threads` | 2 | threads that answer the slow routes (signing in and every other route that checks a password, and saving or deleting an entry) so the workers keep answering page views meanwhile; at most 16 waiting per thread, then 503. Password checks use at most three quarters of them (see `auth.hash_memory`), so saves always have threads. `0` answers them on the worker. Not used with `blocking` |
| `gateway.stage_timing` | false | record where each request's server time goes; logged per stage when the gateway stops |
| `gateway.ingress` | `direct` | `direct`, or `proxy` behind a reverse proxy: the client is the address in `X-Forwarded-For`, believed only from `gateway.trusted_proxies`, and the door bans and charges that client; a trusted proxy that sends no header is refused |
| `gateway.trusted_proxies` | none | the proxies' addresses or blocks (`127.0.0.1`, `10.0.0.0/8`); required with `ingress = "proxy"` |
| `gateway.h2c` | on behind a trusted proxy | cleartext HTTP/2 with prior knowledge: a connection that opens with the HTTP/2 preface is served as HTTP/2, any other as HTTP/1.1. Only ever behind a trusted proxy (`ingress = "proxy"`, or the start shim's socket), never on an open port, where it would let a client skip TLS. `false` turns it off; `true` refuses to start without a trusted proxy. WebSockets work over both: over HTTP/2 a socket opens on a stream (RFC 8441), with the same sign-in, origin and limit checks |
| `gateway.forwarded_proto` | true | with `ingress = "proxy"`, take the scheme from `X-Forwarded-Proto` (an https proxy in front makes the site https) |
| `door.ban` | none | addresses refused at the door; changes apply on reload |
| `door.exempt` | none | addresses exempt from the door's budgets (local load tests); changes apply on reload |
| `tls.enabled` | false | serve HTTPS on `gateway.listen` (see [HTTPS](#https)); needs an address, not a Unix socket, and refuses to start with `ingress = "proxy"` |
| `tls.cert` | none | the certificate chain, PEM; required with `tls.enabled` |
| `tls.key` | none | the private key, PEM, readable by wasp's account only; required with `tls.enabled` |
| `tls.reload` | `1m` | how often the two files are checked for a change (at least 1s; `0s` checks only on a reload) |
| `tls.hsts` | none | the `Strict-Transport-Security` value, sent only over HTTPS: `max-age=<seconds>`, then `; includeSubDomains` or `; preload` as wanted |
| `tls.redirect_from` | none | an address and port (`0.0.0.0:80`) for a plain listener that sends every request to `https://` |
| `site.service` | `web` | which service the site profile uses: `web` (web-net) or `hello` (the passport stub) |
| `site.base` | none | the folder the site lives under (`/blog`: a leading `/`, no trailing `/`) |
| `site.hosts` | none | the site's hosts, canonical first; none answers only the development hosts (`localhost`, `127.0.0.1`, `[::1]`), and is refused at boot when `PORT` or `WASP_SOCKET` is set |
| `site.development` | `false` | allows an empty `site.hosts` when `PORT` or `WASP_SOCKET` is set (a local run behind a front end) |
| `site.assets` | none | a folder served under `/static` |
| `site.name` | `WASP` | the site's name, in every page title |
| `site.theme` | `themes/default` | the theme folder (`pages/`, `errors/`, `static/`) |
| `site.per_page` | `10` | posts on each page of the home listing, 1 to 100 |
| `site.picture_max_kb` | `4096` | the largest picture the post editor adds, 0 to 16,384; `0` turns pictures off. Needs a database on disk |
| `site.picture_quota_mb` | `1024` | all of a site's pictures together, 1 to 1,048,576 |
| `site.logo` | none | the organization's logo in the home page's structured data: a site path (`/static/logo.png`) or an `https://` address |
| `site.same_as` | none | the organization's other profiles in the structured data, up to 20 `https://` addresses |
| `site.faq_pages` | none | the slugs of up to 100 pages whose questions are listed in their structured data. See [Structured data](#structured-data) |
| `site.search_path` | the site's `/search` | where the structured data says the site searches, as a path from the host's root (`/boats/`); the search words go in `?q=` |
| `site.private` | `false` | only people signed in see the site: every page, search and picture sends a guest to sign in, nothing is kept in the guest cache, there is no feed or sitemap, `robots.txt` closes the whole site, and every page says `noindex, nofollow` in its head and in `X-Robots-Tag`. The sign-in, sign-up and password reset pages stay open. The API must be off |
| `site.theme_poll` | `1s` | how often the theme folder is checked for changes (`0s` turns live reload off) |
| `admin.theme` | `builtin` | the admin pages' theme: `builtin`, or a folder (`pages/`, `static/`) when `admin.custom_theme` allows it |
| `admin.custom_theme` | false | whether `admin.theme` may name a folder; without it a folder refuses the boot |
| `apps.keys` | none | (feature `apps`) the public keys, in hex, whose app bundles this site installs |
| `admin.socket` | `run/admin.sock` | (Unix, nex-db) the socket `wasp password`, `wasp account`, `wasp pictures sweep` and `wasp originals` use on a running site; its folder must be mode 700. `""` turns it off |
| `content.store` | `memory` | where content is kept: `memory` (lost at exit), `bison` (a bison-db file), or `nex` (a nex-db database, feature `store-nex`: one entity per entry, published at its route); the durable stores allow one process at a time (a second instance refuses to boot); an empty store is given the sample content |
| `content.recovery` | `strict` | a bison-db file damaged before its end refuses to boot and is left as it was; after backing it up, start once with `salvage` to keep every record that still verifies (bison-db keeps a copy as `<path>.damaged`) |
| `content.path` | `<data folder>/content.bison` | the bison-db file |
| `auth.store` | `gatekeeper` (`nex` in a build without it) | the site's accounts and sessions: `gatekeeper` (feature `gatekeeper`, on by default; in memory: a restart signs everyone out) or `nex` (feature `store-nex`; nex-db: durable) |
| `nex.path` | `<data folder>/nex` | the nex-db database, shared by `auth.store = "nex"` and `content.store = "nex"`; one process at a time |
| `nex.lock_wait` | `15s` | how long a boot waits for another process (a restart overlapping the old one's stop) to let go of the database; it warns when it starts waiting and names the process when it can. `0s` refuses at once |
| `auth.admin` | none | an account made at boot (given the `member`, `editor` and `admin` roles with nex-db, at every start); its password from `WASP_ADMIN_PASSWORD`, needed with nex-db only until the account exists |
| `auth.secret` | `gate.key` beside `nex.path` with nex-db, else `<data folder>/gate.key` | the site's 32-byte master secret, made on the first run (owner-only on Unix), the gatekeeper's keys and, with nex-db, the database's root key, the forms' CSRF key and the chat's notification key come from it, so a form opened before a restart still posts after it. Set it outside the data folder and wasp moves the secret there at its next start. With nex-db the database doesn't open without it: keep an export (`wasp secret export`), and change it with `wasp secret rotate`. See [The master secret](#the-master-secret) |
| `auth.origin` | `https://<first site.hosts entry>` | the site's origin, for the CSRF origin check (none on a development site: the token decides) |
| `api.enabled` | false | the JSON API, with nex-db accounts (none with the gatekeeper) |
| `api.prefix` | `/api/v1` | where the API lives, under `site.base`; never a path the site uses (`/admin`, `/account`, `/posts`, ...) |
| `api.rate` | 10 | API requests a second for each caller (an account, all its keys and sessions together, or a guest's address); `0` for no budget. Read at boot |
| `api.burst` | twice `api.rate` | the most at once after a quiet spell, at least `api.rate` |
| `ws.max_frame` | 65536 | the largest WebSocket frame, in bytes |
| `ws.max_message` | 262144 | the largest WebSocket message, in bytes (at least `ws.max_frame`) |
| `ws.ping` | `30s` | a ping after this much quiet; a second interval with no byte back closes the connection |
| `ws.per_account` | 8 | WebSocket connections one account may hold; `0` for no cap |
| `ws.rate` | 20 | messages a second per account, across its connections; `0` for no budget |
| `ws.burst` | twice `ws.rate` | the most messages at once after a quiet spell |
| `ws.recheck` | `15s` | how often an open connection's caller is checked again |
| `mail.from` | none | the sender of the site's mail (password reset links), like `Chat <no-reply@chat.example.com>`; without it there is no `/forgot` |
| `mail.sendmail` | `/usr/sbin/sendmail` | the program the mail is handed to (`-t -i`, the message on standard input) |
| `mail.bounces` | `$HOME/mail` when it is a Maildir | the Maildir bounced mail comes back to, read for `/admin/status`; `""` turns it off |
| `mail.reset_per_hour` | 60 | password reset mails an hour for browsers that haven't signed in to the account before, past each email's first (1 to 1000000) |
| `mail.reset_most_per_hour` | 4 x `reset_per_hour` | their reset mails an hour in all, each email's first included (`reset_per_hour` to 1000000); with `mail.per_hour` set, never more than 60% of it less `reset_known_per_hour` unless set |
| `mail.reset_known_per_hour` | 20 | password reset mails an hour for browsers that have; other browsers never use these, and past them a known browser counts with the rest (1 to 1000000) |
| `mail.per_hour` | none | your host's limit on mail an hour, when you know it: `reset_per_hour` and `reset_known_per_hour` together, and `reset_most_per_hour` and `reset_known_per_hour` together, may then take at most 60% of it, so sign-ups and other mail have room |
| `chat.enabled` | false | the messenger, with nex-db accounts |
| `chat.path` | `/ws/chat` | the messenger's WebSocket route, under `site.base` |
| `chat.max_length` | 4000 | characters in one message |
| `chat.max_conversations` | 500 | conversations one account may start |
| `chat.max_messages` | 100000 | messages one account may keep sent; `0` for no cap |
| `chat.rate` | 5 | sends a second for one account, across its connections; `0` for no budget |
| `chat.burst` | four times `chat.rate` | the most sends at once after a quiet spell |
| `chat.fanout` | 2000 | deliveries a second for one account (a message costs one per other member); `0` for no budget |
| `chat.edit_minutes` | 15 | how long after sending its author may edit a message; `0` for never, at most 10080 (a week) |
| `chat.delete_minutes` | 0 | how long after sending its author may delete a message; `0` for any time. Moderators delete any time |
| `chat.mail_after_minutes` | 15 | how long a message to someone away waits before they're mailed about it; `0` for never, at most 1440 (a day). Needs `[mail]` and a host |
| `chat.files.max_kb` | 4096 | the largest file sent in chat, at most 16384; `0` turns files off |
| `chat.files.quota_mb` | 100 | the files one account keeps, 1 to 10240 |
| `chat.files.types` | all four | the kinds of file chat takes: `image` (PNG, JPEG, WebP, GIF), `pdf`, `zip` (office documents too) and `text` (plain UTF-8) |
| `chat.group.max_members` | 200 | the most members and open invites a group may have (2 to 1,000) |
| `chat.group.invite_days` | 14 | how long an invite lasts, in days |
| `chat.role.<role>.groups` | true | whether the role may start groups |
| `chat.role.<role>.rooms` | `private` (`public` for `editor` and `admin`) | which rooms the role may make: `none`, `private` (private and unlisted) or `public` (any) |
| `chat.rooms.categories` | `["general"]` | the categories a room may be in (lower case letters, digits and `-`) |
| `chat.rooms.filter` | none | words no message in any room may hold, one word each |
| `chat.rooms.max` | 10000 | the most public rooms the site may hold |
| `chat.rooms.max_per_account` | 20 | the most rooms one account may own |
| `chat.rooms.max_present` | 1000 | the most people in one room at once, and on a private room's list (2 to 10,000) |
| `chat.rooms.max_keep` | 100000 | the most messages a persistent room may keep |
| `chat.rooms.fanout` | 200000 | room message deliveries a second across the realm; `0` for no budget |
| `chat.rooms.presence` | 50000 | entered and exited notices a second across the realm, a budget of their own; `0` for no budget |
| `chat.role.<role>.page` | 50 (100 for `editor` and `admin`) | messages in one page of history, 1 to 500 |
| `chat.role.<role>.history` | 1000 (all for `editor` and `admin`) | how many messages back a role can page; `0` for all |
| `site.ws_echo` | none | the echo WebSocket route's path (a build with the `ws-echo` feature; for tests and trials) |
| `backup.path` | none | where the running site backs itself up (nex-db's online backup and the master secret): at start, every `backup.every`, and at a clean stop. `wasp restore <backup> <new data folder>` makes a data folder from it, in a folder of its own beside `nex` that it moves in last, and exits 65 when the restore is in place but incomplete: an original whose file the backup lacks, a file its marks name as missing, or a check that couldn't run, each on a line of its own; see `deploy/BACKUP.md` |
| `backup.every` | `1h` | how often a running site backs up (1m to 7d) |
| `blobs.path` | `blobs` beside the database | where files sent in chat are kept, one folder per realm, the pictures in posts, in `<realm>.pictures`, and originals, in `<realm>.originals`, sealed under the master secret. A database kept only in memory keeps them in itself |
| `jobs.threads` | 2 | threads of the in-process job runner |
| `jobs.queue` | 1024 | jobs that may wait; a full queue refuses new jobs |
| `hello.slow_route` | false | `GET /slow?ms=N` waits, for drain tests (with `site.service = "hello"`; refused unless `gateway.listen` is a loopback address) |

Under heavy load the gateway sheds on its own: when replies to page views get slow or the passports run short, page views are answered with 503 and a short `Retry-After`, while health checks, the content editor, sign-in and the chat are still served (a member's open chat socket keeps working through it). It stops by itself once the load has passed (about two seconds of calm), and it never lowers a shed someone else set.

A reload (SIGHUP on Linux, or `System::reload`) applies `door.ban`, `door.exempt`, `gateway.drain` and the sign-in settings at once; the listener and pool settings take effect at the next start. The door's decisions (bans added and lifted, banned sources refused, egress blocked) are written to the log.

## Check

```bash
cargo fmt --all --check
cargo +1.99 clippy --workspace --all-targets -- -D warnings
cargo +1.89 clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo bench -p wasp-core --bench passport
cargo bench -p gateway-io --bench request_path
cargo bench -p wasp --bench page
cargo bench -p wasp-search --bench search
cargo bench -p wasp --bench stages -- 4 20000 reactor
cargo run --release -p wasp --example hit -- 127.0.0.1:8080 /posts/the-passport 20000
```

Decisions are in `dev/DECISIONS.md`; measurements in `dev/MEASUREMENTS.md`.

## License

Copyright (c) 2026 James Gober. All rights reserved. See [LICENSE](LICENSE).
