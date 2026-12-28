# cPanel checklist

The steps done by hand to put the site on a cPanel host. The background for each one is in DEPLOY.md (`deploy/README.md` in the repository).

`wasp install`, run as root from the unpacked bundle, does steps 2 to 9 for you, `wasp upgrade` does step 8's update, and `wasp uninstall` undoes what the install changed (see "Install, upgrade, roll back" in the README). The steps below are what they do, for a host where you'd rather do it by hand.

## 1. Get the bundle

Every push to `main` builds it. Open the commit's CI run on GitHub (**Actions**), then under **Artifacts** download `wasp-bundle-x86_64-linux-musl`. It is a zip that holds two files:

- `wasp-<commit>-x86_64-linux-musl.tar.gz`
- `wasp-<commit>-x86_64-linux-musl.tar.gz.sha256`

To build it yourself on Linux instead, see "Build" in DEPLOY.md.

Check the bundle:

```bash
sha256sum -c wasp-<commit>-x86_64-linux-musl.tar.gz.sha256
```

It should print `OK`.

## 2. Make the application folder

1. Pick a folder outside `public_html`, for example `~/wasp`. Nothing in it should be reachable as a plain file.
2. In cPanel, open **File Manager**, upload the `.tar.gz` into your home folder, and **Extract** it.
3. Rename the extracted folder to the one you picked.
4. Check that `wasp` is executable: select it, choose **Permissions**, and set `755` if it is not.

The application folder now holds:

```text
wasp                 the site
themes/default       the theme
app.js               the start shim
wasp.conf.example    the configuration to copy
DEPLOY.md            the background
CPANEL.md            this checklist
BACKUP.md            backing up and restoring
service/             for a server you run yourself (not used on cPanel)
```

wasp makes the `data` folder (owner-only) on its first start, and the shim makes `run` (owner-only too). `run` holds `wasp.sock`, the socket the shim reaches wasp through. Only your account can open it, and wasp drops any connection from another user before reading a byte, so no one else on the server can pose as your site's front end. Leave `run` alone. If a file that is not a socket ends up at `run/wasp.sock`, or a socket of another user does, wasp refuses to start and says so in the log, and it never deletes it.

## 3. Write wasp.conf

1. Copy `wasp.conf.example` to `wasp.conf`, in the same folder.
2. Edit the two lines marked `CHANGE`:
   - `hosts`: your domain names, for example `["example.com", "www.example.com"]`.
   - `admin`: the email you will sign in with. One that is not published on the site is better: anyone who knows it can make sign-in wait for a while by trying wrong passwords.
3. Set `wasp.conf` to `600`.

Don't put a password in this file. A key wasp does not know (a typo) stops it at boot, and the log names the key.

## 4. Force HTTPS

In cPanel, open **Domains** and turn on **Force HTTPS Redirect** for the domain. Signing in needs https: the browser does not keep the sign-in cookie on a plain http page. The shim tells wasp that every request came over https, so keep this on.

## 5. Set up the application in cPanel

Open **Setup Node.js App** (on some hosts, **Application Manager**; it works the same way, by a startup file).

1. Click **Create Application**.
2. Fill in the form:
   - **Node.js version**: any version from 18 on.
   - **Application mode**: **Production**.
   - **Application root**: the folder from step 2, for example `wasp`.
   - **Application URL**: your domain.
   - **Application startup file**: `app.js`.
3. Under **Environment variables**, add `WASP_ADMIN_PASSWORD` with a long password (at least 12 characters) for the admin account, and `NODE_OPTIONS` set to `--max-old-space-size=64 --max-semi-space-size=8`. Node sizes its memory for the whole server and keeps what it grew to after a busy spell; the shim only passes requests through, so about 90 MB is plenty and keeps it small.
4. Click **Create**, then **Start**. Don't run `npm install`: the shim needs nothing.

### When the variables don't reach the application

cPanel passes these variables through Apache's `mod_env`. Some servers don't load it, and then the variables never reach the application. cPanel doesn't say so: the shim starts without the memory limit, and a first start refuses to load for want of the password. To check, open **Terminal** once the application has answered a request:

```bash
tr '\0' '\n' < /proc/$(pgrep -u "$USER" -f 'Passenger NodeApp' | head -1)/environ | grep NODE_OPTIONS
```

No line means they didn't arrive. If you have root, installing `mod_env` (on EasyApache 4, `ea-apache24-mod_env`) fixes it for every account. Without root, set them in your own `~/.bashrc`: Passenger starts the application through your login shell, and `IN_PASSENGER` keeps them out of everything else you run.

1. Add this to the end of `~/.bashrc`:

   ```bash
   # wasp: shim heap cap
   if [ -n "${IN_PASSENGER:-}" ]; then
       export NODE_OPTIONS="--max-old-space-size=64 --max-semi-space-size=8"
   fi
   ```

2. For the first start only, also put `export WASP_ADMIN_PASSWORD='a long password'` inside the `if`, and run `chmod 600 ~/.bashrc` first, so no other account on the server can read it. Take that line out again once you can sign in: wasp needs it only until the admin account exists.
3. Restart the application, and run the check above again.

## 6. The first admin account

On its first start, wasp makes the admin account, the `admin` email from `wasp.conf`, with the password from `WASP_ADMIN_PASSWORD`.

- After that first start you can remove the variable: wasp starts without it once the account exists.
- Changing the variable later does not change the password. The account is made only when it does not exist yet.
- Lost the password: with `[mail]` set and the admin email a real address you read mail at, **Forgot your password?** on the sign-in page mails a link. Or open **Terminal** in cPanel (or sign in over SSH) and run `cd ~/wasp && ./wasp password you@example.com` with the admin email from `wasp.conf` (add the realm after it for a second domain's account: `./wasp password you@example.com chat`). Type the new password when it asks. The site keeps running (wasp sets it through the running site's admin socket); every session the account had is signed out, and the log gets an audit line, `password_reset_by_operator`. With the site stopped, it sets it straight in the database.
- Change an account's email: `cd ~/wasp && ./wasp account email old@example.com new@example.com`. For the admin account, then set `auth.admin` (or the host profile's `admin`) in `wasp.conf` to the new email.

Sign in at `https://<your domain>/sign-in`, then open `/admin` to write posts and pages.

## 7. Check it

Run these from your own computer, not the server. wasp listens on no port: only the shim reaches it, through `run/wasp.sock`.

```bash
curl -s -o /dev/null -w "%{http_code}\n" https://<your domain>/ready
```

```bash
curl -sI https://<your domain>/health
```

- `/ready` answers `200` when the site can serve. It answers `503` while the database cannot serve; the log says why.
- `/health` answers `200` while the process is up.

The log is the application's log in cPanel (Passenger keeps the process output in a file). It shows warnings and errors only. Look for:

- `refused to load`: wasp did not start, and the line says why (a typo in `wasp.conf`, an empty `hosts`, a missing password);
- with `"refusal":"database-log-damaged"`, `database-sync-failed`, `database-store-damaged` or `database-not-authenticated`: the database needs a person before wasp starts again. Every request then answers `503` with that kind in an `x-wasp-refused` header, and the shim doesn't start wasp again until you restart the application. The steps are in [BACKUP.md](BACKUP.md), under "After a crash" (for `database-not-authenticated`, "Upgrading an install" in the README);
- `"level":"error"` lines.

To see one line per request for a while, set `access_log = true` under `[gateway]` and `level = "info"` under `[log]` (access lines are info lines), and restart. Put both back afterwards: Passenger never rotates that file.

## 8. Restarting and updating

- **Restart:** use **Restart** on the application's page in cPanel.
- **Update:**
  1. Stop the application.
  2. Replace `wasp`, `app.js` and the theme folders you use with the new bundle's. Keep `wasp.conf`, `data/` and `run-ws/`. `run/` may stay; a socket left in it is replaced at the next start.
  3. Start it again.
- **Back up:** add `[backup] path = "/home/<account>/wasp-backups"` (outside `data/` and outside `public_html`) to `wasp.conf`, and wasp backs itself up while it runs: at start, every hour (`every`), and at a clean stop. Copy that folder off the server on a schedule. To restore, stop the application, run `./wasp restore /home/<account>/wasp-backups /home/<account>/wasp-data-restored`, then set `nex.path = "/home/<account>/wasp-data-restored/nex"` in `wasp.conf` and start the application. [BACKUP.md](BACKUP.md) has the whole procedure and what a restore can't bring back. Never copy `data/nex` while wasp runs: a copy made mid-write is not a backup.
- **A full disk:** when the account's quota fills, the database stops taking writes: sign-in and saves answer 503, and `/ready` answers 503. Free some space, then restart the application.

## 9. The messenger when nginx is in front

Many cPanel servers run nginx in front of Apache (EasyApache's `ea-nginx`). A WebSocket can't get through Apache's Passenger: nginx's proxy to Apache talks HTTP/1.0 and drops `Upgrade`, and even with that fixed, Passenger under Apache sends what follows the `101` back chunked and never passes on what the browser sends. Pages and sign-in work, but the chat page never connects. So nginx sends `/ws/` straight to the start shim instead. Skip this step if the messenger is off, or if the server has no nginx (`rpm -q ea-nginx` says it is not installed).

It needs root (WHM's **Terminal**, or SSH as root), and changes only your account and the one domain.

1. Make the shim's WebSocket folder, owner-only, and let nginx's user (`nobody` on cPanel) in:

   ```bash
   sudo -u <account> mkdir -m 700 /home/<account>/wasp/run-ws
   setfacl -m u:nobody:x /home/<account>/wasp/run-ws
   setfacl -d -m u:nobody:rw /home/<account>/wasp/run-ws
   ```

   When that folder exists, the shim also listens on `run-ws/ws.sock`, for WebSocket upgrades only, and makes it `0660`. The folder's access list lets only your account and nginx open it. Restart the application so the shim makes the socket.

   How a restart keeps chat up: Passenger often starts the new application process before the old one has stopped. Each shim listens on a socket of its own, `run-ws/ws.<pid>.sock`, and once it listens, swaps a second name for it into `ws.sock` in one step. New chats go to the new process at once; the old one keeps the chats it carries until it stops, and when it stops it removes only its own name. Every quarter second each shim checks that `ws.sock` is still there and answering, and puts its own back if not. Names left by processes that are gone are cleared at the next start. Don't remove `ws.sock` or the `ws.*.sock` files by hand while the application runs.

   If the shim can't serve `ws.sock` for 30 seconds (`WASP_SHIM_WS_TIMEOUT`), for example because `run-ws` isn't writable, pages keep working but chat doesn't. Then every answer the shim passes on carries the field `x-wasp-ws: down`, and the application log says why; the shim keeps trying and drops the field once chat works again. Check for it with `curl -sI https://<domain>/health | grep -i x-wasp-ws`: nothing means chat's socket is served.

2. Put this in `/etc/nginx/conf.d/users/<account>/<domain>/wasp-ws.conf`, with your cPanel account name and the site's domain in the path, mode `644`, owned by root:

   ```nginx
   # wasp: WebSocket upgrades for the messenger (/ws/chat), straight to
   # the start shim's own socket. See deploy/CPANEL.md in the wasp
   # repository.
   location /ws/ {
       proxy_pass http://unix:/home/<account>/wasp/run-ws/ws.sock:;
       proxy_http_version 1.1;
       proxy_set_header Upgrade $http_upgrade;
       proxy_set_header Connection "upgrade";
       proxy_set_header Host $host;
       proxy_set_header Proxy "";
       proxy_set_header X-Wasp-Client $remote_addr;
       proxy_set_header X-Forwarded-For "";
       proxy_buffering off;
       proxy_connect_timeout 30s;
       proxy_read_timeout 3600s;
       proxy_send_timeout 3600s;
   }
   ```

   nginx always sets `X-Wasp-Client` to the visitor's address, so a visitor can't send their own, and the shim believes it only on this socket.

3. Check the configuration, rebuild the account's nginx files, and reload nginx (a reload, not a restart):

   ```bash
   nginx -t
   /usr/local/cpanel/scripts/ea-nginx config <account> --no-reload
   nginx -t && /usr/local/cpanel/scripts/ea-nginx reload
   ```

cPanel keeps files in that folder when it rebuilds the nginx configuration, so this survives updates. On a fresh server, do it again. If `chat.path` is not under `/ws/`, change the `location` to match.

## 10. A second domain on the same wasp

With host profiles, one wasp can serve several domains (a site and a chat on a subdomain, say). Keep it one process, so they share the database and its lock:

1. Add the profile to `wasp.conf` (see the README's "Host profiles"), and the domain in cPanel with Force HTTPS on.
2. Register the domain as a second application on the same folder (cPanel's form, or `uapi --user=<account> PassengerApps register_application name=<name> path=/home/<account>/wasp domain=<domain> base_uri=/ deployment_mode=production enabled=1`).
3. Make the second domain use the first one's process. As root, put this in `/etc/apache2/conf.d/userdata/std/2_4/<account>/<domain>/zz-wasp-shared.conf` and the same under `ssl/`, with the first application's group name (`<account> - <first application's name>`):

   ```apache
   <Location "/">
       <IfModule mod_passenger.c>
           PassengerAppGroupName "<account> - wasp"
       </IfModule>
   </Location>
   ```

   Then `/usr/local/cpanel/scripts/rebuildhttpdconf` and `apachectl -t`, and restart Apache the way cPanel does. `passenger-status` should show one process.
4. Add step 9's `wasp-ws.conf` for the new domain too.

wasp keeps the database closed while another process holds it, so two processes on one folder would only wait for each other. One group keeps it to one.
