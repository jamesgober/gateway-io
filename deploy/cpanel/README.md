# WASP in cPanel

A cPanel plugin: **Software > WASP** in each account's cPanel (Jupiter theme) shows the account's WASP installs and restarts them.

For each install (a folder in the account's home with a `wasp` and a `wasp.conf`, as `wasp install` makes), the page shows:

- whether it runs, its version, how long it has been up, its memory, its requests in the last minute and why it last started (from the site's admin socket);
- each site, whether it answers `/ready`, and links to the site and its admin;
- its app bundles (`wasp app list`);
- the last lines of its audit log.

**Restart** asks Passenger to start a new process (it touches the install's `tmp/restart.txt`) and waits until one answers.

The page is the `wasp` binary itself. cPanel runs it for each visit as the account, never as root, and it talks to cPanel through cPanel's LiveAPI for the page's own header and footer. It reads the account's own files and talks to the account's own sites, so one account never sees another's. cPanel's security token in the address guards every request, and a change is always a POST.

## Install

As root, on the cPanel server:

```sh
tar -xzf wasp-cpanel-<version>.tar.gz
cd wasp-cpanel-<version>
./install.sh
```

`install.sh` copies the binary to `/usr/local/cpanel/base/frontend/jupiter/wasp/index.live.cgi` and registers the icon and the `wasp` feature with cPanel's `install_plugin`. Run it again with a newer package to update the page. A new feature is on in every feature list, so every account sees the icon; turn it off in WHM's Feature Manager for the packages that shouldn't.

`./uninstall.sh` takes the icon and the page away again. The accounts' WASP installs are not touched either way.

## Build

```sh
deploy/cpanel-plugin.sh target/x86_64-unknown-linux-musl/release/wasp <version> dist
```

Use the static musl build (`--no-default-features --features store-nex,mfa,apps`), which runs on any cPanel server.
