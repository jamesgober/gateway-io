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
./install.sh software
```

Name the accounts that should get the icon (here `software`). `install.sh` copies the binary to `/usr/local/cpanel/base/frontend/jupiter/wasp/index.live.cgi` and registers the icon and the `wasp` feature with cPanel's `install_plugin`.

cPanel switches a new feature on in every feature list, which would put the icon in every account on the server. So the first install switches `wasp` off in every feature list (`update_featurelist`, all lists but `disabled`) and then on for each account named, for that account alone (`add_override_features_for_user`). New accounts don't get it either. In practice, for `./install.sh software` on a server with the `default` and `Mail Only` lists, it runs:

```sh
/usr/local/cpanel/scripts/install_plugin wasp-plugin.tar.gz --theme jupiter
whmapi1 update_featurelist featurelist=default wasp=0
whmapi1 update_featurelist featurelist='Mail Only' wasp=0
whmapi1 add_override_features_for_user user=software features='{"wasp":1}'
```

For every account on the server instead, at any time (as the first install too):

```sh
./install.sh --all
```

It switches `wasp` on in every feature list (all but `disabled`) and drops the per-account switches, so every account, new ones too, has the icon. To keep it from one package after that, untick WASP for its feature list in WHM's Feature Manager. `./install.sh --help` says all of this.

Run it again with a newer package to update the page. The feature lists are left as they are then, and any account named gets the feature switched on. To give another account the icon later, run `./install.sh <account>` or use the same `add_override_features_for_user` call.

`./uninstall.sh` removes those per-account overrides, then takes the icon and the page away. The accounts' WASP installs are not touched either way.

## Build

```sh
deploy/cpanel-plugin.sh target/x86_64-unknown-linux-musl/release/wasp <version> dist
```

Use the static musl build (`--no-default-features --features store-nex,mfa,apps`), which runs on any cPanel server.
