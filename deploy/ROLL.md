# Rolling a build through several installs

`roll.sh` is for a server with more than one wasp install, say a live site and a test site that gets each build first or after it. It rolls a build to one install at a time and keeps a record of what each install runs. Run it as root.

The upgrade itself is `wasp upgrade`, and going back is `wasp rollback`, as for a single install. `roll.sh` adds what goes around them:

- **One lock per install.** Two rolls of the same install never overlap. Rolls of different installs can.
- **A record per install.** One line per roll, rollback, clean run or stop, so you can always tell which build an install runs and since when.
- **An order between installs.** An install can take only builds that ran clean on another one first (`after`).
- **Quiet hours.** No upgrade starts in a window you name, such as the hour of a nightly web server restart.
- **Checks after the upgrade.** The install must run the build it was given, `wasp check` must accept its configuration, and so must the build kept in `previous/`. Without that last one, a rollback would not start.

## Set up

Put `roll.sh` in a folder of root's, with a file per install in `installs/` beside it:

```text
/root/wasp-roll/roll.sh
/root/wasp-roll/installs/live.conf
/root/wasp-roll/installs/staging.conf
```

`installs/live.conf`:

```text
dir   = /home/site/wasp
quiet = 06:05-08:25
```

`installs/staging.conf`:

```text
dir   = /home/stage/wasp
after = live
soak  = 1440
```

Here staging takes a build only after it ran clean on live, and it must run a day before it counts as clean itself. To test builds on staging first instead, put `after = staging` in live's file.

| Key | What it is |
|---|---|
| `dir` | The application folder (required) |
| `after` | Take only builds recorded clean on that install |
| `soak` | Minutes a build runs before `clean` is accepted (default 120) |
| `quiet` | A UTC window, `HH:MM-HH:MM`, with no upgrades |
| `service` | The systemd unit, when systemd runs the install |
| `config` | Its configuration, when it isn't `wasp.conf` in `dir` |
| `user` | The account it runs as, when it isn't the owner of `dir` |

The locks and records go in `locks/` and `records/` beside the script, or in `WASP_ROLL_DIR` when that is set.

## Use

```sh
./roll.sh list                                     # every install, the build it runs, its lock
./roll.sh up live wasp-<commit>-x86_64-linux-musl.tar.gz
./roll.sh clean live                               # after the build ran its soak time well
./roll.sh up staging wasp-<commit>-x86_64-linux-musl.tar.gz
./roll.sh status staging                           # with its last ten record lines
./roll.sh back staging                             # wasp rollback
```

Keep the bundle's `.sha256` beside it, as `wasp upgrade` needs.

`clean` is your word that the build ran well: look at the site, its log and its readings first. The script only holds you to the time.

When a check after an upgrade fails, the script says `STOP`, records the stop, and leaves the new build running. It refuses `up` and `clean` for that install until you either roll back (`back`) or decide to keep the build (`accept`).

An install upgraded without `roll.sh` still works with it. `status` notes when the build an install runs differs from what its record says. For an install that has no record yet, `clean` counts its time from when its `wasp` binary was put in place.

## The record

`records/<install>.log`, a line each:

```text
2026-12-16T13:56:40Z rolled cee56f4 from b254f1a
2026-12-16T15:57:02Z clean cee56f4
```

The events are `rolled`, `failed` (the upgrade stopped and put the old files back), `stopped` (a check after the upgrade failed), `clean`, `accepted` and `back to`.
