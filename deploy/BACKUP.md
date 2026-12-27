# Backups and restores

A wasp site is its data folder, the nex-db database (`nex/`) and the audit files (`audit.log` and the older ones set aside), plus the master secret (`gate.key`, beside the database unless `auth.secret` puts it elsewhere). Everything else is files you already have: the configuration, the theme folder and the binary.

The database's key comes from the master secret, and backups don't hold it. A backup restores only with the master secret, so keep an export of it offline (`wasp secret export`, see the README). **Without the secret a backup can't be restored.**

Don't copy `nex/` while wasp runs. A copy made mid-write can't be trusted. Let wasp make the backups itself, or copy the folder while it's stopped.

## Turning backups on

```toml
[backup]
path = "/home/you/wasp-backups"   # a folder of its own, not inside the data folder
every = "1h"                      # 1m to 7d
```

wasp then backs up:

- when it starts;
- every `every` while it runs;
- once more when it stops cleanly (SIGTERM, or the start shim letting go).

The first backup writes a full copy, called a base. Writes go on while the database's files are copied: they wait only while the backup fixes its starting point and while it adds the last few log records, which takes milliseconds even for a large database. Reads never wait. Every later backup only appends what changed since. Each one goes to the log as `backup made`, with `ms`, how long the backup took, and `held_ms`, how long writes waited. One that held writes for more than a second is also a warning, `backup held writes`, and a failure goes to the log as `backup failed` with the reason. If the database's log moved past the last backup (a lot was written since), the next one starts a new base and says `backup begun again`. If the backup folder is one this release can't read (damaged, or made by a newer release in a format it doesn't know), the next backup first writes a new base in a folder of its own. Only when that works is the old folder set aside whole, as `nex.<time>.unreadable`, for the release that can read it. That folder is never pruned. If the new base fails too, the trouble is the database, not the folder: nothing is set aside, and the backup fails with both reasons. A new base like this is made once a day at most, and up to three `nex.<time>.unreadable` folders may stand side by side, so the site keeps making backups while a person looks at the first; none of them is ever deleted by itself. No new base is made at the fourth, without room for it beside them, or once the backup disk is 80% full. Past any of those, every backup fails until a person looks. The reason goes in `NEEDS-A-PERSON` in the backup folder, and the status shows `backup_needs_person` 1 and `backup_failures`, the failures in a row. While a `nex.<time>.unreadable` folder is in the backup folder, every backup counts as a failure and keeps the file, even one that works, and the log says `a backup that does not restore waits for a person`. Look at the folder, then move it out of the backup folder or remove it. Don't rename it inside the backup folder: a name like `nex.<time>.old` is taken for a backup set aside and pruned. The next backup that works after that removes the file and sets both back to 0. A shorter `backup.every` keeps a busy site on quick appends. Older backups set aside are deleted after a backup that finishes whole, a few files at a time with short pauses, so removing a large one doesn't slow the database's writes. None are deleted in the first two hours after the site starts (`backup.prune_after_start`, `0s` to `24h`), so a fresh start's first readings never see it.

The folder looks like this:

```text
wasp-backups/
├─ nex/              the database's backup: a base, then everything committed since
├─ nex.<time>.old/   an earlier backup the database had moved past (the two newest are kept)
├─ before-sealing/   the backups from before content was sealed, once it was (never pruned)
├─ sealed-at         when content was sealed
├─ before-keying/    the backups from before store keys were keyed, once they were (never pruned)
├─ keyed-at          when store keys were keyed
├─ before-file-sealing/  the backup's copies of the files from before they were sealed (never pruned)
├─ files-sealed-at   when the files sent in chat and the pictures were sealed
├─ blobs/            the files sent in chat, the pictures and the originals, by realm, sealed as they are kept
├─ blobs-gone/       per store, the files the site no longer has and when a backup first found each gone
├─ originals-verified/  per realm, the originals whose copy here was read back and matched its SHA-256
└─ audit/            the audit files, owner-only
```

Each new original (a photo or video kept byte for byte) is read back from `blobs/` after it is copied and checked against the SHA-256 its record holds. A missing or damaged copy fails that backup, with `backup failed` in the log naming the original.

### Files the site no longer has

Each backup copies the files that are new in each store (a realm's chat files, its pictures, its originals). A file the backup has that the site no longer lists is not deleted at once:

- An original's copy stays as long as its record is there, whatever the site's folder holds. A record is removed 30 days after the original is deleted, and the copy then goes like any other file. If records name files the site no longer lists, the log says `files gone from the site kept in the backup: records still name them`. If a backup runs before a realm's originals are known to it (not set up yet, or turned off), nothing is deleted from that realm's originals in that backup, and it isn't held or counted as a failure.
- Any other file stays for 7 days from the first backup that found it gone, then the next backup deletes it. When that was is kept in `blobs-gone/<store>`, written so a stop at any point leaves it whole, so a restart doesn't start the week again. A file that comes back on the site is crossed off.

So a file the site no longer has leaves the backup 7 days after the first backup that found it gone. An original leaves it 7 days after its record goes, which is 30 days after the original is deleted.

This tidying happens after a backup has run to its end: one that finished whole, or one that ended with the files it couldn't copy named. It is done store by store, and only in a store the backup could list both when it began and at the end. A store it couldn't list is left as it is, nothing deleted and nothing noted, and the backup names it as a whole store it lacks. A file the site dropped after the backup began counts as gone from the next backup on, since the database's backup taken at the start may still name it. A backup cut short tidies nothing.

Some losses are held instead: nothing is deleted from that store until a person looks. A store is held when its folder can't be listed (a missing mount, say), when its records can't be read, when it lists none of its files while the backup still has some, or when one backup finds more than 20 files gone from it at once that are also more than a tenth of its copy. A held store fails every backup, `backup failed` in the log with the stores and why, and `files held in the backup` for each. The status shows `backup_failures` rising, `backup_files_held` with how many files, and `backup_held_stores` naming each store and its count, also while a held store can't be listed. The files are still copied in as they come, but a held copy keeps its sealed mark as it was until the hold ends.

If the site lost the files by mistake, put them back: the next backup finds them and stops holding. If they were meant to go (many files cleared at once on purpose), confirm it:

```bash
wasp backup held                       # what is held, and why
wasp backup confirm-gone users         # every held store of realm users
wasp backup confirm-gone users.pictures
wasp backup confirm-gone --all
```

This works with the site running or stopped: it copies the names of the held files into a note in `blobs-gone/` that the next backup reads. Only those files, if they are still gone, then wait their 7 days like any other, and are never deleted at once. Anything else gone by then is judged as usual, so if more files went after the confirmation the store is held again for them, and a store that lists none of its files is still held. A store held because its folder couldn't be listed or its records read names no files, so there is nothing to confirm: it stays held until the folder can be listed and the records read, and both commands say so.

`wasp secret rotate` gives every sealed file a new name, so it leaves a note of its own. The next backup takes the copies under the old names as gone, without holding, only while the site still lists at least as many files as are newly gone; they leave the backup 7 days later. If the folder was lost instead, the note waits and the store is held as usual.

This release keeps adding to an existing backup in the format it was begun in, so the release before it can still restore every point in it. A new base it begins (the first backup into an empty folder, or one begun again) is in a newer format that releases before it can't read: restore those with this release or a later one. A copy of the backup folder taken before the upgrade stays a restore point for the release before. A rolled-back release that meets a new-format base sets it aside whole as `nex.<time>.unreadable` and begins its own (see above).

When the upgrade seals the content stored in plaintext, every backup made before it still holds that plaintext: `nex` and each `nex.<time>.old`. All of them are moved into `before-sealing/`, which is the way back (`wasp restore <backup.path>/before-sealing`), and the next backup begins a new base. Keying the store keys (the paths, unique values and type names kept in the clear before) does the same with `before-keying/` and `keyed-at`. The `RESTORE` file in each folder names the backup in it that undoes the last upgrade, and `wasp restore` on the folder restores that one. `wasp check` and every backup warn while either folder is there, and name any backup put aside before the time in `sealed-at` or `keyed-at` that sits outside them. Destroy them once you no longer need to roll back.

Sealing the files sent in chat and the pictures moves only `blobs/` into `before-file-sealing/`, where it still holds them in the clear; the database's backups stay, since they hold no files. The next backup copies the files again, sealed. Going back after that upgrade doesn't need this folder (`wasp rollback` unseals the files in place), so destroy it once you no longer need the backups from before. It can be large: as large as the files the site kept.

`audit/` gets a copy of `audit.log` with every backup, and each older audit file once. wasp never removes anything there, so it holds the whole record even after the site has removed its own old files.

When the database is restarted, its log can move past what the backup holds. The next backup then moves the old one aside as `nex.<time>.old` and starts a new base. The two newest of those are kept and older ones are removed.

The backup holds no key, but it still holds the site's content, the email addresses and everything else the site stores. Keep it as private as the data folder: owner-only, never in a web-served folder.

Backups made by older versions of wasp hold the master secret as `gate.key`, and older databases kept their own key in `nex/auth/keys`. The first start of this version moves the database onto the master secret and the next backup removes `gate.key` from the backup folder. An older backup set aside as `nex.<time>.old` that still holds its key is named in the log (`an old backup still holds its database's key`): delete it, along with any copies of the backup folder made before, once a new backup has been made.

## Copying it off the server

A backup on the same disk as the site doesn't survive the disk. Copy the folder somewhere else on a schedule, for example with cron on the server:

```bash
rsync -a --delete --exclude=synced /home/you/wasp-backups/ backup-host:wasp-backups/ \
  && rsync -a --delete /home/you/wasp-backups/ backup-host:wasp-backups/
```

The first pass copies everything but the log folders' `synced` marks, and the second adds them, so a mark never arrives before the files it speaks for. Copy the folder the same way with any other tool: `synced` files last.

A copy can catch a backup being appended. The next copy fixes that, and a restore checks the backup first and refuses a damaged one.

A backup is made in steps: the database first, then the files its records name, then a check of the originals in the copy. While that runs the folder holds `BACKUP-RUNNING`, and `nex/nex.good` names the last backup that got through every step with every file. The marks live inside `nex`, so they move with it when it is set aside.

- **Cut short.** If the site stops in between (a power cut, a crash, a restart), the database's backup already names files that were never copied. So `wasp restore` and `wasp backup verify` go back to the last backup that ran to its end, say so, and leave out what came after it. If no backup in the folder ever ran to its end, they refuse and name the copy to try instead: the newest `nex.<time>.old` beside it with a finished backup in it, by its full path, when it was made, whether it is known to be whole, and the command that restores it (`wasp restore <backup.path>/nex.<time>.old ...`, up to its own marks). They never restore it by themselves: an older copy brings back accounts removed and access taken away since it was made, so a person decides. When there is no such copy but a `nex.<time>.unreadable` beside it holds finished backups, they name that one, say it was set aside as damaged, and point to [Getting finished backups out of a damaged copy](#getting-finished-backups-out-of-a-damaged-copy). With nothing at all, they say so: restore from another backup folder. A prune always keeps the copy they would name. A backup whose database restores to an earlier commit than its marks say its last finished backup reached is damaged (a lost write or bit rot in its log, never a power cut): `wasp restore` and the check refuse, give both commits, and name the copy to restore instead, the same way. When no whole copy is left, `wasp restore ... --up-to <commit>`, with the commit the refusal names, restores that backup up to it, and says which commits are not in it: what was removed or taken away in them is back, and what was made in them is gone. It is never the default, takes no other commit, and a check doesn't offer it. A backup with no marks, made by an older release, can't be checked this way, and a restore of it says so. A copy set aside while its first pass was cut short, before it had any marks, holds `nex.unsure`, and a restore of it says it isn't known whether all its files were copied. A mark found in `nex` with no backup beside it speaks for nothing: the next backup sets that folder aside and begins a new base, which has no marks until its own pass ends. The same goes for a change's folder (`before-sealing`, `before-keying`): its backup restores up to the marks that went with it.
- **Files missing.** A backup that ran through every step but couldn't copy or check some files (a permission, a bad sector, a damaged original) copies all the others and knows exactly which ones it lacks. It writes them to `nex/nex.ended`, with its last commit. A line `<store>/*` means none of that store's files could be listed or checked, and a restore names that whole store. A restore then goes to that commit, the newest one, and lists the files it lacks. `wasp backup verify` passes it as long as every original it lacks is on that list; it checks originals only, not the files sent in chat or the pictures.

The next backup that finishes whole copies the missing files, removes `nex/nex.ended` and is trusted whole again. Copy `BACKUP-RUNNING` along with the rest. Going back to an earlier backup never deletes a file: the files copied for the backup that was cut short stay in the folder, and the next backup that finishes names them again. Old set-aside backups are pruned only after a backup that ran to its end, whole or with its missing files named, and the newest one with a finished point of its own, the newest known to be whole and the newest with an ended one always stay, as long as they hold a backup. A backup being pruned is renamed `nex.<time>.pruning` first, so one that stops partway is never taken for a backup, and the next prune removes it.

The first backup after upgrading to this release notes the last commit of the backup already there as finished before it starts, so a first backup cut short still leaves something to restore. To find that commit it restores the backup into `nex.reading` beside it, opens that copy with the database's own key, reads every realm's accounts and every content space as `wasp restore --verify` does, and removes it after, so it needs room for one more copy; without the room, nothing is moved and no backup is made while the disk is that full: each pass fails, counts in `backup_failures`, and goes to the log as `backup failed` with the reason, until there is room and the old backup has been read. If the free space can't be read, it reads anyway. It runs while the site opens its door, never holding the start. If the site stops while it reads, the next start removes `nex.reading` and counts that as a read that failed: it reads it again, and after a second stop it sets the backup aside untouched as `nex.<time>.unreadable` and begins a new base. A backup that was never read is never built on. The older release may have stopped after the database's backup and before its files, so the commit noted is not known to be whole: a restore to it says so, until a backup by this release runs to its end. If nex-db finds that backup damaged, when it restores it or when the copy opens (a log file missing from it, say), it is set aside as `nex.<time>.unreadable`, the backup begins a new base, and every pass counts in `backup_failures` and `backup_needs_person` until a person has dealt with it (see above). If it can't be read for another reason, a full disk say, or a copy that opens but doesn't read to its end, it stays where it is: that backup fails and says why, and the next one reads it again. If that one fails to read it too (a file missing from it never comes back), it is set aside untouched the same way, a new base begins, and `backup_needs_person` says which folder to look at.

Each backup that doesn't finish whole goes to the log as `backup failed` or `backup not finished`, with where a restore goes now (`restore`) and how old that point is (`restore_age_s`). The status counts them in `backup_failures`, which goes back to 0 only when one finishes whole, and shows `backup_restore_age_s`, `backup_restore_cut_short` (1 when a restore goes back to an earlier backup), `backup_files_missing` (single files) and `backup_stores_missing` (stores none of whose files could be listed or checked). `wasp restore --verify` says where a restore goes and how old it is.

`wasp db log-cut` always compares with the last commit the newest backup holds, cut short or not, so it never approves a cut that drops commits a backup kept.

**Rolling back to a release before this one.** Older releases make whole backups but never remove `BACKUP-RUNNING`. Their backups also leave this release's marks as they were, so after going back the marks name a point from before the rollback, whether or not a backup was ever cut short. Once the older release has made a backup (`backup made` in its log), always remove `BACKUP-RUNNING`, `nex/nex.good`, `nex/nex.ended` and `nex/nex.unsure` from the backup folder by hand before running this release again. The next backup by this release then starts from the last commit the older one made.

`wasp backup verify` also checks that every original the restored database names (deleted ones aside) has its file in the backup's copy. A missing file fails the check, whatever caused it, unless the backup's marks name it as missing. The check names each one (up to 20, then a count) with the account that sent it. It doesn't yet check the files sent in chat or the pictures.

## Restoring

1. Stop the site, or leave it running if you're restoring next to it to check.
2. Make a new data folder from the backup. wasp refuses to restore over a database that's already there:

   ```bash
   ./wasp restore /home/you/wasp-backups /home/you/wasp-data-restored --secret /path/to/site-secret.key
   ```

   `--secret` is the file `wasp secret export` wrote. This writes `nex/`, `gate.key` and the audit files into the new folder and prints what it did. Everything is made in a folder of its own, `nex.restoring-<time>` beside `nex`, and moved in last, the database after the rest. A restore that fails removes only that folder. One stopped part way (a kill, a power cut) leaves it, and no `nex` or an empty one, and a start then refuses to make a new database there until you delete the folder and restore again. That folder may hold a copy of the master secret: delete it, don't keep it. Into a data folder that already holds files, a restore only adds: a file there already stays as it is, and the files sent in chat that are newer than the backup are kept. A restore that fails after it began moving the secret, the audit files or the files in says which ones are in place; the database is the last thing moved in, so a restore again into the same folder finishes it. If `nex` can't be read, or something came into it while the restore ran, the restore refuses and leaves it as it is. Before anything is moved in, the restored database is opened: a master secret that doesn't open it refuses the restore, and no copy of that secret is written, so the next try with the right one goes into the same folder. If nex-db finds the restored database damaged when it opens (a log file missing from the backup, say), the restore refuses, leaves nothing, and names the newest finished copy set aside beside it, as for other damage. Any other failure to open it doesn't stop the restore: the database is moved in all the same, so you have a folder to work on, and the restore says first that the database didn't open and why, then that nothing in it was checked. When it opens, the originals it names are checked against the backup's files, as `wasp restore --verify` does. Each one without its file is named on a `missing:` line, and each file the backup's marks name as missing on a line of its own. A check that couldn't run (a store that can't be read) is a `not checked:` line, never a missing one. In any of these cases the last line says the restore is in place but incomplete, and `wasp restore` exits with 65 instead of 0. To restore with the secret already on the server, where `auth.secret` names it, use `--secret-in-place /path/to/that/file` instead. That writes no copy of the secret, checks that the database opens with it, and leaves a folder that opens with `auth.secret` as it is. Without `--secret`, a restore refuses a backup whose database opens only with the master secret, and leaves nothing behind. Delete the copy of the secret you brought to the server once the site runs, if `auth.secret` keeps it elsewhere.
3. Point the site at the new folder (`nex.path = "/home/you/wasp-data-restored/nex"`) and start it. With `auth.secret` set, the secret moves from the new folder to that place at the first start. That first start reads every file of the restored database once before it opens, a few seconds for a few hundred MB. Behind the Passenger start shim a start has `WASP_START_TIMEOUT` seconds (60 by default): on a database of several GB, raise it for that start.

A revocation the backup holds after the point a restore goes to (a sign-out everywhere, a ban, a password change, a revoked key) is applied again when the restored database first opens. What was done after the backup was made, the backup doesn't hold, and a restore brings it back: accounts removed since come back, and so does access taken away since (bans, password changes, sign-outs, revoked keys). The older the backup, the more that is. A restore of a copy set aside (`nex.<time>.old`, or a change's folder) says when the copy was made. After a restore, remove those accounts and take that access away again. A restore to before a removal can also bring back the removed account's directory entry and session records, though not its access: after every restore, run `wasp account cleanup` to see them, then `wasp account cleanup --clear` to remove them.

**Backups from before an upgrade.** After an upgrade to a build on nex-db 0.9.57 or later, the backup folder's database backup from before it can't be added to. The first backup after the upgrade, which runs as the site starts, beside the start, puts it aside as `nex.<time>.before-upgrade`, never pruned, and begins a new one. It does that only once per accepted upgrade: `--reauthenticate` leaves a record in the database folder, and that backup uses it up. Before it puts the old backup aside, it checks it: everything in the backup folder must belong to the site's account and be writable by it alone, and a copy of the backup is restored into a temporary folder, opened with the database's key, and every realm and space read. Only then does it write a mark into the backup, a digest of the very files it read, made with a key from the master secret. So the mark vouches for the backup as this build read it at that moment, whole, and for nothing before; a file changed while it was checked fails the mark. A stop at any step leaves the backup where a restore finds it: in place until it is put aside, and a restore of the backup folder that finds no backup in it names the copy put aside. The next backup finishes the job. Trouble that may pass (the temporary folder full or missing) leaves the backup in place, unmarked, and that backup pass fails and is tried again at the next one. That check needs room in the temporary folder for about twice the backup, and memory on top of what the site already uses, growing with the backup: on Linux about 30 MB more for a 15 MB backup, about 110 MB for 60 MB and about 140 MB for 150 MB. With a backup of several GB, make sure the server has that much memory and space free before you upgrade.

A backup that nex-db no longer adds to at any other time (no accepted upgrade, or the record already used up), or one that fails the check, is never marked: it is put aside as unreadable and the status says a person is needed, as for any backup this build can't read.

A marked copy where the newest backup belongs (`<backup.path>/nex`, after a backup pass stopped before putting it aside, or put back by hand) is never taken for the newest backup: a restore or check of the backup folder refuses it, says it is the copy from before the upgrade and when it was marked, and names its own folder to restore it by. The daily rehearsal counts that as a failure.

A restore or check of a marked backup needs the master secret (`--secret`, the file `wasp secret export` wrote, so it works when the data folder is gone). It copies the backup into the restore's own folder, checks the mark there, and restores from that copy. A copy with no mark, a mark that doesn't check, or a file in it that changed is refused, and so is any other backup nex-db can't vouch for. See [Restoring a copy wasp can't vouch for](#restoring-a-copy-wasp-cant-vouch-for).

Restore a live site only to its newest point. If you ever have to go back further (a restore that goes to an earlier backup because the last one was cut short, a `nex.<time>.old`, or a change's folder), keep the site closed to visitors and check these by hand first, for every account changed since that point: the roles it holds, its passkeys, its bound devices, and which of its recovery codes are used up. Set each back to how it was before the restore, then open the site.

## Checking a restore

On the restored site:

- `/ready` answers 200;
- someone signs in with their password;
- a browser that was signed in before the backup is still signed in. That shows the right master secret came back;
- an API key made before the backup still works;
- the pages and posts are there;
- in `/chat`, conversations, groups and their messages are there, and so are rooms with their settings. Rooms are empty, since nobody is in them yet.

## Checking a backup without restoring it

```bash
./wasp restore --verify /home/you/wasp-backups --secret /path/to/gate.key
```

This restores the database into a new temporary folder, opens it with the key that comes from the master secret, reads every realm's accounts and every content space, and removes the folder, whether the check passed or not. The secret is read where it is: nothing is written next to the copy, and a secret file that isn't there is never made. It prints what it read, in counts, and exits non-zero when the backup doesn't restore, doesn't open with that secret, or a realm or space can't be read. A backup pass, a restore, a check and the log cut's look at the backup never run on the same backup folder at once: each holds the lock file `BACKUP-LOCK` in it while it runs. A restore or check that finds a pass running waits for it up to 30 seconds, then refuses and says so; try again once it has ended. A pass that finds a restore or check running is skipped, and the log says `backup skipped` and who holds the lock when the system says; the third in a row, or one when the last finished backup is older than 150 minutes, counts as a failure. Never delete or rename `BACKUP-LOCK`: a new file in its place would let a restore and a pass run at once. A copy of the folder carries the file but not the lock. If `BACKUP-LOCK` belongs to another account (a check run as root made it, say), the site locks it all the same as long as it can read it; if it can't, every backup fails and says whose file it is. On a folder that can't be written (a read-only disk) a restore and a check go ahead without a lock and say so. On a file system without file locks, the site says so once when it starts, and nothing keeps them apart. Even so, check a copy of the backup folder rather than the folder the site backs up into, so the check never holds up the site's backups. Copy it between two passes (no `BACKUP-RUNNING` in it before or after, and nothing in it changed while it was copied), leave `gate.key` out of the copy if one is there, check the copy, and delete it afterwards. It checks the database only, not the files sent in chat.

## Rehearsing a restore beside the running site

```bash
./wasp restore /home/you/wasp-backups /home/you/rehearsal/data --secret-in-place /path/to/gate.key
```

This makes a data folder from the backup like a normal restore, but the master secret stays where it is: no copy is written into the new folder. The restored database is opened once with the key that comes from the secret, to show it is the right one, and the restore is refused (and the restored database removed) when it doesn't open. A copy of the site started on that folder needs `[auth] secret` set to the same file, its own `nex.path`, `backup.path` and socket, and its mail sent somewhere that delivers nothing (`mail.sendmail` pointing at a program that only writes the message to a file), so a rehearsal never mails anyone. Use it for a scheduled rehearsal on the same server, where one more copy of the secret would be one more place it could leak from. Restore from a copy of the backup folder made between two passes, as for a check, never from the folder the site is backing up into.

## After a crash

When wasp closes the database it writes `CLOSED` in the database folder, with the machine's boot id, and every open removes it first. So a wasp that was killed, crashed, or lost its machine, whether while the database was open, opening or closing, leaves the folder without it. The next start that finds it missing, or finds one from before the machine last started, copies the database folder before opening it. Opening is what repairs the files, and a repair can succeed and still remove what a later fix would need. The copy goes to `nex.crash-copies/<time>/` beside the database: owner-only, written to disk before the open, and the newest five are kept. The start says why in the log, with `the folder was copied to`. The first start of a version with this check copies the folder once too, since nothing says how the last one stopped. If the copy can't be made (a full disk, permissions), the start refuses to open the database and says why: free the space and start again.

Stop wasp with a signal it can act on (`SIGTERM`, or the application server's own restart) and never with `kill -9`: it closes the database before it exits. The close is the last step of the stop and happens while wasp still handles signals, so more `SIGTERM`s during the stop, as when the whole web server is stopped, don't cut it short. A stop takes at most 15 seconds from the first signal, well inside the 20 seconds the Passenger start file waits before `SIGKILL` (`WASP_STOP_TIMEOUT`): the drain of open requests and backups share the first 8, the close gets the next 5, and the last steps the rest. A backup still running at 8 seconds stops before its next file, cut short, and no stop backup is made; the next backup finishes it. The log says `backup cut short by the stop`, and it doesn't count as a failed backup. A restore still goes to the last backup that finished, so if pass after pass is cut short, `backup_restore_age_s` in the status keeps growing, and the status shows it from the moment wasp starts. The database's own copy, once begun, runs to its end: on a large database a new base can take longer than the stop, and then the database closes after it, or, if the process is ended first, the next start copies its folder aside and replays its log, as after a crash.

Some refusals need a person, never a retry. wasp logs each one with its kind (`"refusal":"database-log-damaged"`, `database-sync-failed`, `database-store-damaged` or `database-not-authenticated`) and exits with 78. Behind the Passenger start shim (`deploy/passenger/app.js`), the shim then stays up and answers every request with `503`, the kind in an `x-wasp-refused` header and `Retry-After: 3600`, instead of starting wasp again and again. The reason is in wasp's log and in `run/wasp.refused`, never in the answer. A keep-warm or health check sees that header. Once it's fixed, restart the application (in cPanel, **Restart** on its page).

- **A database nex-db can't vouch for** (`database-not-authenticated`). The start refuses, changes nothing, and keeps the record of a clean close. Right after an upgrade from a build on an earlier nex-db, or after going back to one and forward again, with the site stopped cleanly for it: run `./wasp db upgrade --reauthenticate` once (see "Upgrading an install" in the README). It refuses a database that wasn't closed cleanly on this boot of the server: after a kill or a crash, and after a server restart between the stop and the upgrade, start the earlier build once and stop it, then upgrade again with `--reauthenticate`. The earlier build recovers the folder and loses nothing. If `wasp upgrade` met the refusal, the earlier build is already back and running: don't run `wasp rollback` (that puts the new build back in, and every page answers 503); upgrade again. Restore a backup only if the earlier build refuses the folder too, or if nobody upgraded the site and it still refuses. If writing to the disk failed during the step (`SYNC_FAILED`), no build opens the folder until someone looks: copy the whole folder somewhere safe, check the disk, remove `core/SYNC_FAILED`, start the earlier build once and stop it, then upgrade again.
- **Writing to disk failed.** The database stops, leaves `core/SYNC_FAILED` in its folder, and every start refuses until that file is gone. Copy the whole database folder somewhere safe first, check the disk (space, errors in the system log), then remove `core/SYNC_FAILED` and start again.
- **A damaged store.** The start refuses, removes nothing, and names the damaged files. Copy the whole database folder and keep the original as it is. On the copy, move the damaged files out and rebuild the store's list of files, as the message says, then open the copy and compare it with the newest backup before anything replaces the live folder.
- **A damaged record in the log, with good records after it** (`database-log-damaged`, nex-db's NEX-1016). The start refuses and changes nothing. After a power cut this is most often a group of commits torn while it was written, none of them acknowledged, so a cut at the damage loses nothing anyone was told was saved. Damage to the files can look the same, though, and then a cut can drop saved commits. So decide with the newest backup, not by guessing. On a live site the cut is the site owner's call alone: nobody cuts or replaces a live site's log or stores without the owner's word, whatever the preview says.
  1. Keep wasp stopped. Copy the whole database folder somewhere safe and leave that copy alone until you're done.
  2. Preview the cut:

     ```bash
     ./wasp db log-cut /home/you/log-cut
     ```

     This copies the commit log to `/home/you/log-cut` (a folder that must not exist yet), cuts the copy at the damage, and changes nothing in the database. It prints where the damage is, how much the cut removes, the last commit it keeps, and how that compares with the newest backup. For that it copies the backup's database beside the scratch folder and restores the copy into a temporary folder, with the master secret read where it is, then removes both; without room for them it reads the backup where it is and says so. Without `--cut-at` it never cuts.
  3. If it says the cut keeps everything the newest backup holds, and the owner agrees, cut at the commit the preview named:

     ```bash
     ./wasp db log-cut /home/you/log-cut-2 --cut-at <the last commit the cut keeps>
     ```

     The scratch folder is again a new one, on the same disk as the database. The command shows the preview again and cuts only when the last commit it keeps is the one you named and no backup holds commits past it. The log from before the cut is kept whole, the removed tail with it, beside the database folder as `<nex.path>.log-before-cut-<seconds>`: keep it until the site is checked. Then restart the application.
  4. If it says the newest backup holds more than the cut keeps, or it can't read a backup, don't cut. Restore the newest backup instead (above, or with `--secret-in-place` to leave the secret where `auth.secret` keeps it), and keep the damaged folder for a look later.
  5. If the start after a cut refuses with a corrupt store (`Corrupt`, NEX-1007), the cut dropped commits the stores already hold: put the original log back (from `<nex.path>.log-before-cut-<seconds>`) and restore as in step 4.

  nex-db's own `docs/RECOVERY.md` gives the full reasoning.

## Getting finished backups out of a damaged copy

A backup set aside as `nex.<time>.unreadable` is one nex-db found damaged, most often a record in its commit log that can't be read, with whole records after it. The backups that finished before the damage are usually still in it. The site never touches that folder again, and it may be the only copy you have of them, so never work on it in place: work on a copy. `wasp restore` and `wasp restore --verify` take such a copy like a set-aside one, up to its own marks, and when it doesn't restore they say what's wrong with it and point here.

1. Copy it out of the backup folder, between two passes as for a check, and leave `gate.key` out of the copy if one is beside it:

   ```bash
   mkdir /home/you/damaged
   cp -a /home/you/wasp-backups/nex.<time>.unreadable /home/you/damaged/
   ```

2. Check the copy:

   ```bash
   ./wasp restore --verify /home/you/damaged/nex.<time>.unreadable --secret /path/to/site-secret.key
   ```

   `--secret` is the file `wasp secret export` wrote: the copy has no secret beside it. If the check passes, restore it as in step 5. A damaged copy no longer matches what nex-db wrote down for it, so the check refuses it whole. Check it again with `--trust-unmarked-copy` added, which takes the copy as it is: give it only for a copy you made yourself from your own backup folder. A damaged log then refuses with nex-db's NEX-1016 and the byte where the damage starts (`stops at a damaged record at byte <n>`).

3. Cut the copy's log at that byte. wasp has no command yet that cuts a backup's log, so this is done by hand, on the copy only. The log is in the copy's `log/` folder, in files of 16 MiB (16777216 bytes) numbered from 0, and the byte the check names counts from the start of the first one: byte `<n>` is in file number `n / 16777216`, at `n % 16777216` in it. A record can start near the end of one file and go on into the next; the cut goes where it starts. The lines below cut that file there and move every file after it out of the folder. They stop without changing anything when `n` isn't a number or names a file that isn't there:

   ```bash
   (
     set -eu
     cd /home/you/damaged/nex.<time>.unreadable/log
     n=<the byte the check named>
     case $n in '' | *[!0-9]*) echo "n is not a number: set it to the byte the check named"; exit 1 ;; esac
     seg=$(printf '%020d.wal' $((n / 16777216)))
     [ -f "$seg" ] || { echo "there is no $seg here: check n and the folder"; exit 1; }
     mkdir /home/you/damaged/after-the-cut
     for f in *.wal; do
       if [[ "$f" > "$seg" ]]; then mv -- "$f" /home/you/damaged/after-the-cut/; fi
     done
     truncate -c -s $((n % 16777216)) "$seg"
   )
   ```

   When `n` falls exactly on the start of a file, that file is cut to 0 bytes. That is fine: the log ends where the file starts.

4. Check the copy again, with `--trust-unmarked-copy`: a cut copy has changed, and nothing else takes it. It now says the database restores only to commit `<a>`, while the last backup that ran to its end reached a later one: the commits after `<a>` were in the part of the log that was cut. A copy made by an older release has no marks: the check then passes, and says it isn't known how far its last backup got. Restore it without `--up-to`: it goes to the last commit before the damage, which may be part way through a backup that never finished, and it names every file it lacks.

5. Restore the copy up to that commit, into a new data folder:

   ```bash
   ./wasp restore /home/you/damaged/nex.<time>.unreadable /home/you/wasp-data-restored --secret /path/to/site-secret.key --up-to <a> --trust-unmarked-copy
   ```

   It says which commits are not in it: what was removed or taken away in them is back, and what was made in them is gone. If the cut falls inside a backup that never finished, the files it was copying may be missing, and the restore names each one. It exits with 65, since the restore stops short of the copy's last commits. Treat it as an older backup: check it as in [Checking a restore](#checking-a-restore), and before a live site runs on it, go through the accounts changed since, as [Restoring](#restoring) says.

Keep the copy in the backup folder as it is until the site runs on a restore you have checked.

## Restoring a copy wasp can't vouch for

A backup nex-db can't vouch for, and that has no mark from wasp that checks, is refused by every restore and check. These are: a backup folder from before an upgrade that no backup has put aside yet, a copy put aside at an upgrade whose mark is gone or doesn't check or whose files changed, a copy put aside when no mark could be made (a database on its own key file), a backup put aside as unreadable because nex-db no longer added to it and no accepted upgrade explained it, a backup folder damaged by bit rot, and a damaged copy cut at its damage (see the section above).

`--trust-unmarked-copy`, given to `wasp restore` or `wasp restore --verify`, takes such a copy as it is. Nothing in it is checked against what was written, and wasp logs that the copy was taken on your word. With it you take on that every file in the copy is what wasp or nex-db wrote: whoever could change a file in it could change what the restored site holds. Give it only for a copy you made yourself, from a folder only the site's account could write, and that nobody else could reach since. Prefer, in this order, the newest backup that restores without it, a copy put aside with a mark, and a copy from another server you trust. A restore with it is a restore of an older backup: check it as in [Checking a restore](#checking-a-restore), and keep the site closed to visitors until you have.

## What a restore can't bring back

- **Anything after the last backup.** Up to `every` of writes can be lost: new accounts, posts, messages. A shorter `every` loses less.
- **Who is in each room, and open connections.** Presence is never stored. Everyone reconnects, and the page does that by itself.
- **Messages in ephemeral rooms.** They were never stored.
- **The process's own memory:**
  - the guest page cache, which fills again;
  - a sign-in that was half done, which starts over;
  - the per-address sign-in and wrong-code counts;
  - chat and API budgets and slow-mode timers;
  - bans and strikes the door added on its own.

  Bans in the configuration (`door.ban`) come back with the configuration.
- **The configuration, the theme folder and the logs.** They aren't in the backup, so copy them with the rest of your files.
- **Accounts kept by the gatekeeper** (`auth.store = "gatekeeper"`). They live in memory and are never backed up. Backups are for nex-db sites.

## On Windows

`Stop-Process`, which the local preview's `stop.ps1` uses, ends wasp without a clean stop, so the final backup isn't made. The last one is the latest of the timed ones.

Save the configuration file without a byte-order mark, since wasp refuses one that starts with it. PowerShell 5's `Set-Content -Encoding utf8` writes one; use `[IO.File]::WriteAllText` with `UTF8Encoding($false)`.
