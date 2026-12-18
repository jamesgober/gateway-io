# Paired capacity runs

Two commits measured back to back on one Windows machine with WSL, to tell
whether a change makes wasp faster or slower under the capacity mix
(`crates/wasp/examples/capacity.rs`, `dev/ci/capacity-linux.sh`).

- `pair-run.sh` runs pairs at one step until enough are valid, starting
  each only when the machine is quiet.
- `run-half.sh` is one half: CI, the bundle, the run in WSL.
- `wsl-capacity.sh` is the WSL side: builds the driver, runs the harness.
- `pair-judge.py` reads the results: a pair counts when both halves had
  little other load on the machine, and the median p99 ratio over valid
  pairs is held against the limits in "The check" below.
- `host-cpu.ps1` samples the machine's CPU and the WSL VM's share every 5 s,
  `host-disk.ps1` the host's C: drive (reported only).

```sh
export PERF_DIR=C:/perf PERF_WSL_DISTRO=Ubuntu
bash dev/perf/pair-run.sh 500 feeds pr <main sha> <main worktree> <pr sha> <pr worktree> >pairs-500.log 2>&1
```

## On GitHub's runners

When WSL can't run, the same pairs run as CI jobs (`.github/workflows/capacity-pairs.yml`, started by a push to `perf/ci-pairs` with the settings in `dev/perf/ci-pairs.env`):

- `ci-pair.sh` runs one pair's two halves back to back on one runner, in `pair-run.sh`'s order. Pairs run side by side, each on a runner of its own; a ratio is only ever taken between two halves on the same VM.
- `ci-half.sh` is one half: the commit's CI bundle, this harness over its source, `wsl-capacity.sh` with the site on CPUs 0-1 and the driver on 2-3 (the runner has 4).
- The host sampler's place is taken by the VM's CPU steal from `/proc/stat`, every 5 s, in each half's own `host-cpu.csv` with the same columns, so a pair is valid under the same 25% and 5-point rule. What other tenants do to caches and memory bandwidth isn't seen; the runners' own A/A measures what that adds.
- Runner pairs are judged only on limits from a 7-pair A/A on the runners, with the store on tmpfs (`PROBE_BAR_CI_TMPFS`, `SAVE_PROBE_BAR_CI_TMPFS`, with `PERF_HOST=ci`), and never on this machine's limits, or the other way round. The fallback to 500 applies to them the same way.
- Runners differ: GitHub hands out Intel Xeon 6975P and AMD EPYC (7763, 9V74) VMs of 4 CPUs, and at 1000 visitors the EPYC ones saturate (probes at 4 to 14 a second against 20 and 30, p99 in seconds), so their probes fall under the minimum counts and don't count for the probes; the pair's reads still do, both halves being on one VM. More pairs are run until 7 have each probe usable.
- Limits set so far on the runners, store on tmpfs: save probe at 1000, 1.22, from the A/A of fa5f1b2 against itself (pairs 10-32, 2026-12-18: 23 valid, 11 with the save probe usable, ratios 0.35 to 1.23). Password probe at 1000, 1.10, from the same A/A with pairs 10-48 (39 valid, 8 with the probe usable: 0.77 to 1.08, the second largest 1.04, under the 1.10 floor). Provisional until about 20 usable pairs back it: more A/A pairs run when runners are free, and a verdict judged on it says it's provisional. Each half's CPU model is kept in its `cpu.txt` and printed on its pair's line. At 500 (the fallback step, where most runners aren't saturated), from a 14-pair A/A: password probe 1.38, save probe 1.37 (13 pairs with both probes usable). Wide, from single noisy pairs, so results are also read per CPU model.
- The counting halves and the crash test (the runner's own ext4 disk) run as jobs of their own when `SYNC=1` and `CRASH=1`. The judge's output is in the run's summary and the `judge-<prefix>` artifact.

## The check

Set before the runs that use it, not after:

- A pair is valid when each half had at most 25% of the machine's CPU in
  use outside WSL over the step, and the two halves are within 5 points.
- Since 2026-12-16 the store is measured on its code path, not on this
  machine's disk: each half's work folder (wasp, its store, backups) is on
  tmpfs in the VM (`/dev/shm`). Two tests showed why. Large direct writes
  ran at a steady 1 GB/s with no slowdown after 4 GB and none to recover
  from, but small writes each followed by a sync, like the store's,
  switch by themselves between about 1.3 ms and about 4.7 ms a sync, every
  few tens of seconds, whatever the idle time before; Windows' own disk
  counters don't see it (they leave flushes out). That matched the store's
  5 against 15 ms a save and the halves slow from their first second, and
  no wait can remove it. What saves cost on a real disk is out of scope on
  this machine.
- So that tmpfs can't hide a change to durability, syncs per save are
  counted, in a counting half of each side run after the pairs and kept
  out of the timings (`<prefix>-<step>-sync-main` and `-sync-<arm>`,
  300 s). In it wasp runs under strace, which logs each sync call (fsync,
  fdatasync, sync_file_range) and positioned write with the file it went
  to, and the save probe is the only writer: the visitors' sign-ins,
  saves, uploads and downloads are sent as reads and the password probe is
  off. Sign-ins can't be told apart by file, since the store puts sessions
  and saves through one commit log, and the visitors' sign-ins run as fast
  as the site answers, so a change that speeds them up would add syncs
  that aren't a save's. The judge divides every sync call by the save
  probe's saves answered 303 (`syncs.txt` by file, `driver.log`). Both
  sides' counting halves run the same probe rate and length, so the
  store's group commit batches alike, and the judge prints both; halves
  more than 2% apart in rate, or of different lengths, are run again
  before the step can pass. A step fails when
  the change's syncs per save are under 0.98 of main's (a skipped sync is
  free on tmpfs and would look faster), and is flagged for a look on a
  real disk when they are over 1.10 of main's. The first tmpfs A/A ran
  strace in its measured halves, with sign-ins mixed in; its two finished
  pairs are not used, and the A/A started again without it. A change to
  the save path also needs the crash test on the VM's own disk (ext4),
  pass or fail with no timing:
  `CAP_TMPFS=0 CAP_CRASH_AFTER=90` for one half of the change at 1000
  (the save probe logs every save answered 303 with a mark in its text;
  wasp is killed with SIGKILL 90 s into the step, started again, and every
  listing must show its last acknowledged mark or a later one).
- A tmpfs guard stops a half as invalid when `/dev/shm` passes 75% or the
  VM's available memory drops under 8 GB (`guard.txt`); the judge prints
  each half's largest store size, most `/dev/shm` use and least memory.
- After the build, the seed and its compaction, and wasp's start, and
  before the driver starts, the disk gate in WSL runs a plain `sync` and
  waits until Writeback is at most 1 MB, Dirty at most 32 MB and io
  pressure over the last minute (`some avg60`) under 1%, at most 15
  minutes. A timeout makes the half and its pair invalid
  (`<prefix>-<step>-<n>-invalid.log`), never run anyway, and the run goes
  on with the next pair; the judge counts these and prints each half's
  wait (`iogate.txt`). Nothing beyond `sync` is done to the VM, which other
  work shares. The driver is built before all of it, so no build lands in
  a half. The host's C: drive is sampled every 5 s and printed per half,
  reported only: there is nothing on it to wait for.
- The judge also prints each half's store time per save over its first
  measured minute, reported, not gated.
- A half counts only when it ran the pair's one step and nothing else.
  `run-half.sh` refuses to start without `CAP_STEPS`, and a failed pair is
  retried by running `pair-run.sh` again, which leaves numbers already used
  alone and runs a whole new pair; a lone half is never judged.
- A step passes when, over at least 3 valid pairs, the median p99 ratio
  (change over main) is at most 1.10 for reads and saves, and the password
  check's median ratio is within its limit.
- A change that may touch password checks (hashing, the pools, threads,
  scheduling, sign-in) needs 7 valid pairs per step, not 3, and the probe
  gates it at that step. Reads and saves keep 3 valid pairs unless their
  own A/A spread says otherwise. Run `pair-run.sh` with `PERF_VALID=7`.
- The probe's limit comes from the probe's own noise, measured before any
  change is judged on it: an A/A run (main against itself, 7 valid pairs)
  at the same step on the same machine. The limit is the larger of 1.10
  and the A/A's second-largest single-pair probe ratio, and is written
  here and in `pair-judge.py` (`PROBE_BAR`, per step) before the next run.
  With fewer than 7 valid pairs, or no limit yet for the step, the probe
  is reported, not gated. For the visitors' password checks and the
  combined sign-in (older results) the limit stays 1.10.
- Saves are read from a fixed-rate save probe the same way. Paired runs
  set `CAP_SAVE_PROBE_PER_S=30` and `CAP_SKIP=write` (in
  `wsl-capacity.sh`): the visitors' own saves become guest reads and the
  probe makes the 30 saves a second they made at 1000, whatever the
  answers take, from 10 threads, each signed in with an account of its own
  (the 10 before the password probe's) and saving its own 16 listings at
  the top of the seeded range in turn: about 8,100 saves per half; a half
  with fewer than 2,500 doesn't count for it. Its limit per step comes
  from a 7-pair A/A by the same rule as the password probe's (the larger
  of 1.10 and the second-largest single-pair ratio), written here and in
  `pair-judge.py` before any change is judged on it. With the save probe
  in the results it gates saves in place of the visitors' saves, which are
  then reported, not gated; with fewer than 7 valid pairs or no limit yet
  for the step it is reported, not gated. Results with the store on tmpfs
  are judged on their own limits (`PROBE_BAR_TMPFS`,
  `SAVE_PROBE_BAR_TMPFS`), from a 7-pair A/A on tmpfs, never on limits
  from runs on the disk.
- The fallback, decided before the A/A: if either probe's limit at 1000
  on tmpfs comes out above 1.25, this machine can't give a verdict on
  saves at 1000. The change's saves are then judged at 500 under the same
  setup, with its own 7-pair A/A there, and its password result at 1000
  stands from the probe.
- History, 2026-12-15: a 7-pair A/A at 1000 on the disk with the save
  probe at 10/s on top of the visitors' saves gave save probe ratios 0.34
  to 3.47 and password probe ratios 0.32 to 4.14; 10 of 14 halves had
  saves at about 1.1 to 1.7 s p99 against about 0.45 s. That led to the
  two disk tests above and to tmpfs.
- Limits set so far, store on the disk: 1000 visitors, 1.21, from a 7-pair A/A on
  2026-12-15 (fa5f1b2 against itself): probe ratios 0.78, 0.96, 1.01,
  1.08, 1.11, 1.21 and 3.07. In the 3.07 pair the second half was slower
  on everything (reads 1.24, saves 1.70), with no more CPU in use outside
  WSL than the first. The same run gave saves 0.85 to 1.70, median 1.10.
  That half's store time per save was 15 ms from its first minute, where
  normal halves start near 5 ms and reach 15 only near their end: it
  started while the disk was still busy, which led to the disk gate.
- History: on 2026-12-15 a 3-pair A/A at 250 (fa5f1b2 against itself)
  gave probe ratios 0.78, 1.28 and 0.54. The same build's probe p99 ran
  from 32 to 58 ms between halves with 5,400 checks in each, so the
  spread is between runs, not from too few samples, and 3 pairs can't
  tell a 1.1 to 1.3 effect from it. The likely cause is where the WSL
  VM's virtual CPUs land on the host's two core groups, which hash at
  different speeds.
- An idle second pool (a control, closed unmerged), at 250 against its
  main: probe 1.28, 0.82 and 1.33 (median 1.28), reads median 1.17, saves
  1.03, and in an earlier run on the visitors' checks password 1.14, 1.33
  and 0.81; its halves had 2 to 5 points more CPU in use outside WSL in
  all 6 pairs. At 1000 with 7 pairs (before the disk gate): probe 2.84,
  0.68, 1.24, 2.22, 3.99, 0.78, 0.97 (median 1.24), all of the excess from
  three pairs whose idle-pool half started with the store at 15 ms per
  save. Its threads didn't wake during a run. Closed as a control; to be looked
  at again only if the save lane shows a slowdown under the disk gate.
- The password check is read from a fixed-rate probe beside the visitors.
  Paired runs set `CAP_PROBE_PER_S=20` (in `wsl-capacity.sh`): 20 sign-ins a
  second whatever the answers take, from 16 threads and 2,048 addresses of
  its own (each used about six times in wasp's default limit of ten sign-in
  attempts per address in ten minutes), on the last 256 accounts of the
  file, which no visitor uses. Over a
  step's 270 measured seconds that is about 5,400 password checks per half,
  so about 54 lie above the p99. A half with fewer than 5,000 probe checks
  doesn't count for the probe. Since 2026-12-15; the probe adds about 0.6 of
  a core of hashing and the session writes of 20 sign-ins a second to both
  halves alike.
- Before the probe, the gate used the visitors' own password checks, the
  sign-in form posts (`password`, apart from the page loads,
  `sign_in_page`), because the combined sign-in p99 falls where the page
  loads (well under a millisecond) meet the hashing, so it jumps between
  runs of the same build. At about 1,240 posts per half at 500 visitors
  (650 at 250) their p99 still rests on a dozen values, so the probe
  replaced them.
- Printed next to it and not gated: the combined sign-in p99 and the
  visitors' password p99 (the earlier checks, so a change in the result
  stays visible), the probe's p99.9 and refusals (429 and 503), and each
  half's completed requests and password checks per second. The visitors are a closed loop with a 1 s pause, so a
  faster build sends a little more; the counts show whether two halves carried the same
  load.
- Results without the probe are judged on the visitors' password checks,
  and results from before the split on the combined sign-in, as they were.

## Caps

Nothing waits without a cap, and each cap says what ran out in the log.
A sampler with no new sample for 10 minutes is restarted once, and the run
stops with `sampler dead` if it still writes nothing 5 minutes later. CI
waits 3 hours (`PERF_CI_WAIT`), the quiet window 16 hours
(`PERF_GATE_HOURS`), the bundle download 10 minutes, the driver build 60
minutes, the disk gate 15 minutes before the driver starts (`CAP_IO_GATE`;
the pair is then invalid, not run further), and a run its steps plus 20 minutes, after which anything left of
it is killed. A half that fails stops the whole run, so one side never runs
alone.
