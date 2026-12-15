# Paired capacity runs

Two commits measured back to back on one Windows machine with WSL, to tell
whether a change makes wasp faster or slower under the capacity mix
(`crates/wasp/examples/capacity.rs`, `dev/ci/capacity-linux.sh`).

- `pair-run.sh` runs pairs at one step until enough are valid, starting
  each only when the machine is quiet.
- `run-half.sh` is one half: CI, the bundle, the run in WSL.
- `wsl-capacity.sh` is the WSL side: builds the driver, runs the harness.
- `wsl-io-gate.sh` is the disk gate before each half (see "The check").
- `pair-judge.py` reads the results: a pair counts when both halves had
  little other load on the machine, and the median p99 ratio over valid
  pairs is held against the limits in "The check" below.
- `host-cpu.ps1` samples the machine's CPU and the WSL VM's share every 5 s.

```sh
export PERF_DIR=C:/perf PERF_WSL_DISTRO=Ubuntu
bash dev/perf/pair-run.sh 500 feeds pr <main sha> <main worktree> <pr sha> <pr worktree> >pairs-500.log 2>&1
```

## The check

Set before the runs that use it, not after:

- A pair is valid when each half had at most 25% of the machine's CPU in
  use outside WSL over the step, and the two halves are within 5 points.
- Before each half, `pair-run.sh` runs the disk gate in WSL: a plain
  `sync`, then a reading every 5 s until Writeback is at most 1 MB, Dirty
  at most 32 MB and io pressure over the last minute (`some avg60` in
  `/proc/pressure/io`) under 1%. It waits at most 15 minutes
  (`PERF_IO_CAP`). When the disk doesn't settle in time the pair is
  invalid ("io gate timeout", in `<prefix>-<step>-<n>-iogate.log`), is never
  run anyway, and the run goes on with the next pair; the judge counts
  these. Each half's wait is kept in `<half>.iogate` and printed by the
  judge. Nothing beyond `sync` is done to the VM, which other work shares.
- The judge also prints each half's store time per save over its first
  measured minute (from `samples.csv`), reported, not gated, so a half
  that started on a busy disk shows.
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
  set `CAP_SAVE_PROBE_PER_S=10` (in `wsl-capacity.sh`): 10 saves a second
  whatever the answers take, from 10 threads, each signed in with an
  account of its own (the 10 before the password probe's) and saving its
  own 16 listings at the top of the seeded range in turn, so about 2,700
  saves per half; a half with fewer than 2,500 doesn't count for it. Its
  limit per step comes from a 7-pair A/A under the disk gate by the same
  rule as the password probe's (the larger of 1.10 and the second-largest
  single-pair ratio), written here and in `pair-judge.py`
  (`SAVE_PROBE_BAR`) before any change is judged on it. With the save
  probe in the results it gates saves in place of the visitors' saves,
  which are then reported, not gated; with fewer than 7 valid pairs or no
  limit yet for the step it is reported, not gated. Since 2026-12-15; it
  adds 10 saves a second (a third more than the visitors' 30 at 1000) to
  both halves alike.
- The host's disk, decided 2026-12-15 before the next runs. A 7-pair A/A
  at 1000 under the disk gate with the save probe at 10/s gave save probe
  ratios 0.34 to 3.47 and password probe ratios 0.32 to 4.14: 10 of 14
  halves ran with saves at about 1.1 to 1.7 s p99, against about 0.45 s,
  some from their first minute with nothing left to write in the VM. The
  VM's disk is a file on the host's C: drive, an SSD other work shares, so
  the next steps, in order:
  0. Test the drive's write cache, with the machine otherwise idle: write
     about 4 GB in WSL to the file system the store uses (64 MB direct
     writes), logging each write's speed and the host's C: counters, then
     1 GB bursts after 30 s, 60 s, 2, 5 and 10 minutes idle. If writes
     slow sharply after a few GB and recover with idle time, the time
     they take to recover is the host quiet window in step 3.
  1. Visitors stop saving (`CAP_SKIP=write`, those requests are guest
     reads instead) and the save probe runs at 30/s, the visitors' old
     save rate, so the disk carries what it did before the save probe.
  2. The host sampler records C:'s write latency, write bytes/s and idle
     %, and the judge prints each half's host disk state.
  3. Before each half, after the disk gate in WSL, a host gate waits until
     C: has been quiet for the window from step 0, at most 15 minutes; a
     timeout makes the pair invalid, as at the disk gate.
  4. A 7-pair A/A at 1000 under all of that sets both probes' limits by
     the second-largest rule.
  If either limit comes out above 1.25, this machine can't give a verdict
  on saves at 1000: the change's saves are then judged at 500 under the
  same setup (with its own 7-pair A/A there), and its password result at
  1000 stands from the probe.
- Limits set so far: 1000 visitors, 1.21, from a 7-pair A/A on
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
(`PERF_GATE_HOURS`), the bundle download 10 minutes, the disk gate 15
minutes before each half (`PERF_IO_CAP`; the pair is then invalid, not
run), the driver build 60 minutes, and a run its steps plus 20 minutes, after which anything left of
it is killed. A half that fails stops the whole run, so one side never runs
alone.
