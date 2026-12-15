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
  pairs is held against 1.10 (see below).
- `host-cpu.ps1` samples the machine's CPU and the WSL VM's share every 5 s.

```sh
export PERF_DIR=C:/perf PERF_WSL_DISTRO=Ubuntu
bash dev/perf/pair-run.sh 500 feeds pr <main sha> <main worktree> <pr sha> <pr worktree> >pairs-500.log 2>&1
```

## The check

Set before the runs that use it, not after:

- A pair is valid when each half had at most 25% of the machine's CPU in
  use outside WSL over the step, and the two halves are within 5 points.
- A half counts only when it ran the pair's one step and nothing else.
  `run-half.sh` refuses to start without `CAP_STEPS`, and a failed pair is
  retried by running `pair-run.sh` again, which leaves numbers already used
  alone and runs a whole new pair; a lone half is never judged.
- A step passes when, over at least 3 valid pairs, the median p99 ratio
  (change over main) is at most 1.10 for reads and saves, and the password
  check's median ratio is within its limit.
- The probe's limit comes from the probe's own noise, measured before any
  change is judged on it: an A/A run (main against itself, 3 valid pairs at
  250) under the probe. The limit is the larger of 1.10 and the A/A's
  largest single-pair probe ratio, and is written here and in
  `pair-judge.py` (`PROBE_BAR`) before the next run. Until then the probe
  is reported, not gated. For the visitors' password checks and the
  combined sign-in (older results) the limit stays 1.10.
- Set 2026-12-15 from main (fa5f1b2) against itself at 250: single-pair
  probe ratios 0.78, 1.28 and 0.54, so the probe's limit is 1.28. The same
  build's probe p99 ran from 32 to 58 ms between halves with 5,400 checks
  in each, so the spread is between runs, not from too few samples.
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
minutes, and a run its steps plus 20 minutes, after which anything left of
it is killed. A half that fails stops the whole run, so one side never runs
alone.
