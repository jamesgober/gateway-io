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
- A step passes when, over at least 3 valid pairs, the median p99 ratio
  (change over main) is at most 1.10 for reads, saves and password checks.
- Password checks are the sign-in form posts, the requests that hash a
  password. Since 2026-12-15 the driver counts them on their own
  (`password`), and the sign-in page loads on their own (`sign_in_page`).
  The gate uses the password checks, because the combined sign-in p99 falls
  where the page loads (well under a millisecond) meet the hashing, so it
  jumps between runs of the same build.
- Printed next to it and not gated: the combined sign-in p99 (the check
  before the split, so a change in the result stays visible), the password
  check's p99.9, and each half's completed requests and password checks per
  second. The visitors are a closed loop with a 1 s pause, so a faster build
  sends a little more; the counts show whether two halves carried the same
  load.
- Results from before the split have no password check and are judged on
  the combined sign-in, as they were.

## Caps

Nothing waits without a cap, and each cap says what ran out in the log.
A sampler with no new sample for 10 minutes is restarted once, and the run
stops with `sampler dead` if it still writes nothing 5 minutes later. CI
waits 3 hours (`PERF_CI_WAIT`), the quiet window 16 hours
(`PERF_GATE_HOURS`), the bundle download 10 minutes, the driver build 60
minutes, and a run its steps plus 20 minutes, after which anything left of
it is killed. A half that fails stops the whole run, so one side never runs
alone.
