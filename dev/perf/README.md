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
  pairs is held against 1.10.
- `host-cpu.ps1` samples the machine's CPU and the WSL VM's share every 5 s.

```sh
export PERF_DIR=C:/perf PERF_WSL_DISTRO=Ubuntu
bash dev/perf/pair-run.sh 500 feeds pr <main sha> <main worktree> <pr sha> <pr worktree> >pairs-500.log 2>&1
```

Nothing waits without a cap, and each cap says what ran out in the log.
A sampler with no new sample for 10 minutes is restarted once, and the run
stops with `sampler dead` if it still writes nothing 5 minutes later. CI
waits 3 hours (`PERF_CI_WAIT`), the quiet window 16 hours
(`PERF_GATE_HOURS`), the bundle download 10 minutes, the driver build 60
minutes, and a run its steps plus 20 minutes, after which anything left of
it is killed. A half that fails stops the whole run, so one side never runs
alone.
