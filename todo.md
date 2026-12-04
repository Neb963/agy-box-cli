# Current work

**Active phase:** none.

P04 — Relay selection, DNS and activation — COMPLETE. All mandatory F/L/U/V passed on `ddbf64f3be112d830590120162ec3a25a60768fe` ([CI run 34](https://github.com/Neb963/agy-box-cli/actions/runs/47256538990), [Fedora enforcing network run 7](https://github.com/Neb963/agy-box-cli/actions/runs/47256539022)). Temporary explicit V push trigger removed; [cleanup CI run 35](https://github.com/Neb963/agy-box-cli/actions/runs/47256971482) passed all jobs on `a56311ede9045f5b03e9a2ab5faeb4d534917b4a`. Details and operator-only residuals are in phases.md.

**Next eligible phase:** P05 — Execution and runtime lifecycle. Start only on operator instruction; expand P05 tasks, preserve qualified network and resolver mount contract, implement and verify authorized shell/runtime boundary before ordinary workloads can start.
