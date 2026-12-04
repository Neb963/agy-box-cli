# Current work

**Last completed phase:** P15 — Complete CLI and diagnostics.

- [x] Interactive terminal menu and direct-command parity; installed TTY/non-TTY checks.
- [x] Runtime/network status, application-UID probe, layer diagnostics, offline AGY version/metadata and redacted correlated journal.
- [x] Command reference, installation, recovery and migration instructions; remove temporary dispatch scaffolding.
- [x] Exact-SHA F/L/U and affected enforcing Fedora guest suites passed; actual logs inspected and evidence recorded in phases.md.

**Evidence:** `f132070a8280a06d0da605b75edfc0b3b73d086b` — [CI: all four jobs](https://github.com/Neb963/agy-box-cli/actions/runs/47405253563), [V: all three diagnostics suites](https://github.com/Neb963/agy-box-cli/actions/runs/47405288476). Initial test-only empty-argv formatting failure corrected and rerun successfully. No P15 blocker. Phase closure changes only continuity and temporary workflow removal.

**Next eligible phase:** P16 — Candidate qualification. P16 remains pending; begin on the next operator instruction. Build and verify one exact candidate, execute full required automated regression and reconcile every SPEC §11 row. Operator-only acceptance remains separate; no release or workstation installation authorization yet.
