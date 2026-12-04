# Current work

**Active phase:** P15 — Complete CLI and diagnostics.

- [x] Interactive terminal menu and direct-command dispatch implemented; verification pending.
- [x] Runtime/network status, application-UID probe, layer diagnostics, offline AGY version/metadata and fixed-field journal implemented; verification pending.
- [x] Complete command reference, installation, recovery and migration instructions; installed menu and diagnostic regression tests added.
- [ ] F/L/U plus affected enforcing Fedora guest suites; inspect actual results and record exact SHA.

**Next action:** At candidate `f132070a8280a06d0da605b75edfc0b3b73d086b`, [CI 47405253563](https://github.com/Neb963/agy-box-cli/actions/runs/47405253563) F (87 tests), L identity and U passed; L network/execution running. [V 47405288476](https://github.com/Neb963/agy-box-cli/actions/runs/47405288476) exact-SHA diagnostics matrix (coexistence, desktop, lifecycle) running. Earlier V 47404993651 failed on test-only empty-argv assertion formatting; fixed without weakening assertions. Inspect actual remaining job logs and repair failures; remove temporary dispatcher only after required tests pass.
