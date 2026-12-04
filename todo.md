# Current work

**Active phase:** P15 — Complete CLI and diagnostics.

- [x] Interactive terminal menu and direct-command dispatch implemented; verification pending.
- [x] Runtime/network status, application-UID probe, layer diagnostics, offline AGY version/metadata and fixed-field journal implemented; verification pending.
- [x] Complete command reference, installation, recovery and migration instructions; installed menu and diagnostic regression tests added.
- [ ] F/L/U plus affected enforcing Fedora guest suites; inspect actual results and record exact SHA.

**Next action:** V run 47404993651 at 1ea915a123d064383360aa798e039d65cb40d9e3 failed in installed smoke test: assertion-message formatting indexed empty argv. Fixed without weakening checks. Inspect replacement F/L/U and V diagnostics suite, then remove temporary dispatcher.
