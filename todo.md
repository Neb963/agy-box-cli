# Current work

**Last completed phase:** P16 — Candidate qualification.

- [x] Single SHA-matched RPM built and tested; identical bytes verified by every guest and acceptance publication.
- [x] Full F/L/U/V passed, including genuine P15-to-candidate RPM upgrade, desktop, official Mullvad coexistence, native Podman, Btrfs, reboot and erase/reinstall.
- [x] All 20 SPEC §11 IDs reconciled with automated evidence and explicit operator-only acceptance actions in phases.md.
- [x] Acceptance artifact published; temporary dispatch workflow removed; closure evidence recorded.

**Qualified candidate:** `d113ba01aded22fadbf253f8e8c74f193064546c`, RPM SHA-256 `c4bb63170719f0858ea9744ea3ce56512a9effcdb1471277b1e04c725c16e905`. [Full qualification, all nine jobs passed](https://github.com/Neb963/agy-box-cli/actions/runs/47408351965); [acceptance-only ZIP, artifact 15880673149](https://github.com/Neb963/agy-box-cli/actions/runs/47408351965/artifacts/15880673149), expires 2027-03-04 19:26:40 UTC. ZIP includes RPM, RPM checksum manifest and qualification provenance. Retain the exact bytes for P17; do not rebuild or substitute another CI RPM.

**Active phase:** P17 — Operator acceptance and release (blocked; pre-fix audit).

- [x] Record explicit installer and UI requirements in SPEC §3.2 / SETUP-01; inspect source and exact P16 guest evidence for analogous readiness, recovery and diagnostic gaps.
- [ ] Diagnose before changing production code: observe actual service domains and relevant AVCs on normal/error paths in a disposable Fedora guest, vary stock policy as feasible, reproduce DNS startup/retry/DoT failures and distinguish unavailable live provider checks. Review pending-create diagnosis and recovery, dependency/prerequisite/version coverage, workspace defaults, credentials and desktop launch.
- [ ] Correct resolver/SELinux and diagnostic defects without weakening isolation; implement `bash ./install.sh` (install/update/uninstall/installation doctor, secure paste of one WireGuard configuration, automatic routine setup) and simple named color/default, relay and box selection. Use native RPM lifecycle and existing authorization.
- [ ] Run focused failure/recovery and end-to-end installation UX regressions; full exact-distribution/RPM qualification.
- [ ] Complete remaining operator acceptance matrix and owner license/release decision; publish only the exact accepted distribution/checksum.

**Next action:** Inspect [pre-fix native audit run 47418058170](https://github.com/Neb963/agy-box-cli/actions/runs/47418058170), stock job 145338943803 / updated job 145338944413. Both verify the original P16 RPM; the temporary test harness observes domains, AVC categories and delayed DoT. Evaluate actual results before changing implementation; remove the temporary harness after recording findings. Keep the candidate unreleased; no new workstation tests or manual workaround required. No credentials, real VPN configuration, raw host diagnostics or conversation data may be uploaded.
