# Current work

**Last completed phase:** P16 — Candidate qualification.

- [x] Single SHA-matched RPM built and tested; identical bytes verified by every guest and acceptance publication.
- [x] Full F/L/U/V passed, including genuine P15-to-candidate RPM upgrade, desktop, official Mullvad coexistence, native Podman, Btrfs, reboot and erase/reinstall.
- [x] All 20 SPEC §11 IDs reconciled with automated evidence and explicit operator-only acceptance actions in phases.md.
- [x] Acceptance artifact published; temporary dispatch workflow removed; closure evidence recorded.

**Historical P16 candidate (not accepted for release):** `d113ba01aded22fadbf253f8e8c74f193064546c`, RPM SHA-256 `c4bb63170719f0858ea9744ea3ce56512a9effcdb1471277b1e04c725c16e905`. [Full qualification, all nine jobs passed](https://github.com/Neb963/agy-box-cli/actions/runs/47408351965); [acceptance-only ZIP, artifact 15880673149](https://github.com/Neb963/agy-box-cli/actions/runs/47408351965/artifacts/15880673149), expires 2027-03-04 19:26:40 UTC. ZIP includes RPM, RPM checksum manifest and qualification provenance. Retain the exact bytes for P17; do not rebuild or substitute another CI RPM.

**Active phase:** P17 — Operator acceptance and release (active correction and verification).

- [x] Record explicit installer and UI requirements in SPEC §3.2 / SETUP-01; inspect source and exact P16 guest evidence for analogous readiness, recovery and diagnostic gaps.
- [x] Pre-fix native audit of exact P16 RPM on stock and updated Fedora policies. Both jobs reproduced wrong resolver domain and delayed DoT failure; stock failed later native libsecret storage, updated failed later local GitHub credential removal. Details and limits in phases.md.
- [ ] Investigate and correct native domain/label transition, DoT latency/readiness, audit collection, and native credential failures (classify exact stage/result without secret output; no blind secret mutation retries). Preserve fail-closed isolation and local-only credential removal.
- [ ] Correct resolver/SELinux and diagnostic defects without weakening isolation; implement `bash ./install.sh` (install/update/uninstall/installation doctor, secure paste of one WireGuard configuration, automatic routine setup) and simple named color/default, relay and box selection. Use native RPM lifecycle and existing authorization.
- [ ] Run focused failure/recovery and end-to-end installation UX regressions; full exact-distribution/RPM qualification.
- [ ] Complete remaining operator acceptance matrix and owner license/release decision; publish only the exact accepted distribution/checksum.

**Current checkpoint:** `37806a784b737b7698e0dbae0228496415d44bef` — [ordinary CI passed](https://github.com/Neb963/agy-box-cli/actions/runs/47434557462); [full exact qualification](https://github.com/Neb963/agy-box-cli/actions/runs/47434557464) passed all F/L/U (95 fast tests) and 6/7 V (coexistence, desktop, lifecycle, network-updated, fresh setup, setup-upgrade). Exact RPM SHA-256 `858b06fd414b92401093509fd7727cd1017122e656bd69e6ce0dba799088478e`. Live upgrade failed before installing the corrected RPM due to the historical P16 native GitHub revision-2 refresh defect; historical resolver AVCs also reported before the candidate audit sentinel. Publication skipped. Prior focused stock/updated network suites and installer evidence in phases.md.

**Next action:** monitor [full exact qualification 47440945240](https://github.com/Neb963/agy-box-cli/actions/runs/47440945240) and [ordinary CI 47440944997](https://github.com/Neb963/agy-box-cli/actions/runs/47440944997) on `9e3c55819c2836837bed783b2169b2631528458b`. At dispatch verification, F (95 tests), L identity and U passed in the full run; remaining jobs not yet complete. The purpose-built baseline upgrade fixture is the only executable change since the preceding candidate. It prepares the actual original P16 RPM with two genuinely provisioned native credential identities, protected AGY/manager state and retained/purged numeric ownership using existing synthetic provider/native test paths; no full historical regression or blind credential mutation retry. Existing real live RPM upgrade, unchanged running workloads and protected state, old resolver closure, candidate stop/reopen and post-upgrade enforcing audit assertions remain mandatory. Fix any actual failure and rerun required exact qualification; no intermediate operator installation, acceptance or release before all automated checks pass. Operator account/workstation acceptance and owner license/release decision remain pending.
