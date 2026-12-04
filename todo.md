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

**Current checkpoint:** 828fadc6e641483ea1787151735ced5e31798069: [ordinary F/L/U pass](https://github.com/Neb963/agy-box-cli/actions/runs/47424868633); [focused V](https://github.com/Neb963/agy-box-cli/actions/runs/47424868644) stock network PASS, updated policy network FAIL late native credential refresh, both setup jobs FAIL validate-only sudo. Both policies verified resolver confinement and delayed authenticated DNS plus valid audit collection. Details in phases.md.

**Next action:** rerun focused p17 matrix after removing unnecessary sudo -v, verifying exact installer digest, reporting command-specific fixed failures, and classifying actual native credential exit/metadata (no secret output or repeated mutation). Focused attempt 1 failed the pinned registry pull on connection reset; retried failed jobs once (attempt 2 F/U now pass, four guests running). Added targeted registry transport retry, classified collection errors, exact nonduplicate removal, accurate pending-creation menu selection, bounded hidden oversize paste and partial-setup resume regression, trace assertion for actual 5.5s response, and updated installed manpage. Attempt 2 setup and setup-upgrade now reached the installed manager; both failed at setup-status because its public action was missing from the fixed audit allowlist. Added parser/audit coverage, real pristine installed-state smoke and redacted native exit diagnosis. Run focused checkpoint at new head; inspect prior network jobs, resolve failures, then full qualification. Keep P17 active; no intermediate operator installation, no release, no real private data in CI.
