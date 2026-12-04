# Current work

**Last completed phase:** P16 — Candidate qualification.

- [x] Single SHA-matched RPM built and tested; identical bytes verified by every guest and acceptance publication.
- [x] Full F/L/U/V passed, including genuine P15-to-candidate RPM upgrade, desktop, official Mullvad coexistence, native Podman, Btrfs, reboot and erase/reinstall.
- [x] All 20 SPEC §11 IDs reconciled with automated evidence and explicit operator-only acceptance actions in phases.md.
- [x] Acceptance artifact published; temporary dispatch workflow removed; closure evidence recorded.

**Historical P16 candidate (not accepted for release):** `d113ba01aded22fadbf253f8e8c74f193064546c`, RPM SHA-256 `c4bb63170719f0858ea9744ea3ce56512a9effcdb1471277b1e04c725c16e905`. [Full qualification, all nine jobs passed](https://github.com/Neb963/agy-box-cli/actions/runs/47408351965); [acceptance-only ZIP, artifact 15880673149](https://github.com/Neb963/agy-box-cli/actions/runs/47408351965/artifacts/15880673149), expires 2027-03-04 19:26:40 UTC. ZIP includes RPM, RPM checksum manifest and qualification provenance. Retain the exact bytes for P17; do not rebuild or substitute another CI RPM.

**Active phase:** P17 — Operator acceptance and release (blocked; pre-fix audit).

- [x] Record explicit installer and UI requirements in SPEC §3.2 / SETUP-01; inspect source and exact P16 guest evidence for analogous readiness, recovery and diagnostic gaps.
- [x] Pre-fix native audit of exact P16 RPM on stock and updated Fedora policies. Both jobs reproduced wrong resolver domain and delayed DoT failure; stock failed later native libsecret storage, updated failed later local GitHub credential removal. Details and limits in phases.md.
- [ ] Investigate and correct native domain/label transition, DoT latency/readiness, audit collection, and native credential failures (classify exact stage/result without secret output; no blind secret mutation retries). Preserve fail-closed isolation and local-only credential removal.
- [ ] Correct resolver/SELinux and diagnostic defects without weakening isolation; implement `bash ./install.sh` (install/update/uninstall/installation doctor, secure paste of one WireGuard configuration, automatic routine setup) and simple named color/default, relay and box selection. Use native RPM lifecycle and existing authorization.
- [ ] Run focused failure/recovery and end-to-end installation UX regressions; full exact-distribution/RPM qualification.
- [ ] Complete remaining operator acceptance matrix and owner license/release decision; publish only the exact accepted distribution/checksum.

**Next action:** First correction checkpoint: RPM release 3, narrow existing-domain NNP transition policy, fixed config inode labeling, explicit resolver process validation, bounded longer NSS/probe deadline, delayed native DoT regression and complete development dependencies. Run the native network checkpoint on stock and updated Fedora policies with validated audit collection; verify before choosing additional policy permissions; credential stages now have fixed redacted failure codes, stable read-only collection readiness, exact local-only GitHub item removal, and independent network vs provisioning diagnostics; verify those changes with native regressions and complete setup recovery and installer work. Added pipe-only WireGuard import, canonical init resume defaults, protected installation readiness query, safe pending-relay correction and published pending-create retention on uninstall/reinstall; palette and actual installer integration follow. No check is marked passed until executed. [Pre-fix audit run 47418058170](https://github.com/Neb963/agy-box-cli/actions/runs/47418058170) completed with both jobs failed; record all subsequent regression evidence. Temporary audit workflow/helper removed; audit harness commit `ada09194be1c2ef4ccef1f383181ac032511ede1` retained in history. P17 remains blocked; no new workstation tests or manual workaround required. No credentials, real VPN configuration, raw host diagnostics or conversation data may be uploaded.
