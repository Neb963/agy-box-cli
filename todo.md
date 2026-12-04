# Current work

**Last completed phase:** P16 — Candidate qualification.

- [x] Single SHA-matched RPM built and tested; identical bytes verified by every guest and acceptance publication.
- [x] Full F/L/U/V passed, including genuine P15-to-candidate RPM upgrade, desktop, official Mullvad coexistence, native Podman, Btrfs, reboot and erase/reinstall.
- [x] All 20 SPEC §11 IDs reconciled with automated evidence and explicit operator-only acceptance actions in phases.md.
- [x] Acceptance artifact published; temporary dispatch workflow removed; closure evidence recorded.

**Qualified candidate:** `d113ba01aded22fadbf253f8e8c74f193064546c`, RPM SHA-256 `c4bb63170719f0858ea9744ea3ce56512a9effcdb1471277b1e04c725c16e905`. [Full qualification, all nine jobs passed](https://github.com/Neb963/agy-box-cli/actions/runs/47408351965); [acceptance-only ZIP, artifact 15880673149](https://github.com/Neb963/agy-box-cli/actions/runs/47408351965/artifacts/15880673149), expires 2027-03-04 19:26:40 UTC. ZIP includes RPM, RPM checksum manifest and qualification provenance. Retain the exact bytes for P17; do not rebuild or substitute another CI RPM.

**Active phase:** P17 — Operator acceptance and release (blocked on first box).

- [ ] Resolve live resolver failure and SELinux transition conflict without weakening enforcement or DNS isolation. Reproduce in a real Fedora guest; distinguish service-domain transition from authenticated DoT reachability through the provider. Record sanitized evidence only. If provider-specific behavior cannot be reproduced without the operator's key, use a bounded, explicitly configured alternative authenticated DoT upstream as a diagnostic; do not use host DNS or cleartext fallback.
- [ ] Surface the actual network failure in provisioning diagnostics; address first-run usability feedback with explicit, compact configuration import, defaults and color selection while preserving the approved authorization and AGY promotion boundaries.
- [ ] Run focused regression and required full exact-candidate qualification for any changed bytes.
- [ ] Complete remaining operator acceptance matrix and owner license/release decision; publish only the exact accepted RPM and checksum.

**Next action:** Diagnose resolver domain and live DoT path, then implement/test the smallest compliant correction. No credentials, private VPN configuration, raw host diagnostics or conversation data may be uploaded. Candidate is not released; do not treat successful infrastructure setup as complete acceptance.
