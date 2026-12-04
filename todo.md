# Current work

**Active phase:** P16 — Candidate qualification.

- [x] One SHA-matched build/checksum and exact-byte artifact handoff implemented; verification pending.
- [ ] Full F/L/U/V regression, including actual previous RPM upgrade with live boxes; fixture implemented, verification pending.
- [ ] Reconcile every SPEC §11 ID against actual automated results and explicit operator residual; inspect installed versions and exact run/job/byte evidence.
- [ ] Publish the qualified artifact for local acceptance only; remove temporary dispatch scaffolding and close P16 without starting P17.

**Next action:** Candidate source `d113ba01aded22fadbf253f8e8c74f193064546c`: [full qualification run 47408351965](https://github.com/Neb963/agy-box-cli/actions/runs/47408351965) dispatched on the exact revision. F (87 tests), L identity and U passed; single installed userspace RPM SHA-256 `c4bb63170719f0858ea9744ea3ce56512a9effcdb1471277b1e04c725c16e905` (development artifact 15881645763). L network also passed, including actual Btrfs WAL recovery. All F/L/U complete. V coexistence 145308682576 passed, actual enforcing Fedora 43 and official Mullvad 2026.6 lockdown transitions with matching candidate digest. Desktop 145308682477, lifecycle 145308682558 and actual P15-to-candidate upgrade 145308682729 still running, all shared-artifact checksum steps passed. Ubuntu AppArmor limits nested rootless networking on L; mandatory Fedora lifecycle guest covers actual Podman and native namespaces. Acceptance artifact gated on successful full run; no V or publication success claimed yet. Inspect actual results, matching RPM digests and acceptance publication gate; repair failures before closure. Upgrade starts from the P15 source-built RPM and preserves live services, native credential/data state and numeric reservations before fresh candidate launches.
