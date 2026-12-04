# Current work

**Active phase:** P16 — Candidate qualification.

- [x] One SHA-matched build/checksum and exact-byte artifact handoff implemented; verification pending.
- [ ] Full F/L/U/V regression, including actual previous RPM upgrade with live boxes; fixture implemented, verification pending.
- [ ] Reconcile every SPEC §11 ID against actual automated results and explicit operator residual; inspect installed versions and exact run/job/byte evidence.
- [ ] Publish the qualified artifact for local acceptance only; remove temporary dispatch scaffolding and close P16 without starting P17.

**Next action:** Candidate source `d113ba01aded22fadbf253f8e8c74f193064546c`: [full qualification run 47408351965](https://github.com/Neb963/agy-box-cli/actions/runs/47408351965) dispatched on the exact revision. F (87 tests) and L identity passed; L network and U running, followed by V coexistence, desktop, lifecycle and actual P15-to-candidate upgrade using the single U-tested RPM. Acceptance artifact gated on successful full run; no V or publication success claimed yet. Inspect actual results, matching RPM digests and acceptance publication gate; repair failures before closure. Upgrade starts from the P15 source-built RPM and preserves live services, native credential/data state and numeric reservations before fresh candidate launches.
