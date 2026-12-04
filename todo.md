# Current work

**Active phase:** P16 — Candidate qualification.

- [x] One SHA-matched build/checksum and exact-byte artifact handoff implemented; verification pending.
- [ ] Full F/L/U/V regression, including actual previous RPM upgrade with live boxes; fixture implemented, verification pending.
- [ ] Reconcile every SPEC §11 ID against actual automated results and explicit operator residual; inspect installed versions and exact run/job/byte evidence.
- [ ] Publish the qualified artifact for local acceptance only; remove temporary dispatch scaffolding and close P16 without starting P17.

**Next action:** Review and dispatch full qualification; inspect all exact-SHA F/L/U/V results, matching RPM digest and publication gate. Upgrade starts from the P15 source-built RPM and preserves live services, native credential/data state and numeric reservations before fresh candidate launches.
