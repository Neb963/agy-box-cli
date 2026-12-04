# Current work

**Active phase:** P16 — Candidate qualification.

- [ ] Build one SHA-matched RPM, verify checksum, and reuse those exact bytes across U/V and acceptance artifact.
- [ ] Full F/L/U/V regression, including real upgrade from the verified P15 revision, enforcing Fedora desktop/coexistence/lifecycle/rootless tests.
- [ ] Reconcile every SPEC §11 ID against actual automated results and explicit operator residual; inspect installed versions and exact run/job/byte evidence.
- [ ] Publish the qualified artifact for local acceptance only; remove temporary dispatch scaffolding and close P16 without starting P17.

**Next action:** Shared F/L/U workflow now provides one verified RPM to the guest matrix, with gated 90-day acceptance artifact. Candidate RPM release incremented to 2 for a genuine upgrade. Implement the native upgrade guest fixture and exact baseline/candidate assertions, then dispatch full qualification.
