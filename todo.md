# Current work

**Active phase:** P16 — Candidate qualification.

- [ ] Build one SHA-matched RPM, verify checksum, and reuse those exact bytes across U/V and acceptance artifact.
- [ ] Full F/L/U/V regression, including real upgrade from the verified P15 revision, enforcing Fedora desktop/coexistence/lifecycle/rootless tests.
- [ ] Reconcile every SPEC §11 ID against actual automated results and explicit operator residual; inspect installed versions and exact run/job/byte evidence.
- [ ] Publish the qualified artifact for local acceptance only; remove temporary dispatch scaffolding and close P16 without starting P17.

**Next action:** Consolidate the existing guest matrix on one shared candidate artifact, add the missing real native RPM upgrade test, then dispatch full qualification. No operator secrets or production release.
