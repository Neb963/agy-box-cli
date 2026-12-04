# Current work

**Active phase:** P14 — Removal and recovery.

- [x] Durable retain/purge transaction and exact-ID confirmation, native numeric reservations, no-follow private-home cleanup, launch/transfer/update exclusion.
- [x] Final-erase preun teardown, exact owned desktop/sudoers removal, preserve data and legacy; explicit reinstall reinitialization.
- [x] Audit runtime/ownership edges and implement actual identity, running lifecycle, interrupted deletion, transfer exclusion and safe mount refusal tests.
- [ ] Actual package erase/reinstall and combined Fedora lifecycle harness.
- [ ] Booted Fedora real reboot, no auto-start, durable recovery and private data/identity persistence.
- [ ] F/L/U and combined enforcing V lifecycle; resolve failures and close on exact evidence.

Initial implementation: F, identity L and U passed on b76fedc (CI 47391120517); network result pending at checkpoint. New tests are not yet qualified. Next: combined guest reboot and erase/reinstall harness, exact CI results and fixes. No completion claim.
