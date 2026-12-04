# Current work

**Active phase:** P14 — Removal and recovery.

- [x] Durable retain/purge transaction and exact-ID confirmation, native numeric reservations, no-follow private-home cleanup, launch/transfer/update exclusion.
- [x] Final-erase preun teardown, exact owned desktop/sudoers removal, preserve data and legacy; explicit reinstall reinitialization.
- [x] Audit runtime/ownership edges and implement actual identity, running lifecycle, interrupted deletion, transfer exclusion and safe mount refusal tests.
- [x] Actual package erase/reinstall and combined Fedora lifecycle harness implemented; includes refusal, interrupted erase and same-RPM reinit.
- [x] Booted Fedora real reboot test implemented: live detached work, no auto-start, durable exclusion and native credential persistence.
- [ ] F/L/U and combined enforcing V lifecycle; resolve failures and close on exact evidence.

Initial implementation: all F/L/U passed on b76fedc (CI 47391120517). New retirement tests passed F and identity L on 4ee6b4f (CI 47392359841), other jobs pending at checkpoint. Combined lifecycle guest dispatched at this commit; next inspect actual F/L/U/V results, fix defects, record exact qualification, remove temporary dispatcher. No completion claim.
