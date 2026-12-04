# Current work

**Active phase:** P14 — Removal and recovery.

- [x] Durable retain/purge transaction and exact-ID confirmation, native numeric reservations, no-follow private-home cleanup, launch/transfer/update exclusion.
- [x] Final-erase preun teardown, exact owned desktop/sudoers removal, preserve data and legacy; explicit reinstall reinitialization.
- [x] Audit runtime/ownership edges and implement actual identity, running lifecycle, interrupted deletion, transfer exclusion and safe mount refusal tests.
- [x] Actual package erase/reinstall and combined Fedora lifecycle harness implemented; includes refusal, interrupted erase and same-RPM reinit.
- [x] Booted Fedora real reboot test implemented: live detached work, no auto-start, durable exclusion and native credential persistence.
- [ ] F/L/U and combined enforcing V lifecycle; resolve failures and close on exact evidence.

Initial implementation: all F/L/U passed on b76fedc (CI 47391120517). New retirement tests passed F and identity L on 4ee6b4f (CI 47392359841), other jobs pending at checkpoint. CI 107 all F (81)/L/U passed on 8ffb933, including running retirement and actual Btrfs/WAL recovery. V31 (47392866593) running. Final erase now also refuses unknown managed-name native resources, verifies initial netns, and tests exact legacy installer paths; dispatch the updated candidate and qualify exact F/L/U/V. Next inspect guest results, fix actual failures, close and remove dispatcher. No completion claim.
