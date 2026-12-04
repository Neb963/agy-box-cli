# Current work

**Active phase:** P12 — Conversation transfer.

- [x] Implement descriptor-relative source/destination worker; SQLite backup including committed WAL, validated brain/annotation, identifiable children, source preserved.
- [x] Add root-owned transaction marker and fixed offline box-UID workers; refuse active/unmanaged processes, exclude both identities and late starts, explicit incomplete acknowledgement.
- [x] Stage all artifacts and collisions; retain private overwrite backup; durable pre/post-commit recovery; document restore/cleanup and CLI.
- [ ] Real F/L/U tests for malformed IDs, unsafe links/mounts, corrupt DB, WAL, collisions, source/unrelated preservation, actual interruption/recovery/exclusion; Btrfs on supported L runner or P14 V.
- [ ] Verify exact SHA, record evidence, close P12. Operator ordinary resume remains O; Fedora guest recovery assigned P14.

Next: real F/L/U tests for shipped worker and coordinator; inspect initial CI failures and resolve. No completion claim.
