# Current work

**Active phase:** P02 — Persistent identities and workspace.

- [ ] Canonical global and per-box configuration; strict input and ownership validation.
- [ ] Root-only initialization with explicit workspace permission approval, collaboration group, scoped ACLs and durable recovery.
- [ ] Dedicated locked/expired UID/GID, non-overlapping native subordinate ranges, clean private home; recoverable creation and no launch.
- [ ] Fixed root-owned launcher, narrow validated sudoers policy and operator identity checks.
- [ ] Implement P02 portions of init/create/list/config; distinguish incomplete identities from usable boxes.
- [ ] Real Linux UID/ACL/sudoers and installed Fedora userspace tests, all F/L/U green; record tested SHA.

Implemented canonical record schema, protected sudoers file primitives, native account/group and subordinate-ID verification, locked/expired account provisioning and clean home creation. Next: implement approved workspace and durable init/create transactions, fixed launcher, CLI and tests. Existing P01 config fixtures need updating with new canonical fields. Preserve P01 lock, private state and GID 0 trust boundary. No production launch until execution/network phases are complete. VPN, runtime, credential and desktop completion belong to later phases.
