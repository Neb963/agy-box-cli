# Current work

**Active phase:** P02 — Persistent identities and workspace.

- [ ] Canonical global and per-box configuration; strict input and ownership validation.
- [ ] Root-only initialization with explicit workspace permission approval, collaboration group, scoped ACLs and durable recovery.
- [ ] Dedicated locked/expired UID/GID, non-overlapping native subordinate ranges, clean private home; recoverable creation and no launch.
- [ ] Fixed root-owned launcher, narrow validated sudoers policy and operator identity checks.
- [ ] Implement P02 portions of init/create/list/config; distinguish incomplete identities from usable boxes.
- [ ] Real Linux UID/ACL/sudoers and installed Fedora userspace tests, all F/L/U green; record tested SHA.

Implemented canonical record schema, protected sudoers file primitives, native account/group and subordinate-ID verification, locked/expired account provisioning and clean home creation. Workspace root and explicitly approved existing-tree ACL repair, durable init/create, fixed sudoers launcher, root-only management CLI and RPM dependencies implemented. P01 fixtures updated. P02 deterministic tests and real Linux / installed Fedora integration added: initial and resumed identity creation, ACL inheritance/repair and UID separation, actual sudoers and operator-only authorization, no launch. Prior [F/U run 13](https://github.com/Neb963/agy-box-cli/actions/runs/47247357722) passed P01 regression after canonical schema fixture update (run 12 failed old schema fixture). Next: inspect F/L/U on this commit, correct any failures and close only after all pass. Preserve P01 lock, private state and GID 0 trust boundary. No production launch until execution/network phases are complete. VPN, runtime, credential and desktop completion belong to later phases.
