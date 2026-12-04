# Current work

**Active phase:** P13 — Rootless development tooling.

- [x] Configure native local rootless Podman with per-box defaults and systemd delegation; package required helpers. Preserve private runtime, UID maps and host user-manager denial.
- [x] Actual synthetic TLS registry pull/build/run with default pasta and host-mode namespace checks, local publication and distinct exits; inspect processes/cgroups.
- [x] Implement verification of container DNS, tunnel-loss denial, detached survival and stop/reopen cleanup; validate shared-project UID/GID/ACL and scoped SELinux labeling.
- [ ] Run required F/L/U and combined enforcing Fedora devtools/credential V; resolve failures and record exact-SHA evidence.
- [ ] Close P13; real account/provider acceptance remains O.

[CI 102](https://github.com/Neb963/agy-box-cli/actions/runs/47385409264) F (77), identity L and installed U passed at `0fe0c150f6d8059b49ff3a06e64c9a799fef3644`; network L in progress. [V28](https://github.com/Neb963/agy-box-cli/actions/runs/47382253035) passed native pull/build/run, UID/GID/cgroup/namespace, DNS/assigned exits, shared keep-id/:z and detached listener but failed cross-tab cgroup migration. V29 failed before boot during installed credential alias check despite immediately preceding persistent secure reads; parallel U passed. Next qualify bounded read-only metadata retry with unchanged provider and mandatory unlocked result, plus native inherited service cgroups and full combined Fedora suite. No phase completion claim.
