# Current work

**Active phase:** P13 — Rootless development tooling.

- [x] Configure native local rootless Podman with per-box defaults and systemd delegation; package required helpers. Preserve private runtime, UID maps and host user-manager denial.
- [x] Actual synthetic TLS registry pull/build/run with default pasta and host-mode namespace checks, local publication and distinct exits; inspect processes/cgroups.
- [x] Implement verification of container DNS, tunnel-loss denial, detached survival and stop/reopen cleanup; validate shared-project UID/GID/ACL and scoped SELinux labeling.
- [ ] Run required F/L/U and combined enforcing Fedora devtools/credential V; resolve failures and record exact-SHA evidence.
- [ ] Close P13; real account/provider acceptance remains O.

[CI 101](https://github.com/Neb963/agy-box-cli/actions/runs/47382233553) all F (77)/L/U passed at `74f709e6fc50eedb4e9974ef9a9ff28d1c8096fe`. [V28](https://github.com/Neb963/agy-box-cli/actions/runs/47382253035) enforcing Fedora passed native pull/build/run, UID/GID/cgroup/namespace, DNS/assigned exits, shared keep-id/:z and detached listener after terminal close. Cross-tab exec failed cgroup migration across sibling services. Next qualify native inherited delegated service cgroups, cross-tab exec/egress, live tunnel-loss denial/captures, full stop/reopen and credential regression. Keep box slice root-owned, no remote engine or user manager; separate container resource cgroups opt-in in creating service. No phase completion claim.
