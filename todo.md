# Current work

**Active phase:** P13 — Rootless development tooling.

- [x] Configure native local rootless Podman with per-box defaults and systemd delegation; package required helpers. Preserve private runtime, UID maps and host user-manager denial.
- [x] Actual synthetic TLS registry pull/build/run with default pasta and host-mode namespace checks, local publication and distinct exits; inspect processes/cgroups.
- [x] Implement verification of container DNS, tunnel-loss denial, detached survival and stop/reopen cleanup; validate shared-project UID/GID/ACL and scoped SELinux labeling.
- [ ] Run required F/L/U and combined enforcing Fedora devtools/credential V; resolve failures and record exact-SHA evidence.
- [ ] Close P13; real account/provider acceptance remains O.

[CI 96](https://github.com/Neb963/agy-box-cli/actions/runs/47374171280) all four F (73)/L/U jobs passed at `088c743a430c3578117e9228a4d41c71268af39d`. Ubuntu AppArmor independently denies nested network namespace creation; actual Podman qualification is mandatory in V, not counted as passed in L. [V23 devtools](https://github.com/Neb963/agy-box-cli/actions/runs/47374201969) failed on Fedora transfer-discard worker before Podman. Next: qualify bounded pipe transport (no root spool FDs passed to services) on exact new SHA; inspect synthetic diagnostic output if recovery still fails. Repeat F/L/U/V, then finish P13 workload verification and remove one-shot dispatcher. No phase completion claim.
