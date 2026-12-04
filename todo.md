# Current work

**Active phase:** P13 — Rootless development tooling.

- [x] Configure native local rootless Podman with per-box defaults and systemd delegation; package required helpers. Preserve private runtime, UID maps and host user-manager denial.
- [x] Actual synthetic TLS registry pull/build/run with default pasta and host-mode namespace checks, local publication and distinct exits; inspect processes/cgroups.
- [x] Implement verification of container DNS, tunnel-loss denial, detached survival and stop/reopen cleanup; validate shared-project UID/GID/ACL and scoped SELinux labeling.
- [ ] Run required F/L/U and combined enforcing Fedora devtools/credential V; resolve failures and record exact-SHA evidence.
- [ ] Close P13; real account/provider acceptance remains O.

[CI 96](https://github.com/Neb963/agy-box-cli/actions/runs/47374171280) all four F (73)/L/U jobs passed at `088c743a430c3578117e9228a4d41c71268af39d`. Ubuntu AppArmor independently denies nested network namespace creation; actual Podman qualification is mandatory in V, not counted as passed in L. [V23 devtools](https://github.com/Neb963/agy-box-cli/actions/runs/47374201969) failed on Fedora transfer-discard worker before Podman. [CI 97](https://github.com/Neb963/agy-box-cli/actions/runs/47376195282) F (75), identity L and U passed at `f790d64b04e11336297040225d3c0c496b8b63cb`; network L and [V24](https://github.com/Neb963/agy-box-cli/actions/runs/47376222259) pending. Next: verify Fedora transfer pipe/recovery; correct P13 positive/negative DNS fixture names to the existing synthetic agy-ci.net zone (Unbound's default invalid. static zone is never forwarded), then resolve any actual native workload failure and requalify the complete exact candidate. Keep SELinux and resolver defaults unchanged; remove one-shot dispatcher after qualification. No phase completion claim.
