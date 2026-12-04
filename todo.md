# Current work

**Active phase:** P13 — Rootless development tooling.

- [x] Configure native local rootless Podman with per-box defaults and systemd delegation; package required helpers. Preserve private runtime, UID maps and host user-manager denial.
- [x] Actual synthetic TLS registry pull/build/run with default pasta and host-mode namespace checks, local publication and distinct exits; inspect processes/cgroups.
- [x] Implement verification of container DNS, tunnel-loss denial, detached survival and stop/reopen cleanup; validate shared-project UID/GID/ACL and scoped SELinux labeling.
- [ ] Run required F/L/U and combined enforcing Fedora devtools/credential V; resolve failures and record exact-SHA evidence.
- [ ] Close P13; real account/provider acceptance remains O.

[CI 97](https://github.com/Neb963/agy-box-cli/actions/runs/47376195282) all four F (75)/L/U jobs passed at `f790d64b04e11336297040225d3c0c496b8b63cb`. Ubuntu AppArmor independently denies nested network creation, so actual Podman qualification remains required in V. [V23](https://github.com/Neb963/agy-box-cli/actions/runs/47374201969) exposed transfer-discard failure; [V24](https://github.com/Neb963/agy-box-cli/actions/runs/47376222259) on CI 97 SHA passed real enforcing Fedora transfer/Btrfs/recovery, scoped ACL repair, native rootless info and TLS registry pull. Pasta first run failed native sandbox tmpfs mount/no nameserver. Next: qualify stock SELinux labels on checked private temp directories, explicit pasta DNS target 127.0.0.1 in parent box namespace, synthetic agy-ci.net names and bounded AVC diagnostics. Run exact F/L/U/V; fix remaining actual workload failures. No phase completion claim.

Corrected a NUL-suffix typo in the new SELinux assertion before qualification; supersede V25 (known faulty assertion) with the corrected candidate, not a duplicate guest run.
