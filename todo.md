# Current work

**Active phase:** P13 — Rootless development tooling.

- [x] Configure native local rootless Podman with per-box defaults and systemd delegation; package required helpers. Preserve private runtime, UID maps and host user-manager denial.
- [x] Actual synthetic TLS registry pull/build/run with default pasta and host-mode namespace checks, local publication and distinct exits; inspect processes/cgroups.
- [x] Implement verification of container DNS, tunnel-loss denial, detached survival and stop/reopen cleanup; validate shared-project UID/GID/ACL and scoped SELinux labeling.
- [ ] Run required F/L/U and combined enforcing Fedora devtools/credential V; resolve failures and record exact-SHA evidence.
- [ ] Close P13; real account/provider acceptance remains O.

[CI 99](https://github.com/Neb963/agy-box-cli/actions/runs/47378382347) all F (76)/L/U passed at `4a5d14a12f4eada59359808590ed84b3e26f845f`. V24 verified enforcing Fedora transfer/Btrfs recovery after pipe fix. V25 superseded for a known test assertion error; [V26](https://github.com/Neb963/agy-box-cli/actions/runs/47378481792) attempt 1 registry timeout, attempt 2 verified stock private temp labels and passed pasta sandbox setup, then crun failed the unnecessary default ping_group_range write on protected /proc/sys. Audit: pasta read denied on var_run_t stub-resolv.conf. Next qualify empty native default sysctls and canonical fixed resolver labels under enforcing Fedora; preserve read-only kernel tunables and native sandbox. Repeat exact F/L/U/V; actual workload/credential regression mandatory. No phase completion claim.
