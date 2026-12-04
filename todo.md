# Current work

**Active phase:** P13 — Rootless development tooling.

- [x] Configure native local rootless Podman with per-box defaults and systemd delegation; package required helpers. Preserve private runtime, UID maps and host user-manager denial.
- [x] Actual synthetic TLS registry pull/build/run with default pasta and host-mode namespace checks, local publication and distinct exits; inspect processes/cgroups.
- [x] Implement verification of container DNS, tunnel-loss denial, detached survival and stop/reopen cleanup; validate shared-project UID/GID/ACL and scoped SELinux labeling.
- [ ] Run required F/L/U and combined enforcing Fedora devtools/credential V; resolve failures and record exact-SHA evidence.
- [ ] Close P13; real account/provider acceptance remains O.

[CI 100](https://github.com/Neb963/agy-box-cli/actions/runs/47380202345) all F (76)/L/U passed at `d0373ec20096d6ad7e11cf231bd255ebb95f5361`. [V27](https://github.com/Neb963/agy-box-cli/actions/runs/47380235901) enforcing Fedora verified stock labels and native TLS pull; sysctl write and pasta setup errors resolved; crun refused private proc mount with EPERM. Next qualify ordinary workload-only exception to blanket locked kernel-tunable masks with actual parent/global tunable denial under box UID and mapped root, independent child proc mount, and full native Podman/credential regression. Keep other service masks, stock enforcing policy and required isolation. No phase completion claim.
