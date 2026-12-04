# Current work

**Active phase:** P04 — Relay selection, DNS and activation.

- [x] Relay catalog validation, exact cross-relay hostname, unique numeric assignment and offline-capable metadata.
- [x] Per-box Unbound/DoT service, global alternative TLS upstream, trusted NSS/mount contract.
- [x] Preactivation gating, actual transparent exit verification, observation/collision handling, explicit reassignment and offline status.
- [ ] Qualify the full DNS/network suite under SELinux enforcing on booted Fedora.

[CI run 33](https://github.com/Neb963/agy-box-cli/actions/runs/47256057888) on `cda1a9c6b1db698db9ee2e066ed51e42407a1213`: F 35/U/both L green. [V run 6](https://github.com/Neb963/agy-box-cli/actions/runs/47256057970): enforcing guest RPM and P03 networking passed; resolved directory tmpfs mounted, but creating a child stub-resolv.conf mountpoint denied at systemd NAMESPACE. Replace with prepopulated root-owned read-only resolver directory bind containing both stub names and no sockets; preserve the regular /etc/resolv.conf bind alternative. Verify source and clean only known files/directory. Next: inspect exact candidate F/L/U/V; resolve remaining native target issues, remove temporary guest push trigger after qualification. No weakening MAC/network policy; no ordinary shell until P05. Real provider credentials/exits remain P17 only.
