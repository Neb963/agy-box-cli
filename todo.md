# Current work

**Active phase:** P04 — Relay selection, DNS and activation.

- [x] Relay catalog validation, exact cross-relay hostname, unique numeric assignment and offline-capable metadata.
- [x] Per-box Unbound/DoT service, global alternative TLS upstream, trusted NSS/mount contract.
- [x] Preactivation gating, actual transparent exit verification, observation/collision handling, explicit reassignment and offline status.
- [ ] Qualify the full DNS/network suite under SELinux enforcing on booted Fedora.

[CI run 32](https://github.com/Neb963/agy-box-cli/actions/runs/47255667554) on `593b190449c4b41b52ec0970af5e482ae6c254ff`: F 35/U/both L green; real two-exit TCP, independent captures, authenticated DoT/HTTPS and NSS/TCP/UDP, collision, fault and recovery assertions passed. [V run 5](https://github.com/Neb963/agy-box-cli/actions/runs/47255667577): cloud-init, enforcing RPM installation/smoke and all P03 networking assertions passed; resolver failed in systemd NAMESPACE setup mounting inaccessible socket over host io.systemd.Resolve. Replace socket-by-socket masks with read-only private tmpfs of entire resolved runtime, preserving the distro resolv.conf stub via explicit bind target. Assert both host resolver sockets absent. Keep SELinux enforcing, all negative tests, no ordinary shell. Next: verify current F/L/U/V and diagnose any remaining actual target failure; remove temporary one-shot V trigger after qualification. Real provider credentials/exits remain P17 only.
