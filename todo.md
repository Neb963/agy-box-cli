# Current work

**Active phase:** P04 — Relay selection, DNS and activation.

- [ ] Validate public Mullvad catalog, exact cross-relay hostname, unique numeric assignment; persist offline-capable metadata and require explicit correction.
- [ ] Dedicated per-box Unbound/DoT identity and service, global alternative TLS upstream, trusted NSS/mount boundary.
- [ ] Restrict preactivation traffic to trusted probe/resolver; validate actual DNS/HTTPS exit, observation/collision handling, offline enforcement, reassignment, status.
- [ ] F/L/U and booted Fedora V: actual two-exit TCP and authenticated TLS DNS, local resolver TCP/UDP/NSS, blocked fallback and collision/failure paths, SELinux enforcing.

Relay public catalog and assignment persistence implemented; next implement resolver/activation lifecycle and test legacy record compatibility. Preserve P03 kernel isolation and P02 identity-only development checkpoints; no ordinary shell until P05/P06. No authenticated provider data in CI.
