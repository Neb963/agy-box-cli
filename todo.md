# Current work

**Active phase:** P04 — Relay selection, DNS and activation.

- [ ] Validate public Mullvad catalog, exact cross-relay hostname, unique numeric assignment; persist offline-capable metadata and require explicit correction.
- [ ] Dedicated per-box Unbound/DoT identity and service, global alternative TLS upstream, trusted NSS/mount boundary.
- [ ] Restrict preactivation traffic to trusted probe/resolver; validate actual DNS/HTTPS exit, observation/collision handling, offline enforcement, reassignment, status.
- [ ] F/L/U and booted Fedora V: actual two-exit TCP and authenticated TLS DNS, local resolver TCP/UDP/NSS, blocked fallback and collision/failure paths, SELinux enforcing.

Relay assignment and per-box default-deny gate, private Unbound service and resolver mount contract implemented. Run 23 exposed obsolete F expectation that relays always refuses; removed that obsolete assertion, deterministic catalog tests pending. Activation with fixed isolated HTTPS probe, collision handling, persisted observation, explicit reassignment and status/doctor/stop integrated. Next: deterministic tests and real network/DNS fixtures, gateway integrity and V qualification. No ordinary shell. Preserve P03 kernel isolation and P02 identity-only development checkpoints; no ordinary shell until P05/P06. No authenticated provider data in CI.
