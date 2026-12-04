# Current work

**Active phase:** P04 — Relay selection, DNS and activation.

- [ ] Validate public Mullvad catalog, exact cross-relay hostname, unique numeric assignment; persist offline-capable metadata and require explicit correction.
- [ ] Dedicated per-box Unbound/DoT identity and service, global alternative TLS upstream, trusted NSS/mount boundary.
- [ ] Restrict preactivation traffic to trusted probe/resolver; validate actual DNS/HTTPS exit, observation/collision handling, offline enforcement, reassignment, status.
- [ ] F/L/U and booted Fedora V: actual two-exit TCP and authenticated TLS DNS, local resolver TCP/UDP/NSS, blocked fallback and collision/failure paths, SELinux enforcing.

Relay assignment and per-box default-deny gate, private Unbound service and resolver mount contract implemented. Run 23 exposed obsolete F expectation that relays always refuses; removed that obsolete assertion, deterministic catalog tests pending. Activation with fixed isolated HTTPS probe, collision handling, persisted observation, explicit reassignment and status/doctor/stop integrated. Run 25 F/U/identity L passed; P03 raw TCP test failed as expected because new gates start offline. Updated P03 fixture to explicitly enable its lower-level gate under root; added P04 actual production activation using ephemeral CA, TLS DNS and HTTPS, local NSS/TCP/UDP, duplicate/mismatch and offline/retry assertions plus deterministic catalog/policy tests. Next: inspect actual F/L/U, fix failures, verify gateway policy integrity, then Fedora V. No ordinary shell. Preserve P03 kernel isolation and P02 identity-only development checkpoints; no ordinary shell until P05/P06. No authenticated provider data in CI.
