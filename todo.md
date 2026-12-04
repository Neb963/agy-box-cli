# Current work

**Active phase:** none. P03 — Gateway and transparent TCP COMPLETE.

- [x] Declarative protected WireGuard import, gateway namespace, host-born/moved WireGuard, per-box veth and unprivileged redsocks workers.
- [x] Atomic default-deny nftables, scoped proxy routes and identity restrictions; failure isolation, managed recovery, relay reassignment and deterministic teardown.
- [x] F/L/U all passed on `c6fc7df1142b7a2cce503850087222e4cf3717c9`: [CI run 22](https://github.com/Neb963/agy-box-cli/actions/runs/47250600378), 30 unit tests, real networking and identity regression, installed Fedora package checks. See [phases.md](phases.md) for precise evidence and resolved failures.

**Next eligible phase:** P04 — Relay selection, DNS and activation (PENDING). Begin on next operator instruction; expand phase tasks before editing. Persist validated numeric proxy endpoints, add Unbound/DoT and trusted NSS/mount configuration, verify real transparent path, reject duplicate/mismatched exits, implement explicit offline activation/recovery and status. Reuse P03 managed teardown/rebuild (administrative WireGuard link-down removes endpoint routes). Require real L DNS/TLS and two-exit fixtures plus booted Fedora V network/DNS suite with SELinux enforcing. No production launch before P05/P06 execution checks; no live operator keys in CI.
