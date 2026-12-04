# Current work

**Active phase:** P04 — Relay selection, DNS and activation.

- [x] Catalog validation, exact cross-relay hostname, unique persisted numeric assignments.
- [x] Per-box authenticated Unbound/DoT, alternative upstream, isolated NSS/mount contract.
- [x] Fail-closed preactivation, transparent exit verification, observations, collision handling, reassignment, status and recovery.
- [x] F/L/U/V qualification: [CI run 34](https://github.com/Neb963/agy-box-cli/actions/runs/47256538990), [V run 7](https://github.com/Neb963/agy-box-cli/actions/runs/47256539022), exact tested code `ddbf64f3be112d830590120162ec3a25a60768fe`; booted Fedora 43 SELinux enforcing, all network/DNS assertions passed.
- [ ] Verify ordinary CI following removal of temporary guest push trigger (no runtime change), record final evidence and close P04.

Next: inspect cleanup F/L/U and close P04. Do not start P05 until operator requests continuation. No ordinary application launch yet; actual provider acceptance remains P17.
