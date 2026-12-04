# Current work

**Active phase:** P05 — Execution and runtime lifecycle.

- [x] Host UID/subuid egress guard and persistent user-manager masks.
- [x] Private runtime mounts, resolver/IPC isolation, sanitized environment and native namespace mappings.
- [x] Authorized PTY, concurrent sessions and detached work in owned systemd slice.
- [x] Serialized activation, stop, reassignment, offline recovery and interrupted-operation exclusion.
- [x] F/L/U and early enforcing Fedora V on `73ca8eb33be03ac93c6ef1a963a99bca6dab969f`: [CI 44](https://github.com/Neb963/agy-box-cli/actions/runs/47261631782), [V 8](https://github.com/Neb963/agy-box-cli/actions/runs/47261631768). Actual nested network namespace creation passed on Fedora; Ubuntu independent platform control denied it, explicitly recorded as NOT RUN there.
- [ ] Verify cleanup CI after restoring manual guest dispatch; close P05 and stop.

P06 remains pending, including combined execution/coexistence V and provider-state operator checks.
