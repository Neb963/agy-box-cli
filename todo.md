# Current work

**Active phase:** P09 — Browser and native desktop.

- [x] Generate operator-owned fixed-ID XDG desktop entries, colored icons and named Konsole profiles; regenerate on metadata change without changing administrator default profile.
- [x] Implement native per-box nested Weston, fixed desktop launcher action, stable display directory, private mount, parent identity checks and owned cleanup.
- [x] Box-only Chromium launcher, native libsecret readiness/prompt, secure backend confirmation/refusal and no profile or sandbox overrides; manual and Clone Tab instructions.
- [x] Add real Fedora desktop integration fixture and guest verification, including native permission denial, clipboard, independently observed browser exits and actual reboot.
- [x] Execute exact-SHA F/L/U/V and inspect passing evidence: [CI 76](https://github.com/Neb963/agy-box-cli/actions/runs/47346368134), [V22](https://github.com/Neb963/agy-box-cli/actions/runs/47346383695), tested `d7eeb8cd956358272deec1af78bcd380fbfed287`. Native post-reboot keyring unlock and Chromium cookie decryption passed.
- [ ] Verify cleanup CI after removal of temporary one-shot dispatcher, record completion and stop at P09 boundary.

Next: inspect cleanup F/L/U and close P09 after successful results. Operator-only residuals recorded in phases.md; P10 remains pending.
