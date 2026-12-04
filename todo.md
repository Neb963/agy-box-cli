# Current work

**Active phase:** P09 — Browser and native desktop.

- [x] Generate operator-owned fixed-ID XDG desktop entries, colored icons and named Konsole profiles; regenerate on metadata change without changing administrator default profile.
- [x] Implement native per-box nested Weston, fixed desktop launcher action, stable display directory, private mount, parent identity checks and owned cleanup. KWin source review: security-context does not cover all desktop-control/data-control globals; nested fallback avoids exposing parent protocols.
- [x] Box-only Chromium launcher, native libsecret readiness/prompt, secure backend confirmation/refusal and no profile or sandbox overrides; manual and Clone Tab instructions.
- [x] Add real Fedora desktop integration fixture and guest dispatch (virtual KWin, native Waypipe probe, authorized test-only input, nested Weston, native XDG/Konsole, GCR, Chromium sandbox/cookies/loopback, restart).
- [ ] Execute exact-SHA F/L/U/V; inspect actual results, fix failures and record evidence. Added native Weston registry and actual privileged bind/capture denial assertions. Native clipboard, independently observed Chromium exit and real reboot continuation assertions added.

Next: inspect exact candidate `07857f48386dd4be5a4324b897c12ab1448bca9c` [V18](https://github.com/Neb963/agy-box-cli/actions/runs/47338685279), currently running. [CI 72](https://github.com/Neb963/agy-box-cli/actions/runs/47338669593) passed all four F/L/U jobs (52 fast tests). CI 71 passed F/L/U at 04dcfdf; [V17](https://github.com/Neb963/agy-box-cli/actions/runs/47337006355) passed combined pre-desktop regression and again demonstrated unsuitable direct KWin/Waypipe, then rejected the nested read-only zxdg_output_manager_v1 interface. Distinguish that exact read-only interface from privileged output management in both production and direct-helper test; preserve all other native authorization/negative checks. Actual Konsole, prompt, Chromium and reboot assertions remain pending. Remove temporary dispatch after qualification.
