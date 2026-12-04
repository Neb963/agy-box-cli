# Current work

**Active phase:** P09 — Browser and native desktop.

- [x] Generate operator-owned fixed-ID XDG desktop entries, colored icons and named Konsole profiles; regenerate on metadata change without changing administrator default profile.
- [x] Implement native per-box nested Weston, fixed desktop launcher action, stable display directory, private mount, parent identity checks and owned cleanup. KWin source review: security-context does not cover all desktop-control/data-control globals; nested fallback avoids exposing parent protocols.
- [x] Box-only Chromium launcher, native libsecret readiness/prompt, secure backend confirmation/refusal and no profile or sandbox overrides; manual and Clone Tab instructions.
- [x] Add real Fedora desktop integration fixture and guest dispatch (virtual KWin, native Waypipe probe, authorized test-only input, nested Weston, native XDG/Konsole, GCR, Chromium sandbox/cookies/loopback, restart).
- [ ] Execute exact-SHA F/L/U/V; inspect actual results, fix failures and record evidence. Added native Weston registry and actual privileged bind/capture denial assertions. Native clipboard, independently observed Chromium exit and real reboot continuation assertions added.

Next: qualify the current exact-SHA candidate through F/L/U/V. [CI 74](https://github.com/Neb963/agy-box-cli/actions/runs/47342646323) passed F (53), both L and U at 4e4deac. [V20](https://github.com/Neb963/agy-box-cli/actions/runs/47342678196) passed all pre-reboot tests and independently proved a real reboot within the same QEMU/overlay, exact RPM and enforcing SELinux; post-reboot Chromium exited before native backend confirmation. Preserve the refusal; forward native errors directly to the calling terminal, never a manager journal. Synthetic fixture records only bounded source locations, fixed error classes, singleton state and SELinux metadata, and compares pre/post hostname. Diagnose the startup failure before marking V passed. Remove temporary dispatch after qualification.
