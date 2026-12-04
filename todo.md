# Current work

**Active phase:** P09 — Browser and native desktop.

- [x] Generate operator-owned fixed-ID XDG desktop entries, colored icons and named Konsole profiles; regenerate on metadata change without changing administrator default profile.
- [x] Implement native per-box nested Weston, fixed desktop launcher action, stable display directory, private mount, parent identity checks and owned cleanup. KWin source review: security-context does not cover all desktop-control/data-control globals; nested fallback avoids exposing parent protocols.
- [x] Box-only Chromium launcher, native libsecret readiness/prompt, secure backend confirmation/refusal and no profile or sandbox overrides; manual and Clone Tab instructions.
- [x] Add real Fedora desktop integration fixture and guest dispatch (virtual KWin, native Waypipe probe, authorized test-only input, nested Weston, native XDG/Konsole, GCR, Chromium sandbox/cookies/loopback, restart).
- [ ] Execute exact-SHA F/L/U/V; inspect actual results, fix failures and record evidence. Added native Weston registry and actual privileged bind/capture denial assertions. Native clipboard, independently observed Chromium exit and real reboot continuation assertions added.

Next: qualify the native Weston authorization correction (implementation e164dd2) via exact-SHA F/L/U/V. [CI 69](https://github.com/Neb963/agy-box-cli/actions/runs/47334434414) passed all F/L/U. [V16](https://github.com/Neb963/agy-box-cli/actions/runs/47334451104) passed the enforcing network, execution, native credential persistence/failure and AGY baseline/regression suite; actual KWin 6.7.6 + Waypipe 0.10.5 advertised security-context but exposed data-control, output-management, virtual-desktop-management and input-method/panel globals. Weston fallback reached native registry validation and was refused by its overbroad denylist. The revised nested-only exact protocol policy and native privileged-bind/capture tests must pass before continuing to actual Konsole, prompting, browser and reboot tests. Remove temporary dispatch workflow at closure; no V pass claimed.
