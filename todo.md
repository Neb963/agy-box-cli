# Current work

**Active phase:** P09 — Browser and native desktop.

- [x] Generate operator-owned fixed-ID XDG desktop entries, colored icons and named Konsole profiles; regenerate on metadata change without changing administrator default profile.
- [x] Implement native per-box nested Weston, fixed desktop launcher action, stable display directory, private mount, parent identity checks and owned cleanup. KWin source review: security-context does not cover all desktop-control/data-control globals; nested fallback avoids exposing parent protocols.
- [x] Box-only Chromium launcher, native libsecret readiness/prompt, secure backend confirmation/refusal and no profile or sandbox overrides; manual and Clone Tab instructions.
- [x] Add real Fedora desktop integration fixture and guest dispatch (virtual KWin, native Waypipe probe, authorized test-only input, nested Weston, native XDG/Konsole, GCR, Chromium sandbox/cookies/loopback, restart).
- [ ] Execute exact-SHA F/L/U/V; inspect actual results, fix failures and record evidence. Added native Weston registry and actual privileged bind/capture denial assertions. Native clipboard, independently observed Chromium exit and real reboot continuation assertions added.

Next: qualify the current exact-SHA candidate through F/L/U/V. [CI 75](https://github.com/Neb963/agy-box-cli/actions/runs/47344681480) passed F/L/U at b2867f6. [V21](https://github.com/Neb963/agy-box-cli/actions/runs/47344704649) again passed every pre-reboot test and actual reboot/exact RPM, then independently diagnosed changed guest hostname, other-host singleton lock with absent PID, Chromium native profile-in-use error at process_singleton_posix.cc, and exit status 21 before secure provider confirmation. Set a persistent static hostname only in the disposable desktop guest, assert identical hostname after reboot, preserve native lock protection and document native recovery for genuine operator hostname changes. No profile-lock deletion or insecure bypass. Remaining gate: exact successful reboot/cookie decryption. Remove temporary dispatch after qualification.
