# Current work

**Active phase:** P09 — Browser and native desktop.

- [x] Generate operator-owned fixed-ID XDG desktop entries, colored icons and named Konsole profiles; regenerate on metadata change without changing administrator default profile.
- [x] Implement native per-box nested Weston, fixed desktop launcher action, stable display directory, private mount, parent identity checks and owned cleanup. KWin source review: security-context does not cover all desktop-control/data-control globals; nested fallback avoids exposing parent protocols.
- [x] Box-only Chromium launcher, native libsecret readiness/prompt, secure backend confirmation/refusal and no profile or sandbox overrides; manual and Clone Tab instructions.
- [x] Add real Fedora desktop integration fixture and guest dispatch (virtual KWin, native Waypipe probe, authorized test-only input, nested Weston, native XDG/Konsole, GCR, Chromium sandbox/cookies/loopback, restart).
- [ ] Execute exact-SHA F/L/U/V; inspect actual results, fix failures and record evidence. Added native Weston registry and actual privileged bind/capture denial assertions. Native clipboard, independently observed Chromium exit and real reboot continuation assertions added.

Next: qualify the current candidate with exact F/L/U/V. [CI 72](https://github.com/Neb963/agy-box-cli/actions/runs/47338669593) passed all four jobs at 07857f4. [V18](https://github.com/Neb963/agy-box-cli/actions/runs/47338685279) passed all combined pre-desktop checks, real KWin/Waypipe, native XDG/Konsole Clone Tab/New Tab, actual nested protocol bind/capture refusal, clipboard, GCR unlock, native Chromium libsecret success and real loopback preview. It failed the test's renderer discovery (Chromium's native setproctitle joins arguments into one space-delimited title; upstream Chromium 158 source confirms). Fix procfs role parsing, check actual executable/UID/network and preserve Seccomp/NoNewPrivs requirements; await native asynchronous encrypted-cookie commit before stop. Remaining browser sandbox/exit/concurrent/reopen/reboot evidence pending. Remove temporary dispatch after qualification.
