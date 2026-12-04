# Current work

**Active phase:** P09 — Browser and native desktop.

- [x] Generate operator-owned fixed-ID XDG desktop entries, colored icons and named Konsole profiles; regenerate on metadata change without changing administrator default profile.
- [x] Implement native per-box nested Weston, fixed desktop launcher action, stable display directory, private mount, parent identity checks and owned cleanup. KWin source review: security-context does not cover all desktop-control/data-control globals; nested fallback avoids exposing parent protocols.
- [x] Box-only Chromium launcher, native libsecret readiness/prompt, secure backend confirmation/refusal and no profile or sandbox overrides; manual and Clone Tab instructions.
- [x] Add real Fedora desktop integration fixture and guest dispatch (virtual KWin, native Waypipe probe, authorized test-only input, nested Weston, native XDG/Konsole, GCR, Chromium sandbox/cookies/loopback, restart).
- [ ] Execute exact-SHA F/L/U/V; inspect actual results, fix failures and record evidence. Native clipboard, independently observed Chromium exit and real reboot continuation assertions added.

Next: inspect exact candidate `41be3cf7564c87c4efbac8ea7cb4592ed788a829` [CI 69](https://github.com/Neb963/agy-box-cli/actions/runs/47334434414) and [V16](https://github.com/Neb963/agy-box-cli/actions/runs/47334451104). The latter is queued behind V15 (29ac138), whose live job log is unavailable through the connector. CI 68 passed all F/L/U on 29ac138; no V pass. V14 (88762bc) failed at transient unit stop exit 5 during the keyring restart, before GUI qualification. The new candidate revalidates/retries still-owned units on stop errors and adds independent Chromium HTTPS exit observation and a same-overlay reboot continuation. Inspect V15 for earlier failure diagnostics, then exact V16; correct any failure, run all exact checks, remove temporary guest dispatch after qualification, and close P09 only when every required assertion passes.
