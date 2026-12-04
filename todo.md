# Current work

**Active phase:** P09 — Browser and native desktop.

- [x] Generate operator-owned fixed-ID XDG desktop entries, colored icons and named Konsole profiles; regenerate on metadata change without changing administrator default profile.
- [x] Implement native per-box nested Weston, fixed desktop launcher action, stable display directory, private mount, parent identity checks and owned cleanup. KWin source review: security-context does not cover all desktop-control/data-control globals; nested fallback avoids exposing parent protocols.
- [x] Box-only Chromium launcher, native libsecret readiness/prompt, secure backend confirmation/refusal and no profile or sandbox overrides; manual and Clone Tab instructions.
- [x] Add real Fedora desktop integration fixture and guest dispatch (virtual KWin, native Waypipe probe, authorized test-only input, nested Weston, native XDG/Konsole, GCR, Chromium sandbox/cookies/loopback, restart).
- [ ] Execute exact-SHA F/L/U/V; inspect actual results, fix failures and record evidence. Native clipboard assertion added. Reboot qualification still requires an explicit continuation assertion.

Next: inspect push CI and new Fedora desktop run. CI 65 passed F/L/U on 850dfb1; V run 47332264483 failed before desktop assertions because Fedora's installed package is kwin rather than kwin-wayland. Corrected exact package/binary check; no desktop pass claimed. Browser verification now uses native single-metric startup trace, not DevTools (Chromium's pipe sets automation-controlled mode); actual native page must report webdriver=false. Do not close P09 until every required assertion passes. Remove temporary dispatch workflow after guest evidence is recorded.
