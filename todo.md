# Current work

**Active phase:** P09 — Browser and native desktop.

- [x] Generate operator-owned fixed-ID XDG desktop entries, colored icons and named Konsole profiles; regenerate on metadata change without changing administrator default profile.
- [x] Implement native per-box nested Weston, fixed desktop launcher action, stable display directory, private mount, parent identity checks and owned cleanup. KWin source review: security-context does not cover all desktop-control/data-control globals; nested fallback avoids exposing parent protocols.
- [x] Box-only Chromium launcher, native libsecret readiness/prompt, secure backend confirmation/refusal and no profile or sandbox overrides; manual and Clone Tab instructions.
- [ ] Add actual desktop/credential/AGY baseline guest suite and execute exact-SHA F/L/U/V. Inspect protocol, prompt, cookie, UID, network and Clone Tab behavior; fix failures and record evidence.

Next: add real native desktop integration fixture and guest dispatch, qualify actual installed P09 candidate. Implementation not yet verified.
