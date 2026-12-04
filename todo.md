# Current work

**Active phase:** P09 — Browser and native desktop.

- [x] Generate operator-owned fixed-ID XDG desktop entries, colored icons and named Konsole profiles; regenerate on metadata change without changing administrator default profile.
- [x] Implement native per-box nested Weston, fixed desktop launcher action, stable display directory, private mount, parent identity checks and owned cleanup. KWin source review: security-context does not cover all desktop-control/data-control globals; nested fallback avoids exposing those parent protocols. Actual guest qualification still required.
- [ ] Native private GCR prompt/activation environment; Chromium ordinary launch, private normal profile, secure backend without silent fallback, sandbox and local previews.
- [ ] Add actual desktop/credential/AGY baseline guest suite and execute exact-SHA F/L/U/V. Inspect protocol, prompt, cookie, UID, network and Clone Tab behavior; fix failures and record evidence.

Next: implement Chromium secure-provider preflight and native launcher; exercise real KWin/Weston guest (including direct context capability probe). Do not close P09 until required checks pass.
