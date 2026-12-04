# Current work

**Active phase:** P09 — Browser and native desktop.

- [x] Generate operator-owned fixed-ID XDG desktop entries, colored icons and named Konsole profiles; regenerate on metadata change without changing administrator default profile.
- [ ] Qualify maintained restricted KWin/Wayland helper against sensitive globals and clipboard; safe per-box display binding, refresh after desktop restart and owned cleanup. If unsuitable, evaluate approved nested compositor.
- [ ] Native private GCR prompt/activation environment; Chromium ordinary launch, private normal profile, secure backend without silent fallback, sandbox and local previews.
- [ ] Add actual desktop/credential/AGY baseline guest suite and execute exact-SHA F/L/U/V. Inspect protocol, prompt, cookie, UID, network and Clone Tab behavior; fix failures and record evidence.

P08 verified complete at `e355924bbc5538d36f6e9b8ff53682017ddd6e1b` (CI 61). P09 active; desktop asset implementation not yet verified. Next: implement restricted native Wayland path and browser.
