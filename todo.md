# Current work

**Active phase:** P08 — Shared AGY and development baseline.

- [x] Digest-checked operator-local adoption, retained binary, durable promotion/rollback intent and serialized recovery; exclude active and interrupted box runtimes and activation.
- [x] Box-only updater opt-out, user-local npm prefix/cache and Python virtual-environment policy.
- [x] Manual provenance/version validation, protected data backup, compatible rollback and scoped workspace repair.
- [x] Add real UID, installed binary, package and interrupted update fixtures to F/L/U; wire same suite into future Fedora guest checkpoint.
- [ ] Inspect exact-SHA F/L/U runs, fix failures, record evidence and operator residuals. P09 enforcing guest and P17 real AGY remain pending.

Initial CI run 58 passed F/U/identity L but network L rejected a writable system executable-path directory on the hosted runner. Tighten only known root-owned /usr/local ancestors in disposable CI, retain production checks. Next: inspect exact candidate CI. First fixture run 47327820143 also exposed unavailable Fedora package name python3-pip-wheel; use Fedora python3-pip and require successful native venv creation. Improve synthetic CLI failure diagnostics; do not close until all checks pass.
