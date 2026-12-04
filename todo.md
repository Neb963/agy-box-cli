# Current work

**Active phase:** P08 — Shared AGY and development baseline.

- [x] Digest-checked operator-local adoption, retained binary, durable promotion/rollback intent and serialized recovery; exclude active and interrupted box runtimes and activation.
- [x] Box-only updater opt-out, user-local npm prefix/cache and Python virtual-environment policy.
- [x] Manual provenance/version validation, protected data backup, compatible rollback and scoped workspace repair.
- [x] Add real UID, installed binary, package and interrupted update fixtures to F/L/U; wire same suite into future Fedora guest checkpoint.
- [ ] Complete verification of code `e355924bbc5538d36f6e9b8ff53682017ddd6e1b`: [CI 61](https://github.com/Neb963/agy-box-cli/actions/runs/47328002221). F (46 tests), L identity and U installed RPM passed; L network/PTY in progress. P09 enforcing guest and P17 real AGY remain pending.

Next: inspect L network/PTY conclusion and actual assertions. Fix any failure, or close P08 with exact-SHA evidence only when all required jobs pass.
