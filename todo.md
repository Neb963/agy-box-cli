# Current work

**Active phase:** P08 — Shared AGY and development baseline.

- [ ] Adopt verified administrator-local AGY into root-owned shared executable; serialize promotion and rollback with the mutation lock, refuse running/incomplete runtimes.
- [ ] Keep box-only updater opt-out and configure private user-local npm/Python package environments; preserve clean AGY state.
- [ ] Document manual candidate validation, protected backup, compatible rollback and scoped workspace repair.
- [ ] Qualify installed executable, real UID/package installs, active and interrupted update exclusion and recovery in F/L/U; defer enforcing guest to P09 and real account checks to P17.

P07 verified COMPLETE at `00cd2f32b06a27172b3c7f27a2496d11271ceb6c`; CI 56 and 57 passed. Next: implement P08 and exercise exact candidate.
