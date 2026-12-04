# Current work

**Active phase:** P01 — Foundation and package.

Initialization verified: [bootstrap CI](https://github.com/Neb963/agy-box-cli/actions/runs/47243041624) on `d6e92822df8a988cfe64f35fb7598b3fd1bea292`; [follow-up](https://github.com/Neb963/agy-box-cli/actions/runs/47243203499) on `e7b3cc407b8df3e16ff9440da5541b065bb20c90`. Bootstrap only; no product acceptance.

- [x] CLI entry and explicit refusal of incomplete operations.
- [x] Validate canonical configuration, IDs and paths; reject unsafe state files.
- [x] Trusted subprocess boundary, durable atomic replacement and global lock; deterministic negative tests.
- [x] Build native RPM with root-owned paths and runtime directory.
- [ ] Fast checks and Fedora userspace verified; signed-image guest harness implemented, V pending.
- [ ] Run F/U/V on the exact candidate, record measurements and evidence; close P01 only on success.

F: [14 tests passed](https://github.com/Neb963/agy-box-cli/actions/runs/47244468600) on `184f89429780ab939898d57888aad2d6ec40d591`. RPM and Fedora userspace implementation plus manual signed-image Fedora guest workflow added. [CI run 5](https://github.com/Neb963/agy-box-cli/actions/runs/47244738439) failed because the new fast driver was invoked as a script (repository import unavailable); U skipped. Fixed by invoking the driver as a module. F/U: [run 6](https://github.com/Neb963/agy-box-cli/actions/runs/47244895050), code `a52d57c55d6026d9fffe99f387cf8a7ba9819f47`: 14 unit tests and installed RPM smoke passed on pinned Fedora 43 userspace. Timings (seconds): image 4, dependencies 10, RPM build 1, install 3, tests 1. V required. Connector lacks direct workflow dispatch; temporary main-only, exact-commit-message gated job requests a real workflow_dispatch using the built-in token with minimum Actions write permission, only after F/U succeeds. No checkout or operator credentials in dispatch job. Next: inspect dispatch and resulting V run for exact SHA/suite; remove one-shot job after dispatch. Do not mark phase complete until V passes. The local container cannot resolve GitHub. All testing is remote, using disposable GitHub runners.
