# Current work

**Active phase:** P01 — Foundation and package.

Initialization verified: [bootstrap CI](https://github.com/Neb963/agy-box-cli/actions/runs/47243041624) on `d6e92822df8a988cfe64f35fb7598b3fd1bea292`; [follow-up](https://github.com/Neb963/agy-box-cli/actions/runs/47243203499) on `e7b3cc407b8df3e16ff9440da5541b065bb20c90`. Bootstrap only; no product acceptance.

- [x] CLI entry and explicit refusal of incomplete operations.
- [x] Validate canonical configuration, IDs and paths; reject unsafe state files.
- [x] Trusted subprocess boundary, durable atomic replacement and global lock; deterministic negative tests.
- [ ] Build native RPM with root-owned paths and runtime directory.
- [ ] Fast checks, actual Fedora userspace package test and reusable verified Fedora Cloud guest harness.
- [ ] Run F/U/V on the exact candidate, record measurements and evidence; close P01 only on success.

F: [14 tests passed](https://github.com/Neb963/agy-box-cli/actions/runs/47244468600) on `184f89429780ab939898d57888aad2d6ec40d591`. RPM and Fedora userspace implementation plus manual signed-image Fedora guest workflow added. [CI run 5](https://github.com/Neb963/agy-box-cli/actions/runs/47244738439) failed because the new fast driver was invoked as a script (repository import unavailable); U skipped. Fixed by invoking the driver as a module. Next: inspect new F/U, then dispatch Fedora guest suite=package and inspect actual V result. The current connector can write Git objects and inspect Actions but cannot dispatch workflows; local container has no GitHub DNS. Use CI for exact remote verification; if V cannot be dispatched, keep P01 active and record the precise action required.
