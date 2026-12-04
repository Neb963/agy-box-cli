# Current work

**Active phase:** P01 — Foundation and package.

- [x] CLI entry and explicit refusal of incomplete operations.
- [x] Strict TOML configuration, path and ID validation.
- [x] Trusted subprocess, atomic writes and lock; F/U pass on corrected candidate.
- [x] Native RPM; installed Fedora userspace smoke passed.
- [ ] Signed Fedora Cloud guest qualification; close P01 only on success.

**Evidence:** Initialization [run 1](https://github.com/Neb963/agy-box-cli/actions/runs/47243041624) and [run 2](https://github.com/Neb963/agy-box-cli/actions/runs/47243203499). Initial F/U passed, but V [run 47245184230](https://github.com/Neb963/agy-box-cli/actions/runs/47245184230) failed on `f74801795a58c2f236f7b5ea38d2330a31672ba1` after real KVM boot, SELinux Enforcing, and RPM install: root:root 0775 system root. Corrected system-root-only GID 0 exception with extended/unreadable ACL rejection; strict managed paths, unprivileged boundary and lock inode preserved. Superseded intermediate V [run 47245790192](https://github.com/Neb963/agy-box-cli/actions/runs/47245790192) on `50c1b0bd29af005cacef9103ad048bc3bba25d2e`; not closure evidence.

Corrected candidate `17055faeb3bf6b71c8a991f5776f655ef4a3b73d`: F/U [run 10](https://github.com/Neb963/agy-box-cli/actions/runs/47245808731), 17 tests passed in both environments and installed smoke passed. Userspace timings seconds: image 3, build dependencies 11, RPM build 1, install 3, tests <1. Actual V [run 47245924791](https://github.com/Neb963/agy-box-cli/actions/runs/47245924791), workflow_dispatch on exact SHA, pending/in progress. One-shot dispatcher removed; all test workflows contents: read again.

**Next:** Inspect V exact SHA, suite, actual assertions/timings and artifact; fix and requalify if needed. Inspect F/U on cleanup commit. No P02 until V succeeds and closure is committed. Local container has no GitHub DNS, connector lacks direct dispatch; use remote Actions evidence.
