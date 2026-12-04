# Current work

**Active phase:** none. P01 — Foundation and package COMPLETE.

- [x] Foundation implementation, native RPM, reusable CI and Fedora guest harness.
- [x] F/U: 17 tests plus installed RPM smoke passed ([run 10](https://github.com/Neb963/agy-box-cli/actions/runs/47245808731)).
- [x] V: exact RPM, verified Fedora 43 image, KVM boot, SELinux Enforcing, installed package assertions passed ([run 47245924791](https://github.com/Neb963/agy-box-cli/actions/runs/47245924791)).
- [x] Temporary dispatch job removed; [cleanup F/U](https://github.com/Neb963/agy-box-cli/actions/runs/47245993452) passed.

Tested code: `17055faeb3bf6b71c8a991f5776f655ef4a3b73d`. See P01 in [phases.md](phases.md) for platform, timings, artifact hash and failure/correction evidence. Actual workstation acceptance is P17; development package is not a release.

**Next eligible phase:** P02 — Persistent identities and workspace (PENDING). Begin only on the next operator instruction. Expand the P02 tasks before editing product code. Preserve fail-closed launch, root-only management state and the GID 0 trust boundary.
