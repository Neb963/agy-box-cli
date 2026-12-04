# Current work

**Last completed phase:** P16 — Candidate qualification (historical; original P16 RPM superseded for operator acceptance).

**Active phase:** P17 — Operator acceptance and release. Corrective implementation and full automated qualification complete; remaining checks require the operator's workstation/accounts and owner release decision.

- [x] Record explicit installer and UI requirements in SPEC §3.2 / SETUP-01; audit exact P16 candidate and reproduce resolver domain/latency defects under stock and updated enforcing policy.
- [x] Correct native resolver transition/readiness, authenticated DoT, audit collection, secret-free native credential diagnostics and recovery, preserving fail-closed and local-only removal.
- [x] Implement the Bash installer lifecycle, hidden complete WireGuard paste, preserved setup/credentials, approved AGY promotion, installation doctor, named/default colors, selectable relays and named box selection.
- [x] Pass focused regressions and full exact-distribution/RPM qualification (all 11 test jobs plus publication).
- [ ] Complete remaining SPEC §11 operator acceptance (including SETUP-01) and record sanitized results.
- [ ] Owner license/release decision; publish only the exact accepted distribution/checksum.

**Qualified P17 acceptance candidate (not public release):** `9e3c55819c2836837bed783b2169b2631528458b`. [Full qualification 47440945240](https://github.com/Neb963/agy-box-cli/actions/runs/47440945240) (attempt 1, all jobs passed), [ordinary CI](https://github.com/Neb963/agy-box-cli/actions/runs/47440944997). RPM SHA-256 `177f93387a6c67747e8a0b658c35fc2dcd821ded88272878eabdfe010f9d47f6`; installer SHA-256 `074161142f1462c972966a8bffa2637b214ba1694bfc783647a6de0643a3416b`. [Download exact acceptance ZIP](https://github.com/Neb963/agy-box-cli/actions/runs/47440945240/artifacts/15899061232), artifact 15899061232, ZIP SHA-256 `76d5e3b29feb9fa42827e1b994f74d266eb2d1c759a4ee1792bd49438df1a0a5`, expires 2027-03-04 22:45:15 UTC. Do not substitute any rebuilt/ordinary CI RPM. Evidence, job links and remaining operator-only checks in phases.md. The historical P16 artifact 15880673149 remains upgrade-baseline only.

**Next action:** accept the exact P17 bundle on the actual Fedora 43 KDE Wayland workstation with SELinux enforcing. Extract the complete ZIP privately and run `bash ./install.sh` as the ordinary administrator; choose Update for the installed P16 version (save work before approval), or Install for a fresh/retained installation. Preserve existing workspace, VPN and private data; resume the existing incomplete box rather than duplicate it. Installation doctor and normal box menu diagnose remaining issues. Exercise the actual account/provider/workstation residuals from the SPEC §11 matrix; do not request or record secret data. On a real failure, obtain redacted layer-specific evidence, correct and requalify any changed candidate; otherwise record acceptance and obtain owner license/release decision. Do not publish a public release or mark P17 closed until those requirements are satisfied. Temporary push-trigger workflow removed; permanent qualification workflows retained.
