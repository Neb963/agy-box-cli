# Current work

**Last completed phase:** P16 — Candidate qualification (historical; original P16 RPM is upgrade baseline only).

**Active phase:** P17 — Operator acceptance and release. Corrected release-4 automated qualification and acceptance publication are complete; actual workstation/account/provider acceptance and owner license/release decision remain open.

- [x] Record installer/UI requirements; audit and correct resolver domain/readiness, fail-closed authenticated DoT and native credential diagnostics.
- [x] Implement native Bash installer, hidden WireGuard paste, preserved setup/credentials, approved AGY promotion, doctor, named colors and relay/box selection.
- [x] Diagnose normal Plasma wrapper rejection; support exact packaged wrapper and actual compositor, restricted Weston and child restart.
- [x] Correct native Fedora libsecret dependency and version verification; add 512 independent cross-box credential reads without retrying failures.
- [x] Requalify exact corrected release-4 source/RPM and gated publication (11/11 jobs passed, including real desktop and exact previous-candidate installer upgrade).
- [ ] Complete remaining SPEC §11 operator acceptance (including SETUP-01); record sanitized results.
- [ ] Owner license/release decision; publish only the exact accepted distribution/checksum.

**Qualified release-4 acceptance candidate:** `588d13413d43c22e6283cf1509636dbd733a0494`. [Full qualification 47522370844](https://github.com/Neb963/agy-box-cli/actions/runs/47522370844) (attempt 1, all eleven test jobs and publication passed), [ordinary CI](https://github.com/Neb963/agy-box-cli/actions/runs/47522370912). RPM SHA-256 `e57afee1c2ddfd786d3c7c075702ae3874428f82a3e6becd825b76e0c9548f0e`; installer SHA-256 `2b0b85877027d205496af2cfa563dca31fc0628fef73324d5d8fdee9af906a8e`. [Download exact acceptance ZIP](https://github.com/Neb963/agy-box-cli/actions/runs/47522370844/artifacts/15934272704), artifact 15934272704, 364368 bytes, ZIP SHA-256 `12e45f9dbe805a41430e0399a211bd923a70ebd7509beceb4210773c11e1aaa9`, expires 2027-03-05 12:57:24 UTC. Full job links and historical failed/intermediate checkpoints are in phases.md. The previous installed release-3 artifact 15899061232 and P16 artifact 15880673149 are historical upgrade baselines, not current acceptance downloads. No intermediate RPM or rebuilt substitute is qualified.

**Next action:** Update the actual existing installation from the complete qualified bundle using `bash ./install.sh update` as the ordinary KDE administrator; approve managed runtime stop after saving work. Preserve workspace, keys, credentials and the incomplete box; check installation doctor, resume existing creation / GitHub provisioning through the menu, and verify remaining real workstation, account, provider, exit and SPEC §11 residuals. Do not commit any host-specific diagnostics or secrets. Only the exact qualified artifact is offered for acceptance; final release and license require owner decision.
