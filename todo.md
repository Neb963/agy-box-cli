# Current work

**Last completed phase:** P16 — Candidate qualification (historical).

**Active phase:** P17 — Reconciled audit corrections, exact qualification and operator acceptance. Preserve the existing box and all data. The release-5 qualification below is historical evidence.

- [ ] Prevent wrong-target selection and fix owned Stop recovery and shutdown ordering.
- [ ] Add native AGY readiness, honest status, and explicit clipboard capability and failure feedback.
- [ ] Isolate inspection; correct repeated handoffs and add scoped copy review, recent selection, recovery receipt and bounded selection cost.
- [ ] Fix workspace, account ownership, package maintenance and release provenance; preserve exact upgrade inputs.
- [ ] Fix status projection, configuration retry and relay no-op, setup and GitHub provisioning; measure delay and repair remaining prompts and references.
- [ ] Expand native audit windows and repeat full F/L/U/V qualification at the final code SHA. Track every report ID in the P17 audit table in phases.md.
- [ ] Remaining SPEC §11 workstation/provider/account acceptance and owner license/release decision.

**Historical upgrade baseline (not for further distribution):** release 4, `588d13413d43c22e6283cf1509636dbd733a0494`, [full 47522370844](https://github.com/Neb963/agy-box-cli/actions/runs/47522370844), RPM SHA-256 `e57afee1c2ddfd786d3c7c075702ae3874428f82a3e6becd825b76e0c9548f0e`, artifact 15934272704.

**Prior failed checkpoints:** full 47537866903 (9 mandatory jobs passed, actual clipboard passed; native stop found residual reserved-UID process, lifecycle/publication canceled); focused 47539409140 (all ordinary F/L/U passed; desktop failed metadata before reaching stop; provider units active). Original intermittent provider SIGABRT and exact residual process remain unclassified. Detailed evidence in phases.md.

**Successful single-connection and stop checkpoint:** `feb7fdcfc2a806a9c1698579b84288432d869426`, [ordinary CI 47543588180](https://github.com/Neb963/agy-box-cli/actions/runs/47543588180) all four F/L/U passed; [focused 47543588220](https://github.com/Neb963/agy-box-cli/actions/runs/47543588220) F/U/V-desktop passed with intentional L/publication skips; 111 installed unit tests and 256 actual U metadata observations. Exact focused RPM SHA-256 `07526021ab93482758312178024e1329444114f8076ca999bb87e9cac678990f`. [V desktop 145747767249](https://github.com/Neb963/agy-box-cli/actions/runs/47543588220/job/145747767249) passed 256 strict native alias/Locked observations plus 512 exact native libsecret reads, unchanged provider, real provider-death refusal and recovery, both real panel directions with multiline UTF-8/second box unchanged and workload helper refusal, no default terminal or on-screen keyboard, both native browser sandboxes and assigned synthetic HTTPS exits, actual reserved-UID zombie refused by strict ownership and stop waited for real reap, real KWin child restart, clean stop/reopen and actual kernel reboot with native GCR/keyring/cookie decryption. No spontaneous provider abort or browser residual process recurred; the exact earlier failures remain unclassified, not inferred fixed from a single pass. Restore full exact qualification; focused RPM not offered.

**Qualified release-5 acceptance candidate:** source `824693e6deddc1ff58cc3ba8d0ea64f1947c193f`, [full 47544879581](https://github.com/Neb963/agy-box-cli/actions/runs/47544879581) SUCCESS (11/11 mandatory jobs plus same-bytes publication; all four ordinary F/L/U passed). [Download acceptance-only bundle 15944165440](https://github.com/Neb963/agy-box-cli/actions/runs/47544879581/artifacts/15944165440), expires 2027-03-05. RPM SHA-256 `756c689b787c7f3c67b79f2cef308e2c45fe8f6c0a4cb8259f3d5f6853f2b467`; installer SHA-256 `4be532769c671ef416ce5e6bb06efa21a7201dfa4d376cfb70ccd5f0c3f48d1d`; artifact ZIP SHA-256 `89ae1ecf60c70ae72b475b7cb14e74b4d494d808da1680dc70cd3a9125dcb053`. Detailed actual evidence and job links in phases.md. The final desktop independently passed 256 native metadata observations, 512 exact native secret reads, real panel transfers, actual reserved-UID reap, and reboot credential/cookie persistence. No original intermittent abort or residual-process failure recurred after the corrections; exact earlier causes remain unclassified. No owner-approved release yet.

**Next action:** Implement the first corrective increment, run fast checks, push to main, and monitor exact-SHA Actions. Investigate workstation-only symptoms on supported disposable fixtures when available.
