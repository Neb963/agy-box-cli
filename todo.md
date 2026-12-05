# Current work

**Last completed phase:** P16 — Candidate qualification (historical).

**Active phase:** P17 — Operator acceptance and release. Preserve the current box and all data. Release 4 passed automated qualification but actual acceptance exposed desktop usability and an unclassified repeated creation failure.

- [x] Original resolver, installer/menu, Plasma wrapper and native libsecret corrections; exact release-4 qualification passed.
- [x] Fixed native Weston panel and profiles, named palette, removed default keyboard/terminal, explicit two-way text clipboard with selected-box isolation. Real KWin panel transfers and both security directions passed.
- [x] Single-connection metadata and stop-only actual exit/reap corrections passed real enforcing desktop, native credential stress and reboot.
- [ ] Full exact release-5 RPM/installer qualification (all F/L/U/V), including historical P16 live upgrade and release-4 installer upgrade; publish acceptance-only artifact after gate passes.
- [ ] Remaining SPEC §11 actual workstation/provider/account acceptance and owner license/release decision.

**Historical upgrade baseline (not for further distribution):** release 4, `588d13413d43c22e6283cf1509636dbd733a0494`, [full 47522370844](https://github.com/Neb963/agy-box-cli/actions/runs/47522370844), RPM SHA-256 `e57afee1c2ddfd786d3c7c075702ae3874428f82a3e6becd825b76e0c9548f0e`, artifact 15934272704.

**Prior failed checkpoints:** full 47537866903 (9 mandatory jobs passed, actual clipboard passed; native stop found residual reserved-UID process, lifecycle/publication canceled); focused 47539409140 (all ordinary F/L/U passed; desktop failed metadata before reaching stop; provider units active). Original intermittent provider SIGABRT and exact residual process remain unclassified. Detailed evidence in phases.md.

**Successful single-connection and stop checkpoint:** `feb7fdcfc2a806a9c1698579b84288432d869426`, [ordinary CI 47543588180](https://github.com/Neb963/agy-box-cli/actions/runs/47543588180) all four F/L/U passed; [focused 47543588220](https://github.com/Neb963/agy-box-cli/actions/runs/47543588220) F/U/V-desktop passed with intentional L/publication skips; 111 installed unit tests and 256 actual U metadata observations. Exact focused RPM SHA-256 `07526021ab93482758312178024e1329444114f8076ca999bb87e9cac678990f`. [V desktop 145747767249](https://github.com/Neb963/agy-box-cli/actions/runs/47543588220/job/145747767249) passed 256 strict native alias/Locked observations plus 512 exact native libsecret reads, unchanged provider, real provider-death refusal and recovery, both real panel directions with multiline UTF-8/second box unchanged and workload helper refusal, no default terminal or on-screen keyboard, both native browser sandboxes and assigned synthetic HTTPS exits, actual reserved-UID zombie refused by strict ownership and stop waited for real reap, real KWin child restart, clean stop/reopen and actual kernel reboot with native GCR/keyring/cookie decryption. No spontaneous provider abort or browser residual process recurred; the exact earlier failures remain unclassified, not inferred fixed from a single pass. Restore full exact qualification; focused RPM not offered.

**Next action:** inspect full exact F/L/U/V qualification and same-bytes publication; resolve any failure before offering the acceptance-only artifact. Earlier operator creation error remains unclassified; do not ask operator to recreate the current box. Actual workstation and account acceptance plus owner release/license remain mandatory.
