# Current work

**Last completed phase:** P16 — Candidate qualification (historical).

**Active phase:** P17 — Operator acceptance and release. Preserve the current box and all data. Release 4 passed automated qualification but actual acceptance exposed desktop usability and an unclassified repeated creation failure.

- [x] Original resolver, installer/menu, Plasma wrapper and native libsecret corrections; exact release-4 qualification passed.
- [x] Fixed native Weston panel and profiles, named palette, removed default keyboard/terminal, explicit two-way text clipboard with selected-box isolation. Real KWin panel transfers and both security directions passed.
- [ ] Verify single-connection native metadata correction and stop-only actual exit/reap correction in the enforcing guest; classify any remaining failure without lowering assertions.
- [ ] Full exact release-5 RPM/installer qualification (all F/L/U/V), including historical P16 live upgrade and release-4 installer upgrade; publish acceptance-only artifact after gate passes.
- [ ] Remaining SPEC §11 actual workstation/provider/account acceptance and owner license/release decision.

**Historical upgrade baseline (not for further distribution):** release 4, `588d13413d43c22e6283cf1509636dbd733a0494`, [full 47522370844](https://github.com/Neb963/agy-box-cli/actions/runs/47522370844), RPM SHA-256 `e57afee1c2ddfd786d3c7c075702ae3874428f82a3e6becd825b76e0c9548f0e`, artifact 15934272704.

**Prior failed checkpoints:** full 47537866903 (9 mandatory jobs passed, actual clipboard passed; native stop found residual reserved-UID process, lifecycle/publication canceled); focused 47539409140 (all ordinary F/L/U passed; desktop failed metadata before reaching stop; provider units active). Original intermittent provider SIGABRT and exact residual process remain unclassified. Detailed evidence in phases.md.

**Single-connection metadata checkpoint:** exact source `feb7fdcfc2a806a9c1698579b84288432d869426`, [ordinary CI 47543588180](https://github.com/Neb963/agy-box-cli/actions/runs/47543588180), [focused 47543588220](https://github.com/Neb963/agy-box-cli/actions/runs/47543588220). Focused F and [installed U 145747143066](https://github.com/Neb963/agy-box-cli/actions/runs/47543588220/job/145747143066) passed all 111 installed unit tests, actual native D-Bus binding, 256 exact metadata observations with unchanged provider, encrypted persistence and real secure-storage reads. Exact focused RPM SHA-256 `07526021ab93482758312178024e1329444114f8076ca999bb87e9cac678990f`. [Desktop V 145747767249](https://github.com/Neb963/agy-box-cli/actions/runs/47543588220/job/145747767249) pending at inspection. No qualification from this focused run.

**Next action:** inspect exact desktop V and ordinary F/L/U; verify the 256 native metadata and 512 exact native secret reads, real panel transfers, native stop/reap regression and reboot. Diagnose demonstrated failures by fixed categories. Restore full exact qualification once resolved; never offer focused RPM as candidate. Earlier operator creation failure remains unclassified; do not ask operator to recreate the current box.
