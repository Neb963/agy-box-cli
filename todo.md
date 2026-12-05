# Current work

**Last completed phase:** P16 — Candidate qualification (historical).

**Active phase:** P17 — Operator acceptance and release. Release 4 passed automated qualification; workstation acceptance exposed desktop usability problems and an unclassified repeated creation error before operator recreation. Preserve the current box and all data.

- [x] Correct original resolver, installer/menu, Plasma wrapper and native libsecret defects; exact release-4 qualification passed.
- [x] Implement fixed native Weston configuration, remove the unmanaged terminal and on-screen keyboard, correct named profiles/palette and add explicit selected-display text import/export; native host ext-data-control client builds and installs.
- [ ] Resolve native keyring abort and verify actual two-way KWin/Weston panel clicks, separate box selection, security and lifecycle.
- [ ] Remove temporary focused instrumentation; full exact release-5 RPM/installer qualification (all F/L/U/V), including release-4 update and original P16 live upgrade. Publish only after gate succeeds.
- [ ] Complete remaining SPEC §11 actual workstation/provider/account acceptance; record sanitized results.
- [ ] Owner license and release decision.

**Historical upgrade baseline (not for further distribution):** release 4, `588d13413d43c22e6283cf1509636dbd733a0494`, [full 47522370844](https://github.com/Neb963/agy-box-cli/actions/runs/47522370844), RPM SHA-256 `e57afee1c2ddfd786d3c7c075702ae3874428f82a3e6becd825b76e0c9548f0e`, artifact 15934272704. Earlier exact checkpoints and evidence are retained in phases.md.

**Current focused diagnostic:** `adec09752958043b9f894c832bdf0915361bdb77`, [ordinary CI 47534310285](https://github.com/Neb963/agy-box-cli/actions/runs/47534310285) all four F/L/U passed; [focused 47534310288](https://github.com/Neb963/agy-box-cli/actions/runs/47534310288) F and installed U passed (105 installed tests), RPM SHA-256 `940356de5b36a5cd1bac54d78a185e3a0ecdc6871b8106e9d6c3bcc23bfeee29`; [native desktop guest 145719035399](https://github.com/Neb963/agy-box-cli/actions/runs/47534310288/job/145719035399) failed in the test harness: the diagnostic drop-in loop reassigned the shared fixture `directory`, causing a missing `https-observed` file and failed drop-in cleanup. Before this, both real keyrings initialized successfully; 256 native metadata reads and 512 exact libsecret reads passed with unchanged provider, real provider-death refusal and stop/reopen recovery passed, and native wrapped KWin/Konsole and within-display clipboard passed. This does not establish a fix for the intermittent abort. The drop-in variable is now distinct from the fixture directory in both setup and cleanup. Focused rerun triggered; no acceptance artifact authorized.

**Corrected focused checkpoint:** exact source `40016c9f285863e59982861b3cda9fea99531c59`, [ordinary CI 47535341953](https://github.com/Neb963/agy-box-cli/actions/runs/47535341953) F/L-ID/U passed, L-NET pending at inspection; [focused 47535342026](https://github.com/Neb963/agy-box-cli/actions/runs/47535342026) F and U passed, 105 installed unit tests and actual native secure storage, exact focused RPM SHA-256 `a7b2cf866466f0d8fbcbed45510f1c60240e51cc35344d6032e8647d3c331118`. [Desktop V 145722031332](https://github.com/Neb963/agy-box-cli/actions/runs/47535342026/job/145722031332) in progress. This is diagnostic only; not a qualified candidate.

**Next action:** inspect the corrected focused desktop run, particularly fixed native keyring signature categories, graphical unlock and actual panel transfer results. Resolve demonstrated failure(s), remove temporary diagnostic instrumentation, restore full exact-SHA checkpoint and inspect all required jobs and publication. Do not retry away a deterministic failure or weaken credential/Wayland/SELinux checks. The earlier creation error remains unclassified; do not ask operator to recreate the current box.
