# Current work

**Last completed phase:** P16 — Candidate qualification (historical).

**Active phase:** P17 — Operator acceptance and release. Release 4 passed automated qualification; workstation acceptance exposed desktop usability problems and an unclassified repeated creation error before operator recreation. Preserve the current box and all data.

- [x] Correct original resolver, installer/menu, Plasma wrapper and native libsecret defects; exact release-4 qualification passed.
- [x] Implement fixed native Weston configuration, remove the unmanaged terminal and on-screen keyboard, correct named profiles/palette and add explicit selected-display text import/export; native host ext-data-control client builds and installs.
- [x] Correct native KWin/Weston clipboard transfer; real panel clicks, exact two-way text, separate box selection, denied workload invocation and desktop lifecycle passed. Native credential stress/recovery passed three focused runs; original intermittent daemon abort remains a monitored residual risk.
- [x] Remove temporary focused instrumentation; retain mandatory native metadata/secret stress regressions and restore full checkpoint.
- [ ] Full exact release-5 RPM/installer qualification (all F/L/U/V), including release-4 update and original P16 live upgrade. Publish only after gate succeeds.
- [ ] Complete remaining SPEC §11 actual workstation/provider/account acceptance; record sanitized results.
- [ ] Owner license and release decision.

**Historical upgrade baseline (not for further distribution):** release 4, `588d13413d43c22e6283cf1509636dbd733a0494`, [full 47522370844](https://github.com/Neb963/agy-box-cli/actions/runs/47522370844), RPM SHA-256 `e57afee1c2ddfd786d3c7c075702ae3874428f82a3e6becd825b76e0c9548f0e`, artifact 15934272704. Earlier exact checkpoints and evidence are retained in phases.md.

**Successful anchored-parent desktop checkpoint:** source `3fd460c52bf0e5bb0aaabb22b039800e74a94ac6`, [ordinary CI 47536551785](https://github.com/Neb963/agy-box-cli/actions/runs/47536551785) all four F/L/U passed; [focused 47536551770](https://github.com/Neb963/agy-box-cli/actions/runs/47536551770) F/U/V-desktop passed (intentionally skipped L and publication), 107 installed unit tests, exact focused RPM SHA-256 `adab039a12b828c0c4a0a62d128485864b60465b12b49c205e663064f6e80545`. [V desktop 145725810442](https://github.com/Neb963/agy-box-cli/actions/runs/47536551770/job/145725810442) observed native KWin `/proc/PID/exe` `PROTECTED` for the ordinary operator, then actual panel `from-system OK` and `to-system OK`, exact multiline UTF-8 both ways, unchanged second box and denied workload helper invocation. Also passed actual text input and GCR without default on-screen keyboard or unmanaged terminal, native KWin child restart detection, sandbox/HTTPS, stop/reopen and real kernel reboot with private keyring unlock and cookie decryption. Both 256 native metadata and 512 exact secret reads passed with unchanged provider; third consecutive focused guest without spontaneous abort. Prior intermittent native provider SIGABRT remains unclassified, not claimed fixed by clipboard changes. Remove temporary synthetic provider journal drop-ins and restore full uninstrumented qualification while keeping both stress loops as mandatory desktop regressions. Full gate, not this focused result, governs candidate availability.

**Next action:** qualify the exact new uninstrumented candidate through all F/L/U and seven V jobs, including native desktop and both historical upgrades, inspect the final same-bytes publication gate and record evidence. Keep phase active until actual workstation acceptance and owner authorization. Earlier repeated creation error remains unclassified; do not ask operator to recreate the current box.
