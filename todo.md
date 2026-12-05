# Current work

**Last completed phase:** P16 — Candidate qualification (historical).

**Active phase:** P17 — Operator acceptance and release. Release-4 qualified automation passed, but workstation acceptance exposed desktop usability gaps and the operator reported a repeated creation error before recreating the box. Exact old creation failure remains unclassified; do not infer acceptance from recreation.

- [x] Correct original resolver, installer/menu, Plasma wrapper and native libsecret defects; previous exact automated qualification passed (release 4).
- [x] Audit the default Weston shell, actual parent/child clipboard path, Konsole title and ANSI palette; record explicit desktop requirements.
- [x] Implement fixed native Weston configuration, no default unmanaged terminal or virtual keyboard, explicit selected-display text import/export, readable named profiles and safe upgrade/reopen.
- [ ] Requalify exact release-5 RPM/installer (all F/L/U/V), actual native cross-display panel clicks, separate box selection, security and lifecycle, exact release-4 update.
- [ ] Complete remaining SPEC §11 actual workstation/provider/account acceptance; record sanitized results.
- [ ] Owner license and release decision.

**Previous release-4 candidate (historical upgrade baseline, no further distribution):** `588d13413d43c22e6283cf1509636dbd733a0494`, [full 47522370844](https://github.com/Neb963/agy-box-cli/actions/runs/47522370844), RPM SHA-256 `e57afee1c2ddfd786d3c7c075702ae3874428f82a3e6becd825b76e0c9548f0e`, artifact 15934272704. Prior P16 live upgrade fixture remains.

**Desktop usability checkpoint:** source `9fed2b1c89955a360feca34a8851b0714abb5ddf`, [full 47527093134](https://github.com/Neb963/agy-box-cli/actions/runs/47527093134), [ordinary CI 47527093165](https://github.com/Neb963/agy-box-cli/actions/runs/47527093165); [F (103 tests)](https://github.com/Neb963/agy-box-cli/actions/runs/47527093134/job/145695951697) passed. Source audit before guest completion exposed a native storage detail: [wl-copy 2.2.1](https://github.com/bugaevc/wl-clipboard/blob/v2.2.1/src/util/files.c) hardcodes `/tmp/wl-copy-buffer-*` and ignores TMPDIR. Use a display-service-private `/tmp` tmpfs (native `TemporaryFileSystem`) so even interrupted native copies cannot write ordinary persistent temporary files. The private runtime holds only the coordination lock. Assert the real private tmpfs mount from procfs and requalify the new exact SHA; no older build may be offered.

**Next action:** Inspect exact new source/checkpoint, resolve failures and publish only a completely qualified release-5 acceptance bundle. Preserve the current box and actual user data. No user-specific identifiers, screenshots, native authorization URLs or secrets in GitHub. A fresh box reaching OAuth does not establish recovery of earlier incomplete provisioning. Actual acceptance and release authorization remain open.
