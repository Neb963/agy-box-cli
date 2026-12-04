# Current work

**Active phase:** P06 — Desktop Mullvad coexistence.

- [x] Native WireGuard source port/mark, direct path first, actual marked route/source selection, scoped host exception only if needed.
- [x] Discover documented split-tunnel marks and safe hook priority from installed policy; deny unknown, nested or unavailable routing; remove only owned table and exact connection state.
- [x] Real representative host firewall transitions, direct/independent transport captures, ordinary host/box denial, retry, cleanup and concurrent PTY regression.
- [ ] Qualify latest kernel-reserved socket candidate: all F/L/U and combined enforcing V including official Mullvad credential-free states; restore manual guest dispatch and close P06.

[CI 49](https://github.com/Neb963/agy-box-cli/actions/runs/47265207118) passed all four F/L/U jobs on `7a4428c49337463c3bd1f98651d83cd6d6dd2059`, including P06 actual kernel modeled firewall transitions and captures. Earlier CI 47/48 and [V 9](https://github.com/Neb963/agy-box-cli/actions/runs/47264798508) failed the positive-control packet capture, before coexistence assertions; immediate capture with readiness and bounded arrival fixed it on L. V 9 successfully installed verified signed official Mullvad 2026.6 and passed earlier execution/network regressions, but did not exercise the actual daemon. Latest code `0e0b0141204fd7f103bae3168cabfd41aff330fc` additionally reserves the actual kernel UDP socket on a peerless WG interface before creating the guard; configures the imported peer with the exact port/mark. [CI 50](https://github.com/Neb963/agy-box-cli/actions/runs/47266110956) and [V 10](https://github.com/Neb963/agy-box-cli/actions/runs/47266110951) in progress. Inspect their results, fix any failures, restore manual guest dispatch. No real credentials or changes to host default routes, DNS, vendor table or operator desktop protections.
