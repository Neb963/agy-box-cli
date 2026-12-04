# Current work

**Active phase:** P06 — Desktop Mullvad coexistence.

- [ ] Native WireGuard source port/mark, direct path first, actual marked route/source selection, scoped host exception only if needed.
- [ ] Discover documented split-tunnel marks and safe hook priority from installed policy; deny unknown, nested or unavailable routing; remove only owned table and exact connection state.
- [ ] Real representative host firewall transitions, direct/independent transport captures, ordinary host/box denial, retry, cleanup and concurrent PTY regression.
- [ ] Actual official Mullvad daemon in available credential-free states on enforcing Fedora; F/L/U and combined V.

Initial implementation added transport module and integrated gateway/activation. Added fast parser/route/policy tests and actual P06 kernel/PTY suite with synthetic desktop transitions, independent source/alternate-interface captures, ordinary host marked/unmarked denial, dynamic vendor values, conntrack cleanup, unknown policy and route loss. Fedora guest installs pinned signed official Mullvad 2026.6 RPM and tests disconnected/lockdown/disconnected credential-free states. Harden transition guard for native mark change. [CI 46](https://github.com/Neb963/agy-box-cli/actions/runs/47263588355) all F/L/U passed baseline. [CI 47](https://github.com/Neb963/agy-box-cli/actions/runs/47263979139) F/U/identity L green, P03–P05 regressions and P06 direct PTY worked; independent positive-control capture failed before lockdown. Add explicit tcpdump readiness and positive send/error/packet diagnostics; retain strong capture assertion. Add named coexistence guest suite, stop real vendor daemon before modeled tests, one-shot explicit guest trigger (connector lacks direct dispatch). Next: inspect exact candidate L and V, fix failures, restore manual guest dispatch. No changes to host default routes, DNS, vendor table, desktop protections or real credentials.
