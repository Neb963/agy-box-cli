# Current work

**Active phase:** P06 — Desktop Mullvad coexistence.

- [ ] Native WireGuard source port/mark, direct path first, actual marked route/source selection, scoped host exception only if needed.
- [ ] Discover documented split-tunnel marks and safe hook priority from installed policy; deny unknown, nested or unavailable routing; remove only owned table and exact connection state.
- [ ] Real representative host firewall transitions, direct/independent transport captures, ordinary host/box denial, retry, cleanup and concurrent PTY regression.
- [ ] Actual official Mullvad daemon in available credential-free states on enforcing Fedora; F/L/U and combined V.

Initial implementation added transport module and integrated gateway/activation. Next: review/fix implementation, add fast and actual kernel coexistence tests; run F/L/U, then exact candidate Fedora V. No changes to host default routes, DNS, vendor table, desktop protections or real credentials.
