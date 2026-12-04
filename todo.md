# Current work

**Active phase:** P03 — Gateway and transparent TCP.

- [ ] Declarative WireGuard import, protected canonical file, reject hooks and invalid/conflicting fields.
- [ ] Owned gateway namespace, host-born/moved WireGuard, endpoint-only routes and per-box veth allocation.
- [ ] Atomic default-deny nftables, original-destination/ingress checks and unique unprivileged redsocks workers.
- [ ] Fail-closed startup, worker/route/relay failure, reassignment and ownership-checked teardown.
- [ ] F/L/U: strict parsing/policy tests, actual two-exit WireGuard/redsocks/nftables traffic, independent observations and packet capture; installed Fedora dependencies/config.

WireGuard parser/import and native dependency declarations implemented; F/U pending. Native redsocks and WireGuard dependencies installed in Fedora successfully ([run 17](https://github.com/Neb963/agy-box-cli/actions/runs/47249379732)). Implemented gateway runtime ownership records, native service identities, nftables policy and systemd redsocks workers; added strict parser/policy tests, Fedora native tool/config smoke, real host-born WG and two synthetic SOCKS exits plus packet capture, worker/route/relay/tunnel fault and reassignment/teardown checks. [Run 19](https://github.com/Neb963/agy-box-cli/actions/runs/47249847852) F 30 and U passed, L network failed on native proxy system-account verification; L identity fixture timed out at 45s in useradd. Corrected explicit expiry after system account creation (verify reservation first), bounded fixture timeout to 90s, exact systemctl missing-unit handling and fixture veth deletion order. Concurrent traffic test and application-level fault probe retain independent observation/capture checks. Next: inspect new F/L/U; resolve any remaining real networking failure. Production launch remains unavailable. P04 handles relay catalog, persisted numeric selection, DNS and exit verification. No ordinary box launch or broad host exemption in P03. Keep real keys out of CI; only ephemeral fixtures.
