# Current work

**Active phase:** P03 — Gateway and transparent TCP.

- [ ] Declarative WireGuard import, protected canonical file, reject hooks and invalid/conflicting fields.
- [ ] Owned gateway namespace, host-born/moved WireGuard, endpoint-only routes and per-box veth allocation.
- [ ] Atomic default-deny nftables, original-destination/ingress checks and unique unprivileged redsocks workers.
- [ ] Fail-closed startup, worker/route/relay failure, reassignment and ownership-checked teardown.
- [ ] F/L/U: strict parsing/policy tests, actual two-exit WireGuard/redsocks/nftables traffic, independent observations and packet capture; installed Fedora dependencies/config.

WireGuard parser/import and native dependency declarations implemented; F/U pending. Native redsocks and WireGuard dependencies installed in Fedora successfully ([run 17](https://github.com/Neb963/agy-box-cli/actions/runs/47249379732)). Implemented gateway runtime ownership records, native service identities, nftables policy and systemd redsocks workers; next add real two-exit integration, test policy syntax/traffic and failure paths. Production launch remains unavailable. P04 handles relay catalog, persisted numeric selection, DNS and exit verification. No ordinary box launch or broad host exemption in P03. Keep real keys out of CI; only ephemeral fixtures.
