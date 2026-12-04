# Current work

**Active phase:** P10 — GitHub provisioning.

- [x] Implement native GitHub CLI source and destination adapter, secure provider preflight, ephemeral staging and strict secure-storage/account verification, scoped Git setup and local-only deletion.
- [x] Integrate fixed noninteractive box service, durable incomplete creation and explicit refresh/status/recovery. Root-only local-removal hook for P14 lifecycle.
- [ ] Add actual native provider/controlled external GitHub adapter and Git integration tests, including fallback, wrong account, interrupted creation, refresh and local-only removal.
- [ ] Execute exact-SHA F/L/U, fix failures and record evidence. P13 owns enforcing Fedora regression; actual authorized token and live GitHub remain O.

Next: add controlled remote adapter outcomes in actual private native credential service and real Git integration; inspect exact F/L/U. P09 regression identities explicitly use only the lower-level identity stage in fixtures, never a public production bypass.
