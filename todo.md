# Current work

**Active phase:** P10 — GitHub provisioning.

- [x] Implement native GitHub CLI source and destination adapter, secure provider preflight, ephemeral staging and strict secure-storage/account verification, scoped Git setup and local-only deletion.
- [ ] Integrate fixed noninteractive box service, durable incomplete creation and explicit refresh/status/recovery.
- [ ] Add actual native provider/controlled external GitHub adapter and Git integration tests, including fallback, wrong account, interrupted creation, refresh and local-only removal.
- [ ] Execute exact-SHA F/L/U, fix failures and record evidence. P13 owns enforcing Fedora regression; actual authorized token and live GitHub remain O.

Next: integrate the fixed provisioning service and lifecycle; qualify before P10 closure.
