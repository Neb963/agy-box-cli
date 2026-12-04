# Current work

**Active phase:** P10 — GitHub provisioning.

- [x] Implement native GitHub CLI source and destination adapter, secure provider preflight, ephemeral staging and strict secure-storage/account verification, scoped Git setup and local-only deletion.
- [x] Integrate fixed noninteractive box service, durable incomplete creation and explicit refresh/status/recovery. Root-only local-removal hook for P14 lifecycle.
- [x] Add real native provider, installed gh secure-storage/credential-helper and controlled external adapter tests in U/L; real fixed systemd worker, incomplete creation/refresh, plaintext fallback, wrong account, locked provider, local removal and authenticated native Git TLS clone/pull/push via distinct synthetic exits.
- [ ] Execute exact-SHA F/L/U, fix failures and record evidence. P13 owns enforcing Fedora regression; actual authorized token and live GitHub remain O.

Next: inspect exact candidate F/L/U. CI 79 fast failed because the prior checkpoint expected auth refresh to be unavailable; corrected test to require root and no mutation. Production P10 is implemented, new real adapter/Git tests unverified. P09 regression identities explicitly use only the lower-level identity stage in fixtures, never a public production bypass.

CI 80 F and identity L passed; correct a fixture namespace collision between the existing P09 keyring value and P10 synthetic access-token function before final qualification.

CI 80 U reached native secure provisioning, then refused the gh-reserialized single-account config on refresh. Use native block YAML and strictly allow native empty-entry scalar forms. CI 81 superseded for this production fix.

CI 82 U accepted native YAML and got through a refresh's staged secure verification, then a later native SearchItems metadata call was refused. Add bounded read-only retry (no retry of writes, no acceptance of missing/mismatched items), fixed-label native transport diagnostics, and fail-closed regression.
