# Current work

**Active phase:** none. P02 — Persistent identities and workspace COMPLETE.

- [x] Canonical configuration, protected state and native dedicated UID/GID/subid allocation.
- [x] Approved shared workspace ACLs, private clean homes, recoverable init/create and fixed operator sudo authorization.
- [x] P02 `init`, `create`, `list`, `config`; fail-closed launch and explicit incomplete creation.
- [x] F/L/U all passed on `5ce0b1f72791a6936ec8986df3499b4a4b782a8e`: [CI run 16](https://github.com/Neb963/agy-box-cli/actions/runs/47247972906), 24 unit tests, real Linux and installed Fedora UID/ACL/sudo/recovery checks. See [phases.md](phases.md) for precise evidence and resolved failures.

**Next eligible phase:** P03 — Gateway and transparent TCP (PENDING). Begin on next operator instruction. Expand phase tasks before editing. Preserve locked non-login identities, root-only management state and global lock; no production launch before network/execution checks. P03 implements declarative WireGuard import, gateway namespace, veth allocation, redsocks workers, nftables fail-closed policies and teardown; provider relay selection and DNS follow in P04.
