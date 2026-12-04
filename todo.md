# Current work

**Active phase:** P05 — Execution and runtime lifecycle.

- [ ] Initial-host nftables guard for primary/subordinate UIDs, persistent per-UID user-manager prevention and boot guard; real kernel and alternate-launch tests.
- [ ] Shared per-box private runtime, temporary paths, IPC and resolver mounts; clean environment and native user namespaces.
- [ ] Fixed authorized PTY shell under systemd slice; verified launch, concurrent sessions and detached children, activation exclusion.
- [ ] Durable stop/recovery and relay-change exclusion; stop all owned processes before namespace cleanup; actual lifecycle reporting.
- [ ] F/L/U, real systemd/PTY/identity/cgroup/denied-path/native-userns tests. Fedora guest confirmation P06.

P04 exact qualification is recorded in phases.md. First increment adds host UID/subuid guard, boot service and user-manager masks. Run 36 F/U/network L passed (identity L pending at inspection). Added actual private runtime mount tree, systemd PTY launch, cgroup ownership, clean env, native user namespace-compatible properties, start/stop durable exclusion, freeze/reverification of existing workloads and serialized relay reassignment. Next: verify F/L/U; add real PTY/host guard/IPC/native mapping/stop fixtures and fix actual native failures. No operator credentials or ordinary application launch until boundary verification.
