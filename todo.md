# Current work

**Active phase:** P05 — Execution and runtime lifecycle.

- [ ] Initial-host nftables guard for primary/subordinate UIDs, persistent per-UID user-manager prevention and boot guard; real kernel and alternate-launch tests.
- [ ] Shared per-box private runtime, temporary paths, IPC and resolver mounts; clean environment and native user namespaces.
- [ ] Fixed authorized PTY shell under systemd slice; verified launch, concurrent sessions and detached children, activation exclusion.
- [ ] Durable stop/recovery and relay-change exclusion; stop all owned processes before namespace cleanup; actual lifecycle reporting.
- [ ] F/L/U, real systemd/PTY/identity/cgroup/denied-path/native-userns tests. Fedora guest confirmation P06.

P04 exact qualification is recorded in phases.md. First increment adds host UID/subuid guard, boot service and user-manager masks; shell remains unavailable. Next: verify F/L/U, implement execution and stop boundary, exercise real workload tests. No operator credentials or ordinary application launch until boundary verification.
