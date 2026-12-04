# Current work

**Active phase:** P05 — Execution and runtime lifecycle.

- [ ] Initial-host nftables guard for primary/subordinate UIDs, persistent per-UID user-manager prevention and boot guard; real kernel and alternate-launch tests.
- [ ] Shared per-box private runtime, temporary paths, IPC and resolver mounts; clean environment and native user namespaces.
- [ ] Fixed authorized PTY shell under systemd slice; verified launch, concurrent sessions and detached children, activation exclusion.
- [ ] Durable stop/recovery and relay-change exclusion; stop all owned processes before namespace cleanup; actual lifecycle reporting.
- [ ] F/L/U, real systemd/PTY/identity/cgroup/denied-path/native-userns tests. Fedora guest confirmation P06.

P04 exact qualification is recorded in phases.md. First increment adds host UID/subuid guard, boot service and user-manager masks. [Run 36](https://github.com/Neb963/agy-box-cli/actions/runs/47258745022) F/U/network L passed; identity canceled on next push (not passing evidence). [Run 37](https://github.com/Neb963/agy-box-cli/actions/runs/47259107071) all F/L/U passed, including actual host UID guard installation and user-manager masks during real identity provisioning. Added actual private runtime mount tree, systemd PTY launch, cgroup ownership, clean env, native user namespace-compatible properties, start/stop durable exclusion, freeze/reverification of existing workloads and serialized relay reassignment. Added real public sudo/PTY execution test in existing synthetic TLS/WireGuard fixture, actual primary/subuid IPv4/IPv6 denial/counters, host pathname IPC, alternate services/scheduler, native subordinate maps, concurrent tabs and private shared paths, detached work, stop, offline/retry and interruption assertions. Next: inspect exact candidate F/L/U and resolve actual kernel/systemd failures. P06 guest harness includes execution fixtures. No operator credentials or ordinary application launch until boundary verification.
