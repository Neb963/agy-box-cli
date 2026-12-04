# Lessons learned

Record concrete mistakes, blockers, and unexpected events with their cause and reusable correction. Distill these lessons for future projects after completion. Do not duplicate the task queue or invent lessons before they occur.

- Invoke repository test drivers as modules from the checkout root (`python3 -m scripts.fast_checks`), not by a script path that makes the script directory `sys.path[0]`. CI run 5 caught the resulting missing application import.

- Fedora Cloud 43-1.6 may have `/` root:root mode 0775 (legacy run 46919224302 and new V failure 47245184230). Treat GID 0 as trusted system authority for `/` only when there is no extended access ACL (group bits can represent an ACL mask); no group/world-writable managed directories or other ancestors, no box GID 0. Do not chmod the host or weaken SELinux. Exercise actual installed operations in a booted guest, not only container tests.

- When direct dispatch is unavailable through the GitHub connector, an explicitly gated one-shot job on trusted main can request a real workflow_dispatch using the built-in short-lived token with Actions write permission, no checkout and fixed repository/ref/suite. Verify actual dispatched SHA, remove the job immediately, and keep test workflows read-only. Never use a personal token or an untrusted PR trigger.
- A superseded Fedora guest run (47245790192) reported cloud-init status exit 2 after a hostname-setting warning; a fresh actual guest succeeded. If this recurs, collect detailed cloud-init status and avoid unnecessary hostname mutation (preserve_hostname), rather than ignoring the status or weakening package/SELinux assertions.

- Hosted Ubuntu 24.04 runner shipped `/etc/sudoers.d/runner` with a mode rejected by full `visudo -c` (runs 14/15). Check host baseline before testing application policy; tighten only the known verified fixture file on a disposable runner. Production must not repair or ignore unrelated invalid sudoers policy.

- Linux shadow's `useradd --system` can omit aging fields despite an explicit expiry. Verify reserved UID/GID/group/home/shell and subordinate ranges first, set expiry with usermod if necessary, then verify the real shadow row before publishing service identity. Do not treat a locked password alone as account expiration. Run 19 also observed a 45s hosted-runner useradd fixture timeout; keep the outer timeout bounded and distinguish infrastructure from application errors.

- Use multiline nftables test transactions as in the actual policy generator. Run 20 passed real gateway traffic and restriction tests but the independent one-line relay-fault table failed parsing at its closing brace. Namespace inode IDs may be reused after deletion; assert verified absence before recreating rather than relying on inequality alone.

- Run 21: a WireGuard interface being set up after administrative down did not restore the tested transparent path. Link-up is not evidence that proxy routes, listener state and policy are usable. Verify the managed teardown/rebuild and actual traffic; leave explicit offline activation/recovery verification to P04.

- A box-local nftables OUTPUT drop can return EPERM to a UDP send (run 26), unlike downstream gateway drop. Both safe local rejection and silent drop are allowed; verify independent observations/captures, do not require that the send syscall succeeds. A negative assertion must still reject any external arrival.

- Run 28: Ubuntu native Unbound AppArmor profile denied reads under `/run/credentials/agy-box-cli-dns-*.service/`. Service-specific read-only bind over its standard configuration pathname can satisfy path-based MAC without weakening policy or modifying host configuration. The config has no keys or credentials. Verify the same approach on SELinux Fedora rather than inferring label-based access from Ubuntu success.

- Run 29: Unbound's interface discovery uses getifaddrs, which needs AF_NETLINK even with an explicit IPv4 listener. Permit that socket family in the namespace while retaining no network administration capability and default-deny nftables; do not broaden TCP/UDP egress.

- Run 30: renaming a synthetic DNS query in a workload requires updating the exact independent upstream log assertion too; JS string replace changes only the first occurrence. Assert exact per-exit observations, not merely successful client lookups.

- V run 4: cloud-init's unnecessary hostname update intermittently returns a recoverable warning (exit 2), preventing verification. Use `preserve_hostname: true` and no local-hostname metadata for disposable guests; keep cloud-init status a strict prerequisite and report detailed status.

- V run 5: Fedora 43 systemd under SELinux enforcing rejected bind-mounting its inaccessible socket over the host resolved varlink socket (226/NAMESPACE). Mask the containing runtime directory in the private mount namespace, not individual sockets; preserve the distro resolv.conf symlink target with the managed local-resolver bind. Prove the real native NSS and both host socket denials rather than infer success from mount syntax.

- V run 6: a private tmpfs of resolved's runtime directory mounted, but systemd could not create the missing stub-resolv.conf child under enforcing SELinux. Prepopulate a trusted root-owned directory with both supported local stub files and bind that entire directory read-only; no child mount creation or host IPC socket mounts required.

- V run 7: pre-populated read-only resolver directory bind passed the full installed Fedora 43 network/DNS suite with SELinux enforcing. Use the same mount contract for P05 workloads; actual NSS and host IPC negative assertions are mandatory. No host configuration changes or MAC exceptions were needed.

- Run 38: the network+execution fixture's synthetic operator useradd hit its 30s deadline before PTY tests. Existing identity suite uses 90s bounded account operations; align the fixture and native creation timeout, retaining durable intent and no silent retry. A slow hosted shadow operation does not establish an execution failure.

- Runs 39–40: fixture and native account creation can spend unnecessary time in home skeleton and login-accounting initialization. Use `--no-log-init` for newly reserved non-login identities; create fixture homes explicitly. Retain native subordinate allocation, bounded deadlines and durable recovery.
- Run 40: even privileged `ExecStartPre` can see the workload's private mounts and namespace rather than the initial host's runtime paths. Verify actual host guard/gateway/gate in the locked host launcher before submission; pre-start checks the durable launch intent in persistent state.
- Runs 41–42: compare PTY network greetings as exact-length bytes and make assertion failures observable before waiting on a success marker. Do not infer native mapping failure from mapped-root inability to inspect a parent namespace inode; independently observe actual process identity and cgroup from the initial host.
- Runs 43–44 and V 8: distinguish Ubuntu AppArmor's nested-network-namespace restriction using the same stock mapping/creation operation outside service confinement. If both are denied, record successful child creation NOT RUN on that platform, preserve denial assertions, and require actual child creation/negative host traffic verification in an enforcing Fedora guest. Never disable AppArmor or SELinux for qualification.

- P06 runs 47/48, V 9 and run 49: a short positive UDP control can return from send successfully but remain in libpcap's capture buffer at shutdown. Read tcpdump's explicit listening readiness, use `--immediate-mode -U`, and wait boundedly for packet bytes before asserting the actual source/destination tuple. Never accept send success alone or remove the positive control. Run 49 verified the corrected independent captures and actual modeled desktop policy transitions.

- V 10–11: systemd start success for the official Mullvad daemon is not proof its management RPC socket exists. Poll actual CLI status with bounded readiness-only nonfatal attempts; require successful disconnected status and keep all subsequent state changes strict. V 11 verified actual signed Mullvad 2026.6 credential-free lockdown, exact scoped transport and cleanup on enforcing Fedora; authenticated states remain operator acceptance.

- P07 runs 53–56: avoid shadowing the runtime `name()` helper in directory loops; exercise the real runtime constructor in installed-package tests. GNOME Keyring's `--unlock` is a daemon-startup password option, not a reliable unlock of an existing supervised provider. For credential-free headless CI, use the packaged PAM keyring module with an isolated disposable `pam_start_confdir` stack, normal synthetic password conversation, actual box UID and existing control socket; do not open a PAM session, modify account passwords, or install production PAM configuration. Run 56 verified native encrypted libsecret storage, locked restart, wrong-password refusal, exact persistence, independent providers and provider-death refusal. Real GCR GUI prompt and browser backend still require P09's actual Wayland/Fedora guest.

- P08 CI 58/59/61: GitHub's Ubuntu runner exposes root-owned `/usr/local/bin` mode 0777. The shared AGY trust check correctly refused launch; tighten only verified root-owned executable ancestors in disposable CI, never weaken production validation. Fedora 43 provides native pip via `python3-pip`; the Debian-named `python3-pip-wheel` is unavailable. Actual Fedora U venv and wheel installation passed after using the native dependency. Source copies should cross a bounded unprivileged byte pipe, not inherit the privileged writable staging descriptor.

- P09 V17: `zxdg_output_manager_v1` reports logical output position/size/name/description; it is not an output reconfiguration protocol. Distinguish exact read-only names from privileged families. Keep the actual registry/authorization and negative capture tests, not just string classification.

- P09 V18: Chromium 158 `base::SetProcessTitleFromCommandLine` and zygote children replace NUL-delimited `/proc/PID/cmdline` with a space-delimited title; parse known synthetic fixture flags in both formats and independently check executable, cgroup, UID, network and actual kernel sandbox flags. Native startup histogram confirmed libsecret in real Fedora; no debugging interface needed.

- P09 V19: hosted runner KVM access can disappear between QEMU processes. Actual initial boot and full installed desktop test passed, but poweroff/relaunch failed opening KVM. Preserve the same QEMU process and verified persistent overlay for a native guest reboot; assert a changed kernel boot ID, exact installed candidate and SELinux enforcing, not merely an SSH reconnect.
