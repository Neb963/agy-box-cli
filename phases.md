# Implementation phases

Work on one phase at a time in the order below. All preceding phases must be complete before the next phase begins. Read [AGENTS.md](AGENTS.md), [SPEC.md](SPEC.md) and [ci-guidelines.md](ci-guidelines.md). Maintain this file with major task progress, status, and actual test evidence; use [todo.md](todo.md) for the active queue.

**Status:** PENDING / ACTIVE / COMPLETE. **Verification:** F = fast deterministic CI; L = real Linux integration; U = Fedora userspace/package; V = booted Fedora Cloud guest with SELinux enforcing; O = operator-only residual. F applies to every code change. Required V checks must pass before the assigned phase closes. O checks are deferred to P17; they do not prevent coding progress. Fedora-only assertions assigned to a later checkpoint remain pending until exercised there.

## P01 — Foundation and package

**Status:** COMPLETE  
**Evidence:** Tested code `17055faeb3bf6b71c8a991f5776f655ef4a3b73d`. [F/U run 10](https://github.com/Neb963/agy-box-cli/actions/runs/47245808731) and [V package run](https://github.com/Neb963/agy-box-cli/actions/runs/47245924791) completed successfully; 17 deterministic tests passed on Ubuntu and installed Fedora userspace. V rebuilt and tested the same RPM through U and the real guest; verified official signed Fedora Cloud image and pinned digest, KVM, Fedora 43 x86_64 kernel 6.17.1-300.fc43, systemd 258, Python 3.14.0, SELinux enforcing before/after. Installed CLI isolation/refusal, protected state, unprivileged denial and mutation lock passed. RPM SHA-256 `f3533bbe86cfe7e84f2529857cb1f9e6dca4ca4f3d8dc6300e896e55b51dfb96`; [development artifact](https://github.com/Neb963/agy-box-cli/actions/runs/47245924791/artifacts/15794053331) (short retention, not a release). V timings in seconds: image download 4, verification 1, KVM boot 15, package install 10, tests <1; same run U image 3, build dependencies 11, RPM build 1, install 2, tests 1. Minimal suite is inexpensive; retain selective V until representative multi-group measurements justify a different split.

- [x] CLI entry, config validation, safe subprocess boundary, atomic writes and global mutation lock.
- [x] minimal native RPM.
- [x] first CI workflow and reusable Fedora guest harness.

**Required checks:** F/U; V bootstrap, install and platform evidence. SPEC §§2, 3, 9.3; HOST-01 baseline. All passed. Initial V [failure](https://github.com/Neb963/agy-box-cli/actions/runs/47245184230) exposed Fedora root:root 0775 system root; corrected narrowly with extended/unreadable ACL rejection and regression checks. Superseded [V run](https://github.com/Neb963/agy-box-cli/actions/runs/47245790192) failed on transient cloud-init hostname warning before package assertions; not passing evidence. Final successful run had no skipped required tests. One-shot dispatcher removed; [cleanup F/U run 11](https://github.com/Neb963/agy-box-cli/actions/runs/47245993452) passed on `6d232598dc6368405a47451eba01cf856083f3fb`; only dispatcher removal/tracking changed. No P01-specific operator test required; actual workstation HOST-01 remains P17.

## P02 — Persistent identities and workspace

**Status:** COMPLETE  
**Evidence:** Tested code `5ce0b1f72791a6936ec8986df3499b4a4b782a8e`; [CI run 16](https://github.com/Neb963/agy-box-cli/actions/runs/47247972906) F/L/U all completed successfully. 24 deterministic tests on Ubuntu and installed Fedora userspace. Actual Ubuntu host L and installed Fedora 43 RPM U created locked/expired non-login accounts, distinct dedicated UID/GID and native non-overlapping 65536-ID ranges, clean private 0700 homes, real shared setgid/ACL inheritance and two-box/operator edit/rename, cross-home/config denial, real visudo and passwordless fixed-action operator sudo, unauthorized/malformed calls rejected. Durable init recovery, partial group allocation and post-user/home pre-publication interruption resumed with stable identities. Existing-root permission approval, scoped repair without symlink traversal, preservation of masked unrelated ACL, new workspace, workdir validation and unexpected group membership tested. Launch refused in every path. [Run 12](https://github.com/Neb963/agy-box-cli/actions/runs/47247109760) exposed old P01 schema fixture; updated and [run 13](https://github.com/Neb963/agy-box-cli/actions/runs/47247357722) passed. [Runs 14](https://github.com/Neb963/agy-box-cli/actions/runs/47247609433) and [15](https://github.com/Neb963/agy-box-cli/actions/runs/47247861002) F/U passed but L failed on hosted runner's unrelated sudoers file mode 0644. Disposable-only harness tightened it to 0440 without changing contents, preserving full validation; final run all green.

- [x] Provision dedicated UID/GID and subordinate ranges, private home, shared workspace permissions, clean state, rollback/incomplete creation.
- [x] validate privileged entry arguments and install fixed authorization. Implement relevant `init`, `create`, `list`, config and ownership helpers.

**Required checks:** F/L/U all passed; real ACL/UID tests, actual sudoers validation on disposable runner. No launch outside boundary. EXEC-02, DEV-01, LIFE-02 portions. P02 accounts are deliberately expired, locked and non-login; creation reports incomplete (exit 3) until later phases finish provisioning. P03/P04 VPN/relay validation, P05/P06 actual execution and alternate launch denial, P13 rootless mapping/devtools, P14 retained ownership/lifecycle and P17 actual workstation acceptance remain assigned to those phases. V not required at P02; Fedora enforcing-host evidence for these paths remains pending at later checkpoints. No P02 operator action required.

## P03 — Gateway and transparent TCP

**Status:** COMPLETE  
**Evidence:** Tested code `c6fc7df1142b7a2cce503850087222e4cf3717c9`; [CI run 22](https://github.com/Neb963/agy-box-cli/actions/runs/47250600378) completed successfully, all four jobs passed (F, L network, L identity regression, U). 30 deterministic tests. Real Linux host-born WireGuard interface moved to isolated gateway, native nftables original-destination interception and per-worker UID restrictions, distinct redsocks workers and simultaneous 2 MiB TCP streams including half-close through two independent synthetic SOCKS exits. Host-owned/public LAN/private/transit/other-worker destinations, spoofed source and external UDP denied; worker death, route loss, relay block, explicit reassignment and shared tunnel down all fail closed, other healthy path survives individual faults. After link-up, actual configured proxy route count was 0; owned teardown/rebuild restored both independent paths, retaining proxy identities. Independent inner and outer packet captures confirm SOCKS-only tunnel traffic and encrypted-only host transport. Ownership-checked gateway/worker/veth/namespace teardown passed. Fedora 43 installed RPM dependencies, actual redsocks configuration parsing and identity/workspace/sudo regression passed; booted Fedora verification remains P04. [Run 19](https://github.com/Neb963/agy-box-cli/actions/runs/47249847852) exposed system-user expiry handling and fixture useradd timeout; corrected expiry via verified usermod and bounded fixture timeout. [Run 20](https://github.com/Neb963/agy-box-cli/actions/runs/47250163650) exposed synthetic relay-fault nft syntax; corrected. [Run 21](https://github.com/Neb963/agy-box-cli/actions/runs/47250347692) exposed missing proxy routes after administrative link-down; tested managed recovery in final run. None of the failed or cancelled checks is counted as passing evidence.

- [x] Import declarative WireGuard configuration.
- [x] implement gateway namespace, veth allocation, redsocks per-box workers, ingress interception, default-deny policies, peer restrictions and deterministic teardown. No account API or key registration.

**Required checks:** F/L/U all passed. NET-01/02 synthetic portions only; P04 persists validated provider endpoint selection, supplies DNS and transparent exit verification, handles explicit activation/recovery and conducts booted Fedora enforcing guest checks. P05/P06 attach and verify production execution and coexistence; no ordinary box launch or host VPN exemptions in P03. Actual registered Mullvad key, distinct observed provider exits and workstation application traffic remain operator acceptance (P17). No P03 blocker or operator action required.

## P04 — Relay selection, DNS and activation

**Status:** COMPLETE  
**Evidence:** Tested code `ddbf64f3be112d830590120162ec3a25a60768fe`; [CI run 34](https://github.com/Neb963/agy-box-cli/actions/runs/47256538990) all four jobs passed (F 35, U, L identity, L network). [V network run 7](https://github.com/Neb963/agy-box-cli/actions/runs/47256539022) passed exact-SHA installed RPM and full network/DNS suite on verified Fedora Cloud 43, KVM, kernel 6.17.1-300.fc43.x86_64, systemd 258, Python 3.14.0, SELinux enforcing before/after. Both real 2 MiB TCP paths and half-close, independent inner/outer captures, spoofed/host/LAN/other-worker/UDP denials, worker/route/relay/tunnel faults, preactivation deny and offline loopback, actual Unbound authenticated DoT and HTTPS exit checks, local NSS/TCP/UDP through both synthetic exits, absent host resolver sockets, collision/mismatch block, explicit retry, TLS-name rejection without cleartext fallback, shared firewall corruption/recovery and deterministic teardown passed. RPM SHA-256 `85da613afead89951a1ae96826e950a479a0dcc5331ad6b5b1397cd8915c7a0d`; [development artifact](https://github.com/Neb963/agy-box-cli/actions/runs/47256539022/artifacts/15805840104) (short retention, not a release). V timings: image 3s, verification 1s, KVM boot 15s, package install 11s, tests 55s. Earlier V [run 4](https://github.com/Neb963/agy-box-cli/actions/runs/47255402527) stopped at cloud-init hostname warning; [run 5](https://github.com/Neb963/agy-box-cli/actions/runs/47255667577) failed on individual resolved socket masking; [run 6](https://github.com/Neb963/agy-box-cli/actions/runs/47256057970) failed creating a stub within private tmpfs. Pre-populated root-owned read-only resolver directory bind resolved the native mount failures without changing host DNS or disabling MAC. Failed runs are not passing evidence. Temporary explicit guest push trigger removed; [Cleanup CI run 35](https://github.com/Neb963/agy-box-cli/actions/runs/47256971482) on `a56311ede9045f5b03e9a2ab5faeb4d534917b4a` passed all F/L/U jobs; only dispatcher removal and tracking changed.

- [x] Relay selection/catalog and numeric endpoint persistence.
- [x] Per-box Unbound/DoT, NSS/mount configuration, trusted transparent-path checks, duplicate observation handling, offline activation, exit reassignment and status.

**Required checks:** F/L/U and V DNS/network suite under enforcing SELinux passed. NET-01/02/03 portions; UI-01 offline prerequisite. Actual registered Mullvad key, real distinct observed exits and DoT provider reachability through selected exits remain DEFERRED — operator-only (P17); tested synthetic provider endpoints with real Linux primitives. Ordinary shell and container DNS consumers are later phases. No P04 blocker or operator action required for phase closure.

## P05 — Execution and runtime lifecycle

**Status:** COMPLETE  
**Evidence:** Tested code `73ca8eb33be03ac93c6ef1a963a99bca6dab969f`: [CI run 44](https://github.com/Neb963/agy-box-cli/actions/runs/47261631782) passed all four F/L/U jobs (38 fast tests); [Fedora guest run 8](https://github.com/Neb963/agy-box-cli/actions/runs/47261631768) passed the exact installed RPM network/DNS/execution suite on booted Fedora 43, kernel 6.17.1-300.fc43.x86_64, systemd 258, Python 3.14.0, KVM, SELinux enforcing throughout. RPM SHA-256 `ffbbc7ef0818135b1a2e3498ce3a4eb0da0a39c2319706dec12d47cf9b2575d8`. Actual authorized concurrent PTYs, UID/GID/cgroup/network/mount identity, clean environment, private shared runtime and host IPC/scheduler/user-service denials, primary/subordinate UID IPv4/IPv6 host egress denial, detached process survival, complete stop without disturbing the other box, offline/retry, confirmed live reassignment and interrupted-operation exclusion all passed. Native UID/GID maps and parent namespace confinement independently verified. Nested network namespace creation was explicitly NOT RUN successfully on Ubuntu: independent stock control and confined operation both denied by the runner's AppArmor restriction. Actual child creation and namespace/cgroup observation plus initial-host listener denial passed on enforcing Fedora. No MAC restrictions weakened. Temporary guest push trigger removed; [cleanup CI run 45](https://github.com/Neb963/agy-box-cli/actions/runs/47262304315) passed all four F/L/U jobs on `bfca767346904d209833492d4789ddd3ff30d637`.

- [x] Authorized shell entry, clean environment, namespaces/mounts, private runtime and IPC, cgroup placement, user service/login prevention, host UID/subuid egress guard.
- [x] `open` shell backend, `stop`, detached work, activation/recovery exclusion.

**Required checks:** F/L/U passed; early V resolves native nested-namespace platform limitation and confirms actual execution. Combined execution/coexistence V remains mandatory in P06. EXEC-01/02, LIFE-01. Reboot lifecycle verification remains assigned to later phases.

## P06 — Desktop Mullvad coexistence

**Status:** COMPLETE  
**Evidence:** Tested code `84b55ce23bbb2adea57ccd9aee98570e8b0c451a`: [CI run 51](https://github.com/Neb963/agy-box-cli/actions/runs/47266727780) passed all four F/L/U jobs (41 fast tests). [Fedora guest run 11](https://github.com/Neb963/agy-box-cli/actions/runs/47266727617) passed the exact installed RPM combined coexistence/network/DNS/execution suite on booted Fedora 43, kernel 6.17.1-300.fc43.x86_64, KVM, SELinux enforcing throughout; RPM SHA-256 `8c51bc073dfe016668e98159862c456e5ea4f868fcff39d2e4029f15ab27cb1e`. Official Mullvad 2026.6-1 x86_64 RPM verified against pinned digest and detached signature; actual logged-out disconnected/lockdown/disconnected daemon transitions passed, with two real synthetic-peer WireGuard/redsocks exits and independent physical transport, no ordinary host UDP exemption, and unchanged vendor rules through stop. Kernel-reserved peerless native socket port and FwMark; direct path first; discovered live routing/ct marks and priority; exact UDP peer/port/source/interface exception; real route, policy-mark change, unknown policy and physical-route loss, offline/retry, scoped conntrack and rule cleanup; independent physical/alternate-interface captures; full concurrent PTY and nested-child namespace regression passed. Ubuntu independently confirmed the platform AppArmor restriction on nested creation; successful actual nested creation passed on enforcing Fedora. Prior [CI 49](https://github.com/Neb963/agy-box-cli/actions/runs/47265207118) and [CI 50](https://github.com/Neb963/agy-box-cli/actions/runs/47266110956) passed representative kernel coexistence; V 10 passed modeled/execution checks but failed initial management RPC readiness before actual daemon testing, fixed in V 11. Temporary guest push trigger removed; [cleanup CI run 52](https://github.com/Neb963/agy-box-cli/actions/runs/47267371270) passed all four F/L/U jobs on `af1938026a5d2b4efcd0b6713fd6044dd5057416`.

- [x] Integrate encrypted host transport, probe actual route/marks, safe manager-owned exception when needed, correct source selection and cleanup.
- [x] Retain desktop protections; actual daemon credential-free states and combined suite verified.

**Required checks:** F/L/U/V passed. NET-04, EXEC-01/02 portions. **DEFERRED — operator-only:** actual registered Mullvad keys, subscribed provider exits, authenticated desktop connected/reconnect/relay change/lockdown and firewall reload on the operator's installed KDE environment. Automated counterpart: independent synthetic real kernel peers, representative route/firewall transitions and actual official daemon credential-free lockdown. At final operator acceptance verify both distinct real exits, independent outer encrypted transport, normal administrator traffic remains protected, and manager cleanup leaves actual desktop rules intact. Do not equate modeled or logged-out results with authenticated workstation certification.

## P07 — Private credential environment

**Status:** COMPLETE  
**Evidence:** Tested code `c1bc3f9e70297b5837965fe952815063480f1e98`: [CI run 56](https://github.com/Neb963/agy-box-cli/actions/runs/47323631121) all F/L/U passed (45 fast tests). L verified two native private D-Bus/GNOME Keyring pairs in real box UID, network/mount and cgroup boundaries, shared tabs, restricted native GCR activation names and Wayland environment hook, cross-box/host IPC denial, distinct encrypted synthetic libsecret values, stop/restart with a locked collection, wrong-password refusal, successful native unlock and exact persistence, actual provider death and storage/launcher refusal, doctor reporting and owned stop/recovery without disturbing the other box. U verified the actual installed Fedora RPM, private runtime constructor, packaged native provider and encrypted collection persistence through restart (userspace only). Headless unlock uses the packaged PAM keyring module in a disposable isolated test stack only; no PAM login/session or account password changes. No manager-held unlock password, empty-password default, Google state changes or custom store. [Documentation regression CI run 57](https://github.com/Neb963/agy-box-cli/actions/runs/47324289491) passed all four jobs on `45a2888a4b17a4f0858f8a4bbaff0beea6076489`.

- [x] Private D-Bus, Secret Service provider, persistent collection, unlock/prompt integration hooks, secure storage failure behavior and runtime lifecycle. No Google state management.

**Required checks:** F/L/U passed; Fedora guest and actual graphical GCR prompt/Wayland/Chromium verification remain mandatory in P09. Reboot lifecycle qualification remains P14. AUTH-01 portion. **DEFERRED — operator-only:** actual Google OAuth and AGY session persistence require real account authorization; automated counterpart is native encrypted synthetic storage, isolation and restart, with actual browser/backend/prompt verification assigned to P09. Verify real login and persistent session during operator acceptance.

## P08 — Shared AGY and development baseline

**Status:** COMPLETE  
**Evidence:** Tested code `e355924bbc5538d36f6e9b8ff53682017ddd6e1b`: [CI run 61](https://github.com/Neb963/agy-box-cli/actions/runs/47328002221) completed successfully; all four jobs passed (F 46, L identity, L network/DNS/PTY, U installed Fedora 43 RPM including 46 fast tests). Actual unprivileged source copy through bounded byte pipe, approved digest mismatch rejection, unauthorized management denial, root-owned mode-0755 shared executable and protected mode-0600 previous binary, unchanged administrator installation and host environment, clean box AGY state, real npm global/project package installation and execution, wheel installation in private Python venv, refusal outside venv, shared workspace edit from second box and private package isolation verified. Native global lock and unmanaged UID exclusion, actual active runtime refusal, interrupted-start refusal, process termination before and after atomic rename, durable launch/config exclusion, mutable local source independence, exact staged recovery, explicit compatible rollback and protected synthetic data restoration passed. Real authorized PTYs, private credential and network/coexistence regression passed; successful nested namespace creation and actual official Mullvad daemon states not rerun on Ubuntu (previous V evidence, later enforcing checkpoint). Installed Fedora userspace RPM [development artifact](https://github.com/Neb963/agy-box-cli/actions/runs/47328002221/artifacts/15837498351) (short retention, not release). [CI 58](https://github.com/Neb963/agy-box-cli/actions/runs/47327312326) F/U/identity L passed but network L correctly rejected hosted runner root-owned /usr/local/bin mode 0777. [CI 59](https://github.com/Neb963/agy-box-cli/actions/runs/47327820143) exposed that fixture ancestry and unavailable Fedora package python3-pip-wheel; use trusted disposable runner directory mode and native Fedora python3-pip, retaining all production checks. Superseded [CI 60](https://github.com/Neb963/agy-box-cli/actions/runs/47327932464) canceled; no canceled or failed check counted as passing. Tracking-only commits do not invalidate tested code.

- [x] Adopt administrator-local AGY into trusted shared path, box-only update opt-out, user-local package configuration, safe manual central upgrade/rollback procedure.
- [x] Verify installed shared executable and clean state.

**Required checks:** F/L/U all passed. UPD-01 and DEV-01 portions. Enforcing Fedora guest confirmation, canonical SELinux label and installed baseline runtime regression remain mandatory at P09. **DEFERRED — operator-only:** actual administrator AGY version/provenance, real account authorization, native sandbox/auto mode, existing AGY data compatibility and normal conversation continuation/transfer on the operator workstation (P17). Automated counterpart: synthetic versioned executable and data, actual production transaction, launch and native package paths; no proprietary AGY binary redistribution or account-dependent test claimed. P12 must integrate durable transfer exclusion with the shared update transaction. No P08 blocker.

## P09 — Browser and native desktop

**Status:** ACTIVE  

Implementation and initial real desktop integration fixture committed; qualification pending.
**Evidence:** P08 closure confirmed. Operator-owned launcher/profile/icon generation and per-box nested Weston display lifecycle implemented. KWin 6.7.6 source review found its security-context filtering does not cover all desktop-control and data-control globals; use the approved native nested compositor rather than raw parent socket. Box-only Chromium launcher, private native GCR readiness and explicit backend confirmation implemented. CI 64 passed all F/L/U at 2c58e45. CI 65 also passed F/L/U at 850dfb1. Initial desktop guest [47332264483](https://github.com/Neb963/agy-box-cli/actions/runs/47332264483) failed in package-name assertion before desktop tests: the installed RPM is kwin, not kwin-wayland. Corrected harness. Fedora U confirms Chromium 158; obsolete log proof replaced with exact provider-success histogram. The initial anonymous pipe approach was rejected after upstream source review showed Chromium marks that session automation-controlled; use a native single-metric startup trace, no debug endpoint or page/credential access. Added actual page assertion that navigator.webdriver is false. Added native QAction and clipboard assertions. CI 68 passed all F/L/U at 29ac138. V14 [47333093837](https://github.com/Neb963/agy-box-cli/actions/runs/47333093837) passed initial network, execution and native keyring checks, then failed on systemctl stop exit 5 during keyring restart (transient unit collection race). Added verified owned-unit retry, browser exit observation and same-overlay reboot continuation. Latest candidate `41be3cf7564c87c4efbac8ea7cb4592ed788a829`: [CI 69](https://github.com/Neb963/agy-box-cli/actions/runs/47334434414) and [V16](https://github.com/Neb963/agy-box-cli/actions/runs/47334451104) dispatched; V16 pending behind [V15](https://github.com/Neb963/agy-box-cli/actions/runs/47333536732). Connector live logs unavailable for in-progress job. No desktop or reboot pass claimed. CI 69 passed all F/L/U on 41be3cf. V15 failed at the same transient-unit stop exit 5 (later execution recovery). Weston 14.0.2 upstream source review showed its desktop shell, input-method, input-panel and capture globals are advertised locally: shell and input-method binding are native client-restricted, capture authorization defaults to deny, input-panel is a local surface role. The exact local exceptions apply only to the manager-owned nested Weston; added independent actual box-UID privileged bind and native screenshot denial tests. No host-control protocol allowed. V16 completed with failure: all combined pre-desktop assertions passed (including previously failing stop), and installed KWin 6.7.6/Waypipe 0.10.5 exposed the listed sensitive direct globals despite security-context; nested Weston rejected at overly broad registry check before Konsole. e164dd2 implements exact nested-native handling and independent negative probes. CI 71 passed all F/L/U at 04dcfdf. V17 [47337006355](https://github.com/Neb963/agy-box-cli/actions/runs/47337006355) passed combined pre-desktop regression and native KWin/Waypipe probe, then rejected read-only zxdg_output_manager_v1 because of the broad output_manager match. Corrected exact read-only output classification without allowing privileged output control. Latest candidate `07857f48386dd4be5a4324b897c12ab1448bca9c`: [CI 72](https://github.com/Neb963/agy-box-cli/actions/runs/47338669593) passed F (52), both L and installed Fedora U. [V18](https://github.com/Neb963/agy-box-cli/actions/runs/47338685279) is running the exact candidate. V18 completed with failure only after passing real XDG Konsole launch, Clone Tab and operator New Tab, native nested bind/capture refusal and clipboard, actual GCR unlock, confirmed native libsecret backend and real loopback preview. Renderer observation timed out because the fixture expected NUL-delimited Chromium argv; Chromium 158 SetProcessTitleFromCommandLine writes a single space-delimited title in both main and zygote child. Corrected test parsing of both native procfs forms and strengthened executable/UID checks without relaxing Seccomp/NoNewPrivs. Wait for native encrypted-cookie commit before teardown. CI 73 passed F/L/U at ff81c7c. V19 [47340047184](https://github.com/Neb963/agy-box-cli/actions/runs/47340047184) passed every combined pre-reboot actual enforcing test: native XDG/Konsole and Clone Tab/New Tab, nested permissions and clipboard, two actual Chromium processes with secure provider, real renderer sandbox, normal non-automated page, assigned authenticated HTTPS exits, concurrent same-port loopback and no host forwarding, encrypted native cookies, fresh KWin and decryption after stop/reopen. Guest reboot failed only in harness: after poweroff the runner denied opening KVM for the second QEMU process. Reboot inside the original QEMU/overlay, verify new boot ID, exact installed RPM, enforcing SELinux and native cookie decryption. V19 is failed; mandatory reboot qualification still pending. [CI 74](https://github.com/Neb963/agy-box-cli/actions/runs/47342646323) passed all F/L/U at 4e4deac (53 F tests). [V20](https://github.com/Neb963/agy-box-cli/actions/runs/47342678196) passed full pre-reboot native integration and proved changed boot ID in the original QEMU, same RPM and enforcing SELinux; Chromium exited before native provider confirmation after reboot. Keep the refusal and investigate actual startup errors using bounded synthetic diagnostics, without reading profile contents or exposing raw browser output in CI. [CI 75](https://github.com/Neb963/agy-box-cli/actions/runs/47344681480) passed F/L/U at b2867f6. [V21](https://github.com/Neb963/agy-box-cli/actions/runs/47344704649) independently found changed Cloud Base hostname across reboot and native Chromium other-host singleton refusal (status 21, old PID absent). Pin and assert the disposable desktop guest's static hostname, document native recovery if the operator actually changes hostname, and never delete or bypass native profile locks. Full reboot qualification remains pending.

- [ ] Restricted KWin/Wayland access or approved existing nested compositor, Chromium secure backend/profile/sandbox, prompt activation environment, Konsole profiles, XDG launchers, colored icons, Clone Tab, local previews.

**Required checks:** F/L/U; V combined credential, installed AGY baseline and desktop suite in actual guest; real Wayland session, browser/terminal/keyring, restricted display, relogin, profile/namespace behavior and synthetic cookie persistence. Actual operator desktop/OAuth O. WEB-01/02, UI-01, AUTH-01, UPD-01 portions.

## P10 — GitHub provisioning

**Status:** PENDING  
**Evidence:** Not run.

- [ ] Authorized token pipe, private ephemeral config, verify secure backend, Git credential/author configuration, explicit refresh, local-only removal and safe handling of incomplete creation.

**Required checks:** F/L/U; real private provider, controlled credential-adapter outcomes, no persistent plaintext fallback, Git against a controlled service. Fedora guest regression is assigned to P13. Actual existing token/scopes, authenticated gh provisioning and GitHub push O. AUTH-02, DEV-01.

## P11 — Conversation listing

**Status:** PENDING  
**Evidence:** Not run.

- [ ] Read-only native listing and minimal validated metadata adapter if needed.
- [ ] ID/title/workspace/time/status/size, uninitialized box behavior, identifiable subagent dependencies.
- [ ] no shadow index.

**Required checks:** F/L/U; actual SQLite fixtures and native AGY inspection where permitted; metadata verified against observed format, not invented schemas. DATA-01.

## P12 — Conversation transfer

**Status:** PENDING  
**Evidence:** Not run.

- [ ] Explicit ID, quiescent runtime exclusion, staged SQLite backup/WAL, brain/annotation/dependency copy, safe user-context I/O, explicit overwrite, durable recovery and source preservation.

**Required checks:** F/L/U; actual filesystem/identity/recovery tests including Btrfs when the runner supports it, WAL and process interruption; otherwise Btrfs in P14 guest. Fedora recovery confirmation is assigned to P14. Normal AGY resumption O. DATA-02/03. Do not re-prove basic cross-account portability.

## P13 — Rootless development tooling

**Status:** PENDING  
**Evidence:** Not run.

- [ ] Rootless Podman mappings, cgroup placement, network helpers, resolver and local ports.
- [ ] verify npm/pip/Git under ordinary user.
- [ ] shared permission conventions and SELinux compatibility.

**Required checks:** F/L/U; V combined rootless devtools and credential regression, container pull/build/run, parent namespace and DNS/egress, failure and detached cleanup; no privileged host engine. DEV-01/02, EXEC-01/02, AUTH-02 portions.

## P14 — Removal and recovery

**Status:** PENDING  
**Evidence:** Not run.

- [ ] Complete retain/purge decisions, UID/subuid reservation, safe deletion, stop/teardown/reboot recovery, uninstall and legacy preservation.
- [ ] test interrupted mutations and shared-file access.

**Required checks:** F/L; V combined lifecycle, Btrfs/transfer recovery, reboot and actual package removal/reinstall. LIFE-01/02, DATA-03, HOST-01.

## P15 — Complete CLI and diagnostics

**Status:** PENDING  
**Evidence:** Not run.

- [ ] Finish argument-driven and menu parity, `doctor` and status accuracy, error messages, journal redaction, manual and one-command installation instructions. Integrate every command.
- [ ] remove temporary scaffolding and unsupported alternate paths.

**Required checks:** F/L/U; run affected suites including V for changed runtime/package behavior. All command contract and diagnostics coverage; no placeholders.

## P16 — Candidate qualification

**Status:** PENDING  
**Evidence:** Not run.

- [ ] Build exact installable RPM.
- [ ] run full automated regression, real Fedora install/upgrade/uninstall and end-to-end two-box workflows. Reconcile each SPEC §11 row against automated evidence and explicit operator residual.

**Required checks:** Full F/L/U/V as applicable on candidate SHA. All CI-feasible checks green; no known product defects, unsupported mandatory features or unexplained skips. Publish candidate artifact for local acceptance only.

## P17 — Operator acceptance and release

**Status:** PENDING  
**Evidence:** Not run.

- [ ] Execute residual account/provider/desktop checks from SPEC §11 using candidate, record sanitized results.
- [ ] fix defects with focused regression and requalify changed candidate.
- [ ] publish tested artifact and checksum.

**Required checks:** O plus any affected F/L/U/V; every mandatory acceptance row passes on the target workstation. Release exact verified artifact only.

## Phase closure

Mark major tasks complete only after implementation and the prescribed checks pass. Record the actual tested code SHA and run links, plus explicitly permitted operator residuals. The next phase begins only on the next operator instruction. P16 reconciles every SPEC §11 acceptance ID against automated evidence and operator residuals; P17 records operator results and releases the exact qualified artifact. No mandatory assertion is waived by deferral.

Before the complete creation/activation path is implemented, production launch must refuse rather than claim success. P07 may use a supported headless test unlock until P09 implements the real graphical prompt. Do not request intermediate operator installation or repeat a feasibility experiment for operator-confirmed conversation copying or manual OAuth.
