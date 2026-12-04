# Implementation phases

Work on one phase at a time in the order below. All preceding phases must be complete before the next phase begins. Read [AGENTS.md](AGENTS.md), [SPEC.md](SPEC.md) and [ci-guidelines.md](ci-guidelines.md). Maintain this file with major task progress, status, and actual test evidence; use [todo.md](todo.md) for the active queue.

**Status:** PENDING / ACTIVE / COMPLETE. **Verification:** F = fast deterministic CI; L = real Linux integration; U = Fedora userspace/package; V = booted Fedora Cloud guest with SELinux enforcing; O = operator-only residual. F applies to every code change. Required V checks must pass before the assigned phase closes. O checks are deferred to P17; they do not prevent coding progress. Fedora-only assertions assigned to a later checkpoint remain pending until exercised there.

## P01 — Foundation and package

**Status:** ACTIVE  
**Evidence:** Initialization CI passed ([run 1](https://github.com/Neb963/agy-box-cli/actions/runs/47243041624), [run 2](https://github.com/Neb963/agy-box-cli/actions/runs/47243203499)); [F: 14 tests passed](https://github.com/Neb963/agy-box-cli/actions/runs/47244468600) on `184f89429780ab939898d57888aad2d6ec40d591`; [F/U run 6](https://github.com/Neb963/agy-box-cli/actions/runs/47244895050) on `a52d57c55d6026d9fffe99f387cf8a7ba9819f47`: 14 installed-unit tests and installed RPM smoke passed; checkpoint F/U [run 7](https://github.com/Neb963/agy-box-cli/actions/runs/47245059304) passed on `f74801795a58c2f236f7b5ea38d2330a31672ba1`. V [run 47245184230](https://github.com/Neb963/agy-box-cli/actions/runs/47245184230) FAILED on that SHA after verified image, real KVM boot, SELinux Enforcing and RPM install: root-directory trust check rejected Fedora Cloud's root:root 0775 system root. Corrected narrow system-root exception, rejecting extended or unreadable access ACLs. [F/U run 10](https://github.com/Neb963/agy-box-cli/actions/runs/47245808731) passed on `17055faeb3bf6b71c8a991f5776f655ef4a3b73d` (17 unit tests and installed RPM smoke). [V run 47245924791](https://github.com/Neb963/agy-box-cli/actions/runs/47245924791) dispatched on that exact SHA; pending result. Intermediate V run 47245790192 is superseded.

- [x] CLI entry, config validation, safe subprocess boundary, atomic writes and global mutation lock.
- [x] minimal native RPM.
- [ ] first CI workflow and reusable Fedora guest harness.

**Required checks:** F/U; V bootstrap, install and platform evidence. SPEC §§2, 3, 9.3; HOST-01 baseline.

## P02 — Persistent identities and workspace

**Status:** PENDING  
**Evidence:** Not run.

- [ ] Provision dedicated UID/GID and subordinate ranges, private home, shared workspace permissions, clean state, rollback/incomplete creation.
- [ ] validate privileged entry arguments and install fixed authorization. Implement relevant `init`, `create`, `list`, config and ownership helpers.

**Required checks:** F/L/U; real ACL/UID tests, actual sudoers validation on disposable runner. No launch outside boundary. EXEC-02, DEV-01, LIFE-02 portions.

## P03 — Gateway and transparent TCP

**Status:** PENDING  
**Evidence:** Not run.

- [ ] Import declarative WireGuard configuration.
- [ ] implement gateway namespace, veth allocation, redsocks per-box workers, ingress interception, default-deny policies, peer restrictions and deterministic teardown. No account API or key registration.

**Required checks:** F/L/U; real WireGuard, redsocks and nftables, two synthetic exits and fail-closed fault tests. Fedora guest confirmation is assigned to P04. NET-01/02 portions.

## P04 — Relay selection, DNS and activation

**Status:** PENDING  
**Evidence:** Not run.

- [ ] Relay selection/catalog and numeric endpoint persistence.
- [ ] per-box Unbound/DoT, NSS/mount configuration, trusted transparent-path checks, duplicate observation handling, offline activation, exit reassignment and status.

**Required checks:** F/L; real DNS/TLS and two-exit fixtures; V DNS/network suite under enforcing SELinux. NET-01/02/03 portions; UI-01 offline prerequisite.

## P05 — Execution and runtime lifecycle

**Status:** PENDING  
**Evidence:** Not run.

- [ ] Authorized shell entry, clean environment, namespaces/mounts, private runtime and IPC, cgroup placement, user service/login prevention, host UID/subuid egress guard.
- [ ] `open` shell backend, `stop`, detached work, activation/recovery exclusion.

**Required checks:** F/L/U; real systemd, PTY, identities, cgroups, denied paths and native user namespaces. Fedora guest confirmation is assigned to P06. EXEC-01/02, LIFE-01.

## P06 — Desktop Mullvad coexistence

**Status:** PENDING  
**Evidence:** Not run.

- [ ] Integrate encrypted host transport, probe actual route/marks, safe manager-owned exception when needed, correct source selection and cleanup.
- [ ] retain desktop protections.

**Required checks:** F/L; V combined execution/network-coexistence suite with actual WireGuard and representative host firewall transitions; use actual available Mullvad daemon states without credentials where feasible. Actual authenticated desktop/provider states O. NET-04, EXEC-01/02 portions.

## P07 — Private credential environment

**Status:** PENDING  
**Evidence:** Not run.

- [ ] Private D-Bus, Secret Service provider, persistent collection, unlock/prompt integration hooks, secure storage failure behavior and runtime lifecycle. No Google state management.

**Required checks:** F/L/U; real private bus/keyring with synthetic secrets and restart. Fedora guest and GUI prompting confirmation are assigned to P09. AUTH-01 portion.

## P08 — Shared AGY and development baseline

**Status:** PENDING  
**Evidence:** Not run.

- [ ] Adopt administrator-local AGY into trusted shared path, box-only update opt-out, user-local package configuration, safe manual central upgrade/rollback procedure.
- [ ] verify installed shared executable and clean state.

**Required checks:** F/L/U; installed candidate and update exclusion/rollback fixtures, real package installation tests where available. Fedora guest confirmation is assigned to P09. Actual AGY account/sandbox O where unavailable. UPD-01, DEV-01 portions.

## P09 — Browser and native desktop

**Status:** PENDING  
**Evidence:** Not run.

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
