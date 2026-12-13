# agy-box-cli — Technical specification

**Target:** Fedora 43 and Fedora 44 x86_64, KDE Plasma (Wayland), SELinux enforcing, single operator

**Purpose:** Implementation and acceptance requirements for the repository.

## 1. Purpose and scope

agy-box-cli manages persistent development identities for Antigravity CLI (`agy`). A **box** is a dedicated, unprivileged Linux user and its execution boundary, not a container, project, or Google account-management abstraction. Each box has a private home, its own Google session, a persistent Chromium profile, and a distinct Mullvad SOCKS5 exit relay.

All boxes share one dedicated Mullvad WireGuard connection, one centrally installed `agy` executable, an authorized GitHub identity, and a shared project directory. The administrator retains normal desktop access and may independently use the official Mullvad application.

The manager owns infrastructure, not AGY configuration. It must not initialize `~/.gemini`, automate Google login, rotate identities or relays, manage Git branches, or synchronize conversations. Read-only conversation inspection and explicit conversation transfer are the only exceptions to the AGY state boundary. No custom GUI, terminal emulator, HTTP service, database, container orchestrator, or background management daemon is required.

**Requirement convention:** `must` denotes mandatory product behavior. A selected implementation mechanism may be replaced by a simpler, tested equivalent only when it preserves that behavior and its security boundary. Changes to product behavior, trust relationships, or the approved architecture require operator approval. Section 12 distinguishes documented mechanisms, operator-confirmed workflows, and integration checks. This specification authorizes implementation, not a claim that the product has passed release tests.

## 2. Architecture

```text
Administrator: Konsole, editor, file manager, Mullvad app (key A)
    |
    +-- agy-box-cli -> narrowly authorized system operations

Box A namespace                      Box B namespace
UID A, private home                  UID B, private home
shell/agy/Chromium/Podman             shell/agy/Chromium/Podman
loopback + veth A                    loopback + veth B
         |                                    |
         v                                    v
+-----------------------------------------------------------+
| Gateway namespace                                         |
| nftables interception A       nftables interception B     |
|         |                                    |            |
|     redsocks A                          redsocks B        |
|         +----------------+-------------------+            |
|                Shared WireGuard (key B)                   |
+--------------------------|--------------------------------+
                           |
            Encrypted UDP socket in host namespace
                           |
                   Mullvad entry relay
                     /             \
             SOCKS5 exit A     SOCKS5 exit B
                     \             /
                         Internet

Shared: /usr/local/bin/agy, system development tools, project root
Private: homes, Google credentials, browser profiles, package caches
```

| Responsibility | Selected mechanism |
|---|---|
| CLI and configuration | Python standard library; small root-owned configuration files |
| Identity | Dedicated Linux users and groups; POSIX ACLs for projects |
| Execution and supervision | systemd, Linux network and mount namespaces |
| Network | Kernel WireGuard, nftables, virtual Ethernet (veth) |
| Transparent TCP forwarding | Gateway-side Fedora-packaged `redsocks`, one worker per box |
| DNS | Per-box loopback Unbound resolver with authenticated TLS upstream |
| Desktop | Konsole profiles, XDG desktop entries, Chromium; restricted Wayland connection |
| Containers | Rootless Podman (not the box implementation) |
| Transfer | SQLite backup API, filesystem operations, durable recovery marker |
| Diagnostics | Local systemd journal and `doctor` |

Use Fedora-packaged dependencies where available. `redsocks` is the preferred implementation candidate [45, 46]; qualify the installed package against the actual TCP workloads. It is not actively maintained upstream. The gateway design removes per-box TUN devices, proxy workers and special transport routes. If the selected proxy demonstrably fails required workloads, use a validated transparent proxy equivalent (the established TUN/`tun2socks` topology [5] is a fallback candidate), not a new network stack. Maintain only one working network implementation. Verify and pin any third-party executable installed outside Fedora packaging. Native system services and required network helpers do not constitute a custom management daemon.

## 3. Identity and operator workflow

Each box has an immutable ID, dedicated UID/GID, home directory, unique display name, color, assigned relay and default working directory. Display name, color, relay and working directory can change without recreating the user or altering application data. No arbitrary box-count limit; available resources and distinct supported exits determine capacity.

### 3.1 Normal use

1. Run `bash ./install.sh` as the normal administrator to install and configure the manager. Paste one complete dedicated Mullvad WireGuard configuration when prompted, select the project root and explicitly authorize reuse of the administrator's GitHub credential. The installer handles package dependencies, initialization, approved shared AGY promotion and prerequisite diagnostics.
2. Create a box with a name, a selected supported relay and a named color (or the default color). The manager provisions the Linux user, infrastructure, GitHub configuration and desktop shortcut. It does not create AGY files.
3. Click the shortcut. Konsole opens a shell as the box user in the shared project root. Use Konsole’s native Clone Tab action for another tab with the same identity and network boundary; ordinary New Tab uses the default profile.
4. Change to a project directory and run `agy`. On first use, complete AGY's own setup and manual authorization.
5. When needed, launch `chromium` from another box tab, paste the authorization URL, sign in and complete AGY's authorization prompt. No automated browser login. The operator has already confirmed that AGY's manual authorization flow is available locally; do not invent an SSH workaround.
6. Continue normal development. To preview a local web application, open its loopback URL in the box's Chromium. For ordinary editing outside the box, use the administrator's existing editor or file manager.
7. To hand off a conversation, list conversations, copy the full ID, stop affected runtimes when requested, transfer by ID and resume in the destination at the same workspace path.

The CLI must implement the following command contract.

| Command | Behavior |
|---|---|
| `init` | Initialize infrastructure; validate imported VPN, workspace and prerequisites |
| `create` | Interactive or argument-driven box creation |
| `list` | Show box name, relay, runtime, network status and last verified exit IP |
| `open BOX` | Open box terminal; initialize runtime on demand |
| `config BOX` | Change name, color, relay or working directory |
| `relays` | List/select supported Mullvad exit relays |
| `conversations BOX` | List conversation ID, title, workspace, modified time, status and size |
| `copy SRC DST ID [--overwrite]` | Explicitly transfer an individual conversation and identified dependencies |
| `auth refresh BOX` | Reprovision GitHub credential without a fresh interactive GitHub login |
| `stop BOX` | Stop box processes and runtime resources |
| `delete BOX` | Require an explicit retain/purge decision |
| `doctor [BOX]` | Diagnose failures and incomplete operations; no repairs by default, except fail-closed enforcement on a detected unsafe exit |
| `--help`, `man agy-box-cli` | Command reference and practical procedures |

No arguments opens a compact terminal menu. Direct commands must offer equivalent functionality, deterministic exit codes and actionable errors. Non-interactive destructive operations require explicit authorization; they must never guess a destructive default.

### 3.2 Installer and operator interface (P17 operator decision)

The normal operator entry point must be `bash ./install.sh`. Provide the root-level script with the qualified distribution. On first run it offers installation; on subsequent runs it presents Install, Update, Uninstall and Installation doctor, with equivalent explicit action arguments for scripts. Keep RPM and DNF as the native implementation underneath this entry point; no second package manager, manual RPM extraction, operator-calculated checksum, exported environment variables, or manual infrastructure setup in the normal flow.

- Install/update obtains the exact approved qualified RPM and verifies its authenticated provenance and checksum before elevation or package execution. The installer must work with a verified release bundle; an explicitly identified acceptance candidate may be used only for acceptance. Never substitute arbitrary CI artifacts, unqualified builds, remote shell pipelines or silent downgrades. Resolve all mandatory native dependencies, including the development tools exercised in acceptance. Installation doctor and uninstall must remain usable when the application is missing or incomplete.
- Run the installer from the operator's ordinary session and request ordinary administrator elevation only for fixed administrative steps. Preflight target Fedora/KDE/Wayland, SELinux enforcing, systemd, tool paths/versions, existing configuration, workspace traversal, native GitHub authorization/provider and the administrator-local AGY installation. Report missing prerequisites and guide supported manual account authorization when required; do not capture passwords, OAuth codes or tokens. Use the existing verified AGY promotion mechanism; compute and display the version/digest internally and obtain approval before promotion. Use supported operator-local Google installation tooling when needed and authorized; never run it as root, silently replace working host AGY, or add a manager-owned AGY downloader/updater.
- First setup must prompt for pasting the entire contents of **one** dedicated Mullvad WireGuard configuration, not just a private key or an archive of per-relay files. Explain entry versus exit selection in one sentence. Accept normal multiline paste including blank lines, provide an explicit finish/cancel action and bound the input. Suppress secret echo and tracing, never pass configuration contents as command arguments or environment variables, use private temporary input with restrictive permissions or a private pipe, and clean it on completion, failure and cancellation. Reuse the declarative importer; reject unsafe/invalid content and preserve any previously valid configuration. Do not retain an extra plaintext copy. Do not request the key again on ordinary update/reinstall; replace it only after an explicit operator decision.
- Detect and display the current/default workspace; request one choice and scoped permission approval only where needed. Reuse existing canonical operator/workspace on resume, reinstall and update. Repair recursively only on explicit approval of the exact scope. Do not create duplicate accounts, erase legacy state or require the operator to recover by editing protected files. Interruption, invalid input, unavailable providers, native prompts and partial operations must have a clear, repeatable safe recovery path.
- Update must use the existing native package lifecycle, preserve homes, account reservations, workspace, VPN and credentials, and identify any work that must be stopped before proceeding. Uninstall must explicitly confirm removal, stop owned workloads and remove only manager-owned package/runtime/authorization resources, preserving private and shared data by default; no automatic purge, token revocation or unrelated dependency removal. Installation doctor must distinguish installed/initialized/ready/incomplete states, verify actual package/dependency and prerequisite status, identify the first failing layer and give an actionable recovery path. Exit nonzero for failed required readiness checks; do not report success merely because a subprocess or package transaction completed.
- The interactive box creation and configuration UI must offer a short numbered/named color palette with a usable automatic default (custom RGB hex is optional advanced input). Operator need not know RGB codes. Present a selectable/filterable list of supported unused relays, with human-readable locations where available, and resolve ordinary box selections by name/list rather than requiring transcription of immutable IDs. Keep explicit relay assignment, immutable identity and direct argument-driven CLI support. Show a concise summary and ask only necessary confirmations; no silent reassignment or destructive default.

Installer and menu compose the same manager operations and authorization boundaries, not alternate privileged implementations. Preserve no-secret diagnostics and fail-closed enforcement, and keep low-level direct commands for advanced recovery and automation.

## 4. G1 — Networking

### 4.1 Shared tunnel and relay assignment

Mullvad documents simultaneous SOCKS5 exits through a single WireGuard connection [1, 2]. The entry relay and exit relay are separate concepts. Use each server's published cross-relay SOCKS5 endpoint, not the entry-local `10.64.0.1` address for every box. Port 1080 is documented. Resolve the provider's cross-relay hostname to its private tunnel address using the trusted management plane and validate it against published relay information [2, 3]. Do not assume relay names, internal addresses or public exit IPs are permanent.

Import an operator-generated WireGuard configuration reserved for the boxes. The desktop application uses another registered key. Parse only supported, declarative configuration fields; reject executable hooks, unsupported peer arrangements and conflicting addresses. Never run imported `PreUp`/`PostUp` or shell content. Keep key material root-only (`0600`); do not log it. Do not register keys when creating boxes.

Create WireGuard in the host network namespace, then move its interface into the gateway namespace. WireGuard retains its encrypted transport socket in its original namespace [4]. Configure the gateway with the imported tunnel address and routes covering the selected proxy endpoints. No physical interface in the gateway, no host default-route modification, and no ordinary gateway-to-host internet forwarding.

The manager must assign distinct configured relays. Persist the relay ID, hostname and validated numeric SOCKS5 endpoint at creation or explicit relay reassignment. Use the persisted address to construct a safe offline runtime without host DNS or live catalog access. Refresh relay information on explicit selection or configuration changes, not periodically. Use Mullvad's published server information and documented hostnames. A provider feed may be used if its schema is validated; do not require an undocumented account API or a background catalog service. If an endpoint changes, require explicit correction; never silently select another relay.

Validate the actual transparent path and exit identity using Mullvad's connection check [2]. Serialize activation and relay reassignment with the global management mutation lock (Section 9.3). Record the configured relay, observed public IPv4, and observation time separately. Detect duplicate observed exit addresses among active boxes; do not activate a newly checked path that conflicts with an existing verified exit. If a later check detects a mismatch and the affected paths cannot be distinguished, block those paths until explicit reassignment or successful verification resolves it. Exit uniqueness is a measured property, not a permanent provider guarantee.

### 4.2 Transparent routing and fail-closed enforcement

Each box has a network namespace containing loopback and one Ethernet veth link to the gateway. Give each link a non-overlapping transit subnet and a default route toward the gateway. The gateway hosts one transparent TCP-to-SOCKS5 proxy worker per box. Use nftables interception by ingress link and redirect only permitted IPv4 TCP to that box's listener. `redsocks` uses the original destination of redirected TCP connections [46]. No TUN device or proxy process is required inside the box with this design.

Root configures the interfaces, routes and firewall before any application starts. Run each proxy worker under its own unprivileged service identity, distinct from box UIDs and other workers. Each worker may connect only to its assigned numeric SOCKS5 endpoint on the WireGuard interface and return traffic for its own redirected connections. The gateway must not expose a general-purpose routed connection to the tunnel. Keep IP forwarding disabled for the preferred design; deny forwarding independently in nftables.

| Traffic | Required decision |
|---|---|
| Box loopback TCP/UDP | Allow within that box |
| Public IPv4 TCP from the correct box link and source address | Intercept to the assigned listener; never forward directly |
| Box traffic to gateway listeners, transit network, another box, host-owned or LAN destinations, or provider-internal proxy addresses | Deny before interception; permit only packets that belong to valid intercepted flows at the gateway input hook |
| Trusted proxy worker to its assigned SOCKS5 address/port | Allow only via WireGuard |
| Trusted proxy replies to redirected clients | Allow only for the corresponding established flows on that box link |
| Direct gateway forwarding, unassigned proxy transport, unsolicited inbound traffic | Deny |
| External UDP (including QUIC), IPv6, ICMP and other unsupported protocols | Deny; safe local rejection is permitted |
| All unmatched traffic | Deny |

Filter original destinations before redirect and validate redirected input and reply connection state. Reject non-global application destinations, host-owned addresses (including public ones) and directly connected host/LAN prefixes. Keep proxy transport destinations separate from application destinations. A remote public service is not identifiable as a host service merely because the same operator uses it. No arbitrary ingress or egress allowances based only on connection tracking. Apply source/ingress validation, prevent box-to-box forwarding and restrict proxy sockets to the intended listener/endpoint. Enforce worker egress by local socket identity; do not rely on process UID matching for forwarded packets.

Install default-deny policies before allowing box processes. Use owned nftables tables and atomic ruleset updates. Never flush the host ruleset. Worker death, tunnel loss or relay failure must leave no fallback route. During relay reassignment, stop the affected runtime, terminate old connections and install the new configuration before activation. Box users and rootless child namespaces must not gain control of parent network configuration.

The scope is locally executed box traffic, including DNS, browsers, subprocesses and rootless networking helpers. Remote services' server-side actions and deliberate operator actions outside the box are outside local routing control. A distinct public IP does not imply anonymity or an independent VPN provider. The shared WireGuard tunnel is a shared failure domain.

### 4.3 DNS

Do not rely on `resolv.conf` alone. Fedora can delegate NSS lookups to host `systemd-resolved` over a pathname Unix socket [6]. Network namespaces do not isolate filesystem-based Unix sockets [7].

Use one minimal Unbound instance per active box, listening on its loopback for local UDP and TCP DNS. Forward queries via authenticated DNS-over-TLS (DoT) over the box's transparent TCP path and assigned SOCKS5 exit. The default upstream is Cloudflare (`1.1.1.1`, `1.0.0.1`, TCP/853; TLS authentication name `one.one.one.one`) [9]. Configure `forward-tls-upstream: yes`, `forward-first: no`, fixed numeric addresses and a trusted CA bundle [8]. Use private resolver state and an unprivileged service identity with the necessary listener permission. No cleartext, recursive or host-DNS fallback. Permit one operator-configured global alternative TLS upstream (addresses and authentication name), subject to reachability through the selected exit. Do not add resolver presets, automatic provider selection or a custom DNS implementation.

Do not use the former public Mullvad DoH/DoT service, whose discontinuation was announced for November 2, 2026 [10]. Quad9 is not the fixed default because it discontinued service for French users on November 24, 2026 [47]. The selected upstream still requires a successful reachability check; availability is not universal.

Apply box-specific NSS and resolver configuration through the mount boundary, using a local files/DNS lookup policy and loopback nameserver. Hide host resolver Varlink, D-Bus and name-service cache paths. `ip netns exec` supports per-namespace files in `/etc/netns/NAME/`; systemd's `NetworkNamespacePath=` alone does not establish that resolver overlay [11, 12]. Every execution entry point must use the same effective resolver configuration. Hardcoded external UDP DNS is blocked; TCP DNS/DoH requests, when permitted, still traverse the assigned exit. Preserve localhost and local name resolution. A cached DNS answer while offline is not a network leak.

### 4.4 Desktop Mullvad coexistence

The operator has authorized independent box VPN connectivity during desktop Mullvad lockdown. The desktop application and boxes use separate registered keys. Desktop lockdown must continue protecting ordinary administrator traffic; it must not block the boxes' separately encrypted transport when a safe narrow exception can provide independent connectivity.

WireGuard's encrypted transport originates in the host namespace and remains subject to desktop Mullvad's routing/firewall policy. Test coexistence without host changes first. If an exception is needed, use Mullvad's documented routing-mark and connection-mark mechanism [13], restricted to the manager-owned encrypted WireGuard transport (dedicated socket identity/mark, exact configured UDP peer and dedicated source port where applicable). Ensure correct initial source-address and route selection, including a native WireGuard `FwMark` if necessary. Apply connection tracking marks only after connection tracking is available and before the relevant firewall decision. Inspect the installed Mullvad rules and verify actual route selection; do not hardcode vendor marks or hook priorities as a permanent interface. A successful handshake alone does not prove independent outer transport.

Never exempt general box UID traffic, arbitrary host UDP or unencrypted box traffic. Do not disable the desktop kill switch/lockdown, alter the administrator's default route/DNS, or flush unrelated rules. Remove only manager-owned exceptions on shutdown/uninstall. A second tunnel nested inside the desktop tunnel may preserve the exit identity but is not independent availability.

If safe coexistence is not achievable, affected boxes remain offline and the manager reports the limitation. This is safe degradation, not a successful independent-connectivity test. Do not weaken the host VPN policy or silently relax the requirement. Consult the operator before changing the approved coexistence policy.

### 4.5 Activation and observed network state

Prepare and enforce the intended network path while ordinary box sessions are excluded. Run a bounded trusted probe through the same transparent path and local resolver that applications will use, then permit ordinary activation after verifying the assigned exit and checking for observed collisions. A direct gateway SOCKS5 probe can diagnose upstream availability but cannot replace the transparent-path probe. Do not temporarily expose a broad exception for verification; use the same enforced path while excluding ordinary workloads. At runtime, kernel enforcement remains continuous; availability is checked on demand, not by a monitoring daemon. A failed or stale observation is not proof of leakage.

| Condition | Required behavior |
|---|---|
| Enforcement valid; assigned exit and DNS verified | Enable external path; open shell; report `ONLINE` with check time |
| Enforcement valid; transport or DNS unavailable | Open shell; `OFFLINE`; external traffic remains blocked at activation |
| Enforcement valid; exit identity missing, stale or verification unsuccessful | `UNVERIFIED`; block ordinary external traffic at activation/reassignment or when a mismatch is detected; report observation time |
| Enforcement absent or invalid | Refuse activation; no external traffic |
| One relay fails | Affected box offline; healthy boxes unaffected |
| Shared tunnel fails | All boxes offline; desktop unaffected |
| Relay changed explicitly | Stop/reconfigure affected runtime with confirmation; preserve user data; verify the new exit |

For an already active path, an expired observation alone does not disable a correctly enforced route. A detected incorrect or colliding exit does. Record the last verification timestamp and whether the path is enabled; never report current `ONLINE` solely from stale evidence. A subsequent authorized `open` retries verification and can re-enable a safely blocked path without selecting a new relay. `doctor` may diagnose the path but must not re-enable it. If a check detects an incorrect exit, disable the affected external path and report this safety action. No special offline UI. The administrator retains normal access to shared projects.

## 5. G2 — Execution boundary and credentials

Use dedicated Linux users with private homes (`0700`), no sudo or privileged group membership, no ordinary SSH/desktop login, and no access to host container sockets. Deny unmanaged scheduled jobs and other alternate launch paths. Locking a password alone is insufficient to prevent public-key SSH, system services or other user activation paths. The administrator remains trusted and may access data with their normal authorized privileges.

Place every box process inside the required network and filesystem boundaries before it executes user-controlled code. Prefer root-owned systemd units with `User=`, `NetworkNamespacePath=` and explicit mount bindings; use `systemd-run --pty` or an equivalent native PTY path for interactive shells [12, 14]. Use one root-owned runtime configuration for all entry points, common per-box runtime paths and identical effective mount views. `NetworkNamespacePath=` does not create a common mount namespace; unrelated systemd services and `ExecStartPre` mounts cannot be assumed to share one. Only introduce a controlled shared mount namespace if a required workload demonstrably needs one. `nsenter` alone does not establish cgroup placement.

Group sessions and helpers in a box-specific systemd cgroup hierarchy so `stop` accounts for them. If a systemd user manager is used, it must operate inside the same boundaries; otherwise disable unmanaged user-manager activation. PAM/logind can start a user manager outside a manually entered namespace [15]. Preserve native unprivileged user namespaces and required stock UID/GID mapping helpers. Do not blanket-enable `NoNewPrivileges`, user-namespace restrictions or other hardening settings that prevent AGY's own sandbox, Chromium or Podman from working. Apply stricter policies to manager/network services where compatible. AGY's native sandbox and `auto` mode must work without changing AGY preferences [48].

Build a clean environment with correct `HOME`, UID, user name, XDG paths, `PATH`, working directory and terminal settings. Do not inherit host SSH agent, GitHub/Google environment tokens, proxy settings, browser profile overrides, `DISPLAY`, desktop bus or host-open network sockets. Expose only explicitly authorized graphical access (Section 6) and required PTY descriptors. Keep manager code, units, configuration and authorization policy root-owned and outside shared writable paths. Use an allowlisted operator identity and narrowly scoped passwordless launch authorization (Section 9.1).

Network namespaces isolate IP networking and abstract Unix sockets, not pathname sockets or already-open file descriptors [7, 11]. Provide a private runtime view with per-box temporary/runtime paths and appropriate private IPC/shared-memory access. Hide host runtime directories, system/session bus, portals, resolver, agent and container sockets; expose only required box paths and explicitly authorized display integration. Ensure permitted D-Bus activations execute within the box. Prevent unintended host-service access through shared paths. A root-managed initial-host-namespace egress guard covering box UIDs and delegated subordinate UID ranges is a defense-in-depth check, not a substitute for the execution boundary or protection against host IPC brokers. Verify rootless child namespaces cannot reach the initial host network. Keep SELinux enforcing; use stock labels and policy where possible, and add narrowly scoped policy only for a demonstrated requirement.

### 5.1 Private credential service

Create a private XDG runtime directory and one private D-Bus session/Secret Service provider per active box, shared by its tabs and browser. Prefer one compatible Fedora provider, initially GNOME Keyring with its actual prompting component. Establish its prompt and D-Bus activation environment using the restricted box display connection. Start all components inside the box and verify collection creation, unlock and persistence. Reconstruct runtime sockets at reboot; retain keyring data in the private home. Do not copy the administrator's bus or keyring or implement a custom credential store.

Google documents native Linux keyring authentication [16]. Passwordless infrastructure launch does not unlock an encrypted collection after reboot. Use the provider's normal unlock flow if needed. No stored plaintext unlock password, empty-password keyring by default, or automatic Google re-login. A local collection-unlock prompt is distinct from a sudo prompt or repeated Google/GitHub authentication. If the secure backend is unavailable, report it rather than silently accepting plaintext. During disposable integration testing, verify actual supported storage behavior without displaying secrets. Do not inspect or manage Google credentials during ordinary operations.

**Threat model:** trusted single operator and ordinary unprivileged applications; not hostile multi-tenant isolation or a hardened browser sandbox replacement. Shared writable code and explicitly authorized display/clipboard interactions are intentional trust relationships. A trusted host application can deliberately consume box-generated files or execute shared code. The manager does not promise absolute information-flow isolation, protection against a malicious kernel exploit, or confinement of the administrator.

## 6. G3 — Browser and Google authentication

Chromium uses its normal private profile under the box's home; upstream documents the Linux default (`~/.config/chromium`) and XDG overrides [17]. The manager must not create/copy profiles or automate OAuth. Retain cookies, profile and keyring across stop/reboot. Provider session expiration or revocation is not under manager control.

Use a restricted Wayland connection. Test whether the installed KWin supports the Wayland security-context protocol [49, 50] and an existing maintained helper can establish a suitable per-box socket without weakening host permissions. Grant only the intended display relationship. A different UID, socket bind mount or successful window launch does not establish restricted protocol exposure. Verify advertised sensitive globals, including privileged capture, input and window-management protocols, and clipboard behavior. Pathname socket permissions still apply, and a bound socket inode can become stale when the desktop session restarts [7, 18]. Ensure display access is recreated or refreshed safely when the desktop session changes; do not expose the administrator's runtime directory, host D-Bus session, Xauthority or host portals.

If restricted direct KWin access is unsuitable, use a standard nested Wayland compositor such as Weston [19], exposing only its own client socket. Do not build a custom protocol filter or adopt an unverified helper as a mandatory dependency. Keep Chromium's native sandbox enabled. Prefer software rendering if adequate for login and local previews; no automatic broad GPU-device grants, global X11 access or administrator-browser fallback. Use only a necessary, narrowly scoped display mechanism. No global browser policy overlay.

For a nested desktop, start with a fixed package-owned compositor configuration, not the compositor's default or the operator's arbitrary configuration. Do not start the on-screen keyboard or expose a default terminal/launcher that executes as the operator outside the managed box. Keep native Konsole box profiles visibly named, with legible terminal ANSI colors, and preserve the operator's unrelated default profile. Refresh managed generated resources on the next approved desktop launch after upgrade.

Clipboard text inside the box's Konsole and Chromium uses the ordinary shared nested selection. Provide explicit operator-only controls in each nested display for copying the system text clipboard into that box and copying that box's text clipboard to the system. Ordinary application copy/paste continues to work within each display. Transfer only the explicitly selected direction and display; do not continuously mirror selections or share them with other boxes. Use native clipboard clients under the trusted operator's display service, without exposing the parent socket, host bus, privileged protocol or clipboard helper to box workloads. Bound transfer to 4 MiB of nonempty text; a failed/empty/non-text/oversized read must not replace the destination. Do not log, inspect, persist, or retain clipboard payloads in the manager. Report native failure through a fixed operator-visible message. Verify real panel activation and both directions with a second display's clipboard unchanged.

Select the native Chromium secure credential backend corresponding to the chosen per-box provider (e.g. `--password-store=gnome-libsecret` for GNOME Keyring) [20]. Verify backend selection, prompting and cookie decryption after reopening and rebooting; do not infer correct storage solely from an encrypted-cookie prefix. Do not accept silent basic-storage fallback.

Manual OAuth in a local AGY terminal is operator-confirmed. Keep the workflow manual: run `agy`, copy its authorization URL, use Clone Tab, run `chromium`, paste the URL, sign in and complete AGY's authorization prompt. The remaining integration test is completion within the box's assigned network boundary and private persistent keyring, not rediscovery of manual authorization. AGY and Chromium must use the same assigned exit. Neither the manager nor its logs may capture the authorization URL/code or Google credentials. Interactive output stays on the PTY.

Browser previews use `http://localhost:PORT` within the box. A local server and Chromium share loopback; a different box can use the same port. No host port forwarding or general host/LAN access. Browser startup must work from an additional box tab; no automatic browser launch.

## 7. G4 — Conversation portability

### 7.1 Listing

Google documents `agy conversations list --limit 0` as read-only for conversations. It includes ID, size (including WAL), modified time, active/idle status and title [21]. Use it as the initial source under the box identity. Do not initialize AGY state to obtain a listing. For an uninitialized box, return an empty/uninitialized result.

Workspace is not a documented column of that command. AGY's workspace-grouped resume picker and `cache/last_conversations.json` show workspace scoping; the latter records only the last conversation per directory, not every conversation [22, 23]. Do not infer the full workspace list from that cache or the current directory. Inspect supported output/metadata of the installed version. If necessary, implement one read-only, version-tested metadata adapter limited to required fields and dependency IDs; no replica index or schema migration. Use authoritative metadata for workspace, report `unknown` for genuinely unavailable entries and do not fabricate titles or dates. The release test requires correct workspace metadata for normal initialized conversations, including multiple conversations in the same workspace. For subagent relationships, prefer the supported `agy conversations clean ID --dry-run` preview if the installed AGY exposes the necessary child IDs; use fixed arguments, never a destructive variant [21]. Use a narrow read-only metadata adapter only if required. Do not maintain a shadow index or reverse-engineer unrelated fields.

### 7.2 Transfer contract

`copy SRC DST ID [--overwrite]` accepts a complete validated conversation ID (UUID), not a title or a filesystem path. Source and destination must be different managed boxes. A destination must first have initialized AGY itself. The manager copies only the selected artifacts:

```text
~/.gemini/antigravity-cli/
  conversations/<id>.db
  brain/<id>/
  annotations/<id>.pbtxt   # optional, only if present and validated
```

These paths are the operator-supplied storage layout. The operator has successfully tested conversation copying between identities; accept that workflow as established for the tested environment. Future AGY storage changes and additional dependency shapes are not automatically covered. Include identifiable child/subagent conversations and required associated files when validated; report unresolved dependencies before committing. Obtain explicit acknowledgement of incomplete dependencies; never claim full portability if they are missing. Preserve source conversation content and IDs; do not intentionally modify source state. Do not copy credentials, settings, global indexes, last-conversation cache, unrelated records, project files or precompact backups by default.

### 7.3 Consistency and recovery

Use the simplest reliable exclusion boundary: acquire the global management mutation lock, exclude both affected runtimes from activation, and require them to be stopped before copying. Hold exclusion against launch, restart, upgrade and deletion until transfer or recovery completes. An `idle` row or file-descriptor check alone is not a lock. Ask before stopping running work. If an unmanaged process still exists, refuse the transfer.

1. Validate source and destination paths relative to their private homes. Reject traversal, symlinks, special files, unexpected mounts and unsafe hardlinks in managed transfer paths. Do not parse SQLite or perform arbitrary filesystem operations as root on user-controlled content. Export under the source identity; stage/import under the destination identity; limit privileged coordination to validated descriptors and fixed trusted operations. Use descriptor-relative/no-follow access. Never recursively chown an untrusted tree.
2. As the source identity, stage the quiescent database and any committed WAL in a private scratch directory. The SHM wal-index is rebuildable. Run Python's SQLite backup API on the staged copy to create a self-contained snapshot [24, 25]; do not use immutable mode or publish a raw database copy. Use bounded operation timeouts and `PRAGMA integrity_check` on the snapshot; require `ok`. Copy selected brain/annotation and identified child files while the runtimes are stopped. Preserve source conversation content, relative paths and required metadata. Prefer Fedora's security-updated SQLite; no custom SQLite dependency is needed solely for this operation.
3. As the destination identity, stage the replacement on its filesystem. Check collisions for the entire transfer set, including children and stale sidecars. Without `--overwrite`, refuse existing entries. With it, retain a complete protected backup of the affected old state, including any relevant sidecars. Never combine an old WAL/SHM with a new DB. Fail before publication on insufficient space or inconsistent data.
4. Before changing visible paths, persist one root-owned operation-specific recovery marker and a manifest of old and new paths, including paths that did not previously exist. Flush staged files, backups and relevant directories. Commit individual renames under the mutation lock. Keep the destination unlaunchable during pending publication. Flush the affected directories before recording a durable commit. Before a durable commit, recovery restores the complete prior state; after commit, recovery completes bookkeeping. Retain the requested overwrite backup privately. Document restore and cleanup; no general transaction engine.
5. Report copied IDs and source workspace (or explicit `unknown`). The operator resumes normally using AGY's documented `agy -r ID` / `agy --conversation ID` at the same canonical project path [21, 22]. Allow AGY to manage its own index. A routine copy must not launch AGY automatically, send a turn, overwrite global indexes or rewrite IDs. If resumption fails, report the actual problem and preserve recovery data.

SQLite guarantees a database snapshot, not application-level consistency with working-memory files. The stopped-runtime copy addresses that distinction without a new storage model. Conversation copying is operator-confirmed; no separate cross-account feasibility experiment is a prerequisite to development. Test the manager's listing, artifact transfer, explicit overwrite and interruption recovery using disposable fixtures and ordinary destination resumption as part of product acceptance. Do not require a separate portability proof campaign or a power-loss laboratory. Copying history does not restore code, branches, dependencies, external files or server-side state. Avoid AGY rewind of a copied stale conversation if it could undo later workspace edits.

## 8. G5 — Development tools and GitHub

### 8.1 Shared workspace

Configure one existing or new project root (default `/srv/projects`), a dedicated collaboration group, setgid directories and default ACLs. Preserve exact canonical project paths across boxes. Give the administrator and authorized box users read/write access. Obtain approval before changing existing permissions; do not recursively alter unrelated directories. Default ACLs cannot grant permissions omitted by the creating program's mode or later chmod, and arbitrary atomic replacements may not inherit the intended permissions [26]. Use `umask 0002` for collaborative shell work and explicit restrictive permissions for private data and credential material. Verify representative Git, npm and editor writes/renames. Document a scoped permission-repair procedure for actual failures; no recurring recursive chown/chmod, shared temporary dropzone or ID-mapped workspace mount. Keep SELinux enforcing; use correct existing labels and apply narrowly scoped adjustments only when required.

No simultaneous autonomous development in the same working tree is intended. Use ordinary Git worktrees manually if needed. Configure `core.sharedRepository=group` where appropriate with authorization, and trust only explicitly authorized shared repository paths in protected Git configuration; no global `safe.directory=*` [27]. Keep Git configuration, caches and credentials private. Shared repo hooks, instructions and source are trusted by the operator. Deleting a box preserves all shared files, including its authored files, and their remaining-user accessibility.

### 8.2 Packages and rootless containers

Use installed system compilers, Node, Python and development tools. Configure user-local npm prefix (e.g. `~/.local`), private caches and `PATH`; use Python virtual environments/pipx instead of system pip installation [28, 29]. Virtual environments are disposable and not assumed portable; keep private ones in the box home, or explicitly manage a shared project-local environment as shared data. Do not run package installation as root.

Provide ordinary rootless Podman, with non-overlapping `/etc/subuid` and `/etc/subgid` allocations and private storage [30]. Do not use the administrator's engine or host Docker socket. Rootless networking uses pasta by default in current Podman; multiple interfaces and an unusual default route can require an explicit interface selection [31, 32]. Test pasta within the box; use an existing alternative such as slirp4netns only if needed. Do not assume a rootless engine's network namespace or `--network=host` means the intended box namespace: verify actual namespace IDs of Podman, conmon, pasta and network helpers. Container port publication must remain inside the box; do not expose ports on the workstation.

Rootless UID mapping depends on authorized `newuidmap`/`newgidmap` helpers [33]. A blanket `NoNewPrivileges=yes`, user-namespace prohibition or capability restriction can break rootless containers or browser sandboxing. Validate exact restrictions with these tools; permit only required stock privilege helpers, not general host elevation. Start with stock rootless configuration and native systemd cgroup placement. Ensure delegation works without an out-of-boundary user manager. If necessary, use a delegated subtree, supported leaf subgroup placement (`DelegateSubgroup=` where available), and a box-local `cgroupfs` setting [51]; do not add a user manager merely to suppress warnings. Confirm actual process and helper placement. Deny remote engine sockets and escape paths. For container mounts of shared projects, use appropriate UID mappings and shared SELinux volume labeling only where authorized; avoid recursive ownership changes (`:U`) or private relabeling (`:Z`) of shared project roots. Do not disable container SELinux separation or blanket-relabel the workspace. Rootless Docker is not a required additional engine; it may be used if installed and its daemon, storage and helpers satisfy the same tests. No custom container management.

### 8.3 GitHub authentication

The operator explicitly authorized reuse of the administrator's existing GitHub credential across all boxes, without repeated GitHub 2FA/login. Use `gh auth token` under the administrator identity and provide the token via a private pipe/standard input to the destination's supported `gh auth login --with-token` path; validate token-type/scope compatibility on the installed version [34, 35]. Do not copy an entire credential directory, SSH private keys or host keyring. Run destination credential provisioning inside its network boundary and verify the actual authenticated account. Creation may initialize the required private runtime and credential provider for this operation without opening AGY; use the normal provider prompt if a local collection must be created or unlocked. Configure HTTPS Git via `gh auth setup-git` [36], per-user author name/email and a scoped GitHub-only SSH-to-HTTPS URL rewrite when required; do not rewrite shared repository remotes or set a broad credential helper for other hosts.

GitHub CLI can fall back to a plaintext file if its secure credential store is unavailable [35, 52]; a successful exit code does not prove secure storage. Preflight the unlocked private provider. Stage GitHub CLI configuration in a restricted ephemeral runtime directory, verify the expected account and actual secure-storage result, then publish only non-secret configuration. If plaintext fallback occurs, reject provisioning and discard the staged data. Do not persist a plaintext token or claim ephemeral storage eliminates every RAM/swap risk. Avoid token exposure through tracing, process arguments, history, environment inheritance or journals. A failed provision is an explicit incomplete creation; retry with `auth refresh` after secure storage or networking is restored.

A shared token shares permissions, expiration and revocation. Current GitHub CLI documentation states ordinary `gh auth logout` revokes a CLI OAuth token, including copies; `--no-revoke` is local-only [37]. Check installed-version support. Retirement with retain archives the private home and its encrypted GitHub credential under the locked, reserved identity. Purge removes that local credential with the private home. Neither decision invokes remote revocation. Warn the operator about ordinary logout. Check the actual administrator credential type and lifetime without printing it. A refreshable credential's copied access token may expire or be invalidated when the administrator refreshes it [53]. Do not copy undocumented refresh tokens or infer a universal lifetime from a token prefix. Refresh stale copies using `auth refresh BOX` from the administrator's currently authorized account; no token broker, new interactive login per box or refresh daemon. If the administrator's credential itself is revoked or expired, recovery may require one administrator login. The manager must not attempt to automate 2FA or prevent normal provider security challenges.

## 9. G6 — Desktop, lifecycle and updates

### 9.1 Desktop and authorization

Generate XDG `.desktop` launchers with a distinct framed terminal icon, name and a fixed box ID. Desktop entries have their own argument quoting rules, not shell syntax [38]. Validate IDs and escape display names. Generate named Konsole profiles containing the fixed launcher command, color scheme and title [39, 40]; prefer separate windows using Konsole's native option if supported. A one-off `konsole -e ...` does not define later tab behavior.

Use Konsole's native **Clone Tab** to open another shell with the current box profile. Ordinary New Tab uses the default profile [54], not necessarily the current box. Do not alter the administrator's global default profile. Document Clone Tab and named-profile selection in `man agy-box-cli`. Verify profile and UID for every box tab/window. A host tab must remain visibly distinct; the managed title format and tab color must be in the actual native Konsole configuration groups. If cross-UID current-directory detection fails, a new tab may start at the box's configured workspace; no custom CWD synchronization is required.

Ordinary launch requires no repeated sudo authentication. Use one fixed root-owned launcher with narrowly scoped passwordless sudo authorization for the designated operator. Validate the immutable ID and fixed action internally, reject unexpected arguments, derive all privileged parameters from root-owned configuration and use trusted absolute executable paths and a sanitized environment. Do not expose arbitrary root `systemd-run`, `nsenter`, `ip`, shell commands, UIDs, environment or filesystem paths. Desktop files and caller-provided profile data are not authorization inputs; sudoers globs alone do not validate arguments.

### 9.2 AGY executable and upgrades

Use one production binary at `/usr/local/bin/agy`, root-owned and mode `0755`, with a root-owned parent directory. Google documents the default administrator-local installation under `~/.local/bin/agy`, `agy update`, and the background update opt-out [41, 42, 43]. The updater needs directory write permission; merely owning the executable is insufficient for atomic replacement. Set `AGY_CLI_DISABLE_AUTO_UPDATE=true` in box launch environments, not `/etc/environment`. Preserve the administrator's normal update behavior. In managed box shells, `agy` checks the native private persistent collection before executing the production binary with the original arguments, current working directory, terminal and exit status. Standalone help and version requests need no credential access. The protected absolute vendor path remains available for explicit native diagnostics. No manager-owned updater, downloader or version-management daemon.

Manual update procedure: update the administrator-local AGY using supported tooling (never run AGY or its installer as root); verify candidate version/provenance and its behavior with disposable test state; acquire the global mutation lock against activation and transfer; stop affected production AGY runtimes with authorization; retain the old binary and, where a migration could alter state, take a protected backup of affected AGY data; promote the candidate using a same-filesystem temporary file, correct owner/mode/SELinux context and atomic rename. Do not promote from a mutable, unverified user-controlled path with unchecked privileged operations. Validate launch, login persistence, conversation listing/resume and the normal transfer workflow. Do not require a repeated portability experiment for each unchanged storage format. Roll back the binary only when the data format remains compatible; otherwise restore compatible state from the protected pre-upgrade backup with explicit acknowledgement of post-upgrade changes. Document this manual procedure; no new backup scheduler.

### 9.3 Persistent state and lifecycle

Use small root-owned configuration files as canonical state; per-box runtime state comes from actual OS resources, not a separate database. Use a standard-library-readable format (TOML is acceptable; avoid a writer dependency if a simple deterministic representation suffices). Configuration and data layout:

```text
/etc/agy-box-cli/config.toml
/etc/agy-box-cli/wireguard.conf
/etc/agy-box-cli/boxes/<id>.toml
/run/agy-box-cli/                  runtime resources and locks
/var/lib/agy-box-cli/              protected recovery/retained data
/home/agy-box-<id>/                private user data
/srv/projects/                     configurable shared workspace
```

| Operation | Required outcome |
|---|---|
| Create | Validate inputs; provision only owned resources; roll back or mark recoverable incomplete creation |
| Open | Initialize gateway and box lazily; verify enforcement; allow offline shell only if enforcement is intact |
| Close terminal | Other tabs and correctly detached work survive; ordinary terminal-bound jobs may terminate |
| Stop | Stop all box-owned runtime processes including keyring, browser and container helpers; preserve home |
| Reboot | No boxes autostart; reconstruct runtime on next open; retain credentials, profiles, configuration |
| Delete | Ask retain vs purge every time; stop runtime; preserve shared data and shared GitHub token |
| Uninstall | Remove manager-owned runtime/launchers/authorization rules; preserve data by default; no unsafe orphan launch path |

Use systemd cgroups and explicit dependencies for runtime cleanup. Standard systemd transient services have their own process lifetime; `ExitType=cgroup` exists for services with surviving children [14, 44]. Test detached tasks (e.g. tmux) rather than promise survival for ordinary foreground jobs. Do not delete namespace references while processes still use them. Use a single global root-owned management mutation lock for create, activation, relay changes, stop, transfer, deletion and central AGY upgrades. Do not hold it for the lifetime of a terminal. Every activation path honors durable incomplete-operation state; automatic restart must not reopen an excluded runtime during transfer or teardown. Keep runtime locks in `/run` and durable operation records in `/var/lib/agy-box-cli`; do not unlink a lock inode that may be held by another process. Recover interrupted mutations before allowing launch. Write configuration atomically, flush durable changes, and restrict cleanup to verified manager-owned resources. Never derive privileged deletion paths from mutable user input.

Retained private data must be inaccessible to newly allocated UIDs. Reserve the account UID/GID and subordinate UID/GID ranges while retained private data or shared files depend on numeric ownership. Do not reclaim IDs automatically. Release them only after ownership is safely resolved or explicitly archived/reassigned under protected storage. A retained account is inactive and cannot launch. Before permanent deletion, confirm the exact box and private-data scope; never follow links into the project root. Preserve shared file ownership/access or perform an explicitly authorized reassignment. No implicit purge, shared credential revocation or deletion of other boxes.

Package for Fedora using native installation conventions (RPM preferred). Installation/uninstallation must not remove or overwrite the legacy agy-box installation or its data without explicit migration authorization. Document the manual migration/recovery path, not a new migration service. Test with SELinux enforcing on the actual Fedora release and installed kernel/systemd/KDE versions.

## 10. Diagnostics and operational policy

`list` shows configured relay, observed public exit (when verified), runtime state and network state separately. Use `STOPPED`, `STARTING`, `RUNNING`, `ERROR` for lifecycle and `ONLINE`, `OFFLINE`, `UNVERIFIED` for connectivity; an unsafe boundary is an activation error, not merely offline. Derive lifecycle from OS state. Show `ONLINE` as the result of a successful bounded connectivity check performed by the current command; otherwise show a timestamped last observation, `UNVERIFIED` when current availability is unknown, or `OFFLINE` for a known failure. Do not claim a healthy connection from a stale WireGuard handshake alone.

`doctor` identifies the failed layer: user/permissions, runtime boundary, firewall, gateway, relay, DNS, exit verification, host Mullvad interaction, browser/keyring, GitHub, AGY version/metadata, workspace or incomplete transaction. It reports corrective actions without performing repairs by default; it must block an affected external path when it detects an incorrect or colliding exit, and report that safety action. Local journal entries contain operation, box ID, component, result/error and correlation information; exclude token material, private keys, authorization URLs, conversation contents and DNS query logging. Keep interactive application output on the PTY; do not journal terminal transcripts. No application telemetry, periodic remote monitoring or resource quotas. Report enforcement, observed availability and verification time separately. At activation use a trusted probe through the transparent path before ordinary sessions start; for diagnostics verify the actual application path under the box identity. A gateway-only SOCKS5 probe is not a substitute.

## 11. Release verification matrix

All rows are mandatory unless explicitly conditional. Validate the actual application on the target workstation with two boxes. Record installed component versions, expected/observed results and relevant sanitized evidence. Use controlled packet captures and independent test endpoints for network isolation, not only an IP-check website. Use disposable fixtures for destructive operations. Documentation and operator observations establish particular mechanisms and workflows, not successful product integration. No placeholders, disabled mandatory features or simulated success in the operator release.

| Gate / ID | Pass criterion |
|---|---|
| G1 / NET-01 | Two boxes use one registered WireGuard key and distinct verified SOCKS5 exits concurrently. Ordinary curl without proxy variables, AGY, Git and Chromium use the assigned exit. Actual proxy path supports sustained streaming, downloads and normal development. |
| G1 / NET-02 | Inspect ingress/interception, worker egress and deny rules. Kill a worker, remove the tunnel route/interface, block a proxy and reassign a relay; no unencrypted/direct egress, no old-exit fallback. Other healthy box survives individual relay failure. |
| G1 / NET-03 | Test glibc NSS, Go/native DNS, local resolver TCP/UDP, hardcoded external UDP, IPv6, QUIC, host/other-box/private destinations and alternate proxy endpoints; no bypass. Resolver TLS requests use the assigned exit; TLS failure has no fallback. Local services work. |
| G1 / NET-04 | Desktop Mullvad disconnected/connected, relay switch, reconnect, lockdown and firewall reload: verify independent encrypted box transport and distinct exits; ordinary desktop lockdown remains enforced. Safe offline behavior on incompatibility is required but does not pass independent availability. Verify manager cleanup leaves desktop policy intact. |
| G2 / EXEC-01 | Verify effective UID, network and mount views, runtime paths and cgroup for shells, children, private bus, keyring/activation helpers and browser; no inherited host secrets or host-network descriptors. Native AGY sandbox/auto mode works. |
| G2 / EXEC-02 | Attempt unmanaged account activation, alternate host IPC, resolver and engine access as box user; no alternate egress or arbitrary privileged launch. Box and subordinate IDs cannot alter manager configuration, parent routes/firewall or authorization. |
| G2 / AUTH-01 | Independent Google credentials use the private supported Secret Service mechanism and persist after stop/reboot, subject to normal collection unlock. No silent plaintext fallback or repeated infrastructure sudo. |
| G3 / WEB-01 | Chromium runs as the correct box user, with normal sandbox, restricted display protocols, private persistent profile, secure credential backend and assigned exit. Complete the operator's manual OAuth workflow; clipboard and cookie persistence work, including explicit two-way text transfer between KDE and the selected nested display, other box unchanged, no default terminal or on-screen keyboard. |
| G3 / WEB-02 | Box Chromium accesses its localhost dev server; another box can use the same port; no host/LAN access by default. Display access is safely refreshed after desktop logout/relogin. |
| G4 / DATA-01 | Listing returns ID/title/workspace/modified/status/size for known fixtures, including multiple histories per workspace. An uninitialized box stays free of manager-created AGY state. |
| G4 / DATA-02 | Manager copies the requested ID, brain, optional annotation and identifiable dependencies, reports missing dependencies, preserves source and unrelated state, and supports ordinary destination resumption of the operator-confirmed workflow. No automatic AGY invocation. |
| G4 / DATA-03 | Reject active writes, collision without flag, malformed IDs, unsafe links and corrupt DB. A committed WAL fixture survives copying. Exercise explicit overwrite and interrupted publication/recovery; no mixed old/new state and launch blocked during recovery. |
| G5 / DEV-01 | Node project/global-user install, Python venv/pip, Git clone/pull/push and gh API work without root or fresh GitHub 2FA after authorized provisioning. Shared projects remain normally editable by administrator and both boxes; scoped repair covers restrictive file creation. |
| G5 / DEV-02 | Rootless Podman pull/build/run and local published service work; inspect engine/helper namespaces and cgroups; container DNS and traffic use assigned exit and fail closed on tunnel loss. No host engine, host port or initial-host-network access. Rootless Docker tested only if offered. |
| G5 / AUTH-02 | Verify account and secure GitHub storage; simulate unavailable secure provider without persistent plaintext fallback; refresh the shared credential; delete a box without revoking the others. No secret output. |
| G6 / UI-01 | Native shortcuts, repeated windows and Clone Tab launch the correct profile, UID and network boundary; ordinary host tabs stay distinguishable; no repeated sudo. A safely isolated offline shell opens without live relay/DNS lookup. Interactive create/configure offer named/numbered colors with a default, selectable relays and named box selection; no manual RGB, relay-code or immutable-ID transcription required for normal use. |
| G6 / LIFE-01 | Stop/reopen/reboot, detached work, concurrent management commands and interrupted operations leave no unmanaged runtime or corrupted configuration. No automatic box launch after reboot. |
| G6 / LIFE-02 | Retain and purge decisions preserve unrelated boxes, shared projects and credentials; retained data cannot leak through primary or subordinate ID reuse. Uninstall preserves data and legacy installation. |
| G6 / UPD-01 | Central AGY promotion is serialized with activation and transfer; native updater disabled only for boxes; compatible executable/data recovery verified with disposable state; existing production data remains usable. |
| G6 / SETUP-01 | From a fresh supported Fedora/KDE guest, `bash ./install.sh` alone guides verified native installation, dependency/prerequisite checks, private multiline WireGuard import, approved AGY promotion and creation readiness. Exercise cancel/invalid paste, missing dependency/account/provider, network failure, interrupted/repeated setup, existing custom workspace, retained-state reinstall, native upgrade, uninstall and installation doctor before/after installation and failure. Verify no secrets in argv, environment, traces, output or leftover input; no destructive implicit changes. The same operator workflow must pass on the target workstation, with actual account authorization kept manual. |
| ALL / HOST-01 | All mandatory tests pass with SELinux enforcing on the target Fedora/KDE stack. Verify actual service security domains and relevant AVCs on successful as well as failing native operations, including resolver, proxy, display, keyring and browser paths where applicable. Diagnose relevant AVC denials without disabling enforcement or granting broad exceptions. |

### Implementation sequence

Begin repository development with the CLI contract, native systemd integration, safe configuration and mutation operations, and focused tests. Integrate the preferred gateway topology, DNS, desktop Mullvad coexistence, execution boundary, keyring and browser early. Implement conversation listing/copy, GitHub provisioning, native launchers and lifecycle operations in the same application. Qualify rootless Podman and remaining workflows on the target workstation before operator release.

The gates are acceptance checks, not six separate proof projects or a prerequisite to writing any code. Reuse fixtures and environments; do not build a parallel prototype application or demand repeated demonstrations of operator-confirmed workflows. Add tests or abstractions only where a concrete requirement, observed incompatibility or failure warrants them.

## 12. Evidence and integration status

| Gate | Established basis | Product integration still to verify |
|---|---|---|
| G1 | Documented simultaneous cross-relay SOCKS5 exits and WireGuard namespace semantics; Fedora packages the selected proxy. Independent encrypted transport under desktop lockdown is operator-approved. | Installed proxy compatibility, DNS-over-TLS reachability, distinct observed exits, firewall rules and independent desktop coexistence. |
| G2 | Linux/systemd boundary mechanisms, private IPC and native user namespaces are documented. | Effective Fedora unit/mount policy, private D-Bus activation, UID protections and secure keyring unlock behavior. |
| G3 | Local manual OAuth is operator-confirmed; Chromium profiles and restricted Wayland mechanisms are documented. | Installed compositor integration, browser sandbox, isolated OAuth and cookie/keyring persistence. |
| G4 | Conversation copying is operator-confirmed. Native listing/resume and SQLite backup are documented; a disposable WAL staging/backup fixture recovered committed data in the analysis environment. | Manager metadata extraction, artifact selection and ordinary resumption, explicit overwrite and recovery. No new feasibility proof of basic copying. |
| G5 | Supported GitHub credential commands, current logout semantics, user-local packages and rootless Podman are documented. | Actual token storage/type, rootless runtime placement and shared file permissions. |
| G6 | XDG launchers, Konsole Clone Tab, systemd lifecycle and AGY update controls are documented. | Narrow launch authorization, actual profile behavior, update/recovery and cleanup. |

Do not treat any complete product gate as passed based only on documentation. The approved requirements stand. The exact installed package behavior, including the selected proxy and restricted display integration, must be established during development. If a mandatory behavior cannot be delivered by the approved architecture without a fundamental change, present the concrete evidence and smallest viable options to the operator before changing the requirement.

## 13. Primary references

Primary documentation and relevant upstream source were reviewed through December 4, 2026. Recheck package-sensitive behavior against the installed software. The conversation paths, successful conversation copying and local manual authorization are operator evidence, not a general vendor interoperability guarantee. Upstream development branches do not necessarily match Fedora-packaged releases.

### Networking

1. Mullvad, [Different entry/exit node using WireGuard and SOCKS5 proxy](https://mullvad.net/en/help/different-entryexit-node-using-wireguard-and-socks5-proxy) — simultaneous exits, scope of SOCKS5 multihop.
2. Mullvad, [SOCKS5 proxy](https://mullvad.net/en/help/socks5-proxy) — revised July 30, 2026; proxy addresses, connection checks, cross-relay endpoints.
3. Mullvad, [Server list](https://mullvad.net/en/servers) and [WireGuard on a router](https://mullvad.net/en/help/running-wireguard-router) — published relay/proxy information and private-address resolution.
4. WireGuard, [Routing and network namespaces](https://www.wireguard.com/netns/) — interface birthplace and encrypted socket placement.
5. tun2socks, [Linux examples](https://github.com/xjasonlyu/tun2socks/wiki/Examples), [DNS configuration](https://github.com/xjasonlyu/tun2socks/wiki/DNS-Configuration), [proxy models](https://github.com/xjasonlyu/tun2socks/wiki/Proxy-Models) — transparent traffic, routing-loop precautions and DNS separation.
6. systemd, [nss-resolve](https://www.freedesktop.org/software/systemd/man/latest/nss-resolve.html) and [systemd-resolved](https://www.freedesktop.org/software/systemd/man/latest/systemd-resolved.service.html) — host resolver IPC.
7. Linux, [network_namespaces(7)](https://man7.org/linux/man-pages/man7/network_namespaces.7.html), [unix(7)](https://man7.org/linux/man-pages/man7/unix.7.html) — network/abstract socket isolation and pathname socket behavior.
8. NLnet Labs, [unbound.conf](https://unbound.docs.nlnetlabs.nl/en/latest/manpages/unbound.conf.html) — TLS forwarder, certificate name, fixed address and fallback controls.
9. Cloudflare, [DNS over TLS](https://developers.cloudflare.com/1.1.1.1/encryption/dns-over-tls/) — fixed endpoint addresses and TLS authentication name.
10. Mullvad, [Shutting down our public encrypted DNS servers and sponsoring Quad9 instead](https://mullvad.net/en/blog/2026/9/3/shutting-down-our-public-encrypted-dns-servers-and-sponsoring-quad9-instead) — September 3, 2026 announcement, November 2 shutdown deadline.
11. Linux, [ip-netns(8)](https://man7.org/linux/man-pages/man8/ip-netns.8.html) — namespace inheritance, per-namespace resolver bind mounts.
12. systemd, [systemd.exec](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html) — `NetworkNamespacePath`, mount restrictions and runtime directories.
13. Mullvad, [Split tunneling with Linux (advanced)](https://mullvad.net/en/help/split-tunneling-with-linux-advanced) — documented packet/connection marks; exact installed firewall still requires testing.
14. systemd, [systemd-run](https://www.freedesktop.org/software/systemd/man/latest/systemd-run.html) — transient services and PTY execution.
15. systemd, [pam_systemd](https://www.freedesktop.org/software/systemd/man/latest/pam_systemd.html) — user manager and runtime directory creation.

### Browser and AGY data

16. Google, [Installation and authentication](https://antigravity.google/docs/install?tab=cli) — keyring sign-in and manual authorization-code workflow; GNOME, [libsecret](https://gnome.pages.gitlab.gnome.org/libsecret/migrating-libgnome-keyring.html) — collection unlocking.
17. Chromium, [User data directory](https://chromium.googlesource.com/chromium/src/+/HEAD/docs/user_data_dir.md) — Linux profile paths and overrides.
18. Wayland, [Client API](https://wayland.freedesktop.org/docs/html/apb.html) — absolute display socket and connected descriptor.
19. Weston, [Running Weston](https://wayland.pages.freedesktop.org/weston/toc/running-weston.html) — nested Wayland backend.
20. Chromium, [Linux password storage](https://chromium.googlesource.com/chromium/src/+/HEAD/docs/linux/password_storage.md) — secure backend selection and fallback; verify current build behavior.
21. Google, [Managing conversations](https://antigravity.google/docs/cli/conversations/) — listing fields, active/idle protection, resume IDs and compaction.
22. Google, [Resume command](https://antigravity.google/docs/cli/commands/resume) — workspace grouping and session cache.
23. Google, [CLI reference](https://antigravity.google/docs/cli/reference) — conversation-related commands and settings.
24. SQLite, [Online Backup API](https://sqlite.org/backup.html) — consistent database snapshot.
25. SQLite, [Write-ahead logging](https://www.sqlite.org/wal.html) — committed WAL data and concurrency limitations.

### Development and lifecycle

26. Linux, [acl(5)](https://man7.org/linux/man-pages/man5/acl.5%40%40acl.html) — default ACL and creation-mode interaction.
27. Git, [git-config](https://git-scm.com/docs/git-config) — `core.sharedRepository`, `safe.directory`, URL rewriting.
28. npm, [Resolving global installation permission errors](https://docs.npmjs.com/resolving-eacces-permissions-errors-when-installing-packages-globally/) — user-local prefix.
29. Python, [venv](https://docs.python.org/3/library/venv.html) — isolated, non-portable virtual environments.
30. Podman, [podman(1)](https://docs.podman.io/en/v5.8.3/markdown/podman.1.html) — rootless users, subordinate IDs, storage.
31. Podman, [podman-network](https://docs.podman.io/en/stable/markdown/podman-network.1.html) — pasta default and interface selection.
32. Podman, [podman-create](https://docs.podman.io/en/stable/markdown/podman-create.1.html) — network namespace modes.
33. Linux, [newuidmap(1)](https://man7.org/linux/man-pages/man1/newuidmap.1.html), [user_namespaces(7)](https://man7.org/linux/man-pages/man7/user_namespaces.7.html) — delegated UID mappings and capability boundaries.
34. GitHub CLI, [gh auth token](https://cli.github.com/manual/gh_auth_token) — existing token retrieval.
35. GitHub CLI, [gh auth login](https://cli.github.com/manual/gh_auth_login) — stdin token, scopes and storage fallback.
36. GitHub CLI, [gh auth setup-git](https://cli.github.com/manual/gh_auth_setup-git) — Git credential integration.
37. GitHub CLI, [gh auth logout](https://cli.github.com/manual/gh_auth_logout) — current revocation semantics and local-only option.
38. freedesktop.org, [Desktop Entry Specification](https://specifications.freedesktop.org/desktop-entry/latest-single/) — Exec quoting and launchers.
39. KDE, [Konsole profiles](https://docs.kde.org/stable_kf6/en/konsole/konsole/profiles.html) — stored command and appearance.
40. KDE, [Konsole command-line options](https://docs.kde.org/stable_kf6/en/konsole/konsole/command-line-options.html) — profile and tab selection.
41. Google, [CLI getting started](https://antigravity.google/docs/cli-getting-started) — installation location.
42. Google, [CLI troubleshooting](https://antigravity.google/docs/cli/troubleshooting/) — updater locks, directory permissions and disable variable.
43. Google, [CLI reference](https://antigravity.google/docs/cli/reference) — supported `agy update` subcommand.
44. systemd, [systemd.service](https://www.freedesktop.org/software/systemd/man/latest/systemd.service.html) — cgroup lifetime and process supervision.

### Additional implementation references

45. Fedora, [redsocks package](https://packages.fedoraproject.org/pkgs/redsocks/redsocks/) — packaged transparent proxy availability.
46. redsocks, [upstream repository](https://github.com/darkk/redsocks) — transparent TCP redirection and maintenance notice.
47. Quad9, [Service deactivation in France](https://quad9.net/news/blog/quad9-service-deactivation-in-france/) — November 24, 2026 provider restriction.
48. Google, [AGY execution modes](https://antigravity.google/docs/cli/modes/) — native sandbox and user namespace requirements.
49. KDE, [KWin Wayland server source](https://github.com/KDE/kwin/blob/master/src/wayland_server.cpp) — restricted-interface filtering.
50. Wayland, [Security context protocol](https://wayland.app/protocols/security-context-v1) — restricted client context; installed support requires validation.
51. systemd, [systemd.resource-control](https://www.freedesktop.org/software/systemd/man/latest/systemd.resource-control.html) — cgroup delegation and subgroup placement.
52. GitHub CLI, [credential configuration source](https://github.com/cli/cli/blob/trunk/internal/config/config.go) — credential storage fallback.
53. GitHub CLI, [token handling source](https://github.com/cli/cli/blob/trunk/pkg/cmd/auth/token/token.go) — copied access-token refresh/expiration behavior.
54. KDE, [Konsole command reference](https://docs.kde.org/stable_kf6/en/konsole/konsole/commandreference.html) — New Tab and Clone Tab behavior.
