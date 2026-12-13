# agy-box-cli

A small, native Fedora CLI for managing persistent Antigravity CLI development identities: separate Linux users and private application state, one shared Mullvad WireGuard connection with distinct exit relays, native desktop launchers, a shared workspace, and explicit conversation transfer.

AGY Box CLI supports Fedora 43 and Fedora 44 x86_64 with KDE Plasma Wayland and SELinux enforcing. Each version has its own native RPM and acceptance bundle. Fedora 43 reached Fedora end of life on December 2, 2026. Its installer uses Fedora's official archive and verifies package signatures. Fedora 44 is still within Fedora's support lifecycle. Production release remains subject to workstation acceptance and owner authorization. [Specification](SPEC.md) · [Fedora 43 lifecycle](https://bodhi.fedoraproject.org/releases/F43) · [Fedora 44 lifecycle](https://bodhi.fedoraproject.org/releases/F44)

## Status and installation

Development is tracked in [phases.md](phases.md). Use only the exact qualified acceptance or owner-approved release bundle, never an intermediate CI RPM or raw source checkout. P17 acceptance and the software license decision are still pending.

Download the complete approved bundle for the Fedora version reported by `cat /etc/fedora-release` and extract it into a private directory. In your ordinary Fedora KDE Wayland administrator session, run:

```bash
bash ./install.sh
```

Choose **Install**. The script verifies the pinned RPM and qualification provenance, resolves native dependencies with DNF, and guides setup. Paste the entire dedicated Mullvad WireGuard configuration when prompted; input is hidden. Finish the paste with a line containing `END`, or cancel with `CANCEL` or Ctrl-C. Choose the shared workspace, approve scoped permissions if necessary, and authorize reuse of your native GitHub account. The installer uses your existing administrator-local AGY or offers Google's supported installer as your ordinary user, then asks approval for the exact shared executable. Native GitHub browser authorization remains under your control.

When installation doctor reports ready, run `agy-box-cli` and choose Create. Enter a box name, choose a named/numbered color (or accept the default), filter the available exits by location or relay ID, and select a relay. Existing box names and numbers are selectable; no hex color or immutable ID transcription is required. Native keyring prompts remain explicit; incomplete boxes cannot launch. A failed exit is reported independently from credential provisioning and can be corrected explicitly using Resume create.

Run the same installer again for **Update**, **Uninstall (retain all data)**, or **Installation doctor**. Updating requires approval before stopping work; retained configuration, identities, workspace, credentials and private homes are not purged. Repeat Install to resume an interrupted setup or restore a retained installation. The direct script actions are `install`, `update`, `uninstall`, and `doctor`.

On Fedora 43, choose **Update** with the Fedora 43 bundle to keep using your existing installation. After upgrading Fedora itself to version 44, choose **Update** with the Fedora 44 bundle. The RPM transition keeps existing boxes and their data, including when both RPMs come from the same source revision.

For advanced recovery, direct CLI commands remain available. Existing workspace permission changes require `--approve-workspace`; `--repair-existing` explicitly approves recursive repair within that tree only. To change the authenticated DNS upstream or WireGuard entry, stop managed runtimes first. Do not copy secret configuration into logs or issue reports.

### Commands and diagnostics

| Direct command (prefix management commands with `sudo`) | Purpose |
| --- | --- |
| `init [--operator USER] [--workspace PATH] [--wireguard FILE]` | Initialize or verify configuration; explicit workspace/DNS options above |
| `create --name NAME [--color COLOR] --relay RELAY [--workdir PATH]` | Provision; interactive missing fields are prompted |
| `create --resume ID [--relay RELAY --confirm]` | Resume interrupted identity creation or explicitly correct its exit |
| `list` / `relays` | List identities / supported relay catalog (relays does not require sudo) |
| `open BOX` / `desktop-open BOX` | Operator-only terminal / native graphical shortcut |
| `config BOX [--name NAME] [--color COLOR] [--relay RELAY] [--workdir PATH]` | Show or modify metadata; relay reassignment requires `--confirm` and stops affected runtime |
| `conversations BOX` | Read-only native conversation metadata |
| `copy SRC DST ID [--plan] [--overwrite] [--allow-incomplete]` / `copy --recover` | Review, copy and recover a selected conversation |
| `auth refresh BOX` | Reprovision authorized GitHub credential |
| `stop BOX` | Stop owned processes, display and network resources |
| `delete BOX --retain` / `delete BOX --purge --confirm ID` | Explicit retirement decision; no destructive noninteractive default |
| `doctor [BOX]` | Inspect host and selected/all box layers; fail closed on detected unsafe exit |
| `agy-binary promote/rollback/resume` | Explicit shared executable maintenance (see below) |
| `--help`, `--version`, `man agy-box-cli` | Reference |

Management commands accept an immutable ID or unique display name. Passwordless open and desktop launch also accept names from valid local shortcuts. When a shortcut is missing or stale, use the immutable ID. The launcher checks that ID against protected configuration. For example, `agy-box-cli open '日本語'` resolves the local shortcut for that name. In the menu, use `#2` for row 2 or `name:2` for the box named 2 when the choice is ambiguous.

Exit 0 means the command completed. A completed `doctor` report can contain failed checks. `setup-status --check` and the installer doctor return 3 for incomplete readiness. Exit 2 means invalid syntax and exit 3 means managed failure or refusal. Interactive shells can return their own exit status. `list --json` returns the selection keys `id`, `name`, `color`, `relay`, `provisioning`, `creation_pending`, and `runtime`. Use the text list and doctor for network and exit evidence.

`list` separates runtime (STOPPED, STARTING, RUNNING, ERROR), connectivity (OFFLINE or UNVERIFIED for historical/unknown evidence), last observed public IPv4, verification/observation epoch timestamps, enabled path and provisioning state. Only a fresh bounded check in the current command can report ONLINE. `doctor` checks the actual application UID, namespace and private mounts for an already enabled path; it does not start a stopped box or re-enable a blocked path. It checks host guard, gateway, relay/proxy, resolver, observed exit, desktop Mullvad route, identity, workspace, display, credential service, GitHub provisioning and offline AGY version/metadata. PRESENT_UNVERIFIED and provisioned state are not proofs of a current graphical session or real account login. A detected incorrect/colliding exit blocks affected paths; explicitly correct the issue and reopen. Follow the layer-specific ACTION column; no automatic administrative repair is performed. Inspect local fixed-field management events with `sudo journalctl -t agy-box-cli`. Never publish raw native logs, provider configuration, tokens, authorization URLs or private data.

### Migration from legacy agy-box

The RPM and init do not adopt or remove legacy containers, users, home directories, configuration, VPN resources or workspaces. Save work and stop old workloads using their own documented controls. Take private backups preserving numeric ownership, modes, ACLs and SELinux labels before migration. Choose/approve the existing shared project root explicitly, import a separate dedicated key and create fresh managed identities. Authenticate through each application's supported native flow. Do not transplant legacy keyrings, tokens, browser profiles, UID reservations or arbitrary state into a new identity. For conversations already available in two native managed identities, use the supported stopped-runtime transfer below; other legacy data needs operator-approved, version-compatible manual migration, not an automatic import. Preserve legacy resources until the new candidate is accepted. Final removal of this RPM does not delete them.

## Development

- [Agent instructions](AGENTS.md)
- [Implementation phases](phases.md)
- [Current work and resume point](todo.md)
- [CI guidelines](ci-guidelines.md)
- [Project knowledge](memory.md) and [reusable lessons](learned.md)

Use the active phase and exact-SHA GitHub Actions evidence to resume work. Development checkpoints are not release artifacts.

### Shared AGY maintenance

The administrator updates the existing local installation with supported Google tooling as an ordinary user (never run AGY or its installer as root). The manager does not download, run, or update AGY automatically. Before promoting a candidate, verify its provenance, run its version command and validate it with disposable test state under an unprivileged identity. Calculate the SHA-256 of those exact bytes with `sha256sum "$HOME/.local/bin/agy"`. Do not promote an untrusted executable. The administrator's normal local installation and update behavior remain unchanged.

1. Save work and explicitly stop **every** managed box with `sudo agy-box-cli stop BOX`. An interrupted runtime or incomplete creation must be recovered first. Keep boxes stopped through the maintenance window. Before a potentially incompatible migration, take a protected backup of the affected private AGY data, including databases and accompanying WAL files, while the runtimes are stopped. Use a root-only backup location outside the workspace; preserve numeric ownership, modes, ACLs and SELinux labels. Do not copy real data to CI, shared directories or logs.
2. Run `sudo agy-box-cli agy-binary promote --sha256 APPROVED_DIGEST`. The manager reads the designated administrator's local file as that administrator, verifies the staged bytes, retains the previous binary privately in `/var/lib/agy-box-cli/agy.previous` (0600), and atomically publishes root-owned `/usr/local/bin/agy` (0755) with the canonical SELinux label. The global mutation lock excludes activation and other concurrent mutations. An interrupted update blocks activation until `sudo agy-box-cli agy-binary resume` completes the recorded transaction. Never remove the intent manually.
3. When release-qualified, reopen boxes and verify version, login persistence, conversation listing/resume and normal conversation transfer. For rollback, stop every box again and verify the data remains compatible with the earlier executable. If not, restore the compatible protected backup first, explicitly accounting for any post-upgrade changes; the manager never silently overwrites AGY state. Verify the retained binary's hash using `sudo sha256sum /var/lib/agy-box-cli/agy.previous`, then run `sudo agy-box-cli agy-binary rollback --sha256 APPROVED_PREVIOUS_DIGEST --compatible-state`. Rollback uses the same durable transaction and retains the replaced binary. This acknowledgement is not proof of data compatibility; the operator must establish it. No automated backup or migration scheduler exists.

Box shell environments put the shared AGY first on PATH and disable its automatic updater only inside the box. npm global installs use the private `~/.local` prefix and private cache; use `npm install --global PACKAGE` without sudo. Use `python3 -m venv ~/.local/venvs/PROJECT`, activate that environment, and install with its `python -m pip`; pip requires an active virtual environment. Private caches and environments stay in the box home. Use project-local npm installs normally, never run package installation as root, and treat any project-local Python environment as shared data rather than portable state. For restrictive workspace creation, repair only the approved project root as described above; do not recursively change unrelated directories or private homes.


### Native desktop

Click a box's generated AGY shortcut in KDE. It opens that box's named Konsole profile in a dedicated restricted Weston Wayland window. The managed profile uses the box's name, tab color and readable terminal palette; the nested display does not launch a separate Weston terminal or on-screen keyboard. Use Konsole **Clone Tab** for additional box tabs; New Tab uses the administrator's ordinary default profile.

Ordinary copy/paste works between the box terminal and browser (Konsole Ctrl+Shift+C / Ctrl+Shift+V, browser Ctrl+C / Ctrl+V). To move text across the KDE boundary, copy normally on the source display, click the appropriate clipboard icon at the top-left of the selected box window, then paste normally on the destination. The blue down-arrow imports the system clipboard into this box; the green up-arrow exports this box's clipboard to KDE. The controls have direction-specific tooltips. Transfers are explicit and text-only, up to 4 MiB; empty or failed reads do not clear the destination. No background mirroring or other-box transfer occurs. The trusted display service uses KWin’s native ext-data-control protocol for the KDE endpoint and Fedora's wl-clipboard clients only for Weston; no host focus-policy change is required. The installed native client is inaccessible to box workloads.

Box applications do not receive the parent KWin socket or host session bus. Weston's native private shell/input-method interfaces and capture authorization are checked in the enforcing guest; the local input-panel surface role is scoped to the nested display. Use the ordinary host desktop for unrelated administrator work. Reopen the shortcut after desktop relogin to reestablish the display; ordinary isolated shells can still open without graphics. Stop the box to close its nested display and all owned workloads.

The qualified Fedora RPM requires libsecret 0.21.8.2 or newer. The native installer resolves this dependency; an older Fedora GnuTLS-backed libsecret can intermittently fail encrypted Secret Service operations even with the correct unlocked keyring. Installation doctor checks the dependency; no plaintext or alternate-provider fallback is permitted.

In the cloned box tab run `chromium` (the Fedora executable is `chromium-browser`). The box-only launcher requests native Wayland and GNOME libsecret, checks the actual private provider, invokes the normal collection initialization/unlock prompt through libsecret if needed, and refuses an unconfirmed Chromium secure backend. The installed Chromium's native secure-key initialization metric is checked using a narrowly scoped, transient startup trace in its private runtime. There is no debug endpoint, page automation, secret retrieval or global policy. Enter credentials only after the terminal confirms the backend; optional command-line URLs are restricted to loopback previews. No browser profile is initialized by the manager, no sandbox-disabled flags or profile overrides are accepted, and no global Chromium policy is installed. Paste AGY's authorization URL manually inside the nested window; local previews use the box loopback. The administrator's browser and default terminal profile are unchanged.

Chromium retains its own native profile-lock protection. If the workstation hostname changes between launches, Chromium may report that its profile belongs to another computer. Confirm that no other browser or computer uses that profile, follow Chromium's own recovery dialog, and if necessary run the box's `chromium` launcher again; wait for its secure-backend confirmation before entering credentials. The manager does not remove Chromium profile locks.


### GitHub provisioning

Initialize/import the WireGuard tunnel before creating a box. The designated administrator must already have an authorized `gh` login for github.com in the normal private configuration. `sudo agy-box-cli create --name NAME --color '#RRGGBB' --relay RELAY` creates the identity, checks the assigned exit, initializes or unlocks the private keyring through its native Wayland prompt when required, and provisions GitHub without another GitHub login. The manager reads the administrator's current access token through a private pipe, never copies a host credential directory or refresh token, and verifies the native destination secure-storage result. Incompatible token types/scopes, an unavailable provider or plaintext fallback leave creation explicitly incomplete; resolve the problem and run `sudo agy-box-cli auth refresh BOX`. If identity allocation itself failed, use `sudo agy-box-cli create --resume ID`. An interrupted runtime can be recovered with `sudo agy-box-cli stop BOX`, including a published incomplete identity.

The per-box Git configuration uses the authorized account's author details (administrator's configured name/email, or verified GitHub login/noreply email if absent), GitHub-only HTTPS credentials and GitHub-only SSH-to-HTTPS URL rewriting; shared remotes are unchanged. GitHub provisioning is not a continuous online/expiry check. Refresh stale copies with `auth refresh BOX` after the administrator has restored their existing login. A copied access token shares its permissions, expiration and revocation; an administrator refresh can invalidate the copy. Never use ordinary `gh auth logout` in a box: supported modern versions may revoke the shared OAuth token. Local deletion uses native local-only removal, never remote revocation. No fresh GitHub 2FA is automated.


### Conversation transfer and recovery

Stop both boxes explicitly (`sudo agy-box-cli stop BOX`) before copying.
Choose Copy from the menu, pick a stopped source and select a recent history.
Complete copies without collisions start immediately. If old artifacts will
be replaced, the CLI shows the collision list and asks once. An incomplete
copy requires acknowledging the actual missing dependencies. The destination
must already have initialized AGY.

Scripts can review the scope using `sudo agy-box-cli copy SRC DST UUID --plan`.
Use `--overwrite` for reviewed collisions and `--allow-incomplete` for
reviewed omissions. The manager copies the selected artifacts and leaves the
vendor index to AGY.
Resume normally from the reported source workspace using `agy -r ID`.

An interrupted transfer excludes both boxes from launch, configuration and
shared AGY maintenance. Run `sudo agy-box-cli copy --recover`. Before the
durable commit it restores the prior artifact set; after commit it retains the
new data and completes bookkeeping. A committed overwrite reports its matching
private backup directory in both normal output and recovery. Do not manually remove a pending marker or
stage. If recovery refuses, keep both boxes stopped and preserve the state.

An authorized overwrite retains the complete old selected artifact set in
`~/.gemini/antigravity-cli/.agy-box-cli-transfer-<nonce>/old/` in the
**destination** home. The private sibling `manifest.json` records ordered
`ids`, original parent presence and old/new flags. Numeric slots correspond
to, in order, for each ID: `conversations/ID.db`, `ID.db-wal`, `ID.db-shm`,
`ID.db-journal`; then `brain/ID` for each ID; then
`annotations/ID.pbtxt` for each ID. Never mix a database with sidecars from
another version.

To restore a retained backup, first ensure no transfer is pending and explicitly
stop the destination. Using the administrator's authorized local data access,
archive the current selected paths (including all their sidecars) into a separate
private directory on the same filesystem. Review the manifest and verify the
backup is intact before any rename. Move the current selected paths out of their
visible locations, then restore each slot marked `old: true` to its original path;
leave paths marked `old: false` absent. Restore ownership and private permissions
under the destination identity; do not recursively chown an untrusted tree.
Keep the current archive and backup until ordinary native AGY resumption is
verified. Only then deliberately remove the retained backup directory as the
destination identity with the box stopped. Never remove unrelated AGY state or
overwrite the global index. No automatic backup expiry or restore daemon.

The operation is bounded to 128 conversation IDs, 100,000 inspected entries,
16 GiB of staged/exported bytes and ten minutes per worker; a larger operation
is refused before publication or left recoverable. These are safety bounds,
not a storage or box-count limit.


### Rootless development containers

Use the native Fedora `podman` command from an ordinary box terminal, without
`sudo`, a remote engine, a privileged daemon or a separate host user manager.
The box-local runtime supplies cgroupfs, private file events/logs and the native
pasta rootless network default. Containers inherit the invoking delegated
shell service cgroup by default, so native `podman exec` from another box tab
works without migrating across separately delegated systemd services. Container
processes and helpers remain inside the box slice; `stop` accounts for all tabs.
Separate per-container cgroups/resource limits are opt-in (`--cgroups=enabled`)
and require managing that container from its creating service while it lives.
Images and writable storage belong to the box's own home;
run state belongs to its private XDG runtime. Use normal fully qualified image
references, `podman pull`, `podman build`, and `podman run`.

For local preview use e.g. `podman run -p 127.0.0.1:8080:80 IMAGE`, then access
`http://127.0.0.1:8080` from that box. Host-mode networking refers to the box's
parent network namespace, not the workstation. Do not mount host engine sockets
or run a remote engine. No host port publication is provided.

For a deliberately shared container bind mount, use native UID mapping
(`--userns=keep-id`) and, where needed, the crun supplemental group option
`--group-add keep-groups`. Restrict any explicitly authorized shared SELinux
`:z` relabel to the particular project subtree intended for container access.
Never relabel the whole workspace, use `:U` ownership conversion, use a private
`:Z` label on shared projects, or disable SELinux separation. Stop the container
before permission repair. The ordinary approved workspace repair procedure
remains available for restrictive file creation; it does not rewrite user
namespaces or container storage. Do not put private container storage in the
shared workspace.

### Retire, purge, and uninstall

`sudo agy-box-cli delete BOX --retain` stops all owned runtime and removes the active box and its launchers, but preserves the entire private home (including encrypted keyrings). Retired accounts remain locked and cannot launch. `sudo agy-box-cli delete BOX --purge --confirm IMMUTABLE_ID` instead deletes the verified private home; the confirmation must be the exact ID printed by the tool. A later purge of a retained box uses that immutable ID, not its former name. With an interactive terminal, omit the decision to be prompted; noninteractive deletion always requires an explicit decision. Neither operation alters shared projects or revokes the shared GitHub credential. Native primary and subordinate UID/GID allocations remain reserved after either decision; there is deliberately no automatic reclamation or relaunch of retired identities. Use the administrator's authorized local data access or archival procedure for retained data.

Interrupted deletion stays excluded. Repeat the same decision and, for purge, the same exact-ID confirmation. A mount or nested filesystem in a private home is refused before tree deletion; resolve it explicitly as administrator (for example unmount an unrelated bind mount or separately archive an intentional subvolume), then repeat. Never remove the protected retirement record to bypass recovery.

Final RPM erase (`sudo rpm -e agy-box-cli`) stops verified owned workloads, removes generated launchers, the exact managed sudo rule and owned host guard, and keeps private homes, protected configuration, retirement records, numeric accounts and shared data. Per-UID user-manager masks remain for locked reserved identities. Legacy agy-box resources and the shared AGY executable are not removed. Erase refuses incomplete conflicting operations; finish those first, or repeat an interrupted erase. Package upgrades do not execute retirement. Save work and stop managed boxes before routine upgrades; install the verified newer RPM with `sudo dnf upgrade ./agy-box-cli.rpm`. The release number is advanced for the qualification candidate so the native RPM version comparison orders it after the P15 development build. Never downgrade or use a forced reinstall as an upgrade procedure. To reinstall, install the new RPM, then explicitly run `sudo agy-box-cli init --operator ORIGINAL_OPERATOR --workspace ORIGINAL_WORKSPACE` without repair flags. It restores authorization and active launchers, never retires or launches a box automatically. Use normal open afterward. A pending package erase must be completed before reinitialization.
