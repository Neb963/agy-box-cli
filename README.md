# agy-box-cli

A small, native Fedora CLI for managing persistent Antigravity CLI development identities: separate Linux users and private application state, one shared Mullvad WireGuard connection with distinct exit relays, native desktop launchers, a shared workspace, and explicit conversation transfer.

Target: Fedora 43 x86_64, KDE Plasma Wayland, SELinux enforcing. See [the specification](SPEC.md) for requirements, scope, and acceptance criteria.

## Status

P01–P06 identity, network, execution and desktop Mullvad coexistence foundations have passed development qualification, including installed execution and actual credential-free Mullvad lockdown on Fedora 43 with SELinux enforcing. P07 adds a private native D-Bus session and GNOME Keyring per active identity, with real encrypted storage and locked restart/unlock qualified in Linux and installed Fedora userspace. Authenticated provider/desktop states, graphical credential prompts and subsequent provisioning phases remain pending. Identities are locked, expired and non-login; the operator can launch only through the managed execution boundary. Development RPMs are CI fixtures, not releases. Do not install intermediate development commits.

The intended installation is one native RPM installation followed by `agy-box-cli init`. Exact commands and the manual will accompany a qualified package.

## Development

- [Agent instructions](AGENTS.md)
- [Implementation phases](phases.md)
- [Current work and resume point](todo.md)
- [CI guidelines](ci-guidelines.md)
- [Project knowledge](memory.md) and [reusable lessons](learned.md)

Use the active phase and GitHub Actions evidence to resume work. Development checkpoints are not release artifacts. The software license remains an owner decision.

Development behavior (CI only): `sudo agy-box-cli init --operator USER --workspace /srv/projects` creates a dedicated new workspace. For an existing workspace, `--approve-workspace` approves changing its root ACL/group; add `--repair-existing` to explicitly approve a one-time recursive repair of that selected tree. Repair never follows symlinks or nested mounts and refuses special or multiply linked files. Choose a directory whose ancestors allow box traversal; unrelated ancestors are not changed. Default ACLs do not override restrictive modes imposed by programs; repeat the explicitly approved scoped repair only when needed. The operator's numeric ACL grants access even before a new login picks up group membership. `create --name NAME --color '#RRGGBB' --relay RELAY` provisions an identity but exits 3 while credential and desktop provisioning remain incomplete; `create --resume ID` resumes a durable interrupted creation. `list` distinguishes pending and identity-ready records; `config BOX --name/--color/--relay/--workdir` changes metadata without recreating the identity. P04 adds declarative WireGuard import via `init --wireguard FILE`, relay catalog validation and authenticated DNS. P05 adds `agy-box-cli open ID` through the operator-only fixed sudo launcher (immutable ID for passwordless use), and `sudo agy-box-cli stop BOX` for owned runtime teardown. P06 adds independently routed, narrowly scoped encrypted WireGuard transport with live desktop Mullvad mark discovery, fail-closed routing and owned cleanup. P07 starts a private bus and Secret Service in the existing execution boundary, shared by tabs; `open` reports collection readiness and `doctor` reports credential-service availability. Stop preserves encrypted home data; reopen requires normal native unlock when locked. Development tests use synthetic peers and secrets and actual credential-free desktop daemon states, not authenticated Mullvad or Google credentials. Graphical unlocking, browser and GitHub provisioning and full release qualification remain pending; do not install this intermediate package on the workstation.
