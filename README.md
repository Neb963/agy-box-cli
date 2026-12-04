# agy-box-cli

A small, native Fedora CLI for managing persistent Antigravity CLI development identities: separate Linux users and private application state, one shared Mullvad WireGuard connection with distinct exit relays, native desktop launchers, a shared workspace, and explicit conversation transfer.

Target: Fedora 43 x86_64, KDE Plasma Wayland, SELinux enforcing. See [the specification](SPEC.md) for requirements, scope, and acceptance criteria.

## Status

P02 identity foundation is under development. Identities are locked, expired and non-login; all launch operations refuse until the execution and network boundary is implemented. Development RPMs are CI fixtures, not releases. Do not install intermediate development commits.

The intended installation is one native RPM installation followed by `agy-box-cli init`. Exact commands and the manual will accompany a qualified package.

## Development

- [Agent instructions](AGENTS.md)
- [Implementation phases](phases.md)
- [Current work and resume point](todo.md)
- [CI guidelines](ci-guidelines.md)
- [Project knowledge](memory.md) and [reusable lessons](learned.md)

Use the active phase and GitHub Actions evidence to resume work. Development checkpoints are not release artifacts. The software license remains an owner decision.

P02 development behavior (CI only): `sudo agy-box-cli init --operator USER --workspace /srv/projects` creates a dedicated new workspace. For an existing workspace, `--approve-workspace` approves changing its root ACL/group; add `--repair-existing` to explicitly approve a one-time recursive repair of that selected tree. Repair never follows symlinks or nested mounts and refuses special or multiply linked files. Choose a directory whose ancestors allow box traversal; unrelated ancestors are not changed. Default ACLs do not override restrictive modes imposed by programs; repeat the explicitly approved scoped repair only when needed. The operator's numeric ACL grants access even before a new login picks up group membership. `create --name NAME --color '#RRGGBB' --relay RELAY` reserves an identity but exits 3 until later provisioning is implemented; `create --resume ID` resumes a durable interrupted creation. `list` distinguishes pending and identity-ready records; `config BOX --name/--color/--relay/--workdir` changes metadata without recreating the identity. Relay catalog validation is P04. Actual execution, credentials, desktop and VPN setup remain unavailable; do not install this intermediate package on the workstation.
