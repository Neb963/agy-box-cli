# agy-box-cli

A small, native Fedora CLI for managing persistent Antigravity CLI development identities: separate Linux users and private application state, one shared Mullvad WireGuard connection with distinct exit relays, native desktop launchers, a shared workspace, and explicit conversation transfer.

Target: Fedora 43 x86_64, KDE Plasma Wayland, SELinux enforcing. See [the specification](SPEC.md) for requirements, scope, and acceptance criteria.

## Status

Repository initialization. The application is not yet implemented or installable. Do not install intermediate development commits.

The intended installation is one native RPM installation followed by `agy-box-cli init`. Exact commands and the manual will accompany a qualified package.

## Development

- [Agent instructions](AGENTS.md)
- [Implementation phases](phases.md)
- [Current work and resume point](todo.md)
- [CI guidelines](ci-guidelines.md)
- [Project knowledge](memory.md) and [reusable lessons](learned.md)

Use the active phase and GitHub Actions evidence to resume work. Development checkpoints are not release artifacts. The software license remains an owner decision.
