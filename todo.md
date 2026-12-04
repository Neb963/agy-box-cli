# Current work

**Active phase:** P07 — Private credential environment.

- [ ] One private D-Bus and native Secret Service per active box; all units and activations in existing network/mount/cgroup boundary; shared across tabs.
- [ ] Native encrypted persistent collection with normal unlock; no automatic password, no secret inspection/storage by manager. Restricted GCR prompt activation and Wayland environment hook; explicit unavailable/locked/uninitialized status.
- [ ] Real independent synthetic storage, cross-box/host bus denial, locked/missing provider refusal, stop/restart/unlock/persistence, lifecycle cleanup; F/L/U.
- [ ] P09 retains mandatory actual Fedora guest and GUI prompting/browser integration.

Initial implementation uses two owned transient services, fixed private session config and only the two packaged GCR activation names; shell checks actual private bus socket peer and Secret Service PID, reports collection metadata, and does not launch if backend unavailable. No root keyring reads, Google state changes or unlock password. Next: inspect service startup and actual native test evidence, add storage/restart/failure tests and U native provider fixture; fix failures before closure.
