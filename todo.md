# Current work

**Active phase:** P07 — Private credential environment.

- [ ] One private D-Bus and native Secret Service per active box; all units and activations in existing network/mount/cgroup boundary; shared across tabs.
- [ ] Native encrypted persistent collection with normal unlock; no automatic password, no secret inspection/storage by manager. Restricted GCR prompt activation and Wayland environment hook; explicit unavailable/locked/uninitialized status.
- [ ] Real independent synthetic storage, cross-box/host bus denial, locked/missing provider refusal, stop/restart/unlock/persistence, lifecycle cleanup; F/L/U.
- [ ] P09 retains mandatory actual Fedora guest and GUI prompting/browser integration.

Initial implementation uses two owned transient services, fixed private session config and only the two packaged GCR activation names; shell checks actual private bus socket peer and Secret Service PID, reports collection metadata, and does not launch if backend unavailable. No root keyring reads, Google state changes or unlock password. Added production-path PTY tests for actual bus/keyring process ownership, same-box shared tabs, distinct per-box values and IPC denial, native login keyring unlock and libsecret encrypted persistent storage, locked restart/wrong-password rejection, killed provider/no autoactivation, doctor/launcher refusal and recovery. Added native installed Fedora userspace restart fixture and fast policy/metadata tests; actual GUI remains P09. CI 53 F/U/identity green; L failed first launch before credential services due to a Python local name shadowing runtime.name(). Rename loop variable; exercise actual runtime.prepare/remove in installed U fixture, add bounded native service diagnostics. CI 54 superseded by fix; inspect latest candidate F/L/U, resolve failures.
