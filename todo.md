# Current work

**Active phase:** P07 — Private credential environment.

- [x] Native private D-Bus/GNOME Keyring, shared tabs, restricted prompt hook and owned runtime.
- [x] Encrypted native collection and locked restart/unlock; no manager password or Google state.
- [x] Actual provider death, secure storage refusal, isolation and recovery; F/L/U.
- [ ] Verify documentation-only regression and close P07.

Exact tested SHA `c1bc3f9e70297b5837965fe952815063480f1e98`: [CI 56](https://github.com/Neb963/agy-box-cli/actions/runs/47323631121) all four jobs passed (45 fast tests). Native headless PAM unlock fixture replaced incorrect daemon-startup --unlock attempt; no production PAM changes. P09 retains mandatory enforcing Fedora guest, actual GUI prompting and browser qualification. P14 retains reboot lifecycle checks. Actual Google OAuth/AGY persistence operator-only. Next: verify CI for updated README, mark P07 complete and stop before P08.
