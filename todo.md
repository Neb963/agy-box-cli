# Current work

**Active phase:** none.

P07 — Private credential environment COMPLETE. Exact tested code `c1bc3f9e70297b5837965fe952815063480f1e98`: [CI 56](https://github.com/Neb963/agy-box-cli/actions/runs/47323631121) all F/L/U passed (45 fast tests), including actual private native D-Bus/GNOME Keyring pairs in real box boundaries, encrypted synthetic libsecret storage, locked restart/unlock, provider-death refusal and stop/recovery. [Documentation regression CI 57](https://github.com/Neb963/agy-box-cli/actions/runs/47324289491) all four jobs passed on `45a2888a4b17a4f0858f8a4bbaff0beea6076489`. P09 retains mandatory enforcing Fedora guest, actual GUI prompting and browser qualification; P14 retains reboot lifecycle checks. Actual Google OAuth/AGY persistence operator-only as recorded in phases.md.

**Next eligible phase:** P08 — Shared AGY and development baseline. Start only on subsequent operator instruction. Read AGENTS.md, SPEC.md, phases.md, this file and ci-guidelines.md first. No intermediate RPM installation on the operator workstation.
