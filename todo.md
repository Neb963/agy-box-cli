# Current work

**Active phase:** none.

P06 — Desktop Mullvad coexistence COMPLETE. Exact tested code `84b55ce23bbb2adea57ccd9aee98570e8b0c451a`: [CI 51](https://github.com/Neb963/agy-box-cli/actions/runs/47266727780) all F/L/U passed (41 fast tests); [V 11](https://github.com/Neb963/agy-box-cli/actions/runs/47266727617) combined network/DNS/execution/coexistence on SELinux-enforcing Fedora 43 passed, including actual signed official Mullvad 2026.6 disconnected/lockdown/disconnected, ordinary host denial and independent encrypted transport. Manual guest dispatch restored; [cleanup CI 52](https://github.com/Neb963/agy-box-cli/actions/runs/47267371270) all four jobs passed on `af1938026a5d2b4efcd0b6713fd6044dd5057416`. Operator-only authenticated Mullvad/provider acceptance deferred to final qualification as recorded in phases.md.

**Next eligible phase:** P07 — Private credential environment. Start only on subsequent operator instruction. Read AGENTS.md, SPEC.md, phases.md, this file and ci-guidelines.md first. No intermediate RPM installation on the operator workstation.
