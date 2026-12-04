# Current work

**Active phase:** P06 — Desktop Mullvad coexistence.

- [x] Implement native socket/route discovery and scoped exception/cleanup.
- [x] Verify representative real Linux policy changes, negative traffic and independent captures.
- [x] Verify actual official Mullvad disconnected/lockdown/disconnected and full execution suite on SELinux-enforcing Fedora.
- [ ] Verify manual guest-trigger cleanup CI, then close P06.

Exact tested SHA `84b55ce23bbb2adea57ccd9aee98570e8b0c451a`: [CI 51](https://github.com/Neb963/agy-box-cli/actions/runs/47266727780) F/L/U all passed (41 fast tests), [V 11](https://github.com/Neb963/agy-box-cli/actions/runs/47266727617) passed combined actual daemon/representative network/execution checks. Prior empty capture and daemon RPC startup failures fixed without weakening assertions. Restore manual guest dispatch with retained coexistence suite; inspect cleanup CI. Actual authenticated provider/desktop states are DEFERRED — operator-only, recorded in phases.md. Next eligible P07, start only on subsequent operator instruction.
