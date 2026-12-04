# Agent instructions

## Authority and scope

Read [SPEC.md](SPEC.md), [phases.md](phases.md), [todo.md](todo.md), and relevant [memory.md](memory.md) before changing code. Read [ci-guidelines.md](ci-guidelines.md) before changing tests or CI. The specification and explicit operator decisions govern product behavior. Preserve the approved architecture and trust boundaries. Use the smallest working native implementation; do not introduce new frameworks, features, parallel implementations, speculative abstractions, or approval gates. Ask the operator only for genuine access blockers, fundamental product/architecture decisions, or irreversible data decisions.

## Execute and persist

- Work in `Neb963/agy-box-cli` on `main`, with one active phase and one implementing agent. Inspect the remote ref, working tree, and relevant Actions runs first. Fetch and fast-forward safely; preserve unexpected or unpushed work. Never force-push or rewrite history.
- Start the active phase, or the first incomplete eligible phase. Expand its major tasks into a concise `todo.md`. Implement the whole phase, run all mandated checks, fix failures, and push small coherent increments to GitHub. Include an updated `todo.md` in every commit; maintain `phases.md` whenever major tasks, phase state, or evidence changes. Confirm the remote ref after pushing.
- Continue until the phase is fully implemented and required automated verification passes. Do not stop at planning, scaffolding, one subtask, a recoverable failure, or a pending CI run. Never claim a skipped, canceled, or unexecuted test passed. Explicit operator-only deferrals do not block coding phases; they block release until verified.
- Close the phase with checked major tasks, actual tested SHA and Actions links, and residual operator-only checks. Push the tracking update and confirm it. Report completion and the next phase, then stop; do not begin the next phase without the next operator instruction.
- On `continue`, recover state from GitHub and the active queue, including pending CI. Do not repeat finished work. If genuinely blocked, push all safe progress, leave the phase active, and record the precise blocker and next action.

## Engineering and public-repository safety

Prefer Python standard library and native Fedora mechanisms. Use actual production paths and Linux primitives in integration tests. Do not weaken tests, turn off SELinux, bypass the network boundary, hide failures, or disable mandatory release features. Keep the application safe by default during incomplete implementation. Use the same qualified RPM for acceptance and release. No operator testing of incomplete phases.

Never commit or expose personal credentials, real VPN configurations, private conversation data, authorization URLs, or host-specific diagnostics in code, workflows, artifacts, caches, or logs. Keep test data synthetic; use disposable hosted runners and guests. Do not redistribute proprietary AGY binaries without permission. Do not modify the legacy `agy-box` repository.

Keep `todo.md` signal-only: active phase, tasks, evidence, and exact next action. Use `memory.md` for concise current-project hints, not requirements; use `learned.md` for reusable lessons from actual mistakes or unexpected events. Do not duplicate the specification, task queue, or CI logs across files.
