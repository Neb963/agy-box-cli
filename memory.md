# Project memory

Non-authoritative operational hints for this repository. Add concise, non-obvious facts only when they help a future agent resume or avoid repeated work. Do not store secrets, tasks, or new requirements here.

- Shared AGY maintenance uses `agy_binary.require_clear()` for the durable global update intent. P12's protected global transfer marker and `execution.excluded()` cover both participating boxes; launch, configuration, stop and upgrade honor it. Future destructive lifecycle operations must honor the same exclusion. `copy --recover` resolves the durable transfer state.
- The GitHub connector can inspect exact main ref, create a tree/commit and update the ref with an expected SHA, and retrieve exact commit Actions jobs and logs. Use it for repository operations; do not rely on a local clone.

- AGY 1.5.24 native clean preview accepts flags before IDs (`agy conversations clean --dry-run ID`); the tested synthetic summary child was not included by native preview. Picker lineage is positive evidence, not proof of a complete transfer set. P12 inspects the selected stopped source, validates actual child artifacts and requires explicit acknowledgement of known unresolved dependencies. Do not interpret identified lineage as a completeness guarantee.
