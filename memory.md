# Project memory

Non-authoritative operational hints for this repository. Add concise, non-obvious facts only when they help a future agent resume or avoid repeated work. Do not store secrets, tasks, or new requirements here.

- Shared AGY maintenance uses `agy_binary.require_clear()` for the durable global update intent; future transfer and activation entry points must honor it, and P12's transfer intent must participate in the upgrade quiescence check.
- The GitHub connector can inspect exact main ref, create a tree/commit and update the ref with an expected SHA, and retrieve exact commit Actions jobs and logs. Use it for repository operations; do not rely on a local clone.
