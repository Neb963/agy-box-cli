# Current work

**Active phase:** P11 — Conversation listing.

- [x] Actual AGY 1.5.24 native list and flag-first cleanup preview observed; fixture hashes unchanged (observation 2, run 47364492934).
- [ ] Read-only fixed isolated worker, native listing, summary workspace/lineage and narrow per-conversation metadata fallback; implementation pushed, integration tests pending.
- [x] Add real UID/SQLite, pinned vendor executable, installed service, isolation, unknown metadata and recovery regression.
- [x] Observe real current native writer schema, correct initialized-empty response, integrate writer regression into real box test; remove temporary observation workflow.
- [ ] Final exact-SHA F/L/U, record evidence, close P11.

CI 90 all four F/L/U jobs passed at `5b14637cb5996b2c3f48412a07c897392a096409`. Writer observation 4 generated three native histories with both workspace sources; failed only on actual empty output. Parser fixed and native writer integrated into real box CI, temporary workflow removed. Next: verify all four jobs on final exact code SHA and close P11.
