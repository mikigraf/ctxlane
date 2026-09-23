# Frozen ctxlane v0.2 schema-v1 metadata

This fixture was written against, and frozen from, the schema at ctxlane commit
`af5dab575f687250115d5798fd6ef9c19402cf9f`, just before config schema
v2. It captures every auth shape that build supported, along with optional
profile pins, settings, binary overrides, contexts, a directory binding, and
mutable state.

Tests swap `__ROOT__`, `__CLAUDE_BIN__`, `__CODEX_BIN__`, `__TOKEN__`, and
`__BINDING__` for private absolute paths that are valid on the platform. Leave
the fixture at schema version 1 and don't reorder its fields.
