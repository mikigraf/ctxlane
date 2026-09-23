# Frozen aictx v0.1.0 migration fixture

These files model metadata written by the immutable annotated `v0.1.0` tag
(`a6e44c0b61cca6a35841ee4ccd7bd3bcd0bc11a3`) at commit
`c4c0331104f4bc24ec62a317868c4d4f62d4a34f`.

We generated the fixture with that tag's own `aictx` binary, running `init`,
`profile add`, `context add`, `bind`, and `use`. Then we made it portable with
two mechanical edits:

- absolute roots became `{{LEGACY_ROOT}}` and `{{BINDING_PATH}}`;
- discovered vendor binary paths became the valid v0.1.0 defaults `claude` and
  `codex`.

The small vendor-state payloads are inert files written by hand. They exercise
the v0.1.0 directory layout without calling Claude, Codex, or an OS keyring.

The integration test fills in only the two path placeholders. It never uses
the current serializers to produce legacy metadata.

There are three variants:

- `with_state` covers an active context, a directory binding, active and
  retired vendor state, a regular runtime lock, a directory ending in `.lock`,
  and an executable vendor hook.
- `missing_state` captures how v0.1.0 behaves when `state.toml` is absent: it
  loads as the default mutable state.
- `malformed` puts account and keyring canaries on an invalid TOML line, so we
  can check that a migration error never prints legacy metadata values.
