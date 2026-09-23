# Migrate from aictx v0.1

`ctxlane` has a new application identity and new default storage paths. It never imports `aictx` data on normal startup. Migration is a copy, and you have to ask for it.

## Upgrade

Hold on to the old executable and data until you know the new installation works.

1. If v0.1 was installed with Homebrew, update the renamed formula and install `ctxlane`:

   ```bash
   brew update
   brew migrate ctxlane
   HOMEBREW_NO_INSTALL_CLEANUP=1 brew upgrade ctxlane
   ```

   `brew migrate` only changes the package name. The no-cleanup setting keeps the old v0.1 keg around while you check v0.2. Neither command touches your local profiles or vendor state.

2. Preview the local data copy:

   ```bash
   ctxlane migrate aictx --dry-run
   ```

3. Run the migration:

   ```bash
   ctxlane migrate aictx
   ```

4. Check the result:

   Run the provider check for each kind of profile you migrated:

   ```bash
   ctxlane doctor --provider claude  # if you migrated Claude profiles
   ctxlane doctor --provider codex   # if you migrated Codex profiles
   ctxlane status
   ```

5. Test each account you use. Don't remove the old executable until those checks pass.

The v0.2 package installs `ctxlane` and nothing else. There's no `aictx` compatibility executable or Cargo alias. If Homebrew kept the old v0.1 keg, that keg holds the old binary, not a v0.2 shim. Update your scripts and shell configuration to call `ctxlane`.

## What is copied

Migration copies profiles, contexts, bindings, active state, and managed vendor state. Each managed profile's state path is rewritten to point at the new `ctxlane` location.

- Both active and retired vendor-state directories are copied.
- Regular files ending in `.lock` count as runtime locks. They're skipped and listed in the migration summary. Directories ending in `.lock` are copied as usual.
- On Unix, vendor scripts keep their safe owner-executable permissions.
- Existing `keyring://aictx/...` and custom-service references are kept exactly as they are.
- Keyring secrets are never read, exported, copied, or printed.
- Profiles you create with `ctxlane` from now on use `keyring://ctxlane/...` references.

Migration doesn't change or remove legacy metadata, vendor state, or credential references. The one exception is locking: to block concurrent profile changes while it runs, it may create or normalize private advisory profile-lock files in the legacy state directory.

> **Shared credential:** A preserved legacy keyring reference means both tools point at the same OS-keyring item. So after migration, `ctxlane login`, `ctxlane logout`, or `ctxlane profile remove --delete-secret` can replace or delete the credential the old profile uses. Avoid those commands while you still rely on being able to roll back at the credential level, or be ready to log in again.

## Custom roots

Without `--root`, `ctxlane` finds the old and new platform application directories itself. It never guesses explicit roots, so if you use one, supply both paths:

```bash
ctxlane --root /absolute/new/root migrate aictx \
  --from-root /absolute/old/root \
  --dry-run

ctxlane --root /absolute/new/root migrate aictx \
  --from-root /absolute/old/root
```

Both paths must be absolute and must not overlap.

## Interrupted migration

While a target still has a migration journal, normal commands refuse to use it. Recover using the same path selection you used for the copy:

```bash
ctxlane migrate recover
```

For explicit roots:

```bash
ctxlane --root /absolute/new/root migrate recover \
  --from-root /absolute/old/root
```

Recovery is conservative:

- A fully verified target is kept, but only after the legacy snapshot and the complete target are checked again.
- A committed partial target is renamed to a private sibling archive. The command prints every archive path and never deletes those archives on its own.
- Staging directories owned by the transaction may be removed once their ownership marker has been checked.
- Missing, changed, corrupt, or unowned data makes recovery refuse. Rather than guess, it leaves the journal in place for you to inspect.

Migration and recovery are serialized with ordinary `ctxlane` startup. Where the platform supports directory syncing, files, journals, staged directories, and rename parents are all synced. The automated contract covers a process being interrupted. It doesn't cover hardware, filesystem, or power-loss failures, so keep a separate backup for those.

## Start with an empty store

If the old default store exists and you don't want it copied, say so explicitly:

```bash
ctxlane init --fresh
```

The guided Claude setup takes the same flag:

```bash
ctxlane init --guided --fresh
```

`--fresh` leaves the old store in place.

## Cleanup

Keep the old roots and any recovery archives until you've verified the migrated accounts and vendor logins. When you do delete them, review first and do it deliberately with your operating system's tools. `ctxlane` has no automatic destructive cleanup command.
