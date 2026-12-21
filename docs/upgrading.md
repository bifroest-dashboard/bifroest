# Upgrading between releases

Bifröst upgrades its data directory at startup. No command is needed. Back up the whole data directory
before every upgrade. If you deploy with a pinned image digest, change the pin and restart.

## 0.1.0 to 0.1.1

0.1.1 moves the status source secrets that 0.1.0 kept in `instance-secrets.json` into `instance.json`
(field `secret_sealed` of each source). The secrets are sealed with a key derived from
`secrets/session_key`, so the move needs the **same** session key that 0.1.0 used.

**Before upgrading,** back up at least these two files together:

- `instance-secrets.json`
- `secrets/session_key`

A backup of `instance-secrets.json` without the matching `secrets/session_key` cannot be decrypted.

**What the first start does:**

- If every stored secret of an existing source can be decrypted, all of them move into `instance.json` in
  one write, and `instance.json` is marked `secrets_folded`. The log names the counts:
  `folded instance-secrets.json into instance.json: N secret(s) moved, K kept in the old file, S skipped`.
  Skipped secrets belong to sources that no longer exist. The old file is never read again and is removed
  by a **later** start, after the data directory has been synced.
- A secret that can be decrypted but cannot be moved (for example because its source is larger than
  128 KiB and therefore disabled) is never discarded. The old file is kept, the source is listed in
  `legacy_secrets_kept`, and every start logs an `error:` line. Enter the secret again in the admin panel,
  then delete `instance-secrets.json` yourself.

**If `secrets/session_key` is missing or was replaced:**

- Bifröst still starts. If the key is missing it creates a new one, as on a first start, so everyone has
  to log in again.
- It moves **nothing**. `instance-secrets.json` stays unchanged, `secrets_folded` is not set, and every
  start logs an `error:` line naming the sources whose secrets cannot be decrypted. Until the move
  happens, those sources have no secret (the admin panel shows the secret as not set), so sources that
  need one report errors.
- Bifröst records which sources existed at that point (`legacy_secrets_deferred`, with a fingerprint of
  where each source sends its secret). A later move only gives an old secret back to one of those
  sources, and only if its address and authentication settings are unchanged. A source created later
  never gets an old secret, even if it has the same id. If a source was changed in the meantime, its old
  secret is not used and the file is kept for it (`legacy_secrets_kept`).
- **To recover:** stop Bifröst, restore the original `secrets/session_key` from your backup and start
  again. The secrets then move as described above. A secret you entered while the old key was missing was
  sealed with the new key and cannot be read with the restored one, so the stored secret replaces it.
- **If the original key is lost:** enter the secrets again in the admin panel and move
  `instance-secrets.json` out of the data directory. The error lines stop once the file is gone.

`bifroest migrate-v1` never creates a session key in this situation. If the data directory contains an
`instance-secrets.json` that has not been moved yet and `secrets/session_key` is missing, or the secrets
cannot be moved, it stops before writing anything and says so.

An `instance-secrets.json` that is not what 0.1.0 wrote (not a regular file, larger than 8 MiB, or other
JSON) is handled the same way: Bifröst starts, keeps the file unchanged, moves nothing and logs an `error:`
line at every start.

Related: [Upgrading from v1](upgrading-from-v1.md), [Status sources](status-sources.md#secrets).
