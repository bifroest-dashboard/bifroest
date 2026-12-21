# Upgrading from v1

Bifröst v1 was single-user: one owner and one dashboard in the data directory. v2 is multi-user and stores
each dashboard under `users/<uid>/`. The `migrate-v1` command copies a v1 data directory into a v2 data
directory as **one user**. The v1 directory is only read and never modified.

v2 does not read a v1 directory in place. If it starts on a directory that contains a v1 `owner.json`, it
logs a warning pointing to this command.

## What you need

- **A copy of the v1 data directory.** The tool never writes to it, but a copy keeps the live v1 instance
  untouched, and you can mount it read-only.
- **A new, empty v2 data directory**, writable by UID 10001.
- **A complete v2 configuration** (`bifroest.yaml` in the v2 data directory, or environment variables). The
  command loads and validates the normal configuration, so `public_url`, `oidc.issuer`, `client_id` and the
  client secret must all be valid. The values that matter for the migration are `server.data_dir` (the
  target), `oidc.issuer` (for the user id) and `access.admin_group` (for the legacy status source).
- **The same identity provider and issuer as v1.** The new user id is derived from `oidc.issuer` and the
  owner's `sub` stored in v1 (see [below](#how-the-user-is-identified)). With a different issuer or IdP,
  the owner gets a new, empty dashboard on first login instead of the migrated one.

Stop the v2 instance while migrating, or start it only after the migration. The command writes
`instance.json`, which a running server does not reload.

## Running it

```sh
bifroest migrate-v1 -from <v1 data dir>
```

With the container image, whose entrypoint is `/bifroest`:

```sh
docker run --rm \
  -v ./bifroest-v2:/config \
  -v ./bifroest-v1-copy:/v1:ro \
  ghcr.io/bifroest-dashboard/bifroest:<version> migrate-v1 -from /v1
```

This example assumes `./bifroest-v2/bifroest.yaml` exists. Otherwise pass the configuration with `-e
BIFROEST_…` variables. The v1 files must be readable by UID 10001, which they are if v1 ran with the same
image user.

On success it prints:

```text
migrated "alice" as user 3f0c…: 42 links, 20 backups, 37 icons, legacy status page: true
```

| Exit code | Meaning |
|---|---|
| `0` | Migrated |
| `1` | The migration failed (the reason is on stderr). No half-migrated user is left in `users/`, and an existing user is never touched. |
| `2` | Usage error (missing `-from`, extra arguments) or invalid configuration |

### The target user already exists

The command never replaces a user. It refuses, before writing anything, if `users/<uid>/` already exists.
This happens, for example, if the owner already logged in to v2 or you run the command twice. To migrate
again:

1. Delete that user: as an admin in **Administration → Users → Delete** (the user directory moves to
   `trash/<uid>-<unix time>/` and is purged after 30 days), or, with Bifröst stopped, move
   `users/<uid>/` out of the data directory yourself.
2. Stop Bifröst and run `migrate-v1` again.

Releases up to 0.1.0 had a `-force` flag that replaced the user in place. It was removed in 0.1.1: replacing
needed two directory moves, and a crash between them could leave no active user.

### If it is interrupted

The command makes two changes, each one atomic rename: first `instance.json` gains the status source
`legacy` (only if the v1 dashboard used a status page), then the new user directory is renamed into place.
After a crash or a failed run:

| Stopped | State on disk | What to do |
|---|---|---|
| before `instance.json` was replaced | unchanged | run it again |
| after `instance.json`, before the user rename | an extra status source `legacy` (admins only), no user | run it again (it reuses the source); a failed run removes the source again itself |
| after the user rename | migration complete | nothing |

A leftover temporary directory `users/.migrate-<uid>-*` from a crash is ignored by Bifröst and can be deleted.

## What is migrated

| v1 file | Required | v2 result |
|---|---|---|
| `owner.json` | yes | Must contain `sub`, which must be one v2 accepts at login (1–255 printable ASCII characters, no spaces). Otherwise the migration stops before writing anything, and the `sub` is never changed. `username` becomes the profile's username and display name. `pinned_at` (RFC 3339) becomes the profile's creation date. |
| `links.json` | yes | `users/<uid>/links.json`, validated and rewritten. Old `"monitor": <id>` link references become `{"source": "legacy", "monitor": "<id>"}`. |
| `backups/links-*-v<N>.json` | no | Copied if the name matches and the content is a valid dashboard. The modification time is kept. Invalid backups are skipped with a log line. |
| `icons/*` | no | Copied if the name is valid and the content passes the same checks as an upload (format sniffing, SVG filter). Invalid or oversized icons are skipped. |
| `ui.json` | no | Copied if valid (theme and look preferences). |
| `secrets/session_key`, anything else | — | **Not** copied. v2 creates its own key, so everyone logs in again. |

The import follows the same safety rules as uploads. Everything is read through a root-confined handle, so
symlinks that point outside the v1 directory are not followed. Only regular files are read, with size caps.
Every written file is mode `0600` and every directory `0700`. The new user directory is assembled under a
temporary name and renamed into place only at the end, so a failed run leaves no half-migrated user.

### The v1 status page

If the v1 `links.json` has a `kuma` reference (an Uptime Kuma status page with an `https` base URL and a
slug), it becomes the instance-wide status source **`legacy`** in `instance.json`:

- type `kuma-statuspage`, name `Status`, with the same base URL and slug, and a public link to
  `<base>/status/<slug>`
- visible **to the `access.admin_group` only**, until an admin changes the visibility in the UI
- An existing source with the id `legacy` in `instance.json` is replaced.
- If `bifroest.yaml` already defines a source with the id `legacy`, the migration stops before writing
  anything (that YAML source would hide the migrated one). Rename the YAML source first.
- `instance.json` is updated before the user directory is put in place. If a later step fails, the change is
  rolled back. If the process is killed in between, `legacy` may exist without the migrated user. Run the
  command again: it reuses the source.

The migrated links keep pointing to their monitors through this source. See
[Status sources](status-sources.md) for visibility rules, and for switching to another source type.

## How the user is identified

v2 identifies users by `uid` = the first 32 hex characters of
`sha256(<oidc.issuer without trailing slash> + "\0" + <sub>)`. `migrate-v1` uses the `sub` from v1's
`owner.json`. When the owner logs in to v2 with the same IdP account, the IdP sends the same `sub`, and they
land on the migrated dashboard. v2 accepts only a `sub` of 1–255 printable ASCII characters without spaces,
so `migrate-v1` refuses any other `sub` up front: such a user could never log in.

v2 grants access by group, not by a pinned owner. The v1 owner must be a member of `access.user_group`, or of
`access.admin_group` to manage the instance. See [OIDC](oidc.md#groups-and-access). The migrated profile
carries no admin flag. Admin status is evaluated from the groups at each login.

## After the migration

`migrate-v1` first moves the secrets of a 0.1.0 `instance-secrets.json` into `instance.json` (as every start
of 0.1.1 does), so the status source `legacy` it creates never inherits a stored secret. The old file is
removed by a later start of Bifröst. If `secrets/session_key` is missing, `migrate-v1` does not create one:
it stops and asks you to restore the key first. It also stops if the secrets cannot be moved (see
[Upgrading between releases](upgrading.md#010-to-011)).

If `instance.json` was written but syncing the data directory fails, `migrate-v1` stops before moving the user
into place, removes the status source again (best effort) and asks you to run it again.


1. Start v2 and log in as the v1 owner. The log shows `auth: login ok user="…" uid=<uid>`, and the uid
   should match the one printed by `migrate-v1`.
2. Check the dashboard, icons and the version list (backups).
3. If the v1 status page was migrated, review the `legacy` source in the admin UI, and adjust who may see it.
4. Keep the v1 directory until you are satisfied. v2 never touches it.
