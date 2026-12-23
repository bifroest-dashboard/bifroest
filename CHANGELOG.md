# Changelog

All notable changes to this project are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.6] - 2026-12-23

### Added

- **Search in the header** (Appearance → "Search bar" → "In the header"): a slim field in the free part of the
  header row that grows while in use, so the services start right below the header. On narrow windows it is a
  slim row of its own.

## [0.1.5] - 2026-12-22

### Fixed

- With the search bar hidden and the clock shown, the services no longer stick to the clock: clock, search and
  services are now centred as one block below the header in every switch combination (long dashboards still
  start at the top).
- The status legend wraps instead of running into the rounded corner of the status column.

## [0.1.4] - 2026-12-22

### Added

- **Search bar size** (Appearance → "Search bar"): Large (default), Compact (a small bar right above the
  services) or Hidden (it appears as soon as you type or press `/`). Per user; older clients keep the choice.
- Without the clock, a short dashboard is centred vertically below the header instead of sticking to the top;
  long dashboards still start right below the header.

## [0.1.3] - 2026-12-22

### Added

- **Switch to hide the clock, greeting and date** (Appearance → "Show clock and date"). Off leaves more room
  for links on large dashboards. Per user, default on, kept by older clients that do not send it.

## [0.1.2] - 2026-12-21

### Security

- **Log lines cannot be forged.** Values from users or the identity provider (user names, link titles,
  icon hosts) are written to the log with control characters replaced, so they cannot start a fake log line
  or send terminal escapes (CodeQL `go/log-injection`).

## [0.1.1] - 2026-12-21

### Fixed

- **One commit model for every file write.** The rename is the commit point. A failure before it changes
  nothing. A failure after it (the directory `fsync`) used to be reported as "not written", and rollback code
  then deleted data the new file already referenced. Now such a change is kept, logged as
  `saved, but syncing its directory failed`, and memory always follows what is on disk:
  - A dashboard import no longer deletes the icons of an imported `links.json` that is already visible.
  - Setting the template no longer deletes the icon generation `instance.json` already points to. The new
    generation directory and its parent are synced before `instance.json` names it.
  - Template icon generations that the previous `instance.json` named are removed only once the new
    `instance.json` is known durable; otherwise at the next start, after the data directory was synced.
  - Icons are made durable (the icon directory is synced, and must succeed) before an imported dashboard or a
    new user's `links.json` refers to them; if that fails, nothing is published.
  - `migrate-v1` updates `instance.json` before it moves the user directory into place, and rolls back only
    steps that are not yet visible. Every crash point leaves a state that loads, and a re-run completes it.
    If the `instance.json` write is visible but the data directory cannot be synced (also on a second try),
    it removes the status source again (best effort) and stops before moving the user directory.
  - Uploading an icon that already exists (for example a retry after a failed upload) also requires a
    successful sync of the icon directory before the icon is returned.
  - Deleting a user, provisioning a new user and the user list no longer report other file errors (such as
    permission errors) as "unknown user" or hide them. Icon usage and reload errors are reported or logged.
- **Status source secrets live in `instance.json`.** Each UI-managed source keeps its secret AES-256-GCM sealed
  (bound to the source id) in its own entry (`secret_sealed`), so definition and secret change in one atomic
  write and can no longer come from different requests after an interrupted update. The sealed form never
  appears in API responses, exports or logs; the API still reports only `secret_set`. The size limit of the
  sealed form allows for JSON escaping, so every valid secret (up to 4096 bytes, even one made only of `&`)
  can be stored.
- **Upgrading from 0.1.0: secrets move into `instance.json`.** Back up `instance-secrets.json` and
  `secrets/session_key` together before upgrading, see [Upgrading between releases](docs/upgrading.md). The
  first start moves the secrets of `instance-secrets.json` into `instance.json` (marked `secrets_folded`) and
  never reads that file again; the log states how many secrets were moved, kept and skipped. The
  old file is removed at a **later** start, after the data directory was synced, never in the start that
  moved the secrets; a failing removal is only logged. The file is read up to 8 MiB, several times the
  largest file 0.1.0 could write (50 sources with maximal secrets, about 1.6 MiB).
- **The move is all or nothing and never loses a secret.** It only happens if every stored secret of an
  existing source can be decrypted. If `secrets/session_key` is missing (a new one is created, as on a first
  start) or was replaced, or the file is not what 0.1.0 wrote, Bifröst still starts but moves nothing: the
  old file stays unchanged, `secrets_folded` is not set, those sources have no secret, and every start logs an
  `error:` line. Restore the original key and restart to recover the secrets. The sources present at that
  point are recorded (`legacy_secrets_deferred`); a later move gives an old secret only to one of them whose
  address and authentication are unchanged, never to a source created later with the same id (deleting a
  source also drops its record). `migrate-v1` never creates a session key next to an unmoved
  `instance-secrets.json`, and stops if the secrets cannot be moved (with a wrong key it may still record
  the deferral in `instance.json` before stopping). A data dir marked `secrets_folded` without a fold
  record (only unreleased development builds wrote that) keeps the old file and logs an `error:` line;
  check the sources, set missing secrets again, then delete the file by hand. A secret that can still be decrypted but cannot be
  moved (its source is larger than 128 KiB and disabled) is never discarded: the old file is kept, the
  source is listed in `legacy_secrets_kept`, and every start logs an `error:` line until you enter the secret
  again and delete the file. `migrate-v1` performs the same move first, so the status source `legacy` it
  creates never inherits a stored secret.
- The release workflow reads the remote release tags with the same strict pattern as the tag check (at most
  9 digits per number, no leading zeros) before deciding whether `X.Y` and `latest` move.
- `migrate-v1` no longer has `-force`. It refuses whenever the target user exists (replacing it in place needed
  two moves, and a crash between them could leave no active user); delete the user first, see
  [Upgrading from v1](docs/upgrading-from-v1.md).
- `migrate-v1` checks the `links.json` it produces with the same limits as every load. Converting v1 monitor
  ids makes the file larger, so a v1 dashboard just under 1 MiB could produce a user that never loads
  (`config too large`); such a dashboard is now refused before anything is written.
- `migrate-v1`, icons and the user list treat only "file does not exist" as missing: other read errors (for
  example permissions) on the target, `ui.json`, icons or backups are reported instead of skipped, and an
  unreadable `links.json` is logged in the user list.
- The logo (favicon) and the font are served without a session, so the public pages show the favicon instead
  of a `401`. App scripts and styles still need a session.
- `migrate-v1` refuses an owner `sub` that v2 does not accept at login (1-255 printable ASCII characters, no
  spaces) before writing anything, instead of creating a user who can never log in. It also refuses to run
  when `bifroest.yaml` defines a status source with the id `legacy` that would hide the migrated one.
- Data accepted before the limits added in 0.1.0 no longer stops the server from starting. A status source
  larger than 128 KiB in `instance.json` is loaded but disabled, logged, and shown to admins with the reason.
  Changes to other sources keep it, and editing it must make it fit. A `limits.icons_mb` above 45 is clamped to
  45 with a warning. Writes stay strict.
- Release workflow: the image is pushed by digest, then signed, attested and verified, and only then tagged
  `vX.Y.Z`. The tag check asks the registry API, so only a definite "not found" counts as absent and any other
  error fails the run. A re-run for an existing image tag resumes only if that digest verifies with cosign for
  exactly this run's signer identity (`release.yml@refs/tags/vX.Y.Z`, or `@refs/heads/main` for a rebuild) and
  has a GitHub build attestation of this repository. The shared tags `X.Y` and `latest` only move forward
  (builds ordered numerically by version, then rebuild number; at most 9 digits per number), so re-running an
  original tag after a newer rebuild no longer moves them back. A shared tag whose current image is not one of
  the release builds is never overwritten: the run fails and asks for a manual decision. The GitHub release
  notes and digest assets are only written by the newest build of a version. The registry helpers are part of the workflow, so rebuilding a tag that predates
  them works, and the attestation no longer tries to create an artifact storage record.

## [0.1.0] - 2026-12-21

First public release: a multi-user rewrite of the original single-user start page.

### Added

- **Configuration file** `bifroest.yaml` (strict: unknown keys are errors) with `BIFROEST_*` environment
  overrides and `_FILE` secrets; `bifroest -check-config`, `-version`, `-health`.
- **OpenID Connect login only** (no local accounts): discovery, PKCE S256, ID tokens signed with RS256 or
  ES256, configurable groups/username/name claims; the CSP `form-action` is derived from the issuer.
- **Multi-user dashboards**: each user gets an own dashboard keyed by issuer + subject; access via the
  groups `bifroest_user` and `bifroest_admin` (deny by default, `allow_all_users` opt-in); per-user quotas
  for links, categories and icon storage.
- **Administration**: list users, end sessions, export or delete users (moved to a trash, purged after 30
  days), template dashboard for new users.
- **Status sources** configured by admins: Uptime Kuma status page, Uptime Kuma `/metrics`, Gatus and
  built-in HTTP checks; per-source and per-monitor visibility rules by group, filtered server-side; secrets
  write-only and encrypted at rest; tiles can show the status of a linked monitor.
- **Themes**: four built-in themes plus per-user custom themes (validated colour data rendered to
  `/theme.css`), live preview editor, JSON import/export, admins can publish themes and set the instance
  default.
- **English and German UI**, chosen per user or from the browser language.
- `bifroest migrate-v1` to import a v1 data directory as one user.
- Container image on `scratch`, non-root (UID 10001), multi-arch (linux/amd64, linux/arm64), signed with
  cosign, with SBOM and build provenance.
- **Icon library**: search a dashboard-icons compatible library from the link editor (server-side index,
  at most 40 matches, previews proxied and cached by the server so the CSP stays `img-src 'self'`); icons are
  fetched SVG first, then PNG, then WebP. New `icons:` settings `library: on|off` and `library_url` (own
  mirror; its origin is admin-trusted, everything else keeps the SSRF rules).
- Status column: clicking "n down" (or the header status pill while something is down) scrolls to the first
  down monitor and highlights it.

### Security and behaviour notes

- `server.trusted_proxies` defaults to **loopback only** (`127.0.0.0/8`, `::1`). A reverse proxy in a Docker
  network or on another host must be listed explicitly (e.g. its network's subnet), otherwise its
  `X-Real-IP` header is ignored. Trusting whole private ranges would let any LAN client spoof its address in
  logs and rate limits.
- Users follow the instance default theme until they explicitly pick one; saving other appearance settings
  never pins the current default.
- `bifroest -health` probes the port from `server.listen` (config file and `BIFROEST_LISTEN`); the image no
  longer sets `BIFROEST_LISTEN`/`BIFROEST_DATA_DIR`, so the file's values take effect.
- `migrate-v1 -force` is atomic: the new user is built completely before the existing one goes to the trash.
- Dashboard limit and validation errors are translated like all other server messages.
- Sessions carry the user's profile incarnation (random per created profile) and a hash of `oidc.issuer` +
  `oidc.client_id`: a deleted and re-created user never revives an old cookie, and changing the issuer or
  client ends all sessions. Logout clears the cookie in that browser only; admins end all sessions of a
  user in the admin UI.
- OIDC checks are exact: `oidc.issuer` must equal the discovery document's `issuer` character for character
  (only the discovery URL is built without a trailing `/`; user ids stay unchanged), as must the token's and
  the callback's `iss`; userinfo `sub` must equal the token's `sub` exactly; `iat` is required; `sub` is
  limited to 255 printable ASCII characters (no spaces). A JWKS older than 24 hours is never used, also not while a
  refetch fails.
- Groups: relevance for the session is decided over the full list (at most 2000 groups, otherwise the login
  is refused); the final `Set-Cookie` header is checked against 4000 bytes. The authorization URL keeps
  query parameters of the IdP's `authorization_endpoint`.
- `instance.json` is validated with the reader's limits (10 MiB, same structural checks) before every write
  (`413`/`422` with a translated message); one status source may take at most 128 KiB, so 50 sources always
  fit. Source definitions and their secrets change together: a failed secret write or removal changes
  nothing and reports an error.
- Template icons live in generation directories (`template/icons-<gen>/`) that become active with the
  `instance.json` write; a failed template update keeps the old template and its icons.
- `migrate-v1` adds the v1 status page as source `legacy` only after the user is in place (rolled back if
  that write fails) and respects the 50-source cap.
- Exports are streamed; `limits.icons_mb` is capped at **45** (was 1024) so every export fits the import limit
  again. Imports check the dashboard version before writing icons and remove the icons they added if saving
  fails.
- `bifroest.yaml` must contain exactly one YAML document.
- Release images: `vX.Y.Z` is never overwritten; a manual rebuild is published as `vX.Y.Z-rebuild.<n>`.
  Releases run one at a time and move `X.Y`/`latest` only if they are still the highest release. The
  vulnerability scan fails when the released image cannot be pulled (it only skips before the first
  release).

[0.1.6]: https://github.com/bifroest-dashboard/bifroest/releases/tag/v0.1.6
[0.1.5]: https://github.com/bifroest-dashboard/bifroest/releases/tag/v0.1.5
[0.1.4]: https://github.com/bifroest-dashboard/bifroest/releases/tag/v0.1.4
[0.1.3]: https://github.com/bifroest-dashboard/bifroest/releases/tag/v0.1.3
[0.1.2]: https://github.com/bifroest-dashboard/bifroest/releases/tag/v0.1.2
[0.1.1]: https://github.com/bifroest-dashboard/bifroest/releases/tag/v0.1.1
[0.1.0]: https://github.com/bifroest-dashboard/bifroest/releases/tag/v0.1.0
