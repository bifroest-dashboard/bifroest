# Configuration

Bifröst is configured with one YAML file, environment variables, or both. Everything else (dashboards,
templates, status sources added in the UI, published themes) is data, not configuration, and lives in the
[data directory](#data-directory).

Only three things are required: `server.public_url`, `oidc.issuer`, `oidc.client_id` and a client secret.
A fully commented example is in [examples/bifroest.yaml](../examples/bifroest.yaml).

## How the configuration is loaded

1. **File.** Bifröst reads `/config/bifroest.yaml`. If the file does not exist, that is fine, and only
   environment variables are used. Set `BIFROEST_CONFIG=/path/to/file.yaml` to read another file. In that
   case the file is **required**, and a missing file is an error.
2. **Strict parsing.** Unknown or misspelled keys are errors, so a typo never passes silently. A key
   appearing twice is also an error. Files larger than 1 MiB are refused.
3. **Environment overrides.** Every setting except `status_sources` has an environment variable. A variable
   that is set and **non-empty** wins over the file. An empty variable is ignored, so you cannot clear a file
   value through the environment.
4. **Lists** (`extra_hosts`, `trusted_proxies`, `scopes`) are comma-separated in the environment, for
   example `BIFROEST_OIDC_SCOPES=openid,profile,email`. The variable replaces the whole list from the file.
5. **Validation.** The merged result is validated as a whole. Errors name the offending key and never
   include secret values. On an error, the process logs `fatal: …` and exits with status 2.

> [!NOTE]
> `BIFROEST_CONFIG` only sets the path of the YAML file. It is unrelated to `server.data_dir`. The
> default path is `/config/bifroest.yaml` even if you move the data directory.

### Secrets

| Secret | Options |
|---|---|
| OIDC client secret | `oidc.client_secret` / `BIFROEST_OIDC_CLIENT_SECRET`, **or** `oidc.client_secret_file` / `BIFROEST_OIDC_CLIENT_SECRET_FILE` (a path such as a Docker secret, read once at startup, surrounding whitespace trimmed) |
| Status source secret (YAML sources only) | `secret_file` (path) **or** `secret_env` (name of an environment variable that must start with `BIFROEST_`) |

Set only one of `client_secret` and `client_secret_file`. This rule applies **after** environment overrides
are merged. For example, `BIFROEST_OIDC_CLIENT_SECRET` combined with `client_secret_file` in the YAML is
rejected. Prefer the file variant so the secret does not show up in `docker inspect`.

### Checking a configuration

```sh
docker run --rm -v ./data:/config ghcr.io/bifroest-dashboard/bifroest:<version> -check-config
# configuration ok
```

`-check-config` runs the full load and validation, including reading `client_secret_file` and the status
source `secret_file`s. It does not contact the identity provider.

## Settings reference

### `server`

| Key | Env var | Default | Notes |
|---|---|---|---|
| `listen` | `BIFROEST_LISTEN` | `:8080` | Address of the plain-HTTP listener. TLS is terminated by your [reverse proxy](reverse-proxy.md). |
| `public_url` | `BIFROEST_PUBLIC_URL` | — (**required**) | Bare `https://` origin, such as `https://dash.example.com`. It must not contain a path, query, fragment or user info. A trailing `/` is stripped, and the host is lower-cased. Its host is the primary allowed host. |
| `extra_hosts` | `BIFROEST_EXTRA_HOSTS` | `[]` | Other host names (optionally `host:port`) that may serve the app and the login, such as a LAN name. They must not contain `/ @ ? #` or spaces. Each one needs its own redirect URI at the IdP (see [OIDC](oidc.md#redirect-uris)). |
| `data_dir` | `BIFROEST_DATA_DIR` | `/config` | See [Data directory](#data-directory). |
| `trusted_proxies` | `BIFROEST_TRUSTED_PROXIES` | `127.0.0.0/8, ::1/128` (loopback only) | CIDR prefixes of peers whose `X-Real-IP` header is believed. The header is used only for logs and rate limits. A proxy in a Docker network or on another host must be listed explicitly and as narrowly as possible, e.g. `172.30.0.0/24` (your proxy network's subnet) or `172.16.0.0/12` (Docker's default address pools). Set it to `none` to never trust the header. See [Reverse proxy](reverse-proxy.md#client-ip). |

### `oidc`

| Key | Env var | Default | Notes |
|---|---|---|---|
| `issuer` | `BIFROEST_OIDC_ISSUER` | — (**required**) | An `https://` URL. It must equal the `issuer` in the provider's discovery document **exactly**, including a trailing `/` if the provider has one, and every endpoint (authorize, token, JWKS) must be on the same origin. Changing it (or `client_id`) ends all sessions. |
| `client_id` | `BIFROEST_OIDC_CLIENT_ID` | — (**required**) | |
| `client_secret` | `BIFROEST_OIDC_CLIENT_SECRET` | — | Either this or `client_secret_file` is required. |
| `client_secret_file` | `BIFROEST_OIDC_CLIENT_SECRET_FILE` | — | A path. The content is trimmed. |
| `scopes` | `BIFROEST_OIDC_SCOPES` | `[openid, profile, email, groups]` | Must contain `openid`. Each scope can be up to 100 characters, with no spaces, tabs, `"` or `\`. |
| `groups_claim` | `BIFROEST_OIDC_GROUPS_CLAIM` | `groups` | The claim holding the user's groups. It can be a JSON array or a space/comma-separated string. |
| `username_claim` | `BIFROEST_OIDC_USERNAME_CLAIM` | `preferred_username` | Shown in the admin user list and logs. It is not used for identity. |
| `name_claim` | `BIFROEST_OIDC_NAME_CLAIM` | `name` | Display name. |

Claim names may contain up to 100 characters from `A–Z a–z 0–9 _ - . : /`.

### `access`

| Key | Env var | Default | Notes |
|---|---|---|---|
| `user_group` | `BIFROEST_ACCESS_USER_GROUP` | `bifroest_user` | Members can log in and get their own dashboard. |
| `admin_group` | `BIFROEST_ACCESS_ADMIN_GROUP` | `bifroest_admin` | Members are admins. Admin membership also grants access. |
| `allow_all_users` | `BIFROEST_ACCESS_ALLOW_ALL_USERS` | `false` | When `true`, every account the IdP authenticates may log in. The env var accepts Go booleans: `true/false/1/0/t/f`. |

Group names may be up to 200 characters, without leading or trailing whitespace. Access is **deny by
default**. See [OIDC: groups and access](oidc.md#groups-and-access).

### `session`

| Key | Env var | Default | Notes |
|---|---|---|---|
| `max_age` | `BIFROEST_SESSION_MAX_AGE` | `12h` | A Go duration between `5m` and `720h`. It is an absolute limit counted from login. Separately, a session ends after 12 h without activity, but never later than `max_age`. After either, the browser goes through the IdP again (usually without a prompt). |

### `ui`

| Key | Env var | Default | Notes |
|---|---|---|---|
| `default_language` | `BIFROEST_UI_DEFAULT_LANGUAGE` | `en` | `en` or `de`. It is used when the browser's `Accept-Language` matches neither and the user has not chosen a language. |
| `default_theme` | `BIFROEST_UI_DEFAULT_THEME` | `aurora` | A built-in theme: `aurora`, `polar`, `glut` or `daemmerung`. Admins can override it in the UI with a built-in or published theme. See [Themes](themes.md). |

### `limits`

Per-user quotas.

| Key | Env var | Default | Range |
|---|---|---|---|
| `links` | `BIFROEST_LIMITS_LINKS` | `500` | 1–2000 links per dashboard |
| `categories` | `BIFROEST_LIMITS_CATEGORIES` | `50` | 1–200 categories per dashboard |
| `icons_mb` | `BIFROEST_LIMITS_ICONS_MB` | `20` | 1–45 MiB of icon storage per user |

A single icon is limited to 512 KiB, and a dashboard file to 1 MiB, independent of these quotas. The
`icons_mb` maximum makes sure an export (icons are base64-encoded, about 4/3 of their size) always fits the
64 MiB import limit, so every user can re-import their own export. A configured `icons_mb` above 45 (accepted
by versions before 0.1.0) does not stop the server: it is clamped to 45 and logged at start as
`warning: config: limits.icons_mb … is above the maximum 45; using 45`. Set it to 45 or less to silence the
warning. Values below 1 are still refused.

### `icons`

The icon library behind the search field in the link editor ("Search the icon library"). It must be a
[dashboard-icons](https://github.com/homarr-labs/dashboard-icons) compatible layout: an index `tree.json`
(`{"svg": ["name.svg", …], "png": […], "webp": […]}`) and the files `svg/<slug>.svg`, `png/<slug>.png`,
`webp/<slug>.webp` below the base URL.

| Key | Env var | Default | Description |
|---|---|---|---|
| `library` | `BIFROEST_ICONS_LIBRARY` | `on` | `off` disables search, previews and loading by slug (for air-gapped or privacy-sensitive setups). Uploads and image URLs keep working. |
| `library_url` | `BIFROEST_ICONS_LIBRARY_URL` | `https://cdn.jsdelivr.net/gh/homarr-labs/dashboard-icons` | Base URL of the library or of your own mirror (`http` or `https`, no credentials, query or fragment; a trailing `/` is ignored). |

How it works:

- The browser never contacts the library. The server downloads the index once (at most 5 MiB, cached in
  memory and in `<data_dir>/cache/icons-library/<id>/tree.json` for 24 h, one `<id>` per library URL; a stale copy is used while the library
  is unreachable) and answers searches with at most 40 matches.
- Previews and selected icons are fetched by the server, **SVG first, then PNG, then WebP**, validated like
  uploads (an SVG that fails the filter falls back to PNG) and cached in
  `<data_dir>/cache/icons-library/<id>/icons/` (at most 50 MiB, least recently used entries are removed). A
  selected icon is copied into the user's icon folder and counts against `limits.icons_mb`.
- With the default URL every request follows the SSRF rules of the image-URL fetch (`https` on port 443,
  public addresses only, redirects checked again). A custom `library_url` is admin-trusted: requests to
  exactly its origin (scheme, host, port) may reach private addresses, e.g. a mirror in your LAN. Redirects
  to any other origin are checked against the full SSRF rules again. Size (512 KiB per icon) and time limits
  (5 s) always apply.

### `status_sources`

Status sources are normally managed by admins in the UI and stored in `instance.json`. Sources listed in the
YAML file are additionally loaded at startup and shown as **locked**: admins can list and test them, but not
edit them. There are no environment variables for this section. If a UI source has the same `id` as a YAML
source, the UI source is ignored.

Each entry accepts these keys. For their meaning and the per-type rules, see
[Status sources](status-sources.md).

| Key | Notes |
|---|---|
| `id` | Lowercase `a–z 0–9 _ -`, 1–48 characters, starting with a letter or digit. Must be unique. |
| `type` | `kuma-statuspage`, `kuma-metrics`, `gatus` or `http` |
| `name` | Display name |
| `url` | Base URL (`kuma-*`, `gatus`) |
| `slug` | Status page slug (`kuma-statuspage`) |
| `public_url` | Link shown to users |
| `targets` | List of checks for `http`. Keys: `name`, `group`, `url`, `method`, `expect`, `timeout`, `insecure_tls` |
| `auth`, `auth_user`, `auth_header` | Upstream authentication (`gatus`/`http`): `basic`, `bearer` or `header` |
| `interval` | Poll interval in seconds, 10–3600 (default 30) |
| `visible_to`, `rules` | Visibility. Without `visible_to`, only admins see the source. |
| `enabled` | Default `true` |
| `secret_file` | Path to the source's secret (API key or auth value). Read at startup and kept in memory only. |
| `secret_env` | Name of an env var holding the secret. It **must start with `BIFROEST_`**. |

Set at most one of `secret_file` and `secret_env`. You can configure up to 50 sources.

## Command line

The container's entrypoint is `/bifroest`, so these arguments go directly after the image name.

| Invocation | Effect |
|---|---|
| `bifroest` | Load the configuration and serve. |
| `bifroest -check-config` | Validate the configuration, print `configuration ok`, then exit. Exits with status 2 on error. |
| `bifroest -version` | Print the version and Go runtime version. |
| `bifroest -health` | Request `GET /healthz` on the listen address (`server.listen` from the same configuration file, overridden by `BIFROEST_LISTEN`, default `:8080`; a wildcard or empty host is probed on `127.0.0.1`). Exits 0 if healthy, 1 otherwise. This is used by the image's `HEALTHCHECK`. |
| `bifroest migrate-v1 -from <dir>` | Import a v1 single-user data directory. See [Upgrading from v1](upgrading-from-v1.md). |

> [!NOTE]
> `-health` reads only `server.listen` (and `BIFROEST_LISTEN`) from the configuration, so it works even
> where the OIDC secret is not readable by the healthcheck. The rest of the file is validated by the server.

## Data directory

`server.data_dir` (default `/config`, the image's volume) holds all state. Bifröst creates everything on
first use. Directories are created with mode `0700` and files with `0600`. Files are written atomically
(temporary file, fsync, rename, fsync of the directory). If only the final directory fsync fails, the change is
already visible and stays in effect; Bifröst logs `warning: … saved, but syncing its directory failed` because
it may not survive a power failure. Check the storage if this line appears. The image runs as UID/GID `10001`, so a bind-mounted directory must be
writable by that user:

```sh
mkdir -p data && sudo chown 10001:10001 data && chmod 700 data
```

```text
/config/
├── bifroest.yaml              optional configuration (only read)
├── secrets/
│   └── session_key            random key, created on first start
├── instance.json              template, UI-managed status sources (with their encrypted secrets), themes
├── template/
│   └── icons-<gen>/           icons of the admin's dashboard template (one generation, named in instance.json)
├── cache/
│   └── icons-library/         icon library index + fetched icons (safe to delete)
├── users/
│   └── <uid>/                 one directory per user (uid = 32 hex chars)
│       ├── profile.json       username, display name, created, last login, session generation
│       ├── links.json         the dashboard
│       ├── backups/           links-<date>-<time>-v<N>.json, newest 20 kept
│       ├── icons/
│       ├── ui.json            language, theme and look preferences
│       └── themes.json        the user's own themes
└── trash/
    └── <uid>-<unix time>/     deleted users, purged after 30 days
```

- `<uid>` is derived from the issuer (without a trailing `/`) and the user's `sub` claim: the first 32 hex
  characters of `sha256(issuer + "\0" + sub)`. It never depends on the username. Changing `oidc.issuer` therefore gives
  every user a new, empty dashboard.
- `secrets/session_key` encrypts the session cookies and the status source secrets in `instance.json`. If
  you lose or replace it,
  everyone is logged out and the UI-entered source secrets must be entered again. Back up the whole
  directory. Upgrading from 0.1.0 needs the same key: see [Upgrading between releases](upgrading.md).
- Manual edits of a loaded user's `links.json` are picked up within about 5 seconds. Invalid edits are
  rejected, and the previous version stays active.
- If the directory contains a v1 `owner.json`, Bifröst logs a warning pointing to `migrate-v1`.
