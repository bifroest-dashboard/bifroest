# Status sources

Bifröst can show the state of your services next to your links. The data comes from **status sources**. A
status source is an upstream system that Bifröst polls in the background, such as an Uptime Kuma status page or
a Gatus instance. Admins configure the sources and decide which monitors each group may see. Users then link
their tiles to the monitors they are allowed to see.

- [Concept and security model](#concept-and-security-model)
- [Where sources are configured](#where-sources-are-configured)
- [Source types](#source-types)
- [Configuration keys](#configuration-keys)
- [Secrets](#secrets)
- [Polling, limits and stale data](#polling-limits-and-stale-data)
- [Visibility](#visibility)
- [For users: status column, tile dots and the toggle](#for-users-status-column-tile-dots-and-the-toggle)
- [Admin API](#admin-api)

## Concept and security model

- **Only admins can create sources.** The URL of a source is a request target on the server: Bifröst's own
  process fetches it. If ordinary users could enter URLs, they could make the server probe internal networks
  (server-side request forgery, SSRF). Admins are trusted with this, so source URLs **may point at internal
  addresses** such as `http://uptime-kuma:3001` or `http://gatus:8080`. The icon fetcher available to users
  blocks those addresses; status sources do not.
- **Deny by default.** A source without `visible_to` is visible to admins only.
- **Filtered on the server.** `/api/status` and `/api/monitors` are built per request from the session's
  admin flag and groups. Hidden monitors never leave the server, and neither do their names, keys, groups or
  counts. The browser receives only what the user may see. Nothing is hidden by the UI alone.
- **Upstream messages are for admins only.** Error texts and check messages from upstream (for example
  `connection refused` or a failed Gatus condition) go only to admins. Users see normalized status values.

See [Architecture and security](architecture-security.md) for the overall threat model.

<a id="where-sources-configured"></a>
## Where sources are configured

| | Admin UI | `bifroest.yaml` |
|---|---|---|
| Where | **Administration** (top bar, admins only) → **Status sources** → **+ Source** | `status_sources:` list |
| Stored in | `instance.json` in the data directory | the YAML file |
| Secret | entered in the dialog, sealed in the source's `instance.json` entry | `secret_file` or `secret_env` |
| Changes | apply immediately, without a restart | read at startup only, so a restart is needed |
| In the UI | editable, can be enabled, disabled, reordered and deleted | marked **bifroest.yaml**: listed and testable, but read-only |

The admin list shows every source with its state (**ok**, **error**, **stale**, **not fetched yet** or
**disabled**), the number of monitors, the time of the last good poll and the last error. **Test** runs one
poll immediately, and it also works for disabled sources and locked YAML sources.

YAML sources come first, followed by UI sources in the order set with **↑**/**↓**. If a UI source has the same
`id` as a YAML source, the YAML source wins and the UI source is ignored. Bifröst logs a line about it.
Together, both kinds allow at most **50 sources**. One source may take at most 128 KiB as stored in
`instance.json` (for example 100 `http` targets with URLs of about 1000 characters); larger sources are
refused with "source too large". The server checks every change against the same limits it applies when it
reads `instance.json` at start, so an accepted change never keeps Bifröst from starting. A larger source
stored before this limit existed is still loaded, but it is disabled: Bifröst logs it at start, and the admin
list shows why. Other changes keep it as it is. Shorten it (fewer targets or rules) or delete it to clear the
error.

A YAML example (the full annotated file is [../examples/bifroest.yaml](../examples/bifroest.yaml)):

```yaml
status_sources:
  - id: homelab
    type: kuma-statuspage
    name: Homelab
    url: "http://uptime-kuma:3001"
    slug: main
    public_url: "https://status.example.com/status/main"
    visible_to: [bifroest_user]
    rules:
      - match: {group: Databases}
        visible_to: [bifroest_admin]

  - id: kuma-all
    type: kuma-metrics
    name: Kuma (all monitors)
    url: "http://uptime-kuma:3001"
    secret_file: "/run/secrets/kuma_api_key"   # or: secret_env: BIFROEST_KUMA_KEY
    # no visible_to: admins only

  - id: checks
    type: http
    name: Checks
    interval: 60
    enabled: true          # YAML only; default true
    visible_to: [bifroest_user]
    targets:
      - {name: Website, group: Web, url: "https://www.example.com", expect: "200-399", timeout: 5}
      - {name: API health, group: Web, url: "https://api.example.com/healthz", method: HEAD, expect: "200,204"}
```

## Source types

| Type | UI label | Reads | Needs a secret |
|---|---|---|---|
| `kuma-statuspage` | Uptime Kuma – status page | one published Uptime Kuma status page | no |
| `kuma-metrics` | Uptime Kuma – metrics (API key) | Uptime Kuma's Prometheus `/metrics` | yes (API key) |
| `gatus` | Gatus | the Gatus endpoint status API | only with `auth: bearer` or `header`; optional password with `basic` |
| `http` | HTTP check (run by Bifröst) | nothing upstream; Bifröst checks the URLs itself | only with `auth: bearer` or `header`; optional password with `basic` |

### What each type provides

| | `kuma-statuspage` | `kuma-metrics` | `gatus` | `http` |
|---|---|---|---|---|
| Monitors | those on the status page | all monitors in Kuma | all Gatus endpoints | the configured targets |
| Groups | status page groups | none | Gatus `group` | target `group` |
| States | up, down, pending, maintenance | up, down, pending, maintenance | up, down | up, down |
| Response time | latest "up" heartbeat | `monitor_response_time` | duration of the last result | measured by Bifröst |
| 24 h uptime | yes (`uptimeList`) | yes, if Kuma exports `monitor_uptime_ratio{window="1d"}` (Kuma 2.x) | no | no |
| History (≤ 50 beats) | yes | no | yes | yes, kept in memory and lost on restart or config change |
| Incidents/maintenance notices | yes (up to 20) | no | no | no |
| **Monitor key** (used by tiles and rules) | Kuma monitor id, e.g. `12` | `monitor_id` label if present (Kuma 2.x), else `monitor_name` | Gatus endpoint `key` | target `name` |

The monitor key is what a tile stores. If you rename an `http` target, or an older Kuma monitor whose key is its
name, tiles linked to it lose their dot until users pick the monitor again.

### `kuma-statuspage`: Uptime Kuma status page

Bifröst reads `GET {url}/api/status-page/{slug}` and `GET {url}/api/status-page/heartbeat/{slug}`. These are
the same JSON documents the public status page uses, so no API key is needed.

Upstream setup:

1. In Uptime Kuma, create a status page, add the monitors you want, and save it. The slug is the last part of
   its URL (`/status/<slug>`).
2. The status page must be **published**, because Bifröst reads it without logging in. It does **not** need to be
   reachable from the internet: Bifröst can poll Kuma directly on the internal network (`url:
   "http://uptime-kuma:3001"`), while `public_url` points users at a public page, if you have one.
3. The page needs at least one group with monitors. An empty page is reported as an error (`status page has no
   groups`).

Only monitors that appear on the status page are visible to Bifröst. A monitor that appears in two groups keeps
its first position.

### `kuma-metrics`: Uptime Kuma metrics

Bifröst reads `GET {url}/metrics` and sends HTTP Basic auth with an empty user name and the API key as the
password. It uses `monitor_status`, `monitor_response_time` and, where present, `monitor_uptime_ratio`. This
type sees **every monitor in Kuma**, not just the ones on a status page, so think about visibility before you
share it. Without `visible_to` the source is admin-only.

Upstream setup:

1. In Uptime Kuma, open **Settings → API Keys**, create a key and copy it. Kuma shows the key only once.
2. Enter it as the source's secret: the **API key** field in the UI, or `secret_file`/`secret_env` in YAML.

> **Warning:** According to the Uptime Kuma documentation, as soon as you add your **first** API key,
> username/password Basic auth for `/metrics` is **permanently disabled**. Any other scraper, such as a
> Prometheus job that uses your Kuma login, must switch to an API key too.

Kuma 2.x exports a `monitor_id` label, which Bifröst uses as the key. With it, the keys match those of a
`kuma-statuspage` source on the same Kuma instance. Older versions have no id label, so the monitor name
becomes the key.

### `gatus`

Bifröst reads `GET {url}/api/v1/endpoints/statuses?page=1&pageSize=50`, which returns every endpoint with its
last 50 results. A result counts as up if Gatus marked it successful. For admins, the message lists Gatus errors
and failed conditions.

Upstream setup: the Gatus API must be reachable from Bifröst. If Gatus or a proxy in front of it requires
authentication, set `auth`:

| `auth` | Sends | Secret |
|---|---|---|
| *(empty)* | nothing | none |
| `basic` | Basic auth with `auth_user` | password (may be empty) |
| `bearer` | `Authorization: Bearer <secret>` | token (required) |
| `header` | `<auth_header>: <secret>` | header value (required) |

A Gatus instance that only allows OIDC login cannot be polled.

### `http`: checks run by Bifröst

Bifröst requests each target itself. The target is **up** if the response status is in `expect`, which
defaults to `200-399`. Connection errors, timeouts, other status codes and redirects to another host count as
**down**. No upstream setup is needed. The `auth` options from the table above are sent with **every** target
of the source.

Each check sends `User-Agent: bifroest-check`. The source keeps its own history of the last 50 checks per
target. The history lives in memory, so a restart or a change to the source's fetch settings clears it.

## Configuration keys

The same keys are used in the admin dialog, the admin API (JSON) and `bifroest.yaml`.

| Key | Types | Rules |
|---|---|---|
| `id` | all | `a–z 0–9 _ -`, 1–48 chars, starts with a letter or digit, unique. Cannot be changed after creation. |
| `type` | all | `kuma-statuspage`, `kuma-metrics`, `gatus`, `http` |
| `name` | all | 1–60 characters, shown to users |
| `url` | kuma-*, gatus | Base URL: `http`/`https`, no credentials, query or fragment. A path prefix is allowed and a trailing `/` is removed. Max 2048 chars. Internal hosts are allowed. |
| `slug` | kuma-statuspage | Status page slug, same character rules as `id` |
| `targets` | http | 1–100 targets, see below |
| `auth` | gatus, http | *(empty)*, `basic`, `bearer`, `header`. Ignored for other types. |
| `auth_user` | gatus, http with `basic` | ≤ 200 chars, no `:` and no line breaks |
| `auth_header` | gatus, http with `header` | HTTP token characters, 1–64 chars; not `Host`, `Content-Length`, `Transfer-Encoding`, `Connection` or `Cookie` |
| `interval` | all | Poll interval in seconds, 10–3600; omitted or `0` = 30 |
| `public_url` | all | Optional `http`/`https` link shown to users (for example the public status page) |
| `visible_to` | all | ≤ 50 group names, each 1–200 chars. Missing or empty = admins only. |
| `rules` | all | ≤ 200 rules, see [Visibility](#visibility) |
| `enabled` | all | UI/API: boolean. YAML: optional, default `true`. Disabled sources are not polled and not shown. |
| `secret_file` / `secret_env` | YAML only | See [Secrets](#secrets) |

Target keys (`http`):

| Key | Rules |
|---|---|
| `name` | 1–100 chars, unique within the source; it is also the monitor key |
| `group` | optional, ≤ 80 chars |
| `url` | `http`/`https` URL without credentials, max 2048 chars |
| `method` | `GET` (default) or `HEAD` |
| `expect` | status codes and ranges between 100 and 599, e.g. `200-399` (default), `200,204,301-302`; ≤ 200 chars |
| `timeout` | seconds, 1–15, default 5 |
| `insecure_tls` | `true` skips certificate verification for this target only (self-signed internal services) |

Text values must not have leading or trailing spaces or contain control characters. Unknown keys are rejected
in YAML and in the API.

## Secrets

Each source has at most one secret: the Kuma API key, Gatus/HTTP password, bearer token or header value.

**Admin UI / API: write-only.** The dialog shows an empty field. **Secret set ✓** means a secret is stored, and
leaving the field empty keeps it. Tick **remove stored secret** to delete it. The API accepts `secret` and
`clear_secret` and returns only `secret_set: true|false`. It never returns a secret value, and Bifröst never logs
one. Secrets may be up to 4096 bytes, must not contain control characters, and must not have leading or
trailing spaces.

**At rest:** a UI-entered secret is stored in its source's entry in `instance.json` (mode 0600), field
`secret_sealed`. It is encrypted with AES-256-GCM using a key derived from the session key and bound to the
source id. Definition and secret are written together in one atomic step, so they always match, and deleting
a source deletes its secret. Release 0.1.0 kept the secrets in a separate `instance-secrets.json`; the first
start of 0.1.1 moves them into `instance.json` and marks them moved (`secrets_folded`). From then on the old
file is never read again. It is removed at a **later** start (the next restart), after the data directory was
synced, so a crash right after the move can never lose a secret. If a secret that can still be decrypted
cannot be moved (for example because its source is larger than 128 KiB and therefore disabled), the old file is
kept, the source is listed in `legacy_secrets_kept`, and every start logs an `error:` line naming it: enter the
secret again in the admin panel, then delete `instance-secrets.json` yourself. The move only happens if every
stored secret of an existing source can be decrypted. If `secrets/session_key` is missing or was replaced,
nothing is moved, the old file stays unchanged and every start logs an `error:` line; restore the original
key and restart to recover the secrets. Details: [Upgrading between releases](upgrading.md#010-to-011). If
the session key of `instance.json` itself changes later, stored secrets can no longer be decrypted. Bifröst
logs this, and an admin must enter the secrets again.

**YAML:** a secret never goes into `bifroest.yaml` itself, and there is no `secret` key. Use one of:

```yaml
    secret_file: "/run/secrets/kuma_api_key"   # file content, surrounding whitespace trimmed
    # or
    secret_env: BIFROEST_KUMA_KEY              # name must start with BIFROEST_
```

Setting both is an error. YAML secrets are kept in memory only. If a type needs a secret and none is set, the
source does not poll, and its admin state shows `no API key set` or `no auth secret set`.

## Polling, limits and stale data

| What | Value |
|---|---|
| Poll interval | `interval` per source (default 30 s, 10–3600 s). The first poll runs right after start or a change. |
| Connect / TLS handshake timeout | 3 s |
| Request timeout (`kuma-*`, `gatus`) | 5 s per request (a status page needs two requests) |
| Request timeout (`http`) | per target `timeout` (default 5 s, max 15 s), at most 8 targets in parallel |
| Whole poll | at most 60 s |
| Response size | 2 MiB (`kuma-*`, `gatus`); `http` checks read at most 64 KiB of the body and discard it |
| Accepted response | HTTP 200 (`kuma-*`, `gatus`); anything else is an error |
| Redirects | at most 3, only to the same scheme and host |
| Proxy | environment proxy variables are ignored |
| Monitors per source | 2000 |
| History | the last 50 beats per monitor |

**Failures.** A failed poll keeps the last good data. Bifröst logs one line when a source starts failing and one
when it recovers, rather than one per poll. After **10 minutes** without a successful poll, the data is
**stale**. Users then see the source marked *stale* with the note "*Name* is currently unreachable", and the
dots of its tiles turn to *unknown*. Admins see the error text in the source list.

**Hot reload.** When an admin edits a source in the UI, the change applies at once:

- Changes to `name`, `public_url`, `visible_to` or `rules` keep the running poller and its data.
- Changes to the type, URL, slug, targets, auth, interval, enabled flag or secret restart the poller. This
  discards its data, including the in-memory history of `http` sources.

The browser polls `/api/status` every 30 s while the tab is visible, regardless of the source intervals.

## Visibility

Visibility is decided **per monitor**, on the server, for every request:

1. **Admins** see every source and monitor. Admins are members of `access.admin_group`. They also see the
   upstream message of the latest check.
2. For everyone else, Bifröst goes through the source's `rules` **in order**. The **first rule that matches**
   the monitor decides: the monitor is visible if the user is in one of that rule's `visible_to` groups.
3. If no rule matches, the source's own `visible_to` decides.
4. A missing or empty `visible_to`, on a rule or on the source, means **admins only**.

Incident and maintenance notices belong to the source as a whole. Only users in the **source's** `visible_to`
see them. A user who sees some monitors only through rules does not see the notices.

A user is shown a source only if they can see at least one of its monitors, or if they are in the source's
`visible_to`. In the second case the source appears even when it has no visible monitors. Groups without a
visible monitor are left out.

### Rule matching

```yaml
rules:
  - match: {group: Databases}          # upstream group of the monitor
    visible_to: [dba]
  - match: {monitor: "17"}             # monitor key (see the type table)
    visible_to: []                     # admins only
  - match: {name: Website}             # monitor name as shown
    visible_to: [bifroest_user]
```

| Match field | Compared with |
|---|---|
| `group` | the monitor's **upstream** group: Kuma status page group, Gatus group or `http` target group. This is **not** a user group. |
| `monitor` | the monitor key, e.g. Kuma id `"17"`, Gatus key or target name |
| `name` | the monitor's display name |

Matching is exact and case-sensitive. A rule needs at least one field. If a rule sets several fields (possible
in YAML and the API), all of them must match. The UI rule editor sets one field per rule (**Group**, **Monitor
key** or **Monitor name**).

**User groups come from the login.** They are the IdP groups in the session (see [OIDC](oidc.md)). If a user's
group membership changes at the IdP, the new groups apply after their next login. If a user has so many groups
that they do not fit into the session cookie, Bifröst keeps the access groups and the groups referenced by
status sources. Visibility edits by admins apply immediately for users who are already logged in.

### Example 1: team-wide source, sensitive parts restricted

```yaml
- id: homelab
  type: kuma-statuspage
  name: Homelab
  url: "http://uptime-kuma:3001"
  slug: main
  visible_to: [team]
  rules:
    - match: {group: Databases}
      visible_to: [dba]
    - match: {monitor: "17"}      # the password vault
      visible_to: []
```

Status page groups: *Web* (monitors 12 Cloud, 13 Wiki, 17 Vault) and *Databases* (monitor 20 Postgres).

| User (groups) | Sees | Notices |
|---|---|---|
| admin (`bifroest_admin`) | everything, including upstream messages | yes |
| bob (`team`) | Web: Cloud, Wiki | yes |
| dave (`dba`) | Databases: Postgres | no, because dave is not in the source's `visible_to` |
| carol (no matching group) | nothing; the source is not listed at all | no |

Bob does not see Vault even though he is in `team`, because rule 2 matches first. Rules can also *widen*
access: dave is not in `team` but still sees Postgres.

### Example 2: admin-only source with one shared monitor

```yaml
- id: infra
  type: gatus
  name: Infrastructure
  url: "http://gatus:8080"
  # no visible_to: everything else is admins only
  rules:
    - match: {name: Website}
      visible_to: [bifroest_user]
```

Every user sees the source *Infrastructure* with exactly one monitor, *Website*. Users see no other endpoints,
no counts and no notices. Admins see everything.

### Example 3: one Kuma instance, split per team

```yaml
- id: kuma-all
  type: kuma-metrics
  name: Services
  url: "http://uptime-kuma:3001"
  secret_env: BIFROEST_KUMA_KEY
  visible_to: []                    # default: admins only
  rules:
    - match: {name: Billing API}
      visible_to: [billing]
    - match: {name: Shop}
      visible_to: [billing, frontend]
    - match: {name: Website}
      visible_to: [bifroest_user]
```

`kuma-metrics` has no groups, so these rules match by `name`. You can also match by `monitor` with the Kuma
id. A `billing` user sees Billing API, Shop and Website (assuming they are also in `bifroest_user`). A
`frontend` user sees Shop and Website. Every other Kuma monitor stays admin-only. Because `visible_to` is
empty, no user gets the "admins see everything" view by accident.

## For users: status column, tile dots and the toggle

- **Status column and pill.** The dashboard lists every source and monitor you may see, with state, response
  time, 24 h uptime and recent history where the type provides them. The pill at the top summarises the state
  and links to the source's public status page if the admin set `public_url`.
- **Linking a tile to a monitor.** Choose **Edit**, open a tile (**Edit link**) and pick a monitor under **Status
  monitor**. The list contains only monitors you are allowed to see, grouped as *Source · Group*. **No monitor
  (no dot)** removes the link. The tile then shows a coloured dot for that monitor. The dashboard stores:

  ```json
  {"id": "cloud", "title": "Cloud", "url": "https://cloud.example.com", "category": "apps",
   "icon": null, "status": {"source": "homelab", "monitor": "12"}}
  ```

  If the monitor is later hidden from you or removed upstream, the tile shows no dot. The editor then shows
  *Monitor not available* with the hint "This monitor is not (or no longer) visible to you".
- **Turning it off.** **Appearance → Show server status** is a per-user switch, on by default. When it is off,
  the status column, the pill and the tile dots are hidden, and the browser stops requesting `/api/status`
  entirely.

### Legacy `monitor` field

Dashboards from Bifröst v1 store a tile's monitor as a bare Kuma id: `"monitor": 12`. Bifröst still accepts
this on load and import, and converts it to `"status": {"source": "legacy", "monitor": "12"}`. Such tiles show a
dot only if a source with the id `legacy` exists. `bifroest migrate-v1` creates that source from the v1 Kuma
settings, as a `kuma-statuspage` source visible only to the admin group until an admin changes its
visibility.

## Admin API

All endpoints require an admin session. Changing requests also need the CSRF header (see
[Architecture and security](architecture-security.md)).

| Method and path | Purpose |
|---|---|
| `GET /api/admin/sources` | List with `locked`, `secret_set` and `health` (`state`, `at`, `tried`, `error`, `monitors`) |
| `POST /api/admin/sources` | Create (body: config keys + optional `secret`) |
| `PUT /api/admin/sources/{id}` | Replace a UI source (`id` must match; `secret` and `clear_secret` are optional) |
| `DELETE /api/admin/sources/{id}` | Delete a UI source and its secret |
| `POST /api/admin/sources/{id}/test` | Poll now → `{"ok": true, "monitors": n}` or `{"ok": false, "error": "…"}` |
| `PUT /api/admin/source-order` | `{"ids": [...]}`: every UI source id exactly once |

Locked (YAML) sources return `403` for update and delete. For any logged-in user, `GET /api/status` and
`GET /api/monitors` return the already-filtered view.
