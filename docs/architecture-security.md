# Architecture and security

This page summarises how Bifröst is built and which threats it defends against. Every statement refers to
the code in `internal/app/`, `web/` and the `Dockerfile`. To report a vulnerability, see
[../SECURITY.md](../SECURITY.md).

## Overview

Bifröst is a single static Go binary (standard library plus `go.yaml.in/yaml/v3` for the config file). The
frontend is vanilla JavaScript, CSS and HTML embedded into the binary (`web/`). There is no database: all state
lives as JSON files in one data directory.

```
Browser ──HTTPS──> reverse proxy ──HTTP──> Bifröst (:8080) ──> data dir (/config)
                                             │
                                             ├── OIDC provider (discovery, token, JWKS, userinfo)
                                             ├── icon fetch (public HTTPS only, any user)
                                             └── status sources (admin-configured, may be internal)
```

Request flow:

1. Anonymous requests to `/` are redirected to `/auth/login`. API calls without a session get `401`.
2. Login runs the OIDC authorization code flow with PKCE against the configured issuer (see [oidc.md](oidc.md)).
3. After the callback, Bifröst issues an encrypted session cookie. Every later request resolves the user
   **only** from that cookie.
4. Each user edits their own dashboard, icons, UI settings and themes under `users/<uid>/`.
5. Admins also manage users, the dashboard template for new users, published themes and status sources
   (see [status-sources.md](status-sources.md), [themes.md](themes.md)).
6. Background pollers fetch status sources. `/api/status` returns a copy that is filtered for the session on
   the server.

## Trust boundaries and assets

| Boundary | Trusted? | Notes |
|---|---|---|
| Browser / user input | No | All input is validated on the server; the UI only hides what the server already denies. |
| Reverse proxy | Partly | Terminates TLS. Its `X-Real-IP` header is believed only from `server.trusted_proxies` and only for logs and rate limits. |
| OIDC provider | Yes | Decides who exists and which groups they have. Bifröst verifies its tokens but cannot detect a compromised IdP. |
| Admins | Yes, within the instance | Admins configure server-side fetch targets and can read or delete any user's dashboard. |
| Status source upstreams | No (data) | Responses are size-capped and parsed into fixed fields; free text reaches admins only. |
| Icon URLs | No | Fetched only from public HTTPS addresses (see [SSRF](#ssrf-and-outbound-requests)). |
| Operator (config, data dir, container) | Yes | Has the session key and all data. |

Assets worth protecting:

- `secrets/session_key`: master key for session cookies, login flow cookies and stored source secrets.
- The OIDC client secret (`oidc.client_secret` / `client_secret_file`, env `BIFROEST_OIDC_CLIENT_SECRET[_FILE]`).
- Status source credentials (API keys, auth headers).
- Per-user dashboards, which can reveal internal hostnames.
- Monitor names and status of internal services.

## Authentication and sessions

OIDC is the only login method. There are no local accounts or passwords. The client is implemented in
`auth.go` with the standard library only.

**Discovery**

- The issuer must be an `https` URL. `/.well-known/openid-configuration` (built from the issuer without a
  trailing `/`) must report **exactly** the configured `issuer`, character for character.
- The authorization, token and JWKS endpoints must share the issuer's origin (scheme and host), otherwise
  discovery fails. A userinfo endpoint on another origin is ignored.
- The discovery document is cached for 1 hour. The OIDC HTTP client never follows redirects, ignores proxy
  environment variables, and caps responses at 1 MiB (5 s dial, 10 s overall timeout).

**Authorization request**

- `response_type=code`, PKCE `S256` with a 48-byte random verifier, and a 32-byte random `state` and `nonce`.
- `state`, `nonce`, verifier and redirect URI are kept in the sealed cookie `__Host-bifroest-auth`
  (lifetime 5 minutes). No server-side flow storage is needed.
- The redirect URI is `https://<host>/auth/callback`, built only for hosts in the allowlist
  (`server.public_url` plus `server.extra_hosts`). A login on any other `Host` is refused with
  `421 Misdirected Request`.

**Callback**

- The flow cookie must decrypt and be unexpired. If the provider sends an `iss` parameter, it must match.
  `state` is compared in constant time. The callback host must match the redirect URI stored in the flow.
  The `code` is limited to 4096 bytes.
- The code is exchanged with `client_secret_basic` plus the PKCE verifier (15 s limit).

**ID token validation**

- Only `RS256` or `ES256` are accepted. Tokens with a `crit` header or longer than 16 KiB are rejected.
- The key comes from the JWKS by `kid` and must match the algorithm: RSA keys need at least 2048 bits and an
  odd exponent ≥ 3, EC keys must be P-256 points that lie on the curve. Keys with `use` other than `sig`, or
  an `alg` that doesn't match, are skipped.
- JWKS is cached for 24 hours and refetched for an unknown `kid` at most every 30 seconds. A key set older
  than 24 hours is never used, also not while a refetch is failing (fail closed).
- Checks: `iss` equals the issuer exactly (no trailing-slash normalization; the optional callback `iss`
  parameter too); `aud` contains the client ID; `azp`, if present or if there are several audiences, equals
  the client ID; `exp` is present and not past (60 s skew); `iat` is present and not in the future (60 s
  skew); `nonce` matches in constant time; `sub` is 1–255 printable ASCII characters without spaces.
- Groups, username and display name come from configurable claims. If the ID token lacks one of them, the
  userinfo endpoint is asked. Its answer counts **only if its `sub` equals the verified token's `sub`**
  exactly (no trimming).
- More than 2000 groups from the IdP refuse the login (`auth: denied reason=too-many-groups`).

**User identity**

- `uid = first 32 hex characters of sha256(issuer + NUL + sub)`, with the configured issuer's trailing `/`
  removed (so existing uids stay stable). Usernames can change without affecting data ownership, and the
  same `sub` from a different issuer is a different user.

**Session cookie**

| Cookie | Content | Attributes |
|---|---|---|
| `__Host-bifroest` | Session: uid, session generation, profile incarnation, IdP binding, sub, username, display name, admin flag, login/expiry times, CSRF secret, groups | `Path=/; Secure; HttpOnly; SameSite=Lax`, `Max-Age` = remaining lifetime |
| `__Host-bifroest-auth` | Login flow: state, nonce, PKCE verifier, redirect URI | same, `Max-Age=300`, deleted after the callback |

- Cookies are sealed with AES-256-GCM (random 96-bit nonce). The keys are derived from the session key with
  HMAC-SHA256 per purpose (`session`, `auth-flow`). The cookie name is the additional authenticated data,
  so a flow cookie can't be replayed as a session cookie.
- The `__Host-` prefix requires HTTPS. That is why `server.public_url` must be an `https` origin.
- Lifetime: 12 hours idle, renewed at most every 10 minutes, and never longer than `session.max_age` after
  login (default `12h`, allowed 5m–720h).
- Groups are stored in the session (at most 100 groups of 200 characters each). If there are more, or the
  sealed cookie would exceed about 3500 bytes, only the access groups and groups referenced by status sources
  are kept, chosen from the full list. Username and display name are capped at 100 characters, `sub` at
  255; a `Set-Cookie` header above 4000 bytes is never sent (the login fails with `reason=session-cookie`).
- **Ending sessions:** each user has a session generation in `profile.json`. An admin's "end sessions" raises
  it, and every existing cookie of that user stops working on its next request.
- **Deleted users:** every profile gets a random incarnation id when it is created, and the session must
  carry the same one. A user who is deleted and logs in again gets a new profile, so none of the old cookies
  (with the old groups or admin flag) become valid again.
- **IdP binding:** the session carries a hash of `oidc.issuer` and `oidc.client_id`. Changing either one
  ends all existing sessions.
- Logout (`POST /auth/logout`, CSRF-protected) deletes the session cookie in this browser only. There is no
  server-side session list: a copy of the cookie taken earlier (e.g. stolen) stays valid until it expires.
  To end every session of a user at once, an admin uses "end sessions". Logout does not end the session at
  the IdP.

## Authorization

- **Deny by default.** Login succeeds only if the user is in `access.admin_group` (default `bifroest_admin`)
  or `access.user_group` (default `bifroest_user`). `access.allow_all_users: true` lets every user of the IdP
  in. A denial returns `403` and is logged as `auth: denied reason=group`.
- **Admin** means membership in `access.admin_group` at login. The flag lives in the sealed session.
  `requireAdmin` checks it on every `/api/admin/*` route, and unknown admin paths also go through it.
- Group changes at the IdP take effect at the next login. Until then the session keeps its groups and admin
  flag, at most for `session.max_age`. Use "end sessions" to force a new login.
- **User data is isolated.** Handlers take the user only from the session (`user(r)`), never from a request
  parameter. The only routes that take a uid from the URL are admin routes (list, end sessions, delete,
  export). Admin actions write an audit line: `admin: <action> target=<uid> by=<uid>`.
- **Status visibility is filtered on the server.** Each source has `visible_to` groups and optional
  per-monitor `rules`. A source without `visible_to` is visible to admins only. Upstream messages (`msg`),
  source errors and health are returned to admins only.

## Browser hardening

Every response carries these headers. Assets, icons and `/theme.css` replace `Cache-Control` with
revalidation or caching rules, and SVG icons get a stricter CSP (see below).

```
Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data: blob:; font-src 'self'; connect-src 'self'; form-action 'self' <issuer origin>; frame-ancestors 'none'; base-uri 'none'
X-Content-Type-Options: nosniff
Referrer-Policy: no-referrer
Cross-Origin-Opener-Policy: same-origin
Cross-Origin-Resource-Policy: same-origin
X-Frame-Options: DENY
Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=(), usb=(), interest-cohort=()
Cache-Control: no-store
```

- `<issuer origin>` is the scheme and host of `oidc.issuer`, for example `https://id.example.com`.
  `form-action` must allow it because the login redirect chain ends at the IdP. Discovery ensures that the
  authorization endpoint is on that origin.
- There are no inline scripts, inline styles or `style=` attributes. The JavaScript never uses `innerHTML`:
  text is set with `textContent`, and dynamic styles via CSSOM (`el.style.setProperty`), which the CSP
  allows.
- Server-rendered HTML (language, translated strings) is HTML-escaped. The `<body>` class comes from fixed
  values only (`bg-circuit`, `no-status`).
- Themes are colour data only: strict `#rgb`, `#rrggbb` or `#rrggbbaa` values plus a few numbers and enums.
  `/theme.css` renders them as one `:root{}` block of CSS variables. As a second check it allows only
  `[a-z0-9#%(),. -]` and no `url`, falling back to the default theme otherwise.
- Dashboard links must be absolute `http`/`https` URLs without credentials (no `javascript:` or `data:`).
- Static assets come from a fixed allowlist (`/assets/{name}`) and need a session, except the logo (also the
  favicon) and the font, which the public pages use and which carry no data. They are served
  `private, no-cache` with an ETag, so a new image never mixes old and new files.
- SVG icons are served with their own CSP `default-src 'none'; style-src 'unsafe-inline'; sandbox` in case
  one is opened directly.

## CSRF

Every state-changing route (`POST`, `PUT`, `DELETE`, including logout and admin actions) passes
`requireCSRF`. A request is refused (`403`, logged as `csrf: denied … reason=…`) unless **all** of these hold:

1. The `Host` is in the allowlist.
2. `Origin` is exactly `https://<Host>`.
3. `Sec-Fetch-Site` is `same-origin` (or absent, for browsers that don't send it).
4. `X-CSRF-Token` equals HMAC-SHA256(per-session random secret, `bifroest-csrf-v1`), compared in constant
   time. The frontend gets it from `/api/me`.
5. `Content-Type` is `application/json` (also `multipart/form-data` for icon upload). This rules out
   form posts.

`SameSite=Lax` cookies are a further layer. Dashboard writes also need `If-Match` with the current ETag
(`428` without it, `409` on a conflict), so stale tabs can't overwrite newer data.

## SSRF and outbound requests

Bifröst makes outbound requests of three kinds, with deliberately different rules.

**1. Icon fetch (any user).** `POST /api/icons` with a URL or an icon library slug, plus the library search
and previews (`GET /api/icons/library?q=`, `GET /api/icons/library/preview/<slug>`, rate limited). Any
logged-in user can trigger them, so they must never reach internal services:

- Only `https` on port 443 is allowed, without user info in the URL.
- **Dial-time check.** The connection is checked when it is opened (`net.Dialer.Control`), so a DNS answer
  that changes between check and connect can't bypass it. The resolved IP must be public and the port 443.
- Blocked: loopback, private, link-local, multicast, unspecified, plus `0.0.0.0/8`, `10.0.0.0/8`,
  `100.64.0.0/10`, `127.0.0.0/8`, `169.254.0.0/16`, `172.16.0.0/12`, `192.0.0.0/24`, `192.0.2.0/24`,
  `192.168.0.0/16`, `198.18.0.0/15`, `198.51.100.0/24`, `203.0.113.0/24`, `224.0.0.0/4`, `240.0.0.0/4`,
  `::/128`, `::1/128`, `64:ff9b::/96`, `64:ff9b:1::/48`, `100::/64`, `2001::/32`, `2001:db8::/32`,
  `2002::/16`, `fc00::/7`, `fe80::/10`, `ff00::/8`. IPv4-mapped IPv6 is unmapped before the check.
- At most 3 redirects, each checked again. No proxy from the environment, no keep-alive.
- Timeouts: 5 s for dial, TLS, response headers and the whole client; 8 s for the request. Responses are
  capped at 512 KiB.
- Slugs (`^[a-z0-9][a-z0-9-]{0,63}$`) are fetched from the icon library (default
  `https://cdn.jsdelivr.net/gh/homarr-labs/dashboard-icons`), `svg/` first, then `png/`, then `webp/`; the
  index `tree.json` is capped at 5 MiB and parsed defensively (only valid slugs, at most 20,000). The
  browser never loads from the library: previews are proxied, validated and cached by the server, so the
  CSP keeps `img-src 'self'`.
- Exception: an admin-configured `icons.library_url` is trusted for exactly its own origin (it may be a
  LAN mirror). Connections to that host and port skip the address check; redirects elsewhere and every
  other destination keep all rules above. `icons.library: off` disables library requests completely.
- Error messages are reduced to `blocked destination`, `too many redirects` or `network error`, so the
  feature can't be used to scan networks.

**2. Status sources (admins only).** Uptime Kuma, Gatus and HTTP checks usually target internal services, so
internal addresses are **allowed by design**. That is safe only because creating and changing sources is
admin-only (`/api/admin/sources`, with CSRF) or done in `bifroest.yaml`. Limits:

- Only `http`/`https` URLs without credentials; base URLs without query or fragment.
- 3 s dial and TLS timeout, 5 s per request (HTTP checks: per target 1–15 s, default 5 s), 60 s per poll.
  Responses are capped at 2 MiB. No proxy from the environment.
- Redirects only to the same scheme and host, at most 3.
- Interval 10–3600 s (default 30 s). At most 50 sources, 100 targets per HTTP source (8 in parallel), and a
  bounded Prometheus parser (20,000 samples, 64 KiB lines).
- `insecure_tls` (skip certificate verification) is an explicit per-target opt-in for HTTP checks only.
- Users never see raw upstream data: snapshots are reduced to normalized fields, free text is stripped of
  control characters and clipped, and `msg` and errors go to admins only.

**3. OIDC provider.** Only the configured issuer's origin (see [Authentication](#authentication-and-sessions)).

## Uploads

Icon uploads (multipart or fetched) and icons in imports go through the same validation:

- Size 1 byte to 512 KiB, with the request body limited to 576 KiB. The type comes from magic bytes, never
  from the file name or `Content-Type`.
- PNG, JPEG and GIF are fully decoded with the standard library. Dimensions are at most 1024×1024.
- WebP: the RIFF container is parsed (chunk bounds, size consistency, no trailing data) and the canvas
  must be at most 1024×1024. WebP isn't decoded because the standard library has no decoder.
- SVG: strict XML parsing; the root must be `<svg>`. Rejected: DTDs/entities, processing instructions,
  `script`, `foreignObject`, `iframe`, `embed`, `object`, `audio`, `video`, `handler`, `listener`, any
  `on*` attribute, `href`/`src` not starting with `#`, `javascript:`, `url(…)` other than `url(#…)`, and
  `@import`.
- The server picks file names: `<slug>-<8 hex of sha256>.<ext>`, matched against a regex on every access.
  Users never choose paths.
- Icon files are read and written through `os.Root` confined to the user's `icons/` directory. Symlinks and
  non-regular files are ignored. Writes go to a temporary file and are renamed into place.
- Per-user quota `limits.icons_mb` (default 20 MiB, at most 45 MiB), enforced under a per-user lock.
  Exports are streamed (one icon in memory at a time). The import body limit is derived from the quota
  (1 MiB dashboard + base64 of the quota + per-icon overhead, about 61.5 MiB at 45 MiB) and stays below the
  64 MiB cap, so every export of a user within the quota can be imported again. At most 2 exports/imports
  run at once. An import checks the dashboard version before it writes any icon, and removes the icons it
  added if saving fails. Dashboards are capped at 1 MiB, `limits.links` and `limits.categories`.

## Data layout and permissions

```
/config/                      0700, owned by UID 10001 in the image
├── bifroest.yaml             operator-provided config (read only)
├── secrets/session_key       0600, created on first start (48 random bytes, base64)
├── instance.json             0600  template, published themes, default theme, status sources (each with
│                                   its secret AES-256-GCM sealed in secret_sealed)
├── template/icons-<gen>/     icons of the new-user template (generation named in instance.json)
├── users/<uid>/              0700
│   ├── profile.json          0600  username, name, created, last login, last admin flag, session generation
│   ├── links.json            0600  dashboard
│   ├── backups/              0700  last 20 versions (0600)
│   ├── icons/                0700  icons (0600)
│   ├── ui.json, themes.json  0600
└── trash/<uid>-<unix>/       deleted users, purged after 30 days
```

- All writes are atomic: temporary file in the same directory, `fsync`, `rename`, then `fsync` of the
  directory. A crash leaves either the old or the new file.
- The `rename` is the commit point. A failure before it changes nothing. A failure after it (directory
  `fsync`) leaves the new state visible: it is kept and logged as not confirmed durable, and nothing it
  references is rolled back. Memory always follows what is on disk.
- State that must change together lives in one file, so one rename commits it: a status source and its
  sealed secret are one entry in `instance.json`. Where files depend on each other, the referenced files
  are written and made durable first, and the referencing file is the single commit point:
  - icons (the icon directory is `fsync`ed, and must succeed) before the `links.json` of an import or a new
    user names them;
  - a new template icon generation before the `instance.json` that names it. Old generations are removed
    only after that `instance.json` is known durable; otherwise at the next start, after the data directory
    was synced;
  - `migrate-v1`: `instance.json` (status source `legacy`), then the user directory, which is only moved into
    place once that `instance.json` is durable. It never replaces an existing user;
  - the 0.1.0 `instance-secrets.json`: its secrets move into `instance.json` in one write, only if every
    stored secret of an existing source can be decrypted (otherwise nothing changes, the file is kept and the
    sources present then are recorded so a later move never reaches a new or redirected source); the old
    file is removed only by a later start, after a successful `fsync` of the data directory (best effort,
    logged).
- New user directories are built under a temporary name and renamed into place, so a half-provisioned user
  is never visible.
- Source secrets are write-only through the API: responses only report `secret_set`, and neither secrets
  nor their sealed form are ever logged, returned or exported (pollers get a copy of the definition without
  it). A `secret_sealed` sent by a client is ignored, and `bifroest.yaml` does not accept the key. Secrets
  are sealed with a key derived for the purpose `instance-secrets`, with `source/<id>` as additional data, so a sealed value can't be moved to another source. Secrets of sources defined in
  `bifroest.yaml` come from `secret_file` or `secret_env` (names must start with `BIFROEST_`) and stay in
  memory only.
- If the session key is lost or replaced, all sessions end and stored source secrets can't be read any
  more (they are ignored with a log line and must be entered again). Back up `secrets/` together with the
  rest of the data directory, and protect the backup like a password.

## Container hardening

The image is `scratch`: one static binary (`CGO_ENABLED=0`, `-trimpath`), the CA bundle and an
`/etc/passwd` entry. It has no shell and no package manager. It runs as `USER 10001:10001`, writes only to
`/config` (and temporary multipart data to `/tmp`), and has a `HEALTHCHECK` that runs `/bifroest -health`.

Recommended Compose settings:

```yaml
services:
  bifroest:
    image: ghcr.io/bifroest-dashboard/bifroest:<version>
    user: "10001:10001"
    read_only: true
    tmpfs:
      - /tmp
    cap_drop: [ALL]
    security_opt:
      - no-new-privileges:true
    volumes:
      - ./data:/config
    # no published ports: reach it only through the reverse proxy network
```

HTTP server limits: header timeout 10 s, read/write 30 s, idle 120 s, headers 32 KiB. Fixed-window rate limits
per client IP: login/callback/logout 30/min, user API (dashboard, icons, backups, themes, import/export)
240/min, admin API 120/min. Exceeding a limit returns `429` with `Retry-After: 60`.

See [reverse-proxy.md](reverse-proxy.md) for the proxy side and [configuration.md](configuration.md) for all
settings.

## Logging and privacy

- Request logs contain method, **path only** (never query strings, so no OAuth `code` or `state`), status
  and duration. Successful requests to `/healthz`, `/api/status`, `/assets/` and `/icons/` aren't logged.
- Cookies, tokens, client secrets and source secrets are never logged. Go's internal HTTP server error log
  is discarded.
- Security events have stable prefixes for log watchers: `auth: denied reason=…`, `csrf: denied …`,
  `admin: denied …`, `ratelimit: …`, `admin: <action> target=… by=…`, `icons: fetch refused host=…`.
- Logs do contain usernames, uids, client IPs and dashboard change summaries (counts only, not URLs).
- The client IP comes from `X-Real-IP` only if the peer is in `server.trusted_proxies`. The default is
  loopback only (`127.0.0.0/8`, `::1/128`), so no LAN client or container can spoof its address; list your
  proxy's exact address or network explicitly, or set `none`.
- Bifröst sets no tracking or analytics. The only third-party requests are the optional icon library
  (index, previews and icons from jsDelivr by default; can be switched off or pointed at a mirror) and image
  URLs a user enters, all made by the server rather than the browser.

## Supply chain

- One third-party Go module (`go.yaml.in/yaml/v3`). `go mod verify` runs in the image build.
- The image build fails unless `go vet`, all tests and `govulncheck` pass.
- Release images are built by GitHub Actions with actions pinned to commit SHAs. They are signed with cosign
  (keyless, via GitHub OIDC) and published with an SBOM, build provenance and a GitHub attestation. See
  [Verifying the image](../README.md#verifying-the-image) for the `cosign verify` / `gh attestation verify`
  commands, pin images by digest, and report vulnerabilities as described in [../SECURITY.md](../SECURITY.md).
- An hourly workflow runs `govulncheck` on the source and on the binary of the latest released image.

## Out of scope and known limitations

- **A compromised IdP or IdP admin** can log in as anyone or grant the admin group. Bifröst trusts the
  configured issuer completely.
- **A malicious Bifröst admin** can read and delete every user's dashboard, point status sources at internal
  services, and read upstream messages. Only give the admin group to people who are trusted on the network.
- **Operator or host access** to `/config` exposes the session key, all dashboards and source secrets.
- **Reverse proxy misconfiguration** is not detected. Examples: serving over plain HTTP (the `__Host-`
  cookies then don't work), forwarding a wrong `Host`, too broad `trusted_proxies`, or exposing port 8080
  directly. See [reverse-proxy.md](reverse-proxy.md).
- **Denial of service.** Rate limits and size caps bound abuse by single clients, but there is no defence
  against volumetric or distributed attacks. Several read endpoints (`/api/status`, `/assets/`, `/icons/`,
  `/theme.css`) aren't rate-limited. Put a proxy or WAF in front if this matters.
- **Revocation latency.** Removing a user from a group at the IdP takes effect at their next login (at most
  `session.max_age`, default 12h) unless an admin ends their sessions. Deleting a user in Bifröst does not
  block them: if the IdP still lets them in, the next login creates a fresh, empty dashboard.
- **No IdP logout.** Logout ends the Bifröst session only.
- **Status data is only as trustworthy as its upstream.** A compromised Kuma or Gatus can report false
  states (but can't inject markup).
- **`insecure_tls` checks** can be intercepted on the network path; use them only for self-signed internal
  targets.
- **Links are not checked.** Bifröst doesn't scan dashboard link targets; a user can link to anything
  reachable over http(s).

Related: [../README.md](../README.md), [upgrading-from-v1.md](upgrading-from-v1.md).
