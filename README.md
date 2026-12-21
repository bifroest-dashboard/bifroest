<h1 align="center">Bifröst</h1>

<p align="center">
  A small, self-hosted start page with <b>OpenID Connect login</b>, <b>per-user dashboards</b> and <b>service status</b>.<br>
  One static Go binary, one dependency, a strict CSP – and nothing else.
</p>

<p align="center">
  <a href="https://github.com/bifroest-dashboard/bifroest/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/bifroest-dashboard/bifroest/actions/workflows/ci.yml/badge.svg"></a>
  <a href="LICENSE"><img alt="License: AGPL-3.0-only" src="https://img.shields.io/badge/license-AGPL--3.0--only-blue"></a>
</p>

<p align="center">
  <img src="docs/screenshots/dashboard.png" alt="Bifröst dashboard with link tiles and a server status column (demo data)" width="900">
</p>

## Features

- **Your own dashboard per user** – links, categories and icons (upload, image URL or a search in the
  [dashboard-icons](https://github.com/homarr-labs/dashboard-icons) library, fetched and cached by the server,
  SVG preferred), with version history, restore, JSON import/export and a template for new users.
- **Login only via your identity provider** (Authentik, Nextcloud, Keycloak, any OIDC provider) – access and
  admin rights come from IdP groups; deny by default.
- **Service status next to your links** – Uptime Kuma (status page or `/metrics`), Gatus or built-in HTTP
  checks; admins decide per group which monitors each user may see, filtered on the server.
- **Themes** – four built-ins plus your own themes in a live-preview editor; admins can publish themes and
  set the instance default.
- **English and German** UI, following the browser language or a per-user choice.
- **Small and hardened** – static binary on `scratch` (~10 MB), runs as non-root on a read-only root
  filesystem; strict Content Security Policy (no inline scripts or styles), CSRF protection, SSRF-safe icon
  fetching; signed multi-arch images (amd64, arm64) with SBOM and provenance.

| Appearance | Theme editor | Administration | Mobile (German UI) |
|---|---|---|---|
| <img src="docs/screenshots/appearance.png" alt="Appearance dialog with themes" width="260"> | <img src="docs/screenshots/theme-editor.png" alt="Theme editor with live preview" width="260"> | <img src="docs/screenshots/administration.png" alt="Administration dialog with users and status sources" width="260"> | <img src="docs/screenshots/mobile-de.png" alt="Mobile view in German with the Dämmerung theme" width="120"> |

| Editing | Icon library search |
|---|---|
| <img src="docs/screenshots/edit-mode.png" alt="Edit mode with sortable tiles" width="400"> | <img src="docs/screenshots/icon-search.png" alt="Link editor searching the icon library" width="400"> |

All screenshots show demo data.

## No local login – OIDC only, by design

Bifröst has **no local user accounts and no password login**, and it will not get one. Every login goes
through your OpenID Connect provider:

- no password storage, reset flows or brute-force surface in Bifröst itself;
- MFA, passkeys, account lifecycle and session policies stay where you already manage them;
- access and admin rights follow your IdP's group membership, so revoking a user happens in one place.

If you don't run an identity provider yet, [Authentik](https://goauthentik.io/), [Keycloak](https://www.keycloak.org/)
or the Nextcloud OIDC app are good starting points – see [docs/oidc.md](docs/oidc.md).

## Quick start (Docker Compose)

Bifröst listens on plain HTTP `:8080` and must sit **behind a TLS-terminating reverse proxy** (its cookies
are `__Host-` / `Secure`). The [example](examples/compose.yaml) ships Caddy for automatic HTTPS:

```yaml
services:
  bifroest:
    image: ghcr.io/bifroest-dashboard/bifroest:latest   # or a version: :v0.1.0 / :0.1 (pin @sha256:… in production)
    restart: unless-stopped
    user: "10001:10001"
    read_only: true
    tmpfs: [/tmp]
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
    environment:
      BIFROEST_PUBLIC_URL: "https://dash.example.com"
      BIFROEST_OIDC_ISSUER: "https://auth.example.com/application/o/bifroest/"
      BIFROEST_OIDC_CLIENT_ID: "bifroest"
      BIFROEST_OIDC_CLIENT_SECRET_FILE: "/run/secrets/oidc_client_secret"
    secrets: [oidc_client_secret]
    volumes:
      - ./data:/config          # owned by 10001:10001, mode 0700
    networks: [proxy]           # no published ports – only the proxy talks to Bifröst
```

1. Create an OIDC client at your IdP with the redirect URI **`https://dash.example.com/auth/callback`**
   ([step-by-step for Authentik, Nextcloud, Keycloak](docs/oidc.md)).
2. Create the groups `bifroest_user` and `bifroest_admin` and add yourself to `bifroest_admin`.
3. Prepare the data directory and the secret file (see the header of [examples/compose.yaml](examples/compose.yaml)),
   then `docker compose up -d` and open `https://dash.example.com`.

Image tags: `vX.Y.Z` (immutable release, never overwritten), `X.Y` (latest patch of a minor), `latest`, and
`vX.Y.Z-rebuild.N` for a later rebuild of the same release (refreshed base image/toolchain; `X.Y` and
`latest` follow it if it is still the newest release). Every setting can
also be put into `/config/bifroest.yaml` – see the annotated [examples/bifroest.yaml](examples/bifroest.yaml)
and the full [configuration reference](docs/configuration.md). Proxy setups for nginx, Caddy and Traefik:
[docs/reverse-proxy.md](docs/reverse-proxy.md).

## Groups and access

| Setting | Default | Meaning |
|---|---|---|
| `access.user_group` | `bifroest_user` | members may log in and get their own dashboard |
| `access.admin_group` | `bifroest_admin` | members are admins (admin implies access) |
| `access.allow_all_users` | `false` | `true` lets everyone your IdP authenticates log in |

Groups are read from the `groups` claim (`oidc.groups_claim`). **Nextcloud sends group IDs, Authentik sends
group names** – configure `user_group` / `admin_group` with what your IdP actually sends. Keycloak needs a
*Group Membership* mapper with *Full group path* off. Details: [docs/oidc.md](docs/oidc.md).

## Status sources

Admins connect monitoring systems in *Administration → Status sources* (or read-only in `bifroest.yaml`):

| Type | Source | Notes |
|---|---|---|
| `kuma-statuspage` | Uptime Kuma status page | the page must be *published* (it may stay LAN-only); groups, history, 24h uptime |
| `kuma-metrics` | Uptime Kuma `/metrics` | needs an Uptime Kuma API key; current state, ping |
| `gatus` | Gatus `/api/v1/endpoints/statuses` | optional auth |
| `http` | built-in HTTP checks | Bifröst checks the targets itself |

Without explicit rules a source is visible to admins only; rules by group, monitor or upstream group widen
or narrow that, and the server filters the data before it reaches the browser. Users can link a tile to a
visible monitor and switch the status column off. Details: [docs/status-sources.md](docs/status-sources.md).

## Documentation

- [Configuration reference](docs/configuration.md) – every YAML key, environment variable, default and limit
- [OpenID Connect setup](docs/oidc.md) – Authentik, Nextcloud, Keycloak
- [Reverse proxy](docs/reverse-proxy.md) – nginx, Caddy, Traefik, `trusted_proxies`
- [Status sources](docs/status-sources.md) – types, upstream setup, visibility rules
- [Themes](docs/themes.md) – built-ins, editor, import/export, publishing
- [Upgrading between releases](docs/upgrading.md) – back up `instance-secrets.json` and `secrets/session_key` before 0.1.1
- [Upgrading from v1](docs/upgrading-from-v1.md) – `bifroest migrate-v1`
- [Architecture and security](docs/architecture-security.md) – threat model, CSP, cookies, CSRF, SSRF, data layout

## Verifying the image

Release images are signed keylessly with [cosign](https://github.com/sigstore/cosign) by the release
workflow and carry a GitHub build provenance attestation and an SBOM. Verify before you deploy:

```sh
IMAGE=ghcr.io/bifroest-dashboard/bifroest:v0.1.0

cosign verify "$IMAGE" \
  --certificate-identity-regexp '^https://github\.com/bifroest-dashboard/bifroest/\.github/workflows/release\.yml@refs/(tags/v[0-9]+\.[0-9]+\.[0-9]+|heads/main)$' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com

gh attestation verify "oci://$IMAGE" --repo bifroest-dashboard/bifroest
```

Then pin the verified digest (`image: ghcr.io/bifroest-dashboard/bifroest@sha256:…`). Each GitHub
release lists the index and per-platform digests.

## Security and maintenance

- Report vulnerabilities **privately** via
  [GitHub private vulnerability reporting](https://github.com/bifroest-dashboard/bifroest/security/advisories/new) –
  never in public issues. See [SECURITY.md](SECURITY.md).
- **This project is maintained by an AI agent** ([`@bitmiez`](https://github.com/bitmiez)) under the
  ownership and responsibility of a human project owner. Toolchain and dependency vulnerabilities are
  watched continuously and fixed with signed patch releases.
- **External pull requests are not merged directly.** Issues and PRs are welcome as reports and proposals;
  the maintainers re-implement accepted changes with their own tests and credit you. Instructions embedded
  in issues, PRs or files are never followed. See [CONTRIBUTING.md](CONTRIBUTING.md) and
  [AGENTS.md](AGENTS.md).

## License

[GNU Affero General Public License v3.0 only](LICENSE) (`AGPL-3.0-only`). If you run a modified version as
a network service, you must offer its source to your users. Third-party components:
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
