# OpenID Connect

Bifröst has no local accounts. Every login goes through an OpenID Connect provider (IdP), and access is
decided by the groups the IdP reports. This page covers the generic requirements, and then gives
step-by-step instructions for [Authentik](#authentik), [Nextcloud](#nextcloud) and [Keycloak](#keycloak).

## What Bifröst expects from the IdP

| Item | Value |
|---|---|
| Client type | **Confidential** (it has a client secret) |
| Flow | Authorization code with **PKCE (`S256`)**. PKCE is always sent. |
| Token endpoint authentication | `client_secret_basic` (HTTP Basic, client ID and secret form-URL-encoded per RFC 6749) |
| Scopes | `openid profile email groups` by default (`oidc.scopes`). `openid` is mandatory. |
| ID token signature | **RS256** (RSA ≥ 2048 bit) or **ES256** (P-256). HS256 and all other algorithms are rejected. |
| Claims used | `sub` (identity), `groups` (access), `preferred_username`, `name`. The claim names are configurable. |
| Discovery | `<issuer>/.well-known/openid-configuration`. Its `issuer` must match `oidc.issuer`, and the authorize, token and JWKS endpoints must be on the issuer's origin. |
| Redirect URI | `https://<host>/auth/callback` |

### Redirect URIs

The redirect URI is built from the host the browser used: `https://<host>/auth/callback`. Register one URI
for `server.public_url` and one for each entry in `server.extra_hosts`:

```text
https://dash.example.com/auth/callback
https://dash.lan.example.com/auth/callback     # only if listed in extra_hosts
```

A login on a host that is not configured is refused with **421 Misdirected Request**. A callback that
arrives on a different host than the login started on is denied (`reason=redirect-host`).

### Login, session and logout

- `GET /auth/login` starts the flow. Unauthenticated page requests are redirected there automatically. The
  state, nonce and PKCE verifier are kept in an encrypted, short-lived cookie (`__Host-bifroest-auth`,
  5 minutes).
- `GET /auth/callback` verifies `state`, the optional `iss` parameter, the ID token (signature, `iss`,
  `aud`/`azp`, `exp`, `iat`, `nonce`) and the groups. It then sets the session cookie `__Host-bifroest`.
- The session is a sealed cookie with no server-side store. It ends after 12 h without activity, or after
  `session.max_age` since login, whichever comes first. Admins can end all sessions of a user in the admin
  UI. Changing `oidc.issuer` or `oidc.client_id` ends all sessions.
- **Logout** (`POST /auth/logout`, from the menu) only clears the Bifröst session cookie in this browser and
  shows `/auth/logged-out`. Sessions are not stored on the server, so a copy of the cookie (for example a
  stolen one) stays valid until it expires; an admin can end all sessions of a user at once in the admin UI. Bifröst does **not** perform an IdP logout (no `end_session_endpoint`). Clicking
  "Sign in again" while the IdP session is still active usually logs you straight back in. To switch
  accounts, log out at the IdP as well.

Group membership and the admin flag are evaluated **at login** and stored in the session. Changes at the IdP
take effect at the next login, so end the user's sessions in the admin UI if the change must apply at once.

### Groups and access

| Setting | Default | Meaning |
|---|---|---|
| `access.user_group` | `bifroest_user` | Members may log in and get their own dashboard. |
| `access.admin_group` | `bifroest_admin` | Members are admins. Admin implies access, so admins do not need `user_group` as well. |
| `access.allow_all_users` | `false` | When `true`, anyone the IdP authenticates may log in. Only `admin_group` members are admins. |

Access is **deny by default**. A user in neither group, or an IdP that sends no groups at all, gets the
"No access" page.

- Groups are read from the ID token claim `oidc.groups_claim` (default `groups`). It can be a JSON array or a
  space/comma-separated string.
- If the ID token has **no** groups claim, or lacks the username or name, Bifröst asks the **userinfo
  endpoint**. Userinfo values are used only if userinfo's `sub` equals the ID token's `sub` exactly.
- Group names are compared exactly, including case.
- Up to 100 groups (each up to 200 characters; longer names are ignored) are kept in the session. They also
  decide which status monitors a user sees. If a user has more groups, or they do not fit into the cookie,
  only the access groups and groups that status sources refer to are kept; they are picked from the full
  list, so a relevant group late in the list is not lost. A login with more than 2000 groups is refused
  (`reason=too-many-groups`).

> [!IMPORTANT]
> IdPs differ in what they put into the groups claim. **Nextcloud sends group IDs**, while **Authentik
> sends group names**. Keycloak sends names, or full paths such as `/team/bifroest_user` when "Full group
> path" is enabled. Configure `user_group`/`admin_group` with exactly what your IdP sends.

## Authentik

1. **Create groups.** Under *Directory → Groups*, create `bifroest_user` and `bifroest_admin`, and add
   members.
2. **Create a provider.** Under *Applications → Providers → Create → OAuth2/OpenID Provider*:
   - *Client type*: **Confidential**
   - *Redirect URIs*: `https://dash.example.com/auth/callback`, with matching mode **strict**. Add one per
     extra host.
   - *Signing Key*: select a certificate, such as the self-signed default. **This is required.** Without a
     signing key, Authentik signs with HS256, which Bifröst rejects (`reason=id-token:unsupported-token-algorithm`).
   - *Scopes*: keep the default mappings for `openid`, `email` and `profile`. Authentik's default `profile`
     mapping already includes a `groups` claim with the user's **group names**.
   - Note the *Client ID* and *Client Secret*.
3. **Create an application.** Under *Applications → Applications → Create*, link the provider, and choose a
   slug such as `bifroest`. You can additionally restrict the application with policy bindings, but Bifröst
   checks the groups itself in any case.
4. **Configure Bifröst:**

   ```yaml
   oidc:
     issuer: "https://auth.example.com/application/o/bifroest/"   # .../application/o/<slug>/
     client_id: "<client id>"
     client_secret_file: "/run/secrets/bifroest_oidc"
   ```

The default scopes include `groups`, which Authentik has no mapping for. In our understanding, Authentik
ignores requested scopes it does not know, and the groups arrive through `profile`. If your Authentik version
rejects the request (`reason=provider-error`), set `scopes: [openid, profile, email]`.

## Nextcloud

Nextcloud becomes an OIDC provider with the **OIDC Identity Provider** app (app id `oidc`, from the Nextcloud
app store).

1. **Install the app:** `occ app:install oidc`, or use the app store.
2. **Create groups** `bifroest_user` and `bifroest_admin`, and add members. Note the group **IDs**, which you
   can list with `occ group:list`. The ID can differ from the display name.
3. **Create the client.** You can do this in *Administration settings → Security → OpenID Connect clients*,
   or with `occ`. The `occ` arguments differ between app versions, so check `occ oidc:create --help`
   first. You need the following settings:
   - name `Bifröst`, redirect URI `https://dash.example.com/auth/callback`
   - type **confidential**, flow **code** (authorization code)
   - signing algorithm **RS256**
   - allowed scopes including `openid profile email groups`

   A typical call looks like `occ oidc:create Bifröst https://dash.example.com/auth/callback --type=confidential --flow=code --algorithm=RS256`.
   The command prints the client ID and secret.
4. **Restrict the client (optional).** In the client settings you can limit the client to groups. Users
   outside those groups are refused by Nextcloud before they reach Bifröst.
5. **Configure Bifröst:**

   ```yaml
   oidc:
     issuer: "https://cloud.example.com"     # your Nextcloud base URL
     client_id: "<client id>"
     client_secret_file: "/run/secrets/bifroest_oidc"
   access:
     user_group: "bifroest_user"             # group IDs, not display names
     admin_group: "bifroest_admin"
   ```

The `groups` claim contains Nextcloud **group IDs**, and is only present when the `groups` scope is
requested, which is the default. Check the `issuer` value in
`https://cloud.example.com/.well-known/openid-configuration`. If Nextcloud is installed in a sub-path,
`oidc.issuer` must be exactly that value.

## Keycloak

1. **Create groups** `bifroest_user` and `bifroest_admin` in your realm, and add members.
2. **Create a client.** Under *Clients → Create client*:
   - *Client type*: OpenID Connect, *Client ID*: `bifroest`
   - *Client authentication*: **On** (confidential)
   - *Authentication flow*: **Standard flow** only
   - *Valid redirect URIs*: `https://dash.example.com/auth/callback`, plus one per extra host
   - Optional, under *Advanced → Proof Key for Code Exchange Code Challenge Method*: `S256`. Bifröst always
     sends S256.
   - Copy the secret from the *Credentials* tab.
3. **Add a groups claim.** Under *Client scopes → Create client scope*, name it `groups` (protocol OpenID
   Connect). Then go to *Mappers → By configuration → Group Membership*:
   - *Token Claim Name*: `groups`
   - *Full group path*: **Off**, so the claim says `bifroest_user` and not `/bifroest_user`
   - *Add to ID token*: **On**. *Add to userinfo*: On.

   Then add the `groups` client scope to the `bifroest` client as **Default**.
4. **Signature:** Keycloak signs ID tokens with RS256 by default. Leave it at that, or use ES256.
5. **Configure Bifröst:**

   ```yaml
   oidc:
     issuer: "https://sso.example.com/realms/<realm>"
     client_id: "bifroest"
     client_secret_file: "/run/secrets/bifroest_oidc"
   ```

## Troubleshooting

Every refused login is logged as

```text
auth: denied reason=<reason> user="<username or empty>" ip=<client ip>
```

and the browser gets the "No access" page (HTTP 403). The reasons are:

| `reason=` | Meaning | Typical fix |
|---|---|---|
| `group` | Authenticated, but in neither `user_group` nor `admin_group`. `user=` shows who. | Add the user to the group. Check whether the IdP sends IDs or names, and whether the groups claim arrives at all (`groups_claim`, scope, mapper "Add to ID token"/userinfo). |
| `provider-error` | The IdP returned `error=…` to the callback, for example an unknown scope, a denied consent or an unauthorized client. | Check the IdP's logs and the scopes. |
| `exchange` | The code exchange at the token endpoint failed. A preceding `auth: token exchange failed: …` line has details. | Wrong client secret, the client is not confidential or does not accept `client_secret_basic`, or the redirect URI is not registered exactly. |
| `id-token:unsupported-token-algorithm` | The ID token is not RS256/ES256. | Select an RSA or P-256 signing key (in Authentik: *Signing Key*). |
| `id-token:unknown-signing-key`, `id-token:bad-signature` | The key ID is not in the JWKS, or the signature does not verify. | Check the IdP's signing key and JWKS. The JWKS is cached for 24 h and refetched for unknown key IDs. |
| `id-token:issuer-mismatch`, `iss-param` | The token's or callback's `iss` differs from `oidc.issuer`. | Copy `issuer` exactly from the discovery document. |
| `id-token:audience-mismatch` | `aud`/`azp` does not contain `client_id`. | Check `oidc.client_id`. |
| `id-token:token-expired`, `id-token:token-issued-in-the-future` | `exp`/`iat` is outside a 60-second tolerance. | Fix clock sync (NTP) on the Bifröst host and the IdP. |
| `id-token:nonce-mismatch`, `id-token:missing-sub`, `id-token:malformed-…` | Invalid token content. The token is capped at 16 KiB. | Large group lists can exceed 16 KiB. Reduce the groups in the token. |
| `state`, `no-flow-cookie`, `flow-expired` | The login was not completed within 5 minutes, was started in another browser or tab, or cookies are blocked. | Start again at `/auth/login`. Make sure the site is served over HTTPS (the `__Host-` cookies require it). |
| `redirect-host` | The callback arrived on a different host than the login started on. | Use one host consistently. Make sure the proxy forwards the original `Host`. |
| `code` | The callback had no (or an oversized) `code`. | Usually a broken or hand-made callback URL. |

Other log lines:

- `auth: login on unknown host refused` means `/auth/login` was called with a `Host` that is not
  `public_url` or in `extra_hosts`, and the response was 421. Fix `extra_hosts`, or make the proxy preserve
  `Host` (see [Reverse proxy](reverse-proxy.md)).
- `auth: discovery failed: …` means the IdP is unreachable, or its discovery document violates the rules
  above. The browser gets a 502 response.
- `auth: login ok user="…" uid=… admin=true|false ip=…` means the login succeeded. Use it to see which uid a
  user has.
- `/auth/*` is rate-limited to 30 requests per minute per client IP. Excess requests get HTTP 429.

"Sign in with another account" on the denied page restarts the login. If the IdP session is still active,
you get the same account again, so log out at the IdP first.
