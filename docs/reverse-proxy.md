# Reverse proxy

Bifröst speaks plain HTTP on `:8080` and must run **behind a TLS-terminating reverse proxy**. It assumes
HTTPS everywhere:

- The cookies are `__Host-bifroest` and `__Host-bifroest-auth`, which are `Secure`, `HttpOnly`,
  `SameSite=Lax` and `Path=/`. Browsers only store them over HTTPS.
- `server.public_url` must be an `https://` origin, and redirect URIs are always built as
  `https://<host>/auth/callback`.
- Bifröst does not read `X-Forwarded-Proto`. It always assumes the browser talks HTTPS to the proxy.

Do not publish port 8080 to the internet. In Docker, put Bifröst and the proxy on a shared network and
expose only the proxy (see [examples/compose.yaml](../examples/compose.yaml)).

## Requirements

| Requirement | Why |
|---|---|
| **Preserve the `Host` header** | Bifröst checks the browser's host against `server.public_url` and `server.extra_hosts`. `/auth/login` on an unknown host returns **421**. Changes (`PUT`/`POST`/`DELETE`) require `Origin: https://<Host>`, so a rewritten `Host` breaks saving with 403 (`csrf: denied … reason=host` or `reason=origin`). |
| **Serve at the root path** | All routes are absolute (`/`, `/auth/…`, `/api/…`, `/assets/…`). A path prefix such as `https://example.com/dash/` is not supported. Use a dedicated (sub)domain. |
| **Forward the client IP as `X-Real-IP`** | See [Client IP](#client-ip). This is optional, but without it all logs and rate limits see the proxy's address. |
| **HTTPS on the standard port** | The origin the browser sends must equal `https://` + `Host`. A non-standard port works if the port is part of both `Host` and the configured host (`extra_hosts: ["dash.example.com:8443"]`). |

No WebSocket or streaming support is needed. Requests time out after 30 s, and request headers are limited
to 32 KiB.

### Client IP

Bifröst reads **only `X-Real-IP`**. `X-Forwarded-For` and `Forwarded` are ignored. The header is believed
only if the direct peer's address is in `server.trusted_proxies`:

- By default, only **loopback** (`127.0.0.0/8`, `::1`) is trusted. That fits a proxy on the same host that
  connects to `127.0.0.1:8080`.
- A proxy in a Docker network or on another machine must be listed explicitly. Use the narrowest range
  that contains the proxy, because every address in it can claim any client IP:
  - your proxy network's subnet (`docker network inspect <network>`), e.g. `trusted_proxies: ["172.30.0.0/24"]`
    (the [compose example](../examples/compose.yaml) pins its network to this subnet), or
  - `trusted_proxies: ["172.16.0.0/12"]` if you rely on Docker's automatically assigned subnets.
- Without a matching entry, Bifröst ignores the header and logs/rate-limits by the proxy's address.
- Set `none` if there is no proxy in front, or if you do not want the header to be trusted.

The client IP is used only for log lines and rate limits, never for access decisions.

## nginx

```nginx
server {
    listen 443 ssl;
    http2 on;
    server_name dash.example.com;

    ssl_certificate     /etc/ssl/dash.example.com/fullchain.pem;
    ssl_certificate_key /etc/ssl/dash.example.com/privkey.pem;

    # dashboard imports carry the icons (about 28 MiB with default limits, about 62 MiB at most)
    client_max_body_size 64m;

    location / {
        proxy_pass http://bifroest:8080;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
    }
}
```

Do not add `location` blocks that intercept paths such as `/login` or `/auth/`.

## Caddy

```caddyfile
dash.example.com {
    reverse_proxy bifroest:8080 {
        header_up X-Real-IP {remote_host}
    }
}
```

Caddy preserves `Host` and handles certificates automatically. It does not set `X-Real-IP` on its own, so
the `header_up` line is needed.

## Traefik (Docker labels)

```yaml
services:
  bifroest:
    image: ghcr.io/bifroest-dashboard/bifroest:<version>
    networks: [proxy]
    labels:
      - traefik.enable=true
      - traefik.http.routers.bifroest.rule=Host(`dash.example.com`)
      - traefik.http.routers.bifroest.entrypoints=websecure
      - traefik.http.routers.bifroest.tls.certresolver=letsencrypt
      - traefik.http.services.bifroest.loadbalancer.server.port=8080
```

Traefik preserves `Host` by default (`passHostHeader`) and sets `X-Real-Ip` itself. The entrypoint and
certificate resolver names (`websecure`, `letsencrypt`) must match your Traefik static configuration.

## Checking the setup

- `https://dash.example.com/healthz` returns `ok`. This endpoint needs no login.
- `https://dash.example.com/` redirects to `/auth/login`, which redirects to your IdP. The `redirect_uri`
  in that URL must show your public host.
- After logging in, saving a change works. A `csrf: denied … reason=origin` or `reason=host` log line means
  the proxy rewrites `Host`.
- Log lines such as `auth: login ok … ip=<address>` should show the client's address, not the proxy's.
