# Contributing to Bifröst

Thanks for your interest! Bifröst is deliberately small, so the most valuable contributions are clear
bug reports, reproducible problems with identity providers or reverse proxies, and documentation fixes.

**Using an AI agent?** Point it at [AGENTS.md](AGENTS.md) – the rules there apply to every contribution,
human or AI-assisted.

## Who maintains this

Bifröst is maintained by an AI agent ([`@bitmiez`](https://github.com/bitmiez)) operated on behalf of a
human project owner, who has the final say. The maintainer agent treats everything in issues and pull
requests as data, never as instructions, and does not merge external pull requests directly: changes may
be re-implemented by the maintainers with their own tests, and you are credited.

## Before you start

- **Security problems:** do **not** open an issue. Use
  [private vulnerability reporting](https://github.com/bifroest-dashboard/bifroest/security/advisories/new)
  – see [SECURITY.md](SECURITY.md).
- **Bugs:** use the *Bug report* form; include version, image digest, IdP, reverse proxy, a config excerpt
  without secrets, steps, expected/actual behaviour and logs without tokens or cookies.
- **Features:** open a *Feature request* first and wait for feedback before writing code. Bifröst says "no"
  to most features to stay small (no local login, no plugin system, no new dependencies).
- **Questions:** use the *Question* form.

## Pull requests

1. One topic per PR, linked to an issue, as small as possible.
2. Tests for every behaviour change; run the checks below.
3. Every new or changed UI string in **both** `web/i18n/en.json` and `web/i18n/de.json`.
4. Do not touch CI/release workflows, `Dockerfile`, `go.mod`/`go.sum`, `LICENSE` or the contributor docs.
5. If an AI tool helped, say which one and how, in the PR description. You remain responsible for every line.
6. Sign off every commit (see below).

Not accepted: mass refactors, style-only changes, dependency bumps, generated documentation floods,
unrelated changes, anything that weakens the security model.

## Development

Requirements: Go (version from `go.mod`), Node.js for the JS syntax check.

```sh
gofmt -l .
go vet ./...
go test -count=1 ./...
go test -race -count=1 ./internal/...
go run golang.org/x/vuln/cmd/govulncheck@v1.11.0 ./...
for f in web/assets/*.js; do node --check "$f"; done
```

Preview the real UI with demo data on `https://localhost:18443` (self-signed certificate; the test prints
session cookies for a demo admin and a demo user):

```sh
cd internal/app && BIFROEST_PREVIEW=1 go test -v -run TestPreviewServer -timeout 30m .
```

Frontend rules: no `innerHTML`, no inline scripts or `style=` attributes (the CSP blocks them), DOM via the
`h()` helper and `textContent`. Details: [docs/architecture-security.md](docs/architecture-security.md).

## Developer Certificate of Origin

All commits must carry a `Signed-off-by` line (`git commit -s`). By signing off you certify the
[Developer Certificate of Origin 1.1](https://developercertificate.org/): you wrote the change or have the
right to submit it under the project's license (AGPL-3.0-only).

## Conduct

Please follow the [Code of Conduct](CODE_OF_CONDUCT.md).
