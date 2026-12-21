<!--
Read AGENTS.md and CONTRIBUTING.md first. Security fixes: do NOT open a PR – use private vulnerability reporting.
Note: external pull requests are not merged directly; maintainers may re-implement the change and credit you.
-->

## What and why

Fixes #

## How it was tested

## AI assistance

<!-- Required: "none", or which tool/model was used and for what. -->

## Checklist

- [ ] One topic, small diff, linked issue
- [ ] Tests added/updated; `gofmt -l .` empty, `go vet ./...`, `go test -count=1 ./...`, `go test -race ./internal/...` and govulncheck pass
- [ ] New or changed UI text in both `web/i18n/en.json` and `web/i18n/de.json`
- [ ] No `innerHTML`, inline scripts or inline styles; CSP unchanged
- [ ] No changes to `.github/`, `Dockerfile`, `go.mod`/`go.sum`, `LICENSE` or contributor docs; no new dependencies
- [ ] A human has reviewed every line and takes responsibility for this PR
- [ ] All commits are signed off (`git commit -s`, DCO)
