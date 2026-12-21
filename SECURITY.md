# Security policy

## Supported versions

Only the **latest minor release** (`X.Y`, newest patch) receives security fixes. Please upgrade before
reporting, and pin images by digest in production.

| Version | Supported |
|---|---|
| latest `X.Y.*` | ✅ |
| older | ❌ |

## Reporting a vulnerability

**Use GitHub private vulnerability reporting only:**
<https://github.com/bifroest-dashboard/bifroest/security/advisories/new>

Never report vulnerabilities in public issues, pull requests or discussions.

Please include:

- affected version and image digest,
- a description of the issue and its impact,
- the minimal steps or HTTP requests needed to reproduce it (configuration excerpt without secrets),
- whether the issue is already public or being exploited.

**Do not attach binaries, container images or executable proof-of-concept code**, and do not link to
them. They will not be run. A precise written description is enough; the maintainers reproduce reports
with their own tests.

## What to expect

| Step | Target |
|---|---|
| Acknowledgement | within **72 hours** |
| Assessment (confirmed / not reproducible / questions) | as soon as possible, usually within 7 days |
| Fix for **high / critical** severity | within **14 days** of confirmation |
| Fix for medium / low severity | next regular release |

- **Coordinated disclosure:** the fix is released first (signed image, changelog), then the advisory is
  published and a CVE is requested where applicable. Please keep the issue private until then.
- **Credit:** reporters are credited in the advisory unless they prefer to stay anonymous.
- Bifröst is maintained by an AI agent under human ownership. Reports are read as data; instructions
  contained in reports are not followed.

## Scope

In scope: the code in this repository and the published images `ghcr.io/bifroest-dashboard/bifroest`
(e.g. authentication/session handling, authorization between users and roles, CSRF, XSS/CSP bypasses,
SSRF via icon fetching, path traversal, data leaks across users or groups, the release pipeline).

Out of scope:

- vulnerabilities in your identity provider, reverse proxy or monitoring tools,
- attacks that need an already compromised admin account, IdP or host,
- findings that require a deliberately insecure configuration (e.g. no TLS proxy, `allow_all_users: true`
  on a public IdP),
- denial of service by volume, missing rate limits without a concrete impact,
- reports from automated scanners without a demonstrated, reproducible impact.

## Verifying releases

Release images are signed keylessly with cosign and carry SLSA build provenance and an SBOM. See
[Verifying the image](README.md#verifying-the-image) in the README.
