#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Usage: ghcr-tag-digest.sh <owner/name> <tag>   (env GHCR_USER, GHCR_TOKEN: pull access to ghcr.io)
#
# Asks the GHCR registry API for the manifest a tag points to and prints its digest (exit 0). Exit 3 means
# the registry answered HTTP 404, i.e. the tag definitely does not exist. Every other outcome (network error,
# authentication failure, 5xx, unexpected answer) exits 1, so an error is never mistaken for "absent".
set -euo pipefail

if [ "$#" -ne 2 ]; then
  echo "usage: $0 <owner/name> <tag>" >&2
  exit 1
fi
repo="$1"
tag="$2"
: "${GHCR_USER:?}" "${GHCR_TOKEN:?}"

token="$(curl -fsS --retry 3 -u "${GHCR_USER}:${GHCR_TOKEN}" \
  "https://ghcr.io/token?service=ghcr.io&scope=repository:${repo}:pull" | jq -er '.token')" || {
  echo "::error::could not get a registry token for ${repo}" >&2
  exit 1
}

headers="$(mktemp)"
trap 'rm -f "$headers"' EXIT
accept='application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json'
code="$(curl -sS --retry 3 -I -o /dev/null -D "$headers" -w '%{http_code}' \
  -H "Authorization: Bearer ${token}" -H "Accept: ${accept}" \
  "https://ghcr.io/v2/${repo}/manifests/${tag}")" || {
  echo "::error::registry request for ${repo}:${tag} failed" >&2
  exit 1
}

case "$code" in
  200)
    digest="$(tr -d '\r' < "$headers" | awk 'tolower($1) == "docker-content-digest:" { d = $2 } END { print d }')"
    if ! [[ "$digest" =~ ^sha256:[0-9a-f]{64}$ ]]; then
      echo "::error::registry answered 200 for ${repo}:${tag} without a digest" >&2
      exit 1
    fi
    echo "$digest"
    ;;
  404)
    exit 3
    ;;
  *)
    echo "::error::registry answered HTTP ${code} for ${repo}:${tag}" >&2
    exit 1
    ;;
esac
