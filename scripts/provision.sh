#!/usr/bin/env bash
# Apply the access policy Krampus is built around.
#
#   ./scripts/provision.sh conn_abc123 you/your-repo
#
# Requires SPRITES_TOKEN in the environment. Narrowing the policy is the
# cheapest security work in this whole project: it is one request.
set -euo pipefail

connection="${1:?connector id, e.g. conn_abc123}"
repo="${2:?repository, e.g. you/your-repo}"
: "${SPRITES_TOKEN:?SPRITES_TOKEN is not set}"

body=$(printf '{"access_policy":{"sprite_labels":["krampus"],"allowed_endpoints":["/repos/%s/issues"],"blocked_endpoints":[]}}' "$repo")

curl -sS -X PUT "https://api.sprites.dev/v1/oauth/connections/${connection}" \
  -H "Authorization: Bearer ${SPRITES_TOKEN}" \
  -H 'Content-Type: application/json' \
  -d "$body"

echo
echo "policy applied: only sprites labelled 'krampus' may call /repos/${repo}/issues"
