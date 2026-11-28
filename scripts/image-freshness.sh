#!/usr/bin/env bash
# Report base images whose pinned digest is no longer what their tag points to.
#
# Images are pinned by digest so a build cannot change underneath us, but a pin also stops
# security rebuilds of the same tag (nginx:stable-alpine with a patched nginx) from arriving.
# Dependabot proposes new versions, not new digests of the same tag, so this check closes that
# gap. It never fails the build: the Trivy scan decides whether a stale pin matters.
#
#   ./scripts/image-freshness.sh     # needs docker buildx and registry access
set -uo pipefail
cd "$(dirname "$0")/.." || exit 2

stale=0
while read -r pinned; do
  ref=${pinned%@*}
  want=${pinned#*@}
  current=$(docker buildx imagetools inspect "$ref" --format '{{json .Manifest.Digest}}' 2>/dev/null | tr -d '"')
  if [[ -z "$current" ]]; then
    echo "?      $ref: could not read the registry"
  elif [[ "$current" == "$want" ]]; then
    echo "ok     $ref"
  else
    stale=$((stale + 1))
    echo "STALE  $ref: pinned ${want:7:12}, tag now ${current:7:12}"
    echo "       replace with $ref@$current"
    [[ -n "${GITHUB_ACTIONS:-}" ]] && echo "::warning title=Stale image pin::$ref now points to $current"
  fi
done < <(grep -rhoE '[a-z0-9./-]+:[A-Za-z0-9._-]+@sha256:[a-f0-9]{64}' \
  backend/Dockerfile frontend/Dockerfile db/Dockerfile db/server.Dockerfile docker-compose.yml Makefile | sort -u)

echo "$stale stale pin(s)."
