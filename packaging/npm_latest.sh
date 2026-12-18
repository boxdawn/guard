#!/bin/bash
# Moves @boxdawn/oc's `latest`, and its platform packages', to the release the marketplace names (npm-latest.yml), from the
# repository root. With NPM_TOKEN: a granular token that may move dist-tags (a stage-only one
# does, and it cannot publish). Write tokens live at most 90 days: an expired one fails here,
# saying so first.
set -eu
# The version from the tag in the marketplace's archive URL, not from
# plugin-opencode/package.json: main may be ahead of the release.
tag=$(python3 - <<'PY'
import json
m = json.load(open(".claude-plugin/marketplace.json"))
(entry,) = [e for e in m["plugins"] if e["name"] == "boxdawn-guard"]
url = entry["source"].get("url", "") if isinstance(entry["source"], dict) else ""
print(url.split("/releases/download/")[1].split("/")[0] if "/releases/download/" in url else "")
PY
)
if [ -z "$tag" ]; then echo "the marketplace names no release"; exit 0; fi
case "$tag" in *-rc.*) echo "$tag is a release candidate: latest stays"; exit 0 ;; esac
v=${tag#v}
# Before the first publish there is no @boxdawn/oc at all: nothing to move.
if ! npm view @boxdawn/oc name > /dev/null 2>&1; then
  echo "::warning::@boxdawn/oc is not on npm: OpenCode gets no release $tag"
  exit 0
fi
if ! npm view "@boxdawn/oc@$v" version > /dev/null 2>&1; then
  echo "::error::@boxdawn/oc@$v is not on npm: $tag shipped to the marketplace without its OpenCode packages. Publish them (the npm job of the $tag build), then run this workflow again."
  exit 1
fi
if [ -z "${NPM_TOKEN:-}" ]; then
  echo "::error::NPM_TOKEN is not set: @boxdawn/oc@latest stays behind $tag"; exit 1
fi
# The token stays in the environment: the config names the variable, npm reads it.
printf '%s:_authToken=${NPM_TOKEN}\n' "$(npm config get registry | sed 's/^https*://')" \
  >> "$(npm config get userconfig)"
if ! out=$(npm dist-tag add "@boxdawn/oc@$v" latest 2>&1); then
  echo "::error::NPM_TOKEN expired or lacks dist-tag rights on @boxdawn/oc: renew it, then run this workflow again"
  echo "$out"
  exit 1
fi
echo "$out"
# The platform packages too, so npm's pages and search show this release's version and licence
# for them as well. @boxdawn/oc names each one at its exact version, so one left behind installs
# the same: a warning, not a failure.
for p in $(npm view "@boxdawn/oc@$v" optionalDependencies --json \
    | python3 -c "import json, sys; print(' '.join(json.load(sys.stdin)))"); do
  if pout=$(npm dist-tag add "$p@$v" latest 2>&1); then
    echo "$pout"
  else
    echo "::warning::latest of $p stays behind $v: $pout"
  fi
done
npm view @boxdawn/oc dist-tags
