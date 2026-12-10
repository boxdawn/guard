#!/bin/bash
# Marks the GitHub release the marketplace names as latest (npm-latest.yml), from the repository
# root, with GH_TOKEN. The release job creates each release unmarked (build.yml), so what installs
# from the release marked latest gets a release when the release PR is merged.
set -eu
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
gh release edit "$tag" --repo "$GITHUB_REPOSITORY" --latest
gh api "repos/$GITHUB_REPOSITORY/releases/latest" --jq '"latest release: " + .tag_name'
