#!/bin/bash
# The OpenCode packages to npm, after a release (build.yml, job npm): $1 = the folder of the
# packed packages. Under the dist-tag `next`, which nobody follows; npm-latest.yml moves `latest`
# when the release PR is merged. The OS packages first: the plugin's optional dependencies name
# them. A version already there is left as it is, so the job can be run again alone.
# npm-publish.yml runs it again for a release whose npm job failed, with RELEASE_TAG = that
# release's tag and the packages its build made: the version is the tag's, not the checkout's.
#
# How it publishes:
# - NPM_OIDC=true (a repository variable): npm's trusted publishing, from this workflow's
#   id-token, no token at all. Each package needs a trusted publisher on npm naming this
#   repository and the workflow, and that can be set only on a package that exists.
# - else NPM_FIRST_TOKEN (a secret): a granular token that may publish, for the release that
#   creates the packages. npm stops taking new versions from such tokens in January 2027.
# - else nothing, with a warning: the other releases go on alone.
set -eu
dir=$(cd "$1" && pwd)  # a full path, which npm reads as a file: `opencode/x.tgz` it reads as a GitHub repository
tag=${RELEASE_TAG:-${GITHUB_REF_NAME:-}}
if [ -n "${RELEASE_TAG:-}" ]; then
  v=${RELEASE_TAG#v}
else
  v=$(python3 -c "import json; print(json.load(open('plugin-opencode/package.json'))['version'])")
fi
if [ "v$v" != "$tag" ]; then
  echo "::error::tag $tag does not match the OpenCode package version $v"; exit 1
fi
if [ "${NPM_OIDC:-}" = "true" ]; then
  echo "publishing @boxdawn/oc $v by trusted publishing"
elif [ -n "${NPM_FIRST_TOKEN:-}" ]; then
  echo "publishing @boxdawn/oc $v with NPM_FIRST_TOKEN"
  # The token stays in the environment: the config names the variable, npm reads it.
  printf '%s:_authToken=${NPM_FIRST_TOKEN}\n' "$(npm config get registry | sed 's/^https*://')" \
    >> "$(npm config get userconfig)"
else
  echo "::warning::neither NPM_OIDC nor NPM_FIRST_TOKEN is set: no OpenCode packages for $tag"
  exit 0
fi
for f in $(ls "$dir"/boxdawn-oc-*-"$v".tgz) "$dir/boxdawn-oc-$v.tgz"; do
  read -r name version < <(tar -xOzf "$f" package/package.json \
    | python3 -c "import json, sys; p = json.load(sys.stdin); print(p['name'], p['version'])" | tr -d '\r')
  if [ "$version" != "$v" ]; then
    echo "::error::$f holds $name $version, not $v"; exit 1
  fi
  if npm view "$name@$v" version > /dev/null 2>&1; then
    echo "$name@$v is already published"
  else
    npm publish "$f" --access public --tag next
  fi
done
