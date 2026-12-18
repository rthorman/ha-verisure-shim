#!/usr/bin/env bash
# Build local release artifacts from a reviewed tag. Does not publish.
set -euo pipefail

if [[ $# != 2 || ! "$1" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    echo 'Usage: deploy/build-pair.sh vX.Y.Z NEW_OUTPUT_DIRECTORY' >&2
    exit 2
fi
tag=$1
output=$(realpath -m -- "$2")
cd -- "$(git rev-parse --show-toplevel)"
commit=$(git rev-parse --verify "refs/tags/$tag^{commit}")
version=${tag#v}

git show "$commit:custom_components/verisure_shim/manifest.json" |
    python3 -c 'import json, sys; sys.exit(json.load(sys.stdin)["version"] != sys.argv[1])' "$version"
git show "$commit:shim/__init__.py" |
    python3 -c 'import ast, sys
expected = sys.argv[1]
found = [ast.literal_eval(node.value) for node in ast.parse(sys.stdin.read()).body
         if isinstance(node, ast.Assign) and any(isinstance(target, ast.Name) and target.id == "__version__"
                                                 for target in node.targets)]
sys.exit(found != [expected])' "$version"

mkdir -- "$output"
shim="verisure-shim-$version.tar.gz"
integration="verisure-shim-ha-$version.zip"
git archive --format=tar.gz --prefix="verisure-shim-$version/" "$commit" \
    shim requirements.txt deploy docs README.md SECURITY.md LICENSE > "$output/$shim"
git archive --format=zip "$commit" custom_components/verisure_shim LICENSE \
    deploy/verisure-shim-arm.js > "$output/$integration"
(cd -- "$output" && sha256sum "$shim" "$integration" > SHA256SUMS)
