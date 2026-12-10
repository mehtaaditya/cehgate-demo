#!/usr/bin/env bash
set -euo pipefail
dest=$(realpath -m "${1:?supply output directory}")
mkdir -p "$dest"
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
version=$(python3 -c 'import tomllib; print(tomllib.load(open("pyproject.toml","rb"))["project"]["version"])')
folder="cehgate-$version"
git archive --prefix="$folder/" HEAD | tar -x -C "$stage"
git rev-parse HEAD > "$stage/$folder/SOURCE_COMMIT"
mkdir -p "$stage/$folder/images"
docker save "cehgate-cli:$version" "cehgate-dashboard:$version" | gzip -1 > "$stage/$folder/images/cehgate-images.tar.gz"
(cd "$stage" && zip -q -0 -r "$dest/$folder.zip" "$folder")
(cd "$dest" && sha256sum "$folder.zip" > SHA256SUMS)
