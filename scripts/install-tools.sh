#!/usr/bin/env bash
# Install release binaries for Linux x86_64 in the supplied directory.
set -euo pipefail
dest=$(realpath -m "${1:?provide a bin directory}")
mkdir -p "$dest"
cache=$(mktemp -d)
trap 'rm -rf "$cache"' EXIT
cd "$cache"
fetch(){
  local repo=$1 version=$2 file=$3 checksum=$4 tool=$5
  local url="https://github.com/$repo/releases/download/v$version"
  curl --retry 2 -fsSLO "$url/$file"
  curl --retry 2 -fsSLO "$url/$checksum"
  awk -v f="$file" '$2==f || $2=="*" f {print $1 "  " f}' "$checksum" | sha256sum -c -
  if [[ $file == *.tar.gz ]]; then tar -xzf "$file" "$tool"; else cp "$file" "$tool"; fi
  install -m 755 "$tool" "$dest/$tool"
}
fetch gitleaks/gitleaks 8.30.1 gitleaks_8.30.1_linux_x64.tar.gz gitleaks_8.30.1_checksums.txt gitleaks
fetch anchore/syft 1.57.2 syft_1.57.2_linux_amd64.tar.gz syft_1.57.2_checksums.txt syft
fetch aquasecurity/trivy 0.77.0 trivy_0.77.0_Linux-64bit.tar.gz trivy_0.77.0_checksums.txt trivy
fetch google/osv-scanner 2.7.1 osv-scanner_linux_amd64 osv-scanner_SHA256SUMS osv-scanner
