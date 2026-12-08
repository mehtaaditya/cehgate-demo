set -eu -o pipefail
tools_dir=$(mktemp -d "$RUNNER_TEMP/cehgate-tools.XXXXXX")
python3 -I -m venv "$tools_dir/venv"
"$tools_dir/venv/bin/pip" --disable-pip-version-check install "$GITHUB_ACTION_PATH/.." semgrep==1.188.0
bash "$GITHUB_ACTION_PATH/../scripts/install-tools.sh" "$tools_dir/venv/bin"
echo "$tools_dir/venv/bin" >> "$GITHUB_PATH"
