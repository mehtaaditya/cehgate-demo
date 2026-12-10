#!/usr/bin/env bash
# Run on the disposable VM with no previous checkout or Cehgate installation.
set -euo pipefail
archive=$(realpath "${1:?release ZIP}")
out=$(realpath -m "${2:?output directory}")
mkdir -p "$out"
work=$(mktemp -d)
export DISPLAY=:77
Xvfb "$DISPLAY" -screen 0 1280x720x24 -ac >"$work/display.log" 2>&1 &
display_pid=$!
trap 'kill "$display_pid" 2>/dev/null || true' EXIT
for i in {1..30}; do xdpyinfo >/dev/null 2>&1 && break; sleep 1; done
ffmpeg -nostdin -y -v error -f x11grab -framerate 10 -video_size 1280x720 -draw_mouse 0 -i "$DISPLAY" -c:v libx264 -preset ultrafast -crf 18 -pix_fmt yuv420p "$work/screen.mp4" >"$work/ffmpeg.log" 2>&1 &
capture=$!
sleep 1
# The Python test writes a receipt only after all assertions and the final scene.
xterm -geometry 115x35+0+0 -bg '#11212a' -fg '#f0f4f2' -fa 'DejaVu Sans Mono' -fs 13 -xrm 'XTerm.vt100.allowTitleOps: false' -e bash -c 'set -o pipefail; python3 -u "$1" "$2" "$3" 2>&1 | tee "$3/terminal.log"' _ "$(dirname "$0")/film-release.py" "$archive" "$out"
kill -INT "$capture" || true
wait "$capture" || true
if [[ ! -s "$out/install-receipt.json" ]]; then tail -20 "$out/terminal.log"; exit 1; fi
python3 "$(dirname "$0")/voice-release.py" "$work/screen.mp4" "$out"
