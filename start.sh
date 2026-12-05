#!/usr/bin/env sh
# TrackEye OSINT - Linux / macOS launcher:  ./start.sh   (first time: chmod +x start.sh)
cd "$(dirname "$0")" || exit 1
exec python3 osint.py "$@"
