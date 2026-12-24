#!/data/data/com.termux/files/usr/bin/sh
# NOSTRA v1.00 — Termux one-command start (stdlib only, nothing to install)
set -e
cd "$(dirname "$0")"
command -v python3 >/dev/null 2>&1 || { echo "ثبّت بايثون: pkg install python"; exit 1; }
python3 nostra.py doctor
python3 nostra.py
