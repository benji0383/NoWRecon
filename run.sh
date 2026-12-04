#!/usr/bin/env bash
# One-command launcher: ./run.sh [subscout args...]
set -e
cd "$(dirname "$0")"
if [ -d kk ]; then V=kk; else V=.venv; fi
if [ ! -d "$V" ]; then python3 -m venv "$V"; fi
# shellcheck disable=SC1091
source "$V/bin/activate"
if ! python -c "import rich, httpx, typer, aiodns, dns, tldextract" 2>/dev/null; then
  pip install -q -r requirements.txt
fi
exec python -m subscout "$@"
