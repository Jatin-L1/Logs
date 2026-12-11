#!/bin/sh
set -eu
if command -v logguard >/dev/null 2>&1; then
  exec logguard "$@"
fi
if [ -n "${LOGGUARD_PROJECT:-}" ] && command -v uv >/dev/null 2>&1; then
  exec uv run --project "$LOGGUARD_PROJECT" --locked logguard "$@"
fi
printf '%s\n' 'Install LogGuard or set LOGGUARD_PROJECT to its checkout and install uv.' >&2
exit 127
