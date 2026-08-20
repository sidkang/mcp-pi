#!/bin/sh
# Move the owner password out of the process environment before exec so
# /proc/1/environ and child `bash` tools cannot recover it.
set -eu

if [ -n "${MCP_PI_OAUTH_OWNER_PASSWORD-}" ]; then
  umask 077
  pwfile=$(mktemp)
  printf '%s' "$MCP_PI_OAUTH_OWNER_PASSWORD" > "$pwfile"
  unset MCP_PI_OAUTH_OWNER_PASSWORD
  export MCP_PI_OAUTH_OWNER_PASSWORD_FILE="$pwfile"
  export MCP_PI_OAUTH_OWNER_PASSWORD_FILE_UNLINK=1
fi

exec "$@"
