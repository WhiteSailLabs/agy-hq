#!/bin/sh
# Pure-Go agy-hq Console Sidecar launcher (sandbox-contained paths only; RFC-0038 §4.7).
# Daemon lifecycle is managed outside the sidecar sandbox by systemd/launchd (--supervise=false).
set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)

find_hq() {
  if [ -n "${HQ_BIN_PATH:-}" ] && [ -x "$HQ_BIN_PATH" ]; then
    printf '%s\n' "$HQ_BIN_PATH"
    return 0
  fi
  for cand in \
    "${PLUGIN_ROOT:+$PLUGIN_ROOT/bin/hq}" \
    "$SCRIPT_DIR/../../bin/hq" \
    "$SCRIPT_DIR/bin/hq"
  do
    if [ -n "$cand" ] && [ -x "$cand" ]; then
      printf '%s\n' "$cand"
      return 0
    fi
  done
  return 1
}

if HQ_BIN=$(find_hq); then
  exec "$HQ_BIN" sidecar console --supervise=false
fi

if command -v node >/dev/null 2>&1 && [ -f "$SCRIPT_DIR/main.mjs" ]; then
  exec node "$SCRIPT_DIR/main.mjs"
fi

echo "[sidecar] agy-hq-console: neither bundled bin/hq nor node found" >&2
exit 1
