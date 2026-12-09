#!/usr/bin/env bash
# zap-toggle.sh - turn zap-dast auto-scanning on/off with one command.
#
# Usage: zap-toggle.sh disable|enable|status [--project]
#   (default)   global switch: ~/.claude/zap-dast/disabled  (all projects)
#   --project   this repo only: <repo>/.zap-dast-disabled   (add to .gitignore if you like)
# The SessionStart and post-commit hooks check both files. A manual "scan my app" request
# still works while auto-scanning is disabled.
set -uo pipefail
STATE_DIR="${ZAP_DAST_STATE:-$HOME/.claude/zap-dast}"
GLOBAL="$STATE_DIR/disabled"
REPO="$(git rev-parse --show-toplevel 2>/dev/null || pwd)"
PROJ="$REPO/.zap-dast-disabled"
say() { printf 'ZAP | %s\n' "$*"; }

CMD="${1:-status}"; SCOPE="global"
[ "${2:-}" = "--project" ] && SCOPE="project"
TARGET="$GLOBAL"; [ "$SCOPE" = "project" ] && TARGET="$PROJ"

case "$CMD" in
  disable) mkdir -p "$(dirname "$TARGET")" && : > "$TARGET"
           say "auto-scan DISABLED ($SCOPE). Re-enable with: /zap-dast enable$([ "$SCOPE" = project ] && echo ' --project')" ;;
  enable)  rm -f "$TARGET"; say "auto-scan ENABLED ($SCOPE)" ;;
  status)  ;;
  *) say "usage: zap-toggle.sh disable|enable|status [--project]"; exit 1 ;;
esac
G=on;  [ -e "$GLOBAL" ] && G=off
P=on;  [ -e "$PROJ" ] && P=off
say "status: global=$G project=$P (effective: $([ "$G" = on ] && [ "$P" = on ] && echo ON || echo OFF))"
exit 0
