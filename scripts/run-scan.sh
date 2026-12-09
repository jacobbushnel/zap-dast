#!/usr/bin/env bash
# run-scan.sh - scope check -> lint -> docker preflight -> reachability -> ZAP Automation
# Framework in Docker -> archive report as zap-out/<sha>-<ts>.json
#
# Usage: run-scan.sh [--plan zap.yaml] [--sha SHA] [--allow HOST]... [--network NAME]
#                    [--image IMAGE] [--check-only] [--skip-reachability]
#                    [--start-cmd CMD [--start-wait SECS]]   start the app if it is not answering, stop it after
#                    [--quit-docker]   quit Docker after this run if the plugin launched it and it is idle
#                    [--cleanup]       only do that quit step (the SessionEnd hook runs this)
# Docker Desktop is launched automatically on macOS (ZAP_DOCKER_AUTOSTART=0 disables) and is
# left running between scans; the SessionEnd hook quits it when the session ends.
#
# Exit codes: ZAP's own (0 ok, 2 Medium+ alerts, 3 High alerts, 1 plan error - the bundled
# templates set exitStatus errorExitValue=3), plus
#   4 target outside scope   5 plan lint failed   6 docker unavailable   7 target unreachable
set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PLAN="zap.yaml"
IMAGE="${ZAP_IMAGE:-ghcr.io/zaproxy/zaproxy:stable}"
SHA=""; NETWORK=""; CHECK_ONLY=0; SKIP_REACH=0
ALLOW=()
START_CMD=""; START_WAIT=90; QUIT_DOCKER=0; CLEANUP_ONLY=0
STATE_DIR="${ZAP_DAST_STATE:-$HOME/.claude/zap-dast}"
DOCKER_MARK="$STATE_DIR/docker-started-by-plugin"
TARGET_PID=""
# GUI-launched shells often lack Docker Desktop's CLI dirs
for d in /usr/local/bin /opt/homebrew/bin /Applications/Docker.app/Contents/Resources/bin; do
  [ -d "$d" ] && case ":$PATH:" in *":$d:"*) ;; *) PATH="$PATH:$d" ;; esac
done

say() { printf 'ZAP | %s\n' "$*"; }
die() { local code="$1"; shift; say "ERROR: $*"; exit "$code"; }

while [ $# -gt 0 ]; do
  case "$1" in
    --plan) PLAN="$2"; shift 2 ;;
    --sha) SHA="$2"; shift 2 ;;
    --allow) ALLOW+=("$2"); shift 2 ;;
    --network) NETWORK="$2"; shift 2 ;;
    --image) IMAGE="$2"; shift 2 ;;
    --check-only) CHECK_ONLY=1; shift ;;
    --skip-reachability) SKIP_REACH=1; shift ;;
    --start-cmd) START_CMD="$2"; shift 2 ;;
    --start-wait) START_WAIT="$2"; shift 2 ;;
    --quit-docker) QUIT_DOCKER=1; shift ;;
    --cleanup) CLEANUP_ONLY=1; shift ;;
    -h|--help) sed -n '2,16p' "$0"; exit 0 ;;
    *) die 1 "unknown argument: $1" ;;
  esac
done

quit_docker_if_ours() {
  [ -f "$DOCKER_MARK" ] || return 0
  if ! docker info >/dev/null 2>&1; then rm -f "$DOCKER_MARK"; return 0; fi
  if [ -n "$(docker ps -q 2>/dev/null)" ]; then
    say "docker: left running (other containers are up)"; return 0
  fi
  say "docker: quitting Docker Desktop (the plugin started it and it is idle)"
  osascript -e 'quit app "Docker"' >/dev/null 2>&1 || true
  rm -f "$DOCKER_MARK"
}

stop_target() {
  [ -n "$TARGET_PID" ] || return 0
  say "target: stopping the app this run started"
  kill -TERM -- "-$TARGET_PID" 2>/dev/null || kill -TERM "$TARGET_PID" 2>/dev/null
  for _ in 1 2 3 4 5 6 7 8 9 10; do kill -0 "$TARGET_PID" 2>/dev/null || break; sleep 0.5; done
  kill -KILL -- "-$TARGET_PID" 2>/dev/null || true
  wait "$TARGET_PID" 2>/dev/null
  TARGET_PID=""
}

on_exit() {
  stop_target
  [ "$QUIT_DOCKER" -eq 1 ] && quit_docker_if_ours
}
trap on_exit EXIT

if [ "$CLEANUP_ONLY" -eq 1 ]; then quit_docker_if_ours; exit 0; fi

[ -f "$PLAN" ] || die 1 "plan not found: $PLAN (create it from references/plan-templates.md)"
PLAN_DIR="$(cd "$(dirname "$PLAN")" && pwd)"
PLAN_BASE="$(basename "$PLAN")"
REPO_ROOT="$(git -C "$PLAN_DIR" rev-parse --show-toplevel 2>/dev/null || echo "$PLAN_DIR")"
SCOPE_FILE="$REPO_ROOT/zap-scope.allow"
[ -n "$SHA" ] || SHA="$(git -C "$PLAN_DIR" rev-parse --short HEAD 2>/dev/null || echo nosha)"

# 1. scope check (hard refusal) ---------------------------------------------------------
ORIGINS="$(python3 "$HERE/scope-check.py" "$PLAN_DIR/$PLAN_BASE" "$SCOPE_FILE" ${ALLOW[@]+"${ALLOW[@]}"})"
RC=$?
if [ $RC -ne 0 ]; then
  say "REFUSED: scan target outside allowed scope. Active scans attack the target."
  printf '%s\n' "$ORIGINS" | sed 's/^BAD /ZAP |   - /'
  say "Allowed: localhost, host.docker.internal, hosts in $SCOPE_FILE, or --allow HOST (only if the user named it)."
  exit 4
fi
say "scope: ok ($(printf '%s' "$ORIGINS" | tr '\n' ' '))"

# 2. lint (literal credentials, alertFilter justification) --------------------------------
if ! python3 "$HERE/parse-report.py" --lint-plan "$PLAN_DIR/$PLAN_BASE"; then
  die 5 "plan lint failed; fix the items above"
fi

# 3. docker preflight ---------------------------------------------------------------------
OS_NAME="$(uname -s)"
command -v docker >/dev/null 2>&1 || die 6 "docker not found. Install Docker Desktop (Mac/Windows) or docker engine (Linux)."
say "$(docker --version 2>&1)"
if ! docker info >/dev/null 2>&1; then
  if [ "$OS_NAME" = "Darwin" ] && [ "${ZAP_DOCKER_AUTOSTART:-1}" != "0" ] && [ -d /Applications/Docker.app ]; then
    say "docker: not running, launching Docker Desktop"
    mkdir -p "$STATE_DIR" && : > "$DOCKER_MARK"
    open -a Docker
    for _ in $(seq 1 90); do docker info >/dev/null 2>&1 && break; sleep 2; done
    docker info >/dev/null 2>&1 || die 6 "Docker Desktop did not become ready within 180s (open it once by hand to accept its license)"
    say "docker: ready"
  else
    die 6 "docker daemon is not running (start it, or on macOS leave ZAP_DOCKER_AUTOSTART unset)"
  fi
fi
if ! docker image inspect "$IMAGE" >/dev/null 2>&1; then
  say "pulling $IMAGE (first run only)"
  docker pull "$IMAGE" || die 6 "could not pull $IMAGE"
fi

# 4. networking + reachability ------------------------------------------------------------
OS="$(uname -s)"
NET=()
if printf '%s\n' "$ORIGINS" | grep -Eq '://(localhost|127\.0\.0\.1|\[::1\])'; then   # origins are comment-stripped
  if [ "$OS" = "Linux" ] && [ -z "$NETWORK" ]; then
    NET+=(--network host)
  elif [ -z "$NETWORK" ]; then
    die 7 "plan targets localhost/127.0.0.1, which the container cannot reach on $OS. Use host.docker.internal (see references/docker-networking.md)."
  fi
fi
[ -n "$NETWORK" ] && NET+=(--network "$NETWORK")
[ "$OS" = "Linux" ] && NET+=(--add-host=host.docker.internal:host-gateway)

if [ "$SKIP_REACH" -eq 0 ] && command -v curl >/dev/null 2>&1 && [ -z "$NETWORK" ]; then
  while IFS= read -r origin; do
    [ -n "$origin" ] || continue
    hostport="${origin#*://}"; host="${hostport%%:*}"; port="${hostport##*:}"
    [ "$port" = "$hostport" ] && { case "$origin" in https://*) port=443 ;; *) port=80 ;; esac; }
    RESOLVE=()
    [ "$host" = "host.docker.internal" ] && RESOLVE=(--resolve "host.docker.internal:$port:127.0.0.1")
    if curl -sk -o /dev/null -m 8 ${RESOLVE[@]+"${RESOLVE[@]}"} "$origin/" 2>/dev/null; then
      say "target reachable: $origin"
    elif [ -n "$START_CMD" ] && [ -z "$TARGET_PID" ]; then
      mkdir -p "$PLAN_DIR/zap-out"
      say "target: not answering, starting: $START_CMD"
      set -m
      ( cd "$REPO_ROOT" && exec bash -c "$START_CMD" ) >"$PLAN_DIR/zap-out/target.log" 2>&1 &
      TARGET_PID=$!
      set +m
      up=0
      for _ in $(seq 1 "$START_WAIT"); do
        kill -0 "$TARGET_PID" 2>/dev/null || break
        curl -sk -o /dev/null -m 3 ${RESOLVE[@]+"${RESOLVE[@]}"} "$origin/" 2>/dev/null && { up=1; break; }
        sleep 1
      done
      if [ "$up" -eq 1 ]; then say "target reachable: $origin (started by this run; log: zap-out/target.log)"
      else die 7 "target did not answer within ${START_WAIT}s after: $START_CMD (see zap-out/target.log)"; fi
    else
      die 7 "target not reachable: $origin - start the app first (do not scan a stopped app)"
    fi
  done <<< "$ORIGINS"
fi

# 5. env passthrough for ${VARS} referenced by the plan -----------------------------------
ENVS=()
for v in $(grep -o '\${[A-Za-z_][A-Za-z0-9_]*}' "$PLAN_DIR/$PLAN_BASE" | tr -d '${}' | sort -u); do
  if [ -n "${!v-}" ]; then ENVS+=(-e "$v"); else say "WARN: \${$v} referenced in plan but not set in this shell"; fi
done

# 6. run -----------------------------------------------------------------------------------
OUT="$PLAN_DIR/zap-out"
mkdir -p "$OUT" && chmod 777 "$OUT"
rm -f "$OUT"/report*.json "$OUT"/reached.har
MODE="-autorun"; [ "$CHECK_ONLY" -eq 1 ] && MODE="-autocheck"
say "start: image=$IMAGE mode=$MODE plan=$PLAN_BASE sha=$SHA"
docker run --rm ${ZAP_MEMORY:+-m "$ZAP_MEMORY"} ${NET[@]+"${NET[@]}"} ${ENVS[@]+"${ENVS[@]}"} \
  -v "$PLAN_DIR:/zap/wrk:rw" "$IMAGE" \
  zap.sh -cmd "$MODE" "/zap/wrk/$PLAN_BASE" 2>&1 | tee "$OUT/run.log"
ZRC=${PIPESTATUS[0]}
say "zap exit code: $ZRC (0 ok, 2 medium+, 3 high, 1 plan error)"
[ "$CHECK_ONLY" -eq 1 ] && exit "$ZRC"

# 7. archive -------------------------------------------------------------------------------
TS="$(date +%Y%m%dT%H%M%S)"
REPORT="$(ls -1 "$OUT"/report*.json 2>/dev/null | head -n1)"
if [ -n "$REPORT" ]; then
  cp "$REPORT" "$OUT/$SHA-$TS.json" && cp "$REPORT" "$OUT/latest.json"
  say "report: $OUT/$SHA-$TS.json (also zap-out/latest.json)"
else
  say "WARN: no report*.json produced; check zap-out/run.log"
fi
if [ -f "$OUT/reached.har" ]; then
  cp "$OUT/reached.har" "$OUT/$SHA-$TS.har" && cp "$OUT/reached.har" "$OUT/latest.har"
  say "reached-URL HAR: zap-out/latest.har"
fi
exit "$ZRC"
