#!/bin/sh
# =============================================================================
# startup_mac.sh -- Tier-2 macOS host bring-up (Architecture Component #17)
# Project: AI-Assisted Security-Log Parser Repair (MAAI-7102-002)
#
# Steps (each printed; nothing is executed with --dry-run):
#   1. pf zero-egress anchor `parser-repair` is loaded and matches
#      configs/ops/pf.conf (loaded via sudo pfctl only with --apply-pf)
#   2. `caffeinate -dims` keeps the host awake (PID file under var/run/)
#   3. docker containers eval-es / sandbox-es run with `--network none`
#   4. local llama-server answers http://127.0.0.1:8080/health (no proxy)
#   5. `parser-repair startup-recover` (crash recovery / reconcile)
#   6. exec uvicorn parser_repair.api.app:app on 127.0.0.1:8000
#
# Non-Darwin hosts can preview the runbook with --dry-run.
#
# Usage: scripts/startup_mac.sh [--dry-run] [--apply-pf] [--help]
# =============================================================================
set -eu
umask 077

DRY_RUN=0
APPLY_PF=0

usage() {
    cat <<'EOF'
Usage: scripts/startup_mac.sh [--dry-run] [--apply-pf] [--help]

  --dry-run   Print every step without executing anything.
  --apply-pf  Load configs/ops/pf.conf into pf anchor `parser-repair` (sudo).
  --help      Show this help.
EOF
}

for arg in "$@"; do
    case "$arg" in
        --dry-run) DRY_RUN=1 ;;
        --apply-pf) APPLY_PF=1 ;;
        -h|--help) usage; exit 0 ;;
        *) printf '[startup_mac] ERROR: unknown argument: %s\n' "$arg" >&2; usage >&2; exit 2 ;;
    esac
done

SCRIPT_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
ROOT=$(CDPATH='' cd -- "$SCRIPT_DIR/.." && pwd)
cd "$ROOT"

PF_ANCHOR="parser-repair"
PF_CONF="configs/ops/pf.conf"
RUN_DIR="$ROOT/var/run"
CAFFEINATE_PID_FILE="$RUN_DIR/caffeinate.pid"
LLM_HEALTH_URL="http://127.0.0.1:8080/health"
API_HOST="127.0.0.1"
API_PORT="8000"
ES_CONTAINERS="eval-es sandbox-es"

# Loopback-only traffic: never route local calls through a proxy.
NO_PROXY="127.0.0.1,localhost,::1"
no_proxy="$NO_PROXY"
export NO_PROXY no_proxy

log() { printf '[startup_mac] %s\n' "$*"; }
warn() { printf '[startup_mac] WARN: %s\n' "$*" >&2; }
die() { printf '[startup_mac] ERROR: %s\n' "$*" >&2; exit 1; }

# run CMD...: print the command; execute it unless --dry-run.
run() {
    if [ "$DRY_RUN" -eq 1 ]; then
        printf '[dry-run] %s\n' "$*"
        return 0
    fi
    printf '[run] %s\n' "$*"
    "$@"
}

IS_DARWIN=0
if [ "$(uname -s)" = "Darwin" ]; then
    IS_DARWIN=1
fi

# Count pass/block filter rules in pf.conf (comments, blanks and `set` options excluded).
expected_pf_rules() {
    grep -Ec '^[[:space:]]*(pass|block)[[:space:]]' "$PF_CONF" || true
}

# Count pass/block rules currently loaded in the anchor.
loaded_pf_rules() {
    sudo pfctl -a "$PF_ANCHOR" -s rules 2>/dev/null | grep -Ec '^(pass|block)[[:space:]]' || true
}

# ---------------------------------------------------------------------------
# Step 1: pf zero-egress anchor
# ---------------------------------------------------------------------------
step_pf() {
    log "step 1/6: pf anchor '$PF_ANCHOR' vs $PF_CONF"
    if [ "$IS_DARWIN" -ne 1 ]; then
        [ "$DRY_RUN" -eq 1 ] || die "live Tier-2 bring-up requires macOS and active pf"
        warn "non-Darwin host ($(uname -s)): skipping pf anchor check"
        return 0
    fi
    [ -f "$PF_CONF" ] || die "missing $PF_CONF"
    if [ "$APPLY_PF" -eq 1 ]; then
        # Global `set ...` options are not valid inside an anchor; load only filter rules.
        if [ "$DRY_RUN" -eq 1 ]; then
            printf '[dry-run] grep -v "^[[:space:]]*set[[:space:]]" %s | sudo pfctl -a %s -f -\n' "$PF_CONF" "$PF_ANCHOR"
            printf '[dry-run] sudo pfctl -E\n'
        else
            log "loading $PF_CONF into anchor '$PF_ANCHOR' (sudo)"
            grep -v '^[[:space:]]*set[[:space:]]' "$PF_CONF" | sudo pfctl -a "$PF_ANCHOR" -f -
            sudo pfctl -E >/dev/null 2>&1 || true
        fi
    fi
    if [ "$DRY_RUN" -eq 1 ]; then
        printf '[dry-run] sudo pfctl -a %s -s rules  (expect >= %s pass/block rules)\n' "$PF_ANCHOR" "$(expected_pf_rules)"
        return 0
    fi
    expected=$(expected_pf_rules)
    loaded=$(loaded_pf_rules)
    if [ "$loaded" -lt "$expected" ] || [ "$loaded" -eq 0 ]; then
        die "pf anchor '$PF_ANCHOR' has $loaded/$expected rules from $PF_CONF; rerun with --apply-pf"
    fi
    if ! sudo pfctl -a "$PF_ANCHOR" -s rules 2>/dev/null | grep -q '^block'; then
        die "pf anchor '$PF_ANCHOR' contains no block rules; rerun with --apply-pf"
    fi
    if ! sudo pfctl -s info 2>/dev/null | grep -q 'Status: Enabled'; then
        die "pf is not enabled (sudo pfctl -E); anchor rules are inactive"
    fi
    if ! sudo pfctl -s rules 2>/dev/null | grep -q "anchor \"$PF_ANCHOR\""; then
        die "main ruleset does not reference anchor \"$PF_ANCHOR\"; add: anchor \"$PF_ANCHOR\""
    fi
    log "pf anchor '$PF_ANCHOR' OK ($loaded rules loaded, $expected expected)"
}

# ---------------------------------------------------------------------------
# Step 2: caffeinate (prevent display/idle/disk/system sleep during runs)
# ---------------------------------------------------------------------------
step_caffeinate() {
    log "step 2/6: caffeinate -dims (PID file $CAFFEINATE_PID_FILE)"
    if [ "$IS_DARWIN" -ne 1 ]; then
        warn "non-Darwin host ($(uname -s)): skipping caffeinate"
        return 0
    fi
    if [ "$DRY_RUN" -eq 1 ]; then
        printf '[dry-run] mkdir -p %s\n' "$RUN_DIR"
        printf '[dry-run] caffeinate -dims &  (pid -> %s)\n' "$CAFFEINATE_PID_FILE"
        return 0
    fi
    mkdir -p "$RUN_DIR"
    if [ -f "$CAFFEINATE_PID_FILE" ] && [ ! -L "$CAFFEINATE_PID_FILE" ]; then
        old_pid=$(cat "$CAFFEINATE_PID_FILE" 2>/dev/null || true)
        if [ -n "$old_pid" ] && kill -0 "$old_pid" 2>/dev/null; then
            log "caffeinate already running (pid $old_pid)"
            return 0
        fi
    fi
    caffeinate -dims &
    caf_pid=$!
    printf '%s\n' "$caf_pid" > "$CAFFEINATE_PID_FILE"
    log "caffeinate started (pid $caf_pid)"
}

# ---------------------------------------------------------------------------
# Step 3: docker ES containers must have NetworkMode=none
# ---------------------------------------------------------------------------
step_docker() {
    log "step 3/6: docker containers ($ES_CONTAINERS) must use --network none"
    for c in $ES_CONTAINERS; do
        if [ "$DRY_RUN" -eq 1 ]; then
            printf "[dry-run] docker inspect -f '{{.HostConfig.NetworkMode}}' %s  (expect: none)\n" "$c"
            continue
        fi
        mode=$(docker inspect -f '{{.HostConfig.NetworkMode}}' "$c" 2>/dev/null) \
            || die "docker container '$c' not found (docker inspect failed)"
        if [ "$mode" != "none" ]; then
            die "docker container '$c' NetworkMode='$mode' (expected 'none')"
        fi
        log "container '$c' NetworkMode=none OK"
    done
}

# ---------------------------------------------------------------------------
# Step 4: llama-server loopback health
# ---------------------------------------------------------------------------
step_llm_health() {
    log "step 4/6: llama-server health $LLM_HEALTH_URL"
    if [ "$DRY_RUN" -eq 1 ]; then
        printf "[dry-run] curl -fsS --noproxy '*' --max-time 5 %s\n" "$LLM_HEALTH_URL"
        return 0
    fi
    for account in _assistant _llama; do
        account_uid=$(id -u "$account") || die "required dedicated account $account is absent"
        [ "$account_uid" != "$(id -u)" ] || die "operator must be distinct from $account"
    done
    [ "$(id -u)" != 0 ] || die "run the API as the unprivileged operator"
    # Inspect effective permissions as the dedicated account. Never print secret contents.
    state_dir="${WORKBENCH_VAR_DIR:-$ROOT/var}"
    token_file="${WORKBENCH_API_TOKEN_FILE:-$state_dir/secrets/api.token}"
    [ -d "$state_dir" ] && [ -s "$token_file" ] || die "initialize private workbench state and API token"
    sudo -u _assistant id -u >/dev/null || die "could not check _assistant access"
    if sudo -u _assistant test -x "$state_dir" || sudo -u _assistant test -r "$token_file"; then
        die "_assistant has access to Workbench state; check ownership and directory permissions"
    fi
    docker_endpoint=${DOCKER_HOST:-$(docker context inspect --format '{{.Endpoints.docker.Host}}')}
    case "$docker_endpoint" in
        unix:///*) docker_socket=${docker_endpoint#unix://} ;;
        *) die "Tier-2 macOS requires a local Docker socket" ;;
    esac
    [ -S "$docker_socket" ] || die "local Docker socket unavailable"
    if sudo -u _assistant test -w "$docker_socket"; then
        die "_assistant has access to the Docker socket"
    fi
    listeners=$(sudo lsof -nP -a -iTCP:8080 -sTCP:LISTEN -Fun) || die "cannot verify llama listener ownership"
    printf '%s\n' "$listeners" | grep -qx "u$(id -u _llama)" || die "llama listener must be owned by _llama"
    if printf '%s\n' "$listeners" | grep '^u' | grep -qvx "u$(id -u _llama)"; then
        die "unexpected additional listener owner on port 8080"
    fi
    printf '%s\n' "$listeners" | grep -q '^n' || die "cannot verify llama listener address"
    if printf '%s\n' "$listeners" | grep '^n' | grep -qvx 'n127\.0\.0\.1:8080'; then
        die "llama listener must bind IPv4 loopback only"
    fi
    curl -fsS --noproxy '*' --max-time 5 "$LLM_HEALTH_URL" >/dev/null \
        || die "llama-server health check failed at $LLM_HEALTH_URL"
    log "llama-server healthy"
}

# ---------------------------------------------------------------------------
# Step 5: crash recovery / reconcile
# ---------------------------------------------------------------------------
step_recover() {
    log "step 5/6: parser-repair startup-recover"
    run parser-repair startup-recover || die "parser-repair startup-recover failed"
}

# ---------------------------------------------------------------------------
# Step 6: serve API on loopback (exec replaces this shell)
# ---------------------------------------------------------------------------
step_serve() {
    log "step 6/6: uvicorn parser_repair.api.app:create_app --factory --host $API_HOST --port $API_PORT"
    if [ "$DRY_RUN" -eq 1 ]; then
        printf '[dry-run] exec uvicorn parser_repair.api.app:create_app --factory --host %s --port %s\n' "$API_HOST" "$API_PORT"
        log "dry run complete; nothing was executed"
        exit 0
    fi
    exec uvicorn parser_repair.api.app:create_app --factory --host "$API_HOST" --port "$API_PORT"
}

# Refuse a misleading mock run on the target-host path.
[ "${WORKBENCH_ADAPTER_MODE:-live}" = live ] || die "Tier-2 startup requires WORKBENCH_ADAPTER_MODE=live"
export WORKBENCH_ADAPTER_MODE=live
step_pf
step_caffeinate
step_docker
step_llm_health
step_recover
step_serve
