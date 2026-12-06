#!/usr/bin/env bash
# Verification gate. Every loop ends here. Usage:
#   scripts/verify.sh [quick|full|contracts|web|e2e|redteam|sandbox|<service-name>]
# quick  = lint + format + types + unit tests for contracts and all services
# full   = quick + web + docker compose health + e2e + redteam + audit chain check
# Writes .claude/state/last_verify.json and verify.log (local tooling state, gitignored).
set -uo pipefail
cd "$(dirname "$0")/.."
SCOPE="${1:-quick}"
STATE_DIR=.claude/state
mkdir -p "$STATE_DIR"
FAILED_STAGE=""
LOG="$STATE_DIR/verify.log"
: >"$LOG"

stage() { # stage <name> <command...>
  local name="$1"; shift
  [[ -n "$FAILED_STAGE" ]] && return 0
  printf '▶ %-38s' "$name"
  local out; out="$(mktemp)"
  if "$@" >"$out" 2>&1; then echo "✓"; else echo "✗"; FAILED_STAGE="$name"; echo "---- output of $name ----"; grep -v 'UV_NATIVE_TLS' "$out" | tail -n 60; fi
  { echo "### $name"; cat "$out"; } >>"$LOG"; rm -f "$out"
}

need_tests() { # fail if a python dir has no tests (exit 5 = no tests collected)
  uv run pytest -q -p no:cacheprovider "$1"; local rc=$?
  if [[ $rc -eq 5 ]]; then echo "NO TESTS COLLECTED in $1 — every component needs tests"; return 1; fi
  return $rc
}

py_dir() { # py_dir <dir>
  local d="$1"
  [[ -d "$d" ]] || { stage "exists: $d" false; return; }
  stage "ruff lint: $d" uv run ruff check "$d"
  stage "ruff format: $d" uv run ruff format --check "$d"
  stage "pyright: $d" uv run pyright "$d"
  stage "pytest: $d" need_tests "$d"
}

web_checks() {
  [[ -d web ]] || { echo "▶ web (not scaffolded yet)            skip"; return; }
  stage "web: eslint" pnpm -C web lint
  stage "web: tsc" bash -c "pnpm -C web exec next typegen >/dev/null && pnpm -C web exec tsc --noEmit"
  stage "web: vitest" pnpm -C web exec vitest run --passWithNoTests
  stage "web: build" pnpm -C web build
}

compose_up() {
  [[ -f docker-compose.yml ]] || { echo "▶ compose (no docker-compose.yml)     skip"; return; }
  stage "compose: build+up --wait" docker compose up -d --build --wait --wait-timeout 180
}

# e2e/redteam need the DETERMINISTIC stack (mock LLMs, VisionMOCK, MOCK payments, demo hooks), same env as
# tests/e2e/up.sh. Exported only to docker compose, never to the unit-test stages above.
compose_up_deterministic() {
  [[ -f docker-compose.yml ]] || { echo "▶ compose (no docker-compose.yml)     skip"; return; }
  stage "compose: deterministic up --wait" env AGENT_LLM_PROVIDER=mock-policy JUDGE_LLM_PROVIDER=mock \
    VISION_PROVIDER=mock PAYMENT_PROVIDER=mock DEMO_MODE=true MOCK_CARD_ON_FILE=false \
    docker compose up -d --build --wait --wait-timeout 180
  # control discovers the shops in the background after /health is green
  stage "compose: control sees 3 shops" bash -c 'for _ in $(seq 60); do
      [[ "$(curl -fsS localhost:8300/v1/merchants 2>/dev/null | jq length 2>/dev/null)" == 3 ]] && exit 0
      sleep 1; done; exit 1'
}

# E2E_REQUIRED=1: a stack that is down or in the wrong mode FAILS the suite instead of skipping.
suite() { # suite <name> <dir>
  stage "$1" env E2E_REQUIRED=1 uv run pytest -q -p no:cacheprovider "$2"
  # show the real counts so "GREEN" can be checked against "N passed" (never "N skipped")
  awk -v h="### $1" '$0==h{on=1;next} /^### /{on=0} on' "$LOG" \
    | grep -E '[0-9]+ (passed|failed|skipped|errors?)' | tail -n 1 | sed "s/^/  $1: /"
}

LIVE_HINT="Restore the live demo stack: docker compose down -v && PAYMENT_PROVIDER=mock DEMO_MODE=true docker compose up -d --build --wait"

audit_chain() {
  stage "audit chain verifies" bash -c 'curl -fsS localhost:8300/audit/verify | jq -e ".ok == true"'
}

all_python() {
  [[ -f pyproject.toml ]] || { echo "▶ python (not scaffolded yet)         skip"; return; }
  py_dir contracts
  for d in services/*/; do [[ -d "$d" ]] && py_dir "${d%/}"; done
}

case "$SCOPE" in
  quick) all_python ;;
  full)
    all_python; web_checks; compose_up_deterministic
    [[ -d tests/e2e ]] && suite e2e tests/e2e
    [[ -d tests/redteam ]] && suite redteam tests/redteam
    [[ -f docker-compose.yml ]] && audit_chain
    echo "$LIVE_HINT"
    ;;
  contracts) py_dir contracts ;;
  web) web_checks ;;
  e2e) compose_up_deterministic; suite e2e tests/e2e; echo "$LIVE_HINT" ;;
  redteam) compose_up_deterministic; suite redteam tests/redteam; echo "$LIVE_HINT" ;;
  sandbox)
    compose_up
    stage "sandbox smoke (live)" env RUN_SANDBOX=1 uv run pytest -q -p no:cacheprovider -m sandbox services/payments
    ;;
  *) py_dir "services/$SCOPE" ;;
esac

OK=true; [[ -n "$FAILED_STAGE" ]] && OK=false
printf '{"scope":"%s","ok":%s,"failed_stage":"%s","at":"%s"}\n' \
  "$SCOPE" "$OK" "$FAILED_STAGE" "$(date -u +%FT%TZ)" >"$STATE_DIR/last_verify.json"
if $OK; then echo "VERIFY $SCOPE: GREEN"; exit 0; else echo "VERIFY $SCOPE: RED at '$FAILED_STAGE' (full log: $LOG)"; exit 1; fi
