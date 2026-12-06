#!/usr/bin/env bash
# Start the full stack in deterministic e2e mode (mock LLMs, VisionMOCK, MOCK payments, demo hooks).
# Does not tear anything down. Usage: tests/e2e/up.sh [--fresh]   (--fresh wipes volumes first)
set -euo pipefail
cd "$(dirname "$0")/../.."
if [[ "${1:-}" == "--fresh" ]]; then docker compose down -v; fi
export AGENT_LLM_PROVIDER=mock-policy JUDGE_LLM_PROVIDER=mock VISION_PROVIDER=mock \
       PAYMENT_PROVIDER=mock DEMO_MODE=true \
       MOCK_CARD_ON_FILE=false  # the hold suites drive the authorise page themselves
docker compose up -d --build --wait
