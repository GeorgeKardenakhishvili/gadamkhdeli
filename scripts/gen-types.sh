#!/usr/bin/env bash
# Export Pydantic contracts to one JSON Schema document and generate TypeScript types for the dashboard.
set -euo pipefail
cd "$(dirname "$0")/.."
uv run python -m contracts.export_schema contracts/schema
mkdir -p web/src/types
J2T=web/node_modules/.bin/json2ts
if [[ -x "$J2T" ]]; then
  "$J2T" -i contracts/schema/contracts.schema.json -o web/src/types/contracts.ts --unreachableDefinitions
else
  npx --yes json-schema-to-typescript@15 -i contracts/schema/contracts.schema.json \
    -o web/src/types/contracts.ts --unreachableDefinitions
fi
echo "Types generated in web/src/types/contracts.ts"
