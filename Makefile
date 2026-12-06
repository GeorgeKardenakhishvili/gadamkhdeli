.PHONY: dev up down logs test verify verify-full types seed demo keys web

up:            ## build and start every service (waits for health)
	docker compose up -d --build --wait --wait-timeout 180

down:
	docker compose down

logs:
	docker compose logs -f --tail=100

test:          ## unit tests for contracts + all services
	uv run pytest -q contracts services

verify:        ## lint + format + types + tests
	scripts/verify.sh quick

verify-full:   ## + web + compose + e2e + redteam + audit chain
	scripts/verify.sh full

types:         ## regenerate JSON Schema + TS types from contracts
	scripts/gen-types.sh

keys:          ## print a fresh control-plane signing key for .env
	uv run python scripts/gen_keys.py

web:
	pnpm -C web dev

seed:
	uv run python scripts/seed.py

demo:
	scripts/demo.sh
