PERMIFY_VERSION ?= v1.7.6
COMPOSE := docker compose

.PHONY: help env up down logs ps validate bootstrap bootstrap-local test go-deps go-run py-run clean

help: ## list targets
	@grep -E '^[a-z-]+:.*##' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "  %-12s %s\n", $$1, $$2}'

env: ## create .env with random secrets (only if missing)
	@test -f .env || { \
	  printf 'POSTGRES_PASSWORD=%s\nPERMIFY_API_KEY=%s\nPERMIFY_VERSION=$(PERMIFY_VERSION)\n' \
	    "$$(openssl rand -hex 16)" "$$(openssl rand -hex 24)" > .env; echo "wrote .env"; }

up: env ## start postgres, permify, bootstrap, both services
	$(COMPOSE) up -d --build
	@echo "waiting for services..."; \
	for i in $$(seq 1 60); do \
	  curl -sf localhost:8080/healthz >/dev/null && curl -sf localhost:8000/healthz >/dev/null && { echo ready; exit 0; }; \
	  sleep 2; done; echo "services did not become healthy; run 'make logs'"; exit 1

down: ## stop everything (keeps the database volume)
	$(COMPOSE) down

clean: ## stop everything and delete the database volume
	$(COMPOSE) down -v

logs: ## follow logs
	$(COMPOSE) logs -f

ps: ## show containers
	$(COMPOSE) ps

validate: ## unit-test the schema with `permify validate` (no server needed)
	docker run --rm -v "$(CURDIR)/permify:/permify:ro" ghcr.io/permify/permify:$(PERMIFY_VERSION) validate /permify/schema-test.yaml

bootstrap: ## re-upload schema.perm after editing it (creates a new schema version)
	$(COMPOSE) run --rm bootstrap -schema /schema/schema.perm -seed=false

test: ## run the end-to-end smoke test against the running stack
	./scripts/smoke-test.sh

# ---- run the services on your machine instead of in Docker -------------------
# Start only infra with: docker compose up -d postgres permify && make bootstrap-local
go-deps: ## resolve Go modules and write go.sum
	cd go-service && go mod tidy

bootstrap-local: ## upload schema + seed using a locally built bootstrap
	cd go-service && set -a && . ../.env && set +a && go run ./cmd/bootstrap -schema ../permify/schema.perm

go-run: ## run projects-service locally on :8080
	cd go-service && set -a && . ../.env && set +a && go run ./cmd/server

py-run: ## run billing-service locally on :8000
	cd py-service && set -a && . ../.env && set +a && \
	  python3 -m venv .venv && .venv/bin/pip install -q -r requirements.txt && \
	  .venv/bin/uvicorn app.main:app --port 8000 --reload
