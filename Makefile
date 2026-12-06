# Developer commands. Every target is also run in CI (.github/workflows/ci.yml).

GO            ?= go
STATICCHECK   := honnef.co/go/tools/cmd/staticcheck@v0.8.2
GOVULNCHECK   := golang.org/x/vuln/cmd/govulncheck@v1.10.0
REDOCLY       := @redocly/cli@2.82.0
# Values from .env, as Docker Compose reads them. The environment wins.
env_value     = $(shell sed -n 's/^$(1)=//p' .env 2>/dev/null)
POSTGRES_PORT ?= $(or $(call env_value,POSTGRES_PORT),5432)
API_PORT      ?= $(or $(call env_value,API_PORT),8080)
# Local integration database; override for CI or another host.
USI_TEST_DATABASE_URL ?= postgres://usi:$(call env_value,POSTGRES_PASSWORD)@localhost:$(POSTGRES_PORT)/usi?sslmode=disable
BASE_URL      ?= http://localhost:$(API_PORT)

.PHONY: help up down logs migrate migrate-status seed fmt fmt-check vet lint test test-integration openapi-lint vulncheck check graph jwt-key walkthrough

help: ## List targets
	@grep -E '^[a-z-]+:.*##' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "  %-18s %s\n", $$1, $$2}'

up: ## Start PostgreSQL and the API with Docker Compose
	docker compose up --build -d

down: ## Stop the Compose stack (keeps the database volume)
	docker compose down

logs: ## Follow API logs
	docker compose logs -f api

migrate: ## Apply pending migrations (Compose runs this before the API starts)
	docker compose run --rm migrate up

migrate-status: ## List migrations and when each was applied
	docker compose run --rm migrate status

seed: ## Load repeatable development fixtures (refused in staging and production)
	docker compose run --rm migrate seed

fmt: ## Format Go code
	gofmt -w cmd internal tests migrations seeds

fmt-check: ## Fail if Go code is not formatted
	@out=$$(gofmt -l cmd internal tests migrations seeds); if [ -n "$$out" ]; then echo "gofmt needed:"; echo "$$out"; exit 1; fi

vet: ## Run go vet, including integration-tagged files
	$(GO) vet ./...
	$(GO) vet -tags=integration ./...

lint: ## Run staticcheck
	$(GO) run $(STATICCHECK) ./...

test: ## Run unit tests with the race detector
	$(GO) test -race -count=1 ./...

test-integration: ## Run PostgreSQL integration tests (needs `make up` or USI_TEST_DATABASE_URL)
	@echo "go test -tags=integration ./tests/integration/... (database URL hidden)"
	@USI_TEST_DATABASE_URL='$(USI_TEST_DATABASE_URL)' $(GO) test -race -count=1 -tags=integration ./tests/integration/...

openapi-lint: ## Validate api/openapi.yaml
	npx --yes $(REDOCLY) lint api/openapi.yaml

vulncheck: ## Scan dependencies for known vulnerabilities
	$(GO) run $(GOVULNCHECK) ./...

check: fmt-check vet lint test openapi-lint vulncheck ## Run all checks except integration tests

jwt-key: ## Append a random JWT_SIGNING_KEY to .env unless one is set
	@test -f .env || { echo ".env not found: cp .env.example .env first"; exit 1; }
	@if grep -q '^JWT_SIGNING_KEY=.' .env; then echo "JWT_SIGNING_KEY is already set in .env"; \
	else echo "JWT_SIGNING_KEY=$$(openssl rand -base64 32)" >> .env && echo "added JWT_SIGNING_KEY to .env"; fi

walkthrough: ## Run the API walkthrough against a running, seeded service (BASE_URL, default http://localhost:8080)
	@BASE_URL='$(BASE_URL)' scripts/walkthrough.sh

graph: ## Rebuild the Graphify code index (AST only, no API cost)
	graphify update .
