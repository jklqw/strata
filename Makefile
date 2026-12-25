SHELL := /usr/bin/env bash
.DEFAULT_GOAL := help

GO ?= go
GOLANGCI_LINT ?= golangci-lint
GOVULNCHECK ?= govulncheck
GITLEAKS ?= gitleaks

BIN_DIR ?= bin
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)

CMDS := stratad strata strata-init strata-console

.PHONY: help fmt lint lint-integration test itest build console clean vuln secrets verify-vectors hooks vm-up vm-test vm-shell vm-down

help: ## Show available targets
	@awk 'BEGIN {FS = ":.*##"; printf "Usage: make <target>\n\n"} /^[a-zA-Z0-9_-]+:.*?##/ { printf "  %-14s %s\n", $$1, $$2 }' $(MAKEFILE_LIST)

fmt: ## Format Go sources
	$(GO) fmt ./...

lint: lint-integration ## Run golangci-lint (unit + integration) and go vet
	$(GOLANGCI_LINT) run ./...
	$(GO) vet ./...

lint-integration: ## Run golangci-lint and go vet with integration build tags
	$(GOLANGCI_LINT) run --build-tags=integration ./...
	$(GO) vet -tags=integration ./...

test: ## Run unit tests
	$(GO) test -race ./...

# Sequential (-p 1) integration budget: <= 60m full suite (includes ~25m imagebuild); <= 10m runtime packages only.
itest: ## Run gated integration tests (requires root/Linux VM and STRATA_ITEST=1)
	@if [ "$$(id -u)" -ne 0 ] && [ "$${STRATA_ITEST:-0}" != "1" ]; then \
		echo "error: integration tests require STRATA_ITEST=1 (and usually root inside the dev VM)"; \
		exit 1; \
	fi
	STRATA_ITEST=1 $(GO) test -v -p 1 -timeout=60m -tags=integration ./...

build: ## Build stratad, strata, strata-init, and strata-console binaries
	@mkdir -p $(BIN_DIR)
	@for cmd in $(CMDS); do \
		echo "Building $$cmd..."; \
		if [ "$$cmd" = "strata-init" ]; then \
			CGO_ENABLED=0 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o $(BIN_DIR)/$$cmd ./cmd/$$cmd; \
		else \
			$(GO) build -ldflags "$(LDFLAGS)" -o $(BIN_DIR)/$$cmd ./cmd/$$cmd; \
		fi; \
	done

console: ## Build strata-console binary only
	@mkdir -p $(BIN_DIR)
	$(GO) build -ldflags "$(LDFLAGS)" -o $(BIN_DIR)/strata-console ./cmd/strata-console

vuln: ## Run govulncheck
	$(GOVULNCHECK) ./...

secrets: ## Run gitleaks secret scan and verify allowlist scoping
	$(GITLEAKS) git --no-banner --config .gitleaks.toml
	GITLEAKS="$(GITLEAKS)" ./scripts/verify-gitleaks.sh --negative-only

verify-vectors: ## Verify crypto test vectors with independent Python cryptography implementation
	python3 ./scripts/verify-crypto-vectors.py

hooks: ## Install repository git hooks
	git config core.hooksPath .githooks
	chmod +x .githooks/commit-msg .githooks/pre-commit

vm-up: ## Boot dev VM
	./scripts/vm.sh up

vm-test: ## Run gated tests inside dev VM
	./scripts/vm.sh test

vm-shell: ## Open shell in dev VM
	./scripts/vm.sh shell

vm-down: ## Stop dev VM
	./scripts/vm.sh down

gen-clients: ## Regenerate TypeScript OpenAPI path manifest from api/openapi.yaml
	go run ./scripts/gen-clients

clean: ## Remove build artifacts
	rm -rf $(BIN_DIR) coverage.out coverage.html
