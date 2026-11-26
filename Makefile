SHELL := /usr/bin/env bash
.DEFAULT_GOAL := help

GO ?= go
GOLANGCI_LINT ?= golangci-lint
GOVULNCHECK ?= govulncheck
GITLEAKS ?= gitleaks

BIN_DIR ?= bin
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)

CMDS := stratad strata strata-init

.PHONY: help fmt lint test itest build clean vuln secrets hooks vm-up vm-test vm-shell vm-down

help: ## Show available targets
	@awk 'BEGIN {FS = ":.*##"; printf "Usage: make <target>\n\n"} /^[a-zA-Z0-9_-]+:.*?##/ { printf "  %-14s %s\n", $$1, $$2 }' $(MAKEFILE_LIST)

fmt: ## Format Go sources
	$(GO) fmt ./...

lint: ## Run golangci-lint and go vet
	$(GOLANGCI_LINT) run ./...
	$(GO) vet ./...

test: ## Run unit tests
	$(GO) test -race ./...

itest: ## Run gated integration tests (requires root/Linux VM and STRATA_ITEST=1)
	@if [ "$$(id -u)" -ne 0 ] && [ "$${STRATA_ITEST:-0}" != "1" ]; then \
		echo "error: integration tests require STRATA_ITEST=1 (and usually root inside the dev VM)"; \
		exit 1; \
	fi
	STRATA_ITEST=1 $(GO) test -v -tags=integration ./...

build: ## Build stratad, strata, and strata-init binaries
	@mkdir -p $(BIN_DIR)
	@for cmd in $(CMDS); do \
		echo "Building $$cmd..."; \
		$(GO) build -ldflags "$(LDFLAGS)" -o $(BIN_DIR)/$$cmd ./cmd/$$cmd; \
	done

vuln: ## Run govulncheck
	$(GOVULNCHECK) ./...

secrets: ## Run gitleaks secret scan
	$(GITLEAKS) git --no-banner

hooks: ## Install repository git hooks
	git config core.hooksPath .githooks
	chmod +x .githooks/commit-msg .githooks/pre-commit

vm-up: ## Boot dev VM (defined in S004)
	@echo "Dev VM target will be wired in S004."

vm-test: ## Run gated tests inside dev VM (defined in S004)
	@echo "Dev VM target will be wired in S004."

vm-shell: ## Open shell in dev VM (defined in S004)
	@echo "Dev VM target will be wired in S004."

vm-down: ## Stop dev VM (defined in S004)
	@echo "Dev VM target will be wired in S004."

clean: ## Remove build artifacts
	rm -rf $(BIN_DIR) coverage.out coverage.html
