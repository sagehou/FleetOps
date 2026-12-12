# FleetOps contract workflow targets.
#
# Issue #3 owns this file. Issue #2 owns the repository-wide build entrypoint and will call
# these targets rather than duplicating the logic.
#
# Everything here is also run by .github/workflows/contracts.yml. The targets exist so a
# developer can reproduce one step locally; CI remains the authority for required checks.

SHELL := /bin/bash
.DEFAULT_GOAL := help

CONTRACT_SOURCE := api/openapi/fleetops.v1.yaml
BUNDLE := contracts/generated/fleetops.v1.bundle.json
REDOCLY := npx --yes @redocly/cli@2.91.0
TSCHECK_DIR := .tmp/contracts-tscheck

.PHONY: help
help:
	@echo "Contract targets:"
	@echo "  make contracts-bundle     Resolve external refs into $(BUNDLE)"
	@echo "  make contracts-lint       Lint the OpenAPI document with Redocly"
	@echo "  make contracts-generate   Regenerate Go/TypeScript/JSON outputs"
	@echo "  make contracts-verify     Fail if generated outputs are stale"
	@echo "  make contracts-test-go    Run domain contract tests"
	@echo "  make contracts-test-ts    Run TypeScript/JS contract tests"
	@echo "  make contracts-neat       Bundle + lint + generate + all tests"

.PHONY: contracts-bundle
contracts-bundle:
	node tools/contract-gen/bundle.mjs

.PHONY: contracts-lint
contracts-lint:
	$(REDOCLY) lint $(CONTRACT_SOURCE)

.PHONY: contracts-generate
contracts-generate:
	node tools/contract-gen/contract-gen.mjs --write

.PHONY: contracts-verify
contracts-verify:
	node tools/contract-gen/contract-gen.mjs --check

.PHONY: contracts-test-go
contracts-test-go:
	go test ./internal/...

.PHONY: contracts-test-ts
contracts-test-ts:
	node --test "web/src/api/*.test.mjs"

# Type-check the generated client types. The directory is disposable and lives outside the
# package sources so no build output is ever committed.
.PHONY: contracts-typecheck-ts
contracts-typecheck-ts:
	rm -rf $(TSCHECK_DIR)
	mkdir -p $(TSCHECK_DIR)
	cp web/src/api/schema.gen.ts web/src/api/locale.ts $(TSCHECK_DIR)/
	printf '%s\n' '{"compilerOptions":{"strict":true,"noEmit":true,"target":"ES2022","module":"ESNext","moduleResolution":"bundler","skipLibCheck":false},"include":["*.ts"]}' > $(TSCHECK_DIR)/tsconfig.json
	npx --yes -p typescript@5.9.3 tsc --noEmit -p $(TSCHECK_DIR)

.PHONY: contracts-neat
contracts-neat: contracts-bundle contracts-lint contracts-generate contracts-verify contracts-test-go contracts-test-ts contracts-typecheck-ts
