GOLANGCI_LINT_VERSION := $(shell cat .golangci-lint-version)
GOLANGCI_LINT := bin/$(GOLANGCI_LINT_VERSION)/golangci-lint
LINT_BASE ?= $(shell git merge-base origin/main HEAD)

.PHONY: lint
lint: $(GOLANGCI_LINT)
	test -n "$(LINT_BASE)"
	$(GOLANGCI_LINT) run --new-from-rev="$(LINT_BASE)"

$(GOLANGCI_LINT):
	GOBIN="$(abspath $(@D))" go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@$(GOLANGCI_LINT_VERSION)
