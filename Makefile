# hping-rs: sends TCP, UDP, ICMP and raw IP packets to test your own firewalls and network paths.
# Run `make` (or `make help`) to list targets.

CARGO ?= cargo
NAME ?= hping-rs
ASSETS ?= target/dist
# Set TARGET (e.g. x86_64-unknown-linux-musl) to build and package a static
# binary for that target instead of the host one.
TARGET ?=
# cargo's target directory, if CARGO_TARGET_DIR moves it.
TARGET_DIR ?= $(or $(CARGO_TARGET_DIR),target)

ifeq ($(TARGET),)
BIN := $(TARGET_DIR)/release/$(NAME)
TARGET_FLAG :=
else
BIN := $(TARGET_DIR)/$(TARGET)/release/$(NAME)
TARGET_FLAG := --target $(TARGET)
endif

.DEFAULT_GOAL := help
.PHONY: help build install assets test netns cov fmt fmt-check lint check compare deb rpm docs clean

help: ## Show this help
	@grep -E '^[a-zA-Z0-9_-]+:.*?## .*$$' $(MAKEFILE_LIST) \
		| sort \
		| awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-14s\033[0m %s\n", $$1, $$2}'

build: ## Build the release binary (honours TARGET)
	$(CARGO) build --release --locked $(TARGET_FLAG)

install: ## Install hping-rs with cargo
	$(CARGO) install --path . --locked

assets: build ## Generate the man page and shell completions
	mkdir -p $(ASSETS)
	$(BIN) --man > $(ASSETS)/$(NAME).1
	$(BIN) --completions bash > $(ASSETS)/$(NAME).bash
	$(BIN) --completions zsh > $(ASSETS)/_$(NAME)
	$(BIN) --completions fish > $(ASSETS)/$(NAME).fish

test: ## Run the unit, CLI and network namespace tests
	$(CARGO) test --locked

# Runs on a test network in a throwaway namespace (unshare -rnm), see tests/testnet.sh.
netns: ## Run only the tests on the test network in a namespace
	$(CARGO) test --locked --test netns

cov: ## Show line coverage (needs cargo-llvm-cov)
	$(CARGO) llvm-cov --locked --summary-only

fmt: ## Format the code
	$(CARGO) fmt --all

fmt-check: ## Check formatting
	$(CARGO) fmt --all -- --check

lint: ## Run clippy with warnings as errors
	$(CARGO) clippy --all-targets --locked -- -D warnings

check: fmt-check lint test ## Run everything CI runs

compare: build ## Compare output with hping3 on the test network, if it's installed
	scripts/compare.sh $(BIN)

deb: assets ## Build the .deb package (honours TARGET)
	$(CARGO) deb --no-build --locked $(TARGET_FLAG)

rpm: assets ## Build the .rpm package (honours TARGET)
	$(CARGO) generate-rpm $(TARGET_FLAG)

docs: ## Build the docs site into target/book
	mdbook build docs

clean: ## Remove build output
	$(CARGO) clean
	rm -rf $(ASSETS)
