# Clockchain developer targets. `make` or `make help` lists them.
#
# A default DATABASE_URL matching .env.example lets every target work without a
# .env file; override on the command line, e.g. `make migrate DATABASE_URL=...`.
# The Makefile does not read .env. Variables already exported in your shell
# (see .env.example) take effect.
DATABASE_URL ?= postgres://clockchain:clockchain@localhost:5432/clockchain
TEST_DATABASE_URL ?= $(DATABASE_URL)
export DATABASE_URL
export TEST_DATABASE_URL

# How many times `db-wait` asks, one second apart, before it gives up.
DB_WAIT_TRIES ?= 30

.DEFAULT_GOAL := help

.PHONY: help up db-up db-wait db-down migrate run test fmt fmt-check lint check \
	wasm wasm-purity wasm-vectors wasm-verify explorer-test ops-deps ops-test

help: ## List the targets
	@awk 'BEGIN {FS = ":.*## "} /^[a-zA-Z0-9_-]+:.*## / {printf "  %-14s %s\n", $$1, $$2}' $(MAKEFILE_LIST)

# One recipe, three steps in order, so `make -j` cannot reorder them.
up: ## Docker: start the database, wait for it, apply migrations
	$(MAKE) db-up
	$(MAKE) db-wait
	$(MAKE) migrate

db-up: ## Docker: start the Compose Postgres (returns before it is ready)
	docker compose up -d db

# Asks over TCP inside the container. The image's first-start setup server
# listens on a socket only, so this does not report ready before the real
# server is up.
db-wait: ## Docker: wait until the Compose Postgres accepts connections
	@n=0; \
	until docker compose exec -T db pg_isready -q -h 127.0.0.1 -U clockchain -d clockchain; do \
		n=$$((n + 1)); \
		if [ "$$n" -ge "$(DB_WAIT_TRIES)" ]; then \
			echo "db-wait: the Compose database did not answer pg_isready after $(DB_WAIT_TRIES) tries, 1s apart." >&2; \
			echo "db-wait: run 'make db-up' first; check 'docker compose ps' and 'docker compose logs db'." >&2; \
			exit 1; \
		fi; \
		sleep 1; \
	done; \
	echo "db-wait: database is ready"

db-down: ## Docker: stop the Compose Postgres and delete its volume
	docker compose down -v

# No Docker dependency: this works against any Postgres in DATABASE_URL. It
# needs that database to be accepting connections; with Compose use `make up`,
# or `make db-wait` first.
migrate: ## Apply migrations/ to DATABASE_URL (legacy mode; database must be up)
	cargo run -p cc-node -- migrate

# The node does not connect at startup, so it starts without a database, but
# reads fail until the database is up and migrated.
run: ## Run cc-node (needs CC_NODE_POSTURE and CC_NODE_API_KEY; run `make up` first)
	cargo run -p cc-node

test: ## cargo test against TEST_DATABASE_URL (database must be up)
	cargo test

fmt: ## Format the Rust code
	cargo fmt

fmt-check: ## Check formatting, as CI does
	cargo fmt --all -- --check

lint: ## Clippy with warnings as errors, as CI does
	cargo clippy --all-targets -- -D warnings

# The quick Rust gate. CI runs more: see `wasm`, `explorer-test`, `ops-test`
# and .github/workflows/ci.yml.
check: fmt-check lint test ## fmt-check, lint and test (not the whole CI gate)

# The commands below are copied from the `check` job in
# .github/workflows/ci.yml. Keep them the same.
wasm: wasm-purity wasm-vectors wasm-verify ## All three Wasm builds CI runs

wasm-purity: ## Build cc-core and cc-filter for wasm32
	cargo build -p cc-core -p cc-filter --target wasm32-unknown-unknown

wasm-vectors: ## Build cc-wasm-vectors for wasm32 and check the rule vectors (needs node)
	cargo build -p cc-wasm-vectors --target wasm32-unknown-unknown
	node crates/cc-wasm-vectors/check.mjs target/wasm32-unknown-unknown/debug/cc_wasm_vectors.wasm

wasm-verify: ## Check cc-wasm-verify's dependency tree is wasm-clean, then build it
	@tree="$$(cargo tree -p cc-wasm-verify -e normal --target wasm32-unknown-unknown --prefix none)" || exit 1; \
	if printf '%s\n' "$$tree" | grep -E '^(sqlx|tokio|reqwest|hyper|axum|getrandom|rand|cc-ledger|cc-node|cc-testkit) '; then \
		echo "cc-wasm-verify runtime tree is not wasm-clean" >&2; exit 1; \
	fi
	cargo build -p cc-wasm-verify --target wasm32-unknown-unknown --release

explorer-test: wasm-verify ## Explorer tests against the Wasm verifier (needs node)
	node --test web/explorer/test/*.test.mjs

ops-deps: ## Install the Python packages the ops tests need
	python3 -m pip install -r ops/requirements.txt

# CI builds the node binary first; some ops tests start it. Some also need
# `psql` on PATH and a database in TEST_DATABASE_URL.
ops-test: ## Python operator tests (database must be up; run ops-deps once)
	cargo build -p cc-node --bin cc-node
	python3 -m unittest discover -s ops -p 'test_*.py'
