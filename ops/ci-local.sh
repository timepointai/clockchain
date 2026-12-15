#!/usr/bin/env bash
# Run the steps of the `check` job in .github/workflows/ci.yml, in the same
# order, against a CLEAN cluster.
#
# Covered: format, Clippy, the three Wasm steps, the explorer tests, the
# rule-vector reference, `cargo test --all`, the node, publisher and gateway
# builds, the client fixture check, the Python client tests and the Python
# operator tests.
#
# NOT covered:
#   * `python3 -m pip install -r ops/requirements.txt` — install it yourself;
#     this script does not change your Python environment.
#   * the `clients-ts` job (npm ci, typecheck and tests in clients/typescript).
#   * the `stage0` job (docs/design/stage0 model and mutants).
#   * CI's pinned tool versions: this uses whatever cargo, node, python3 and
#     Postgres are on this machine.
#
# Everything, the cleanup included, talks to the one cluster named by
# TEST_DATABASE_URL (default: the Compose database). The cleanup DROPS every
# `cc_test_%` database and the `cc_app` role there. Use an isolated local
# cluster.
#
# This exists because a green `cargo test` on this machine was not evidence
# about CI, twice in one session, in two different ways:
#
#   * `cargo fmt --check` had been failing in CI for four consecutive pushes
#     while nobody read the output. Nothing local ran it.
#   * `0002` creates the cluster-global `cc_app` role and two ephemeral
#     databases provisioning at once race for it. It could not reproduce here:
#     `cleanup` is best-effort, 36 leaked test databases had accumulated, and
#     objects they owned made the role undroppable — so it was always already
#     present and the guard's happy path always taken.
#
# The second one is the point. The local suite was not merely unrun, it was
# green FOR A REASON THAT DID NOT HOLD IN CI. Dropping the leaked databases and
# the role is what turned it red, so this drops them first, every time.
#
# Needs a local Postgres. Refuses rather than skipping — a check that quietly
# does nothing is worse than one that is absent, because it reports as passing.
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="$HOME/.cargo/bin:$PATH"

# The default is the Compose database, the same URL CI and the Makefile use.
: "${TEST_DATABASE_URL:=postgres://clockchain:clockchain@localhost:5432/clockchain}"
export TEST_DATABASE_URL DATABASE_URL="$TEST_DATABASE_URL"
# The client fixture recorder creates its throwaway databases on this cluster too.
export FIXTURE_ADMIN_URL="${FIXTURE_ADMIN_URL:-$TEST_DATABASE_URL}"

# This script drops databases, so the URL must name one local cluster in full:
# user, password, a loopback host, a port and a database, with no query string.
# Anything looser lets libpq fill the gaps from PGHOST, PGPORT or the socket, or
# points the drops at a remote server. The password is also needed by the test
# `boot_failures_print_no_credentials`, which rewrites it and fails without one.
# The password may not hold `/`, `?` or `#`: libpq ends the user info at the
# first `/`, so `postgres://u:x@evil:5432/x@localhost:5432/db` would connect to
# evil. PGHOSTADDR overrides the URL's host, so it must be unset.
[[ -z "${PGHOSTADDR:-}" ]] || {
    echo "PGHOSTADDR is set and would override TEST_DATABASE_URL's host: unset it" >&2
    exit 1
}
[[ "$TEST_DATABASE_URL" =~ ^postgres(ql)?://[^:/@?#]+:[^@/?#]+@(localhost|127\.0\.0\.1|\[::1\]):[0-9]+/[^/?#@]+$ ]] || {
    echo "TEST_DATABASE_URL must be postgres://user:password@localhost:port/db" >&2
    echo "(a loopback host, an explicit port, no query string): this script drops" >&2
    echo "cc_test_% databases and the cc_app role on the cluster it names" >&2
    exit 1
}

pg_isready -q -d "$TEST_DATABASE_URL" \
    || { echo "no Postgres answers at TEST_DATABASE_URL — start one (make db-up db-wait), do not skip this" >&2; exit 1; }
command -v node >/dev/null \
    || { echo "node is not on PATH — the Wasm vector check and the explorer tests need it" >&2; exit 1; }

step(){ printf '\n=== %s\n' "$1"; }

# Every psql call names TEST_DATABASE_URL, so the cleanup acts on the cluster
# under test and never on whatever libpq's defaults (PGHOST, PGPORT, the local
# socket) happen to point at.
step "clean cluster (leaked databases, then the cluster-global role)"
for d in $(psql "$TEST_DATABASE_URL" -At -c \
    "select datname from pg_database where datname like 'cc_test_%'"); do
    psql "$TEST_DATABASE_URL" -q -c "DROP DATABASE IF EXISTS \"$d\"" 2>/dev/null || true
done
psql "$TEST_DATABASE_URL" -q -c "DROP ROLE IF EXISTS cc_app" 2>/dev/null || true
# Assert the precondition rather than assuming the drops worked. A role that
# survived because something still depends on it puts this back to testing the
# dirty case while printing the clean one.
[[ "$(psql "$TEST_DATABASE_URL" -At -c "select count(*) from pg_roles where rolname='cc_app'")" == "0" ]] \
    || { echo "cc_app survived the drop — something still owns objects; not a clean run" >&2; exit 1; }

step "Format          (cargo fmt --all -- --check)"
cargo fmt --all -- --check

step "Clippy          (cargo clippy --all-targets -- -D warnings)"
cargo clippy --all-targets -- -D warnings

step "Wasm purity     (cc-core + cc-filter to wasm32)"
cargo build -p cc-core -p cc-filter --target wasm32-unknown-unknown

step "Wasm rule-vector agreement"
cargo build -p cc-wasm-vectors --target wasm32-unknown-unknown
node crates/cc-wasm-vectors/check.mjs target/wasm32-unknown-unknown/debug/cc_wasm_vectors.wasm

step "Wasm verifier and explorer"
tree="$(cargo tree -p cc-wasm-verify -e normal --target wasm32-unknown-unknown --prefix none)"
if printf '%s\n' "$tree" | grep -E '^(sqlx|tokio|reqwest|hyper|axum|getrandom|rand|cc-ledger|cc-node|cc-testkit) '; then
    echo "cc-wasm-verify runtime tree is not wasm-clean" >&2; exit 1
fi
cargo build -p cc-wasm-verify --target wasm32-unknown-unknown --release
node --test web/explorer/test/*.test.mjs

step "Rule-vector reference reproduces committed vectors"
python3 crates/cc-core/tests/vectors/v1_rule_reference.py
git diff --exit-code crates/cc-core/tests/vectors/v1-rule.txt crates/cc-ledger/tests/vectors/v1-view.txt

step "Test            (cargo test --all, real Postgres)"
cargo test --all

step "Build operator integration-test binary"
cargo build -p cc-node --bin cc-node

step "Build the publisher and gateway for the client fixtures"
cargo build -p cc-publisher --bin cc-publisher -p cc-gateway --bin cc-gateway

step "Client fixtures reproduce through cc-gateway"
python3 clients/fixtures/record.py --check

step "Python public client"
python3 -m unittest discover -s clients/python/tests -t clients/python

step "Offline evaluation contract (needs ops/requirements.txt installed)"
python3 -m unittest discover -s ops -p 'test_*.py'

printf '\nci-local: PASS — the steps of the CI `check` job, except its pip install.\n'
printf 'Not run here: the clients-ts job and the stage0 job. See the top of this file.\n'
