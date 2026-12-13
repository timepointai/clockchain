# Running locally

How to build, test and run Clockchain on your own machine. Every command here
is marked with whether it was run when this page was written (23 November
2026, macOS). "Not run" means it comes from the Makefile or CI config and has
not been exercised for this page.

The sections "Quick start" and "Run a v1 node with synthetic data", the
Postgres 18 Compose file and the `make` targets `up`, `db-wait`, `wasm`,
`explorer-test` and `ops-test` were added on 13 December 2026 on a machine with
no Docker. Their commands were checked against the code and with `make -n`, and
were not run.

## Quick start

From a clone to a local node that answers, in legacy mode. You need Docker with
Compose, `rustup`, `make`, `openssl` and `curl`. Not run.

```sh
git clone https://github.com/timepointai/clockchain.git
cd clockchain
cargo --version          # must print 1.97.1; rustup installs the pinned toolchain
cp .env.example .env
```

Edit `.env`: uncomment `CC_NODE_POSTURE` and `CC_NODE_API_KEY`, and replace
`changeme` with the output of `openssl rand -hex 32`. The node refuses to start
without both, and refuses `changeme`.

Terminal 1:

```sh
set -a; . ./.env; set +a   # cc-node and make do not read .env themselves
make up                    # start Postgres 18, wait for it, apply migrations
make run                   # serves on port 8080; the first build takes minutes
```

Terminal 2, once terminal 1 prints `cc-node starting`:

```sh
set -a; . ./.env; set +a
curl http://localhost:8080/health
curl -H "Authorization: Bearer $CC_NODE_API_KEY" http://localhost:8080/health/deep
```

`/health` needs no key. Every other route needs the `Authorization: Bearer`
header. `/health/deep` reads the database: a healthy node answers `200` with
`"status":"ok"`, and on a freshly migrated database `"ledger"` is `null`. A
`401` means the key or the header is wrong. A `503` means a check failed; its
body names which one.

`make` with no target lists every target. Stop the node with Ctrl-C. `make
db-down` stops the database and deletes its data.

## The short story

Clockchain keeps its guarantees in PostgreSQL: the log is append-only, the
projections rebuild byte for byte, and coordinates sort as `bytea`. A fake
database cannot stand in for that, so every test runs against a real Postgres.
There are no mocks. You need a Postgres, and Docker Compose is the supported way
to get one.

## Prerequisites

- **Rust.** The toolchain is pinned in [`rust-toolchain.toml`](../rust-toolchain.toml)
  (channel 1.97.1, with `rustfmt` and `clippy`). `rustup` installs it on first
  use. Make sure `rustup`'s `cargo` comes first on your `PATH`. On the test
  machine a Homebrew `cargo` 1.86 came first and ignored the pin; with
  `PATH=$HOME/.cargo/bin:$PATH` the pinned 1.97.1 was used. Check with
  `cargo --version`.
- **Wasm target** (for the verifier and the explorer): `rustup target add wasm32-unknown-unknown`.
- **Docker with Compose**, for Postgres, or any Postgres you control. Use one
  you can throw away: the tests create and drop their own databases.
- **Python 3** with the packages in [`ops/requirements.txt`](../ops/requirements.txt), for the operator tests.
- **Node 22 or newer**, for the explorer tests and the TypeScript client.
- `make`.

## Build

```sh
cargo build
```

Ran OK. A cold build took about 5 minutes 20 seconds. Later builds are incremental.

## Check formatting and lints

```sh
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
```

`fmt` ran OK (4 seconds). Clippy ran OK with no warnings (about 9 minutes on a busy machine, cold).

## Start the database

```sh
make db-up          # docker compose up -d db; returns before Postgres is ready
make db-wait        # asks pg_isready once a second, 30 tries, then fails
```

Not run: there was no Docker. `make up` runs both and then `make migrate`. Run
`make db-wait` before anything that connects, such as `make test`.

This starts Postgres 18, the version CI and production use, from
[`docker-compose.yml`](../docker-compose.yml) with database, user and password
all `clockchain`, on port 5432. To use another host port, set `DB_PORT` for
Compose. The Makefile defaults `DATABASE_URL` and `TEST_DATABASE_URL` to
`postgres://clockchain:clockchain@localhost:5432/clockchain`. Override them on
the command line if you use another Postgres.

**If you have a volume from the earlier Postgres 17 Compose file, run
`make db-down` first.** The Postgres 18 image keeps its data in a different
directory (the volume is now mounted at `/var/lib/postgresql`, not
`/var/lib/postgresql/data`) and does not start on the old volume. `make db-down`
deletes the local data.

You may use any Postgres you control instead of Docker. `make migrate`, `make
run`, `make test` and `make ops-test` only need `DATABASE_URL` or
`TEST_DATABASE_URL`; `make up`, `db-up`, `db-wait` and `db-down` are the Docker
ones.

`make db-down` stops the database and deletes its volume.

### How variables reach the node

`cc-node` reads its settings from the process environment. It does not read
`.env`, and the Makefile does not include it. Docker Compose reads `.env` by
itself, for `DB_PORT` only. [`.env.example`](../.env.example) lists the
variables; copy it to `.env`, edit it, and load it into each shell with
`set -a; . ./.env; set +a`, or export the variables by hand.

## Test

```sh
make test           # cargo test
make check          # fmt check, Clippy, cargo test
```

The test kit, `cc-testkit`, creates a throwaway database per test run, applies
the migrations, and hands the test a live connection. It reads `TEST_DATABASE_URL`
and falls back to `DATABASE_URL`. Give it a URL with a user and a password, as
the Compose default does. One test (`boot_failures_print_no_credentials`)
rewrites the password in that URL and fails if the URL has none.

When this page was written, `cargo test --all` was run against a throwaway
Postgres 18 cluster (not Docker): 364 tests passed and one failed, the test
above, because that cluster's URL had no password. Cargo stops at the first
failing test binary, so the crates after `cc-node` were not run in that pass;
add `--no-fail-fast` to run them all. The tests are slow: the ordering property
tests take minutes each, and the run took over an hour on a busy machine.
`make test` and `make check` themselves were not run.

`make check` is the quick Rust gate. It is not the whole CI gate. CI also
builds the Wasm crates, runs the explorer and client tests and runs the Python
tests. See [CONTRIBUTING.md](../CONTRIBUTING.md#tests-and-checks) for the full
list.

Python operator tests. Some of them need `psql` on your `PATH` and a test
database in `TEST_DATABASE_URL`:

```sh
python3 -m pip install -r ops/requirements.txt
python3 -m unittest discover -s ops -p 'test_*.py'
```

Run with Python 3.12 in a fresh virtual environment: 362 tests, 360 passed. The
two failures look environmental. One could not find `psql`, because Homebrew's
`postgresql@18` is not linked onto `PATH`. The other (`test_v1_e2e`) failed its
"wrong deployed revision" check, which compares the node's build revision with
the git commit; the checkout had uncommitted changes at the time. That cause is
likely but was not confirmed.

The Python client tests ran OK (68 tests):

```sh
python3 -m unittest discover -s clients/python/tests -t clients/python
```

Other test commands from CI (not run for this page). The `make` targets run the
same commands as the CI workflow:

```sh
make wasm            # cc-core, cc-filter, cc-wasm-vectors and cc-wasm-verify for wasm32
make explorer-test   # node --test web/explorer/test/*.test.mjs
make ops-deps        # python3 -m pip install -r ops/requirements.txt
make ops-test        # builds cc-node, then the Python operator tests above
cd clients/typescript && npm ci && npm run typecheck && npm test
```

### Most of the gate in one script

`ops/ci-local.sh` runs the steps of the CI `check` job in order: format,
Clippy, the three Wasm steps, the explorer tests, the rule-vector reference,
the Rust tests, the client fixture check, the Python client tests and the
Python operator tests. It does not install `ops/requirements.txt`, and it does
not run the TypeScript client job or the Stage 0 job. It needs `node`, `psql`
and `python3`.

Read this before you run it: it **drops every database whose name starts with
`cc_test_` and the role `cc_app` on the cluster it connects to.** Run it only
against an isolated local cluster. It connects only to `TEST_DATABASE_URL`,
cleanup included; the default is the Compose database. The URL must have a
password, or the script refuses to start. Not run.

## Run a node

The node needs a database, a posture and a write key. This starts it in legacy
mode, the simplest local setup. Not run (needs the database).

```sh
export DATABASE_URL=postgres://clockchain:clockchain@localhost:5432/clockchain
export CC_NODE_POSTURE=frozen                  # required: live or frozen
export CC_NODE_API_KEY="$(openssl rand -hex 32)"   # required: the write key
make migrate                                   # apply migrations/ (legacy mode only)
make run                                       # serves on PORT, default 8080
```

In a second shell with the same `CC_NODE_API_KEY`:

```sh
curl http://localhost:8080/health
curl -H "Authorization: Bearer $CC_NODE_API_KEY" http://localhost:8080/health/deep
```

`make migrate` needs the database to be accepting connections; with Compose,
`make up` waits for it. `cc-node` does not read `.env`: export the variables
yourself or load the file as in
[How variables reach the node](#how-variables-reach-the-node). Nothing here is
a production secret.

To run in v1 mode, set `CC_NODE_LEDGER=v1`, `CC_V1_INSTANCE` (64 lowercase hex
characters) and `CC_V1_CURATORS` (comma-separated 64-character hex public keys).
In v1 mode `cc-node migrate` is refused; use `cc-node provision-v1` to bind a
fresh database. The variables are in [USING-THE-NODE.md](USING-THE-NODE.md#v1-mode).
Optional keys: `CC_NODE_READ_KEY` (read-only access), `CC_V1_MAX_HOPS` (default
4), `CC_V1_READ_CONCURRENCY` (default 8), `CC_MEDIA_DIR` (without it, media
routes report "not configured").

To front a local v1 node with the public gateway, run `cargo run -p cc-gateway`
with `CC_GATEWAY_NODE_URL` (an `http` or `https` origin, no path),
`CC_GATEWAY_READ_KEY` and a `PORT` different from the node's. Not run.

Do not run the owner tools in `ops/` that deploy or touch Fly. They need keys you
do not have and act on the private instance.

## Run a v1 node with synthetic data

These are the steps [`clients/fixtures/record.py`](../clients/fixtures/record.py)
performs (`v1_node` and `publish`), written out to run by hand: a throwaway
database, `provision-v1`, `serve`, then one signed synthetic entry. CI runs
`record.py --check`; the hand-written steps below were not run. Everything
is synthetic and local. Do not use real content, and do not use a key or seed
from anywhere else.

You need a running local Postgres (`make db-up db-wait`), `psql`, `openssl` and
`curl`.

**1. Build the binaries and make a work directory outside the checkout.**

```sh
cargo build -p cc-node --bin cc-node -p cc-publisher --bin cc-publisher
BIN="$PWD/target/debug"
W="$(mktemp -d)"
```

**2. Create a throwaway database.** A v1 node needs its own database, never one
that `make migrate` has touched.

```sh
ADMIN=postgres://clockchain:clockchain@localhost:5432/clockchain
psql "$ADMIN" -c 'CREATE DATABASE cc_v1_local'
```

**3. Make a synthetic curator key and set the node's variables.** `keygen`
writes a new random seed with mode 0600 and prints its public key.

```sh
"$BIN/cc-publisher" v1 keygen --out "$W/curator.seed"

export CC_NODE_LEDGER=v1
export DATABASE_URL=postgres://clockchain:clockchain@localhost:5432/cc_v1_local
export CC_V1_INSTANCE="$(openssl rand -hex 32)"
export CC_V1_CURATORS="$("$BIN/cc-publisher" v1 pubkey --key "$W/curator.seed")"
export CC_NODE_API_KEY="$(openssl rand -hex 32)"     # write key
export CC_NODE_READ_KEY="$(openssl rand -hex 32)"    # read key; must differ
export CC_NODE_POSTURE=live                          # frozen refuses the submit
export PORT=8081
```

**4. Provision, then serve.** `provision-v1` creates the `cc_v1` schema, binds
the instance and curator set, and prints the identity as JSON. `serve` never
provisions.

```sh
"$BIN/cc-node" provision-v1
"$BIN/cc-node" serve
```

**5. In a second shell with the same variables, check it is ready.** Copy the
`export` lines above into it, or run the rest from the first shell with the
node in the background (`"$BIN/cc-node" serve &`).

```sh
curl http://127.0.0.1:8081/ready      # 200 {"serving":true,...}
curl http://127.0.0.1:8081/health     # ledger "v1", your instance and curator
```

**6. Sign one synthetic entry offline and submit it.** `genesis` writes
`body.bin`, `envelope.bin` and `preview.json` into a new directory. `submit`
reads the write key from `CC_NODE_API_KEY`, uploads the body, posts the
envelope and reads both back.

```sh
printf 'Synthetic local entry. Not a historical claim.\n' > "$W/body.txt"
chmod 600 "$W/body.txt"
"$BIN/cc-publisher" v1 genesis --key "$W/curator.seed" \
  --instance "$CC_V1_INSTANCE" \
  --kind conflict-and-warfare --namespace local.synthetic --value entry-a \
  --body "$W/body.txt" --asserted-time 1901-02-03 --out "$W/entry-a"
"$BIN/cc-publisher" v1 submit --node http://127.0.0.1:8081 --dir "$W/entry-a"
```

`--kind` must be a node id of the pinned TT taxonomy; `conflict-and-warfare` is
the one the fixtures use. `--node` accepts plain `http://` only for loopback
addresses.

**7. Read it back.** The subject id is the `subject` field of
`$W/entry-a/preview.json`.

```sh
curl -H "Authorization: Bearer $CC_NODE_READ_KEY" http://127.0.0.1:8081/v1/snapshot
curl -H "Authorization: Bearer $CC_NODE_READ_KEY" http://127.0.0.1:8081/v1/subjects/SUBJECT_HEX
```

**8. Tear down.** Stop the node first: Ctrl-C in its terminal, or `kill %1` if
you started it in the background. The database cannot be dropped while the
node is connected. Then drop the database and delete the work directory `$W`,
which holds the synthetic seed.

```sh
psql "$ADMIN" -c 'DROP DATABASE cc_v1_local'
rm -r "$W"
unset CC_NODE_LEDGER CC_V1_INSTANCE CC_V1_CURATORS CC_NODE_API_KEY CC_NODE_READ_KEY \
  CC_NODE_POSTURE DATABASE_URL PORT
```

Differences from `record.py`: it derives its seed, instance and nonces from
fixed public labels so its output is reproducible, picks free ports, publishes
two entries, and also starts `cc-gateway`. To get that instead of the steps
above:

```sh
cargo build -p cc-node --bin cc-node -p cc-publisher --bin cc-publisher \
    -p cc-gateway --bin cc-gateway
python3 clients/fixtures/record.py --check
```

It creates two databases named `cc_g7_fixture_<pid>_<random>` on the Postgres
in `FIXTURE_ADMIN_URL` (default: the Compose database; a non-local host is
refused), starts two v1 nodes and three gateways on loopback ports, compares what
they answer with `clients/fixtures/v1/`, then stops every process and drops
both databases. Nothing is left running to query afterwards. Without `--check`
it rewrites the committed fixtures. The publisher commands are described in
[PUBLISHER-V1.md](PUBLISHER-V1.md) and the routes in
[USING-THE-NODE.md](USING-THE-NODE.md).

## Run the explorer

The explorer in [`web/explorer/`](../web/explorer/README.md) is static files and a
Wasm verifier. There is no npm step.

```sh
rustup target add wasm32-unknown-unknown
cargo fetch --locked
web/explorer/build.sh --fixture        # builds web/explorer/dist with a synthetic fixture
python3 -m http.server -d web/explorer/dist 8000
# open http://localhost:8000/?fixture=synthetic
```

Not run. `build.sh` builds offline, so run `cargo fetch --locked` first. It also
calls `sha256sum`, which macOS may lack. Any static server works if it sends
`application/wasm` for `.wasm` files.

`build.sh --api-base` accepts only a path starting with `/` or an `https://` URL.
It rejects `http://localhost`. To point the explorer at a local gateway, put a
reverse proxy in front that serves `/public/v1` from the same origin, or edit
`dist/index.html` by hand (the `cc-api-base` meta tag and the Content Security
Policy `connect-src`).

## Migrations

SQL migrations live in [`migrations/`](../migrations/) and are embedded with
`sqlx::migrate!`. `cc-node` and the test kit apply them; no separate tool is
needed. Never change a migration that has been applied.

## Common failures

- **`cargo` is older than 1.97.1 or ignores the pin.** Another `cargo` is first on
  your `PATH`. Put `$HOME/.cargo/bin` first.
- **Tests cannot connect.** The database is not up, or `TEST_DATABASE_URL` or
  `DATABASE_URL` points elsewhere. Check `docker compose ps` and run `make db-wait`.
- **The Compose database exits at start after an upgrade.** The volume was made
  by the earlier Postgres 17 file. Run `make db-down`, then `make up`.
- **Port 5432 already in use.** Another Postgres is running. Stop it, or set `DB_PORT`
  and update `DATABASE_URL`.
- **`cc-node` exits at start.** `DATABASE_URL`, `CC_NODE_POSTURE` and `CC_NODE_API_KEY`
  are all required. Posture must be `live` or `frozen`. Keys must differ from each other.
- **`cc-node migrate` is refused.** That command is for legacy mode. In v1 mode use
  `cc-node provision-v1`.
- **Wasm build fails with "target not installed".** Run `rustup target add wasm32-unknown-unknown`.
- **`python3 -m venv` fails at `ensurepip`.** Seen with Homebrew Python 3.14. Use another
  Python, or install the requirements into a fresh environment some other way.
- **Docker image build.** The image uses `--locked`, so keep `Cargo.lock` in step with
  `Cargo.toml`.

## Known gaps in this page

- The Docker Compose database, `make test`, `make check`, running a node, the
  gateway, the Wasm builds and the explorer were not run. Docker was not running;
  the Rust and Python tests above ran against a throwaway Postgres 18 cluster instead.
- The Postgres 18 Compose file, `make up`, `make db-wait`, the quick start and
  the v1 steps were written without Docker and were not run. The v1 steps follow
  `clients/fixtures/record.py`, which CI runs.
