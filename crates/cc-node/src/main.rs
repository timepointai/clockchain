//! `cc-node` — the server binary.
//!
//! Subcommands:
//!   * `cc-node serve` (or no argument) — run the axum server.
//!   * `cc-node migrate` — connect using `DATABASE_URL`, run migrations, exit.
//!   * `cc-node provision-v1` — v1 mode only: provision and bind the v1 store.
//!   * `cc-node --help` / `--version` — print usage or the build revision,
//!     before any environment is read.
//!
//! `CC_NODE_LEDGER` selects the ledger. Absent, everything below the dispatch
//! is the legacy v0 node, unchanged. `v1` serves the v1 store instead and
//! refuses `migrate`, which would put v0 tables into the v1 database.
//!
//! **The server performs no I/O at startup.** The pool is lazy, so boot cannot
//! be blocked by a database that is down and `/health` answers regardless —
//! liveness is not capability. What boot *does* do is refuse: a missing or weak
//! API key, an unstated posture or an absent `DATABASE_URL` exits non-zero
//! before the listener is bound, so there is no state in which this process
//! serves an open surface.
//!
//! **Nothing autonomous runs in here.** No lifespan worker, no anchoring loop,
//! no background task that "outlives" a request — Railway kills detached process
//! trees on disconnect, and v1 proved that five different ways in one afternoon.
//! Long-running work is a subcommand invoked by the platform's job primitive.

use cc_node::{
    config::{Config, Ledger, V1Config, V1Serving},
    router, serve_v1,
    state::AppState,
};
use tracing_subscriber::{
    filter::{LevelFilter, Targets},
    prelude::*,
};

/// `EX_CONFIG` from `sysexits.h`: the process could not start because its
/// configuration is wrong. A distinct code so a supervisor can tell "this will
/// never start until a human fixes a variable" from "this crashed".
const EX_CONFIG: i32 = 78;

/// `EX_UNAVAILABLE` from `sysexits.h`: a service this process needs could not
/// be reached. The same code `provision-v1` and v1 `serve` use for a database
/// that is down.
const EX_UNAVAILABLE: i32 = 69;

/// What `--help` prints. Kept to what a first run needs; the full variable
/// list is in `config.rs` and `docs/LOCAL-DEV.md`.
const USAGE: &str = "\
cc-node — the Clockchain node server

Usage: cc-node [COMMAND]

Commands:
  serve         Run the HTTP server (the default when no command is given)
  migrate       Apply the schema migrations to DATABASE_URL, then exit
  provision-v1  Provision and bind the v1 store, then exit (needs CC_NODE_LEDGER=v1)

Options:
  -h, --help     Print this help
  -V, --version  Print the binary name and build revision

Environment a first run needs:
  DATABASE_URL     Postgres connection URL. Required by every command.
  CC_NODE_POSTURE  `live` (reads and writes) or `frozen` (reads only).
                   Required by serve; there is no default.
  CC_NODE_API_KEY  The API key. Required by serve; at least 32 characters.
                   Generate one with `openssl rand -hex 32`.

Also read: PORT (listen port, default 8080) and CC_NODE_LEDGER (unset for the
legacy node, `v1` for the v1 store, which also needs the CC_V1_* variables).
For a local database, run `make db-up`.";

#[tokio::main]
async fn main() {
    // Help and version come first: they read no environment, so a missing or
    // wrong variable cannot hide them.
    match std::env::args().nth(1).as_deref() {
        Some("--help" | "-h" | "help") => {
            println!("{USAGE}");
            return;
        }
        Some("--version" | "-V") => {
            println!("cc-node {}", cc_node::protocol::BUILD_REV);
            return;
        }
        _ => {}
    }

    // Preserve fmt::init's RUST_LOG target filtering while keeping stdout
    // available for the provision-v1 JSON report.
    let targets = match std::env::var("RUST_LOG") {
        Ok(value) => value.parse::<Targets>().unwrap_or_else(|error| {
            eprintln!("Ignoring RUST_LOG={value:?}: {error}");
            Targets::default()
        }),
        Err(std::env::VarError::NotPresent) => Targets::new().with_default(LevelFilter::INFO),
        Err(error) => {
            eprintln!("Ignoring RUST_LOG: {error}");
            Targets::new().with_default(LevelFilter::INFO)
        }
    };
    tracing_subscriber::fmt()
        .with_max_level(LevelFilter::TRACE)
        .with_writer(std::io::stderr)
        .finish()
        .with(targets)
        .init();

    let ledger = match Ledger::from_env() {
        Ok(l) => l,
        Err(e) => {
            eprintln!("cc-node: refusing to start — {e}");
            std::process::exit(EX_CONFIG);
        }
    };

    match (std::env::args().nth(1).as_deref(), ledger) {
        (Some("migrate"), Ledger::Legacy) => run_migrate().await,
        (None | Some("serve"), Ledger::Legacy) => run_server().await,
        (Some("migrate"), Ledger::V1) => {
            eprintln!(
                "cc-node: refusing `migrate` with CC_NODE_LEDGER=v1 — the v0 migrations must \
                 never run against the v1 database. Use `cc-node provision-v1`."
            );
            std::process::exit(EX_CONFIG);
        }
        (Some("provision-v1"), Ledger::V1) => run_provision_v1().await,
        (None | Some("serve"), Ledger::V1) => run_server_v1().await,
        (Some("provision-v1"), Ledger::Legacy) => {
            eprintln!("cc-node: `provision-v1` requires CC_NODE_LEDGER=v1");
            std::process::exit(EX_CONFIG);
        }
        (Some(other), _) => {
            eprintln!(
                "cc-node: unknown subcommand {other:?}; expected `serve`, `migrate` or \
                 `provision-v1`. Run `cc-node --help` for usage."
            );
            std::process::exit(EX_CONFIG);
        }
    }
}

/// `cc-node provision-v1`: provision and bind the v1 store, idempotently.
///
/// Prints the identity as JSON and exits 0 only when semantic readiness is
/// `ready`. Needs only `DATABASE_URL` and the `CC_V1_*` variables: it is the
/// release command, and it serves nothing.
async fn run_provision_v1() {
    let v1 = match V1Config::from_env() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("cc-node: refusing to provision — {e}");
            std::process::exit(EX_CONFIG);
        }
    };
    match serve_v1::provision(&v1).await {
        Ok(report) => println!(
            "{}",
            serde_json::to_string(&report).expect("the report is plain JSON")
        ),
        Err(e) => {
            eprintln!("cc-node: provision-v1 refused — {e}");
            std::process::exit(e.exit_code());
        }
    }
}

/// `serve` in v1 mode. Unlike the legacy node this does I/O before binding:
/// the stored identity is verified first, and any mismatch stops the process.
/// It never provisions or binds; `provision-v1` does that.
async fn run_server_v1() {
    let configured = Config::from_env().and_then(|c| {
        let v1 = V1Config::from_env()?;
        let serving = V1Serving::from_env(&v1)?;
        Ok((c, v1, serving))
    });
    let (config, v1, serving) = match configured {
        Ok(c) => c,
        Err(e) => {
            eprintln!("cc-node: refusing to start — {e}");
            std::process::exit(EX_CONFIG);
        }
    };
    let (store, readiness) = match serve_v1::open_store(&v1).await {
        Ok(opened) => opened,
        Err(e) => {
            eprintln!("cc-node: refusing to serve v1 — {e}");
            std::process::exit(e.exit_code());
        }
    };
    let state = serve_v1::V1State::build(store, &readiness, &config, &v1);
    let read_concurrency = serving.read_concurrency;
    let serving = serve_v1::Serving::from_config(serving);

    tracing::info!(
        bind = %config.bind,
        posture = config.posture.as_str(),
        build = cc_node::protocol::BUILD_REV,
        ledger = "v1",
        instance = %hex::encode(v1.instance),
        filter_version = %hex::encode(v1.filter.version()),
        read_concurrency,
        // The public key only, or "off"; the seed is never formatted.
        node_key = %serving.node_key().map_or("off".into(), hex::encode),
        "cc-node starting"
    );

    let listener = match tokio::net::TcpListener::bind(config.bind).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("cc-node: could not bind {}: {e}", config.bind);
            std::process::exit(1);
        }
    };

    axum::serve(listener, serve_v1::router_with(state, serving))
        .await
        .expect("serve");
}

/// `cc-node migrate`: apply migrations to `DATABASE_URL`, then exit.
///
/// Deliberately not posture-gated. A schema migration is an operator action on
/// the projection store, not a ledger write, and a frozen node still needs to be
/// restorable — refusing it here would make a facade unrecoverable rather than
/// read-only.
async fn run_migrate() {
    let url = match std::env::var("DATABASE_URL") {
        Ok(u) => u,
        Err(_) => {
            eprintln!("cc-node: DATABASE_URL must be set for `migrate`");
            std::process::exit(EX_CONFIG);
        }
    };
    let pool = match cc_ledger::connect(&url).await {
        Ok(pool) => pool,
        Err(e) => {
            eprintln!(
                "cc-node: cannot reach the database at DATABASE_URL: {}. Is Postgres running? \
                 Try `make db-up`.",
                without_url(&e.to_string(), &url)
            );
            std::process::exit(EX_UNAVAILABLE);
        }
    };
    if let Err(e) = cc_ledger::run_migrations(&pool).await {
        eprintln!(
            "cc-node: the migrations did not apply: {}. Fix the cause and run \
             `cc-node migrate` again.",
            without_url(&e.to_string(), &url)
        );
        std::process::exit(1);
    }
    println!("migrations applied ok");
}

/// An error message that is safe to print next to `DATABASE_URL`.
///
/// The database driver's errors name the failure, not the connection string,
/// but that is its behavior rather than a guarantee of ours. If the message
/// contains the URL or its password, it is withheld whole.
fn without_url(message: &str, url: &str) -> String {
    const WITHHELD: &str = "(error text withheld because it contained the connection string)";
    if !url.is_empty() && message.contains(url) {
        return WITHHELD.to_string();
    }
    match url_password(url) {
        Some(password) if message.contains(password) => WITHHELD.to_string(),
        _ => message.to_string(),
    }
}

/// The password of a `scheme://user:password@host/...` URL, as written.
fn url_password(url: &str) -> Option<&str> {
    let rest = url.split_once("://")?.1;
    // The last `@` ends the user information, so a password containing `/`,
    // `?` or `@` is still found whole.
    let userinfo = rest.rsplit_once('@')?.0;
    let password = userinfo.split_once(':')?.1;
    (!password.is_empty()).then_some(password)
}

/// Run the axum server. No database access on startup.
async fn run_server() {
    // Fail closed, loudly, before anything is bound. The error messages say what
    // to set and why, because a boot refusal a human cannot act on is just an
    // outage with extra steps.
    let config = match Config::from_env() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("cc-node: refusing to start — {e}");
            std::process::exit(EX_CONFIG);
        }
    };

    let state = match AppState::build(&config) {
        Ok(s) => s,
        Err(e) => {
            eprintln!(
                "cc-node: refusing to start — DATABASE_URL is not a usable Postgres URL: {e}"
            );
            std::process::exit(EX_CONFIG);
        }
    };

    // The one startup line. It names the posture and the rule identity because
    // those are what an operator reading a deploy log needs to confirm; it names
    // no credential, and `Config`'s `Debug` redacts both secrets if anything
    // else ever formats it.
    tracing::info!(
        bind = %config.bind,
        posture = config.posture.as_str(),
        build = cc_node::protocol::BUILD_REV,
        "cc-node starting"
    );

    let listener = match tokio::net::TcpListener::bind(config.bind).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("cc-node: could not bind {}: {e}", config.bind);
            std::process::exit(1);
        }
    };

    axum::serve(listener, router(state)).await.expect("serve");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_error_naming_the_url_or_password_is_withheld() {
        let url = "postgres://user:sekret@127.0.0.1:5432/db";
        assert!(!without_url(&format!("could not open {url}"), url).contains("sekret"));
        assert!(!without_url("password sekret was refused", url).contains("sekret"));
    }

    #[test]
    fn an_ordinary_error_is_printed_as_is() {
        let url = "postgres://user:sekret@127.0.0.1:5432/db";
        let message = "error communicating with database: Connection refused (os error 61)";
        assert_eq!(without_url(message, url), message);
        // No password, nothing to match on.
        assert_eq!(without_url(message, "postgres://127.0.0.1/db"), message);
        assert_eq!(
            without_url(message, "postgres://user@127.0.0.1/db"),
            message
        );
    }

    #[test]
    fn the_password_is_read_from_the_user_information() {
        assert_eq!(url_password("postgres://u:p@h/db"), Some("p"));
        assert_eq!(url_password("postgres://u:p@ss/w@h/db"), Some("p@ss/w"));
        assert_eq!(url_password("postgres://u@h/db"), None);
        assert_eq!(url_password("postgres://h/db"), None);
        assert_eq!(url_password("not a url"), None);
    }
}
