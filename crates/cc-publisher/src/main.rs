use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use serde_json::{json, Value};
use sqlx::Row;
#[derive(Parser)]
#[command(
    name = "cc-publisher",
    version,
    about = "Stage, approve and publish reviewed candidates to the Clockchain ledger."
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}
#[derive(Subcommand)]
enum Cmd {
    /// Validate a private candidate without database access or publication.
    Validate {
        #[arg(long)]
        path: String,
    },
    /// Store a generation brief (a JSON file) under an id and print its digest.
    BriefStage {
        #[arg(long)]
        id: String,
        #[arg(long)]
        path: String,
    },
    /// Print a stored brief, its digest and whether that digest is approved.
    BriefShow {
        #[arg(long)]
        id: String,
    },
    /// Validate a candidate (a JSON file) and store it under an id, bound to a brief.
    CandidateStage {
        #[arg(long)]
        id: String,
        #[arg(long)]
        brief: String,
        #[arg(long)]
        path: String,
    },
    /// Record a named reviewer's approval of a stored brief at an exact digest.
    ApproveBrief {
        #[arg(long)]
        id: String,
        #[arg(long)]
        digest: String,
        #[arg(long)]
        reviewer: String,
    },
    /// Record a named reviewer's approval of a stored candidate at an exact digest.
    ApproveCandidate {
        #[arg(long)]
        id: String,
        #[arg(long)]
        digest: String,
        #[arg(long)]
        reviewer: String,
    },
    /// Sign and write an approved candidate to the ledger at an exact digest (needs MIGRATOR_SECRET_KEY).
    Publish {
        #[arg(long)]
        id: String,
        #[arg(long)]
        digest: String,
    },
    /// Print the publication receipt recorded for a candidate.
    Receipt {
        #[arg(long)]
        id: String,
    },
    /// Set the publication pause flag, recording a reason.
    Pause {
        #[arg(long)]
        reason: String,
    },
    /// Clear the publication pause flag, recording a reason.
    Resume {
        #[arg(long)]
        reason: String,
    },
    /// Print the publication pause flag and its recorded reason.
    Status,
    /// v1 signing and submission over HTTP; never touches a database.
    #[command(subcommand)]
    V1(cc_publisher::v1::cli::Command),
}
fn file(path: &str) -> Result<Value> {
    Ok(serde_json::from_str(&std::fs::read_to_string(path)?)?)
}
#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let cli = match cli.cmd {
        Cmd::V1(cmd) => {
            // The error chain without a backtrace; exit status 1.
            if let Err(e) = cc_publisher::v1::cli::run(cmd).await {
                eprintln!("cc-publisher v1: {e:#}");
                std::process::exit(1);
            }
            return Ok(());
        }
        cmd => Cli { cmd },
    };
    if let Cmd::Validate { path } = &cli.cmd {
        let candidate = file(path)?;
        cc_publisher::validate_candidate(&candidate)?;
        println!(
            "{}",
            json!({"valid":true,"entries":candidate["entries"].as_array().unwrap().len(),"edges":candidate["edges"].as_array().unwrap().len()})
        );
        return Ok(());
    }
    let pool = cc_ledger::connect(&std::env::var("DATABASE_URL").context("DATABASE_URL required")?)
        .await?;
    let result = match cli.cmd {
        Cmd::Validate { .. } | Cmd::V1(_) => unreachable!("handled before database connection"),
        Cmd::BriefStage { id, path } => {
            cc_publisher::stage_brief(&pool, &id, &file(&path)?).await?
        }
        Cmd::BriefShow { id } => {
            let row = sqlx::query("SELECT digest,payload FROM generation_briefs WHERE id=$1")
                .bind(&id)
                .fetch_one(&pool)
                .await?;
            let digest: Vec<u8> = row.get("digest");
            let brief: Value = serde_json::from_str(&row.get::<String, _>("payload"))?;
            let approved = cc_publisher::approved(&pool, "brief", &id, &digest)
                .await
                .is_ok();
            json!({"id":id,"digest":hex::encode(digest),"approved":approved,"brief":brief})
        }
        Cmd::CandidateStage { id, brief, path } => {
            cc_publisher::stage_candidate(&pool, &id, &brief, &file(&path)?).await?
        }
        Cmd::ApproveBrief {
            id,
            digest,
            reviewer,
        } => cc_publisher::approve(&pool, "brief", &id, &hex::decode(digest)?, &reviewer).await?,
        Cmd::ApproveCandidate {
            id,
            digest,
            reviewer,
        } => {
            cc_publisher::approve(&pool, "candidate", &id, &hex::decode(digest)?, &reviewer).await?
        }
        Cmd::Publish { id, digest } => {
            let raw = hex::decode(
                std::env::var("MIGRATOR_SECRET_KEY")
                    .context("MIGRATOR_SECRET_KEY required only for publication")?
                    .trim(),
            )?;
            let seed: [u8; 32] = match raw.try_into() {
                Ok(s) => s,
                Err(_) => bail!("signing seed must be 32 bytes"),
            };
            cc_publisher::publish(
                &pool,
                &id,
                &hex::decode(digest)?,
                &cc_core::SecretKey::from_seed(seed),
            )
            .await?
        }
        Cmd::Receipt { id } => cc_publisher::receipt(&pool, &id)
            .await?
            .context("receipt not found")?,
        Cmd::Pause { reason } => {
            sqlx::query("UPDATE publication_control SET paused=true,reason=$1,updated_at=now() WHERE singleton").bind(reason).execute(&pool).await?;
            json!({"paused":true})
        }
        Cmd::Resume { reason } => {
            sqlx::query("UPDATE publication_control SET paused=false,reason=$1,updated_at=now() WHERE singleton").bind(reason).execute(&pool).await?;
            json!({"paused":false})
        }
        Cmd::Status => {
            let row = sqlx::query("SELECT paused,reason FROM publication_control WHERE singleton")
                .fetch_one(&pool)
                .await?;
            json!({"paused":row.get::<bool,_>("paused"),"reason":row.get::<String,_>("reason")})
        }
    };
    println!("{}", result);
    Ok(())
}
