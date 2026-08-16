//! `cpu-miner` command-line entry point.

use clap::Parser;
use cpu_miner::{config::Cli, miner, work};
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt, EnvFilter};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::registry()
        .with(EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")))
        .with(tracing_subscriber::fmt::layer())
        .init();

    let cli = Cli::parse();
    if cli.benchmark {
        let started = std::time::Instant::now();
        tracing::info!("starting one-thread Equihash solver check");
        let result = tokio::task::spawn_blocking(work::benchmark).await??;
        tracing::info!(
            attempts = result.attempts,
            shares = result.shares.len(),
            elapsed = ?started.elapsed(),
            "Equihash solver check completed"
        );
        return Ok(());
    }

    miner::run(cli).await?;
    Ok(())
}
