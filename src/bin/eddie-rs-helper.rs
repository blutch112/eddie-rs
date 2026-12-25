use std::path::PathBuf;
use std::process::ExitCode;

use clap::Parser;
use tracing_subscriber::EnvFilter;

use eddie_rs::error::Result;
use eddie_rs::helper::{config::HelperConfig, server};
use eddie_rs::{tr, trf};

#[derive(Debug, Parser)]
#[command(
    name = "eddie-rs-helper",
    version,
    about = tr!("Minimal root helper for eddie-rs").into_owned()
)]
struct Cli {
    #[arg(short, long, default_value = "/etc/eddie-rs/helper.toml")]
    config: PathBuf,
}

fn main() -> ExitCode {
    eddie_rs::i18n::init();
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .with_writer(std::io::stderr)
        .init();
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{}", trf!("Helper error: {0}", error));
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<()> {
    let cli = Cli::parse();
    let config = HelperConfig::load(&cli.config)?;
    server::run(config)
}
