//! Logging initialization.
//!
//! Two independent sinks:
//! - stderr, controlled by `-v`/`-vv`/`-vvv` (default: warnings only);
//! - an optional `--log-file` (default level: debug), created in append mode
//!   with permissions 0600.
//!
//! `RUST_LOG` overrides both directives when set.
//!
//! Logging must never include credentials, private keys, XML bodies or IPC
//! payloads: only hosts, timings, counts and selection decisions.

use std::fs::OpenOptions;
use std::io;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::sync::{Arc, Mutex};

use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::{EnvFilter, Layer};

use crate::error::Result;

#[derive(Clone)]
struct SharedFile(Arc<Mutex<std::fs::File>>);

impl io::Write for SharedFile {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.0.lock().expect("log file lock").write(buffer)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.lock().expect("log file lock").flush()
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for SharedFile {
    type Writer = SharedFile;

    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

fn directive(verbose: u8, default: &str) -> EnvFilter {
    EnvFilter::try_from_default_env().unwrap_or_else(|_| {
        EnvFilter::new(match verbose {
            0 => default,
            1 => "info",
            2 => "debug",
            _ => "trace",
        })
    })
}

/// Initializes logging. Called once at startup; safe to call again in tests.
pub fn init(verbose: u8, log_file: Option<&Path>) -> Result<()> {
    let stderr_layer = tracing_subscriber::fmt::layer()
        .with_writer(std::io::stderr)
        .with_filter(directive(verbose, "warn"));

    let file_layer = match log_file {
        Some(path) => {
            let file = OpenOptions::new()
                .create(true)
                .append(true)
                .mode(0o600)
                .open(path)?;
            // Enforce 0600 even when the file already existed.
            file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
            Some(
                tracing_subscriber::fmt::layer()
                    .with_ansi(false)
                    .with_writer(SharedFile(Arc::new(Mutex::new(file))))
                    .with_filter(directive(verbose, "debug")),
            )
        }
        None => None,
    };

    tracing_subscriber::registry()
        .with(stderr_layer)
        .with(file_layer)
        .try_init()
        .ok();
    Ok(())
}
