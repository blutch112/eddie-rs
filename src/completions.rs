//! Shell completion script generation.
//!
//! The scripts are pre-generated and committed under `examples/completions/`
//! (installed directly by `install.sh`); `tests/completions_fresh.rs` keeps
//! them in sync with the CLI and `tests/completions_bash.rs` verifies the
//! bash script functionally. There is deliberately no `completions` CLI
//! command: installation happens at install time.

use clap::Command;
use clap_complete::Shell;

/// Name of the binary, used for completion generation.
pub const BIN_NAME: &str = "eddie-rs";

/// Committed script file names, relative to `examples/completions/`.
pub const SCRIPT_FILES: [(Shell, &str); 3] = [
    (Shell::Bash, "eddie-rs.bash"),
    (Shell::Zsh, "_eddie-rs"),
    (Shell::Fish, "eddie-rs.fish"),
];

/// Generates a completion script into a buffer (never writes to stdout
/// directly, which would panic on a closed pipe).
///
/// Workaround (bash only): the clap_complete 4.6 bash generator emits
/// command-path identifiers in two inconsistent forms for a hyphenated bin
/// name: the dispatch loop (patterns and `cmd=` values) uses the root with
/// '-' replaced by "__", while the completion case labels use the root with
/// '-' replaced by the subcommand separator. The two forms never match, so
/// only the top level ever completes. Rewrite every occurrence of the
/// dispatch form to the label form; the top-level identifier (no subcommand
/// separator) is deliberately left untouched. `tests/completions_bash.rs`
/// simulates bash readline completion and protects this workaround against
/// upstream changes.
pub fn generate_script(shell: Shell, command: &mut Command) -> Vec<u8> {
    let mut buffer = Vec::new();
    clap_complete::generate(shell, command, BIN_NAME, &mut buffer);
    if shell == Shell::Bash {
        let dispatch_root = BIN_NAME.replace('-', "__");
        let label_root = BIN_NAME.replace('-', "__subcmd__");
        let from = format!("{dispatch_root}__subcmd__");
        let to = format!("{label_root}__subcmd__");
        if from != to {
            let script = String::from_utf8_lossy(&buffer);
            buffer = script.replace(&from, &to).into_bytes();
        }
    }
    buffer
}
