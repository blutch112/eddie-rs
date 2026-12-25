//! Functional test of the generated bash completion.
//!
//! The clap_complete 4.6 bash generator produces inconsistent command-path
//! identifiers for hyphenated bin names, which silently breaks every
//! subcommand level (only the top level completes). This test sources the
//! generated script in a real bash and simulates readline completion, so the
//! workaround in `completions::generate_script` is verified end to end.

use std::io::Write as _;
use std::process::Command as ProcessCommand;

fn bash_available() -> bool {
    ProcessCommand::new("bash")
        .arg("--version")
        .output()
        .is_ok()
}

fn generated_script() -> String {
    let mut command = eddie_rs::cli::build_cli();
    let buffer = eddie_rs::completions::generate_script(clap_complete::Shell::Bash, &mut command);
    String::from_utf8(buffer).expect("utf-8 script")
}

/// Simulates completing `words[cword]` after typing `words[..cword]`.
fn complete(script: &str, words: &[&str], cword: usize) -> Vec<String> {
    let mut file = tempfile::NamedTempFile::new().expect("tempfile");
    file.write_all(script.as_bytes()).expect("write script");
    file.flush().expect("flush");
    let function = format!("_{}", eddie_rs::completions::BIN_NAME.replace('-', "__"));
    let words_literal = words
        .iter()
        .map(|word| format!("\"{word}\""))
        .collect::<Vec<_>>()
        .join(" ");
    let cur = words[cword];
    let prev = if cword > 0 { words[cword - 1] } else { "" };
    let program = format!(
        "source \"{}\"\nCOMP_WORDS=({})\nCOMP_CWORD={}\n\"{}\" \"{}\" \"{}\" \"{}\"\nprintf '%s\\n' \"${{COMPREPLY[@]}}\"",
        file.path().display(),
        words_literal,
        cword,
        function,
        eddie_rs::completions::BIN_NAME,
        cur,
        prev
    );
    let output = ProcessCommand::new("bash")
        .arg("-c")
        .arg(&program)
        .output()
        .expect("run bash");
    assert!(
        output.status.success(),
        "bash failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .map(str::to_string)
        .collect()
}

#[test]
fn top_level_lists_subcommands() {
    if !bash_available() {
        return;
    }
    let script = generated_script();
    let reply = complete(&script, &["eddie-rs", ""], 1);
    for expected in ["connect", "profiles", "account", "servers", "status"] {
        assert!(
            reply.iter().any(|item| item == expected),
            "missing {expected}: {reply:?}"
        );
    }
}

#[test]
fn connect_level_lists_options() {
    if !bash_available() {
        return;
    }
    let script = generated_script();
    let reply = complete(&script, &["eddie-rs", "connect", "--"], 2);
    for expected in [
        "--keep-lan",
        "--kill-switch",
        "--key",
        "--port",
        "--profile",
    ] {
        assert!(
            reply.iter().any(|item| item == expected),
            "missing {expected}: {reply:?}"
        );
    }
}

#[test]
fn connect_level_completes_on_empty_current_word() {
    if !bash_available() {
        return;
    }
    let script = generated_script();
    let reply = complete(&script, &["eddie-rs", "connect", ""], 2);
    assert!(
        reply.iter().any(|item| item == "--keep-lan"),
        "options not proposed: {reply:?}"
    );
}

#[test]
fn nested_subcommand_level_lists_options() {
    if !bash_available() {
        return;
    }
    let script = generated_script();
    let reply = complete(&script, &["eddie-rs", "profiles", "default", "--"], 3);
    assert!(
        reply.iter().any(|item| item == "--clear"),
        "missing --clear: {reply:?}"
    );
}

#[test]
fn option_prefix_filters_candidates() {
    if !bash_available() {
        return;
    }
    let script = generated_script();
    let reply = complete(&script, &["eddie-rs", "connect", "--keep"], 2);
    assert_eq!(reply, vec!["--keep-lan".to_string()]);
}
