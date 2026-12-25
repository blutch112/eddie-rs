//! The committed completion scripts must match the current CLI definition.
//!
//! After changing the CLI, regenerate the scripts with:
//!
//! ```bash
//! EDDIE_RS_LANG=en EDDIE_RS_REGENERATE_COMPLETIONS=1 cargo test --test completions_fresh
//! ```
//!
//! (scripts embed help texts, so generation must run in the English locale).

use std::path::PathBuf;

use eddie_rs::completions::{generate_script, SCRIPT_FILES};

fn scripts_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("examples/completions")
}

#[test]
fn committed_completion_scripts_are_up_to_date() {
    let regenerate = std::env::var_os("EDDIE_RS_REGENERATE_COMPLETIONS").is_some();
    // Scripts embed help texts: only compare in the English source locale.
    if !regenerate && eddie_rs::i18n::lang() != eddie_rs::i18n::Lang::En {
        eprintln!("skipping freshness check outside the English locale");
        return;
    }
    for (shell, file_name) in SCRIPT_FILES {
        let mut command = eddie_rs::cli::build_cli();
        let generated = generate_script(shell, &mut command);
        let path = scripts_dir().join(file_name);
        if regenerate {
            std::fs::create_dir_all(path.parent().expect("parent")).expect("create dir");
            std::fs::write(&path, &generated).expect("write script");
            continue;
        }
        let committed = std::fs::read(&path).unwrap_or_else(|error| {
            panic!(
                "{file_name} missing ({error}); regenerate with EDDIE_RS_REGENERATE_COMPLETIONS=1"
            )
        });
        assert!(
            committed == generated,
            "{file_name} is stale; regenerate with: EDDIE_RS_LANG=en EDDIE_RS_REGENERATE_COMPLETIONS=1 cargo test --test completions_fresh"
        );
    }
}

#[test]
fn generation_works_for_each_shell() {
    for (shell, _) in SCRIPT_FILES {
        let mut command = eddie_rs::cli::build_cli();
        let script = generate_script(shell, &mut command);
        let text = String::from_utf8(script).expect("utf-8");
        assert!(
            text.contains("eddie-rs"),
            "{shell:?} script mentions the binary"
        );
        assert!(
            text.contains("connect"),
            "{shell:?} script mentions subcommands"
        );
        assert!(
            text.contains("keep-lan"),
            "{shell:?} script contains subcommand options"
        );
    }
}
