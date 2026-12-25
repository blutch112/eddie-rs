//! Runtime internationalization.
//!
//! English is the source language: every user-facing literal in the code is
//! written in English and wrapped with [`tr`] / [`trf`]. When the detected
//! language is French, an exact-match catalog returns the French translation;
//! any string missing from the catalog gracefully falls back to English, so
//! future contributions never break the build.
//!
//! Language detection happens once at startup, in order:
//! `EDDIE_RS_LANG`, `LC_ALL`, `LC_MESSAGES`, `LANG`. Values starting with
//! `fr` select French; anything else (including unset) selects English.

use std::borrow::Cow;
use std::fmt::Display;
use std::sync::OnceLock;

mod catalog;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Lang {
    En,
    Fr,
}

static LANG: OnceLock<Lang> = OnceLock::new();

/// Initializes the process language. Called once at startup by each binary.
pub fn init() {
    LANG.get_or_init(detect);
}

fn detect() -> Lang {
    for variable in ["EDDIE_RS_LANG", "LC_ALL", "LC_MESSAGES", "LANG"] {
        let value = std::env::var(variable).ok();
        match detect_value(value.as_deref()) {
            Some(lang) => return lang,
            None => continue,
        }
    }
    Lang::En
}

/// Interprets one environment variable value: `Some(lang)` when the variable
/// decides the language, `None` when it is unset or empty (keep looking).
fn detect_value(value: Option<&str>) -> Option<Lang> {
    let value = value?.trim().to_ascii_lowercase();
    if value.is_empty() {
        return None;
    }
    Some(if value.starts_with("fr") {
        Lang::Fr
    } else {
        Lang::En
    })
}

pub fn lang() -> Lang {
    *LANG.get_or_init(detect)
}

/// Translates an exact source string, falling back to the source (English).
/// Dynamic strings simply do not match the catalog and stay in English.
pub fn tr(source: &str) -> Cow<'_, str> {
    if lang() == Lang::Fr {
        if let Some(translated) = catalog::lookup(source) {
            return Cow::Owned(translated.to_string());
        }
    }
    Cow::Borrowed(source)
}

/// Translates a pattern then replaces `{0}`, `{1}`, … with the arguments.
pub fn trf(pattern: &str, args: &[&dyn Display]) -> String {
    let mut output = tr(pattern).into_owned();
    for (index, argument) in args.iter().enumerate() {
        output = output.replace(&format!("{{{index}}}"), &argument.to_string());
    }
    output
}

/// Translates a static literal at a call site.
#[macro_export]
macro_rules! tr {
    ($msg:expr) => {
        $crate::i18n::tr($msg)
    };
}

/// Translates a pattern with positional `{0}`-style placeholders.
#[macro_export]
macro_rules! trf {
    ($msg:expr $(, $arg:expr)* $(,)?) => {
        $crate::i18n::trf($msg, &[$(&$arg as &dyn std::fmt::Display),*])
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detection_prefers_french_then_falls_back_to_english() {
        assert_eq!(detect_value(Some("fr_FR.UTF-8")), Some(Lang::Fr));
        assert_eq!(detect_value(Some("francais")), Some(Lang::Fr));
        assert_eq!(detect_value(Some("en_US.UTF-8")), Some(Lang::En));
        assert_eq!(detect_value(Some("C")), Some(Lang::En));
        assert_eq!(detect_value(Some("de_DE.UTF-8")), Some(Lang::En));
        assert_eq!(detect_value(Some("")), None);
        assert_eq!(detect_value(None), None);
    }

    #[test]
    fn catalog_lookup_matches_exact_strings_only() {
        assert_eq!(catalog::lookup("Server"), Some("Serveur"));
        assert_eq!(catalog::lookup("server"), None);
        assert_eq!(catalog::lookup("Server "), None);
        assert_eq!(catalog::lookup("a dynamic value 42"), None);
    }

    #[test]
    fn trf_replaces_positional_placeholders() {
        // Language is not initialized in tests: source (English) is used.
        let rendered = trf!("{0} server(s) out of {1}", 3, 10);
        assert_eq!(rendered, "3 server(s) out of 10");
    }
}
