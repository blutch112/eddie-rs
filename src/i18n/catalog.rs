//! French catalog, split by area so that contributions stay independent.
//! Each entry maps an exact English source string to its French translation.

mod fr_airvpn;
mod fr_helper;
mod fr_main;

pub fn lookup(source: &str) -> Option<&'static str> {
    fr_main::CATALOG
        .iter()
        .chain(fr_airvpn::CATALOG.iter())
        .chain(fr_helper::CATALOG.iter())
        .find(|(english, _)| *english == source)
        .map(|(_, french)| *french)
}
