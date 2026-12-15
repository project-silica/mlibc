//! Resolve directory grant offsets without guessing from endpoint type.
//! The parent either names a slot explicitly or supplies the ordered
//! private-directory list from an AppManifest.
use silica_pkg::app::{SLOT_BUNDLE, SLOT_FIRST_DIR};

pub fn directories(
    list: &str,
    mut endpoint: impl FnMut(u64) -> bool,
) -> impl Iterator<Item = (&str, u64)> {
    let mut next = SLOT_FIRST_DIR;
    let mut has_bundle = false;
    list.split(',')
        .map(Some)
        .chain(core::iter::once(None))
        .filter_map(move |item| {
            let Some(item) = item else {
                return (!has_bundle && endpoint(SLOT_BUNDLE)).then_some(("bundle", SLOT_BUNDLE));
            };
            let (name, slot) = if let Some((name, n)) = item.split_once(':') {
                let n = n.parse::<u64>().ok()?;
                if n >= 64 {
                    return None;
                }
                (name, n)
            } else {
                if item.is_empty() || next >= SLOT_FIRST_DIR + 64 {
                    return None;
                }
                // A missing grant must not shift the names of subsequent grants.
                let slot = next;
                next += 1;
                if !endpoint(slot) {
                    return None;
                }
                (item, slot)
            };
            if name.is_empty() || name.contains('/') {
                return None;
            }
            has_bundle |= name == "bundle";
            Some((name, slot))
        })
}
