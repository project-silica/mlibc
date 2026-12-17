//! Resolve directory grant offsets without guessing from endpoint type.
//! The parent either names a slot explicitly or supplies the ordered
//! private-directory list from an AppManifest.
use silica_pkg::app::{SLOT_BUNDLE, SLOT_CERTS, SLOT_FIRST_DIR, SLOT_FONTS};

pub fn directories(
    list: &str,
    mut endpoint: impl FnMut(u64) -> bool,
) -> impl Iterator<Item = (&str, u64)> {
    let mut next = SLOT_FIRST_DIR;
    let mut has_bundle = false;
    let mut has_fonts = false;
    let mut has_certs = false;
    list.split(',')
        .map(Some)
        .chain(
            [
                ("__auto_bundle__", SLOT_BUNDLE),
                ("__auto_fonts__", SLOT_FONTS),
                ("__auto_certs__", SLOT_CERTS),
            ]
            .into_iter()
            .map(|(tag, _)| Some(tag)),
        )
        .filter_map(move |item| {
            let item = item?;
            match item {
                "__auto_bundle__" => {
                    return (!has_bundle && endpoint(SLOT_BUNDLE)).then_some(("bundle", SLOT_BUNDLE));
                }
                "__auto_fonts__" => {
                    return (!has_fonts && endpoint(SLOT_FONTS)).then_some(("fonts", SLOT_FONTS));
                }
                "__auto_certs__" => {
                    return (!has_certs && endpoint(SLOT_CERTS)).then_some(("certs", SLOT_CERTS));
                }
                _ => {}
            }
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
            has_fonts |= name == "fonts";
            has_certs |= name == "certs";
            Some((name, slot))
        })
}
