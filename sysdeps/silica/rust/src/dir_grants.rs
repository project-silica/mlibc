//! Resolve directory grant offsets without guessing from endpoint type.
//! The parent either names a slot explicitly or supplies the ordered
//! private-directory list from an AppManifest.
use alloc::vec::Vec;
use silica_pkg::app::{SLOT_BUNDLE, SLOT_CERTS, SLOT_FIRST_DIR, SLOT_FONTS};

/// Which of `roots` a normalized path is in, and how many of its components
/// name that root. A root inside another one is nearer to what is in it.
pub fn nearest<'a>(parts: &[impl AsRef<str>], roots: impl Iterator<Item = &'a str>) -> Option<(usize, usize)> {
    roots
        .enumerate()
        .filter_map(|(i, root)| {
            let mut depth = 0;
            for name in root.split('/') {
                if parts.get(depth)?.as_ref() != name {
                    return None;
                }
                depth += 1;
            }
            Some((i, depth))
        })
        .max_by_key(|&(_, depth)| depth)
}

/// What `parts` lists when it is in none of `roots` but on the way to some:
/// the next component of each of those, once, in their order. Nothing for a
/// path that leads to none.
pub fn names_in<'a>(parts: &[impl AsRef<str>], roots: impl Iterator<Item = &'a str>) -> Vec<&'a str> {
    let mut names = Vec::new();
    for root in roots {
        let mut rest = root.split('/');
        if parts.iter().all(|part| rest.next() == Some(part.as_ref()))
            && let Some(name) = rest.next()
            && !names.contains(&name)
        {
            names.push(name);
        }
    }
    names
}

pub fn directories(
    list: &str,
    app_manifest: bool,
    mut endpoint: impl FnMut(u64) -> bool,
) -> impl Iterator<Item = (&str, u64)> {
    let mut next = SLOT_FIRST_DIR;
    let mut has_bundle = false;
    let mut has_fonts = false;
    let mut has_certs = false;
    let auto = if app_manifest {
        [
            Some("__auto_bundle__"),
            Some("__auto_fonts__"),
            Some("__auto_certs__"),
        ]
    } else {
        [None, None, None]
    };
    list.split(',')
        .map(Some)
        .chain(auto)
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
