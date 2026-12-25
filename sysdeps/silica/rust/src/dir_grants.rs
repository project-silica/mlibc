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

/// What the session gives an application at a slot of its own, by the name it
/// has here: `list` does not name these, and may use the name for another.
const FIXED: [(&str, u64); 3] = [("bundle", SLOT_BUNDLE), ("fonts", SLOT_FONTS), ("certs", SLOT_CERTS)];

pub fn directories(
    list: &str,
    app_manifest: bool,
    mut endpoint: impl FnMut(u64) -> bool,
) -> impl Iterator<Item = (&str, u64)> {
    let mut next = SLOT_FIRST_DIR;
    let mut dirs: Vec<(&str, u64)> = Vec::new();
    for item in list.split(',') {
        let (name, slot) = match item.split_once(':') {
            Some((name, n)) => match n.parse() {
                Ok(n @ 0..64) => (name, n),
                _ => continue,
            },
            None if item.is_empty() || next >= SLOT_FIRST_DIR + 64 => continue,
            None => {
                // A missing grant must not shift the names of subsequent grants.
                let slot = next;
                next += 1;
                if !endpoint(slot) {
                    continue;
                }
                (item, slot)
            }
        };
        if !name.is_empty() && !name.contains('/') {
            dirs.push((name, slot));
        }
    }
    if app_manifest {
        for (name, slot) in FIXED {
            if dirs.iter().all(|(n, _)| *n != name) && endpoint(slot) {
                dirs.push((name, slot));
            }
        }
    }
    dirs.into_iter()
}
