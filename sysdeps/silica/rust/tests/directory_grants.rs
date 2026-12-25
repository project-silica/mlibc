extern crate alloc;

#[path = "../src/dir_grants.rs"]
mod dir_grants;
use dir_grants::{directories, names_in, nearest};
use silica_pkg::app::{
    SLOT_BUNDLE, SLOT_CERTS, SLOT_FIRST_DIR, SLOT_FONTS, SLOT_HOME, SLOT_VOLUMES,
};

#[test]
fn service_endpoints_cannot_substitute_for_an_app_directory() {
    let fixed = [SLOT_HOME, SLOT_VOLUMES, SLOT_BUNDLE];
    let dirs = directories("profile,downloads", true, |n| {
        fixed.contains(&n) || n == SLOT_FIRST_DIR + 1
    })
    .collect::<Vec<_>>();
    assert_eq!(
        dirs,
        [("downloads", SLOT_FIRST_DIR + 1), ("bundle", SLOT_BUNDLE)]
    );
    let all = directories("profile,downloads", true, |_| true).collect::<Vec<_>>();
    assert_eq!(
        all,
        [
            ("profile", SLOT_FIRST_DIR),
            ("downloads", SLOT_FIRST_DIR + 1),
            ("bundle", SLOT_BUNDLE),
            ("fonts", SLOT_FONTS),
            ("certs", SLOT_CERTS),
        ]
    );
}

#[test]
fn explicit_grants_stay_explicit() {
    let dirs =
        directories("docs:0,bundle:2,invalid:64,profile", false, |_| true).collect::<Vec<_>>();
    assert_eq!(
        dirs,
        [("docs", 0), ("bundle", 2), ("profile", SLOT_FIRST_DIR)]
    );
}

#[test]
fn non_manifest_parents_never_auto_probe_fixed_slots() {
    let dirs = directories("", false, |_| true).collect::<Vec<_>>();
    assert!(dirs.is_empty());
    let explicit = directories("work:0,ro:1", false, |_| true).collect::<Vec<_>>();
    assert_eq!(explicit, [("work", 0), ("ro", 1)]);
}

#[test]
fn a_path_is_in_the_nearest_root() {
    let roots = ["work", "work/a/target", "bundle", "work/b"];
    let at = |path: &str| {
        let parts: Vec<&str> = path.split('/').collect();
        nearest(&parts, roots.into_iter())
    };
    assert_eq!(at("work"), Some((0, 1)));
    assert_eq!(at("work/a"), Some((0, 1)));
    assert_eq!(at("work/a/target"), Some((1, 3)));
    assert_eq!(at("work/a/target/debug/x"), Some((1, 3)));
    assert_eq!(at("work/a/targets"), Some((0, 1)));
    assert_eq!(at("work/b/c"), Some((3, 2)));
    assert_eq!(at("bundle/work/b"), Some((2, 1)));
    assert_eq!(at("works"), None);
    assert_eq!(at("a/target"), None);
}

#[test]
fn the_way_to_a_root_is_a_directory_of_names() {
    let roots = [
        "home/me/work",
        "home/me/work/target",
        "home/me/cache",
        "tools",
        "home/you",
    ];
    let names = |path: &str| {
        let parts: Vec<&str> = path.split('/').filter(|p| !p.is_empty()).collect();
        names_in(&parts, roots.into_iter())
    };
    assert_eq!(names(""), ["home", "tools"]);
    assert_eq!(names("home"), ["me", "you"]);
    assert_eq!(names("home/me"), ["work", "cache"]);
    assert_eq!(names("tools"), [""; 0]);
    assert_eq!(names("hom"), [""; 0]);
    assert_eq!(names("home/m"), [""; 0]);
    assert_eq!(names("home/them"), [""; 0]);
    assert_eq!(names("me"), [""; 0]);
}
