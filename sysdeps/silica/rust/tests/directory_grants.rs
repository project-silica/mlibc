#[path = "../src/dir_grants.rs"]
mod dir_grants;
use dir_grants::directories;
use silica_pkg::app::{SLOT_BUNDLE, SLOT_FIRST_DIR, SLOT_HOME, SLOT_VOLUMES};

#[test]
fn service_endpoints_cannot_substitute_for_an_app_directory() {
    let fixed = [SLOT_HOME, SLOT_VOLUMES, SLOT_BUNDLE];
    let dirs = directories("profile,downloads", |n| {
        fixed.contains(&n) || n == SLOT_FIRST_DIR + 1
    })
    .collect::<Vec<_>>();
    assert_eq!(
        dirs,
        [("downloads", SLOT_FIRST_DIR + 1), ("bundle", SLOT_BUNDLE)]
    );
    let all = directories("profile,downloads", |_| true).collect::<Vec<_>>();
    assert_eq!(
        all,
        [
            ("profile", SLOT_FIRST_DIR),
            ("downloads", SLOT_FIRST_DIR + 1),
            ("bundle", SLOT_BUNDLE)
        ]
    );
}

#[test]
fn explicit_grants_stay_explicit() {
    let dirs = directories("docs:0,bundle:2,invalid:64,profile", |_| true).collect::<Vec<_>>();
    assert_eq!(
        dirs,
        [("docs", 0), ("bundle", 2), ("profile", SLOT_FIRST_DIR)]
    );
}
