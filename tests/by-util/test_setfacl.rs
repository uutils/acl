// This file is part of the uutils acl package.
//
// For the full copyright and license information, please view the LICENSE
// file that was distributed with this source code.

use std::os::unix::fs::PermissionsExt;
use uutests::util::TestScenario;
use uutests::{new_ucmd, util_name};

const ACCESS: &str = "system.posix_acl_access";
const DEFAULT: &str = "system.posix_acl_default";

#[test]
fn test_invalid_arg() {
    new_ucmd!().arg("--definitely-invalid").fails().code_is(2);
}

#[test]
fn test_without_action_or_file_prints_the_usage() {
    new_ucmd!()
        .fails()
        .code_is(2)
        .stderr_contains("Try `setfacl --help' for more information.");
    new_ucmd!()
        .args(&["-m", "u:nobody:r"])
        .fails()
        .code_is(2)
        .stderr_contains("Usage: setfacl");
}

/// The (tag, permissions, id) triples of an ACL attribute, if there is one
fn entries(path: &std::path::Path, name: &str) -> Option<Vec<(u16, u16, u32)>> {
    let value = xattr::get(path, name).ok().flatten()?;
    Some(
        value[4..]
            .as_chunks::<8>()
            .0
            .iter()
            .map(|e| {
                (
                    u16::from_le_bytes([e[0], e[1]]),
                    u16::from_le_bytes([e[2], e[3]]),
                    u32::from_le_bytes([e[4], e[5], e[6], e[7]]),
                )
            })
            .collect(),
    )
}

const NO_ID: u32 = u32::MAX;

#[test]
#[cfg(target_os = "linux")]
fn test_modify_adds_entries_and_the_mask() {
    let scene = TestScenario::new(util_name!());
    let at = &scene.fixtures;
    at.touch("f");
    // 0o640: user rw-, group r--, other ---
    std::fs::set_permissions(
        at.plus("f"),
        std::os::unix::fs::PermissionsExt::from_mode(0o640),
    )
    .unwrap();

    // The file system may have no POSIX ACL support
    let result = scene.ucmd().args(&["-m", "u:0:rw,g:0:x", "f"]).run();
    if xattr::get(at.plus("f"), ACCESS).is_err() || !result.succeeded() {
        return;
    }
    assert_eq!(
        entries(&at.plus("f"), ACCESS).unwrap(),
        vec![
            (0x01, 6, NO_ID),
            (0x02, 6, 0),
            (0x04, 4, NO_ID),
            (0x08, 1, 0),
            (0x10, 7, NO_ID),
            (0x20, 0, NO_ID),
        ]
    );

    // An explicit mask is kept, -x removes the named entries again
    scene.ucmd().args(&["-m", "m::r", "f"]).succeeds();
    assert_eq!(entries(&at.plus("f"), ACCESS).unwrap()[4], (0x10, 4, NO_ID));
    scene.ucmd().args(&["-x", "u:0,g:0", "f"]).succeeds();
    scene.ucmd().args(&["-b", "f"]).succeeds();
    assert!(entries(&at.plus("f"), ACCESS).is_none());
    // the permission bits follow the ACL
    assert_eq!(
        std::fs::metadata(at.plus("f"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o640
    );
}

#[test]
#[cfg(target_os = "linux")]
fn test_no_mask_option() {
    let scene = TestScenario::new(util_name!());
    let at = &scene.fixtures;
    at.touch("f");
    std::fs::set_permissions(
        at.plus("f"),
        std::os::unix::fs::PermissionsExt::from_mode(0o640),
    )
    .unwrap();
    let result = scene.ucmd().args(&["-n", "-m", "u:0:rwx", "f"]).run();
    if xattr::get(at.plus("f"), ACCESS).is_err() || !result.succeeded() {
        return;
    }
    // a mask that is not recalculated starts from the permissions of the group
    assert_eq!(entries(&at.plus("f"), ACCESS).unwrap()[3], (0x10, 4, NO_ID));
}

#[test]
#[cfg(target_os = "linux")]
fn test_default_acl_and_removing_it() {
    let scene = TestScenario::new(util_name!());
    let at = &scene.fixtures;
    at.mkdir("d");
    let result = scene.ucmd().args(&["-m", "d:u:0:rx", "d"]).run();
    if xattr::get(at.plus("d"), DEFAULT).is_err() || !result.succeeded() {
        return;
    }
    let default = entries(&at.plus("d"), DEFAULT).unwrap();
    assert!(default.contains(&(0x02, 5, 0)));
    // the base entries and the mask are added
    assert!(default.iter().any(|e| e.0 == 0x01));
    assert!(default.iter().any(|e| e.0 == 0x10));
    assert!(default.iter().any(|e| e.0 == 0x20));

    scene.ucmd().args(&["-k", "d"]).succeeds();
    assert!(entries(&at.plus("d"), DEFAULT).is_none());

    // a default ACL only makes sense on a directory
    at.touch("f");
    scene
        .ucmd()
        .args(&["-d", "-m", "u:0:r", "f"])
        .fails()
        .code_is(1)
        .stderr_contains("Only directories can have default ACLs");
}

#[test]
fn test_invalid_specs() {
    let scene = TestScenario::new(util_name!());
    scene.fixtures.touch("f");
    for (spec, message) in [
        ("x:a:r", "Option -m: Invalid argument near character 1"),
        (
            "u:nobody:z",
            "Option -m: Invalid argument near character 10",
        ),
        (
            "u:no-such-user-here:r",
            "Option -m: Invalid argument near character 3",
        ),
        ("u:nobody", "Option -m incomplete"),
    ] {
        scene
            .ucmd()
            .args(&["-m", spec, "f"])
            .fails()
            .code_is(2)
            .stderr_contains(message);
    }
}

#[test]
fn test_missing_file_is_reported_and_the_others_are_changed() {
    let scene = TestScenario::new(util_name!());
    let at = &scene.fixtures;
    at.touch("f");
    scene
        .ucmd()
        .args(&["-m", "o::rwx", "nosuch", "f"])
        .fails()
        .code_is(1)
        .stderr_contains("nosuch: No such file or directory");
    assert_eq!(
        std::fs::metadata(at.plus("f"))
            .unwrap()
            .permissions()
            .mode()
            & 0o007,
        0o7
    );
}

#[test]
#[cfg(target_os = "linux")]
fn test_recursive_skips_symlinks_unless_logical() {
    let scene = TestScenario::new(util_name!());
    let at = &scene.fixtures;
    at.mkdir("d");
    at.touch("d/x");
    at.touch("outside");
    at.symlink_file(at.plus_as_string("outside"), "d/link");
    scene.ucmd().args(&["-R", "-m", "o::rwx", "d"]).succeeds();
    let mode = |p: &str| std::fs::metadata(at.plus(p)).unwrap().permissions().mode() & 0o7;
    assert_eq!(mode("d/x"), 7);
    assert_eq!(mode("outside"), 4);
    scene
        .ucmd()
        .args(&["-R", "-L", "-m", "o::rwx", "d"])
        .succeeds();
    assert_eq!(mode("outside"), 7);
}

#[test]
#[cfg(target_os = "linux")]
fn test_unchanged_acls_and_masks_are_left_alone() {
    let scene = TestScenario::new(util_name!());
    let at = &scene.fixtures;
    at.touch("f");
    at.mkdir("d");
    if !scene
        .ucmd()
        .args(&["-m", "u:0:rwx,m::r", "f"])
        .run()
        .succeeded()
        || xattr::get(at.plus("f"), ACCESS).is_err()
    {
        return;
    }
    // -k does not touch the access ACL, the restrictive mask stays
    let before = entries(&at.plus("f"), ACCESS).unwrap();
    scene.ucmd().args(&["-k", "f"]).succeeds();
    assert_eq!(entries(&at.plus("f"), ACCESS).unwrap(), before);

    // removing the last named entry keeps the mask
    scene.ucmd().args(&["-x", "u:0", "f"]).succeeds();
    assert!(
        entries(&at.plus("f"), ACCESS)
            .unwrap()
            .iter()
            .any(|e| e.0 == 0x10)
    );

    // an explicit default mask survives a change of the access ACL
    scene
        .ucmd()
        .args(&["-m", "d:u:0:rx,d:m::rwx", "d"])
        .succeeds();
    scene.ucmd().args(&["-m", "u:0:r", "d"]).succeeds();
    assert!(
        entries(&at.plus("d"), DEFAULT)
            .unwrap()
            .contains(&(0x10, 7, NO_ID))
    );

    // a default ACL with only the base entries is still a default ACL
    scene.ucmd().args(&["-k", "d"]).succeeds();
    scene.ucmd().args(&["-m", "d:u::rx", "d"]).succeeds();
    assert_eq!(entries(&at.plus("d"), DEFAULT).unwrap().len(), 3);
}

#[test]
#[cfg(target_os = "linux")]
fn test_remove_all_keeps_the_group_entry() {
    let scene = TestScenario::new(util_name!());
    let at = &scene.fixtures;
    at.touch("f");
    std::fs::set_permissions(at.plus("f"), std::fs::Permissions::from_mode(0o640)).unwrap();
    if !scene
        .ucmd()
        .args(&["-m", "u:0:rw,g::r,m::rw", "f"])
        .run()
        .succeeded()
        || xattr::get(at.plus("f"), ACCESS).is_err()
    {
        return;
    }
    scene.ucmd().args(&["-b", "f"]).succeeds();
    // the group keeps r--, not the permissions of the mask
    assert_eq!(
        std::fs::metadata(at.plus("f"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o640
    );
}

#[test]
#[cfg(target_os = "linux")]
fn test_recursive_default_operations_skip_files() {
    let scene = TestScenario::new(util_name!());
    let at = &scene.fixtures;
    at.mkdir("d");
    at.touch("d/x");
    let result = scene
        .ucmd()
        .args(&["-R", "-m", "u:0:r,d:u:0:rx", "d"])
        .run();
    if !result.succeeded() {
        // no POSIX ACL support here
        result.stderr_does_not_contain("Only directories");
        return;
    }
    assert!(entries(&at.plus("d/x"), ACCESS).is_some());
    assert!(entries(&at.plus("d/x"), DEFAULT).is_none());
    assert!(entries(&at.plus("d"), DEFAULT).is_some());
}

#[test]
#[cfg(target_os = "linux")]
fn test_options_apply_in_the_order_given() {
    let scene = TestScenario::new(util_name!());
    let at = &scene.fixtures;
    at.touch("f");
    at.mkdir("d");
    if !scene.ucmd().args(&["-m", "u:0:r", "f"]).run().succeeded()
        || xattr::get(at.plus("f"), ACCESS).is_err()
    {
        return;
    }
    // -b only removes what came before it
    scene.ucmd().args(&["-b", "-m", "u:0:r", "f"]).succeeds();
    assert!(entries(&at.plus("f"), ACCESS).is_some());
    scene.ucmd().args(&["-m", "u:0:r", "-b", "f"]).succeeds();
    assert!(entries(&at.plus("f"), ACCESS).is_none());

    // -d only changes the specifications after it
    scene.ucmd().args(&["-m", "u:0:r", "-d", "d"]).succeeds();
    assert!(entries(&at.plus("d"), ACCESS).is_some());
    assert!(entries(&at.plus("d"), DEFAULT).is_none());
    scene.ucmd().args(&["-d", "-m", "u:0:r", "d"]).succeeds();
    assert!(entries(&at.plus("d"), DEFAULT).is_some());
    scene
        .ucmd()
        .args(&["-d", "-m", "d:u:0:r", "d"])
        .fails()
        .code_is(2);
}

#[test]
#[cfg(target_os = "linux")]
fn test_mask_is_recalculated_without_named_entries() {
    let scene = TestScenario::new(util_name!());
    let at = &scene.fixtures;
    at.touch("f");
    std::fs::set_permissions(at.plus("f"), std::fs::Permissions::from_mode(0o640)).unwrap();
    if !scene
        .ucmd()
        .args(&["-m", "u:0:rwx,g::r,m::rwx", "f"])
        .run()
        .succeeded()
        || xattr::get(at.plus("f"), ACCESS).is_err()
    {
        return;
    }
    scene.ucmd().args(&["-x", "u:0", "f"]).succeeds();
    // the mask follows the group entry
    assert_eq!(
        std::fs::metadata(at.plus("f"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o640
    );
}
