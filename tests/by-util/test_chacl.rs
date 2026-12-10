// This file is part of the uutils acl package.
//
// For the full copyright and license information, please view the LICENSE
// file that was distributed with this source code.

use uutests::new_ucmd;

#[test]
fn test_invalid_arg() {
    new_ucmd!().arg("--definitely-invalid").fails().code_is(1);
}

#[cfg(target_os = "linux")]
mod linux {
    use uutests::{at_and_ucmd, new_ucmd};

    #[test]
    fn test_no_args_prints_usage() {
        new_ucmd!().fails().code_is(1).stderr_contains("Usage:");
    }

    #[test]
    fn test_set_and_list() {
        let (at, mut ucmd) = at_and_ucmd!();
        at.touch("f");
        ucmd.args(&["u::rw-,g::r--,o::r--", "f"]).succeeds();
        let (at, mut ucmd) = at_and_ucmd!();
        at.touch("f");
        ucmd.args(&["-l", "f"])
            .succeeds()
            .stdout_contains("f [")
            .stdout_contains("::");
    }

    #[test]
    fn test_invalid_text() {
        let (at, mut ucmd) = at_and_ucmd!();
        at.touch("f");
        ucmd.args(&["u::rw-,g::r--,o::rwxx", "f"])
            .fails()
            .code_is(1)
            .stderr_contains("- Invalid argument");
    }

    #[test]
    fn test_octal_permissions_rejected() {
        let (at, mut ucmd) = at_and_ucmd!();
        at.touch("f");
        ucmd.args(&["u::rw-,g::r--,o::6", "f"]).fails().code_is(1);
    }

    #[test]
    fn test_duplicate_entry() {
        let (at, mut ucmd) = at_and_ucmd!();
        at.touch("f");
        ucmd.args(&["u::rw-,g::r--,o::r--,g::r--", "f"])
            .fails()
            .code_is(1)
            .stderr_contains("Multiple entries of same type at entry 2");
    }

    #[test]
    fn test_missing_entry() {
        let (at, mut ucmd) = at_and_ucmd!();
        at.touch("f");
        ucmd.args(&["u::rw-", "f"])
            .fails()
            .code_is(1)
            .stderr_contains("Missing or wrong entry at entry 1");
    }

    #[test]
    fn test_missing_file() {
        new_ucmd!()
            .args(&["u::rw-,g::r--,o::r--", "nosuch"])
            .fails()
            .code_is(1)
            .stderr_contains("cannot set access acl on \"nosuch\"");
    }

    #[test]
    fn test_remove_access_acl() {
        let (at, mut ucmd) = at_and_ucmd!();
        at.touch("f");
        ucmd.args(&["-B", "f"]).succeeds();
    }
}

#[cfg(target_os = "linux")]
mod errors {
    use uutests::new_ucmd;

    #[test]
    fn test_exit_code_counts_errors() {
        new_ucmd!()
            .args(&["-l", "n1", "n2", "n3"])
            .fails()
            .code_is(3);
    }

    #[test]
    fn test_remove_all_tries_both() {
        new_ucmd!().args(&["-B", "nosuch"]).fails().code_is(2);
    }

    #[test]
    fn test_remove_default_message() {
        new_ucmd!()
            .args(&["-D", "nosuch"])
            .fails()
            .stderr_contains("error removing default acl on \"nosuch\"");
    }
}
