// This file is part of the uutils acl package.
//
// For the full copyright and license information, please view the LICENSE
// file that was distributed with this source code.

use clap::{Arg, ArgAction, Command, crate_version};
use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use uucore::error::{ExitCode, UResult};
use uzers::{get_group_by_gid, get_group_by_name, get_user_by_name, get_user_by_uid};

const ACL_ACCESS_XATTR: &str = "system.posix_acl_access";
const ACL_DEFAULT_XATTR: &str = "system.posix_acl_default";
const ACL_XATTR_VERSION: u32 = 2;

const ACL_USER_OBJ: u16 = 0x01;
const ACL_USER: u16 = 0x02;
const ACL_GROUP_OBJ: u16 = 0x04;
const ACL_GROUP: u16 = 0x08;
const ACL_MASK: u16 = 0x10;
const ACL_OTHER: u16 = 0x20;
const NO_ID: u32 = u32::MAX;

#[cfg(target_os = "linux")]
const ENODATA: i32 = 61;
#[cfg(target_os = "macos")]
const ENODATA: i32 = 93;
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
const ENODATA: i32 = 87;

const USAGE: &str = "Usage:
\tchacl acl pathname...
\tchacl -b acl dacl pathname...
\tchacl -d dacl pathname...
\tchacl -R pathname...
\tchacl -D pathname...
\tchacl -B pathname...
\tchacl -l pathname...\t[not IRIX compatible]
\tchacl -r pathname...\t[not IRIX compatible]";

/// One entry of a POSIX ACL
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Entry {
    tag: u16,
    perm: u16,
    id: u32,
}

fn parse_xattr(value: &[u8]) -> Option<Vec<Entry>> {
    let (header, entries) = value.split_at_checked(4)?;
    if u32::from_le_bytes(header.try_into().ok()?) != ACL_XATTR_VERSION || entries.len() % 8 != 0 {
        return None;
    }
    Some(
        entries
            .as_chunks::<8>()
            .0
            .iter()
            .map(|e| Entry {
                tag: u16::from_le_bytes([e[0], e[1]]),
                perm: u16::from_le_bytes([e[2], e[3]]),
                id: u32::from_le_bytes([e[4], e[5], e[6], e[7]]),
            })
            .collect(),
    )
}

fn encode_xattr(entries: &[Entry]) -> Vec<u8> {
    let mut value = ACL_XATTR_VERSION.to_le_bytes().to_vec();
    for e in entries {
        value.extend_from_slice(&e.tag.to_le_bytes());
        value.extend_from_slice(&e.perm.to_le_bytes());
        value.extend_from_slice(&e.id.to_le_bytes());
    }
    value
}

fn acl_from_mode(mode: u32) -> Vec<Entry> {
    [(ACL_USER_OBJ, 6), (ACL_GROUP_OBJ, 3), (ACL_OTHER, 0)]
        .into_iter()
        .map(|(tag, shift)| Entry {
            tag,
            perm: ((mode >> shift) & 0o7) as u16,
            id: NO_ID,
        })
        .collect()
}

/// The text of an I/O error without the " (os error N)" suffix
fn errno_text(err: &std::io::Error) -> String {
    let text = err.to_string();
    match text.find(" (os error") {
        Some(pos) => text[..pos].to_string(),
        None => text,
    }
}

/// Parses an ACL in the short ("u::rwx,u:bob:r--") or long text form
fn parse_acl(text: &str) -> Result<Vec<Entry>, String> {
    let mut acl = Vec::new();
    for (index, entry) in text.split([',', '\n']).enumerate() {
        let entry = entry.trim();
        if entry.is_empty() {
            continue;
        }
        let invalid = || format!("Invalid argument at entry {}", index + 1);
        let parts: Vec<&str> = entry.split(':').collect();
        let [kind, qualifier, perms] = parts.as_slice() else {
            return Err(invalid());
        };
        let (tag, id) = match (*kind, qualifier.is_empty()) {
            ("u" | "user", true) => (ACL_USER_OBJ, NO_ID),
            ("g" | "group", true) => (ACL_GROUP_OBJ, NO_ID),
            ("m" | "mask", true) => (ACL_MASK, NO_ID),
            ("o" | "other", true) => (ACL_OTHER, NO_ID),
            ("u" | "user", false) => (
                ACL_USER,
                qualifier
                    .parse()
                    .ok()
                    .or_else(|| get_user_by_name(qualifier).map(|u| u.uid()))
                    .ok_or_else(invalid)?,
            ),
            ("g" | "group", false) => (
                ACL_GROUP,
                qualifier
                    .parse()
                    .ok()
                    .or_else(|| get_group_by_name(qualifier).map(|g| g.gid()))
                    .ok_or_else(invalid)?,
            ),
            _ => return Err(invalid()),
        };
        let mut perm = 0;
        if perms.len() > 3 {
            return Err(invalid());
        }
        for c in perms.chars() {
            perm |= match c {
                'r' => 4,
                'w' => 2,
                'x' => 1,
                '-' => 0,
                _ => return Err(invalid()),
            };
        }
        acl.push(Entry { tag, perm, id });
    }
    acl.sort_by_key(|e| (e.tag, e.id));
    Ok(acl)
}

/// Checks that an ACL is complete like acl_check(): the owner, the group and
/// others, and a mask when there are named entries. Returns the position of
/// the first entry that is out of place.
fn check_acl(acl: &[Entry]) -> Result<(), (usize, bool)> {
    let named = acl.iter().any(|e| matches!(e.tag, ACL_USER | ACL_GROUP));
    // the tags have to come in this order
    let order = [
        ACL_USER_OBJ,
        ACL_USER,
        ACL_GROUP_OBJ,
        ACL_GROUP,
        ACL_MASK,
        ACL_OTHER,
    ];
    let required = |tag: u16| match tag {
        ACL_USER_OBJ | ACL_GROUP_OBJ | ACL_OTHER => true,
        ACL_MASK => named,
        _ => false,
    };
    let mut position = 0;
    for (index, entry) in acl.iter().enumerate() {
        if index > 0 {
            let previous = &acl[index - 1];
            if previous.tag == entry.tag && (previous.id == entry.id) {
                return Err((index, true));
            }
        }
        while position < order.len() && order[position] != entry.tag {
            if required(order[position]) {
                return Err((index, false));
            }
            position += 1;
        }
        if position == order.len() {
            return Err((index, false));
        }
        if !matches!(entry.tag, ACL_USER | ACL_GROUP) {
            position += 1;
        }
    }
    if order[position.min(order.len())..]
        .iter()
        .any(|&t| required(t))
    {
        return Err((acl.len(), false));
    }
    Ok(())
}

fn name(entry: &Entry) -> String {
    match entry.tag {
        ACL_USER => get_user_by_uid(entry.id).map_or_else(
            || entry.id.to_string(),
            |u| u.name().to_string_lossy().into_owned(),
        ),
        _ => get_group_by_gid(entry.id).map_or_else(
            || entry.id.to_string(),
            |g| g.name().to_string_lossy().into_owned(),
        ),
    }
}

/// The short text form: u::rw-,u:nobody:r--,g::r--,m::rw-,o::---
fn acl_text(acl: &[Entry]) -> String {
    acl.iter()
        .filter_map(|e| {
            let perm = format!(
                "{}{}{}",
                if e.perm & 4 != 0 { 'r' } else { '-' },
                if e.perm & 2 != 0 { 'w' } else { '-' },
                if e.perm & 1 != 0 { 'x' } else { '-' }
            );
            Some(match e.tag {
                ACL_USER_OBJ => format!("u::{perm}"),
                ACL_USER => format!("u:{}:{perm}", name(e)),
                ACL_GROUP_OBJ => format!("g::{perm}"),
                ACL_GROUP => format!("g:{}:{perm}", name(e)),
                ACL_MASK => format!("m::{perm}"),
                ACL_OTHER => format!("o::{perm}"),
                _ => return None,
            })
        })
        .collect::<Vec<_>>()
        .join(",")
}

fn read_acl(path: &str, name: &str, what: &str) -> Result<Option<Vec<Entry>>, String> {
    match xattr::get_deref(path, name) {
        Ok(Some(value)) => parse_xattr(&value)
            .map(Some)
            .ok_or_else(|| format!("cannot get {what} ACL on '{path}': Invalid argument")),
        Ok(None) => Ok(None),
        Err(e) if e.raw_os_error() == Some(ENODATA) => Ok(None),
        Err(e) => Err(format!(
            "cannot get {what} ACL on '{path}': {}",
            errno_text(&e)
        )),
    }
}

fn list(path: &str) -> Result<(), String> {
    let metadata = fs::metadata(path)
        .map_err(|e| format!("cannot get access ACL on '{path}': {}", errno_text(&e)))?;
    let access = read_acl(path, ACL_ACCESS_XATTR, "access")?
        .unwrap_or_else(|| acl_from_mode(metadata.permissions().mode()));
    let mut line = format!("{path} [{}", acl_text(&access));
    if metadata.is_dir()
        && let Some(default) = read_acl(path, ACL_DEFAULT_XATTR, "default")?
        && !default.is_empty()
    {
        line.push('/');
        line.push_str(&acl_text(&default));
    }
    line.push(']');
    // a closed pipe is not an error worth reporting
    let _ = writeln!(std::io::stdout(), "{line}");
    Ok(())
}

fn remove_attribute(path: &str, name: &str, what: &str) -> Result<(), String> {
    match xattr::remove_deref(path, name) {
        Ok(()) => Ok(()),
        Err(e) if e.raw_os_error() == Some(ENODATA) => Ok(()),
        Err(e) => Err(format!(
            "error removing {what} acl on \"{path}\": {}",
            errno_text(&e)
        )),
    }
}

fn set_access(path: &str, acl: &[Entry]) -> Result<(), String> {
    let fail =
        |e: std::io::Error| format!("cannot set access acl on \"{path}\": {}", errno_text(&e));
    if acl
        .iter()
        .all(|e| matches!(e.tag, ACL_USER_OBJ | ACL_GROUP_OBJ | ACL_OTHER))
    {
        // Only the permission bits: no attribute is needed
        let mode = fs::metadata(path).map_err(fail)?.permissions().mode();
        let bits = acl.iter().fold(0u32, |bits, e| {
            bits | match e.tag {
                ACL_USER_OBJ => u32::from(e.perm) << 6,
                ACL_GROUP_OBJ => u32::from(e.perm) << 3,
                _ => u32::from(e.perm),
            }
        });
        fs::set_permissions(path, fs::Permissions::from_mode((mode & !0o777) | bits))
            .map_err(fail)?;
        return remove_attribute(path, ACL_ACCESS_XATTR, "access");
    }
    xattr::set_deref(path, ACL_ACCESS_XATTR, &encode_xattr(acl)).map_err(fail)
}

fn set_default(path: &str, acl: &[Entry]) -> Result<(), String> {
    xattr::set_deref(path, ACL_DEFAULT_XATTR, &encode_xattr(acl))
        .map_err(|e| format!("cannot set default acl on \"{path}\": {}", errno_text(&e)))
}

fn parse_checked(text: &str) -> Result<Vec<Entry>, String> {
    let acl = parse_acl(text).map_err(|_| format!("{text} - Invalid argument"))?;
    check_acl(&acl).map_err(|(at, duplicate)| {
        let problem = if duplicate {
            "Multiple entries of same type"
        } else {
            "Missing or wrong entry"
        };
        format!("access ACL '{text}': {problem} at entry {at}")
    })?;
    Ok(acl)
}

enum Action {
    Set {
        access: Option<Vec<Entry>>,
        default: Option<Vec<Entry>>,
    },
    RemoveAccess,
    RemoveDefault,
    RemoveAll,
    List,
    SetRecursive(Vec<Entry>),
}

fn run_one(action: &Action, path: &str) -> Result<(), String> {
    match action {
        Action::Set { access, default } => {
            if let Some(access) = access {
                set_access(path, access)?;
            }
            if let Some(default) = default {
                set_default(path, default)?;
            }
            Ok(())
        }
        Action::RemoveAccess => {
            let metadata = fs::metadata(path).map_err(|e| {
                format!(
                    "error removing access acl on \"{path}\": {}",
                    errno_text(&e)
                )
            })?;
            // the permission bits stay, with the group entry of the ACL
            let acl = read_acl(path, ACL_ACCESS_XATTR, "access")?
                .unwrap_or_else(|| acl_from_mode(metadata.permissions().mode()));
            let base: Vec<Entry> = acl
                .into_iter()
                .filter(|e| matches!(e.tag, ACL_USER_OBJ | ACL_GROUP_OBJ | ACL_OTHER))
                .collect();
            set_access(path, &base)
        }
        Action::RemoveDefault => remove_attribute(path, ACL_DEFAULT_XATTR, "default"),
        Action::List => list(path),
        // handled by `run`
        Action::RemoveAll | Action::SetRecursive(_) => Ok(()),
    }
}

/// Runs the action on a path and returns the number of failures; each one is
/// reported, and the work goes on after it, like the reference does.
fn run(action: &Action, path: &str) -> u32 {
    let mut errors = 0;
    let mut report = |result: Result<(), String>| {
        if let Err(message) = result {
            eprintln!("chacl: {message}");
            errors += 1;
        }
    };
    match action {
        Action::RemoveAll => {
            report(run_one(&Action::RemoveAccess, path));
            report(run_one(&Action::RemoveDefault, path));
        }
        Action::SetRecursive(acl) => {
            report(set_access(path, acl));
            // a link given on the command line is followed
            if fs::metadata(path).is_ok_and(|m| m.is_dir()) {
                match fs::read_dir(path) {
                    Err(e) => report(Err(format!("opendir failed: {}", errno_text(&e)))),
                    Ok(entries) => {
                        let mut children: Vec<_> = entries.flatten().map(|e| e.path()).collect();
                        children.sort();
                        for child in children {
                            // symbolic links met on the way are not followed
                            if fs::symlink_metadata(&child)
                                .is_ok_and(|m| m.file_type().is_symlink())
                            {
                                continue;
                            }
                            errors += run(action, &child.to_string_lossy());
                        }
                    }
                }
            }
        }
        _ => report(run_one(action, path)),
    }
    errors
}

fn usage_error() -> Box<dyn uucore::error::UError> {
    eprintln!("{USAGE}");
    ExitCode::new(1)
}

#[uucore::main]
pub fn uumain(args: impl uucore::Args) -> UResult<()> {
    let args: Vec<String> = args
        .skip(1)
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    let Some(first) = args.first() else {
        return Err(usage_error());
    };

    // The reference does not use getopt for its single option: the first
    // argument selects the action and the rest are its operands
    let (action, paths): (Action, &[String]) = match first.as_str() {
        "--help" | "-h" if args.len() == 1 => {
            uu_app().print_help()?;
            return Ok(());
        }
        "--version" | "-V" if args.len() == 1 => {
            writeln!(std::io::stdout(), "chacl {}", crate_version!())?;
            return Ok(());
        }
        "-b" if args.len() > 3 => (parse_pair(&args[1], &args[2])?, &args[3..]),
        "-d" if args.len() > 2 => (
            Action::Set {
                access: None,
                default: Some(checked(&args[1])?),
            },
            &args[2..],
        ),
        "-r" if args.len() > 2 => (Action::SetRecursive(checked(&args[1])?), &args[2..]),
        "-R" if args.len() > 1 => (Action::RemoveAccess, &args[1..]),
        "-D" if args.len() > 1 => (Action::RemoveDefault, &args[1..]),
        "-B" if args.len() > 1 => (Action::RemoveAll, &args[1..]),
        "-l" if args.len() > 1 => (Action::List, &args[1..]),
        option if option.starts_with('-') && option.len() > 1 => {
            if !matches!(option, "-b" | "-d" | "-r" | "-R" | "-D" | "-B" | "-l") {
                eprintln!("chacl: invalid option -- '{}'", &option[1..]);
            }
            return Err(usage_error());
        }
        _ if args.len() > 1 => (
            Action::Set {
                access: Some(checked(first)?),
                default: None,
            },
            &args[1..],
        ),
        _ => return Err(usage_error()),
    };

    let mut status = 0;
    for path in paths {
        status += run(&action, path);
    }
    if status != 0 {
        return Err(ExitCode::new(i32::try_from(status).unwrap_or(i32::MAX)));
    }
    Ok(())
}

fn checked(text: &str) -> UResult<Vec<Entry>> {
    parse_checked(text).map_err(|message| {
        eprintln!("chacl: {message}");
        ExitCode::new(1)
    })
}

fn parse_pair(access: &str, default: &str) -> UResult<Action> {
    Ok(Action::Set {
        access: Some(checked(access)?),
        default: Some(checked(default)?),
    })
}

pub fn uu_app() -> Command {
    Command::new(uucore::util_name())
        .version(crate_version!())
        .about("Change the access control list of a file or directory")
        .override_usage(
            "chacl acl pathname...
       chacl -b acl dacl pathname...
       chacl -d dacl pathname...
       chacl -R pathname...
       chacl -D pathname...
       chacl -B pathname...
       chacl -l pathname...
       chacl -r acl pathname...",
        )
        .arg(
            Arg::new("args")
                .value_name("ARGS")
                .num_args(0..)
                .action(ArgAction::Append)
                .help("An option followed by its operands, or an ACL and pathnames"),
        )
}
