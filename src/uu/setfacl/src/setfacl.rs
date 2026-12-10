// This file is part of the uutils acl package.
//
// For the full copyright and license information, please view the LICENSE
// file that was distributed with this source code.

use clap::{Arg, ArgAction, ArgMatches, Command, crate_version};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use uucore::error::{ExitCode, UResult};
use uzers::{get_group_by_name, get_user_by_name};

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
/// The `X` permission: execute only for directories and files that already have it
const COND_X: u16 = 0x8;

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

/// The entries the permission bits of `mode` stand for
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

fn sort_acl(acl: &mut [Entry]) {
    acl.sort_by_key(|e| (e.tag, e.id));
}

/// Where a spec of -m/-x comes from, to name it in the errors
#[derive(Clone, Copy)]
enum Source {
    Modify,
    Remove,
}

impl Source {
    fn option(self) -> &'static str {
        match self {
            Self::Modify => "-m",
            Self::Remove => "-x",
        }
    }
}

/// An entry of an ACL specification
struct Spec {
    default: bool,
    tag: u16,
    id: u32,
    /// `None` when the specification has no permissions (only valid to remove)
    perm: Option<u16>,
}

fn parse_perms(text: &str) -> Option<u16> {
    if let [digit] = text.as_bytes()
        && (b'0'..=b'7').contains(digit)
    {
        return Some(u16::from(digit - b'0'));
    }
    let mut perm = 0;
    for c in text.chars() {
        perm |= match c {
            'r' => 4,
            'w' => 2,
            'x' => 1,
            'X' => COND_X,
            '-' => 0,
            _ => return None,
        };
    }
    Some(perm)
}

fn parse_id(kind: &str, name: &str) -> Option<u32> {
    if let Ok(id) = name.parse::<u32>() {
        return Some(id);
    }
    if kind == "user" {
        get_user_by_name(name).map(|u| u.uid())
    } else {
        get_group_by_name(name).map(|g| g.gid())
    }
}

/// Parse "[d[efault]:] [u[ser]:]uid [:perms]" entries separated by commas or newlines.
/// On error, returns the 1-based position of the offending character, the
/// way setfacl reports it.
fn parse_spec(text: &str, source: Source) -> Result<Vec<Spec>, String> {
    let option = source.option();
    let mut specs = Vec::new();
    let mut offset = 0;
    for entry in text.split([',', '\n']) {
        let start = offset;
        offset += entry.len() + 1;
        let trimmed = entry.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts: Vec<&str> = trimmed.split(':').collect();
        let mut default = false;
        // where the fields start in the option value, counted for the errors
        let mut field_offset = start;
        if matches!(parts[0], "d" | "default") {
            default = true;
            field_offset += parts[0].len() + 1;
            parts.remove(0);
        }
        let invalid = |at: usize| format!("Option {option}: Invalid argument near character {at}");
        // "m:perms" and "o:perms" may leave the qualifier out
        if parts.len() == 2 && matches!(parts[0], "m" | "mask" | "o" | "other") {
            parts.insert(1, "");
        }
        if parts.len() < 2 || parts.len() > 3 {
            return Err(if parts.len() < 2 && source_needs_perms(source) {
                format!("Option {option} incomplete")
            } else {
                invalid(start + 1)
            });
        }
        let kind = parts[0];
        let (tag, qualifier) = match (kind, parts[1].is_empty()) {
            ("u" | "user", true) => (ACL_USER_OBJ, None),
            ("u" | "user", false) => (ACL_USER, Some(("user", parts[1]))),
            ("g" | "group", true) => (ACL_GROUP_OBJ, None),
            ("g" | "group", false) => (ACL_GROUP, Some(("group", parts[1]))),
            ("m" | "mask", true) => (ACL_MASK, None),
            ("o" | "other", true) => (ACL_OTHER, None),
            _ => return Err(invalid(start + 1)),
        };
        let id = match qualifier {
            Some((kind, name)) => {
                parse_id(kind, name).ok_or_else(|| invalid(field_offset + parts[0].len() + 2))?
            }
            None => NO_ID,
        };
        let perm = match parts.get(2) {
            Some(text) => Some(parse_perms(text).ok_or_else(|| {
                let bad = text
                    .char_indices()
                    .find(|&(_, c)| !matches!(c, 'r' | 'w' | 'x' | 'X' | '-'))
                    .map_or(0, |(i, _)| i);
                invalid(start + 1 + trimmed.len() - text.len() + bad)
            })?),
            None if matches!(source, Source::Remove) => None,
            None => return Err(format!("Option {option} incomplete")),
        };
        specs.push(Spec {
            default,
            tag,
            id,
            perm,
        });
    }
    Ok(specs)
}

fn source_needs_perms(source: Source) -> bool {
    matches!(source, Source::Modify)
}

/// Computes the mask the way setfacl does: the union of the group
/// entries and the named users and groups
fn calc_mask(acl: &[Entry]) -> u16 {
    acl.iter()
        .filter(|e| matches!(e.tag, ACL_USER | ACL_GROUP_OBJ | ACL_GROUP))
        .fold(0, |mask, e| mask | e.perm)
}

/// Makes the ACL complete after a change: the mask is recomputed when named
/// entries exist (unless one was given explicitly or -n is used), and dropped
/// when there is nothing for it to limit and none was given.
fn fix_mask(acl: &mut Vec<Entry>, explicit: bool, no_mask: bool, recalculate: bool) {
    let named = acl.iter().any(|e| matches!(e.tag, ACL_USER | ACL_GROUP));
    let has_mask = acl.iter().any(|e| e.tag == ACL_MASK);
    if !named && !explicit {
        acl.retain(|e| e.tag != ACL_MASK);
    } else if named && !explicit && !no_mask || recalculate {
        set_mask(acl, calc_mask(acl));
    } else if named && !has_mask {
        // -n: a new mask starts from the permissions of the owning group
        let group = acl
            .iter()
            .find(|e| e.tag == ACL_GROUP_OBJ)
            .map_or(0, |e| e.perm);
        set_mask(acl, group);
    }
    sort_acl(acl);
}

fn set_mask(acl: &mut Vec<Entry>, perm: u16) {
    match acl.iter_mut().find(|e| e.tag == ACL_MASK) {
        Some(entry) => entry.perm = perm,
        None => acl.push(Entry {
            tag: ACL_MASK,
            perm,
            id: NO_ID,
        }),
    }
}

struct Options {
    modify: Vec<Spec>,
    remove: Vec<Spec>,
    /// -m and -x specifications in the order they were given
    ops: Vec<(bool, usize)>,
    remove_all: bool,
    remove_default: bool,
    default: bool,
    no_mask: bool,
    mask: bool,
}

fn apply(acl: &mut Vec<Entry>, tag: u16, id: u32, perm: u16) {
    match acl.iter_mut().find(|e| e.tag == tag && e.id == id) {
        Some(entry) => entry.perm = perm,
        None => acl.push(Entry { tag, perm, id }),
    }
}

fn process(path: &str, opts: &Options) -> Result<(), String> {
    let metadata = fs::metadata(path).map_err(|e| format!("{path}: {}", errno_text(&e)))?;
    let mut access = xattr::get_deref(path, ACL_ACCESS_XATTR)
        .ok()
        .flatten()
        .and_then(|v| parse_xattr(&v))
        .unwrap_or_else(|| acl_from_mode(metadata.permissions().mode()));
    let mut default = if metadata.is_dir() {
        xattr::get_deref(path, ACL_DEFAULT_XATTR)
            .ok()
            .flatten()
            .and_then(|v| parse_xattr(&v))
            .unwrap_or_default()
    } else {
        Vec::new()
    };

    if opts.remove_all {
        access = acl_from_mode(metadata.permissions().mode());
        default.clear();
    }
    if opts.remove_default {
        default.clear();
    }

    let mut explicit_mask = [false, false];
    for &(is_modify, index) in &opts.ops {
        let spec = if is_modify {
            &opts.modify[index]
        } else {
            &opts.remove[index]
        };
        let to_default = spec.default || opts.default;
        if to_default && !metadata.is_dir() {
            return Err(format!("{path}: Only directories can have default ACLs"));
        }
        let acl = if to_default {
            if default.is_empty() && is_modify {
                // A new default ACL starts from the access one
                default = access
                    .iter()
                    .copied()
                    .filter(|e| matches!(e.tag, ACL_USER_OBJ | ACL_GROUP_OBJ | ACL_OTHER))
                    .collect();
            }
            &mut default
        } else {
            &mut access
        };
        if is_modify {
            let mut perm = spec.perm.unwrap_or(0);
            if perm & COND_X != 0 {
                perm &= 7;
                if metadata.is_dir() || acl.iter().any(|e| e.perm & 1 != 0) {
                    perm |= 1;
                }
            }
            if spec.tag == ACL_MASK {
                explicit_mask[usize::from(to_default)] = true;
            }
            apply(acl, spec.tag, spec.id, perm);
        } else {
            if matches!(spec.tag, ACL_USER_OBJ | ACL_GROUP_OBJ | ACL_OTHER) && !to_default {
                return Err(format!(
                    "{path}: Malformed access ACL `{}': Invalid argument at entry 1",
                    "user::---"
                ));
            }
            acl.retain(|e| !(e.tag == spec.tag && e.id == spec.id));
        }
    }

    fix_mask(&mut access, explicit_mask[0], opts.no_mask, opts.mask);
    if !default.is_empty() {
        // The base entries of a default ACL are always there
        for (tag, perm) in [(ACL_USER_OBJ, 7), (ACL_GROUP_OBJ, 0), (ACL_OTHER, 0)] {
            if !default.iter().any(|e| e.tag == tag) {
                let from_access = access
                    .iter()
                    .find(|e| e.tag == tag)
                    .map_or(perm, |e| e.perm);
                default.push(Entry {
                    tag,
                    perm: from_access,
                    id: NO_ID,
                });
            }
        }
        fix_mask(&mut default, explicit_mask[1], opts.no_mask, opts.mask);
    }

    store(
        path,
        ACL_ACCESS_XATTR,
        &access,
        true,
        metadata.permissions().mode(),
    )?;
    if metadata.is_dir() {
        store(path, ACL_DEFAULT_XATTR, &default, false, 0)?;
    }
    Ok(())
}

fn store(path: &str, name: &str, acl: &[Entry], access: bool, mode: u32) -> Result<(), String> {
    let minimal = acl.len() <= 3
        && !acl
            .iter()
            .any(|e| matches!(e.tag, ACL_USER | ACL_GROUP | ACL_MASK));
    if acl.is_empty() || minimal && !access {
        // Nothing to store: drop the attribute, if there is one
        return match xattr::remove_deref(path, name) {
            Ok(()) => Ok(()),
            Err(e) if e.raw_os_error() == Some(libc_enodata()) => Ok(()),
            Err(e) => Err(format!("{path}: {}", errno_text(&e))),
        };
    }
    if minimal {
        // Only the permission bits are left
        let bits = acl.iter().fold(0u32, |bits, e| {
            bits | match e.tag {
                ACL_USER_OBJ => u32::from(e.perm) << 6,
                ACL_GROUP_OBJ => u32::from(e.perm) << 3,
                _ => u32::from(e.perm),
            }
        });
        fs::set_permissions(path, fs::Permissions::from_mode((mode & !0o777) | bits))
            .map_err(|e| format!("{path}: {}", errno_text(&e)))?;
        return match xattr::remove_deref(path, name) {
            Ok(()) => Ok(()),
            Err(e) if e.raw_os_error() == Some(libc_enodata()) => Ok(()),
            Err(e) => Err(format!("{path}: {}", errno_text(&e))),
        };
    }
    xattr::set_deref(path, name, &encode_xattr(acl))
        .map_err(|e| format!("{path}: {}", errno_text(&e)))
}

const fn libc_enodata() -> i32 {
    61
}

/// The text of an I/O error without the " (os error N)" suffix
fn errno_text(err: &std::io::Error) -> String {
    let text = err.to_string();
    match text.find(" (os error") {
        Some(pos) => text[..pos].to_string(),
        None => text,
    }
}

/// How -R, -L and -P walk the files
struct Walk {
    recursive: bool,
    logical: bool,
    physical: bool,
}

impl Walk {
    /// Applies the changes to `path` and, with -R, to everything below it.
    /// Returns the exit status.
    fn visit(&self, path: &Path, command_line: bool, opts: &Options) -> i32 {
        let is_symlink = fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink());
        // -P skips every symbolic link, -L follows them all; by default only
        // the ones given on the command line are used
        if is_symlink && (self.physical || (self.recursive && !command_line && !self.logical)) {
            return 0;
        }
        let mut status = 0;
        if let Err(message) = process(&path.to_string_lossy(), opts) {
            eprintln!("{}: {message}", uucore::util_name());
            status = 1;
        }
        let descend = self.recursive && (!is_symlink || self.logical) && path.is_dir();
        if descend {
            match fs::read_dir(path) {
                Ok(entries) => {
                    let mut children: Vec<_> = entries.flatten().map(|e| e.path()).collect();
                    children.sort();
                    for child in children {
                        status |= self.visit(&child, false, opts);
                    }
                }
                Err(e) => {
                    eprintln!(
                        "{}: {}: {}",
                        uucore::util_name(),
                        path.display(),
                        errno_text(&e)
                    );
                    status = 1;
                }
            }
        }
        status
    }
}

fn collect(matches: &ArgMatches) -> Result<Options, String> {
    let mut modify = Vec::new();
    let mut remove = Vec::new();
    // Remember in which order -m and -x came
    let mut ordered: Vec<(usize, bool, &String)> = Vec::new();
    if let (Some(values), Some(indices)) = (
        matches.get_many::<String>("modify"),
        matches.indices_of("modify"),
    ) {
        ordered.extend(indices.zip(values).map(|(i, v)| (i, true, v)));
    }
    if let (Some(values), Some(indices)) = (
        matches.get_many::<String>("remove"),
        matches.indices_of("remove"),
    ) {
        ordered.extend(indices.zip(values).map(|(i, v)| (i, false, v)));
    }
    ordered.sort_by_key(|(i, _, _)| *i);
    let mut ops = Vec::new();
    for (_, is_modify, text) in ordered {
        let source = if is_modify {
            Source::Modify
        } else {
            Source::Remove
        };
        for spec in parse_spec(text, source)? {
            if is_modify {
                ops.push((true, modify.len()));
                modify.push(spec);
            } else {
                ops.push((false, remove.len()));
                remove.push(spec);
            }
        }
    }
    Ok(Options {
        modify,
        remove,
        ops,
        remove_all: matches.get_flag("remove-all"),
        remove_default: matches.get_flag("remove-default"),
        default: matches.get_flag("default"),
        no_mask: matches.get_flag("no-mask"),
        mask: matches.get_flag("mask"),
    })
}

#[uucore::main]
pub fn uumain(args: impl uucore::Args) -> UResult<()> {
    // Usage errors exit with 2, like the reference
    let matches = match uu_app().try_get_matches_from(args) {
        Ok(matches) => matches,
        Err(e) if e.exit_code() == 0 => return Err(e.into()),
        Err(e) => {
            e.print()?;
            return Err(ExitCode::new(2));
        }
    };

    let opts = match collect(&matches) {
        Ok(opts) => opts,
        Err(message) => {
            eprintln!("{}: {message}", uucore::util_name());
            return Err(ExitCode::new(2));
        }
    };
    if opts.ops.is_empty() && !opts.remove_all && !opts.remove_default {
        eprintln!(
            "Usage: {} [-bkndRLPvh] [{{-m|-x}} acl_spec] [{{-M|-X}} acl_file] file ...\nTry `{} --help' for more information.",
            uucore::util_name(),
            uucore::util_name()
        );
        return Err(ExitCode::new(2));
    }

    let Some(files) = matches.get_many::<String>("file") else {
        eprintln!(
            "Usage: {} [-bkndRLP] {{ -m|-M|-x|-X ... }} file ...\nTry `{} --help' for more information.",
            uucore::util_name(),
            uucore::util_name()
        );
        return Err(ExitCode::new(2));
    };
    let walk = Walk {
        recursive: matches.get_flag("recursive"),
        logical: matches.get_flag("logical"),
        physical: matches.get_flag("physical"),
    };

    let mut status = 0;
    for file in files {
        status |= walk.visit(Path::new(file), true, &opts);
    }
    if status != 0 {
        return Err(ExitCode::new(status));
    }
    Ok(())
}

pub fn uu_app() -> Command {
    const USAGE: &str = "setfacl [-bkndRLPvh] [{-m|-x} acl_spec] [{-M|-X} acl_file] file ...
       setfacl --restore={file|-}";

    Command::new(uucore::util_name())
        .version(crate_version!())
        .about("Set file access control lists")
        .override_usage(USAGE)
        .arg(
            Arg::new("modify")
                .short('m')
                .long("modify")
                .help("Modify ACL of a file or directory")
                .action(ArgAction::Append)
                .value_name("ACL_SPEC"),
        )
        .arg(
            Arg::new("remove")
                .short('x')
                .long("remove")
                .help("Remove ACL entries")
                .action(ArgAction::Append)
                .value_name("ACL_SPEC"),
        )
        .arg(
            Arg::new("file")
                .help("File to modify ACLs for")
                .action(ArgAction::Append)
                .value_name("FILE"),
        )
        .arg(
            Arg::new("remove-all")
                .overrides_with("remove-all")
                .short('b')
                .long("remove-all")
                .action(ArgAction::SetTrue)
                .help("Remove all extended ACL entries"),
        )
        .arg(
            Arg::new("remove-default")
                .overrides_with("remove-default")
                .short('k')
                .long("remove-default")
                .action(ArgAction::SetTrue)
                .help("Remove the Default ACL"),
        )
        .arg(
            Arg::new("no-mask")
                .overrides_with("no-mask")
                .short('n')
                .long("no-mask")
                .action(ArgAction::SetTrue)
                .help("Do not recalculate the effective rights mask"),
        )
        .arg(
            Arg::new("mask")
                .overrides_with("mask")
                .long("mask")
                .action(ArgAction::SetTrue)
                .help("Recalculate the effective rights mask, even if a mask entry was explicitly given"),
        )
        .arg(
            Arg::new("recursive")
                .overrides_with("recursive")
                .short('R')
                .long("recursive")
                .action(ArgAction::SetTrue)
                .help("Apply operations to all files and directories recursively"),
        )
        .arg(
            Arg::new("logical")
                .overrides_with("logical")
                .short('L')
                .long("logical")
                .action(ArgAction::SetTrue)
                .help("Logical walk, follow symbolic links to directories"),
        )
        .arg(
            Arg::new("physical")
                .overrides_with("physical")
                .short('P')
                .long("physical")
                .action(ArgAction::SetTrue)
                .help("Physical walk, do not follow symbolic links"),
        )
        .arg(
            Arg::new("default")
                .overrides_with("default")
                .short('d')
                .long("default")
                .action(ArgAction::SetTrue)
                .help("Operations apply to the Default ACL"),
        )
}
