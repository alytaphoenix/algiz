//! Filesystem ownership/permission helpers for the root daemon.
//! All functions fail loudly (Result) except the best-effort chown variants,
//! which log-and-continue like aegir's helpers.

use std::ffi::CString;
use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

pub fn chmod(path: &str, mode: u32) -> io::Result<()> {
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
}

pub fn chown(path: &str, uid: u32, gid: u32) -> io::Result<()> {
    let c_path = CString::new(path).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains NUL"))?;
    // SAFETY: c_path is a valid NUL-terminated string; chown does not retain
    // the pointer.
    let rc = unsafe { libc::chown(c_path.as_ptr(), uid, gid) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

fn lookup_user(name: &str) -> Option<u32> {
    let c_name = CString::new(name).ok()?;
    // SAFETY: c_name is valid; the returned pointer is checked for null
    // before use and copied immediately.
    unsafe {
        let pw = libc::getpwnam(c_name.as_ptr());
        if pw.is_null() {
            None
        } else {
            Some((*pw).pw_uid)
        }
    }
}

fn lookup_group(name: &str) -> Option<u32> {
    let c_name = CString::new(name).ok()?;
    // SAFETY: same as lookup_user.
    unsafe {
        let gr = libc::getgrnam(c_name.as_ptr());
        if gr.is_null() {
            None
        } else {
            Some((*gr).gr_gid)
        }
    }
}

/// chown a path to root:wheel (best effort, like aegir's helper).
pub fn chown_root_wheel(path: &str) {
    if let (Some(uid), Some(gid)) = (lookup_user("root"), lookup_group("wheel")) {
        let _ = chown(path, uid, gid);
    }
}

/// chown a path to root:admin — the log directory while no sandbox is
/// active: the owning user (admin group) reads logs without sudo, world
/// gets nothing.
pub fn chown_root_admin(path: &str) {
    if let (Some(uid), Some(gid)) = (lookup_user("root"), lookup_group("admin")) {
        let _ = chown(path, uid, gid);
    }
}

pub fn admin_gid() -> Option<u32> {
    lookup_group("admin")
}

/// Create a directory (and parents) with exact ownership and mode.
pub fn ensure_dir(path: &str, mode: u32, uid: u32, gid: u32) -> Result<(), String> {
    fs::create_dir_all(path).map_err(|e| format!("create_dir_all({path}): {e}"))?;
    chown(path, uid, gid).map_err(|e| format!("chown({path}): {e}"))?;
    chmod(path, mode).map_err(|e| format!("chmod({path}): {e}"))?;
    Ok(())
}

/// Write a file atomically (tmp + rename) with exact ownership and mode —
/// the state store, profile store, rules file, and launcher specs all use
/// this so readers never see a half-written file.
pub fn write_file_atomic(
    path: impl AsRef<Path>,
    contents: &str,
    mode: u32,
    uid: u32,
    gid: u32,
) -> Result<(), String> {
    let path = path.as_ref();
    let path_str = path.to_string_lossy().into_owned();
    let tmp = format!("{path_str}.tmp");
    fs::write(&tmp, contents).map_err(|e| format!("write({tmp}): {e}"))?;
    chown(&tmp, uid, gid).map_err(|e| format!("chown({tmp}): {e}"))?;
    chmod(&tmp, mode).map_err(|e| format!("chmod({tmp}): {e}"))?;
    fs::rename(&tmp, path).map_err(|e| format!("rename({tmp} -> {path_str}): {e}"))?;
    Ok(())
}

/// Recursively chown a tree (used when deleting a profile whose service
/// account is being removed, so no files are left owned by a dead uid).
pub fn chown_recursive(root: &Path, uid: u32, gid: u32) {
    let _ = chown(&root.to_string_lossy(), uid, gid);
    if let Ok(entries) = fs::read_dir(root) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                chown_recursive(&path, uid, gid);
            } else {
                let _ = chown(&path.to_string_lossy(), uid, gid);
            }
        }
    }
}

/// Recursively chmod directories and files under a root (data-dir mode
/// policy: dirs get dir_mode, files get file_mode).
pub fn chmod_recursive(root: &Path, dir_mode: u32, file_mode: u32) {
    if root.is_dir() {
        let _ = chmod(&root.to_string_lossy(), dir_mode);
    }
    if let Ok(entries) = fs::read_dir(root) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                chmod_recursive(&path, dir_mode, file_mode);
            } else {
                let _ = chmod(&path.to_string_lossy(), file_mode);
            }
        }
    }
}
