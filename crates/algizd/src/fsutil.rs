//! Filesystem ownership/permission helpers for the root daemon.
//! All functions fail loudly (Result) except the best-effort chown variants,
//! which log-and-continue like aegir's helpers.

use std::ffi::CString;
use std::fs;
use std::io;
use std::os::unix::fs::MetadataExt;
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

/// chown(2) without following symlinks — for recursive walks over trees
/// that may contain links planted by a sandboxed process.
pub fn lchown(path: &str, uid: u32, gid: u32) -> io::Result<()> {
    let c_path = CString::new(path).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains NUL"))?;
    // SAFETY: c_path is a valid NUL-terminated string; lchown does not
    // retain the pointer.
    let rc = unsafe { libc::lchown(c_path.as_ptr(), uid, gid) };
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
///
/// SECURITY: never follows symlinks. Sandbox trees can contain links
/// planted by the sandboxed process pointing anywhere on the host; the old
/// implementation followed them and would have chowned host files (e.g.
/// ~/.ssh keys) on profile delete. Links are chowned themselves via
/// lchown; their targets are never touched.
///
/// SECURITY: regular files with more than one hard link are skipped.
/// Hard links share an inode, so chowning one link chowns them all — a
/// `git clone --local` target hardlinks the source repo's object files,
/// and chowning those would silently re-own the SOURCE repo's objects.
/// (Directories always report nlink >= 2, so the skip applies only to
/// non-directories.)
pub fn chown_recursive(root: &Path, uid: u32, gid: u32) {
    let Ok(meta) = fs::symlink_metadata(root) else {
        return;
    };
    if meta.file_type().is_symlink() {
        let _ = lchown(&root.to_string_lossy(), uid, gid);
        return;
    }
    if !meta.is_dir() && meta.nlink() > 1 {
        return;
    }
    let _ = chown(&root.to_string_lossy(), uid, gid);
    if meta.is_dir() {
        if let Ok(entries) = fs::read_dir(root) {
            for entry in entries.flatten() {
                chown_recursive(&entry.path(), uid, gid);
            }
        }
    }
}

/// Recursively chmod directories and files under a root (data-dir mode
/// policy: dirs get dir_mode, files get file_mode). Never follows
/// symlinks — symlink permissions are not meaningful on macOS and
/// following them could chmod host files outside the tree. Regular files
/// with more than one hard link are skipped for the same reason as
/// chown_recursive: chmod on a shared inode would change the mode of
/// every link, including files in a source repo reached via
/// `git clone --local`.
pub fn chmod_recursive(root: &Path, dir_mode: u32, file_mode: u32) {
    let Ok(meta) = fs::symlink_metadata(root) else {
        return;
    };
    if meta.file_type().is_symlink() {
        return;
    }
    if !meta.is_dir() && meta.nlink() > 1 {
        return;
    }
    if meta.is_dir() {
        let _ = chmod(&root.to_string_lossy(), dir_mode);
        if let Ok(entries) = fs::read_dir(root) {
            for entry in entries.flatten() {
                chmod_recursive(&entry.path(), dir_mode, file_mode);
            }
        }
    } else {
        let _ = chmod(&root.to_string_lossy(), file_mode);
    }
}

/// Home directory for a uid, from the system user database (getpwuid_r).
/// Used to set HOME for uid-dropped children (git, agent provisioning) so
/// they read that user's config rather than the daemon's.
pub fn home_for_uid(uid: u32) -> Option<String> {
    unsafe {
        let mut pwd: libc::passwd = std::mem::zeroed();
        let mut buf = vec![0u8; 16384];
        let mut result: *mut libc::passwd = std::ptr::null_mut();
        let rc = libc::getpwuid_r(
            uid,
            &mut pwd,
            buf.as_mut_ptr() as *mut libc::c_char,
            buf.len(),
            &mut result,
        );
        if rc == 0 && !result.is_null() && !pwd.pw_dir.is_null() {
            let home = std::ffi::CStr::from_ptr(pwd.pw_dir)
                .to_string_lossy()
                .into_owned();
            if home.is_empty() {
                None
            } else {
                Some(home)
            }
        } else {
            None
        }
    }
}
