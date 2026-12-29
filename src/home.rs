use std::ffi::{CStr, CString, OsStr};
use std::mem::MaybeUninit;
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;
use std::ptr;

const MAX_ENTRY_BYTES: usize = 1 << 20;

/// The home directory in the account's passwd entry, if the account has an entry.
fn directory(username: &str) -> Option<PathBuf> {
    let name = CString::new(username).ok()?;
    let mut entry = MaybeUninit::<libc::passwd>::uninit();
    let mut buffer = vec![0 as libc::c_char; 4096];
    loop {
        let mut found = ptr::null_mut();
        // SAFETY: every pointer is valid for the call, and the buffer length is its own.
        let status = unsafe {
            libc::getpwnam_r(
                name.as_ptr(),
                entry.as_mut_ptr(),
                buffer.as_mut_ptr(),
                buffer.len(),
                &mut found,
            )
        };
        if status == libc::ERANGE && buffer.len() < MAX_ENTRY_BYTES {
            buffer.resize(buffer.len() * 2, 0);
            continue;
        }
        if status != 0 || found.is_null() {
            return None;
        }
        // SAFETY: a found entry points at a NUL-terminated string inside the buffer.
        let home = unsafe { CStr::from_ptr((*found).pw_dir) };
        return Some(PathBuf::from(OsStr::from_bytes(home.to_bytes())));
    }
}

/// Whether the account has a home directory on this host.
pub fn exists(username: &str) -> bool {
    directory(username).is_some_and(|home| home.is_dir())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_superuser_has_a_home() {
        assert!(exists("root"));
    }

    #[test]
    fn an_account_without_an_entry_has_none() {
        assert!(!exists("no-such-account-on-this-host"));
    }

    #[test]
    fn a_name_that_cannot_be_looked_up_has_none() {
        assert!(!exists("with\0nul"));
    }

    #[test]
    fn an_entry_whose_directory_is_missing_has_none() {
        // nobody's home is a path that is never created
        assert!(directory("nobody").is_some());
        assert!(!exists("nobody"));
    }
}
