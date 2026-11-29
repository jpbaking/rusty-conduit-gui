//! Owner-only security descriptors for the Windows agent pipes and runtime directories.
//!
//! Each DACL is protected (nothing is inherited from the parent) and holds exactly one ACE,
//! for the current user's SID: no SYSTEM, Administrators, or Everyone entry. Files created in a
//! runtime directory inherit its ACE.

use std::ffi::{c_void, OsStr};
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::ptr;

use windows_sys::Win32::Foundation::{CloseHandle, LocalFree, HANDLE};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{
    GetTokenInformation, TokenUser, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, TOKEN_QUERY,
    TOKEN_USER,
};
use windows_sys::Win32::Storage::FileSystem::CreateDirectoryW;
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

/// A `SECURITY_ATTRIBUTES` that owns its security descriptor.
pub(crate) struct SecurityAttributes {
    attributes: SECURITY_ATTRIBUTES,
}

impl SecurityAttributes {
    fn from_sddl(sddl: &str) -> io::Result<Self> {
        let text = wide(OsStr::new(sddl));
        let mut descriptor: PSECURITY_DESCRIPTOR = ptr::null_mut();
        // SAFETY: `text` is NUL-terminated and outlives the call; on success the descriptor is
        // allocated with `LocalAlloc` and freed in `drop`.
        let converted = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                text.as_ptr(),
                SDDL_REVISION_1,
                &mut descriptor,
                ptr::null_mut(),
            )
        };
        if converted == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            attributes: SECURITY_ATTRIBUTES {
                nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: descriptor,
                bInheritHandle: 0,
            },
        })
    }

    /// Valid for as long as `self` is.
    pub(crate) fn as_mut_ptr(&mut self) -> *mut SECURITY_ATTRIBUTES {
        &mut self.attributes
    }
}

impl Drop for SecurityAttributes {
    fn drop(&mut self) {
        // SAFETY: the descriptor came from `LocalAlloc` and is freed exactly once.
        unsafe { LocalFree(self.attributes.lpSecurityDescriptor) };
    }
}

/// Full access for the current user, inherited by every file and subdirectory created inside.
pub(crate) fn owner_only_dir() -> io::Result<SecurityAttributes> {
    SecurityAttributes::from_sddl(&format!("D:P(A;OICI;FA;;;{})", current_user_sid()?))
}

/// Full access for the current user on a named pipe.
pub(crate) fn owner_only_pipe() -> io::Result<SecurityAttributes> {
    SecurityAttributes::from_sddl(&format!("D:P(A;;GA;;;{})", current_user_sid()?))
}

/// Creates `path` with [`owner_only_dir`]. An existing path fails with `AlreadyExists`.
pub(crate) fn create_owner_only_dir(path: &Path) -> io::Result<()> {
    let mut security = owner_only_dir()?;
    let path = wide(path.as_os_str());
    // SAFETY: `path` is NUL-terminated and `security` is valid; both outlive the call.
    if unsafe { CreateDirectoryW(path.as_ptr(), security.as_mut_ptr()) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// The current process user's SID in string form (`S-1-5-21-…`).
pub(crate) fn current_user_sid() -> io::Result<String> {
    let mut token: HANDLE = ptr::null_mut();
    // SAFETY: the pseudo-handle from `GetCurrentProcess` needs no closing; `token` is written
    // on success and closed below.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let sid = token_user_sid(token);
    // SAFETY: `token` is a handle this function opened and closes exactly once.
    unsafe { CloseHandle(token) };
    sid
}

fn token_user_sid(token: HANDLE) -> io::Result<String> {
    let mut needed = 0u32;
    // SAFETY: a null buffer of length 0 only asks for the required size.
    unsafe { GetTokenInformation(token, TokenUser, ptr::null_mut(), 0, &mut needed) };
    if needed == 0 {
        return Err(io::Error::last_os_error());
    }
    // `u64` elements keep the buffer aligned for `TOKEN_USER`, which starts with a pointer.
    let mut buffer = vec![0u64; (needed as usize).div_ceil(8)];
    // SAFETY: `buffer` holds at least `needed` writable bytes.
    let read = unsafe {
        GetTokenInformation(
            token,
            TokenUser,
            buffer.as_mut_ptr().cast::<c_void>(),
            needed,
            &mut needed,
        )
    };
    if read == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: on success the buffer starts with a `TOKEN_USER` whose SID points into it.
    let sid = unsafe { (*buffer.as_ptr().cast::<TOKEN_USER>()).User.Sid };
    let mut text = ptr::null_mut();
    // SAFETY: `sid` is valid while `buffer` lives; on success `text` is a `LocalAlloc`ed,
    // NUL-terminated string that is freed below.
    if unsafe { ConvertSidToStringSidW(sid, &mut text) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `text` is NUL-terminated and freed exactly once.
    let sid = unsafe {
        let value = from_wide_ptr(text);
        LocalFree(text.cast());
        value
    };
    Ok(sid)
}

fn wide(text: &OsStr) -> Vec<u16> {
    text.encode_wide().chain(std::iter::once(0)).collect()
}

/// # Safety
/// `text` must point to a NUL-terminated UTF-16 string.
unsafe fn from_wide_ptr(text: *const u16) -> String {
    let mut len = 0;
    // SAFETY: the caller guarantees a terminating NUL within the allocation.
    unsafe {
        while *text.add(len) != 0 {
            len += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(text, len))
    }
}

#[cfg(test)]
pub(crate) mod testing {
    use super::*;
    use windows_sys::Win32::Security::Authorization::{
        ConvertSecurityDescriptorToStringSecurityDescriptorW, ConvertStringSidToSidW,
        GetNamedSecurityInfoW, GetSecurityInfo, SE_FILE_OBJECT, SE_KERNEL_OBJECT,
    };
    use windows_sys::Win32::Security::DACL_SECURITY_INFORMATION;

    /// The DACL of a file or directory, as SDDL.
    pub(crate) fn path_dacl(path: &Path) -> io::Result<String> {
        let name = wide(path.as_os_str());
        let mut descriptor: PSECURITY_DESCRIPTOR = ptr::null_mut();
        // SAFETY: `name` is NUL-terminated; on success `descriptor` is freed by `to_sddl`.
        let status = unsafe {
            GetNamedSecurityInfoW(
                name.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                &mut descriptor,
            )
        };
        if status != 0 {
            return Err(io::Error::from_raw_os_error(status as i32));
        }
        to_sddl(descriptor)
    }

    /// The DACL of the object behind an open handle (for example a pipe), as SDDL.
    pub(crate) fn handle_dacl(handle: HANDLE) -> io::Result<String> {
        let mut descriptor: PSECURITY_DESCRIPTOR = ptr::null_mut();
        // SAFETY: `handle` is open for the call; on success `descriptor` is freed by `to_sddl`.
        let status = unsafe {
            GetSecurityInfo(
                handle,
                SE_KERNEL_OBJECT,
                DACL_SECURITY_INFORMATION,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                &mut descriptor,
            )
        };
        if status != 0 {
            return Err(io::Error::from_raw_os_error(status as i32));
        }
        to_sddl(descriptor)
    }

    fn to_sddl(descriptor: PSECURITY_DESCRIPTOR) -> io::Result<String> {
        let mut text = ptr::null_mut();
        // SAFETY: `descriptor` came from `LocalAlloc`; both it and `text` are freed below.
        unsafe {
            let converted = ConvertSecurityDescriptorToStringSecurityDescriptorW(
                descriptor,
                SDDL_REVISION_1,
                DACL_SECURITY_INFORMATION,
                &mut text,
                ptr::null_mut(),
            );
            let result = if converted == 0 {
                Err(io::Error::last_os_error())
            } else {
                Ok(from_wide_ptr(text))
            };
            LocalFree(text.cast());
            LocalFree(descriptor);
            result
        }
    }

    /// The `S-1-…` form of an SDDL trustee, which may be an alias such as `LA` for the
    /// built-in Administrator.
    fn canonical_sid(trustee: &str) -> io::Result<String> {
        let text = wide(OsStr::new(trustee));
        let mut sid = ptr::null_mut();
        // SAFETY: `text` is NUL-terminated; on success `sid` is `LocalAlloc`ed and freed below.
        unsafe {
            if ConvertStringSidToSidW(text.as_ptr(), &mut sid) == 0 {
                return Err(io::Error::last_os_error());
            }
            let mut out = ptr::null_mut();
            let result = if ConvertSidToStringSidW(sid, &mut out) == 0 {
                Err(io::Error::last_os_error())
            } else {
                let value = from_wide_ptr(out);
                LocalFree(out.cast());
                Ok(value)
            };
            LocalFree(sid);
            result
        }
    }

    /// Prints the SDDL for the phase evidence, then checks it has exactly one ACE, for `sid`,
    /// and, when `protected`, that it inherits nothing.
    pub(crate) fn assert_owner_only(label: &str, sddl: &str, sid: &str, protected: bool) {
        let trustee = sddl
            .rsplit_once(';')
            .and_then(|(_, rest)| rest.strip_suffix(')'))
            .unwrap_or_default();
        let trustee_sid = canonical_sid(trustee)
            .unwrap_or_else(|error| panic!("{label}: bad trustee {trustee:?}: {error}"));
        println!("SDDL {label}: {sddl} (trustee {trustee_sid})");
        assert_eq!(
            sddl.matches('(').count(),
            1,
            "{label}: expected one ACE in {sddl}"
        );
        assert_eq!(trustee_sid, sid, "{label}: ACE is not for the current user");
        assert!(
            sddl.contains("(A;"),
            "{label}: the ACE does not allow access: {sddl}"
        );
        if protected {
            assert!(
                sddl.starts_with("D:P"),
                "{label}: DACL is not protected: {sddl}"
            );
        }
    }
}
