//! Overlay journals contain both versions of the document. Never inherit the directory's readers.
use std::{
    ffi::c_void,
    fs::File,
    io,
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
    path::Path,
    ptr::null_mut,
};
use windows_sys::Win32::{
    Foundation::{LocalFree, INVALID_HANDLE_VALUE},
    Security::{
        Authorization::{
            ConvertSecurityDescriptorToStringSecurityDescriptorW, ConvertSidToStringSidW,
            ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo, SDDL_REVISION,
            SE_FILE_OBJECT,
        },
        GetTokenInformation, TokenUser, DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION,
        SECURITY_ATTRIBUTES, SECURITY_MAX_SID_SIZE, TOKEN_QUERY, TOKEN_USER,
    },
    Storage::FileSystem::{
        CreateFileW, CREATE_NEW, FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_WRITE, READ_CONTROL,
    },
    System::Threading::{GetCurrentProcess, OpenProcessToken},
};

struct Local(*mut c_void);
impl Drop for Local {
    fn drop(&mut self) {
        // SAFETY: each Local owns one LocalAlloc result from a successful security API call.
        unsafe { LocalFree(self.0) };
    }
}

#[repr(C)]
#[derive(Default)]
struct User {
    token: TOKEN_USER,
    sid: [u32; SECURITY_MAX_SID_SIZE as usize / 4],
}

const INFO: u32 = OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;

fn private_descriptor() -> io::Result<Local> {
    let mut handle = null_mut();
    // SAFETY: the opened query token belongs to this process and is closed once.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut handle) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let handle = unsafe { OwnedHandle::from_raw_handle(handle) };
    let mut user = User::default();
    let mut size = 0;
    // SAFETY: User is aligned for TOKEN_USER and includes room for the variable-length SID.
    if unsafe {
        GetTokenInformation(
            handle.as_raw_handle(),
            TokenUser,
            (&raw mut user).cast(),
            size_of::<User>() as u32,
            &mut size,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let mut ptr = null_mut();
    // SAFETY: user still owns the SID. Conversion returns a NUL-terminated wide string.
    if unsafe { ConvertSidToStringSidW(user.token.User.Sid, &mut ptr) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let _sid = Local(ptr.cast());
    let mut len = 0;
    // SAFETY: the successful API result remains allocated until _sid drops.
    let sid = unsafe {
        while *ptr.add(len) != 0 {
            len += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len))
    };
    let sddl: Vec<u16> = format!("O:{sid}D:P(A;;FA;;;{sid})")
        .encode_utf16()
        .chain([0])
        .collect();
    let mut descriptor = null_mut();
    // SAFETY: the input is terminated and descriptor receives a separately owned allocation.
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION,
            &mut descriptor,
            null_mut(),
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(Local(descriptor))
}

fn canonical(descriptor: &Local) -> io::Result<Vec<u16>> {
    let mut text = null_mut();
    let mut length = 0;
    // SAFETY: the descriptor is live. Windows returns the size in wide characters.
    if unsafe {
        ConvertSecurityDescriptorToStringSecurityDescriptorW(
            descriptor.0,
            SDDL_REVISION,
            INFO,
            &mut text,
            &mut length,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let _text = Local(text.cast());
    // SAFETY: copy only the returned characters while the allocation is live.
    Ok(unsafe { std::slice::from_raw_parts(text, length as usize) }.to_vec())
}

pub(super) fn verify(file: &File) -> io::Result<()> {
    let mut descriptor = null_mut();
    // SAFETY: the handle is live and the full descriptor is returned as one allocation.
    let status = unsafe {
        GetSecurityInfo(
            file.as_raw_handle(),
            SE_FILE_OBJECT,
            INFO,
            null_mut(),
            null_mut(),
            null_mut(),
            null_mut(),
            &mut descriptor,
        )
    };
    if status != 0 {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    if canonical(&Local(descriptor))? != canonical(&private_descriptor()?)? {
        return Err(io::Error::other(
            "overlay recovery document lacks a protected current-user ACL",
        ));
    }
    Ok(())
}

pub(super) fn create(path: &Path) -> io::Result<File> {
    let descriptor = private_descriptor()?;
    let attributes = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.0,
        bInheritHandle: 0,
    };
    // SAFETY: path and descriptor remain live for the synchronous, exclusive create.
    let handle = unsafe {
        CreateFileW(
            super::wide(path).as_ptr(),
            FILE_GENERIC_WRITE | READ_CONTROL,
            0,
            &attributes,
            CREATE_NEW,
            FILE_FLAG_OPEN_REPARSE_POINT,
            null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: ownership of the newly opened handle is transferred exactly once.
    let file = unsafe { File::from_raw_handle(handle) };
    verify(&file)?;
    Ok(file)
}
