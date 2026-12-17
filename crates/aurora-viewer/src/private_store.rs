// Custom build: account information kept apart.
//
// The remembered login secrets (password hash, second-factor authorization,
// proxy credentials) and the account catalogue are kept encrypted with
// Windows DPAPI (bound to this Windows user, with an entropy of this viewer)
// in their own folder, %APPDATA%\Aurora_priv, instead of the Windows
// Credential Manager and the settings folder. Nothing is read from or
// written to the official build's places: the two builds are independent.
//
// Elsewhere than Windows nothing changes: the system credential store and
// the plain catalogue stay in use.

use std::path::{Path, PathBuf};

/// The start of a sealed file: what follows is a DPAPI blob.
const MAGIC: &[u8] = b"AURPRIV1";

/// The secrets file, in [`dir`].
#[cfg(windows)]
const SECRETS: &str = "secrets.dat";

/// The folder of the private files.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn dir() -> PathBuf {
    crate::settings::private_dir()
}

/// The account catalogue: sealed in [`dir`] on Windows, the plain file of
/// the settings folder elsewhere.
pub fn accounts_file() -> PathBuf {
    #[cfg(windows)]
    {
        dir().join("login_accounts.dat")
    }
    #[cfg(not(windows))]
    {
        crate::settings::config_dir().join("login_accounts.json")
    }
}

/// `plain` sealed for this Windows user; the bytes unchanged elsewhere.
pub fn seal(plain: &[u8]) -> std::io::Result<Vec<u8>> {
    #[cfg(windows)]
    {
        let mut sealed = MAGIC.to_vec();
        sealed.extend(dpapi::protect(plain)?);
        Ok(sealed)
    }
    #[cfg(not(windows))]
    {
        Ok(plain.to_vec())
    }
}

/// The plain bytes of a file's content: a sealed one opened, a plain one
/// (written before this build) as it is. None when it cannot be opened
/// (sealed by another Windows user or on another computer).
pub fn open(bytes: &[u8]) -> Option<Vec<u8>> {
    match bytes.strip_prefix(MAGIC) {
        #[cfg(windows)]
        Some(blob) => dpapi::unprotect(blob),
        #[cfg(not(windows))]
        Some(_) => None,
        None => Some(bytes.to_vec()),
    }
}

/// A private file's plain content: None when it is absent. A file that
/// cannot be opened is set aside (`*.unreadable`) and counts as absent, so
/// the next save starts a new one instead of failing forever.
pub fn read_file(path: &Path) -> std::io::Result<Option<Vec<u8>>> {
    let bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    match open(&bytes) {
        Some(plain) => Ok(Some(plain)),
        None => {
            let aside = path.with_extension("unreadable");
            log::warn!(
                "{} cannot be decrypted by this Windows user; set aside",
                path.file_name().map(|n| n.to_string_lossy()).unwrap_or_default()
            );
            let _ = std::fs::rename(path, aside);
            Ok(None)
        }
    }
}

/// `plain` sealed and written to `path` (its folder made when missing).
pub fn write_file(path: &Path, plain: &[u8]) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let sealed = seal(plain)?;
    crate::atomic_file::write(path, &sealed)
}

/// Why a secret could not be read, kept or removed.
#[derive(Debug)]
pub enum Error {
    /// Nothing is kept under this name.
    NoEntry,
    /// The store refused.
    Failed(String),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::NoEntry => f.write_str("no entry"),
            Error::Failed(why) => f.write_str(why),
        }
    }
}

impl std::error::Error for Error {}

/// One secret, named by a service and an account, like `keyring::Entry`.
pub struct Entry {
    #[cfg(windows)]
    service: String,
    #[cfg(windows)]
    account: String,
    #[cfg(not(windows))]
    inner: keyring::Entry,
}

impl Entry {
    pub fn new(service: &str, account: &str) -> Result<Self, Error> {
        #[cfg(windows)]
        {
            Ok(Entry {
                service: service.to_owned(),
                account: account.to_owned(),
            })
        }
        #[cfg(not(windows))]
        {
            keyring::Entry::new(service, account)
                .map(|inner| Entry { inner })
                .map_err(|e| Error::Failed(e.to_string()))
        }
    }

    pub fn get_password(&self) -> Result<String, Error> {
        #[cfg(windows)]
        {
            let key = self.key();
            secrets::change(|map| Ok((map.get(&key).cloned(), false)))?.ok_or(Error::NoEntry)
        }
        #[cfg(not(windows))]
        {
            match self.inner.get_password() {
                Ok(value) => Ok(value),
                Err(keyring::Error::NoEntry) => Err(Error::NoEntry),
                Err(e) => Err(Error::Failed(e.to_string())),
            }
        }
    }

    pub fn set_password(&self, value: &str) -> Result<(), Error> {
        #[cfg(windows)]
        {
            let key = self.key();
            secrets::change(|map| {
                map.insert(key, value.to_owned());
                Ok(((), true))
            })
        }
        #[cfg(not(windows))]
        {
            self.inner.set_password(value).map_err(|e| Error::Failed(e.to_string()))
        }
    }

    pub fn delete_credential(&self) -> Result<(), Error> {
        #[cfg(windows)]
        {
            let key = self.key();
            let removed = secrets::change(|map| {
                let had = map.remove(&key).is_some();
                Ok((had, had))
            })?;
            if removed { Ok(()) } else { Err(Error::NoEntry) }
        }
        #[cfg(not(windows))]
        {
            match self.inner.delete_credential() {
                Ok(()) => Ok(()),
                Err(keyring::Error::NoEntry) => Err(Error::NoEntry),
                Err(e) => Err(Error::Failed(e.to_string())),
            }
        }
    }

    #[cfg(windows)]
    fn key(&self) -> String {
        format!("{}\u{1f}{}", self.service, self.account)
    }
}

/// The secrets file: a sealed JSON map, changed under a lock so two viewers
/// running together keep each other's changes.
#[cfg(windows)]
mod secrets {
    use super::Error;
    use std::collections::BTreeMap;

    type Map = BTreeMap<String, String>;

    /// Runs `f` on the map; writes it back when `f` says it changed.
    pub fn change<T>(f: impl FnOnce(&mut Map) -> Result<(T, bool), Error>) -> Result<T, Error> {
        let fail = |e: std::io::Error| Error::Failed(e.to_string());
        let path = super::dir().join(super::SECRETS);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(fail)?;
        }
        let lock = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path.with_extension("lock"))
            .map_err(fail)?;
        lock.lock().map_err(fail)?;
        let mut map: Map = match super::read_file(&path).map_err(fail)? {
            Some(plain) => serde_json::from_slice(&plain).unwrap_or_else(|_| {
                log::warn!("private secrets file unreadable, started anew");
                Map::new()
            }),
            None => Map::new(),
        };
        let (value, changed) = f(&mut map)?;
        if changed {
            let plain = serde_json::to_vec(&map).map_err(|e| Error::Failed(e.to_string()))?;
            super::write_file(&path, &plain).map_err(fail)?;
        }
        drop(lock);
        Ok(value)
    }
}

/// Windows DPAPI (CryptProtectData), bound to the current Windows user.
#[cfg(windows)]
mod dpapi {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData,
    };

    /// Another program of this user calling DPAPI without it cannot open
    /// the files.
    const ENTROPY: &[u8] = b"Aurora Viewer private store v1";

    fn blob(data: &[u8]) -> CRYPT_INTEGER_BLOB {
        CRYPT_INTEGER_BLOB {
            cbData: data.len() as u32,
            pbData: data.as_ptr() as *mut u8,
        }
    }

    /// The output blob copied out and freed (its plain bytes wiped first
    /// when `wipe`).
    fn take(out: CRYPT_INTEGER_BLOB, wipe: bool) -> Vec<u8> {
        // SAFETY: DPAPI returned a LocalAlloc'd buffer of cbData bytes.
        unsafe {
            let bytes = std::slice::from_raw_parts_mut(out.pbData, out.cbData as usize);
            let copy = bytes.to_vec();
            if wipe {
                bytes.iter_mut().for_each(|b| std::ptr::write_volatile(b, 0));
            }
            LocalFree(out.pbData.cast());
            copy
        }
    }

    pub fn protect(plain: &[u8]) -> std::io::Result<Vec<u8>> {
        let input = blob(plain);
        let entropy = blob(ENTROPY);
        let mut out = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: std::ptr::null_mut(),
        };
        // SAFETY: the blobs point at live slices for the call; `out` is
        // written by the call.
        let ok = unsafe {
            CryptProtectData(
                &input,
                std::ptr::null(),
                &entropy,
                std::ptr::null(),
                std::ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out,
            )
        };
        if ok == 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(take(out, false))
    }

    pub fn unprotect(sealed: &[u8]) -> Option<Vec<u8>> {
        let input = blob(sealed);
        let entropy = blob(ENTROPY);
        let mut out = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: std::ptr::null_mut(),
        };
        // SAFETY: as in `protect`.
        let ok = unsafe {
            CryptUnprotectData(
                &input,
                std::ptr::null_mut(),
                &entropy,
                std::ptr::null(),
                std::ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out,
            )
        };
        (ok != 0).then(|| take(out, true))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_files_of_earlier_builds_still_open_and_sealed_ones_round_trip() {
        assert_eq!(open(b"[]").as_deref(), Some(&b"[]"[..]));
        let sealed = seal(b"[1,2]").unwrap();
        assert_eq!(open(&sealed).as_deref(), Some(&b"[1,2]"[..]));
        if cfg!(windows) {
            assert!(sealed.starts_with(MAGIC));
            assert!(!sealed.windows(5).any(|w| w == b"[1,2]"));
        }
    }
}
