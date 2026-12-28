//! Data directory and the DPAPI-encrypted access token.

use std::path::{Path, PathBuf};

use windows_sys::Win32::Foundation::LocalFree;
use windows_sys::Win32::Security::Cryptography::{
    CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData,
};
use zeroize::Zeroizing;

use crate::Result;
use crate::secret::Secret;

/// Ties the blob to this program; not a secret.
const ENTROPY: &[u8] = b"quietvpn access token v1";

pub fn data_dir() -> Result<PathBuf> {
    let base = std::env::var_os("LOCALAPPDATA").ok_or("LOCALAPPDATA is not set")?;
    let dir = PathBuf::from(base).join("quietvpn");
    std::fs::create_dir_all(&dir).map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    Ok(dir)
}

fn token_path() -> Result<PathBuf> {
    Ok(data_dir()?.join("token.dpapi"))
}

/// Accepts the token as pasted or piped. Rejects anything that could not be sent in a header.
pub fn parse_token(input: &str) -> Result<Secret> {
    let token = input.trim_start_matches('\u{feff}').trim();
    if token.is_empty() {
        return Err("no access token on stdin".into());
    }
    if token.len() > 512 || !token.bytes().all(|b| b.is_ascii_graphic()) {
        return Err("that does not look like an access token".into());
    }
    Ok(Secret::new(token.to_owned()))
}

pub fn save_token(token: &Secret) -> Result<()> {
    write_protected(&token_path()?, token.expose().as_bytes())
}

pub fn load_token() -> Result<Secret> {
    let path = token_path()?;
    if !path.exists() {
        return Err("not logged in (run `quietvpn login`)".into());
    }
    let plain = read_protected(&path)?;
    let text = std::str::from_utf8(&plain).map_err(|_| "stored token is corrupt")?;
    parse_token(text)
}

/// Whether a token is stored, without reading it.
pub fn has_token() -> bool {
    token_path().is_ok_and(|p| p.exists())
}

/// Returns false if there was nothing to remove.
pub fn delete_token() -> Result<bool> {
    match std::fs::remove_file(token_path()?) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(format!("cannot delete the stored token: {e}")),
    }
}

fn write_protected(path: &Path, plain: &[u8]) -> Result<()> {
    let sealed = dpapi(plain, true)?;
    std::fs::write(path, sealed.as_slice()).map_err(|e| format!("cannot write token: {e}"))
}

fn read_protected(path: &Path) -> Result<Zeroizing<Vec<u8>>> {
    let sealed = std::fs::read(path).map_err(|e| format!("cannot read token: {e}"))?;
    dpapi(&sealed, false)
}

/// DPAPI in the current user's scope.
fn dpapi(input: &[u8], protect: bool) -> Result<Zeroizing<Vec<u8>>> {
    let blob = |b: &[u8]| CRYPT_INTEGER_BLOB {
        cbData: b.len() as u32,
        pbData: b.as_ptr().cast_mut(),
    };
    let (data, entropy) = (blob(input), blob(ENTROPY));
    let mut out = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: std::ptr::null_mut(),
    };
    // SAFETY: input blobs outlive the call and are not written to; `out` is
    // allocated by the call and released below.
    unsafe {
        let ok = if protect {
            CryptProtectData(
                &data,
                std::ptr::null(),
                &entropy,
                std::ptr::null(),
                std::ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out,
            )
        } else {
            CryptUnprotectData(
                &data,
                std::ptr::null_mut(),
                &entropy,
                std::ptr::null(),
                std::ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out,
            )
        };
        if ok == 0 {
            let err = std::io::Error::last_os_error();
            return Err(format!("Windows data protection failed: {err}"));
        }
        let bytes = std::slice::from_raw_parts_mut(out.pbData, out.cbData as usize);
        let copy = Zeroizing::new(bytes.to_vec());
        zeroize::Zeroize::zeroize(bytes);
        LocalFree(out.pbData.cast());
        Ok(copy)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_is_trimmed_and_checked() {
        assert_eq!(
            parse_token("\u{feff}abc123\r\n").unwrap().expose(),
            "abc123"
        );
        assert!(parse_token("  \n").is_err());
        assert!(parse_token("abc def").is_err());
        assert!(parse_token("abc\r\nX-Evil: 1").is_err());
    }

    #[test]
    fn dpapi_round_trip() {
        let sealed = dpapi(b"not a real token", true).unwrap();
        assert!(!sealed.windows(8).any(|w| w == b"not a re"));
        assert_eq!(
            dpapi(&sealed, false).unwrap().as_slice(),
            b"not a real token"
        );
    }
}
