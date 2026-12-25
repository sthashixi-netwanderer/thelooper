use std::io;

#[cfg(any(windows, target_os = "macos"))]
pub(super) fn read() -> io::Result<String> {
    // The installer protects this directory and writes the console user's
    // identity. Never infer it from the account running the service.
    let path = std::env::current_exe()?.with_file_name("owner");
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::fs::MetadataExt;
        let metadata = path.symlink_metadata()?;
        if !metadata.is_file() || metadata.uid() != 0 || metadata.mode() & 0o022 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "unsafe owner file",
            ));
        }
    }
    std::fs::read_to_string(path)
}

fn decimal(text: &str) -> Option<u32> {
    if !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

#[cfg(any(windows, test))]
pub(super) fn windows_sid(text: &str) -> io::Result<&str> {
    // Only SAM/domain and Entra account SIDs. This string goes into SDDL.
    let sid = text.trim_ascii_end();
    let suffix = sid
        .strip_prefix("S-1-5-21-")
        .or_else(|| sid.strip_prefix("S-1-12-1-"));
    if let Some(suffix) = suffix {
        let mut fields = suffix.split('-');
        if (0..4).all(|_| fields.next().and_then(decimal).is_some()) && fields.next().is_none() {
            return Ok(sid);
        }
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid owner SID",
    ))
}

#[cfg(any(target_os = "macos", test))]
pub(super) fn mac_uid(text: &str) -> io::Result<u32> {
    decimal(text.trim_ascii_end())
        .filter(|&uid| uid != 0 && uid != u32::MAX)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid owner UID"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_account_sids_but_never_an_alias_or_extra_ace() {
        for sid in ["S-1-5-21-123-456-789-1001", "S-1-12-1-123-456-789-7890"] {
            assert_eq!(windows_sid(&format!("{sid}\r\n")).unwrap(), sid);
        }
        for bad in [
            "WD",
            "S-1-1-0",
            "S-1-5-21-123-456-789-1001)(A;;GA;;;WD",
            "S-1-5-21-123-456-789-1001\0",
            "S-1-5-21-123-456-789-4294967296",
            "S-1-5-21-123-456-789-",
        ] {
            assert!(windows_sid(bad).is_err(), "accepted {bad:?}");
        }
    }

    #[test]
    fn requires_one_non_root_uid_and_excludes_chown_sentinel() {
        assert_eq!(mac_uid("501\n").unwrap(), 501);
        for bad in [
            "",
            "0",
            "-1",
            "+501",
            "501\n502",
            "4294967295",
            "4294967296",
        ] {
            assert!(mac_uid(bad).is_err(), "accepted {bad:?}");
        }
    }
}
