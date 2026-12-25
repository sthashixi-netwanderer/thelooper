//! Persistent settings (`/etc/thelooper/config.toml`).
//!
//! The same file survives upgrades and is read at every daemon start. Writes
//! are atomic (temp file + rename) and mode 0644.

use std::path::Path;
use thelooper_proto::{Settings, is_valid_country_code, normalize_country};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("cannot read config: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid config: {0}")]
    Parse(String),
    #[error("invalid setting: {0}")]
    Invalid(String),
}

/// Validate and normalize settings in place (country codes are stored as
/// lowercase two-letter codes or `None`).
pub fn normalize_settings(settings: &mut Settings) -> Result<(), ConfigError> {
    if let Some(cc) = settings.exit_country.clone() {
        match normalize_country(&cc) {
            Ok(normalized) => settings.exit_country = normalized,
            Err(e) => return Err(ConfigError::Invalid(e)),
        }
    }
    if let Some(cc) = &settings.exit_country
        && !is_valid_country_code(cc)
    {
        return Err(ConfigError::Invalid(format!("invalid exit country {cc:?}")));
    }
    Ok(())
}

/// Load settings from `path`. A missing file yields defaults.
pub fn load_settings(path: &Path) -> Result<Settings, ConfigError> {
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Settings::default()),
        Err(e) => return Err(ConfigError::Io(e)),
    };
    let mut settings: Settings =
        toml::from_str(&text).map_err(|e| ConfigError::Parse(e.to_string()))?;
    normalize_settings(&mut settings)?;
    Ok(settings)
}

/// Serialize settings to TOML.
pub fn render_settings(settings: &Settings) -> Result<String, ConfigError> {
    let mut s = settings.clone();
    normalize_settings(&mut s)?;
    let body = toml::to_string(&s).map_err(|e| ConfigError::Parse(e.to_string()))?;
    Ok(format!(
        "# TheLooper settings (managed by the daemon)\n{body}"
    ))
}

/// Atomically write settings to `path` with mode 0644.
pub fn save_settings(path: &Path, settings: &Settings) -> Result<(), ConfigError> {
    let text = render_settings(settings)?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("toml.tmp");
    std::fs::write(&tmp, text.as_bytes())?;
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o644))?;
    }
    std::fs::rename(&tmp, path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn missing_file_is_defaults() {
        let dir = TempDir::new().unwrap();
        let s = load_settings(&dir.path().join("config.toml")).unwrap();
        assert_eq!(s, Settings::default());
    }

    #[test]
    fn save_and_load_roundtrip() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("etc/thelooper/config.toml");
        let s = Settings {
            exit_country: Some("de".into()),
            allow_dhcp: false,
            auto_reconnect: true,
            auto_connect: true,
        };
        save_settings(&path, &s).unwrap();
        let loaded = load_settings(&path).unwrap();
        assert_eq!(loaded, s);
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.starts_with("# TheLooper settings"));
        assert!(text.contains("exit_country = \"de\""));
        assert!(text.contains("allow_dhcp = false"));
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o644
        );
    }

    #[test]
    fn partial_file_uses_defaults_and_normalizes_country() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("config.toml");
        std::fs::write(&path, "exit_country = \"DE\"\nallow_dhcp = false\n").unwrap();
        let s = load_settings(&path).unwrap();
        assert_eq!(s.exit_country.as_deref(), Some("de"));
        assert!(!s.allow_dhcp);
        assert!(s.auto_reconnect);
        assert!(!s.auto_connect);

        std::fs::write(&path, "exit_country = \"any\"\n").unwrap();
        assert_eq!(load_settings(&path).unwrap().exit_country, None);
    }

    #[test]
    fn invalid_country_rejected() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("config.toml");
        for bad in ["deu", "d1", "ExitNodes {us}", ""] {
            if bad.is_empty() {
                continue;
            }
            std::fs::write(&path, format!("exit_country = \"{bad}\"\n")).unwrap();
            assert!(
                matches!(load_settings(&path), Err(ConfigError::Invalid(_))),
                "bad {bad:?}"
            );
        }
        std::fs::write(&path, "exit_country = 12\n").unwrap();
        assert!(matches!(load_settings(&path), Err(ConfigError::Parse(_))));
    }

    #[test]
    fn save_rejects_invalid_country_without_touching_existing_file() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("config.toml");
        let good = Settings::default();
        save_settings(&path, &good).unwrap();
        let bad = Settings {
            exit_country: Some("de\nUser root".into()),
            ..Settings::default()
        };
        assert!(save_settings(&path, &bad).is_err());
        assert_eq!(load_settings(&path).unwrap(), good);
    }
}
