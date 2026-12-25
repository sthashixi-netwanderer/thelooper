//! Egress verification: asks check.torproject.org through the *transparent*
//! system path (no proxy environment variables) and reports whether the
//! observable IP is a Tor exit.
//!
//! We deliberately shell out to `curl` (fixed absolute path, argv array, clean
//! environment) instead of pulling an HTTP/TLS stack into the daemon.

use std::path::{Path, PathBuf};
use std::time::Duration;
use thelooper_proto::{VERIFY_URL, VerifyMode, VerifyResult};

pub const CURL_BIN: &str = "/usr/bin/curl";
/// Hard timeout for the whole verification request (curl itself is told 15 s).
pub const VERIFY_TIMEOUT: Duration = Duration::from_secs(20);

/// Parse the JSON body returned by `check.torproject.org/api/ip`.
///
/// Known shape: `{"IsTor":true,"IP":"185.220.101.1"}` (newer deployments may
/// omit or reorder keys, so we look them up by name).
pub fn parse_verify_body(body: &str) -> Result<(bool, String), String> {
    let value: serde_json::Value = serde_json::from_str(body.trim())
        .map_err(|e| format!("check.torproject.org returned invalid JSON: {e}"))?;
    let is_tor = value
        .get("IsTor")
        .and_then(|v| v.as_bool())
        .or_else(|| value.get("is_tor").and_then(|v| v.as_bool()))
        .ok_or_else(|| "verify response has no IsTor field".to_string())?;
    let ip = value
        .get("IP")
        .and_then(|v| v.as_str())
        .or_else(|| value.get("ip").and_then(|v| v.as_str()))
        .map(str::trim)
        .and_then(|s| s.parse::<std::net::IpAddr>().ok())
        .ok_or_else(|| "verify response has no valid IP field".to_string())?;
    Ok((is_tor, ip.to_string()))
}

/// Run the verification request. `mode` records how the request was sent (the
/// caller knows whether the firewall is armed).
pub async fn check(curl_bin: &Path, mode: VerifyMode) -> Result<VerifyResult, String> {
    let mut cmd = tokio::process::Command::new(curl_bin);
    cmd.arg("--disable"); // ignore .curlrc, including proxy and output directives
    if mode == VerifyMode::Transparent {
        cmd.arg("--ipv4");
    }
    cmd.args(["-fsS", "--max-time", "15", "--noproxy", "*", VERIFY_URL])
        .env_clear()
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    let fut = cmd.output();
    let out = match tokio::time::timeout(VERIFY_TIMEOUT, fut).await {
        Err(_) => {
            return Err(format!(
                "verification timed out after {} s",
                VERIFY_TIMEOUT.as_secs()
            ));
        }
        Ok(Err(e)) => return Err(format!("cannot run {}: {e}", curl_bin.display())),
        Ok(Ok(out)) => out,
    };
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let stderr = stderr.trim();
        let detail = if stderr.is_empty() {
            format!("exit status {}", out.status)
        } else {
            format!("exit status {}: {stderr}", out.status)
        };
        return Err(format!("verification request failed ({detail})"));
    }
    let body = String::from_utf8_lossy(&out.stdout);
    let (is_tor, ip) = parse_verify_body(&body)?;
    Ok(VerifyResult {
        ip,
        is_tor,
        mode,
        country: None,
    })
}

/// Default curl path helper.
pub fn default_curl() -> PathBuf {
    thelooper_proto::system_curl()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use tempfile::TempDir;

    #[test]
    fn parses_known_body() {
        assert_eq!(
            parse_verify_body(r#"{"IsTor":true,"IP":"185.220.101.1"}"#).unwrap(),
            (true, "185.220.101.1".to_string())
        );
        assert_eq!(
            parse_verify_body("{\n  \"IP\": \"104.28.239.8\",\n  \"IsTor\": false\n}\n").unwrap(),
            (false, "104.28.239.8".to_string())
        );
        assert_eq!(
            parse_verify_body(r#"{"is_tor":true,"ip":"1.2.3.4"}"#).unwrap(),
            (true, "1.2.3.4".into())
        );
    }

    #[test]
    fn rejects_fake_ip_even_if_marked_tor() {
        assert!(parse_verify_body(r#"{"IsTor":true,"IP":"unknown"}"#).is_err());
    }

    #[test]
    fn rejects_bad_bodies() {
        for bad in [
            "",
            "not json",
            "{}",
            r#"{"IsTor":true}"#,
            r#"{"IP":"1.2.3.4"}"#,
            r#"{"IsTor":"yes","IP":"1.2.3.4"}"#,
            r#"{"IsTor":true,"IP":""}"#,
        ] {
            assert!(
                parse_verify_body(bad).is_err(),
                "body {bad:?} must be rejected"
            );
        }
    }

    #[tokio::test]
    async fn missing_curl_is_an_error() {
        let err = check(Path::new("/nonexistent/curl"), VerifyMode::Direct)
            .await
            .unwrap_err();
        assert!(err.contains("cannot run"));
    }

    #[cfg(unix)]
    fn fake_curl(dir: &TempDir, stdout: &str, exit_code: i32) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let path = dir.path().join("curl");
        let script = format!(
            "#!/bin/sh\necho \"$@\" > \"{args_file}\"\nprintf '%s' '{body}'\nexit {code}\n",
            args_file = dir.path().join("curl.args").display(),
            body = stdout.replace('\'', "'\\''"),
            code = exit_code
        );
        std::fs::write(&path, script).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn successful_check_invokes_curl_without_proxy_and_records_mode() {
        let dir = TempDir::new().unwrap();
        let curl = fake_curl(&dir, r#"{"IsTor":true,"IP":"45.12.34.56"}"#, 0);
        let res = check(&curl, VerifyMode::Transparent).await.unwrap();
        assert_eq!(
            res,
            VerifyResult {
                country: None,
                ip: "45.12.34.56".into(),
                is_tor: true,
                mode: VerifyMode::Transparent
            }
        );
        let args = std::fs::read_to_string(dir.path().join("curl.args")).unwrap();
        assert!(args.contains("--noproxy *"), "args were: {args}");
        assert!(args.contains("--max-time 15"));
        assert!(args.contains(VERIFY_URL));
        assert!(args.contains("-fsS"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn failed_curl_reports_error() {
        let dir = TempDir::new().unwrap();
        let curl = fake_curl(&dir, "", 7);
        let err = check(&curl, VerifyMode::Direct).await.unwrap_err();
        assert!(err.contains("verification request failed"));
        assert!(err.contains("exit status"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn invalid_json_from_curl_is_an_error() {
        let dir = TempDir::new().unwrap();
        let curl = fake_curl(&dir, "HTTP 503", 0);
        let err = check(&curl, VerifyMode::Direct).await.unwrap_err();
        assert!(err.contains("invalid JSON"));
    }
}
