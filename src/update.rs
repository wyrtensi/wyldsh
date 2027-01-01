//! Explicit opt-in self-updater (`wyldsh update [--check]`).
//!
//! Security & reliability invariants:
//! - Strictly opt-in via `wyldsh update [--check]` (zero background network calls).
//! - Enforces `SsrfPolicy::Strict` + live env/WinINET proxy support via `web::client_for_strict_url`.
//! - Pins HTTPS downloads strictly to official GitHub release hosts on every hop/redirect.
//! - Verifies downloaded binary SHA-256 against `SHA256SUMS.txt` via Windows CNG (`hash_ops`)
//!   BEFORE swapping the live executable.
//! - Refuses to overwrite dev build trees (`target\debug`, `target\release`) or package-manager
//!   managed paths (`scoop`, `winget`, `WindowsApps`).
//! - Performs Windows rename-while-running atomic swap (`exe -> exe.old.<pid>`, `tmp -> exe`)
//!   with automatic rollback on failure, and sweeps leftover `.old.*`/`.tmp.*` files.

use std::collections::HashMap;
use std::ffi::OsString;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;

use reqwest::header::{ACCEPT, AUTHORIZATION, LOCATION};
use reqwest::{StatusCode, Url};
use serde::Deserialize;

use crate::{hash_ops, web};

const RELEASES_LATEST_URL: &str = "https://api.github.com/repos/wyrtensi/wyldsh/releases/latest";
const MAX_METADATA_BYTES: usize = 512 * 1024;
const MAX_BINARY_BYTES: usize = 64 * 1024 * 1024;
const MAX_REDIRECTS: usize = 5;
const UPDATE_TIMEOUT_SECS: u64 = 60;

#[derive(Deserialize)]
struct GithubRelease {
    tag_name: String,
    #[serde(default)]
    html_url: String,
    #[serde(default)]
    assets: Vec<GithubAsset>,
}

#[derive(Deserialize)]
struct GithubAsset {
    name: String,
    browser_download_url: String,
}

fn current_asset_name() -> Result<&'static str, String> {
    if cfg!(target_arch = "x86_64") {
        Ok("wyldsh-windows-x86_64.exe")
    } else if cfg!(target_arch = "aarch64") {
        Ok("wyldsh-windows-arm64.exe")
    } else {
        Err(format!(
            "unsupported CPU architecture '{}' for prebuilt Windows release assets",
            std::env::consts::ARCH
        ))
    }
}

fn is_pinned_github_url(url: &Url) -> bool {
    if url.scheme() != "https"
        || !url.username().is_empty()
        || url.password().is_some()
        || !matches!(url.port(), None | Some(443))
    {
        return false;
    }
    let Some(host) = url.host_str() else {
        return false;
    };
    let low = host.trim_end_matches('.').to_ascii_lowercase();
    match low.as_str() {
        "api.github.com" => url.path().starts_with("/repos/wyrtensi/wyldsh/"),
        "github.com" => url.path().starts_with("/wyrtensi/wyldsh/"),
        "release-assets.githubusercontent.com" | "objects.githubusercontent.com" => true,
        _ => false,
    }
}

fn parse_semver(raw: &str) -> Option<(u64, u64, u64)> {
    let trimmed = raw.trim().strip_prefix('v').unwrap_or(raw.trim());
    // Strip pre-release / build metadata only for checking strict stable releases:
    // reject pre-releases (`-rc.1`, `-beta`) from auto-updating stable builds.
    if trimmed.contains('-') {
        return None;
    }
    let core = trimmed.split('+').next().unwrap_or(trimmed);
    let mut parts = core.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next()?.parse::<u64>().ok()?;
    let patch = parts.next()?.parse::<u64>().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch))
}

fn parse_sha256_for_asset(sums_text: &str, asset_name: &str) -> Result<String, String> {
    let sums_text = sums_text.strip_prefix('\u{FEFF}').unwrap_or(sums_text);
    for raw_line in sums_text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.split_whitespace();
        let Some(hex) = parts.next() else { continue };
        let Some(name_raw) = parts.next() else { continue };
        let name = name_raw.trim_start_matches('*');
        if name.eq_ignore_ascii_case(asset_name) {
            if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(format!(
                    "invalid SHA-256 entry for '{asset_name}' in SHA256SUMS.txt"
                ));
            }
            return Ok(hex.to_ascii_lowercase());
        }
    }
    Err(format!(
        "SHA256SUMS.txt does not contain a checksum entry for '{asset_name}'"
    ))
}

fn check_updatable_exe_path(exe_path: &Path) -> Result<(), String> {
    let lower = exe_path
        .to_string_lossy()
        .to_ascii_lowercase()
        .replace('/', "\\");
    if lower.contains("\\target\\debug\\") || lower.contains("\\target\\release\\") {
        return Err(format!(
            "refusing to self-update a Cargo build artifact ({}). Install via `wyldsh install` or rebuild with `cargo build --release --locked`.",
            exe_path.display()
        ));
    }
    if lower.contains("\\scoop\\") {
        return Err(format!(
            "wyldsh appears to be managed by Scoop ({}). Run `scoop update wyldsh` instead.",
            exe_path.display()
        ));
    }
    if lower.contains("\\windowsapps\\") || lower.contains("\\winget\\") {
        return Err(format!(
            "wyldsh appears to be managed by winget/MSIX ({}). Run `winget upgrade wyldsh` instead.",
            exe_path.display()
        ));
    }
    Ok(())
}

/// Best-effort sweep of leftover `wyldsh.exe.old.<pid>` and `wyldsh.exe.tmp.<pid>` artifacts
/// next to `exe_path` (locked files still held by an older running MCP server are skipped safely).
/// Only all-digit PID suffixes belong to wyldsh; user backups such as `wyldsh.exe.old.backup` stay.
pub(crate) fn cleanup_stale_exe_artifacts(exe_path: &Path) {
    let Some(dir) = exe_path.parent() else {
        return;
    };
    let Some(stem_file) = exe_path.file_name().and_then(|n| n.to_str()) else {
        return;
    };
    let prefix_old = format!("{}.old.", stem_file.to_ascii_lowercase());
    let prefix_tmp = format!("{}.tmp.", stem_file.to_ascii_lowercase());
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    for entry in rd.flatten() {
        let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
        let is_old = name.strip_prefix(&prefix_old);
        let is_tmp = name.strip_prefix(&prefix_tmp);
        if let Some(s) = is_old.or(is_tmp) {
            if !s.is_empty()
                && s.bytes()
                    .all(|b| b.is_ascii_digit() || b == b'.' || b.is_ascii_hexdigit())
            {
                // Sweep `.old.*` under the update lock; only sweep `.tmp.*` older than 1 hour.
                let should_remove = is_old.is_some()
                    || entry
                        .metadata()
                        .ok()
                        .and_then(|m| m.modified().ok())
                        .and_then(|t| t.elapsed().ok())
                        .is_some_and(|age| age > Duration::from_secs(3600));
                if should_remove {
                    let _ = fs::remove_file(entry.path());
                }
            }
        }
    }
}

async fn pinned_get(
    url_str: &str,
    accept: &str,
    send_auth: bool,
    env: Option<&HashMap<OsString, OsString>>,
) -> Result<reqwest::Response, String> {
    let token = if send_auth {
        std::env::var("GITHUB_TOKEN")
            .ok()
            .or_else(|| std::env::var("GH_TOKEN").ok())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    } else {
        None
    };

    let mut cur_url = Url::parse(url_str).map_err(|e| format!("invalid URL '{url_str}': {e}"))?;
    let timeout = Duration::from_secs(UPDATE_TIMEOUT_SECS);
    for hops in 0..=MAX_REDIRECTS {
        if !is_pinned_github_url(&cur_url) {
            return Err(format!(
                "refusing non-GitHub update URL '{}'",
                cur_url.as_str()
            ));
        }
        let (client, proxy_cfg) = web::client_for_strict_url(cur_url.as_str(), env).await?;
        let mut req = client
            .get(cur_url.clone())
            .header(ACCEPT, accept)
            .timeout(timeout);
        // Only send GitHub auth token to api.github.com / github.com, never to redirected blob storage.
        if let Some(ref tok) = token {
            if matches!(
                cur_url.host_str().map(|h| h.to_ascii_lowercase()).as_deref(),
                Some("api.github.com" | "github.com")
            ) {
                req = req.header(AUTHORIZATION, format!("Bearer {tok}"));
            }
        }
        let resp = req
            .send()
            .await
            .map_err(|e| {
                let hint = web::send_hint(&e, &proxy_cfg);
                format!("request to {} failed: {e}{hint}", cur_url.as_str())
            })?;
        if resp.status().is_redirection() && resp.status() != StatusCode::NOT_MODIFIED {
            if hops >= MAX_REDIRECTS {
                return Err("too many redirects while fetching update".to_string());
            }
            let Some(loc) = resp.headers().get(LOCATION).and_then(|v| v.to_str().ok()) else {
                return Err("redirect missing Location header".to_string());
            };
            cur_url = cur_url
                .join(loc)
                .map_err(|e| format!("invalid redirect '{loc}': {e}"))?;
            continue;
        }
        if !resp.status().is_success() {
            return Err(format!(
                "GitHub returned HTTP {} for {}",
                resp.status().as_u16(),
                cur_url.as_str()
            ));
        }
        return Ok(resp);
    }
    Err("too many redirects while fetching update".to_string())
}

async fn read_bounded_bytes(mut resp: reqwest::Response, max_bytes: usize) -> Result<Vec<u8>, String> {
    let mut buf = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| format!("download read error: {e}"))?
    {
        if buf.len() + chunk.len() > max_bytes {
            return Err(format!("download exceeded safety cap ({max_bytes} bytes)"));
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

struct UpdateLockGuard {
    path: PathBuf,
}

impl Drop for UpdateLockGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

fn acquire_update_lock(exe_path: &Path) -> Result<UpdateLockGuard, String> {
    let mut lock_os = exe_path.as_os_str().to_os_string();
    lock_os.push(".update.lock");
    let lock_path = PathBuf::from(lock_os);
    // Reclaim stale lock older than 10 minutes.
    if let Ok(meta) = fs::symlink_metadata(&lock_path) {
        if meta.file_type().is_file() {
            if let Ok(age) = meta
                .modified()
                .and_then(|t| t.elapsed().map_err(|_| std::io::Error::other("time")))
            {
                if age > Duration::from_secs(600) {
                    let _ = fs::remove_file(&lock_path);
                }
            }
        }
    }
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&lock_path)
        .map_err(|e| {
            format!(
                "another wyldsh update may already be running (lock '{}'): {e}",
                lock_path.display()
            )
        })?;
    let _ = writeln!(f, "{}", std::process::id());
    Ok(UpdateLockGuard { path: lock_path })
}

async fn stream_download_and_hash(
    mut resp: reqwest::Response,
    dst: &Path,
    max_bytes: usize,
) -> Result<(usize, String), String> {
    use std::io::{Seek, SeekFrom};
    let mut file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(dst)
        .map_err(|e| format!("failed to create unique temp file '{}': {e}", dst.display()))?;
    let mut total = 0usize;
    loop {
        let chunk = match resp.chunk().await {
            Ok(Some(c)) => c,
            Ok(None) => break,
            Err(e) => {
                drop(file);
                let _ = fs::remove_file(dst);
                return Err(format!("download read error: {e}"));
            }
        };
        total = total
            .checked_add(chunk.len())
            .ok_or_else(|| "download size overflow".to_string())?;
        if total > max_bytes {
            drop(file);
            let _ = fs::remove_file(dst);
            return Err(format!("download exceeded safety cap ({max_bytes} bytes)"));
        }
        if let Err(e) = file.write_all(&chunk) {
            drop(file);
            let _ = fs::remove_file(dst);
            return Err(format!("failed writing temp file '{}': {e}", dst.display()));
        }
    }
    if let Err(e) = file
        .sync_all()
        .and_then(|()| file.seek(SeekFrom::Start(0)))
        .map(|_| ())
    {
        drop(file);
        let _ = fs::remove_file(dst);
        return Err(format!(
            "failed flushing/rewinding temp file '{}': {e}",
            dst.display()
        ));
    }
    // Hash from the already-open file handle to avoid close/reopen TOCTOU.
    let actual_sha = match hash_ops::sha256_reader(&mut file) {
        Ok(h) => h,
        Err(e) => {
            drop(file);
            let _ = fs::remove_file(dst);
            return Err(format!("failed to hash downloaded binary: {e}"));
        }
    };
    Ok((total, actual_sha))
}

fn replace_exe_atomic(tmp_exe: &Path, target_exe: &Path) -> Result<(), String> {
    let pid = std::process::id();
    let old_exe = target_exe.with_extension(format!("exe.old.{pid}"));
    let _ = fs::remove_file(&old_exe);

    let moved_old = if target_exe.exists() {
        if let Err(e) = fs::rename(target_exe, &old_exe) {
            return Err(format!(
                "failed to rotate existing binary '{}': {e}",
                target_exe.display()
            ));
        }
        true
    } else {
        false
    };

    if let Err(e) = fs::rename(tmp_exe, target_exe) {
        if moved_old {
            let _ = fs::rename(&old_exe, target_exe);
        }
        return Err(format!(
            "failed to install new binary '{}': {e}",
            target_exe.display()
        ));
    }

    if moved_old {
        let _ = fs::remove_file(&old_exe);
    }
    Ok(())
}

pub async fn run_update(check_only: bool) -> Result<String, String> {
    let current_str = env!("CARGO_PKG_VERSION");
    let current_ver = parse_semver(current_str)
        .ok_or_else(|| format!("invalid current package version '{current_str}'"))?;
    let exe_path = std::env::current_exe()
        .map_err(|e| format!("failed to locate current wyldsh executable: {e}"))?;
    // `--check` and package-managed binaries never touch files next to the executable.
    let updatable = check_updatable_exe_path(&exe_path);
    let _lock = if !check_only && updatable.is_ok() {
        let g = acquire_update_lock(&exe_path)?;
        cleanup_stale_exe_artifacts(&exe_path);
        Some(g)
    } else {
        None
    };

    let asset_name = current_asset_name()?;

    let rel_resp = pinned_get(
        RELEASES_LATEST_URL,
        "application/vnd.github+json",
        true,
        None,
    )
    .await?;
    let rel_bytes = read_bounded_bytes(rel_resp, MAX_METADATA_BYTES).await?;
    let release: GithubRelease = serde_json::from_slice(&rel_bytes)
        .map_err(|e| format!("failed to parse GitHub release metadata: {e}"))?;

    let latest_ver = parse_semver(&release.tag_name).ok_or_else(|| {
        format!(
            "latest release tag '{}' is not a stable semver version",
            release.tag_name
        )
    })?;
    let latest_clean = release.tag_name.trim().trim_start_matches('v');

    if latest_ver <= current_ver {
        return Ok(format!(
            "wyldsh v{current_str} is already up to date (latest: v{latest_clean}).\n"
        ));
    }

    if check_only {
        let link = if release.html_url.is_empty() {
            format!("https://github.com/wyrtensi/wyldsh/releases/tag/{}", release.tag_name)
        } else {
            release.html_url
        };
        return Ok(format!(
            "Update available: wyldsh v{current_str} -> v{latest_clean}\nRelease: {link}\nRun `wyldsh update` to download, verify SHA-256, and replace the binary.\n"
        ));
    }

    updatable?;

    let sums_asset = release
        .assets
        .iter()
        .find(|a| a.name.eq_ignore_ascii_case("SHA256SUMS.txt"))
        .ok_or_else(|| {
            format!(
                "release {} is missing required SHA256SUMS.txt — refusing unverified update",
                release.tag_name
            )
        })?;
    let bin_asset = release
        .assets
        .iter()
        .find(|a| a.name.eq_ignore_ascii_case(asset_name))
        .ok_or_else(|| {
            format!(
                "release {} does not include asset '{asset_name}'",
                release.tag_name
            )
        })?;

    let sums_resp = pinned_get(&sums_asset.browser_download_url, "text/plain", false, None).await?;
    let sums_bytes = read_bounded_bytes(sums_resp, MAX_METADATA_BYTES).await?;
    let sums_text = String::from_utf8(sums_bytes)
        .map_err(|_| "SHA256SUMS.txt is not valid UTF-8".to_string())?;
    let expected_sha = parse_sha256_for_asset(&sums_text, asset_name)?;

    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let mut tmp_name = exe_path.as_os_str().to_os_string();
    tmp_name.push(format!(".tmp.{}.{:x}", std::process::id(), nonce));
    let tmp_exe = PathBuf::from(tmp_name);

    let bin_resp = pinned_get(
        &bin_asset.browser_download_url,
        "application/octet-stream",
        false,
        None,
    )
    .await?;
    let (dl_bytes, actual_sha) =
        stream_download_and_hash(bin_resp, &tmp_exe, MAX_BINARY_BYTES).await?;
    if !actual_sha.eq_ignore_ascii_case(&expected_sha) {
        let _ = fs::remove_file(&tmp_exe);
        return Err(format!(
            "SHA-256 verification failed for {asset_name} (expected {expected_sha}, got {actual_sha}) — aborted without modifying {}",
            exe_path.display()
        ));
    }

    if let Err(e) = replace_exe_atomic(&tmp_exe, &exe_path) {
        let _ = fs::remove_file(&tmp_exe);
        return Err(e);
    }
    cleanup_stale_exe_artifacts(&exe_path);
    let repairs = crate::install::repair_known_bad_configs();
    let repair_note = if repairs.is_empty() {
        String::new()
    } else {
        format!("{}\n", repairs.join("\n"))
    };

    Ok(format!(
        "Updated wyldsh v{current_str} -> v{latest_clean} ({dl_bytes} bytes, SHA-256 verified: {actual_sha})\nBinary: {}\n{repair_note}Note: restart any running MCP clients/sessions to load the updated binary.\n",
        exe_path.display()
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn semver_pinned_hosts_sha256sums_and_managed_paths() {
        assert_eq!(parse_semver("v1.4.2"), Some((1, 4, 2)));
        assert_eq!(parse_semver("1.5.0"), Some((1, 5, 0)));
        assert!(parse_semver("v1.5.0") > parse_semver("v1.4.2"));
        assert_eq!(parse_semver("v1.5.0-rc.1"), None);

        assert!(is_pinned_github_url(&Url::parse(RELEASES_LATEST_URL).unwrap()));
        assert!(is_pinned_github_url(
            &Url::parse("https://release-assets.githubusercontent.com/wyldsh.exe").unwrap()
        ));
        assert!(!is_pinned_github_url(
            &Url::parse("http://api.github.com/repos/wyrtensi/wyldsh/releases/latest").unwrap()
        ));
        assert!(!is_pinned_github_url(
            &Url::parse("https://evil.example.com/wyldsh.exe").unwrap()
        ));
        assert!(!is_pinned_github_url(
            &Url::parse("https://user@api.github.com/repos/wyrtensi/wyldsh/releases/latest").unwrap()
        ));
        assert!(!is_pinned_github_url(
            &Url::parse("https://api.github.com:8443/repos/wyrtensi/wyldsh/releases/latest").unwrap()
        ));
        assert!(!is_pinned_github_url(
            &Url::parse("https://api.github.com/repos/other/repo/releases/latest").unwrap()
        ));
        assert!(is_pinned_github_url(
            &Url::parse("https://github.com/wyrtensi/wyldsh/releases/download/v2.0.0/wyldsh.exe").unwrap()
        ));
        assert!(!is_pinned_github_url(
            &Url::parse("https://github.com/other/repo/releases/download/v2.0.0/wyldsh.exe").unwrap()
        ));
    }

    #[tokio::test]
    async fn a_proxy_that_wants_a_login_is_named() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy = format!("http://bob:canary@{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let (mut sock, _) = listener.accept().await.unwrap();
            let _ = sock.read(&mut [0u8; 1024]).await;
            let _ = sock.write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n").await;
        });
        let env = HashMap::from([("HTTPS_PROXY".into(), proxy.into())]);
        let err = pinned_get(RELEASES_LATEST_URL, "*/*", false, Some(&env)).await.unwrap_err();
        assert!(err.contains("HTTP 407") && err.contains("HTTPS_PROXY"), "{err}");
        assert!(!err.contains("canary"), "{err}");

        let sha_good = "a".repeat(64);
        let sums = format!(
            "{sha_good}  wyldsh-windows-x86_64.exe\n{}  wyldsh-windows-arm64.exe\n",
            "b".repeat(64)
        );
        assert_eq!(
            parse_sha256_for_asset(&sums, "wyldsh-windows-x86_64.exe").unwrap(),
            sha_good
        );
        assert!(parse_sha256_for_asset(&sums, "missing.exe").is_err());

        assert!(check_updatable_exe_path(Path::new(r"C:\repo\target\release\wyldsh.exe")).is_err());
        assert!(check_updatable_exe_path(Path::new(r"C:\Users\u\scoop\apps\wyldsh\wyldsh.exe")).is_err());
        assert!(check_updatable_exe_path(Path::new(r"C:\Users\u\AppData\Local\Microsoft\WindowsApps\wyldsh.exe")).is_err());
        assert!(check_updatable_exe_path(Path::new(r"C:\Users\u\AppData\Local\wyldsh\wyldsh.exe")).is_ok());
    }

    #[test]
    fn replace_exe_atomic_swaps_and_cleans_stale_artifacts() {
        let dir = std::env::temp_dir().join(format!("wyldsh_update_swap_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let target = dir.join("wyldsh.exe");
        let tmp = dir.join("wyldsh.exe.tmp.999");
        let stale_old = dir.join("wyldsh.exe.old.123");
        let keep_backup = dir.join("wyldsh.exe.old.backup");
        let keep_binary = dir.join("wyldsh.exe.tmp.wyldsh.exe");
        let keep_other = dir.join("other.txt");
        fs::write(&target, b"old_bin").unwrap();
        fs::write(&tmp, b"new_bin").unwrap();
        fs::write(&stale_old, b"stale").unwrap();
        fs::write(&keep_backup, b"backup").unwrap();
        fs::write(&keep_binary, b"binary").unwrap();
        fs::write(&keep_other, b"keep").unwrap();

        replace_exe_atomic(&tmp, &target).unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"new_bin");
        assert!(!tmp.exists());

        cleanup_stale_exe_artifacts(&target);
        assert!(!stale_old.exists(), "stale .old.* artifact must be swept");
        assert!(
            keep_backup.exists() && keep_binary.exists(),
            "only PID suffixes belong to wyldsh"
        );
        assert!(keep_other.exists(), "unrelated files must remain untouched");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn parse_sha256_for_asset_strips_utf8_bom() {
        let hex = "a".repeat(64);
        let sums = format!("\u{FEFF}{hex}  wyldsh-windows-x86_64.exe\n");
        let parsed = parse_sha256_for_asset(&sums, "wyldsh-windows-x86_64.exe").unwrap();
        assert_eq!(parsed, hex);
    }
}
