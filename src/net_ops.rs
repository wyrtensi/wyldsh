//! Network & diagnostic built-ins: `http`, `tls`, and `dns`.
//!
//! - `http`: REST/JSON client built on `reqwest` + `web` SSRF/proxy guards + built-in `jq` filter.
//! - `tls`: Two-stage SChannel handshake + Win32 CryptoAPI X.509 certificate inspector.
//! - `dns`: Native Win32 `DnsQuery_W` resolver (`A`, `AAAA`, `CNAME`, `TXT`, `MX`, `NS`).

use std::collections::HashMap;
use std::ffi::{c_void, OsStr, OsString};
use std::io::{Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::path::Path;
use std::ptr::{null, null_mut};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use reqwest::header::{HeaderName, HeaderValue};
use reqwest::Method;
use windows_sys::Win32::Foundation::FILETIME;
use windows_sys::Win32::NetworkManagement::Dns::{
    DnsFree, DnsFreeRecordList, DnsQuery_W, DNS_QUERY_BYPASS_CACHE, DNS_RECORDA, DNS_RECORDW,
    DNS_TYPE_A, DNS_TYPE_AAAA, DNS_TYPE_CNAME, DNS_TYPE_MX, DNS_TYPE_NS, DNS_TYPE_TEXT,
};
use windows_sys::Win32::Security::Cryptography::{
    CertCreateCertificateContext, CertFreeCertificateContext, CertGetNameStringW,
    CERT_NAME_ISSUER_FLAG, CERT_NAME_SIMPLE_DISPLAY_TYPE, PKCS_7_ASN_ENCODING, X509_ASN_ENCODING,
};

use crate::args::{FlagSpec, ParseOptions, PosixArgParser};
use crate::builtins_code;
use crate::shell::{ExecCtx, PathAccess};
use crate::web::{self, HopRoute, SsrfPolicy};

const MAX_HTTP_BODY_BYTES: usize = 2 * 1024 * 1024;
const MAX_HTTP_REDIRECTS: usize = 5;

const HTTP_USAGE: &str = "\
Usage: http [METHOD] <url> [OPTIONS]
Methods: GET (default), POST, PUT, PATCH, DELETE, HEAD
Options:
  -X, --method M     Explicit HTTP method
  -H, --header K:V   Add request header (repeatable)
  -d, --data BODY    Request body string or @<file>
  --json BODY        JSON request body string or @<file> (sets Content-Type: application/json)
  -i, --include      Include HTTP status and response headers
  --jq EXPR          Filter JSON response using built-in jq
  --timeout MS       Request timeout in milliseconds (default 15000)
  --max-bytes N      Cap response body bytes (default 2097152)
  -h, --help         Show this help message\n";

const HTTP_FLAGS: &[FlagSpec] = &[
    FlagSpec::flag("help", Some('h'), Some("help")),
    FlagSpec::str("method", Some('X'), Some("method")),
    FlagSpec::str("header", Some('H'), Some("header")),
    FlagSpec::str("data", Some('d'), Some("data")),
    FlagSpec::str("json", None, Some("json")),
    FlagSpec::flag("include", Some('i'), Some("include")),
    FlagSpec::str("jq", None, Some("jq")),
    FlagSpec::u64_range("timeout", None, Some("timeout"), 100, 120_000),
    FlagSpec::usize_range("max_bytes", None, Some("max-bytes"), 1, 16 * 1024 * 1024),
];

fn is_http_method_token(tok: &str) -> bool {
    matches!(
        tok.to_ascii_uppercase().as_str(),
        "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "HEAD" | "OPTIONS"
    )
}

fn load_body_arg(raw: &str, cwd: &Path, ctx: &ExecCtx) -> Result<Vec<u8>, String> {
    if let Some(file_arg) = raw.strip_prefix('@') {
        let resolved = ctx.resolve_path(cwd, file_arg, PathAccess::Read)?;
        if let Ok(meta) = std::fs::metadata(&resolved) {
            if meta.len() > 8 * 1024 * 1024 {
                return Err(format!("http: request body file '{file_arg}' exceeds 8 MiB"));
            }
        }
        let bytes = std::fs::read(&resolved)
            .map_err(|e| format!("http: failed reading body file '{file_arg}': {e}"))?;
        if bytes.len() > 8 * 1024 * 1024 {
            return Err(format!("http: request body file '{file_arg}' exceeds 8 MiB"));
        }
        Ok(bytes)
    } else {
        Ok(raw.as_bytes().to_vec())
    }
}

pub(crate) async fn run_http_async(
    args: &[String],
    cwd: &Path,
    ctx: &ExecCtx,
    env: &HashMap<OsString, OsString>,
) -> (i32, String, String) {
    let parsed = match PosixArgParser::parse("http", HTTP_FLAGS, args, ParseOptions::default()) {
        Ok(p) => p,
        Err(msg) => return (2, String::new(), format!("{msg}\n")),
    };
    if parsed.has("help") {
        return (0, HTTP_USAGE.to_string(), String::new());
    }
    let pos = parsed.positionals();
    let (method_str, url_str) = if let Some(explicit) = parsed.last_str("method") {
        let Some(u) = pos.first() else {
            return (2, String::new(), "http: missing URL\n".to_string());
        };
        (explicit.to_ascii_uppercase(), u.clone())
    } else if pos.len() >= 2 && is_http_method_token(&pos[0]) {
        (pos[0].to_ascii_uppercase(), pos[1].clone())
    } else if let Some(u) = pos.first() {
        let default_m = if parsed.last_str("data").is_some() || parsed.last_str("json").is_some() {
            "POST"
        } else {
            "GET"
        };
        (default_m.to_string(), u.clone())
    } else {
        return (2, String::new(), format!("http: missing URL\n{HTTP_USAGE}"));
    };

    let method = match Method::from_bytes(method_str.as_bytes()) {
        Ok(m) => m,
        Err(_) => return (2, String::new(), format!("http: invalid method '{method_str}'\n")),
    };

    let mut req_headers: Vec<(HeaderName, HeaderValue)> = Vec::new();
    let mut has_content_type = false;
    for raw_h in parsed.strs("header") {
        let Some((k, v)) = raw_h.split_once(':') else {
            return (
                2,
                String::new(),
                format!("http: invalid header '{raw_h}' (expected 'Key: Value')\n"),
            );
        };
        let Ok(name) = HeaderName::from_bytes(k.trim().as_bytes()) else {
            return (2, String::new(), format!("http: invalid header name '{}'\n", k.trim()));
        };
        let Ok(val) = HeaderValue::from_str(v.trim()) else {
            return (2, String::new(), format!("http: invalid header value for '{}'\n", k.trim()));
        };
        if name == reqwest::header::CONTENT_TYPE {
            has_content_type = true;
        }
        req_headers.push((name, val));
    }

    let body_bytes = if let Some(j) = parsed.last_str("json") {
        match load_body_arg(j, cwd, ctx) {
            Ok(b) => {
                if !has_content_type {
                    req_headers.push((
                        reqwest::header::CONTENT_TYPE,
                        HeaderValue::from_static("application/json"),
                    ));
                }
                Some(b)
            }
            Err(e) => return (1, String::new(), format!("{e}\n")),
        }
    } else if let Some(d) = parsed.last_str("data") {
        match load_body_arg(d, cwd, ctx) {
            Ok(b) => Some(b),
            Err(e) => return (1, String::new(), format!("{e}\n")),
        }
    } else {
        None
    };

    let include_headers = parsed.has("include");
    let jq_filter = parsed.last_str("jq").map(str::to_string);
    let timeout = Duration::from_millis(parsed.last_u64("timeout").unwrap_or(15_000));
    let max_bytes = parsed
        .last_usize("max_bytes")
        .unwrap_or(MAX_HTTP_BODY_BYTES);

    let t0 = Instant::now();
    let mut current_url = url_str;
    let mut current_method = method;
    let mut current_body = body_bytes;
    let mut origin_tuple: Option<(String, String, Option<u16>)> = None;

    for hop in 0..=MAX_HTTP_REDIRECTS {
        let policy = if hop == 0 {
            SsrfPolicy::LoopbackOnly
        } else if let Ok(parsed_u) = reqwest::Url::parse(&current_url) {
            let same_origin = origin_tuple.as_ref().is_some_and(|(sch, h, p)| {
                parsed_u.scheme().eq_ignore_ascii_case(sch)
                    && parsed_u
                        .host_str()
                        .is_some_and(|ch| ch.eq_ignore_ascii_case(h))
                    && parsed_u.port_or_known_default() == *p
            });
            if same_origin {
                SsrfPolicy::LoopbackOnly
            } else {
                SsrfPolicy::Strict
            }
        } else {
            SsrfPolicy::Strict
        };

        let (parsed_url, client) = match web::client_for_url_with_policy(&current_url, policy, Some(env)).await {
            Ok(v) => v,
            Err(e) => return (2, String::new(), format!("http: {e}\n")),
        };
        if hop == 0 {
            origin_tuple = parsed_url.host_str().map(|h| {
                (
                    parsed_url.scheme().to_ascii_lowercase(),
                    h.to_ascii_lowercase(),
                    parsed_url.port_or_known_default(),
                )
            });
        }

        let mut req = client.request(current_method.clone(), parsed_url.clone()).timeout(timeout);
        for (k, v) in &req_headers {
            // Strip sensitive auth headers on cross-origin redirect.
            if hop > 0
                && policy == SsrfPolicy::Strict
                && matches!(k.as_str(), "authorization" | "cookie" | "proxy-authorization")
            {
                continue;
            }
            req = req.header(k, v);
        }
        if let Some(ref b) = current_body {
            req = req.body(b.clone());
        }

        let mut resp = match req.send().await {
            Ok(r) => r,
            Err(e) => return (1, String::new(), format!("http: request failed: {e}\n")),
        };
        let status = resp.status();
        if status.is_redirection() && hop < MAX_HTTP_REDIRECTS {
            if let Some(loc) = resp.headers().get(reqwest::header::LOCATION).and_then(|v| v.to_str().ok()) {
                if let Ok(next_url) = parsed_url.join(loc) {
                    current_url = next_url.to_string();
                    if matches!(status.as_u16(), 301..=303) {
                        current_method = Method::GET;
                        current_body = None;
                    }
                    continue;
                }
            }
        }

        let elapsed = t0.elapsed().as_millis();
        let mut raw_bytes: Vec<u8> = Vec::new();
        let mut truncated = false;
        loop {
            match resp.chunk().await {
                Ok(Some(chunk)) => {
                    if raw_bytes.len() + chunk.len() > max_bytes {
                        let take = max_bytes.saturating_sub(raw_bytes.len());
                        raw_bytes.extend_from_slice(&chunk[..take]);
                        truncated = true;
                        break;
                    }
                    raw_bytes.extend_from_slice(&chunk);
                }
                Ok(None) => break,
                Err(e) => {
                    return (
                        1,
                        String::new(),
                        format!("http: error reading response stream: {e}\n"),
                    );
                }
            }
        }

        let mut out = String::new();
        if include_headers {
            out.push_str(&format!(
                "HTTP {} {} ({elapsed}ms)\n",
                status.as_u16(),
                status.canonical_reason().unwrap_or("")
            ));
            for (k, v) in resp.headers() {
                out.push_str(&format!("{}: {}\n", k.as_str(), v.to_str().unwrap_or("<binary>")));
            }
            out.push('\n');
        } else if !status.is_success() {
            out.push_str(&format!(
                "HTTP {} {} ({elapsed}ms)\n",
                status.as_u16(),
                status.canonical_reason().unwrap_or("")
            ));
        }

        let body_text = String::from_utf8_lossy(&raw_bytes);
        if let Some(ref expr) = jq_filter {
            match builtins_code::eval_jq_json_str(expr, &body_text, false, false, &ctx.stats.abort_flag) {
                Ok(rendered) => out.push_str(&rendered),
                Err(e) => return (3, out, format!("http --jq: {e}\n")),
            }
        } else if let Ok(val) = serde_json::from_str::<serde_json::Value>(&body_text) {
            if let Ok(pretty) = serde_json::to_string_pretty(&val) {
                out.push_str(&pretty);
                out.push('\n');
            } else {
                out.push_str(&body_text);
            }
        } else {
            out.push_str(&body_text);
            if !out.is_empty() && !out.ends_with('\n') {
                out.push('\n');
            }
        }
        if truncated {
            out.push_str(&format!("[http response capped at {max_bytes} bytes]\n"));
        }
        let exit_code = if status.is_success() { 0 } else { 1 };
        return (exit_code, out, String::new());
    }

    (1, String::new(), "http: too many redirects\n".to_string())
}

// ---------------------------------------------------------------------------
// `tls <host[:port]>` — two-stage SChannel handshake + Win32 CryptoAPI parser
// ---------------------------------------------------------------------------

fn filetime_to_unix_secs(ft: FILETIME) -> i64 {
    let ticks = ((ft.dwHighDateTime as u64) << 32) | (ft.dwLowDateTime as u64);
    // Windows FILETIME epoch: 1601-01-01; Unix epoch: 1970-01-01 -> 11644473600 seconds apart.
    (ticks / 10_000_000) as i64 - 11_644_473_600
}

fn format_unix_utc_date(secs: i64) -> String {
    // Civil calendar conversion (Howard Hinnant's algorithm, pure integer arithmetic).
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{min:02}:{sec:02}Z")
}

#[derive(Debug, Clone)]
pub(crate) struct ParsedCertSummary {
    pub subject: String,
    pub issuer: String,
    pub serial_hex: String,
    pub not_before_secs: i64,
    pub not_after_secs: i64,
}

pub(crate) fn parse_der_certificate_win32(der: &[u8]) -> Result<ParsedCertSummary, String> {
    if der.is_empty() {
        return Err("empty certificate DER payload".to_string());
    }
    unsafe {
        let ctx = CertCreateCertificateContext(
            X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
            der.as_ptr(),
            der.len() as u32,
        );
        if ctx.is_null() {
            return Err("CertCreateCertificateContext failed to parse X.509 DER".to_string());
        }

        let read_name = |flags: u32| -> String {
            let mut buf = [0u16; 512];
            let len = CertGetNameStringW(
                ctx,
                CERT_NAME_SIMPLE_DISPLAY_TYPE,
                flags,
                null(),
                buf.as_mut_ptr(),
                buf.len() as u32,
            );
            if len > 1 {
                String::from_utf16_lossy(&buf[..(len as usize - 1)])
            } else {
                String::new()
            }
        };

        let subject = read_name(0);
        let issuer = read_name(CERT_NAME_ISSUER_FLAG);
        let cert_info = (*ctx).pCertInfo;
        let (not_before_secs, not_after_secs, serial_hex) = if cert_info.is_null() {
            (0, 0, String::new())
        } else {
            let nb = filetime_to_unix_secs((*cert_info).NotBefore);
            let na = filetime_to_unix_secs((*cert_info).NotAfter);
            let sb = (*cert_info).SerialNumber;
            let serial = if !sb.pbData.is_null() && sb.cbData > 0 && sb.cbData <= 64 {
                let slice = std::slice::from_raw_parts(sb.pbData, sb.cbData as usize);
                // Windows stores serial numbers little-endian; reverse for canonical hex display.
                slice
                    .iter()
                    .rev()
                    .map(|b| format!("{b:02X}"))
                    .collect::<Vec<_>>()
                    .join(":")
            } else {
                String::new()
            };
            (nb, na, serial)
        };

        CertFreeCertificateContext(ctx);
        Ok(ParsedCertSummary {
            subject,
            issuer,
            serial_hex,
            not_before_secs,
            not_after_secs,
        })
    }
}

fn parse_host_port(raw: &str, default_port: u16) -> Result<(String, u16), String> {
    let trimmed = raw
        .trim()
        .strip_prefix("https://")
        .or_else(|| raw.trim().strip_prefix("http://"))
        .unwrap_or(raw.trim());
    let host_port = trimmed.split('/').next().unwrap_or(trimmed);
    if host_port.is_empty() {
        return Err("missing host".to_string());
    }
    if let Some(rest) = host_port.strip_prefix('[') {
        let Some((h, after)) = rest.split_once(']') else {
            return Err(format!("invalid IPv6 host '{raw}'"));
        };
        let port = if let Some(p_str) = after.strip_prefix(':') {
            p_str.parse::<u16>().map_err(|_| format!("invalid port '{p_str}'"))?
        } else {
            default_port
        };
        return Ok((h.to_string(), port));
    }
    if let Some((h, p_str)) = host_port.rsplit_once(':') {
        if !h.contains(':') {
            let port = p_str.parse::<u16>().map_err(|_| format!("invalid port '{p_str}'"))?;
            return Ok((h.to_string(), port));
        }
    }
    Ok((host_port.to_string(), default_port))
}

fn open_tcp_via_optional_proxy(
    host: &str,
    port: u16,
    route: &HopRoute,
    pinned_addrs: &[SocketAddr],
    timeout: Duration,
) -> Result<TcpStream, String> {
    match route {
        HopRoute::Proxy(proxy_uri) => {
            let pu = reqwest::Url::parse(proxy_uri)
                .map_err(|e| format!("invalid proxy URI '{proxy_uri}': {e}"))?;
            let phost = pu
                .host_str()
                .ok_or("proxy URI missing host")?
                .trim_matches(['[', ']']);
            let pport = pu.port_or_known_default().ok_or("proxy URI missing port")?;
            let addr: SocketAddr = (phost, pport)
                .to_socket_addrs()
                .map_err(|e| format!("proxy resolve failed: {e}"))?
                .next()
                .ok_or("proxy resolve returned no addresses")?;
            let mut stream =
                TcpStream::connect_timeout(&addr, timeout).map_err(|e| format!("proxy connect failed: {e}"))?;
            let _ = stream.set_read_timeout(Some(timeout));
            let _ = stream.set_write_timeout(Some(timeout));
            let connect_host = if host.contains(':') {
                format!("[{host}]")
            } else {
                host.to_string()
            };
            let req = format!("CONNECT {connect_host}:{port} HTTP/1.1\r\nHost: {connect_host}:{port}\r\n\r\n");
            stream
                .write_all(req.as_bytes())
                .map_err(|e| format!("proxy CONNECT write failed: {e}"))?;
            let mut resp_buf = [0u8; 8192];
            let mut total = 0usize;
            let mut found_end = false;
            while total < resp_buf.len() {
                let n = stream
                    .read(&mut resp_buf[total..])
                    .map_err(|e| format!("proxy CONNECT read failed: {e}"))?;
                if n == 0 {
                    break;
                }
                total += n;
                if resp_buf[..total].windows(4).any(|w| w == b"\r\n\r\n") {
                    found_end = true;
                    break;
                }
            }
            if !found_end {
                return Err("proxy CONNECT response headers incomplete or exceeded 8 KiB".to_string());
            }
            let head = String::from_utf8_lossy(&resp_buf[..total]);
            let status_line = head.lines().next().unwrap_or("");
            let status_code = status_line.split_whitespace().nth(1);
            if status_code != Some("200") {
                return Err(format!("proxy CONNECT rejected: {status_line}"));
            }
            Ok(stream)
        }
        HopRoute::Direct => {
            let mut last_err = None;
            for addr in pinned_addrs {
                match TcpStream::connect_timeout(addr, timeout) {
                    Ok(stream) => {
                        let _ = stream.set_read_timeout(Some(timeout));
                        let _ = stream.set_write_timeout(Some(timeout));
                        return Ok(stream);
                    }
                    Err(e) => last_err = Some(e),
                }
            }
            Err(match last_err {
                Some(e) => format!("TCP connect failed: {e}"),
                None => format!("no validated addresses resolved for '{host}'"),
            })
        }
    }
}

pub(crate) async fn run_tls_async(
    args: &[String],
    env: &HashMap<OsString, OsString>,
) -> (i32, String, String) {
    if args.is_empty() || args.iter().any(|a| a == "-h" || a == "--help") {
        return (
            0,
            "Usage: tls <host[:port]> [--timeout MS]\nInspects peer TLS certificate via SChannel + Win32 CryptoAPI.\n"
                .to_string(),
            String::new(),
        );
    }
    let mut target_arg: Option<String> = None;
    let mut timeout_ms: u64 = 10_000;
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--timeout" {
            if let Some(v) = args.get(i + 1) {
                timeout_ms = v.parse().unwrap_or(10_000).clamp(500, 60_000);
                i += 2;
                continue;
            }
        } else if !args[i].starts_with('-') && target_arg.is_none() {
            target_arg = Some(args[i].clone());
        }
        i += 1;
    }
    let Some(raw_target) = target_arg else {
        return (2, String::new(), "tls: missing <host[:port]>\n".to_string());
    };
    let (host, port) = match parse_host_port(&raw_target, 443) {
        Ok(hp) => hp,
        Err(e) => return (2, String::new(), format!("tls: {e}\n")),
    };
    let url_host = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.clone()
    };
    let probe_url = format!("https://{url_host}:{port}/");
    let (route, pinned_addrs) =
        match web::validate_and_route_url(&probe_url, SsrfPolicy::LoopbackOnly, Some(env)).await {
            Ok(r) => r,
            Err(e) => return (2, String::new(), format!("tls: {e}\n")),
        };

    let timeout = Duration::from_millis(timeout_ms);
    let host_owned = host.clone();
    let res = tokio::task::spawn_blocking(move || -> Result<String, String> {
        let t0 = Instant::now();
        // Stage 1: verified SChannel handshake.
        let tcp1 = open_tcp_via_optional_proxy(&host_owned, port, &route, &pinned_addrs, timeout)?;
        let verified_connector = native_tls::TlsConnector::new()
            .map_err(|e| format!("TLS connector init failed: {e}"))?;
        let (verified, verify_err, der_bytes) = match verified_connector.connect(&host_owned, tcp1) {
            Ok(tls_stream) => {
                let der = tls_stream
                    .peer_certificate()
                    .map_err(|e| format!("failed reading peer certificate: {e}"))?
                    .ok_or("server presented no certificate")?
                    .to_der()
                    .map_err(|e| format!("failed encoding peer certificate DER: {e}"))?;
                (true, None, der)
            }
            Err(first_err) => {
                // Stage 2: fallback insecure handshake so expired/self-signed/localhost certs
                // can still be inspected and reported cleanly.
                let tcp2 = open_tcp_via_optional_proxy(&host_owned, port, &route, &pinned_addrs, timeout)?;
                let mut builder = native_tls::TlsConnector::builder();
                builder.danger_accept_invalid_certs(true);
                builder.danger_accept_invalid_hostnames(true);
                let insecure_connector = builder
                    .build()
                    .map_err(|e| format!("insecure TLS connector init failed: {e}"))?;
                let tls_stream = insecure_connector
                    .connect(&host_owned, tcp2)
                    .map_err(|e| format!("TLS handshake failed: {first_err} (fallback: {e})"))?;
                let der = tls_stream
                    .peer_certificate()
                    .map_err(|e| format!("failed reading peer certificate: {e}"))?
                    .ok_or("server presented no certificate")?
                    .to_der()
                    .map_err(|e| format!("failed encoding peer certificate DER: {e}"))?;
                (false, Some(first_err.to_string()), der)
            }
        };

        let parsed = parse_der_certificate_win32(&der_bytes)?;
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64;
        let days_left = (parsed.not_after_secs - now_secs) / 86_400;
        let elapsed = t0.elapsed().as_millis();

        let mut out = String::new();
        out.push_str(&format!("Target:     {host_owned}:{port} ({elapsed}ms)\n"));
        if verified {
            out.push_str("Verified:   YES\n");
        } else {
            out.push_str(&format!(
                "Verified:   NO ({})\n",
                verify_err.unwrap_or_else(|| "untrusted".to_string())
            ));
        }
        out.push_str(&format!("Subject:    {}\n", parsed.subject));
        out.push_str(&format!("Issuer:     {}\n", parsed.issuer));
        if !parsed.serial_hex.is_empty() {
            out.push_str(&format!("Serial:     {}\n", parsed.serial_hex));
        }
        out.push_str(&format!(
            "NotBefore:  {}\n",
            format_unix_utc_date(parsed.not_before_secs)
        ));
        out.push_str(&format!(
            "NotAfter:   {} ({} days remaining)\n",
            format_unix_utc_date(parsed.not_after_secs),
            days_left
        ));
        Ok(out)
    })
    .await;

    match res {
        Ok(Ok(out)) => (0, out, String::new()),
        Ok(Err(e)) => (1, String::new(), format!("tls: {e}\n")),
        Err(e) => (1, String::new(), format!("tls: worker failed: {e}\n")),
    }
}

// ---------------------------------------------------------------------------
// `dns <host> [A|AAAA|CNAME|TXT|MX|NS]` — native Win32 DnsQuery_W
// ---------------------------------------------------------------------------

unsafe fn wide_ptr_to_string(ptr: *const u16) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    while len < 4096 && *ptr.add(len) != 0 {
        len += 1;
    }
    OsString::from_wide(std::slice::from_raw_parts(ptr, len))
        .to_string_lossy()
        .into_owned()
}

fn query_dns_type_win32(host: &str, qtype: u16, label: &str) -> Result<Vec<(String, u32, String)>, String> {
    let wide_host: Vec<u16> = OsStr::new(host)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let mut results_ptr: *mut DNS_RECORDW = null_mut();
    let status = unsafe {
        DnsQuery_W(
            wide_host.as_ptr(),
            qtype,
            DNS_QUERY_BYPASS_CACHE,
            null_mut(),
            (&mut results_ptr as *mut *mut DNS_RECORDW).cast::<*mut DNS_RECORDA>(),
            null_mut(),
        )
    };
    if status != 0 {
        // 9003 = DNS_ERROR_RCODE_NAME_ERROR (NXDOMAIN), 9501 = DNS_INFO_NO_RECORDS
        if status == 9501 {
            return Ok(Vec::new());
        }
        return Err(format!("DnsQuery_W({host}, {label}) failed with Win32 status {status}"));
    }

    let mut rows = Vec::new();
    let mut cur = results_ptr;
    unsafe {
        while !cur.is_null() {
            let rec = &*cur;
            let ttl = rec.dwTtl;
            match rec.wType as u32 {
                t if t == DNS_TYPE_A as u32 => {
                    let ip = Ipv4Addr::from(rec.Data.A.IpAddress.to_ne_bytes());
                    rows.push(("A".to_string(), ttl, ip.to_string()));
                }
                t if t == DNS_TYPE_AAAA as u32 => {
                    let mut octets = [0u8; 16];
                    for (idx, word) in rec.Data.AAAA.Ip6Address.IP6Dword.iter().enumerate() {
                        octets[idx * 4..(idx + 1) * 4].copy_from_slice(&word.to_ne_bytes());
                    }
                    let ip = Ipv6Addr::from(octets);
                    rows.push(("AAAA".to_string(), ttl, ip.to_string()));
                }
                t if t == DNS_TYPE_CNAME as u32 => {
                    let name = wide_ptr_to_string(rec.Data.CNAME.pNameHost);
                    rows.push(("CNAME".to_string(), ttl, name));
                }
                t if t == DNS_TYPE_NS as u32 => {
                    let name = wide_ptr_to_string(rec.Data.NS.pNameHost);
                    rows.push(("NS".to_string(), ttl, name));
                }
                t if t == DNS_TYPE_MX as u32 => {
                    let ex = wide_ptr_to_string(rec.Data.MX.pNameExchange);
                    let pref = rec.Data.MX.wPreference;
                    rows.push(("MX".to_string(), ttl, format!("{pref} {ex}")));
                }
                t if t == DNS_TYPE_TEXT as u32 => {
                    let count = (rec.Data.TXT.dwStringCount as usize).min(64);
                    let mut parts = Vec::with_capacity(count);
                    let arr_ptr = std::ptr::addr_of!((*cur).Data.TXT.pStringArray).cast::<*const u16>();
                    for idx in 0..count {
                        parts.push(wide_ptr_to_string(arr_ptr.add(idx).read_unaligned()));
                    }
                    rows.push(("TXT".to_string(), ttl, parts.join("")));
                }
                _ => {}
            }
            cur = rec.pNext;
        }
        if !results_ptr.is_null() {
            DnsFree(results_ptr as *const c_void, DnsFreeRecordList);
        }
    }
    Ok(rows)
}

pub(crate) fn run_dns_sync(args: &[String]) -> (i32, String, String) {
    if args.is_empty() || args.iter().any(|a| a == "-h" || a == "--help") {
        return (
            0,
            "Usage: dns <host> [A|AAAA|CNAME|TXT|MX|NS]\nResolves DNS records natively via Win32 DnsQuery_W.\n"
                .to_string(),
            String::new(),
        );
    }
    let host = args[0].trim();
    if host.is_empty() || host.contains('\0') {
        return (2, String::new(), "dns: invalid host\n".to_string());
    }
    let queries: Vec<(u16, &str)> = if let Some(raw_t) = args.get(1) {
        match raw_t.to_ascii_uppercase().as_str() {
            "A" => vec![(DNS_TYPE_A, "A")],
            "AAAA" => vec![(DNS_TYPE_AAAA, "AAAA")],
            "CNAME" => vec![(DNS_TYPE_CNAME, "CNAME")],
            "TXT" => vec![(DNS_TYPE_TEXT, "TXT")],
            "MX" => vec![(DNS_TYPE_MX, "MX")],
            "NS" => vec![(DNS_TYPE_NS, "NS")],
            other => {
                return (
                    2,
                    String::new(),
                    format!("dns: unsupported record type '{other}' (expected A, AAAA, CNAME, TXT, MX, NS)\n"),
                );
            }
        }
    } else {
        vec![(DNS_TYPE_A, "A"), (DNS_TYPE_AAAA, "AAAA")]
    };

    let mut all_rows: Vec<(String, u32, String)> = Vec::new();
    let mut last_err: Option<String> = None;
    for (qtype, label) in queries {
        match query_dns_type_win32(host, qtype, label) {
            Ok(mut rows) => all_rows.append(&mut rows),
            Err(e) => last_err = Some(e),
        }
    }
    if all_rows.is_empty() {
        if let Some(e) = last_err {
            return (1, String::new(), format!("dns: {e}\n"));
        }
        return (0, format!("no DNS records found for {host}\n"), String::new());
    }
    all_rows.sort();
    all_rows.dedup();
    let mut out = String::from("TYPE   TTL    VALUE\n");
    for (t, ttl, val) in all_rows {
        out.push_str(&format!("{t:<6} {ttl:<6} {val}\n"));
    }
    (0, out, String::new())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn parse_host_port_handles_ipv4_ipv6_urls_and_defaults() {
        assert_eq!(parse_host_port("example.com", 443).unwrap(), ("example.com".into(), 443));
        assert_eq!(parse_host_port("https://example.com:8443/path", 443).unwrap(), ("example.com".into(), 8443));
        assert_eq!(parse_host_port("[::1]:8443", 443).unwrap(), ("::1".into(), 8443));
        assert_eq!(format_unix_utc_date(0), "1970-01-01T00:00:00Z");
    }

    #[tokio::test]
    async fn http_builtin_posts_json_filters_with_jq_and_blocks_imds() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let ok_method = req.starts_with("POST /echo ");
                let body = format!(r#"{{"ok":{ok_method},"items":[10,20,30]}}"#);
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let cwd = std::env::temp_dir();
        let ctx = ExecCtx {
            root: None,
            stats: Arc::new(Default::default()),
            abort_event: None,
            allowed_read_files: Arc::new(Vec::new()),
        };
        let mut env = HashMap::new();
        env.insert(OsString::from("NO_PROXY"), OsString::from("127.0.0.1,localhost"));
        let args = vec![
            "POST".to_string(),
            format!("http://{addr}/echo"),
            "--json".to_string(),
            r#"{"ping":true}"#.to_string(),
            "--jq".to_string(),
            ".items[1]".to_string(),
        ];
        let (code, out, err) = run_http_async(&args, &cwd, &ctx, &env).await;
        assert_eq!(code, 0, "http failed: {err}");
        assert_eq!(out.trim(), "20");

        let (imds_code, _, imds_err) = run_http_async(
            &["http://169.254.169.254/latest/meta-data/".to_string()],
            &cwd,
            &ctx,
            &env,
        )
        .await;
        assert_ne!(imds_code, 0, "IMDS must be blocked by SSRF guard");
        assert!(imds_err.contains("SSRF") || imds_err.contains("blocked"), "{imds_err}");
    }

    #[test]
    fn dns_resolves_localhost_without_spawning_nslookup() {
        let (code, out, err) = run_dns_sync(&["localhost".to_string()]);
        assert_eq!(code, 0, "dns localhost failed: {err}");
        assert!(
            out.contains("127.0.0.1") || out.contains("::1"),
            "unexpected dns output: {out}"
        );
    }

    #[tokio::test]
    async fn tls_validate_and_route_url_pins_direct_ipv4_and_ipv6_literals() {
        let mut env = HashMap::new();
        env.insert(OsString::from("NO_PROXY"), OsString::from("127.0.0.1,::1,localhost"));
        let (r4, addrs4) = web::validate_and_route_url(
            "https://127.0.0.1:8443/",
            SsrfPolicy::LoopbackOnly,
            Some(&env),
        )
        .await
        .unwrap();
        assert!(matches!(r4, HopRoute::Direct));
        assert_eq!(addrs4.len(), 1);
        assert_eq!(addrs4[0].to_string(), "127.0.0.1:8443");

        let (r6, addrs6) = web::validate_and_route_url(
            "https://[::1]:8443/",
            SsrfPolicy::LoopbackOnly,
            Some(&env),
        )
        .await
        .unwrap();
        assert!(matches!(r6, HopRoute::Direct));
        assert_eq!(addrs6.len(), 1);
        assert_eq!(addrs6[0].to_string(), "[::1]:8443");
    }
}
