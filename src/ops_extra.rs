//! Wave 5 built-ins: `memo` (content-addressed command cache), `jsonl` (NDJSON log aggregator),
//! and `with-lock` (cross-process Win32 named mutex guard).

use std::collections::{BTreeMap, HashMap};
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use deno_task_shell::{ShellPipeReader, ShellPipeWriter};
use ignore::WalkBuilder;
use serde::{Deserialize, Serialize};
use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, HANDLE, WAIT_ABANDONED, WAIT_OBJECT_0, WAIT_TIMEOUT};
use windows_sys::Win32::System::Threading::{CreateMutexW, ReleaseMutex, WaitForSingleObject};

use crate::args::{FlagSpec, ParseOptions, PosixArgParser};
use crate::atomic_fs;
use crate::hash_ops;
use crate::output;
use crate::shell::{decode_subcommand_output_text, ExecCtx, PathAccess, SubcommandOutput};
use crate::workspace_cache;

const MAX_MEMO_CACHE_ENTRIES: usize = 256;
const MAX_MEMO_WALKED_FILES: usize = 20_000;

// ---------------------------------------------------------------------------
// 1. `memo` — Content-addressed command cache
// ---------------------------------------------------------------------------

pub(crate) const MEMO_SPECS: &[FlagSpec] = &[
    FlagSpec::str("inputs", Some('i'), Some("inputs")),
    FlagSpec::str("ttl", Some('t'), Some("ttl")),
    FlagSpec::flag("refresh", Some('r'), Some("refresh")),
    FlagSpec::flag("cache_failures", None, Some("cache-failures")),
    FlagSpec::flag("help", Some('h'), Some("help")),
];

#[derive(Debug, Serialize, Deserialize)]
struct MemoCacheEntry {
    created_unix: u64,
    exit_code: i32,
    stdout: String,
    stderr: String,
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn memo_cache_dir(
    env: &HashMap<OsString, OsString>,
    cwd: &Path,
    ctx: &ExecCtx,
) -> Result<PathBuf, String> {
    if let Some(custom) = crate::shell::lookup_env_ci(env, "WYLDSH_MEMO_DIR") {
        let raw = custom.to_string_lossy();
        if !raw.trim().is_empty() {
            if ctx.root.is_some() {
                let resolved = ctx.resolve_path(cwd, raw.trim(), PathAccess::Write)?;
                if let Ok(meta) = std::fs::symlink_metadata(&resolved) {
                    if meta.file_type().is_symlink() {
                        return Err(format!(
                            "memo: refusing symlink WYLDSH_MEMO_DIR '{}'",
                            resolved.display()
                        ));
                    }
                }
                return Ok(resolved);
            }
            return Ok(PathBuf::from(custom));
        }
    }
    if let Ok(custom) = std::env::var("WYLDSH_MEMO_DIR") {
        if !custom.trim().is_empty() {
            return Ok(PathBuf::from(custom));
        }
    }
    if let Some(local) = std::env::var_os("LOCALAPPDATA") {
        if !local.is_empty() {
            return Ok(PathBuf::from(local)
                .join("wyldsh")
                .join("cache")
                .join("memo"));
        }
    }
    Ok(std::env::temp_dir().join("wyldsh-memo-cache"))
}

fn collect_input_fingerprints(
    inputs: &[String],
    cwd: &Path,
    ctx: &ExecCtx,
) -> Result<String, String> {
    let mut records: Vec<String> = Vec::new();
    let mut total_files = 0usize;

    for raw in inputs {
        for part in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            let resolved = ctx.resolve_path(cwd, part, PathAccess::Read)?;
            let meta = std::fs::metadata(&resolved)
                .map_err(|e| format!("memo: cannot stat input '{part}': {e}"))?;
            if meta.is_file() {
                total_files += 1;
                if total_files > MAX_MEMO_WALKED_FILES {
                    return Err(format!(
                        "memo: too many input files (> {MAX_MEMO_WALKED_FILES})"
                    ));
                }
                let hash = hash_ops::sha256_file(&resolved)
                    .map_err(|e| format!("memo: failed to hash '{part}': {e}"))?;
                let mtime_ns = meta
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                    .map(|d| d.as_nanos())
                    .unwrap_or(0);
                records.push(format!(
                    "F|{}|{}|{}|{}",
                    resolved.to_string_lossy().to_ascii_lowercase(),
                    meta.len(),
                    mtime_ns,
                    hash
                ));
            } else if meta.is_dir() {
                let mut walker = WalkBuilder::new(&resolved);
                walker.hidden(false).git_ignore(true).git_global(false).git_exclude(true);
                let mut dir_files: Vec<PathBuf> = Vec::new();
                for entry in walker.build().flatten() {
                    if ctx.stats.abort_flag.load(Ordering::Relaxed) {
                        return Err("memo: cancelled".to_string());
                    }
                    if entry.file_type().is_some_and(|ft| ft.is_file()) {
                        let p = entry.into_path();
                        if p.components()
                            .any(|c| c.as_os_str().eq_ignore_ascii_case(".git"))
                        {
                            continue;
                        }
                        total_files += 1;
                        if total_files > MAX_MEMO_WALKED_FILES {
                            return Err(format!(
                                "memo: too many input files (> {MAX_MEMO_WALKED_FILES})"
                            ));
                        }
                        dir_files.push(p);
                    }
                }
                dir_files.sort();
                for p in dir_files {
                    if let Ok(m) = std::fs::metadata(&p) {
                        let hash = hash_ops::sha256_file(&p).unwrap_or_default();
                        let mtime_ns = m
                            .modified()
                            .ok()
                            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                            .map(|d| d.as_nanos())
                            .unwrap_or(0);
                        let rel = p.strip_prefix(&resolved).unwrap_or(&p);
                        records.push(format!(
                            "D|{}|{}|{}|{}|{}",
                            part,
                            rel.to_string_lossy().replace('\\', "/").to_ascii_lowercase(),
                            m.len(),
                            mtime_ns,
                            hash
                        ));
                    }
                }
            }
        }
    }
    records.sort();
    Ok(records.join("\n"))
}

fn evict_memo_cache_lru(dir: &Path) {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    let mut files: Vec<(SystemTime, PathBuf)> = rd
        .flatten()
        .filter_map(|e| {
            let p = e.path();
            if p.extension().and_then(|x| x.to_str()) != Some("json") {
                return None;
            }
            let mt = e
                .metadata()
                .ok()
                .and_then(|m| m.modified().ok())
                .unwrap_or(UNIX_EPOCH);
            Some((mt, p))
        })
        .collect();
    if files.len() <= MAX_MEMO_CACHE_ENTRIES {
        return;
    }
    files.sort_by_key(|(mt, _)| *mt);
    let to_remove = files.len() - MAX_MEMO_CACHE_ENTRIES;
    for (_, path) in files.into_iter().take(to_remove) {
        let _ = std::fs::remove_file(path);
    }
}

pub(crate) fn run_memo_sync(
    args: &[String],
    cwd: &Path,
    env: &HashMap<OsString, OsString>,
    ctx: &ExecCtx,
    stdin: Option<ShellPipeReader>,
) -> (i32, String, String) {
    let parsed = match PosixArgParser::parse(
        "memo",
        MEMO_SPECS,
        args,
        ParseOptions {
            stop_at_first_positional: true,
            ..Default::default()
        },
    ) {
        Ok(p) => p,
        Err(e) => return (2, String::new(), format!("{e}\n")),
    };
    if parsed.has("help") {
        let usage = PosixArgParser::format_usage(
            "memo",
            "--inputs <p1,p2,...> [--ttl <sec>] [--refresh] [--cache-failures] -- <cmd...>",
            "Content-addressed command cache keyed by cwd, command, and input file fingerprints.",
            MEMO_SPECS,
        );
        return (0, usage, String::new());
    }
    let inputs: Vec<String> = parsed.strs("inputs").into_iter().map(str::to_string).collect();
    let ttl_secs: Option<u64> = match parsed.last_str("ttl") {
        Some(v) => match v.parse::<u64>() {
            Ok(n) => Some(n),
            Err(_) => return (2, String::new(), format!("memo: invalid --ttl value '{v}'\n")),
        },
        None => None,
    };
    let refresh = parsed.has("refresh");
    let cache_failures = parsed.has("cache_failures");
    let cmd = parsed.into_positionals();
    if cmd.is_empty() {
        return (
            2,
            String::new(),
            "memo: missing command (usage: memo --inputs <paths> [--ttl <sec>] -- <cmd...>)\n"
                .to_string(),
        );
    }

    let fingerprint = match collect_input_fingerprints(&inputs, cwd, ctx) {
        Ok(fp) => fp,
        Err(e) => {
            let code = if e.contains("cancelled") { 124 } else { 1 };
            return (code, String::new(), format!("{e}\n"));
        }
    };
    let canon_cwd = crate::shell::canonicalize_clean(cwd)
        .unwrap_or_else(|_| cwd.to_path_buf())
        .to_string_lossy()
        .to_ascii_lowercase();
    let key_material = format!("cwd={canon_cwd}\ncmd={}\ninputs:\n{fingerprint}", cmd.join("\0"));
    let cache_key = match hash_ops::sha256_bytes(key_material.as_bytes()) {
        Ok(h) => h,
        Err(e) => return (1, String::new(), format!("memo: hashing failed: {e}\n")),
    };

    let cache_dir = match memo_cache_dir(env, cwd, ctx) {
        Ok(d) => d,
        Err(msg) => return (1, String::new(), format!("{msg}\n")),
    };
    let cache_path = cache_dir.join(format!("{cache_key}.json"));

    if !refresh {
        if let Ok(raw) = std::fs::read_to_string(&cache_path) {
            if let Ok(entry) = serde_json::from_str::<MemoCacheEntry>(&raw) {
                let fresh = match ttl_secs {
                    Some(ttl) => unix_now_secs().saturating_sub(entry.created_unix) <= ttl,
                    None => true,
                };
                if fresh {
                    let mut err = entry.stderr;
                    if !err.is_empty() && !err.ends_with('\n') {
                        err.push('\n');
                    }
                    err.push_str("[memo: hit]\n");
                    return (entry.exit_code, entry.stdout, err);
                }
            }
        }
    }

    let raw = crate::builtins_text::dispatch_nested_raw(
        "memo",
        &cmd[0],
        &cmd[1..],
        cwd,
        env,
        ctx,
        stdin,
    );
    let (code, out, err, _used_ext) = decode_subcommand_output_text(raw, env, ctx);

    if code == 0 || cache_failures {
        let (store_out, store_err) = if output::redaction_enabled() {
            (output::redact_secrets(&out), output::redact_secrets(&err))
        } else {
            (out.clone(), err.clone())
        };
        let entry = MemoCacheEntry {
            created_unix: unix_now_secs(),
            exit_code: code,
            stdout: store_out,
            stderr: store_err,
        };
        if let Ok(json_bytes) = serde_json::to_vec(&entry) {
            let _ = std::fs::create_dir_all(&cache_dir);
            let _ = atomic_fs::write_atomic_safe(&cache_path, &json_bytes, None, false);
            evict_memo_cache_lru(&cache_dir);
        }
    }

    (code, out, err)
}

// ---------------------------------------------------------------------------
// 2. `jsonl` — Streaming NDJSON log aggregator
// ---------------------------------------------------------------------------

pub(crate) const JSONL_SPECS: &[FlagSpec] = &[
    FlagSpec::str("level", Some('l'), Some("level")),
    FlagSpec::str("top", Some('n'), Some("top")),
    FlagSpec::flag("help", Some('h'), Some("help")),
];

fn normalize_log_level(raw: &serde_json::Value) -> &'static str {
    if let Some(s) = raw.as_str() {
        let up = s.trim().to_ascii_uppercase();
        match up.as_str() {
            "FATAL" | "CRIT" | "CRITICAL" | "PANIC" | "EMERG" | "ALERT" => "ERROR",
            "ERR" | "ERROR" => "ERROR",
            "WARN" | "WARNING" => "WARN",
            "INFO" | "NOTICE" => "INFO",
            "DEBUG" | "DBG" | "TRACE" | "VERBOSE" => "DEBUG",
            _ => "OTHER",
        }
    } else if let Some(n) = raw.as_i64() {
        // Bunyan / Pino numeric levels
        if n >= 50 {
            "ERROR"
        } else if n >= 40 {
            "WARN"
        } else if n >= 30 {
            "INFO"
        } else {
            "DEBUG"
        }
    } else {
        "UNKNOWN"
    }
}

fn find_field_ci<'a>(
    obj: &'a serde_json::Map<String, serde_json::Value>,
    candidates: &[&str],
) -> Option<&'a serde_json::Value> {
    for &want in candidates {
        if let Some(v) = obj.get(want) {
            return Some(v);
        }
        if let Some((_, v)) = obj.iter().find(|(k, _)| k.eq_ignore_ascii_case(want)) {
            return Some(v);
        }
    }
    None
}

fn extract_jsonl_message(obj: &serde_json::Map<String, serde_json::Value>) -> String {
    if let Some(v) = find_field_ci(obj, &["msg", "message", "error", "err", "event", "text"]) {
        if let Some(s) = v.as_str() {
            return s.to_string();
        }
        if let Some(sub) = v.as_object() {
            if let Some(s) = find_field_ci(sub, &["message", "msg", "detail"]).and_then(|x| x.as_str()) {
                return s.to_string();
            }
        }
        return v.to_string();
    }
    let mut compact = serde_json::Value::Object(obj.clone()).to_string();
    if compact.len() > 140 {
        let mut end = 140;
        while !compact.is_char_boundary(end) {
            end -= 1;
        }
        compact.truncate(end);
        compact.push_str("...");
    }
    compact
}

fn extract_jsonl_ts(obj: &serde_json::Map<String, serde_json::Value>) -> Option<String> {
    let v = find_field_ci(obj, &["ts", "timestamp", "time", "@timestamp", "datetime"])?;
    match v {
        serde_json::Value::String(s) if !s.trim().is_empty() => Some(s.trim().to_string()),
        serde_json::Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

fn is_uuid_token(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 36
        && b[8] == b'-'
        && b[13] == b'-'
        && b[18] == b'-'
        && b[23] == b'-'
        && b.iter()
            .enumerate()
            .all(|(i, &c)| matches!(i, 8 | 13 | 18 | 23) || c.is_ascii_hexdigit())
}

fn is_ipv4_token(s: &str) -> bool {
    let host = s.split_once(':').map_or(s, |(h, p)| {
        if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) {
            h
        } else {
            ""
        }
    });
    if host.is_empty() {
        return false;
    }
    let mut parts = host.split('.');
    let mut count = 0usize;
    for part in &mut parts {
        if part.is_empty() || part.len() > 3 || part.parse::<u8>().is_err() {
            return false;
        }
        count += 1;
    }
    count == 4
}

fn is_iso_ts_token(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() >= 19
        && b[0..4].iter().all(u8::is_ascii_digit)
        && b[4] == b'-'
        && b[5..7].iter().all(u8::is_ascii_digit)
        && b[7] == b'-'
        && b[8..10].iter().all(u8::is_ascii_digit)
        && (b[10] == b'T' || b[10] == b' ')
        && b[11..13].iter().all(u8::is_ascii_digit)
        && b[13] == b':'
}

fn normalize_log_message(msg: &str) -> String {
    let single_line = msg.replace('\r', "").replace('\n', " ");
    let mut out = String::with_capacity(single_line.len().min(180));
    let mut first = true;
    for raw_tok in single_line.split_whitespace() {
        if !first {
            out.push(' ');
        }
        first = false;
        const PUNCT: [char; 6] = [',', ';', ')', '(', '[', ']'];
        let core = raw_tok.trim_matches(PUNCT);
        if core.is_empty() {
            out.push_str(raw_tok);
        } else {
            let prefix_len = raw_tok.len() - raw_tok.trim_start_matches(PUNCT).len();
            let suffix_len = raw_tok.len() - raw_tok.trim_end_matches(PUNCT).len();
            let prefix = &raw_tok[..prefix_len];
            let suffix = &raw_tok[raw_tok.len().saturating_sub(suffix_len)..];

            let replaced = if is_uuid_token(core) {
                "<uuid>"
            } else if is_iso_ts_token(core) {
                "<ts>"
            } else if is_ipv4_token(core) {
                "<ip>"
            } else if (core.starts_with("0x") || core.starts_with("0X"))
                && core.len() > 2
                && core[2..].bytes().all(|b| b.is_ascii_hexdigit())
                || (core.len() >= 12
                    && core.bytes().all(|b| b.is_ascii_hexdigit())
                    && core.bytes().any(|b| b.is_ascii_digit()))
            {
                "<hex>"
            } else if core.bytes().all(|b| b.is_ascii_digit()) {
                "<n>"
            } else {
                core
            };
            out.push_str(prefix);
            out.push_str(replaced);
            out.push_str(suffix);
        }
        if out.len() >= 160 {
            let mut end = 160;
            while !out.is_char_boundary(end) {
                end -= 1;
            }
            out.truncate(end);
            out.push_str("...");
            break;
        }
    }
    out
}

struct GroupStat {
    count: usize,
    sample_ts: Option<String>,
    sample_line: usize,
}

pub(crate) fn summarize_jsonl_text(
    input: &str,
    level_filter: Option<&str>,
    top_n: usize,
) -> String {
    let allowed_levels: Vec<String> = level_filter
        .map(|f| {
            f.split(',')
                .map(|s| {
                    let v = serde_json::Value::String(s.trim().to_string());
                    normalize_log_level(&v).to_string()
                })
                .collect()
        })
        .unwrap_or_default();

    let mut total_json = 0usize;
    let mut matched_json = 0usize;
    let mut non_json = 0usize;
    let mut level_counts: BTreeMap<&'static str, usize> = BTreeMap::new();
    let mut first_ts: Option<String> = None;
    let mut last_ts: Option<String> = None;
    let mut groups: HashMap<(&'static str, String), GroupStat> = HashMap::new();

    for (idx, line) in input.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(serde_json::Value::Object(obj)) = serde_json::from_str::<serde_json::Value>(trimmed)
        else {
            non_json += 1;
            continue;
        };
        total_json += 1;
        let level = find_field_ci(&obj, &["level", "severity", "lvl", "log.level"])
            .map(normalize_log_level)
            .unwrap_or("UNKNOWN");
        *level_counts.entry(level).or_insert(0) += 1;

        let ts = extract_jsonl_ts(&obj);
        if let Some(ref t) = ts {
            if first_ts.is_none() {
                first_ts = Some(t.clone());
            }
            last_ts = Some(t.clone());
        }

        if !allowed_levels.is_empty() && !allowed_levels.iter().any(|a| a == level) {
            continue;
        }
        matched_json += 1;
        let msg = extract_jsonl_message(&obj);
        let norm = normalize_log_message(&msg);
        let entry = groups.entry((level, norm)).or_insert_with(|| GroupStat {
            count: 0,
            sample_ts: ts.clone(),
            sample_line: idx + 1,
        });
        entry.count += 1;
    }

    let mut out = String::new();
    let span = match (&first_ts, &last_ts) {
        (Some(a), Some(b)) if a != b => format!("{a} .. {b}"),
        (Some(a), _) => a.clone(),
        _ => "n/a".to_string(),
    };
    out.push_str(&format!(
        "JSONL summary: {total_json} records ({non_json} non-JSON skipped) | span: {span}\n"
    ));
    if !level_counts.is_empty() {
        let parts: Vec<String> = level_counts
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect();
        out.push_str(&format!("Levels: {}\n", parts.join(" ")));
    }
    if !allowed_levels.is_empty() {
        out.push_str(&format!(
            "Filter: level={} ({matched_json} matched)\n",
            allowed_levels.join(",")
        ));
    }

    let mut sorted: Vec<((&'static str, String), GroupStat)> = groups.into_iter().collect();
    sorted.sort_by(|a, b| b.1.count.cmp(&a.1.count).then_with(|| a.0.cmp(&b.0)));

    if !sorted.is_empty() {
        out.push_str(&format!("\nTop {} message groups:\n", top_n.min(sorted.len())));
        for ((lvl, msg), stat) in sorted.iter().take(top_n) {
            let ts_note = stat
                .sample_ts
                .as_deref()
                .map(|t| format!("ts={t}, "))
                .unwrap_or_default();
            out.push_str(&format!(
                "  {:>4}x [{}] {} ({}line {})\n",
                stat.count, lvl, msg, ts_note, stat.sample_line
            ));
        }
        if sorted.len() > top_n {
            out.push_str(&format!(
                "... ({} additional unique groups; pass --top {} to show all)\n",
                sorted.len() - top_n,
                sorted.len()
            ));
        }
    }
    out
}

pub(crate) fn run_jsonl_sync(
    args: &[String],
    cwd: &Path,
    ctx: &ExecCtx,
    stdin: ShellPipeReader,
    stdout: &mut ShellPipeWriter,
    stderr: &mut ShellPipeWriter,
) -> i32 {
    let parsed = match PosixArgParser::parse("jsonl", JSONL_SPECS, args, ParseOptions::default()) {
        Ok(p) => p,
        Err(e) => {
            let _ = stderr.write_line(&e);
            return 2;
        }
    };
    if parsed.has("help") {
        let usage = PosixArgParser::format_usage(
            "jsonl",
            "[OPTIONS] [FILE...]",
            "Stream and aggregate NDJSON/JSON log files by level, time span, and normalized messages.",
            JSONL_SPECS,
        );
        let _ = stdout.write_all(usage.as_bytes());
        return 0;
    }
    let level_filter = parsed.last_str("level").map(str::to_string);
    let top_n = match parsed.last_str("top") {
        Some(v) => match v.parse::<usize>() {
            Ok(n) if n > 0 => n,
            _ => {
                let _ = stderr.write_line(&format!("jsonl: invalid --top value '{v}'"));
                return 2;
            }
        },
        None => 15,
    };
    let pos = parsed.into_positionals();
    let targets = if pos.is_empty() {
        vec!["-".to_string()]
    } else {
        pos
    };

    let mut combined = String::new();
    for t in targets {
        if ctx.stats.abort_flag.load(Ordering::Relaxed) {
            return 124;
        }
        let raw = if t == "-" {
            let mut b = Vec::new();
            if let Err(e) = stdin.clone().pipe_to(&mut b) {
                let _ = stderr.write_line(&format!("jsonl: {e}"));
                return 1;
            }
            b
        } else if crate::shell::fence::is_null_device(&t) {
            Vec::new()
        } else {
            let full = match ctx.resolve_path(cwd, &t, PathAccess::Read) {
                Ok(p) => p,
                Err(msg) => {
                    let _ = stderr.write_line(&msg);
                    return 1;
                }
            };
            match workspace_cache::global().read_file_verified(&full) {
                Ok(b) => (*b).clone(),
                Err(e) => {
                    let _ = stderr.write_line(&format!("jsonl: {t}: {e}"));
                    return 1;
                }
            }
        };
        let dec = crate::encoding::decode_vec_smart(raw, ctx.fallback_preference(), true);
        ctx.record_lossy_replacements(dec.invalid_sequences);
        if !combined.is_empty() && !combined.ends_with('\n') {
            combined.push('\n');
        }
        combined.push_str(&dec.text);
    }

    let summary = summarize_jsonl_text(&combined, level_filter.as_deref(), top_n);
    let _ = stdout.write_all(summary.as_bytes());
    0
}

// ---------------------------------------------------------------------------
// 3. `with-lock` — Cross-process Win32 named mutex guard
// ---------------------------------------------------------------------------

struct NamedMutexGuard {
    handle: HANDLE,
    acquired: bool,
}

impl Drop for NamedMutexGuard {
    fn drop(&mut self) {
        unsafe {
            if self.acquired {
                let _ = ReleaseMutex(self.handle);
            }
            if !self.handle.is_null() {
                let _ = CloseHandle(self.handle);
            }
        }
    }
}

fn sanitize_lock_name(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(64));
    for ch in raw.chars() {
        if out.len() >= 64 {
            break;
        }
        if ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '.') {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() {
        "default".to_string()
    } else {
        out
    }
}

const WITH_LOCK_USAGE: &str = "\
Usage: with-lock <NAME> [--timeout-ms <N>] -- <COMMAND> [ARGS...]\n\
Serialize execution across processes/agents using a Win32 Local\\ named mutex.\n\
Options:\n\
  -t, --timeout-ms <N>   Max milliseconds to wait for lock (default: 60000)\n\
  -h, --help             Show this help message\n";

fn parse_with_lock_args(args: &[String]) -> Result<Option<(String, u64, Vec<String>)>, String> {
    let mut timeout_ms = 60_000u64;
    let mut name: Option<String> = None;
    let mut i = 0usize;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "--" {
            i += 1;
            break;
        }
        if name.is_none() && (a == "-h" || a == "--help") {
            return Ok(None);
        }
        if a == "--timeout-ms" || a == "-t" {
            let Some(val) = args.get(i + 1) else {
                return Err("with-lock: --timeout-ms requires a value".to_string());
            };
            timeout_ms = val
                .parse::<u64>()
                .map_err(|_| format!("with-lock: invalid --timeout-ms value '{val}'"))?;
            i += 2;
            continue;
        }
        if let Some(val) = a.strip_prefix("--timeout-ms=") {
            timeout_ms = val
                .parse::<u64>()
                .map_err(|_| format!("with-lock: invalid --timeout-ms value '{val}'"))?;
            i += 1;
            continue;
        }
        if name.is_none() {
            name = Some(args[i].clone());
            i += 1;
            continue;
        }
        // Once name is set and this is not a recognized flag, the rest is the command!
        break;
    }
    let Some(lock_name) = name else {
        return Err(
            "with-lock: missing lock name (usage: with-lock <name> [--timeout-ms N] -- <cmd...>)"
                .to_string(),
        );
    };
    let cmd = args[i..].to_vec();
    if cmd.is_empty() {
        return Err("with-lock: missing command to run under lock".to_string());
    }
    Ok(Some((lock_name, timeout_ms, cmd)))
}

pub(crate) fn run_with_lock_raw_sync(
    args: &[String],
    cwd: &Path,
    env: &HashMap<OsString, OsString>,
    ctx: &ExecCtx,
    stdin: Option<ShellPipeReader>,
) -> SubcommandOutput {
    let err_out = |exit_code: i32, msg: String| SubcommandOutput {
        exit_code,
        stderr: msg.into_bytes(),
        ..SubcommandOutput::default()
    };
    let (lock_name, timeout_ms, cmd) = match parse_with_lock_args(args) {
        Ok(Some(v)) => v,
        Ok(None) => {
            return SubcommandOutput {
                exit_code: 0,
                stdout: WITH_LOCK_USAGE.as_bytes().to_vec(),
                ..SubcommandOutput::default()
            };
        }
        Err(e) => return err_out(2, format!("{e}\n")),
    };

    let sanitized = sanitize_lock_name(&lock_name);
    let full_mutex_name = format!("Local\\wyldsh-lock-{sanitized}");
    let wide: Vec<u16> = full_mutex_name
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();

    let handle = unsafe { CreateMutexW(std::ptr::null(), 0, wide.as_ptr()) };
    if handle.is_null() {
        let code = unsafe { GetLastError() };
        return err_out(
            1,
            format!("with-lock: CreateMutexW failed for '{lock_name}' (win32 error {code})\n"),
        );
    }

    let mut guard = NamedMutexGuard {
        handle,
        acquired: false,
    };

    let capped_timeout = timeout_ms.min(86_400_000);
    let deadline = Instant::now()
        .checked_add(Duration::from_millis(capped_timeout))
        .unwrap_or_else(Instant::now);
    loop {
        if ctx.stats.abort_flag.load(Ordering::Relaxed) {
            return err_out(
                124,
                format!("with-lock: cancelled while waiting for lock '{lock_name}'\n"),
            );
        }
        let now = Instant::now();
        let wait_ms = if now >= deadline {
            0u32
        } else {
            let rem = deadline.saturating_duration_since(now).as_millis();
            (rem.min(25)) as u32
        };
        let res = unsafe { WaitForSingleObject(guard.handle, wait_ms) };
        if res == WAIT_OBJECT_0 || res == WAIT_ABANDONED {
            guard.acquired = true;
            break;
        }
        if res == WAIT_TIMEOUT {
            if Instant::now() >= deadline {
                return err_out(
                    124,
                    format!(
                        "with-lock: timed out after {timeout_ms}ms waiting for lock '{lock_name}'\n"
                    ),
                );
            }
            continue;
        }
        let code = unsafe { GetLastError() };
        return err_out(
            1,
            format!("with-lock: WaitForSingleObject failed for '{lock_name}' (res={res}, err={code})\n"),
        );
    }

    let out = crate::builtins_text::dispatch_nested_raw(
        "with-lock",
        &cmd[0],
        &cmd[1..],
        cwd,
        env,
        ctx,
        stdin,
    );
    drop(guard);
    out
}

#[cfg(test)]
pub(crate) fn run_with_lock_sync(
    args: &[String],
    cwd: &Path,
    env: &HashMap<OsString, OsString>,
    ctx: &ExecCtx,
    stdin: Option<ShellPipeReader>,
) -> (i32, String, String) {
    let raw = run_with_lock_raw_sync(args, cwd, env, ctx, stdin);
    let (code, out, err, _) = decode_subcommand_output_text(raw, env, ctx);
    (code, out, err)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shell::ExecStats;
    use std::sync::Arc;

    #[test]
    fn jsonl_aggregates_levels_timestamps_and_normalized_groups() {
        let sample = "\
{\"ts\":\"2026-12-14T10:00:00Z\",\"level\":\"error\",\"msg\":\"Failed to connect to 10.0.0.1:5432 req 12345\"}
{\"ts\":\"2026-12-14T10:00:05Z\",\"level\":\"ERROR\",\"msg\":\"Failed to connect to 10.0.0.2:5432 req 67890\"}
{\"ts\":\"2026-12-14T10:00:10Z\",\"level\":\"info\",\"msg\":\"Health check ok\"}
not-json-line
";
        let summary = summarize_jsonl_text(sample, None, 10);
        assert!(summary.contains("3 records (1 non-JSON skipped)"), "got: {summary}");
        assert!(summary.contains("ERROR=2 INFO=1"), "got: {summary}");
        assert!(summary.contains("2026-12-14T10:00:00Z .. 2026-12-14T10:00:10Z"), "got: {summary}");
        assert!(summary.contains("2x [ERROR] Failed to connect to <ip> req <n>"), "got: {summary}");

        let err_only = summarize_jsonl_text(sample, Some("error"), 10);
        assert!(err_only.contains("Filter: level=ERROR (2 matched)"), "got: {err_only}");
        assert!(!err_only.contains("Health check ok"), "got: {err_only}");
    }

    #[test]
    fn memo_caches_command_and_invalidates_on_input_change() {
        let tmp = std::env::temp_dir().join(format!(
            "wyldsh-memo-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&tmp);
        let cache_dir = tmp.join("cache");
        let input_file = tmp.join("input.txt");
        std::fs::create_dir_all(&cache_dir).unwrap();
        std::fs::write(&input_file, b"v1").unwrap();

        let mut env = HashMap::new();
        env.insert(
            OsString::from("WYLDSH_MEMO_DIR"),
            OsString::from(&cache_dir),
        );
        let ctx = ExecCtx {
            root: Some(crate::shell::canonicalize_clean(&tmp).unwrap()),
            stats: Arc::new(ExecStats::default()),
            abort_event: None,
            allowed_read_files: Arc::new(Vec::new()),
        };

        let args = vec![
            "--inputs".to_string(),
            "input.txt".to_string(),
            "--".to_string(),
            "echo".to_string(),
            "hello-memo".to_string(),
        ];

        // First run: cache miss
        let (c1, o1, e1) = run_memo_sync(&args, &tmp, &env, &ctx, None);
        assert_eq!(c1, 0, "err: {e1}");
        assert_eq!(o1.trim(), "hello-memo");
        assert!(!e1.contains("[memo: hit]"), "expected miss on 1st run: {e1}");

        // Second run: cache hit
        let (c2, o2, e2) = run_memo_sync(&args, &tmp, &env, &ctx, None);
        assert_eq!(c2, 0);
        assert_eq!(o2.trim(), "hello-memo");
        assert!(e2.contains("[memo: hit]"), "expected hit on 2nd run: {e2}");

        // Modify input -> cache miss again
        std::fs::write(&input_file, b"v2-modified").unwrap();
        let (c3, o3, e3) = run_memo_sync(&args, &tmp, &env, &ctx, None);
        assert_eq!(c3, 0);
        assert_eq!(o3.trim(), "hello-memo");
        assert!(!e3.contains("[memo: hit]"), "expected miss after input change: {e3}");

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn with_lock_serializes_threads_and_honors_timeout() {
        let lock_name = format!("test-lock-{}", std::process::id());
        let env = HashMap::new();
        let cwd = std::env::temp_dir();
        let ctx = ExecCtx {
            root: None,
            stats: Arc::new(ExecStats::default()),
            abort_event: None,
            allowed_read_files: Arc::new(Vec::new()),
        };

        // Hold the mutex from a background thread so timeout triggers cleanly.
        let wide: Vec<u16> = format!("Local\\wyldsh-lock-{}", sanitize_lock_name(&lock_name))
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let (tx_locked, rx_locked) = std::sync::mpsc::channel();
        let (tx_release, rx_release) = std::sync::mpsc::channel();
        let holder = std::thread::spawn(move || {
            let h = unsafe { CreateMutexW(std::ptr::null(), 0, wide.as_ptr()) };
            let r = unsafe { WaitForSingleObject(h, 5000) };
            assert!(r == WAIT_OBJECT_0 || r == WAIT_ABANDONED);
            let _ = tx_locked.send(());
            let _ = rx_release.recv();
            unsafe {
                let _ = ReleaseMutex(h);
                let _ = CloseHandle(h);
            }
        });
        rx_locked.recv().unwrap();

        let timeout_args = vec![
            lock_name.clone(),
            "--timeout-ms".to_string(),
            "80".to_string(),
            "--".to_string(),
            "echo".to_string(),
            "never".to_string(),
        ];
        let (code_t, _, err_t) = run_with_lock_sync(&timeout_args, &cwd, &env, &ctx, None);
        assert_eq!(code_t, 124, "expected timeout 124, got {code_t}: {err_t}");
        assert!(err_t.contains("timed out"), "got: {err_t}");

        let _ = tx_release.send(());
        holder.join().unwrap();

        // Now lock is free -> command succeeds.
        let ok_args = vec![
            lock_name,
            "--timeout-ms".to_string(),
            "1000".to_string(),
            "--".to_string(),
            "echo".to_string(),
            "acquired".to_string(),
        ];
        let (code_ok, out_ok, err_ok) = run_with_lock_sync(&ok_args, &cwd, &env, &ctx, None);
        assert_eq!(code_ok, 0, "err: {err_ok}");
        assert_eq!(out_ok.trim(), "acquired");
    }

    #[test]
    fn memo_blocks_out_of_root_memo_dir_and_jsonl_handles_utf8_and_punct() {
        let root_dir = std::env::temp_dir().join(format!("wyldsh_memo_root_{}", std::process::id()));
        let outside = std::env::temp_dir().join(format!("wyldsh_memo_outside_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root_dir);
        let _ = std::fs::remove_dir_all(&outside);
        std::fs::create_dir_all(&root_dir).unwrap();

        let mut env = HashMap::new();
        env.insert(OsString::from("WYLDSH_MEMO_DIR"), OsString::from(&outside));
        let ctx = ExecCtx {
            root: Some(crate::shell::canonicalize_clean(&root_dir).unwrap()),
            stats: Arc::new(ExecStats::default()),
            abort_event: None,
            allowed_read_files: Arc::new(Vec::new()),
        };
        let args = vec!["--".to_string(), "echo".to_string(), "hi".to_string()];
        let (code, _, err) = run_memo_sync(&args, &root_dir, &env, &ctx, None);
        assert_ne!(code, 0, "out-of-root WYLDSH_MEMO_DIR must be blocked");
        assert!(err.contains("blocked by --root"), "got: {err}");
        assert!(!outside.exists(), "outside dir must not be created");
        let _ = std::fs::remove_dir_all(&root_dir);

        // JSONL >140B UTF-8 object without message key + all-punct token `()`
        let big_utf8 = format!("{{\"k\":\"{}\"}}", "Ж".repeat(90));
        let summary = summarize_jsonl_text(&big_utf8, None, 5);
        assert!(summary.contains("1 records"), "got: {summary}");
        assert_eq!(normalize_log_message("call () done"), "call () done");
    }

    #[test]
    fn memo_and_with_lock_enforce_nested_dispatch_depth_limit() {
        let dir = std::env::temp_dir().join(format!("wyldsh_ops_depth_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut env = HashMap::new();
        env.insert(OsString::from("WYLDSH_MEMO_DIR"), OsString::from(&dir));
        let ctx = ExecCtx {
            root: None,
            stats: Arc::new(ExecStats::default()),
            abort_event: None,
            allowed_read_files: Arc::new(Vec::new()),
        };

        let mut memo_args = Vec::new();
        for _ in 0..=crate::builtins_text::MAX_NESTED_DISPATCH_DEPTH {
            memo_args.push("memo".to_string());
            memo_args.push("--".to_string());
        }
        memo_args.push("echo".to_string());
        memo_args.push("deep".to_string());
        let (code, _, err) = run_memo_sync(&memo_args[2..], &dir, &env, &ctx, None);
        assert_eq!(code, crate::builtins_text::NESTED_DISPATCH_DEPTH_EXIT, "err={err}");
        assert!(err.contains("nested command depth exceeds maximum"), "err={err}");

        let mut lock_args = Vec::new();
        for i in 0..=crate::builtins_text::MAX_NESTED_DISPATCH_DEPTH {
            lock_args.push("with-lock".to_string());
            lock_args.push(format!("depth-{}-{i}", std::process::id()));
            lock_args.push("--timeout-ms".to_string());
            lock_args.push("500".to_string());
            lock_args.push("--".to_string());
        }
        lock_args.push("echo".to_string());
        lock_args.push("deep".to_string());
        let out = run_with_lock_raw_sync(&lock_args[1..], &dir, &env, &ctx, None);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(
            out.exit_code,
            crate::builtins_text::NESTED_DISPATCH_DEPTH_EXIT,
            "err={stderr}"
        );
        assert!(stderr.contains("nested command depth exceeds maximum"), "err={stderr}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
