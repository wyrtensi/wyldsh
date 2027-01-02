use std::collections::HashMap;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{mpsc, Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

use serde::Serialize;

use crate::runner_win::{self, OwnedHandle, SpawnedProcess};
use crate::shell::RunOutput;

const MAX_WARM_WORKERS: usize = 4;
const SENTINEL_PREFIX: &str = "\x1e__WYLDSH_PS_DONE_";

static PS_POOL: OnceLock<PsWorkerPool> = OnceLock::new();
static PS_NONCE_SEQ: AtomicU64 = AtomicU64::new(1);

/// Standard PowerShell cmdlet verbs that unambiguously indicate PowerShell syntax when
/// written as `Verb-Noun` in command position.
const PS_VERBS: &[&str] = &[
    "get",
    "set",
    "new",
    "remove",
    "clear",
    "rename",
    "select",
    "where",
    "foreach",
    "sort",
    "group",
    "measure",
    "format",
    "out",
    "write",
    "invoke",
    "import",
    "export",
    "convertfrom",
    "convertto",
    "resolve",
    "expand",
    "compress",
    "restart",
    "register",
    "unregister",
    "enable",
    "disable",
    "push",
    "pop",
    "compare",
    "show",
    "hide",
    "trace",
];

/// PowerShell-specific nouns recognized even when a cmdlet is typed in lowercase
/// (e.g. `get-childitem`, `select-object`, `invoke-restmethod`), while excluding generic
/// hyphenated POSIX/PATH CLIs (`get-token`, `set-env`, `format-patch`, `trace-cmd`).
const PS_COMMON_NOUNS: &[&str] = &[
    "childitem",
    "content",
    "item",
    "itemproperty",
    "itempropertyvalue",
    "location",
    "process",
    "service",
    "command",
    "variable",
    "acl",
    "date",
    "host",
    "member",
    "object",
    "path",
    "webrequest",
    "restmethod",
    "expression",
    "netconnection",
    "nettcpconnection",
    "netipaddress",
    "ciminstance",
    "wmiobject",
    "executionpolicy",
    "module",
    "package",
    "event",
    "winevent",
    "scheduledtask",
    "archive",
    "filehash",
    "clipboard",
    "volume",
    "disk",
    "partition",
    "computerinfo",
    "hotfix",
    "localuser",
    "localgroup",
    "alias",
    "psdrive",
    "pssession",
    "credential",
    "securestring",
    "json",
    "csv",
    "xml",
    "html",
    "string",
    "table",
    "list",
    "output",
    "error",
    "warning",
    "verbose",
    "debug",
    "file",
    "null",
    "sleep",
];

/// Compound `Verb-Noun` cmdlets whose verb alone could overlap with a non-PS binary name,
/// so we match the exact PowerShell cmdlet name (case-insensitive).
const PS_EXACT_CMDLETS: &[&str] = &[
    "test-path",
    "test-connection",
    "test-netconnection",
    "test-json",
    "copy-item",
    "move-item",
    "add-content",
    "add-type",
    "add-member",
    "join-path",
    "split-path",
    "start-process",
    "start-sleep",
    "start-service",
    "start-job",
    "stop-process",
    "stop-service",
    "stop-job",
    "wait-process",
    "wait-job",
    "read-host",
    "find-module",
    "install-module",
    "uninstall-module",
    "update-module",
    "update-help",
];

/// PowerShell-only operators that do not exist in POSIX `test` / `[`.
const PS_EXCLUSIVE_OPS: &[&str] = &[
    "-match",
    "-notmatch",
    "-cmatch",
    "-imatch",
    "-like",
    "-notlike",
    "-clike",
    "-ilike",
    "-replace",
    "-creplace",
    "-ireplace",
    "-split",
    "-csplit",
    "-isplit",
    "-join",
];

/// PowerShell-only built-in variables (case-insensitive).
const PS_SPECIAL_VARS: &[&str] = &[
    "lastexitcode",
    "psversiontable",
    "psscriptroot",
    "erroractionpreference",
    "psitem",
    "null",
    "true",
    "false",
    "pshome",
    "myinvocation",
];

/// Detects whether `cmd` should execute in the warm PowerShell worker pool.
///
/// Returns `Some(script)` with the PowerShell script to execute, or `None` to keep the
/// fast in-process POSIX `deno_task_shell` path.
pub fn detect_powershell(cmd: &str) -> Option<&str> {
    let trimmed = cmd.trim();
    if trimmed.is_empty() {
        return None;
    }

    // Explicit opt-in prefix: `ps: <script>` or `pwsh: <script>`.
    if let Some(rest) = strip_explicit_ps_prefix(trimmed) {
        return Some(rest);
    }

    // Never hijack explicit `powershell ...` or `pwsh ...` external process invocations
    // (e.g. `wyldsh doctor` benchmarks stock PowerShell startup via `powershell -NoProfile ...`).
    if starts_with_explicit_ps_exe(trimmed) {
        return None;
    }

    if has_powershell_markers(trimmed) {
        return Some(trimmed);
    }

    None
}

fn strip_explicit_ps_prefix(s: &str) -> Option<&str> {
    let bytes = s.as_bytes();
    if bytes.len() >= 3
        && bytes[..2].eq_ignore_ascii_case(b"ps")
        && bytes[2] == b':'
        && (bytes.len() == 3 || bytes[3].is_ascii_whitespace())
    {
        let rest = s[3..].trim();
        if !rest.is_empty() {
            return Some(rest);
        }
    }
    if bytes.len() >= 5
        && bytes[..4].eq_ignore_ascii_case(b"pwsh")
        && bytes[4] == b':'
        && (bytes.len() == 5 || bytes[5].is_ascii_whitespace())
    {
        let rest = s[5..].trim();
        if !rest.is_empty() {
            return Some(rest);
        }
    }
    None
}

fn starts_with_explicit_ps_exe(s: &str) -> bool {
    let first = s
        .split(|c: char| c.is_ascii_whitespace() || c == ';' || c == '|')
        .next()
        .unwrap_or("")
        .trim_matches(|c| c == '"' || c == '\'');
    let base = Path::new(first)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(first)
        .to_ascii_lowercase();
    matches!(
        base.as_str(),
        "powershell" | "powershell.exe" | "pwsh" | "pwsh.exe"
    )
}

fn is_ps_cmdlet_token(token: &str) -> bool {
    let clean = token.trim_start_matches(['&', '.', '@', '(']);
    let low = clean.to_ascii_lowercase();
    if PS_EXACT_CMDLETS.contains(&low.as_str()) {
        return true;
    }
    let Some((raw_verb, raw_noun)) = clean.split_once('-') else {
        return false;
    };
    if raw_verb.is_empty() || raw_noun.len() < 2 || raw_noun.contains('-') {
        return false;
    }
    if !raw_noun.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return false;
    }
    let verb_first = raw_verb.as_bytes()[0];
    let noun_first = raw_noun.as_bytes()[0];
    if !noun_first.is_ascii_alphabetic() {
        return false;
    }
    let verb_low = raw_verb.to_ascii_lowercase();
    if !PS_VERBS.contains(&verb_low.as_str()) {
        return false;
    }
    // Accept PascalCase `<UpperVerb>-<UpperNoun>` for any PowerShell cmdlet, or lowercase
    // `<verb>-<noun>` when the noun is a known PowerShell noun (never matching generic CLI
    // tools like `get-token`, `set-env`, `format-patch`, `trace-cmd`, `show-stats`, `get-deps`).
    (verb_first.is_ascii_uppercase() && noun_first.is_ascii_uppercase())
        || PS_COMMON_NOUNS.contains(&raw_noun.to_ascii_lowercase().as_str())
}

fn has_powershell_markers(s: &str) -> bool {
    let bytes = s.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    let mut ps_escaped_dq_open = false;
    let mut at_cmd_pos = true;
    let mut prev_ps_operand = false;
    let mut prev_was_for = false;
    let mut bash_vars: Vec<&str> = Vec::new();

    while i < len {
        let b = bytes[i];

        if in_single {
            if b == b'\'' {
                if i + 1 < len && bytes[i + 1] == b'\'' {
                    i += 2;
                    continue;
                }
                in_single = false;
            }
            i += 1;
            continue;
        }

        if in_double {
            if b == b'`' && i + 1 < len {
                if bytes[i + 1] == b'"' {
                    let after = bytes.get(i + 2).copied();
                    let followed_by_sep = after.is_none_or(|c| {
                        matches!(c, b' ' | b'\t' | b';' | b'&' | b'|' | b')' | b'>' | b'<' | b'\r' | b'\n')
                    });
                    if ps_escaped_dq_open {
                        ps_escaped_dq_open = false;
                        i += 2;
                        continue;
                    } else if !followed_by_sep && bytes[i + 2..].contains(&b'"') {
                        ps_escaped_dq_open = true;
                        i += 2;
                        continue;
                    }
                    // Otherwise treat `"` as closing a POSIX double-quoted string ending with `` ` ``.
                } else {
                    i += 2;
                    continue;
                }
            }
            if b == b'\\' && i + 1 < len && (bytes[i + 1] == b'"' || bytes[i + 1] == b'\\') {
                i += 2;
                continue;
            }
            if b == b'"' {
                in_double = false;
                ps_escaped_dq_open = false;
                i += 1;
                continue;
            }
            // `$env:VAR` inside double quotes is still unambiguously PowerShell.
            if b == b'$' && starts_with_ci(&bytes[i..], b"$env:") {
                return true;
            }
            i += 1;
            continue;
        }

        match b {
            b'\'' => {
                in_single = true;
                at_cmd_pos = false;
                prev_ps_operand = true;
                i += 1;
                continue;
            }
            b'"' => {
                in_double = true;
                at_cmd_pos = false;
                prev_ps_operand = true;
                i += 1;
                continue;
            }
            b'#' => {
                // Skip comment to end of line.
                while i < len && bytes[i] != b'\n' {
                    i += 1;
                }
                continue;
            }
            b' ' | b'\t' | b'\r' => {
                i += 1;
                continue;
            }
            b'\n' | b';' | b'(' | b'{' => {
                at_cmd_pos = true;
                prev_ps_operand = false;
                i += 1;
                continue;
            }
            b')' | b'}' => {
                at_cmd_pos = false;
                prev_ps_operand = true;
                i += 1;
                continue;
            }
            b'|' => {
                if i + 1 < len && bytes[i + 1] == b'|' {
                    i += 2;
                    at_cmd_pos = true;
                    prev_ps_operand = false;
                    continue;
                }
                // Check PowerShell pipeline aliases `| % {` and `| ? {`.
                let mut k = i + 1;
                while k < len && (bytes[k] == b' ' || bytes[k] == b'\t') {
                    k += 1;
                }
                if k < len && (bytes[k] == b'%' || bytes[k] == b'?') {
                    let mut m = k + 1;
                    while m < len && (bytes[m] == b' ' || bytes[m] == b'\t') {
                        m += 1;
                    }
                    if m < len && bytes[m] == b'{' {
                        return true;
                    }
                }
                at_cmd_pos = true;
                prev_ps_operand = false;
                i += 1;
                continue;
            }
            b'&' => {
                if i + 1 < len && bytes[i + 1] == b'&' {
                    i += 2;
                } else {
                    i += 1;
                }
                at_cmd_pos = true;
                prev_ps_operand = false;
                continue;
            }
            b'@' if i + 1 < len && bytes[i + 1] == b'{' => {
                return true;
            }
            b'[' => {
                // Detect PowerShell .NET static call syntax: `[Type.Name]::Member`
                if matches_dotnet_static_call(&bytes[i..]) {
                    return true;
                }
                at_cmd_pos = false;
                prev_ps_operand = false;
                i += 1;
                continue;
            }
            b'$' => {
                if starts_with_ci(&bytes[i..], b"$env:") {
                    return true;
                }
                if i + 2 < len && bytes[i + 1] == b'_' && bytes[i + 2] == b'.' {
                    return true;
                }
                let mut end = i + 1;
                while end < len && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_') {
                    end += 1;
                }
                if end > i + 1 {
                    let name = std::str::from_utf8(&bytes[i + 1..end])
                        .unwrap_or("")
                        .to_ascii_lowercase();
                    if PS_SPECIAL_VARS.contains(&name.as_str()) {
                        return true;
                    }
                }
                // PowerShell variable assignment: `$foo = ...` (or `+=`, `-=`, etc.) ONLY at
                // command position (never inside POSIX `[ $x = foo ]` or `test $a = $b`), never
                // for Bash positional parameters (`$1 = 5`), and never for variables already bound
                // by Bash (`x=echo; $x = 5`, `for c in echo; do $c = 5; done`).
                let mut k = end;
                while k < len && (bytes[k] == b' ' || bytes[k] == b'\t') {
                    k += 1;
                }
                let raw_name = &s[i + 1..end];
                let starts_with_digit = raw_name
                    .as_bytes()
                    .first()
                    .is_some_and(u8::is_ascii_digit);
                let is_bash_bound = bash_vars.contains(&raw_name);
                let is_ps_assign = k < len
                    && ((bytes[k] == b'=' && (k + 1 >= len || bytes[k + 1] != b'='))
                        || (k + 1 < len
                            && matches!(bytes[k], b'+' | b'-' | b'*' | b'/' | b'%')
                            && bytes[k + 1] == b'='));
                if at_cmd_pos && end > i + 1 && !starts_with_digit && !is_bash_bound && is_ps_assign
                {
                    return true;
                }
                at_cmd_pos = false;
                prev_ps_operand = true;
                prev_was_for = false;
                i = end.max(i + 1);
                continue;
            }
            _ => {}
        }

        // Read one unquoted token.
        let tok_start = i;
        while i < len
            && !matches!(
                bytes[i],
                b' ' | b'\t' | b'\r' | b'\n' | b';' | b'|' | b'&' | b'(' | b')' | b'{' | b'}' | b'\'' | b'"'
            )
        {
            i += 1;
        }
        if i == tok_start {
            i += 1;
            continue;
        }
        let tok = &s[tok_start..i];

        if at_cmd_pos {
            if is_ps_cmdlet_token(tok) {
                return true;
            }
            let low = tok.to_ascii_lowercase();
            // Track POSIX `name=value` assignments at command position so a subsequent
            // `$name = ...` invocation is recognized as Bash, not PowerShell.
            if let Some((lhs, _)) = tok.split_once('=') {
                if !lhs.is_empty()
                    && (lhs.as_bytes()[0].is_ascii_alphabetic() || lhs.as_bytes()[0] == b'_')
                    && lhs
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || c == b'_')
                {
                    bash_vars.push(lhs);
                    prev_was_for = false;
                    // Command position stays true after a prefix assignment (`A=1 cmd`).
                    continue;
                }
            }
            // POSIX shell keywords that introduce another command in command position.
            if matches!(low.as_str(), "do" | "then" | "else" | "elif") {
                prev_was_for = false;
                continue;
            }
            if low == "for" {
                prev_was_for = true;
                at_cmd_pos = false;
                prev_ps_operand = false;
                continue;
            }
            // `foreach { ... }` / `where { ... }`
            if matches!(low.as_str(), "foreach" | "where") {
                let mut k = i;
                while k < len && (bytes[k] == b' ' || bytes[k] == b'\t') {
                    k += 1;
                }
                if k < len && bytes[k] == b'{' {
                    return true;
                }
            }
            prev_was_for = false;
            at_cmd_pos = false;
            prev_ps_operand = false;
        } else if prev_was_for {
            if !tok.is_empty()
                && (tok.as_bytes()[0].is_ascii_alphabetic() || tok.as_bytes()[0] == b'_')
                && tok
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'_')
            {
                bash_vars.push(tok);
            }
            prev_was_for = false;
            prev_ps_operand = false;
        } else if prev_ps_operand && tok.starts_with('-') {
            let low = tok.to_ascii_lowercase();
            if PS_EXCLUSIVE_OPS.contains(&low.as_str()) {
                return true;
            }
            prev_ps_operand = false;
        } else {
            prev_ps_operand = false;
        }
    }

    false
}

fn starts_with_ci(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.len() >= needle.len() && haystack[..needle.len()].eq_ignore_ascii_case(needle)
}

fn matches_dotnet_static_call(slice: &[u8]) -> bool {
    if slice.first() != Some(&b'[') {
        return false;
    }
    let mut j = 1usize;
    let mut saw_alpha = false;
    while j < slice.len() {
        let c = slice[j];
        if c == b']' {
            break;
        }
        if c.is_ascii_alphabetic() {
            saw_alpha = true;
            j += 1;
        } else if c.is_ascii_digit() || c == b'.' || c == b'_' {
            j += 1;
        } else {
            return false;
        }
    }
    saw_alpha
        && j + 3 < slice.len()
        && slice[j] == b']'
        && slice[j + 1] == b':'
        && slice[j + 2] == b':'
        && slice[j + 3].is_ascii_alphabetic()
}

/// PowerShell bootstrap loop passed via `-EncodedCommand`.
/// Reads one JSON request line per invocation from stdin, runs it in the requested `cwd`
/// with optional temporary `env` overrides, and emits unique per-request sentinels to
/// both stdout and stderr so Rust never loses sync or hangs on pipes.
const PS_BOOTSTRAP_SCRIPT: &str = r#"
$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'
$__utf8 = New-Object System.Text.UTF8Encoding($false)
[Console]::InputEncoding = $__utf8
[Console]::OutputEncoding = $__utf8
$OutputEncoding = $__utf8
try { Import-Module Microsoft.PowerShell.Management, Microsoft.PowerShell.Utility -ErrorAction SilentlyContinue } catch {}

$__idleDir = if ($env:TEMP -and (Test-Path -LiteralPath $env:TEMP)) { $env:TEMP } else { 'C:\' }
$__baseEnv = @{}
foreach ($__de in [Environment]::GetEnvironmentVariables('Process').GetEnumerator()) {
    $__baseEnv[[string]$__de.Key] = [string]$__de.Value
}

# Pre-declare all loop-internal variables before snapshotting Global scope so cleanup preserves them.
$__line = $null; $__id = ''; $__exit = 0; $__completed = $false; $__req = $null; $__cwd = ''; $__script = ''
$__psErr = $false; $__sb = $null; $__objBuf = $null; $__fqid = ''; $__curEnv = $null
$__k = $null; $__ks = ''; $__p = $null; $__v = $null; $__f = $null
$__baseVars = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
$__baseFuncs = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
foreach ($__v in (Get-Variable -Scope Global)) { [void]$__baseVars.Add($__v.Name) }
foreach ($__f in (Get-ChildItem Function:\)) { [void]$__baseFuncs.Add($__f.Name) }

while ($true) {
    $__line = [Console]::In.ReadLine()
    if ($null -eq $__line) { break }
    if ([string]::IsNullOrWhiteSpace($__line)) { continue }

    $__id = ''
    $__exit = 0
    $__completed = $false
    try {
        $__req = $__line | ConvertFrom-Json
        $__id = [string]$__req.id
        $__cwd = [string]$__req.cwd
        $__script = [string]$__req.script

        if ($__cwd) {
            Set-Location -LiteralPath $__cwd -ErrorAction Stop
        }

        if ($null -ne $__req.env) {
            foreach ($__p in $__req.env.PSObject.Properties) {
                [Environment]::SetEnvironmentVariable($__p.Name, [string]$__p.Value, 'Process')
            }
        }

        $global:LASTEXITCODE = 0
        $__psErr = $false
        $__sb = [scriptblock]::Create($__script)
        $__objBuf = New-Object System.Collections.Generic.List[object]

        try {
            do {
                & $__sb 2>&1 6>&1 | ForEach-Object {
                    if ($_ -is [System.Management.Automation.ErrorRecord]) {
                        [Console]::Error.WriteLine($_.ToString())
                        [Console]::Error.Flush()
                        $__fqid = [string]$_.FullyQualifiedErrorId
                        if ($__fqid -ne 'NativeCommandError' -and $__fqid -ne 'NativeCommandErrorMessage') {
                            $__psErr = $true
                        }
                    } elseif ($_ -is [System.Management.Automation.InformationRecord]) {
                        if ($__objBuf.Count -gt 0) {
                            $__objBuf | Out-String -Width 4096 -Stream | ForEach-Object {
                                [Console]::Out.WriteLine($_.TrimEnd())
                            }
                            $__objBuf.Clear()
                        }
                        [Console]::Out.WriteLine($_.ToString())
                        [Console]::Out.Flush()
                    } elseif ($_ -is [string]) {
                        if ($__objBuf.Count -gt 0) {
                            $__objBuf | Out-String -Width 4096 -Stream | ForEach-Object {
                                [Console]::Out.WriteLine($_.TrimEnd())
                            }
                            $__objBuf.Clear()
                        }
                        [Console]::Out.WriteLine($_)
                        [Console]::Out.Flush()
                    } else {
                        $__objBuf.Add($_)
                    }
                }
            } while ($false)
        } finally {
            # Flush any buffered formatting/table objects (e.g. Format-Table / Select-Object)
            # even if the script terminated early via `exit` or a terminating error.
            if ($__objBuf.Count -gt 0) {
                $__objBuf | Out-String -Width 4096 -Stream | ForEach-Object {
                    [Console]::Out.WriteLine($_.TrimEnd())
                }
                $__objBuf.Clear()
            }
        }

        if ($null -ne $global:LASTEXITCODE -and [int]$global:LASTEXITCODE -ne 0) {
            $__exit = [int]$global:LASTEXITCODE
        } elseif ($__psErr) {
            $__exit = 1
        } else {
            $__exit = 0
        }
        $__completed = $true
    } catch {
        [Console]::Error.WriteLine($_.ToString())
        $__exit = 1
        $__completed = $true
    } finally {
        # Release any directory handle lock so callers can delete temp/project folders.
        try { Set-Location -LiteralPath $__idleDir -ErrorAction SilentlyContinue } catch {}
        # Restore preferences, env vars (case-sensitive), and remove leaked global vars/functions.
        $ErrorActionPreference = 'Continue'
        $ProgressPreference = 'SilentlyContinue'
        $__curEnv = [Environment]::GetEnvironmentVariables('Process')
        foreach ($__k in @($__curEnv.Keys)) {
            $__ks = [string]$__k
            if (-not $__baseEnv.ContainsKey($__ks)) {
                [Environment]::SetEnvironmentVariable($__ks, $null, 'Process')
            } elseif ([string]$__curEnv[$__k] -cne $__baseEnv[$__ks]) {
                [Environment]::SetEnvironmentVariable($__ks, $__baseEnv[$__ks], 'Process')
            }
        }
        foreach ($__k in $__baseEnv.Keys) {
            if (-not $__curEnv.Contains($__k)) {
                [Environment]::SetEnvironmentVariable($__k, $__baseEnv[$__k], 'Process')
            }
        }
        foreach ($__v in (Get-Variable -Scope Global)) {
            if (-not $__baseVars.Contains($__v.Name)) {
                Remove-Variable -Name $__v.Name -Scope Global -Force -ErrorAction SilentlyContinue
            }
        }
        foreach ($__f in (Get-ChildItem Function:\)) {
            if (-not $__baseFuncs.Contains($__f.Name)) {
                Remove-Item -LiteralPath ("Function:\" + $__f.Name) -Force -ErrorAction SilentlyContinue
            }
        }
        [Console]::Out.Flush()
        [Console]::Error.Flush()
        if ($__id -and $__completed) {
            [Console]::Error.Write(([char]0x1e) + '__WYLDSH_PS_DONE_' + $__id + "`n")
            [Console]::Error.Flush()
            [Console]::Out.Write(([char]0x1e) + '__WYLDSH_PS_DONE_' + $__id + ':' + $__exit + "`n")
            [Console]::Out.Flush()
        }
    }
}
"#;

fn encode_ps_utf16le_base64(script: &str) -> String {
    let mut bytes = Vec::with_capacity(script.len() * 2);
    for unit in script.encode_utf16() {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    base64_encode(&bytes)
}

fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0];
        let b1 = if chunk.len() > 1 { chunk[1] } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] } else { 0 };

        out.push(TABLE[(b0 >> 2) as usize] as char);
        out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(b2 & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn resolve_powershell_exe() -> Result<PathBuf, String> {
    if let Ok(custom) = crate::env_var_compat("WYLDSH_PS_EXE", "FASTSH_PS_EXE") {
        let trimmed = custom.trim();
        if !trimmed.is_empty() {
            let p = PathBuf::from(trimmed);
            if p.is_file() {
                return Ok(p);
            }
            if let Ok(found) = which::which(trimmed) {
                return Ok(found);
            }
            return Err(format!("WYLDSH_PS_EXE '{trimmed}' not found"));
        }
    }

    let sys_ps = PathBuf::from(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe");
    if sys_ps.is_file() {
        return Ok(sys_ps);
    }
    which::which("powershell.exe")
        .or_else(|_| which::which("powershell"))
        .or_else(|_| which::which("pwsh"))
        .map_err(|_| "PowerShell executable not found on this machine".to_string())
}

enum StreamMsg {
    StdoutLine(String),
    StderrLine(String),
    StdoutEof,
    StderrEof,
}

fn push_capped_ps_chunk(buf: &mut String, chunk: &str, append_newline: bool, limit: usize) {
    if buf.len() >= limit {
        return;
    }
    let remaining = limit - buf.len();
    if chunk.len() < remaining {
        buf.push_str(chunk);
        if append_newline {
            buf.push('\n');
        }
    } else {
        let mut end = remaining.min(chunk.len());
        while end > 0 && !chunk.is_char_boundary(end) {
            end -= 1;
        }
        buf.push_str(&chunk[..end]);
    }
}

#[derive(Serialize)]
struct PsRequest<'a> {
    id: &'a str,
    cwd: String,
    script: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    env: Option<HashMap<String, String>>,
}

struct PsWorker {
    job: OwnedHandle,
    process: OwnedHandle,
    pid: u32,
    stdin_write: OwnedHandle,
    rx: mpsc::Receiver<StreamMsg>,
    alive: bool,
}

impl PsWorker {
    fn spawn() -> Result<Self, String> {
        let ps_exe = resolve_powershell_exe()?;
        let encoded = encode_ps_utf16le_base64(PS_BOOTSTRAP_SCRIPT);
        let args = vec![
            OsString::from("-NoLogo"),
            OsString::from("-NoProfile"),
            OsString::from("-NonInteractive"),
            OsString::from("-ExecutionPolicy"),
            OsString::from("Bypass"),
            OsString::from("-EncodedCommand"),
            OsString::from(encoded),
        ];
        let temp_dir = std::env::temp_dir();
        let cwd = if temp_dir.is_dir() {
            temp_dir
        } else {
            PathBuf::from(r"C:\")
        };
        let env = runner_win::cached_process_env();
        let mut spawned: SpawnedProcess = runner_win::spawn_isolated(&ps_exe, &args, &cwd, &env)?;

        let stdin_write = spawned.stdin_write.take().ok_or("missing ps stdin")?;
        let stdout_read = spawned.stdout_read.take().ok_or("missing ps stdout")?;
        let stderr_read = spawned.stderr_read.take().ok_or("missing ps stderr")?;

        let (tx, rx) = mpsc::channel();
        spawn_pipe_line_reader(stdout_read, tx.clone(), true);
        spawn_pipe_line_reader(stderr_read, tx, false);

        Ok(Self {
            job: spawned.job,
            process: spawned.process,
            pid: spawned.pid,
            stdin_write,
            rx,
            alive: true,
        })
    }

    fn kill(&mut self) {
        self.alive = false;
        runner_win::terminate_job(&self.job, 124);
    }

    fn run(
        &mut self,
        script: &str,
        cwd: &Path,
        extra_env: Option<&HashMap<OsString, OsString>>,
        timeout_ms: Option<u64>,
        cancel: Option<&crate::shell::CancelHandle>,
    ) -> Result<(i32, String, String, bool, runner_win::ReapedHelperSummary), String> {
        let nonce = format!(
            "{}_{}",
            std::process::id(),
            PS_NONCE_SEQ.fetch_add(1, Ordering::Relaxed)
        );
        let env_map = extra_env.map(|m| {
            m.iter()
                .map(|(k, v)| {
                    (
                        k.to_string_lossy().into_owned(),
                        v.to_string_lossy().into_owned(),
                    )
                })
                .collect::<HashMap<String, String>>()
        });
        let req = PsRequest {
            id: &nonce,
            cwd: cwd.to_string_lossy().into_owned(),
            script,
            env: env_map,
        };
        let mut payload = serde_json::to_string(&req).map_err(|e| format!("ps encode error: {e}"))?;
        payload.push('\n');

        if let Err(e) = runner_win::write_all_handle(&self.stdin_write, payload.as_bytes()) {
            self.kill();
            return Err(format!("ps worker write failed: {e}"));
        }

        let out_marker = format!("{SENTINEL_PREFIX}{nonce}:");
        let err_marker = format!("{SENTINEL_PREFIX}{nonce}");
        let deadline = timeout_ms.and_then(|ms| {
            Instant::now()
                .checked_add(Duration::from_millis(ms.min(crate::shell::MAX_TIMEOUT_MS)))
        });
        let tap = crate::shell::ExecStats::for_request(cancel).tap;

        let mut stdout_buf = String::new();
        let mut stderr_buf = String::new();
        let mut stdout_done = false;
        let mut stderr_done = false;
        let mut exit_code: i32 = 0;

        while !(stdout_done && stderr_done) {
            if cancel.is_some_and(crate::shell::CancelHandle::is_cancelled) {
                let helpers = runner_win::count_surviving_helpers(&self.job, self.pid);
                self.kill();
                return Ok((124, stdout_buf, stderr_buf, false, helpers));
            }
            let wait_step = match (deadline, cancel.is_some()) {
                (Some(dl), has_cancel) => {
                    let now = Instant::now();
                    if now >= dl {
                        let helpers = runner_win::count_surviving_helpers(&self.job, self.pid);
                        self.kill();
                        return Ok((124, stdout_buf, stderr_buf, true, helpers));
                    }
                    let rem = dl.duration_since(now);
                    Some(if has_cancel {
                        rem.min(Duration::from_millis(25))
                    } else {
                        rem
                    })
                }
                (None, true) => Some(Duration::from_millis(25)),
                (None, false) => None,
            };
            let msg = match wait_step {
                Some(dur) => match self.rx.recv_timeout(dur) {
                    Ok(m) => m,
                    Err(mpsc::RecvTimeoutError::Timeout) => {
                        if cancel.is_some_and(crate::shell::CancelHandle::is_cancelled) {
                            let helpers = runner_win::count_surviving_helpers(&self.job, self.pid);
                            self.kill();
                            return Ok((124, stdout_buf, stderr_buf, false, helpers));
                        }
                        if deadline.is_some_and(|dl| Instant::now() >= dl) {
                            let helpers = runner_win::count_surviving_helpers(&self.job, self.pid);
                            self.kill();
                            return Ok((124, stdout_buf, stderr_buf, true, helpers));
                        }
                        continue;
                    }
                    Err(mpsc::RecvTimeoutError::Disconnected) => {
                        let helpers = runner_win::count_surviving_helpers(&self.job, self.pid);
                        self.alive = false;
                        let code = runner_win::wait_process_exit(&self.process);
                        return Ok((code, stdout_buf, stderr_buf, false, helpers));
                    }
                },
                None => match self.rx.recv() {
                    Ok(m) => m,
                    Err(_) => {
                        let helpers = runner_win::count_surviving_helpers(&self.job, self.pid);
                        self.alive = false;
                        let code = runner_win::wait_process_exit(&self.process);
                        return Ok((code, stdout_buf, stderr_buf, false, helpers));
                    }
                },
            };

            match msg {
                StreamMsg::StdoutLine(line) => {
                    if let Some(pos) = line.find(&out_marker) {
                        let before = &line[..pos];
                        if !before.is_empty() {
                            if let Some(ref t) = tap {
                                t.send(crate::session::Stream::Stdout, before.as_bytes());
                            }
                            push_capped_ps_chunk(
                                &mut stdout_buf,
                                before,
                                false,
                                runner_win::MAX_PIPE_CAPTURE_BYTES,
                            );
                        }
                        let after = line[pos + out_marker.len()..].trim();
                        exit_code = after.parse::<i32>().unwrap_or(1);
                        stdout_done = true;
                    } else {
                        if let Some(ref t) = tap {
                            t.send(crate::session::Stream::Stdout, line.as_bytes());
                            t.send(crate::session::Stream::Stdout, b"\n");
                        }
                        push_capped_ps_chunk(
                            &mut stdout_buf,
                            &line,
                            true,
                            runner_win::MAX_PIPE_CAPTURE_BYTES,
                        );
                    }
                }
                StreamMsg::StderrLine(line) => {
                    if let Some(pos) = line.find(&err_marker) {
                        let before = &line[..pos];
                        if !before.is_empty() {
                            if let Some(ref t) = tap {
                                t.send(crate::session::Stream::Stderr, before.as_bytes());
                            }
                            push_capped_ps_chunk(
                                &mut stderr_buf,
                                before,
                                false,
                                runner_win::MAX_PIPE_CAPTURE_BYTES,
                            );
                        }
                        stderr_done = true;
                    } else {
                        if let Some(ref t) = tap {
                            t.send(crate::session::Stream::Stderr, line.as_bytes());
                            t.send(crate::session::Stream::Stderr, b"\n");
                        }
                        push_capped_ps_chunk(
                            &mut stderr_buf,
                            &line,
                            true,
                            runner_win::MAX_PIPE_CAPTURE_BYTES,
                        );
                    }
                }
                StreamMsg::StdoutEof => {
                    self.alive = false;
                    stdout_done = true;
                    if stderr_done {
                        exit_code = runner_win::wait_process_exit(&self.process);
                    }
                }
                StreamMsg::StderrEof => {
                    self.alive = false;
                    stderr_done = true;
                    if stdout_done {
                        exit_code = runner_win::wait_process_exit(&self.process);
                    }
                }
            }
        }

        // Trim a single trailing empty line if PowerShell's Out-String emitted extra blank padding.
        while stdout_buf.ends_with("\n\n") {
            stdout_buf.pop();
        }
        if stdout_buf == "\n" {
            stdout_buf.clear();
        }

        // If the script left orphaned background child processes alive inside the Job Object,
        // reap them immediately and retire this worker so late child output cannot leak into
        // subsequent calls on the warm pool. Verified detached `adb.exe fork-server server`
        // daemons close inherited stdio pipes immediately and are allowed to persist with the
        // warm worker (and are still reaped when the worker is killed or dropped).
        let reaped_helpers = if self.alive {
            runner_win::count_surviving_helpers_for_ps_pool(&self.job, self.pid)
        } else {
            runner_win::count_surviving_helpers(&self.job, self.pid)
        };
        if reaped_helpers.count > 0 {
            self.kill();
        }

        Ok((exit_code, stdout_buf, stderr_buf, false, reaped_helpers))
    }
}

impl Drop for PsWorker {
    fn drop(&mut self) {
        runner_win::terminate_job(&self.job, 0);
    }
}

fn spawn_pipe_line_reader(handle: OwnedHandle, tx: mpsc::Sender<StreamMsg>, is_stdout: bool) {
    thread::spawn(move || {
        let mut raw = [0u8; 16 * 1024];
        let mut pending: Vec<u8> = Vec::with_capacity(4096);
        loop {
            match runner_win::read_pipe_chunk(&handle, &mut raw) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    pending.extend_from_slice(&raw[..n]);
                    while let Some(nl_pos) = pending.iter().position(|&b| b == b'\n') {
                        let mut line_bytes = pending.drain(..=nl_pos).collect::<Vec<u8>>();
                        line_bytes.pop(); // remove '\n'
                        if line_bytes.last() == Some(&b'\r') {
                            line_bytes.pop();
                        }
                        let line = String::from_utf8_lossy(&line_bytes).into_owned();
                        let msg = if is_stdout {
                            StreamMsg::StdoutLine(line)
                        } else {
                            StreamMsg::StderrLine(line)
                        };
                        if tx.send(msg).is_err() {
                            return;
                        }
                    }
                }
            }
        }
        if !pending.is_empty() {
            if pending.last() == Some(&b'\r') {
                pending.pop();
            }
            let line = String::from_utf8_lossy(&pending).into_owned();
            let msg = if is_stdout {
                StreamMsg::StdoutLine(line)
            } else {
                StreamMsg::StderrLine(line)
            };
            let _ = tx.send(msg);
        }
        let _ = tx.send(if is_stdout {
            StreamMsg::StdoutEof
        } else {
            StreamMsg::StderrEof
        });
    });
}

struct PsWorkerPool {
    idle: Mutex<Vec<PsWorker>>,
}

impl PsWorkerPool {
    fn new() -> Self {
        Self {
            idle: Mutex::new(Vec::new()),
        }
    }

    fn acquire(&self) -> Result<(PsWorker, bool), String> {
        if let Ok(mut guard) = self.idle.lock() {
            while let Some(w) = guard.pop() {
                if w.alive {
                    return Ok((w, true));
                }
            }
        }
        let w = PsWorker::spawn()?;
        Ok((w, false))
    }

    fn release(&self, worker: PsWorker) {
        if !worker.alive {
            return;
        }
        if let Ok(mut guard) = self.idle.lock() {
            if guard.len() < MAX_WARM_WORKERS {
                guard.push(worker);
            }
        }
    }
}

fn pool() -> &'static PsWorkerPool {
    PS_POOL.get_or_init(PsWorkerPool::new)
}

/// Runs a PowerShell script inside the warm persistent worker pool.
#[cfg(test)]
pub async fn run_powershell(
    script: &str,
    cwd: &Path,
    extra_env: Option<&HashMap<OsString, OsString>>,
    timeout_ms: Option<u64>,
    start: Instant,
) -> anyhow::Result<RunOutput> {
    run_powershell_with_cancel(script, cwd, extra_env, timeout_ms, start, None).await
}

pub async fn run_powershell_with_cancel(
    script: &str,
    cwd: &Path,
    extra_env: Option<&HashMap<OsString, OsString>>,
    timeout_ms: Option<u64>,
    start: Instant,
    cancel: Option<crate::shell::CancelHandle>,
) -> anyhow::Result<RunOutput> {
    if timeout_ms == Some(0) {
        let elapsed = start.elapsed();
        return Ok(RunOutput {
            stdout: String::new(),
            raw_stdout_bytes: None,
            stderr: String::new(),
            exit_code: 124,
            elapsed_ms: elapsed.as_millis(),
            elapsed_us: elapsed.as_micros(),
            used_builtin: false,
            used_external: true,
            reaped_helpers: 0,
            timed_out: true,
            web_tag: None,
            hint: None,
            source_ref: None,
            web_raw_bytes: 0,
            web_hits: 0,
            web_cached_hits: 0,
        });
    }
    let script_owned = script.to_string();
    let cwd_owned = cwd.to_path_buf();
    let extra_owned = extra_env.cloned();

    let (exit_code, stdout, stderr, timed_out, reaped, was_warm) =
        tokio::task::spawn_blocking(
            move || -> Result<(i32, String, String, bool, runner_win::ReapedHelperSummary, bool), String> {
                let p = pool();
                let (mut worker, was_warm) = p.acquire()?;
                let res = worker.run(
                    &script_owned,
                    &cwd_owned,
                    extra_owned.as_ref(),
                    timeout_ms,
                    cancel.as_ref(),
                );
                match res {
                    Ok((code, out, err, to, reaped)) => {
                        if worker.alive && !to && reaped.count == 0 {
                            p.release(worker);
                        }
                        Ok((code, out, err, to, reaped, was_warm))
                    }
                    Err(_) if was_warm && !cancel.as_ref().is_some_and(crate::shell::CancelHandle::is_cancelled) => {
                        // Warm worker died before receiving the request; retry once with a fresh worker.
                        drop(worker);
                        let (mut fresh, _) = p.acquire()?;
                        let (code, out, err, to, reaped) = fresh.run(
                            &script_owned,
                            &cwd_owned,
                            extra_owned.as_ref(),
                            timeout_ms,
                            cancel.as_ref(),
                        )?;
                        if fresh.alive && !to && reaped.count == 0 {
                            p.release(fresh);
                        }
                        Ok((code, out, err, to, reaped, false))
                    }
                    Err(e) => Err(e),
                }
            },
        )
        .await
        .map_err(|e| anyhow::anyhow!("ps worker join error: {e}"))?
        .map_err(anyhow::Error::msg)?;

    let elapsed = start.elapsed();
    let hint = build_ps_hint(was_warm, reaped.sccache);
    Ok(RunOutput {
        stdout,
        raw_stdout_bytes: None,
        stderr,
        exit_code,
        elapsed_ms: elapsed.as_millis(),
        elapsed_us: elapsed.as_micros(),
        used_builtin: false,
        used_external: true,
        reaped_helpers: reaped.count,
        timed_out,
        web_tag: None,
        hint: Some(hint),
        source_ref: None,
        web_raw_bytes: 0,
        web_hits: 0,
        web_cached_hits: 0,
    })
}

fn build_ps_hint(was_warm: bool, reaped_sccache: bool) -> String {
    let mut hint = Some(if was_warm { "ps-warm" } else { "ps-cold" }.to_string());
    if reaped_sccache {
        crate::shell::append_hint_note(&mut hint, crate::shell::SCCACHE_REAPED_TIP);
    }
    hint.unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_unambiguous_powershell_commands() {
        assert_eq!(
            detect_powershell("Get-ChildItem -Name"),
            Some("Get-ChildItem -Name")
        );
        assert_eq!(
            detect_powershell("get-item Cargo.toml | select-object Length"),
            Some("get-item Cargo.toml | select-object Length")
        );
        assert_eq!(
            detect_powershell("$env:PATH -split ';' | Select-Object -First 3"),
            Some("$env:PATH -split ';' | Select-Object -First 3")
        );
        assert_eq!(
            detect_powershell("[System.Environment]::ProcessorCount"),
            Some("[System.Environment]::ProcessorCount")
        );
        assert_eq!(
            detect_powershell("Invoke-RestMethod -Uri https://example.com -Headers @{\"A\"=\"B\"}"),
            Some("Invoke-RestMethod -Uri https://example.com -Headers @{\"A\"=\"B\"}")
        );
        assert_eq!(
            detect_powershell("Test-Path Cargo.toml"),
            Some("Test-Path Cargo.toml")
        );
        assert_eq!(
            detect_powershell("git status; $LASTEXITCODE"),
            Some("git status; $LASTEXITCODE")
        );
        assert_eq!(
            detect_powershell("1..3 | % { $_ * 2 }"),
            Some("1..3 | % { $_ * 2 }")
        );
        assert_eq!(detect_powershell("ps: 1 + 2"), Some("1 + 2"));
        assert_eq!(detect_powershell("pwsh: Write-Output hi"), Some("Write-Output hi"));
        assert_eq!(
            detect_powershell("$x = 'a,b'; $x.Split(',')[1]"),
            Some("$x = 'a,b'; $x.Split(',')[1]")
        );
        assert_eq!(
            detect_powershell("echo hi; $n=1; $n += 4; $n"),
            Some("echo hi; $n=1; $n += 4; $n")
        );
        assert_eq!(
            detect_powershell("[math]::Max(3, 7)"),
            Some("[math]::Max(3, 7)")
        );
        assert_eq!(
            detect_powershell("[Environment]::NewLine.Length"),
            Some("[Environment]::NewLine.Length")
        );
    }

    #[test]
    fn keeps_posix_and_builtins_on_fast_path() {
        assert_eq!(detect_powershell("echo hello"), None);
        assert_eq!(detect_powershell("rg -n \"Get-ChildItem\" src/"), None);
        assert_eq!(detect_powershell("grep '$env:PATH' README.md"), None);
        assert_eq!(detect_powershell("fd -e rs . | xargs wc -l | sort -rn | head -n 5"), None);
        assert_eq!(detect_powershell("git status && git diff --stat"), None);
        assert_eq!(detect_powershell("cargo test --locked"), None);
        assert_eq!(detect_powershell("[ -f Cargo.toml ] && echo ok"), None);
        assert_eq!(detect_powershell("test 1 -eq 1 && echo yes"), None);
        assert_eq!(detect_powershell("[ $x = foo ] && echo ok"), None);
        assert_eq!(detect_powershell("test $a = $b && echo same"), None);
        assert_eq!(detect_powershell("pid=123; echo $pid"), None);
        assert_eq!(detect_powershell("mytool -is json -as text"), None);
        assert_eq!(detect_powershell("printf 'a b\\nc d\\n' | xargs -I{} echo [{}]"), None);
        assert_eq!(detect_powershell("(echo hi) & echo bye"), None);
        assert_eq!(
            detect_powershell("powershell -NoProfile -NonInteractive -Command exit 0"),
            None
        );
        // PR #265 Bash-vs-PowerShell boundaries: positional `$1 = 5`, Bash-bound vars, globs.
        assert_eq!(detect_powershell("$1 = 5"), None);
        assert_eq!(detect_powershell("set -- echo; $1 = 5"), None);
        assert_eq!(detect_powershell("x=echo; $x = 5"), None);
        assert_eq!(detect_powershell("for c in echo; do $c = 5; done"), None);
        assert_eq!(detect_powershell("$CMD --opt=1"), None);
        assert_eq!(detect_powershell("[abc]*"), None);
    }

    static PS_TEST_LOCK: std::sync::OnceLock<tokio::sync::Mutex<()>> = std::sync::OnceLock::new();

    async fn lock_ps_tests() -> tokio::sync::MutexGuard<'static, ()> {
        PS_TEST_LOCK
            .get_or_init(|| tokio::sync::Mutex::new(()))
            .lock()
            .await
    }

    #[tokio::test]
    async fn warm_powershell_pool_executes_and_reuses_worker() {
        let _guard = lock_ps_tests().await;
        let cwd = std::env::current_dir().unwrap();
        let out1 = run_powershell("Write-Output 'hello-ps'", &cwd, None, Some(30_000), Instant::now())
            .await
            .unwrap();
        assert_eq!(out1.exit_code, 0);
        assert_eq!(out1.stdout.trim(), "hello-ps");
        assert!(out1.stderr.trim().is_empty(), "unexpected stderr: {}", out1.stderr);

        let out2 = run_powershell(
            "Get-Item Cargo.toml | Select-Object -ExpandProperty Name",
            &cwd,
            None,
            Some(15_000),
            Instant::now(),
        )
        .await
        .unwrap();
        assert_eq!(out2.exit_code, 0);
        assert_eq!(out2.stdout.trim(), "Cargo.toml");
        assert_eq!(out2.hint.as_deref(), Some("ps-warm"));
    }

    #[tokio::test]
    async fn warm_powershell_captures_errors_exit_codes_and_env() {
        let _guard = lock_ps_tests().await;
        let cwd = std::env::current_dir().unwrap();

        let mut env = HashMap::new();
        env.insert(OsString::from("WYLDSH_TEST_VAR"), OsString::from("value_42"));
        let out_env = run_powershell("$env:WYLDSH_TEST_VAR", &cwd, Some(&env), Some(30_000), Instant::now())
            .await
            .unwrap();
        assert_eq!(out_env.exit_code, 0);
        assert_eq!(out_env.stdout.trim(), "value_42");

        // Env override must not leak to the next call on the same warm worker.
        let out_clean = run_powershell("if ($env:WYLDSH_TEST_VAR) { 'LEAKED' } else { 'CLEAN' }", &cwd, None, Some(15_000), Instant::now())
            .await
            .unwrap();
        assert_eq!(out_clean.stdout.trim(), "CLEAN");

        // Exception returns non-zero exit code and stderr, while keeping worker healthy.
        let out_err = run_powershell("throw 'boom-test'", &cwd, None, Some(15_000), Instant::now())
            .await
            .unwrap();
        assert_ne!(out_err.exit_code, 0);
        assert!(out_err.stderr.contains("boom-test"), "stderr was: {}", out_err.stderr);

        // Next command still succeeds on warm worker.
        let out_after = run_powershell("2 + 2", &cwd, None, Some(15_000), Instant::now())
            .await
            .unwrap();
        assert_eq!(out_after.exit_code, 0);
        assert_eq!(out_after.stdout.trim(), "4");
    }

    #[tokio::test]
    async fn warm_powershell_enforces_timeout_and_recovers() {
        let _guard = lock_ps_tests().await;
        let cwd = std::env::current_dir().unwrap();
        let out_to = run_powershell("Start-Sleep -Seconds 10", &cwd, None, Some(400), Instant::now())
            .await
            .unwrap();
        assert!(out_to.timed_out);
        assert_eq!(out_to.exit_code, 124);

        // Pool recovers cleanly after a timed-out worker is killed.
        let out_ok = run_powershell("Write-Output 'recovered'", &cwd, None, Some(30_000), Instant::now())
            .await
            .unwrap();
        assert_eq!(out_ok.exit_code, 0);
        assert_eq!(out_ok.stdout.trim(), "recovered");
    }

    #[tokio::test]
    async fn shell_run_and_batch_mix_posix_and_powershell() {
        let _guard = lock_ps_tests().await;
        let cwd = std::env::current_dir().unwrap();
        let cwd_str = cwd.to_string_lossy().into_owned();

        // Non-terminating cmdlet error returns non-zero exit code + stderr.
        let missing = crate::shell::run_command(
            "Get-Item 'definitely_nonexistent_wyldsh_test_file_xyz'",
            Some(&cwd_str),
            Some(30_000),
        )
        .await
        .unwrap();
        assert_ne!(missing.exit_code, 0);
        assert!(!missing.stderr.trim().is_empty());

        // Native exe non-zero exit code propagates via $LASTEXITCODE.
        let native_fail = crate::shell::run_command(
            "ps: cmd /c \"exit 7\"",
            Some(&cwd_str),
            Some(15_000),
        )
        .await
        .unwrap();
        assert_eq!(native_fail.exit_code, 7);

        // Mixed run_batch executes POSIX built-in and PowerShell cmdlet in parallel.
        let jobs = vec![
            crate::shell::BatchJob {
                id: Some("posix".into()),
                cmd: "echo posix-ok".into(),
                cwd: Some(cwd_str.clone()),
                target: None,
                timeout_ms: Some(15_000),
                after: vec![],
                after_any: vec![],
                reserve_output_bytes: None,
            },
            crate::shell::BatchJob {
                id: Some("ps".into()),
                cmd: "Get-Item Cargo.toml | Select-Object -ExpandProperty Name".into(),
                cwd: Some(cwd_str),
                target: None,
                timeout_ms: Some(15_000),
                after: vec![],
                after_any: vec![],
                reserve_output_bytes: None,
            },
        ];
        let batch = crate::shell::run_batch(jobs, None).await;
        assert_eq!(batch.results.len(), 2);
        let r0 = batch.results[0].as_ref().unwrap();
        let r1 = batch.results[1].as_ref().unwrap();
        assert_eq!(r0.exit_code, 0);
        assert_eq!(r0.stdout.trim(), "posix-ok");
        assert!(r0.used_builtin);
        assert_eq!(r1.exit_code, 0);
        assert_eq!(r1.stdout.trim(), "Cargo.toml");
    }

    #[tokio::test]
    async fn warm_powershell_releases_cwd_lock_isolates_script_env_and_preserves_long_lines() {
        let _guard = lock_ps_tests().await;
        // 1. Directory lock must be released after command completes.
        let temp_dir = std::env::temp_dir().join(format!("wyldsh_ps_cwd_lock_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&temp_dir);
        std::fs::create_dir_all(&temp_dir).unwrap();
        let out_dir = run_powershell("Get-Location | Select-Object -ExpandProperty Path", &temp_dir, None, Some(30_000), Instant::now())
            .await
            .unwrap();
        assert_eq!(out_dir.exit_code, 0);
        std::fs::remove_dir_all(&temp_dir).expect("warm PS worker must not hold directory handle lock");

        // 2. Script-level `$env:` mutation and `$ErrorActionPreference` must not leak across calls.
        let cwd = std::env::current_dir().unwrap();
        let out_mut = run_powershell(
            "$env:WYLDSH_LEAK_CHECK = 'leaked'; $ErrorActionPreference = 'Stop'; Write-Host 'host-msg'",
            &cwd,
            None,
            Some(15_000),
            Instant::now(),
        )
        .await
        .unwrap();
        assert_eq!(out_mut.exit_code, 0);
        assert!(out_mut.stdout.contains("host-msg"), "Write-Host output missing: {}", out_mut.stdout);

        let out_check = run_powershell(
            "\"$($env:WYLDSH_LEAK_CHECK)|$ErrorActionPreference\"",
            &cwd,
            None,
            Some(15_000),
            Instant::now(),
        )
        .await
        .unwrap();
        assert_eq!(out_check.exit_code, 0);
        assert_eq!(out_check.stdout.trim(), "|Continue");

        // 3. Long single-line string (> 400 chars) must NOT wrap at 200 columns.
        let out_long = run_powershell(
            "Write-Output ('A' * 500)",
            &cwd,
            None,
            Some(15_000),
            Instant::now(),
        )
        .await
        .unwrap();
        assert_eq!(out_long.exit_code, 0);
        assert_eq!(out_long.stdout.trim().len(), 500);
        assert!(!out_long.stdout.trim().contains('\n'));
    }

    #[tokio::test]
    async fn warm_powershell_streams_before_timeout_cleans_globals_and_reaps_orphans() {
        let _guard = lock_ps_tests().await;
        let cwd = std::env::current_dir().unwrap();

        // Warm up the pool first so heavy parallel test CPU contention does not
        // consume the 1.5s timeout budget on cold PowerShell startup.
        let _ = run_powershell("Write-Output 'warmup'", &cwd, None, Some(30_000), Instant::now())
            .await
            .unwrap();

        // 1. Streaming string output arrives even if the script later times out.
        let out_stream = run_powershell(
            "Write-Output 'streamed-before-timeout'; Start-Sleep -Seconds 10",
            &cwd,
            None,
            Some(2_000),
            Instant::now(),
        )
        .await
        .unwrap();
        assert!(out_stream.timed_out);
        assert_eq!(out_stream.exit_code, 124);
        assert!(
            out_stream.stdout.contains("streamed-before-timeout"),
            "expected partial streamed output, got: {:?}",
            out_stream.stdout
        );

        // 2. Global variables, global functions, and case-only env changes do not leak across calls.
        let orig_user = std::env::var("USERNAME").unwrap_or_default();
        let out_define = run_powershell(
            "$global:WYLDSH_GLOBAL_LEAK = 'dirty'; function global:WyldshLeakedFn { 'fn-dirty' }; $origVal = $env:USERNAME; if ($origVal) { $env:USERNAME = $origVal.ToUpper() }; Write-Output 'defined'",
            &cwd,
            None,
            Some(15_000),
            Instant::now(),
        )
        .await
        .unwrap();
        assert_eq!(out_define.exit_code, 0);
        assert_eq!(out_define.stdout.trim(), "defined");

        let out_isolated = run_powershell(
            "$v = if (Test-Path Variable:global:WYLDSH_GLOBAL_LEAK) { 'LEAK' } else { 'OK' }; $f = if (Test-Path Function:WyldshLeakedFn) { 'LEAK' } else { 'OK' }; Write-Output \"$v|$f|$($env:USERNAME)\"",
            &cwd,
            None,
            Some(15_000),
            Instant::now(),
        )
        .await
        .unwrap();
        assert_eq!(out_isolated.exit_code, 0);
        assert_eq!(out_isolated.stdout.trim(), format!("OK|OK|{orig_user}"));

        // 3. Orphaned background child process inside a PS script is reaped and worker retired cleanly.
        let out_orphan = run_powershell(
            "Start-Process -FilePath cmd.exe -ArgumentList '/c ping -n 20 127.0.0.1 >nul' -WindowStyle Hidden; Write-Output 'parent-done'",
            &cwd,
            None,
            Some(15_000),
            Instant::now(),
        )
        .await
        .unwrap();
        assert_eq!(out_orphan.exit_code, 0);
        assert_eq!(out_orphan.stdout.trim(), "parent-done");
        assert!(
            out_orphan.reaped_helpers >= 1,
            "expected orphan helper to be reaped, got {}",
            out_orphan.reaped_helpers
        );

        // Pool still works cleanly after retiring the contaminated worker.
        let out_fresh = run_powershell("Write-Output 'clean-after-reap'", &cwd, None, Some(15_000), Instant::now())
            .await
            .unwrap();
        assert_eq!(out_fresh.exit_code, 0);
        assert_eq!(out_fresh.stdout.trim(), "clean-after-reap");
    }

    #[test]
    fn detect_powershell_does_not_swallow_closing_quote_after_trailing_backtick() {
        // POSIX double-quoted argument ending in literal backtick followed by another command.
        assert!(detect_powershell(r#"echo "foo`" && echo bar"#).is_none());
        assert!(detect_powershell(r#"echo "foo`" && Get-ChildItem ."#).is_some());
        // Valid PowerShell escaped quote inside double quotes still does not prematurely close.
        assert!(detect_powershell(r#"echo "a `"Get-Item`" b""#).is_none());
    }

    #[test]
    fn detect_powershell_rejects_lowercase_cli_tools_and_preserves_posix_backtick_quotes() {
        for posix_cmd in [
            "get-token --json",
            "set-env FOO=1",
            "format-patch HEAD~1",
            "trace-cmd record",
            "show-stats --all",
            "git status && get-deps",
            r#"echo "foo`" && echo "bar""#,
        ] {
            assert!(
                detect_powershell(posix_cmd).is_none(),
                "POSIX command falsely routed to PowerShell: {posix_cmd}"
            );
        }
        assert!(detect_powershell("Get-ChildItem .").is_some());
        assert!(detect_powershell("get-childitem .").is_some());
        assert!(detect_powershell(r#"echo "foo`" && Get-ChildItem ."#).is_some());
    }

    #[tokio::test]
    async fn powershell_cancel_handle_aborts_inflight_command() {
        let _guard = lock_ps_tests().await;
        let cancel = crate::shell::CancelHandle::new();
        let cancel_bg = cancel.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(120)).await;
            cancel_bg.cancel();
        });
        let t0 = Instant::now();
        let res = crate::shell::run_command_with_root_cancel(
            "ps: Start-Sleep -Seconds 10; Write-Output 'never'",
            None,
            Some(15_000),
            None,
            Some(cancel),
        )
        .await
        .unwrap();
        assert_eq!(res.exit_code, 124, "expected cancelled exit 124, got {}", res.exit_code);
        assert!(
            t0.elapsed() < Duration::from_secs(4),
            "cancellation did not abort in-flight PowerShell promptly: {:?}",
            t0.elapsed()
        );
    }

    #[tokio::test]
    async fn ps_worker_caps_captured_stdout_to_pipe_limit_and_stays_alive() {
        let _guard = lock_ps_tests().await;
        let mut worker = PsWorker::spawn().expect("spawn ps worker");
        let cwd = std::env::temp_dir();
        // Emit ~18 MiB (> runner_win::MAX_PIPE_CAPTURE_BYTES = 16 MiB) quickly via Console::Out.
        let big_script = "$s = 'x' * 65536; for ($i = 0; $i -lt 288; $i++) { [Console]::Out.WriteLine($s) }";
        let (code, stdout, stderr, timed_out, _) = worker
            .run(big_script, &cwd, None, Some(30_000), None)
            .expect("big ps run");
        assert_eq!(code, 0, "expected exit 0, stderr={stderr}");
        assert!(!timed_out, "big ps run timed out");
        assert!(
            stdout.len() <= runner_win::MAX_PIPE_CAPTURE_BYTES,
            "PsWorker stdout exceeded MAX_PIPE_CAPTURE_BYTES: {} > {}",
            stdout.len(),
            runner_win::MAX_PIPE_CAPTURE_BYTES
        );
        assert!(worker.alive, "PsWorker should remain alive after capped output");

        // Follow-up command on the same warm worker must still succeed cleanly.
        let (code2, stdout2, stderr2, _, _) = worker
            .run("Write-Output 'still_alive'", &cwd, None, Some(5_000), None)
            .expect("follow-up ps run");
        assert_eq!(code2, 0, "follow-up failed: {stderr2}");
        assert_eq!(stdout2.trim(), "still_alive");
    }

    #[tokio::test]
    async fn warm_powershell_preserves_format_table_and_object_output() {
        let _guard = lock_ps_tests().await;
        let cwd = std::env::current_dir().unwrap();
        for (script, expected_code, must_contain) in [
            ("Get-Item Cargo.toml | Select-Object Name, Length", 0, "Cargo.toml"),
            ("Get-Item Cargo.toml | Format-Table -AutoSize", 0, "Cargo.toml"),
            ("[pscustomobject]@{a=1}; echo end", 0, "end"),
            ("Get-Item Cargo.toml | Select-Object Name; cmd.exe /c exit 7", 7, "Cargo.toml"),
        ] {
            let out = run_powershell(script, &cwd, None, Some(30_000), Instant::now())
                .await
                .unwrap();
            assert_eq!(out.exit_code, expected_code, "{script}: stderr={}", out.stderr);
            assert!(
                out.stdout.contains(must_contain),
                "{script}: expected {must_contain:?} in {:?}",
                out.stdout
            );
        }
    }

    #[tokio::test]
    async fn warm_powershell_exit_code_propagates_retires_worker_and_contains_break() {
        let _guard = lock_ps_tests().await;
        let cwd = std::env::current_dir().unwrap();

        // 1. `exit 42` must propagate exit code 42 (not 0), flush output, and retire the dead worker.
        let out_exit = run_powershell(
            "Write-Output 'before-exit'; exit 42",
            &cwd,
            None,
            Some(30_000),
            Instant::now(),
        )
        .await
        .unwrap();
        assert_eq!(out_exit.exit_code, 42, "stderr={}", out_exit.stderr);
        assert!(out_exit.stdout.contains("before-exit"), "{:?}", out_exit.stdout);

        // Follow-up command after `exit 42` spawns a fresh healthy worker.
        let out_after = run_powershell(
            "Write-Output 'after-retire'",
            &cwd,
            None,
            Some(30_000),
            Instant::now(),
        )
        .await
        .unwrap();
        assert_eq!(out_after.exit_code, 0, "stderr={}", out_after.stderr);
        assert_eq!(out_after.stdout.trim(), "after-retire");

        // 2. Top-level `break` is contained inside `do { ... } while ($false)` and keeps worker alive.
        let mut worker = PsWorker::spawn().expect("spawn ps worker");
        let (code_brk, out_brk, err_brk, _, _) = worker
            .run(
                "Write-Output 'before-break'; break; Write-Output 'after-break'",
                &cwd,
                None,
                Some(15_000),
                None,
            )
            .expect("break ps run");
        assert_eq!(code_brk, 0, "stderr={err_brk}");
        assert!(out_brk.contains("before-break"), "{out_brk:?}");
        assert!(!out_brk.contains("after-break"), "{out_brk:?}");
        assert!(worker.alive, "top-level break must not terminate bootstrap loop");

        let (code_next, out_next, err_next, _, _) = worker
            .run("Write-Output 'still-warm'", &cwd, None, Some(10_000), None)
            .expect("post-break ps run");
        assert_eq!(code_next, 0, "stderr={err_next}");
        assert_eq!(out_next.trim(), "still-warm");
    }

    #[tokio::test]
    async fn warm_powershell_u64_max_timeout_does_not_panic() {
        let cwd = std::env::current_dir().unwrap();
        let out = run_powershell(
            "Write-Output 'ok-max'",
            &cwd,
            None,
            Some(u64::MAX),
            Instant::now(),
        )
        .await
        .unwrap();
        assert_eq!(out.exit_code, 0, "stderr={}", out.stderr);
        assert_eq!(out.stdout.trim(), "ok-max");
    }

    #[test]
    fn ps_hint_appends_sccache_tip_without_replacing_warm_or_cold_label() {
        assert_eq!(build_ps_hint(true, false), "ps-warm");
        assert_eq!(build_ps_hint(false, false), "ps-cold");
        assert_eq!(
            build_ps_hint(true, true),
            format!("ps-warm · {}", crate::shell::SCCACHE_REAPED_TIP)
        );
        assert_eq!(
            build_ps_hint(false, true),
            format!("ps-cold · {}", crate::shell::SCCACHE_REAPED_TIP)
        );
    }
}
