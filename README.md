<p align="center">
  <img src="docs/banner.png" alt="WYLDSH — Wildly fast Windows shell for AI agents" width="100%" />
</p>

<p align="center">
  <strong><code>wyldsh</code> ("wild-sh") — wildly fast native Windows 10/11 command runner, warm PowerShell pool, web distiller, and 3-tool MCP server in one standalone <code>.exe</code>.</strong>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/platform-Windows%2010%2F11%20(x64%20%7C%20ARM64)-0078D6?style=flat-square" alt="Windows 10/11" />
  <img src="https://img.shields.io/badge/rust-1.88%2B%20(%2Bcrt--static)-DEA584?style=flat-square" alt="Rust 1.88+" />
  <img src="https://img.shields.io/badge/MCP-3%20tools%20%7C%200%20anyOf-10B981?style=flat-square" alt="MCP 3 tools" />
  <img src="https://img.shields.io/badge/license-MIT-blue?style=flat-square" alt="MIT License" />
  <a href="https://github.com/QwinkleTee/fastsh"><img src="https://img.shields.io/badge/built%20on-fastsh-orange?style=flat-square" alt="Built on fastsh" /></a>
</p>

---

## Why `wyldsh`

AI coding agents feel sluggish on Windows for three structural reasons:

1. **Per-command shell startup tax:** Spawning PowerShell or Git Bash from scratch on every tool call pays ~100–150 ms+ of process creation, Defender scanning, and shell initialization per step.
2. **Orphaned-pipe hangs:** When a command spawns a background helper that inherits stdout/stderr, standard shells stall for `25–60 s` waiting for EOF long after the command itself exited.
3. **Unstructured output bloat:** Dumping raw HTML docs, progress-bar `\r` spam, or noisy build logs blows through inline context caps (`10 KB` in Antigravity) and wastes turns re-reading spilled temp files.

**`wyldsh`** keeps a single native Rust executable resident as a stdio MCP server (or CLI runner), executing 75+ POSIX, network, structured-data, archive/document, and Windows-native built-ins in-process with a live-invalidated **64 MB RAM workspace cache**, routing PowerShell cmdlets through a **warm PowerShell 5.1 worker pool**, closing orphaned child pipes in **150 ms**, and distilling web pages and build logs inline under `8.8 KB`.

---

## Primary Focus: Google Antigravity + `agy-fast`

This repository currently focuses on **Google Antigravity** (App, `agy` CLI, and IDE on Windows 10/11), while keeping core compatibility with Claude Code, Claude Desktop, Codex CLI, Cursor, and other supported Windows MCP hosts.

`wyldsh` is designed to **pair natively with `agy-fast`** with a strict, zero-overlap division of labor:

| Layer | Tool | Responsibility |
| --- | --- | --- |
| **Shell, builds & web** | **`wyldsh`** *(this repo)* | Fast Windows command execution, warm PowerShell 5.1 pool, builds/tests/checks, parallel/DAG `run_batch`, persistent `session` servers/REPLs, heredocs & binary pipelines, and cached web `fetch`/`websearch` distillation |
| **Search & structure** | **`agy-fast`** | Batched codebase search (`text`/`regex`/`symbol`/`related`/`glob`/`fuzzy`/read-only `git`) and multi-file outlines/skeletons |
| **Reads & edits** | **Native `read_file` / `edit_file`** | Direct file reads (800-line / 46 KB native cap) and diff-reviewed edits |

Both MCP servers use standard lazy MCP loading in Antigravity so tool declarations stay lean and never bloat the prompt or break Antigravity Desktop `v2.40+`.

---

## Key Capabilities

### Core Engine (Built on [`fastsh`](https://github.com/QwinkleTee/fastsh), synced through `v2.0.3+` `a7e48b6` + ported PRs)
- **Full POSIX/Bash scripting + 60+ zero-spawn built-ins:** Native multi-line Bash scripts (`for`/`if`/`while`/`until`/`case`, shell functions, heredocs `<<`/`<<'`/`<<-`, herestrings `<<<`, arrays, `${X/a/b}`, `${PWD##*/}`, `diff <(...)`, `set -o pipefail`), plus `rg` (trigram-indexed warm search, omits default line numbers when piped/redirected; `-n`/`-N` win; `-x`, `-U`/`--multiline`/`--multiline-dotall`, `-r`, `-M`/`--max-columns`, `--type-add`, `--path-separator`, `--heading`, `-L`/`--follow`, `--counts --examples`, `--scope=function`, `--diversity=file|function`, standalone `rg | head -n N` early limit, multi-threaded unindexed cache fan-out), `grep` (POSIX BRE default, `-E`, `-F`, `-x`, `--include`/`--exclude`/`--exclude-dir`, back-reference external fallback, GNU `-c` zero-count & missing-file exit 2), `fd` (`-x`/`-X`/`-u`, `--changed-within`, `--path-separator=/` external fallback, missing-path diagnostics, automatic glob fallback), `find` (`-o`/`-or` & `\( ... \)` grouping, `-type f,d` & multi-action safety `#233`, `-size`, `-newermt`, `-print0`, `-path './...'`), `ls` (GNU 9-column `-l`), `cat`, `head`, `tail`, `outline` (`--match` across Rust/TS/JS/Python/Go/C/C++/C#/Java/Kotlin/Ruby/Lua/PowerShell `.ps1`/`.psm1`/Shell `.sh`/`.bash`/`.zsh`/TOML `.toml`/Markdown), `slice` (`file start end`, `file start-end`, `file start:end`, multi-ranges `file:10-20,50-60`, `-n`/`--line-number`, `/dev/stdin` / `-`, and `#symbol` block slicing incl. PowerShell/Shell/TOML), `awk` (`NF = n`, `END`-after-`next`, `getline < file`, `-f /dev/stdin`, `print >`/`>>`), `jq` (modular evaluator with `--arg`/`--argjson`, `"\(...)"`, `tojson`/`fromjson`/`ltrimstr`/`rtrimstr`, literal-path `del(...)`, `@tsv`, `map_values`, clean external fallback), `printf` (`src/printf.rs`), `fold` (incl. `-N`), `mktemp`, `ps` (`#191` Windows process listing), `sed` (bracket escape lowering), `diff` (O(N) disjoint-middle fast path, `-b` leading indent), `wc`, `sort` (incl. `-V` version sort), `uniq` (encoding-preserving in-place), `du` (single-pass accounting + partial totals on unreadable entries), `date` (GNU `-u`/`-I`/`%:z` + DST-aware local time), `time` (`NAME=value` prefixes), `cut` (`-d ''` NUL), `seq` (`-w`), `test` (`-ef` Win32 hardlink ID), `tr`, `xargs` (quote handling & `-I`), `iconv`, Windows CNG `md5sum`/`sha*sum`, `fetch`, `websearch` (`--first`, `--prefetch`, `--rank`, `--npm`), and `@1`..`@64` read-only spill handles — backed by a 64 MB `ReadDirectoryChangesExW` folder-rename-safe RAM cache (`#272`, tolerating Windows OS errors 32/33 lock/sharing violations) and consistent `/dev/null` / `NUL` handling (including under `--root`).
- **Strictly 3 MCP tools (`run`, `run_batch`, `session`):** Validator-safe flat schemas (zero `anyOf`/`oneOf`/`$defs`/`$ref`/`minimum: 0`, explicit `null` accepted on optional fields, `isError` omitted on success via PR `#220`/`#199`, actionable pre-serde parameter validation errors via `#275`/`#273` and `#299` aliases naming tool, field, `cmd`/`commands`/`cmds[]`/`workdir`/`working_dir`/`working_directory`/`timeout`/`session` (`name`/`session_id`/`wait`/`stop`) synonyms, and `jobs[i]` index/id) across 22 AI clients, with `_meta: {"anthropic/alwaysLoad": true}` for Claude Code, Oh-My-Pi `PI_PROFILE`/`PI_CODING_AGENT_DIR` support, Win32 `CreateToolhelp32Snapshot` + `GetProcessTimes` parent-process `agy.exe` attribution with PID-reuse protection, Antigravity-tuned `7,500 B / 7,200 B` raw defaults **plus** a `<= 9,200 B` JSON-escaped wire budget (`render_within_wire` + `cap_strict_envelope`), **Antigravity 175 s graceful session handover** (`src/handover.rs`, configurable via `WYLDSH_ANTIGRAVITY_CALL_LIMIT_MS`, with full backward compatibility for `WYLDSH_DEFAULT_TIMEOUT_MS` where `0` disables and explicit values override) that keeps long commands running as a `session` (`NOT FINISHED` + `wait_for="@exit"`) instead of losing output to Antigravity's hard 3m deadline, `notifications/progress` heartbeats every 15 s when a request carries a `progressToken`, failed-command head+tail+error framing, actionable footer tips for silent Win32-OpenSSH `exit -1` (`0xFFFFFFFF` signal termination) and `sccache.exe` job-cleanup reaps, `@1`..`@64` spill ledger handles, non-error MCP status for unambiguous single-command search/test/process-query misses (`rg`/`grep`/`diff`/`test`/`[`/`pgrep`/`pkill` exit 1 with empty stderr; `false && grep` stays an error), consecutive read-only `run` chain detection (`run_batch` tip + `seq-chain` telemetry), mixed CRLF/LF-preserving overflow formatters (complete trailing search lines, compact batch headers), hunk-aware omitted outline / `diff --stat` spill summaries, clear `session(action: list)` recovery hints, and standard lazy MCP registration in Antigravity 2.0 `mcp_config.json` (plus `~/.gemini/config/skills/wyldsh/SKILL.md` and legacy `global_workflows/wyldsh.md` cleanup).
- **WSL and OpenSSH remote targets (`src/remote.rs`, `src/remote_pool.rs`):** Run Linux commands via `target` (`wsl`, `wsl:[user@]<distro>`, `ssh:[user@]<host>[:port]`) on `run`, `run_batch` (top-level or per-job), and `session` (`start`), reusing up to **32 pooled Bash channels** (up to **4 concurrent** per target, 60 s idle expiry; disable with `WYLDSH_NO_REMOTE_POOL=1`). Uses `WSL_UTF8=1` + `WSLENV` and Windows OpenSSH `BatchMode=yes` with zero-PII metrics (`wsl`/`ssh` verbs only) and strict `--root` blocking unless unlocked via `--allow-wsl` / `--allow-ssh` on `wyldsh mcp` or `wyldsh install` (never exposed on `run`/`batch` CLI).
- **Parallel & DAG batching (`run_batch`) & machine-readable CLI:** Run independent commands concurrently or wire dependencies via `id`/`after`/`after_any` + `$OUT_<id>` / `$FILE_<id>`, with optional per-job `reserve_output_bytes` max-min water-filling, error-weighted overflow allocation, `fail_fast` that lets already-running jobs and `after_any` cleanup finish, conditional `[same as #k]` dedup, and zero-copy streamed overflow spills. CLI commands support `--json` on `wyldsh run`, `wyldsh batch`, and `wyldsh doctor`, `--top [N]` and `--waste` on `wyldsh stats`, and `--no-mcp` / `--print-config` / `--allow-wsl` / `--allow-ssh` on `wyldsh install`.
- **Zero-hang Windows Job Objects & MSYS2/Git Bash reliability:** Isolated `CreateProcessW` + `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` + `KILL_ON_JOB_CLOSE` closing orphaned child pipes in `150 ms`, MSYS2 byte-exact argument encoding (`#175`), MSYS `awk`/`perl` child `PATH` propagation (`#280`/`#279`), Git Bash fallback when bare `bash` resolves to the WSL stub (`#177`), script-level fallback (`#252` memory/process safety), missing-`cwd` pre-spawn rejection (`#304`), and piped/redirected stdin auto-forwarding in CLI `wyldsh run` (`--stdin` / `--no-stdin`, `#182`).
- **Smart web distillation (`fetch` + `smart_digest`):** SChannel HTTPS with route-first proxy/WinINET (`WinHttpGetIEProxyConfigForCurrentUser`, PAC, HTTP 407 auth, loopback & wildcard bypass) and 1-hour local cache (warm cache hits served without DNS), fitting pages kept whole, `text/plain` Markdown promotion for `.md`/`.markdown` URLs (`--section` support without mangling `.py`/`.sh` source), fence-safe centered query snippets, 70% lead budget up to `5,500 B`, `7,800 B` shared `websearch` per-page pool, `websearch --first`/`--prefetch`/`--rank`/`--npm`, `.display.txt`/`.struct.json` warm sidecars, per-directory `.gc-stamp` cache GC, iterative stack-safe DOM walk, `ETag` `304`, and millisecond `--query` / `--section` / `--find` / `--lines A-B` follow-ups.
- **100% local telemetry & redesigned dashboard (`wyldsh ui` / `wyldsh stats`):** Redesigned local dashboard showing estimated savings, context trimmed, active agents, `stats --top [N]` slowest/most-frequent command rankings, and `stats --waste` redundant read/batching analysis; windowed ledger reads with symlink/line-length guards (`#213`), separate `cancelled` metric (with `request_cancelled` serde alias), PowerShell `Get-Command`->`which` & plain GET `iwr`/`irm`->`fetch` detection, Claude Desktop `local-agent-mode-*` recognition, localized `en`/`ja`/`zh` labels, OS-CSPRNG (`BCryptGenRandom`) CSRF tokens + constant-time verification + `Transfer-Encoding` rejection on `127.0.0.1`, zero outbound analytics, and zero raw commands stored.

### What `wyldsh` Adds & Hardens
- **Warm PowerShell 5.1 worker pool (`src/ps_worker.rs`):** Automatically routes PowerShell cmdlets (`Get-*`, `Invoke-*`, `$env:`, or explicit `ps:` prefix) to a persistent pool of warm PowerShell workers (~20–30 ms warm vs ~110 ms+ cold), with per-call environment isolation, `CancelHandle` abort, `16 MiB` bounded output capture, `--root` guard, `workspace_cache` invalidation, and argv-verified preservation of detached `adb.exe fork-server server` daemons (still reaped cleanly on timeout, cancel, or server exit) so ADB workflows stay `ps-warm` without restarting the daemon on every call. Lowercase POSIX tools with hyphens (`get-token`, `format-patch`, `trace-cmd`) stay cleanly on the POSIX path.
- **Direct `.cmd` shim bypass, `python3` Store-stub bypass, & live Registry `PATH` refresh (`src/runner_win.rs`):** Resolves Node/npm `.cmd` shims directly to `node.exe <cli.js>` (avoiding `cmd.exe` overhead while strictly allowlisting known Node/npm `IF EXIST` guards and absolute targets). Transparently routes `python3` past 0-byte Microsoft Store `WindowsApps\python3.exe` alias stubs to a real non-`WindowsApps` `python3.exe`/`python.exe` on `PATH` (without caching the stub). Automatically picks up newly installed Windows Registry (`HKLM` + `HKCU`) `PATH` entries in `resolve_executable`, `which -a`, and spawned child environments without restarting the MCP server.
- **Headless CLI guards (`src/shell/exec.rs`):** Automatically injects `-o BatchMode=yes` on non-interactive `ssh` and non-interactive env vars for `git`, `gh`, `pip`, and `uv` when stdin is closed so credential/pager prompts fail fast instead of stalling agents.
- **Smarter build/test compaction, PowerShell noise folding, `git diff` lockfile folding, & secret redaction (`src/output.rs`, `src/output_summary.rs`):** Auto-compacts build logs (`compact: auto`), compacts verbose PowerShell `Format-Table`/`CLIXML`/error-stack noise (`#215` output subset, on both explicit `powershell`/`pwsh` and warm PS pool calls, honoring explicit `compact: false` opt-out), supports opt-in `compact: true` `tsc`/ESLint location grouping and `go test`/`pytest`/`npm`/`pnpm` pass folding (`#187` selective), folds lockfiles and minified/map/SVG noise in `git diff` by default (opt-out `compact: false`), folds dependency stack frames and deduplicates repeated compiler errors, collapses intra-line `\r` progress bars (while preserving exact `\r` bytes in `cat`/`slice`/`diff`/`rg` and `session wait_for`), rescues `[middle diagnostics]`, and supports opt-in pre-spill/pre-cache secret redaction (`WYLDSH_REDACT_SECRETS=1`).
- **Safe `rm` trash & recovery (`src/shell/fs_ops.rs`):** Opt-in soft-delete mode (`WYLDSH_SAFE_RM=1` or `rm --trash`) with `--restore [last|<id>]`, `--trash-list`, `--trash-purge`, `--permanent`/`--no-trash`, bounded cross-volume fallback, and automatic retention pruning.
- **Native network & smart `fetch` suite (`src/net_ops.rs`, `src/web.rs`):** Built-in `http` (REST/JSON client with `@file`, `--jq`, SSRF guard, redirect auth-stripping), two-stage SChannel `tls` certificate inspector (with Win32 CryptoAPI X.509 parsing and proxy `CONNECT`), Win32 `dns` (`DnsQuery_W`), plus `fetch` GitHub `blob` -> raw auto-rewrite, GitHub Issue/PR compact API rendering, `--llms` (`/llms.txt`) discovery, and docs sidebar pruning.
- **Windows system, session & `@mem:` accelerators (`src/sys_ops.rs`, `src/session.rs`):** Native Win32 `ports` (`GetExtendedTcpTable`/`UdpTable` + process names), `clip`/`paste`, `winlog` (Windows Event Log), pure-Rust `imginfo` headers (PNG/JPEG/GIF/WebP/BMP), in-memory `@mem:<name>` slots (`mem`, `cat @mem:<name>`, and `<`/`>`/`>>`/`2>`/`&>` redirects), and 64 KB session ring buffer with multiline/compound POSIX background-job (`&` + `wait`) script execution, overlapped non-blocking stdin writes (stall timeout + desync guard), `restart`, `match`/`exclude` regex filters, `peek`, `tail_lines`, `max_output_bytes`, per-session FIFO consumer serialization (with fire-and-forget `write` wakeup), multiline CRLF `wait_for`, pre-write marker exclusion in `write(wait_for)`, and `wyldsh doctor [--json]` external `sccache` daemon health checks.
- **Structured data, archives, documents & read-only SQLite (`src/data_ops.rs`, `src/doc_ops.rs`, `src/sqlite_ops.rs`):** Pure-Rust `yq`, `tomlq`, `jsoncq`, `jq --jsonc`, `csv`, universal `--schema` structural summaries, in-memory `arc ls`/`arc cat` (`.zip`/`.tar`/`.tar.gz` with 16 MiB zip-bomb and traversal guards), `doc2md` (`.xlsx`/`.docx`/`.pdf` -> Markdown), and read-only `sqlite` B-tree + committed `-wal` overlay inspector (`.tables`, `.schema`, single-table `SELECT`).
- **Caching, log aggregation & cross-agent locking (`src/ops_extra.rs`):** `memo` (content-addressed command cache keyed by cwd + cmd + input SHA-256 fingerprints with TTL and LRU cap), `jsonl` (NDJSON log level/span/normalized-message aggregator), and `with-lock` (Win32 `Local\` named mutex serialization with cancel-aware polling).
- **Expanded `jq`, `grep`, regex path-rewrite safety, and SSRF cache isolation:** Native `jq --arg` / `--argjson` / `$ARGS.named` / `"\(...)"` string interpolation / `tojson` / `fromjson` / `ltrimstr` / `rtrimstr` (with parser-backed `jq: unsupported in built-in jq:` classification and clean external `jq` fallback), POSIX BRE `grep` with literal `\` inside `[...]` and GNU `-c` zero counts, Windows path-rewrite suppression inside `rg`/`grep`/`sed`/`awk` regex and script positions (including nested `$(...)` and `2>` redirects), fail-closed `KEY=VAL` session launch, and `strict_verified` SSRF cache isolation preventing `Strict` `websearch --fetch` from hitting `LoopbackOnly` cache entries.
- **Dual environment-variable compatibility:** Every `WYLDSH_*` environment variable seamlessly falls back to its legacy `FASTSH_*` counterpart when `WYLDSH_*` is unset.

---

## Performance Snapshot

| Workload | Stock Windows | `wyldsh` | Impact |
| --- | ---: | ---: | --- |
| Tiny built-in (`echo ok`, median) | `~106.5 ms` *(PS 5.1)* | **`0.03 ms`** | **~3,500x faster** |
| PowerShell cmdlet (`Get-Date`) | `~110 ms+` *(cold PS 5.1)* | **`22–32 ms`** *(warm pool)* | **~4–5x faster** |
| Multi-pattern search (`7,134` files, `rg --counts`) | 6 separate passes | **`99.5 ms` cold / `6.6 ms` warm** | Single walk + RAM cache |
| 6x parallel `rg` (`run_batch`) | 6 shell spawns | **`107.4 ms -> 7.5 ms`** | Zero-syscall warm hits |
| Orphaned background-child pipe stall | `25 s – 60 s` hang | **`75–99 ms`** | **Zero hangs** (150 ms close) |
| Web doc distillation (4-site batch, `402.8 KB`) | Spill past `10 KB` cutoff | **`7,387 B`** inline (`10.8 ms` warm) | **54.5x compression** |

See [`BENCHMARKS.md`](BENCHMARKS.md) for methodology, full upstream `fastsh` agent benchmark tables, and local verification via `wyldsh doctor`.

---

## Quick Start (Windows 10/11)

### Download prebuilt binary (GitHub Releases)

Download `wyldsh-windows-x86_64.exe` (Intel/AMD) or `wyldsh-windows-arm64.exe` (Snapdragon / ARM64) from [GitHub Releases](https://github.com/wyrtensi/wyldsh/releases), verify `SHA256SUMS.txt` (and optionally GitHub build provenance attestation), and install:

```powershell
Get-FileHash .\wyldsh-windows-x86_64.exe -Algorithm SHA256
# Optional: verify GitHub build provenance attestation
gh attestation verify .\wyldsh-windows-x86_64.exe --repo wyrtensi/wyldsh
.\wyldsh-windows-x86_64.exe install --dry-run
.\wyldsh-windows-x86_64.exe install --with-rules
```

### Build from source (zero C/OpenSSL dependencies, `+crt-static`)

Requires Windows 10/11 (`x86_64-pc-windows-msvc` or `aarch64-pc-windows-msvc`) and Rust `1.88+`:

```powershell
git clone https://github.com/wyrtensi/wyldsh.git
cd wyldsh
cargo test --locked
cargo build --release --locked
.\target\release\wyldsh.exe doctor
```

### Auto-install for AI clients (previewable & reversible)

```powershell
# Preview detected clients and paths without changing disk
.\target\release\wyldsh.exe install --dry-run

# Install to %LOCALAPPDATA%\wyldsh\wyldsh.exe, patch MCP configs (.wyldsh.bak backups), and add rules + hooks
.\target\release\wyldsh.exe install --with-rules

# Or target specific clients only (e.g. Antigravity, Claude Code, Cursor, Codex CLI), or print config snippets without writing
.\target\release\wyldsh.exe install --only antigravity,claude-code --with-rules
.\target\release\wyldsh.exe install --print-config --only codex --with-rules
```

Restart your AI client (or reload MCP servers), then run `wyldsh doctor`.

**Supported AI clients (22):** Antigravity, Claude Code, Claude Desktop, Cursor, Devin, Windsurf, Codex CLI, ZCode, DSH, Grok, Hermes, OpenCode, Muse, Oh-My-Pi, Pi, OpenClaw, MiniMax Code, Kimi Code, Copilot CLI, CodeBuddy (incl. WorkBuddy Code), Qoder CLI, and Strata.

### Uninstall cleanly

```powershell
wyldsh uninstall
Remove-Item -Recurse -Force -ErrorAction SilentlyContinue "$env:LOCALAPPDATA\wyldsh"
```

---

## MCP Tools

`wyldsh mcp` exposes strictly **3 tools** (`0` `anyOf` / `oneOf` fields):

| Tool | Purpose | Key Arguments |
| --- | --- | --- |
| `run` | Single Bash script, built-in pipeline, `fetch`/`websearch`, warm PowerShell cmdlet (`Get-*`, `$env:`, `ps:`), or WSL/SSH command | `cmd`, `cwd?`, `target?`, `timeout_ms?`, `compact?` (`auto`), `max_output_bytes?` |
| `run_batch` | Parallel (`cmds`) or DAG (`jobs`: `id`, `target?`, `after`, `after_any`, `reserve_output_bytes`, `$OUT_<id>`, `$FILE_<id>`) | `cmds?`, `jobs?`, `cwd?`, `target?`, `max_concurrency?`, `fail_fast?`, `compact?`, `max_output_bytes?` |
| `session` | Persistent background servers, watchers, REPLs, remote shells, and handed-over long jobs | `action` (`start\|read\|write\|restart\|kill\|list`), `id?`, `cmd?`, `cwd?`, `target?`, `input?`, `wait_for?` (regex / local `port:<N>` / `@exit`), `wait_ms?`, `timeout_ms?`, `peek?`, `tail_lines?`, `max_output_bytes?`, `match?`, `exclude?` |

### Running in WSL and over SSH

Check availability with `wyldsh doctor` (inspects `wsl.exe`, default distro registration, Windows OpenSSH `ssh.exe`, and external `sccache` daemon status when configured as `rustc-wrapper`). For SSH, configure key or agent auth first — `wyldsh` always passes `-o BatchMode=yes` so logins fail fast without prompting, and emits a diagnostic footer tip when Win32-OpenSSH exits silently with `-1` (`0xFFFFFFFF`, e.g., when a remote `pkill -f` kills its own SSH shell).

```powershell
wyldsh run --target wsl "echo ok"
wyldsh run --target wsl:Ubuntu-22.04 --cwd /tmp "pwd"
wyldsh run --target ssh:buildbox "echo ok"
wyldsh batch --target ssh:dev@buildbox:2222 "pwd" "uname -s"
```

Inside `wyldsh mcp`, up to **32 pooled Bash channels** (up to **4 concurrent** per target, 60 s idle expiry) reuse WSL processes and authenticated SSH connections across `run` and `run_batch` calls (`WYLDSH_NO_REMOTE_POOL=1` disables pooling). Under `--root` / `WYLDSH_ROOT`, WSL and SSH targets and direct `wsl`/`ssh`/`scp`/`sftp` invocations are blocked unless explicitly allowed on `wyldsh mcp` or `wyldsh install` via `--allow-wsl` / `--allow-ssh`.

---

## Security Boundaries & Opt-Outs

- **`--root` / `WYLDSH_ROOT` scope (built-in FS fence + `cwd`, not an OS sandbox):** Restricts built-in file reads, writes, unlinks, redirects, globs, recursive `cp`/`rm`, `rm --trash`, `arc`, `doc2md`, `sqlite`, `http @file`/`-o`, `fetch -o`, `cwd`, and blocks warm PowerShell routing plus WSL/SSH execution (unless `--allow-wsl` / `--allow-ssh` is configured on `wyldsh mcp`/`install`) outside the fence (with eager symlink/NTFS junction canonicalization). External binaries still execute under your normal Windows user token; use a VM, container, or Windows Sandbox for untrusted code.
- **`fetch` SSRF & proxy policy:** Direct `fetch` honors `HTTPS_PROXY`/`HTTP_PROXY`/`NO_PROXY` and WinINET system proxy, permits `LoopbackOnly` + explicit `WYLDSH_SSRF_ALLOW_CIDRS`, and blocks IMDS/RFC1918/CGNAT/link-local/reserved ranges and fail-closed DNS errors. Cross-origin redirects and `websearch --fetch` enforce `Strict` mode (also blocking loopback) with isolated `strict_verified` cache checks.
- **Built-in opt-outs (`WYLDSH_NO_BUILTIN`):** Eligible built-ins automatically fall back to external `PATH` binaries on unsupported flags (when `--root` is unset). Set `WYLDSH_NO_BUILTIN=awk,jq` (or `1` / `*`) to bypass specific or all built-ins unconditionally. Legacy `FASTSH_*` variables remain supported as fallbacks.

---

## Documentation

- [`docs/AGENT_SETUP.md`](docs/AGENT_SETUP.md) — Auto-install, manual MCP configs for 22 clients, drop-in agent rules, and all `WYLDSH_*` / `FASTSH_*` environment variables
- [`BENCHMARKS.md`](BENCHMARKS.md) — Benchmark methodology, upstream baseline runs, and local reproduction commands
- [`SECURITY.md`](SECURITY.md) — Threat model, `--root` boundaries, SSRF isolation, and binary verification
- [`AGENTS.md`](AGENTS.md) / [`CLAUDE.md`](CLAUDE.md) / [`CONTRIBUTING.md`](CONTRIBUTING.md) — Architecture map, engineering invariants, and contributor workflow
- [`llms.txt`](llms.txt) — Compact machine-readable repository index

---

## Differences from Upstream `fastsh` & Deliberately Excluded Features

`wyldsh` tracks useful correctness, security, and performance improvements from upstream `fastsh` (currently synced through `v2.0.3+` `a7e48b6` plus ported PRs `#280`/`#279`, `#278`, `#277`, `#275`/`#273`, `#272`, `#252`, `#270`/`#268`, `#271`, `#267`, `#269`, `#265`, `#220`/`#199`, `#215` output subset, `#191`, `#187` selective, `#213` security cherry-picks, `#242`, `#285`, `#287`–`#291`, `#293`, `#295`–`#299`, `#303`, `#304`, `#308`, `#309`, `#311`–`#313`, `#317`–`#321`, `#325`, and issues `#314`–`#316`), but deliberately diverges on several design choices to stay lean, predictable, and reliable on Windows 10/11:

| Area | Upstream `fastsh` | `wyldsh` Decision & Rationale |
| --- | --- | --- |
| **Antigravity MCP loading mode** *(upstream `#130`)* | Wrote `"tools": { "run": {"eager": true}, ... }` in `v1.5–v1.6` (reverted in `v2.0` after Antigravity `2.42` hid eager tools). | **Always lazy + auto-heal:** Defaults Antigravity to standard lazy MCP registration (`call_mcp_tool`) and auto-heals legacy `v1.1.0` `"eager": true` entries. |
| **Platform scope** *(upstream `#115`, `#124`)* | Experimental macOS / Linux ports. | **Skipped:** Intentionally **Windows 10/11 native-only** (`x86_64` / `ARM64`) so Win32 APIs (`Job Objects`, SChannel, CryptoAPI, `DnsQuery_W`, `GetExtendedTcpTable`, Win32 named mutexes, warm PowerShell 5.1 pool) stay small, audited, and free of cross-platform shims. |
| **External output compactor wrapper** *(upstream `#122`)* | Optional external `rtk.exe` compaction wrapper. | **Done differently:** Zero external wrapper dependencies. `wyldsh` embeds pure-Rust semantic compaction directly in `src/output.rs` & `src/output_summary.rs` (`git diff` lockfile folding, stack-frame folding, repeated compiler error deduplication, `\r` progress collapse, `[middle diagnostics]`, PowerShell noise folding `#215`, opt-in `tsc`/ESLint/test pass folding `#187`, opt-in secret redaction) plus its pure-Rust Agent Accelerator built-in suite. |
| **Package-manager install flags** *(upstream `#121`, `#126`)* | `install --no-copy` / `--binary` flags and Scoop/winget in-place install auto-detection. | **Skipped:** `wyldsh` installs standalone to `%LOCALAPPDATA%\wyldsh\wyldsh.exe` (and still refuses `wyldsh update` on Cargo/Scoop/winget paths). Can be added on demand if Scoop/winget packaging is introduced later. |
| **Excluded niche clients & hooks** *(upstream `#101`, `#113`, `#114`, `#120`, `#156`, `#183`, `#243`, `#255`, `#266`)* | AtomCode (`#101`), standalone WorkBuddy (`#113`), Hermes plugin packaging (`#114`/`#120`), T3 Code (`#156`), Codewhale (`#183`), OpenCode JS hook plugin (`#243`), Crush (`#255`), and Trae (`#266`). | **Skipped:** `wyldsh` focuses on **Google Antigravity** (plus core Claude/Codex/Cursor compatibility and existing 22 clients) rather than niche IDE installers or extra plugin/hook packaging overhead. |
| **Windows Recycle Bin flag** *(upstream `#260`, `#276`)* | `rm --recycle` via Windows Shell Recycle Bin API. | **Covered differently:** `wyldsh` already ships built-in soft-delete trash (`rm --trash` / `WYLDSH_SAFE_RM=1`) with `--restore [last\|<id>]`, `--trash-list`, `--trash-purge`, `--permanent`, and `--root` fence enforcement. |
| **Default-on aggressive compaction** *(upstream `#180`)* | Default-on `compact`, `src/dedup.rs` repeat collapsing, and aggressive output reducers. | **Partially skipped:** Adopted the web/digest "keep fitting pages whole" subset, PowerShell noise folding (`#215`, honoring `compact: false`), and opt-in `compact: true` `tsc`/ESLint/test folding (`#187`), while keeping default output exact unless compacted (preserving `BuildLog` auto-compact). |
| **Antigravity `read_file` 150-line cap** *(upstream `#141`)* | Opt-in `hook antigravity --soft-read` rewrites unbounded `read_file` calls on >150-line files (including Markdown) to `1..150`. | **Skipped:** Antigravity's native `read_file` already enforces an 800-line / 46 KB cap at zero cloud-review cost; capping at 150 lines silently splits ordinary 200–600 line files and Markdown docs into extra LLM round-trips. |
| **Dual env-var naming** | `FASTSH_*` only. | **Done differently:** Canonical `WYLDSH_*` variables with automatic fallback to `FASTSH_*` when the `WYLDSH_*` name is unset. |
| **Persistent GUI apps & raw literal quoting** *(upstream `#108`, `#110`)* | Documented conventions (no runtime workaround). | **Same convention:** Because `run` reaps Job Object children on exit, launch persistent desktop GUI apps via native `Start-Process`. Use POSIX single quotes (`'...'`) to pass raw literal arguments (`'C:\dir path\'`, `'func\('`) byte-exact to external Windows binaries. |

---

## Credits & Attribution

`wyldsh` is built upon [**`fastsh`**](https://github.com/QwinkleTee/fastsh) (v1.4.3, with correctness, scripting, handover, and performance improvements synced through `v2.0.3+` `a7e48b6` and selected upstream PRs), created by **QwinkleTee** and the `fastsh` contributors under the [MIT License](LICENSE).

All credit for the original standalone Windows shell runtime, 64 MB workspace cache, Job Object orphan-pipe cleanup, 3-tool MCP architecture, `smart_digest` web distillation, 22-client installer, and local telemetry dashboard belongs to the `fastsh` project and its authors. `wyldsh` extends that foundation with a warm PowerShell 5.1 worker pool, direct `.cmd` shim resolution, live Windows Registry `PATH` refresh & propagation, headless `ssh`/`git`/`gh`/`pip`/`uv` guards, enhanced output compaction (`git diff` lockfile folding, stack-frame folding, `[middle diagnostics]`, opt-in secret redaction), opt-in safe `rm` trash, native `http`/`tls`/`dns`/`ports`/`clip`/`paste`/`winlog`/`imginfo`/`@mem:`/`yq`/`tomlq`/`jsoncq`/`csv`/`jsonl`/`arc`/`doc2md`/`sqlite`/`memo`/`with-lock` built-ins, a 64 KB session history ring buffer with `restart` and regex filters, and security/correctness hardenings.

Licensed under the [MIT License](LICENSE).
