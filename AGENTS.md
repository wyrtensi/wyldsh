# AGENTS.md — AI Agent Guide for `wyldsh`

Guide for coding agents using `wyldsh` MCP or modifying this repository. Built on [`fastsh`](https://github.com/QwinkleTee/fastsh) (synced through `v2.0.3+` `a7e48b6` + ported PRs `#272`, `#252`, `#270`/`#268`, `#271`, `#267`, `#269`, `#265`, `#220`/`#199`, `#215` output subset, `#191`, `#187` selective, `#213` security cherry-picks, `#242`). Primary focus: **Google Antigravity** paired natively with `agy-fast` (`wyldsh` for Windows shell/builds/sessions/web; `agy-fast` for batched search & multi-file outlines; native `read_file`/`edit_file` for reads & edits).

---

## 1. Using `wyldsh` MCP

Strictly **3 tools** (flat validator-safe schemas: zero `anyOf`/`oneOf`/`$defs`/`$ref`/`minimum: 0`, `isError` omitted on success):

| Tool | Use | Key Parameters & Defaults |
| --- | --- | --- |
| `run` | Single POSIX/Bash script (`for`/`if`/`while`/`until`/`case`, functions, heredocs, arrays, `diff <(...)`, `pipefail`), built-in pipeline, `fetch`/`websearch`, or warm PowerShell cmdlet (`Get-*`, `$env:`, `ps:`) | `cmd`, `cwd?`, `timeout_ms?` (command timeout, distinct from host deadline), `compact?` (`auto` — auto-compacts build logs & PowerShell noise unless `compact: false`; `true` adds `tsc`/ESLint/`go test`/`pytest`/`npm` folding), `max_output_bytes?` (`7500` raw / `<= 9200` JSON-escaped wire cap on Antigravity, `8800` unknown, `16384` Claude/Codex/Cursor, `32768` exact reads on 16 KB hosts) |
| `run_batch` | Parallel (`cmds`) or DAG (`jobs`: `id`, `after`, `after_any`, `reserve_output_bytes`, `$OUT_<id>`, quoted `"$FILE_<id>"`, `fail_fast` skips unstarted non-`after_any` jobs while running jobs finish) | Default budget **`7,200 B`** Antigravity / **`8,800 B`** unknown / **`16,384 B`** large hosts (`<= 9,200 B` JSON-escaped wire cap on Antigravity; `%TEMP%\wyldsh-out-*.txt` + `@1`..`@64` read-only spill handles if exceeded) |
| `session` | Background servers, watchers, REPLs, and handed-over long jobs | `action` (`start\|read\|write\|restart\|kill\|list`), `id?`, `cmd?`, `cwd?`, `input?` (overlapped non-blocking write with stall timeout & desync guard), `wait_for?` (CRLF/multiline regex with 16 KiB window, pre-write marker exclusion, FIFO consumer serialization, `port:<N>`, or `@exit`), `wait_ms?`, `timeout_ms?` (up to `170000`), `peek?`, `tail_lines?`, `max_output_bytes?`, `match?`, `exclude?` |

- **Long calls report progress & hand over cleanly on Antigravity:** `run` and `run_batch` send `notifications/progress` every 15 s when the request includes a `progressToken`. On Antigravity, a call still running at `175 s` (5 s before Antigravity's 180 s limit) turns into a live `session`: the reply starts with `NOT FINISHED`, returns output so far, and gives the session ID — continue with `session(action="read", id=..., wait_for="@exit", timeout_ms=170000)` instead of rerunning (`WYLDSH_ANTIGRAVITY_CALL_LIMIT_MS` adjusts the limit, `0` disables; legacy `WYLDSH_DEFAULT_TIMEOUT_MS` is also honored for backward compatibility).
- **Batch independent work in 1 call** (`run_batch` with top-level `cwd` + `cmds`); keep default budget or set per-job `reserve_output_bytes`.
- **Prefer zero-spawn built-ins over `python -c`:** `rg --counts` (trigram-indexed warm search), `rg -M`, `rg --type-add`, `rg -x`, `rg -E cp932`, `rg -N -I`, `grep -x --include --exclude --exclude-dir`, `fd -H --no-ignore -t f --changed-within`, `find -size -newermt`, `sort -V`, `outline --match 'fn run_' src` (incl. Ruby), `slice a:1-5,20-40 b:20-90` or `slice file#symbol`, `awk` (`NF = n`, `END`-after-`next`, `getline < file`, `print >`/`>>`), `printf`, `mktemp`, `ps`, `jq` (`--jsonc`, `--schema`, `--arg`, `--argjson`, `del`, `@tsv`, `map_values`, `"\(...)"`, `tojson`, `fromjson`, `ltrimstr`, `rtrimstr`), `yq`, `tomlq`, `jsoncq`, `csv`, `jsonl`, `arc`, `doc2md`, `sqlite`, `http`, `tls`, `dns`, `ports`, `clip`/`paste`, `winlog`, `imginfo`, `mem` (`@mem:<name>`), `memo`, `with-lock`, `sed`, `iconv`, `diff`, `sha256sum`, `compact`, `which`, `@1`..`@64` read-only spill handles, heredocs (`<<EOF`, `<<'EOF'`, `<<-EOF`), and herestrings (`<<<`). `/dev/null` and `NUL` work uniformly across redirects and built-in file operands (including under `--root`).
- **Warm PowerShell 5.1:** PowerShell cmdlets (`Get-*`, `Invoke-*`, `$env:`, or explicit `ps:`) run automatically through the warm PowerShell pool (`~20–30 ms` warm, blocked when `--root` is active).
- **Two-step `fetch`:** `fetch <url>` (returns full body when it already fits; otherwise `L...` structural map with 1-hour cache + `.display.txt`/`.struct.json` warm sidecars + DNS-free warm cache hits + `ETag` `304`), then `--query`, `--section` (incl. `text/plain` READMEs), `--find`, or `--lines A-B` (< 10 ms; `--fresh` bypasses cache). Use `fetch` for plain HTTP GETs (keep `curl` for POST, custom headers, auth, or binary downloads).
- **Fallback, quoting & GUI apps:** A script the evaluator cannot run itself goes whole to Git Bash, PowerShell, or cmd before its first command (never under `--root`, where it is refused). If `wyldsh` still returns `shell parse error`, `unsupported flag`, or `jq: unsupported in built-in jq:`, fall back to the native shell or bypass built-ins via `WYLDSH_NO_BUILTIN=awk,jq` (legacy `FASTSH_NO_BUILTIN` also supported; both ignored under `--root`). Use POSIX single quotes (`'...'`) to pass raw literal arguments (`'C:\dir path\'`, `'func\('`) byte-exact to external Windows binaries. Because `run` reaps Job Object children on exit, launch persistent desktop GUI apps via native `Start-Process`.

---

## 2. Source Architecture (`x86_64-pc-windows-msvc` / `aarch64-pc-windows-msvc`, `+crt-static`)

| Path | Responsibility |
| --- | --- |
| `build.rs` + `assets/wyldsh.ico` | Zero-crate Win32 `.res` icon, `RT_MANIFEST`, and `RT_VERSION` embedding for `wyldsh.exe` |
| `src/main.rs` | Clap CLI (`--json` on `run`/`batch`/`doctor`, `stats --top [N]`, `install --no-mcp`/`--print-config`), dual `WYLDSH_*`/`FASTSH_*` env helpers, and `rmcp` stdio MCP server (`run`, `run_batch`, `session` with `plain_input_schema`, `tool_ok`, `_meta.anthropic/alwaysLoad`, `2026-07-28` `clientInfo`) |
| `src/ps_worker.rs` | Warm PowerShell 5.1 worker pool (up to 4 workers), PascalCase/common-noun cmdlet detector, per-call env isolation, `CancelHandle` abort, `16 MiB` bounded capture, `--root` guard |
| `src/shell/` | Native POSIX/Bash execution (`exec`, `plan`, `route_win`, `batch`, `fs_ops`, `mktemp`, `search`, `text_ops`, `fence`, `preprocess`), Windows paths + regex/script path-rewrite suppression (`rg`/`grep`/`sed`/`awk`), `--root` fence, headless `ssh`/`git`/`gh`/`pip`/`uv` guards, safe `rm --trash`, `mktemp`, `ps`, DAG `run_batch` |
| `src/jq/`, `src/printf.rs`, `src/builtins_text.rs`, `src/builtins_code.rs`, `src/diff.rs`, `src/encoding.rs`, `src/hash_ops.rs` | Modular `jq` evaluator (`--jsonc`/`--schema`/`--arg`/`--argjson`/`"\(...)"`/`tojson`/`fromjson`/`ltrimstr`/`rtrimstr`), `printf`, `awk` (incl. `NF = n`), `xargs`, GNU `date`, `outline`, `slice`, Myers `diff` (O(N) disjoint fast path), `iconv` & `rg -E`/`sed -i`/`uniq` encoding-safe transcoding, native Windows CNG hashes, `fold`, `compact` |
| `src/net_ops.rs`, `src/sys_ops.rs` | `http`, `tls` (two-stage SChannel + CryptoAPI X.509), `dns` (`DnsQuery_W`), `ports`, `clip`/`paste`, `winlog`, `imginfo`, and `@mem:<name>` in-memory slot store + redirect staging |
| `src/data_ops.rs`, `src/doc_ops.rs`, `src/sqlite_ops.rs`, `src/ops_extra.rs` | Pure-Rust `yq`/`tomlq`/`jsoncq`/`csv`/`--schema`, `arc` (`.zip`/`.tar`/`.tar.gz`), `doc2md` (`.xlsx`/`.docx`/`.pdf`), read-only `sqlite` (B-tree + `-wal` overlay), `memo` cache, `jsonl` aggregator, `with-lock` Win32 named mutex |
| `src/runner_win.rs`, `src/memory.rs` | Isolated `CreateProcessW`, Job Objects, 150 ms orphan-pipe close, overlapped stdin pipe timeouts, memory-pressure guard (`memory.rs`), MSYS2 byte-exact arg encoding, Git Bash fallback on WSL stub, direct `.cmd` shim resolution, live Registry `PATH` refresh & propagation to `which -a` and child env, `NTFS`/`ReFS` check |
| `src/workspace_cache.rs`, `src/trigram_index.rs` | 64 MB LRU cache + persistent trigram index + overlapped `ReadDirectoryChangesExW` watcher (falls back to `ReadDirectoryChangesW` where a volume lacks it; avoids opening changed paths so folder renames are never blocked; `WYLDSH_NO_CACHE=1` disables) |
| `src/session.rs`, `src/handover.rs` | Background `SessionManager` (`@exit` wait, FIFO output consumer queue & write admission guard, 64 KB `recent_history` ring buffer, `restart`, `match`/`exclude`, `peek`, `tail_lines`, `max_output_bytes`), `handover.rs` turning long Antigravity `run`/`run_batch` calls into live sessions at the host deadline, and `wyldsh doctor [--json]` |
| `src/web.rs`, `src/digest.rs`, `src/output.rs`, `src/output_summary.rs`, `src/ledger.rs`, `src/seq_tracker.rs`, `src/update.rs` | SChannel HTTPS `fetch` (proxy/WinINET + SSRF guard + `strict_verified` sidecar cache + per-dir `.gc-stamp` + iterative DOM walk), `websearch`, `smart_digest`, failed-command framing, `@1`..`@64` spill ledger (`ledger.rs`), PowerShell noise compaction (`#215`), opt-in `tsc`/ESLint/test folding (`#187`, `output_summary.rs`), `git diff` lockfile folding, `\r` collapse + `[middle diagnostics]`, sequential read tracker (`seq_tracker.rs`), SHA-256-verified `wyldsh update [--check]` |
| `src/atomic_fs.rs` | Shared fenced atomic file writer (`SafeAtomicFile` / `write_atomic_safe`) with transient Windows lock retry |
| `src/agents.rs` | Canonical `AgentSpec` registry for all 22 supported coding agents (`local-agent-mode-*` Claude Desktop matching) + Toolhelp32/`GetProcessTimes` parent-process attribution (no `ntdll`) |
| `src/install.rs` | `AgentSpec`-driven 22-agent installer/uninstaller (`--only`, `--no-mcp`, `--print-config`, broken-config diagnostics, Antigravity `disabledTools` detection, MSIX physical-exe resolution, span-preserving JSONC, Codex/Grok TOML, Hermes/DSH/Strata YAML), Win32 Start Menu `.lnk`, MCP-gated `--with-rules` & `PreToolUse` hooks/guards |
| `src/metrics.rs`, `src/ui.rs`, `src/ui.html` | Privacy-safe `metrics.jsonl` (`WYLDSH_NO_METRICS=1`, symlink/size guards, known-verb allowlist, `stats --top [N]`), loopback `127.0.0.1` server + `BCryptGenRandom` CSRF/framing guards, redesigned behavioral dashboard |

---

## 3. Checks & Engineering Invariants

```powershell
cargo test --locked
cargo clippy --all-targets -- -D warnings
cargo build --release --locked
.\target\release\wyldsh.exe doctor
```

1. **Keep strictly 3 MCP tools** (`run`, `run_batch`, `session`) with **0** `anyOf`/`oneOf`/`$defs`/`$ref`/`minimum: 0`, omitted `isError` on success, and `_meta: {"anthropic/alwaysLoad": true}` (`mcp_schema_has_zero_anyof_and_keeps_three_tools`, `tool_schemas_use_only_what_strict_validators_accept`, + CI live check).
2. **Route all built-in paths through `--root`:** `ctx.resolve_path(..., PathAccess::Read | Write | Unlink)`. Keep warm PowerShell routing disabled when `--root` is active, and keep `fetch` `LoopbackOnly` vs `Strict` cache isolation (`strict_verified`).
3. **Invalidate `workspace_cache::global()`** on every file-mutating built-in and warm PowerShell run.
4. **Never exceed UTF-8 `max_output_bytes`** or split mid-character / leave unclosed code fences.
5. **Stay dependency-lean & Windows-native:** Use `windows-sys`, Windows SChannel TLS (no OpenSSL/Perl/C toolchains), and zero PII/personal paths/unreleased model names in tests or docs.
6. **Never block the `LocalSet` thread in built-ins:** Route pipe writes through `write_pipes_async` or offload execution + I/O into `tokio::task::spawn_blocking`.
7. **Preserve intentional upstream `fastsh` divergences** (see [`README.md`](README.md#differences-from-upstream-fastsh--deliberately-excluded-features)): keep Antigravity MCP registration in lazy mode with auto-heal for legacy `"eager": true` entries, skip Crush (`#255`), OpenCode JS hook (`#243`), Trae (`#266`), Codewhale (`#183`), standalone WorkBuddy (`#113`), T3 Code (`#156`), AtomCode (`#101`), `rm --recycle` (`#260`, covered by `rm --trash`), and default-on `#180` aggressive compaction/`dedup.rs`, keep `wyldsh` Windows-native only, and keep `WYLDSH_*` with `FASTSH_*` fallback.
