# CLAUDE.md

Guidance for **Claude Code** and **Claude Desktop** when using `wyldsh` or editing this repo.

- **Batch parallel checks into one `run_batch` call** (`cwd` + `cmds`, default `16,384 B` cap on Claude/Codex/Cursor or `7,200 B` on Antigravity, or `jobs` DAG via `$OUT_<id>` / `$FILE_<id>` and optional `reserve_output_bytes`).
- **Write normal Bash & use zero-spawn built-ins instead of `python -c`:** Multi-line POSIX/Bash scripts (`for`/`if`/`while`/`until`/`case`, functions, heredocs `<<`/`<<'`/`<<-`, herestrings `<<<`, arrays, `diff <(...)`, `set -o pipefail`) plus `rg --counts` (`-M`, `--type-add`, `-x`), `grep` (`-x`, `--include`/`--exclude`/`--exclude-dir`), `fd`, `find` (`-size`, `-newermt`), `sort -V`, `outline` (incl. Ruby), `slice file:A-B,C-D` or `slice file#symbol`, `awk` (`getline`/`close`/`print >`/`>>`), `printf`, `mktemp`, `ps`, `jq` (`--jsonc`, `--schema`, `--arg`, `--argjson`, `del`, `@tsv`, `map_values`, `"\(...)"`, `tojson`, `fromjson`, `ltrimstr`, `rtrimstr`), `yq`, `tomlq`, `jsoncq`, `csv`, `jsonl`, `arc`, `doc2md`, `sqlite`, `http`, `tls`, `dns`, `ports`, `clip`/`paste`, `winlog`, `imginfo`, `mem` (`@mem:<name>`), `memo`, `with-lock`, `sed`, `diff`, `compact`, and `@1`..`@64` read-only spill handles.
- **Warm PowerShell 5.1:** PowerShell cmdlets (`Get-*`, `Invoke-*`, `$env:`, or explicit `ps:`) run through the warm PowerShell worker pool without spawning a cold shell.
- **Read web docs in 2 steps:** `fetch <url>` (returns full body when it already fits; otherwise `L...` structural map, 1-hour cache, DNS-free warm hits), then `--query`, `--section` (incl. `text/plain` READMEs), `--find`, or `--lines A-B` (< 10 ms; `--fresh` bypasses cache).
- **Use `session` & long-call progress:** Start servers, watchers, REPLs, and jobs that may pass 2 minutes via `session` (`start` / `read` / `write` / `restart` / `kill` / `list`, overlapped stdin writes with stall timeout, `wait_for` regex / `port:<N>` / `@exit` with `timeout_ms` up to `170000` — multiline regexes must start within the last 16 KiB before new output — `peek`, `tail_lines`, `max_output_bytes`, `match`, `exclude`). `run` and `run_batch` emit `notifications/progress` every 15 s when a `progressToken` is provided; `fail_fast` lets already-running jobs and `after_any` cleanup finish.
- **Quoting, CLI flags & GUI apps:** Use POSIX single quotes (`'...'`) for raw literal arguments (`'C:\dir path\'`, `'func\('`) to external binaries. Launch persistent desktop GUI apps via native `Start-Process` (since `run` reaps Job Object children on exit). CLI supports `--json` on `run`/`batch`/`doctor`, `--top [N]` on `stats`, and `--no-mcp` / `--print-config` on `install`.

For module architecture, invariants, security boundaries, and intentional divergences from upstream `fastsh`, see [`AGENTS.md`](AGENTS.md) and [`README.md`](README.md#differences-from-upstream-fastsh--deliberately-excluded-features). Verify changes locally with:

```powershell
cargo test --locked
cargo clippy --all-targets -- -D warnings
cargo build --release --locked
.\target\release\wyldsh.exe doctor
```
