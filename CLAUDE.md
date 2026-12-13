# CLAUDE.md

Guidance for **Claude Code** and **Claude Desktop** when using `wyldsh` or editing this repo.

- **Batch parallel checks into one `run_batch` call** (`cwd` + `cmds`, default `8,800 B` cap, or `jobs` DAG via `$OUT_<id>` / `$FILE_<id>` and optional `reserve_output_bytes`).
- **Use zero-spawn built-ins instead of `python -c`:** `rg --counts`, `fd`, `outline`, `slice file:A-B`, `awk`, `jq` (`--jsonc`, `--schema`), `yq`, `tomlq`, `jsoncq`, `csv`, `jsonl`, `arc`, `doc2md`, `sqlite`, `http`, `tls`, `dns`, `ports`, `clip`/`paste`, `winlog`, `imginfo`, `mem` (`@mem:<name>`), `memo`, `with-lock`, `sed`, `diff`, `compact`.
- **Warm PowerShell 5.1:** PowerShell cmdlets (`Get-*`, `Invoke-*`, `$env:`, or explicit `ps:`) run through the warm PowerShell worker pool without spawning a cold shell.
- **Read web docs in 2 steps:** `fetch <url>` for the `L...` structural map (1-hour cache), then `--query`, `--section`, `--find`, or `--lines A-B` (< 10 ms; `--fresh` bypasses cache).
- **Use `session`** (`start` / `read` / `write` / `restart` / `kill` / `list`, with `wait_for`, `peek`, `tail_lines`, `max_output_bytes`, `match`, `exclude`) for background servers and watchers.

For module architecture, invariants, and security boundaries, see [`AGENTS.md`](AGENTS.md). Verify changes locally with:

```powershell
cargo test --locked
cargo clippy --all-targets -- -D warnings
cargo build --release --locked
.\target\release\wyldsh.exe doctor
```
