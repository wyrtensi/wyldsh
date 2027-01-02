# AI Agent Setup Guide

`wyldsh install --with-rules` sets up the binary, MCP server configs, usage rules, `PreToolUse` enforcement hooks, and a Windows Start Menu shortcut in one step.

---

## 1. Auto-Install & Uninstall

```powershell
# Preview detected agents, config paths, and Start Menu shortcut without editing disk
.\wyldsh-windows-x86_64.exe install --dry-run

# Install to %LOCALAPPDATA%\wyldsh\wyldsh.exe, add Start Menu shortcut, patch MCP configs (.wyldsh.bak backups), and enable rules + hooks
.\wyldsh-windows-x86_64.exe install --with-rules

# Optional variants: rules without PreToolUse hooks, only specific agents, fenced to one repo, or skip MCP config edits
.\wyldsh-windows-x86_64.exe install --with-rules --no-hooks
.\wyldsh-windows-x86_64.exe install --only antigravity,claude-code --with-rules
.\wyldsh-windows-x86_64.exe install --root C:\my\repo --with-rules
.\wyldsh-windows-x86_64.exe install --root C:\my\repo --allow-wsl --allow-ssh --with-rules
.\wyldsh-windows-x86_64.exe install --no-mcp --with-rules

# Print the MCP entries (and rules with --with-rules) to paste by hand without writing anything;
# --only also accepts agents not yet installed on this PC
.\wyldsh-windows-x86_64.exe install --print-config --only codex --with-rules
```

Restart your client (or reload MCP servers), then run `wyldsh doctor`.

- **Enforced by `--with-rules`:** Writes task-based usage rules for Antigravity (`trigger: always_on` in `%USERPROFILE%\.gemini\config\rules\wyldsh.md` + `/wyldsh` skill in `%USERPROFILE%\.gemini\config\skills\wyldsh\SKILL.md`), Claude Code, Codex CLI, ZCode, DSH, Grok, Hermes (`SOUL.md`), OpenCode, Oh-My-Pi, Pi, OpenClaw (`workspace/AGENTS.md`), MiniMax Code, Kimi Code, Copilot CLI (`copilot-instructions.md`), CodeBuddy / WorkBuddy Code (`CODEBUDDY.md`), Qoder CLI, and Strata (`data/agent/home/AGENTS.md`), plus `PreToolUse` hooks/guards calling `wyldsh hook <antigravity|claude-code|zcode>` (or in-process guards for DSH/Strata/Oh-My-Pi/Pi) to prevent accidental PowerShell/Bash fallbacks. Rules and hooks are installed only when `wyldsh` MCP is detected and configured for that host, and hooks fail open (`ask` / `{}`) if `wyldsh` MCP is unconfigured, on missing binary, daemons, `WYLDSH_DISABLE_HOOK=1` (or legacy `FASTSH_DISABLE_HOOK=1`), or commands containing `# allow-shell`.
- **Explicit self-update:** Run `wyldsh update --check` to check for a newer GitHub release or `wyldsh update` to download, verify against `SHA256SUMS.txt`, and swap in place (never runs automatically; refuses dev/Scoop/winget-managed paths).
- **Clean uninstall:** Removes `wyldsh` MCP entries, installed rules and skills (including legacy `%USERPROFILE%\.gemini\antigravity\global_workflows\wyldsh.md`), `wyldsh` hook entries, and the Start Menu shortcut (`%APPDATA%\Microsoft\Windows\Start Menu\Programs\wyldsh.lnk`):
  ```powershell
  wyldsh uninstall
  Remove-Item -Recurse -Force -ErrorAction SilentlyContinue "$env:LOCALAPPDATA\wyldsh"
  ```

---

## 2. Universal Drop-In Agent Rule

Paste into rules/instructions for Antigravity, Cursor, Windsurf, Codex CLI, Claude Desktop, or Muse so the model uses `run_batch`, zero-spawn built-ins, and the warm PowerShell pool immediately:

```markdown
# Prefer `wyldsh` MCP for Local Commands, Parallel Batches & Web Docs

- Default to `wyldsh` MCP (`run`, `run_batch`, `session`) over raw terminal spawns for searches, file counts, log/JSON inspection, multi-step checks, warm PowerShell cmdlets, WSL/SSH remote commands (`target`), and web docs.
- Use `target` (`wsl`, `wsl:[user@]distro`, `ssh:[user@]host[:port]`) on `run`, `run_batch` (top-level or per-job), or `session` (`start`) to reuse the MCP connection pool instead of calling `wsl.exe`/`ssh.exe` directly.
- Write normal POSIX/Bash scripts, multi-line if needed (`for`/`if`/`while`/`until`/`case`, functions, `[[ ]]`, heredocs `<<`/`<<'`/`<<-`, herestrings `<<<`, arrays, `diff <(...)`, `set -o pipefail`). PowerShell cmdlets (`Get-*`, `Invoke-*`, `$env:`, or explicit `ps:`) run through the warm PowerShell 5.1 worker pool (~20-30 ms warm). Built-in `ls` omits `total` header lines.
- Batch independent commands in `run_batch` with top-level `cwd` + `cmds: [...]` (or `jobs: [{id, cmd, after: ["prev"], reserve_output_bytes: 1200}]` via `$OUT_prev` / `$FILE_prev`).
- Use zero-spawn built-ins instead of `python -c`: `rg` (`--counts`, `--examples`, `--scope=function`, `--diversity=file|function`, `--heading`, `--path-separator`, `-L`/`--follow`, `-M`, `--type-add`, `-x`, `-N -I`; prints plain lines when piped/redirected — add `-n` to keep numbers), `grep` (`-x`, `--include`/`--exclude`/`--exclude-dir`), `fd -H --no-ignore -t f --changed-within`, `find -size -newermt`, `sort -V`, `outline` (incl. Ruby), `slice` (`file start-end`, `a:1-5,20-40`, `-n`, `/dev/stdin`, or `file#symbol`), `awk` (`getline`/`close`/`print >`/`>>`), `printf`, `mktemp`, `ps`, `jq` (`--jsonc`, `--schema`, `--arg`, `--argjson`, `del`, `@tsv`, `map_values`, `"\(...)"`, `tojson`, `fromjson`, `ltrimstr`, `rtrimstr`), `yq`, `tomlq`, `jsoncq`, `csv`, `jsonl`, `arc`, `doc2md`, `sqlite`, `http`, `tls`, `dns`, `ports`, `clip`/`paste`, `winlog`, `imginfo`, `mem` (`@mem:<name>`), `memo`, `with-lock`, `sed`, `diff`, `stat`, `du`, `compact`, and `@1`..`@64` read-only spill handles.
- Read web pages in 2 steps: `fetch <url>` (returns full body when it fits; otherwise `L...` map with 1-hour cache), then `--query`, `--section` (incl. `text/plain` READMEs), `--find`, or `--lines A-B` (< 10 ms; `--fresh` bypasses cache). Use `websearch --first|--prefetch|--rank|--npm` when searching.
- Run servers, watchers, multiline POSIX background scripts (`&` + `wait`), and jobs that may pass 2 minutes via `session(action="start", cmd="...", wait_for="READY"|"port:3000")` (multiline `wait_for` regexes must start within the last 16 KiB before new output), then `read` (`wait_for="@exit"` with `timeout_ms` up to `170000` for finished jobs, `peek`, `tail_lines`, `max_output_bytes`, `match`, `exclude`), `write`, `restart`, `list`, `kill`. If a `run`/`run_batch` call replies with `NOT FINISHED` and a session ID, read that session instead of rerunning.
- Use POSIX single quotes (`'...'`) for raw literal arguments (`'C:\dir path\'`, `'func\('`) and native `Start-Process` for persistent desktop GUI apps. If `wyldsh` returns `shell parse error` or `unsupported flag`, fall back to the native shell or bypass a specific built-in with `WYLDSH_NO_BUILTIN=<tool>` (ignored under `--root`).
```

---

## 3. Manual Config Locations

Print `<WYLDSH_EXE>` first (`$env:LOCALAPPDATA\wyldsh\wyldsh.exe` — clients do not expand `%LOCALAPPDATA%` inside JSON/TOML):

| Client | MCP Config | Rule Placement |
| --- | --- | --- |
| **Antigravity** | `%USERPROFILE%\.gemini\config\mcp_config.json` *(primary for Antigravity App `.gemini\antigravity`, `agy` CLI `.gemini\antigravity-cli`, and Antigravity IDE `.gemini\antigravity-ide`; legacy `.gemini\antigravity\mcp_config.json` used only when unified config does not exist yet)* | `%USERPROFILE%\.gemini\config\rules\wyldsh.md` (`always_on`) + `%USERPROFILE%\.gemini\config\skills\wyldsh\SKILL.md` (`/wyldsh`; `uninstall` also removes legacy `.gemini\antigravity\global_workflows\wyldsh.md`) |
| **Claude Code** | `%USERPROFILE%\.claude.json` (`claude mcp add wyldsh -- "<WYLDSH_EXE>" mcp`) | `%USERPROFILE%\.claude\rules\wyldsh.md` or `CLAUDE.md` (`CLAUDE_CONFIG_DIR` moves all of these) |
| **Claude Desktop** | `%APPDATA%\Claude\claude_desktop_config.json` | Project / Custom Instructions |
| **Cursor** | `%USERPROFILE%\.cursor\mcp.json` or `.cursor/mcp.json` | `.cursor/rules/wyldsh.mdc` or `AGENTS.md` |
| **Devin** | `%APPDATA%\devin\mcp_config.json` *(Desktop & Devin - Next)* | Project / Custom Instructions |
| **Windsurf** | `%USERPROFILE%\.codeium\windsurf\mcp_config.json` | `.windsurfrules` or `AGENTS.md` |
| **Codex CLI** | `%USERPROFILE%\.codex\config.toml` *(TOML below)* | `%USERPROFILE%\.codex\AGENTS.md` *(written by `--with-rules`)* or workspace `AGENTS.md` |
| **ZCode** | `%USERPROFILE%\.zcode\cli\config.json` *(ZCode JSON below)* | `%USERPROFILE%\.zcode\AGENTS.md` |
| **DSH** | `%USERPROFILE%\.dsh\profiles\{web,tui,headless}\cordis.patch.yml` *(Cordis YAML below)* | `%USERPROFILE%\.dsh\AGENTS.md` |
| **Grok** | `%USERPROFILE%\.grok\config.toml` *(TOML below)* | `%USERPROFILE%\.grok\AGENTS.md` |
| **Hermes** | `%HERMES_HOME%\config.yaml` *(default `%LOCALAPPDATA%\hermes\config.yaml`; YAML below)* | `%HERMES_HOME%\SOUL.md` |
| **OpenCode** | `%XDG_CONFIG_HOME%\opencode\opencode.json` or `opencode.jsonc` *(default `%USERPROFILE%\.config\opencode\...`; JSON below)* | `%XDG_CONFIG_HOME%\opencode\AGENTS.md` |
| **Muse** | `%XDG_CONFIG_HOME%\muse\settings.json` *(default `%USERPROFILE%\.config\muse\settings.json`; typed `stdio` + `schema_version: 1`)* | Project / Custom Instructions |
| **Oh-My-Pi** | `%USERPROFILE%\.omp\agent\mcp.json` *(or `profiles\<OMP_PROFILE>\agent\mcp.json`; typed `stdio` JSON shape)* | `%USERPROFILE%\.omp\agent\AGENTS.md` |
| **Pi** | `%PI_CODING_AGENT_DIR%\mcp.json` *(default `%USERPROFILE%\.pi\agent\mcp.json`; standard JSON shape below)* | `%PI_CODING_AGENT_DIR%\AGENTS.md` |
| **OpenClaw** | `%OPENCLAW_CONFIG_PATH%`, else `%OPENCLAW_STATE_DIR%\openclaw.json` *(default `%USERPROFILE%\.openclaw\openclaw.json`, or `.openclaw-<OPENCLAW_PROFILE>`)* | `%OPENCLAW_WORKSPACE_DIR%\AGENTS.md`, else `<state dir>\workspace\AGENTS.md` |
| **MiniMax Code** | `%MINIMAX_DATA_DIR%\mcp.json` *(else `%MAVIS_DATA_DIR%`, else `%USERPROFILE%\.minimax[-<MINIMAX_PROFILE>]\mcp.json`)* | `<data dir>\AGENTS.md` |
| **Kimi Code** | `%KIMI_CODE_HOME%\mcp.json` *(default `%USERPROFILE%\.kimi-code\mcp.json`)* | `%KIMI_CODE_HOME%\AGENTS.md` |
| **Copilot CLI** | `%COPILOT_HOME%\mcp-config.json` *(default `%USERPROFILE%\.copilot\mcp-config.json`)* | `%COPILOT_HOME%\copilot-instructions.md` |
| **CodeBuddy** *(incl. WorkBuddy Code)* | `%CODEBUDDY_CONFIG_DIR%\.mcp.json` *(default `%USERPROFILE%\.codebuddy\.mcp.json`)* | `%CODEBUDDY_CONFIG_DIR%\CODEBUDDY.md` |
| **Qoder CLI** | `%QODER_CONFIG_DIR%\settings.json` *(default `%USERPROFILE%\.qoder\settings.json`)* | `%QODER_CONFIG_DIR%\AGENTS.md` |
| **Strata** | `%STRATA_HOME%\data\agent\home\profiles\web\cordis.patch.yml` *(default `%USERPROFILE%\.strata\...`)* | `%STRATA_HOME%\data\agent\home\AGENTS.md` |

Standard JSON clients (`Antigravity`, `Claude Code`, `Claude Desktop`, `Cursor`, `Devin`, `Windsurf`, `Pi`, `MiniMax Code`, `Kimi Code`, `CodeBuddy`, `Qoder CLI`; add `"--root", "C:\\my\\repo"` to `args` to fence built-ins):

```json
{
  "mcpServers": {
    "wyldsh": { "command": "<WYLDSH_EXE>", "args": ["mcp"] }
  }
}
```

> **Antigravity focus & pairing with `agy-fast`:** `wyldsh` currently focuses on **Google Antigravity** (App, `agy` CLI, and IDE) and pairs cleanly with **`agy-fast`** (`wyldsh` handles shell execution, warm PowerShell 5.1 pool, builds/tests/checks, sessions, and web fetch/distillation; `agy-fast` handles batched codebase search and multi-file outlines/skeletons; native `read_file`/`edit_file` handle reads and edits). Keep `wyldsh` in default lazy mode (no `"tools": { "...": { "eager": true } }` block). On Antigravity Desktop `v2.40+`, marking tools `"eager": true` hides tools from the client; re-running `wyldsh install` automatically heals legacy v1.1.0 `"eager": true` entries while keeping any other settings in `tools`. Package-manager install flags (`--no-copy` / `--binary`), Crush (`#255`), OpenCode hook plugin (`#243`), Trae (`#266`), Codewhale (`#183`), standalone WorkBuddy (`#113`), T3 Code (`#156`), AtomCode (`#101`), `rm --recycle` (`#260`), and default-on `#180` aggressive compaction/`dedup.rs` are intentionally excluded; see [`README.md`](../README.md#differences-from-upstream-fastsh--deliberately-excluded-features).

**When the hook blocks a shell command** (Antigravity, Claude Code, ZCode with `--with-rules`):

- The message suggests the equivalent `wyldsh` call, including the working directory.
- Adding `# allow-shell` to a command always lets it through.
- The hook blocks nothing while `wyldsh` is out of reach: missing, disabled, its program deleted, the config unreadable, `run` turned off by `disabledTools` / `enabledTools`, any `tools` block in the Antigravity entry, or `wyldsh` switched off or denied in Claude Code settings.

**Config safety & live upgrades:** Order, comments, and formatting outside `wyldsh`'s own entry are preserved, and the first change saves `<file>.wyldsh.bak`. Reinstalls keep custom `wyldsh` arguments such as `--root`. Malformed JSON, or YAML/TOML entries using constructs `wyldsh` cannot parse completely, are left untouched and reported with the line to fix (`--dry-run` reports the same error). Upgrading while agents are running moves the old binary aside safely so open sessions keep running until reloaded.

Oh-My-Pi (`%USERPROFILE%\.omp\agent\mcp.json`):

```json
{
  "mcpServers": {
    "wyldsh": { "type": "stdio", "command": "<WYLDSH_EXE>", "args": ["mcp"], "enabled": true }
  }
}
```

Copilot CLI (`%COPILOT_HOME%\mcp-config.json`):

```json
{
  "mcpServers": {
    "wyldsh": { "type": "local", "command": "<WYLDSH_EXE>", "args": ["mcp"], "tools": ["*"] }
  }
}
```

OpenClaw (`%OPENCLAW_CONFIG_PATH%` or `%OPENCLAW_STATE_DIR%\openclaw.json`):

```json
{
  "mcp": {
    "servers": {
      "wyldsh": { "command": "<WYLDSH_EXE>", "args": ["mcp"] }
    }
  }
}
```

Muse (`%XDG_CONFIG_HOME%\muse\settings.json`):

```json
{
  "schema_version": 1,
  "mcpServers": {
    "wyldsh": { "type": "stdio", "command": "<WYLDSH_EXE>", "args": ["mcp"], "enabled": true }
  }
}
```

OpenCode (`%XDG_CONFIG_HOME%\opencode\opencode.json` / `opencode.jsonc`):

```json
{
  "mcp": {
    "servers": {
      "wyldsh": { "type": "local", "command": ["<WYLDSH_EXE>", "mcp"] }
    }
  }
}
```

Codex CLI (`~/.codex/config.toml`) & Grok (`~/.grok/config.toml`):

```toml
[mcp_servers.wyldsh]
command = '<WYLDSH_EXE>'
args = ['mcp']
```

Hermes (`%HERMES_HOME%\config.yaml`):

```yaml
mcp_servers:
  wyldsh:
    command: '<WYLDSH_EXE>'
    args: ['mcp']
```

ZCode (`~/.zcode/cli/config.json`):

```json
{
  "mcp": {
    "servers": {
      "wyldsh": { "type": "stdio", "command": "<WYLDSH_EXE>", "args": ["mcp"], "enabled": true }
    }
  }
}
```

DSH (`~/.dsh/profiles/web/cordis.patch.yml`) & Strata (`%STRATA_HOME%\data\agent\home\profiles\web\cordis.patch.yml`):

```yaml
- insert:
    - id: mcp-wyldsh
      name: '@deepseek-ai/dsh-mcp-client'
      config:
        serverName: wyldsh
        transport: stdio
        command: '<WYLDSH_EXE>'
        args:
          - 'mcp'
```

---

## 4. Environment Overrides

All `WYLDSH_*` variables automatically fall back to their legacy `FASTSH_*` names if the `WYLDSH_*` variable is not set.

| Env Var | Purpose | Example |
| --- | --- | --- |
| `WYLDSH_ROOT` | Workspace root fence for built-in FS ops + `cwd` (same as `--root`; disables warm PowerShell and blocks WSL/SSH unless `--allow-wsl`/`--allow-ssh` is passed to `wyldsh mcp`/`install`; not an OS sandbox) | `C:\my\repo` |
| `WYLDSH_NO_BUILTIN` | Bypass named built-ins (`awk,jq`) or all (`1`/`*`) to external `PATH` binaries | `awk,jq` |
| `WYLDSH_NO_REMOTE_POOL` | Disable pooled WSL/SSH Bash channels in `wyldsh mcp` (`1`/`true`/`yes`) | `1` |
| `WYLDSH_MAX_OUTPUT_BYTES` | Override caps (`7500` Antigravity `run` / `7200` Antigravity `run_batch` / `8800` conservative / `16384` large-host, `32768` exact reads; `0` disables) | `12000` |
| `WYLDSH_ANTIGRAVITY_CALL_LIMIT_MS` | Antigravity host call limit in ms for graceful `run`/`run_batch` session handover (default `180000`, handing over 5 s early at `175 s`; `0` disables) | `180000` |
| `WYLDSH_DEFAULT_TIMEOUT_MS` | Backward-compatible hard default MCP timeout guard in ms when `timeout_ms` is omitted (`0` also disables Antigravity default handover; explicit value overrides with a hard timeout) | `150000` |
| `WYLDSH_FALLBACK_ENCODING` | Fallback encoding for non-UTF-8 files (`rg` / `iconv`, e.g. `cp932`, `utf-16le`) | `cp932` |
| `WYLDSH_NO_CACHE` | Disable the 64 MB RAM workspace cache (`1`/`true`/`yes`) | `1` |
| `WYLDSH_QUIET` | Suppress interactive CLI `wyldsh run` timing footnote on stderr (`1`/`true`/`yes`; pipes/redirects are always clean) | `1` |
| `WYLDSH_NO_METRICS` | Disable `%LOCALAPPDATA%\wyldsh\metrics.jsonl` recording (any value except `0`/`false`/`no`/`off`) | `1` |
| `WYLDSH_METRICS_PATH` | Override local telemetry ledger path | `C:\path\to\metrics.jsonl` |
| `WYLDSH_LOCALES_DIR` | Override custom `wyldsh ui` JSON locale pack directory (default `%LOCALAPPDATA%\wyldsh\locales`) | `C:\path\to\locales` |
| `WYLDSH_NO_DOUBLE_CLICK_UI` | Disable 0-arg Explorer double-click `wyldsh ui` launch (`1`/`true`/`yes`/`on`) | `1` |
| `WYLDSH_DISABLE_HOOK` | Bypass `wyldsh hook` / guard enforcement (any value except `0`/`false`/`no`/`off`; or use `# allow-shell`) | `1` |
| `WYLDSH_SSRF_ALLOW_CIDRS` | Comma-separated IPv4/IPv6 CIDRs explicitly permitted on `fetch`/`http`/`tls` (wildcards `< /8` IPv4 / `< /16` IPv6 rejected; cloud metadata IPs stay blocked unless listed individually as `/32` or `/128`) | `10.20.0.0/16` |
| `WYLDSH_PS_EXE` | Override the PowerShell executable used by the warm PowerShell worker pool | `C:\Program Files\PowerShell\7\pwsh.exe` |
| `WYLDSH_REDACT_SECRETS` | Enable pre-spill/pre-cache secret redaction (`1`/`true`/`yes`) for tokens, JWTs, API keys, and URI credentials | `1` |
| `WYLDSH_SAFE_RM` | Enable soft-delete trash mode for built-in `rm` (`1`/`true`/`yes`; bypass with `rm --permanent`) | `1` |
| `WYLDSH_MEMO_DIR` | Override `memo` command cache directory (default `%LOCALAPPDATA%\wyldsh\cache\memo`) | `C:\temp\memo` |
| `CODEX_HOME`, `CLAUDE_CONFIG_DIR`, `HERMES_HOME`, `XDG_CONFIG_HOME`, `PI_PROFILE`, `PI_CODING_AGENT_DIR`, `PI_CONFIG_DIR`, `OMP_PROFILE`, `OPENCLAW_*`, `MINIMAX_*`, `KIMI_CODE_HOME`, `COPILOT_HOME`, `CODEBUDDY_CONFIG_DIR`, `QODER_CONFIG_DIR`, `STRATA_HOME` | Override per-client config directories (supports `~`) | `~/.codex` |
| `BRAVE_API_KEY` / `TAVILY_API_KEY` / `EXA_API_KEY` / `SEARXNG_URL` / `KEENABLE_API_KEY` | Enable `websearch` (first configured wins, in that order; Keenable is last) | `your-api-key` |
| `KEENABLE_KEYLESS` | Explicit opt-in (`1`/`true`) for Keenable's keyless `/v1/search/public` when no key above is set | `1` |

---

## 5. Known Differences from Git Bash

- `du` sums file content lengths rather than allocated disk blocks.
- `rg` replaces invalid UTF-8 bytes with `U+FFFD`, and `$` matches before `\r\n`.
- `sed -i` preserves a file's `\r\n` line endings.
- `grep -m N -A M` prints `M` trailing context lines after the last match even if they match too (matching GNU grep 3.5+).
- Shell variables hold UTF-8 text: non-UTF-8 bytes are replaced with a warning.
- `printf` accepts leading text like `---` without requiring `--` first (`%a`, `%n`, and `%(...)T` fall back to external Bash).
- A file rewritten in place at the exact same size while still open in another process may read from cache until flushed/closed; appended logs are always read fresh.
- Because `wyldsh` runs each command inside a `KILL_ON_JOB_CLOSE` Job Object, if you configure `rustc-wrapper = "sccache"`, start `sccache --start-server` once outside `wyldsh` (e.g., at Windows logon via Task Scheduler) with `SCCACHE_IDLE_TIMEOUT=0` so `cargo` builds do not spawn and reap a fresh `sccache` server on every call (`wyldsh doctor` checks this automatically).
