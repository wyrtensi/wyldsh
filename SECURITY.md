# Security Policy & Threat Model

`wyldsh` is a local developer command runner and MCP server for Windows 10/11 (`x86_64-pc-windows-msvc` / `aarch64-pc-windows-msvc`), built on [`fastsh`](https://github.com/QwinkleTee/fastsh). Fixes apply to the latest release on `main`.

---

## What `wyldsh` Protects

| Control | Scope | Source |
| --- | --- | --- |
| **Zero telemetry** | Zero external analytics or background update pings; outbound requests run only on explicit `fetch`, `websearch`, `http`, `tls`, `dns`, or user-invoked `wyldsh update [--check]`. | `src/web.rs`, `src/net_ops.rs`, `src/update.rs` |
| **Local-only UI & metrics** | `metrics.jsonl` stores only counts, sanitized leaf names, and command verbs (`WYLDSH_NO_METRICS=1` disables), rejects symlinks on append, and caps rotation/line reads. `wyldsh ui` binds `127.0.0.1` with `Host`, OS-CSPRNG (`BCryptGenRandom`) per-session `X-Wyldsh-Token` CSRF tokens (constant-time compare), atomic connection cap, and `Transfer-Encoding` / malformed `Content-Length` rejection. | `src/metrics.rs`, `src/ui.rs` |
| **`--root` / `WYLDSH_ROOT` fence** | Step-by-step canonicalization resolves symlinks and NTFS junctions eagerly so `..` cannot escape, rejects Win32 trailing-dot/space aliasing, blocks out-of-root `cwd`, `cd`, redirects, reads, writes, unlinks, `rm --trash`, `arc`, `doc2md`, `sqlite`, `http @file`/`-o`, `fetch -o`, and disables warm PowerShell routing while fenced. Under `--root`, WSL and OpenSSH (`target="wsl*"` / `target="ssh:*"` and direct `wsl`/`ssh`/`scp`/`sftp`) are blocked by default unless explicitly unlocked on `wyldsh mcp` / `wyldsh install` with `--allow-wsl` / `--allow-ssh` (never on `run`/`batch` CLI). | `src/shell/`, `src/remote.rs`, `src/ps_worker.rs`, `src/net_ops.rs`, `src/doc_ops.rs`, `src/sqlite_ops.rs` |
| **SSRF & proxy guard** | Route-first per-hop proxy/WinINET resolution (`HTTP_PROXY`/`HTTPS_PROXY`/`NO_PROXY` + `WinHttpGetIEProxyConfigForCurrentUser` / PAC / HTTP 407 auth / loopback & wildcard bypass) shared by `fetch`, `http`, and `tls` with `LoopbackOnly` on direct requests, `Strict` on cross-origin redirects (max 5 hops, stripping `Authorization`/`Cookie`/`Proxy-Authorization`) and `websearch --fetch`/`--prefetch`, `strict_verified` cache isolation across memory/disk/304 refresh, and explicit user-only `WYLDSH_SSRF_ALLOW_CIDRS` opt-in. Blocks non-HTTP(S) schemes, IMDS/RFC1918/CGNAT/link-local/benchmarking (`2001:2::/48`), `.local`/`.internal` hosts, and fail-closed DNS errors. | `src/web.rs`, `src/web/prefetch.rs`, `src/net_ops.rs` |
| **Verified self-update** | `wyldsh update [--check]` is strictly user-invoked (never automatic), pins HTTPS GitHub release hosts, verifies the downloaded binary against `SHA256SUMS.txt` using Windows CNG before atomically replacing the executable, and refuses dev/Scoop/winget paths. | `src/update.rs`, `src/hash_ops.rs` |
| **Process isolation & cleanup** | External processes and warm PowerShell workers spawn via `CreateProcessW` with `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` inside a Win32 Job Object (`KILL_ON_JOB_CLOSE`); child pipe holders close after 150 ms; direct `.cmd` shim resolution allowlists only known Node/npm `IF EXIST` guards and requires absolute target paths. | `src/runner_win.rs`, `src/ps_worker.rs` |
| **Bounded output, archive & secret controls** | Caps text downloads at `2 MiB`, `-o` binaries at `50 MiB`, archive entry decompression at `16 MiB` (with `..` traversal rejection), `@mem:` slots at `16 MiB` total / `4 MiB` per slot, external/PowerShell capture at `16 MiB`, strips ANSI/OSC escapes, supports opt-in pre-spill/pre-cache secret redaction (`WYLDSH_REDACT_SECRETS=1`), opt-in soft-delete `rm` (`WYLDSH_SAFE_RM=1`), and read-only `sqlite` enforcement. | `src/web.rs`, `src/output.rs`, `src/doc_ops.rs`, `src/sqlite_ops.rs`, `src/shell/fs_ops.rs`, `src/ops_extra.rs` |
| **Safe config patching** | `wyldsh install` writes `.wyldsh.bak` backups, reports malformed JSON/YAML/TOML configs instead of overwriting them, preserves JSONC comments and existing servers/hooks, and escapes shell/YAML/TOML metacharacters in hook commands and config strings. `wyldsh hook` only denies accidental `run_command`/`Bash`/`PowerShell` fallbacks, rejects PowerShell smuggling tokens, and fails open (`ask` / `{}`). | `src/install.rs` |

---

## Explicit Boundaries (Not an OS Sandbox)

1. **`--root` is not an OS sandbox:** External binaries (`python`, `node`, `git`, `cargo`, `powershell`) run under your normal Windows user token. Do not expose `wyldsh mcp` to untrusted callers or repositories without OS isolation (VM, container, or Windows Sandbox). As in `cmd.exe`, a program name that is neither a built-in nor on `PATH` can run from the current folder (`gradlew`, `mvnw`), so do not run commands inside a folder you do not trust. Enabling `--allow-wsl` or `--allow-ssh` on `wyldsh mcp` permits WSL/remote execution outside `--root`. Remote targets validate against leading-dash option injection, enforce `BatchMode=yes`, never auto-retry a dispatched command after disconnect, and never log hostnames, usernames, IPs, or ports in `metrics.jsonl`.
2. **SSRF exceptions & proxy trust boundary:** Direct `fetch`, `http`, and `tls` enforce `LoopbackOnly` (`127.0.0.1`, `localhost`, `[::1]`) so agents can inspect local dev servers while blocking private/IMDS ranges; `WYLDSH_SSRF_ALLOW_CIDRS` (read only from the startup environment) lets users allow their own intranet ranges for `fetch`, its redirects, and `websearch --fetch`, while cloud credential endpoints (`169.254.169.254`, `169.254.170.2`, `fd00:ec2::254`) stay blocked unless listed individually. Cross-origin redirects strip `Authorization`, `Cookie`, and `Proxy-Authorization`. When a corporate proxy (`HTTPS_PROXY`/`HTTP_PROXY` or Windows WinINET proxy) routes a hop, `wyldsh` trusts the configured proxy for target egress (excluding `NO_PROXY` / `<local>`). `SEARXNG_URL` permits user-configured local URLs. A proxy or `SEARXNG_URL` set only inside a command (`HTTP_PROXY=... fetch ...`) receives no such trust and must resolve to a public or loopback address. No TCP-level IP pinning is performed between DNS check and connect.
3. **Plaintext local files:** Cached web pages (`%LOCALAPPDATA%\wyldsh\cache\web\`, 1-hour reuse TTL; pages fetched with a login in the address stay in memory only), `memo` cache (`%LOCALAPPDATA%\wyldsh\cache\memo\`, redacted when `WYLDSH_REDACT_SECRETS=1`), safe-`rm` trash (`%LOCALAPPDATA%\wyldsh\trash` or `<root>\.wyldsh-trash`), `metrics.jsonl`, `ui-profile\`, and spill files (`%TEMP%\wyldsh-out-*.txt`) persist on disk until deleted:
   ```powershell
   Remove-Item -Recurse -Force -ErrorAction SilentlyContinue "$env:LOCALAPPDATA\wyldsh\cache\web", "$env:LOCALAPPDATA\wyldsh\cache\memo", "$env:LOCALAPPDATA\wyldsh\trash", "$env:LOCALAPPDATA\wyldsh\ui-profile"
   Remove-Item -Force -ErrorAction SilentlyContinue "$env:LOCALAPPDATA\wyldsh\metrics.jsonl", "$env:TEMP\wyldsh-out-*.txt"
   ```
4. **Search credentials:** `BRAVE_API_KEY`, `TAVILY_API_KEY`, `EXA_API_KEY`, `SEARXNG_URL`, and `KEENABLE_API_KEY` are sent only to the matching provider and never echoed. Keyless Keenable (`/v1/search/public`) runs only when `KEENABLE_KEYLESS=1` (or `true`) is explicitly set with no key above, sending queries to `api.keenable.ai` without a key.

---

## Verifying Releases & SmartScreen

Release binaries compile on GitHub Actions via [`.github/workflows/release.yml`](.github/workflows/release.yml) with `SHA256SUMS.txt` and GitHub build provenance attestations (`actions/attest-build-provenance@v2`). Because they are not Authenticode-signed, SmartScreen may prompt once — verify the checksum and attestation or build locally with `--locked`:

```powershell
Get-FileHash .\wyldsh-windows-x86_64.exe -Algorithm SHA256
# Optional: verify GitHub build provenance attestation
gh attestation verify .\wyldsh-windows-x86_64.exe --repo wyrtensi/wyldsh
# or build locally:
cargo test --locked; cargo build --release --locked
```

### Antivirus / Behavioral Heuristics (False Positives)

Unsigned Windows executables that launch child processes suspended (`CREATE_SUSPENDED`), attach them to a Win32 Job Object (`KILL_ON_JOB_CLOSE`), and inspect surviving child PIDs during cleanup (`src/runner_win.rs`) can occasionally trigger heuristic warnings in strict behavioral AV monitors. Verify the `SHA256SUMS.txt` digest and GitHub build provenance attestation, or build directly from source with `cargo build --release --locked`.

---

## Reporting a Vulnerability

Do **not** open a public issue for `--root`, SSRF, injection, or privilege bugs. Use GitHub's **Private Vulnerability Reporting** under the **Security** tab with `wyldsh --version`, Windows build, and minimal repro steps.
