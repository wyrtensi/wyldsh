# Contributing to `wyldsh`

Requires Windows 10/11 (`x86_64-pc-windows-msvc` or `aarch64-pc-windows-msvc`) and stable Rust `1.88+` (`rustup`, `cargo`, `clippy`). No external C compiler or OpenSSL is needed (`+crt-static`, SChannel TLS).

## Development Loop

```powershell
cargo test --locked
cargo clippy --all-targets -- -D warnings
cargo build --release --locked
.\target\release\wyldsh.exe doctor
```

## Guidelines

1. **Preserve the 3-tool MCP schema:** `wyldsh mcp` exposes strictly `run`, `run_batch`, and `session` with `0` `anyOf` and `0` `oneOf` fields (`mcp_schema_has_zero_anyof_and_keeps_three_tools` must pass). Add new utilities as built-ins, not new MCP tools.
2. **Preserve `--root` & SSRF safety:** Route built-in file operations through `ctx.resolve_path`, call `workspace_cache::global().invalidate_file_mutation` on writes/deletes, keep warm PowerShell disabled under `--root`, and preserve `validate_url_ssrf` + `strict_verified` cache isolation.
3. **Keep dependencies minimal:** Avoid adding crates when pure Rust or `windows-sys` suffices, and avoid non-standard native build toolchains.
4. **Test edge cases:** Cover UTF-8 boundaries, Windows path normalization (`/c/...`, `\\?\`, spaces), `--root` symlink/junction escapes, and strict byte caps without personal paths or secrets.

Before opening a PR, confirm `cargo test --locked`, `cargo clippy --all-targets -- -D warnings`, `cargo build --release --locked`, and doc updates (`README.md`, `AGENTS.md`, `llms.txt`) are clean.
