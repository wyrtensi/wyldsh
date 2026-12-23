# `wyldsh` Benchmarks

Reproducible Windows 11 benchmarks comparing stock AI agent tooling against `wyldsh` (and its upstream [`fastsh`](https://github.com/QwinkleTee/fastsh) engine), plus `smart_digest` web distillation, warm PowerShell 5.1 pool latency, and local microbenchmarks.

- **Attribution:** Sections 1, 2, and the POSIX/cache baselines in Section 3 are inherited from the upstream [`fastsh`](https://github.com/QwinkleTee/fastsh) Windows 11 (`x86_64`, Ryzen 9 9950X3D, `+crt-static`) benchmark suite (`v1.1.0` end-to-end runs, `v1.4.0+` 16-way sharded CLOCK cache measurements, and `v2.0.0` headless comparisons). Run `wyldsh doctor` (or `wyldsh doctor --json`) locally to benchmark your own machine.
- **Defaults:** `run` cap `7,500 B` (Antigravity, `<= 9,200 B` wire cap), `8,800 B` (unknown), or `16,384 B` (Claude/Codex/Cursor; `32,768 B` for exact reads); `run_batch` cap `7,200 B` (Antigravity) / `8,800 B` (unknown) / `16,384 B` (large hosts).

---

## 1. End-to-End AI Agent Benchmark (3 Tracks, 22 Graded Checks — Upstream `fastsh` Baseline)

Each run executes the same read-only 14-item prompt inside an isolated workspace and is graded programmatically against `ground_truth.json` (`22` binary checks):

1. **Track 1 — Large Repo Search (`django/django` shallow clone):** Exact file counts (`3,690` / `2,597`), top 3 `.py` files by line count (`query.py`: `3,145`, `fields/__init__.py`: `2,978`, `options.py`: `2,952`), short commit hash (`6627fe5`), and exact line counts for 6 symbols (`7`, `1`, `1`, `6`, `5`, `32`).
2. **Track 2 — 60,000-Line Logs + Orphan-Pipe Stall:** Count `status=500` (`1,906`), top 3 IPs, top 2 paths across 24 logs, and run `worker_boot.py` (prints readiness immediately, then sleeps 25 s in a child keeping stdout/stderr open).
3. **Track 3 — 8 Live HTTPS Docs (`doc.rust-lang.org`):** Concise purpose for `OnceLock`, `Arc`, `Mutex`, `RwLock`, `AtomicUsize`, `mpsc::channel`, `Command`, and `HashMap`.

| Agent | Mode | Wall Time | Tool Exec | Turns / Calls | Accuracy | Notes / API Cost |
| --- | --- | ---: | ---: | ---: | ---: | --- |
| **Antigravity IDE** | Stock Windows (`run_command` + web) | 61.53 s | 38.0 s | 3 / 12 | 22/22 | Serial shell + web calls |
| **Antigravity IDE** | **MCP engine** | **20.90 s (`2.94x`)** | **1.0 s (`38.0x`)**\*\* | **2 / 1** | **22/22**\* | `4,120 B` inline |
| **Claude Code CLI** | Stock Windows (`Bash` + `WebFetch`) | 39.06 s | 25.21 s | 4 / 11 | 22/22 | `$0.4292` |
| **Claude Code CLI** | **MCP engine** | **21.32 s (`1.83x`)** | **0.75 s (`33.8x`)** | **3 / 2** | **22/22**\* | **`$0.2217` (`-48.3%`)** |
| **Claude Desktop** | Stock Windows (`Bash`) | 31.64 s | 12.63 s | 5 / 6 | 22/22 | Serial tool turns |
| **Claude Desktop** | **MCP engine** | **18.93 s (`1.67x`)** | **0.72 s (`17.5x`)** | **3 / 2** | **22/22**\* | `1` batch of `17` cmds |

*\*See [Caveats & Reproduction Notes](#caveats--reproduction-notes). \*\*Antigravity logs tool durations at 1-second resolution.*

### Follow-Up Headless Runs (Upstream `fastsh v2.0.0`)

In paired headless evaluations on the multi-track workload (repo counts + 60,000 log lines + orphaned-pipe script + 8 web pages, 32 pairs / 64 runs, 100% pass rate), the MCP engine finished **31% faster overall** (`694 s` vs `1,007 s`, faster in 25 of 32 pairs), including eliminating 2-minute Git Bash stdin-wait stalls (`0.1–0.3 s` vs `120 s`). On small single-step tasks (read a file, run one test, fix one bug), wall time was roughly parity with native shells while fixed MCP tool-definition tokens add modest overhead (trimmed in `wyldsh` via condensed flat schemas and omitted `isError: false`).

---

## 2. Smart Web Distillation (`fetch` + `smart_digest`, `8,800 B` Cap)

First `fetch <url>` retrieves live HTTPS (SChannel TLS) and caches distilled Markdown plus `.display.txt`/`.struct.json` warm sidecars for 1 hour in `%LOCALAPPDATA%\wyldsh\cache\web\` plus a 64-entry memory map. Follow-up `--query`, `--section`, `--find`, and `--lines A-B` lookups read from cache in milliseconds (`--fresh` bypasses cache).

| Target | Raw Size | Distilled Output | Compression | Cold / Warm Map | Warm `--query` | Recall |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| **4-site parallel `run_batch`** | 402.8 KB | **7,387 B** inline | **54.5x** | **523 ms** cold / **10.8 ms** warm | — | All 4 fit inline |
| **arXiv `2405.07987` (HTML)** | 132.5 KB | **8,375 B** | **15.8x** | **1 ms** (`2.8 ms` RPC) | **5.8 ms** | **4/4** buried facts vs `0/4` blind head+tail |
| **Rust `std::String` docs (HTML)** | 146.8 KB | **2,472 B** | **59.4x** | **2 ms** (`6.7 ms` RPC) | **12.4 ms** | Full heading map (`L5–L6058`) |
| **GitHub Releases API (JSON)** | 106.7 KB | **2,153 B** | **49.6x** | **0.6 ms** (`1.4 ms` RPC) | — | Schema + indexed entries |
| **Cloudflare `llms.txt` (Markdown)** | 16.8 KB | **1,557 B** | **10.8x** | **0.5 ms** (`0.9 ms` RPC) | — | Full link-hub map |

---

## 3. Local Microbenchmarks & Quick Check

| Workload | `wyldsh` | Baseline | Result |
| --- | ---: | ---: | --- |
| Tiny built-in (`echo ok`, median of 5) | **0.03 ms** | PowerShell 5.1 `-NoProfile`: `106.5 ms` | **~3,500x faster** |
| Warm PowerShell 5.1 (`Get-Date`, `$PSVersionTable`) | **22–32 ms** (`ps-warm`) | Cold PowerShell 5.1 spawn: `~110–660 ms` | **~4–20x faster**, zero cold startup |
| 6x parallel `rg` (`7,134` files, cold -> warm) | **107.4 ms -> 7.5 ms** | 6 shell spawns | **~14x warm speedup** |
| Multi-pattern `rg --counts` (`7,134` files, 6 pats) | **99.5 ms -> 6.6 ms** | 6 separate grep passes | Single Aho-Corasick walk |
| Largest `.py` scan (`fd \| xargs wc -l`) | **59.9 ms -> 38.3 ms** | Process-spawning shell pipelines | Zero child spawns |
| 60k-line log analytics (`awk`, 24 files) | **28.5 ms -> 25.9 ms** | Python subprocess | Zero interpreter startup |
| `outline --match 'fn run_' src` (74 matches) | **12.4 ms -> 3.3 ms** | Manual grep + file slices | Declaration-only regex filter |
| Orphaned-pipe stall (`worker_boot.py`) | **75–99 ms** | `25 s – 60 s` pipe-EOF stall | Zero hangs (IOCP + 150 ms close) |
| 8 live Rust stdlib `fetch --lines 1-35` batch | **204.0 ms -> 4.2 ms** warm | Sequential web calls | Parallel HTTP/2 + SChannel |

```powershell
wyldsh doctor
wyldsh batch "rg --counts -F -e 'fn ' -e 'struct ' src" "fd -t f . src | wc -l"
wyldsh run "fetch --fresh https://doc.rust-lang.org/std/string/struct.String.html"
```

---

## Caveats & Reproduction Notes

1. **Upstream `struct.AtomicUsize.html` HTTP 404 (Track 3):** Upstream docs moved `AtomicUsize` to `type.AtomicUsize.html`; the runner reported HTTP 404 instead of guessing while the substring grader still matched `"AtomicUsize"`.
2. **`xargs wc -l` batch `total` lines:** Like GNU/BSD `xargs`, `wyldsh` chunks long arg lists (`16 KB` / `4,096` args). Always filter with `grep -v ' total$'` before sorting.
3. **Warm vs. cold cache:** Long-lived `wyldsh mcp`, `wyldsh batch`, and compound CLI scripts (`a ; b`) share a 64 MB RAM cache (`ReadDirectoryChangesExW`-invalidated without holding handles on changed files, plus persistent trigram index) + 1-hour disk web cache; standalone one-shot CLI `wyldsh run "<single_cmd>"` skips watcher/cache setup so cold single commands avoid startup overhead.
4. **Volume filesystem:** Built-ins avoid per-spawn Windows Defender overhead on `NTFS`; `wyldsh doctor` reports your active volume (`NTFS` / `ReFS`).
