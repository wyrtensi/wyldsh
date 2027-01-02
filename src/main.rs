mod agents;
mod args;
mod atomic_fs;
mod builtins_code;
mod builtins_text;
mod data_ops;
mod diff;
mod digest;
mod doc_ops;
mod encoding;
mod handover;
mod hash_ops;
mod install;
mod jq;
mod ledger;
mod memory;
mod metrics;
mod net_ops;
mod ops_extra;
mod output;
mod output_summary;
mod printf;
mod ps_worker;
mod remote;
mod remote_pool;
mod runner_win;
mod seq_tracker;
mod session;
mod shell;
mod slice_symbol;
mod sqlite_ops;
mod sys_ops;
mod trigram_index;
mod ui;
mod update;
mod web;
mod workspace_cache;

use std::io::{IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use clap::{Parser, Subcommand};
use rmcp::handler::server::router::tool::ToolRouter;
use rmcp::handler::server::wrapper::Parameters;
use rmcp::model::{CallToolResult, ContentBlock, ServerCapabilities, ServerConfig};
use rmcp::{schemars, tool, tool_handler, tool_router, ErrorData as McpError, ServerHandler, ServiceExt};
use serde::Deserialize;

use handover::HostDeadline;
use session::SessionManager;
use shell::BatchJob;

#[derive(Parser)]
#[command(
    name = "wyldsh",
    version,
    about = "Wildly fast native Windows 10/11 command runner, warm PowerShell pool, web distiller, and MCP server"
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand)]
enum Commands {
    /// Run a single POSIX/bash command in-process (or isolated external/WSL/SSH process)
    Run {
        /// Command string to execute
        cmd: String,
        /// Working directory (accepts /f/..., F:/..., F:\..., or remote/WSL POSIX path)
        #[arg(long)]
        cwd: Option<String>,
        /// Optional execution target: local (default), wsl, wsl:[user@]<distro>, or ssh:[user@]<host>[:port]
        #[arg(long)]
        target: Option<String>,
        /// Timeout in milliseconds
        #[arg(long)]
        timeout_ms: Option<u64>,
        /// Suppress the timing footnote (also honors WYLDSH_QUIET=1)
        #[arg(short = 'q', long)]
        quiet: bool,
        /// Print one JSON object with stdout, stderr and exit_code instead of the plain output
        #[arg(long)]
        json: bool,
        /// Force forwarding stdin into the command even when stdin is not a file/pipe
        #[arg(long, conflicts_with = "no_stdin")]
        stdin: bool,
        /// Disable automatic stdin forwarding (wire command stdin to NUL)
        #[arg(long, conflicts_with = "stdin")]
        no_stdin: bool,
    },
    /// Run multiple independent commands in parallel across CPU threads
    Batch {
        /// Commands to run in parallel
        cmds: Vec<String>,
        /// Default working directory for all jobs
        #[arg(long)]
        cwd: Option<String>,
        /// Default execution target for all jobs: local (default), wsl, wsl:[user@]<distro>, or ssh:[user@]<host>[:port]
        #[arg(long)]
        target: Option<String>,
        /// Maximum parallel concurrency (default: CPU count, capped at 32)
        #[arg(long)]
        max_concurrency: Option<usize>,
        /// Default per-job timeout in milliseconds
        #[arg(long)]
        timeout_ms: Option<u64>,
        /// Read JSON array of strings or {cmd, cwd?, target?, timeout_ms?} objects from stdin
        #[arg(long)]
        stdin: bool,
        /// Print one JSON object with the result of every command
        #[arg(long)]
        json: bool,
    },
    /// Run 1-second latency profiler and Windows 11 Dev Drive check
    Doctor {
        /// Output structured JSON instead of human-readable text (omits personal paths)
        #[arg(long)]
        json: bool,
    },
    /// Auto-configure wyldsh for installed AI coding agents
    Install {
        /// Preview detected agents and target config paths without modifying files
        #[arg(long)]
        dry_run: bool,
        /// Optional safety fence directory passed as `--root` in generated MCP configs
        #[arg(long)]
        root: Option<String>,
        /// Permit WSL execution (`target="wsl*"` and `wsl.exe`) under `--root` (WSL processes can access outside `--root`)
        #[arg(long)]
        allow_wsl: bool,
        /// Permit OpenSSH execution (`target="ssh:*"` and `ssh`/`scp`/`sftp`) under `--root` (accesses remote hosts outside `--root`)
        #[arg(long)]
        allow_ssh: bool,
        /// Also write concise wyldsh usage rules and enforcement hooks for detected agents
        #[arg(long)]
        with_rules: bool,
        /// Skip installing PreToolUse enforcement hooks when using --with-rules
        #[arg(long)]
        no_hooks: bool,
        /// Only configure these agents (comma-separated ids, e.g. claude-code,zcode)
        #[arg(long, value_delimiter = ',')]
        only: Option<Vec<String>>,
        /// Target a specific profile for profile-based agents such as DSH (overrides DSH_PROFILE)
        #[arg(long)]
        profile: Option<String>,
        /// Write only the binary, rules and hooks; leave every MCP config alone (for MCP hubs)
        #[arg(long)]
        no_mcp: bool,
        /// Print the MCP entry of each agent (and its rules with --with-rules) to paste by hand, and write nothing
        #[arg(long, conflicts_with = "dry_run")]
        print_config: bool,
    },
    /// Remove wyldsh from detected AI coding agent configs
    Uninstall {
        /// Preview changes without modifying files
        #[arg(long)]
        dry_run: bool,
    },
    /// Evaluate a PreToolUse hook payload from stdin for antigravity, claude-code, or zcode
    Hook {
        /// Target agent host: antigravity, claude-code, or zcode
        host: String,
    },
    /// Start MCP stdio server
    Mcp {
        /// Restrict file mutations and cwd inside this root directory (also reads WYLDSH_ROOT)
        #[arg(long)]
        root: Option<String>,
        /// Permit WSL execution (`target="wsl*"` and `wsl.exe`) when `--root` is active (WSL processes can access outside `--root`)
        #[arg(long)]
        allow_wsl: bool,
        /// Permit OpenSSH execution (`target="ssh:*"` and `ssh`/`scp`/`sftp`) when `--root` is active (accesses remote hosts outside `--root`)
        #[arg(long)]
        allow_ssh: bool,
    },
    /// Print instant measured efficiency & health summary from local usage history
    Stats {
        /// Rolling window: 24h, 7d, or all
        #[arg(long, default_value = "24h")]
        window: String,
        /// Filter events from this local date (YYYY-MM-DD, inclusive)
        #[arg(long, value_name = "YYYY-MM-DD")]
        from: Option<String>,
        /// Filter events up to this local date (YYYY-MM-DD, inclusive)
        #[arg(long, value_name = "YYYY-MM-DD")]
        to: Option<String>,
        /// Also list the N commands with the most time and the most calls (10 without N)
        #[arg(
            long,
            value_name = "N",
            num_args = 0..=1,
            default_missing_value = "10",
            value_parser = clap::value_parser!(u16).range(1..)
        )]
        top: Option<u16>,
        /// Output machine-readable JSON snapshot
        #[arg(long)]
        json: bool,
        /// Show possible redundant agent reads and batching opportunities
        #[arg(long)]
        waste: bool,
    },
    /// Launch local zero-dependency web dashboard on 127.0.0.1
    Ui {
        /// Port to bind on 127.0.0.1 (0 picks an ephemeral port)
        #[arg(long, default_value_t = 0)]
        port: u16,
        /// Print URL instead of opening the browser
        #[arg(long)]
        no_open: bool,
        /// Open in regular browser tab instead of compact app window
        #[arg(long)]
        browser: bool,
        /// Initial start date filter (YYYY-MM-DD, inclusive)
        #[arg(long, value_name = "YYYY-MM-DD")]
        from: Option<String>,
        /// Initial end date filter (YYYY-MM-DD, inclusive)
        #[arg(long, value_name = "YYYY-MM-DD")]
        to: Option<String>,
    },
    /// Check for or install the latest verified GitHub release of wyldsh
    Update {
        /// Only check whether a newer release is available without modifying the binary
        #[arg(long)]
        check: bool,
    },
}

#[derive(Deserialize)]
#[serde(untagged)]
enum StdinBatchItem {
    Cmd(String),
    Obj {
        cmd: String,
        cwd: Option<String>,
        target: Option<String>,
        timeout_ms: Option<u64>,
    },
}

fn parse_stdin_batch_items(raw: &str) -> Result<Vec<StdinBatchItem>, serde_json::Error> {
    serde_json::from_str(raw.trim_start_matches('\u{feff}'))
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct RunArgs {
    /// Bash command/multi-line script or PowerShell (`Get-*`, `ps:`); /f/... and F:\... work
    #[serde(alias = "command", alias = "CommandLine")]
    cmd: String,
    /// Working dir (/f/..., F:/..., F:\...)
    #[serde(alias = "workdir", alias = "working_dir", alias = "working_directory")]
    cwd: Option<String>,
    /// local|wsl[:user@distro]|ssh:[user@]host[:port]
    target: Option<String>,
    /// Timeout ms (>175s Antigravity hands over)
    #[serde(alias = "timeout")]
    timeout_ms: Option<u64>,
    /// Fold logs/PS noise (auto/true/false)
    compact: Option<bool>,
    /// Byte cap (7500 Antigravity, 8800 def, 16384 lg; 0=off)
    max_output_bytes: Option<usize>,
}

#[derive(Debug, Default, Deserialize, schemars::JsonSchema)]
struct BatchJobArg {
    /// Job ID for DAG refs (`$OUT_<id>`, `$FILE_<id>`)
    id: Option<String>,
    /// Bash command/multi-line script or PowerShell
    #[serde(alias = "command", alias = "CommandLine")]
    cmd: String,
    /// Job working dir (default: batch `cwd`)
    #[serde(alias = "workdir", alias = "working_dir", alias = "working_directory")]
    cwd: Option<String>,
    /// Job target (default: batch `target`)
    target: Option<String>,
    /// Job timeout in ms (default: batch `timeout_ms`)
    #[serde(alias = "timeout")]
    timeout_ms: Option<u64>,
    /// Start after these job IDs exit 0
    after: Option<Vec<String>>,
    /// Start after these job IDs finish (any exit)
    after_any: Option<Vec<String>>,
    /// Best-effort body bytes after overhead (unused shared)
    reserve_output_bytes: Option<usize>,
}

/// Accepts either a command string or a `BatchJobArg` object inside `cmds` at runtime while
/// keeping the advertised JSON schema strictly `Vec<String>` (zero `anyOf`/`oneOf`).
#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum CmdOrJob {
    Cmd(String),
    Job(BatchJobArg),
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct RunBatchArgs {
    /// Shorthand commands sharing `cwd` (or use `jobs`)
    #[serde(default, alias = "commands", alias = "items")]
    #[schemars(with = "Option<Vec<String>>")]
    cmds: Option<Vec<CmdOrJob>>,
    /// DAG jobs instead of cmds
    jobs: Option<Vec<BatchJobArg>>,
    /// Default working dir for jobs
    #[serde(alias = "workdir", alias = "working_dir", alias = "working_directory")]
    cwd: Option<String>,
    /// local|wsl[:user@distro]|ssh:[user@]host[:port]
    target: Option<String>,
    /// Default per-job timeout (ms)
    #[serde(alias = "timeout")]
    timeout_ms: Option<u64>,
    /// Max parallel jobs (default CPU, cap 32)
    max_concurrency: Option<usize>,
    /// Total byte cap (host default; 0=off)
    max_output_bytes: Option<usize>,
    /// Fold logs/PS noise (auto/true/false)
    compact: Option<bool>,
    /// Skip pending jobs on error (keeps after_any)
    fail_fast: Option<bool>,
}

fn session_action_schema(_gen: &mut schemars::SchemaGenerator) -> schemars::Schema {
    schemars::json_schema!({
        "type": "string",
        "enum": ["start", "read", "write", "kill", "list", "restart"],
        "description": "Session action"
    })
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct SessionArgs {
    /// Session action
    #[schemars(schema_with = "session_action_schema")]
    action: String,
    /// Session ID from start or handover (req: read/write/kill/restart)
    #[serde(alias = "session_id")]
    id: Option<String>,
    /// Command to run (req: start)
    #[serde(alias = "command", alias = "CommandLine")]
    cmd: Option<String>,
    /// Working dir for start
    #[serde(alias = "workdir", alias = "working_dir", alias = "working_directory")]
    cwd: Option<String>,
    /// local|wsl[:user@distro]|ssh:[user@]host[:port]
    target: Option<String>,
    /// Stdin text (req: write)
    input: Option<String>,
    /// Empty-buffer wait (ms) for read/write, max 170000
    wait_ms: Option<u64>,
    /// Regex, local port:<N> or @exit
    wait_for: Option<String>,
    /// wait_for timeout (ms, default 10000, max 170000)
    #[serde(alias = "timeout")]
    timeout_ms: Option<u64>,
    /// Non-destructive read from 64 KB history ring (read; default false)
    peek: Option<bool>,
    /// Return only last N cleaned lines (read)
    tail_lines: Option<usize>,
    /// Byte cap (host default; 0=off)
    max_output_bytes: Option<usize>,
    /// Keep only lines matching regex on read (before tail_lines)
    #[serde(rename = "match")]
    match_pattern: Option<String>,
    /// Drop lines matching regex on read (before tail_lines)
    exclude: Option<String>,
}

/// Rewrites a generated input schema into the plain subset that strict function-calling
/// validators accept (#209): no `$schema`, `$defs`/`$ref`, nullable type arrays or Rust integer
/// formats/redundant `minimum: 0`. Optional fields stay optional, and explicit `null` is accepted.
fn plain_input_schema(schema: &rmcp::model::JsonObject) -> rmcp::model::JsonObject {
    use serde_json::Value;
    fn simplify(node: &mut Value, defs: &rmcp::model::JsonObject) {
        let Some(obj) = node.as_object_mut() else {
            return;
        };
        let target = obj.get("$ref").and_then(Value::as_str);
        let target = target
            .and_then(|r| defs.get(r.strip_prefix("#/$defs/")?))
            .cloned();
        if let Some(Value::Object(target)) = target {
            obj.remove("$ref");
            for (key, value) in target {
                obj.entry(key).or_insert(value);
            }
        }
        if let Some(Value::Array(types)) = obj.get_mut("type") {
            types.retain(|t| t != "null");
            if types.len() == 1 {
                let only = types.remove(0);
                obj.insert("type".into(), only);
            }
        }
        if obj
            .get("format")
            .and_then(Value::as_str)
            .is_some_and(|f| f.starts_with("uint"))
        {
            obj.remove("format");
            // Unsigned parameters are still validated by serde.
            if obj.get("minimum").and_then(Value::as_f64) == Some(0.0) {
                obj.remove("minimum");
            }
        }
        if let Some(Value::Object(properties)) = obj.get_mut("properties") {
            properties.values_mut().for_each(|p| simplify(p, defs));
        }
        if let Some(items) = obj.get_mut("items") {
            simplify(items, defs);
        }
    }
    let mut plain = schema.clone();
    for key in ["$schema", "title"] {
        plain.remove(key);
    }
    let defs = match plain.remove("$defs") {
        Some(Value::Object(defs)) => defs,
        _ => Default::default(),
    };
    let mut node = Value::Object(plain);
    simplify(&mut node, &defs);
    match node {
        Value::Object(plain) => plain,
        _ => unreachable!("simplify keeps objects"),
    }
}

/// Default MCP timeout guard for Antigravity (`175s`), leaving 5s of headroom below
/// Antigravity's hard 3m0s (`180s`) MCP tool deadline so `wyldsh` can tear down the Job Object
/// and return partial stdout/stderr cleanly instead of losing output to `context deadline exceeded`.
#[cfg(test)]
const ANTIGRAVITY_DEFAULT_TIMEOUT_MS: u64 = 175_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DefaultTimeoutEnv {
    Unset,
    Disabled,
    Millis(u64),
}

fn parse_default_timeout_env(raw: Option<&str>) -> DefaultTimeoutEnv {
    match raw.and_then(|v| v.trim().parse::<u64>().ok()) {
        None => DefaultTimeoutEnv::Unset,
        Some(0) => DefaultTimeoutEnv::Disabled,
        Some(ms) => DefaultTimeoutEnv::Millis(ms.min(shell::MAX_TIMEOUT_MS)),
    }
}

fn env_default_timeout_ms() -> DefaultTimeoutEnv {
    let raw = env_var_compat("WYLDSH_DEFAULT_TIMEOUT_MS", "FASTSH_DEFAULT_TIMEOUT_MS").ok();
    parse_default_timeout_env(raw.as_deref())
}

#[cfg(test)]
fn host_default_timeout_ms(client: &str) -> Option<u64> {
    match client {
        "antigravity" => Some(ANTIGRAVITY_DEFAULT_TIMEOUT_MS),
        _ => None,
    }
}

fn format_default_timeout_guard_hint(ms: u64) -> String {
    if ms >= 1_000 && ms.is_multiple_of(1_000) {
        format!(
            "hit default {}s guard; pass a higher timeout_ms or use session",
            ms / 1_000
        )
    } else {
        format!("hit default {ms}ms guard; pass a higher timeout_ms or use session")
    }
}

fn append_run_hint(out: &mut shell::RunOutput, note: &str) {
    match out.hint.as_mut() {
        Some(h) if !h.is_empty() => {
            h.push_str(" · ");
            h.push_str(note);
        }
        _ => out.hint = Some(note.to_string()),
    }
}

#[derive(Clone)]
struct WyldshMcp {
    tool_router: ToolRouter<Self>,
    sessions: Arc<SessionManager>,
    metrics_writer: Arc<metrics::MetricsWriter>,
    root: Option<PathBuf>,
    remote_policy: remote::RemotePolicy,
    env_max_output_bytes: Option<usize>,
    env_default_timeout_ms: DefaultTimeoutEnv,
    client_name: Arc<OnceLock<String>>,
    budget_client_name: Arc<OnceLock<String>>,
    host_limit: Option<Duration>,
    generic_host_limit: Option<Duration>,
    seq_tracker: Arc<seq_tracker::SequentialReadTracker>,
}

impl WyldshMcp {
    #[allow(dead_code)]
    fn new(root: Option<PathBuf>) -> Self {
        Self::new_with_policy(root, remote::RemotePolicy::default())
    }

    fn new_with_policy(root: Option<PathBuf>, remote_policy: remote::RemotePolicy) -> Self {
        Self::with_metrics_writer_and_policy(
            root,
            remote_policy,
            Arc::new(metrics::MetricsWriter::new()),
        )
    }

    #[cfg(test)]
    fn with_metrics_path(root: Option<PathBuf>, metrics_path: PathBuf) -> Self {
        Self::with_metrics_writer_and_policy(
            root,
            remote::RemotePolicy::default(),
            Arc::new(metrics::MetricsWriter::with_path(metrics_path)),
        )
    }

    fn with_metrics_writer_and_policy(
        root: Option<PathBuf>,
        remote_policy: remote::RemotePolicy,
        metrics_writer: Arc<metrics::MetricsWriter>,
    ) -> Self {
        let mut tool_router = Self::tool_router();
        let mut always_load = rmcp::model::JsonObject::new();
        always_load.insert(
            "anthropic/alwaysLoad".to_string(),
            serde_json::Value::Bool(true),
        );
        for route in tool_router.map.values_mut() {
            route.attr = route
                .attr
                .clone()
                .with_meta(rmcp::model::MetaObject(always_load.clone()));
            route.attr.input_schema = Arc::new(plain_input_schema(&route.attr.input_schema));
        }
        Self {
            tool_router,
            sessions: Arc::new(SessionManager::with_remote_policy(remote_policy)),
            metrics_writer,
            root,
            remote_policy,
            env_max_output_bytes: output::env_max_output_bytes(),
            env_default_timeout_ms: env_default_timeout_ms(),
            client_name: Arc::new(OnceLock::new()),
            budget_client_name: Arc::new(OnceLock::new()),
            host_limit: parse_host_limit(
                env_var_compat(HOST_LIMIT_ENV, HOST_LIMIT_ENV_LEGACY)
                    .ok()
                    .as_deref(),
            ),
            generic_host_limit: parse_generic_host_limit(
                env_var_compat(GENERIC_HOST_LIMIT_ENV, GENERIC_HOST_LIMIT_ENV_LEGACY)
                    .ok()
                    .as_deref(),
            ),
            seq_tracker: Arc::new(seq_tracker::SequentialReadTracker::new()),
        }
    }

    #[cfg(test)]
    fn with_default_timeout_env(mut self, mode: DefaultTimeoutEnv) -> Self {
        self.env_default_timeout_ms = mode;
        self
    }

    #[cfg(test)]
    fn default_timeout_ms_for_client(&self, client: &str) -> Option<u64> {
        match self.env_default_timeout_ms {
            DefaultTimeoutEnv::Unset => host_default_timeout_ms(client),
            DefaultTimeoutEnv::Disabled => None,
            DefaultTimeoutEnv::Millis(ms) => Some(ms),
        }
    }

    fn explicit_default_timeout_ms(&self) -> Option<u64> {
        match self.env_default_timeout_ms {
            DefaultTimeoutEnv::Millis(ms) => Some(ms),
            DefaultTimeoutEnv::Unset | DefaultTimeoutEnv::Disabled => None,
        }
    }

    fn default_run_cap_for_cmd(&self, client: &str, cmd: &str) -> usize {
        let all_exact = output::classify_command_codec(cmd).is_exact_read();
        output::plan_budget(
            client,
            output::ToolKind::Run,
            all_exact,
            None,
            self.env_max_output_bytes,
        )
    }

    fn default_batch_cap_for_jobs(&self, client: &str, jobs: &[BatchJob]) -> usize {
        let all_exact = !jobs.is_empty()
            && jobs
                .iter()
                .all(|j| output::classify_command_codec(&j.cmd).is_exact_read());
        output::plan_budget(
            client,
            output::ToolKind::Batch,
            all_exact,
            None,
            self.env_max_output_bytes,
        )
    }

    /// The deadline of a call that arrived at `t0`, with the sessions that take over what is
    /// still running then.
    fn host_deadline(&self, request_client: &str, t0: Instant) -> Option<HostDeadline> {
        self.host_cutoff(request_client, t0).map(|at| HostDeadline {
            at,
            sessions: self.sessions.clone(),
        })
    }

    /// Nobody learns the ids in the answer to a cancelled request, so its commands end here.
    async fn end_unannounced(&self, ids: Vec<String>) {
        let sessions = self.sessions.clone();
        let _ = tokio::task::spawn_blocking(move || {
            for id in ids {
                let _ = sessions.kill_cap(&id, None);
            }
        })
        .await;
    }

    /// When a call that arrived at `t0` must be answered. Uses `WYLDSH_HOST_CALL_LIMIT_MS`
    /// (`FASTSH_HOST_CALL_LIMIT_MS` fallback) for any client when set; otherwise only a client
    /// that names itself Antigravity on both connection and request has a known limit.
    /// `WYLDSH_DEFAULT_TIMEOUT_MS=0` disables the default host guard/handover, and an explicit
    /// positive `WYLDSH_DEFAULT_TIMEOUT_MS` overrides it with a hard default command timeout.
    fn host_cutoff(&self, request_client: &str, t0: Instant) -> Option<Instant> {
        if let Some(limit) = self.generic_host_limit {
            return t0.checked_add(limit.saturating_sub(HOST_LIMIT_RESERVE));
        }
        if !matches!(self.env_default_timeout_ms, DefaultTimeoutEnv::Unset) {
            return None;
        }
        let limit = self.host_limit?;
        let connected = self.budget_client_name.get().map(String::as_str);
        if request_client == "antigravity" && connected == Some("antigravity") {
            t0.checked_add(limit.saturating_sub(HOST_LIMIT_RESERVE))
        } else {
            None
        }
    }

    fn session_cap(&self, budget_client: &str, explicit: Option<usize>) -> usize {
        output::plan_budget(
            budget_client,
            output::ToolKind::Session,
            false,
            explicit,
            self.env_max_output_bytes,
        )
    }

    fn metrics_writer(&self) -> Arc<metrics::MetricsWriter> {
        self.metrics_writer.clone()
    }

    fn record_client_from_ctx(
        &self,
        ctx: &rmcp::service::RequestContext<rmcp::RoleServer>,
    ) -> Option<String> {
        let info = ctx.client_info()?;
        let resolved = resolve_client_info(&info);
        let budget = resolve_budget_client_info(&info);
        let _ = self.client_name.set(resolved.clone());
        let _ = self.budget_client_name.set(budget);
        Some(resolved)
    }

    fn client_for(&self, ctx: &rmcp::service::RequestContext<rmcp::RoleServer>) -> String {
        if let Some(resolved) = self.record_client_from_ctx(ctx) {
            return resolved;
        }
        self.client_name
            .get()
            .cloned()
            .unwrap_or_else(|| metrics::resolve_mcp_client(""))
    }

    fn budget_client_for(&self, ctx: &rmcp::service::RequestContext<rmcp::RoleServer>) -> String {
        if let Some(info) = ctx.client_info() {
            let budget = resolve_budget_client_info(&info);
            let _ = self.budget_client_name.set(budget.clone());
            let _ = self.client_name.set(resolve_client_info(&info));
            return budget;
        }
        self.budget_client_name
            .get()
            .cloned()
            .unwrap_or_else(|| "other".to_string())
    }
}

fn explicit_client_from_info(info: &rmcp::model::Implementation) -> Option<String> {
    let by_name = metrics::normalize_client(&info.name);
    if crate::agents::client_is_known(&by_name) {
        return Some(by_name);
    }
    if let Some(title) = info.title.as_deref() {
        let by_title = metrics::normalize_client(title);
        if crate::agents::client_is_known(&by_title) {
            return Some(by_title);
        }
    }
    None
}

/// Resolves budget eligibility strictly from explicit MCP `clientInfo` recognition.
/// Ambient environment variables (e.g. `CODEX_THREAD_ID`) must never upgrade an
/// unrecognized client above the conservative 8,800 B default.
fn resolve_budget_client_info(info: &rmcp::model::Implementation) -> String {
    if let Some(c) = explicit_client_from_info(info) {
        return metrics::resolve_mcp_client(&c);
    }
    "other".to_string()
}

fn resolve_client_info(info: &rmcp::model::Implementation) -> String {
    if let Some(c) = explicit_client_from_info(info) {
        return metrics::resolve_mcp_client(&c);
    }
    // Issue #97: `agy.exe acp` matches no known name and carries only static
    // AGY_CLI_* config env; after runtime-env attribution, fall back to the
    // parent exe (one-time cached lookup, basename only).
    let by_env = crate::agents::resolve_mcp_client_with_parent_fallback(
        "",
        std::env::vars(),
        crate::agents::cached_parent_exe_basename().as_deref(),
    );
    if by_env != "other" {
        return by_env;
    }
    let by_name = metrics::normalize_client(&info.name);
    if by_name != "other" {
        return by_name;
    }
    info.title
        .as_deref()
        .map(metrics::normalize_client)
        .unwrap_or_else(|| "other".to_string())
}

/// The age in ms at which Antigravity drops a tool call and its output, when it differs from
/// `ANTIGRAVITY_CALL_LIMIT`. `0` means no limit. Read once when the MCP server starts.
const HOST_LIMIT_ENV: &str = "WYLDSH_ANTIGRAVITY_CALL_LIMIT_MS";
const HOST_LIMIT_ENV_LEGACY: &str = "FASTSH_ANTIGRAVITY_CALL_LIMIT_MS";
/// A client-neutral call deadline in ms for any MCP client (e.g. Codex, custom router hubs).
const GENERIC_HOST_LIMIT_ENV: &str = "WYLDSH_HOST_CALL_LIMIT_MS";
const GENERIC_HOST_LIMIT_ENV_LEGACY: &str = "FASTSH_HOST_CALL_LIMIT_MS";
/// Measured in December 2026: every call ends after exactly 3 minutes, with or without progress
/// notifications.
const ANTIGRAVITY_CALL_LIMIT: Duration = Duration::from_secs(180);
/// How long before that limit the call is answered, so the output can still be delivered.
const HOST_LIMIT_RESERVE: Duration = Duration::from_secs(5);
pub(crate) const HOST_STOPPED: &str = "stopped before the host deadline";
pub(crate) const HOST_NOT_STARTED: &str = "not started: host deadline reached";

fn parse_host_limit(raw: Option<&str>) -> Option<Duration> {
    let limit = raw
        .and_then(|raw| raw.trim().parse::<u64>().ok())
        .map_or(ANTIGRAVITY_CALL_LIMIT, |ms| {
            Duration::from_millis(ms.min(shell::MAX_TIMEOUT_MS))
        });
    (limit > HOST_LIMIT_RESERVE).then_some(limit)
}

fn parse_generic_host_limit(raw: Option<&str>) -> Option<Duration> {
    let raw = raw?.trim();
    let ms: u64 = raw.parse().ok()?;
    if ms == 0 {
        return None;
    }
    let dur = Duration::from_millis(ms.min(shell::MAX_TIMEOUT_MS));
    (dur > HOST_LIMIT_RESERVE).then_some(dur)
}

/// The timeout that makes a command end by `cutoff`, and whether the cutoff decides it rather
/// than the caller's own timeout (which wins when both fall together).
pub(crate) fn timeout_before(
    cutoff: Option<Instant>,
    requested_ms: Option<u64>,
) -> (Option<u64>, bool) {
    let Some(cutoff) = cutoff else {
        return (requested_ms, false);
    };
    let left_ms = cutoff.saturating_duration_since(Instant::now()).as_millis() as u64;
    match requested_ms {
        Some(ms) if ms <= left_ms => (requested_ms, false),
        _ => (Some(left_ms), true),
    }
}

/// Labels a command that ended because of the host cutoff.
pub(crate) fn mark_host_stop(mut out: shell::RunOutput, by_host: bool) -> shell::RunOutput {
    if by_host && out.timed_out {
        out.hint = Some(match out.hint.take() {
            Some(hint) if !hint.is_empty() => format!("{HOST_STOPPED} · {hint}"),
            _ => HOST_STOPPED.to_string(),
        });
    }
    out
}

fn is_host_stop(out: &shell::RunOutput) -> bool {
    out.hint
        .as_deref()
        .is_some_and(|h| h.starts_with(HOST_STOPPED))
}

fn host_stop_notice(elapsed: Duration, detail: &str) -> String {
    format!(
        "Stopped before the host deadline, after {:.1} s{detail}. Partial output follows. Check side effects before retrying. Start long work with session(action=\"start\", cmd=...), then session(action=\"read\", id=..., wait_for=\"@exit\", timeout_ms=170000).\n",
        elapsed.as_secs_f64()
    )
}

/// How to go on with commands that are still running. `whose` names them.
fn still_running_notice(whose: &str, ids: &[&str]) -> String {
    let id = ids[0];
    let minutes = session::UNREAD_LIMIT.as_secs() / 60;
    format!(
        "NOT FINISHED: {whose}. Do not run it again, and start nothing that writes the same files before it ends. Output so far follows. Wait for the rest with session(action=\"read\", id=\"{id}\", wait_for=\"@exit\", timeout_ms=170000), or end it with action=\"kill\". Unread for {minutes} minutes, it ends.\n"
    )
}

fn batch_host_notice(
    results: &[Result<shell::RunOutput, String>],
    elapsed: Duration,
) -> Option<String> {
    let running: Vec<(usize, &str)> = results
        .iter()
        .enumerate()
        .filter_map(|(i, r)| Some((i + 1, handover::session_of(r.as_ref().ok()?)?)))
        .collect();
    let detail = batch_host_stop_detail(results);
    if running.is_empty() {
        return detail.map(|detail| host_stop_notice(elapsed, &detail));
    }
    let list: Vec<String> = running
        .iter()
        .map(|(job, id)| format!("#{job} as session {id}"))
        .collect();
    let ids: Vec<&str> = running.iter().map(|(_, id)| *id).collect();
    let whose = format!(
        "still running: {}{}",
        list.join(", "),
        detail.unwrap_or_default()
    );
    Some(still_running_notice(&whose, &ids))
}

fn batch_host_stop_detail(results: &[Result<shell::RunOutput, String>]) -> Option<String> {
    let numbers = |pick: &dyn Fn(&Result<shell::RunOutput, String>) -> bool| {
        let hits: Vec<String> = results
            .iter()
            .enumerate()
            .filter(|(_, r)| pick(r))
            .map(|(i, _)| format!("#{}", i + 1))
            .collect();
        hits
    };
    let stopped = numbers(&|r| r.as_ref().is_ok_and(is_host_stop));
    let not_started = numbers(&|r| r.as_ref().is_err_and(|e| e == HOST_NOT_STARTED));
    if stopped.is_empty() && not_started.is_empty() {
        return None;
    }
    let list = |label: &str, jobs: &[String]| match jobs.len() {
        0 => String::new(),
        n if n > 12 => format!(", {n} {label}"),
        n => format!(", {n} {label} ({})", jobs.join(" ")),
    };
    let running = numbers(&|r| r.as_ref().is_ok_and(|o| handover::session_of(o).is_some()));
    let rest = results.len() - stopped.len() - not_started.len() - running.len();
    Some(format!(
        " (jobs: {rest} ended on their own{}{})",
        list("stopped", &stopped),
        list("not started", &not_started)
    ))
}

/// Puts `notice` in front of a rendered result without exceeding the budget it was given.
fn render_with_notice(
    cap: usize,
    notice: Option<&str>,
    mut render: impl FnMut(usize) -> output::FormattedOutput,
) -> output::FormattedOutput {
    let Some(notice) = notice else {
        return output::render_within_wire(cap, render);
    };
    output::render_within_wire(cap, |budget| {
        let body_budget = match budget {
            0 => 0,
            b => b.saturating_sub(notice.len()).max(1),
        };
        let mut out = render(body_budget);
        out.text.insert_str(0, notice);
        out.text = output::cap_strict_envelope(out.text, budget);
        out.sent_bytes = out.text.len();
        out
    })
}

fn tool_ok(text: String) -> CallToolResult {
    let mut res = CallToolResult::success(vec![ContentBlock::text(text)]);
    res.is_error = None;
    res
}

struct CancelBridgeGuard(Option<tokio::task::JoinHandle<()>>);

impl Drop for CancelBridgeGuard {
    fn drop(&mut self) {
        if let Some(h) = self.0.take() {
            h.abort();
        }
    }
}

fn link_mcp_cancel(ctx: &rmcp::service::RequestContext<rmcp::RoleServer>) -> (shell::CancelHandle, CancelBridgeGuard) {
    let cancel = shell::CancelHandle::new();
    if ctx.ct.is_cancelled() {
        cancel.cancel();
        return (cancel, CancelBridgeGuard(None));
    }
    let ct = ctx.ct.clone();
    let c = cancel.clone();
    let handle = tokio::spawn(async move {
        ct.cancelled().await;
        c.cancel();
    });
    (cancel, CancelBridgeGuard(Some(handle)))
}

/// How often a running `run`/`run_batch` call sends MCP progress notifications when the
/// request includes a `progressToken`. Clients with idle timeouts keep waiting while it ticks.
const PROGRESS_HEARTBEAT: std::time::Duration = if cfg!(test) {
    std::time::Duration::from_millis(200)
} else {
    std::time::Duration::from_secs(15)
};

fn start_progress_heartbeat(
    ctx: &rmcp::service::RequestContext<rmcp::RoleServer>,
) -> CancelBridgeGuard {
    let Some(token) = ctx.meta.get_progress_token() else {
        return CancelBridgeGuard(None);
    };
    let peer = ctx.peer.clone();
    let handle = tokio::spawn(async move {
        let t0 = Instant::now();
        let mut tick = tokio::time::interval_at(
            tokio::time::Instant::now() + PROGRESS_HEARTBEAT,
            PROGRESS_HEARTBEAT,
        );
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tick.tick().await;
            let secs = t0.elapsed().as_secs_f64();
            let note = rmcp::model::ProgressNotificationParam::new(token.clone(), secs)
                .with_message(format!("still running ({secs:.0}s)"));
            if peer.notify_progress(note).await.is_err() {
                break;
            }
        }
    });
    CancelBridgeGuard(Some(handle))
}

#[tool_router]
impl WyldshMcp {
    #[tool(
        description = "Run Bash scripts, PowerShell cmdlets (`ps:`), Windows programs or built-ins (rg, fd, outline, slice (path:start-end or path#symbol), awk, jq, sed, diff, xargs, fetch, websearch, compact)."
    )]
    async fn run(
        &self,
        ctx: rmcp::service::RequestContext<rmcp::RoleServer>,
        Parameters(args): Parameters<RunArgs>,
    ) -> Result<CallToolResult, McpError> {
        let t0 = Instant::now();
        let client = self.client_for(&ctx);
        let budget_client = self.budget_client_for(&ctx);
        let cap = args
            .max_output_bytes
            .unwrap_or_else(|| self.default_run_cap_for_cmd(&budget_client, &args.cmd));
        let is_local_target = remote::TargetSpec::parse(args.target.as_deref())
            .as_ref()
            .is_ok_and(remote::TargetSpec::is_local);
        let default_timeout_ms = if args.timeout_ms.is_none() {
            self.explicit_default_timeout_ms()
        } else {
            None
        };
        let effective_timeout_ms = args.timeout_ms.or(default_timeout_ms);
        let (cancel, _guard) = link_mcp_cancel(&ctx);
        let _progress = start_progress_heartbeat(&ctx);
        let res = match self.host_deadline(&budget_client, t0) {
            Some(host) => {
                let job = handover::Job {
                    cmd: args.cmd.clone(),
                    cwd: args.cwd.clone(),
                    target: args.target.clone(),
                    timeout_ms: effective_timeout_ms,
                    root: self.root.clone(),
                    remote_policy: self.remote_policy,
                    env: Default::default(),
                    allowed_read_files: Vec::new(),
                    keep: None,
                };
                handover::run(job, Some(&cancel), &host).await
            }
            None => {
                shell::run_command_target_with_root_policy_cancel(
                    &args.cmd,
                    args.cwd.as_deref(),
                    args.target.as_deref(),
                    effective_timeout_ms,
                    self.root.as_deref(),
                    self.remote_policy,
                    Some(cancel),
                )
                .await
            }
        };
        match res {
            Ok(mut out) => {
                let session = handover::session_of(&out).map(str::to_string);
                if ctx.ct.is_cancelled() {
                    self.end_unannounced(session.iter().cloned().collect()).await;
                }
                if out.timed_out && session.is_none() && !is_host_stop(&out) {
                    if let Some(guard_ms) = default_timeout_ms {
                        append_run_hint(&mut out, &format_default_timeout_guard_hint(guard_ms));
                    }
                }
                if is_local_target {
                    metrics::attach_replaceable_hint(&mut out, &args.cmd);
                }
                let seq = self.seq_tracker.record_run(&args.cmd);
                if seq.emit_tip {
                    append_run_hint(&mut out, seq_tracker::SEQUENTIAL_BATCH_TIP);
                }
                let still_running = session.as_deref().map(|id| {
                    let whose = format!(
                        "still running as session {id} after {:.1} s",
                        t0.elapsed().as_secs_f64()
                    );
                    still_running_notice(&whose, &[id])
                });
                let notice = still_running.or_else(|| {
                    is_host_stop(&out).then(|| {
                        let asked = args
                            .timeout_ms
                            .map(|ms| format!(" (requested timeout_ms was {ms})"))
                            .unwrap_or_default();
                        host_stop_notice(t0.elapsed(), &asked)
                    })
                });
                let measured = render_with_notice(cap, notice.as_deref(), |b| {
                    output::format_capped_run_measured_for_cmd_opt(
                        &out,
                        Some(&args.cmd),
                        b,
                        args.compact,
                    )
                });
                let mut ev = metrics::build_run_event_with_target(
                    &client,
                    "run",
                    &args.cmd,
                    args.cwd.as_deref(),
                    args.target.as_deref(),
                    &out,
                    &measured,
                );
                ev.sequential_chain = seq.is_chain;
                // Sample before returning. rmcp also cancels the request token
                // after sending a normal response.
                if ctx.ct.is_cancelled() {
                    ev.mark_cancelled();
                }
                self.metrics_writer.record(ev);
                if session.is_some() || metrics::is_command_failure(&args.cmd, &out) {
                    Ok(CallToolResult::error(vec![ContentBlock::text(measured.text)]))
                } else {
                    Ok(tool_ok(measured.text))
                }
            }
            Err(e) => {
                let elapsed = t0.elapsed();
                let raw_msg = format!("{e}\n[{}ms · error]", elapsed.as_millis());
                let msg = output::cap_strict_envelope(raw_msg, cap);
                let err_out = shell::RunOutput {
                    stdout: String::new(),
                    raw_stdout_bytes: None,
                    stderr: e.to_string(),
                    exit_code: 1,
                    elapsed_ms: elapsed.as_millis(),
                    elapsed_us: elapsed.as_micros(),
                    used_builtin: true,
                    used_external: false,
                    reaped_helpers: 0,
                    timed_out: false,
                    web_tag: None,
                    hint: None,
                    source_ref: None,
                    web_raw_bytes: 0,
                    web_hits: 0,
                    web_cached_hits: 0,
                };
                let measured = output::FormattedOutput {
                    text: msg.clone(),
                    raw_bytes: err_out.stderr.len(),
                    sent_bytes: msg.len(),
                    spilled: false,
                };
                let mut ev = metrics::build_run_event_with_target(
                    &client,
                    "run",
                    &args.cmd,
                    args.cwd.as_deref(),
                    args.target.as_deref(),
                    &err_out,
                    &measured,
                );
                if ctx.ct.is_cancelled() {
                    ev.mark_cancelled();
                }
                self.metrics_writer.record(ev);
                Ok(CallToolResult::error(vec![ContentBlock::text(msg)]))
            }
        }
    }

    #[tool(description = "Run commands in parallel or DAG order (`cmds`+`cwd` or `jobs` with `after`/`after_any`) under one byte budget.")]
    async fn run_batch(
        &self,
        ctx: rmcp::service::RequestContext<rmcp::RoleServer>,
        Parameters(args): Parameters<RunBatchArgs>,
    ) -> Result<CallToolResult, McpError> {
        let t0 = Instant::now();
        let shorthand = args.cmds.into_iter().flatten().map(|entry| match entry {
            CmdOrJob::Cmd(cmd) => BatchJobArg {
                cmd,
                ..Default::default()
            },
            CmdOrJob::Job(job) => job,
        });
        let jobs: Vec<BatchJob> = shorthand
            .chain(args.jobs.into_iter().flatten())
            .map(|j| BatchJob {
                id: j.id,
                cmd: j.cmd,
                cwd: j.cwd.or_else(|| args.cwd.clone()),
                target: j.target.or_else(|| args.target.clone()),
                timeout_ms: j.timeout_ms.or(args.timeout_ms),
                after: j.after.unwrap_or_default(),
                after_any: j.after_any.unwrap_or_default(),
                reserve_output_bytes: j.reserve_output_bytes,
            })
            .collect();
        let fail_fast = args.fail_fast.unwrap_or(false);
        let client = self.client_for(&ctx);
        let budget_client = self.budget_client_for(&ctx);
        let budget = args
            .max_output_bytes
            .unwrap_or_else(|| self.default_batch_cap_for_jobs(&budget_client, &jobs));
        if jobs.is_empty() {
            let msg = output::cap_strict_envelope(
                "run_batch: provide `cmds` or `jobs` (must not be empty)\n[0ms · error]".to_string(),
                budget,
            );
            return Ok(CallToolResult::error(vec![ContentBlock::text(msg)]));
        }
        let default_timeout_ms = self.explicit_default_timeout_ms();
        let defaulted_jobs: Vec<bool> = jobs.iter().map(|j| j.timeout_ms.is_none()).collect();
        let batch_deadline = default_timeout_ms
            .and_then(|guard_ms| t0.checked_add(Duration::from_millis(guard_ms)));
        let (cancel, _guard) = link_mcp_cancel(&ctx);
        let _progress = start_progress_heartbeat(&ctx);
        let mut batch_out = shell::run_batch_with_opts_policy_cancel_and_deadline(
            jobs.clone(),
            args.max_concurrency,
            self.root.as_deref(),
            self.remote_policy,
            fail_fast,
            Some(cancel),
            self.host_deadline(&budget_client, t0),
            batch_deadline,
        )
        .await;
        if let Some(guard_ms) = default_timeout_ms {
            let guard_hint = format_default_timeout_guard_hint(guard_ms);
            for (res, &was_defaulted) in batch_out.results.iter_mut().zip(&defaulted_jobs) {
                if was_defaulted {
                    if let Ok(out) = res {
                        if out.timed_out && !is_host_stop(out) && handover::session_of(out).is_none() {
                            append_run_hint(out, &guard_hint);
                        }
                    }
                }
            }
        }
        let notice =
            batch_host_notice(&batch_out.results, t0.elapsed()).filter(|_| !ctx.ct.is_cancelled());
        if ctx.ct.is_cancelled() {
            let running = batch_out.results.iter().flatten();
            let ids = running.filter_map(handover::session_of).map(str::to_string);
            self.end_unannounced(ids.collect()).await;
        }
        metrics::attach_replaceable_hints(&mut batch_out, &jobs);
        self.seq_tracker.reset_on_batch();
        let measured = render_with_notice(budget, notice.as_deref(), |b| {
            output::format_budgeted_batch_measured_opt(&batch_out, &jobs, b, args.compact)
        });
        let mut ev = metrics::build_batch_event(&client, "batch", &jobs, &batch_out, &measured);
        if ctx.ct.is_cancelled() {
            ev.mark_cancelled();
        }
        self.metrics_writer.record(ev);
        let all_failed = !batch_out.results.is_empty()
            && batch_out.results.iter().zip(jobs.iter()).all(|(r, job)| match r {
                Ok(o) => metrics::is_command_failure(&job.cmd, o),
                Err(_) => true,
            });
        if all_failed || notice.is_some() {
            Ok(CallToolResult::error(vec![ContentBlock::text(measured.text)]))
        } else {
            Ok(tool_ok(measured.text))
        }
    }

    #[tool(
        description = "Background jobs, servers and REPLs (start, read, write, kill, list, restart). Read NOT FINISHED sessions with wait_for=@exit instead of rerunning. Multiline wait_for regexes must start within last 16 KiB."
    )]
    async fn session(
        &self,
        ctx: rmcp::service::RequestContext<rmcp::RoleServer>,
        Parameters(args): Parameters<SessionArgs>,
    ) -> Result<CallToolResult, McpError> {
        let t0 = Instant::now();
        let client = self.client_for(&ctx);
        let budget_client = self.budget_client_for(&ctx);
        let session_cap = self.session_cap(&budget_client, args.max_output_bytes);
        let action_name = args.action.clone();
        let action_cwd = args.cwd.clone();
        let _progress = start_progress_heartbeat(&ctx);
        if ctx.ct.is_cancelled() {
            let elapsed_ms = t0.elapsed().as_millis() as u64;
            let msg = output::cap_strict_envelope(
                format!("session request cancelled\n[{elapsed_ms}ms · error]"),
                session_cap,
            );
            let mut ev = metrics::build_session_event(
                &client,
                &action_name,
                action_cwd.as_deref(),
                elapsed_ms,
                msg.len() as u64,
                true,
            );
            ev.mark_cancelled();
            self.metrics_writer.record(ev);
            return Ok(CallToolResult::error(vec![ContentBlock::text(msg)]));
        }
        let sessions = self.sessions.clone();
        let root = self.root.clone();
        let cancel_flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let cancel_watcher = {
            let ct = ctx.ct.clone();
            let flag = cancel_flag.clone();
            tokio::spawn(async move {
                ct.cancelled().await;
                flag.store(true, std::sync::atomic::Ordering::Relaxed);
            })
        };
        let cancel_for_blocking = cancel_flag.clone();
        let res = tokio::task::spawn_blocking(move || {
            let cancel_ref = Some(cancel_for_blocking.as_ref());
            match args.action.as_str() {
                "start" => {
                    let cmd = args
                        .cmd
                        .as_deref()
                        .ok_or_else(|| "session start requires `cmd`".to_string())?;
                    sessions.start_target_with_root_opts_cancel_cap(
                        cmd,
                        args.cwd.as_deref(),
                        args.target.as_deref(),
                        root.as_deref(),
                        args.wait_for.as_deref(),
                        args.timeout_ms.or(args.wait_ms),
                        cancel_ref,
                        Some(session_cap),
                    )
                }
                "read" => {
                    let id = args
                        .id
                        .as_deref()
                        .ok_or_else(|| "session read requires `id`".to_string())?;
                    sessions.read_with_opts_cancel(
                        id,
                        session::SessionReadOpts {
                            wait_ms: args.wait_ms,
                            wait_for: args.wait_for.as_deref(),
                            timeout_ms: args.timeout_ms,
                            peek: args.peek.unwrap_or(false),
                            tail_lines: args.tail_lines,
                            max_output_bytes: Some(session_cap),
                            match_pattern: args.match_pattern.as_deref(),
                            exclude_pattern: args.exclude.as_deref(),
                        },
                        cancel_ref,
                    )
                }
                "restart" => {
                    let id = args
                        .id
                        .as_deref()
                        .ok_or_else(|| "session restart requires `id`".to_string())?;
                    sessions.restart_with_opts_cancel_cap(
                        id,
                        args.wait_for.as_deref(),
                        args.timeout_ms,
                        cancel_ref,
                        Some(session_cap),
                    )
                }
                "write" => {
                    let id = args
                        .id
                        .as_deref()
                        .ok_or_else(|| "session write requires `id`".to_string())?;
                    let input = args
                        .input
                        .as_deref()
                        .ok_or_else(|| "session write requires `input`".to_string())?;
                    sessions.write_opts_cancel_cap(
                        id,
                        input,
                        args.wait_ms,
                        args.wait_for.as_deref(),
                        args.timeout_ms,
                        cancel_ref,
                        Some(session_cap),
                    )
                }
                "kill" => {
                    let id = args
                        .id
                        .as_deref()
                        .ok_or_else(|| "session kill requires `id`".to_string())?;
                    sessions.kill_cap(id, Some(session_cap))
                }
                "list" => sessions.list_cap(Some(session_cap)),
                other => Err(session_action_hint(other).unwrap_or_else(|| {
                    format!(
                        "unknown session action '{other}' (expected start, read, write, kill, list, or restart)"
                    )
                })),
            }
        })
        .await;
        cancel_watcher.abort();

        let elapsed_ms = t0.elapsed().as_millis() as u64;
        let was_cancelled = ctx.ct.is_cancelled()
            || cancel_flag.load(std::sync::atomic::Ordering::Relaxed);
        match res {
            Ok(Ok(text)) => {
                let text = output::cap_strict_envelope(text, session_cap);
                let mut ev = metrics::build_session_event(
                    &client,
                    &action_name,
                    action_cwd.as_deref(),
                    elapsed_ms,
                    text.len() as u64,
                    false,
                );
                if was_cancelled {
                    ev.mark_cancelled();
                }
                self.metrics_writer.record(ev);
                Ok(tool_ok(text))
            }
            Ok(Err(err)) => {
                let msg = output::cap_strict_envelope(
                    format!("{err}\n[{elapsed_ms}ms · error]"),
                    session_cap,
                );
                let mut ev = metrics::build_session_event(
                    &client,
                    &action_name,
                    action_cwd.as_deref(),
                    elapsed_ms,
                    msg.len() as u64,
                    true,
                );
                if was_cancelled {
                    ev.mark_cancelled();
                }
                self.metrics_writer.record(ev);
                Ok(CallToolResult::error(vec![ContentBlock::text(msg)]))
            }
            Err(e) => {
                let msg = output::cap_strict_envelope(
                    format!("session task error: {e}\n[{elapsed_ms}ms · error]"),
                    session_cap,
                );
                let mut ev = metrics::build_session_event(
                    &client,
                    &action_name,
                    action_cwd.as_deref(),
                    elapsed_ms,
                    msg.len() as u64,
                    true,
                );
                if was_cancelled {
                    ev.mark_cancelled();
                }
                self.metrics_writer.record(ev);
                Ok(CallToolResult::error(vec![ContentBlock::text(msg)]))
            }
        }
    }
}

fn describe_json_value(v: &serde_json::Value) -> String {
    match v {
        serde_json::Value::Null => "null".to_string(),
        serde_json::Value::Bool(b) => format!("boolean `{b}`"),
        serde_json::Value::Number(n) => {
            if n.is_i64() || n.is_u64() {
                format!("integer `{n}`")
            } else {
                format!("number `{n}`")
            }
        }
        serde_json::Value::String(_) => "string".to_string(),
        serde_json::Value::Array(_) => "array".to_string(),
        serde_json::Value::Object(_) => "object".to_string(),
    }
}

fn format_job_id_for_label(id: &str) -> std::borrow::Cow<'_, str> {
    const MAX_ID_CHARS: usize = 64;
    match id.char_indices().nth(MAX_ID_CHARS) {
        Some((byte_idx, _)) => std::borrow::Cow::Owned(format!("{}...", &id[..byte_idx])),
        None => std::borrow::Cow::Borrowed(id),
    }
}

fn check_opt_str(obj: &rmcp::model::JsonObject, field: &str, prefix: &str) -> Option<String> {
    let val = obj.get(field)?;
    if val.is_null() || val.is_string() {
        None
    } else {
        Some(format!(
            "{prefix}: parameter `{field}` must be a string (got {})",
            describe_json_value(val)
        ))
    }
}

fn check_opt_bool(obj: &rmcp::model::JsonObject, field: &str, prefix: &str) -> Option<String> {
    let val = obj.get(field)?;
    if val.is_null() || val.is_boolean() {
        None
    } else {
        Some(format!(
            "{prefix}: parameter `{field}` must be a boolean (got {})",
            describe_json_value(val)
        ))
    }
}

fn check_opt_u64(obj: &rmcp::model::JsonObject, field: &str, prefix: &str) -> Option<String> {
    let val = obj.get(field)?;
    if val.is_null() || val.as_u64().is_some() {
        None
    } else {
        Some(format!(
            "{prefix}: parameter `{field}` must be a non-negative integer (got {})",
            describe_json_value(val)
        ))
    }
}

fn check_opt_usize(obj: &rmcp::model::JsonObject, field: &str, prefix: &str) -> Option<String> {
    let val = obj.get(field)?;
    if val.is_null()
        || val
            .as_u64()
            .and_then(|n| usize::try_from(n).ok())
            .is_some()
    {
        None
    } else {
        Some(format!(
            "{prefix}: parameter `{field}` must be a non-negative integer (got {})",
            describe_json_value(val)
        ))
    }
}

fn check_opt_str_array(obj: &rmcp::model::JsonObject, field: &str, prefix: &str) -> Option<String> {
    let val = obj.get(field)?;
    if val.is_null() {
        return None;
    }
    let Some(arr) = val.as_array() else {
        return Some(format!(
            "{prefix}: parameter `{field}` must be an array of strings (got {})",
            describe_json_value(val)
        ));
    };
    for (idx, item) in arr.iter().enumerate() {
        if !item.is_string() {
            return Some(format!(
                "{prefix}: `{field}[{idx}]` must be a string (got {})",
                describe_json_value(item)
            ));
        }
    }
    None
}

fn check_alias_conflict(
    obj: &rmcp::model::JsonObject,
    canonical: &str,
    aliases: &[&str],
    prefix: &str,
) -> Option<String> {
    let present: Vec<&str> = std::iter::once(canonical)
        .chain(aliases.iter().copied())
        .filter(|k| obj.contains_key(*k))
        .collect();
    if present.len() > 1 {
        Some(format!(
            "{prefix}: duplicate parameter `{}` and `{}` (use only `{canonical}`)",
            present[0], present[1]
        ))
    } else {
        None
    }
}

const CMD_ALIASES: &[&str] = &["command", "CommandLine"];
const CMDS_ALIASES: &[&str] = &["commands", "items"];
const CWD_ALIASES: &[&str] = &["workdir", "working_dir", "working_directory"];
const TIMEOUT_ALIASES: &[&str] = &["timeout"];
const SESSION_ID_ALIASES: &[&str] = &["session_id"];

fn check_required_cmd(obj: &rmcp::model::JsonObject, prefix: &str) -> Option<String> {
    if let Some(err) = check_alias_conflict(obj, "cmd", CMD_ALIASES, prefix) {
        return Some(err);
    }
    let key = std::iter::once("cmd")
        .chain(CMD_ALIASES.iter().copied())
        .find(|k| obj.get(*k).is_some_and(|v| !v.is_null()));
    match key.and_then(|k| obj.get(k).map(|v| (k, v))) {
        None => {
            if let Some(syn) = ["script", "shell"]
                .into_iter()
                .find(|k| obj.contains_key(*k))
            {
                Some(format!(
                    "{prefix}: missing required parameter `cmd` (string; got `{syn}` instead)"
                ))
            } else {
                Some(format!("{prefix}: missing required parameter `cmd` (string)"))
            }
        }
        Some((_, val)) if val.is_string() => None,
        Some((k, val)) => Some(format!(
            "{prefix}: parameter `{k}` must be a string (got {})",
            describe_json_value(val)
        )),
    }
}

fn check_job_object_args(job_obj: &rmcp::model::JsonObject, label: &str) -> Option<String> {
    if let Some(err) = check_required_cmd(job_obj, label) {
        return Some(err);
    }
    if let Some(err) = check_alias_conflict(job_obj, "cwd", CWD_ALIASES, label) {
        return Some(err);
    }
    if let Some(err) = check_alias_conflict(job_obj, "timeout_ms", TIMEOUT_ALIASES, label) {
        return Some(err);
    }
    if let Some(err) = check_typo_synonyms(job_obj, label, COMMON_TYPO_SYNONYMS) {
        return Some(err);
    }
    if let Some(err) = check_opt_str(job_obj, "id", label) {
        return Some(err);
    }
    for field in std::iter::once("cwd").chain(CWD_ALIASES.iter().copied()) {
        if let Some(err) = check_opt_str(job_obj, field, label) {
            return Some(err);
        }
    }
    if let Some(err) = check_opt_str(job_obj, "target", label) {
        return Some(err);
    }
    for field in std::iter::once("timeout_ms").chain(TIMEOUT_ALIASES.iter().copied()) {
        if let Some(err) = check_opt_u64(job_obj, field, label) {
            return Some(err);
        }
    }
    if let Some(err) = check_opt_str_array(job_obj, "after", label) {
        return Some(err);
    }
    if let Some(err) = check_opt_str_array(job_obj, "after_any", label) {
        return Some(err);
    }
    if let Some(err) = check_opt_usize(job_obj, "reserve_output_bytes", label) {
        return Some(err);
    }
    None
}

fn check_typo_synonyms(
    obj: &rmcp::model::JsonObject,
    prefix: &str,
    pairs: &[(&str, &str, &str)],
) -> Option<String> {
    for &(bad, canonical, hint) in pairs {
        if obj.get(bad).is_some_and(|v| !v.is_null())
            && obj.get(canonical).is_none_or(serde_json::Value::is_null)
        {
            return Some(format!(
                "{prefix}: unknown parameter `{bad}` (use `{canonical}`{hint})"
            ));
        }
    }
    None
}

const COMMON_TYPO_SYNONYMS: &[(&str, &str, &str)] = &[
    ("dir", "cwd", ""),
];

const SESSION_TYPO_SYNONYMS: &[(&str, &str, &str)] = &[
    ("script", "cmd", ""),
    ("wait", "wait_ms", " in milliseconds"),
];

fn session_action_hint(action: &str) -> Option<String> {
    match action {
        "wait" | "poll" => Some(format!(
            "session: unknown action `{action}` — use `action: \"read\"` with `id` (from `start` or `list`), `wait_for: \"@exit\"` (or `wait_ms`), and `timeout_ms` (up to 170000); valid actions: start, read, write, kill, list, restart"
        )),
        "stop" | "close" | "terminate" => Some(format!(
            "session: unknown action `{action}` — use `action: \"kill\"` with `id`; valid actions: start, read, write, kill, list, restart"
        )),
        _ => None,
    }
}

fn check_cmd_or_job_array(
    obj: &rmcp::model::JsonObject,
    field: &str,
    prefix: &str,
) -> Option<String> {
    let val = obj.get(field)?;
    if val.is_null() {
        return None;
    }
    let Some(arr) = val.as_array() else {
        return Some(format!(
            "{prefix}: parameter `{field}` must be an array of command strings or job objects (got {})",
            describe_json_value(val)
        ));
    };
    for (idx, item) in arr.iter().enumerate() {
        if item.is_string() {
            continue;
        }
        if let Some(job_obj) = item.as_object() {
            let label = match job_obj
                .get("id")
                .and_then(serde_json::Value::as_str)
                .filter(|s| !s.is_empty())
            {
                Some(id) => format!(
                    "{prefix}: {field}[{idx}] (id \"{}\")",
                    format_job_id_for_label(id)
                ),
                None => format!("{prefix}: {field}[{idx}]"),
            };
            if let Some(err) = check_job_object_args(job_obj, &label) {
                return Some(err);
            }
            continue;
        }
        return Some(format!(
            "{prefix}: `{field}[{idx}]` must be a string or job object (got {})",
            describe_json_value(item)
        ));
    }
    None
}

/// Validates MCP tool arguments before `rmcp`'s generic serde deserialization (#273).
///
/// Returning actionable messages here names the tool, parameter path, conflict between a
/// canonical parameter and an accepted alias (`command`/`CommandLine`, `commands`/`items`,
/// `session_id`, `workdir`/`working_dir`/`working_directory`, `timeout`), remaining typo
/// synonyms (`script`/`shell`, `dir`, `tasks`/`steps`/`batch`, `wait`, `name`), and 0-based
/// `jobs[i]` index/id without adding `anyOf`/`oneOf` keywords to `tools/list` schemas
/// (which strict validators reject per #209).
/// Explicit `null` values on optional fields remain accepted as omitted.
fn validate_tool_call_args(
    tool_name: &str,
    arguments: Option<&rmcp::model::JsonObject>,
) -> Option<String> {
    let empty = rmcp::model::JsonObject::new();
    let obj = arguments.unwrap_or(&empty);
    match tool_name {
        "run" => {
            if let Some(err) = check_required_cmd(obj, "run") {
                return Some(err);
            }
            if let Some(err) = check_alias_conflict(obj, "cwd", CWD_ALIASES, "run") {
                return Some(err);
            }
            if let Some(err) = check_alias_conflict(obj, "timeout_ms", TIMEOUT_ALIASES, "run") {
                return Some(err);
            }
            if let Some(err) = check_typo_synonyms(obj, "run", COMMON_TYPO_SYNONYMS) {
                return Some(err);
            }
            for field in std::iter::once("cwd").chain(CWD_ALIASES.iter().copied()) {
                if let Some(err) = check_opt_str(obj, field, "run") {
                    return Some(err);
                }
            }
            if let Some(err) = check_opt_str(obj, "target", "run") {
                return Some(err);
            }
            for field in std::iter::once("timeout_ms").chain(TIMEOUT_ALIASES.iter().copied()) {
                if let Some(err) = check_opt_u64(obj, field, "run") {
                    return Some(err);
                }
            }
            if let Some(err) = check_opt_bool(obj, "compact", "run") {
                return Some(err);
            }
            if let Some(err) = check_opt_usize(obj, "max_output_bytes", "run") {
                return Some(err);
            }
            None
        }
        "run_batch" => {
            if let Some(err) = check_alias_conflict(obj, "cmds", CMDS_ALIASES, "run_batch") {
                return Some(err);
            }
            if let Some(err) = check_alias_conflict(obj, "cwd", CWD_ALIASES, "run_batch") {
                return Some(err);
            }
            if let Some(err) = check_alias_conflict(obj, "timeout_ms", TIMEOUT_ALIASES, "run_batch")
            {
                return Some(err);
            }
            let has_cmds = std::iter::once("cmds")
                .chain(CMDS_ALIASES.iter().copied())
                .any(|k| obj.get(k).is_some_and(|v| !v.is_null()));
            let has_jobs = obj.get("jobs").is_some_and(|v| !v.is_null());
            if !has_cmds && !has_jobs {
                if let Some(syn) = ["tasks", "steps", "batch"]
                    .into_iter()
                    .find(|k| obj.get(*k).is_some_and(|v| !v.is_null()))
                {
                    return Some(format!(
                        "run_batch: missing required parameter `cmds` or `jobs` (got `{syn}` instead — use `jobs` for objects or `cmds` for strings)"
                    ));
                }
            }
            if let Some(err) = check_typo_synonyms(obj, "run_batch", COMMON_TYPO_SYNONYMS) {
                return Some(err);
            }
            for field in std::iter::once("cmds").chain(CMDS_ALIASES.iter().copied()) {
                if let Some(err) = check_cmd_or_job_array(obj, field, "run_batch") {
                    return Some(err);
                }
            }
            if let Some(jobs_val) = obj.get("jobs") {
                if !jobs_val.is_null() {
                    let Some(jobs_arr) = jobs_val.as_array() else {
                        return Some(format!(
                            "run_batch: parameter `jobs` must be an array of job objects (got {})",
                            describe_json_value(jobs_val)
                        ));
                    };
                    for (idx, item) in jobs_arr.iter().enumerate() {
                        let Some(job_obj) = item.as_object() else {
                            return Some(format!(
                                "run_batch: jobs[{idx}] must be an object (got {})",
                                describe_json_value(item)
                            ));
                        };
                        let label = match job_obj
                            .get("id")
                            .and_then(serde_json::Value::as_str)
                            .filter(|s| !s.is_empty())
                        {
                            Some(id) => format!(
                                "run_batch: jobs[{idx}] (id \"{}\")",
                                format_job_id_for_label(id)
                            ),
                            None => format!("run_batch: jobs[{idx}]"),
                        };
                        if let Some(err) = check_job_object_args(job_obj, &label) {
                            return Some(err);
                        }
                    }
                }
            }
            for field in std::iter::once("cwd").chain(CWD_ALIASES.iter().copied()) {
                if let Some(err) = check_opt_str(obj, field, "run_batch") {
                    return Some(err);
                }
            }
            if let Some(err) = check_opt_str(obj, "target", "run_batch") {
                return Some(err);
            }
            for field in std::iter::once("timeout_ms").chain(TIMEOUT_ALIASES.iter().copied()) {
                if let Some(err) = check_opt_u64(obj, field, "run_batch") {
                    return Some(err);
                }
            }
            if let Some(err) = check_opt_usize(obj, "max_concurrency", "run_batch") {
                return Some(err);
            }
            if let Some(err) = check_opt_usize(obj, "max_output_bytes", "run_batch") {
                return Some(err);
            }
            if let Some(err) = check_opt_bool(obj, "compact", "run_batch") {
                return Some(err);
            }
            if let Some(err) = check_opt_bool(obj, "fail_fast", "run_batch") {
                return Some(err);
            }
            None
        }
        "session" => {
            let action_str = match obj.get("action") {
                None | Some(serde_json::Value::Null) => {
                    return Some(
                        "session: missing required parameter `action` (start, read, write, restart, kill, or list)"
                            .to_string(),
                    );
                }
                Some(val) => match val.as_str() {
                    Some(s) => s,
                    None => {
                        return Some(format!(
                            "session: parameter `action` must be a string (got {})",
                            describe_json_value(val)
                        ));
                    }
                },
            };
            if let Some(err) = session_action_hint(action_str) {
                return Some(err);
            }
            if let Some(err) = check_alias_conflict(obj, "id", SESSION_ID_ALIASES, "session") {
                return Some(err);
            }
            if let Some(err) = check_alias_conflict(obj, "cmd", CMD_ALIASES, "session") {
                return Some(err);
            }
            if let Some(err) = check_alias_conflict(obj, "cwd", CWD_ALIASES, "session") {
                return Some(err);
            }
            if let Some(err) = check_alias_conflict(obj, "timeout_ms", TIMEOUT_ALIASES, "session") {
                return Some(err);
            }
            if let Some(err) = check_typo_synonyms(obj, "session", COMMON_TYPO_SYNONYMS) {
                return Some(err);
            }
            if let Some(err) = check_typo_synonyms(obj, "session", SESSION_TYPO_SYNONYMS) {
                return Some(err);
            }
            if obj.get("name").is_some_and(|v| !v.is_null()) {
                let has_id = std::iter::once("id")
                    .chain(SESSION_ID_ALIASES.iter().copied())
                    .any(|k| obj.get(k).is_some_and(|v| !v.is_null()));
                if action_str == "start" {
                    return Some(
                        "session: unknown parameter `name` (session IDs like `s1` are auto-assigned by `start`; omit `name` and use the returned `id`)"
                            .to_string(),
                    );
                } else if !has_id {
                    return Some(
                        "session: unknown parameter `name` (use `id`, e.g. from `start` or `list`)"
                            .to_string(),
                    );
                }
            }
            for field in ["id", "cmd", "cwd", "target", "input", "wait_for", "match", "exclude"]
                .into_iter()
                .chain(SESSION_ID_ALIASES.iter().copied())
                .chain(CMD_ALIASES.iter().copied())
                .chain(CWD_ALIASES.iter().copied())
            {
                if let Some(err) = check_opt_str(obj, field, "session") {
                    return Some(err);
                }
            }
            for field in ["wait_ms", "timeout_ms"]
                .into_iter()
                .chain(TIMEOUT_ALIASES.iter().copied())
            {
                if let Some(err) = check_opt_u64(obj, field, "session") {
                    return Some(err);
                }
            }
            if let Some(err) = check_opt_bool(obj, "peek", "session") {
                return Some(err);
            }
            for field in ["tail_lines", "max_output_bytes"] {
                if let Some(err) = check_opt_usize(obj, field, "session") {
                    return Some(err);
                }
            }
            None
        }
        _ => None,
    }
}

#[tool_handler(router = self.tool_router)]
impl ServerHandler for WyldshMcp {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build()).with_instructions(
            "Windows POSIX/Bash: for/if/while/until/case, functions, heredocs, arrays, diff <(...), pipefail; PowerShell & ps: warm pool; ls omits total. Parallel: run_batch (cwd+cmds or jobs DAG). Over 2m: session start, read wait_for=@exit timeout_ms<=170000. Built-ins: rg --counts [--examples N] [--scope function] [--diversity file|function], fd, outline, slice file#symbol, fetch, @N spills.",
        )
    }

    async fn call_tool(
        &self,
        request: rmcp::model::CallToolRequestParams,
        context: rmcp::service::RequestContext<rmcp::RoleServer>,
    ) -> Result<rmcp::model::CallToolResponse, McpError> {
        let budget_client = self.budget_client_for(&context);
        let err_budget = match self.session_cap(&budget_client, None) {
            0 => output::ANTIGRAVITY_RUN_MTU_BYTES,
            b => b.min(output::DEFAULT_CONSERVATIVE_MCP_MTU_BYTES),
        };
        // Validate before `rmcp` deserializes `Parameters<T>` so agents get tool- and job-scoped
        // errors instead of raw serde messages (#273).
        if let Some(msg) = validate_tool_call_args(&request.name, request.arguments.as_ref()) {
            let msg = output::cap_strict_envelope(msg, err_budget);
            return Ok(CallToolResult::error(vec![ContentBlock::text(msg)]).into());
        }
        let tool_name = request.name.clone();
        let tcc = rmcp::handler::server::tool::ToolCallContext::new(self, request, context);
        let res = self.tool_router.call(tcc).await?;
        // Safety net: if any future parameter still trips serde deserialization, keep the tool name.
        if let rmcp::model::CallToolResponse::Complete(mut result) = res {
            if result.is_error == Some(true) {
                if let Some(ContentBlock::Text(text)) = result.content.first_mut() {
                    if text.text.starts_with("failed to deserialize parameters:") {
                        text.text = output::cap_strict_envelope(
                            format!("{tool_name}: {}", text.text),
                            err_budget,
                        );
                    }
                }
            }
            return Ok(result.into());
        }
        Ok(res)
    }

    async fn initialize(
        &self,
        request: rmcp::model::InitializeRequestParams,
        context: rmcp::service::RequestContext<rmcp::RoleServer>,
    ) -> Result<rmcp::model::InitializeResult, McpError> {
        let _ = self
            .client_name
            .set(resolve_client_info(&request.client_info));
        let _ = self
            .budget_client_name
            .set(resolve_budget_client_info(&request.client_info));
        context.peer.set_peer_info(request.clone());
        self.negotiate_initialize(&request)
    }

    async fn discover(
        &self,
        context: rmcp::service::RequestContext<rmcp::RoleServer>,
    ) -> Result<rmcp::model::DiscoverResult, McpError> {
        self.record_client_from_ctx(&context);
        Ok(rmcp::model::DiscoverResult::from_server_info(
            self.supported_protocol_versions().into_owned(),
            self.get_info(),
        ))
    }

    async fn list_tools(
        &self,
        _request: Option<rmcp::model::PaginatedRequestParams>,
        context: rmcp::service::RequestContext<rmcp::RoleServer>,
    ) -> Result<rmcp::model::ListToolsResult, McpError> {
        self.record_client_from_ctx(&context);
        let supports_cache_hints = context
            .protocol_version()
            .is_some_and(|version| version >= rmcp::model::ProtocolVersion::V_2026_07_28);
        Ok(rmcp::model::ListToolsResult {
            result_type: Some(rmcp::model::ResultType::COMPLETE),
            tools: self.tool_router.list_all(),
            meta: None,
            next_cursor: None,
            ttl_ms: supports_cache_hints.then_some(0),
            cache_scope: supports_cache_hints.then_some(rmcp::model::CacheScope::Public),
        })
    }
}

fn resolve_cli_root_from_env(
    root_flag: Option<String>,
    env_res: Result<String, std::env::VarError>,
) -> anyhow::Result<Option<PathBuf>> {
    if let Some(r) = root_flag {
        return Ok(Some(shell::resolve_root_dir(&r)?));
    }
    match env_res {
        Ok(val) => Ok(Some(shell::resolve_root_dir(&val)?)),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => {
            anyhow::bail!("WYLDSH_ROOT is not valid Unicode/UTF-8")
        }
    }
}

pub(crate) fn env_var_compat(primary: &str, legacy: &str) -> Result<String, std::env::VarError> {
    match std::env::var(primary) {
        Err(std::env::VarError::NotPresent) => std::env::var(legacy),
        other => other,
    }
}

pub(crate) fn env_var_os_compat(primary: &str, legacy: &str) -> Option<std::ffi::OsString> {
    std::env::var_os(primary).or_else(|| std::env::var_os(legacy))
}

pub(crate) fn env_flag_compat(primary: &str, legacy: &str) -> bool {
    match env_var_compat(primary, legacy) {
        Ok(v) => install::env_flag_str_enabled(&v),
        Err(_) => false,
    }
}

fn resolve_cli_root(root_flag: Option<String>) -> anyhow::Result<Option<PathBuf>> {
    resolve_cli_root_from_env(root_flag, env_var_compat("WYLDSH_ROOT", "FASTSH_ROOT"))
}

/// Resolves the CLI working directory under `WYLDSH_ROOT` against the caller's actual
/// process working directory instead of silently rebasing into `WYLDSH_ROOT`.
/// Keeps in-root subdirectories intact and lets out-of-root working directories fail closed
/// with `[blocked by --root: ...]` and exit 1.
fn resolve_cli_effective_cwd_from(
    explicit_cwd: Option<&str>,
    resolved_root: Option<&Path>,
    process_cwd: &Path,
) -> Option<String> {
    if resolved_root.is_none() {
        return explicit_cwd.map(str::to_string);
    }
    let target = match explicit_cwd {
        Some(raw) if !raw.trim().is_empty() => {
            let p = shell::normalize_windows_path(raw.trim());
            if p.is_absolute()
                || matches!(p.components().next(), Some(std::path::Component::Prefix(_)))
            {
                p
            } else {
                process_cwd.join(p)
            }
        }
        _ => process_cwd.to_path_buf(),
    };
    let abs = std::path::absolute(&target).unwrap_or(target);
    let clean = shell::canonicalize_clean(&abs).unwrap_or(abs);
    Some(clean.to_string_lossy().into_owned())
}

fn main() -> anyhow::Result<()> {
    if std::env::args_os().len() == 1 && ui::launched_by_explorer_double_click() {
        if ui::spawn_detached_ui().is_ok() {
            return Ok(());
        }
        ui::hide_console_window();
        ui::run_ui_server(0, false, false, None)?;
        return Ok(());
    }

    let cli = Cli::parse();
    if let Some(Commands::Hook { host }) = cli.command {
        let out = install::run_hook_infallible(&host);
        let mut stdout = std::io::stdout().lock();
        let _ = std::io::Write::write_all(&mut stdout, out.as_bytes());
        let _ = std::io::Write::write_all(&mut stdout, b"\n");
        let _ = std::io::Write::flush(&mut stdout);
        return Ok(());
    }

    const WORKER_THREAD_STACK_BYTES: usize = 8 * 1024 * 1024;
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_stack_size(WORKER_THREAD_STACK_BYTES)
        .build()?;
    let res = rt.block_on(async_main(cli));
    rt.shutdown_timeout(std::time::Duration::from_millis(500));
    res
}

/// Applies `smart_digest` structural mapping to unpiped, unfiltered CLI `fetch` responses
/// above the default single-run output cap so CLI `wyldsh run "fetch <url>"` matches MCP `run`.
/// Pass `--raw` or `--max-chars 0` (or pipe/redirect `fetch`) for the full body.
fn apply_cli_fetch_digest(out: &mut shell::RunOutput) -> usize {
    let raw_bytes = out.stdout.len() + out.stderr.len();
    if out.exit_code == 0 {
        if let Some(ref src) = out.source_ref {
            let cap = output::configured_max_output_bytes(output::DEFAULT_RUN_MAX_OUTPUT_BYTES);
            if cap > 0
                && src.kind != "raw"
                && !src.filtered
                && src.query.is_none()
                && out.stdout.len() > cap
            {
                let mut digested = output::render_source_ref(src, &out.stdout, cap);
                if !digested.is_empty() && !digested.ends_with('\n') {
                    digested.push('\n');
                }
                out.stdout = digested;
            }
        }
    }
    raw_bytes
}

fn write_cli_run_output(
    out: &shell::RunOutput,
    suppress_footer: bool,
    stdout_is_tty: bool,
    stderr_is_tty: bool,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
) -> std::io::Result<()> {
    let redact = output::redaction_enabled();
    if !stdout_is_tty {
        if let Some(ref raw) = out.raw_stdout_bytes {
            let is_binary = raw.iter().take(8192).any(|&b| b == 0);
            if redact && !is_binary {
                if let Ok(s) = std::str::from_utf8(raw) {
                    stdout.write_all(output::redact_secrets(s).as_bytes())?;
                } else {
                    stdout.write_all(raw)?;
                }
            } else {
                stdout.write_all(raw)?;
            }
        } else if !out.stdout.is_empty() {
            if redact {
                stdout.write_all(output::redact_secrets(&out.stdout).as_bytes())?;
            } else {
                stdout.write_all(out.stdout.as_bytes())?;
            }
        }
    } else if !out.stdout.is_empty() {
        if redact {
            stdout.write_all(output::redact_secrets(&out.stdout).as_bytes())?;
        } else {
            stdout.write_all(out.stdout.as_bytes())?;
        }
    }
    stdout.flush()?;

    if !out.stderr.is_empty() {
        if redact {
            stderr.write_all(output::redact_secrets(&out.stderr).as_bytes())?;
        } else {
            stderr.write_all(out.stderr.as_bytes())?;
        }
    }
    if !suppress_footer && stdout_is_tty && stderr_is_tty {
        if !out.stderr.is_empty() && !out.stderr.ends_with('\n') {
            stderr.write_all(b"\n")?;
        }
        writeln!(stderr, "{}", out.timing_footer())?;
    }
    stderr.flush()?;
    Ok(())
}

fn format_cli_run_json(out: &shell::RunOutput, redact: bool) -> String {
    if !redact {
        return format!("{}\n", out.to_json());
    }
    let mut redacted = out.clone();
    if !redacted.stdout.is_empty() {
        redacted.stdout = output::redact_secrets(&redacted.stdout);
    }
    if !redacted.stderr.is_empty() {
        redacted.stderr = output::redact_secrets(&redacted.stderr);
    }
    redacted.raw_stdout_bytes = None;
    format!("{}\n", redacted.to_json())
}

fn format_cli_batch_output(
    batch_out: &shell::BatchOutput,
    jobs: &[BatchJob],
    json: bool,
    redact: bool,
) -> String {
    if !redact {
        return if json {
            batch_out.to_json(jobs).to_string()
        } else {
            batch_out.format_output(jobs)
        };
    }
    let redacted = shell::BatchOutput {
        results: batch_out
            .results
            .iter()
            .map(|r| match r {
                Ok(run) => {
                    let mut c = run.clone();
                    if !c.stdout.is_empty() {
                        c.stdout = output::redact_secrets(&c.stdout);
                    }
                    if !c.stderr.is_empty() {
                        c.stderr = output::redact_secrets(&c.stderr);
                    }
                    c.raw_stdout_bytes = None;
                    Ok(c)
                }
                Err(e) => Err(output::redact_secrets(e)),
            })
            .collect(),
        total_elapsed_ms: batch_out.total_elapsed_ms,
    };
    if json {
        redacted.to_json(jobs).to_string()
    } else {
        redacted.format_output(jobs)
    }
}

async fn async_main(cli: Cli) -> anyhow::Result<()> {
    let Some(cmd) = cli.command else {
        use clap::CommandFactory;
        Cli::command().print_help()?;
        println!();
        return Ok(());
    };

    match cmd {
        Commands::Run {
            cmd,
            cwd,
            target,
            timeout_ms,
            quiet,
            json,
            stdin,
            no_stdin,
        } => {
            let stdin_mode = if stdin {
                shell::CliStdinMode::Force
            } else if no_stdin {
                shell::CliStdinMode::Disabled
            } else {
                shell::CliStdinMode::Auto
            };
            let resolved_root = resolve_cli_root(None)?;
            let is_local_target = remote::TargetSpec::parse(target.as_deref())
                .as_ref()
                .is_ok_and(remote::TargetSpec::is_local);
            let effective_cwd = if resolved_root.is_some() && is_local_target {
                let proc_cwd = std::env::current_dir()?;
                resolve_cli_effective_cwd_from(cwd.as_deref(), resolved_root.as_deref(), &proc_cwd)
            } else {
                cwd.clone()
            };
            let mut out = shell::run_cli_command_target_with_root_and_stdin(
                &cmd,
                effective_cwd.as_deref(),
                target.as_deref(),
                resolved_root.as_deref(),
                timeout_ms,
                stdin_mode,
            )
            .await?;
            let raw_bytes = apply_cli_fetch_digest(&mut out);
            if is_local_target {
                metrics::attach_replaceable_hint(&mut out, &cmd);
            }
            if let Some(tip) = metrics::ssh_exit_neg1_tip(&cmd, &out) {
                shell::append_hint_note(&mut out.hint, tip);
            }
            let mut stdout = std::io::stdout();
            let mut stderr = std::io::stderr();
            let suppress_footer = quiet || env_flag_compat("WYLDSH_QUIET", "FASTSH_QUIET");
            let stdout_is_tty = stdout.is_terminal();
            let sent_bytes = if json {
                let text = format_cli_run_json(&out, output::redaction_enabled());
                stdout.write_all(text.as_bytes())?;
                stdout.flush()?;
                text.len()
            } else {
                write_cli_run_output(
                    &out,
                    suppress_footer,
                    stdout_is_tty,
                    stderr.is_terminal(),
                    &mut stdout,
                    &mut stderr,
                )?;
                let sent_stdout_bytes = if !stdout_is_tty {
                    out.raw_stdout_bytes
                        .as_ref()
                        .map_or(out.stdout.len(), Vec::len)
                } else {
                    out.stdout.len()
                };
                sent_stdout_bytes + out.stderr.len()
            };
            let measured = output::FormattedOutput {
                text: String::new(),
                raw_bytes,
                sent_bytes,
                spilled: false,
            };
            metrics::record_event(&metrics::build_run_event_with_target(
                "cli",
                "cli",
                &cmd,
                cwd.as_deref(),
                target.as_deref(),
                &out,
                &measured,
            ));
            if out.exit_code != 0 {
                std::process::exit(out.exit_code);
            }
        }
        Commands::Batch {
            cmds,
            cwd,
            target,
            max_concurrency,
            timeout_ms,
            stdin,
            json,
        } => {
            let resolved_root = resolve_cli_root(None)?;
            let mut jobs = Vec::new();
            if stdin {
                let mut raw = String::new();
                std::io::stdin().read_to_string(&mut raw)?;
                let items = parse_stdin_batch_items(&raw)?;
                for item in items {
                    match item {
                        StdinBatchItem::Cmd(c) => jobs.push(BatchJob {
                            id: None,
                            cmd: c,
                            cwd: cwd.clone(),
                            target: target.clone(),
                            timeout_ms,
                            after: Vec::new(),
                            after_any: Vec::new(),
                            reserve_output_bytes: None,
                        }),
                        StdinBatchItem::Obj {
                            cmd,
                            cwd: item_cwd,
                            target: item_target,
                            timeout_ms: item_timeout,
                        } => jobs.push(BatchJob {
                            id: None,
                            cmd,
                            cwd: item_cwd.or_else(|| cwd.clone()),
                            target: item_target.or_else(|| target.clone()),
                            timeout_ms: item_timeout.or(timeout_ms),
                            after: Vec::new(),
                            after_any: Vec::new(),
                            reserve_output_bytes: None,
                        }),
                    }
                }
            }
            for c in cmds {
                jobs.push(BatchJob {
                    id: None,
                    cmd: c,
                    cwd: cwd.clone(),
                    target: target.clone(),
                    timeout_ms,
                    after: Vec::new(),
                    after_any: Vec::new(),
                    reserve_output_bytes: None,
                });
            }
            if jobs.is_empty() {
                anyhow::bail!("no batch jobs provided");
            }
            if resolved_root.is_some() {
                let proc_cwd = std::env::current_dir()?;
                for job in &mut jobs {
                    let is_local = remote::TargetSpec::parse(job.target.as_deref())
                        .as_ref()
                        .is_ok_and(remote::TargetSpec::is_local);
                    if is_local {
                        job.cwd = resolve_cli_effective_cwd_from(
                            job.cwd.as_deref(),
                            resolved_root.as_deref(),
                            &proc_cwd,
                        );
                    }
                }
            }
            let batch_out = shell::run_batch_with_root(jobs.clone(), max_concurrency, resolved_root.as_deref()).await;
            let formatted_text =
                format_cli_batch_output(&batch_out, &jobs, json, output::redaction_enabled());
            let measured = output::FormattedOutput {
                text: formatted_text.clone(),
                raw_bytes: formatted_text.len(),
                sent_bytes: formatted_text.len(),
                spilled: false,
            };
            metrics::record_event(&metrics::build_batch_event(
                "cli",
                "batch",
                &jobs,
                &batch_out,
                &measured,
            ));
            println!("{formatted_text}");
            workspace_cache::global().flush_pending_index_writes();
            let mut exit_code = 0i32;
            for r in &batch_out.results {
                match r {
                    Ok(run) if run.timed_out => {
                        exit_code = 124;
                        break;
                    }
                    Ok(run) if run.exit_code != 0 && exit_code == 0 => {
                        exit_code = run.exit_code;
                    }
                    Err(_) if exit_code == 0 => {
                        exit_code = 1;
                    }
                    _ => {}
                }
            }
            if exit_code != 0 {
                std::process::exit(exit_code);
            }
        }
        Commands::Doctor { json } => {
            let report = session::run_doctor(json).await;
            let extra_warnings = install::doctor_warnings();
            if extra_warnings.is_empty() {
                println!("{report}");
            } else if json {
                let mut val: serde_json::Value =
                    serde_json::from_str(&report).unwrap_or_else(|_| serde_json::json!({}));
                let arr = val
                    .as_object_mut()
                    .and_then(|obj| {
                        obj.entry("warnings")
                            .or_insert_with(|| serde_json::json!([]))
                            .as_array_mut()
                    });
                if let Some(arr) = arr {
                    for w in extra_warnings {
                        arr.push(serde_json::Value::String(w));
                    }
                }
                println!("{}", serde_json::to_string_pretty(&val).unwrap_or(report));
            } else {
                println!("{report}");
                for w in extra_warnings {
                    println!("Warning: {w}");
                }
            }
        }
        Commands::Install {
            dry_run,
            root,
            allow_wsl,
            allow_ssh,
            with_rules,
            no_hooks,
            only,
            profile,
            no_mcp,
            print_config,
        } => match install::run_install_opts_no_mcp(
            dry_run,
            root.as_deref(),
            allow_wsl,
            allow_ssh,
            with_rules,
            no_hooks,
            only.as_deref(),
            profile.as_deref(),
            no_mcp,
            print_config,
        ) {
            Ok(msg) => println!("{msg}"),
            Err(e) => {
                eprintln!("install error: {e}");
                std::process::exit(1);
            }
        },
        Commands::Uninstall { dry_run } => match install::run_uninstall(dry_run) {
            Ok(msg) => println!("{msg}"),
            Err(e) => {
                eprintln!("uninstall error: {e}");
                std::process::exit(1);
            }
        },
        Commands::Hook { .. } => unreachable!("handled cleanly before runtime startup"),
        Commands::Mcp {
            root,
            allow_wsl,
            allow_ssh,
        } => {
            let resolved_root = resolve_cli_root(root)?;
            let remote_policy = remote::RemotePolicy {
                allow_wsl,
                allow_ssh,
            };
            let mcp = WyldshMcp::new_with_policy(resolved_root, remote_policy);
            if !env_flag_compat("WYLDSH_NO_REMOTE_POOL", "FASTSH_NO_REMOTE_POOL") {
                remote_pool::start();
            }
            let metrics_writer = mcp.metrics_writer();
            let service = mcp.serve(rmcp::transport::stdio()).await?;
            let wait_res = service.waiting().await;
            remote_pool::shutdown();
            let _ = tokio::task::spawn_blocking(move || {
                metrics_writer.shutdown();
                workspace_cache::global().flush_pending_index_writes();
            })
            .await;
            wait_res?;
        }
        Commands::Stats {
            window,
            from,
            to,
            top,
            json,
            waste,
        } => {
            let date_range = metrics::DateRange::parse(from.as_deref(), to.as_deref())
                .map_err(anyhow::Error::msg)?;
            let path = metrics::metrics_path();
            if waste {
                let report = metrics::waste::from_ledger(
                    &path,
                    metrics::TimeWindow::parse(&window),
                    date_range,
                    metrics::now_unix_ms(),
                );
                if json {
                    println!("{}", serde_json::to_string_pretty(&report)?);
                } else {
                    print!("{report}");
                }
                return Ok(());
            }
            let alerts_since_ms = metrics::read_alerts_cleared_ms(&path);
            let agents = install::inspect_agent_status();
            let snap = metrics::aggregate_ledger_windowed(
                &path,
                metrics::TimeWindow::parse(&window),
                date_range,
                None,
                None,
                agents,
                metrics::now_unix_ms(),
                alerts_since_ms,
            );
            let top = top.map(|n| metrics::top_commands(&snap, usize::from(n)));
            match (json, top) {
                (true, None) => println!("{}", serde_json::to_string_pretty(&snap)?),
                (true, Some(top)) => {
                    let mut value = serde_json::to_value(&snap)?;
                    value["top"] = serde_json::to_value(top)?;
                    println!("{}", serde_json::to_string_pretty(&value)?);
                }
                (false, top) => {
                    print!("{}", metrics::format_stats_cli(&snap));
                    if let Some(top) = top {
                        print!("{}", metrics::format_top_commands(&top));
                    }
                }
            }
        }
        Commands::Ui {
            port,
            no_open,
            browser,
            from,
            to,
        } => {
            let date_range = metrics::DateRange::parse(from.as_deref(), to.as_deref())
                .map_err(anyhow::Error::msg)?;
            ui::run_ui_server_with_range(port, no_open, browser, None, date_range)?;
        }
        Commands::Update { check } => match update::run_update(check).await {
            Ok(msg) => print!("{msg}"),
            Err(e) => {
                eprintln!("update error: {e}");
                std::process::exit(1);
            }
        },
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mcp_output_cap_passes_small_and_saves_large() {
        let small = "hello\nworld\n".to_string();
        assert_eq!(output::cap_mcp_output(small.clone(), 32_768), small);
        assert_eq!(output::cap_mcp_output("x".repeat(50_000), 0).len(), 50_000);

        let large: String = (0..1000).map(|i| format!("LINE_{i:04}_ABCDEFGHIJKLMNOPQRSTUVWXYZ\n")).collect();
        let total = large.len();
        assert!(total > 32_768);
        let capped = output::cap_mcp_output(large.clone(), 32_768);
        assert!(capped.len() <= 32_768 && capped.len() < total);
        assert!(capped.contains("LINE_0000_"));
        assert!(capped.contains("LINE_0999_"));
        assert!(capped.contains("output capped:"));

        let marker = "file: ";
        let start = capped.rfind(marker).unwrap() + marker.len();
        let end = capped[start..].find([']', '\n']).unwrap_or(capped.len() - start) + start;
        let saved_path = PathBuf::from(capped[start..end].trim());
        assert_eq!(std::fs::read_to_string(&saved_path).unwrap(), large);
        let _ = std::fs::remove_file(&saved_path);
    }

    #[test]
    fn mcp_schema_has_zero_anyof_and_keeps_three_tools() {
        let srv = WyldshMcp::new(None);
        let tools = srv.tool_router.list_all();
        assert_eq!(tools.len(), 3);
        let names: Vec<&str> = tools.iter().map(|t| t.name.as_ref()).collect();
        assert_eq!(names, vec!["run", "run_batch", "session"]);
        let raw = serde_json::to_string(&tools).unwrap();
        assert!(!raw.contains("\"anyOf\""), "schema must not use anyOf for Gemini/Antigravity compatibility");
        assert!(!raw.contains("\"oneOf\""), "schema must not use oneOf for Gemini/Antigravity compatibility");
        let parsed: Vec<serde_json::Value> = serde_json::from_str(&raw).unwrap();
        for tool in &parsed {
            let name = tool["name"].as_str().unwrap();
            assert_eq!(
                tool["_meta"]["anthropic/alwaysLoad"],
                serde_json::Value::Bool(true),
                "expected _meta.anthropic/alwaysLoad=true on tool {name}"
            );
        }

        // Verify all documented fields and required constraints remain intact.
        let run_props = parsed[0]["inputSchema"]["properties"].as_object().unwrap();
        for k in ["cmd", "cwd", "timeout_ms", "compact", "max_output_bytes"] {
            assert!(run_props.contains_key(k), "run missing prop {k}");
        }
        assert_eq!(parsed[0]["inputSchema"]["required"], serde_json::json!(["cmd"]));

        let batch_props = parsed[1]["inputSchema"]["properties"].as_object().unwrap();
        for k in ["cmds", "jobs", "cwd", "timeout_ms", "max_concurrency", "max_output_bytes", "compact", "fail_fast"] {
            assert!(batch_props.contains_key(k), "run_batch missing prop {k}");
        }
        let job_def = &batch_props["jobs"]["items"];
        let job_props = job_def["properties"].as_object().unwrap();
        for k in ["id", "cmd", "cwd", "timeout_ms", "after", "after_any", "reserve_output_bytes"] {
            assert!(job_props.contains_key(k), "BatchJobArg missing prop {k}");
        }
        assert_eq!(job_def["required"], serde_json::json!(["cmd"]));

        let sess_props = parsed[2]["inputSchema"]["properties"].as_object().unwrap();
        for k in [
            "action",
            "id",
            "cmd",
            "cwd",
            "input",
            "wait_ms",
            "wait_for",
            "timeout_ms",
            "peek",
            "tail_lines",
            "match",
            "exclude",
            "max_output_bytes",
        ] {
            assert!(sess_props.contains_key(k), "session missing prop {k}");
        }
        assert_eq!(parsed[2]["inputSchema"]["required"], serde_json::json!(["action"]));
        assert_eq!(
            sess_props["action"]["enum"],
            serde_json::json!(["start", "read", "write", "kill", "list", "restart"])
        );
    }

    #[test]
    fn plain_schema_preserves_other_constraints() {
        let custom = serde_json::json!({
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "type": "object",
            "required": ["req_string"],
            "properties": {
                "req_string": { "type": "string" },
                "opt_uri": { "type": ["string", "null"], "format": "uri" },
                "opt_pos": { "type": ["integer", "null"], "format": "uint64", "minimum": 1 },
                "opt_zero": { "type": ["integer", "null"], "format": "uint", "minimum": 0 }
            }
        });
        let custom = plain_input_schema(custom.as_object().unwrap());
        assert!(custom.get("$schema").is_none());
        assert_eq!(custom["required"], serde_json::json!(["req_string"]));
        assert_eq!(custom["properties"]["opt_uri"]["type"], "string");
        assert_eq!(custom["properties"]["opt_uri"]["format"], "uri");
        assert_eq!(custom["properties"]["opt_pos"]["type"], "integer");
        assert!(custom["properties"]["opt_pos"].get("format").is_none());
        assert_eq!(custom["properties"]["opt_pos"]["minimum"], 1);
        assert_eq!(custom["properties"]["opt_zero"]["type"], "integer");
        assert!(custom["properties"]["opt_zero"].get("format").is_none());
        assert!(custom["properties"]["opt_zero"].get("minimum").is_none());
    }

    #[tokio::test]
    async fn mcp_tools_call_accepts_explicit_null_optional_fields_over_jsonrpc() {
        let messages = [
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}"#,
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"run","arguments":{"cmd":"echo null_ok","cwd":null,"timeout_ms":null,"compact":null,"max_output_bytes":null}}}"#,
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"run_batch","arguments":{"cmds":null,"jobs":[{"id":null,"cmd":"echo batch_null_ok","cwd":null,"timeout_ms":null,"after":null,"after_any":null,"reserve_output_bytes":null}],"cwd":null,"timeout_ms":null,"max_concurrency":null,"max_output_bytes":null,"compact":null,"fail_fast":null}}}"#,
            r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"session","arguments":{"action":"list","id":null,"cmd":null,"cwd":null,"input":null,"wait_ms":null,"wait_for":null,"timeout_ms":null,"peek":null,"tail_lines":null,"match":null,"exclude":null,"max_output_bytes":null}}}"#,
        ];
        let (responses, _) = run_mcp_client_attribution_test("explicit_nulls", &messages).await;
        for id in [2, 3, 4] {
            let resp = responses.iter().find(|r| r["id"] == id).unwrap();
            assert!(resp.get("error").is_none(), "unexpected JSON-RPC error on id {id}: {resp}");
            assert_ne!(resp["result"]["isError"], true, "unexpected tool error on id {id}: {resp}");
        }
        let run_text = responses.iter().find(|r| r["id"] == 2).unwrap()["result"]["content"][0]["text"]
            .as_str()
            .unwrap();
        assert!(run_text.contains("null_ok"), "{run_text}");
        let batch_text = responses.iter().find(|r| r["id"] == 3).unwrap()["result"]["content"][0]["text"]
            .as_str()
            .unwrap();
        assert!(batch_text.contains("batch_null_ok"), "{batch_text}");
    }

    #[tokio::test]
    async fn mcp_tools_call_omits_is_error_on_success_and_keeps_true_on_error() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

        let metrics_file = std::env::temp_dir().join(format!(
            "wyldsh_mcp_iserror_envelope_{}.jsonl",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&metrics_file);
        let mcp = WyldshMcp::with_metrics_path(None, metrics_file.clone());
        let writer = mcp.metrics_writer();

        let (server_io, client_io) = tokio::io::duplex(64 * 1024);
        let server_task = tokio::spawn(async move {
            let svc = mcp.serve(server_io).await.unwrap();
            let _ = svc.waiting().await;
        });

        let (r, mut w) = tokio::io::split(client_io);
        let mut reader = BufReader::new(r);

        let msgs = [
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"test","version":"1.0"}}}"#,
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}"#,
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"run","arguments":{"cmd":"echo ok"}}}"#,
            r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"run_batch","arguments":{"cmds":["echo batch"]}}}"#,
            r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"session","arguments":{"action":"list"}}}"#,
            r#"{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"run","arguments":{"cmd":"echo 'unterminated"}}}"#,
            r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"run_batch","arguments":{"cmds":[]}}}"#,
            r#"{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"session","arguments":{"action":"bogus"}}}"#,
        ];
        for m in msgs {
            w.write_all(m.as_bytes()).await.unwrap();
            w.write_all(b"\n").await.unwrap();
        }
        w.flush().await.unwrap();

        let mut lines = Vec::new();
        for _ in 0..8 {
            let mut line = String::new();
            let n = reader.read_line(&mut line).await.unwrap();
            assert!(n > 0, "MCP server exited early");
            let v: serde_json::Value = serde_json::from_str(&line).unwrap();
            lines.push((v, line));
        }

        let (_, list_raw) = lines.iter().find(|(v, _)| v["id"] == 2).unwrap();
        assert!(!list_raw.contains("\"$schema\""));
        assert!(!list_raw.contains("\"format\""));
        assert!(!list_raw.contains("\"minimum\""));

        for ok_id in [3, 4, 5] {
            let (v, raw) = lines.iter().find(|(v, _)| v["id"] == ok_id).unwrap();
            assert!(
                !raw.contains("\"isError\""),
                "successful tools/call id={ok_id} serialized isError: {raw}"
            );
            assert!(
                v["result"].as_object().unwrap().get("isError").is_none(),
                "successful tools/call id={ok_id} had isError field: {v}"
            );
        }

        for err_id in [6, 7, 8] {
            let (v, _) = lines.iter().find(|(v, _)| v["id"] == err_id).unwrap();
            assert_eq!(
                v["result"]["isError"], true,
                "failed tools/call id={err_id} missing isError=true: {v}"
            );
        }

        drop(w);
        drop(reader);
        server_task.await.unwrap();
        writer.shutdown();
        let _ = std::fs::remove_file(&metrics_file);
        let _ = std::fs::remove_file(metrics_file.with_extension("jsonl.lock"));
    }

    #[test]
    fn empty_root_is_rejected() {
        assert!(resolve_cli_root(Some("".to_string())).is_err());
        assert!(resolve_cli_root(Some("   ".to_string())).is_err());
    }

    #[test]
    fn resolve_cli_root_fails_closed_on_not_unicode() {
        let res = resolve_cli_root_from_env(
            None,
            Err(std::env::VarError::NotUnicode(std::ffi::OsString::from("bad_root"))),
        );
        assert!(res.is_err());
        assert!(resolve_cli_root_from_env(None, Err(std::env::VarError::NotPresent))
            .unwrap()
            .is_none());
    }

    #[tokio::test]
    async fn mcp_run_error_records_metrics_and_session_error_reports_real_elapsed_ms() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

        let metrics_file = std::env::temp_dir().join(format!(
            "wyldsh_mcp_err_metrics_{}.jsonl",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&metrics_file);
        let mcp = WyldshMcp::with_metrics_path(None, metrics_file.clone());
        let writer = mcp.metrics_writer();

        let (server_io, client_io) = tokio::io::duplex(64 * 1024);
        let server_task = tokio::spawn(async move {
            let svc = mcp.serve(server_io).await.unwrap();
            let _ = svc.waiting().await;
        });

        let (r, mut w) = tokio::io::split(client_io);
        let mut reader = BufReader::new(r);

        let msgs = [
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"test","version":"1.0"}}}"#,
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}"#,
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"run","arguments":{"cmd":"echo 'unterminated"}}}"#,
            r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"session","arguments":{"action":"bogus"}}}"#,
        ];
        for m in msgs {
            w.write_all(m.as_bytes()).await.unwrap();
            w.write_all(b"\n").await.unwrap();
        }
        w.flush().await.unwrap();

        let mut resps = Vec::new();
        for _ in 0..4 {
            let mut line = String::new();
            reader.read_line(&mut line).await.unwrap();
            let v: serde_json::Value = serde_json::from_str(&line).unwrap();
            resps.push(v);
        }

        let tools_resp = resps.iter().find(|v| v["id"] == 2).unwrap();
        let tools = tools_resp["result"]["tools"].as_array().unwrap();
        assert_eq!(tools.len(), 3);
        let raw_tools = serde_json::to_string(tools).unwrap();
        assert!(!raw_tools.contains("\"anyOf\""));
        assert!(!raw_tools.contains("\"oneOf\""));
        for tool in tools {
            assert_eq!(tool["_meta"]["anthropic/alwaysLoad"], true);
        }

        let run_resp = resps.iter().find(|v| v["id"] == 3).unwrap();
        assert_eq!(run_resp["result"]["isError"], true);

        let sess_resp = resps.iter().find(|v| v["id"] == 4).unwrap();
        assert_eq!(sess_resp["result"]["isError"], true);
        let sess_text = sess_resp["result"]["content"][0]["text"].as_str().unwrap();
        assert!(sess_text.contains("ms · error]"), "unexpected footer: {sess_text}");

        drop(w);
        drop(reader);
        server_task.await.unwrap();
        writer.shutdown();

        let recorded = metrics::read_events_from_path(&metrics_file);
        assert_eq!(recorded.len(), 2, "expected run + session error events in isolated temp ledger");
        assert!(recorded.iter().all(|e| e.failed == 1));
        let _ = std::fs::remove_file(&metrics_file);
        let _ = std::fs::remove_file(metrics_file.with_extension("jsonl.lock"));
    }

    #[test]
    fn cli_run_output_never_writes_footnote_to_stdout_and_gates_stderr_on_tty_and_quiet() {
        let out = shell::RunOutput {
            stdout: "hello\n".to_string(),
            raw_stdout_bytes: None,
            stderr: "warn".to_string(),
            exit_code: 0,
            elapsed_ms: 2,
            elapsed_us: 2000,
            used_builtin: true,
            used_external: false,
            reaped_helpers: 0,
            timed_out: false,
            web_tag: None,
            hint: None,
            source_ref: None,
            web_raw_bytes: 0,
            web_hits: 0,
            web_cached_hits: 0,
        };

        // 1. Redirected stdout (`stdout_is_tty = false`): clean stdout, no footnote on either stream
        let (mut so, mut se) = (Vec::new(), Vec::new());
        write_cli_run_output(&out, false, false, true, &mut so, &mut se).unwrap();
        assert_eq!(String::from_utf8(so).unwrap(), "hello\n");
        assert_eq!(String::from_utf8(se).unwrap(), "warn");

        // 2. Redirected stderr (`stderr_is_tty = false`): clean stdout & stderr
        let (mut so, mut se) = (Vec::new(), Vec::new());
        write_cli_run_output(&out, false, true, false, &mut so, &mut se).unwrap();
        assert_eq!(String::from_utf8(so).unwrap(), "hello\n");
        assert_eq!(String::from_utf8(se).unwrap(), "warn");

        // 3. Interactive TTY (`stdout_is_tty && stderr_is_tty && !quiet`): footnote goes ONLY to stderr
        let (mut so, mut se) = (Vec::new(), Vec::new());
        write_cli_run_output(&out, false, true, true, &mut so, &mut se).unwrap();
        assert_eq!(String::from_utf8(so).unwrap(), "hello\n");
        let se_str = String::from_utf8(se).unwrap();
        assert!(se_str.starts_with("warn\n[2ms · built-in]"), "{se_str}");

        // 4. Explicit `--quiet`: suppresses footnote even on interactive TTY
        let (mut so, mut se) = (Vec::new(), Vec::new());
        write_cli_run_output(&out, true, true, true, &mut so, &mut se).unwrap();
        assert_eq!(String::from_utf8(so).unwrap(), "hello\n");
        assert_eq!(String::from_utf8(se).unwrap(), "warn");
    }

    #[test]
    fn cli_fetch_applies_smart_digest_only_to_unfiltered_non_raw_large_docs() {
        let mut big_md = String::from("# Struct String\n\nOverview paragraph.\n\n");
        for i in 1..=220 {
            big_md.push_str(&format!(
                "## Method {i}\n\nDetailed documentation paragraph for method {i} with concrete examples and invariants.\n\n"
            ));
        }
        assert!(big_md.len() > output::DEFAULT_RUN_MAX_OUTPUT_BYTES);

        let mk_out = |kind: &str, filtered: bool, has_ref: bool| shell::RunOutput {
            stdout: big_md.clone(),
            raw_stdout_bytes: None,
            stderr: String::new(),
            exit_code: 0,
            elapsed_ms: 10,
            elapsed_us: 10_000,
            used_builtin: true,
            used_external: false,
            reaped_helpers: 0,
            timed_out: false,
            web_tag: Some("web · cached".into()),
            hint: None,
            source_ref: has_ref.then(|| shell::SourceRef {
                url: "https://doc.rust-lang.org/std/string/struct.String.html".into(),
                cache_path: None,
                kind: kind.into(),
                query: None,
                keep_links: false,
                filtered,
            }),
            web_raw_bytes: big_md.len(),
            web_hits: 1,
            web_cached_hits: 1,
        };

        // 1. Default CLI `fetch <url>` produces the compact structural map (matching MCP `run`).
        let mut default_out = mk_out("md", false, true);
        let raw_b = apply_cli_fetch_digest(&mut default_out);
        assert_eq!(raw_b, big_md.len());
        assert!(default_out.stdout.len() <= output::DEFAULT_RUN_MAX_OUTPUT_BYTES);
        assert!(
            default_out.stdout.contains("--- map (") && default_out.stdout.contains("[jump:"),
            "expected structural map, got:\n{}",
            &default_out.stdout[..default_out.stdout.len().min(600)]
        );

        // 2. `--raw` (`kind == "raw"`) prints raw body without smart digest.
        let mut raw_out = mk_out("raw", false, true);
        apply_cli_fetch_digest(&mut raw_out);
        assert_eq!(raw_out.stdout, big_md);

        // 3. Explicit `--max-chars 0` / `--lines` / `--section` (`filtered == true`) stays verbatim.
        let mut filtered_out = mk_out("md", true, true);
        apply_cli_fetch_digest(&mut filtered_out);
        assert_eq!(filtered_out.stdout, big_md);

        // 4. Piped/redirected fetch (`source_ref == None`) stays verbatim.
        let mut piped_out = mk_out("md", false, false);
        apply_cli_fetch_digest(&mut piped_out);
        assert_eq!(piped_out.stdout, big_md);
    }

    #[tokio::test]
    async fn cli_wyldsh_root_does_not_silently_rebase_out_of_root_or_subdir_cwd() {
        let base = std::env::temp_dir().join(format!(
            "wyldsh_issue47_cli_cwd_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let root = base.join("root");
        let sub = root.join("sub");
        let deep = sub.join("deep");
        let outside = base.join("outside");
        std::fs::create_dir_all(&deep).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(root.join("rootfile.txt"), "r").unwrap();
        std::fs::write(sub.join("subfile.txt"), "s").unwrap();
        std::fs::write(outside.join("out.txt"), "o").unwrap();

        let canon_root = shell::canonicalize_clean(&root).unwrap();
        let canon_sub = shell::canonicalize_clean(&sub).unwrap();

        // 1. Issue #47: caller's process cwd is `base` (outside WYLDSH_ROOT) and `--cwd` is omitted.
        // Effective CLI cwd stays `base`, so `rm -rf root` / `rm -rf outside` fail closed with exit 1
        // instead of silently rebasing into `root` and returning exit 0 on ENOENT.
        let cwd_outside = resolve_cli_effective_cwd_from(None, Some(&canon_root), &base);
        for cmd in ["rm -rf root", "rm -rf outside"] {
            let out = shell::run_cli_command_with_root(
                cmd,
                cwd_outside.as_deref(),
                None,
                Some(&canon_root),
            )
            .await
            .unwrap();
            assert_eq!(out.exit_code, 1, "{cmd}: stdout={} stderr={}", out.stdout, out.stderr);
            assert!(
                out.stderr.contains("[blocked by --root:") && out.stderr.contains("escapes allowed root"),
                "{cmd}: stderr={}",
                out.stderr
            );
        }
        assert!(root.join("rootfile.txt").is_file());
        assert!(outside.join("out.txt").is_file());

        // 2. Caller's process cwd is `root/sub` (inside WYLDSH_ROOT): stays in `root/sub`, does not jump up to `root`.
        let cwd_sub = resolve_cli_effective_cwd_from(None, Some(&canon_root), &sub);
        let out_pwd = shell::run_cli_command_with_root(
            "pwd",
            cwd_sub.as_deref(),
            None,
            Some(&canon_root),
        )
        .await
        .unwrap();
        assert_eq!(out_pwd.exit_code, 0, "stderr={}", out_pwd.stderr);
        assert!(
            out_pwd
                .stdout
                .trim()
                .eq_ignore_ascii_case(&canon_sub.to_string_lossy()),
            "expected {}, got {}",
            canon_sub.display(),
            out_pwd.stdout
        );

        // 3. Explicit `--cwd` inside root (real OS process cwd stays outside victim tree):
        //    all four matrix cases from Issue #47 return exit 1 and name operand + root.
        let cwd_root = resolve_cli_effective_cwd_from(Some("root"), Some(&canon_root), &base);
        let r1 = shell::run_cli_command_with_root(
            "cd sub && rm -rf ..",
            cwd_root.as_deref(),
            None,
            Some(&canon_root),
        )
        .await
        .unwrap();
        assert_eq!(r1.exit_code, 1);
        assert!(root.join("rootfile.txt").is_file());

        let r2 = shell::run_cli_command_with_root(
            "cd sub/deep && rm -rf ..",
            cwd_root.as_deref(),
            None,
            Some(&canon_root),
        )
        .await
        .unwrap();
        assert_eq!(r2.exit_code, 1);
        assert!(sub.join("subfile.txt").is_file());

        let r3 = shell::run_cli_command_with_root(
            &format!("rm -rf '{}'", canon_root.display()),
            cwd_root.as_deref(),
            None,
            Some(&canon_root),
        )
        .await
        .unwrap();
        assert_eq!(r3.exit_code, 1);
        assert!(
            r3.stderr.contains("[blocked by --root: cannot delete root directory")
                && r3.stderr.contains(&canon_root.to_string_lossy().to_string()),
            "stderr={}",
            r3.stderr
        );
        assert!(root.join("rootfile.txt").is_file());

        let r4 = shell::run_cli_command_with_root(
            "rm -rf ../outside",
            cwd_root.as_deref(),
            None,
            Some(&canon_root),
        )
        .await
        .unwrap();
        assert_eq!(r4.exit_code, 1);
        assert!(
            r4.stderr.contains("[blocked by --root: '../outside' escapes allowed root")
                && r4.stderr.contains(&canon_root.to_string_lossy().to_string()),
            "stderr={}",
            r4.stderr
        );
        assert!(outside.join("out.txt").is_file());

        // 4. `mv` also refuses moving the root directory itself
        let r_mv_root = shell::run_cli_command_with_root(
            &format!("mv '{}' sub/moved", canon_root.display()),
            cwd_root.as_deref(),
            None,
            Some(&canon_root),
        )
        .await
        .unwrap();
        assert_eq!(r_mv_root.exit_code, 1);
        assert!(
            r_mv_root.stderr.contains("[blocked by --root: cannot move root directory"),
            "stderr={}",
            r_mv_root.stderr
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn cli_run_preserves_raw_binary_stdout_when_redirected_and_keeps_utf16_and_gbk_text() {
        let base = std::env::temp_dir().join(format!(
            "wyldsh_issue48_bin_cli_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&base).unwrap();
        let cwd = base.to_string_lossy().into_owned();

        // 256-byte binary fixture (0x00..=0xFF)
        let bin: Vec<u8> = (0u8..=255u8).collect();
        std::fs::write(base.join("bin.dat"), &bin).unwrap();

        // UTF-16LE BOM text fixture ("Hi\n") — must still decode as text, NOT pass raw UTF-16
        let utf16 = vec![0xFF, 0xFE, b'H', 0x00, b'i', 0x00, b'\n', 0x00];
        std::fs::write(base.join("utf16.txt"), &utf16).unwrap();

        // 1. Direct built-in fast path (`cat bin.dat`)
        let out_direct = shell::run_cli_command_with_root("cat bin.dat", Some(&cwd), None, None)
            .await
            .unwrap();
        assert_eq!(out_direct.exit_code, 0);
        assert_eq!(out_direct.raw_stdout_bytes.as_deref(), Some(bin.as_slice()));
        let (mut so_redir, mut se_redir) = (Vec::new(), Vec::new());
        write_cli_run_output(&out_direct, false, false, false, &mut so_redir, &mut se_redir)
            .unwrap();
        assert_eq!(so_redir, bin);
        // Interactive TTY still writes UTF-8 text (lossy) rather than raw NUL/control bytes
        let (mut so_tty, mut se_tty) = (Vec::new(), Vec::new());
        write_cli_run_output(&out_direct, true, true, true, &mut so_tty, &mut se_tty).unwrap();
        assert_eq!(so_tty, out_direct.stdout.as_bytes());

        // 2. Deno shell path (`cat bin.dat; true`)
        let out_deno =
            shell::run_cli_command_with_root("cat bin.dat; true", Some(&cwd), None, None)
                .await
                .unwrap();
        assert_eq!(out_deno.exit_code, 0);
        assert_eq!(out_deno.raw_stdout_bytes.as_deref(), Some(bin.as_slice()));

        // 3. Inside-wyldsh redirect (`cat bin.dat > copy.dat`) stays byte-identical
        let out_in =
            shell::run_cli_command_with_root("cat bin.dat > copy.dat", Some(&cwd), None, None)
                .await
                .unwrap();
        assert_eq!(out_in.exit_code, 0);
        assert_eq!(std::fs::read(base.join("copy.dat")).unwrap(), bin);

        // 4. UTF-16LE BOM text still decodes to UTF-8 (not treated as binary)
        let out_u16 = shell::run_cli_command_with_root("cat utf16.txt", Some(&cwd), None, None)
            .await
            .unwrap();
        assert_eq!(out_u16.exit_code, 0);
        assert!(out_u16.raw_stdout_bytes.is_none());
        assert_eq!(out_u16.stdout, "Hi\n");

        // 5. MCP path (`run_command`, ephemeral=false) does NOT populate raw_stdout_bytes
        let out_mcp = shell::run_command("cat bin.dat", Some(&cwd), None)
            .await
            .unwrap();
        assert_eq!(out_mcp.exit_code, 0);
        assert!(out_mcp.raw_stdout_bytes.is_none());

        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn mcp_server_survives_issue50_deep_shell_and_jq_inputs() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

        let metrics_file = std::env::temp_dir().join(format!(
            "wyldsh_mcp_issue50_{}.jsonl",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&metrics_file);
        let mcp = WyldshMcp::with_metrics_path(None, metrics_file.clone());
        let writer = mcp.metrics_writer();

        let (server_io, client_io) = tokio::io::duplex(256 * 1024);
        let server_task = tokio::spawn(async move {
            let svc = mcp.serve(server_io).await.unwrap();
            let _ = svc.waiting().await;
        });

        let (r, mut w) = tokio::io::split(client_io);
        let mut reader = BufReader::new(r);

        let and_300 = format!("{}true", "true && ".repeat(300));
        let sub_150 = format!("{}echo x{}", "(".repeat(150), ")".repeat(150));
        let jq_13k = format!("jq -n '{}'", vec!["1"; 13_001].join("+"));

        let msgs = vec![
            serde_json::json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"0"}}}),
            serde_json::json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
            serde_json::json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"run","arguments":{"cmd":"echo alive"}}}),
            serde_json::json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"run","arguments":{"cmd":and_300}}}),
            serde_json::json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"run","arguments":{"cmd":sub_150}}}),
            serde_json::json!({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"run","arguments":{"cmd":jq_13k}}}),
            serde_json::json!({"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"run","arguments":{"cmd":"echo alive"}}}),
        ];
        for m in msgs {
            let line = serde_json::to_string(&m).unwrap();
            w.write_all(line.as_bytes()).await.unwrap();
            w.write_all(b"\n").await.unwrap();
        }
        w.flush().await.unwrap();

        let mut resps = Vec::new();
        for _ in 0..6 {
            let mut line = String::new();
            let n = reader.read_line(&mut line).await.unwrap();
            assert!(n > 0, "MCP server exited prematurely");
            let v: serde_json::Value = serde_json::from_str(&line).unwrap();
            resps.push(v);
        }

        let r2 = resps.iter().find(|v| v["id"] == 2).unwrap();
        assert!(r2["result"]["content"][0]["text"].as_str().unwrap().contains("alive"));

        for id in [3, 4] {
            let r_bad = resps.iter().find(|v| v["id"] == id).unwrap();
            assert_eq!(r_bad["result"]["isError"], true, "id={id}: {r_bad}");
            let text = r_bad["result"]["content"][0]["text"].as_str().unwrap();
            assert!(text.contains("shell parse error"), "id={id}: {text}");
        }

        let r5 = resps.iter().find(|v| v["id"] == 5).unwrap();
        let text5 = r5["result"]["content"][0]["text"].as_str().unwrap();
        assert!(text5.contains("maximum depth"), "id=5: {text5}");

        let r6 = resps.iter().find(|v| v["id"] == 6).unwrap();
        assert_ne!(r6["result"]["isError"], true, "id=6: {r6}");
        assert!(r6["result"]["content"][0]["text"].as_str().unwrap().contains("alive"));

        drop(w);
        drop(reader);
        server_task.await.unwrap();
        writer.shutdown();
        let _ = std::fs::remove_file(&metrics_file);
        let _ = std::fs::remove_file(metrics_file.with_extension("jsonl.lock"));
    }

    async fn run_mcp_client_attribution_test(
        tag: &str,
        msgs: &[&str],
    ) -> (Vec<serde_json::Value>, Vec<metrics::MetricEvent>) {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

        let metrics_file = std::env::temp_dir().join(format!(
            "wyldsh_mcp_client_attr_{tag}_{}.jsonl",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&metrics_file);
        let mcp = WyldshMcp::with_metrics_path(None, metrics_file.clone());
        let writer = mcp.metrics_writer();

        let (server_io, client_io) = tokio::io::duplex(64 * 1024);
        let server_task = tokio::spawn(async move {
            let svc = mcp.serve(server_io).await.unwrap();
            let _ = svc.waiting().await;
        });

        let (r, mut w) = tokio::io::split(client_io);
        let mut reader = BufReader::new(r);

        let mut resps = Vec::new();
        for m in msgs {
            let req: serde_json::Value = serde_json::from_str(m).unwrap();
            w.write_all(m.as_bytes()).await.unwrap();
            w.write_all(b"\n").await.unwrap();
            w.flush().await.unwrap();
            if !req["id"].is_null() {
                let mut line = String::new();
                let n = reader.read_line(&mut line).await.unwrap();
                assert!(n > 0, "MCP server exited before sending response for {m}");
                let v: serde_json::Value = serde_json::from_str(&line).unwrap();
                resps.push(v);
            }
        }

        drop(w);
        drop(reader);
        server_task.await.unwrap();
        writer.shutdown();

        let recorded = metrics::read_events_from_path(&metrics_file);
        let _ = std::fs::remove_file(&metrics_file);
        let _ = std::fs::remove_file(metrics_file.with_extension("jsonl.lock"));
        (resps, recorded)
    }

    #[tokio::test]
    async fn mcp_distinguishes_no_match_from_command_failure() {
        let msgs = [
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}"#,
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"run","arguments":{"cmd":"echo a | rg z"}}}"#,
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"run","arguments":{"cmd":"echo a | rg '('"}}}"#,
            r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"run_batch","arguments":{"cmds":["test a = b","echo a | grep z"]}}}"#,
            r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"run_batch","arguments":{"cmds":["false","test a = b"]}}}"#,
            r#"{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"run_batch","arguments":{"cmds":["false","echo a | rg '('"]}}}"#,
        ];
        let (responses, _) = run_mcp_client_attribution_test("no_match", &msgs).await;
        for (response, error) in responses[1..].iter().zip([false, true, false, false, true]) {
            assert_eq!(response["result"]["isError"] == true, error, "{response}");
        }
        let body = |i: usize| responses[i]["result"]["content"][0]["text"].as_str().unwrap();
        assert!(body(1).contains("exit 1"));
        assert!(!body(3).contains("failed"));
        assert!(body(4).contains("1 failed"));
    }

    #[tokio::test]
    async fn mcp_2026_07_28_inline_client_info_attributes_all_tools_without_initialize() {
        let msgs = [
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"run","arguments":{"cmd":"echo hi"},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{},"io.modelcontextprotocol/clientInfo":{"name":"codex-mcp-client","title":"Codex","version":"0.174.0"}}}}"#,
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"run_batch","arguments":{"cmds":["echo batch"]},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{},"io.modelcontextprotocol/clientInfo":{"name":"desktop-app","title":"Codex Desktop","version":"0.174.0"}}}}"#,
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"session","arguments":{"action":"list"},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}"#,
            r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"run","arguments":{"cmd":"echo switched"},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{},"io.modelcontextprotocol/clientInfo":{"name":"cursor-vscode","version":"1.0"}}}}"#,
        ];

        let (resps, recorded) =
            run_mcp_client_attribution_test("inline_2026_07_28", &msgs).await;
        for r in &resps {
            assert!(r["error"].is_null(), "unexpected JSON-RPC error: {r}");
            assert_ne!(r["result"]["isError"], true, "unexpected tool error: {r}");
        }

        let clients: Vec<&str> = recorded.iter().map(|e| e.client.as_str()).collect();
        assert_eq!(clients, vec!["codex", "codex", "codex", "cursor"]);
    }

    #[tokio::test]
    async fn mcp_2026_07_28_discover_and_list_tools_cache_client_info_for_later_calls() {
        let msgs = [
            r#"{"jsonrpc":"2.0","id":1,"method":"server/discover","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{},"io.modelcontextprotocol/clientInfo":{"name":"claude-code","version":"2.0"}}}}"#,
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}"#,
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"run","arguments":{"cmd":"echo cached"},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}"#,
        ];

        let (resps, recorded) =
            run_mcp_client_attribution_test("discover_cache_2026_07_28", &msgs).await;
        for r in &resps {
            assert!(r["error"].is_null(), "unexpected JSON-RPC error: {r}");
        }
        let tools = resps[1]["result"]["tools"].as_array().unwrap();
        assert_eq!(tools.len(), 3);
        for tool in tools {
            assert_eq!(tool["_meta"]["anthropic/alwaysLoad"], true);
        }
        assert_eq!(recorded.len(), 1);
        assert_eq!(recorded[0].client, "claude-code");

        // Also verify `tools/list` alone caches `clientInfo` for later calls that omit it.
        let list_msgs = [
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{},"io.modelcontextprotocol/clientInfo":{"name":"desktop-app","title":"Codex Desktop","version":"1.0"}}}}"#,
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"run","arguments":{"cmd":"echo list-cached"},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}"#,
        ];
        let (list_resps, list_recorded) =
            run_mcp_client_attribution_test("list_cache_2026_07_28", &list_msgs).await;
        for r in &list_resps {
            assert!(r["error"].is_null(), "unexpected JSON-RPC error: {r}");
        }
        assert_eq!(list_recorded.len(), 1);
        assert_eq!(list_recorded[0].client, "codex");
    }

    #[tokio::test]
    async fn mcp_legacy_initialize_uses_client_info_title_fallback() {
        let msgs = [
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"desktop-app","title":"Codex Desktop","version":"1.0"}}}"#,
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"run","arguments":{"cmd":"echo legacy"}}}"#,
        ];

        let (resps, recorded) = run_mcp_client_attribution_test("legacy_title", &msgs).await;
        for r in &resps {
            assert!(r["error"].is_null(), "unexpected JSON-RPC error: {r}");
        }
        let run_resp = resps.iter().find(|r| r["id"] == 2).unwrap();
        assert_ne!(run_resp["result"]["isError"], true, "unexpected tool error: {run_resp}");

        assert_eq!(recorded.len(), 1);
        assert_eq!(recorded[0].client, "codex");
    }

    #[test]
    fn explicit_client_from_info_prefers_name_then_title() {
        let info = |v: serde_json::Value| -> rmcp::model::Implementation {
            serde_json::from_value(v).unwrap()
        };
        let name_and_title =
            info(serde_json::json!({"name":"cursor-vscode","title":"Codex","version":"1"}));
        assert_eq!(explicit_client_from_info(&name_and_title).as_deref(), Some("cursor"));
        let title_only =
            info(serde_json::json!({"name":"desktop-app","title":"Codex Desktop","version":"1"}));
        assert_eq!(explicit_client_from_info(&title_only).as_deref(), Some("codex"));
        let unknown = info(serde_json::json!({"name":"desktop-app","title":"App","version":"1"}));
        assert_eq!(explicit_client_from_info(&unknown), None);
        let no_title = info(serde_json::json!({"name":"mcp-client","version":"1"}));
        assert_eq!(explicit_client_from_info(&no_title), None);
    }

    #[tokio::test]
    async fn mcp_host_negotiated_mtu_caps_antigravity_and_unknown_at_8800_and_large_hosts_at_16384() {
        let dir = std::env::temp_dir().join(format!(
            "wyldsh_mcp_mtu_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let file_a = dir.join("big.rs");
        let file_b = dir.join("tail.rs");
        let mut content_a = String::new();
        for i in 1..=350 {
            content_a.push_str(&format!(
                "pub fn func_{i:03}() -> &'static str {{ \"warning: error: sample_line_payload_{i:03}\" }}\n"
            ));
        }
        assert!(content_a.len() > 20_000);
        let content_b: String = (1..=40)
            .map(|i| format!("pub const B_{i:02}: usize = {i};\n"))
            .collect();
        std::fs::write(&file_a, &content_a).unwrap();
        std::fs::write(&file_b, &content_b).unwrap();

        let cwd_str = dir.to_string_lossy().replace('\\', "/");
        let call_arg = |cmd: &str, max_b: Option<usize>| -> serde_json::Value {
            let mut obj = serde_json::json!({
                "cmd": cmd,
                "cwd": cwd_str,
                "compact": false,
            });
            if let Some(m) = max_b {
                obj["max_output_bytes"] = serde_json::json!(m);
            }
            obj
        };

        let cleanup_spill = |text: &str| {
            for marker in ["file: ", "full output saved to: "] {
                if let Some(pos) = text.rfind(marker) {
                    let rest = &text[pos + marker.len()..];
                    let end = rest.find([']', '\n']).unwrap_or(rest.len());
                    let raw = rest[..end].trim();
                    let path = raw.split(" — ").next().unwrap_or(raw).trim();
                    let _ = std::fs::remove_file(path);
                }
            }
        };

        // 1. Antigravity: `run` defaults to <= 8,800 B with lossless slice + multi-target cursor;
        //    explicit `max_output_bytes: 0` is honored; `session` inherits <= 8,800 B MTU.
        let agy_msgs = [
            serde_json::json!({
                "jsonrpc": "2.0", "id": 1, "method": "initialize",
                "params": {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "antigravity", "version": "2.0"}}
            }).to_string(),
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#.to_string(),
            serde_json::json!({
                "jsonrpc": "2.0", "id": 2, "method": "tools/call",
                "params": {"name": "run", "arguments": call_arg("slice big.rs:1-350 tail.rs:1-40", None)}
            }).to_string(),
            serde_json::json!({
                "jsonrpc": "2.0", "id": 3, "method": "tools/call",
                "params": {"name": "run", "arguments": call_arg("slice big.rs:1-350", Some(0))}
            }).to_string(),
            serde_json::json!({
                "jsonrpc": "2.0", "id": 4, "method": "tools/call",
                "params": {"name": "session", "arguments": {
                    "action": "start",
                    "cmd": "cmd /c type big.rs",
                    "cwd": cwd_str,
                    "wait_for": "func_350",
                    "timeout_ms": 5000
                }}
            }).to_string(),
        ];
        let agy_refs: Vec<&str> = agy_msgs.iter().map(String::as_str).collect();
        let (agy_resps, _) = run_mcp_client_attribution_test("mtu_agy", &agy_refs).await;

        let r2_text = agy_resps.iter().find(|r| r["id"] == 2).unwrap()["result"]["content"][0]["text"]
            .as_str()
            .unwrap();
        cleanup_spill(r2_text);
        assert!(
            r2_text.len() <= output::ANTIGRAVITY_RUN_MTU_BYTES,
            "antigravity run exceeded 7500B: {}",
            r2_text.len()
        );
        assert!(!r2_text.contains("middle anchors"), "{r2_text}");
        assert!(!r2_text.contains("[build/test log"), "{r2_text}");
        assert!(
            r2_text.contains("continue: slice big.rs:") && r2_text.contains("tail.rs:1-40"),
            "missing multi-target cursor:\n{r2_text}"
        );

        let r3_text = agy_resps.iter().find(|r| r["id"] == 3).unwrap()["result"]["content"][0]["text"]
            .as_str()
            .unwrap();
        assert!(
            r3_text.len() > 20_000,
            "explicit max_output_bytes=0 was not honored: {}",
            r3_text.len()
        );

        let r4_text = agy_resps.iter().find(|r| r["id"] == 4).unwrap()["result"]["content"][0]["text"]
            .as_str()
            .unwrap();
        cleanup_spill(r4_text);
        assert!(
            r4_text.len() <= output::ANTIGRAVITY_RUN_MTU_BYTES,
            "antigravity session exceeded 7500B: {}",
            r4_text.len()
        );

        // 2. Unknown/unidentified client defaults conservatively to <= 8,800 B.
        let unk_msgs = [
            serde_json::json!({
                "jsonrpc": "2.0", "id": 1, "method": "initialize",
                "params": {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "mystery-ide", "version": "1.0"}}
            }).to_string(),
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#.to_string(),
            serde_json::json!({
                "jsonrpc": "2.0", "id": 2, "method": "tools/call",
                "params": {"name": "run", "arguments": call_arg("slice big.rs:1-350", None)}
            }).to_string(),
        ];
        let unk_refs: Vec<&str> = unk_msgs.iter().map(String::as_str).collect();
        let (unk_resps, _) = run_mcp_client_attribution_test("mtu_unknown", &unk_refs).await;
        let unk_text = unk_resps.iter().find(|r| r["id"] == 2).unwrap()["result"]["content"][0]["text"]
            .as_str()
            .unwrap();
        cleanup_spill(unk_text);
        assert!(
            unk_text.len() <= output::DEFAULT_CONSERVATIVE_MCP_MTU_BYTES,
            "unknown client exceeded conservative 8800B MTU: {}",
            unk_text.len()
        );

        // 3. Confirmed large-window hosts (Claude Code / Codex / Cursor) get 16,384 B MTU.
        //    A ~12 KB slice passes through intact without truncating at 8,800 B.
        for (tag, client_name) in [
            ("mtu_claude", "claude-code"),
            ("mtu_codex", "codex-mcp-client"),
            ("mtu_cursor", "cursor-vscode"),
        ] {
            let large_msgs = [
                serde_json::json!({
                    "jsonrpc": "2.0", "id": 1, "method": "initialize",
                    "params": {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": client_name, "version": "1.0"}}
                }).to_string(),
                r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#.to_string(),
                serde_json::json!({
                    "jsonrpc": "2.0", "id": 2, "method": "tools/call",
                    "params": {"name": "run", "arguments": call_arg("slice big.rs:1-140", None)}
                }).to_string(),
            ];
            let refs: Vec<&str> = large_msgs.iter().map(String::as_str).collect();
            let (resps, _) = run_mcp_client_attribution_test(tag, &refs).await;
            let text = resps.iter().find(|r| r["id"] == 2).unwrap()["result"]["content"][0]["text"]
                .as_str()
                .unwrap();
            assert!(
                text.len() > 10_000 && text.len() <= output::DEFAULT_RUN_MAX_OUTPUT_BYTES,
                "{client_name} expected 10..16KB intact slice, got {}B",
                text.len()
            );
            assert!(!text.contains("truncated at L"), "{client_name} unexpectedly truncated at 8.8KB");
            assert!(text.contains("140: pub fn func_140"));
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn mcp_run_batch_reserve_output_bytes_issue109() {
        let dir = std::env::temp_dir().join(format!(
            "wyldsh-issue109-mcp-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let mut sample = String::from("func(test)\n");
        for i in 1..=100 {
            sample.push_str(&format!(
                "line{i:03} example data 012345678901234567890123456789\n"
            ));
        }
        std::fs::write(dir.join("sample.txt"), &sample).unwrap();

        let cleanup_batch_spill = |text: &str| {
            for marker in ["file: ", "full batch saved to: "] {
                if let Some(idx) = text.rfind(marker) {
                    let rest = &text[idx + marker.len()..];
                    let end = rest.find([']', '\n']).unwrap_or(rest.len());
                    let _ = std::fs::remove_file(rest[..end].trim());
                }
            }
        };

        let cwd_str = dir.to_string_lossy().to_string();
        let msgs = [
            serde_json::json!({
                "jsonrpc": "2.0", "id": 1, "method": "initialize",
                "params": {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "codex-mcp-client", "version": "1.0"}}
            })
            .to_string(),
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#.to_string(),
            serde_json::json!({
                "jsonrpc": "2.0", "id": 2, "method": "tools/call",
                "params": {
                    "name": "run_batch",
                    "arguments": {
                        "cwd": cwd_str,
                        "compact": false,
                        "max_output_bytes": 1500,
                        "jobs": [
                            {"cmd": "slice sample.txt:1-12", "reserve_output_bytes": 900},
                            {"cmd": "slice sample.txt:13-75"}
                        ]
                    }
                }
            })
            .to_string(),
        ];
        let refs: Vec<&str> = msgs.iter().map(String::as_str).collect();
        let (resps, _) = run_mcp_client_attribution_test("issue109_batch_reserve", &refs).await;
        let text = resps
            .iter()
            .find(|r| r["id"] == 2)
            .unwrap()["result"]["content"][0]["text"]
            .as_str()
            .unwrap();
        cleanup_batch_spill(text);

        assert!(
            text.len() <= 1500,
            "run_batch response exceeded 1500B ({}B):\n{text}",
            text.len()
        );
        assert!(text.contains("1: func(test)"), "{text}");
        assert!(
            text.contains("12: line011 example data 012345678901234567890123456789"),
            "reserved first slice lost its last lines:\n{text}"
        );
        let job2_pos = text
            .find("=== [2] slice sample.txt:13-75 ===")
            .expect("missing job 2 header");
        assert!(
            !text[..job2_pos].contains("[truncated"),
            "reserved job 1 should not truncate:\n{}",
            &text[..job2_pos]
        );
        assert!(
            text[job2_pos..].contains("13: line012"),
            "job 2 lost inline preview:\n{}",
            &text[job2_pos..]
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn mcp_server_instructions_accurately_describe_powershell_support() {
        let server = WyldshMcp::with_metrics_path(
            None,
            std::env::temp_dir().join(format!("wyldsh_info_test_{}.jsonl", std::process::id())),
        );
        let info = ServerHandler::get_info(&server);
        let instr = info.instructions.as_deref().unwrap_or("");
        assert!(
            !instr.contains("or PowerShell cmdlets"),
            "instructions should no longer claim PowerShell cmdlets are unsupported: {instr}"
        );
        assert!(
            instr.contains("PowerShell") && instr.contains("ps:"),
            "instructions should mention warm PowerShell / ps: support: {instr}"
        );
    }

    #[test]
    fn env_compat_prefers_wyldsh_and_falls_back_to_fastsh() {
        let p = "WYLDSH_UNIT_COMPAT_TEST_PRIMARY";
        let l = "FASTSH_UNIT_COMPAT_TEST_LEGACY";
        std::env::remove_var(p);
        std::env::remove_var(l);
        assert!(matches!(env_var_compat(p, l), Err(std::env::VarError::NotPresent)));
        assert!(!env_flag_compat(p, l));

        std::env::set_var(l, "1");
        assert_eq!(env_var_compat(p, l).as_deref(), Ok("1"));
        assert!(env_flag_compat(p, l));

        std::env::set_var(p, "0");
        assert_eq!(env_var_compat(p, l).as_deref(), Ok("0"));
        assert!(!env_flag_compat(p, l));

        std::env::remove_var(p);
        std::env::remove_var(l);
    }

    #[tokio::test]
    async fn mcp_antigravity_batch_mtu_and_sequential_read_chain_tip() {
        let dir = std::env::temp_dir().join(format!("wyldsh_mcp_seq_mtu_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let big = (1..=300)
            .map(|i| format!("line_{i:04}: payload_content_for_batch_mtu_cap_verification\n"))
            .collect::<String>();
        std::fs::write(dir.join("big.txt"), &big).unwrap();
        std::fs::write(dir.join("small.txt"), "alpha\nbeta\n").unwrap();
        let cwd = dir.to_string_lossy().into_owned();

        let msgs = [
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"antigravity","version":"2.0"}}}"#.to_string(),
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#.to_string(),
            serde_json::json!({
                "jsonrpc": "2.0", "id": 2, "method": "tools/call",
                "params": {"name": "run", "arguments": {"cmd": "cat small.txt", "cwd": cwd}}
            }).to_string(),
            serde_json::json!({
                "jsonrpc": "2.0", "id": 3, "method": "tools/call",
                "params": {"name": "run", "arguments": {"cmd": "rg alpha small.txt", "cwd": cwd}}
            }).to_string(),
            serde_json::json!({
                "jsonrpc": "2.0", "id": 4, "method": "tools/call",
                "params": {"name": "run_batch", "arguments": {"cwd": cwd, "cmds": ["cat big.txt", "cat small.txt"]}}
            }).to_string(),
            serde_json::json!({
                "jsonrpc": "2.0", "id": 5, "method": "tools/call",
                "params": {"name": "run", "arguments": {"cmd": "cat small.txt", "cwd": cwd}}
            }).to_string(),
        ];
        let refs: Vec<&str> = msgs.iter().map(String::as_str).collect();
        let (resps, recorded) = run_mcp_client_attribution_test("agy_seq_batch", &refs).await;

        let text = |id: i64| -> &str {
            resps.iter().find(|r| r["id"] == id).unwrap()["result"]["content"][0]["text"]
                .as_str()
                .unwrap()
        };
        let t2 = text(2);
        let t3 = text(3);
        let t4 = text(4);
        let t5 = text(5);

        // Clean up any spill file emitted by run_batch.
        for line in t4.lines() {
            if let Some(p) = line.split("wyldsh-out-").nth(1) {
                if let Some(end) = p.find(".txt") {
                    let name = format!("wyldsh-out-{}.txt", &p[..end]);
                    let _ = std::fs::remove_file(std::env::temp_dir().join(name));
                }
            }
        }

        assert!(!t2.contains(seq_tracker::SEQUENTIAL_BATCH_TIP), "1st run should not tip: {t2}");
        assert!(t3.contains(seq_tracker::SEQUENTIAL_BATCH_TIP), "2nd consecutive read run should tip: {t3}");
        assert!(
            t4.len() <= output::ANTIGRAVITY_BATCH_MTU_BYTES,
            "antigravity run_batch exceeded 7200B: {}",
            t4.len()
        );
        assert!(!t5.contains(seq_tracker::SEQUENTIAL_BATCH_TIP), "run_batch should reset chain: {t5}");

        assert_eq!(recorded.len(), 4);
        assert!(!recorded[0].sequential_chain);
        assert!(recorded[1].sequential_chain);
        assert!(!recorded[2].sequential_chain);
        assert!(!recorded[3].sequential_chain);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn mcp_metrics_separate_request_cancellation_from_deadlines() {
        use tokio::io::AsyncWriteExt;
        let path = std::env::temp_dir().join(format!("wyldsh_cancel_{}.jsonl", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let mcp = WyldshMcp::with_metrics_path(None, path.clone());
        let writer = mcp.metrics_writer();
        let (server_io, mut client_io) = tokio::io::duplex(64 * 1024);
        let server = tokio::spawn(async move {
            let svc = mcp.serve(server_io).await.unwrap();
            let _ = svc.waiting().await;
        });
        for message in [
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}"#,
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"run","arguments":{"cmd":"sleep 10"}}}"#,
            r#"{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":2}}"#,
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"run","arguments":{"cmd":"sleep 1","timeout_ms":0}}}"#,
        ] {
            client_io.write_all(message.as_bytes()).await.unwrap();
            client_io.write_all(b"\n").await.unwrap();
        }
        // rmcp suppresses replies to cancelled calls. Keep the transport open
        // until both records are written so EOF cannot trigger cancellation.
        let records = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                let records = metrics::read_events_from_path(&path);
                if records.len() >= 2 {
                    break records;
                }
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap();
        drop(client_io);
        server.await.unwrap();
        writer.shutdown();
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(path.with_extension("jsonl.lock"));
        assert_eq!(records.len(), 2);
        assert!(records.iter().any(|e| e.cancelled && e.timed_out == 0));
        assert!(records.iter().any(|e| !e.cancelled && e.timed_out == 1));
    }

    #[tokio::test]
    async fn mcp_long_call_sends_progress_only_when_asked() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

        let metrics_file = std::env::temp_dir().join(format!(
            "wyldsh_mcp_progress_{}.jsonl",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&metrics_file);
        let mcp = WyldshMcp::with_metrics_path(None, metrics_file.clone());
        let writer = mcp.metrics_writer();

        let (server_io, client_io) = tokio::io::duplex(64 * 1024);
        let server_task = tokio::spawn(async move {
            let svc = mcp.serve(server_io).await.unwrap();
            let _ = svc.waiting().await;
        });
        let (r, mut w) = tokio::io::split(client_io);
        let mut reader = BufReader::new(r);

        let msgs = [
            serde_json::json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"0"}}}),
            serde_json::json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
            serde_json::json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"run","arguments":{"cmd":"sleep 1"},"_meta":{"progressToken":"run-1"}}}),
            serde_json::json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"run_batch","arguments":{"cmds":["sleep 1"]},"_meta":{"progressToken":7}}}),
            serde_json::json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"run","arguments":{"cmd":"sleep 1"}}}),
        ];
        for m in msgs {
            w.write_all(serde_json::to_string(&m).unwrap().as_bytes())
                .await
                .unwrap();
            w.write_all(b"\n").await.unwrap();
        }
        w.flush().await.unwrap();

        let mut progress_tokens = Vec::new();
        let mut response_ids = std::collections::HashSet::new();
        while response_ids.len() < 4 {
            let mut line = String::new();
            let n = reader.read_line(&mut line).await.unwrap();
            assert!(n > 0, "MCP server exited early");
            let v: serde_json::Value = serde_json::from_str(&line).unwrap();
            if v.get("method").and_then(|m| m.as_str()) == Some("notifications/progress") {
                assert!(v["params"]["progress"].as_f64().unwrap() > 0.0, "{v}");
                progress_tokens.push(v["params"]["progressToken"].clone());
            } else if let Some(id) = v.get("id").and_then(|i| i.as_i64()) {
                response_ids.insert(id);
            }
        }

        drop(w);
        drop(reader);
        let _ = server_task.await;
        writer.shutdown();
        let _ = std::fs::remove_file(&metrics_file);
        let _ = std::fs::remove_file(metrics_file.with_extension("jsonl.lock"));

        assert!(progress_tokens.iter().any(|t| t == "run-1"), "{progress_tokens:?}");
        assert!(progress_tokens.iter().any(|t| t == 7), "{progress_tokens:?}");
        assert!(
            progress_tokens.iter().all(|t| t == "run-1" || t == 7),
            "{progress_tokens:?}"
        );
    }

    #[tokio::test]
    async fn mcp_search_miss_is_not_error_and_wire_budget_guards_antigravity() {
        let dir = std::env::temp_dir().join(format!(
            "wyldsh_mcp_v160_checks_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("a.txt"), "hello world\n").unwrap();
        let quote_heavy = format!("[{}]\n", "\"a\\\\b\",".repeat(1_200));
        std::fs::write(dir.join("quotes.json"), &quote_heavy).unwrap();
        let cwd = dir.to_string_lossy().replace('\\', "/");

        let msgs = [
            serde_json::json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"antigravity","version":"2.0"}}}).to_string(),
            serde_json::json!({"jsonrpc":"2.0","method":"notifications/initialized"}).to_string(),
            serde_json::json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"run","arguments":{"cmd":"rg NEVER_MATCHES_XYZ a.txt","cwd":cwd}}}).to_string(),
            serde_json::json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"run_batch","arguments":{"cmds":["rg NEVER_MATCHES_XYZ a.txt","grep NOPE_123 a.txt"],"cwd":cwd}}}).to_string(),
            serde_json::json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"run","arguments":{"cmd":"rg '[unclosed' a.txt","cwd":cwd}}}).to_string(),
            serde_json::json!({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"run","arguments":{"cmd":"cat quotes.json","cwd":cwd}}}).to_string(),
        ];
        let refs: Vec<&str> = msgs.iter().map(String::as_str).collect();
        let (resps, _) = run_mcp_client_attribution_test("v160_iserror_wire", &refs).await;

        let r2 = resps.iter().find(|r| r["id"] == 2).unwrap();
        assert_ne!(r2["result"]["isError"], true, "{r2}");
        let r3 = resps.iter().find(|r| r["id"] == 3).unwrap();
        assert_ne!(r3["result"]["isError"], true, "{r3}");
        let r4 = resps.iter().find(|r| r["id"] == 4).unwrap();
        assert_eq!(r4["result"]["isError"], true, "{r4}");
        let r5 = resps.iter().find(|r| r["id"] == 5).unwrap();
        let text5 = r5["result"]["content"][0]["text"].as_str().unwrap();
        for marker in ["file: ", "full output saved to: "] {
            if let Some(rest) = text5.rsplit(marker).next().filter(|_| text5.contains(marker)) {
                if let Some(p) = rest.split([']', ' ', '\n']).next() {
                    let _ = std::fs::remove_file(p);
                }
            }
        }
        assert!(
            output::json_escaped_len(text5) <= output::ANTIGRAVITY_MAX_WIRE_BYTES,
            "quote-heavy Antigravity output exceeded wire cap: {}B",
            output::json_escaped_len(text5)
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn prerelease_blocker_regressions_subshell_root_iserror_errorcap_and_session_privacy() {
        let base = std::env::temp_dir().join(format!(
            "wyldsh_subshell_root_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&base);
        let root_dir = base.join("root");
        let outside_dir = base.join("outside");
        std::fs::create_dir_all(&root_dir).unwrap();
        std::fs::create_dir_all(&outside_dir).unwrap();
        let secret = outside_dir.join("secret.txt");
        std::fs::write(&secret, "TOP_SECRET_SUBSHELL_LEAK\n").unwrap();
        let sec_s = secret.to_string_lossy().replace('\\', "/");
        let root_s = root_dir.to_string_lossy().replace('\\', "/");

        for cmd_b in [
            format!("FILE_A='{sec_s}'; (cat) < \"$FILE_A\""),
            format!("export FILE_A='{sec_s}'; (cat) < \"$FILE_A\""),
        ] {
            let jobs = vec![
                BatchJob {
                    id: Some("a".into()),
                    cmd: "echo hello".into(),
                    cwd: Some(root_s.clone()),
                    target: None,
                    timeout_ms: Some(5_000),
                    after: vec![],
                    after_any: vec![],
                    reserve_output_bytes: None,
                },
                BatchJob {
                    id: Some("b".into()),
                    cmd: cmd_b.clone(),
                    cwd: Some(root_s.clone()),
                    target: None,
                    timeout_ms: Some(5_000),
                    after: vec!["a".into()],
                    after_any: vec![],
                    reserve_output_bytes: None,
                },
            ];
            let res = shell::run_batch_with_opts_cancel(jobs, None, Some(&root_dir), false, None, None)
                .await;
            let b_res = &res.results[1];
            match b_res {
                Ok(out) => {
                    assert!(!out.stdout.contains("TOP_SECRET_SUBSHELL_LEAK"));
                    assert_ne!(out.exit_code, 0);
                }
                Err(e) => {
                    assert!(
                        e.contains("blocked by --root") || e.contains("dynamic shell redirection"),
                        "unexpected err for `{cmd_b}`: {e}"
                    );
                }
            }
        }

        let fake_miss = shell::RunOutput {
            stdout: String::new(),
            raw_stdout_bytes: None,
            stderr: String::new(),
            exit_code: 1,
            elapsed_ms: 1,
            elapsed_us: 1000,
            used_builtin: true,
            used_external: false,
            reaped_helpers: 0,
            timed_out: false,
            web_tag: None,
            hint: None,
            source_ref: None,
            web_raw_bytes: 0,
            web_hits: 0,
            web_cached_hits: 0,
        };
        assert!(metrics::is_command_failure("false && grep foo a.txt", &fake_miss));
        assert!(metrics::is_command_failure("grep NEVER a.txt && echo yes", &fake_miss));
        assert!(!metrics::is_command_failure("grep NEVER a.txt", &fake_miss));

        let capped_err = output::cap_strict_envelope("a".repeat(200), 16);
        assert!(capped_err.len() <= 16);
        let big_bs_err = output::cap_strict_envelope("\\".repeat(6_000), 8_800);
        assert!(output::json_escaped_len(&big_bs_err) <= output::ANTIGRAVITY_MAX_WIRE_BYTES);

        let ev = metrics::build_session_event("antigravity", "secretToken123", None, 1, 10, true);
        assert_eq!(ev.ops, vec!["session:unknown".to_string()]);
        let ev_restart = metrics::build_session_event("antigravity", "restart", None, 1, 10, false);
        assert_eq!(ev_restart.ops, vec!["session:restart".to_string()]);

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn default_timeout_policy_protects_antigravity_and_honors_env_override() {
        assert_eq!(
            host_default_timeout_ms("antigravity"),
            Some(ANTIGRAVITY_DEFAULT_TIMEOUT_MS)
        );
        assert_eq!(host_default_timeout_ms("claude-code"), None);
        assert_eq!(host_default_timeout_ms("codex"), None);
        assert_eq!(host_default_timeout_ms("cursor"), None);
        assert_eq!(host_default_timeout_ms("other"), None);

        assert_eq!(parse_default_timeout_env(None), DefaultTimeoutEnv::Unset);
        assert_eq!(parse_default_timeout_env(Some("")), DefaultTimeoutEnv::Unset);
        assert_eq!(
            parse_default_timeout_env(Some("0")),
            DefaultTimeoutEnv::Disabled
        );
        assert_eq!(
            parse_default_timeout_env(Some("120000")),
            DefaultTimeoutEnv::Millis(120_000)
        );
        assert_eq!(
            parse_default_timeout_env(Some(&u64::MAX.to_string())),
            DefaultTimeoutEnv::Millis(shell::MAX_TIMEOUT_MS)
        );

        let mcp_unset = WyldshMcp::new(None).with_default_timeout_env(DefaultTimeoutEnv::Unset);
        assert_eq!(
            mcp_unset.default_timeout_ms_for_client("antigravity"),
            Some(175_000)
        );
        assert_eq!(mcp_unset.default_timeout_ms_for_client("codex"), None);

        let mcp_off = WyldshMcp::new(None).with_default_timeout_env(DefaultTimeoutEnv::Disabled);
        assert_eq!(mcp_off.default_timeout_ms_for_client("antigravity"), None);

        let mcp_custom =
            WyldshMcp::new(None).with_default_timeout_env(DefaultTimeoutEnv::Millis(45_000));
        assert_eq!(
            mcp_custom.default_timeout_ms_for_client("antigravity"),
            Some(45_000)
        );
        assert_eq!(mcp_custom.default_timeout_ms_for_client("codex"), Some(45_000));

        assert_eq!(
            format_default_timeout_guard_hint(175_000),
            "hit default 175s guard; pass a higher timeout_ms or use session"
        );
        assert_eq!(
            format_default_timeout_guard_hint(250),
            "hit default 250ms guard; pass a higher timeout_ms or use session"
        );
    }

    #[tokio::test]
    async fn mcp_default_timeout_guard_applies_to_run_and_shared_batch_budget() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

        let path = std::env::temp_dir().join(format!(
            "wyldsh_default_timeout_guard_{}.jsonl",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        let mcp = WyldshMcp::with_metrics_path(None, path.clone())
            .with_default_timeout_env(DefaultTimeoutEnv::Millis(300));
        let writer = mcp.metrics_writer();
        let (server_io, client_io) = tokio::io::duplex(64 * 1024);
        let server = tokio::spawn(async move {
            let svc = mcp.serve(server_io).await.unwrap();
            let _ = svc.waiting().await;
        });

        let (reader_half, mut writer_half) = tokio::io::split(client_io);
        let mut lines = BufReader::new(reader_half).lines();

        for msg in [
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"antigravity","version":"1"}}}"#,
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
            // 1) run without timeout_ms hits the 300ms default guard cleanly
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"run","arguments":{"cmd":"sleep 5"}}}"#,
            // 2) run with explicit timeout_ms overrides the 300ms guard
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"run","arguments":{"cmd":"sleep 0.45 && echo explicit-ok","timeout_ms":5000}}}"#,
            // 3) run_batch DAG shares the 300ms overall budget across None-timeout jobs
            r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"run_batch","arguments":{"jobs":[{"id":"a","cmd":"sleep 0.15 && echo step-a"},{"id":"b","cmd":"sleep 5","after":["a"]}]}}}"#,
            // 4) explicit timeout_ms: 0 under Antigravity guard still times out immediately without default-guard hint
            r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"run","arguments":{"cmd":"sleep 1","timeout_ms":0}}}"#,
        ] {
            writer_half.write_all(msg.as_bytes()).await.unwrap();
            writer_half.write_all(b"\n").await.unwrap();
        }
        writer_half.flush().await.unwrap();

        let mut replies: std::collections::HashMap<i64, serde_json::Value> =
            std::collections::HashMap::new();
        let batch_t0 = Instant::now();
        while replies.len() < 5 {
            let line = tokio::time::timeout(std::time::Duration::from_secs(10), lines.next_line())
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            let v: serde_json::Value = serde_json::from_str(&line).unwrap();
            if let Some(id) = v.get("id").and_then(|x| x.as_i64()) {
                replies.insert(id, v);
            }
        }
        let total_elapsed = batch_t0.elapsed();
        drop(lines);
        drop(writer_half);
        let _ = server.await;
        writer.shutdown();
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(path.with_extension("jsonl.lock"));

        let r2 = &replies[&2]["result"];
        let t2 = r2["content"][0]["text"].as_str().unwrap_or("");
        assert_eq!(r2["isError"].as_bool(), Some(true), "default guard timeout must set isError: {t2}");
        assert!(t2.contains("timed out"), "expected timed out footer: {t2}");
        assert!(
            t2.contains("hit default 300ms guard; pass a higher timeout_ms or use session"),
            "expected default guard hint: {t2}"
        );

        let r3 = &replies[&3]["result"];
        let t3 = r3["content"][0]["text"].as_str().unwrap_or("");
        assert_ne!(r3["isError"].as_bool(), Some(true), "explicit timeout_ms must override guard: {t3}");
        assert!(t3.contains("explicit-ok"), "expected explicit-ok output: {t3}");

        let r4 = &replies[&4]["result"];
        let t4 = r4["content"][0]["text"].as_str().unwrap_or("");
        assert!(t4.contains("step-a"), "first DAG step should finish within budget: {t4}");
        assert!(
            t4.contains("timed out") && t4.contains("hit default 300ms guard"),
            "second DAG step should hit remaining shared batch budget: {t4}"
        );
        assert!(
            total_elapsed < std::time::Duration::from_secs(4),
            "shared batch budget should not wait for full 5s sleep: {total_elapsed:?}"
        );

        let r5 = &replies[&5]["result"];
        let t5 = r5["content"][0]["text"].as_str().unwrap_or("");
        assert_eq!(r5["isError"].as_bool(), Some(true), "explicit timeout_ms=0 must set isError: {t5}");
        assert!(t5.contains("timed out"), "explicit timeout_ms=0 must time out: {t5}");
        assert!(
            !t5.contains("hit default"),
            "explicit timeout_ms=0 must not emit default guard hint: {t5}"
        );

        // Verify huge env value does not panic in run_batch Instant arithmetic, and Disabled disables Antigravity guard.
        for mode in [
            DefaultTimeoutEnv::Disabled,
            parse_default_timeout_env(Some(&u64::MAX.to_string())),
        ] {
            let p2 = std::env::temp_dir().join(format!(
                "wyldsh_default_timeout_mode_{:?}_{}.jsonl",
                mode,
                std::process::id()
            ));
            let _ = std::fs::remove_file(&p2);
            let mcp2 = WyldshMcp::with_metrics_path(None, p2.clone()).with_default_timeout_env(mode);
            let w2 = mcp2.metrics_writer();
            let (s_io, c_io) = tokio::io::duplex(64 * 1024);
            let srv2 = tokio::spawn(async move {
                let svc = mcp2.serve(s_io).await.unwrap();
                let _ = svc.waiting().await;
            });
            let (rh, mut wh) = tokio::io::split(c_io);
            let mut ls = BufReader::new(rh).lines();
            for m in [
                r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"antigravity","version":"1"}}}"#,
                r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
                r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"run_batch","arguments":{"cmds":["echo ok-batch"]}}}"#,
            ] {
                wh.write_all(m.as_bytes()).await.unwrap();
                wh.write_all(b"\n").await.unwrap();
            }
            wh.flush().await.unwrap();
            let mut got2 = None;
            while got2.is_none() {
                let ln = tokio::time::timeout(std::time::Duration::from_secs(5), ls.next_line())
                    .await
                    .unwrap()
                    .unwrap()
                    .unwrap();
                let v: serde_json::Value = serde_json::from_str(&ln).unwrap();
                if v.get("id").and_then(|x| x.as_i64()) == Some(2) {
                    got2 = Some(v);
                }
            }
            drop(ls);
            drop(wh);
            let _ = srv2.await;
            w2.shutdown();
            let _ = std::fs::remove_file(&p2);
            let _ = std::fs::remove_file(p2.with_extension("jsonl.lock"));
            let txt = got2.unwrap()["result"]["content"][0]["text"]
                .as_str()
                .unwrap_or("")
                .to_string();
            assert!(txt.contains("ok-batch"), "mode {mode:?} batch failed: {txt}");
        }
    }

    #[tokio::test]
    async fn shared_default_timeout_batch_budget_short_circuits_post_deadline_jobs() {
        let dir = std::env::temp_dir().join(format!(
            "wyldsh_shared_batch_deadline_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let marker = dir.join("should_not_exist.txt");
        let cwd = dir.to_string_lossy().into_owned();
        let marker_s = marker.to_string_lossy().replace('\\', "/");

        // 3-stage sequential queue (`max_concurrency = 1`) sharing a 250ms deadline:
        // job 1 sleeps 180ms, job 2 sleeps 3s (hits remaining ~70ms), job 3 must short-circuit
        // with exit 124 and zero side effects without running at all.
        let t0 = Instant::now();
        let deadline = t0.checked_add(Duration::from_millis(250));
        let jobs = vec![
            BatchJob {
                id: None,
                cmd: "sleep 0.18 && echo first-ok".into(),
                cwd: Some(cwd.clone()),
                target: None,
                timeout_ms: None,
                after: vec![],
                after_any: vec![],
                reserve_output_bytes: None,
            },
            BatchJob {
                id: None,
                cmd: "sleep 3 && echo second-never".into(),
                cwd: Some(cwd.clone()),
                target: None,
                timeout_ms: None,
                after: vec![],
                after_any: vec![],
                reserve_output_bytes: None,
            },
            BatchJob {
                id: None,
                cmd: format!("echo side-effect > '{marker_s}'"),
                cwd: Some(cwd.clone()),
                target: None,
                timeout_ms: None,
                after: vec![],
                after_any: vec![],
                reserve_output_bytes: None,
            },
        ];
        let out = shell::run_batch_with_opts_cancel_and_deadline(
            jobs,
            Some(1),
            None,
            false,
            None,
            None,
            deadline,
        )
        .await;
        let elapsed = t0.elapsed();
        assert!(
            elapsed < Duration::from_secs(2),
            "shared 250ms budget should not multiply across 3 jobs: {elapsed:?}"
        );
        let r0 = out.results[0].as_ref().unwrap();
        let r1 = out.results[1].as_ref().unwrap();
        let r2 = out.results[2].as_ref().unwrap();
        assert_eq!(r0.exit_code, 0);
        assert!(r0.stdout.contains("first-ok"));
        assert!(r1.timed_out && r1.exit_code == 124);
        assert!(r2.timed_out && r2.exit_code == 124);
        assert!(!marker.exists(), "post-deadline job must not execute side effects");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn parse_host_limit_clamps_u64_max_without_panicking_in_host_cutoff() {
        let limit = parse_host_limit(Some(&u64::MAX.to_string())).expect("clamped limit");
        assert_eq!(limit, Duration::from_millis(shell::MAX_TIMEOUT_MS));
        let path = std::env::temp_dir().join(format!(
            "wyldsh_host_cutoff_max_{}.jsonl",
            std::process::id()
        ));
        let mut mcp = WyldshMcp::with_metrics_path(None, path.clone());
        mcp.host_limit = Some(limit);
        let _ = mcp.budget_client_name.set("antigravity".to_string());
        let cutoff = mcp.host_cutoff("antigravity", Instant::now());
        assert!(cutoff.is_some(), "clamped u64::MAX must produce a valid cutoff without panic");
        mcp.metrics_writer().shutdown();
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(path.with_extension("jsonl.lock"));
    }

    #[test]
    fn cli_json_and_batch_redaction_strips_secrets_when_enabled() {
        let secret_tok = "ghp_1234567890abcdefghijklmnopqrstuv1234";
        let secret_uri = "https://alice:supersecretpass@example.com/repo";
        let run = shell::RunOutput {
            stdout: format!("token={secret_tok}\n"),
            raw_stdout_bytes: None,
            stderr: format!("url={secret_uri}\n"),
            exit_code: 0,
            elapsed_ms: 1,
            elapsed_us: 1000,
            used_builtin: true,
            used_external: false,
            reaped_helpers: 0,
            timed_out: false,
            web_tag: None,
            hint: None,
            source_ref: None,
            web_raw_bytes: 0,
            web_hits: 0,
            web_cached_hits: 0,
        };
        let redacted_json = format_cli_run_json(&run, true);
        assert!(!redacted_json.contains(secret_tok), "{redacted_json}");
        assert!(!redacted_json.contains("supersecretpass"), "{redacted_json}");
        assert!(redacted_json.contains("***REDACTED:"), "{redacted_json}");

        let jobs = vec![BatchJob {
            id: None,
            cmd: "echo hi".into(),
            cwd: None,
            target: None,
            timeout_ms: None,
            after: vec![],
            after_any: vec![],
            reserve_output_bytes: None,
        }];
        let batch = shell::BatchOutput {
            results: vec![Ok(run)],
            total_elapsed_ms: 1,
        };
        for as_json in [false, true] {
            let rendered = format_cli_batch_output(&batch, &jobs, as_json, true);
            assert!(!rendered.contains(secret_tok), "json={as_json}: {rendered}");
            assert!(!rendered.contains("supersecretpass"), "json={as_json}: {rendered}");
            assert!(rendered.contains("***REDACTED:"), "json={as_json}: {rendered}");
        }
    }

    #[test]
    fn resolve_budget_client_info_never_upgrades_unknown_clients_from_env() {
        let info = |v: serde_json::Value| -> rmcp::model::Implementation {
            serde_json::from_value(v).unwrap()
        };
        let unknown = info(serde_json::json!({"name":"unrecognized-app","version":"1.0"}));
        assert_eq!(resolve_budget_client_info(&unknown), "other");
        let codex = info(serde_json::json!({"name":"codex-mcp-client","version":"1.0"}));
        assert_eq!(resolve_budget_client_info(&codex), "codex");
        let agy = info(serde_json::json!({"name":"antigravity","version":"2.0"}));
        assert_eq!(resolve_budget_client_info(&agy), "antigravity");
    }

    #[test]
    fn mcp_server_instructions_advertise_v2_capabilities_without_stale_denials() {
        let dir = std::env::temp_dir().join(format!("wyldsh_info_t_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mcp = WyldshMcp::new(Some(dir.clone()));
        let info = mcp.get_info();
        let instr = info
            .instructions
            .as_deref()
            .expect("ServerConfig must carry instructions");
        assert!(
            !instr.contains("no if/for/while"),
            "instructions must not falsely deny supported POSIX loops: {instr}"
        );
        assert!(
            !instr.contains("subset POSIX parser"),
            "instructions must not advertise obsolete subset parser warning: {instr}"
        );
        assert!(instr.len() <= 400, "MCP instructions grew to {} bytes", instr.len());
        for required in [
            "POSIX/Bash",
            "PowerShell",
            "ps:",
            "run_batch",
            "session",
            "@exit",
            "170000",
            "rg --counts",
            "outline",
            "fetch",
            "for",
            "if",
            "while",
            "case",
            "functions",
            "diff <(...)",
            "slice file#symbol",
            "@N",
        ] {
            assert!(
                instr.contains(required),
                "instructions missing advertised V2 capability '{required}': {instr}"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn one_overflowing_result_saves_one_file_and_stays_within_the_wire_limit() {
        let dir = std::env::temp_dir().join(format!("wyldsh_one_spill_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let body = "\"\\".repeat(30_000);
        std::fs::write(dir.join("long.txt"), &body).unwrap();
        let cwd = dir.to_string_lossy().into_owned();
        let (out, batch) = {
            let jobs = vec![BatchJob {
                id: None,
                cmd: "cat long.txt".into(),
                cwd: Some(cwd.clone()),
                target: None,
                timeout_ms: None,
                after: vec![],
                after_any: vec![],
                reserve_output_bytes: None,
            }];
            let out = shell::run_command("cat long.txt", Some(&cwd), None)
                .await
                .unwrap();
            let batch =
                shell::run_batch_with_opts_cancel(jobs.clone(), None, None, false, None, None)
                    .await;
            (out, (batch, jobs))
        };
        let cap = output::host_default_run_mtu("antigravity");
        let passes = std::cell::Cell::new(0);
        let paths = std::cell::RefCell::new(std::collections::BTreeSet::new());
        let note = |f: output::FormattedOutput| {
            passes.set(passes.get() + 1);
            for tail in f.text.split("wyldsh-out-").skip(1) {
                let end = tail.find(".txt").unwrap_or(0);
                paths.borrow_mut().insert(tail[..end].to_string());
            }
            f
        };
        let run = output::render_within_wire(cap, |b| {
            note(output::format_capped_run_measured_for_cmd(
                &out,
                Some("cat long.txt"),
                b,
                false,
            ))
        });
        assert!(passes.get() > 1, "fixture no longer needs a second pass");
        assert_eq!(paths.borrow().len(), 1, "{:?}", paths.borrow());
        assert!(run.spilled);
        assert_eq!(run.sent_bytes, run.text.len());
        assert!(output::json_escaped_len(&run.text) <= output::ANTIGRAVITY_MAX_WIRE_BYTES);
        let saved = std::env::temp_dir().join(format!(
            "wyldsh-out-{}.txt",
            paths.borrow().first().unwrap()
        ));
        assert_eq!(std::fs::read_to_string(&saved).unwrap().trim_end(), body);
        let _ = std::fs::remove_file(saved);

        paths.borrow_mut().clear();
        let batched = output::render_within_wire(cap, |b| {
            note(output::format_budgeted_batch_measured(
                &batch.0, &batch.1, b, false,
            ))
        });
        // A later result never reuses the previous result's file.
        assert_eq!(paths.borrow().len(), 1, "{:?}", paths.borrow());
        assert!(output::json_escaped_len(&batched.text) <= output::ANTIGRAVITY_MAX_WIRE_BYTES);
        let saved = std::env::temp_dir().join(format!(
            "wyldsh-out-{}.txt",
            paths.borrow().first().unwrap()
        ));
        assert!(saved.exists());
        let _ = std::fs::remove_file(saved);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn host_limit_is_on_by_default_and_the_earliest_deadline_wins() {
        for raw in [None, Some(""), Some("-1"), Some("180s"), Some(" 180000 ")] {
            assert_eq!(parse_host_limit(raw), Some(ANTIGRAVITY_CALL_LIMIT), "{raw:?}");
        }
        for raw in ["0", "5000"] {
            assert_eq!(parse_host_limit(Some(raw)), None, "{raw}");
        }
        assert_eq!(
            parse_host_limit(Some("60000")),
            Some(Duration::from_secs(60))
        );

        assert_eq!(timeout_before(None, None), (None, false));
        assert_eq!(timeout_before(None, Some(250_000)), (Some(250_000), false));
        let cutoff = Instant::now() + Duration::from_secs(60);
        assert_eq!(
            timeout_before(Some(cutoff), Some(1_000)),
            (Some(1_000), false)
        );
        for requested in [None, Some(60_001), Some(250_000)] {
            let (ms, by_host) = timeout_before(Some(cutoff), requested);
            assert!(
                by_host && (59_000..=60_000).contains(&ms.unwrap()),
                "{requested:?} {ms:?}"
            );
        }
        // Past the cutoff nothing is launched; a caller's own 0 keeps its meaning.
        assert_eq!(timeout_before(Some(Instant::now()), None), (Some(0), true));
        assert_eq!(
            timeout_before(Some(Instant::now()), Some(0)),
            (Some(0), false)
        );
    }

    #[test]
    fn host_cutoff_needs_a_client_that_names_itself_antigravity() {
        let mut mcp = WyldshMcp::new(None).with_default_timeout_env(DefaultTimeoutEnv::Unset);
        let t0 = Instant::now();
        let _ = mcp.budget_client_name.set("antigravity".to_string());
        mcp.host_limit = None;
        assert_eq!(mcp.host_cutoff("antigravity", t0), None);
        mcp.host_limit = Some(Duration::from_secs(180));
        assert_eq!(
            mcp.host_cutoff("antigravity", t0),
            Some(t0 + Duration::from_secs(175))
        );
        assert_eq!(mcp.host_cutoff("other", t0), None);

        // `WYLDSH_DEFAULT_TIMEOUT_MS=0` disables default Antigravity host cutoff/handover.
        let mut disabled = WyldshMcp::new(None).with_default_timeout_env(DefaultTimeoutEnv::Disabled);
        let _ = disabled.budget_client_name.set("antigravity".to_string());
        disabled.host_limit = Some(Duration::from_secs(180));
        assert_eq!(disabled.host_cutoff("antigravity", t0), None);

        let mut other = WyldshMcp::new(None).with_default_timeout_env(DefaultTimeoutEnv::Unset);
        other.host_limit = Some(Duration::from_secs(180));
        assert_eq!(other.host_cutoff("antigravity", t0), None);
        let _ = other.budget_client_name.set("codex".to_string());
        assert_eq!(other.host_cutoff("antigravity", t0), None);

        for raw in [None, Some(""), Some("-1"), Some("0"), Some("5000"), Some("abc")] {
            assert_eq!(parse_generic_host_limit(raw), None, "{raw:?}");
        }
        assert_eq!(
            parse_generic_host_limit(Some("300000")),
            Some(Duration::from_secs(300))
        );
        assert_eq!(
            parse_generic_host_limit(Some(" 60000 ")),
            Some(Duration::from_secs(60))
        );
        assert_eq!(
            parse_generic_host_limit(Some(&u64::MAX.to_string())),
            Some(Duration::from_millis(shell::MAX_TIMEOUT_MS))
        );
        let mut generic = WyldshMcp::new(None).with_default_timeout_env(DefaultTimeoutEnv::Unset);
        let _ = generic.budget_client_name.set("codex".to_string());
        generic.generic_host_limit = Some(Duration::from_secs(120));
        assert_eq!(
            generic.host_cutoff("codex", t0),
            Some(t0 + Duration::from_secs(115))
        );
    }

    /// Runs `calls` at the same time on one MCP connection whose calls are cut off `cutoff_ms`
    /// after they arrive. Returns (isError, text, seconds until the answer) per call.
    async fn call_with_host_cutoff(
        name: &str,
        client: &str,
        cutoff_ms: u64,
        calls: &[serde_json::Value],
    ) -> Vec<(bool, String, f64)> {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        let metrics_file =
            std::env::temp_dir().join(format!("wyldsh_{name}_{}.jsonl", std::process::id()));
        let mut mcp = WyldshMcp::with_metrics_path(None, metrics_file.clone())
            .with_default_timeout_env(DefaultTimeoutEnv::Unset);
        mcp.host_limit = Some(HOST_LIMIT_RESERVE + Duration::from_millis(cutoff_ms));
        let writer = mcp.metrics_writer();
        let (server_io, client_io) = tokio::io::duplex(256 * 1024);
        let server_task = tokio::spawn(async move {
            let svc = mcp.serve(server_io).await.unwrap();
            let _ = svc.waiting().await;
        });
        let (r, mut w) = tokio::io::split(client_io);
        let mut reader = BufReader::new(r);
        let mut msgs = vec![
            serde_json::json!({"jsonrpc":"2.0","id":1000,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":client,"version":"0"}}}),
            serde_json::json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
        ];
        for (i, call) in calls.iter().enumerate() {
            msgs.push(
                serde_json::json!({"jsonrpc":"2.0","id":i,"method":"tools/call","params":call}),
            );
        }
        for m in msgs {
            w.write_all(format!("{m}\n").as_bytes()).await.unwrap();
        }
        w.flush().await.unwrap();
        let t0 = Instant::now();
        let mut out = vec![(false, String::new(), 0.0); calls.len()];
        let mut missing = calls.len() + 1;
        while missing > 0 {
            let mut line = String::new();
            assert!(
                reader.read_line(&mut line).await.unwrap() > 0,
                "server exited early"
            );
            let v: serde_json::Value = serde_json::from_str(&line).unwrap();
            let Some(id) = v["id"].as_u64() else { continue };
            missing -= 1;
            if let Some(slot) = out.get_mut(id as usize) {
                let text = v["result"]["content"][0]["text"]
                    .as_str()
                    .unwrap()
                    .to_string();
                *slot = (
                    v["result"]["isError"] == true,
                    text,
                    t0.elapsed().as_secs_f64(),
                );
            }
        }
        drop(w);
        drop(reader);
        let _ = server_task.await;
        writer.shutdown();
        let _ = std::fs::remove_file(&metrics_file);
        let _ = std::fs::remove_file(metrics_file.with_extension("jsonl.lock"));
        out
    }

    const SLOW: &str = "python -c \"import time; print('EARLY', flush=True); time.sleep(20)\"";
    const NOTICE: &str = "NOT FINISHED: ";

    #[tokio::test(flavor = "multi_thread")]
    async fn host_cutoff_turns_direct_and_script_commands_into_sessions() {
        let run = |cmd: &str, timeout: Option<u64>| serde_json::json!({"name":"run","arguments":{"cmd":cmd,"timeout_ms":timeout}});
        let script = format!("for i in 1 2; do {SLOW}; echo NEXT; done");
        let calls = [
            run(SLOW, None),
            run(&script, Some(250_000)),
            run("echo QUICK", None),
            run("echo FIRST; sleep 20", Some(700)),
        ];
        let res = call_with_host_cutoff("cutoff_run", "antigravity-client", 2_500, &calls).await;
        for (failed, text, secs) in &res[..2] {
            assert!(*failed && text.starts_with(NOTICE), "{text}");
            assert!(text.contains("EARLY") && !text.contains("NEXT"), "{text}");
            assert!(
                text.contains("Do not run it again") && text.contains("wait_for=\"@exit\""),
                "{text}"
            );
            assert!(!text.contains("exit 0") && !text.contains("timed out"), "{text}");
            assert!((2.0..4.5).contains(secs), "answered after {secs} s");
        }
        assert!(!res[2].0 && res[2].1.contains("QUICK") && !res[2].1.contains(NOTICE));
        // The caller's shorter timeout behaves as it always did.
        let (_, text, secs) = &res[3];
        assert!(
            text.contains("FIRST") && !text.contains(NOTICE) && *secs < 2.4,
            "{secs} {text}"
        );

        // Another client has no cutoff even with the switch on.
        let other = call_with_host_cutoff(
            "cutoff_other",
            "codex",
            300,
            &[run("sleep 1; echo DONE", None)],
        )
        .await;
        assert!(!other[0].0 && other[0].1.contains("DONE") && !other[0].1.contains(NOTICE));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn host_cutoff_keeps_finished_batch_results_and_starts_nothing_more() {
        let dir = std::env::temp_dir().join(format!("wyldsh_cutoff_batch_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let cwd = dir.to_string_lossy().into_owned();
        let calls = [
            serde_json::json!({"name":"run_batch","arguments":{"cwd":cwd,"jobs":[
                {"id":"a","cmd":"echo DONE_A"},
                {"id":"b","cmd":SLOW},
                {"id":"c","cmd":"echo ran > c.txt","after":["b"]},
                {"id":"d","cmd":"echo ran > d.txt","after_any":["b"]},
                {"id":"e","cmd":"echo E; sleep 20","timeout_ms":600},
            ]}}),
            serde_json::json!({"name":"run_batch","arguments":{"cwd":cwd,"max_concurrency":1,
                "cmds":["echo DONE_1", "sleep 20", "echo ran > queued.txt"]}}),
            serde_json::json!({"name":"run_batch","arguments":{"cwd":cwd,"cmds":["echo FINE"]}}),
        ];
        let res = call_with_host_cutoff("cutoff_batch", "antigravity-client", 2_500, &calls).await;
        let (failed, text, _) = &res[0];
        assert!(*failed && text.starts_with(NOTICE), "{text}");
        assert!(text.contains("DONE_A") && text.contains("EARLY"), "{text}");
        assert!(
            text.contains("still running: #2 as session s")
                && text.contains("2 ended on their own, 2 not started (#3 #4)"),
            "{text}"
        );
        let (failed, text, _) = &res[1];
        assert!(*failed && text.contains("DONE_1"), "{text}");
        assert!(
            text.contains("still running: #2 as session s")
                && text.contains("1 ended on their own, 1 not started (#3)"),
            "{text}"
        );
        assert!(!res[2].0 && !res[2].1.contains(NOTICE), "{}", res[2].1);
        for file in ["c.txt", "d.txt", "queued.txt"] {
            assert!(
                !dir.join(file).exists(),
                "{file} was written after the cutoff"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn host_stop_notice_fits_the_response_budget() {
        let notice = host_stop_notice(Duration::from_secs(175), "");
        let render = |b: usize| output::FormattedOutput {
            text: "x\"\\"
                .repeat(9_000)
                .chars()
                .take(if b == 0 { 27_000 } else { b })
                .collect(),
            raw_bytes: 27_000,
            sent_bytes: b,
            spilled: false,
        };
        for cap in [600, 8_800, 16_384] {
            let out = render_with_notice(cap, Some(&notice), render);
            assert!(out.text.starts_with(&notice), "cap {cap}: {}", out.text);
            assert!(out.text.len() <= cap && out.sent_bytes == out.text.len());
        }
        assert!(render_with_notice(0, Some(&notice), render).text.len() > 27_000);
    }

    #[test]
    fn tool_schemas_use_only_what_strict_validators_accept() {
        use serde_json::Value;
        fn check(node: &Value, at: &str) {
            let obj = node
                .as_object()
                .unwrap_or_else(|| panic!("{at}: not a schema object"));
            for key in ["$schema", "$defs", "$ref", "anyOf", "oneOf", "allOf"] {
                assert!(!obj.contains_key(key), "{at}: {key}");
            }
            assert_ne!(obj.get("minimum").and_then(Value::as_f64), Some(0.0), "{at}");
            let ty = obj.get("type").and_then(Value::as_str);
            let ty = ty.unwrap_or_else(|| panic!("{at}: needs one plain type: {node}"));
            let format = obj.get("format").and_then(Value::as_str);
            assert!(
                format.is_none_or(|f| matches!(f, "int32" | "int64")),
                "{at}: {format:?}"
            );
            assert_eq!(ty == "array", obj.contains_key("items"), "{at}");
            if let Some(items) = obj.get("items") {
                check(items, &format!("{at}[]"));
            }
            for (name, prop) in obj
                .get("properties")
                .and_then(Value::as_object)
                .into_iter()
                .flatten()
            {
                check(prop, &format!("{at}.{name}"));
            }
        }
        let tools = WyldshMcp::new(None).tool_router.list_all();
        let mut names: Vec<&str> = tools.iter().map(|t| t.name.as_ref()).collect();
        names.sort_unstable();
        assert_eq!(names, ["run", "run_batch", "session"]);
        for tool in &tools {
            check(&Value::Object((*tool.input_schema).clone()), &tool.name);
        }
        let batch = tools.iter().find(|t| t.name == "run_batch").unwrap();
        let job = &batch.input_schema["properties"]["jobs"]["items"];
        assert_eq!(job["required"], serde_json::json!(["cmd"]));
        assert_eq!(job["properties"]["after"]["items"]["type"], "string");
        assert_eq!(batch.input_schema["properties"]["cmds"]["items"]["type"], "string");
        for tool in &tools {
            let props = tool.input_schema["properties"].as_object().unwrap();
            for alias in [
                "command",
                "CommandLine",
                "commands",
                "items",
                "session_id",
                "workdir",
                "working_dir",
                "working_directory",
                "timeout",
            ] {
                assert!(
                    !props.contains_key(alias),
                    "tool {} unexpectedly exposed alias {alias}",
                    tool.name
                );
            }
        }
        let run_tool = tools.iter().find(|t| t.name == "run").unwrap();
        let run_desc = run_tool.description.as_deref().unwrap_or("");
        assert!(
            run_desc.contains("slice (path:start-end"),
            "run tool description must document slice syntax: {run_desc}"
        );
        let size = serde_json::to_string(&tools).unwrap().len();
        assert!(size <= 4_500, "tools/list grew to {size} bytes");
    }

    #[test]
    fn omitted_and_null_arguments_are_both_accepted() {
        use serde_json::{json, Value};
        let run = |v: Value| serde_json::from_value::<RunArgs>(v).unwrap();
        for args in [
            run(json!({"cmd":"x"})),
            run(
                json!({"cmd":"x","cwd":null,"timeout_ms":null,"compact":null,"max_output_bytes":null}),
            ),
        ] {
            assert!(args.cwd.is_none() && args.timeout_ms.is_none() && args.compact.is_none());
        }
        let batch = json!({"cmds":null,"cwd":null,"fail_fast":null,
            "jobs":[{"cmd":"x","id":null,"cwd":null,"timeout_ms":null,"after":null,"after_any":null,"reserve_output_bytes":null}]});
        let batch = serde_json::from_value::<RunBatchArgs>(batch).unwrap();
        assert!(batch.cmds.is_none() && batch.jobs.unwrap()[0].after.is_none());
        let session = json!({"action":"list","id":null,"wait_ms":null,"wait_for":null,"timeout_ms":null,"target":null,"peek":null,"tail_lines":null,"match":null,"exclude":null,"max_output_bytes":null});
        assert!(serde_json::from_value::<SessionArgs>(session)
            .unwrap()
            .id
            .is_none());
    }

    #[tokio::test]
    async fn root_blocks_wsl_and_ssh_targets_and_direct_binaries_unless_explicitly_allowed() {
        let root_dir =
            std::env::temp_dir().join(format!("wyldsh_remote_fence_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root_dir);
        std::fs::create_dir_all(&root_dir).unwrap();

        let locked = remote::RemotePolicy::default();

        for tgt in ["wsl", "wsl:root@Ubuntu", "ssh:deploy@10.0.0.9:2222"] {
            let out = shell::run_command_target_with_root_policy_cancel(
                "echo hi",
                None,
                Some(tgt),
                Some(5_000),
                Some(&root_dir),
                locked,
                None,
            )
            .await
            .unwrap();
            assert_eq!(out.exit_code, 1, "target={tgt}");
            assert!(
                out.stderr.contains("[blocked by --root:"),
                "expected --root block for target={tgt}, got stderr: {}",
                out.stderr
            );
        }

        for direct_cmd in [
            "wsl echo hi",
            "echo x; wsl echo hi",
            "env wsl echo hi",
            "ssh example.invalid id",
            "echo x; ssh example.invalid id",
        ] {
            let out = shell::run_command_target_with_root_policy_cancel(
                direct_cmd,
                None,
                None,
                Some(5_000),
                Some(&root_dir),
                locked,
                None,
            )
            .await
            .unwrap();
            if !out.stderr.contains("command not found") {
                assert_ne!(out.exit_code, 0, "cmd={direct_cmd}");
                assert!(
                    out.stderr.contains("[blocked by --root:"),
                    "expected --root block for `{direct_cmd}`, got stderr: {}",
                    out.stderr
                );
            }
        }

        let mgr_locked = SessionManager::with_remote_policy(locked);
        let err_wsl = mgr_locked
            .start_target_with_root_opts_cancel_cap(
                "echo hi",
                None,
                Some("wsl"),
                Some(&root_dir),
                None,
                Some(2_000),
                None,
                None,
            )
            .unwrap_err();
        assert!(err_wsl.contains("blocked by --root"), "{err_wsl}");

        let err_ssh_port = mgr_locked
            .start_target_with_root_opts_cancel_cap(
                "echo hi",
                None,
                Some("ssh:staging"),
                None,
                Some("port:8080"),
                Some(2_000),
                None,
                None,
            )
            .unwrap_err();
        assert!(err_ssh_port.contains("port:<N>"), "{err_ssh_port}");

        assert!(Cli::try_parse_from(["wyldsh", "run", "--allow-wsl", "echo hi"]).is_err());
        assert!(Cli::try_parse_from(["wyldsh", "run", "--allow-ssh", "echo hi"]).is_err());
        assert!(Cli::try_parse_from(["wyldsh", "batch", "--allow-wsl", "echo hi"]).is_err());
        assert!(Cli::try_parse_from(["wyldsh", "mcp", "--root", ".", "--allow-wsl", "--allow-ssh"]).is_ok());
        assert!(Cli::try_parse_from(["wyldsh", "install", "--dry-run", "--allow-wsl", "--allow-ssh"]).is_ok());

        let dummy_out = shell::RunOutput {
            stdout: "ok\n".into(),
            raw_stdout_bytes: None,
            stderr: String::new(),
            exit_code: 0,
            elapsed_ms: 45,
            elapsed_us: 45_000,
            used_builtin: false,
            used_external: true,
            reaped_helpers: 0,
            timed_out: false,
            web_tag: None,
            hint: Some("via SSH".into()),
            source_ref: None,
            web_raw_bytes: 0,
            web_hits: 0,
            web_cached_hits: 0,
        };
        let dummy_fmt = output::FormattedOutput {
            text: "ok\n[45ms · external · via SSH]".into(),
            raw_bytes: 30,
            sent_bytes: 30,
            spilled: false,
        };
        let ev = metrics::build_run_event_with_target(
            "antigravity",
            "run",
            "uname -a",
            Some("/home/secret_alice/my_service"),
            Some("ssh:secret_alice@192.0.2.99:2222"),
            &dummy_out,
            &dummy_fmt,
        );
        let ev_json = serde_json::to_string(&ev).unwrap();
        assert!(ev.ops.contains(&"ssh".to_string()), "{ev_json}");
        assert!(!ev_json.contains("secret_alice"), "PII leaked in metric event: {ev_json}");
        assert!(!ev_json.contains("192.0.2.99"), "IP leaked in metric event: {ev_json}");
        assert!(!ev_json.contains("2222"), "Port leaked in metric event: {ev_json}");

        let _ = std::fs::remove_dir_all(&root_dir);
    }

    #[test]
    fn validate_tool_call_args_reports_tool_field_and_job_index_issue273() {
        use serde_json::json;
        let check = |tool: &str, val: serde_json::Value| {
            let map = val.as_object().cloned();
            validate_tool_call_args(tool, map.as_ref())
        };

        // run: missing cmd, accepted aliases, typo key, duplicate conflict, wrong type
        assert_eq!(
            check("run", json!({})).as_deref(),
            Some("run: missing required parameter `cmd` (string)")
        );
        assert!(check("run", json!({"command": "echo hi"})).is_none());
        assert!(check("run", json!({"CommandLine": "echo hi"})).is_none());
        assert!(check("run", json!({"cmd": "echo hi", "workdir": "."})).is_none());
        assert!(check("run", json!({"cmd": "echo hi", "working_dir": "."})).is_none());
        assert!(check("run", json!({"cmd": "echo hi", "working_directory": "."})).is_none());
        assert!(check("run", json!({"cmd": "echo hi", "timeout": 5000})).is_none());
        assert_eq!(
            check("run", json!({"script": "echo hi"})).as_deref(),
            Some("run: missing required parameter `cmd` (string; got `script` instead)")
        );
        assert_eq!(
            check("run", json!({"cmd": "echo a", "command": "echo b"})).as_deref(),
            Some("run: duplicate parameter `cmd` and `command` (use only `cmd`)")
        );
        assert_eq!(
            check("run", json!({"cmd": "echo a", "cwd": ".", "workdir": ".."})).as_deref(),
            Some("run: duplicate parameter `cwd` and `workdir` (use only `cwd`)")
        );
        assert_eq!(
            check("run", json!({"cmd": "echo a", "timeout_ms": 100, "timeout": 200})).as_deref(),
            Some("run: duplicate parameter `timeout_ms` and `timeout` (use only `timeout_ms`)")
        );
        assert_eq!(
            check("run", json!({"cmd": 123})).as_deref(),
            Some("run: parameter `cmd` must be a string (got integer `123`)")
        );
        assert_eq!(
            check("run", json!({"cmd": "echo hi", "timeout_ms": -5})).as_deref(),
            Some("run: parameter `timeout_ms` must be a non-negative integer (got integer `-5`)")
        );
        assert_eq!(
            check("run", json!({"cmd": "echo hi", "timeout": -5})).as_deref(),
            Some("run: parameter `timeout` must be a non-negative integer (got integer `-5`)")
        );
        assert!(check(
            "run",
            json!({"cmd": "echo hi", "cwd": null, "timeout_ms": null, "compact": null, "max_output_bytes": null})
        )
        .is_none());

        // run_batch: missing cmd on job[2] with id "c", accepted aliases, mixed cmds, bad element
        assert_eq!(
            check(
                "run_batch",
                json!({"jobs": [{"id": "a", "cmd": "echo ok"}, {"id": "b", "cmd": "echo ok"}, {"id": "c"}]})
            )
            .as_deref(),
            Some("run_batch: jobs[2] (id \"c\"): missing required parameter `cmd` (string)")
        );
        assert!(check("run_batch", json!({"jobs": [{"command": "echo ok"}]})).is_none());
        assert!(check("run_batch", json!({"cmds": [{"cmd": "echo ok"}]})).is_none());
        assert!(check("run_batch", json!({"commands": [{"cmd": "echo ok"}]})).is_none());
        assert!(check("run_batch", json!({"items": ["echo ok"]})).is_none());
        assert_eq!(
            check("run_batch", json!({"cmds": ["a"], "commands": ["b"]})).as_deref(),
            Some("run_batch: duplicate parameter `cmds` and `commands` (use only `cmds`)")
        );
        assert_eq!(
            check("run_batch", json!({"cmds": ["echo ok", 42]})).as_deref(),
            Some("run_batch: `cmds[1]` must be a string or job object (got integer `42`)")
        );
        assert_eq!(
            check("run_batch", json!({"cmds": [{}]})).as_deref(),
            Some("run_batch: cmds[0]: missing required parameter `cmd` (string)")
        );
        assert_eq!(
            check("run_batch", json!({"tasks": ["echo ok"]})).as_deref(),
            Some("run_batch: missing required parameter `cmds` or `jobs` (got `tasks` instead — use `jobs` for objects or `cmds` for strings)")
        );
        assert!(check("run_batch", json!({"jobs": [{"cmd": "echo ok", "timeout": 5000}]})).is_none());
        assert_eq!(
            check("session", json!({"action": "start", "cmd": "echo ok", "dir": "."})).as_deref(),
            Some("session: unknown parameter `dir` (use `cwd`)")
        );
        assert_eq!(
            check("session", json!({"action": "wait", "name": "verify", "timeout": 170})).as_deref(),
            Some("session: unknown action `wait` — use `action: \"read\"` with `id` (from `start` or `list`), `wait_for: \"@exit\"` (or `wait_ms`), and `timeout_ms` (up to 170000); valid actions: start, read, write, kill, list, restart")
        );
        assert_eq!(
            check("session", json!({"action": "poll", "id": "s1"})).as_deref(),
            Some("session: unknown action `poll` — use `action: \"read\"` with `id` (from `start` or `list`), `wait_for: \"@exit\"` (or `wait_ms`), and `timeout_ms` (up to 170000); valid actions: start, read, write, kill, list, restart")
        );
        assert_eq!(
            check("session", json!({"action": "stop", "id": "s1"})).as_deref(),
            Some("session: unknown action `stop` — use `action: \"kill\"` with `id`; valid actions: start, read, write, kill, list, restart")
        );
        assert_eq!(
            check("session", json!({"action": "read", "name": "verify"})).as_deref(),
            Some("session: unknown parameter `name` (use `id`, e.g. from `start` or `list`)")
        );
        assert_eq!(
            check("session", json!({"action": "start", "name": "verify", "cmd": "echo ok"})).as_deref(),
            Some("session: unknown parameter `name` (session IDs like `s1` are auto-assigned by `start`; omit `name` and use the returned `id`)")
        );
        assert!(check("session", json!({"action": "read", "session_id": "s1"})).is_none());
        assert!(check("session", json!({"action": "start", "command": "echo ok"})).is_none());
        assert_eq!(
            check("session", json!({"action": "read", "id": "s1", "session_id": "s2"})).as_deref(),
            Some("session: duplicate parameter `id` and `session_id` (use only `id`)")
        );
        assert_eq!(
            check("session", json!({"action": "read", "id": "s1", "wait": 500})).as_deref(),
            Some("session: unknown parameter `wait` (use `wait_ms` in milliseconds)")
        );
        assert!(check("session", json!({"action": "read", "id": "s1", "name": null})).is_none());
        assert!(check(
            "run_batch",
            json!({"cmds": null, "jobs": [{"cmd": "echo ok", "id": null, "after": null}]})
        )
        .is_none());

        // Oversized jobs[i].id is truncated cleanly to <= 64 chars + "..." so wire budget cannot blow up
        let huge_id = "x".repeat(12_000);
        let huge_err = check("run_batch", json!({"jobs": [{"id": huge_id}]})).unwrap();
        let expected_prefix = format!("run_batch: jobs[0] (id \"{}...\"): missing required parameter `cmd` (string)", "x".repeat(64));
        assert_eq!(huge_err, expected_prefix);

        // session: missing action (with wyldsh `restart`), wrong action type, wyldsh extra params
        assert_eq!(
            check("session", json!({})).as_deref(),
            Some("session: missing required parameter `action` (start, read, write, restart, kill, or list)")
        );
        assert_eq!(
            check("session", json!({"action": 1})).as_deref(),
            Some("session: parameter `action` must be a string (got integer `1`)")
        );
        assert_eq!(
            check("session", json!({"action": "read", "id": "s1", "match": 42})).as_deref(),
            Some("session: parameter `match` must be a string (got integer `42`)")
        );
        assert_eq!(
            check("session", json!({"action": "read", "id": "s1", "exclude": true})).as_deref(),
            Some("session: parameter `exclude` must be a string (got boolean `true`)")
        );
        assert_eq!(
            check("session", json!({"action": "read", "id": "s1", "peek": "yes"})).as_deref(),
            Some("session: parameter `peek` must be a boolean (got string)")
        );
        assert_eq!(
            check("session", json!({"action": "read", "id": "s1", "tail_lines": -1})).as_deref(),
            Some("session: parameter `tail_lines` must be a non-negative integer (got integer `-1`)")
        );
        assert!(check(
            "session",
            json!({"action": "list", "id": null, "match": null, "exclude": null, "peek": null, "tail_lines": null})
        )
        .is_none());
    }

    #[tokio::test]
    async fn mcp_call_tool_returns_actionable_validation_errors_over_jsonrpc() {
        let messages = [
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"antigravity","version":"1"}}}"#,
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"run","arguments":{"script":"echo hi"}}}"#,
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"run_batch","arguments":{"cmds":[]}}}"#,
            r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"session","arguments":{}}}"#,
        ];
        let (responses, _) = run_mcp_client_attribution_test("validation_errors_273", &messages).await;
        let run_resp = responses.iter().find(|r| r["id"] == 2).unwrap();
        assert_eq!(run_resp["result"]["isError"], true);
        assert_eq!(
            run_resp["result"]["content"][0]["text"].as_str(),
            Some("run: missing required parameter `cmd` (string; got `script` instead)")
        );
        let batch_resp = responses.iter().find(|r| r["id"] == 3).unwrap();
        assert_eq!(batch_resp["result"]["isError"], true);
        assert!(
            batch_resp["result"]["content"][0]["text"]
                .as_str()
                .unwrap()
                .starts_with("run_batch: provide `cmds` or `jobs` (must not be empty)")
        );
        let sess_resp = responses.iter().find(|r| r["id"] == 4).unwrap();
        assert_eq!(sess_resp["result"]["isError"], true);
        assert_eq!(
            sess_resp["result"]["content"][0]["text"].as_str(),
            Some("session: missing required parameter `action` (start, read, write, restart, kill, or list)")
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn host_cutoff_hands_over_warm_powershell_and_supports_follow_and_kill() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

        // Pre-warm the PowerShell worker pool so cold PowerShell startup on busy CI runners
        // cannot consume the 2 s handover cutoff before `PS_EARLY` is emitted.
        let warm = ps_worker::run_powershell(
            "Write-Output 'PS_WARM'",
            &std::env::current_dir().unwrap(),
            None,
            Some(30_000),
            Instant::now(),
        )
        .await
        .expect("ps warmup");
        assert_eq!(warm.exit_code, 0, "ps warmup failed: {}", warm.stderr);

        let metrics_file = std::env::temp_dir().join(format!(
            "wyldsh_cutoff_ps_warm_{}.jsonl",
            std::process::id()
        ));
        let mut mcp = WyldshMcp::with_metrics_path(None, metrics_file.clone())
            .with_default_timeout_env(DefaultTimeoutEnv::Unset);
        mcp.host_limit = Some(HOST_LIMIT_RESERVE + Duration::from_millis(2_000));
        let writer = mcp.metrics_writer();
        let (server_io, client_io) = tokio::io::duplex(256 * 1024);
        let server_task = tokio::spawn(async move {
            let svc = mcp.serve(server_io).await.unwrap();
            let _ = svc.waiting().await;
        });
        let (r, mut w) = tokio::io::split(client_io);
        let mut reader = BufReader::new(r);

        // Initialize MCP session as Antigravity.
        for msg in [
            serde_json::json!({"jsonrpc":"2.0","id":1000,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"antigravity-client","version":"0"}}}),
            serde_json::json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
        ] {
            w.write_all(format!("{msg}\n").as_bytes()).await.unwrap();
        }
        w.flush().await.unwrap();
        loop {
            let mut line = String::new();
            assert!(reader.read_line(&mut line).await.unwrap() > 0);
            let v: serde_json::Value = serde_json::from_str(&line).unwrap();
            if v["id"].as_u64() == Some(1000) {
                break;
            }
        }

        let mut rpc_call = async |id: u64, params: serde_json::Value| -> (bool, String, f64) {
            let t0 = Instant::now();
            let req = serde_json::json!({"jsonrpc":"2.0","id":id,"method":"tools/call","params":params});
            w.write_all(format!("{req}\n").as_bytes()).await.unwrap();
            w.flush().await.unwrap();
            loop {
                let mut line = String::new();
                assert!(reader.read_line(&mut line).await.unwrap() > 0, "server exited early");
                let v: serde_json::Value = serde_json::from_str(&line).unwrap();
                if v["id"].as_u64() == Some(id) {
                    let text = v["result"]["content"][0]["text"]
                        .as_str()
                        .unwrap()
                        .to_string();
                    return (
                        v["result"]["isError"] == true,
                        text,
                        t0.elapsed().as_secs_f64(),
                    );
                }
            }
        };

        // 1. Warm PS command hands over at cutoff with early stdout already captured.
        let (failed1, text1, secs1) = rpc_call(
            1,
            serde_json::json!({
                "name": "run",
                "arguments": {
                    "cmd": "ps: Write-Output 'PS_EARLY'; Start-Sleep -Milliseconds 3500; Write-Output 'PS_LATE'",
                    "timeout_ms": 30_000
                }
            }),
        )
        .await;
        assert!(failed1 && text1.starts_with(NOTICE), "{text1}");
        assert!(text1.contains("PS_EARLY") && !text1.contains("PS_LATE"), "{text1}");
        assert!(text1.contains("still running as session s1"), "{text1}");
        assert!(secs1 < 6.0, "handover took {secs1}s: {text1}");

        // 2. Following s1 until @exit receives PS_LATE cleanly.
        let (failed2, text2, _) = rpc_call(
            2,
            serde_json::json!({
                "name": "session",
                "arguments": {
                    "action": "read",
                    "id": "s1",
                    "wait_for": "@exit",
                    "timeout_ms": 15_000
                }
            }),
        )
        .await;
        assert!(!failed2, "follow s1 failed: {text2}");
        assert!(text2.contains("PS_LATE"), "expected PS_LATE in follow output: {text2}");

        // 3. Second warm PS call hands over as s2, and kill terminates it promptly.
        let (failed3, text3, _) = rpc_call(
            3,
            serde_json::json!({
                "name": "run",
                "arguments": {
                    "cmd": "ps: Write-Output 'PS_KILL_EARLY'; Start-Sleep -Seconds 30",
                    "timeout_ms": 60_000
                }
            }),
        )
        .await;
        assert!(failed3 && text3.starts_with(NOTICE), "{text3}");
        assert!(text3.contains("PS_KILL_EARLY") && text3.contains("still running as session s2"), "{text3}");

        let (failed4, text4, secs4) = rpc_call(
            4,
            serde_json::json!({
                "name": "session",
                "arguments": {
                    "action": "kill",
                    "id": "s2"
                }
            }),
        )
        .await;
        assert!(!failed4, "kill s2 failed: {text4}");
        assert!(secs4 < 5.0, "kill s2 hung for {secs4}s: {text4}");

        drop(w);
        drop(reader);
        let _ = server_task.await;
        writer.shutdown();
        let _ = std::fs::remove_file(&metrics_file);
        let _ = std::fs::remove_file(metrics_file.with_extension("jsonl.lock"));
    }

    #[test]
    fn batch_stdin_strips_leading_utf8_bom() {
        let bom_obj = parse_stdin_batch_items(
            "\u{feff}[{\"cmd\":\"git status -sb\",\"cwd\":\"D:\\\\repo\"}]\r\n",
        )
        .unwrap();
        assert_eq!(bom_obj.len(), 1);
        match &bom_obj[0] {
            StdinBatchItem::Obj {
                cmd,
                cwd,
                target: _,
                timeout_ms,
            } => {
                assert_eq!(cmd, "git status -sb");
                assert_eq!(cwd.as_deref(), Some(r"D:\repo"));
                assert_eq!(*timeout_ms, None);
            }
            StdinBatchItem::Cmd(c) => panic!("expected Obj, got Cmd({c})"),
        }

        let bom_cmd = parse_stdin_batch_items("\u{feff}[\"echo ok\"]").unwrap();
        assert_eq!(bom_cmd.len(), 1);
        match &bom_cmd[0] {
            StdinBatchItem::Cmd(c) => assert_eq!(c, "echo ok"),
            StdinBatchItem::Obj { cmd, .. } => panic!("expected Cmd, got Obj({cmd})"),
        }

        let plain = parse_stdin_batch_items(r#"["echo plain"]"#).unwrap();
        assert_eq!(plain.len(), 1);
        match &plain[0] {
            StdinBatchItem::Cmd(c) => assert_eq!(c, "echo plain"),
            StdinBatchItem::Obj { cmd, .. } => panic!("expected Cmd, got Obj({cmd})"),
        }
    }

    #[test]
    fn mcp_parameter_aliases_reject_duplicates_and_invalid_entries() {
        use serde_json::json;

        let r1: RunArgs = serde_json::from_value(json!({"command": "echo hi"})).unwrap();
        assert_eq!(r1.cmd, "echo hi");
        let r2: RunArgs = serde_json::from_value(json!({"CommandLine": "git status"})).unwrap();
        assert_eq!(r2.cmd, "git status");
        let r3: RunArgs = serde_json::from_value(json!({
            "cmd": "echo ok",
            "workdir": "/tmp",
            "timeout": 4200
        }))
        .unwrap();
        assert_eq!(r3.cwd.as_deref(), Some("/tmp"));
        assert_eq!(r3.timeout_ms, Some(4200));
        let r4: RunArgs =
            serde_json::from_value(json!({"cmd": "echo ok", "working_dir": "/a"})).unwrap();
        assert_eq!(r4.cwd.as_deref(), Some("/a"));
        let r5: RunArgs =
            serde_json::from_value(json!({"cmd": "echo ok", "working_directory": "/b"})).unwrap();
        assert_eq!(r5.cwd.as_deref(), Some("/b"));
        assert!(serde_json::from_value::<RunArgs>(json!({"cmd": "a", "command": "b"})).is_err());
        assert!(
            serde_json::from_value::<RunArgs>(json!({"cmd": "a", "cwd": "/a", "workdir": "/b"}))
                .is_err()
        );
        assert!(serde_json::from_value::<RunArgs>(
            json!({"cmd": "a", "timeout_ms": 1, "timeout": 2})
        )
        .is_err());

        let b1: RunBatchArgs =
            serde_json::from_value(json!({"commands": ["echo a", "echo b"]})).unwrap();
        assert_eq!(b1.cmds.as_ref().map(Vec::len), Some(2));
        let b2: RunBatchArgs = serde_json::from_value(json!({"items": ["echo c"]})).unwrap();
        assert_eq!(b2.cmds.as_ref().map(Vec::len), Some(1));
        let b3: RunBatchArgs = serde_json::from_value(json!({
            "cmds": [
                "echo plain",
                {"cmd": "echo obj", "cwd": "/tmp"},
                {"command": "echo aliased", "working_dir": "/w", "timeout": 5000}
            ]
        }))
        .unwrap();
        let entries = b3.cmds.unwrap();
        assert_eq!(entries.len(), 3);
        assert!(matches!(&entries[0], CmdOrJob::Cmd(s) if s == "echo plain"));
        assert!(matches!(
            &entries[1],
            CmdOrJob::Job(j) if j.cmd == "echo obj" && j.cwd.as_deref() == Some("/tmp")
        ));
        assert!(matches!(
            &entries[2],
            CmdOrJob::Job(j)
                if j.cmd == "echo aliased"
                    && j.cwd.as_deref() == Some("/w")
                    && j.timeout_ms == Some(5000)
        ));
        assert!(
            serde_json::from_value::<RunBatchArgs>(json!({"cmds": ["a"], "commands": ["b"]}))
                .is_err()
        );

        let s1: SessionArgs =
            serde_json::from_value(json!({"action": "start", "command": "echo s", "workdir": "/tmp", "timeout": 9000})).unwrap();
        assert_eq!(s1.cmd.as_deref(), Some("echo s"));
        assert_eq!(s1.cwd.as_deref(), Some("/tmp"));
        assert_eq!(s1.timeout_ms, Some(9000));
        let s2: SessionArgs =
            serde_json::from_value(json!({"action": "read", "session_id": "s1"})).unwrap();
        assert_eq!(s2.id.as_deref(), Some("s1"));
        assert!(serde_json::from_value::<SessionArgs>(
            json!({"action": "read", "id": "s1", "session_id": "s2"})
        )
        .is_err());

        for invalid in [json!([42]), json!([{}]), json!([{"cmd": "a", "command": "b"}])] {
            assert!(serde_json::from_value::<RunBatchArgs>(json!({"cmds": invalid})).is_err());
        }
    }

    #[tokio::test]
    async fn mcp_wire_tools_call_accepts_parameter_aliases() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

        let metrics_file = std::env::temp_dir().join(format!(
            "wyldsh-alias-wire-{}-{}.jsonl",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let mcp = WyldshMcp::with_metrics_path(None, metrics_file.clone());
        let writer = mcp.metrics_writer.clone();

        let (server_io, client_io) = tokio::io::duplex(64 * 1024);
        let server_task = tokio::spawn(async move {
            let svc = mcp.serve(server_io).await.unwrap();
            let _ = svc.waiting().await;
        });

        let (r, mut w) = tokio::io::split(client_io);
        let mut reader = BufReader::new(r);

        let msgs = [
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"test","version":"1.0"}}}"#,
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"run","arguments":{"command":"echo run_alias_ok","timeout":5000}}}"#,
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"run","arguments":{"CommandLine":"echo cl_alias_ok"}}}"#,
            r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"run_batch","arguments":{"commands":["echo batch_a","echo batch_b"]}}}"#,
            r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"run_batch","arguments":{"items":["echo items_ok"]}}}"#,
            r#"{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"run_batch","arguments":{"cmds":["echo str_ok",{"id":"first","cmd":"echo obj_ok"},{"command":"echo obj_alias_ok","after":["first"]}],"jobs":[{"CommandLine":"echo job_ok"}]}}}"#,
            r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"session","arguments":{"action":"start","command":"echo sess_alias_ok"}}}"#,
        ];
        for m in msgs {
            w.write_all(m.as_bytes()).await.unwrap();
            w.write_all(b"\n").await.unwrap();
        }
        w.flush().await.unwrap();

        let mut resps = Vec::new();
        for _ in 0..7 {
            let mut line = String::new();
            reader.read_line(&mut line).await.unwrap();
            resps.push(serde_json::from_str::<serde_json::Value>(&line).unwrap());
        }

        for (id, expected) in [
            (2, "run_alias_ok"),
            (3, "cl_alias_ok"),
            (4, "batch_b"),
            (5, "items_ok"),
            (6, "str_ok"),
            (6, "obj_ok"),
            (6, "obj_alias_ok"),
            (6, "job_ok"),
        ] {
            let resp = resps.iter().find(|v| v["id"] == id).unwrap();
            assert_ne!(resp["result"]["isError"], true, "call {id} failed: {resp}");
            let text = resp["result"]["content"][0]["text"].as_str().unwrap();
            assert!(text.contains(expected), "call {id} missing {expected}: {text}");
        }

        let start_resp = resps.iter().find(|v| v["id"] == 7).unwrap();
        assert_ne!(
            start_resp["result"]["isError"], true,
            "session start failed: {start_resp}"
        );
        let start_text = start_resp["result"]["content"][0]["text"].as_str().unwrap();
        let sess_id = start_text
            .split_whitespace()
            .skip_while(|w| *w != "session")
            .nth(1)
            .expect("missing session id in start output");
        let kill_req = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 8,
            "method": "tools/call",
            "params": {"name": "session", "arguments": {"action": "kill", "session_id": sess_id}}
        });
        w.write_all(kill_req.to_string().as_bytes()).await.unwrap();
        w.write_all(b"\n").await.unwrap();
        w.flush().await.unwrap();

        let mut kill_line = String::new();
        reader.read_line(&mut kill_line).await.unwrap();
        let kill_resp: serde_json::Value = serde_json::from_str(&kill_line).unwrap();
        assert_ne!(
            kill_resp["result"]["isError"], true,
            "session kill failed: {kill_resp}"
        );

        drop(w);
        drop(reader);
        server_task.await.unwrap();
        writer.shutdown();
        let _ = std::fs::remove_file(&metrics_file);
        let _ = std::fs::remove_file(metrics_file.with_extension("jsonl.lock"));
    }
}
