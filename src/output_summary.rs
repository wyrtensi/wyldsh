use std::collections::HashMap;
use std::fmt::Write as _;
use std::path::Path;

use crate::builtins_code;
use crate::output::{
    first_subcommand_skipping, normalize_cmd_verb, split_shell_top_level,
    tokenize_stage_without_redirects,
};

const MAX_OUTLINE_ITEMS: usize = 12;
const MAX_DIFF_FILES: usize = 6;
const MAX_ITEM_CHARS: usize = 72;

/// Summarizes code declarations found in omitted trailing lines of a `cat`/`slice` spill.
/// Returns `None` when the file extension has no outline rules or no declarations are found.
pub(crate) fn summarize_omitted_code_outline(
    omitted_lines: &[&str],
    file_path: &str,
    first_omitted_line: usize,
    max_bytes: usize,
) -> Option<String> {
    if omitted_lines.is_empty() || max_bytes < 64 {
        return None;
    }
    let ext = Path::new(file_path)
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase)?;
    if !builtins_code::has_outline_rules(&ext) {
        return None;
    }

    let mut items: Vec<String> = Vec::new();
    let mut total_found = 0usize;
    let code = builtins_code::mask_text_blocks(&ext, omitted_lines);
    for (idx, &raw) in omitted_lines.iter().enumerate() {
        if !builtins_code::is_outline_line(&ext, code[idx]) {
            continue;
        }
        total_found += 1;
        if items.len() < MAX_OUTLINE_ITEMS {
            let line_no = first_omitted_line + idx;
            let trimmed = truncate_chars(raw.trim(), MAX_ITEM_CHARS);
            items.push(format!("L{line_no}: {trimmed}"));
        }
    }
    if items.is_empty() {
        return None;
    }

    let mut out = format!("[omitted outline ({total_found} symbols):");
    let mut shown = 0usize;
    for item in &items {
        let sep = if shown == 0 { " " } else { " | " };
        // Leave room for a closing ` (+N more)]` suffix.
        if out.len() + sep.len() + item.len() + 16 > max_bytes {
            break;
        }
        out.push_str(sep);
        out.push_str(item);
        shown += 1;
    }
    if shown == 0 {
        return None;
    }
    let remaining = total_found.saturating_sub(shown);
    if remaining > 0 {
        out.push_str(&format!(" (+{remaining} more)"));
    }
    out.push(']');
    (out.len() <= max_bytes).then_some(out)
}

#[derive(Default)]
struct DiffFileStat<'a> {
    path: &'a str,
    adds: usize,
    dels: usize,
}

fn parse_unified_hunk_counts(line: &str) -> Option<(usize, usize)> {
    let rest = line.strip_prefix("@@ -")?;
    let (ranges, _) = rest.split_once(" @@")?;
    let (old_spec, new_spec) = ranges.split_once(" +")?;
    let parse_count = |spec: &str| -> Option<usize> {
        match spec.split_once(',') {
            Some((start, cnt)) => {
                let _ = start.parse::<usize>().ok()?;
                cnt.parse::<usize>().ok()
            }
            None => {
                let _ = spec.parse::<usize>().ok()?;
                Some(1)
            }
        }
    };
    Some((parse_count(old_spec)?, parse_count(new_spec)?))
}

fn clean_diff_header_path(raw: &str) -> &str {
    let before_tab = raw.split('\t').next().unwrap_or(raw).trim();
    let unquoted = before_tab
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .unwrap_or(before_tab);
    unquoted.strip_prefix("b/").unwrap_or(unquoted)
}

fn parse_git_diff_b_path(rest: &str) -> &str {
    if let Some((_, b_side)) = rest.rsplit_once(" b/") {
        return b_side.trim_end_matches('"');
    }
    let tok = rest.split_whitespace().nth(1).unwrap_or(rest);
    clean_diff_header_path(tok)
}

/// Summarizes omitted unified diff lines (both multi-file `git diff` and single-file `diff -u`).
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn summarize_omitted_diff(omitted_lines: &[&str], max_bytes: usize) -> Option<String> {
    summarize_omitted_diff_from(omitted_lines, 0, max_bytes)
}

/// Summarizes omitted unified diff lines (`kept..all_lines.len()`), tracking active file headers
/// and exact hunk line counts from line 0 so SQL `--- comment` lines inside hunks are never
/// misread as file headers and both `git diff` and plain `---`/`+++` headers are counted.
pub(crate) fn summarize_omitted_diff_from(
    all_lines: &[&str],
    kept: usize,
    max_bytes: usize,
) -> Option<String> {
    if kept >= all_lines.len() || max_bytes < 48 {
        return None;
    }
    let mut files: Vec<DiffFileStat<'_>> = Vec::new();
    let mut active_file: Option<&str> = None;
    let mut pending_git_header = false;
    let mut old_rem = 0usize;
    let mut new_rem = 0usize;
    let mut orphan_adds = 0usize;
    let mut orphan_dels = 0usize;
    let mut omitted_hunks = 0usize;

    let mut i = 0usize;
    while i < all_lines.len() {
        let line = all_lines[i];
        let in_omitted = i >= kept;
        let in_hunk = old_rem > 0 || new_rem > 0;

        if !in_hunk {
            if let Some(rest) = line.strip_prefix("diff --git ") {
                let path = parse_git_diff_b_path(rest);
                active_file = Some(path);
                pending_git_header = true;
                if in_omitted {
                    select_or_push_diff_file(&mut files, path);
                }
                i += 1;
                continue;
            }
            if let (Some(old_hdr), Some(new_hdr)) = (
                line.strip_prefix("--- "),
                all_lines.get(i + 1).and_then(|s| s.strip_prefix("+++ ")),
            ) {
                let candidate = clean_diff_header_path(new_hdr);
                let path = if candidate == "/dev/null" {
                    let old_clean = clean_diff_header_path(old_hdr);
                    old_clean.strip_prefix("a/").unwrap_or(old_clean)
                } else {
                    candidate
                };
                if !path.is_empty() {
                    active_file = Some(path);
                    pending_git_header = false;
                    if in_omitted || (i + 1) >= kept {
                        select_or_push_diff_file(&mut files, path);
                    }
                }
                i += 2;
                continue;
            }
            if let Some(new_hdr) = pending_git_header
                .then(|| line.strip_prefix("+++ "))
                .flatten()
            {
                let candidate = clean_diff_header_path(new_hdr);
                if candidate != "/dev/null" && !candidate.is_empty() {
                    active_file = Some(candidate);
                    if in_omitted {
                        select_or_push_diff_file(&mut files, candidate);
                    }
                }
                pending_git_header = false;
                i += 1;
                continue;
            }
            if let Some((o, n)) = parse_unified_hunk_counts(line) {
                old_rem = o;
                new_rem = n;
                pending_git_header = false;
                if in_omitted {
                    omitted_hunks += 1;
                    if let Some(path) = active_file {
                        select_or_push_diff_file(&mut files, path);
                    }
                }
                i += 1;
                continue;
            }
            // Fallback for truncated or headerless unified diff fragments starting mid-hunk.
            if in_omitted && line.starts_with('+') && !line.starts_with("+++") {
                if let Some(path) = active_file {
                    select_or_push_diff_file(&mut files, path);
                    files.last_mut().unwrap().adds += 1;
                } else {
                    orphan_adds += 1;
                }
            } else if in_omitted && line.starts_with('-') && !line.starts_with("---") {
                if let Some(path) = active_file {
                    select_or_push_diff_file(&mut files, path);
                    files.last_mut().unwrap().dels += 1;
                } else {
                    orphan_dels += 1;
                }
            }
            i += 1;
            continue;
        }

        // Inside an active `@@ -old +new @@` hunk: lines beginning with `-` (even `--- sql`)
        // or `+` (even `+++ divider`) are content lines, never file headers!
        if line.starts_with("\\ ") {
            i += 1;
            continue;
        }
        if line.starts_with('-') && old_rem > 0 {
            old_rem -= 1;
            if in_omitted {
                if let Some(path) = active_file {
                    select_or_push_diff_file(&mut files, path);
                    files.last_mut().unwrap().dels += 1;
                } else {
                    orphan_dels += 1;
                }
            }
            i += 1;
            continue;
        }
        if line.starts_with('+') && new_rem > 0 {
            new_rem -= 1;
            if in_omitted {
                if let Some(path) = active_file {
                    select_or_push_diff_file(&mut files, path);
                    files.last_mut().unwrap().adds += 1;
                } else {
                    orphan_adds += 1;
                }
            }
            i += 1;
            continue;
        }
        if (line.starts_with(' ') || line.is_empty()) && old_rem > 0 && new_rem > 0 {
            old_rem -= 1;
            new_rem -= 1;
            i += 1;
            continue;
        }
        // Unexpected line before hunk counts reached zero (e.g. truncated diff): exit hunk and re-evaluate.
        old_rem = 0;
        new_rem = 0;
    }

    if files.is_empty() {
        if orphan_adds == 0 && orphan_dels == 0 && omitted_hunks == 0 {
            return None;
        }
        let summary = format!(
            "[omitted diff summary: +{orphan_adds}/-{orphan_dels} lines across {omitted_hunks} hunk(s)]"
        );
        return (summary.len() <= max_bytes).then_some(summary);
    }

    let mut out = if orphan_adds > 0 || orphan_dels > 0 {
        format!(
            "[omitted diff summary: current (+{orphan_adds}/-{orphan_dels}), {} more file(s) — ",
            files.len()
        )
    } else if omitted_hunks > 0 {
        format!(
            "[omitted diff summary: {} file(s), {omitted_hunks} hunk(s) — ",
            files.len()
        )
    } else {
        format!("[omitted diff summary: {} file(s) — ", files.len())
    };
    let mut shown = 0usize;
    for stat in files.iter().take(MAX_DIFF_FILES) {
        let entry = format!("{} (+{}/-{})", stat.path, stat.adds, stat.dels);
        let sep = if shown == 0 { "" } else { ", " };
        if out.len() + sep.len() + entry.len() + 14 > max_bytes {
            break;
        }
        out.push_str(sep);
        out.push_str(&entry);
        shown += 1;
    }
    if shown == 0 {
        return None;
    }
    let extra = files.len().saturating_sub(shown);
    if extra > 0 {
        out.push_str(&format!(", +{extra} more"));
    }
    out.push(']');
    (out.len() <= max_bytes).then_some(out)
}

fn select_or_push_diff_file<'a>(files: &mut Vec<DiffFileStat<'a>>, path: &'a str) {
    if files.last().is_some_and(|f| f.path == path) {
        return;
    }
    if let Some(pos) = files.iter().position(|f| f.path == path) {
        if pos + 1 != files.len() {
            let item = files.remove(pos);
            files.push(item);
        }
        return;
    }
    files.push(DiffFileStat {
        path,
        adds: 0,
        dels: 0,
    });
}

fn truncate_chars(s: &str, max_chars: usize) -> &str {
    match s.char_indices().nth(max_chars) {
        Some((idx, _)) => &s[..idx],
        None => s,
    }
}

/// Opt-in (`compact: true`) summaries of known human-readable diagnostic/test/install formats.
/// Operates on captured text only: never launches a second process or changes exit status.
/// Intentionally skips `git diff` so wyldsh's `fold_noisy_git_diff` / `summarize_omitted_diff`
/// stay authoritative.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum OptInSummary {
    TypeScript,
    Go,
    Tests,
    Lint,
    Install,
}

impl OptInSummary {
    pub(crate) fn classify(cmd: &str) -> Option<Self> {
        if split_shell_top_level(cmd, false).len() != 1
            || split_shell_top_level(cmd, true).len() != 1
        {
            return None;
        }
        let tokens = tokenize_stage_without_redirects(cmd);
        let (program, args) = tokens.split_first()?;
        let verb = normalize_cmd_verb(program);
        if args.iter().any(|a| {
            matches!(
                a.as_str(),
                "-json" | "--json" | "--porcelain" | "--format" | "-z" | "--message-format=json"
            ) || a.starts_with("--format=")
                || a.starts_with("--porcelain=")
        }) {
            return None;
        }
        let sub = first_subcommand_skipping(
            args,
            &[
                "-C",
                "--cwd",
                "--prefix",
                "--dir",
                "-c",
                "--git-dir",
                "--work-tree",
            ],
        );
        let tool = match verb.as_str() {
            "go" if sub?.1 == "test" => return Some(Self::Go),
            "cargo" if sub?.1 == "test" => return Some(Self::Tests),
            "python" | "py" | "python3" if args.first()?.as_str() == "-m" => args.get(1)?.as_str(),
            "npx" | "pnpx" | "pnpm" | "npm" | "yarn" | "bun" => {
                let (idx, sub) = sub?;
                match sub {
                    "exec" | "run" => args.get(idx + 1)?.as_str(),
                    "install" | "i" | "ci" | "add" => return Some(Self::Install),
                    _ => sub,
                }
            }
            _ => verb.as_str(),
        };
        match tool {
            "tsc" | "typecheck" => Some(Self::TypeScript),
            "eslint" | "lint" => Some(Self::Lint),
            "pytest" | "py.test" => Some(Self::Tests),
            _ => None,
        }
    }

    pub(crate) fn render(self, text: &str) -> Option<String> {
        if text.len() < 80 || text.contains('\0') {
            return None;
        }
        let mut out = match self {
            Self::TypeScript | Self::Lint => render_grouped_diagnostics(text, matches!(self, Self::Lint)),
            _ => render_folded_progress(text, self),
        };
        if !text.ends_with('\n') {
            out.pop();
        }
        (out.len() < text.len()).then_some(out)
    }
}

fn numeric_pair(value: &str, sep: char) -> bool {
    value.split_once(sep).is_some_and(|(line, col)| {
        [line, col]
            .iter()
            .all(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
    })
}

fn parse_diagnostic(line: &str, lint: bool) -> Option<(&str, &str)> {
    if lint {
        let trimmed = line.trim_start();
        let pos = trimmed.find(char::is_whitespace)?;
        let message = trimmed[pos..].trim_start();
        if !numeric_pair(&trimmed[..pos], ':')
            || !matches!(
                message.split_ascii_whitespace().next()?,
                "error" | "warning"
            )
        {
            return None;
        }
        return Some((&trimmed[..pos], message));
    }
    let (path, rest) = line.split_once(": error TS")?;
    let (code, _) = rest.split_once(": ")?;
    if code.is_empty() || !code.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let (_, coords) = path.strip_suffix(')')?.rsplit_once('(')?;
    numeric_pair(coords, ',').then_some((path, &line[path.len() + 2..]))
}

// Only group uninterrupted diagnostic blocks. A filename, caret or indented
// continuation belongs to its original location, not to the preceding group.
fn render_grouped_diagnostics(text: &str, lint: bool) -> String {
    let mut out = String::new();
    let mut lines = text.lines().peekable();
    while let Some(line) = lines.next() {
        let Some((pos, msg)) = parse_diagnostic(line, lint) else {
            writeln!(out, "{line}").unwrap();
            continue;
        };
        let mut groups = vec![(msg, vec![pos])];
        let mut index = HashMap::from([(msg, 0)]);
        let mut last = 0;
        while let Some((pos, msg)) = lines.peek().and_then(|line| parse_diagnostic(line, lint)) {
            lines.next();
            let idx = *index.entry(msg).or_insert_with(|| {
                groups.push((msg, Vec::new()));
                groups.len() - 1
            });
            groups[idx].1.push(pos);
            last = idx;
        }
        if !lint
            && lines
                .peek()
                .is_some_and(|s| s.starts_with(char::is_whitespace))
        {
            // Don't move the final diagnostic away from its continuation.
            let last_pos = groups[last].1.pop().unwrap();
            let last_msg = groups[last].0;
            groups.push((last_msg, vec![last_pos]));
        }
        for (msg, positions) in groups {
            if positions.is_empty() {
                continue;
            }
            writeln!(out, "{}: {msg}", positions.join(", ")).unwrap();
        }
    }
    out
}

fn progress_kind(line: &str, tool: OptInSummary) -> Option<&'static str> {
    match tool {
        OptInSummary::Go if line.starts_with("ok  \t") || line.starts_with("ok\t") => {
            Some("packages passed")
        }
        OptInSummary::Go if line.starts_with("?   \t") && line.ends_with("[no test files]") => {
            Some("packages without tests")
        }
        OptInSummary::Go if line.starts_with("--- PASS: ") && line.ends_with("s)") => {
            Some("tests passed")
        }
        OptInSummary::Tests if line.starts_with("test ") && line.ends_with(" ... ok") => {
            Some("tests passed")
        }
        OptInSummary::Tests
            if line.contains("::") && line.split_ascii_whitespace().nth(1) == Some("PASSED") =>
        {
            Some("tests passed")
        }
        OptInSummary::Install
            if line.starts_with("Progress: resolved ")
                && line.contains(", downloaded ")
                && !line.ends_with("done") =>
        {
            Some("progress updates")
        }
        OptInSummary::Install if line.starts_with("npm http fetch GET 200 ") => {
            Some("successful downloads")
        }
        _ => None,
    }
}

fn render_folded_progress(text: &str, tool: OptInSummary) -> String {
    let mut out = String::new();
    let mut lines = text.lines().peekable();
    while let Some(line) = lines.next() {
        let Some(kind) = progress_kind(line, tool) else {
            writeln!(out, "{line}").unwrap();
            continue;
        };
        let mut count = 1;
        while lines
            .peek()
            .is_some_and(|s| progress_kind(s, tool) == Some(kind))
        {
            lines.next();
            count += 1;
        }
        if count > 1 {
            writeln!(out, "[{count} {kind}]").unwrap();
        } else {
            writeln!(out, "{line}").unwrap();
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn summarizes_omitted_rust_and_java_outline() {
        let lines = vec![
            "    let x = 1;",
            "pub fn alpha(a: i32) -> i32 {",
            "    a + 1",
            "}",
            "pub struct Beta {",
            "    field: String,",
            "}",
        ];
        let summary = summarize_omitted_code_outline(&lines, "src/demo.rs", 50, 400).unwrap();
        assert!(summary.contains("omitted outline (2 symbols)"), "{summary}");
        assert!(summary.contains("L51: pub fn alpha"), "{summary}");
        assert!(summary.contains("L54: pub struct Beta"), "{summary}");
    }

    #[test]
    fn summarizes_omitted_shell_powershell_and_toml_skipping_text_blocks() {
        let sh = vec![
            "cat <<EOF",
            "fake_in_heredoc() {",
            "EOF",
            "real_fn() {",
            "  echo ok",
            "}",
        ];
        let sh_sum = summarize_omitted_code_outline(&sh, "deploy.sh", 10, 400).unwrap();
        assert!(sh_sum.contains("omitted outline (1 symbols)"), "{sh_sum}");
        assert!(sh_sum.contains("L13: real_fn() {"), "{sh_sum}");
        assert!(!sh_sum.contains("fake_in_heredoc"), "{sh_sum}");

        let ps = vec![
            "$doc = @'",
            "function Fake-Ps {",
            "'@",
            "Function Get-Real {",
            "}",
        ];
        let ps_sum = summarize_omitted_code_outline(&ps, "build.ps1", 20, 400).unwrap();
        assert!(ps_sum.contains("omitted outline (1 symbols)"), "{ps_sum}");
        assert!(ps_sum.contains("L23: Function Get-Real {"), "{ps_sum}");
        assert!(!ps_sum.contains("Fake-Ps"), "{ps_sum}");

        let toml = vec![
            "desc = \"\"\"",
            "[fake_table]",
            "\"\"\"",
            "[real_table]",
            "key = 1",
        ];
        let toml_sum = summarize_omitted_code_outline(&toml, "Cargo.toml", 30, 400).unwrap();
        assert!(toml_sum.contains("omitted outline (1 symbols)"), "{toml_sum}");
        assert!(toml_sum.contains("L33: [real_table]"), "{toml_sum}");
        assert!(!toml_sum.contains("fake_table"), "{toml_sum}");
    }

    #[test]
    fn summarizes_omitted_multi_file_mid_file_and_b_prefix_paths() {
        let multi = vec![
            "+truncated_file_add",
            "-truncated_file_del",
            "diff --git a/b/nested.rs b/b/nested.rs",
            "+++ b/b/nested.rs",
            "@@ -1,2 +1,3 @@",
            "+added1",
            "+added2",
            "-removed1",
            "diff --git a/src/b.rs b/src/b.rs",
            "+only_add",
        ];
        let s = summarize_omitted_diff(&multi, 400).unwrap();
        assert!(s.contains("current (+1/-1)"), "{s}");
        assert!(s.contains("2 more file(s)"), "{s}");
        assert!(s.contains("b/nested.rs (+2/-1)"), "{s}");
        assert!(s.contains("src/b.rs (+1/-0)"), "{s}");

        let single = vec!["@@ -10,3 +10,4 @@", "+new_line", "-old_line"];
        let s2 = summarize_omitted_diff(&single, 200).unwrap();
        assert!(s2.contains("+1/-1 lines across 1 hunk(s)"), "{s2}");
    }

    #[test]
    fn summarizes_omitted_sql_comments_and_plain_unified_headers() {
        let sql_diff = "\
diff --git a/migrations/01.sql b/migrations/01.sql
--- a/migrations/01.sql
+++ b/migrations/01.sql
@@ -1,4 +1,4 @@
 SELECT 1;
--- old SQL section divider comment
+++ new SQL section divider comment
-DROP TABLE old_items;
+CREATE TABLE new_items (id INT);
 SELECT 2;
diff --git a/migrations/02.sql b/migrations/02.sql
--- a/migrations/02.sql
+++ b/migrations/02.sql
@@ -10,1 +10,2 @@
 SELECT 3;
+INSERT INTO new_items VALUES (1);
";
        let sql_lines: Vec<&str> = sql_diff.lines().collect();
        let sql_summary = summarize_omitted_diff_from(&sql_lines, 0, 400).unwrap();
        assert!(sql_summary.contains("2 file(s), 2 hunk(s)"), "{sql_summary}");
        assert!(sql_summary.contains("migrations/01.sql (+2/-2)"), "{sql_summary}");
        assert!(sql_summary.contains("migrations/02.sql (+1/-0)"), "{sql_summary}");

        let mid_hunk = summarize_omitted_diff_from(&sql_lines, 4, 400).unwrap();
        assert!(mid_hunk.contains("2 file(s), 1 hunk(s)"), "{mid_hunk}");
        assert!(mid_hunk.contains("migrations/01.sql (+2/-2)"), "{mid_hunk}");

        let plain_diff = [
            "--- old/config.toml",
            "+++ new/config.toml",
            "@@ -1,2 +1,3 @@",
            " port = 8080",
            "-host = \"0.0.0.0\"",
            "+host = \"127.0.0.1\"",
            "+tls = true",
        ];
        let plain_summary = summarize_omitted_diff(&plain_diff, 400).unwrap();
        assert!(
            plain_summary.contains("1 file(s), 1 hunk(s) — new/config.toml (+2/-1)"),
            "{plain_summary}"
        );
    }

    #[test]
    fn opt_in_diagnostics_keep_locations_codes_and_continuations() {
        let msg = "error TS1234: Type 'x' is not assignable to type 'y'.";
        let raw = format!(
            "一.ts(1,1): {msg}\r\nb.ts(2,2): error TS1235: unrelated\r\nc.ts(3,3): {msg}\r\nd.ts(4,4): {msg}\r\n  children differ\r\n"
        );
        let output = OptInSummary::classify("pnpm exec tsc --noEmit --pretty false")
            .unwrap()
            .render(&raw)
            .unwrap();
        assert!(output.contains("一.ts(1,1), c.ts(3,3): error TS1234"));
        assert!(output.contains("b.ts(2,2): error TS1235: unrelated"));
        assert!(output.contains(&format!("d.ts(4,4): {msg}\n  children differ")));
        assert!(OptInSummary::classify("tsc | head").is_none());
        assert!(OptInSummary::classify("git status && tsc").is_none());
        assert!(OptInSummary::classify("git diff").is_none());
    }

    #[test]
    fn opt_in_lint_and_test_progress_preserve_failures() {
        let msg = "error  Avoid using any as a type   @typescript-eslint/no-explicit-any";
        let lint = format!("x.ts\n  1:2  {msg}\n  2:3  {msg}\ny.ts\n  4:5  {msg}\n");
        let out = OptInSummary::Lint.render(&lint).unwrap();
        assert!(out.contains("1:2, 2:3: error"));
        assert!(out.contains("y.ts\n4:5: error"));
        for (command, line) in [
            ("go test ./...", "ok  \texample.com/a\t0.001s"),
            ("cargo test", "test net::test_x ... ok"),
            ("python -m pytest -v", "test_a.py::test_b PASSED [ 20%]"),
            (
                "pnpm install",
                "Progress: resolved 99, reused 0, downloaded 32, added 31",
            ),
        ] {
            let raw = format!(
                "{}--- FAIL: TestRead\n    a.go:77: wrong result\npanic: trace\n",
                format!("{line}\n").repeat(8)
            );
            let out = OptInSummary::classify(command).unwrap().render(&raw).unwrap();
            assert!(out.starts_with("[8 "), "{out}");
            assert!(out.ends_with("--- FAIL: TestRead\n    a.go:77: wrong result\npanic: trace\n"));
        }
        assert!(OptInSummary::classify("go test -json ./...").is_none());
    }
}
