use std::path::Path;

use crate::builtins_code;

const MAX_SYMBOL_LINES: usize = 200;

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum SliceSelectors<'a> {
    Ranges(Vec<(usize, usize)>),
    Symbols(Vec<&'a str>),
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct SliceTarget<'a> {
    pub file: &'a str,
    pub selectors: SliceSelectors<'a>,
}

/// Parses `file:start-end[,start2-end2,...]`, `file:line`, or `file#symbol[,sym2,...]`.
/// Preserves Windows drive prefixes like `C:/foo/bar.rs:10-20,50-60` and `C:/foo/bar.rs#fn_name`,
/// as well as filenames containing `#` when given an explicit `:range` suffix (`foo#1.rs:10-20`).
pub(crate) fn parse_slice_target(spec: &str, default_ctx: usize) -> Option<SliceTarget<'_>> {
    // Try explicit `:range` first so filenames containing `#` (e.g. `foo#1.rs:10-20`)
    // parse cleanly as line ranges instead of misinterpreting `#1.rs:10-20` as a symbol.
    if let Some(target) = parse_range_spec(spec, default_ctx) {
        return Some(target);
    }

    if let Some((file_part, sym_part)) = split_symbol_spec(spec) {
        let symbols: Vec<&str> = sym_part
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        if symbols.is_empty() {
            return None;
        }
        return Some(SliceTarget {
            file: file_part,
            selectors: SliceSelectors::Symbols(symbols),
        });
    }

    None
}

fn parse_range_spec(spec: &str, default_ctx: usize) -> Option<SliceTarget<'_>> {
    let colon = spec.rfind(':')?;
    let path_part = &spec[..colon];
    let range_part = &spec[colon + 1..];
    if path_part.is_empty() || range_part.is_empty() {
        return None;
    }

    let mut ranges = Vec::new();
    for seg in range_part.split(',') {
        let seg = seg.trim();
        if seg.is_empty() {
            return None;
        }
        ranges.push(parse_single_range(seg, default_ctx)?);
    }
    if ranges.is_empty() {
        return None;
    }
    Some(SliceTarget {
        file: path_part,
        selectors: SliceSelectors::Ranges(ranges),
    })
}

fn split_symbol_spec(spec: &str) -> Option<(&str, &str)> {
    let hash = spec.rfind('#')?;
    // Ensure `#` is in the filename suffix, not part of a parent directory name.
    let last_sep = spec.rfind(['/', '\\']);
    if last_sep.is_some_and(|sep| hash < sep) {
        return None;
    }
    let file_part = &spec[..hash];
    let sym_part = &spec[hash + 1..];
    if file_part.is_empty() || sym_part.is_empty() {
        return None;
    }
    Some((file_part, sym_part))
}

fn parse_single_range(seg: &str, default_ctx: usize) -> Option<(usize, usize)> {
    if let Some((a, b)) = seg.split_once('-') {
        let s = a.trim().parse::<usize>().ok()?.max(1);
        let e = if b.trim().is_empty() {
            s.saturating_add(50)
        } else {
            b.trim().parse::<usize>().ok()?.max(s)
        };
        Some((s, e))
    } else {
        let center = seg.parse::<usize>().ok()?.max(1);
        Some((
            center.saturating_sub(default_ctx).max(1),
            center.saturating_add(default_ctx),
        ))
    }
}

/// Resolves a symbol name in `lines` to 1-based inclusive `(start, end)` line ranges.
pub(crate) fn resolve_symbol_ranges(
    lines: &[&str],
    file_path: &str,
    symbol: &str,
) -> Vec<(usize, usize)> {
    if lines.is_empty() || symbol.is_empty() {
        return Vec::new();
    }
    let ext = Path::new(file_path)
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();
    let use_outline = builtins_code::has_outline_rules(&ext);

    let mut matches = Vec::new();
    for (idx, &raw) in lines.iter().enumerate() {
        let line = raw.trim_end_matches('\r');
        let matched = if use_outline && builtins_code::is_outline_line(&ext, line) {
            line_declares_symbol(line, symbol, &ext)
        } else if is_brace_language(&ext) {
            looks_like_member_method_decl(line, symbol)
        } else if !use_outline {
            line_declares_symbol(line, symbol, &ext)
        } else {
            false
        };
        if !matched {
            continue;
        }
        let start_1 = idx + 1;
        let end_1 = find_symbol_end_line(lines, idx, &ext);
        matches.push((start_1, end_1));
    }
    matches
}

fn looks_like_member_method_decl(line: &str, symbol: &str) -> bool {
    let trimmed = line.trim();
    if trimmed.is_empty()
        || trimmed.starts_with("//")
        || trimmed.starts_with("/*")
        || trimmed.starts_with('*')
        || trimmed.starts_with("return ")
        || trimmed.starts_with("throw ")
        || trimmed.starts_with("if ")
        || trimmed.starts_with("if(")
        || trimmed.starts_with("for ")
        || trimmed.starts_with("for(")
        || trimmed.starts_with("while ")
        || trimmed.starts_with("while(")
        || trimmed.starts_with("switch ")
        || trimmed.starts_with("catch ")
        || trimmed.starts_with("else ")
        || trimmed.starts_with("new ")
    {
        return false;
    }
    let bytes = trimmed.as_bytes();
    let mut offset = 0;
    while let Some(pos) = trimmed[offset..].find(symbol) {
        let start = offset + pos;
        let end = start + symbol.len();
        let left_ok = start == 0 || !is_ident_byte(bytes[start - 1]);
        let right_ok = end == bytes.len() || !is_ident_byte(bytes[end]);
        if left_ok && right_ok {
            let before = trimmed[..start].trim_end();
            let after = trimmed[end..].trim_start();
            let is_call_receiver =
                before.ends_with('.') || before.ends_with("::") || before.ends_with("->");
            let has_assignment_before = before.contains('=');
            let followed_by_params = after.starts_with('(');
            let has_header_shape =
                trimmed.ends_with('{') || trimmed.ends_with(')') || trimmed.contains(") throws ");
            if !is_call_receiver && !has_assignment_before && followed_by_params && has_header_shape
            {
                return true;
            }
        }
        let step = trimmed[start..].chars().next().map_or(1, char::len_utf8);
        offset = start + step;
    }
    false
}

/// Checks whether a declaration line declares `symbol` (not merely mentioning it in a
/// parameter list, return type, or generic bound).
fn line_declares_symbol(line: &str, symbol: &str, ext: &str) -> bool {
    if ext == "md" || ext == "markdown" {
        let heading = line.trim_start().trim_start_matches('#').trim();
        return heading.eq_ignore_ascii_case(symbol)
            || heading.to_lowercase().contains(&symbol.to_lowercase());
    }
    if let Some(declared) = extract_declared_name(line) {
        return declared == symbol;
    }
    // For declarations without a recognizable keyword (e.g. C/C++/Java method headers or
    // non-outline languages), only scan the header portion before `(` / `->` / `=` / `{`
    // so parameter types and return types do not produce false positives.
    let header_end = line
        .find(['(', '=', '{'])
        .unwrap_or(line.len());
    contains_whole_ident(&line[..header_end], symbol)
}

/// Extracts the primary identifier name introduced by a standard declaration keyword
/// (`fn`, `struct`, `enum`, `trait`, `type`, `const`, `static`, `mod`, `def`, `class`,
/// `interface`, `function`, `func`, `record`, `object`, `impl`, `let`, `var`, `val`).
fn extract_declared_name(line: &str) -> Option<&str> {
    let trimmed = line.trim();
    const DECL_KEYWORDS: &[&str] = &[
        "fn",
        "struct",
        "enum",
        "trait",
        "type",
        "const",
        "static",
        "mod",
        "def",
        "class",
        "interface",
        "function",
        "func",
        "record",
        "object",
        "let",
        "var",
        "val",
        "macro_rules!",
    ];

    let bytes = trimmed.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        // Stop scanning once we enter parameter lists, bodies, or assignments.
        if matches!(bytes[i], b'(' | b'{' | b'=') {
            break;
        }
        if is_ident_byte(bytes[i]) {
            let start = i;
            while i < bytes.len() && (is_ident_byte(bytes[i]) || bytes[i] == b'!') {
                i += 1;
            }
            let tok = &trimmed[start..i];
            if tok == "func" {
                // Go method receiver: `func (r *Recv) MethodName(...)`
                let mut rest = trimmed[i..].trim_start();
                if rest.starts_with('(') {
                    if let Some(close) = rest.find(')') {
                        rest = rest[close + 1..].trim_start();
                    }
                }
                return take_leading_ident(rest);
            }
            if tok == "impl" {
                // `impl<T> Trait for Type` or `impl Type` — avoid shadowing struct/fn names.
                return None;
            }
            if DECL_KEYWORDS.contains(&tok) {
                let mut rest = trimmed[i..].trim_start();
                // Skip optional Java/Kotlin/C# generics or JS `*` generator marker before name.
                if rest.starts_with('*') {
                    rest = rest[1..].trim_start();
                }
                if rest.starts_with('<') {
                    if let Some(close) = find_matching_angle(rest) {
                        rest = rest[close + 1..].trim_start();
                    }
                }
                // `static mut FOO` / `const fn foo` / `type alias`
                if tok == "static" && rest.starts_with("mut") {
                    let after_mut = &rest[3..];
                    if after_mut.starts_with(|c: char| c.is_ascii_whitespace()) {
                        rest = after_mut.trim_start();
                    }
                }
                if let Some(name) = take_leading_ident(rest) {
                    if !matches!(name, "fn" | "async" | "unsafe" | "extern" | "mut") {
                        return Some(name);
                    }
                }
            }
            continue;
        }
        let step = trimmed[i..].chars().next().map_or(1, char::len_utf8);
        i += step;
    }
    None
}

fn find_matching_angle(s: &str) -> Option<usize> {
    let mut depth = 0i32;
    for (idx, b) in s.bytes().enumerate() {
        match b {
            b'<' => depth += 1,
            b'>' => {
                depth -= 1;
                if depth == 0 {
                    return Some(idx);
                }
            }
            _ => {}
        }
    }
    None
}

fn take_leading_ident(s: &str) -> Option<&str> {
    let mut end = 0;
    for (idx, ch) in s.char_indices() {
        if ch.is_alphanumeric() || ch == '_' || ch == '$' {
            end = idx + ch.len_utf8();
        } else {
            break;
        }
    }
    (end > 0).then(|| &s[..end])
}

fn contains_whole_ident(haystack: &str, needle: &str) -> bool {
    let bytes = haystack.as_bytes();
    let mut offset = 0;
    while let Some(pos) = haystack[offset..].find(needle) {
        let start = offset + pos;
        let end = start + needle.len();
        let left_ok = start == 0 || !is_ident_byte(bytes[start - 1]);
        let right_ok = end == bytes.len() || !is_ident_byte(bytes[end]);
        if left_ok && right_ok {
            return true;
        }
        let step = haystack[start..].chars().next().map_or(1, char::len_utf8);
        offset = start + step;
    }
    false
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn find_symbol_end_line(lines: &[&str], start_idx: usize, ext: &str) -> usize {
    let max_idx = (start_idx + MAX_SYMBOL_LINES - 1).min(lines.len().saturating_sub(1));
    if matches!(ext, "md" | "markdown") {
        return find_markdown_end(lines, start_idx, max_idx);
    }
    if matches!(ext, "py" | "pyi" | "yaml" | "yml") {
        return find_indent_end(lines, start_idx, max_idx);
    }
    if is_brace_language(ext) {
        return find_brace_end(lines, start_idx, max_idx, ext);
    }
    (start_idx + 30).min(max_idx) + 1
}

fn is_brace_language(ext: &str) -> bool {
    matches!(
        ext,
        "rs" | "java"
            | "kt"
            | "kts"
            | "cs"
            | "ts"
            | "tsx"
            | "js"
            | "jsx"
            | "mjs"
            | "cjs"
            | "go"
            | "c"
            | "h"
            | "cc"
            | "cpp"
            | "hpp"
            | "cxx"
    )
}

fn has_backtick_strings(ext: &str) -> bool {
    matches!(ext, "ts" | "tsx" | "js" | "jsx" | "mjs" | "cjs" | "go")
}

#[derive(Default)]
struct BraceScanState {
    block_comment_depth: usize,
    /// Active Rust raw string with `hashes` `#` delimiters (e.g. `r#"..."#` -> `Some(1)`).
    rust_raw_hashes: Option<usize>,
    /// Active multi-line backtick string (JS/TS template literal or Go raw string).
    in_backtick: bool,
}

fn find_brace_end(lines: &[&str], start_idx: usize, max_idx: usize, ext: &str) -> usize {
    let mut depth = 0i32;
    let mut saw_open = false;
    let is_rust = ext == "rs";
    let allow_backtick = has_backtick_strings(ext);
    let mut state = BraceScanState::default();
    for (idx, &raw) in lines.iter().enumerate().take(max_idx + 1).skip(start_idx) {
        let (opens, closes, ends_semi) = scan_line_braces(raw, is_rust, allow_backtick, &mut state);
        if opens > 0 {
            saw_open = true;
        }
        depth += opens - closes;
        if saw_open && depth <= 0 {
            return idx + 1;
        }
        if !saw_open && ends_semi {
            return idx + 1;
        }
    }
    max_idx + 1
}

/// Scans a single line for `{`, `}`, and trailing `;` outside comments, Rust raw strings,
/// backtick strings (JS/TS/Go), and regular string/char literals.
fn scan_line_braces(
    line: &str,
    is_rust: bool,
    allow_backtick: bool,
    state: &mut BraceScanState,
) -> (i32, i32, bool) {
    let bytes = line.as_bytes();
    let mut i = 0;
    let mut opens = 0i32;
    let mut closes = 0i32;
    let mut in_str: Option<u8> = None;
    let mut last_code_byte = 0u8;

    while i < bytes.len() {
        let b = bytes[i];
        // 1. Inside a multi-line block comment `/* ... */` (nested in Rust).
        if state.block_comment_depth > 0 {
            if is_rust && b == b'/' && bytes.get(i + 1) == Some(&b'*') {
                state.block_comment_depth += 1;
                i += 2;
                continue;
            }
            if b == b'*' && bytes.get(i + 1) == Some(&b'/') {
                state.block_comment_depth -= 1;
                i += 2;
                continue;
            }
            i += 1;
            continue;
        }
        // 2. Inside a Rust raw string `r#"..."#`.
        if let Some(hashes) = state.rust_raw_hashes {
            if b == b'"' {
                let mut matched = 0usize;
                while matched < hashes && bytes.get(i + 1 + matched) == Some(&b'#') {
                    matched += 1;
                }
                if matched == hashes {
                    state.rust_raw_hashes = None;
                    i += 1 + hashes;
                    continue;
                }
            }
            i += 1;
            continue;
        }
        // 3. Inside a backtick string (JS/TS template literal or Go raw string).
        if state.in_backtick {
            if b == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if b == b'`' {
                state.in_backtick = false;
            }
            i += 1;
            continue;
        }
        // 4. Inside a single-line `"..."` or `'...'` literal.
        if let Some(q) = in_str {
            if b == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if b == q {
                in_str = None;
            }
            i += 1;
            continue;
        }
        // Comments
        if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
            break;
        }
        if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
            state.block_comment_depth = 1;
            i += 2;
            continue;
        }
        // Rust raw strings: `r"..."`, `r#"..."#`, `br"..."`, `br#"..."#`, `cr#"..."#`
        if is_rust {
            if let Some((after_open, hashes)) = parse_rust_raw_string_open(bytes, i) {
                state.rust_raw_hashes = Some(hashes);
                i = after_open;
                continue;
            }
        }
        if allow_backtick && b == b'`' {
            state.in_backtick = true;
            i += 1;
            continue;
        }
        if b == b'"' {
            in_str = Some(b'"');
            i += 1;
            continue;
        }
        if b == b'\'' {
            if is_rust {
                if let Some(end_quote) = rust_char_literal_end(line, i) {
                    i = end_quote + 1;
                    continue;
                }
                // Lifetime or label (`'a`, `'static`, `'_`): do not open a string state.
                i += 1;
                continue;
            }
            in_str = Some(b'\'');
            i += 1;
            continue;
        }
        if b == b'{' {
            opens += 1;
        } else if b == b'}' {
            closes += 1;
        }
        if !b.is_ascii_whitespace() {
            last_code_byte = b;
        }
        i += 1;
    }
    (opens, closes, last_code_byte == b';')
}

/// Checks if `bytes[i..]` starts a Rust raw string (`r"..."`, `r#"..."#`, `br#"..."#`, `cr#"..."#`)
/// not preceded by an identifier character. Returns `(index_after_opening_quote, hash_count)`.
fn parse_rust_raw_string_open(bytes: &[u8], i: usize) -> Option<(usize, usize)> {
    if i > 0 && is_ident_byte(bytes[i - 1]) {
        return None;
    }
    let r_pos = if bytes[i] == b'r' {
        i
    } else if matches!(bytes[i], b'b' | b'c') && bytes.get(i + 1) == Some(&b'r') {
        i + 1
    } else {
        return None;
    };
    let mut j = r_pos + 1;
    while bytes.get(j) == Some(&b'#') {
        j += 1;
    }
    if bytes.get(j) == Some(&b'"') {
        Some((j + 1, j - (r_pos + 1)))
    } else {
        None
    }
}

/// If `line[quote_idx..]` begins a Rust char literal (`'a'`, `'\n'`, `'\x7f'`, `'\u{...}'`),
/// returns the byte index of the closing `'`. Returns `None` for lifetimes like `'a` or `'static`.
fn rust_char_literal_end(line: &str, quote_idx: usize) -> Option<usize> {
    let rest = line.get(quote_idx + 1..)?;
    let mut chars = rest.char_indices();
    let (_, first) = chars.next()?;
    if first == '\\' {
        // Escaped char literal: scan up to the closing `'` within 12 bytes (`'\u{10FFFF}'` is 11).
        let mut escaped = true;
        for (rel, ch) in chars {
            if rel > 12 {
                return None;
            }
            if escaped {
                escaped = false;
                continue;
            }
            if ch == '\'' {
                return Some(quote_idx + 1 + rel);
            }
            if ch == '\\' {
                escaped = true;
            }
        }
        return None;
    }
    // Single unescaped char literal: next char must immediately be `'`.
    let (rel_close, next_ch) = chars.next()?;
    if next_ch == '\'' {
        Some(quote_idx + 1 + rel_close)
    } else {
        None
    }
}

fn find_indent_end(lines: &[&str], start_idx: usize, max_idx: usize) -> usize {
    let base_indent = leading_spaces(lines[start_idx]);
    let mut paren_depth = count_bracket_delta(lines[start_idx]);
    let mut last_non_empty = start_idx;
    for (idx, &raw) in lines.iter().enumerate().take(max_idx + 1).skip(start_idx + 1) {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        if paren_depth > 0 {
            // Still inside a multi-line signature like `def foo(\n a: int,\n) -> int:`.
            paren_depth = (paren_depth + count_bracket_delta(raw)).max(0);
            last_non_empty = idx;
            continue;
        }
        if leading_spaces(raw) <= base_indent {
            return last_non_empty + 1;
        }
        paren_depth = (paren_depth + count_bracket_delta(raw)).max(0);
        last_non_empty = idx;
    }
    last_non_empty + 1
}

/// Counts net `(`/`[`/`{` minus `)`/`]`/`}` on a Python/YAML line outside strings and `#` comments.
fn count_bracket_delta(line: &str) -> i32 {
    let bytes = line.as_bytes();
    let mut i = 0;
    let mut delta = 0i32;
    let mut in_str: Option<u8> = None;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = in_str {
            if b == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if b == q {
                in_str = None;
            }
            i += 1;
            continue;
        }
        if b == b'#' {
            break;
        }
        if b == b'"' || b == b'\'' {
            in_str = Some(b);
        } else if matches!(b, b'(' | b'[' | b'{') {
            delta += 1;
        } else if matches!(b, b')' | b']' | b'}') {
            delta -= 1;
        }
        i += 1;
    }
    delta
}

fn leading_spaces(line: &str) -> usize {
    line.bytes()
        .take_while(|&b| b == b' ' || b == b'\t')
        .map(|b| if b == b'\t' { 4 } else { 1 })
        .sum()
}

fn find_markdown_end(lines: &[&str], start_idx: usize, max_idx: usize) -> usize {
    let base_level = lines[start_idx]
        .trim_start()
        .bytes()
        .take_while(|&b| b == b'#')
        .count();
    let mut active_fence: Option<(u8, usize)> = None;
    for (idx, &raw) in lines.iter().enumerate().take(max_idx + 1).skip(start_idx + 1) {
        let trimmed = raw.trim_start();
        if let Some((fence_ch, fence_len)) = active_fence {
            let run = trimmed.bytes().take_while(|&b| b == fence_ch).count();
            if run >= fence_len && trimmed[run..].trim().is_empty() {
                active_fence = None;
            }
            continue;
        }
        if trimmed.starts_with("```") {
            let run = trimmed.bytes().take_while(|&b| b == b'`').count();
            active_fence = Some((b'`', run));
            continue;
        }
        if trimmed.starts_with("~~~") {
            let run = trimmed.bytes().take_while(|&b| b == b'~').count();
            active_fence = Some((b'~', run));
            continue;
        }
        if trimmed.starts_with('#') {
            let level = trimmed.bytes().take_while(|&b| b == b'#').count();
            let after = trimmed.as_bytes().get(level).copied();
            let valid_atx = (1..=6).contains(&level)
                && matches!(after, None | Some(b' ' | b'\t'));
            if valid_atx && level <= base_level {
                return idx;
            }
        }
    }
    max_idx + 1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_multi_range_and_symbol_specs_including_windows_paths() {
        assert_eq!(
            parse_slice_target("C:/repo/Foo.java:10-20,50-60,80", 5),
            Some(SliceTarget {
                file: "C:/repo/Foo.java",
                selectors: SliceSelectors::Ranges(vec![(10, 20), (50, 60), (75, 85)]),
            })
        );
        assert_eq!(
            parse_slice_target("C:/repo/Foo.java#saveConvoi,deleteConvoi", 10),
            Some(SliceTarget {
                file: "C:/repo/Foo.java",
                selectors: SliceSelectors::Symbols(vec!["saveConvoi", "deleteConvoi"]),
            })
        );
        // Filename containing `#` with explicit line range parses as range, not symbol.
        assert_eq!(
            parse_slice_target("foo#1.rs:10-20", 10),
            Some(SliceTarget {
                file: "foo#1.rs",
                selectors: SliceSelectors::Ranges(vec![(10, 20)]),
            })
        );
        assert_eq!(parse_slice_target("no_range.rs", 10), None);
    }

    #[test]
    fn resolves_java_and_rust_method_blocks() {
        let java = vec![
            "public class Demo {",
            "    public void first() {",
            "        System.out.println(\"}\");",
            "    }",
            "    public int second(int x) {",
            "        if (x > 0) {",
            "            return x;",
            "        }",
            "        return 0;",
            "    }",
            "}",
        ];
        assert_eq!(resolve_symbol_ranges(&java, "Demo.java", "first"), vec![(2, 4)]);
        assert_eq!(resolve_symbol_ranges(&java, "Demo.java", "second"), vec![(5, 10)]);
        assert!(resolve_symbol_ranges(&java, "Demo.java", "missing").is_empty());
    }

    #[test]
    fn rust_lifetimes_raw_strings_block_comments_and_declaration_anchoring() {
        let rs = vec![
            "pub struct ExecCtx {",
            "    pub ok: bool,",
            "}",
            "pub fn borrow_one<'a>(ctx: &'a ExecCtx) -> &'a str {",
            "    let raw1 = r\"\\\";",
            "    let raw2 = r#\"{\"}\"#;",
            "    /* } block comment",
            "       still comment } */",
            "    let brace = '{';",
            "    let escaped = '\\'';",
            "    \"ok\"",
            "}",
            "pub fn single_lifetime<'a>(x: i32) -> i32 {",
            "    x + 1",
            "}",
        ];
        // `#ExecCtx` must match only `struct ExecCtx`, NOT `fn borrow_one(ctx: &ExecCtx)`.
        assert_eq!(resolve_symbol_ranges(&rs, "lib.rs", "ExecCtx"), vec![(1, 3)]);
        assert_eq!(resolve_symbol_ranges(&rs, "lib.rs", "borrow_one"), vec![(4, 12)]);
        assert_eq!(resolve_symbol_ranges(&rs, "lib.rs", "single_lifetime"), vec![(13, 15)]);

        let ts = vec![
            "export function render(x: string): string {",
            "  const tpl = `hello }",
            "  world {`;",
            "  return tpl + x;",
            "}",
        ];
        assert_eq!(resolve_symbol_ranges(&ts, "app.ts", "render"), vec![(1, 5)]);
    }

    #[test]
    fn resolves_python_multiline_signature_and_markdown_code_fences() {
        let py = vec![
            "def alpha(",
            "    a: int,",
            "    b: int,",
            ") -> int:",
            "    return a + b",
            "",
            "def beta():",
            "    return 2",
        ];
        assert_eq!(resolve_symbol_ranges(&py, "app.py", "alpha"), vec![(1, 5)]);
        assert_eq!(resolve_symbol_ranges(&py, "app.py", "beta"), vec![(7, 8)]);

        let md = vec![
            "## Раздел",
            "```bash",
            "# comment inside fence",
            "echo hi",
            "```",
            "#not-a-heading",
            "Текст",
            "## Другой",
        ];
        assert_eq!(resolve_symbol_ranges(&md, "notes.md", "Раздел"), vec![(1, 7)]);
        assert!(!contains_whole_ident("префикс_тест", "тест_нет"));
    }
}
