//! Pure-Rust structured data parsers & query built-ins: `yq`, `tomlq`, `jsoncq`, `csv`, and `--schema`.
//!
//! Converts YAML, TOML, JSONC, and CSV/TSV into `serde_json::Value` without external C/crates.io
//! dependencies, then evaluates filters through the built-in `jq` engine (`builtins_code::eval_jq_json_str`).

use std::collections::BTreeMap;
use std::path::Path;

use deno_task_shell::ShellPipeReader;
use serde_json::{Map, Number, Value};

use crate::args::{FlagSpec, ParseOptions, PosixArgParser};
use crate::builtins_code;
use crate::shell::{ExecCtx, PathAccess};
use crate::workspace_cache;

const MAX_DATA_PARSE_DEPTH: usize = 64;

// ---------------------------------------------------------------------------
// 1. JSONC stripper (`//`, `/* ... */`, trailing commas)
// ---------------------------------------------------------------------------

pub(crate) fn strip_jsonc(input: &str) -> String {
    let b = input.as_bytes();
    let mut no_comments = String::with_capacity(input.len());
    let mut i = 0usize;
    let mut in_str = false;
    while i < b.len() {
        if in_str {
            if b[i] == b'\\' && i + 1 < b.len() {
                no_comments.push('\\');
                let ch = input[i + 1..].chars().next().unwrap();
                no_comments.push(ch);
                i += 1 + ch.len_utf8();
                continue;
            }
            if b[i] == b'"' {
                in_str = false;
                no_comments.push('"');
                i += 1;
                continue;
            }
            let ch = input[i..].chars().next().unwrap();
            no_comments.push(ch);
            i += ch.len_utf8();
            continue;
        }
        if b[i] == b'"' {
            in_str = true;
            no_comments.push('"');
            i += 1;
            continue;
        }
        if b[i] == b'/' && i + 1 < b.len() && b[i + 1] == b'/' {
            i += 2;
            while i < b.len() && b[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b[i] == b'/' && i + 1 < b.len() && b[i + 1] == b'*' {
            i += 2;
            let mut closed = false;
            while i + 1 < b.len() {
                if b[i] == b'*' && b[i + 1] == b'/' {
                    i += 2;
                    closed = true;
                    break;
                }
                if b[i] == b'\n' {
                    no_comments.push('\n');
                }
                i += 1;
            }
            if !closed {
                break;
            }
            continue;
        }
        let ch = input[i..].chars().next().unwrap();
        no_comments.push(ch);
        i += ch.len_utf8();
    }

    // Strip trailing commas before `}` or `]` outside strings.
    let nb = no_comments.as_bytes();
    let mut out = String::with_capacity(no_comments.len());
    let mut j = 0usize;
    in_str = false;
    while j < nb.len() {
        if in_str {
            if nb[j] == b'\\' && j + 1 < nb.len() {
                out.push('\\');
                let ch = no_comments[j + 1..].chars().next().unwrap();
                out.push(ch);
                j += 1 + ch.len_utf8();
                continue;
            }
            if nb[j] == b'"' {
                in_str = false;
            }
            let ch = no_comments[j..].chars().next().unwrap();
            out.push(ch);
            j += ch.len_utf8();
            continue;
        }
        if nb[j] == b'"' {
            in_str = true;
            out.push('"');
            j += 1;
            continue;
        }
        if nb[j] == b',' {
            let mut k = j + 1;
            while k < nb.len() && nb[k].is_ascii_whitespace() {
                k += 1;
            }
            if k < nb.len() && matches!(nb[k], b'}' | b']') {
                j += 1;
                continue;
            }
        }
        let ch = no_comments[j..].chars().next().unwrap();
        out.push(ch);
        j += ch.len_utf8();
    }
    out
}

// ---------------------------------------------------------------------------
// 2. Compact `--schema` summary generator
// ---------------------------------------------------------------------------

fn value_type_tag(v: &Value) -> &'static str {
    match v {
        Value::Null => "null",
        Value::Bool(_) => "bool",
        Value::Number(n) => {
            if n.is_i64() || n.is_u64() {
                "int"
            } else {
                "float"
            }
        }
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

fn render_schema_inner(val: &Value, indent: usize, depth: usize, out: &mut String) {
    let pad = "  ".repeat(indent);
    if depth > 6 {
        out.push_str(&format!("{pad}{}\n", value_type_tag(val)));
        return;
    }
    match val {
        Value::Object(map) => {
            out.push_str(&format!("{pad}object ({} keys):\n", map.len()));
            for (idx, (k, v)) in map.iter().enumerate() {
                if idx >= 40 {
                    out.push_str(&format!("{pad}  ... ({} more keys)\n", map.len() - idx));
                    break;
                }
                match v {
                    Value::Object(sub) => {
                        out.push_str(&format!("{pad}  {k}: object ({} keys)\n", sub.len()));
                        if depth < 4 && !sub.is_empty() {
                            for (sidx, (sk, sv)) in sub.iter().enumerate() {
                                if sidx >= 20 {
                                    out.push_str(&format!(
                                        "{pad}    ... ({} more keys)\n",
                                        sub.len() - sidx
                                    ));
                                    break;
                                }
                                out.push_str(&format!("{pad}    {sk}: {}\n", scalar_preview(sv)));
                            }
                        }
                    }
                    Value::Array(arr) => {
                        out.push_str(&format!("{pad}  {k}: array[{}]", arr.len()));
                        if let Some(first) = arr.first() {
                            if let Value::Object(_) = first {
                                out.push_str(" of object:\n");
                                render_schema_inner(first, indent + 2, depth + 2, out);
                            } else {
                                out.push_str(&format!(" of {}\n", value_type_tag(first)));
                            }
                        } else {
                            out.push('\n');
                        }
                    }
                    _ => {
                        out.push_str(&format!("{pad}  {k}: {}\n", scalar_preview(v)));
                    }
                }
            }
        }
        Value::Array(arr) => {
            out.push_str(&format!("{pad}array[{}]", arr.len()));
            if let Some(first) = arr.first() {
                let mut merged_keys: BTreeMap<String, &'static str> = BTreeMap::new();
                if arr.iter().take(20).all(Value::is_object) {
                    for item in arr.iter().take(20) {
                        if let Value::Object(m) = item {
                            for (k, v) in m {
                                merged_keys.entry(k.clone()).or_insert_with(|| value_type_tag(v));
                            }
                        }
                    }
                    out.push_str(&format!(" of object ({} columns):\n", merged_keys.len()));
                    for (k, t) in merged_keys {
                        out.push_str(&format!("{pad}  {k}: {t}\n"));
                    }
                } else {
                    out.push_str(&format!(" of {}\n", value_type_tag(first)));
                }
            } else {
                out.push('\n');
            }
        }
        _ => {
            out.push_str(&format!("{pad}{}\n", scalar_preview(val)));
        }
    }
}

fn scalar_preview(v: &Value) -> String {
    match v {
        Value::Null => "null".to_string(),
        Value::Bool(b) => format!("bool (e.g. {b})"),
        Value::Number(n) => format!("{} (e.g. {n})", value_type_tag(v)),
        Value::String(s) => {
            let clip: String = s.chars().take(32).collect();
            if s.chars().count() > 32 {
                format!("string (e.g. \"{clip}...\")")
            } else {
                format!("string (e.g. \"{clip}\")")
            }
        }
        Value::Array(a) => format!("array[{}]", a.len()),
        Value::Object(m) => format!("object({} keys)", m.len()),
    }
}

pub(crate) fn render_schema_summary(val: &Value) -> String {
    let mut out = String::new();
    render_schema_inner(val, 0, 0, &mut out);
    out
}

// ---------------------------------------------------------------------------
// 3. Pure-Rust TOML parser -> serde_json::Value
// ---------------------------------------------------------------------------

fn strip_toml_comment(line: &str) -> &str {
    let b = line.as_bytes();
    let mut in_dq = false;
    let mut in_sq = false;
    let mut i = 0usize;
    while i < b.len() {
        if in_dq {
            if b[i] == b'\\' && i + 1 < b.len() {
                i += 2;
                continue;
            }
            if b[i] == b'"' {
                in_dq = false;
            }
        } else if in_sq {
            if b[i] == b'\'' {
                in_sq = false;
            }
        } else if b[i] == b'"' {
            in_dq = true;
        } else if b[i] == b'\'' {
            in_sq = true;
        } else if b[i] == b'#' {
            return &line[..i];
        }
        i += 1;
    }
    line
}

fn split_toml_key_path(raw: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut cur = String::new();
    let mut in_q: Option<char> = None;
    for ch in raw.trim().chars() {
        if let Some(q) = in_q {
            if ch == q {
                in_q = None;
            } else {
                cur.push(ch);
            }
        } else if ch == '"' || ch == '\'' {
            in_q = Some(ch);
        } else if ch == '.' {
            let t = cur.trim().to_string();
            if !t.is_empty() {
                parts.push(t);
            }
            cur.clear();
        } else {
            cur.push(ch);
        }
    }
    let t = cur.trim().to_string();
    if !t.is_empty() {
        parts.push(t);
    }
    parts
}

fn split_top_level_commas(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut depth = 0i32;
    let mut in_dq = false;
    let mut in_sq = false;
    let mut prev_esc = false;
    for ch in s.chars() {
        if in_dq {
            cur.push(ch);
            if prev_esc {
                prev_esc = false;
            } else if ch == '\\' {
                prev_esc = true;
            } else if ch == '"' {
                in_dq = false;
            }
            continue;
        }
        if in_sq {
            cur.push(ch);
            if ch == '\'' {
                in_sq = false;
            }
            continue;
        }
        match ch {
            '"' => {
                in_dq = true;
                cur.push(ch);
            }
            '\'' => {
                in_sq = true;
                cur.push(ch);
            }
            '[' | '{' => {
                depth += 1;
                cur.push(ch);
            }
            ']' | '}' => {
                depth -= 1;
                cur.push(ch);
            }
            ',' if depth == 0 => {
                let t = cur.trim().to_string();
                if !t.is_empty() {
                    out.push(t);
                }
                cur.clear();
            }
            _ => cur.push(ch),
        }
    }
    let t = cur.trim().to_string();
    if !t.is_empty() {
        out.push(t);
    }
    out
}

fn parse_toml_value(raw: &str) -> Result<Value, String> {
    parse_toml_value_depth(raw, 0)
}

fn parse_toml_value_depth(raw: &str, depth: usize) -> Result<Value, String> {
    if depth > MAX_DATA_PARSE_DEPTH {
        return Err("TOML nesting depth limit exceeded".to_string());
    }
    let s = raw.trim();
    if s.is_empty() {
        return Ok(Value::String(String::new()));
    }
    if s.starts_with("\"\"\"") && s.ends_with("\"\"\"") && s.len() >= 6 {
        let inner = &s[3..s.len() - 3];
        return Ok(Value::String(
            inner.strip_prefix("\r\n").or_else(|| inner.strip_prefix('\n')).unwrap_or(inner).to_string(),
        ));
    }
    if s.starts_with("'''") && s.ends_with("'''") && s.len() >= 6 {
        let inner = &s[3..s.len() - 3];
        return Ok(Value::String(
            inner.strip_prefix("\r\n").or_else(|| inner.strip_prefix('\n')).unwrap_or(inner).to_string(),
        ));
    }
    if s.starts_with('"') && s.ends_with('"') && s.len() >= 2 {
        return serde_json::from_str::<Value>(s).or_else(|_| Ok(Value::String(s[1..s.len() - 1].to_string())));
    }
    if s.starts_with('\'') && s.ends_with('\'') && s.len() >= 2 {
        return Ok(Value::String(s[1..s.len() - 1].to_string()));
    }
    if s == "true" {
        return Ok(Value::Bool(true));
    }
    if s == "false" {
        return Ok(Value::Bool(false));
    }
    if s.starts_with('[') && s.ends_with(']') {
        let inner = &s[1..s.len() - 1];
        let mut arr = Vec::new();
        for item in split_top_level_commas(inner) {
            arr.push(parse_toml_value_depth(&item, depth + 1)?);
        }
        return Ok(Value::Array(arr));
    }
    if s.starts_with('{') && s.ends_with('}') {
        let inner = &s[1..s.len() - 1];
        let mut map = Map::new();
        for item in split_top_level_commas(inner) {
            if let Some((k, v)) = item.split_once('=') {
                let key = k.trim().trim_matches(['"', '\'']).to_string();
                map.insert(key, parse_toml_value_depth(v, depth + 1)?);
            }
        }
        return Ok(Value::Object(map));
    }
    let clean_num = s.replace('_', "");
    if let Ok(iv) = clean_num.parse::<i64>() {
        return Ok(Value::Number(iv.into()));
    }
    if let Ok(fv) = clean_num.parse::<f64>() {
        if let Some(n) = Number::from_f64(fv) {
            return Ok(Value::Number(n));
        }
    }
    Ok(Value::String(s.to_string()))
}

fn ensure_table_path<'a>(root: &'a mut Map<String, Value>, path: &[String]) -> &'a mut Map<String, Value> {
    let mut cur = root;
    for seg in path {
        let entry = cur
            .entry(seg.clone())
            .or_insert_with(|| Value::Object(Map::new()));
        match entry {
            Value::Object(m) => cur = m,
            Value::Array(arr) => {
                if !matches!(arr.last(), Some(Value::Object(_))) {
                    arr.push(Value::Object(Map::new()));
                }
                if let Some(Value::Object(m)) = arr.last_mut() {
                    cur = m;
                } else {
                    unreachable!();
                }
            }
            _ => {
                *entry = Value::Object(Map::new());
                if let Value::Object(m) = entry {
                    cur = m;
                } else {
                    unreachable!();
                }
            }
        }
    }
    cur
}

fn push_array_table<'a>(root: &'a mut Map<String, Value>, path: &[String]) -> &'a mut Map<String, Value> {
    if path.is_empty() {
        return root;
    }
    let parent = ensure_table_path(root, &path[..path.len() - 1]);
    let last = path.last().unwrap();
    let entry = parent
        .entry(last.clone())
        .or_insert_with(|| Value::Array(Vec::new()));
    if !entry.is_array() {
        *entry = Value::Array(Vec::new());
    }
    let Value::Array(arr) = entry else { unreachable!() };
    arr.push(Value::Object(Map::new()));
    let Some(Value::Object(m)) = arr.last_mut() else { unreachable!() };
    m
}

pub(crate) fn parse_toml_to_json(input: &str) -> Result<Value, String> {
    let mut root = Map::new();
    let mut current_table: Vec<String> = Vec::new();
    let lines: Vec<&str> = input.lines().collect();
    let mut idx = 0usize;

    while idx < lines.len() {
        let raw_line = strip_toml_comment(lines[idx]).trim();
        idx += 1;
        if raw_line.is_empty() {
            continue;
        }
        if raw_line.starts_with("[[") && raw_line.ends_with("]]") {
            let path = split_toml_key_path(&raw_line[2..raw_line.len() - 2]);
            let _ = push_array_table(&mut root, &path);
            current_table = path;
            continue;
        }
        if raw_line.starts_with('[') && raw_line.ends_with(']') {
            let path = split_toml_key_path(&raw_line[1..raw_line.len() - 1]);
            let _ = ensure_table_path(&mut root, &path);
            current_table = path;
            continue;
        }
        if let Some((lhs, rhs)) = raw_line.split_once('=') {
            let key_parts = split_toml_key_path(lhs);
            if key_parts.is_empty() {
                continue;
            }
            let mut val_buf = rhs.trim().to_string();
            // Handle multiline arrays / inline tables / triple-quoted strings.
            let mut open_brackets = count_unclosed_delimiters(&val_buf);
            let mut in_triple_dq = val_buf.starts_with("\"\"\"") && !(val_buf.len() >= 6 && val_buf.ends_with("\"\"\""));
            let mut in_triple_sq = val_buf.starts_with("'''") && !(val_buf.len() >= 6 && val_buf.ends_with("'''"));
            while (open_brackets > 0 || in_triple_dq || in_triple_sq) && idx < lines.len() {
                let next_raw = lines[idx];
                idx += 1;
                if in_triple_dq || in_triple_sq {
                    val_buf.push('\n');
                    val_buf.push_str(next_raw);
                    if in_triple_dq && next_raw.trim_end().ends_with("\"\"\"") {
                        in_triple_dq = false;
                    }
                    if in_triple_sq && next_raw.trim_end().ends_with("'''") {
                        in_triple_sq = false;
                    }
                } else {
                    let stripped = strip_toml_comment(next_raw).trim();
                    val_buf.push(' ');
                    val_buf.push_str(stripped);
                    open_brackets = count_unclosed_delimiters(&val_buf);
                }
            }
            let val = parse_toml_value(&val_buf)?;
            let target = ensure_table_path(&mut root, &current_table);
            if key_parts.len() == 1 {
                target.insert(key_parts[0].clone(), val);
            } else {
                let sub = ensure_table_path(target, &key_parts[..key_parts.len() - 1]);
                sub.insert(key_parts.last().unwrap().clone(), val);
            }
        }
    }
    Ok(Value::Object(root))
}

fn count_unclosed_delimiters(s: &str) -> i32 {
    let mut depth = 0i32;
    let mut in_dq = false;
    let mut in_sq = false;
    let mut esc = false;
    for ch in s.chars() {
        if in_dq {
            if esc {
                esc = false;
            } else if ch == '\\' {
                esc = true;
            } else if ch == '"' {
                in_dq = false;
            }
            continue;
        }
        if in_sq {
            if ch == '\'' {
                in_sq = false;
            }
            continue;
        }
        match ch {
            '"' => in_dq = true,
            '\'' => in_sq = true,
            '[' | '{' => depth += 1,
            ']' | '}' => depth -= 1,
            _ => {}
        }
    }
    depth
}

// ---------------------------------------------------------------------------
// 4. Pure-Rust YAML parser -> serde_json::Value
// ---------------------------------------------------------------------------

fn strip_yaml_comment(s: &str) -> &str {
    let b = s.as_bytes();
    let mut in_dq = false;
    let mut in_sq = false;
    let mut i = 0usize;
    while i < b.len() {
        if in_dq {
            if b[i] == b'\\' && i + 1 < b.len() {
                i += 2;
                continue;
            }
            if b[i] == b'"' {
                in_dq = false;
            }
        } else if in_sq {
            if b[i] == b'\'' {
                in_sq = false;
            }
        } else if b[i] == b'"' {
            in_dq = true;
        } else if b[i] == b'\'' {
            in_sq = true;
        } else if b[i] == b'#' && (i == 0 || b[i - 1].is_ascii_whitespace()) {
            return &s[..i];
        }
        i += 1;
    }
    s
}

fn parse_yaml_scalar(raw: &str, depth: usize) -> Value {
    let s = strip_yaml_comment(raw).trim();
    if s.is_empty() || s == "null" || s == "~" {
        return Value::Null;
    }
    if s == "true" {
        return Value::Bool(true);
    }
    if s == "false" {
        return Value::Bool(false);
    }
    if s.starts_with('"') && s.ends_with('"') && s.len() >= 2 {
        return serde_json::from_str::<Value>(s).unwrap_or_else(|_| Value::String(s[1..s.len() - 1].to_string()));
    }
    if s.starts_with('\'') && s.ends_with('\'') && s.len() >= 2 {
        return Value::String(s[1..s.len() - 1].replace("''", "'"));
    }
    if depth < MAX_DATA_PARSE_DEPTH && s.starts_with('[') && s.ends_with(']') {
        let items: Vec<Value> = split_top_level_commas(&s[1..s.len() - 1])
            .into_iter()
            .map(|x| parse_yaml_scalar(&x, depth + 1))
            .collect();
        return Value::Array(items);
    }
    if depth < MAX_DATA_PARSE_DEPTH && s.starts_with('{') && s.ends_with('}') {
        let mut map = Map::new();
        for item in split_top_level_commas(&s[1..s.len() - 1]) {
            if let Some((k, v)) = split_yaml_kv(&item) {
                map.insert(k, parse_yaml_scalar(v, depth + 1));
            }
        }
        return Value::Object(map);
    }
    if let Ok(iv) = s.parse::<i64>() {
        return Value::Number(iv.into());
    }
    if let Ok(fv) = s.parse::<f64>() {
        if let Some(n) = Number::from_f64(fv) {
            return Value::Number(n);
        }
    }
    Value::String(s.to_string())
}

fn split_yaml_kv(line: &str) -> Option<(String, &str)> {
    let b = line.as_bytes();
    let mut in_dq = false;
    let mut in_sq = false;
    let mut i = 0usize;
    while i < b.len() {
        if in_dq {
            if b[i] == b'\\' && i + 1 < b.len() {
                i += 2;
                continue;
            }
            if b[i] == b'"' {
                in_dq = false;
            }
        } else if in_sq {
            if b[i] == b'\'' {
                in_sq = false;
            }
        } else if b[i] == b'"' {
            in_dq = true;
        } else if b[i] == b'\'' {
            in_sq = true;
        } else if b[i] == b':' && (i + 1 == b.len() || b[i + 1].is_ascii_whitespace()) {
            let key = line[..i].trim().trim_matches(['"', '\'']).to_string();
            let val = line[i + 1..].trim();
            return Some((key, val));
        }
        i += 1;
    }
    None
}

fn yaml_indent(line: &str) -> usize {
    line.bytes().take_while(|&b| b == b' ').count()
}

fn parse_yaml_block(lines: &[&str], idx: &mut usize, min_indent: usize, depth: usize) -> Result<Value, String> {
    if depth > MAX_DATA_PARSE_DEPTH {
        return Err("YAML nesting depth limit exceeded".to_string());
    }
    // Advance past blank/comment/document-marker lines.
    while *idx < lines.len() {
        let t = strip_yaml_comment(lines[*idx]).trim();
        if t.is_empty() || t == "---" || t == "..." {
            *idx += 1;
        } else {
            break;
        }
    }
    if *idx >= lines.len() {
        return Ok(Value::Null);
    }
    let first_indent = yaml_indent(lines[*idx]);
    if first_indent < min_indent {
        return Ok(Value::Null);
    }
    let first_trimmed = strip_yaml_comment(lines[*idx]).trim();
    if first_trimmed.starts_with("- ") || first_trimmed == "-" {
        let mut arr = Vec::new();
        while *idx < lines.len() {
            let cur_trimmed = strip_yaml_comment(lines[*idx]).trim();
            if cur_trimmed.is_empty() || cur_trimmed == "..." {
                *idx += 1;
                continue;
            }
            let ind = yaml_indent(lines[*idx]);
            if ind < first_indent || (ind == first_indent && !(cur_trimmed.starts_with("- ") || cur_trimmed == "-")) {
                break;
            }
            if ind > first_indent {
                break;
            }
            let rest = cur_trimmed.strip_prefix('-').unwrap().trim();
            *idx += 1;
            if rest.is_empty() {
                arr.push(parse_yaml_block(lines, idx, first_indent + 1, depth + 1)?);
            } else if let Some((k, v)) = split_yaml_kv(rest) {
                let mut map = Map::new();
                let item_val = parse_yaml_inline_or_child(v, lines, idx, first_indent + 2, depth + 1)?;
                map.insert(k, item_val);
                // Collect sibling keys at indent >= first_indent + 2
                while *idx < lines.len() {
                    let st = strip_yaml_comment(lines[*idx]).trim();
                    if st.is_empty() {
                        *idx += 1;
                        continue;
                    }
                    let sind = yaml_indent(lines[*idx]);
                    if sind <= first_indent || st.starts_with("- ") || st == "-" {
                        break;
                    }
                    if let Some((sk, sv)) = split_yaml_kv(st) {
                        *idx += 1;
                        let sval = parse_yaml_inline_or_child(sv, lines, idx, sind + 1, depth + 1)?;
                        map.insert(sk, sval);
                    } else {
                        break;
                    }
                }
                arr.push(Value::Object(map));
            } else {
                arr.push(parse_yaml_scalar(rest, depth + 1));
            }
        }
        return Ok(Value::Array(arr));
    }

    let mut map = Map::new();
    while *idx < lines.len() {
        let cur_trimmed = strip_yaml_comment(lines[*idx]).trim();
        if cur_trimmed.is_empty() || cur_trimmed == "---" || cur_trimmed == "..." {
            *idx += 1;
            continue;
        }
        let ind = yaml_indent(lines[*idx]);
        if ind < first_indent {
            break;
        }
        if ind > first_indent {
            break;
        }
        if let Some((k, v)) = split_yaml_kv(cur_trimmed) {
            *idx += 1;
            let val = parse_yaml_inline_or_child(v, lines, idx, first_indent + 1, depth + 1)?;
            map.insert(k, val);
        } else {
            // Standalone scalar document
            *idx += 1;
            if map.is_empty() {
                return Ok(parse_yaml_scalar(cur_trimmed, depth + 1));
            }
            break;
        }
    }
    Ok(Value::Object(map))
}

fn parse_yaml_inline_or_child(
    v: &str,
    lines: &[&str],
    idx: &mut usize,
    child_min_indent: usize,
    depth: usize,
) -> Result<Value, String> {
    let trimmed = strip_yaml_comment(v).trim();
    if matches!(trimmed, "|" | "|-" | "|+" | ">" | ">-" | ">+") {
        let folded = trimmed.starts_with('>');
        let mut block_lines: Vec<String> = Vec::new();
        let mut block_indent: Option<usize> = None;
        while *idx < lines.len() {
            let line = lines[*idx];
            if line.trim().is_empty() {
                block_lines.push(String::new());
                *idx += 1;
                continue;
            }
            let ind = yaml_indent(line);
            if ind < child_min_indent {
                break;
            }
            let bi = *block_indent.get_or_insert(ind);
            let slice = if ind >= bi { &line[bi..] } else { line.trim_start() };
            block_lines.push(slice.to_string());
            *idx += 1;
        }
        while block_lines.last().is_some_and(String::is_empty) {
            block_lines.pop();
        }
        let joined = if folded {
            block_lines.join(" ")
        } else {
            block_lines.join("\n")
        };
        return Ok(Value::String(joined));
    }
    if trimmed.is_empty() {
        // Peek next non-empty line to see if child sequence starts at same indent (YAML allows `-` at parent indent)
        let mut peek = *idx;
        while peek < lines.len() && strip_yaml_comment(lines[peek]).trim().is_empty() {
            peek += 1;
        }
        if peek < lines.len() {
            let pt = strip_yaml_comment(lines[peek]).trim();
            let pind = yaml_indent(lines[peek]);
            if (pt.starts_with("- ") || pt == "-") && pind + 1 == child_min_indent {
                return parse_yaml_block(lines, idx, pind, depth + 1);
            }
        }
        return parse_yaml_block(lines, idx, child_min_indent, depth + 1);
    }
    Ok(parse_yaml_scalar(trimmed, depth + 1))
}

pub(crate) fn parse_yaml_to_json(input: &str) -> Result<Value, String> {
    let lines: Vec<&str> = input.lines().collect();
    let mut idx = 0usize;
    parse_yaml_block(&lines, &mut idx, 0, 0)
}

// ---------------------------------------------------------------------------
// 5. Pure-Rust RFC 4180 CSV/TSV parser -> serde_json::Value
// ---------------------------------------------------------------------------

fn parse_csv_rows(input: &str, delim: char) -> Vec<Vec<String>> {
    let mut rows = Vec::new();
    let mut row = Vec::new();
    let mut field = String::new();
    let mut chars = input.chars().peekable();
    let mut in_quotes = false;

    while let Some(ch) = chars.next() {
        if in_quotes {
            if ch == '"' {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    field.push('"');
                } else {
                    in_quotes = false;
                }
            } else {
                field.push(ch);
            }
        } else if ch == '"' && field.is_empty() {
            in_quotes = true;
        } else if ch == delim {
            row.push(std::mem::take(&mut field));
        } else if ch == '\r' {
            if chars.peek() == Some(&'\n') {
                chars.next();
            }
            row.push(std::mem::take(&mut field));
            if !(row.len() == 1 && row[0].is_empty()) {
                rows.push(std::mem::take(&mut row));
            } else {
                row.clear();
            }
        } else if ch == '\n' {
            row.push(std::mem::take(&mut field));
            if !(row.len() == 1 && row[0].is_empty()) {
                rows.push(std::mem::take(&mut row));
            } else {
                row.clear();
            }
        } else {
            field.push(ch);
        }
    }
    if !field.is_empty() || !row.is_empty() {
        row.push(field);
        rows.push(row);
    }
    rows
}

fn auto_detect_csv_delim(input: &str) -> char {
    let first = input.lines().next().unwrap_or("");
    let tabs = first.matches('\t').count();
    let commas = first.matches(',').count();
    let semis = first.matches(';').count();
    if tabs > commas && tabs >= semis {
        '\t'
    } else if semis > commas {
        ';'
    } else {
        ','
    }
}

pub(crate) fn parse_csv_to_json(input: &str, delimiter: Option<char>, no_header: bool) -> Value {
    let delim = delimiter.unwrap_or_else(|| auto_detect_csv_delim(input));
    let rows = parse_csv_rows(input, delim);
    if rows.is_empty() {
        return Value::Array(Vec::new());
    }
    if no_header {
        return Value::Array(
            rows.into_iter()
                .map(|r| Value::Array(r.into_iter().map(Value::String).collect()))
                .collect(),
        );
    }
    let headers = &rows[0];
    let mut out = Vec::with_capacity(rows.len().saturating_sub(1));
    for r in rows.iter().skip(1) {
        let mut obj = Map::new();
        for (i, h) in headers.iter().enumerate() {
            let key = if h.trim().is_empty() {
                format!("col_{i}")
            } else {
                h.trim().to_string()
            };
            let cell = r.get(i).map(String::as_str).unwrap_or("");
            let val = if let Ok(iv) = cell.parse::<i64>() {
                Value::Number(iv.into())
            } else if let Ok(fv) = cell.parse::<f64>() {
                Number::from_f64(fv)
                    .map(Value::Number)
                    .unwrap_or_else(|| Value::String(cell.to_string()))
            } else {
                Value::String(cell.to_string())
            };
            obj.insert(key, val);
        }
        out.push(Value::Object(obj));
    }
    Value::Array(out)
}

// ---------------------------------------------------------------------------
// 6. Unified CLI runners (`yq`, `tomlq`, `jsoncq`, `csv`)
// ---------------------------------------------------------------------------

const DATAQ_FLAGS: &[FlagSpec] = &[
    FlagSpec::flag("help", Some('h'), Some("help")),
    FlagSpec::flag("raw_output", Some('r'), Some("raw-output")),
    FlagSpec::flag("compact", Some('c'), Some("compact-output")),
    FlagSpec::flag("schema", None, Some("schema")),
    FlagSpec::str("delimiter", Some('d'), Some("delimiter")),
    FlagSpec::flag("no_header", None, Some("no-header")),
];

#[derive(Clone, Copy)]
pub(crate) enum DataFormat {
    Yaml,
    Toml,
    Jsonc,
    Csv,
}

fn load_data_input(
    file_opt: Option<&str>,
    cwd: &Path,
    ctx: &ExecCtx,
    stdin: Option<ShellPipeReader>,
) -> Result<String, String> {
    match file_opt {
        None | Some("-") => {
            let mut stdin_bytes = Vec::new();
            if let Some(s) = stdin {
                s.pipe_to(&mut stdin_bytes).map_err(|e| format!("stdin read error: {e}"))?;
            }
            let dec = crate::encoding::decode_vec_smart(
                stdin_bytes,
                ctx.fallback_preference(),
                true,
            );
            Ok(dec.text.strip_prefix('\u{feff}').unwrap_or(&dec.text).to_string())
        }
        Some(path_raw) if crate::shell::fence::is_null_device(path_raw) => Ok(String::new()),
        Some(path_raw) => {
            let resolved = ctx.resolve_path(cwd, path_raw, PathAccess::Read)?;
            let bytes = workspace_cache::global()
                .read_file_verified(&resolved)
                .map_err(|e| format!("{path_raw}: {e}"))?;
            let dec = crate::encoding::decode_vec_smart(
                (*bytes).clone(),
                ctx.fallback_preference(),
                true,
            );
            Ok(dec.text.strip_prefix('\u{feff}').unwrap_or(&dec.text).to_string())
        }
    }
}

pub(crate) fn run_dataq_sync(
    cmd_name: &str,
    format: DataFormat,
    args: &[String],
    cwd: &Path,
    ctx: &ExecCtx,
    stdin: Option<ShellPipeReader>,
) -> (i32, String, String) {
    let parsed = match PosixArgParser::parse(cmd_name, DATAQ_FLAGS, args, ParseOptions::default()) {
        Ok(p) => p,
        Err(msg) => return (2, String::new(), format!("{msg}\n")),
    };
    if parsed.has("help") {
        return (
            0,
            format!(
                "Usage: {cmd_name} [OPTIONS] [jq-filter] [file]\nOptions: -r (raw), -c (compact), --schema, -d DELIM (csv), --no-header (csv)\n"
            ),
            String::new(),
        );
    }
    let raw_output = parsed.has("raw_output");
    let compact = parsed.has("compact");
    let schema_mode = parsed.has("schema");
    let delimiter = parsed.last_str("delimiter").and_then(|s| s.chars().next());
    let no_header = parsed.has("no_header");

    let pos = parsed.into_positionals();
    // Smart positional disambiguation: if 1 arg doesn't look like a jq filter (or is an existing file),
    // treat it as the file path with default `.` filter; otherwise treat it as the jq filter over stdin!
    let (filter, file_opt): (String, Option<String>) = match pos.len() {
        0 => (".".to_string(), None),
        1 => {
            let p0 = &pos[0];
            let looks_like_filter = p0.starts_with('.') || p0.starts_with('[') || p0.starts_with('{');
            let treat_as_file = !looks_like_filter
                && (crate::shell::fence::is_null_device(p0)
                    || ctx
                        .resolve_path(cwd, p0, PathAccess::Read)
                        .is_ok_and(|p| p.is_file()));
            if treat_as_file {
                (".".to_string(), Some(p0.clone()))
            } else {
                (p0.clone(), None)
            }
        }
        _ => (pos[0].clone(), Some(pos[1].clone())),
    };

    let text = match load_data_input(file_opt.as_deref(), cwd, ctx, stdin) {
        Ok(t) => t,
        Err(e) => return (1, String::new(), format!("{cmd_name}: {e}\n")),
    };

    let val = match format {
        DataFormat::Yaml => match parse_yaml_to_json(&text) {
            Ok(v) => v,
            Err(e) => return (4, String::new(), format!("{cmd_name}: YAML parse error: {e}\n")),
        },
        DataFormat::Toml => match parse_toml_to_json(&text) {
            Ok(v) => v,
            Err(e) => return (4, String::new(), format!("{cmd_name}: TOML parse error: {e}\n")),
        },
        DataFormat::Jsonc => {
            let cleaned = strip_jsonc(&text);
            if cleaned.trim().is_empty() {
                return (0, String::new(), String::new());
            }
            match serde_json::from_str::<Value>(&cleaned) {
                Ok(v) => v,
                Err(e) => return (4, String::new(), format!("{cmd_name}: JSONC parse error: {e}\n")),
            }
        }
        DataFormat::Csv => parse_csv_to_json(&text, delimiter, no_header),
    };

    if schema_mode && filter == "." {
        return (0, render_schema_summary(&val), String::new());
    }

    let json_text = match serde_json::to_string(&val) {
        Ok(s) => s,
        Err(e) => return (1, String::new(), format!("{cmd_name}: serialize error: {e}\n")),
    };
    match builtins_code::eval_jq_json_str(
        &filter,
        &json_text,
        raw_output && !schema_mode,
        compact || schema_mode,
        &ctx.stats.abort_flag,
    ) {
        Ok(out) => {
            if schema_mode {
                let mut summary = String::new();
                for line in out.lines().filter(|l| !l.trim().is_empty()) {
                    if let Ok(v) = serde_json::from_str::<Value>(line) {
                        summary.push_str(&render_schema_summary(&v));
                    }
                }
                (0, summary, String::new())
            } else {
                (0, out, String::new())
            }
        }
        Err(e) => (3, String::new(), format!("{cmd_name}: {e}\n")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jsonc_strips_comments_and_trailing_commas_safely() {
        let raw = "{\n  // line comment\n  \"url\": \"https://example.com/*keep*/\",\n  /* block comment */\n  \"arr\": [1, 2, ],\n}\n";
        let cleaned = strip_jsonc(raw);
        let val: Value = serde_json::from_str(&cleaned).expect("valid json");
        assert_eq!(val["url"], "https://example.com/*keep*/");
        assert_eq!(val["arr"], serde_json::json!([1, 2]));
    }

    #[test]
    fn toml_yaml_csv_and_schema_work_in_pure_rust() {
        let toml_src = r#"
[package]
name = "wyldsh"
version = "1.1.0"
keywords = ["windows", "mcp"]

[[bin]]
name = "wyldsh"
path = "src/main.rs"
"#;
        let tv = parse_toml_to_json(toml_src).unwrap();
        assert_eq!(tv["package"]["name"], "wyldsh");
        assert_eq!(tv["bin"][0]["path"], "src/main.rs");

        let yaml_src = "\
name: CI
on:
  push:
    branches:
      - main
jobs:
  - id: build
    os: windows-latest
";
        let yv = parse_yaml_to_json(yaml_src).unwrap();
        assert_eq!(yv["name"], "CI");
        assert_eq!(yv["on"]["push"]["branches"][0], "main");
        assert_eq!(yv["jobs"][0]["id"], "build");

        let csv_src = "id,name,score\n1,\"Alice, A\",98.5\n2,Bob,87\n";
        let cv = parse_csv_to_json(csv_src, None, false);
        assert_eq!(cv[0]["name"], "Alice, A");
        assert_eq!(cv[1]["score"], 87);

        let schema = render_schema_summary(&cv);
        assert!(schema.contains("array[2] of object (3 columns)"), "{schema}");
        assert!(schema.contains("score: float") || schema.contains("score: int"), "{schema}");
    }

    #[test]
    fn data_parsers_handle_utf8_edge_cases_and_deep_nesting_without_panic() {
        let stripped = strip_jsonc("{\"a\": 1} /* привет");
        assert_eq!(stripped.trim(), "{\"a\": 1}");

        let yaml_utf8 = "text: |\n    hello\n  привет\n";
        let y = parse_yaml_to_json(yaml_utf8).unwrap();
        assert!(y["text"].as_str().unwrap().contains("привет"));

        let deep_toml = format!("a = {}1{}", "[".repeat(120), "]".repeat(120));
        assert!(parse_toml_to_json(&deep_toml).is_err());
    }
}
