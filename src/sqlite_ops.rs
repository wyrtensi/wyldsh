use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};
use std::path::Path;

use deno_task_shell::ShellPipeWriter;

use crate::args::{FlagSpec, ParseOptions, PosixArgParser};
use crate::shell::{ExecCtx, PathAccess};
use crate::workspace_cache;

const MAX_SQLITE_DB_BYTES: usize = 256 * 1024 * 1024;
const MAX_SQLITE_WAL_BYTES: usize = 128 * 1024 * 1024;
const MAX_SQLITE_CELL_PAYLOAD: usize = 16 * 1024 * 1024;
const DEFAULT_ROW_LIMIT: usize = 100;

pub(crate) const SQLITE_SPECS: &[FlagSpec] = &[
    FlagSpec::str("limit", Some('l'), Some("limit")),
    FlagSpec::flag("json", Some('j'), Some("json")),
    FlagSpec::flag("help", Some('h'), Some("help")),
];

#[derive(Debug, Clone, PartialEq)]
enum SqlValue {
    Null,
    Int(i64),
    Float(f64),
    Text(String),
    Blob(Vec<u8>),
}

impl SqlValue {
    fn to_display(&self) -> String {
        match self {
            SqlValue::Null => "NULL".to_string(),
            SqlValue::Int(n) => n.to_string(),
            SqlValue::Float(f) => f.to_string(),
            SqlValue::Text(s) => s.clone(),
            SqlValue::Blob(b) => {
                let mut s = String::from("X'");
                for byte in b.iter().take(32) {
                    s.push_str(&format!("{byte:02X}"));
                }
                if b.len() > 32 {
                    s.push_str("...");
                }
                s.push('\'');
                s
            }
        }
    }

    fn to_json(&self) -> serde_json::Value {
        match self {
            SqlValue::Null => serde_json::Value::Null,
            SqlValue::Int(n) => serde_json::json!(n),
            SqlValue::Float(f) => serde_json::Number::from_f64(*f)
                .map(serde_json::Value::Number)
                .unwrap_or(serde_json::Value::Null),
            SqlValue::Text(s) => serde_json::Value::String(s.clone()),
            SqlValue::Blob(_) => serde_json::Value::String(self.to_display()),
        }
    }

    fn as_f64(&self) -> Option<f64> {
        match self {
            SqlValue::Int(n) => Some(*n as f64),
            SqlValue::Float(f) => Some(*f),
            SqlValue::Text(s) => s.trim().parse::<f64>().ok(),
            _ => None,
        }
    }

    fn cmp_sql(&self, other: &SqlValue) -> Ordering {
        match (self, other) {
            (SqlValue::Null, SqlValue::Null) => Ordering::Equal,
            (SqlValue::Null, _) => Ordering::Less,
            (_, SqlValue::Null) => Ordering::Greater,
            (SqlValue::Int(a), SqlValue::Int(b)) => a.cmp(b),
            (SqlValue::Int(a), SqlValue::Float(b)) => {
                (*a as f64).partial_cmp(b).unwrap_or(Ordering::Equal)
            }
            (SqlValue::Float(a), SqlValue::Int(b)) => {
                a.partial_cmp(&(*b as f64)).unwrap_or(Ordering::Equal)
            }
            (SqlValue::Float(a), SqlValue::Float(b)) => {
                a.partial_cmp(b).unwrap_or(Ordering::Equal)
            }
            (SqlValue::Text(a), SqlValue::Text(b)) => a.cmp(b),
            (SqlValue::Blob(a), SqlValue::Blob(b)) => a.cmp(b),
            (a, b) => a.to_display().cmp(&b.to_display()),
        }
    }
}

struct SqliteDb {
    data: Vec<u8>,
    page_size: usize,
    usable_size: usize,
    text_encoding: u32,
    wal_pages: HashMap<u32, Vec<u8>>,
}

fn wal_checksum(data: &[u8], mut s0: u32, mut s1: u32, big_endian: bool) -> (u32, u32) {
    for chunk in data.as_chunks::<8>().0 {
        let (x0, x1) = if big_endian {
            (
                u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]),
                u32::from_be_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]),
            )
        } else {
            (
                u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]),
                u32::from_le_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]),
            )
        };
        s0 = s0.wrapping_add(x0).wrapping_add(s1);
        s1 = s1.wrapping_add(x1).wrapping_add(s0);
    }
    (s0, s1)
}

fn parse_wal_overlay(wal: &[u8], expected_page_size: usize) -> HashMap<u32, Vec<u8>> {
    let mut committed = HashMap::new();
    if wal.len() < 32 {
        return committed;
    }
    let magic = u32::from_be_bytes([wal[0], wal[1], wal[2], wal[3]]);
    let big_endian = match magic {
        0x377F_0682 => false,
        0x377F_0683 => true,
        _ => return committed,
    };
    let wal_page_size = u32::from_be_bytes([wal[8], wal[9], wal[10], wal[11]]) as usize;
    if wal_page_size != expected_page_size || wal_page_size < 512 {
        return committed;
    }
    let salt1 = u32::from_be_bytes([wal[16], wal[17], wal[18], wal[19]]);
    let salt2 = u32::from_be_bytes([wal[20], wal[21], wal[22], wal[23]]);
    let hdr_c0 = u32::from_be_bytes([wal[24], wal[25], wal[26], wal[27]]);
    let hdr_c1 = u32::from_be_bytes([wal[28], wal[29], wal[30], wal[31]]);
    let (mut s0, mut s1) = wal_checksum(&wal[0..24], 0, 0, big_endian);
    if s0 != hdr_c0 || s1 != hdr_c1 {
        return committed;
    }

    let frame_size = 24 + wal_page_size;
    let mut off = 32usize;
    let mut pending: Vec<(u32, Vec<u8>)> = Vec::new();
    while off + frame_size <= wal.len() {
        let fh = &wal[off..off + 24];
        let page = &wal[off + 24..off + frame_size];
        let pgno = u32::from_be_bytes([fh[0], fh[1], fh[2], fh[3]]);
        let db_size = u32::from_be_bytes([fh[4], fh[5], fh[6], fh[7]]);
        let f_salt1 = u32::from_be_bytes([fh[8], fh[9], fh[10], fh[11]]);
        let f_salt2 = u32::from_be_bytes([fh[12], fh[13], fh[14], fh[15]]);
        let f_c0 = u32::from_be_bytes([fh[16], fh[17], fh[18], fh[19]]);
        let f_c1 = u32::from_be_bytes([fh[20], fh[21], fh[22], fh[23]]);

        if pgno == 0 || f_salt1 != salt1 || f_salt2 != salt2 {
            break;
        }
        let (ns0, ns1) = wal_checksum(&fh[0..8], s0, s1, big_endian);
        let (ns0, ns1) = wal_checksum(page, ns0, ns1, big_endian);
        if ns0 != f_c0 || ns1 != f_c1 {
            break;
        }
        s0 = ns0;
        s1 = ns1;
        pending.push((pgno, page.to_vec()));
        if db_size > 0 {
            for (p, bytes) in pending.drain(..) {
                committed.insert(p, bytes);
            }
            // Drop any pages beyond new db_size if truncated in WAL commit
            committed.retain(|&p, _| p <= db_size);
        }
        off += frame_size;
    }
    committed
}

fn read_varint(buf: &[u8], off: &mut usize) -> Result<u64, String> {
    let mut result: u64 = 0;
    for idx in 0..9 {
        let &b = buf
            .get(*off)
            .ok_or_else(|| "truncated SQLite varint".to_string())?;
        *off += 1;
        if idx == 8 {
            result = (result << 8) | u64::from(b);
            return Ok(result);
        }
        result = (result << 7) | u64::from(b & 0x7F);
        if (b & 0x80) == 0 {
            return Ok(result);
        }
    }
    Ok(result)
}

impl SqliteDb {
    fn open(data: Vec<u8>, wal: Option<&[u8]>) -> Result<Self, String> {
        if data.len() < 100 || &data[0..16] != b"SQLite format 3\0" {
            return Err("not a valid SQLite 3 database file".to_string());
        }
        let raw_ps = u16::from_be_bytes([data[16], data[17]]);
        let page_size = if raw_ps == 1 { 65536 } else { raw_ps as usize };
        if !(512..=65536).contains(&page_size) || !page_size.is_power_of_two() {
            return Err(format!("invalid SQLite page size: {page_size}"));
        }
        let reserved = data[20] as usize;
        if reserved >= page_size {
            return Err("invalid SQLite reserved page space".to_string());
        }
        let usable_size = page_size - reserved;
        let text_encoding = u32::from_be_bytes([data[56], data[57], data[58], data[59]]);
        let wal_pages = wal
            .map(|w| parse_wal_overlay(w, page_size))
            .unwrap_or_default();
        Ok(Self {
            data,
            page_size,
            usable_size,
            text_encoding,
            wal_pages,
        })
    }

    fn get_page(&self, pgno: u32) -> Result<&[u8], String> {
        if pgno == 0 {
            return Err("invalid SQLite page number 0".to_string());
        }
        if let Some(p) = self.wal_pages.get(&pgno) {
            return Ok(p.as_slice());
        }
        let start = (pgno as usize - 1)
            .checked_mul(self.page_size)
            .ok_or_else(|| "SQLite page offset overflow".to_string())?;
        let end = start + self.page_size;
        self.data
            .get(start..end)
            .ok_or_else(|| format!("SQLite page {pgno} out of bounds"))
    }

    fn decode_text(&self, bytes: &[u8]) -> String {
        match self.text_encoding {
            2 => {
                let u16s: Vec<u16> = bytes
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|c| u16::from_le_bytes([c[0], c[1]]))
                    .collect();
                String::from_utf16_lossy(&u16s)
            }
            3 => {
                let u16s: Vec<u16> = bytes
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|c| u16::from_be_bytes([c[0], c[1]]))
                    .collect();
                String::from_utf16_lossy(&u16s)
            }
            _ => String::from_utf8_lossy(bytes).into_owned(),
        }
    }

    fn decode_record(&self, payload: &[u8]) -> Result<Vec<SqlValue>, String> {
        let mut hdr_off = 0usize;
        let hdr_len = read_varint(payload, &mut hdr_off)? as usize;
        if hdr_len > payload.len() || hdr_len < hdr_off {
            return Err("corrupt SQLite record header length".to_string());
        }
        let mut serial_types = Vec::new();
        while hdr_off < hdr_len {
            serial_types.push(read_varint(payload, &mut hdr_off)?);
        }
        let mut val_off = hdr_len;
        let mut values = Vec::with_capacity(serial_types.len());
        for st in serial_types {
            let v = match st {
                0 => SqlValue::Null,
                1 => {
                    let b = *payload
                        .get(val_off)
                        .ok_or_else(|| "truncated i8 record value".to_string())?;
                    val_off += 1;
                    SqlValue::Int(i64::from(b as i8))
                }
                2 => {
                    let s = payload
                        .get(val_off..val_off + 2)
                        .ok_or_else(|| "truncated i16 record value".to_string())?;
                    val_off += 2;
                    SqlValue::Int(i64::from(i16::from_be_bytes([s[0], s[1]])))
                }
                3 => {
                    let s = payload
                        .get(val_off..val_off + 3)
                        .ok_or_else(|| "truncated i24 record value".to_string())?;
                    val_off += 3;
                    let raw = ((s[0] as i32) << 24) | ((s[1] as i32) << 16) | ((s[2] as i32) << 8);
                    SqlValue::Int(i64::from(raw >> 8))
                }
                4 => {
                    let s = payload
                        .get(val_off..val_off + 4)
                        .ok_or_else(|| "truncated i32 record value".to_string())?;
                    val_off += 4;
                    SqlValue::Int(i64::from(i32::from_be_bytes([s[0], s[1], s[2], s[3]])))
                }
                5 => {
                    let s = payload
                        .get(val_off..val_off + 6)
                        .ok_or_else(|| "truncated i48 record value".to_string())?;
                    val_off += 6;
                    let sign = if (s[0] & 0x80) != 0 { 0xFF } else { 0x00 };
                    SqlValue::Int(i64::from_be_bytes([
                        sign, sign, s[0], s[1], s[2], s[3], s[4], s[5],
                    ]))
                }
                6 => {
                    let s = payload
                        .get(val_off..val_off + 8)
                        .ok_or_else(|| "truncated i64 record value".to_string())?;
                    val_off += 8;
                    SqlValue::Int(i64::from_be_bytes([
                        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
                    ]))
                }
                7 => {
                    let s = payload
                        .get(val_off..val_off + 8)
                        .ok_or_else(|| "truncated f64 record value".to_string())?;
                    val_off += 8;
                    SqlValue::Float(f64::from_be_bytes([
                        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
                    ]))
                }
                8 => SqlValue::Int(0),
                9 => SqlValue::Int(1),
                10 | 11 => SqlValue::Null,
                n if n >= 12 && n % 2 == 0 => {
                    let len = ((n - 12) / 2) as usize;
                    let s = payload
                        .get(val_off..val_off + len)
                        .ok_or_else(|| "truncated blob record value".to_string())?;
                    val_off += len;
                    SqlValue::Blob(s.to_vec())
                }
                n => {
                    let len = ((n - 13) / 2) as usize;
                    let s = payload
                        .get(val_off..val_off + len)
                        .ok_or_else(|| "truncated text record value".to_string())?;
                    val_off += len;
                    SqlValue::Text(self.decode_text(s))
                }
            };
            values.push(v);
        }
        Ok(values)
    }

    fn read_table_rows(&self, root_page: u32) -> Result<Vec<(i64, Vec<SqlValue>)>, String> {
        let mut rows = Vec::new();
        let mut visited = HashSet::new();
        self.walk_table_btree(root_page, 0, &mut visited, &mut rows)?;
        Ok(rows)
    }

    fn walk_table_btree(
        &self,
        pgno: u32,
        depth: usize,
        visited: &mut HashSet<u32>,
        out: &mut Vec<(i64, Vec<SqlValue>)>,
    ) -> Result<(), String> {
        if depth > 64 || !visited.insert(pgno) {
            return Err("corrupt SQLite B-tree cycle detected".to_string());
        }
        let page = self.get_page(pgno)?;
        let hdr_off = if pgno == 1 { 100usize } else { 0usize };
        let page_type = *page
            .get(hdr_off)
            .ok_or_else(|| "truncated B-tree page".to_string())?;
        let cell_count = u16::from_be_bytes([page[hdr_off + 3], page[hdr_off + 4]]) as usize;

        match page_type {
            0x05 => {
                // Interior table B-tree page
                if hdr_off + 12 > page.len() {
                    return Err("truncated interior B-tree page header".to_string());
                }
                let right_ptr = u32::from_be_bytes([
                    page[hdr_off + 8],
                    page[hdr_off + 9],
                    page[hdr_off + 10],
                    page[hdr_off + 11],
                ]);
                let ptr_start = hdr_off + 12;
                let ptr_end = ptr_start
                    .checked_add(cell_count.saturating_mul(2))
                    .ok_or_else(|| "corrupt interior cell pointer array".to_string())?;
                if ptr_end > page.len() {
                    return Err("corrupt interior cell pointer array out of bounds".to_string());
                }
                for i in 0..cell_count {
                    let p_off = ptr_start + i * 2;
                    let cell_off = u16::from_be_bytes([page[p_off], page[p_off + 1]]) as usize;
                    let child_slice = page
                        .get(cell_off..cell_off + 4)
                        .ok_or_else(|| "corrupt interior cell pointer".to_string())?;
                    let left_child = u32::from_be_bytes([
                        child_slice[0],
                        child_slice[1],
                        child_slice[2],
                        child_slice[3],
                    ]);
                    self.walk_table_btree(left_child, depth + 1, visited, out)?;
                }
                if right_ptr != 0 {
                    self.walk_table_btree(right_ptr, depth + 1, visited, out)?;
                }
            }
            0x0D => {
                // Leaf table B-tree page
                let ptr_start = hdr_off + 8;
                let ptr_end = ptr_start
                    .checked_add(cell_count.saturating_mul(2))
                    .ok_or_else(|| "corrupt leaf cell pointer array".to_string())?;
                if ptr_end > page.len() {
                    return Err("corrupt leaf cell pointer array out of bounds".to_string());
                }
                let u = self.usable_size;
                let x = u.saturating_sub(35);
                let m = ((u.saturating_sub(12)) * 32 / 255).saturating_sub(23);
                let max_payload = MAX_SQLITE_CELL_PAYLOAD
                    .min(self.data.len().saturating_add(self.wal_pages.len().saturating_mul(self.page_size)));
                for i in 0..cell_count {
                    let p_off = ptr_start + i * 2;
                    let mut off = u16::from_be_bytes([page[p_off], page[p_off + 1]]) as usize;
                    if off >= page.len() {
                        return Err("corrupt leaf cell offset out of bounds".to_string());
                    }
                    let payload_len_u64 = read_varint(page, &mut off)?;
                    if payload_len_u64 > max_payload as u64 {
                        return Err("corrupt SQLite cell payload length exceeds bounds".to_string());
                    }
                    let payload_len = payload_len_u64 as usize;
                    let rowid = read_varint(page, &mut off)? as i64;
                    let payload = if payload_len <= x {
                        page.get(off..off + payload_len)
                            .ok_or_else(|| "truncated leaf cell payload".to_string())?
                            .to_vec()
                    } else {
                        let k = m + ((payload_len - m) % u.saturating_sub(4).max(1));
                        let inline_len = if k <= x { k } else { m };
                        let inline = page
                            .get(off..off + inline_len)
                            .ok_or_else(|| "truncated inline overflow payload".to_string())?;
                        let mut buf = Vec::with_capacity(payload_len.min(64 * 1024));
                        buf.extend_from_slice(inline);
                        let ov_ptr_off = off + inline_len;
                        let ov_ptr_slice = page
                            .get(ov_ptr_off..ov_ptr_off + 4)
                            .ok_or_else(|| "truncated overflow page pointer".to_string())?;
                        let mut next_pg = u32::from_be_bytes([
                            ov_ptr_slice[0],
                            ov_ptr_slice[1],
                            ov_ptr_slice[2],
                            ov_ptr_slice[3],
                        ]);
                        let mut ov_visited = HashSet::new();
                        while buf.len() < payload_len && next_pg != 0 {
                            if !ov_visited.insert(next_pg) {
                                return Err("corrupt SQLite overflow chain cycle".to_string());
                            }
                            let ov_page = self.get_page(next_pg)?;
                            let next_slice = ov_page
                                .get(0..4)
                                .ok_or_else(|| "truncated overflow page".to_string())?;
                            let next = u32::from_be_bytes([
                                next_slice[0],
                                next_slice[1],
                                next_slice[2],
                                next_slice[3],
                            ]);
                            let take = (payload_len - buf.len()).min(u.saturating_sub(4));
                            let chunk = ov_page
                                .get(4..4 + take)
                                .ok_or_else(|| "truncated overflow page payload".to_string())?;
                            buf.extend_from_slice(chunk);
                            next_pg = next;
                        }
                        if buf.len() < payload_len {
                            return Err("truncated SQLite overflow chain".to_string());
                        }
                        buf
                    };
                    let rec = self.decode_record(&payload)?;
                    out.push((rowid, rec));
                }
            }
            other => {
                return Err(format!(
                    "unsupported SQLite B-tree page type 0x{other:02X} on page {pgno} (WITHOUT ROWID tables are not supported)"
                ));
            }
        }
        Ok(())
    }

    fn read_master(&self) -> Result<Vec<MasterEntry>, String> {
        let rows = self.read_table_rows(1)?;
        let mut entries = Vec::new();
        for (_, rec) in rows {
            if rec.len() < 5 {
                continue;
            }
            let obj_type = match &rec[0] {
                SqlValue::Text(s) => s.clone(),
                _ => continue,
            };
            let name = match &rec[1] {
                SqlValue::Text(s) => s.clone(),
                _ => continue,
            };
            let tbl_name = match &rec[2] {
                SqlValue::Text(s) => s.clone(),
                _ => name.clone(),
            };
            let rootpage = match &rec[3] {
                SqlValue::Int(n) if *n >= 0 => *n as u32,
                _ => 0,
            };
            let sql = match &rec[4] {
                SqlValue::Text(s) => s.clone(),
                _ => String::new(),
            };
            entries.push(MasterEntry {
                obj_type,
                name,
                tbl_name,
                rootpage,
                sql,
            });
        }
        Ok(entries)
    }
}

#[derive(Debug, Clone)]
struct MasterEntry {
    obj_type: String,
    name: String,
    tbl_name: String,
    rootpage: u32,
    sql: String,
}

#[derive(Debug, Clone)]
struct TableCol {
    name: String,
    is_integer_pk: bool,
}

fn unquote_ident(s: &str) -> String {
    let t = s.trim();
    if t.len() >= 2
        && ((t.starts_with('"') && t.ends_with('"'))
            || (t.starts_with('`') && t.ends_with('`'))
            || (t.starts_with('[') && t.ends_with(']')))
    {
        t[1..t.len() - 1].to_string()
    } else {
        t.to_string()
    }
}

fn parse_create_table_columns(sql: &str) -> Vec<TableCol> {
    let Some(open) = sql.find('(') else {
        return Vec::new();
    };
    let Some(close) = sql.rfind(')') else {
        return Vec::new();
    };
    if close <= open {
        return Vec::new();
    }
    let body = &sql[open + 1..close];
    let mut parts = Vec::new();
    let mut cur = String::new();
    let mut depth = 0usize;
    let mut in_quote: Option<char> = None;
    for ch in body.chars() {
        if let Some(q) = in_quote {
            cur.push(ch);
            if ch == q {
                in_quote = None;
            }
            continue;
        }
        match ch {
            '\'' | '"' | '`' => {
                in_quote = Some(ch);
                cur.push(ch);
            }
            '(' => {
                depth += 1;
                cur.push(ch);
            }
            ')' => {
                depth = depth.saturating_sub(1);
                cur.push(ch);
            }
            ',' if depth == 0 => {
                parts.push(std::mem::take(&mut cur));
            }
            _ => cur.push(ch),
        }
    }
    if !cur.trim().is_empty() {
        parts.push(cur);
    }

    let mut cols = Vec::new();
    for raw in parts {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let upper = trimmed.to_ascii_uppercase();
        if upper.starts_with("PRIMARY KEY")
            || upper.starts_with("FOREIGN KEY")
            || upper.starts_with("UNIQUE")
            || upper.starts_with("CHECK")
            || upper.starts_with("CONSTRAINT")
        {
            continue;
        }
        let col_token = if trimmed.starts_with('"') || trimmed.starts_with('`') || trimmed.starts_with('[') {
            let end_ch = if trimmed.starts_with('[') {
                ']'
            } else {
                trimmed.chars().next().unwrap()
            };
            if let Some(end) = trimmed[1..].find(end_ch) {
                &trimmed[..end + 2]
            } else {
                trimmed.split_whitespace().next().unwrap_or("")
            }
        } else {
            trimmed.split_whitespace().next().unwrap_or("")
        };
        let name = unquote_ident(col_token);
        if name.is_empty() {
            continue;
        }
        let rest_upper = trimmed[col_token.len()..].to_ascii_uppercase();
        let is_integer_pk = rest_upper.contains("INTEGER") && rest_upper.contains("PRIMARY KEY");
        cols.push(TableCol {
            name,
            is_integer_pk,
        });
    }
    cols
}

// ---------------------------------------------------------------------------
// Minimal Read-Only SQL SELECT Parser & Evaluator
// ---------------------------------------------------------------------------

#[derive(Debug)]
enum SelectProjection {
    All,
    CountAll,
    Columns(Vec<String>),
}

#[derive(Debug)]
enum WhereOp {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    Like,
    IsNull,
    IsNotNull,
}

#[derive(Debug)]
struct WhereClause {
    col: String,
    op: WhereOp,
    val: Option<SqlValue>,
}

#[derive(Debug)]
struct SelectQuery {
    projection: SelectProjection,
    table: String,
    wheres: Vec<WhereClause>,
    order_by: Option<(String, bool)>, // (col, desc)
    limit: Option<usize>,
}

fn find_keyword_ci(sql: &str, kw: &str) -> Option<usize> {
    let bytes = sql.as_bytes();
    let kw_upper = kw.to_ascii_uppercase();
    let kw_len = kw_upper.len();
    let mut in_single = false;
    let mut in_double = false;
    let mut i = 0usize;
    while i + kw_len <= bytes.len() {
        match bytes[i] {
            b'\'' if !in_double => in_single = !in_single,
            b'"' if !in_single => in_double = !in_double,
            _ if !in_single && !in_double => {
                let prev_ok = i == 0 || !bytes[i - 1].is_ascii_alphanumeric() && bytes[i - 1] != b'_';
                let next_ok = i + kw_len == bytes.len()
                    || (!bytes[i + kw_len].is_ascii_alphanumeric() && bytes[i + kw_len] != b'_');
                if prev_ok
                    && next_ok
                    && sql.is_char_boundary(i)
                    && sql.is_char_boundary(i + kw_len)
                    && sql[i..i + kw_len].eq_ignore_ascii_case(&kw_upper)
                {
                    return Some(i);
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn parse_sql_literal(raw: &str) -> SqlValue {
    let t = raw.trim();
    if t.len() >= 2 && t.starts_with('\'') && t.ends_with('\'') {
        return SqlValue::Text(t[1..t.len() - 1].replace("''", "'"));
    }
    if t.eq_ignore_ascii_case("NULL") {
        return SqlValue::Null;
    }
    if let Ok(n) = t.parse::<i64>() {
        return SqlValue::Int(n);
    }
    if let Ok(f) = t.parse::<f64>() {
        return SqlValue::Float(f);
    }
    SqlValue::Text(unquote_ident(t))
}

fn split_and_clauses(where_str: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = where_str.trim();
    while !rest.is_empty() {
        if let Some(pos) = find_keyword_ci(rest, "AND") {
            out.push(rest[..pos].trim().to_string());
            rest = rest[pos + 3..].trim();
        } else {
            out.push(rest.to_string());
            break;
        }
    }
    out
}

fn parse_where_clause(clause: &str) -> Result<WhereClause, String> {
    let t = clause.trim();
    let upper = t.to_ascii_uppercase();
    if let Some(pos) = upper.find(" IS NOT NULL") {
        let col = unquote_ident(&t[..pos]);
        return Ok(WhereClause {
            col,
            op: WhereOp::IsNotNull,
            val: None,
        });
    }
    if let Some(pos) = upper.find(" IS NULL") {
        let col = unquote_ident(&t[..pos]);
        return Ok(WhereClause {
            col,
            op: WhereOp::IsNull,
            val: None,
        });
    }
    if let Some(pos) = find_keyword_ci(t, "LIKE") {
        let col = unquote_ident(&t[..pos]);
        let val = parse_sql_literal(&t[pos + 4..]);
        return Ok(WhereClause {
            col,
            op: WhereOp::Like,
            val: Some(val),
        });
    }
    for (op_str, op) in [
        ("!=", WhereOp::Ne),
        ("<>", WhereOp::Ne),
        ("<=", WhereOp::Le),
        (">=", WhereOp::Ge),
        ("==", WhereOp::Eq),
        ("=", WhereOp::Eq),
        ("<", WhereOp::Lt),
        (">", WhereOp::Gt),
    ] {
        if let Some(pos) = t.find(op_str) {
            let col = unquote_ident(&t[..pos]);
            let val = parse_sql_literal(&t[pos + op_str.len()..]);
            return Ok(WhereClause {
                col,
                op,
                val: Some(val),
            });
        }
    }
    Err(format!("unsupported WHERE condition: '{clause}'"))
}

fn parse_select_query(sql: &str) -> Result<SelectQuery, String> {
    let trimmed = sql.trim().trim_end_matches(';').trim();
    let first_word = trimmed
        .split_whitespace()
        .next()
        .unwrap_or("")
        .to_ascii_uppercase();
    if matches!(
        first_word.as_str(),
        "INSERT"
            | "UPDATE"
            | "DELETE"
            | "DROP"
            | "ALTER"
            | "CREATE"
            | "REPLACE"
            | "ATTACH"
            | "DETACH"
            | "VACUUM"
            | "REINDEX"
            | "PRAGMA"
            | "BEGIN"
            | "COMMIT"
            | "ROLLBACK"
    ) {
        return Err(format!(
            "read-only mode: '{first_word}' statements are refused"
        ));
    }
    if first_word != "SELECT" {
        return Err(
            "only read-only single-table SELECT, .tables, and .schema queries are supported"
                .to_string(),
        );
    }
    let after_select = trimmed[6..].trim();
    let from_pos = find_keyword_ci(after_select, "FROM")
        .ok_or_else(|| "SELECT query must include a FROM <table> clause".to_string())?;
    let proj_raw = after_select[..from_pos].trim();
    let projection = if proj_raw == "*" {
        SelectProjection::All
    } else if proj_raw.replace(' ', "").eq_ignore_ascii_case("COUNT(*)") {
        SelectProjection::CountAll
    } else {
        let cols: Vec<String> = proj_raw
            .split(',')
            .map(unquote_ident)
            .filter(|s| !s.is_empty())
            .collect();
        if cols.is_empty() {
            return Err("empty SELECT column list".to_string());
        }
        SelectProjection::Columns(cols)
    };

    let rest = after_select[from_pos + 4..].trim();
    if find_keyword_ci(rest, "JOIN").is_some() || find_keyword_ci(rest, "GROUP BY").is_some() {
        return Err(
            "JOIN and GROUP BY are not supported in built-in read-only reader; use single-table SELECT"
                .to_string(),
        );
    }

    let where_pos = find_keyword_ci(rest, "WHERE");
    let order_pos = find_keyword_ci(rest, "ORDER BY");
    let limit_pos = find_keyword_ci(rest, "LIMIT");

    let table_end = [where_pos, order_pos, limit_pos]
        .into_iter()
        .flatten()
        .min()
        .unwrap_or(rest.len());
    let table_tok = rest[..table_end]
        .split_whitespace()
        .next()
        .ok_or_else(|| "missing table name after FROM".to_string())?;
    let table = unquote_ident(table_tok);

    let mut wheres = Vec::new();
    if let Some(wp) = where_pos {
        let w_end = [order_pos, limit_pos]
            .into_iter()
            .flatten()
            .filter(|&p| p > wp)
            .min()
            .unwrap_or(rest.len());
        let w_body = rest[wp + 5..w_end].trim();
        if find_keyword_ci(w_body, "OR").is_some() {
            return Err(
                "OR in WHERE clause is not supported in built-in read-only reader; use AND conditions"
                    .to_string(),
            );
        }
        for part in split_and_clauses(w_body) {
            wheres.push(parse_where_clause(&part)?);
        }
    }

    let mut order_by = None;
    if let Some(op) = order_pos {
        let o_end = limit_pos.filter(|&p| p > op).unwrap_or(rest.len());
        let o_body = rest[op + 8..o_end].trim();
        let mut parts = o_body.split_whitespace();
        let col = parts
            .next()
            .map(unquote_ident)
            .ok_or_else(|| "missing column after ORDER BY".to_string())?;
        let desc = parts
            .next()
            .is_some_and(|dir| dir.eq_ignore_ascii_case("DESC"));
        order_by = Some((col, desc));
    }

    let mut limit = None;
    if let Some(lp) = limit_pos {
        let l_body = rest[lp + 5..].trim();
        let n = l_body
            .split_whitespace()
            .next()
            .ok_or_else(|| "missing number after LIMIT".to_string())?
            .parse::<usize>()
            .map_err(|_| format!("invalid LIMIT value '{l_body}'"))?;
        limit = Some(n);
    }

    Ok(SelectQuery {
        projection,
        table,
        wheres,
        order_by,
        limit,
    })
}

fn sql_like_match(text: &str, pattern: &str) -> bool {
    let t: Vec<char> = text.to_lowercase().chars().collect();
    let p: Vec<char> = pattern.to_lowercase().chars().collect();
    let n = p.len();
    let mut prev = vec![false; n + 1];
    let mut curr = vec![false; n + 1];
    prev[0] = true;
    for j in 1..=n {
        if p[j - 1] == '%' {
            prev[j] = prev[j - 1];
        }
    }
    for &tc in &t {
        curr.fill(false);
        for j in 1..=n {
            if p[j - 1] == '%' {
                curr[j] = curr[j - 1] || prev[j];
            } else if p[j - 1] == '_' || p[j - 1] == tc {
                curr[j] = prev[j - 1];
            }
        }
        std::mem::swap(&mut prev, &mut curr);
    }
    prev[n]
}

fn eval_where(val: &SqlValue, clause: &WhereClause) -> bool {
    match clause.op {
        WhereOp::IsNull => matches!(val, SqlValue::Null),
        WhereOp::IsNotNull => !matches!(val, SqlValue::Null),
        WhereOp::Like => {
            let Some(SqlValue::Text(pat)) = &clause.val else {
                return false;
            };
            match val {
                SqlValue::Null => false,
                other => sql_like_match(&other.to_display(), pat),
            }
        }
        _ => {
            let Some(target) = &clause.val else {
                return false;
            };
            if matches!(val, SqlValue::Null) || matches!(target, SqlValue::Null) {
                return false;
            }
            let ord = if let (Some(a), Some(b)) = (val.as_f64(), target.as_f64()) {
                a.partial_cmp(&b).unwrap_or(Ordering::Equal)
            } else {
                val.cmp_sql(target)
            };
            match clause.op {
                WhereOp::Eq => ord == Ordering::Equal,
                WhereOp::Ne => ord != Ordering::Equal,
                WhereOp::Lt => ord == Ordering::Less,
                WhereOp::Le => ord != Ordering::Greater,
                WhereOp::Gt => ord == Ordering::Greater,
                WhereOp::Ge => ord != Ordering::Less,
                _ => false,
            }
        }
    }
}

fn md_escape(s: &str) -> String {
    s.replace('\r', "").replace('\n', " ").replace('|', "\\|")
}

fn format_table_md(headers: &[String], rows: &[Vec<SqlValue>]) -> String {
    let mut out = String::new();
    out.push('|');
    for h in headers {
        out.push(' ');
        out.push_str(&md_escape(h));
        out.push_str(" |");
    }
    out.push('\n');
    out.push('|');
    for _ in headers {
        out.push_str(" --- |");
    }
    out.push('\n');
    for r in rows {
        out.push('|');
        for idx in 0..headers.len() {
            let cell = r.get(idx).map(SqlValue::to_display).unwrap_or_default();
            out.push(' ');
            out.push_str(&md_escape(&cell));
            out.push_str(" |");
        }
        out.push('\n');
    }
    out
}

fn format_table_json(headers: &[String], rows: &[Vec<SqlValue>]) -> String {
    let arr: Vec<serde_json::Value> = rows
        .iter()
        .map(|r| {
            let mut obj = serde_json::Map::new();
            for (idx, h) in headers.iter().enumerate() {
                let v = r
                    .get(idx)
                    .map(SqlValue::to_json)
                    .unwrap_or(serde_json::Value::Null);
                obj.insert(h.clone(), v);
            }
            serde_json::Value::Object(obj)
        })
        .collect();
    serde_json::to_string_pretty(&arr).unwrap_or_else(|_| "[]".to_string()) + "\n"
}

fn execute_sqlite_query(
    db: &SqliteDb,
    query: &str,
    cli_limit: Option<usize>,
    as_json: bool,
) -> Result<String, String> {
    let trimmed = query.trim();
    let master = db.read_master()?;

    if trimmed.eq_ignore_ascii_case(".tables") {
        let mut names: Vec<String> = master
            .iter()
            .filter(|e| e.obj_type == "table" || e.obj_type == "view")
            .map(|e| e.name.clone())
            .collect();
        names.sort();
        if as_json {
            return Ok(serde_json::to_string_pretty(&names).unwrap_or_else(|_| "[]".to_string()) + "\n");
        }
        return Ok(if names.is_empty() {
            "(no tables)\n".to_string()
        } else {
            names.join("\n") + "\n"
        });
    }

    if trimmed.to_ascii_lowercase().starts_with(".schema") {
        let filter = trimmed[7..].trim();
        let stmts: Vec<String> = master
            .iter()
            .filter(|e| !e.sql.is_empty())
            .filter(|e| {
                filter.is_empty()
                    || e.name.eq_ignore_ascii_case(filter)
                    || e.tbl_name.eq_ignore_ascii_case(filter)
            })
            .map(|e| format!("{};", e.sql.trim_end_matches(';')))
            .collect();
        if stmts.is_empty() {
            return Err(if filter.is_empty() {
                "no schema definitions found".to_string()
            } else {
                format!("table or index '{filter}' not found")
            });
        }
        return Ok(stmts.join("\n\n") + "\n");
    }

    let select = parse_select_query(trimmed)?;
    let entry = master
        .iter()
        .find(|e| e.obj_type == "table" && e.name.eq_ignore_ascii_case(&select.table))
        .ok_or_else(|| format!("table '{}' not found", select.table))?;
    if entry.rootpage == 0 {
        return Err(format!("table '{}' has no root B-tree page", entry.name));
    }

    let schema_cols = parse_create_table_columns(&entry.sql);
    let raw_rows = db.read_table_rows(entry.rootpage)?;

    let mut normalized_rows: Vec<Vec<SqlValue>> = Vec::with_capacity(raw_rows.len());
    let col_count = schema_cols
        .len()
        .max(raw_rows.first().map_or(0, |(_, r)| r.len()));
    let col_names: Vec<String> = (0..col_count)
        .map(|idx| {
            schema_cols
                .get(idx)
                .map(|c| c.name.clone())
                .unwrap_or_else(|| format!("col{idx}"))
        })
        .collect();

    for (rowid, mut rec) in raw_rows {
        if rec.len() < col_count {
            rec.resize(col_count, SqlValue::Null);
        }
        for (idx, col) in schema_cols.iter().enumerate() {
            if col.is_integer_pk && matches!(rec.get(idx), Some(SqlValue::Null)) {
                rec[idx] = SqlValue::Int(rowid);
            }
        }
        normalized_rows.push(rec);
    }

    let find_col_idx = |name: &str| -> Result<usize, String> {
        col_names
            .iter()
            .position(|c| c.eq_ignore_ascii_case(name))
            .ok_or_else(|| format!("unknown column '{name}' in table '{}'", entry.name))
    };

    let mut filtered: Vec<Vec<SqlValue>> = Vec::new();
    let mut where_indices = Vec::with_capacity(select.wheres.len());
    for w in &select.wheres {
        where_indices.push((find_col_idx(&w.col)?, w));
    }
    for row in normalized_rows {
        if where_indices
            .iter()
            .all(|(idx, clause)| eval_where(&row[*idx], clause))
        {
            filtered.push(row);
        }
    }

    if let SelectProjection::CountAll = select.projection {
        let headers = vec!["COUNT(*)".to_string()];
        let rows = vec![vec![SqlValue::Int(filtered.len() as i64)]];
        return Ok(if as_json {
            format_table_json(&headers, &rows)
        } else {
            format_table_md(&headers, &rows)
        });
    }

    if let Some((order_col, desc)) = &select.order_by {
        let idx = find_col_idx(order_col)?;
        filtered.sort_by(|a, b| {
            let ord = a[idx].cmp_sql(&b[idx]);
            if *desc {
                ord.reverse()
            } else {
                ord
            }
        });
    }

    let effective_limit = select
        .limit
        .or(cli_limit)
        .unwrap_or(DEFAULT_ROW_LIMIT);
    let total_matched = filtered.len();
    filtered.truncate(effective_limit);

    let (headers, projected): (Vec<String>, Vec<Vec<SqlValue>>) = match &select.projection {
        SelectProjection::All => (col_names, filtered),
        SelectProjection::Columns(cols) => {
            let mut idxs = Vec::with_capacity(cols.len());
            for c in cols {
                idxs.push(find_col_idx(c)?);
            }
            let hdrs = idxs.iter().map(|&i| col_names[i].clone()).collect();
            let rows = filtered
                .into_iter()
                .map(|r| idxs.iter().map(|&i| r[i].clone()).collect())
                .collect();
            (hdrs, rows)
        }
        SelectProjection::CountAll => unreachable!(),
    };

    let mut out = if as_json {
        format_table_json(&headers, &projected)
    } else {
        format_table_md(&headers, &projected)
    };
    if !as_json && total_matched > projected.len() {
        out.push_str(&format!(
            "\n_... showing {} of {} matching rows (use LIMIT or --limit to adjust)_\n",
            projected.len(),
            total_matched
        ));
    }
    Ok(out)
}

pub(crate) fn run_sqlite_sync(
    args: &[String],
    cwd: &Path,
    ctx: &ExecCtx,
    stdout: &mut ShellPipeWriter,
    stderr: &mut ShellPipeWriter,
) -> i32 {
    let parsed = match PosixArgParser::parse("sqlite", SQLITE_SPECS, args, ParseOptions::default()) {
        Ok(p) => p,
        Err(e) => {
            let _ = stderr.write_line(&e);
            return 2;
        }
    };
    if parsed.has("help") {
        let usage = PosixArgParser::format_usage(
            "sqlite",
            "[OPTIONS] <DB_FILE> <QUERY|.tables|.schema [table]>",
            "Read-only SQLite3 inspector with WAL overlay support.",
            SQLITE_SPECS,
        );
        let _ = stdout.write_all(usage.as_bytes());
        return 0;
    }
    let as_json = parsed.has("json");
    let cli_limit = match parsed.last_str("limit") {
        Some(v) => match v.parse::<usize>() {
            Ok(n) => Some(n),
            Err(_) => {
                let _ = stderr.write_line(&format!("sqlite: invalid --limit value '{v}'"));
                return 2;
            }
        },
        None => None,
    };
    let pos = parsed.into_positionals();
    if pos.is_empty() {
        let _ = stderr.write_line(
            "sqlite: missing database path (usage: sqlite <db> \".tables\" | \".schema\" | \"SELECT ...\")",
        );
        return 2;
    }
    let db_arg = &pos[0];
    let query = if pos.len() > 1 {
        pos[1..].join(" ")
    } else {
        ".tables".to_string()
    };

    let full_db = match ctx.resolve_path(cwd, db_arg, PathAccess::Read) {
        Ok(p) => p,
        Err(msg) => {
            let _ = stderr.write_line(&msg);
            return 1;
        }
    };
    if let Ok(meta) = std::fs::metadata(&full_db) {
        if meta.len() > MAX_SQLITE_DB_BYTES as u64 {
            let _ = stderr.write_line(&format!(
                "sqlite: database exceeds max size limit ({} bytes)",
                MAX_SQLITE_DB_BYTES
            ));
            return 1;
        }
    }
    let db_bytes = match workspace_cache::global().read_file_verified(&full_db) {
        Ok(b) => (*b).clone(),
        Err(e) => {
            let _ = stderr.write_line(&format!("sqlite: {db_arg}: {e}"));
            return 1;
        }
    };
    if db_bytes.len() > MAX_SQLITE_DB_BYTES {
        let _ = stderr.write_line(&format!(
            "sqlite: database exceeds max size limit ({} bytes)",
            MAX_SQLITE_DB_BYTES
        ));
        return 1;
    }

    // Check optional sibling <db>-wal through --root read check (cap before reading).
    let wal_arg = format!("{db_arg}-wal");
    let wal_bytes = ctx
        .resolve_path(cwd, &wal_arg, PathAccess::Read)
        .ok()
        .filter(|wal_path| {
            std::fs::metadata(wal_path)
                .is_ok_and(|m| m.len() <= MAX_SQLITE_WAL_BYTES as u64)
        })
        .and_then(|wal_path| workspace_cache::global().read_file_verified(&wal_path).ok())
        .filter(|b| b.len() <= MAX_SQLITE_WAL_BYTES);

    let db = match SqliteDb::open(db_bytes, wal_bytes.as_deref().map(Vec::as_slice)) {
        Ok(d) => d,
        Err(e) => {
            let _ = stderr.write_line(&format!("sqlite: {e}"));
            return 1;
        }
    };

    match execute_sqlite_query(&db, &query, cli_limit, as_json) {
        Ok(out) => {
            let _ = stdout.write_all(out.as_bytes());
            0
        }
        Err(e) => {
            let _ = stderr.write_line(&format!("sqlite: {e}"));
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode_varint(mut v: u64) -> Vec<u8> {
        if v <= 0x7F {
            return vec![v as u8];
        }
        let mut out = Vec::new();
        out.push((v & 0x7F) as u8);
        v >>= 7;
        while v > 0 {
            out.push(((v & 0x7F) as u8) | 0x80);
            v >>= 7;
        }
        out.reverse();
        out
    }

    fn encode_record(values: &[SqlValue]) -> Vec<u8> {
        let mut types = Vec::new();
        let mut body = Vec::new();
        for val in values {
            match val {
                SqlValue::Null => types.extend(encode_varint(0)),
                SqlValue::Int(0) => types.extend(encode_varint(8)),
                SqlValue::Int(1) => types.extend(encode_varint(9)),
                SqlValue::Int(n) => {
                    types.extend(encode_varint(6));
                    body.extend_from_slice(&n.to_be_bytes());
                }
                SqlValue::Float(f) => {
                    types.extend(encode_varint(7));
                    body.extend_from_slice(&f.to_be_bytes());
                }
                SqlValue::Text(s) => {
                    let b = s.as_bytes();
                    types.extend(encode_varint((b.len() as u64) * 2 + 13));
                    body.extend_from_slice(b);
                }
                SqlValue::Blob(b) => {
                    types.extend(encode_varint((b.len() as u64) * 2 + 12));
                    body.extend_from_slice(b);
                }
            }
        }
        // Compute header length varint (handles up to 127 bytes header easily)
        let hdr_len = types.len() + 1;
        let mut rec = encode_varint(hdr_len as u64);
        rec.extend(types);
        rec.extend(body);
        rec
    }

    fn make_leaf_page(page_size: usize, is_page1: bool, rows: &[(i64, Vec<SqlValue>)]) -> Vec<u8> {
        let mut page = vec![0u8; page_size];
        let hdr_off = if is_page1 {
            page[0..16].copy_from_slice(b"SQLite format 3\0");
            page[16..18].copy_from_slice(&(page_size as u16).to_be_bytes());
            page[18] = 1;
            page[19] = 1;
            page[21] = 64;
            page[22] = 32;
            page[23] = 32;
            page[56..60].copy_from_slice(&1u32.to_be_bytes()); // UTF-8
            100
        } else {
            0
        };
        page[hdr_off] = 0x0D;
        page[hdr_off + 3..hdr_off + 5].copy_from_slice(&(rows.len() as u16).to_be_bytes());
        let mut content_end = page_size;
        for (idx, (rowid, vals)) in rows.iter().enumerate() {
            let rec = encode_record(vals);
            let mut cell = encode_varint(rec.len() as u64);
            cell.extend(encode_varint(*rowid as u64));
            cell.extend(rec);
            content_end -= cell.len();
            page[content_end..content_end + cell.len()].copy_from_slice(&cell);
            let ptr_off = hdr_off + 8 + idx * 2;
            page[ptr_off..ptr_off + 2].copy_from_slice(&(content_end as u16).to_be_bytes());
        }
        page[hdr_off + 5..hdr_off + 7].copy_from_slice(&(content_end as u16).to_be_bytes());
        page
    }

    fn build_wal(page_size: usize, frames: &[(u32, u32, &[u8])]) -> Vec<u8> {
        let salt1 = 0x1122_3344u32;
        let salt2 = 0x5566_7788u32;
        let mut wal = vec![0u8; 32];
        wal[0..4].copy_from_slice(&0x377F_0682u32.to_be_bytes()); // little-endian checksum
        wal[4..8].copy_from_slice(&3007000u32.to_be_bytes());
        wal[8..12].copy_from_slice(&(page_size as u32).to_be_bytes());
        wal[16..20].copy_from_slice(&salt1.to_be_bytes());
        wal[20..24].copy_from_slice(&salt2.to_be_bytes());
        let (mut s0, mut s1) = wal_checksum(&wal[0..24], 0, 0, false);
        wal[24..28].copy_from_slice(&s0.to_be_bytes());
        wal[28..32].copy_from_slice(&s1.to_be_bytes());

        for &(pgno, db_size, page_data) in frames {
            let mut fh = vec![0u8; 24];
            fh[0..4].copy_from_slice(&pgno.to_be_bytes());
            fh[4..8].copy_from_slice(&db_size.to_be_bytes());
            fh[8..12].copy_from_slice(&salt1.to_be_bytes());
            fh[12..16].copy_from_slice(&salt2.to_be_bytes());
            let (ns0, ns1) = wal_checksum(&fh[0..8], s0, s1, false);
            let (ns0, ns1) = wal_checksum(page_data, ns0, ns1, false);
            s0 = ns0;
            s1 = ns1;
            fh[16..20].copy_from_slice(&s0.to_be_bytes());
            fh[20..24].copy_from_slice(&s1.to_be_bytes());
            wal.extend_from_slice(&fh);
            wal.extend_from_slice(page_data);
        }
        wal
    }

    #[test]
    fn sqlite_reads_tables_schema_select_wal_and_refuses_writes() {
        let ps = 4096usize;
        let create_sql = "CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT, score INT)";
        let page1 = make_leaf_page(
            ps,
            true,
            &[(
                1,
                vec![
                    SqlValue::Text("table".into()),
                    SqlValue::Text("users".into()),
                    SqlValue::Text("users".into()),
                    SqlValue::Int(2),
                    SqlValue::Text(create_sql.into()),
                ],
            )],
        );
        let page2_base = make_leaf_page(
            ps,
            false,
            &[
                (1, vec![SqlValue::Null, SqlValue::Text("Alice".into()), SqlValue::Int(10)]),
                (2, vec![SqlValue::Null, SqlValue::Text("Bob".into()), SqlValue::Int(20)]),
            ],
        );
        let mut db_bytes = Vec::with_capacity(ps * 2);
        db_bytes.extend_from_slice(&page1);
        db_bytes.extend_from_slice(&page2_base);

        // Committed WAL frame updates page 2 with a 3rd row ("Carol", score 30)
        // plus an uncommitted frame that must be ignored!
        let page2_wal = make_leaf_page(
            ps,
            false,
            &[
                (1, vec![SqlValue::Null, SqlValue::Text("Alice".into()), SqlValue::Int(10)]),
                (2, vec![SqlValue::Null, SqlValue::Text("Bob".into()), SqlValue::Int(20)]),
                (3, vec![SqlValue::Null, SqlValue::Text("Carol".into()), SqlValue::Int(30)]),
            ],
        );
        let page2_uncommitted = make_leaf_page(
            ps,
            false,
            &[(99, vec![SqlValue::Null, SqlValue::Text("Ghost".into()), SqlValue::Int(99)])],
        );
        let wal = build_wal(
            ps,
            &[
                (2, 2, &page2_wal),        // committed (db_size=2)
                (2, 0, &page2_uncommitted), // uncommitted (db_size=0 -> must ignore)
            ],
        );

        let db = SqliteDb::open(db_bytes, Some(&wal)).unwrap();
        let tables = execute_sqlite_query(&db, ".tables", None, false).unwrap();
        assert_eq!(tables.trim(), "users");

        let schema = execute_sqlite_query(&db, ".schema users", None, false).unwrap();
        assert!(schema.contains("CREATE TABLE users"), "got: {schema}");

        let count = execute_sqlite_query(&db, "SELECT COUNT(*) FROM users", None, false).unwrap();
        assert!(count.contains("| 3 |"), "WAL committed row missing: {count}");

        let filtered = execute_sqlite_query(
            &db,
            "SELECT id, name FROM users WHERE score >= 20 ORDER BY score DESC",
            None,
            true,
        )
        .unwrap();
        let v: serde_json::Value = serde_json::from_str(&filtered).unwrap();
        assert_eq!(v[0]["name"], "Carol");
        assert_eq!(v[0]["id"], 3);
        assert_eq!(v[1]["name"], "Bob");
        assert!(!filtered.contains("Ghost"));

        let err = execute_sqlite_query(&db, "DELETE FROM users", None, false).unwrap_err();
        assert!(err.contains("read-only"), "got: {err}");
    }

    #[test]
    fn sqlite_guards_non_ascii_sql_and_malformed_btree_cells() {
        // Non-ASCII identifier must not panic on UTF-8 char boundary in find_keyword_ci.
        let q = parse_select_query("SELECT Привет FROM users WHERE name LIKE '%абв%'").unwrap();
        assert_eq!(q.table, "users");
        assert!(parse_select_query("SELECT * FROM users WHERE a = 1 OR b = 2").is_err());

        // Malformed leaf page with huge cell_count must return Err, not panic.
        let mut bad_page = vec![0u8; 4096];
        bad_page[0..16].copy_from_slice(b"SQLite format 3\0");
        bad_page[16..18].copy_from_slice(&4096u16.to_be_bytes());
        bad_page[100] = 0x0D;
        bad_page[103..105].copy_from_slice(&u16::MAX.to_be_bytes());
        let db = SqliteDb::open(bad_page, None).unwrap();
        assert!(db.read_master().is_err());
    }
}
