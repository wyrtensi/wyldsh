use std::collections::HashMap;
use std::io::Read;
use std::path::Path;

use deno_task_shell::ShellPipeWriter;
use flate2::read::{DeflateDecoder, GzDecoder, ZlibDecoder};

use crate::args::{FlagSpec, ParseOptions, PosixArgParser};
use crate::shell::{ExecCtx, PathAccess};
use crate::workspace_cache;

const MAX_ARCHIVE_BYTES: usize = 128 * 1024 * 1024;
const MAX_DECOMPRESSED_ENTRY_BYTES: usize = 16 * 1024 * 1024;
const MAX_TOTAL_DOC_DECOMPRESSED_BYTES: usize = 32 * 1024 * 1024;
const MAX_TAR_STREAM_BYTES: usize = 64 * 1024 * 1024;
const MAX_DOC_BYTES: usize = 64 * 1024 * 1024;
const MAX_XLSX_COLS: usize = 16_384;

pub(crate) const ARC_SPECS: &[FlagSpec] = &[
    FlagSpec::str("max", Some('n'), Some("max")),
    FlagSpec::str("lines", Some('L'), Some("lines")),
    FlagSpec::flag("help", Some('h'), Some("help")),
];

pub(crate) const DOC2MD_SPECS: &[FlagSpec] = &[
    FlagSpec::str("sheet", Some('s'), Some("sheet")),
    FlagSpec::str("max_rows", None, Some("max-rows")),
    FlagSpec::str("pages", Some('p'), Some("pages")),
    FlagSpec::str("lines", Some('L'), Some("lines")),
    FlagSpec::flag("help", Some('h'), Some("help")),
];

#[derive(Debug, Clone)]
pub(crate) struct ZipEntry {
    pub name: String,
    pub compression_method: u16,
    pub compressed_size: u32,
    pub uncompressed_size: u32,
    pub local_header_offset: u32,
}

pub(crate) struct ZipArchive<'a> {
    data: &'a [u8],
    pub entries: Vec<ZipEntry>,
}

fn read_u16_le(data: &[u8], off: usize) -> Option<u16> {
    let b = data.get(off..off + 2)?;
    Some(u16::from_le_bytes([b[0], b[1]]))
}

fn read_u32_le(data: &[u8], off: usize) -> Option<u32> {
    let b = data.get(off..off + 4)?;
    Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

pub(crate) fn is_unsafe_archive_path(path: &str) -> bool {
    let norm = path.replace('\\', "/");
    if norm.starts_with('/') || norm.contains(':') {
        return true;
    }
    norm.split('/').any(|seg| seg == "..")
}

fn normalize_archive_name(name: &str) -> String {
    name.replace('\\', "/").trim_start_matches("./").to_string()
}

impl<'a> ZipArchive<'a> {
    pub(crate) fn parse(data: &'a [u8]) -> Result<Self, String> {
        if data.len() < 22 {
            return Err("invalid ZIP archive: file too small".to_string());
        }
        let search_start = data.len().saturating_sub(22 + 65535);
        let mut eocd_pos = None;
        let mut pos = data.len() - 22;
        loop {
            if read_u32_le(data, pos) == Some(0x0605_4b50) {
                let comment_len = read_u16_le(data, pos + 20).unwrap_or(0) as usize;
                if pos + 22 + comment_len == data.len() {
                    eocd_pos = Some(pos);
                    break;
                }
            }
            if pos == search_start {
                break;
            }
            pos -= 1;
        }
        let eocd = eocd_pos.ok_or_else(|| "invalid ZIP archive: EOCD not found".to_string())?;
        let total_entries = read_u16_le(data, eocd + 10)
            .ok_or_else(|| "invalid ZIP EOCD".to_string())? as usize;
        let cd_size = read_u32_le(data, eocd + 12)
            .ok_or_else(|| "invalid ZIP EOCD".to_string())? as usize;
        let cd_offset = read_u32_le(data, eocd + 16)
            .ok_or_else(|| "invalid ZIP EOCD".to_string())? as usize;

        if total_entries == 0xFFFF || cd_size == 0xFFFF_FFFF || cd_offset == 0xFFFF_FFFF {
            return Err("ZIP64 archives are not supported by built-in reader".to_string());
        }
        let cd_end = cd_offset
            .checked_add(cd_size)
            .ok_or_else(|| "invalid ZIP central directory offset".to_string())?;
        if cd_end > data.len() {
            return Err("invalid ZIP archive: central directory out of bounds".to_string());
        }

        let mut entries = Vec::with_capacity(total_entries.min(4096));
        let mut off = cd_offset;
        for _ in 0..total_entries {
            if off + 46 > cd_end {
                return Err("truncated ZIP central directory header".to_string());
            }
            if read_u32_le(data, off) != Some(0x0201_4b50) {
                return Err("invalid ZIP central directory signature".to_string());
            }
            let compression_method = read_u16_le(data, off + 10).unwrap_or(0);
            let compressed_size = read_u32_le(data, off + 20).unwrap_or(0);
            let uncompressed_size = read_u32_le(data, off + 24).unwrap_or(0);
            let name_len = read_u16_le(data, off + 28).unwrap_or(0) as usize;
            let extra_len = read_u16_le(data, off + 30).unwrap_or(0) as usize;
            let comment_len = read_u16_le(data, off + 32).unwrap_or(0) as usize;
            let local_header_offset = read_u32_le(data, off + 42).unwrap_or(0);
            let name_start = off + 46;
            let name_end = name_start + name_len;
            if name_end > cd_end {
                return Err("truncated ZIP entry name".to_string());
            }
            let raw_name = String::from_utf8_lossy(&data[name_start..name_end]).into_owned();
            entries.push(ZipEntry {
                name: normalize_archive_name(&raw_name),
                compression_method,
                compressed_size,
                uncompressed_size,
                local_header_offset,
            });
            off = name_end + extra_len + comment_len;
        }
        Ok(Self { data, entries })
    }

    pub(crate) fn read_entry(&self, target: &str, max_bytes: usize) -> Result<Vec<u8>, String> {
        let want = normalize_archive_name(target);
        if is_unsafe_archive_path(&want) {
            return Err(format!("unsafe archive entry path rejected: {target}"));
        }
        let entry = self
            .entries
            .iter()
            .find(|e| e.name == want || e.name.eq_ignore_ascii_case(&want))
            .ok_or_else(|| format!("entry not found in ZIP archive: {target}"))?;
        if is_unsafe_archive_path(&entry.name) {
            return Err(format!("unsafe archive entry path rejected: {}", entry.name));
        }
        if entry.uncompressed_size as usize > max_bytes {
            return Err(format!(
                "entry '{}' exceeds decompression limit ({} > {} bytes)",
                entry.name, entry.uncompressed_size, max_bytes
            ));
        }
        let lfh = entry.local_header_offset as usize;
        if lfh + 30 > self.data.len() || read_u32_le(self.data, lfh) != Some(0x0403_4b50) {
            return Err(format!("invalid local file header for '{}'", entry.name));
        }
        let l_name_len = read_u16_le(self.data, lfh + 26).unwrap_or(0) as usize;
        let l_extra_len = read_u16_le(self.data, lfh + 28).unwrap_or(0) as usize;
        let payload_start = lfh + 30 + l_name_len + l_extra_len;
        let payload_end = payload_start
            .checked_add(entry.compressed_size as usize)
            .ok_or_else(|| "ZIP entry payload overflow".to_string())?;
        if payload_end > self.data.len() {
            return Err(format!("truncated payload for '{}'", entry.name));
        }
        let compressed = &self.data[payload_start..payload_end];
        match entry.compression_method {
            0 => {
                if compressed.len() > max_bytes {
                    return Err(format!(
                        "entry '{}' exceeds decompression limit ({} bytes)",
                        entry.name, max_bytes
                    ));
                }
                Ok(compressed.to_vec())
            }
            8 => {
                let mut decoder = DeflateDecoder::new(compressed).take((max_bytes + 1) as u64);
                let mut out = Vec::with_capacity(
                    (entry.uncompressed_size as usize).min(max_bytes).min(1024 * 1024),
                );
                decoder
                    .read_to_end(&mut out)
                    .map_err(|e| format!("failed to inflate '{}': {e}", entry.name))?;
                if out.len() > max_bytes {
                    return Err(format!(
                        "entry '{}' exceeds decompression limit ({} bytes)",
                        entry.name, max_bytes
                    ));
                }
                Ok(out)
            }
            m => Err(format!(
                "unsupported ZIP compression method {m} for '{}' (supported: store=0, deflate=8)",
                entry.name
            )),
        }
    }
}

struct TarEntryMeta {
    name: String,
    size: u64,
    data_offset: usize,
}

fn parse_tar_octal(bytes: &[u8]) -> u64 {
    let s = bytes
        .iter()
        .take_while(|&&b| b != 0)
        .copied()
        .collect::<Vec<u8>>();
    let trimmed = String::from_utf8_lossy(&s).trim().to_string();
    if trimmed.is_empty() {
        return 0;
    }
    u64::from_str_radix(&trimmed, 8).unwrap_or(0)
}

fn parse_tar_cstr(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

fn parse_tar_entries(tar_bytes: &[u8]) -> Result<Vec<TarEntryMeta>, String> {
    let mut entries = Vec::new();
    let mut off = 0usize;
    let mut pending_long_name: Option<String> = None;

    while off + 512 <= tar_bytes.len() {
        let header = &tar_bytes[off..off + 512];
        if header.iter().all(|&b| b == 0) {
            break;
        }
        let name_part = parse_tar_cstr(&header[0..100]);
        let size = parse_tar_octal(&header[124..136]);
        let typeflag = header[156];
        let prefix = parse_tar_cstr(&header[345..500]);

        let data_start = off + 512;
        let padded = ((size as usize).saturating_add(511) / 512) * 512;
        let data_end = data_start
            .checked_add(size as usize)
            .ok_or_else(|| "TAR entry size overflow".to_string())?;
        if data_end > tar_bytes.len() {
            return Err("truncated TAR entry payload".to_string());
        }

        if typeflag == b'L' {
            let long_name = parse_tar_cstr(&tar_bytes[data_start..data_end]);
            pending_long_name = Some(long_name);
        } else {
            let full_name = if let Some(ln) = pending_long_name.take() {
                ln
            } else if !prefix.is_empty() {
                format!("{prefix}/{name_part}")
            } else {
                name_part
            };
            entries.push(TarEntryMeta {
                name: normalize_archive_name(&full_name),
                size,
                data_offset: data_start,
            });
        }

        off = data_start.saturating_add(padded);
    }
    Ok(entries)
}

fn decompress_gzip_bounded(raw: &[u8], max_bytes: usize) -> Result<Vec<u8>, String> {
    let mut decoder = GzDecoder::new(raw).take((max_bytes + 1) as u64);
    let mut out = Vec::new();
    decoder
        .read_to_end(&mut out)
        .map_err(|e| format!("failed to decompress gzip stream: {e}"))?;
    if out.len() > max_bytes {
        return Err(format!(
            "gzip stream exceeds decompression limit ({max_bytes} bytes)"
        ));
    }
    Ok(out)
}

fn parse_range_1based(spec: &str) -> Result<(usize, usize), String> {
    let trimmed = spec.trim();
    if let Some((a, b)) = trimmed.split_once('-').or_else(|| trimmed.split_once(':')) {
        let start = if a.trim().is_empty() {
            1usize
        } else {
            a.trim()
                .parse::<usize>()
                .map_err(|_| format!("invalid range start '{a}'"))?
        };
        let end = if b.trim().is_empty() {
            usize::MAX
        } else {
            b.trim()
                .parse::<usize>()
                .map_err(|_| format!("invalid range end '{b}'"))?
        };
        if start == 0 || end < start {
            return Err(format!("invalid range '{spec}' (must be 1-based start-end)"));
        }
        Ok((start, end))
    } else {
        let single = trimmed
            .parse::<usize>()
            .map_err(|_| format!("invalid range '{spec}'"))?;
        if single == 0 {
            return Err(format!("invalid range '{spec}' (must be >= 1)"));
        }
        Ok((single, single))
    }
}

fn slice_lines(text: &str, range: Option<(usize, usize)>) -> String {
    let Some((start, end)) = range else {
        return text.to_string();
    };
    let mut out = String::new();
    for (idx, line) in text.lines().enumerate() {
        let ln = idx + 1;
        if ln > end {
            break;
        }
        if ln >= start {
            out.push_str(line);
            out.push('\n');
        }
    }
    out
}

enum ArchiveFormat {
    Zip,
    Tar,
    TarGz,
}

fn detect_archive_format(path: &str, data: &[u8]) -> Result<ArchiveFormat, String> {
    if data.starts_with(b"PK\x03\x04") || data.starts_with(b"PK\x05\x06") {
        return Ok(ArchiveFormat::Zip);
    }
    if data.starts_with(&[0x1f, 0x8b]) {
        return Ok(ArchiveFormat::TarGz);
    }
    let lower = path.to_ascii_lowercase();
    if lower.ends_with(".zip")
        || lower.ends_with(".jar")
        || lower.ends_with(".whl")
        || lower.ends_with(".docx")
        || lower.ends_with(".xlsx")
    {
        return Ok(ArchiveFormat::Zip);
    }
    if lower.ends_with(".tar.gz") || lower.ends_with(".tgz") {
        return Ok(ArchiveFormat::TarGz);
    }
    if lower.ends_with(".tar") || (data.len() >= 263 && &data[257..262] == b"ustar") {
        return Ok(ArchiveFormat::Tar);
    }
    Err(format!(
        "unsupported archive format for '{path}' (supported: .zip, .tar, .tar.gz, .tgz)"
    ))
}

pub(crate) fn run_arc_sync(
    args: &[String],
    cwd: &Path,
    ctx: &ExecCtx,
    stdout: &mut ShellPipeWriter,
    stderr: &mut ShellPipeWriter,
) -> i32 {
    let parsed = match PosixArgParser::parse("arc", ARC_SPECS, args, ParseOptions::default()) {
        Ok(p) => p,
        Err(e) => {
            let _ = stderr.write_line(&e);
            return 2;
        }
    };
    if parsed.has("help") {
        let usage = PosixArgParser::format_usage(
            "arc",
            "ls <archive> [--max N] | cat <archive> <entry> [--lines A-B]",
            "Inspect ZIP, TAR, and TAR.GZ archives in memory without unpacking.",
            ARC_SPECS,
        );
        let _ = stdout.write_all(usage.as_bytes());
        return 0;
    }
    let max_entries = match parsed.last_str("max") {
        Some(v) => match v.parse::<usize>() {
            Ok(n) if n > 0 => n,
            _ => {
                let _ = stderr.write_line(&format!("arc: invalid --max value '{v}'"));
                return 2;
            }
        },
        None => 200,
    };
    let lines_range = match parsed.last_str("lines") {
        Some(spec) => match parse_range_1based(spec) {
            Ok(r) => Some(r),
            Err(e) => {
                let _ = stderr.write_line(&format!("arc: {e}"));
                return 2;
            }
        },
        None => None,
    };
    let pos = parsed.into_positionals();
    if pos.len() < 2 {
        let _ = stderr.write_line(
            "arc: expected subcommand and archive path (usage: arc ls <archive> | arc cat <archive> <entry>)",
        );
        return 2;
    }
    let sub = pos[0].as_str();
    let archive_arg = &pos[1];
    let full_path = match ctx.resolve_path(cwd, archive_arg, PathAccess::Read) {
        Ok(p) => p,
        Err(msg) => {
            let _ = stderr.write_line(&msg);
            return 1;
        }
    };
    if let Ok(meta) = std::fs::metadata(&full_path) {
        if meta.len() > MAX_ARCHIVE_BYTES as u64 {
            let _ = stderr.write_line(&format!(
                "arc: archive exceeds max size limit ({} bytes)",
                MAX_ARCHIVE_BYTES
            ));
            return 1;
        }
    }
    let raw = match workspace_cache::global().read_file_verified(&full_path) {
        Ok(b) => b,
        Err(e) => {
            let _ = stderr.write_line(&format!("arc: {archive_arg}: {e}"));
            return 1;
        }
    };
    if raw.len() > MAX_ARCHIVE_BYTES {
        let _ = stderr.write_line(&format!(
            "arc: archive exceeds max size limit ({} bytes)",
            MAX_ARCHIVE_BYTES
        ));
        return 1;
    }
    let fmt = match detect_archive_format(archive_arg, &raw) {
        Ok(f) => f,
        Err(e) => {
            let _ = stderr.write_line(&format!("arc: {e}"));
            return 1;
        }
    };

    match sub {
        "ls" => match fmt {
            ArchiveFormat::Zip => match ZipArchive::parse(&raw) {
                Ok(zip) => {
                    let mut out = String::from("SIZE\tPATH\n");
                    let total = zip.entries.len();
                    for e in zip.entries.iter().take(max_entries) {
                        out.push_str(&format!("{}\t{}\n", e.uncompressed_size, e.name));
                    }
                    if total > max_entries {
                        out.push_str(&format!(
                            "... ({} more entries; pass --max {} to show all)\n",
                            total - max_entries,
                            total
                        ));
                    }
                    let _ = stdout.write_all(out.as_bytes());
                    0
                }
                Err(e) => {
                    let _ = stderr.write_line(&format!("arc: {e}"));
                    1
                }
            },
            ArchiveFormat::Tar | ArchiveFormat::TarGz => {
                let tar_owned;
                let tar_slice: &[u8] = match fmt {
                    ArchiveFormat::Tar => &raw,
                    ArchiveFormat::TarGz => match decompress_gzip_bounded(&raw, MAX_TAR_STREAM_BYTES)
                    {
                        Ok(v) => {
                            tar_owned = v;
                            &tar_owned
                        }
                        Err(e) => {
                            let _ = stderr.write_line(&format!("arc: {e}"));
                            return 1;
                        }
                    },
                    ArchiveFormat::Zip => unreachable!(),
                };
                match parse_tar_entries(tar_slice) {
                    Ok(entries) => {
                        let mut out = String::from("SIZE\tPATH\n");
                        let total = entries.len();
                        for e in entries.iter().take(max_entries) {
                            out.push_str(&format!("{}\t{}\n", e.size, e.name));
                        }
                        if total > max_entries {
                            out.push_str(&format!(
                                "... ({} more entries; pass --max {} to show all)\n",
                                total - max_entries,
                                total
                            ));
                        }
                        let _ = stdout.write_all(out.as_bytes());
                        0
                    }
                    Err(e) => {
                        let _ = stderr.write_line(&format!("arc: {e}"));
                        1
                    }
                }
            }
        },
        "cat" => {
            if pos.len() < 3 {
                let _ = stderr.write_line("arc: cat requires <archive> <entry>");
                return 2;
            }
            let target = &pos[2];
            if is_unsafe_archive_path(target) {
                let _ = stderr.write_line(&format!("arc: unsafe archive entry path rejected: {target}"));
                return 1;
            }
            let bytes = match fmt {
                ArchiveFormat::Zip => match ZipArchive::parse(&raw) {
                    Ok(zip) => match zip.read_entry(target, MAX_DECOMPRESSED_ENTRY_BYTES) {
                        Ok(b) => b,
                        Err(e) => {
                            let _ = stderr.write_line(&format!("arc: {e}"));
                            return 1;
                        }
                    },
                    Err(e) => {
                        let _ = stderr.write_line(&format!("arc: {e}"));
                        return 1;
                    }
                },
                ArchiveFormat::Tar | ArchiveFormat::TarGz => {
                    let tar_owned;
                    let tar_slice: &[u8] = match fmt {
                        ArchiveFormat::Tar => &raw,
                        ArchiveFormat::TarGz => {
                            match decompress_gzip_bounded(&raw, MAX_TAR_STREAM_BYTES) {
                                Ok(v) => {
                                    tar_owned = v;
                                    &tar_owned
                                }
                                Err(e) => {
                                    let _ = stderr.write_line(&format!("arc: {e}"));
                                    return 1;
                                }
                            }
                        }
                        ArchiveFormat::Zip => unreachable!(),
                    };
                    let entries = match parse_tar_entries(tar_slice) {
                        Ok(e) => e,
                        Err(e) => {
                            let _ = stderr.write_line(&format!("arc: {e}"));
                            return 1;
                        }
                    };
                    let want = normalize_archive_name(target);
                    let Some(entry) = entries
                        .iter()
                        .find(|e| e.name == want || e.name.eq_ignore_ascii_case(&want))
                    else {
                        let _ = stderr.write_line(&format!(
                            "arc: entry not found in TAR archive: {target}"
                        ));
                        return 1;
                    };
                    if is_unsafe_archive_path(&entry.name) {
                        let _ = stderr.write_line(&format!(
                            "arc: unsafe archive entry path rejected: {}",
                            entry.name
                        ));
                        return 1;
                    }
                    if entry.size as usize > MAX_DECOMPRESSED_ENTRY_BYTES {
                        let _ = stderr.write_line(&format!(
                            "arc: entry '{}' exceeds decompression limit ({} bytes)",
                            entry.name, MAX_DECOMPRESSED_ENTRY_BYTES
                        ));
                        return 1;
                    }
                    tar_slice[entry.data_offset..entry.data_offset + entry.size as usize].to_vec()
                }
            };
            if let Some(range) = lines_range {
                let text = String::from_utf8_lossy(&bytes);
                let sliced = slice_lines(&text, Some(range));
                let _ = stdout.write_all(sliced.as_bytes());
            } else {
                let _ = stdout.write_all(&bytes);
            }
            0
        }
        other => {
            let _ = stderr.write_line(&format!(
                "arc: unknown subcommand '{other}' (expected 'ls' or 'cat')"
            ));
            2
        }
    }
}

// ---------------------------------------------------------------------------
// Minimal XML helpers for XLSX and DOCX
// ---------------------------------------------------------------------------

fn xml_unescape(s: &str) -> String {
    if !s.contains('&') {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        rest = &rest[amp + 1..];
        if let Some(semi) = rest.find(';') {
            let entity = &rest[..semi];
            match entity {
                "amp" => out.push('&'),
                "lt" => out.push('<'),
                "gt" => out.push('>'),
                "quot" => out.push('"'),
                "apos" => out.push('\''),
                _ if entity.starts_with("#x") || entity.starts_with("#X") => {
                    if let Some(ch) = u32::from_str_radix(&entity[2..], 16)
                        .ok()
                        .and_then(char::from_u32)
                    {
                        out.push(ch);
                    } else {
                        out.push('&');
                        out.push_str(entity);
                        out.push(';');
                    }
                }
                _ if entity.starts_with('#') => {
                    if let Some(ch) = entity[1..].parse::<u32>().ok().and_then(char::from_u32) {
                        out.push(ch);
                    } else {
                        out.push('&');
                        out.push_str(entity);
                        out.push(';');
                    }
                }
                _ => {
                    out.push('&');
                    out.push_str(entity);
                    out.push(';');
                }
            }
            rest = &rest[semi + 1..];
        } else {
            out.push('&');
            break;
        }
    }
    out.push_str(rest);
    out
}

#[derive(Debug)]
enum XmlToken<'a> {
    Start {
        name: &'a str,
        attrs: Vec<(&'a str, String)>,
        empty: bool,
    },
    End(&'a str),
    Text(String),
}

fn parse_xml_attrs(raw: &str) -> Vec<(&str, String)> {
    let mut attrs = Vec::new();
    let bytes = raw.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] == b'/' {
            break;
        }
        let name_start = i;
        while i < bytes.len() && !bytes[i].is_ascii_whitespace() && bytes[i] != b'=' && bytes[i] != b'/' {
            i += 1;
        }
        let name = &raw[name_start..i];
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i < bytes.len() && bytes[i] == b'=' {
            i += 1;
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if i < bytes.len() && (bytes[i] == b'"' || bytes[i] == b'\'') {
                let q = bytes[i];
                i += 1;
                let val_start = i;
                while i < bytes.len() && bytes[i] != q {
                    i += 1;
                }
                let val = xml_unescape(&raw[val_start..i]);
                if i < bytes.len() {
                    i += 1;
                }
                attrs.push((name, val));
            }
        }
    }
    attrs
}

fn tokenize_xml(xml: &str) -> Vec<XmlToken<'_>> {
    let mut out = Vec::new();
    let mut i = 0usize;
    let bytes = xml.as_bytes();
    while i < bytes.len() {
        if bytes[i] == b'<' {
            if xml[i..].starts_with("<!--") {
                if let Some(end) = xml[i + 4..].find("-->") {
                    i = i + 4 + end + 3;
                    continue;
                }
                break;
            }
            if xml[i..].starts_with("<![CDATA[") {
                if let Some(end) = xml[i + 9..].find("]]>") {
                    out.push(XmlToken::Text(xml[i + 9..i + 9 + end].to_string()));
                    i = i + 9 + end + 3;
                    continue;
                }
                break;
            }
            if xml[i..].starts_with("<?") || xml[i..].starts_with("<!") {
                if let Some(end) = xml[i..].find('>') {
                    i += end + 1;
                    continue;
                }
                break;
            }
            let Some(rel_end) = xml[i..].find('>') else {
                break;
            };
            let inside = xml[i + 1..i + rel_end].trim();
            i += rel_end + 1;
            if let Some(end_name) = inside.strip_prefix('/') {
                out.push(XmlToken::End(end_name.trim()));
            } else if !inside.is_empty() {
                let empty = inside.ends_with('/');
                let trimmed = if empty {
                    inside[..inside.len() - 1].trim_end()
                } else {
                    inside
                };
                let split_idx = trimmed
                    .find(|c: char| c.is_ascii_whitespace())
                    .unwrap_or(trimmed.len());
                let name = &trimmed[..split_idx];
                let attrs = parse_xml_attrs(&trimmed[split_idx..]);
                out.push(XmlToken::Start { name, attrs, empty });
            }
        } else {
            let start = i;
            while i < bytes.len() && bytes[i] != b'<' {
                i += 1;
            }
            out.push(XmlToken::Text(xml_unescape(&xml[start..i])));
        }
    }
    out
}

fn local_name(tag: &str) -> &str {
    tag.rsplit_once(':').map_or(tag, |(_, local)| local)
}

fn get_attr<'a>(attrs: &'a [(&str, String)], want: &str) -> Option<&'a str> {
    attrs
        .iter()
        .find(|(k, _)| *k == want || local_name(k) == want)
        .map(|(_, v)| v.as_str())
}

fn md_escape_cell(s: &str) -> String {
    s.replace('\r', "")
        .replace('\n', " ")
        .replace('|', "\\|")
        .trim()
        .to_string()
}

fn render_md_table(rows: &[Vec<String>]) -> String {
    if rows.is_empty() {
        return String::new();
    }
    let cols = rows.iter().map(Vec::len).max().unwrap_or(0);
    if cols == 0 {
        return String::new();
    }
    let mut out = String::new();
    for (r_idx, row) in rows.iter().enumerate() {
        out.push('|');
        for c in 0..cols {
            let val = row.get(c).map(|s| md_escape_cell(s)).unwrap_or_default();
            out.push(' ');
            out.push_str(&val);
            out.push_str(" |");
        }
        out.push('\n');
        if r_idx == 0 {
            out.push('|');
            for _ in 0..cols {
                out.push_str(" --- |");
            }
            out.push('\n');
        }
    }
    out
}

// ---------------------------------------------------------------------------
// XLSX -> Markdown
// ---------------------------------------------------------------------------

fn col_letters_to_index(cell_ref: &str) -> Option<usize> {
    let mut col: usize = 0;
    let mut found = false;
    for b in cell_ref.bytes() {
        if b.is_ascii_alphabetic() {
            found = true;
            let digit = (b.to_ascii_uppercase() - b'A') as usize + 1;
            col = col.checked_mul(26)?.checked_add(digit)?;
            if col > MAX_XLSX_COLS {
                return None;
            }
        } else {
            break;
        }
    }
    found.then(|| col - 1)
}

fn parse_xlsx_shared_strings(xml: &str) -> Vec<String> {
    let tokens = tokenize_xml(xml);
    let mut strings = Vec::new();
    let mut in_si = false;
    let mut in_t = false;
    let mut cur = String::new();
    for tok in tokens {
        match tok {
            XmlToken::Start { name, empty, .. } => match local_name(name) {
                "si" if !empty => {
                    in_si = true;
                    cur.clear();
                }
                "t" if in_si && !empty => in_t = true,
                _ => {}
            },
            XmlToken::End(name) => match local_name(name) {
                "si" => {
                    in_si = false;
                    strings.push(std::mem::take(&mut cur));
                }
                "t" => in_t = false,
                _ => {}
            },
            XmlToken::Text(t) if in_si && in_t => cur.push_str(&t),
            _ => {}
        }
    }
    strings
}

fn parse_xlsx_sheets(zip: &ZipArchive<'_>) -> Vec<(String, String)> {
    let mut rel_map: HashMap<String, String> = HashMap::new();
    if let Ok(rels_bytes) = zip.read_entry("xl/_rels/workbook.xml.rels", MAX_DECOMPRESSED_ENTRY_BYTES) {
        let rels_xml = String::from_utf8_lossy(&rels_bytes);
        for tok in tokenize_xml(&rels_xml) {
            if let XmlToken::Start { name, attrs, .. } = tok {
                if local_name(name) == "Relationship" {
                    if let (Some(id), Some(target)) = (get_attr(&attrs, "Id"), get_attr(&attrs, "Target")) {
                        let norm = target.trim_start_matches('/');
                        let path = if norm.starts_with("xl/") {
                            norm.to_string()
                        } else {
                            format!("xl/{norm}")
                        };
                        rel_map.insert(id.to_string(), path);
                    }
                }
            }
        }
    }

    let mut sheets = Vec::new();
    if let Ok(wb_bytes) = zip.read_entry("xl/workbook.xml", MAX_DECOMPRESSED_ENTRY_BYTES) {
        let wb_xml = String::from_utf8_lossy(&wb_bytes);
        for tok in tokenize_xml(&wb_xml) {
            if let XmlToken::Start { name, attrs, .. } = tok {
                if local_name(name) == "sheet" {
                    let s_name = get_attr(&attrs, "name").unwrap_or("Sheet").to_string();
                    let target = get_attr(&attrs, "id")
                        .and_then(|rid| rel_map.get(rid))
                        .cloned()
                        .unwrap_or_else(|| format!("xl/worksheets/sheet{}.xml", sheets.len() + 1));
                    sheets.push((s_name, target));
                }
            }
        }
    }

    if sheets.is_empty() {
        let mut ws: Vec<String> = zip
            .entries
            .iter()
            .filter(|e| e.name.starts_with("xl/worksheets/") && e.name.ends_with(".xml"))
            .map(|e| e.name.clone())
            .collect();
        ws.sort();
        for (idx, p) in ws.into_iter().enumerate() {
            sheets.push((format!("Sheet{}", idx + 1), p));
        }
    }
    sheets
}

fn parse_xlsx_worksheet(xml: &str, shared: &[String], max_rows: usize) -> (Vec<Vec<String>>, usize) {
    let tokens = tokenize_xml(xml);
    let mut rows: Vec<Vec<String>> = Vec::new();
    let mut total_rows = 0usize;
    let mut in_row = false;
    let mut cur_row: Vec<String> = Vec::new();
    let mut cur_col = 0usize;
    let mut cur_type = String::new();
    let mut in_v = false;
    let mut in_is = false;
    let mut in_t = false;
    let mut cur_val = String::new();

    for tok in tokens {
        match tok {
            XmlToken::Start { name, attrs, empty } => match local_name(name) {
                "row" if !empty => {
                    in_row = true;
                    cur_row.clear();
                    cur_col = 0;
                }
                "c" if in_row => {
                    cur_type = get_attr(&attrs, "t").unwrap_or("").to_string();
                    if let Some(r) = get_attr(&attrs, "r").and_then(col_letters_to_index) {
                        cur_col = r;
                    }
                    cur_val.clear();
                    if empty && cur_col < MAX_XLSX_COLS {
                        if cur_row.len() <= cur_col {
                            cur_row.resize(cur_col + 1, String::new());
                        }
                        cur_col += 1;
                    }
                }
                "v" if in_row && !empty => in_v = true,
                "is" if in_row && !empty => in_is = true,
                "t" if in_row && in_is && !empty => in_t = true,
                _ => {}
            },
            XmlToken::End(name) => match local_name(name) {
                "v" => in_v = false,
                "t" => in_t = false,
                "is" => in_is = false,
                "c" if in_row => {
                    let rendered = match cur_type.as_str() {
                        "s" => cur_val
                            .trim()
                            .parse::<usize>()
                            .ok()
                            .and_then(|i| shared.get(i))
                            .cloned()
                            .unwrap_or_default(),
                        "b" => {
                            if cur_val.trim() == "1" {
                                "TRUE".to_string()
                            } else {
                                "FALSE".to_string()
                            }
                        }
                        _ => cur_val.clone(),
                    };
                    if cur_col < MAX_XLSX_COLS {
                        if cur_row.len() <= cur_col {
                            cur_row.resize(cur_col + 1, String::new());
                        }
                        cur_row[cur_col] = rendered;
                        cur_col += 1;
                    }
                    cur_val.clear();
                }
                "row" if in_row => {
                    in_row = false;
                    if !cur_row.iter().all(|c| c.trim().is_empty()) {
                        total_rows += 1;
                        if rows.len() < max_rows {
                            rows.push(std::mem::take(&mut cur_row));
                        }
                    }
                    cur_row.clear();
                }
                _ => {}
            },
            XmlToken::Text(t) if in_row && (in_v || (in_is && in_t)) => {
                cur_val.push_str(&t);
            }
            _ => {}
        }
    }
    (rows, total_rows)
}

fn convert_xlsx_to_md(
    data: &[u8],
    sheet_filter: Option<&str>,
    max_rows: usize,
) -> Result<String, String> {
    let zip = ZipArchive::parse(data)?;
    let shared = zip
        .read_entry("xl/sharedStrings.xml", MAX_DECOMPRESSED_ENTRY_BYTES)
        .ok()
        .map(|b| parse_xlsx_shared_strings(&String::from_utf8_lossy(&b)))
        .unwrap_or_default();
    let sheets = parse_xlsx_sheets(&zip);
    if sheets.is_empty() {
        return Err("no worksheets found in XLSX file".to_string());
    }

    let selected: Vec<&(String, String)> = if let Some(filter) = sheet_filter {
        if let Ok(idx) = filter.parse::<usize>() {
            if idx == 0 || idx > sheets.len() {
                return Err(format!(
                    "sheet index {idx} out of range (workbook has {} sheets)",
                    sheets.len()
                ));
            }
            vec![&sheets[idx - 1]]
        } else {
            let matched: Vec<_> = sheets
                .iter()
                .filter(|(name, _)| name.eq_ignore_ascii_case(filter))
                .collect();
            if matched.is_empty() {
                return Err(format!("sheet '{filter}' not found in workbook"));
            }
            matched
        }
    } else {
        sheets.iter().collect()
    };

    let mut out = String::new();
    let mut total_decompressed = 0usize;
    for (name, path) in selected {
        let remaining = MAX_TOTAL_DOC_DECOMPRESSED_BYTES.saturating_sub(total_decompressed);
        if remaining == 0 {
            return Err("XLSX exceeds total decompressed size budget (32 MiB)".to_string());
        }
        let ws_bytes = zip.read_entry(path, MAX_DECOMPRESSED_ENTRY_BYTES.min(remaining))?;
        total_decompressed = total_decompressed.saturating_add(ws_bytes.len());
        let ws_xml = String::from_utf8_lossy(&ws_bytes);
        let (rows, total) = parse_xlsx_worksheet(&ws_xml, &shared, max_rows);
        out.push_str(&format!("## Sheet: {name}\n\n"));
        if rows.is_empty() {
            out.push_str("_(empty sheet)_\n\n");
        } else {
            out.push_str(&render_md_table(&rows));
            if total > rows.len() {
                out.push_str(&format!(
                    "\n_... truncated ({} of {} rows shown; pass --max-rows {})_\n",
                    rows.len(),
                    total,
                    total
                ));
            }
            out.push('\n');
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// DOCX -> Markdown
// ---------------------------------------------------------------------------

fn heading_prefix_for_style(style: &str) -> &'static str {
    let lower = style.to_ascii_lowercase();
    if lower == "title" || lower == "heading1" || lower == "heading 1" {
        "# "
    } else if lower == "subtitle" || lower == "heading2" || lower == "heading 2" {
        "## "
    } else if lower == "heading3" || lower == "heading 3" {
        "### "
    } else if lower == "heading4" || lower == "heading 4" {
        "#### "
    } else if lower == "heading5" || lower == "heading 5" {
        "##### "
    } else if lower == "heading6" || lower == "heading 6" {
        "###### "
    } else if lower.contains("list") {
        "- "
    } else {
        ""
    }
}

fn convert_docx_to_md(data: &[u8]) -> Result<String, String> {
    let zip = ZipArchive::parse(data)?;
    let doc_bytes = zip.read_entry("word/document.xml", MAX_DECOMPRESSED_ENTRY_BYTES)?;
    let xml = String::from_utf8_lossy(&doc_bytes);
    let tokens = tokenize_xml(&xml);

    let mut out = String::new();
    let mut in_tbl = false;
    let mut tbl_rows: Vec<Vec<String>> = Vec::new();
    let mut cur_tr: Vec<String> = Vec::new();
    let mut in_tc = false;
    let mut cur_tc_parts: Vec<String> = Vec::new();

    let mut in_p = false;
    let mut p_style = String::new();
    let mut p_text = String::new();
    let mut in_t = false;

    for tok in tokens {
        match tok {
            XmlToken::Start { name, attrs, empty } => match local_name(name) {
                "tbl" if !empty => {
                    in_tbl = true;
                    tbl_rows.clear();
                }
                "tr" if in_tbl && !empty => {
                    cur_tr.clear();
                }
                "tc" if in_tbl && !empty => {
                    in_tc = true;
                    cur_tc_parts.clear();
                }
                "p" if !empty => {
                    in_p = true;
                    p_style.clear();
                    p_text.clear();
                }
                "pStyle" if in_p => {
                    if let Some(val) = get_attr(&attrs, "val") {
                        p_style = val.to_string();
                    }
                }
                "t" if in_p && !empty => in_t = true,
                "tab" if in_p => p_text.push('\t'),
                "br" | "cr" if in_p => p_text.push('\n'),
                _ => {}
            },
            XmlToken::End(name) => match local_name(name) {
                "t" => in_t = false,
                "p" if in_p => {
                    in_p = false;
                    let text = p_text.trim().to_string();
                    if in_tc {
                        if !text.is_empty() {
                            cur_tc_parts.push(text);
                        }
                    } else if !text.is_empty() {
                        let prefix = heading_prefix_for_style(&p_style);
                        out.push_str(prefix);
                        out.push_str(&text);
                        out.push_str("\n\n");
                    }
                    p_text.clear();
                }
                "tc" if in_tc => {
                    in_tc = false;
                    cur_tr.push(cur_tc_parts.join(" "));
                    cur_tc_parts.clear();
                }
                "tr" if in_tbl => {
                    if !cur_tr.is_empty() {
                        tbl_rows.push(std::mem::take(&mut cur_tr));
                    }
                }
                "tbl" if in_tbl => {
                    in_tbl = false;
                    if !tbl_rows.is_empty() {
                        out.push_str(&render_md_table(&tbl_rows));
                        out.push('\n');
                    }
                    tbl_rows.clear();
                }
                _ => {}
            },
            XmlToken::Text(t) if in_p && in_t => p_text.push_str(&t),
            _ => {}
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Pure-Rust PDF text extractor
// ---------------------------------------------------------------------------

struct PdfObj {
    dict: String,
    stream: Option<Vec<u8>>,
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn parse_pdf_objects(data: &[u8]) -> HashMap<u32, PdfObj> {
    let mut objs = HashMap::new();
    let mut i = 0usize;
    while i < data.len() {
        // Look for `<num> <gen> obj`
        if data[i].is_ascii_digit() {
            let num_start = i;
            while i < data.len() && data[i].is_ascii_digit() {
                i += 1;
            }
            let num_end = i;
            if i < data.len() && data[i].is_ascii_whitespace() {
                while i < data.len() && data[i].is_ascii_whitespace() {
                    i += 1;
                }
                let gen_start = i;
                while i < data.len() && data[i].is_ascii_digit() {
                    i += 1;
                }
                if i > gen_start && i < data.len() && data[i].is_ascii_whitespace() {
                    while i < data.len() && data[i].is_ascii_whitespace() {
                        i += 1;
                    }
                    if data[i..].starts_with(b"obj")
                        && data
                            .get(i + 3)
                            .is_none_or(|&b| b.is_ascii_whitespace() || b == b'<' || b == b'[')
                    {
                        let obj_num = std::str::from_utf8(&data[num_start..num_end])
                            .ok()
                            .and_then(|s| s.parse::<u32>().ok());
                        let body_start = i + 3;
                        if let (Some(num), Some(end_rel)) =
                            (obj_num, find_bytes(&data[body_start..], b"endobj"))
                        {
                            let body = &data[body_start..body_start + end_rel];
                            let (dict_bytes, stream_opt) =
                                if let Some(s_pos) = find_bytes(body, b"stream") {
                                    let mut payload_start = s_pos + 6;
                                    if body.get(payload_start) == Some(&b'\r') {
                                        payload_start += 1;
                                    }
                                    if body.get(payload_start) == Some(&b'\n') {
                                        payload_start += 1;
                                    }
                                    let payload_end = find_bytes(&body[payload_start..], b"endstream")
                                        .map(|e| payload_start + e)
                                        .unwrap_or(body.len());
                                    let mut payload = &body[payload_start..payload_end];
                                    while payload.ends_with(b"\n") || payload.ends_with(b"\r") {
                                        payload = &payload[..payload.len() - 1];
                                    }
                                    (&body[..s_pos], Some(payload.to_vec()))
                                } else {
                                    (body, None)
                                };
                            objs.insert(
                                num,
                                PdfObj {
                                    dict: String::from_utf8_lossy(dict_bytes).into_owned(),
                                    stream: stream_opt,
                                },
                            );
                            i = body_start + end_rel + 6;
                            continue;
                        }
                    }
                }
            }
        }
        i += 1;
    }
    objs
}

fn decode_pdf_stream(obj: &PdfObj) -> Option<Vec<u8>> {
    let raw = obj.stream.as_ref()?;
    if obj.dict.contains("/FlateDecode") {
        let mut out = Vec::new();
        let mut z = ZlibDecoder::new(raw.as_slice()).take((MAX_DECOMPRESSED_ENTRY_BYTES + 1) as u64);
        if z.read_to_end(&mut out).is_ok() && out.len() <= MAX_DECOMPRESSED_ENTRY_BYTES {
            return Some(out);
        }
        let mut out2 = Vec::new();
        let mut d = DeflateDecoder::new(raw.as_slice()).take((MAX_DECOMPRESSED_ENTRY_BYTES + 1) as u64);
        if d.read_to_end(&mut out2).is_ok() && out2.len() <= MAX_DECOMPRESSED_ENTRY_BYTES {
            return Some(out2);
        }
        None
    } else if obj.dict.contains("/DCTDecode")
        || obj.dict.contains("/JPXDecode")
        || obj.dict.contains("/CCITTFaxDecode")
    {
        None
    } else {
        Some(raw.clone())
    }
}

fn decode_pdf_bytes_to_string(bytes: &[u8]) -> String {
    if bytes.len() >= 2 && bytes[0] == 0xFE && bytes[1] == 0xFF {
        let u16s: Vec<u16> = bytes[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect();
        return String::from_utf16_lossy(&u16s);
    }
    // WinAnsi / Latin-1 fallback
    bytes.iter().map(|&b| b as char).collect()
}

fn parse_pdf_literal_string(bytes: &[u8], i: &mut usize) -> String {
    // Assumes bytes[*i] == b'('
    *i += 1;
    let mut depth = 1usize;
    let mut out = Vec::new();
    while *i < bytes.len() && depth > 0 {
        match bytes[*i] {
            b'(' => {
                depth += 1;
                out.push(b'(');
                *i += 1;
            }
            b')' => {
                depth -= 1;
                if depth > 0 {
                    out.push(b')');
                }
                *i += 1;
            }
            b'\\' => {
                *i += 1;
                if *i >= bytes.len() {
                    break;
                }
                match bytes[*i] {
                    b'n' => {
                        out.push(b'\n');
                        *i += 1;
                    }
                    b'r' => {
                        out.push(b'\r');
                        *i += 1;
                    }
                    b't' => {
                        out.push(b'\t');
                        *i += 1;
                    }
                    b'b' => {
                        out.push(0x08);
                        *i += 1;
                    }
                    b'f' => {
                        out.push(0x0C);
                        *i += 1;
                    }
                    b'\r' => {
                        *i += 1;
                        if bytes.get(*i) == Some(&b'\n') {
                            *i += 1;
                        }
                    }
                    b'\n' => {
                        *i += 1;
                    }
                    d if (b'0'..=b'7').contains(&d) => {
                        let mut val = (d - b'0') as u32;
                        *i += 1;
                        for _ in 0..2 {
                            if let Some(&nd) = bytes.get(*i) {
                                if (b'0'..=b'7').contains(&nd) {
                                    val = val * 8 + (nd - b'0') as u32;
                                    *i += 1;
                                } else {
                                    break;
                                }
                            }
                        }
                        out.push((val & 0xFF) as u8);
                    }
                    other => {
                        out.push(other);
                        *i += 1;
                    }
                }
            }
            other => {
                out.push(other);
                *i += 1;
            }
        }
    }
    decode_pdf_bytes_to_string(&out)
}

fn parse_pdf_hex_string(bytes: &[u8], i: &mut usize) -> String {
    // Assumes bytes[*i] == b'<'
    *i += 1;
    let mut hex = Vec::new();
    while *i < bytes.len() && bytes[*i] != b'>' {
        if bytes[*i].is_ascii_hexdigit() {
            hex.push(bytes[*i]);
        }
        *i += 1;
    }
    if *i < bytes.len() && bytes[*i] == b'>' {
        *i += 1;
    }
    if hex.len() % 2 == 1 {
        hex.push(b'0');
    }
    let mut decoded = Vec::with_capacity(hex.len() / 2);
    for pair in hex.as_chunks::<2>().0 {
        let s = [pair[0], pair[1]];
        if let Ok(text) = std::str::from_utf8(&s) {
            if let Ok(b) = u8::from_str_radix(text, 16) {
                decoded.push(b);
            }
        }
    }
    decode_pdf_bytes_to_string(&decoded)
}

fn extract_text_from_pdf_stream(stream: &[u8]) -> String {
    let mut out = String::new();
    let mut i = 0usize;
    let mut in_bt = false;
    let mut pending_str: Option<String> = None;
    let mut pending_arr: Option<Vec<String>> = None;

    while i < stream.len() {
        let b = stream[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if b == b'%' {
            while i < stream.len() && stream[i] != b'\n' && stream[i] != b'\r' {
                i += 1;
            }
            continue;
        }
        if b == b'(' {
            let s = parse_pdf_literal_string(stream, &mut i);
            if in_bt {
                pending_str = Some(s);
            }
            continue;
        }
        if b == b'<' {
            if stream.get(i + 1) == Some(&b'<') {
                i += 2;
                continue;
            }
            let s = parse_pdf_hex_string(stream, &mut i);
            if in_bt {
                pending_str = Some(s);
            }
            continue;
        }
        if b == b'[' && in_bt {
            i += 1;
            let mut parts = Vec::new();
            while i < stream.len() && stream[i] != b']' {
                if stream[i].is_ascii_whitespace() {
                    i += 1;
                } else if stream[i] == b'(' {
                    parts.push(parse_pdf_literal_string(stream, &mut i));
                } else if stream[i] == b'<' && stream.get(i + 1) != Some(&b'<') {
                    parts.push(parse_pdf_hex_string(stream, &mut i));
                } else if stream[i] == b'-' || stream[i] == b'+' || stream[i].is_ascii_digit() || stream[i] == b'.' {
                    let start = i;
                    while i < stream.len()
                        && (stream[i].is_ascii_digit()
                            || matches!(stream[i], b'-' | b'+' | b'.'))
                    {
                        i += 1;
                    }
                    if let Ok(num) = std::str::from_utf8(&stream[start..i])
                        .unwrap_or("")
                        .parse::<f64>()
                    {
                        if num <= -180.0 {
                            parts.push(" ".to_string());
                        }
                    }
                } else {
                    i += 1;
                }
            }
            if i < stream.len() && stream[i] == b']' {
                i += 1;
            }
            pending_arr = Some(parts);
            continue;
        }
        if b == b'\'' && in_bt {
            i += 1;
            if let Some(s) = pending_str.take() {
                if !out.ends_with('\n') && !out.is_empty() {
                    out.push('\n');
                }
                out.push_str(&s);
            }
            continue;
        }
        if b == b'"' && in_bt {
            i += 1;
            if let Some(s) = pending_str.take() {
                if !out.ends_with('\n') && !out.is_empty() {
                    out.push('\n');
                }
                out.push_str(&s);
            }
            continue;
        }
        let start = i;
        while i < stream.len()
            && !stream[i].is_ascii_whitespace()
            && !matches!(stream[i], b'(' | b')' | b'<' | b'>' | b'[' | b']' | b'%')
        {
            i += 1;
        }
        if i == start {
            i += 1;
            continue;
        }
        let tok = std::str::from_utf8(&stream[start..i]).unwrap_or("");
        match tok {
            "BT" => {
                in_bt = true;
                pending_str = None;
                pending_arr = None;
            }
            "ET" => {
                in_bt = false;
                if !out.is_empty() && !out.ends_with('\n') {
                    out.push('\n');
                }
            }
            "Tj" if in_bt => {
                if let Some(s) = pending_str.take() {
                    out.push_str(&s);
                }
            }
            "TJ" if in_bt => {
                if let Some(parts) = pending_arr.take() {
                    for p in parts {
                        out.push_str(&p);
                    }
                }
            }
            "T*" | "Td" | "TD" if in_bt && !out.is_empty() && !out.ends_with('\n') => {
                out.push('\n');
            }
            _ => {}
        }
    }
    out
}

fn extract_obj_refs(snippet: &str) -> Vec<u32> {
    let tokens: Vec<&str> = snippet
        .split(|c: char| c.is_ascii_whitespace() || matches!(c, '[' | ']' | '<' | '>'))
        .filter(|s| !s.is_empty())
        .collect();
    let mut refs = Vec::new();
    let mut i = 0usize;
    while i + 2 < tokens.len() {
        if tokens[i + 2] == "R" {
            if let (Ok(num), Ok(_gen)) = (tokens[i].parse::<u32>(), tokens[i + 1].parse::<u32>()) {
                refs.push(num);
                i += 3;
                continue;
            }
        }
        i += 1;
    }
    refs
}

fn find_contents_refs(dict: &str) -> Vec<u32> {
    let Some(pos) = dict.find("/Contents") else {
        return Vec::new();
    };
    let rest = dict[pos + "/Contents".len()..].trim_start();
    if let Some(after_bracket) = rest.strip_prefix('[') {
        let end = after_bracket.find(']').unwrap_or(after_bracket.len());
        extract_obj_refs(&after_bracket[..end])
    } else {
        let end = rest.find('/').unwrap_or(rest.len());
        extract_obj_refs(&rest[..end])
    }
}

fn convert_pdf_to_md(data: &[u8], pages_range: Option<(usize, usize)>) -> Result<String, String> {
    if !data.starts_with(b"%PDF-") {
        return Err("invalid PDF file: missing %PDF- header".to_string());
    }
    if find_bytes(data, b"/Encrypt").is_some() {
        return Err(
            "PDF is encrypted and cannot be extracted without decryption".to_string(),
        );
    }
    let objs = parse_pdf_objects(data);
    let mut page_obj_ids: Vec<u32> = objs
        .iter()
        .filter(|(_, o)| {
            o.dict.contains("/Type /Page") && !o.dict.contains("/Type /Pages")
        })
        .map(|(&id, _)| id)
        .collect();
    page_obj_ids.sort_unstable();

    let mut pages_text: Vec<String> = Vec::new();
    let mut total_decompressed = 0usize;
    for pid in page_obj_ids {
        let Some(page_obj) = objs.get(&pid) else {
            continue;
        };
        let content_ids = find_contents_refs(&page_obj.dict);
        let mut page_text = String::new();
        for cid in content_ids {
            if total_decompressed >= MAX_TOTAL_DOC_DECOMPRESSED_BYTES {
                return Err("PDF exceeds total decompressed stream budget (32 MiB)".to_string());
            }
            if let Some(c_obj) = objs.get(&cid) {
                if let Some(decoded) = decode_pdf_stream(c_obj) {
                    total_decompressed = total_decompressed.saturating_add(decoded.len());
                    let t = extract_text_from_pdf_stream(&decoded);
                    if !t.trim().is_empty() {
                        if !page_text.is_empty() && !page_text.ends_with('\n') {
                            page_text.push('\n');
                        }
                        page_text.push_str(t.trim());
                    }
                }
            }
        }
        pages_text.push(page_text);
    }

    // Fallback: if no /Page objects matched, scan all decodable streams with BT..ET.
    if pages_text.is_empty() {
        let mut ids: Vec<u32> = objs.keys().copied().collect();
        ids.sort_unstable();
        for id in ids {
            if let Some(obj) = objs.get(&id) {
                if let Some(decoded) = decode_pdf_stream(obj) {
                    let t = extract_text_from_pdf_stream(&decoded);
                    if !t.trim().is_empty() {
                        pages_text.push(t.trim().to_string());
                    }
                }
            }
        }
    }

    let has_any_text = pages_text.iter().any(|p| !p.trim().is_empty());
    if !has_any_text {
        return Err(
            "no extractable text found in PDF (it may be scanned/image-only or use custom CMap fonts)"
                .to_string(),
        );
    }

    let (start_p, end_p) = pages_range.unwrap_or((1, pages_text.len().max(1)));
    let mut out = String::new();
    for (idx, text) in pages_text.iter().enumerate() {
        let pnum = idx + 1;
        if pnum < start_p || pnum > end_p {
            continue;
        }
        if pages_text.len() > 1 || pages_range.is_some() {
            out.push_str(&format!("## Page {pnum}\n\n"));
        }
        if text.trim().is_empty() {
            out.push_str("_(no text on page)_\n\n");
        } else {
            out.push_str(text.trim());
            out.push_str("\n\n");
        }
    }
    Ok(out)
}

pub(crate) fn run_doc2md_sync(
    args: &[String],
    cwd: &Path,
    ctx: &ExecCtx,
    stdout: &mut ShellPipeWriter,
    stderr: &mut ShellPipeWriter,
) -> i32 {
    let parsed = match PosixArgParser::parse("doc2md", DOC2MD_SPECS, args, ParseOptions::default()) {
        Ok(p) => p,
        Err(e) => {
            let _ = stderr.write_line(&e);
            return 2;
        }
    };
    if parsed.has("help") {
        let usage = PosixArgParser::format_usage(
            "doc2md",
            "[OPTIONS] <FILE>",
            "Convert .xlsx, .docx, or .pdf documents to clean Markdown.",
            DOC2MD_SPECS,
        );
        let _ = stdout.write_all(usage.as_bytes());
        return 0;
    }
    let sheet = parsed.last_str("sheet").map(str::to_string);
    let max_rows = match parsed.last_str("max_rows") {
        Some(v) => match v.parse::<usize>() {
            Ok(n) if n > 0 => n,
            _ => {
                let _ = stderr.write_line(&format!("doc2md: invalid --max-rows value '{v}'"));
                return 2;
            }
        },
        None => 200,
    };
    let pages_range = match parsed.last_str("pages") {
        Some(spec) => match parse_range_1based(spec) {
            Ok(r) => Some(r),
            Err(e) => {
                let _ = stderr.write_line(&format!("doc2md: {e}"));
                return 2;
            }
        },
        None => None,
    };
    let lines_range = match parsed.last_str("lines") {
        Some(spec) => match parse_range_1based(spec) {
            Ok(r) => Some(r),
            Err(e) => {
                let _ = stderr.write_line(&format!("doc2md: {e}"));
                return 2;
            }
        },
        None => None,
    };

    let pos = parsed.into_positionals();
    if pos.is_empty() {
        let _ = stderr.write_line("doc2md: missing input file (supported: .xlsx, .docx, .pdf)");
        return 2;
    }
    let target = &pos[0];
    let full_path = match ctx.resolve_path(cwd, target, PathAccess::Read) {
        Ok(p) => p,
        Err(msg) => {
            let _ = stderr.write_line(&msg);
            return 1;
        }
    };
    if let Ok(meta) = std::fs::metadata(&full_path) {
        if meta.len() > MAX_DOC_BYTES as u64 {
            let _ = stderr.write_line(&format!(
                "doc2md: document exceeds max size limit ({} bytes)",
                MAX_DOC_BYTES
            ));
            return 1;
        }
    }
    let raw = match workspace_cache::global().read_file_verified(&full_path) {
        Ok(b) => b,
        Err(e) => {
            let _ = stderr.write_line(&format!("doc2md: {target}: {e}"));
            return 1;
        }
    };
    if raw.len() > MAX_DOC_BYTES {
        let _ = stderr.write_line(&format!(
            "doc2md: document exceeds max size limit ({} bytes)",
            MAX_DOC_BYTES
        ));
        return 1;
    }

    let lower = target.to_ascii_lowercase();
    let result = if lower.ends_with(".xlsx") {
        convert_xlsx_to_md(&raw, sheet.as_deref(), max_rows)
    } else if lower.ends_with(".docx") {
        convert_docx_to_md(&raw)
    } else if lower.ends_with(".pdf") || raw.starts_with(b"%PDF-") {
        convert_pdf_to_md(&raw, pages_range)
    } else {
        Err(format!(
            "unsupported document format for '{target}' (supported: .xlsx, .docx, .pdf)"
        ))
    };

    match result {
        Ok(md) => {
            let final_text = slice_lines(&md, lines_range);
            let _ = stdout.write_all(final_text.as_bytes());
            0
        }
        Err(e) => {
            let _ = stderr.write_line(&format!("doc2md: {e}"));
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::write::{DeflateEncoder, GzEncoder, ZlibEncoder};
    use flate2::Compression;
    use std::io::Write;

    fn build_zip(files: &[(&str, &[u8], bool)]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut cd = Vec::new();
        for &(name, data, deflate) in files {
            let local_off = out.len() as u32;
            let (method, payload): (u16, Vec<u8>) = if deflate {
                let mut enc = DeflateEncoder::new(Vec::new(), Compression::default());
                enc.write_all(data).unwrap();
                (8, enc.finish().unwrap())
            } else {
                (0, data.to_vec())
            };
            // Local file header
            out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
            out.extend_from_slice(&20u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&method.to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            out.extend_from_slice(&(data.len() as u32).to_le_bytes());
            out.extend_from_slice(&(name.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(&payload);

            // Central directory header
            cd.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
            cd.extend_from_slice(&20u16.to_le_bytes());
            cd.extend_from_slice(&20u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&method.to_le_bytes());
            cd.extend_from_slice(&0u32.to_le_bytes());
            cd.extend_from_slice(&0u32.to_le_bytes());
            cd.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            cd.extend_from_slice(&(data.len() as u32).to_le_bytes());
            cd.extend_from_slice(&(name.len() as u16).to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u32.to_le_bytes());
            cd.extend_from_slice(&local_off.to_le_bytes());
            cd.extend_from_slice(name.as_bytes());
        }
        let cd_off = out.len() as u32;
        let cd_size = cd.len() as u32;
        out.extend_from_slice(&cd);
        // EOCD
        out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&(files.len() as u16).to_le_bytes());
        out.extend_from_slice(&(files.len() as u16).to_le_bytes());
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&cd_off.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    fn build_tar_gz(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut tar = Vec::new();
        for &(name, data) in files {
            let mut header = [0u8; 512];
            header[..name.len()].copy_from_slice(name.as_bytes());
            let size_oct = format!("{:011o}\0", data.len());
            header[124..136].copy_from_slice(size_oct.as_bytes());
            header[156] = b'0';
            header[257..262].copy_from_slice(b"ustar");
            tar.extend_from_slice(&header);
            tar.extend_from_slice(data);
            let rem = data.len() % 512;
            if rem != 0 {
                tar.resize(tar.len() + (512 - rem), 0);
            }
        }
        tar.resize(tar.len() + 1024, 0);
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(&tar).unwrap();
        gz.finish().unwrap()
    }

    #[test]
    fn zip_and_tar_gz_roundtrip_and_traversal_guard() {
        let zip_bytes = build_zip(&[
            ("hello.txt", b"line1\nline2\nline3\n", false),
            ("nested/data.txt", b"compressed hello world", true),
            ("../evil.txt", b"nope", false),
        ]);
        let zip = ZipArchive::parse(&zip_bytes).unwrap();
        assert_eq!(zip.entries.len(), 3);
        assert_eq!(
            zip.read_entry("nested/data.txt", 1024).unwrap(),
            b"compressed hello world"
        );
        assert!(zip.read_entry("../evil.txt", 1024).is_err());

        let tgz = build_tar_gz(&[("src/main.rs", b"fn main() {}\n")]);
        let tar = decompress_gzip_bounded(&tgz, 1024 * 1024).unwrap();
        let entries = parse_tar_entries(&tar).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, "src/main.rs");
        assert_eq!(
            &tar[entries[0].data_offset..entries[0].data_offset + entries[0].size as usize],
            b"fn main() {}\n"
        );
    }

    #[test]
    fn xlsx_converts_shared_strings_and_tables() {
        let workbook = br#"<?xml version="1.0"?><workbook xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="Sales" sheetId="1" r:id="rId1"/></sheets></workbook>"#;
        let rels = br#"<?xml version="1.0"?><Relationships><Relationship Id="rId1" Target="worksheets/sheet1.xml"/></Relationships>"#;
        let shared = br#"<?xml version="1.0"?><sst><si><t>Item</t></si><si><t>Qty</t></si><si><t>Widget</t></si></sst>"#;
        let sheet1 = br#"<?xml version="1.0"?><worksheet><sheetData><row r="1"><c r="A1" t="s"><v>0</v></c><c r="B1" t="s"><v>1</v></c></row><row r="2"><c r="A2" t="s"><v>2</v></c><c r="B2"><v>42</v></c></row></sheetData></worksheet>"#;
        let xlsx = build_zip(&[
            ("xl/workbook.xml", workbook, true),
            ("xl/_rels/workbook.xml.rels", rels, true),
            ("xl/sharedStrings.xml", shared, true),
            ("xl/worksheets/sheet1.xml", sheet1, true),
        ]);
        let md = convert_xlsx_to_md(&xlsx, Some("Sales"), 100).unwrap();
        assert!(md.contains("## Sheet: Sales"), "got: {md}");
        assert!(md.contains("| Item | Qty |"), "got: {md}");
        assert!(md.contains("| Widget | 42 |"), "got: {md}");
    }

    #[test]
    fn docx_converts_headings_paragraphs_and_tables() {
        let doc = br#"<?xml version="1.0"?><w:document><w:body><w:p><w:pPr><w:pStyle w:val="Heading1"/></w:pPr><w:r><w:t>Spec Title</w:t></w:r></w:p><w:p><w:r><w:t>Hello &amp; welcome.</w:t></w:r></w:p><w:tbl><w:tr><w:tc><w:p><w:r><w:t>Key</w:t></w:r></w:p></w:tc><w:tc><w:p><w:r><w:t>Val</w:t></w:r></w:p></w:tc></w:tr><w:tr><w:tc><w:p><w:r><w:t>Mode</w:t></w:r></w:p></w:tc><w:tc><w:p><w:r><w:t>Fast</w:t></w:r></w:p></w:tc></w:tr></w:tbl></w:body></w:document>"#;
        let docx = build_zip(&[("word/document.xml", doc, true)]);
        let md = convert_docx_to_md(&docx).unwrap();
        assert!(md.contains("# Spec Title"), "got: {md}");
        assert!(md.contains("Hello & welcome."), "got: {md}");
        assert!(md.contains("| Key | Val |"), "got: {md}");
        assert!(md.contains("| Mode | Fast |"), "got: {md}");
    }

    #[test]
    fn pdf_extracts_flate_stream_text_and_detects_encrypted() {
        let stream_src = b"BT /F1 12 Tf 72 720 Td (Hello Wyldsh PDF) Tj T* [(Line ) -220 (Two)] TJ ET";
        let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
        enc.write_all(stream_src).unwrap();
        let compressed = enc.finish().unwrap();

        let mut pdf = Vec::new();
        pdf.extend_from_slice(b"%PDF-1.4\n1 0 obj\n<< /Type /Page /Contents 2 0 R >>\nendobj\n");
        pdf.extend_from_slice(b"2 0 obj\n<< /Filter /FlateDecode >>\nstream\n");
        pdf.extend_from_slice(&compressed);
        pdf.extend_from_slice(b"\nendstream\nendobj\n%%EOF\n");

        let md = convert_pdf_to_md(&pdf, None).unwrap();
        assert!(md.contains("Hello Wyldsh PDF"), "got: {md}");
        assert!(md.contains("Line  Two") || md.contains("Line Two"), "got: {md}");

        let encrypted = b"%PDF-1.4\n1 0 obj << /Encrypt 2 0 R >> endobj\n";
        let err = convert_pdf_to_md(encrypted, None).unwrap_err();
        assert!(err.contains("encrypted"), "got: {err}");
    }

    #[test]
    fn xlsx_rejects_huge_column_reference_without_oom() {
        assert_eq!(col_letters_to_index("ZZZZZZ1"), None);
        assert_eq!(col_letters_to_index("A1"), Some(0));
        assert_eq!(col_letters_to_index("XFD1"), Some(16_383));
        assert_eq!(col_letters_to_index("XFE1"), None);
        let sheet = r#"<worksheet><sheetData><row r="1"><c r="ZZZZZZ1"/><c r="A1"><v>ok</v></c></row></sheetData></worksheet>"#;
        let (rows, total) = parse_xlsx_worksheet(sheet, &[], 10);
        assert_eq!(total, 1);
        assert_eq!(rows[0][0], "ok");
    }
}
