//! Windows OS & utility built-ins: `ports`, `clip`, `paste`, `winlog`, `imginfo`, and `mem` (`@mem:`).

use std::collections::{HashMap, VecDeque};
use std::ffi::{OsStr, OsString};
use std::fs::{self, File};
use std::io::Read;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;

use parking_lot::RwLock;
use windows_sys::Win32::Foundation::{CloseHandle, GlobalFree, ERROR_INSUFFICIENT_BUFFER, HANDLE};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCP6TABLE_OWNER_PID,
    MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID, MIB_UDP6ROW_OWNER_PID, MIB_UDP6TABLE_OWNER_PID,
    MIB_UDPROW_OWNER_PID, MIB_UDPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
};
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};
use windows_sys::Win32::System::DataExchange::{
    CloseClipboard, EmptyClipboard, GetClipboardData, OpenClipboard, SetClipboardData,
};
use windows_sys::Win32::System::EventLog::{
    CloseEventLog, OpenEventLogW, ReadEventLogW, EVENTLOGRECORD, EVENTLOG_ERROR_TYPE,
    EVENTLOG_SEQUENTIAL_READ, EVENTLOG_WARNING_TYPE,
};
const EVENTLOG_BACKWARDS_READ_FLAG: u32 = 0x0008;
use windows_sys::Win32::System::Memory::{GlobalAlloc, GlobalLock, GlobalUnlock, GMEM_MOVEABLE};
use windows_sys::Win32::System::Threading::{
    OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION,
};

use crate::args::{FlagSpec, ParseOptions, PosixArgParser};
use crate::shell::{ExecCtx, PathAccess};

// ---------------------------------------------------------------------------
// 1. `ports` — Win32 GetExtendedTcpTable / GetExtendedUdpTable + process names
// ---------------------------------------------------------------------------

const PORTS_FLAGS: &[FlagSpec] = &[
    FlagSpec::flag("help", Some('h'), Some("help")),
    FlagSpec::usize_range("port", Some('p'), Some("port"), 1, 65535),
    FlagSpec::str("proto", None, Some("proto")),
    FlagSpec::flag("listen", Some('l'), Some("listen")),
];

fn tcp_state_name(state: u32) -> &'static str {
    match state {
        1 => "CLOSED",
        2 => "LISTEN",
        3 => "SYN_SENT",
        4 => "SYN_RCVD",
        5 => "ESTABLISHED",
        6 => "FIN_WAIT1",
        7 => "FIN_WAIT2",
        8 => "CLOSE_WAIT",
        9 => "CLOSING",
        10 => "LAST_ACK",
        11 => "TIME_WAIT",
        12 => "DELETE_TCB",
        _ => "UNKNOWN",
    }
}

fn process_name_for_pid(pid: u32, cache: &mut HashMap<u32, String>) -> String {
    if let Some(cached) = cache.get(&pid) {
        return cached.clone();
    }
    let name = if pid == 0 {
        "System Idle".to_string()
    } else if pid == 4 {
        "System".to_string()
    } else {
        unsafe {
            let h: HANDLE = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if h.is_null() {
                "-".to_string()
            } else {
                let mut buf = [0u16; 1024];
                let mut len = buf.len() as u32;
                let ok = QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut len);
                CloseHandle(h);
                if ok != 0 && len > 0 {
                    let full = OsString::from_wide(&buf[..len as usize])
                        .to_string_lossy()
                        .into_owned();
                    Path::new(&full)
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or(full)
                } else {
                    "-".to_string()
                }
            }
        }
    };
    cache.insert(pid, name.clone());
    name
}

#[derive(Debug, Clone)]
struct PortRow {
    proto: &'static str,
    local_addr: String,
    port: u16,
    state: &'static str,
    pid: u32,
}

fn query_tcp4_ports(rows: &mut Vec<PortRow>) {
    let mut size: u32 = 0;
    unsafe {
        let _ = GetExtendedTcpTable(
            null_mut(),
            &mut size,
            0,
            AF_INET as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        );
        if size == 0 {
            return;
        }
        let mut buf = vec![0u32; (size as usize + 1024).div_ceil(4)];
        let mut sz = (buf.len() * 4) as u32;
        let mut rc = GetExtendedTcpTable(
            buf.as_mut_ptr().cast(),
            &mut sz,
            0,
            AF_INET as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        );
        if rc == ERROR_INSUFFICIENT_BUFFER && sz > 0 && sz <= 16 * 1024 * 1024 {
            buf.resize((sz as usize + 1024).div_ceil(4), 0);
            sz = (buf.len() * 4) as u32;
            rc = GetExtendedTcpTable(
                buf.as_mut_ptr().cast(),
                &mut sz,
                0,
                AF_INET as u32,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            );
        }
        if rc == 0 {
            let byte_len = buf.len() * 4;
            let table_ptr = buf.as_ptr().cast::<MIB_TCPTABLE_OWNER_PID>();
            let count = std::ptr::addr_of!((*table_ptr).dwNumEntries).read() as usize;
            let max_count = byte_len
                .saturating_sub(std::mem::size_of::<u32>())
                / std::mem::size_of::<MIB_TCPROW_OWNER_PID>();
            let base = std::ptr::addr_of!((*table_ptr).table).cast::<MIB_TCPROW_OWNER_PID>();
            for i in 0..count.min(max_count) {
                let r = base.add(i).read_unaligned();
                let ip = Ipv4Addr::from(r.dwLocalAddr.to_ne_bytes());
                let port = u16::from_be((r.dwLocalPort & 0xFFFF) as u16);
                rows.push(PortRow {
                    proto: "TCP",
                    local_addr: format!("{ip}:{port}"),
                    port,
                    state: tcp_state_name(r.dwState),
                    pid: r.dwOwningPid,
                });
            }
        }
    }
}

fn query_tcp6_ports(rows: &mut Vec<PortRow>) {
    let mut size: u32 = 0;
    unsafe {
        let _ = GetExtendedTcpTable(
            null_mut(),
            &mut size,
            0,
            AF_INET6 as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        );
        if size == 0 {
            return;
        }
        let mut buf = vec![0u32; (size as usize + 1024).div_ceil(4)];
        let mut sz = (buf.len() * 4) as u32;
        let mut rc = GetExtendedTcpTable(
            buf.as_mut_ptr().cast(),
            &mut sz,
            0,
            AF_INET6 as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        );
        if rc == ERROR_INSUFFICIENT_BUFFER && sz > 0 && sz <= 16 * 1024 * 1024 {
            buf.resize((sz as usize + 1024).div_ceil(4), 0);
            sz = (buf.len() * 4) as u32;
            rc = GetExtendedTcpTable(
                buf.as_mut_ptr().cast(),
                &mut sz,
                0,
                AF_INET6 as u32,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            );
        }
        if rc == 0 {
            let byte_len = buf.len() * 4;
            let table_ptr = buf.as_ptr().cast::<MIB_TCP6TABLE_OWNER_PID>();
            let count = std::ptr::addr_of!((*table_ptr).dwNumEntries).read() as usize;
            let max_count = byte_len
                .saturating_sub(std::mem::size_of::<u32>())
                / std::mem::size_of::<MIB_TCP6ROW_OWNER_PID>();
            let base = std::ptr::addr_of!((*table_ptr).table).cast::<MIB_TCP6ROW_OWNER_PID>();
            for i in 0..count.min(max_count) {
                let r = base.add(i).read_unaligned();
                let ip = Ipv6Addr::from(r.ucLocalAddr);
                let port = u16::from_be((r.dwLocalPort & 0xFFFF) as u16);
                rows.push(PortRow {
                    proto: "TCP6",
                    local_addr: format!("[{ip}]:{port}"),
                    port,
                    state: tcp_state_name(r.dwState),
                    pid: r.dwOwningPid,
                });
            }
        }
    }
}

fn query_udp4_ports(rows: &mut Vec<PortRow>) {
    let mut size: u32 = 0;
    unsafe {
        let _ = GetExtendedUdpTable(
            null_mut(),
            &mut size,
            0,
            AF_INET as u32,
            UDP_TABLE_OWNER_PID,
            0,
        );
        if size == 0 {
            return;
        }
        let mut buf = vec![0u32; (size as usize + 1024).div_ceil(4)];
        let mut sz = (buf.len() * 4) as u32;
        let mut rc = GetExtendedUdpTable(
            buf.as_mut_ptr().cast(),
            &mut sz,
            0,
            AF_INET as u32,
            UDP_TABLE_OWNER_PID,
            0,
        );
        if rc == ERROR_INSUFFICIENT_BUFFER && sz > 0 && sz <= 16 * 1024 * 1024 {
            buf.resize((sz as usize + 1024).div_ceil(4), 0);
            sz = (buf.len() * 4) as u32;
            rc = GetExtendedUdpTable(
                buf.as_mut_ptr().cast(),
                &mut sz,
                0,
                AF_INET as u32,
                UDP_TABLE_OWNER_PID,
                0,
            );
        }
        if rc == 0 {
            let byte_len = buf.len() * 4;
            let table_ptr = buf.as_ptr().cast::<MIB_UDPTABLE_OWNER_PID>();
            let count = std::ptr::addr_of!((*table_ptr).dwNumEntries).read() as usize;
            let max_count = byte_len
                .saturating_sub(std::mem::size_of::<u32>())
                / std::mem::size_of::<MIB_UDPROW_OWNER_PID>();
            let base = std::ptr::addr_of!((*table_ptr).table).cast::<MIB_UDPROW_OWNER_PID>();
            for i in 0..count.min(max_count) {
                let r = base.add(i).read_unaligned();
                let ip = Ipv4Addr::from(r.dwLocalAddr.to_ne_bytes());
                let port = u16::from_be((r.dwLocalPort & 0xFFFF) as u16);
                rows.push(PortRow {
                    proto: "UDP",
                    local_addr: format!("{ip}:{port}"),
                    port,
                    state: "BOUND",
                    pid: r.dwOwningPid,
                });
            }
        }
    }
}

fn query_udp6_ports(rows: &mut Vec<PortRow>) {
    let mut size: u32 = 0;
    unsafe {
        let _ = GetExtendedUdpTable(
            null_mut(),
            &mut size,
            0,
            AF_INET6 as u32,
            UDP_TABLE_OWNER_PID,
            0,
        );
        if size == 0 {
            return;
        }
        let mut buf = vec![0u32; (size as usize + 1024).div_ceil(4)];
        let mut sz = (buf.len() * 4) as u32;
        let mut rc = GetExtendedUdpTable(
            buf.as_mut_ptr().cast(),
            &mut sz,
            0,
            AF_INET6 as u32,
            UDP_TABLE_OWNER_PID,
            0,
        );
        if rc == ERROR_INSUFFICIENT_BUFFER && sz > 0 && sz <= 16 * 1024 * 1024 {
            buf.resize((sz as usize + 1024).div_ceil(4), 0);
            sz = (buf.len() * 4) as u32;
            rc = GetExtendedUdpTable(
                buf.as_mut_ptr().cast(),
                &mut sz,
                0,
                AF_INET6 as u32,
                UDP_TABLE_OWNER_PID,
                0,
            );
        }
        if rc == 0 {
            let byte_len = buf.len() * 4;
            let table_ptr = buf.as_ptr().cast::<MIB_UDP6TABLE_OWNER_PID>();
            let count = std::ptr::addr_of!((*table_ptr).dwNumEntries).read() as usize;
            let max_count = byte_len
                .saturating_sub(std::mem::size_of::<u32>())
                / std::mem::size_of::<MIB_UDP6ROW_OWNER_PID>();
            let base = std::ptr::addr_of!((*table_ptr).table).cast::<MIB_UDP6ROW_OWNER_PID>();
            for i in 0..count.min(max_count) {
                let r = base.add(i).read_unaligned();
                let ip = Ipv6Addr::from(r.ucLocalAddr);
                let port = u16::from_be((r.dwLocalPort & 0xFFFF) as u16);
                rows.push(PortRow {
                    proto: "UDP6",
                    local_addr: format!("[{ip}]:{port}"),
                    port,
                    state: "BOUND",
                    pid: r.dwOwningPid,
                });
            }
        }
    }
}

pub(crate) fn run_ports_sync(args: &[String]) -> (i32, String, String) {
    let parsed = match PosixArgParser::parse("ports", PORTS_FLAGS, args, ParseOptions::default()) {
        Ok(p) => p,
        Err(msg) => return (2, String::new(), format!("{msg}\n")),
    };
    if parsed.has("help") {
        return (
            0,
            "Usage: ports [--port N | N] [--proto tcp|udp|all] [--listen]\nLists active Windows TCP/UDP sockets with owning PID and executable name.\n"
                .to_string(),
            String::new(),
        );
    }
    let mut filter_port = parsed.last_usize("port").map(|p| p as u16);
    if filter_port.is_none() {
        if let Some(pos0) = parsed.positionals().first() {
            match pos0.parse::<u16>() {
                Ok(p) if p > 0 => filter_port = Some(p),
                _ => return (2, String::new(), format!("ports: invalid port '{pos0}'\n")),
            }
        }
    }
    let proto = parsed
        .last_str("proto")
        .unwrap_or("all")
        .to_ascii_lowercase();
    let listen_only = parsed.has("listen");

    let mut rows = Vec::new();
    match proto.as_str() {
        "tcp" => {
            query_tcp4_ports(&mut rows);
            query_tcp6_ports(&mut rows);
        }
        "udp" => {
            query_udp4_ports(&mut rows);
            query_udp6_ports(&mut rows);
        }
        "all" => {
            query_tcp4_ports(&mut rows);
            query_tcp6_ports(&mut rows);
            query_udp4_ports(&mut rows);
            query_udp6_ports(&mut rows);
        }
        other => {
            return (
                2,
                String::new(),
                format!("ports: invalid --proto '{other}' (expected tcp, udp, or all)\n"),
            );
        }
    }

    rows.retain(|r| {
        if let Some(p) = filter_port {
            if r.port != p {
                return false;
            }
        }
        !listen_only || r.state == "LISTEN" || r.state == "BOUND"
    });
    rows.sort_by(|a, b| a.port.cmp(&b.port).then_with(|| a.proto.cmp(b.proto)).then_with(|| a.pid.cmp(&b.pid)));

    if rows.is_empty() {
        return (0, "no matching sockets\n".to_string(), String::new());
    }

    let mut pid_cache: HashMap<u32, String> = HashMap::new();
    let mut out = String::from("PROTO  LOCAL                      STATE        PID     PROCESS\n");
    for r in rows {
        let proc_name = process_name_for_pid(r.pid, &mut pid_cache);
        out.push_str(&format!(
            "{:<6} {:<26} {:<12} {:<7} {}\n",
            r.proto, r.local_addr, r.state, r.pid, proc_name
        ));
    }
    (0, out, String::new())
}

// ---------------------------------------------------------------------------
// 2. `clip` / `paste` — native Win32 UTF-16 Unicode clipboard
// ---------------------------------------------------------------------------

const CF_UNICODETEXT_ID: u32 = 13;

pub(crate) fn run_clip_sync(args: &[String], stdin_bytes: &[u8]) -> (i32, String, String) {
    let text = if !args.is_empty() {
        args.join(" ")
    } else {
        String::from_utf8_lossy(stdin_bytes).into_owned()
    };
    let wide: Vec<u16> = text.encode_utf16().chain(std::iter::once(0)).collect();
    let byte_len = wide.len() * std::mem::size_of::<u16>();
    unsafe {
        if OpenClipboard(null_mut()) == 0 {
            return (1, String::new(), "clip: OpenClipboard failed\n".to_string());
        }
        EmptyClipboard();
        let hmem = GlobalAlloc(GMEM_MOVEABLE, byte_len);
        if hmem.is_null() {
            CloseClipboard();
            return (1, String::new(), "clip: GlobalAlloc failed\n".to_string());
        }
        let dst = GlobalLock(hmem) as *mut u16;
        if dst.is_null() {
            let _ = GlobalFree(hmem);
            CloseClipboard();
            return (1, String::new(), "clip: GlobalLock failed\n".to_string());
        }
        std::ptr::copy_nonoverlapping(wide.as_ptr(), dst, wide.len());
        GlobalUnlock(hmem);
        if SetClipboardData(CF_UNICODETEXT_ID, hmem).is_null() {
            let _ = GlobalFree(hmem);
            CloseClipboard();
            return (1, String::new(), "clip: SetClipboardData failed\n".to_string());
        }
        CloseClipboard();
    }
    (0, String::new(), String::new())
}

pub(crate) fn run_paste_sync() -> (i32, String, String) {
    unsafe {
        if OpenClipboard(null_mut()) == 0 {
            return (1, String::new(), "paste: OpenClipboard failed\n".to_string());
        }
        let h = GetClipboardData(CF_UNICODETEXT_ID);
        if h.is_null() {
            CloseClipboard();
            return (0, String::new(), String::new());
        }
        let ptr = GlobalLock(h) as *const u16;
        if ptr.is_null() {
            CloseClipboard();
            return (1, String::new(), "paste: GlobalLock failed\n".to_string());
        }
        let mut len = 0usize;
        while len < 4 * 1024 * 1024 && *ptr.add(len) != 0 {
            len += 1;
        }
        let text = OsString::from_wide(std::slice::from_raw_parts(ptr, len))
            .to_string_lossy()
            .into_owned();
        GlobalUnlock(h);
        CloseClipboard();
        (0, text, String::new())
    }
}

// ---------------------------------------------------------------------------
// 3. `winlog` — Win32 OpenEventLogW / ReadEventLogW
// ---------------------------------------------------------------------------

const WINLOG_FLAGS: &[FlagSpec] = &[
    FlagSpec::flag("help", Some('h'), Some("help")),
    FlagSpec::str("log", None, Some("log")),
    FlagSpec::flag("errors", Some('e'), Some("errors")),
    FlagSpec::usize_range("last", Some('n'), Some("last"), 1, 200),
];

fn format_event_time(secs: u32) -> String {
    let days = (secs as i64).div_euclid(86_400);
    let rem = (secs as i64).rem_euclid(86_400);
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!("{year:04}-{m:02}-{d:02} {hour:02}:{min:02}:{sec:02}Z")
}

pub(crate) fn run_winlog_sync(args: &[String]) -> (i32, String, String) {
    let parsed = match PosixArgParser::parse("winlog", WINLOG_FLAGS, args, ParseOptions::default()) {
        Ok(p) => p,
        Err(msg) => return (2, String::new(), format!("{msg}\n")),
    };
    if parsed.has("help") {
        return (
            0,
            "Usage: winlog [--log Application|System] [--errors] [--last N]\nReads recent Windows Event Log entries natively via Win32 EventLog API.\n"
                .to_string(),
            String::new(),
        );
    }
    let log_name = parsed.last_str("log").unwrap_or("Application");
    let errors_only = parsed.has("errors");
    let limit = parsed.last_usize("last").unwrap_or(20);

    let wide_log: Vec<u16> = OsStr::new(log_name)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let handle = unsafe { OpenEventLogW(null(), wide_log.as_ptr()) };
    if handle.is_null() {
        return (
            1,
            String::new(),
            format!("winlog: failed to open Windows Event Log '{log_name}'\n"),
        );
    }

    let mut out = String::from("TIME                 LEVEL  ID     SOURCE | MESSAGE\n");
    let mut collected = 0usize;
    let mut buf = vec![0u32; (64 * 1024) / 4];
    let mut scanned = 0usize;
    unsafe {
        while collected < limit && scanned < 2000 {
            let mut bytes_read: u32 = 0;
            let mut min_needed: u32 = 0;
            let ok = ReadEventLogW(
                handle,
                EVENTLOG_BACKWARDS_READ_FLAG | EVENTLOG_SEQUENTIAL_READ,
                0,
                buf.as_mut_ptr().cast(),
                (buf.len() * 4) as u32,
                &mut bytes_read,
                &mut min_needed,
            );
            if ok == 0 {
                if windows_sys::Win32::Foundation::GetLastError() == ERROR_INSUFFICIENT_BUFFER
                    && min_needed as usize > buf.len() * 4
                    && (min_needed as usize) <= 512 * 1024
                {
                    buf.resize((min_needed as usize).div_ceil(4), 0);
                    continue;
                }
                break;
            }
            if bytes_read == 0 {
                break;
            }
            let buf_bytes =
                std::slice::from_raw_parts(buf.as_ptr().cast::<u8>(), bytes_read as usize);
            let mut off = 0usize;
            while off + std::mem::size_of::<EVENTLOGRECORD>() <= buf_bytes.len()
                && collected < limit
            {
                let rec = buf_bytes
                    .as_ptr()
                    .add(off)
                    .cast::<EVENTLOGRECORD>()
                    .read_unaligned();
                let rec_len = rec.Length as usize;
                if rec_len < std::mem::size_of::<EVENTLOGRECORD>() || off + rec_len > buf_bytes.len() {
                    break;
                }
                scanned += 1;
                let etype = rec.EventType;
                let is_err_or_warn = etype == EVENTLOG_ERROR_TYPE || etype == EVENTLOG_WARNING_TYPE;
                if !errors_only || is_err_or_warn {
                    let level = match etype {
                        EVENTLOG_ERROR_TYPE => "ERROR",
                        EVENTLOG_WARNING_TYPE => "WARN",
                        _ => "INFO",
                    };
                    let header_end = off + std::mem::size_of::<EVENTLOGRECORD>();
                    let rec_end = off + rec_len;
                    let source = read_wide_z_slice(&buf_bytes[header_end..rec_end]);
                    let mut msg_parts: Vec<String> = Vec::new();
                    let str_off = off + rec.StringOffset as usize;
                    if rec.NumStrings > 0 && str_off < rec_end {
                        let mut cur = str_off;
                        for _ in 0..(rec.NumStrings as usize).min(8) {
                            if cur >= rec_end {
                                break;
                            }
                            let (s, consumed) = read_wide_z_with_len(&buf_bytes[cur..rec_end]);
                            if !s.is_empty() {
                                msg_parts.push(s.replace(['\r', '\n'], " "));
                            }
                            cur += consumed;
                            if consumed == 0 {
                                break;
                            }
                        }
                    }
                    let msg = msg_parts.join(" | ");
                    let clipped: String = msg.chars().take(160).collect();
                    let event_id = rec.EventID & 0xFFFF;
                    out.push_str(&format!(
                        "{} {:<6} {:<6} {} | {}\n",
                        format_event_time(rec.TimeGenerated),
                        level,
                        event_id,
                        source,
                        clipped
                    ));
                    collected += 1;
                }
                off += rec_len;
            }
        }
        CloseEventLog(handle);
    }

    if collected == 0 {
        return (0, format!("no matching entries in '{log_name}'\n"), String::new());
    }
    (0, out, String::new())
}

fn read_wide_z_with_len(bytes: &[u8]) -> (String, usize) {
    let mut units: Vec<u16> = Vec::new();
    let mut i = 0usize;
    while i + 1 < bytes.len() {
        let u = u16::from_le_bytes([bytes[i], bytes[i + 1]]);
        i += 2;
        if u == 0 {
            break;
        }
        units.push(u);
        if units.len() >= 1024 {
            break;
        }
    }
    (String::from_utf16_lossy(&units), i)
}

fn read_wide_z_slice(bytes: &[u8]) -> String {
    read_wide_z_with_len(bytes).0
}

// ---------------------------------------------------------------------------
// 4. `imginfo` — pure-Rust PNG/JPEG/GIF/WebP/BMP header inspector (no OCR)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ImageHeaderInfo {
    pub format: &'static str,
    pub width: u32,
    pub height: u32,
    pub details: String,
}

pub(crate) fn parse_image_header(bytes: &[u8]) -> Option<ImageHeaderInfo> {
    // PNG: 8-byte signature + IHDR chunk
    if bytes.len() >= 29 && &bytes[0..8] == b"\x89PNG\r\n\x1a\n" && &bytes[12..16] == b"IHDR" {
        let width = u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let height = u32::from_be_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let bit_depth = bytes[24];
        let color_type = match bytes[25] {
            0 => "Grayscale",
            2 => "RGB",
            3 => "Indexed",
            4 => "GrayAlpha",
            6 => "RGBA",
            _ => "Unknown",
        };
        return Some(ImageHeaderInfo {
            format: "PNG",
            width,
            height,
            details: format!("{bit_depth}-bit {color_type}"),
        });
    }
    // GIF87a / GIF89a
    if bytes.len() >= 10 && (&bytes[0..6] == b"GIF87a" || &bytes[0..6] == b"GIF89a") {
        let width = u16::from_le_bytes([bytes[6], bytes[7]]) as u32;
        let height = u16::from_le_bytes([bytes[8], bytes[9]]) as u32;
        return Some(ImageHeaderInfo {
            format: "GIF",
            width,
            height,
            details: String::from_utf8_lossy(&bytes[0..6]).into_owned(),
        });
    }
    // BMP
    if bytes.len() >= 30 && &bytes[0..2] == b"BM" {
        let width = i32::from_le_bytes([bytes[18], bytes[19], bytes[20], bytes[21]]).unsigned_abs();
        let height = i32::from_le_bytes([bytes[22], bytes[23], bytes[24], bytes[25]]).unsigned_abs();
        let bpp = u16::from_le_bytes([bytes[28], bytes[29]]);
        return Some(ImageHeaderInfo {
            format: "BMP",
            width,
            height,
            details: format!("{bpp}-bit"),
        });
    }
    // WebP (RIFF....WEBP)
    if bytes.len() >= 30 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        let chunk = &bytes[12..16];
        if chunk == b"VP8X" && bytes.len() >= 30 {
            let width = 1 + (bytes[24] as u32 | ((bytes[25] as u32) << 8) | ((bytes[26] as u32) << 16));
            let height = 1 + (bytes[27] as u32 | ((bytes[28] as u32) << 8) | ((bytes[29] as u32) << 16));
            let alpha = if (bytes[20] & 0x10) != 0 { "VP8X+Alpha" } else { "VP8X" };
            return Some(ImageHeaderInfo {
                format: "WebP",
                width,
                height,
                details: alpha.to_string(),
            });
        }
        if chunk == b"VP8L" && bytes.len() >= 25 && bytes[20] == 0x2F {
            let b0 = bytes[21] as u32;
            let b1 = bytes[22] as u32;
            let b2 = bytes[23] as u32;
            let b3 = bytes[24] as u32;
            let width = 1 + (b0 | ((b1 & 0x3F) << 8));
            let height = 1 + ((b1 >> 6) | (b2 << 2) | ((b3 & 0x0F) << 10));
            return Some(ImageHeaderInfo {
                format: "WebP",
                width,
                height,
                details: "VP8L lossless".to_string(),
            });
        }
        if chunk == b"VP8 " && bytes.len() >= 30 && &bytes[23..26] == b"\x9d\x01\x2a" {
            let width = (u16::from_le_bytes([bytes[26], bytes[27]]) & 0x3FFF) as u32;
            let height = (u16::from_le_bytes([bytes[28], bytes[29]]) & 0x3FFF) as u32;
            return Some(ImageHeaderInfo {
                format: "WebP",
                width,
                height,
                details: "VP8 lossy".to_string(),
            });
        }
    }
    // JPEG: SOI (FF D8) + walk markers to SOF0/SOF1/SOF2
    if bytes.len() >= 4 && bytes[0] == 0xFF && bytes[1] == 0xD8 {
        let mut i = 2usize;
        while i + 3 < bytes.len() {
            while i < bytes.len() && bytes[i] != 0xFF {
                i += 1;
            }
            while i < bytes.len() && bytes[i] == 0xFF {
                i += 1;
            }
            if i >= bytes.len() {
                break;
            }
            let marker = bytes[i];
            i += 1;
            if marker == 0xD9 || marker == 0xDA {
                break;
            }
            if i + 1 >= bytes.len() {
                break;
            }
            let seg_len = u16::from_be_bytes([bytes[i], bytes[i + 1]]) as usize;
            if seg_len < 2 || i + seg_len > bytes.len() {
                break;
            }
            if matches!(marker, 0xC0..=0xC3) && seg_len >= 9 {
                let precision = bytes[i + 2];
                let height = u16::from_be_bytes([bytes[i + 3], bytes[i + 4]]) as u32;
                let width = u16::from_be_bytes([bytes[i + 5], bytes[i + 6]]) as u32;
                let comps = bytes[i + 7];
                let mode = if marker == 0xC2 { "progressive" } else { "baseline" };
                return Some(ImageHeaderInfo {
                    format: "JPEG",
                    width,
                    height,
                    details: format!("{precision}-bit {comps}ch {mode}"),
                });
            }
            i += seg_len;
        }
    }
    None
}

pub(crate) fn run_imginfo_sync(args: &[String], cwd: &Path, ctx: &ExecCtx) -> (i32, String, String) {
    if args.is_empty() || args.iter().any(|a| a == "-h" || a == "--help") {
        return (
            0,
            "Usage: imginfo <file>...\nReads PNG/JPEG/GIF/WebP/BMP image header metadata (dimensions, format, bit depth, size).\n"
                .to_string(),
            String::new(),
        );
    }
    let mut out = String::new();
    let mut err = String::new();
    let mut code = 0;
    for raw in args {
        let resolved = match ctx.resolve_path(cwd, raw, PathAccess::Read) {
            Ok(p) => p,
            Err(msg) => {
                err.push_str(&format!("{msg}\n"));
                code = 1;
                continue;
            }
        };
        let meta = match fs::metadata(&resolved) {
            Ok(m) => m,
            Err(e) => {
                err.push_str(&format!("imginfo: {raw}: {e}\n"));
                code = 1;
                continue;
            }
        };
        let mut f = match File::open(&resolved) {
            Ok(f) => f,
            Err(e) => {
                err.push_str(&format!("imginfo: {raw}: {e}\n"));
                code = 1;
                continue;
            }
        };
        let mut buf = vec![0u8; 64 * 1024];
        let n = f.read(&mut buf).unwrap_or(0);
        buf.truncate(n);
        match parse_image_header(&buf) {
            Some(info) => {
                out.push_str(&format!(
                    "{raw} | {} | {}x{} | {} | {}B\n",
                    info.format,
                    info.width,
                    info.height,
                    info.details,
                    meta.len()
                ));
            }
            None => {
                err.push_str(&format!("imginfo: {raw}: unrecognized image header\n"));
                code = 1;
            }
        }
    }
    (code, out, err)
}

// ---------------------------------------------------------------------------
// 5. In-memory `@mem:<name>` slots & `mem` built-in
// ---------------------------------------------------------------------------

const MAX_MEM_SLOT_BYTES: usize = 4 * 1024 * 1024;
const MAX_MEM_TOTAL_BYTES: usize = 16 * 1024 * 1024;

#[derive(Default)]
struct MemStore {
    slots: HashMap<String, Vec<u8>>,
    order: VecDeque<String>,
    total_bytes: usize,
}

static MEM_STORE: OnceLock<RwLock<MemStore>> = OnceLock::new();

fn mem_store() -> &'static RwLock<MemStore> {
    MEM_STORE.get_or_init(|| RwLock::new(MemStore::default()))
}

pub(crate) fn validate_mem_slot_name(name: &str) -> Result<&str, String> {
    let trimmed = name.trim();
    if trimmed.is_empty() || trimmed.len() > 64 {
        return Err(format!("invalid @mem slot name '{name}'"));
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    {
        return Err(format!(
            "invalid @mem slot name '{name}' (allowed: ASCII alphanumeric, '_', '-', '.')"
        ));
    }
    Ok(trimmed)
}

pub(crate) fn mem_get(name: &str) -> Option<Vec<u8>> {
    let guard = mem_store().read();
    guard.slots.get(name).cloned()
}

pub(crate) fn mem_set(name: &str, data: Vec<u8>) -> Result<usize, String> {
    let key = validate_mem_slot_name(name)?.to_string();
    if data.len() > MAX_MEM_SLOT_BYTES {
        return Err(format!(
            "@mem:{key} exceeds 4 MiB slot limit ({} bytes)",
            data.len()
        ));
    }
    let mut guard = mem_store().write();
    if let Some(old) = guard.slots.remove(&key) {
        guard.total_bytes = guard.total_bytes.saturating_sub(old.len());
        guard.order.retain(|k| k != &key);
    }
    while guard.total_bytes + data.len() > MAX_MEM_TOTAL_BYTES {
        let Some(oldest) = guard.order.pop_front() else {
            break;
        };
        if let Some(evicted) = guard.slots.remove(&oldest) {
            guard.total_bytes = guard.total_bytes.saturating_sub(evicted.len());
        }
    }
    let len = data.len();
    guard.total_bytes += len;
    guard.slots.insert(key.clone(), data);
    guard.order.push_back(key);
    Ok(len)
}

pub(crate) fn mem_append(name: &str, extra: &[u8]) -> Result<usize, String> {
    let key = validate_mem_slot_name(name)?.to_string();
    let mut guard = mem_store().write();
    let old_len = guard.slots.get(&key).map_or(0, Vec::len);
    let new_len = old_len
        .checked_add(extra.len())
        .ok_or_else(|| format!("@mem:{key} size overflow"))?;
    if new_len > MAX_MEM_SLOT_BYTES {
        return Err(format!(
            "@mem:{key} exceeds 4 MiB slot limit ({new_len} bytes)"
        ));
    }
    let mut cur = guard.slots.remove(&key).unwrap_or_default();
    guard.total_bytes = guard.total_bytes.saturating_sub(old_len);
    guard.order.retain(|k| k != &key);
    cur.extend_from_slice(extra);
    while guard.total_bytes + new_len > MAX_MEM_TOTAL_BYTES {
        let Some(oldest) = guard.order.pop_front() else {
            break;
        };
        if let Some(removed) = guard.slots.remove(&oldest) {
            guard.total_bytes = guard.total_bytes.saturating_sub(removed.len());
        }
    }
    guard.total_bytes += new_len;
    guard.slots.insert(key.clone(), cur);
    guard.order.push_back(key);
    Ok(new_len)
}

pub(crate) fn mem_rm(name: &str) -> bool {
    let mut guard = mem_store().write();
    if let Some(old) = guard.slots.remove(name) {
        guard.total_bytes = guard.total_bytes.saturating_sub(old.len());
        guard.order.retain(|k| k != name);
        true
    } else {
        false
    }
}

pub(crate) fn mem_clear() -> usize {
    let mut guard = mem_store().write();
    let count = guard.slots.len();
    guard.slots.clear();
    guard.order.clear();
    guard.total_bytes = 0;
    count
}

pub(crate) fn mem_list() -> Vec<(String, usize)> {
    let guard = mem_store().read();
    guard
        .order
        .iter()
        .filter_map(|k| guard.slots.get(k).map(|v| (k.clone(), v.len())))
        .collect()
}

pub(crate) fn run_mem_sync(args: &[String], stdin_bytes: &[u8]) -> (i32, String, String) {
    let sub = args.first().map(String::as_str).unwrap_or("ls");
    match sub {
        "-h" | "--help" => (
            0,
            "Usage: mem <set|append|get|ls|rm|clear> [name] [value]\nManages in-memory @mem:<name> slots (16 MiB total / 4 MiB per slot).\n"
                .to_string(),
            String::new(),
        ),
        "ls" | "list" => {
            let items = mem_list();
            if items.is_empty() {
                return (0, "no @mem slots\n".to_string(), String::new());
            }
            let mut out = String::new();
            for (k, len) in items {
                out.push_str(&format!("@mem:{k} ({len}B)\n"));
            }
            (0, out, String::new())
        }
        "set" => {
            let Some(raw_name) = args.get(1) else {
                return (2, String::new(), "mem set: missing slot name\n".to_string());
            };
            let name = raw_name.strip_prefix("@mem:").unwrap_or(raw_name);
            let data = if args.len() > 2 {
                args[2..].join(" ").into_bytes()
            } else {
                stdin_bytes.to_vec()
            };
            match mem_set(name, data) {
                Ok(n) => (0, format!("stored {n}B in @mem:{name}\n"), String::new()),
                Err(e) => (1, String::new(), format!("mem set: {e}\n")),
            }
        }
        "append" => {
            let Some(raw_name) = args.get(1) else {
                return (2, String::new(), "mem append: missing slot name\n".to_string());
            };
            let name = raw_name.strip_prefix("@mem:").unwrap_or(raw_name);
            let data = if args.len() > 2 {
                args[2..].join(" ").into_bytes()
            } else {
                stdin_bytes.to_vec()
            };
            match mem_append(name, &data) {
                Ok(n) => (0, format!("@mem:{name} now {n}B\n"), String::new()),
                Err(e) => (1, String::new(), format!("mem append: {e}\n")),
            }
        }
        "get" => {
            let Some(raw_name) = args.get(1) else {
                return (2, String::new(), "mem get: missing slot name\n".to_string());
            };
            let name = raw_name.strip_prefix("@mem:").unwrap_or(raw_name);
            match mem_get(name) {
                Some(b) => (0, String::from_utf8_lossy(&b).into_owned(), String::new()),
                None => (1, String::new(), format!("mem get: @mem:{name} not found\n")),
            }
        }
        "rm" | "del" => {
            let Some(raw_name) = args.get(1) else {
                return (2, String::new(), "mem rm: missing slot name\n".to_string());
            };
            let name = raw_name.strip_prefix("@mem:").unwrap_or(raw_name);
            if mem_rm(name) {
                (0, format!("removed @mem:{name}\n"), String::new())
            } else {
                (1, String::new(), format!("mem rm: @mem:{name} not found\n"))
            }
        }
        "clear" => {
            let n = mem_clear();
            (0, format!("cleared {n} @mem slot(s)\n"), String::new())
        }
        other => (
            2,
            String::new(),
            format!("mem: unknown subcommand '{other}' (expected set, append, get, ls, rm, clear)\n"),
        ),
    }
}

/// Scoped RAII helper that bridges shell redirects targeting `@mem:<name>` (`<`, `>`, `>>`, `2>`, `&>`)
/// through ephemeral staging files in `%TEMP%` that are deleted immediately on drop.
pub(crate) struct MemRedirectPlan {
    pub rewritten_cmd: String,
    pub allowed_read_files: Vec<PathBuf>,
    writes: Vec<(String, PathBuf, bool)>, // (slot_name, temp_path, append)
    reads: Vec<PathBuf>,
}

impl MemRedirectPlan {
    pub(crate) fn staging_paths(&self) -> Vec<PathBuf> {
        let mut all = Vec::with_capacity(self.reads.len() + self.writes.len());
        for p in &self.reads {
            all.push(p.clone());
        }
        for (_, p, _) in &self.writes {
            all.push(p.clone());
        }
        all
    }

    pub(crate) fn commit_writes(&self) -> Result<(), String> {
        for (slot, path, append) in &self.writes {
            if let Ok(file) = File::open(path) {
                let mut bytes = Vec::new();
                file.take((MAX_MEM_SLOT_BYTES + 1) as u64)
                    .read_to_end(&mut bytes)
                    .map_err(|e| format!("@mem:{slot}: failed reading staged write: {e}"))?;
                if bytes.len() > MAX_MEM_SLOT_BYTES {
                    return Err(format!(
                        "@mem:{slot} exceeds 4 MiB slot limit (>{MAX_MEM_SLOT_BYTES} bytes)"
                    ));
                }
                if *append {
                    mem_append(slot, &bytes)?;
                } else {
                    mem_set(slot, bytes)?;
                }
            }
        }
        Ok(())
    }
}

impl Drop for MemRedirectPlan {
    fn drop(&mut self) {
        for (_, p, _) in &self.writes {
            let _ = fs::remove_file(p);
        }
        for p in &self.reads {
            let _ = fs::remove_file(p);
        }
    }
}

fn posix_single_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('\'');
    for ch in s.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

pub(crate) fn prepare_mem_redirects(cmd: &str) -> Result<Option<MemRedirectPlan>, String> {
    if !cmd.contains("@mem:") {
        return Ok(None);
    }
    static MEM_TMP_SEQ: AtomicU64 = AtomicU64::new(1);
    let bytes = cmd.as_bytes();
    let mut plan = MemRedirectPlan {
        rewritten_cmd: String::with_capacity(cmd.len() + 64),
        allowed_read_files: Vec::new(),
        writes: Vec::new(),
        reads: Vec::new(),
    };
    let mut in_sq = false;
    let mut in_dq = false;
    let mut i = 0usize;

    while i < bytes.len() {
        let b = bytes[i];
        if !in_dq && b == b'\'' {
            in_sq = !in_sq;
            plan.rewritten_cmd.push('\'');
            i += 1;
            continue;
        }
        if !in_sq && b == b'"' {
            in_dq = !in_dq;
            plan.rewritten_cmd.push('"');
            i += 1;
            continue;
        }
        if !in_sq && b == b'\\' && i + 1 < bytes.len() {
            plan.rewritten_cmd.push('\\');
            let ch = cmd[i + 1..].chars().next().unwrap();
            plan.rewritten_cmd.push(ch);
            i += 1 + ch.len_utf8();
            continue;
        }

        if !in_sq && !in_dq {
            // Detect redirect operators: `2>>`, `2>`, `&>>`, `&>`, `>>`, `>`, `<`
            let op_opt: Option<(&str, bool, bool)> = if cmd[i..].starts_with("2>>") {
                Some(("2>>", false, true))
            } else if cmd[i..].starts_with("&>>") {
                Some(("&>>", false, true))
            } else if cmd[i..].starts_with("2>") && !cmd[i..].starts_with("2>&") {
                Some(("2>", false, false))
            } else if cmd[i..].starts_with("&>") {
                Some(("&>", false, false))
            } else if cmd[i..].starts_with(">>") {
                Some((">>", false, true))
            } else if b == b'>' && !cmd[i..].starts_with(">&") {
                Some((">", false, false))
            } else if b == b'<' && !cmd[i..].starts_with("<<") {
                Some(("<", true, false))
            } else {
                None
            };

            if let Some((op, is_read, is_append)) = op_opt {
                let mut j = i + op.len();
                while j < bytes.len() && matches!(bytes[j], b' ' | b'\t') {
                    j += 1;
                }
                if cmd[j..].starts_with("@mem:") {
                    let name_start = j + 5;
                    let mut name_end = name_start;
                    while name_end < bytes.len()
                        && !bytes[name_end].is_ascii_whitespace()
                        && !matches!(bytes[name_end], b'|' | b'&' | b';' | b')' | b'>' | b'<')
                    {
                        name_end += 1;
                    }
                    let slot = validate_mem_slot_name(&cmd[name_start..name_end])?.to_string();
                    let seq = MEM_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
                    // Canonicalize temp_dir so 8.3 short paths (e.g. `RUNNER~1` on GitHub Actions)
                    // match canonicalized `--root` allowlist checks in `fence.rs` / `plan.rs`.
                    let temp_base = std::env::temp_dir();
                    let tmp_dir = crate::shell::canonicalize_clean(&temp_base).unwrap_or(temp_base);
                    let tmp = tmp_dir
                        .join(format!("wyldsh-mem-{}-{seq}.tmp", std::process::id()));
                    if is_read {
                        let data = mem_get(&slot)
                            .ok_or_else(|| format!("@mem:{slot}: slot not found"))?;
                        fs::write(&tmp, &data)
                            .map_err(|e| format!("@mem:{slot}: staging read failed: {e}"))?;
                        plan.allowed_read_files.push(tmp.clone());
                        plan.reads.push(tmp.clone());
                    } else {
                        plan.writes.push((slot, tmp.clone(), is_append));
                    }
                    let tmp_posix = tmp.to_string_lossy().replace('\\', "/");
                    plan.rewritten_cmd.push_str(op);
                    plan.rewritten_cmd.push(' ');
                    plan.rewritten_cmd.push_str(&posix_single_quote(&tmp_posix));
                    i = name_end;
                    continue;
                }
            }
        }

        let ch = cmd[i..].chars().next().unwrap();
        plan.rewritten_cmd.push(ch);
        i += ch.len_utf8();
    }

    if plan.writes.is_empty() && plan.reads.is_empty() {
        return Ok(None);
    }
    Ok(Some(plan))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ports_lists_active_loopback_listener() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let (code, out, err) = run_ports_sync(&["--port".into(), port.to_string(), "--listen".into()]);
        assert_eq!(code, 0, "ports failed: {err}");
        assert!(out.contains(&format!(":{port}")), "expected port {port} in:\n{out}");
        assert!(out.contains(&std::process::id().to_string()), "expected own PID in:\n{out}");
        drop(listener);
    }

    #[test]
    fn imginfo_parses_png_and_gif_headers() {
        let mut png = vec![0u8; 32];
        png[0..8].copy_from_slice(b"\x89PNG\r\n\x1a\n");
        png[12..16].copy_from_slice(b"IHDR");
        png[16..20].copy_from_slice(&1344u32.to_be_bytes());
        png[20..24].copy_from_slice(&756u32.to_be_bytes());
        png[24] = 8;
        png[25] = 6;
        let info = parse_image_header(&png).expect("png");
        assert_eq!(info.format, "PNG");
        assert_eq!((info.width, info.height), (1344, 756));
        assert_eq!(info.details, "8-bit RGBA");

        let gif = b"GIF89a\x20\x01\x10\x00";
        let ginfo = parse_image_header(gif).expect("gif");
        assert_eq!(ginfo.format, "GIF");
        assert_eq!((ginfo.width, ginfo.height), (288, 16));
    }

    #[test]
    fn mem_slots_store_append_list_and_remove() {
        let slot = format!("unit_slot_{}", std::process::id());
        let (c1, _, e1) = run_mem_sync(&["set".into(), slot.clone(), "hello".into()], b"");
        assert_eq!(c1, 0, "{e1}");
        let (c2, _, e2) = run_mem_sync(&["append".into(), slot.clone(), " world".into()], b"");
        assert_eq!(c2, 0, "{e2}");
        let (c3, got, _) = run_mem_sync(&["get".into(), slot.clone()], b"");
        assert_eq!(c3, 0);
        assert_eq!(got, "hello world");
        assert!(mem_rm(&slot));
        assert!(mem_get(&slot).is_none());
    }

    #[tokio::test]
    async fn mem_multi_redirects_work_under_root_fence() {
        let root = std::env::temp_dir().join(format!("wyldsh_mem_root_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let in_slot = format!("in_{}", std::process::id());
        let out_slot = format!("out_{}", std::process::id());
        mem_set(&in_slot, b"multi-redir-ok\n".to_vec()).unwrap();

        let cmd = format!("cat < @mem:{in_slot} > @mem:{out_slot}");
        let res = crate::shell::run_command_with_root(
            &cmd,
            Some(root.to_str().unwrap()),
            Some(5_000),
            Some(&root),
        )
        .await
        .unwrap();
        assert_eq!(res.exit_code, 0, "stderr: {}", res.stderr);
        assert_eq!(
            String::from_utf8_lossy(&mem_get(&out_slot).unwrap()),
            "multi-redir-ok\n"
        );
        let _ = mem_rm(&in_slot);
        let _ = mem_rm(&out_slot);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn prepare_mem_redirects_canonicalizes_temp_staging_paths() {
        let slot = format!("canon_slot_{}", std::process::id());
        mem_set(&slot, b"ok".to_vec()).unwrap();
        let plan = prepare_mem_redirects(&format!("cat < @mem:{slot} > @mem:{slot}"))
            .unwrap()
            .expect("mem redirect plan");
        let canon_tmp = crate::shell::canonicalize_clean(&std::env::temp_dir()).unwrap();
        for p in plan.staging_paths() {
            assert_eq!(
                p.parent().unwrap(),
                canon_tmp.as_path(),
                "staging path should use canonical temp dir, got: {}",
                p.display()
            );
        }
        let _ = mem_rm(&slot);
    }
}
