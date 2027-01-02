use std::env;
use std::fs;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};

// Pinning the proxy addresses into the hosts file.
//
// This is the fallback for the case NRPT cannot serve: with a VPN up, Windows
// sends the NRPT query through the tunnel no matter what the routing table says
// (see `split_route`), so the resolver answers with genuine Google addresses and
// the region gate fires again. `dns_client` gets the substituted address over
// the ISP link instead, and writing it here takes the DNS layer out of the loop
// entirely - both the Go language server and the Electron shell read this file.
//
// Only written while a tunnel is up. Without one the NRPT rules do the same job
// and stay correct as the proxy rotates addresses, which a static file does not.

const BEGIN: &str = "# AG_UNLOCKER_HOSTS_BEGIN";
const END: &str = "# AG_UNLOCKER_HOSTS_END";

#[cfg_attr(not(windows), allow(dead_code))]
pub const STOCK_HOSTS: &str = "\
# Copyright (c) 1993-2009 Microsoft Corp.\r\n\
#\r\n\
# This is a sample HOSTS file used by Microsoft TCP/IP for Windows.\r\n\
#\r\n\
# This file contains the mappings of IP addresses to host names. Each\r\n\
# entry should be kept on an individual line. The IP address should\r\n\
# be placed in the first column followed by the corresponding host name.\r\n\
# The IP address and the host name should be separated by at least one\r\n\
# space.\r\n\
#\r\n\
# Additionally, comments (such as these) may be inserted on individual\r\n\
# lines or following the machine name denoted by a '#' symbol.\r\n\
#\r\n\
# For example:\r\n\
#\r\n\
#      102.54.94.97     rhino.example.com          # source server\r\n\
#       38.25.63.10     x.example.com              # x client host\r\n\
\r\n\
# localhost name resolution is handled within DNS itself.\r\n\
#\t127.0.0.1       localhost\r\n\
#\t::1             localhost\r\n";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HostsIssue {
    NulBytes,
    ControlGarbage,
    InvalidUtf16,
}

impl HostsIssue {
    pub fn error_message(self) -> &'static str {
        match self {
            Self::NulBytes => "hosts: файл содержит нулевые байты, изменение отменено",
            Self::ControlGarbage => {
                "hosts: файл повреждён (содержит мусорные символы), изменение отменено"
            }
            Self::InvalidUtf16 => "hosts: неподдерживаемая кодировка файла (UTF-16)",
        }
    }

    #[cfg_attr(not(windows), allow(dead_code))]
    pub fn issue_from_error(msg: &str) -> Option<Self> {
        if msg.contains(Self::NulBytes.error_message()) {
            Some(Self::NulBytes)
        } else if msg.contains(Self::ControlGarbage.error_message()) {
            Some(Self::ControlGarbage)
        } else if msg.contains(Self::InvalidUtf16.error_message()) {
            Some(Self::InvalidUtf16)
        } else {
            None
        }
    }
}

#[cfg_attr(not(windows), allow(dead_code))]
pub fn issue_from_error(msg: &str) -> Option<HostsIssue> {
    HostsIssue::issue_from_error(msg)
}

fn is_control_garbage_byte(b: u8) -> bool {
    (b < 0x20 && !matches!(b, b'\t' | b'\n' | b'\r')) || b == 0x7F
}

fn check_decoded_text(text: &str) -> Option<HostsIssue> {
    if text.contains('\0') {
        return Some(HostsIssue::NulBytes);
    }
    if text
        .chars()
        .any(|c| ((c as u32) < 0x20 && !matches!(c, '\t' | '\n' | '\r')) || c == '\u{7f}')
    {
        return Some(HostsIssue::ControlGarbage);
    }
    None
}

pub fn detect_corruption(raw: &[u8]) -> Option<HostsIssue> {
    let (payload, from_bytes): (&[u8], fn([u8; 2]) -> u16) = if raw.starts_with(&[0xFF, 0xFE]) {
        (&raw[2..], u16::from_le_bytes)
    } else if raw.starts_with(&[0xFE, 0xFF]) {
        (&raw[2..], u16::from_be_bytes)
    } else {
        if raw.contains(&0) {
            return Some(HostsIssue::NulBytes);
        }
        if raw.iter().copied().any(is_control_garbage_byte) {
            return Some(HostsIssue::ControlGarbage);
        }
        return None;
    };
    if payload.len() % 2 != 0 {
        return Some(HostsIssue::InvalidUtf16);
    }
    let units: Vec<u16> = payload
        .chunks_exact(2)
        .map(|c| from_bytes([c[0], c[1]]))
        .collect();
    let Ok(text) = String::from_utf16(&units) else {
        return Some(HostsIssue::InvalidUtf16);
    };
    check_decoded_text(&text)
}

pub fn hosts_path() -> PathBuf {
    let root = env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".to_string());
    PathBuf::from(root)
        .join("System32")
        .join("drivers")
        .join("etc")
        .join("hosts")
}

fn render_block(entries: &[(String, Ipv4Addr)]) -> String {
    // The markers carry the canaries: unlike the binary, this file is readable
    // on a victim machine without access to the tool that wrote it.
    let mut out = format!(
        "{} {} {}\r\n",
        BEGIN,
        crate::canary::STATIC_CANARY,
        crate::canary::RELEASE_TOKEN
    );
    for (host, ip) in entries {
        out.push_str(&format!("{} {}\r\n", ip, host));
    }
    out.push_str(END);
    out.push_str("\r\n");
    out
}

/// Swaps our block for `block`, or drops it when `block` is `None`. Everything
/// outside the markers is preserved byte for byte - this file belongs to the
/// system and other tools write to it too, including non-UTF-8 encodings.
fn replace_block_bytes(existing: &[u8], block: Option<&[u8]>) -> Vec<u8> {
    let mut out = Vec::with_capacity(existing.len() + block.map_or(0, |b| b.len() + 2));
    let mut inside = false;
    for line in existing.split_inclusive(|&b| b == b'\n') {
        let start = line
            .iter()
            .position(|b| !matches!(b, b' ' | b'\t'))
            .unwrap_or(line.len());
        let trimmed = &line[start..];
        if trimmed.starts_with(BEGIN.as_bytes()) {
            inside = true;
            continue;
        }
        if inside {
            if trimmed.starts_with(END.as_bytes()) {
                inside = false;
            }
            continue;
        }
        out.extend_from_slice(line);
    }

    if let Some(block) = block {
        if !out.is_empty() && !out.ends_with(b"\n") {
            out.extend_from_slice(b"\r\n");
        }
        out.extend_from_slice(block);
    }
    out
}

#[cfg(test)]
fn replace_block(existing: &str, block: Option<&str>) -> String {
    let bytes = replace_block_bytes(existing.as_bytes(), block.map(str::as_bytes));
    String::from_utf8(bytes).expect("replace_block preserves UTF-8 when given UTF-8 inputs")
}

fn update_utf16_with_bom(
    raw: &[u8],
    bom: [u8; 2],
    from_bytes: fn([u8; 2]) -> u16,
    to_bytes: fn(u16) -> [u8; 2],
    block: Option<&str>,
) -> Result<Vec<u8>, String> {
    let payload = &raw[2..];
    if payload.len() % 2 != 0 {
        return Err(HostsIssue::InvalidUtf16.error_message().to_string());
    }
    let units: Vec<u16> = payload
        .chunks_exact(2)
        .map(|c| from_bytes([c[0], c[1]]))
        .collect();
    let text = String::from_utf16(&units)
        .map_err(|_| HostsIssue::InvalidUtf16.error_message().to_string())?;
    if let Some(issue) = check_decoded_text(&text) {
        return Err(issue.error_message().to_string());
    }
    let updated_bytes = replace_block_bytes(text.as_bytes(), block.map(str::as_bytes));
    let updated = String::from_utf8(updated_bytes)
        .map_err(|_| "hosts: внутренняя ошибка кодировки UTF-8".to_string())?;
    if updated == text {
        return Ok(raw.to_vec());
    }
    let mut out = Vec::with_capacity(2 + updated.len() * 2);
    out.extend_from_slice(&bom);
    for unit in updated.encode_utf16() {
        out.extend_from_slice(&to_bytes(unit));
    }
    Ok(out)
}

fn update_hosts_bytes(raw: &[u8], block: Option<&str>) -> Result<Vec<u8>, String> {
    if raw.starts_with(&[0xFF, 0xFE]) {
        return update_utf16_with_bom(
            raw,
            [0xFF, 0xFE],
            u16::from_le_bytes,
            u16::to_le_bytes,
            block,
        );
    }
    if raw.starts_with(&[0xFE, 0xFF]) {
        return update_utf16_with_bom(
            raw,
            [0xFE, 0xFF],
            u16::from_be_bytes,
            u16::to_be_bytes,
            block,
        );
    }
    if let Some(issue) = detect_corruption(raw) {
        return Err(issue.error_message().to_string());
    }
    Ok(replace_block_bytes(raw, block.map(str::as_bytes)))
}

#[cfg_attr(not(windows), allow(dead_code))]
fn inspect_hosts_at(path: &Path) -> Result<Option<HostsIssue>, String> {
    let existing = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            return Err("hosts: требуются права администратора".to_string());
        }
        Err(e) => return Err(format!("hosts: не удалось прочитать файл ({})", e)),
    };
    Ok(detect_corruption(&existing))
}

#[cfg_attr(not(windows), allow(dead_code))]
pub fn inspect_hosts_file() -> Result<Option<HostsIssue>, String> {
    inspect_hosts_at(&hosts_path())
}

#[cfg_attr(not(windows), allow(dead_code))]
fn backup_path_for(path: &Path) -> Option<PathBuf> {
    let mut name = path.file_name()?.to_os_string();
    name.push(".ag-unlocker.bak");
    Some(path.with_file_name(name))
}

#[cfg_attr(not(windows), allow(dead_code))]
fn restore_default_hosts_at(path: &Path) -> Result<Option<PathBuf>, String> {
    let mut backup = None;
    if path.exists() {
        if let Some(bak_path) = backup_path_for(path) {
            if let Ok(meta) = fs::metadata(&bak_path) {
                let mut perms = meta.permissions();
                if perms.readonly() {
                    perms.set_readonly(false);
                    let _ = fs::set_permissions(&bak_path, perms);
                }
            }
            if fs::copy(path, &bak_path).is_ok() {
                backup = Some(bak_path);
            }
        }
        if let Ok(meta) = fs::metadata(path) {
            let mut perms = meta.permissions();
            if perms.readonly() {
                perms.set_readonly(false);
                let _ = fs::set_permissions(path, perms);
            }
        }
    }
    let write_res = match fs::write(path, STOCK_HOSTS.as_bytes()) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied && backup.is_some() => {
            let _ = fs::remove_file(path);
            fs::write(path, STOCK_HOSTS.as_bytes())
        }
        Err(e) => Err(e),
    };
    write_res.map_err(|e| {
        if e.kind() == std::io::ErrorKind::PermissionDenied {
            "hosts: требуются права администратора".to_string()
        } else {
            format!("hosts: {}", e)
        }
    })?;
    Ok(backup)
}

#[cfg_attr(not(windows), allow(dead_code))]
pub fn restore_default_hosts() -> Result<Option<PathBuf>, String> {
    restore_default_hosts_at(&hosts_path())
}

fn rewrite_at(path: &Path, block: Option<&str>) -> Result<(), String> {
    let existing = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            return Err("hosts: требуются права администратора".to_string());
        }
        Err(e) => return Err(format!("hosts: не удалось прочитать файл ({})", e)),
    };
    let updated = update_hosts_bytes(&existing, block)?;
    if updated == existing {
        return Ok(());
    }
    fs::write(path, updated).map_err(|e| {
        if e.kind() == std::io::ErrorKind::PermissionDenied {
            "hosts: требуются права администратора".to_string()
        } else {
            format!("hosts: {}", e)
        }
    })
}

fn rewrite(block: Option<&str>) -> Result<(), String> {
    rewrite_at(&hosts_path(), block)
}

pub fn write_entries(entries: &[(String, Ipv4Addr)]) -> Result<(), String> {
    if entries.is_empty() {
        return remove_entries();
    }
    rewrite(Some(&render_block(entries)))
}

pub fn remove_entries() -> Result<(), String> {
    rewrite(None)
}

pub fn foreign_gate_hosts() -> Vec<String> {
    #[cfg(windows)]
    let path = hosts_path();
    #[cfg(not(windows))]
    let path = PathBuf::from("/etc/hosts");
    match fs::read(&path) {
        Ok(raw) => foreign_gate_hosts_in(&raw),
        Err(_) => Vec::new(),
    }
}

fn foreign_gate_hosts_in(raw: &[u8]) -> Vec<String> {
    let decoded: Vec<u8>;
    let bytes = if raw.starts_with(&[0xFF, 0xFE]) {
        let payload = &raw[2..];
        if payload.len() % 2 != 0 {
            return Vec::new();
        }
        let units: Vec<u16> = payload
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        let Ok(text) = String::from_utf16(&units) else {
            return Vec::new();
        };
        decoded = text.into_bytes();
        &decoded
    } else if raw.starts_with(&[0xFE, 0xFF]) {
        let payload = &raw[2..];
        if payload.len() % 2 != 0 {
            return Vec::new();
        }
        let units: Vec<u16> = payload
            .chunks_exact(2)
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect();
        let Ok(text) = String::from_utf16(&units) else {
            return Vec::new();
        };
        decoded = text.into_bytes();
        &decoded
    } else if raw.contains(&0) {
        return Vec::new();
    } else {
        raw
    };

    let mut found = Vec::new();
    let mut inside = false;
    for line in bytes.split(|&b| b == b'\n') {
        let start = line
            .iter()
            .position(|b| !matches!(b, b' ' | b'\t'))
            .unwrap_or(line.len());
        let trimmed = &line[start..];
        if trimmed.starts_with(BEGIN.as_bytes()) {
            inside = true;
            continue;
        }
        if inside {
            if trimmed.starts_with(END.as_bytes()) {
                inside = false;
            }
            continue;
        }
        let active = match line.iter().position(|&b| b == b'#') {
            Some(pos) => &line[..pos],
            None => line,
        };
        let text = String::from_utf8_lossy(active);
        let mut tokens = text.split_ascii_whitespace();
        if tokens.next().is_none() {
            continue;
        }
        for tok in tokens {
            let host = tok.trim_end_matches('.').to_ascii_lowercase();
            if crate::proxy::is_gate_host(&host) {
                found.push(host);
            }
        }
    }
    found.sort();
    found.dedup();
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entries() -> Vec<(String, Ipv4Addr)> {
        vec![(
            "cloudcode-pa.googleapis.com".to_string(),
            Ipv4Addr::new(198, 51, 100, 204),
        )]
    }

    #[test]
    fn foreign_lines_survive_untouched() {
        let original = "127.0.0.1 localhost\r\n# a comment\r\n10.0.0.1 intranet\r\n";
        let written = replace_block(original, Some(&render_block(&entries())));
        assert!(written.starts_with(original));
        assert!(written.contains("198.51.100.204 cloudcode-pa.googleapis.com"));
        assert_eq!(replace_block(&written, None), original);
    }

    #[test]
    fn rewriting_replaces_instead_of_appending() {
        let base = "127.0.0.1 localhost\r\n";
        let once = replace_block(base, Some(&render_block(&entries())));
        let twice = replace_block(&once, Some(&render_block(&entries())));
        assert_eq!(once, twice);
        assert_eq!(twice.matches(BEGIN).count(), 1);
    }

    #[test]
    fn a_file_without_a_trailing_newline_still_gets_a_clean_block() {
        let written = replace_block("127.0.0.1 localhost", Some(&render_block(&entries())));
        assert!(written.contains("localhost\r\n# AG_UNLOCKER_HOSTS_BEGIN"));
    }

    #[test]
    fn an_empty_file_gains_only_the_block() {
        let written = replace_block("", Some(&render_block(&entries())));
        assert!(written.starts_with(BEGIN));
        assert_eq!(replace_block(&written, None), "");
    }

    #[test]
    fn an_unterminated_block_does_not_eat_the_rest_of_the_file() {
        // Truncated write or hand edit: everything after the opening marker is
        // ours to drop, but the file must stay valid.
        let broken = format!("127.0.0.1 localhost\r\n{} x\r\n1.2.3.4 stray\r\n", BEGIN);
        assert_eq!(replace_block(&broken, None), "127.0.0.1 localhost\r\n");
    }

    #[test]
    fn the_block_carries_the_release_canary() {
        let block = render_block(&entries());
        assert!(block.contains(crate::canary::RELEASE_TOKEN));
        assert!(block.trim_end().ends_with(END));
    }

    fn temp_hosts_path(name: &str) -> PathBuf {
        env::temp_dir().join(format!(
            "ag_unlocker_hosts_test_{}_{}.txt",
            std::process::id(),
            name
        ))
    }

    #[test]
    fn cp1251_comments_survive_write_and_remove() {
        let path = temp_hosts_path("cp1251");
        let _ = fs::remove_file(&path);
        // "# комментарий\r\n127.0.0.1 localhost\r\n" in Windows-1251 (invalid UTF-8).
        let original: Vec<u8> = [
            b"# ".as_slice(),
            &[0xEA, 0xEE, 0xEC, 0xEC, 0xE5, 0xED, 0xF2, 0xE0, 0xF0, 0xE8, 0xE9],
            b"\r\n127.0.0.1 localhost\r\n".as_slice(),
        ]
        .concat();
        fs::write(&path, &original).unwrap();

        let block = render_block(&entries());
        rewrite_at(&path, Some(&block)).unwrap();
        let after_write = fs::read(&path).unwrap();
        assert!(after_write.starts_with(&original));
        assert!(after_write
            .windows(b"198.51.100.204 cloudcode-pa.googleapis.com".len())
            .any(|w| w == b"198.51.100.204 cloudcode-pa.googleapis.com"));

        rewrite_at(&path, None).unwrap();
        let after_remove = fs::read(&path).unwrap();
        assert_eq!(after_remove, original);

        let _ = fs::remove_file(&path);
    }

    #[test]
    fn utf16_le_with_bom_survives_write_and_remove() {
        let path = temp_hosts_path("utf16le");
        let _ = fs::remove_file(&path);
        let original_text = "# комментарий\r\n127.0.0.1 localhost\r\n";
        let mut original = vec![0xFF, 0xFE];
        for unit in original_text.encode_utf16() {
            original.extend_from_slice(&unit.to_le_bytes());
        }
        fs::write(&path, &original).unwrap();

        let block = render_block(&entries());
        rewrite_at(&path, Some(&block)).unwrap();
        let after_write = fs::read(&path).unwrap();
        assert!(after_write.starts_with(&original));

        rewrite_at(&path, None).unwrap();
        let after_remove = fs::read(&path).unwrap();
        assert_eq!(after_remove, original);

        let _ = fs::remove_file(&path);
    }

    #[test]
    fn nul_bytes_without_bom_refused_without_modifying_file() {
        let path = temp_hosts_path("nul");
        let _ = fs::remove_file(&path);
        let original = b"1\x002\x007\x00.\x000\x00.\x000\x00.\x001\x00";
        fs::write(&path, original).unwrap();

        let block = render_block(&entries());
        let err = rewrite_at(&path, Some(&block)).unwrap_err();
        assert!(err.contains("нулевые байты"));
        assert_eq!(fs::read(&path).unwrap(), original);

        let _ = fs::remove_file(&path);
    }

    #[test]
    fn remove_on_missing_file_does_not_create_it() {
        let path = temp_hosts_path("missing");
        let _ = fs::remove_file(&path);
        rewrite_at(&path, None).unwrap();
        assert!(!path.exists());
    }

    #[test]
    fn detect_corruption_accepts_valid_encodings_and_flags_garbage() {
        assert_eq!(detect_corruption(STOCK_HOSTS.as_bytes()), None);
        assert_eq!(detect_corruption("# комментарий\r\n127.0.0.1 localhost\r\n".as_bytes()), None);
        // UTF-8 BOM
        assert_eq!(detect_corruption(b"\xEF\xBB\xBF127.0.0.1 localhost\r\n"), None);
        // CP1251 Cyrillic comments
        let cp1251: Vec<u8> = [
            b"# ".as_slice(),
            &[0xEA, 0xEE, 0xEC, 0xEC, 0xE5, 0xED, 0xF2, 0xE0, 0xF0, 0xE8, 0xE9],
            b"\r\n127.0.0.1 localhost\r\n".as_slice(),
        ]
        .concat();
        assert_eq!(detect_corruption(&cp1251), None);
        // Valid UTF-16LE and UTF-16BE with BOM
        let mut utf16le = vec![0xFF, 0xFE];
        for unit in "127.0.0.1 localhost\r\n".encode_utf16() {
            utf16le.extend_from_slice(&unit.to_le_bytes());
        }
        assert_eq!(detect_corruption(&utf16le), None);
        let mut utf16be = vec![0xFE, 0xFF];
        for unit in "127.0.0.1 localhost\r\n".encode_utf16() {
            utf16be.extend_from_slice(&unit.to_be_bytes());
        }
        assert_eq!(detect_corruption(&utf16be), None);

        // NUL without BOM
        assert_eq!(detect_corruption(b"127.0.0.1\x00localhost"), Some(HostsIssue::NulBytes));
        // NUL inside valid UTF-16LE
        let mut utf16le_nul = vec![0xFF, 0xFE];
        for unit in "127.0.0.1\0".encode_utf16() {
            utf16le_nul.extend_from_slice(&unit.to_le_bytes());
        }
        assert_eq!(detect_corruption(&utf16le_nul), Some(HostsIssue::NulBytes));
        // Control garbage bytes
        assert_eq!(detect_corruption(b"127.0.0.1\x01localhost"), Some(HostsIssue::ControlGarbage));
        assert_eq!(detect_corruption(b"\x07garbage"), Some(HostsIssue::ControlGarbage));
        assert_eq!(detect_corruption(b"127.0.0.1\x7F"), Some(HostsIssue::ControlGarbage));
        // Truncated UTF-16
        assert_eq!(detect_corruption(&[0xFF, 0xFE, b'1']), Some(HostsIssue::InvalidUtf16));
        // Lone UTF-16 surrogate
        assert_eq!(detect_corruption(&[0xFF, 0xFE, 0x00, 0xD8]), Some(HostsIssue::InvalidUtf16));
    }

    #[test]
    fn issue_from_error_matches_all_variants_and_joined_messages() {
        for issue in [
            HostsIssue::NulBytes,
            HostsIssue::ControlGarbage,
            HostsIssue::InvalidUtf16,
        ] {
            let msg = issue.error_message();
            assert_eq!(issue_from_error(msg), Some(issue));
            let joined = format!("{msg}; extra error");
            assert_eq!(issue_from_error(&joined), Some(issue));
        }
        assert_eq!(issue_from_error("hosts: требуются права администратора"), None);
    }

    #[test]
    fn restore_default_hosts_backs_up_readonly_corrupted_file_and_repairs_it() {
        let path = temp_hosts_path("restore_readonly");
        let bak_path = backup_path_for(&path).unwrap();
        for p in [&path, &bak_path] {
            if let Ok(meta) = fs::metadata(p) {
                let mut perms = meta.permissions();
                if perms.readonly() {
                    perms.set_readonly(false);
                    let _ = fs::set_permissions(p, perms);
                }
            }
            let _ = fs::remove_file(p);
        }

        let corrupted = b"\x00\x01\x02garbage";
        fs::write(&path, corrupted).unwrap();
        let mut perms = fs::metadata(&path).unwrap().permissions();
        perms.set_readonly(true);
        fs::set_permissions(&path, perms).unwrap();

        assert_eq!(inspect_hosts_at(&path).unwrap(), Some(HostsIssue::NulBytes));

        let backup = restore_default_hosts_at(&path).unwrap();
        assert_eq!(backup.as_deref(), Some(bak_path.as_path()));
        assert_eq!(fs::read(&bak_path).unwrap(), corrupted);
        assert_eq!(fs::read_to_string(&path).unwrap(), STOCK_HOSTS);
        assert_eq!(inspect_hosts_at(&path).unwrap(), None);

        let block = render_block(&entries());
        rewrite_at(&path, Some(&block)).unwrap();
        rewrite_at(&path, None).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), STOCK_HOSTS);

        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(&bak_path);
    }

    #[test]
    fn foreign_gate_hosts_detects_entries_outside_markers() {
        let data = format!(
            "127.0.0.1 localhost\r\n\
             # 1.2.3.4 daily-cloudcode-pa.googleapis.com\r\n\
             1.2.3.4 DAILY-CLOUDCODE-PA.GOOGLEAPIS.COM. # inline comment\r\n\
             5.6.7.8 unrelated.example.com aicode.googleapis.com\r\n\
             {BEGIN} x y\r\n\
             9.9.9.9 cloudcode-pa.googleapis.com\r\n\
             {END}\r\n"
        );
        assert_eq!(
            foreign_gate_hosts_in(data.as_bytes()),
            vec![
                "aicode.googleapis.com".to_string(),
                "daily-cloudcode-pa.googleapis.com".to_string(),
            ]
        );
    }

    #[test]
    fn foreign_gate_hosts_handles_utf16le_bom_and_ignores_nul_without_bom() {
        let text = "1.2.3.4 cloudcode-pa.googleapis.com\r\n";
        let mut utf16 = vec![0xFF, 0xFE];
        for unit in text.encode_utf16() {
            utf16.extend_from_slice(&unit.to_le_bytes());
        }
        assert_eq!(
            foreign_gate_hosts_in(&utf16),
            vec!["cloudcode-pa.googleapis.com".to_string()]
        );
        let bomless = b"1\x00.\x002\x00.\x003\x00.\x004\x00 \x00c\x00l\x00o\x00u\x00d\x00c\x00o\x00d\x00e\x00-\x00p\x00a\x00.\x00g\x00o\x00o\x00g\x00l\x00e\x00a\x00p\x00i\x00s\x00.\x00c\x00o\x00m\x00";
        assert!(foreign_gate_hosts_in(bomless).is_empty());
    }
}
