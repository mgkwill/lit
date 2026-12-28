//! Typed endpoint parsing and unified transport policy enforcement.
//!
//! All parsing is pure string/lexical inspection with zero network, DNS,
//! credential helper, or subprocess activity.

use crate::config::TrustedPolicy;
use crate::errors::{ErrorCode, LitError};
use crate::network::airgap::{AirgapConfig, TransportType};
use crate::network::audit::AuditLog;
use crate::network::validator::{NetworkConfig, NetworkValidator};
use std::net::Ipv6Addr;
use std::path::{Component, Path, PathBuf};

/// Parsed endpoint classified without any network, DNS, or subprocess activity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TypedEndpoint {
    LocalPath {
        path: String,
    },
    RemovableMedia {
        path: String,
    },
    NetworkShare {
        path: String,
    },
    FileUrl {
        raw: String,
        path: String,
        host: Option<String>,
    },
    Http {
        scheme: String,
        host: String,
        port: Option<u16>,
        has_userinfo: bool,
        path: String,
        raw: String,
    },
    Ssh {
        scheme: String,
        user: Option<String>,
        host: String,
        port: Option<u16>,
        has_password: bool,
        path: String,
        raw: String,
    },
    ScpSsh {
        user: Option<String>,
        host: String,
        path: String,
        raw: String,
    },
    LitProtocol {
        host: String,
        port: Option<u16>,
        has_userinfo: bool,
        path: String,
        raw: String,
    },
    GitHttp {
        scheme: String,
        host: String,
        port: Option<u16>,
        has_userinfo: bool,
        has_password: bool,
        has_query_or_fragment: bool,
        path: String,
        raw: String,
    },
    GitSsh {
        user: Option<String>,
        host: String,
        port: Option<u16>,
        has_password: bool,
        has_query_or_fragment: bool,
        path: String,
        raw: String,
    },
    Ftp {
        scheme: String,
        host: String,
        port: Option<u16>,
        has_userinfo: bool,
        path: String,
        raw: String,
    },
    Other {
        scheme: String,
        host: Option<String>,
        raw: String,
    },
}

/// Resolve the user's home directory consistently, honoring an absolute `HOME` override
/// (and `USERPROFILE` on Windows).
pub(crate) fn home_dir() -> Result<PathBuf, String> {
    if let Some(path) = std::env::var_os("HOME")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
    {
        return Ok(path);
    }
    #[cfg(windows)]
    if let Some(path) = std::env::var_os("USERPROFILE")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
    {
        return Ok(path);
    }
    dirs::home_dir().ok_or_else(|| "Could not determine home directory".to_string())
}

/// Expand a leading `~` using `home_dir()` so absolute `HOME` (and on Windows
/// `USERPROFILE`) overrides are honored consistently across platforms.
pub(crate) fn expand_tilde_path(path: &str) -> PathBuf {
    if path == "~" {
        if let Ok(home) = home_dir() {
            return home;
        }
    } else if let Some(rest) = path
        .strip_prefix("~/")
        .or_else(|| cfg!(windows).then(|| path.strip_prefix("~\\")).flatten())
    {
        if let Ok(home) = home_dir() {
            let mut pb = home;
            #[cfg(windows)]
            let parts = rest.split(['/', '\\']);
            #[cfg(not(windows))]
            let parts = rest.split('/');
            for part in parts {
                if !part.is_empty() {
                    pb.push(part);
                }
            }
            return pb;
        }
    }
    PathBuf::from(expand_tilde_string(path))
}

pub(crate) fn expand_tilde_string(path: &str) -> String {
    shellexpand::tilde_with_context(path, || {
        home_dir().ok().map(|p| p.to_string_lossy().into_owned())
    })
    .into_owned()
}

struct ParsedAuthority {
    user: Option<String>,
    has_userinfo: bool,
    has_password: bool,
    host: String,
    port: Option<u16>,
}

fn split_authority_and_rest(after_scheme: &str) -> (&str, &str) {
    let end = after_scheme
        .find(['/', '?', '#'])
        .unwrap_or(after_scheme.len());
    (&after_scheme[..end], &after_scheme[end..])
}

fn strip_query_and_fragment(rest: &str) -> (&str, bool) {
    match rest.find(['?', '#']) {
        Some(idx) => (&rest[..idx], true),
        None => (rest, false),
    }
}

fn parse_authority(authority: &str) -> Result<ParsedAuthority, String> {
    if authority.is_empty() {
        return Err("Endpoint authority/host cannot be empty".to_string());
    }
    if authority.contains('\\')
        || authority
            .chars()
            .any(|c| c.is_control() || c.is_whitespace())
    {
        return Err("Invalid character in endpoint authority".to_string());
    }

    let (userinfo_opt, hostport) = match authority.rsplit_once('@') {
        Some((userinfo, hp)) => (Some(userinfo), hp),
        None => (None, authority),
    };

    let (user, has_userinfo, has_password) = match userinfo_opt {
        Some(ui) => {
            let (u, has_pw) = match ui.split_once(':') {
                Some((u, _)) => (u, true),
                None => (ui, false),
            };
            let user = if u.is_empty() {
                None
            } else {
                Some(u.to_string())
            };
            (user, true, has_pw)
        }
        None => (None, false, false),
    };

    if hostport.is_empty() {
        return Err("Endpoint host cannot be empty".to_string());
    }

    let (host, port) = if let Some(rest) = hostport.strip_prefix('[') {
        let Some((ipv6_str, after_bracket)) = rest.split_once(']') else {
            return Err("Unclosed IPv6 bracket in endpoint".to_string());
        };
        if ipv6_str.contains('%') {
            return Err("IPv6 zone identifiers are not allowed in endpoint host".to_string());
        }
        ipv6_str
            .parse::<Ipv6Addr>()
            .map_err(|_| "Invalid IPv6 address in endpoint".to_string())?;
        let port = if after_bracket.is_empty() {
            None
        } else if let Some(port_str) = after_bracket.strip_prefix(':') {
            if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
                return Err("Invalid port number in endpoint".to_string());
            }
            Some(
                port_str
                    .parse::<u16>()
                    .map_err(|_| "Invalid port number in endpoint".to_string())?,
            )
        } else {
            return Err("Unexpected characters after IPv6 address".to_string());
        };
        (ipv6_str.to_string(), port)
    } else if let Some((h, p)) = hostport.split_once(':') {
        if p.contains(':') {
            return Err("IPv6 addresses must be enclosed in brackets".to_string());
        }
        if h.is_empty() {
            return Err("Endpoint host cannot be empty".to_string());
        }
        if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
            return Err("Invalid port number in endpoint".to_string());
        }
        let port = p
            .parse::<u16>()
            .map_err(|_| "Invalid port number in endpoint".to_string())?;
        (h.to_string(), Some(port))
    } else {
        (hostport.to_string(), None)
    };

    Ok(ParsedAuthority {
        user,
        has_userinfo,
        has_password,
        host,
        port,
    })
}

fn format_host(host: &str) -> String {
    if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_string()
    }
}

fn format_port(port: Option<u16>) -> String {
    port.map(|p| format!(":{p}")).unwrap_or_default()
}

/// Detect an RFC 3986 scheme followed by `://` at the very start of `s`.
fn split_scheme(s: &str) -> Option<(&str, &str)> {
    let idx = s.find("://")?;
    let scheme = &s[..idx];
    let mut chars = scheme.chars();
    let first = chars.next()?;
    if !first.is_ascii_alphabetic() {
        return None;
    }
    if !chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.')) {
        return None;
    }
    Some((scheme, &s[idx + 3..]))
}

/// Detect Windows drive prefix like `C:\...` or `C:/...`.
fn is_windows_drive_path(s: &str) -> bool {
    let bytes = s.as_bytes();
    bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/')
}

/// Detect SCP-style remote syntax `user@host:path` (including `user@[ipv6]:path`)
/// when no `/` precedes the host delimiter `:`.
///
/// Uses the FIRST `:` before any `/` to split `user_host` from `path`, so paths
/// containing `@` (e.g. `user@host:a@b/repo`) are still classified as `ScpSsh`.
fn parse_scp_ssh(raw: &str) -> Option<TypedEndpoint> {
    if is_windows_drive_path(raw) {
        return None;
    }
    let first_slash = raw.find('/').unwrap_or(raw.len());
    let head = &raw[..first_slash];

    // Find `@` in the portion before any `/`.
    let (user_part, after_at_head) = head.split_once('@')?;
    if user_part.is_empty() || after_at_head.is_empty() {
        return None;
    }

    // Handle `user@[ipv6]:path` where the host itself contains colons.
    let (host, path) = if let Some(rest) = after_at_head.strip_prefix('[') {
        let (ipv6_str, after_bracket) = rest.split_once(']')?;
        if !after_bracket.starts_with(':') {
            return None;
        }
        ipv6_str.parse::<Ipv6Addr>().ok()?;
        let colon_offset = user_part.len() + 1 + 1 + ipv6_str.len() + 1;
        let path = &raw[colon_offset + 1..];
        (ipv6_str.to_string(), path.to_string())
    } else {
        // Split at the FIRST colon before any `/` so `@` inside `path` cannot hide SSH.
        let colon_rel = after_at_head.find(':')?;
        let raw_host = &after_at_head[..colon_rel];
        // Handle multiple `@` before the colon (e.g. `a@b@host:path`).
        let host_str = raw_host
            .rsplit_once('@')
            .map(|(_, h)| h)
            .unwrap_or(raw_host);
        if host_str.is_empty() || host_str.chars().any(char::is_whitespace) {
            return None;
        }
        let colon_offset = user_part.len() + 1 + colon_rel;
        let path_part = &raw[colon_offset + 1..];
        (host_str.to_string(), path_part.to_string())
    };

    Some(TypedEndpoint::ScpSsh {
        user: Some(user_part.to_string()),
        host,
        path,
        raw: raw.to_string(),
    })
}

fn percent_decode_path(path: &str) -> String {
    let bytes = path.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Lexically normalize a filesystem path by resolving `.` and `..` without
/// touching the filesystem or following symlinks.
pub(crate) fn lexical_normalize_unix_path(path: &str) -> PathBuf {
    let mut normalized = PathBuf::new();
    let is_abs = path.starts_with('/');
    let mut parts: Vec<Component<'_>> = Vec::new();
    for comp in Path::new(path).components() {
        match comp {
            Component::Prefix(p) => parts.push(Component::Prefix(p)),
            Component::RootDir => {
                parts.clear();
                parts.push(Component::RootDir);
            }
            Component::CurDir => {}
            Component::ParentDir => match parts.last() {
                Some(Component::Normal(_)) => {
                    parts.pop();
                }
                Some(Component::RootDir) => {}
                _ if !is_abs => parts.push(Component::ParentDir),
                _ => {}
            },
            Component::Normal(s) => parts.push(Component::Normal(s)),
        }
    }
    for part in parts {
        normalized.push(part.as_os_str());
    }
    if normalized.as_os_str().is_empty() && is_abs {
        PathBuf::from("/")
    } else {
        normalized
    }
}

/// Component-aware path prefix check that resolves `.` and `..` lexically so
/// `/Volumes/allowed/../secret` cannot bypass an `/Volumes/allowed` allowlist.
pub fn path_has_prefix_components(path: &str, allowed_prefix: &str) -> bool {
    let candidate = lexical_normalize_unix_path(path);
    let prefix = lexical_normalize_unix_path(allowed_prefix);
    if prefix.as_os_str().is_empty() {
        return false;
    }
    let mut prefix_comps = prefix.components();
    let mut candidate_comps = candidate.components();
    loop {
        match (prefix_comps.next(), candidate_comps.next()) {
            (None, _) => return true,
            (Some(_), None) => return false,
            (Some(p), Some(c)) if p == c => continue,
            (Some(_), Some(_)) => return false,
        }
    }
}

/// Component-aware network share prefix check supporting both `//server/share`
/// and `\\server\share` separators and resolving `.` / `..`.
pub fn share_has_prefix_components(path: &str, allowed_prefix: &str) -> bool {
    fn normalize_share_parts(raw: &str) -> Option<Vec<String>> {
        let unified = raw.replace('\\', "/");
        let stripped = unified.strip_prefix("//")?;
        let mut parts = Vec::new();
        for seg in stripped.split('/') {
            match seg {
                "" | "." => {}
                ".." => {
                    // Never allow traversal past the server/share root.
                    if parts.len() <= 2 {
                        return None;
                    }
                    parts.pop();
                }
                other => parts.push(other.to_string()),
            }
        }
        if parts.is_empty() {
            return None;
        }
        Some(parts)
    }

    let Some(candidate) = normalize_share_parts(path) else {
        return false;
    };
    let Some(prefix) = normalize_share_parts(allowed_prefix) else {
        return false;
    };
    if candidate.len() < prefix.len() {
        return false;
    }
    for (idx, p) in prefix.iter().enumerate() {
        let c = &candidate[idx];
        // Server and share names are compared ASCII case-insensitively.
        let matches = if idx < 2 {
            c.eq_ignore_ascii_case(p)
        } else {
            c == p
        };
        if !matches {
            return false;
        }
    }
    true
}

/// Check if a Unix path is under a standard removable media mount root using
/// component-aware matching (so `/Volumes_other` does not match `/Volumes`).
pub fn is_removable_unix_mount(path: &str) -> bool {
    const MOUNTS: &[&str] = &["/media", "/mnt", "/Volumes", "/run/media"];
    MOUNTS
        .iter()
        .any(|mount| path_has_prefix_components(path, mount))
}

#[cfg(target_os = "windows")]
fn is_removable_windows_drive(path: &str) -> Result<bool, String> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::path::Prefix;

    let path_obj = Path::new(path);
    let Some(Component::Prefix(prefix)) = path_obj.components().next() else {
        return Ok(false);
    };
    if !matches!(prefix.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_)) {
        return Ok(false);
    }
    let drive = prefix.as_os_str().to_string_lossy().to_string();
    let drive_root = if drive.ends_with('\\') {
        drive
    } else {
        format!("{}\\", drive)
    };
    let wide: Vec<u16> = OsStr::new(&drive_root)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    // SAFETY: `wide` is a valid null-terminated UTF-16 string.
    unsafe {
        use windows::core::PCWSTR;
        use windows::Win32::Storage::FileSystem::GetDriveTypeW;
        Ok(GetDriveTypeW(PCWSTR::from_raw(wide.as_ptr())) == 2)
    }
}

impl TypedEndpoint {
    /// Parse a remote URL or local path without any network, DNS, or subprocess activity.
    pub fn parse(raw: &str) -> Result<Self, String> {
        if raw.chars().any(|c| c.is_control()) {
            return Err("Endpoint contains control characters".to_string());
        }
        if raw.is_empty() {
            return Err("Endpoint cannot be empty".to_string());
        }

        // 1. Explicit scheme:// URLs (anchored at start so `user@host:http://...`
        //    is caught as ScpSsh rather than spoofed as Http).
        if let Some((scheme_raw, after_scheme)) = split_scheme(raw) {
            let scheme = scheme_raw.to_ascii_lowercase();
            match scheme.as_str() {
                "http" | "https" => {
                    let (authority, rest) = split_authority_and_rest(after_scheme);
                    let auth = parse_authority(authority)?;
                    let (path, _) = strip_query_and_fragment(rest);
                    return Ok(TypedEndpoint::Http {
                        scheme,
                        host: auth.host,
                        port: auth.port,
                        has_userinfo: auth.has_userinfo,
                        path: path.to_string(),
                        raw: raw.to_string(),
                    });
                }
                "git+http" | "git+https" => {
                    let inner_scheme = scheme.strip_prefix("git+").unwrap().to_string();
                    let (authority, rest) = split_authority_and_rest(after_scheme);
                    let auth = parse_authority(authority)?;
                    let (path, has_qf) = strip_query_and_fragment(rest);
                    return Ok(TypedEndpoint::GitHttp {
                        scheme: inner_scheme,
                        host: auth.host,
                        port: auth.port,
                        has_userinfo: auth.has_userinfo,
                        has_password: auth.has_password,
                        has_query_or_fragment: has_qf,
                        path: path.to_string(),
                        raw: raw.to_string(),
                    });
                }
                "ssh" | "scp" => {
                    let (authority, rest) = split_authority_and_rest(after_scheme);
                    let auth = parse_authority(authority)?;
                    let (path, _) = strip_query_and_fragment(rest);
                    return Ok(TypedEndpoint::Ssh {
                        scheme,
                        user: auth.user,
                        host: auth.host,
                        port: auth.port,
                        has_password: auth.has_password,
                        path: path.to_string(),
                        raw: raw.to_string(),
                    });
                }
                "git+ssh" => {
                    let (authority, rest) = split_authority_and_rest(after_scheme);
                    let auth = parse_authority(authority)?;
                    let (path, has_qf) = strip_query_and_fragment(rest);
                    return Ok(TypedEndpoint::GitSsh {
                        user: auth.user,
                        host: auth.host,
                        port: auth.port,
                        has_password: auth.has_password,
                        has_query_or_fragment: has_qf,
                        path: path.to_string(),
                        raw: raw.to_string(),
                    });
                }
                "lit" => {
                    let (authority, rest) = split_authority_and_rest(after_scheme);
                    let auth = parse_authority(authority)?;
                    let (path, _) = strip_query_and_fragment(rest);
                    return Ok(TypedEndpoint::LitProtocol {
                        host: auth.host,
                        port: auth.port,
                        has_userinfo: auth.has_userinfo,
                        path: path.to_string(),
                        raw: raw.to_string(),
                    });
                }
                "ftp" | "ftps" => {
                    let (authority, rest) = split_authority_and_rest(after_scheme);
                    let auth = parse_authority(authority)?;
                    let (path, _) = strip_query_and_fragment(rest);
                    return Ok(TypedEndpoint::Ftp {
                        scheme,
                        host: auth.host,
                        port: auth.port,
                        has_userinfo: auth.has_userinfo,
                        path: path.to_string(),
                        raw: raw.to_string(),
                    });
                }
                "file" => {
                    // Reject query/fragment on file URLs when interpreting the path,
                    // and strip any embedded userinfo from the authority so credentials
                    // are never emitted into audit logs or errors.
                    let (without_qf, _) = strip_query_and_fragment(after_scheme);
                    let is_windows_drive = without_qf.len() >= 3
                        && without_qf.as_bytes()[0].is_ascii_alphabetic()
                        && without_qf.as_bytes()[1] == b':'
                        && matches!(without_qf.as_bytes()[2], b'/' | b'\\');
                    let (host, raw_path) = if without_qf.starts_with('/') || is_windows_drive {
                        (None, without_qf)
                    } else if let Some(slash) = without_qf.find('/') {
                        let authority = &without_qf[..slash];
                        if authority.contains('@') {
                            return Err("Credentials are not allowed in file:// URLs".to_string());
                        }
                        let h_opt = if authority.is_empty()
                            || authority.eq_ignore_ascii_case("localhost")
                        {
                            None
                        } else {
                            Some(authority.to_string())
                        };
                        (h_opt, &without_qf[slash..])
                    } else {
                        if without_qf.contains('@') {
                            return Err("Credentials are not allowed in file:// URLs".to_string());
                        }
                        (Some(without_qf.to_string()), "")
                    };
                    let decoded_path = percent_decode_path(raw_path);
                    return Ok(TypedEndpoint::FileUrl {
                        raw: raw.to_string(),
                        path: decoded_path,
                        host,
                    });
                }
                _ => {
                    let (authority, _) = split_authority_and_rest(after_scheme);
                    let host = parse_authority(authority).ok().map(|a| a.host);
                    return Ok(TypedEndpoint::Other {
                        scheme,
                        host,
                        raw: raw.to_string(),
                    });
                }
            }
        }

        // 2. Network shares (`\\server\share` or `//server/share`, not `///abs`).
        if raw.starts_with(r"\\") || (raw.starts_with("//") && !raw.starts_with("///")) {
            return Ok(TypedEndpoint::NetworkShare {
                path: raw.to_string(),
            });
        }

        // 3. SCP-style `user@host:path` (no scheme:// at start, no `/` before `:`).
        if let Some(scp) = parse_scp_ssh(raw) {
            return Ok(scp);
        }

        // 4. Windows drive / UNC prefix detection.
        #[cfg(target_os = "windows")]
        {
            use std::path::Prefix;
            if let Some(Component::Prefix(prefix)) = Path::new(raw).components().next() {
                match prefix.kind() {
                    Prefix::Disk(_) | Prefix::VerbatimDisk(_) => {
                        if is_removable_windows_drive(raw)? {
                            return Ok(TypedEndpoint::RemovableMedia {
                                path: raw.to_string(),
                            });
                        }
                        return Ok(TypedEndpoint::LocalPath {
                            path: raw.to_string(),
                        });
                    }
                    Prefix::UNC(_, _) | Prefix::VerbatimUNC(_, _) => {
                        return Ok(TypedEndpoint::NetworkShare {
                            path: raw.to_string(),
                        });
                    }
                    _ => {}
                }
            }
        }

        // 5. Unix absolute paths (detect removable mount points with component checks).
        if raw.starts_with('/') {
            if is_removable_unix_mount(raw) {
                return Ok(TypedEndpoint::RemovableMedia {
                    path: raw.to_string(),
                });
            }
            return Ok(TypedEndpoint::LocalPath {
                path: raw.to_string(),
            });
        }

        // 6. Relative path -> local filesystem.
        Ok(TypedEndpoint::LocalPath {
            path: raw.to_string(),
        })
    }

    /// Map this endpoint to the legacy `TransportType` classification.
    pub fn transport_type(&self) -> TransportType {
        match self {
            TypedEndpoint::LocalPath { .. } => TransportType::LocalFilesystem,
            TypedEndpoint::RemovableMedia { .. } => TransportType::RemovableMedia,
            TypedEndpoint::NetworkShare { .. } => TransportType::NetworkShare,
            TypedEndpoint::FileUrl { host, path, .. } => {
                if host.is_some() || (path.starts_with("//") && !path.starts_with("///")) {
                    TransportType::NetworkShare
                } else if path.starts_with('/') && is_removable_unix_mount(path) {
                    TransportType::RemovableMedia
                } else {
                    TransportType::FileProtocol
                }
            }
            TypedEndpoint::Http { .. } | TypedEndpoint::GitHttp { .. } => TransportType::Http,
            TypedEndpoint::Ssh { .. }
            | TypedEndpoint::ScpSsh { .. }
            | TypedEndpoint::GitSsh { .. } => TransportType::Ssh,
            TypedEndpoint::LitProtocol { .. } => TransportType::LitProtocol,
            TypedEndpoint::Ftp { .. } => TransportType::Ftp,
            TypedEndpoint::Other { .. } => TransportType::Other,
        }
    }

    /// Return the original string passed to `parse`.
    pub fn raw(&self) -> &str {
        match self {
            TypedEndpoint::LocalPath { path }
            | TypedEndpoint::RemovableMedia { path }
            | TypedEndpoint::NetworkShare { path } => path,
            TypedEndpoint::FileUrl { raw, .. }
            | TypedEndpoint::Http { raw, .. }
            | TypedEndpoint::Ssh { raw, .. }
            | TypedEndpoint::ScpSsh { raw, .. }
            | TypedEndpoint::LitProtocol { raw, .. }
            | TypedEndpoint::GitHttp { raw, .. }
            | TypedEndpoint::GitSsh { raw, .. }
            | TypedEndpoint::Ftp { raw, .. }
            | TypedEndpoint::Other { raw, .. } => raw,
        }
    }

    /// Return a sanitized representation suitable for audit logs and error output
    /// that never includes embedded credentials, query strings, or fragments.
    pub fn sanitized_display(&self) -> String {
        match self {
            TypedEndpoint::LocalPath { path }
            | TypedEndpoint::RemovableMedia { path }
            | TypedEndpoint::NetworkShare { path } => path.clone(),
            TypedEndpoint::FileUrl { host, path, .. } => match host {
                Some(h) => format!("file://{h}{path}"),
                None => format!("file://{path}"),
            },
            TypedEndpoint::Http {
                scheme,
                host,
                port,
                has_userinfo,
                path,
                ..
            } => {
                let prefix = if *has_userinfo { "<redacted>@" } else { "" };
                format!(
                    "{scheme}://{prefix}{}{}{path}",
                    format_host(host),
                    format_port(*port)
                )
            }
            TypedEndpoint::GitHttp {
                scheme,
                host,
                port,
                has_userinfo,
                path,
                ..
            } => {
                let prefix = if *has_userinfo { "<redacted>@" } else { "" };
                format!(
                    "git+{scheme}://{prefix}{}{}{path}",
                    format_host(host),
                    format_port(*port)
                )
            }
            TypedEndpoint::Ssh {
                scheme,
                host,
                port,
                has_password,
                user,
                path,
                ..
            } => {
                let prefix = if *has_password {
                    "<redacted>@".to_string()
                } else {
                    user.as_deref().map(|u| format!("{u}@")).unwrap_or_default()
                };
                format!(
                    "{scheme}://{prefix}{}{}{path}",
                    format_host(host),
                    format_port(*port)
                )
            }
            TypedEndpoint::GitSsh {
                host,
                port,
                has_password,
                user,
                path,
                ..
            } => {
                let prefix = if *has_password {
                    "<redacted>@".to_string()
                } else {
                    user.as_deref().map(|u| format!("{u}@")).unwrap_or_default()
                };
                format!(
                    "git+ssh://{prefix}{}{}{path}",
                    format_host(host),
                    format_port(*port)
                )
            }
            TypedEndpoint::ScpSsh { host, path, .. } => {
                let (clean_path, _) = strip_query_and_fragment(path);
                format!("<redacted>@{}:{clean_path}", format_host(host))
            }
            TypedEndpoint::LitProtocol {
                host,
                port,
                has_userinfo,
                path,
                ..
            } => {
                let prefix = if *has_userinfo { "<redacted>@" } else { "" };
                format!(
                    "lit://{prefix}{}{}{path}",
                    format_host(host),
                    format_port(*port)
                )
            }
            TypedEndpoint::Ftp {
                scheme,
                host,
                port,
                has_userinfo,
                path,
                ..
            } => {
                let prefix = if *has_userinfo { "<redacted>@" } else { "" };
                format!(
                    "{scheme}://{prefix}{}{}{path}",
                    format_host(host),
                    format_port(*port)
                )
            }
            TypedEndpoint::Other { scheme, host, .. } => match host {
                Some(h) => format!("{scheme}://{}/<redacted>", format_host(h)),
                None => format!("{scheme}://<redacted>"),
            },
        }
    }
}

/// Sanitize an arbitrary URL/path string for audit logging even if full parsing fails
/// or the URL is embedded inside quotes, parentheses, or `key=value` wrappers.
pub fn sanitize_url_for_audit(raw: &str) -> String {
    if !raw.contains("://") && !raw.contains('@') {
        if let Ok(endpoint) = TypedEndpoint::parse(raw) {
            return endpoint.sanitized_display();
        }
        let no_qf = raw.split(['?', '#']).next().unwrap_or(raw);
        return no_qf.chars().take(256).collect();
    }
    if let Ok(endpoint) = TypedEndpoint::parse(raw) {
        if !matches!(endpoint, TypedEndpoint::LocalPath { .. }) {
            return endpoint.sanitized_display();
        }
    }
    // Redact embedded URLs or userinfo even when wrapped in quotes, parens, or key=value.
    let mut out = raw.to_string();
    if let Some(scheme_pos) = out.find("://") {
        let prefix_start = out[..scheme_pos]
            .rfind([' ', '\t', '"', '\'', '(', '=', ',', '<'])
            .map(|i| i + 1)
            .unwrap_or(0);
        let url_end = out[scheme_pos + 3..]
            .find([' ', '\t', '"', '\'', ')', ',', '>'])
            .map(|i| scheme_pos + 3 + i)
            .unwrap_or(out.len());
        let candidate = &out[prefix_start..url_end];
        let no_qf = candidate.split(['?', '#']).next().unwrap_or(candidate);
        let redacted = if let Some((scheme, rest)) = split_scheme(no_qf) {
            let (auth, path) = split_authority_and_rest(rest);
            let safe_auth = if let Some((_, host)) = auth.rsplit_once('@') {
                format!("<redacted>@{host}")
            } else {
                auth.to_string()
            };
            format!("{scheme}://{safe_auth}{path}")
        } else {
            no_qf.to_string()
        };
        out.replace_range(prefix_start..url_end, &redacted);
        return out.chars().take(256).collect();
    }
    let no_qf = out.split(['?', '#']).next().unwrap_or(&out);
    if let Some((_, tail)) = no_qf.rsplit_once('@') {
        return format!("<redacted>@{tail}").chars().take(256).collect();
    }
    no_qf.chars().take(256).collect()
}

/// Effective policy combining operator-controlled `TrustedPolicy` with legacy
/// `AirgapConfig` and `NetworkConfig`.
#[derive(Debug, Clone)]
pub struct EffectivePolicy {
    pub airgap_enabled: bool,
    pub airgap_strict_mode: bool,
    pub allowed_transports: Vec<TransportType>,
    pub allowed_media: Vec<String>,
    pub allowed_shares: Vec<String>,
    pub allowed_networks: Vec<String>,
    pub allowed_hosts: Vec<String>,
    pub allow_loopback: bool,
    pub audit_log: bool,
    pub audit_log_path: Option<String>,
    pub airgap_audit_log: bool,
}

/// Return `true` only if `path` refers to the actual legacy unsigned
/// `~/.lit/airgap_audit.log` file (never matching unrelated custom paths).
pub(crate) fn is_legacy_airgap_log_path(path: &str) -> bool {
    let Ok(legacy) = AuditLog::legacy_airgap_log_path() else {
        return false;
    };
    expand_tilde_path(path) == legacy
}

impl EffectivePolicy {
    /// Load effective transport policy from all config layers (monotonically tightened).
    pub fn load(repo_root: Option<&Path>) -> Result<Self, LitError> {
        let airgap = AirgapConfig::load().map_err(|e| {
            LitError::structured(
                ErrorCode::ConfigError,
                "Failed to load airgap configuration",
                e,
                false,
            )
        })?;
        let network = NetworkConfig::load().map_err(|e| {
            LitError::structured(
                ErrorCode::ConfigError,
                "Failed to load network configuration",
                e,
                false,
            )
        })?;
        let (_, trusted) = crate::config::LitConfig::load_with_policy(repo_root)?;
        Ok(Self::from_parts(&trusted, &airgap, &network))
    }

    /// Combine a loaded `TrustedPolicy`, `AirgapConfig`, and `NetworkConfig`.
    pub fn from_parts(
        trusted: &TrustedPolicy,
        airgap: &AirgapConfig,
        network: &NetworkConfig,
    ) -> Self {
        let airgap_enabled =
            trusted.airgap_enabled || airgap.enabled || AirgapConfig::is_airgap_mode();
        let airgap_strict_mode = trusted.airgap_strict_mode || airgap.strict_mode;
        let allowed_networks = if trusted.allowed_networks.is_empty() {
            network.allowed_networks.clone()
        } else {
            trusted.allowed_networks.clone()
        };
        let allowed_hosts = if trusted.allowed_hosts.is_empty() {
            network.allowed_hosts.clone()
        } else {
            trusted.allowed_hosts.clone()
        };
        // Resolve a single consistent audit log path across network and airgap configs.
        let airgap_custom_path = airgap
            .audit_log_path
            .as_deref()
            .filter(|p| !is_legacy_airgap_log_path(p));
        let default_log = AuditLog::default_log_path().ok();
        let network_is_default = match network.audit_log_path.as_deref() {
            None | Some("~/.lit/audit.log") => true,
            Some(p) => {
                let pb = expand_tilde_path(p);
                default_log
                    .as_ref()
                    .is_some_and(|dl| pb == *dl || pb == dl.with_file_name("audit.v2.log"))
            }
        };
        let audit_log_path = if network_is_default {
            airgap_custom_path
                .map(str::to_string)
                .or_else(|| network.audit_log_path.clone())
        } else {
            network.audit_log_path.clone()
        };
        Self {
            airgap_enabled,
            airgap_strict_mode,
            allowed_transports: airgap.allowed_transports.clone(),
            allowed_media: airgap.allowed_media.clone(),
            allowed_shares: airgap.allowed_shares.clone(),
            allowed_networks,
            allowed_hosts,
            allow_loopback: trusted.allow_loopback && network.allow_loopback,
            audit_log: trusted.audit_log,
            audit_log_path,
            airgap_audit_log: airgap.audit_log,
        }
    }

    /// Build a `NetworkConfig` snapshot corresponding to this effective policy.
    pub fn network_config(&self) -> NetworkConfig {
        NetworkConfig {
            allowed_networks: self.allowed_networks.clone(),
            allowed_hosts: self.allowed_hosts.clone(),
            allow_loopback: self.allow_loopback,
            audit_log: self.audit_log,
            audit_log_path: self.audit_log_path.clone(),
        }
    }
}

/// Decision returned by `enforce_endpoint_policy`.
#[derive(Debug, Clone)]
pub struct PolicyDecision {
    pub transport_type: TransportType,
    pub normalized_path: String,
    pub sanitized_target: String,
}

/// Resolve symlinks on the longest existing ancestor and append the remaining
/// lexically normalized tail so symlinked paths cannot bypass allowlists.
pub(crate) fn canonicalize_best_effort(raw: &str) -> String {
    let normalized = lexical_normalize_unix_path(raw);
    let mut existing = normalized.clone();
    let mut tail = Vec::new();
    while !existing.exists() {
        let Some(name) = existing.file_name().map(|n| n.to_os_string()) else {
            return normalized.to_string_lossy().into_owned();
        };
        tail.push(name);
        if !existing.pop() {
            return normalized.to_string_lossy().into_owned();
        }
    }
    match existing.canonicalize() {
        Ok(mut canon) => {
            for part in tail.into_iter().rev() {
                canon.push(part);
            }
            canon.to_string_lossy().into_owned()
        }
        Err(_) => normalized.to_string_lossy().into_owned(),
    }
}

/// Validate a removable media path against the allowlist using component-aware matching
/// on both lexical and symlink-resolved (best-effort canonical) paths.
pub(crate) fn validate_removable_media_path(
    path: &str,
    allowed_media: &[String],
) -> Result<(), String> {
    if allowed_media.is_empty() {
        return Ok(());
    }
    let canon_path = canonicalize_best_effort(path);
    if allowed_media.iter().any(|allowed| {
        let canon_allowed = canonicalize_best_effort(allowed);
        path_has_prefix_components(path, allowed)
            && path_has_prefix_components(&canon_path, &canon_allowed)
    }) {
        return Ok(());
    }
    Err(
        "AIRGAP MODE: Removable media path is not in the allowed list. \
         Configure allowed_media in ~/.lit/airgap.toml."
            .to_string(),
    )
}

/// Validate a network share path against the allowlist using component-aware matching.
pub(crate) fn validate_network_share_path(
    path: &str,
    allowed_shares: &[String],
) -> Result<(), String> {
    if allowed_shares.is_empty() {
        return Ok(());
    }
    if allowed_shares
        .iter()
        .any(|allowed| share_has_prefix_components(path, allowed))
    {
        return Ok(());
    }
    Err("AIRGAP MODE: Network share is not in the allowed list. \
         Configure allowed_shares in ~/.lit/airgap.toml."
        .to_string())
}

/// Single authoritative policy gate for all remote/transport operations.
///
/// Must be called BEFORE Git discovery, credential helpers, or subprocess execution.
pub fn enforce_endpoint_policy(
    endpoint: &TypedEndpoint,
    policy: &EffectivePolicy,
) -> Result<PolicyDecision, LitError> {
    let transport_type = endpoint.transport_type();
    let sanitized = endpoint.sanitized_display();

    // Helper to record sanitized audit events via the hardened hash-chained log.
    let audit_event = |event_type: &str, action: &str| {
        if policy.audit_log || policy.airgap_audit_log {
            if let Ok(audit) = AuditLog::open_configured(policy.audit_log_path.as_deref()) {
                let _ = audit.log_structured(event_type, action, Some(&sanitized));
            }
        }
    };

    if policy.airgap_enabled {
        // Defense-in-depth across ALL endpoint variants (including RemovableMedia,
        // NetworkShare, and FileUrl): fail closed if the legacy transport dispatcher
        // would classify this raw string as a network transport (e.g. SSH/HTTPS/lit://).
        if crate::network::transport::detect_transport(endpoint.raw())
            != crate::network::transport::TransportKind::Local
        {
            let msg =
                "AIRGAP MODE: Endpoint could be dispatched over a network transport and is blocked. \
                 Disable airgap mode with 'lit config set airgap.enabled false' or omit --airgapped."
                    .to_string();
            audit_event(
                "AIRGAP_DENIED",
                "blocked ambiguous network-dispatchable endpoint",
            );
            return Err(LitError::structured(
                ErrorCode::TransportDenied,
                msg.clone(),
                msg,
                false,
            ));
        }

        // Check transport allowlist first.
        if !policy.allowed_transports.contains(&transport_type) {
            let msg = format!(
                "AIRGAP MODE: Transport type {:?} is blocked. \
                 Only physical transports allowed (USB, network shares, local filesystem). \
                 Disable airgap mode with 'lit config set airgap.enabled false' or omit --airgapped.",
                transport_type
            );
            audit_event("AIRGAP_DENIED", "blocked transport type");
            return Err(LitError::structured(
                ErrorCode::TransportDenied,
                msg.clone(),
                msg,
                false,
            ));
        }

        // Reject network protocols even if misconfigured in allowed_transports.
        match endpoint {
            TypedEndpoint::Http { .. }
            | TypedEndpoint::GitHttp { .. }
            | TypedEndpoint::Ssh { .. }
            | TypedEndpoint::ScpSsh { .. }
            | TypedEndpoint::GitSsh { .. }
            | TypedEndpoint::LitProtocol { .. }
            | TypedEndpoint::Ftp { .. }
            | TypedEndpoint::Other { .. } => {
                let msg = format!(
                    "AIRGAP MODE: Network protocol {:?} is blocked. \
                     Use file://, USB drives, or network shares only. \
                     Disable airgap mode with 'lit config set airgap.enabled false' or omit --airgapped.",
                    transport_type
                );
                audit_event("AIRGAP_DENIED", "blocked network protocol");
                return Err(LitError::structured(
                    ErrorCode::TransportDenied,
                    msg.clone(),
                    msg,
                    false,
                ));
            }
            TypedEndpoint::RemovableMedia { path } => {
                if let Err(err) = validate_removable_media_path(path, &policy.allowed_media) {
                    audit_event("AIRGAP_DENIED", "removable media not allowed");
                    return Err(LitError::structured(
                        ErrorCode::TransportDenied,
                        err.clone(),
                        err,
                        false,
                    ));
                }
            }
            TypedEndpoint::NetworkShare { path } => {
                if policy.airgap_strict_mode {
                    let msg = "AIRGAP STRICT MODE: Network shares are blocked in strict mode. \
                         Use USB/removable media only."
                        .to_string();
                    audit_event("AIRGAP_DENIED", "network share blocked in strict mode");
                    return Err(LitError::structured(
                        ErrorCode::TransportDenied,
                        msg.clone(),
                        msg,
                        false,
                    ));
                }
                if let Err(err) = validate_network_share_path(path, &policy.allowed_shares) {
                    audit_event("AIRGAP_DENIED", "network share not allowed");
                    return Err(LitError::structured(
                        ErrorCode::TransportDenied,
                        err.clone(),
                        err,
                        false,
                    ));
                }
            }
            TypedEndpoint::FileUrl { host, path, .. } => {
                if let Some(h) = host {
                    if policy.airgap_strict_mode {
                        let msg = "AIRGAP STRICT MODE: Network shares are blocked in strict mode. \
                             Use USB/removable media only."
                            .to_string();
                        audit_event("AIRGAP_DENIED", "remote file:// blocked in strict mode");
                        return Err(LitError::structured(
                            ErrorCode::TransportDenied,
                            msg.clone(),
                            msg,
                            false,
                        ));
                    }
                    let unc = format!("//{h}{path}");
                    if let Err(err) = validate_network_share_path(&unc, &policy.allowed_shares) {
                        audit_event("AIRGAP_DENIED", "remote file:// share not allowed");
                        return Err(LitError::structured(
                            ErrorCode::TransportDenied,
                            err.clone(),
                            err,
                            false,
                        ));
                    }
                } else if path.starts_with("//") && !path.starts_with("///") {
                    if policy.airgap_strict_mode {
                        let msg = "AIRGAP STRICT MODE: Network shares are blocked in strict mode. \
                             Use USB/removable media only."
                            .to_string();
                        audit_event("AIRGAP_DENIED", "UNC file:// blocked in strict mode");
                        return Err(LitError::structured(
                            ErrorCode::TransportDenied,
                            msg.clone(),
                            msg,
                            false,
                        ));
                    }
                    if let Err(err) = validate_network_share_path(path, &policy.allowed_shares) {
                        audit_event("AIRGAP_DENIED", "UNC file:// share not allowed");
                        return Err(LitError::structured(
                            ErrorCode::TransportDenied,
                            err.clone(),
                            err,
                            false,
                        ));
                    }
                } else if path.starts_with('/') && is_removable_unix_mount(path) {
                    if let Err(err) = validate_removable_media_path(path, &policy.allowed_media) {
                        audit_event("AIRGAP_DENIED", "file:// removable media not allowed");
                        return Err(LitError::structured(
                            ErrorCode::TransportDenied,
                            err.clone(),
                            err,
                            false,
                        ));
                    }
                }
            }
            TypedEndpoint::LocalPath { .. } => {}
        }

        // Write sanitized airgap access event to the hardened audit log when enabled.
        if policy.airgap_audit_log || (policy.airgap_enabled && policy.audit_log) {
            let audit = AuditLog::open_configured(policy.audit_log_path.as_deref()).map_err(|e| {
                let (code, public) = if e.starts_with("Ambiguous audit history") {
                    (
                        ErrorCode::ConfigError,
                        "Ambiguous audit history detected; migrate explicitly or configure a single audit_log_path.",
                    )
                } else {
                    (
                        ErrorCode::IoError,
                        "Failed to open audit log (check audit_log_path and permissions).",
                    )
                };
                LitError::structured(code, public, e, false)
            })?;
            audit
                .log_structured(
                    "AIRGAP_TRANSPORT",
                    &format!("allowed {:?}", transport_type),
                    Some(&sanitized),
                )
                .map_err(|e| {
                    LitError::structured(
                        ErrorCode::IoError,
                        "Failed to record audit log entry",
                        e,
                        false,
                    )
                })?;
        }
    } else if matches!(endpoint, TypedEndpoint::LitProtocol { .. }) {
        // Non-airgap: lit:// URLs are always constrained by NetworkValidator.
        let validator = NetworkValidator::from_config(policy.network_config());
        validator.validate_endpoint(endpoint).map_err(|e| {
            let is_audit_or_io = e.starts_with("Failed to ")
                || e.starts_with("Audit ")
                || e.starts_with("Ambiguous audit ")
                || e.starts_with("Timed out waiting for audit ");
            if is_audit_or_io {
                LitError::structured(
                    ErrorCode::IoError,
                    "Failed to record network audit log entry",
                    e,
                    false,
                )
            } else {
                let public = if e.contains("CIDR") {
                    "Invalid network policy CIDR configuration in ~/.litconfig".to_string()
                } else {
                    e.clone()
                };
                LitError::structured(ErrorCode::TransportDenied, public, e, false)
            }
        })?;
    }

    let normalized_path = match endpoint {
        TypedEndpoint::FileUrl {
            path, host: None, ..
        } => expand_tilde_string(path),
        TypedEndpoint::LocalPath { path }
        | TypedEndpoint::RemovableMedia { path }
        | TypedEndpoint::NetworkShare { path } => expand_tilde_string(path),
        _ => sanitized.clone(),
    };

    Ok(PolicyDecision {
        transport_type,
        normalized_path,
        sanitized_target: sanitized,
    })
}

/// Parse `raw_url` into a `TypedEndpoint` and enforce `policy`.
pub fn enforce_url_policy(
    raw_url: &str,
    policy: &EffectivePolicy,
) -> Result<(TypedEndpoint, PolicyDecision), LitError> {
    let endpoint = TypedEndpoint::parse(raw_url).map_err(|e| {
        let sanitized = sanitize_url_for_audit(raw_url);
        LitError::structured(
            ErrorCode::InvalidInput,
            format!("Invalid remote endpoint: {e}"),
            format!("Invalid remote endpoint '{sanitized}': {e}"),
            false,
        )
    })?;
    let decision = enforce_endpoint_policy(&endpoint, policy)?;
    Ok((endpoint, decision))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_all_endpoint_variants() {
        assert!(matches!(
            TypedEndpoint::parse("/tmp/repo").unwrap(),
            TypedEndpoint::LocalPath { .. }
        ));
        assert!(matches!(
            TypedEndpoint::parse("./relative/repo").unwrap(),
            TypedEndpoint::LocalPath { .. }
        ));
        assert!(matches!(
            TypedEndpoint::parse("/Volumes/USB/repo").unwrap(),
            TypedEndpoint::RemovableMedia { .. }
        ));
        assert!(matches!(
            TypedEndpoint::parse("/Volumes_other/repo").unwrap(),
            TypedEndpoint::LocalPath { .. }
        ));
        assert!(matches!(
            TypedEndpoint::parse("//server/share/repo").unwrap(),
            TypedEndpoint::NetworkShare { .. }
        ));
        assert!(matches!(
            TypedEndpoint::parse(r"\\server\share\repo").unwrap(),
            TypedEndpoint::NetworkShare { .. }
        ));
        assert!(matches!(
            TypedEndpoint::parse("file:///tmp/repo").unwrap(),
            TypedEndpoint::FileUrl { host: None, .. }
        ));
        assert!(matches!(
            TypedEndpoint::parse("file://fileserver/share/repo").unwrap(),
            TypedEndpoint::FileUrl { host: Some(_), .. }
        ));
        assert!(matches!(
            TypedEndpoint::parse("https://example.com:8443/org/repo").unwrap(),
            TypedEndpoint::Http {
                port: Some(8443),
                ..
            }
        ));
        assert!(matches!(
            TypedEndpoint::parse("ssh://user@host:2222/repo.lit").unwrap(),
            TypedEndpoint::Ssh {
                port: Some(2222),
                ..
            }
        ));
        assert!(matches!(
            TypedEndpoint::parse("git@github.com:org/repo.git").unwrap(),
            TypedEndpoint::ScpSsh { .. }
        ));
        // Spoofed `://` later in path must STILL parse as ScpSsh.
        assert!(matches!(
            TypedEndpoint::parse("git@evil.com:http://innocent/repo").unwrap(),
            TypedEndpoint::ScpSsh { .. }
        ));
        assert!(matches!(
            TypedEndpoint::parse("lit://192.168.1.100:9418/repo.lit").unwrap(),
            TypedEndpoint::LitProtocol {
                port: Some(9418),
                ..
            }
        ));
        assert!(matches!(
            TypedEndpoint::parse("lit://[::1]:9418/repo.lit").unwrap(),
            TypedEndpoint::LitProtocol {
                host,
                port: Some(9418),
                ..
            } if host == "::1"
        ));
        assert!(matches!(
            TypedEndpoint::parse("git+https://example.com/repo.git").unwrap(),
            TypedEndpoint::GitHttp { .. }
        ));
        assert!(matches!(
            TypedEndpoint::parse("git+ssh://git@example.com:22/repo.git").unwrap(),
            TypedEndpoint::GitSsh { port: Some(22), .. }
        ));
        assert!(matches!(
            TypedEndpoint::parse("ftp://example.com/repo").unwrap(),
            TypedEndpoint::Ftp { .. }
        ));
        assert!(matches!(
            TypedEndpoint::parse("git://example.com/repo").unwrap(),
            TypedEndpoint::Other { .. }
        ));
    }

    #[test]
    fn parses_scp_ipv6() {
        let ep = TypedEndpoint::parse("alice@[::1]:repos/app.lit").unwrap();
        assert_eq!(
            ep,
            TypedEndpoint::ScpSsh {
                user: Some("alice".into()),
                host: "::1".into(),
                path: "repos/app.lit".into(),
                raw: "alice@[::1]:repos/app.lit".into(),
            }
        );
    }

    #[test]
    fn component_prefix_blocks_sibling_and_traversal() {
        assert!(path_has_prefix_components(
            "/Volumes/SAFE/repo",
            "/Volumes/SAFE"
        ));
        assert!(!path_has_prefix_components(
            "/Volumes/SAFE2/repo",
            "/Volumes/SAFE"
        ));
        assert!(!path_has_prefix_components(
            "/Volumes/SAFE/../SECRET/repo",
            "/Volumes/SAFE"
        ));
        assert!(share_has_prefix_components(
            r"\\server\allowed\repo",
            "//server/allowed"
        ));
        assert!(!share_has_prefix_components(
            "//server/allowed2/repo",
            "//server/allowed"
        ));
        assert!(!share_has_prefix_components(
            "//server/allowed/../secret/repo",
            "//server/allowed"
        ));
    }

    #[test]
    fn parses_scp_with_at_in_path() {
        let ep = TypedEndpoint::parse("user@host:a@b/repo.lit").unwrap();
        assert_eq!(
            ep,
            TypedEndpoint::ScpSsh {
                user: Some("user".into()),
                host: "host".into(),
                path: "a@b/repo.lit".into(),
                raw: "user@host:a@b/repo.lit".into(),
            }
        );
    }

    #[test]
    fn rejects_file_url_credentials_and_sanitizes_scp_query() {
        assert!(TypedEndpoint::parse("file://alice:secret@host/repo").is_err());
        let file_sanitized = sanitize_url_for_audit("file://alice:secret@host/repo?token=xyz#frag");
        assert!(!file_sanitized.contains("secret"));
        assert!(!file_sanitized.contains("xyz"));
        assert!(!file_sanitized.contains("frag"));

        let scp_sanitized = sanitize_url_for_audit("alice@host:org/repo?token=xyz#frag");
        assert!(!scp_sanitized.contains("alice"));
        assert!(!scp_sanitized.contains("xyz"));
        assert!(!scp_sanitized.contains("frag"));
    }

    #[test]
    fn sanitizes_credentials_and_query_strings() {
        let s = sanitize_url_for_audit("https://alice:supersecret@example.com/repo?token=xyz#frag");
        assert!(!s.contains("supersecret"));
        assert!(!s.contains("xyz"));
        assert!(!s.contains("frag"));
        assert!(s.contains("<redacted>@example.com/repo"));

        let scp = sanitize_url_for_audit("secretuser@host.example:repo.lit");
        assert!(!scp.contains("secretuser"));
        assert!(scp.contains("<redacted>@host.example:repo.lit"));
    }

    #[test]
    fn airgap_blocks_scp_ssh_and_remote_file() {
        let airgap = AirgapConfig {
            enabled: true,
            audit_log: false,
            ..Default::default()
        };
        let trusted = TrustedPolicy {
            audit_log: false,
            ..Default::default()
        };
        let network = NetworkConfig {
            audit_log: false,
            ..Default::default()
        };
        let policy = EffectivePolicy::from_parts(&trusted, &airgap, &network);
        for url in [
            "git@github.com:org/repo.git",
            "user@host:a@b/repo.git",
            "/Volumes/user@host:repo",
            "//server/user@host:repo",
            "git@evil.com:file:///local/path",
            "ssh://git@github.com/org/repo.git",
            "git+https://github.com/org/repo.git",
            "lit://192.168.1.1:9418/repo",
            "ftp://example.com/repo",
            "git://example.com/repo",
        ] {
            let ep = TypedEndpoint::parse(url).unwrap();
            let err = enforce_endpoint_policy(&ep, &policy).unwrap_err();
            assert_eq!(err.error_code(), "TRANSPORT_DENIED", "for {url}");
            assert!(err.user_message().contains("AIRGAP"), "for {url}");
        }
        // `file://` URLs with `@` in the path are local file URLs (never dispatched as SSH).
        let local_file = TypedEndpoint::parse("file:///user@host:repo").unwrap();
        let decision = enforce_endpoint_policy(&local_file, &policy).unwrap();
        assert_eq!(decision.transport_type, TransportType::FileProtocol);
    }
}
