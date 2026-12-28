/// Centralized Error Types for Lit
/// Provides sanitized public error messages that don't leak sensitive information
/// and machine-readable error codes for agentic consumption
use std::fmt;
use std::io;

/// Machine-readable error codes for structured output
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorCode {
    RepoNotFound,
    RepoCorrupt,
    RefNotFound,
    RefConflict,
    MergeConflict,
    IndexLocked,
    AuthFailed,
    TransportDenied,
    SandboxUnavailable,
    CryptoError,
    ObjectNotFound,
    InvalidInput,
    NotImplemented,
    IoError,
    ConfigError,
    GeneralError,
}

impl ErrorCode {
    pub fn as_str(&self) -> &'static str {
        match self {
            ErrorCode::RepoNotFound => "REPO_NOT_FOUND",
            ErrorCode::RepoCorrupt => "REPO_CORRUPT",
            ErrorCode::RefNotFound => "REF_NOT_FOUND",
            ErrorCode::RefConflict => "REF_CONFLICT",
            ErrorCode::MergeConflict => "MERGE_CONFLICT",
            ErrorCode::IndexLocked => "INDEX_LOCKED",
            ErrorCode::AuthFailed => "AUTH_FAILED",
            ErrorCode::TransportDenied => "TRANSPORT_DENIED",
            ErrorCode::SandboxUnavailable => "SANDBOX_UNAVAILABLE",
            ErrorCode::CryptoError => "CRYPTO_ERROR",
            ErrorCode::ObjectNotFound => "OBJECT_NOT_FOUND",
            ErrorCode::InvalidInput => "INVALID_INPUT",
            ErrorCode::NotImplemented => "NOT_IMPLEMENTED",
            ErrorCode::IoError => "IO_ERROR",
            ErrorCode::ConfigError => "CONFIG_ERROR",
            ErrorCode::GeneralError => "GENERAL_ERROR",
        }
    }
}

/// Main error type for Lit operations
#[derive(Debug)]
pub enum LitError {
    /// Encryption-related errors (passphrase, key derivation, etc.)
    Encryption(String),
    /// I/O errors (file read/write)
    IO(String),
    /// Configuration errors
    Config(String),
    /// Network-related errors
    Network(String),
    /// Required sandbox controls could not be initialized
    SandboxUnavailable(String),
    /// Repository structure errors
    Repository(String),
    /// Git object errors
    Object(String),
    /// Index errors
    Index(String),
    /// Structured error carrying an explicit machine-readable code, safe public message,
    /// internal diagnostic detail, and retryability hint.
    Structured {
        code: ErrorCode,
        public_message: String,
        internal_message: String,
        retryable: bool,
    },
    /// General errors
    General(String),
}

impl LitError {
    /// Construct a structured error where `public_message` is explicitly safe to show.
    pub fn with_code(code: ErrorCode, public_message: impl Into<String>) -> Self {
        let msg = public_message.into();
        LitError::Structured {
            code,
            public_message: msg.clone(),
            internal_message: msg,
            retryable: false,
        }
    }

    /// Construct a structured error with distinct safe public message and internal diagnostic detail.
    pub fn structured(
        code: ErrorCode,
        public_message: impl Into<String>,
        internal_message: impl Into<String>,
        retryable: bool,
    ) -> Self {
        LitError::Structured {
            code,
            public_message: public_message.into(),
            internal_message: internal_message.into(),
            retryable,
        }
    }

    /// Create a repository error with an explicit `ErrorCode`.
    pub fn repository_with_code(code: ErrorCode, internal_msg: impl Into<String>) -> Self {
        let msg = internal_msg.into();
        LitError::Structured {
            code,
            public_message: msg.clone(),
            internal_message: msg,
            retryable: false,
        }
    }

    /// Create an encryption error with detailed internal message
    pub fn encryption(internal_msg: impl Into<String>) -> Self {
        LitError::Encryption(internal_msg.into())
    }

    /// Create an I/O error with detailed internal message
    pub fn io(internal_msg: impl Into<String>) -> Self {
        LitError::IO(internal_msg.into())
    }

    /// Create a config error with detailed internal message
    pub fn config(internal_msg: impl Into<String>) -> Self {
        LitError::Config(internal_msg.into())
    }

    /// Create a network error with detailed internal message
    pub fn network(internal_msg: impl Into<String>) -> Self {
        LitError::Network(internal_msg.into())
    }

    /// Create a repository error with detailed internal message
    pub fn repository(internal_msg: impl Into<String>) -> Self {
        LitError::Repository(internal_msg.into())
    }

    /// Create an object error with detailed internal message
    pub fn object(internal_msg: impl Into<String>) -> Self {
        LitError::Object(internal_msg.into())
    }

    /// Create an index error with detailed internal message
    pub fn index(internal_msg: impl Into<String>) -> Self {
        LitError::Index(internal_msg.into())
    }

    /// Create a general error with detailed internal message
    pub fn general(internal_msg: impl Into<String>) -> Self {
        LitError::General(internal_msg.into())
    }

    /// Whether a caller may safely retry the failed operation without changing inputs.
    pub fn is_retryable(&self) -> bool {
        match self {
            LitError::Structured { retryable, .. } => *retryable,
            _ => self.error_code() == ErrorCode::IndexLocked.as_str(),
        }
    }

    /// Get the internal detailed error message (for logging only)
    pub fn internal_message(&self) -> &str {
        match self {
            LitError::Encryption(msg)
            | LitError::IO(msg)
            | LitError::Config(msg)
            | LitError::Network(msg)
            | LitError::SandboxUnavailable(msg)
            | LitError::Repository(msg)
            | LitError::Object(msg)
            | LitError::Index(msg)
            | LitError::General(msg) => msg,
            LitError::Structured {
                internal_message, ..
            } => internal_message,
        }
    }

    /// Machine-readable error code for structured output
    pub fn error_code(&self) -> &'static str {
        match self {
            LitError::Structured { code, .. } => code.as_str(),
            LitError::Encryption(_) => ErrorCode::CryptoError.as_str(),
            LitError::IO(_) => ErrorCode::IoError.as_str(),
            LitError::Config(_) => ErrorCode::ConfigError.as_str(),
            LitError::Network(_) => ErrorCode::TransportDenied.as_str(),
            LitError::SandboxUnavailable(_) => ErrorCode::SandboxUnavailable.as_str(),
            LitError::Repository(msg) => {
                if msg.contains("not found")
                    || msg.contains("No .lit directory")
                    || msg.contains("find_repo_root")
                {
                    ErrorCode::RepoNotFound.as_str()
                } else {
                    ErrorCode::RepoCorrupt.as_str()
                }
            }
            LitError::Object(msg) => {
                if msg.contains("not found") || msg.contains("No such") {
                    ErrorCode::ObjectNotFound.as_str()
                } else {
                    ErrorCode::GeneralError.as_str()
                }
            }
            LitError::Index(msg) => {
                if msg.contains("locked") {
                    ErrorCode::IndexLocked.as_str()
                } else {
                    ErrorCode::GeneralError.as_str()
                }
            }
            LitError::General(msg) => {
                if msg.contains("not yet implemented") || msg.contains("not yet fully implemented")
                {
                    ErrorCode::NotImplemented.as_str()
                } else if msg.contains("not found") || msg.contains("Not found") {
                    ErrorCode::RefNotFound.as_str()
                } else if msg.contains("Ref conflict") || msg.contains("non-fast-forward") {
                    ErrorCode::RefConflict.as_str()
                } else if msg.contains("Merge conflict") {
                    ErrorCode::MergeConflict.as_str()
                } else if msg.contains("Unauthorized") || msg.contains("Authentication failed") {
                    ErrorCode::AuthFailed.as_str()
                } else if msg.contains("Index is locked") || msg.contains("Lock repository writes")
                {
                    ErrorCode::IndexLocked.as_str()
                } else {
                    ErrorCode::GeneralError.as_str()
                }
            }
        }
    }

    /// User-facing error message (safe to display).
    ///
    /// Structured errors return their explicitly curated `public_message`.
    /// Legacy string variants pass through lightweight secret/credential redaction
    /// while preserving actionable relative diagnostics expected by existing CLI callers.
    pub fn user_message(&self) -> std::borrow::Cow<'_, str> {
        let raw = match self {
            LitError::Structured { public_message, .. } => public_message.as_str(),
            other => other.internal_message(),
        };
        redact_sensitive_text(raw)
    }

    /// Actionable suggestions for agents to resolve the error
    pub fn suggestions(&self) -> Vec<&'static str> {
        match self.error_code() {
            "REPO_NOT_FOUND" => vec![
                "Run 'lit init' to create a repository",
                "Check that you are in the correct directory",
            ],
            "OBJECT_NOT_FOUND" => vec![
                "Verify the object hash is correct",
                "Run 'lit verify' to check repository integrity",
            ],
            "TRANSPORT_DENIED" => vec![
                "Check remote URL configuration with 'lit remote list'",
                "Verify network/airgap settings with 'lit config show'",
            ],
            "CRYPTO_ERROR" => vec![
                "Verify passphrase is correct",
                "Check encryption configuration",
            ],
            "AUTH_FAILED" => vec![
                "Check credentials or bearer token configuration",
                "Avoid embedding credentials in remote URLs",
            ],
            "INDEX_LOCKED" => vec![
                "Wait for the concurrent writer to finish and retry",
                "After a crash, inspect active journals with 'lit verify'",
            ],
            "REF_CONFLICT" => vec![
                "Fetch the latest remote ref before retrying",
                "Use conditional update or merge changes first",
            ],
            "NOT_IMPLEMENTED" => vec!["This feature is planned for a future release"],
            _ => vec![],
        }
    }

    /// Log detailed error to secure log file (not stdout/stderr)
    pub fn log_detailed(&self) {
        if std::env::var("LIT_DEBUG").is_ok() {
            let log_path = get_secure_log_path();
            if let Ok(path) = log_path {
                use std::fs::OpenOptions;
                use std::io::Write;

                let timestamp = chrono::Local::now().format("%Y-%m-%d %H:%M:%S");
                let log_entry = format!(
                    "[{}] {} ({}): {}\n",
                    timestamp,
                    self,
                    self.error_code(),
                    self.internal_message()
                );

                if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(path) {
                    let _ = file.write_all(log_entry.as_bytes());
                }
            }
        }
    }
}

/// Display implementation shows sanitized error messages
/// SECURITY: Does not expose file paths, internal state, or detailed errors
impl fmt::Display for LitError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            LitError::Encryption(_) => write!(f, "Encryption operation failed"),
            LitError::IO(_) => write!(f, "I/O operation failed"),
            LitError::Config(_) => write!(f, "Configuration error"),
            LitError::Network(_) => write!(f, "Network operation failed"),
            LitError::SandboxUnavailable(_) => {
                write!(f, "Required sandbox isolation is unavailable")
            }
            LitError::Repository(_) => write!(f, "Repository operation failed"),
            LitError::Object(_) => write!(f, "Object operation failed"),
            LitError::Index(_) => write!(f, "Index operation failed"),
            LitError::Structured { public_message, .. } => write!(f, "{public_message}"),
            LitError::General(_) => write!(f, "Operation failed"),
        }
    }
}

impl std::error::Error for LitError {}

impl From<io::Error> for LitError {
    fn from(err: io::Error) -> Self {
        LitError::IO(err.to_string())
    }
}

impl From<String> for LitError {
    fn from(msg: String) -> Self {
        LitError::General(msg)
    }
}

impl From<&str> for LitError {
    fn from(msg: &str) -> Self {
        LitError::General(msg.to_string())
    }
}

fn get_secure_log_path() -> Result<std::path::PathBuf, String> {
    let home = dirs::home_dir().ok_or("Could not determine home directory")?;
    let log_dir = home.join(".lit").join("logs");

    std::fs::create_dir_all(&log_dir)
        .map_err(|e| format!("Failed to create log directory: {}", e))?;

    let log_file = log_dir.join("debug.log");

    #[cfg(unix)]
    {
        use std::fs::OpenOptions;
        use std::os::unix::fs::PermissionsExt;

        if !log_file.exists() {
            OpenOptions::new()
                .create(true)
                .truncate(false)
                .write(true)
                .open(&log_file)
                .ok();
        }

        if let Ok(metadata) = std::fs::metadata(&log_file) {
            let mut perms = metadata.permissions();
            perms.set_mode(0o600);
            std::fs::set_permissions(&log_file, perms).ok();
        }
    }

    Ok(log_file)
}

/// Redact embedded bearer tokens, URL userinfo/query/fragment, and key=value secrets
/// from legacy error strings while preserving file paths and diagnostic context.
fn redact_sensitive_text(raw: &str) -> std::borrow::Cow<'_, str> {
    let lower = raw.to_ascii_lowercase();
    let needs_scan = raw.contains("://")
        || lower.contains("bearer ")
        || lower.contains("password=")
        || lower.contains("passphrase=")
        || lower.contains("token=")
        || lower.contains("secret=")
        || lower.contains("authorization:");
    if !needs_scan {
        return std::borrow::Cow::Borrowed(raw);
    }

    let mut out = String::with_capacity(raw.len());
    let mut i = 0;
    let bytes = raw.as_bytes();
    while i < bytes.len() {
        // Redact `scheme://user:pass@host/path?query#frag`
        if let Some(rel) = raw[i..].find("://") {
            let scheme_pos = i + rel;
            let token_start = raw[i..scheme_pos]
                .rfind([' ', '\t', '\n', '"', '\'', '(', '=', ','])
                .map(|p| i + p + 1)
                .unwrap_or(i);
            let url_end = raw[scheme_pos + 3..]
                .find([' ', '\t', '\n', '"', '\'', ')', ','])
                .map(|p| scheme_pos + 3 + p)
                .unwrap_or(raw.len());
            out.push_str(&raw[i..token_start]);
            out.push_str(&crate::network::endpoint::sanitize_url_for_audit(
                &raw[token_start..url_end],
            ));
            i = url_end;
            continue;
        }
        out.push_str(&raw[i..]);
        break;
    }

    // Redact Bearer tokens and common secret assignments (`password=...`, `token=...`, etc.).
    let mut redacted = out;
    for marker in [
        "Bearer ",
        "bearer ",
        "password=",
        "PASSWORD=",
        "passphrase=",
        "PASSPHRASE=",
        "token=",
        "TOKEN=",
        "secret=",
        "SECRET=",
    ] {
        let mut search_from = 0;
        while let Some(pos) = redacted[search_from..].find(marker) {
            let val_start = search_from + pos + marker.len();
            let val_end = redacted[val_start..]
                .find([' ', '\t', '\n', '\r', '"', '\'', ')', ',', ';', '&'])
                .map(|p| val_start + p)
                .unwrap_or(redacted.len());
            if val_end > val_start && &redacted[val_start..val_end] != "<redacted>" {
                redacted.replace_range(val_start..val_end, "<redacted>");
                search_from = val_start + "<redacted>".len();
            } else {
                search_from = val_start;
            }
        }
    }
    std::borrow::Cow::Owned(redacted)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_error_display_sanitization() {
        let err = LitError::encryption("Detailed: failed to decrypt /home/user/secret/file.txt");
        assert_eq!(err.to_string(), "Encryption operation failed");
        assert!(!err.to_string().contains("/home"));
        assert!(!err.to_string().contains("secret"));
    }

    #[test]
    fn test_internal_message_access() {
        let err = LitError::io("Failed to read /etc/shadow");
        assert_eq!(err.internal_message(), "Failed to read /etc/shadow");
    }

    #[test]
    fn test_error_conversion() {
        let io_err = io::Error::new(io::ErrorKind::NotFound, "file not found");
        let lit_err: LitError = io_err.into();
        assert_eq!(lit_err.to_string(), "I/O operation failed");
    }

    #[test]
    fn test_structured_error_separates_public_and_internal() {
        let err = LitError::structured(
            ErrorCode::AuthFailed,
            "Authentication failed",
            "token abc123 rejected at /etc/lit/secret",
            false,
        );
        assert_eq!(err.error_code(), "AUTH_FAILED");
        assert_eq!(err.user_message(), "Authentication failed");
        assert!(!err.user_message().contains("abc123"));
        assert!(err.internal_message().contains("abc123"));
    }
}
