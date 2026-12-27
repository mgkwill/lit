use crate::config::{LitConfig, TrustedPolicy};
use crate::core::refs::find_repo_root;
use crate::errors::{ErrorCode, LitError};
use std::path::{Component, Path, PathBuf};

/// Authenticated identity for server/MCP/broker calls.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Principal {
    pub id: String,
    pub read_only: bool,
}

/// Explicit, CWD-free repository execution context.
///
/// Parallel server requests construct one `RepoContext` per authorized repository
/// without mutating process-wide working directory or environment variables.
#[derive(Debug, Clone)]
pub struct RepoContext {
    /// Canonical repository working-tree root.
    pub root: PathBuf,
    /// Repository metadata directory (`<root>/.lit`).
    pub meta_root: PathBuf,
    /// Invocation directory relative to `root` (empty when invoked at root or via server).
    pub invocation_prefix: PathBuf,
    /// Merged repository preferences (CLI/env > repo-local > user-global > defaults).
    pub config: LitConfig,
    /// Operator-controlled policy (monotonically tightened; repo config cannot weaken it).
    pub policy: TrustedPolicy,
    /// Optional authenticated principal for remote/server invocations.
    pub principal: Option<Principal>,
}

impl RepoContext {
    /// Discover the repository from the current working directory.
    pub fn discover() -> Result<Self, LitError> {
        let raw_root = find_repo_root().map_err(|msg| {
            let code = if msg.contains("Unsupported Lit repository format") {
                ErrorCode::RepoCorrupt
            } else {
                ErrorCode::RepoNotFound
            };
            LitError::repository_with_code(code, msg)
        })?;
        let root = std::fs::canonicalize(&raw_root).unwrap_or(raw_root);
        let raw_cwd = std::env::current_dir()
            .map_err(|e| LitError::io(format!("Failed to read current directory: {e}")))?;
        let cwd = std::fs::canonicalize(&raw_cwd).unwrap_or(raw_cwd);
        let invocation_prefix = cwd
            .strip_prefix(&root)
            .map(Path::to_path_buf)
            .unwrap_or_default();
        let (config, policy) = LitConfig::load_with_policy(Some(&root))?;
        Ok(Self {
            meta_root: root.join(".lit"),
            root,
            invocation_prefix,
            config,
            policy,
            principal: None,
        })
    }

    /// Construct an explicit context targeting `repo_root` without consulting process CWD.
    pub fn at(repo_root: impl AsRef<Path>) -> Result<Self, LitError> {
        let raw_root = repo_root.as_ref();
        let root = std::fs::canonicalize(raw_root).unwrap_or_else(|_| raw_root.to_path_buf());
        if !crate::core::refs::is_lit_repo(&root) {
            return Err(LitError::repository_with_code(
                ErrorCode::RepoNotFound,
                "Not a Lit repository",
            ));
        }
        crate::core::repository_format::require_supported(&root)
            .map_err(|msg| LitError::repository_with_code(ErrorCode::RepoCorrupt, msg))?;
        let (config, policy) = LitConfig::load_with_policy(Some(&root))?;
        Ok(Self {
            meta_root: root.join(".lit"),
            root,
            invocation_prefix: PathBuf::new(),
            config,
            policy,
            principal: None,
        })
    }

    /// Attach an authenticated principal to this context.
    pub fn with_principal(mut self, principal: Principal) -> Self {
        self.principal = Some(principal);
        self
    }

    /// Resolve a user-supplied path relative to this context's invocation prefix,
    /// without consulting `std::env::current_dir()`.
    ///
    /// Returns an error if the resolved path escapes `self.root`.
    pub fn resolve_path(&self, raw: &str) -> Result<PathBuf, LitError> {
        let input = Path::new(raw);
        let candidate = if input.is_absolute() {
            input.to_path_buf()
        } else {
            self.root.join(&self.invocation_prefix).join(input)
        };
        let normalized = normalize_lexical(&candidate);
        if !normalized.starts_with(&self.root) {
            return Err(LitError::with_code(
                ErrorCode::InvalidInput,
                "Path escapes repository root",
            ));
        }
        // Check symlink escape and .lit metadata exclusion via nearest existing ancestor canonicalization.
        let mut probe = normalized.as_path();
        loop {
            if probe.exists() || std::fs::symlink_metadata(probe).is_ok() {
                let canon = std::fs::canonicalize(probe).map_err(|e| {
                    LitError::structured(
                        ErrorCode::InvalidInput,
                        "Path cannot be resolved safely",
                        format!("Failed to canonicalize {}: {e}", probe.display()),
                        false,
                    )
                })?;
                if !canon.starts_with(&self.root) {
                    return Err(LitError::with_code(
                        ErrorCode::InvalidInput,
                        "Path resolves outside repository root",
                    ));
                }
                if canon.starts_with(&self.meta_root) {
                    return Err(LitError::with_code(
                        ErrorCode::InvalidInput,
                        "Path resolves inside repository metadata directory",
                    ));
                }
                break;
            }
            match probe.parent() {
                Some(parent) if parent != probe => probe = parent,
                _ => break,
            }
        }
        if normalized.starts_with(&self.meta_root) {
            return Err(LitError::with_code(
                ErrorCode::InvalidInput,
                "Path resolves inside repository metadata directory",
            ));
        }
        Ok(normalized)
    }
}

fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn resolves_paths_without_mutating_cwd_and_rejects_escape() {
        let dir = TempDir::new().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        std::fs::create_dir_all(root.join(".lit/objects")).unwrap();
        std::fs::create_dir_all(root.join("sub")).unwrap();

        let mut ctx = RepoContext::at(&root).unwrap();
        ctx.invocation_prefix = PathBuf::from("sub");

        assert_eq!(ctx.resolve_path("a.txt").unwrap(), root.join("sub/a.txt"));
        assert_eq!(ctx.resolve_path("../b.txt").unwrap(), root.join("b.txt"));
        assert!(ctx.resolve_path("../../etc/passwd").is_err());
    }
}
