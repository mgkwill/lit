//! Glob-aware `.litignore` matcher shared by `status`, `add`, `snapshot`, and `search`.
//!
//! Supported syntax:
//! - Blank lines and `#` comments (escape with `\#` for literal `#`)
//! - Negation rules prefixed with `!` (last matching rule wins)
//! - Directory-only rules with trailing `/` (e.g. `build/`)
//! - Root-anchored rules with leading `/` or containing an internal `/` (e.g. `/foo.log`, `docs/*.tmp`)
//! - Glob wildcards: `*` (non-separator), `**` (including across `/`), `?`, and character classes `[abc]` / `[!abc]`
//! - Bare names without `/` match at any directory depth (e.g. `*.log`, `build`, `temp`)

use regex::Regex;
use std::collections::HashSet;
use std::fs;
use std::path::Path;

/// Default directory names skipped by `status` (preserved for home-dir-as-repo safety).
pub const DEFAULT_STATUS_IGNORE_DIRS: &[&str] = &[
    // VCS / build
    "target",
    "node_modules",
    "venv",
    "__pycache__",
    "dist",
    "out",
    "bin",
    "obj",
    // Toolchain caches
    ".cargo",
    ".rustup",
    ".npm",
    ".nvm",
    ".pyenv",
    ".conda",
    ".local",
    ".cache",
    ".thumbnails",
    // OS user-profile directories (home-dir-as-repo safety)
    "AppData",
    "Application Data",
    "Library",
    "Caches",
    // Cloud sync
    "OneDrive",
    "Dropbox",
    "Google Drive",
    // Windows user folders
    "Documents",
    "Downloads",
    "Desktop",
    "Music",
    "Pictures",
    "Videos",
    "Contacts",
    "Favorites",
    "Links",
    "Saved Games",
    "Searches",
    "3D Objects",
    "scoop",
];

/// Default directory names skipped by `snapshot` and `search`.
pub const DEFAULT_CONTENT_IGNORE_DIRS: &[&str] = &["target", "node_modules"];

#[derive(Debug, Clone)]
struct IgnoreRule {
    regex: Regex,
    negated: bool,
    dir_only: bool,
}

/// Compiled ignore rule set loaded from `.litignore` and optional default directory names.
#[derive(Debug, Clone)]
pub struct IgnoreMatcher {
    rules: Vec<IgnoreRule>,
    default_dirs: HashSet<String>,
    skip_hidden: bool,
    has_negations: bool,
}

impl Default for IgnoreMatcher {
    fn default() -> Self {
        Self {
            rules: Vec::new(),
            default_dirs: HashSet::new(),
            skip_hidden: true,
            has_negations: false,
        }
    }
}

const MAX_IGNORE_FILE_BYTES: u64 = 4 * 1024 * 1024;

fn read_ignore_file_nonblocking(path: &Path) -> Result<Option<String>, String> {
    use std::io::{ErrorKind, Read};
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("Cannot inspect .litignore: {e}")),
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err("Refusing non-regular .litignore".to_string());
    }
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = opts
        .open(path)
        .map_err(|e| format!("Cannot open .litignore: {e}"))?;
    let fmeta = file
        .metadata()
        .map_err(|e| format!("Cannot inspect .litignore: {e}"))?;
    if !fmeta.file_type().is_file() {
        return Err("Refusing non-regular .litignore".to_string());
    }
    let mut buf = Vec::new();
    file.take(MAX_IGNORE_FILE_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("Cannot read .litignore: {e}"))?;
    if buf.len() as u64 > MAX_IGNORE_FILE_BYTES {
        return Err(".litignore exceeds maximum size".to_string());
    }
    String::from_utf8(buf)
        .map(Some)
        .map_err(|e| format!("Invalid UTF-8 in .litignore: {e}"))
}

impl IgnoreMatcher {
    /// Load `.litignore` from `repo_root` (if present). Missing, non-regular, or unreadable
    /// files yield an empty rule set without blocking on FIFOs/devices/sockets.
    pub fn load(repo_root: &Path) -> Self {
        let path = repo_root.join(".litignore");
        match read_ignore_file_nonblocking(&path) {
            Ok(Some(content)) => Self::from_patterns(&content),
            Ok(None) | Err(_) => Self::default(),
        }
    }

    /// Strict loader for bounded server entrypoints (REST/MCP): rejects symlinks,
    /// FIFOs, sockets, devices, oversized, and non-UTF-8 `.litignore` files.
    pub fn load_strict_regular(repo_root: &Path) -> Result<Self, String> {
        let path = repo_root.join(".litignore");
        match read_ignore_file_nonblocking(&path)? {
            Some(content) => Ok(Self::from_patterns(&content)),
            None => Ok(Self::default()),
        }
    }

    /// Compile rules from raw `.litignore` file text.
    pub fn from_patterns(content: &str) -> Self {
        let mut rules = Vec::new();
        let mut has_negations = false;
        for raw_line in content.lines() {
            if let Some(rule) = compile_rule(raw_line) {
                has_negations |= rule.negated;
                rules.push(rule);
            }
        }
        Self {
            rules,
            default_dirs: HashSet::new(),
            skip_hidden: true,
            has_negations,
        }
    }

    /// Add built-in default directory names (overridable by `!` negation rules in `.litignore`).
    pub fn with_default_dirs(mut self, dirs: &[&str]) -> Self {
        for &dir in dirs {
            self.default_dirs.insert(dir.to_string());
        }
        self
    }

    /// Convenience helper for `status` default directory ignores.
    pub fn with_default_status_dirs(self) -> Self {
        self.with_default_dirs(DEFAULT_STATUS_IGNORE_DIRS)
    }

    /// Convenience helper for `snapshot` and `search` default directory ignores.
    pub fn with_default_content_dirs(self) -> Self {
        self.with_default_dirs(DEFAULT_CONTENT_IGNORE_DIRS)
    }

    /// Check whether a repository-relative forward-slash path is ignored.
    pub fn is_ignored(&self, rel_path: &str, is_dir: bool) -> bool {
        let path = rel_path.replace('\\', "/");
        let path = path.trim_start_matches("./").trim_matches('/');
        if path.is_empty() {
            return false;
        }

        // Always protect VCS metadata directories.
        if path
            .split('/')
            .any(|seg| seg.eq_ignore_ascii_case(".lit") || seg.eq_ignore_ascii_case(".git"))
        {
            return true;
        }

        let mut ignored = false;

        if self.skip_hidden && path.split('/').any(|seg| seg.starts_with('.')) {
            ignored = true;
        } else if !self.default_dirs.is_empty() {
            let dir_segments = if is_dir {
                path.split('/').collect::<Vec<_>>()
            } else {
                let mut parts: Vec<&str> = path.split('/').collect();
                parts.pop();
                parts
            };
            if dir_segments
                .iter()
                .any(|seg| self.default_dirs.contains(*seg))
            {
                ignored = true;
            }
        }

        // Evaluate `.litignore` rules in order; last matching rule wins.
        // Also check parent directory prefixes for directory rules (so `build/` ignores `build/a.o`).
        for rule in &self.rules {
            if rule.dir_only {
                let matched = (is_dir && rule.regex.is_match(path))
                    || ancestor_prefixes(path).any(|prefix| rule.regex.is_match(prefix));
                if matched {
                    ignored = !rule.negated;
                }
            } else if rule.regex.is_match(path) {
                ignored = !rule.negated;
            } else if !rule.negated && ancestor_prefixes(path).any(|p| rule.regex.is_match(p)) {
                ignored = true;
            }
        }

        ignored
    }

    /// Return `true` if a directory can safely be pruned during traversal.
    ///
    /// Never prunes a directory (other than `.lit` / `.git`) when `.litignore` contains
    /// negation rules that could re-include a descendant inside it.
    pub fn should_prune_dir(&self, rel_path: &str) -> bool {
        let path = rel_path.replace('\\', "/");
        let path = path.trim_start_matches("./").trim_matches('/');
        if path.is_empty() {
            return false;
        }
        if path
            .split('/')
            .any(|seg| seg.eq_ignore_ascii_case(".lit") || seg.eq_ignore_ascii_case(".git"))
        {
            return true;
        }
        if self.has_negations {
            return false;
        }
        self.is_ignored(path, true)
    }
}

fn ancestor_prefixes(path: &str) -> impl Iterator<Item = &str> {
    path.match_indices('/').map(move |(idx, _)| &path[..idx])
}

fn compile_rule(raw_line: &str) -> Option<IgnoreRule> {
    // Strip trailing CR and unescaped trailing spaces.
    let mut line = raw_line.trim_end_matches('\r');
    while line.ends_with(' ') && !line.ends_with("\\ ") {
        line = &line[..line.len() - 1];
    }
    let line = line.trim_start();
    if line.is_empty() || line.starts_with('#') {
        return None;
    }

    let (negated, mut pattern) = if let Some(rest) = line.strip_prefix('!') {
        (true, rest)
    } else if let Some(rest) = line
        .strip_prefix("\\#")
        .or_else(|| line.strip_prefix("\\!"))
    {
        (false, rest)
    } else {
        (false, line)
    };

    if pattern.is_empty() {
        return None;
    }

    let dir_only = pattern.ends_with('/');
    while pattern.ends_with('/') {
        pattern = &pattern[..pattern.len() - 1];
    }
    if pattern.is_empty() {
        return None;
    }

    let anchored = if let Some(rest) = pattern.strip_prefix('/') {
        pattern = rest;
        true
    } else {
        pattern.contains('/')
    };

    let regex_str = glob_to_regex(pattern, anchored);
    let regex = Regex::new(&regex_str).ok()?;
    Some(IgnoreRule {
        regex,
        negated,
        dir_only,
    })
}

fn glob_to_regex(pattern: &str, anchored: bool) -> String {
    let mut out = String::with_capacity(pattern.len() * 2 + 12);
    out.push('^');
    if !anchored {
        out.push_str("(?:.*/)?");
    }

    let chars: Vec<char> = pattern.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        match chars[i] {
            '\\' => {
                if i + 1 < chars.len() {
                    out.push_str(&regex::escape(&chars[i + 1].to_string()));
                    i += 2;
                } else {
                    out.push_str("\\\\");
                    i += 1;
                }
            }
            '*' => {
                if i + 1 < chars.len() && chars[i + 1] == '*' {
                    // Consume consecutive stars.
                    while i + 1 < chars.len() && chars[i + 1] == '*' {
                        i += 1;
                    }
                    if i + 1 < chars.len() && chars[i + 1] == '/' {
                        out.push_str("(?:.*/)?");
                        i += 2;
                    } else {
                        out.push_str(".*");
                        i += 1;
                    }
                } else {
                    out.push_str("[^/]*");
                    i += 1;
                }
            }
            '?' => {
                out.push_str("[^/]");
                i += 1;
            }
            '[' => {
                if let Some(close) = find_char_class_end(&chars, i + 1) {
                    out.push('[');
                    let mut j = i + 1;
                    if j < close && (chars[j] == '!' || chars[j] == '^') {
                        out.push('^');
                        j += 1;
                    }
                    while j < close {
                        if chars[j] == '\\' && j + 1 < close {
                            out.push('\\');
                            out.push(chars[j + 1]);
                            j += 2;
                        } else {
                            out.push(chars[j]);
                            j += 1;
                        }
                    }
                    out.push(']');
                    i = close + 1;
                } else {
                    out.push_str("\\[");
                    i += 1;
                }
            }
            c => {
                out.push_str(&regex::escape(&c.to_string()));
                i += 1;
            }
        }
    }

    out.push('$');
    out
}

fn find_char_class_end(chars: &[char], start: usize) -> Option<usize> {
    let mut j = start;
    if j < chars.len() && (chars[j] == '!' || chars[j] == '^') {
        j += 1;
    }
    if j < chars.len() && chars[j] == ']' {
        j += 1;
    }
    while j < chars.len() {
        if chars[j] == '\\' {
            j += 2;
            continue;
        }
        if chars[j] == ']' {
            return Some(j);
        }
        j += 1;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_globs_dirs_comments_and_negations() {
        let matcher = IgnoreMatcher::from_patterns(
            "
            # comment line
            *.log
            !keep.log
            build/
            /root_only.txt
            logs/**/debug.out
            temp?.dat
            ",
        );

        assert!(matcher.is_ignored("app.log", false));
        assert!(matcher.is_ignored("a/b/app.log", false));
        assert!(!matcher.is_ignored("keep.log", false));
        assert!(!matcher.is_ignored("a/b/keep.log", false));

        assert!(matcher.is_ignored("build", true));
        assert!(matcher.is_ignored("build/output.o", false));
        assert!(matcher.is_ignored("sub/build/output.o", false));
        assert!(!matcher.is_ignored("build", false));

        assert!(matcher.is_ignored("root_only.txt", false));
        assert!(!matcher.is_ignored("sub/root_only.txt", false));

        assert!(matcher.is_ignored("logs/debug.out", false));
        assert!(matcher.is_ignored("logs/a/b/debug.out", false));
        assert!(!matcher.is_ignored("logs/a/other.out", false));

        assert!(matcher.is_ignored("temp1.dat", false));
        assert!(!matcher.is_ignored("temp12.dat", false));

        // Negation prevents premature directory pruning.
        assert!(!matcher.should_prune_dir("build"));
        assert!(matcher.should_prune_dir(".lit"));
        assert!(matcher.should_prune_dir(".git"));
    }

    #[test]
    fn negates_default_dirs_and_prunes_when_no_negations() {
        let simple = IgnoreMatcher::from_patterns("build/\n").with_default_status_dirs();
        assert!(simple.should_prune_dir("build"));
        assert!(simple.should_prune_dir("target"));
        assert!(!simple.should_prune_dir("src"));

        let negated =
            IgnoreMatcher::from_patterns("!dist/release.bin\n").with_default_status_dirs();
        assert!(negated.is_ignored("dist/debug.bin", false));
        assert!(!negated.is_ignored("dist/release.bin", false));
    }
}
