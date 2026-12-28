use crate::core::find_repo_root;
use crate::response::{WatchEvent, WatchResponse};
use regex::Regex;
use std::collections::HashMap;
use std::fs;
use std::io::{self, Write};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime};
use walkdir::WalkDir;

/// Process-wide signal flag toggled by SIGINT / SIGTERM for clean shutdown.
static STOP_REQUESTED: AtomicBool = AtomicBool::new(false);

#[cfg(unix)]
extern "C" fn handle_stop_signal(_sig: libc::c_int) {
    STOP_REQUESTED.store(true, Ordering::Relaxed);
}

#[cfg(unix)]
fn install_signal_handlers() {
    STOP_REQUESTED.store(false, Ordering::Relaxed);
    unsafe {
        libc::signal(
            libc::SIGINT,
            handle_stop_signal as *const () as libc::sighandler_t,
        );
        libc::signal(
            libc::SIGTERM,
            handle_stop_signal as *const () as libc::sighandler_t,
        );
    }
}

#[cfg(not(unix))]
fn install_signal_handlers() {
    STOP_REQUESTED.store(false, Ordering::Relaxed);
}

/// Sub-second file stamp combining signed epoch nanosecond mtime, availability, and file size.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FileStamp {
    mtime_present: bool,
    mtime_secs: i64,
    mtime_nanos: u32,
    size: u64,
}

/// Exact-path glob filter (M6): does NOT inherit `.litignore` ancestor-prefix, comment `#`,
/// or negation `!` semantics.
///
/// Supported syntax: `*` (non-`/`), `**` (including across `/`), `?`, and `[abc]`/`[!abc]`.
/// Patterns without `/` match the file's path at any depth (e.g. `*.rs` matches `src/main.rs`
/// and NOT `src/main.rs/notes.txt`). Patterns containing `/` are anchored at repo root.
struct WatchFilter {
    regex: Regex,
}

impl WatchFilter {
    fn compile(pattern: &str) -> Result<Self, String> {
        let mut pat = pattern.trim();
        if let Some(rest) = pat.strip_prefix("./") {
            pat = rest;
        }
        let anchored = if let Some(rest) = pat.strip_prefix('/') {
            pat = rest;
            true
        } else {
            pat.contains('/')
        };
        let regex_str = glob_to_regex(pat, anchored);
        let regex =
            Regex::new(&regex_str).map_err(|e| format!("Invalid watch filter '{pattern}': {e}"))?;
        Ok(Self { regex })
    }

    fn matches(&self, rel_path: &str) -> bool {
        self.regex.is_match(rel_path)
    }
}

pub(super) fn compile_glob_pattern(pattern: &str) -> Result<Regex, String> {
    WatchFilter::compile(pattern).map(|f| f.regex)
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
                        // Exclude `/` in negated classes so `[!x]` cannot cross directory boundaries.
                        out.push_str("^/");
                        j += 1;
                        // Escape a leading `-` so `[!-x]` does not form an unintended `/-x` range.
                        if j < close && chars[j] == '-' {
                            out.push_str("\\-");
                            j += 1;
                        }
                    }
                    // Escape a leading literal `]` so `[!]]` / `[]a]` compiles cleanly in Rust regex.
                    if j < close && chars[j] == ']' {
                        out.push_str("\\]");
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

pub fn execute(
    debounce_ms: u64,
    filter: Option<String>,
) -> Result<WatchResponse, crate::errors::LitError> {
    let repo_root = find_repo_root()?;
    install_signal_handlers();
    // M7: Do NOT buffer emitted events in memory during continuous CLI watching.
    let (resp, _) = execute_in_internal(
        &repo_root,
        debounce_ms,
        filter.as_deref(),
        false,
        Some(&STOP_REQUESTED),
        false,
    )?;
    Ok(resp)
}

/// Run watch against an explicit repository root with optional single-pass (`once`)
/// execution and cooperative cancellation via `stop`, returning collected events.
pub fn execute_in_with_options(
    repo_root: &Path,
    debounce_ms: u64,
    filter: Option<&str>,
    once: bool,
    stop: Option<&AtomicBool>,
) -> Result<(WatchResponse, Vec<WatchEvent>), crate::errors::LitError> {
    execute_in_internal(repo_root, debounce_ms, filter, once, stop, true)
}

fn execute_in_internal(
    repo_root: &Path,
    debounce_ms: u64,
    filter: Option<&str>,
    once: bool,
    stop: Option<&AtomicBool>,
    collect_events: bool,
) -> Result<(WatchResponse, Vec<WatchEvent>), crate::errors::LitError> {
    let compiled_filter = filter
        .filter(|p| !p.trim().is_empty())
        .map(WatchFilter::compile)
        .transpose()?;
    let mut last_state = scan_files(repo_root, compiled_filter.as_ref())?;
    let debounce = Duration::from_millis(debounce_ms);

    eprintln!(
        "Watching {} for changes (Ctrl+C to stop)...",
        repo_root.display()
    );

    let mut emitted = Vec::new();
    let mut events_emitted = 0usize;
    let mut stdout = io::stdout();

    let start_event = WatchEvent {
        event_type: "start".to_string(),
        path: repo_root.to_string_lossy().to_string(),
        timestamp: chrono::Utc::now().timestamp(),
    };
    if writeln!(
        stdout,
        "{}",
        serde_json::to_string(&start_event).unwrap_or_default()
    )
    .is_err()
        || stdout.flush().is_err()
    {
        return Ok((
            WatchResponse {
                events_emitted: 0,
                message: "Watch stopped (output closed)".to_string(),
            },
            emitted,
        ));
    }

    loop {
        if stop.is_some_and(|flag| flag.load(Ordering::Relaxed)) {
            break;
        }
        sleep_interruptible(debounce, stop);
        if stop.is_some_and(|flag| flag.load(Ordering::Relaxed)) {
            break;
        }

        crate::crypto::encryption::clear_dek_cache();
        let current_state = scan_files(repo_root, compiled_filter.as_ref())?;
        let mut events = diff_snapshots(&last_state, &current_state);
        events.sort_by(|a, b| a.path.cmp(&b.path).then(a.event_type.cmp(&b.event_type)));

        let mut closed = false;
        for event in events {
            if writeln!(
                stdout,
                "{}",
                serde_json::to_string(&event).unwrap_or_default()
            )
            .is_err()
                || stdout.flush().is_err()
            {
                closed = true;
                break;
            }
            events_emitted += 1;
            if collect_events {
                emitted.push(event);
            }
        }

        last_state = current_state;
        if closed || once {
            break;
        }
    }

    Ok((
        WatchResponse {
            events_emitted,
            message: format!("Watch stopped after {events_emitted} event(s)"),
        },
        emitted,
    ))
}

fn sleep_interruptible(total: Duration, stop: Option<&AtomicBool>) {
    let chunk = Duration::from_millis(25);
    let mut remaining = total;
    while !remaining.is_zero() {
        if stop.is_some_and(|flag| flag.load(Ordering::Relaxed)) {
            return;
        }
        let step = remaining.min(chunk);
        std::thread::sleep(step);
        remaining = remaining.saturating_sub(step);
    }
}

fn diff_snapshots(
    last_state: &HashMap<String, FileStamp>,
    current_state: &HashMap<String, FileStamp>,
) -> Vec<WatchEvent> {
    let mut events = Vec::new();
    let now = chrono::Utc::now().timestamp();

    for (path, stamp) in current_state {
        match last_state.get(path) {
            Some(old_stamp) if old_stamp != stamp => {
                events.push(WatchEvent {
                    event_type: "modified".to_string(),
                    path: path.clone(),
                    timestamp: now,
                });
            }
            None => {
                events.push(WatchEvent {
                    event_type: "created".to_string(),
                    path: path.clone(),
                    timestamp: now,
                });
            }
            _ => {}
        }
    }

    for path in last_state.keys() {
        if !current_state.contains_key(path) {
            events.push(WatchEvent {
                event_type: "deleted".to_string(),
                path: path.clone(),
                timestamp: now,
            });
        }
    }

    events
}

fn system_time_to_signed(time: SystemTime) -> (i64, u32) {
    match time.duration_since(SystemTime::UNIX_EPOCH) {
        Ok(dur) => (
            i64::try_from(dur.as_secs()).unwrap_or(i64::MAX),
            dur.subsec_nanos(),
        ),
        Err(err) => {
            let dur = err.duration();
            let secs = i64::try_from(dur.as_secs()).unwrap_or(i64::MAX);
            if dur.subsec_nanos() == 0 {
                (-secs, 0)
            } else {
                (
                    (-secs).saturating_sub(1),
                    1_000_000_000 - dur.subsec_nanos(),
                )
            }
        }
    }
}

/// Scan files and return map of relative_path -> sub-second FileStamp.
fn scan_files(
    repo_root: &Path,
    filter: Option<&WatchFilter>,
) -> Result<HashMap<String, FileStamp>, String> {
    let ignore = crate::core::ignore::IgnoreMatcher::load(repo_root).with_default_content_dirs();
    let mut files = HashMap::new();

    for entry in WalkDir::new(repo_root).into_iter().filter_entry(|e| {
        if e.depth() == 0 {
            return true;
        }
        let rel = e
            .path()
            .strip_prefix(repo_root)
            .unwrap_or(e.path())
            .to_string_lossy()
            .replace('\\', "/");
        if e.file_type().is_dir() {
            !ignore.should_prune_dir(&rel)
        } else {
            true
        }
    }) {
        let entry = match entry {
            Ok(entry) => entry,
            Err(e)
                if e.io_error()
                    .is_some_and(|ioe| ioe.kind() == io::ErrorKind::NotFound) =>
            {
                continue;
            }
            Err(e) => return Err(format!("Walk error: {}", e)),
        };
        if !entry.file_type().is_file() {
            continue;
        }
        let path = entry.path();
        if path.starts_with(repo_root.join(".lit")) {
            continue;
        }

        let rel_path = path
            .strip_prefix(repo_root)
            .unwrap_or(path)
            .to_string_lossy()
            .replace('\\', "/");

        if let Some(f) = filter {
            if !f.matches(&rel_path) {
                continue;
            }
        }

        let meta = match fs::metadata(path) {
            Ok(m) => m,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(format!("Failed to stat {}: {e}", path.display())),
        };
        // L1: Preserve signed epoch seconds and explicit availability.
        let (mtime_present, mtime_secs, mtime_nanos) = match meta.modified() {
            Ok(t) => {
                let (s, ns) = system_time_to_signed(t);
                (true, s, ns)
            }
            Err(_) => (false, 0, 0),
        };

        files.insert(
            rel_path,
            FileStamp {
                mtime_present,
                mtime_secs,
                mtime_nanos,
                size: meta.len(),
            },
        );
    }

    Ok(files)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn glob_filter_matches_exact_paths_without_ancestor_leakage() {
        let rs_filter = WatchFilter::compile("*.rs").unwrap();
        assert!(rs_filter.matches("src/main.rs"));
        assert!(rs_filter.matches("lib.rs"));
        assert!(!rs_filter.matches("src/main.rs.bak"));
        assert!(!rs_filter.matches("src/example.rs/notes.txt"));
        assert!(!rs_filter.matches("notes/rs_guide.md"));

        let src_rs = WatchFilter::compile("src/*.rs").unwrap();
        assert!(src_rs.matches("src/main.rs"));
        assert!(!src_rs.matches("src/example.rs/notes.txt"));
        assert!(!src_rs.matches("src/sub/main.rs"));

        let nested = WatchFilter::compile("src/**/*.toml").unwrap();
        assert!(nested.matches("src/Cargo.toml"));
        assert!(nested.matches("src/a/b/config.toml"));
        assert!(!nested.matches("other/Cargo.toml"));

        // Literal `#` and `!` characters do NOT behave as ignore comments/negations.
        let hash_file = WatchFilter::compile("#notes.txt").unwrap();
        assert!(hash_file.matches("#notes.txt"));

        // Negated character class must NOT cross `/`.
        let neg = WatchFilter::compile("src/[!x]*.rs").unwrap();
        assert!(neg.matches("src/main.rs"));
        assert!(!neg.matches("src/x.rs"));
        let neg_slash = WatchFilter::compile("src[!x]main.rs").unwrap();
        assert!(!neg_slash.matches("src/main.rs"));
        assert!(neg_slash.matches("src_main.rs"));
        let neg_hyphen = WatchFilter::compile("src/[!-x].rs").unwrap();
        assert!(neg_hyphen.matches("src/a.rs"));
        assert!(!neg_hyphen.matches("src/-.rs"));
        assert!(!neg_hyphen.matches("src/x.rs"));
    }

    #[test]
    fn detects_same_size_subsecond_mtime_changes() {
        // L2: Keep size identical ("a" -> "b") so only nanosecond mtime can detect the edit.
        let mut snap1 = HashMap::new();
        snap1.insert(
            "edit.rs".to_string(),
            FileStamp {
                mtime_present: true,
                mtime_secs: 1_700_000_000,
                mtime_nanos: 100_000_000,
                size: 1,
            },
        );
        let mut snap2 = HashMap::new();
        snap2.insert(
            "edit.rs".to_string(),
            FileStamp {
                mtime_present: true,
                mtime_secs: 1_700_000_000,
                mtime_nanos: 100_000_001,
                size: 1,
            },
        );
        let events = diff_snapshots(&snap1, &snap2);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].event_type, "modified");
        assert_eq!(events[0].path, "edit.rs");

        // Pre-epoch and unavailable timestamps remain distinguishable.
        let mut pre_epoch = HashMap::new();
        pre_epoch.insert(
            "old.rs".to_string(),
            FileStamp {
                mtime_present: true,
                mtime_secs: -1,
                mtime_nanos: 500,
                size: 1,
            },
        );
        let mut unavailable = HashMap::new();
        unavailable.insert(
            "old.rs".to_string(),
            FileStamp {
                mtime_present: false,
                mtime_secs: 0,
                mtime_nanos: 0,
                size: 1,
            },
        );
        assert_eq!(diff_snapshots(&pre_epoch, &unavailable).len(), 1);
    }

    #[test]
    fn once_mode_exits_cleanly() {
        let dir = TempDir::new().unwrap();
        fs::write(dir.path().join("a.txt"), "hello").unwrap();
        let (resp, events) =
            execute_in_with_options(dir.path(), 10, Some("*.txt"), true, None).unwrap();
        assert_eq!(resp.events_emitted, 0);
        assert!(events.is_empty());
    }
}
