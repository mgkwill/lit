use crate::core::find_repo_root;
use crate::core::ignore::IgnoreMatcher;
use crate::response::{WatchEvent, WatchResponse};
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

/// Sub-second file stamp combining nanosecond mtime and file size.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FileStamp {
    mtime_secs: u64,
    mtime_nanos: u32,
    size: u64,
}

/// Compiled glob filter backed by `crate::core::ignore::IgnoreMatcher`.
struct WatchFilter {
    matcher: IgnoreMatcher,
}

impl WatchFilter {
    fn compile(pattern: &str) -> Self {
        let trimmed = pattern.trim();
        let matcher = IgnoreMatcher::from_patterns(trimmed);
        Self { matcher }
    }

    fn matches(&self, rel_path: &str) -> bool {
        self.matcher.is_ignored(rel_path, false)
    }
}

pub fn execute(
    debounce_ms: u64,
    filter: Option<String>,
) -> Result<WatchResponse, crate::errors::LitError> {
    let repo_root = find_repo_root()?;
    install_signal_handlers();
    let (resp, _) = execute_in_with_options(
        &repo_root,
        debounce_ms,
        filter.as_deref(),
        false,
        Some(&STOP_REQUESTED),
    )?;
    Ok(resp)
}

/// Run watch against an explicit repository root with optional single-pass (`once`)
/// execution and cooperative cancellation via `stop`.
pub fn execute_in_with_options(
    repo_root: &Path,
    debounce_ms: u64,
    filter: Option<&str>,
    once: bool,
    stop: Option<&AtomicBool>,
) -> Result<(WatchResponse, Vec<WatchEvent>), crate::errors::LitError> {
    let compiled_filter = filter
        .filter(|p| !p.trim().is_empty())
        .map(WatchFilter::compile);
    let mut last_state = scan_files(repo_root, compiled_filter.as_ref())?;
    let debounce = Duration::from_millis(debounce_ms);

    eprintln!(
        "Watching {} for changes (Ctrl+C to stop)...",
        repo_root.display()
    );

    let mut emitted = Vec::new();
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
            emitted.push(event);
        }

        last_state = current_state;
        if closed || once {
            break;
        }
    }

    let count = emitted.len();
    Ok((
        WatchResponse {
            events_emitted: count,
            message: format!("Watch stopped after {count} event(s)"),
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

/// Scan files and return map of relative_path -> sub-second FileStamp.
fn scan_files(
    repo_root: &Path,
    filter: Option<&WatchFilter>,
) -> Result<HashMap<String, FileStamp>, String> {
    let mut files = HashMap::new();

    for entry in WalkDir::new(repo_root).into_iter().filter_entry(|e| {
        if e.depth() == 0 {
            return true;
        }
        let name = e.file_name().to_string_lossy();
        !name.starts_with('.') && name != "target" && name != "node_modules"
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
        let duration = meta
            .modified()
            .unwrap_or(SystemTime::UNIX_EPOCH)
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap_or_default();

        files.insert(
            rel_path,
            FileStamp {
                mtime_secs: duration.as_secs(),
                mtime_nanos: duration.subsec_nanos(),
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
    fn glob_filter_replaces_substring_matching() {
        let rs_filter = WatchFilter::compile("*.rs");
        assert!(rs_filter.matches("src/main.rs"));
        assert!(rs_filter.matches("lib.rs"));
        assert!(!rs_filter.matches("src/main.rs.bak"));
        assert!(!rs_filter.matches("notes/rs_guide.md"));

        let nested = WatchFilter::compile("src/**/*.toml");
        assert!(nested.matches("src/Cargo.toml"));
        assert!(nested.matches("src/a/b/config.toml"));
        assert!(!nested.matches("other/Cargo.toml"));
    }

    #[test]
    fn detects_subsecond_and_size_changes() {
        let dir = TempDir::new().unwrap();
        let file = dir.path().join("edit.rs");
        fs::write(&file, "a").unwrap();

        let filter = WatchFilter::compile("*.rs");
        let snap1 = scan_files(dir.path(), Some(&filter)).unwrap();

        std::thread::sleep(Duration::from_millis(15));
        fs::write(&file, "bb").unwrap();
        let snap2 = scan_files(dir.path(), Some(&filter)).unwrap();

        let events = diff_snapshots(&snap1, &snap2);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].event_type, "modified");
        assert_eq!(events[0].path, "edit.rs");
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
