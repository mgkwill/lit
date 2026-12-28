/// Command tests for `lit watch`
///
/// NOTE: These tests modify the current working directory and must be run with
/// `cargo test --test command_tests -- --test-threads=1` to avoid test interference.
///
/// The watch command runs an infinite polling loop, so we test it by spawning
/// in a thread and verifying it starts.
use std::fs;
use tempfile::TempDir;

fn init_test_repo() -> TempDir {
    let temp = TempDir::new().unwrap();
    let repo_path = temp.path().to_str().unwrap().to_string();
    lit::commands::init::execute(false, Some(repo_path)).unwrap();
    temp
}

#[test]
fn test_watch_starts_polling() {
    use std::sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    };

    let temp = init_test_repo();
    let repo_path = temp.path().to_path_buf();

    // Create a file so the watcher has something to scan
    fs::write(repo_path.join("watched.txt"), "content").unwrap();

    let stop = Arc::new(AtomicBool::new(false));
    let stop_worker = Arc::clone(&stop);
    let handle = std::thread::spawn(move || {
        lit::commands::watch::execute_in_with_options(
            &repo_path,
            50,
            None,
            false,
            Some(&stop_worker),
        )
    });

    std::thread::sleep(std::time::Duration::from_millis(120));
    assert!(
        !handle.is_finished(),
        "Watch should still be running until stop is signaled"
    );
    stop.store(true, Ordering::Relaxed);
    let (resp, _events) = handle.join().expect("watch thread panicked").unwrap();
    assert_eq!(resp.events_emitted, 0);
}
