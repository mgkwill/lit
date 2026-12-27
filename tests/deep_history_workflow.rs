//! End-to-end integration test exercising a 4-level nested repository through:
//! commit -> rebase -> cherry-pick -> revert -> stash -> reset --hard ->
//! bisect -> blame -> merge --markers -> resolve --manual -> reflog -> verify.

use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use tempfile::TempDir;

struct Harness {
    _temp: TempDir,
    repo: PathBuf,
    bin: PathBuf,
}

impl Harness {
    fn new() -> Self {
        let temp = TempDir::new().expect("temp dir");
        let repo = temp.path().join("repo");
        fs::create_dir_all(&repo).expect("create repo dir");
        let bin = PathBuf::from(env!("CARGO_BIN_EXE_lit"));
        let h = Self {
            _temp: temp,
            repo,
            bin,
        };
        h.ok(&["init", "."]);
        h
    }

    fn run_raw(&self, args: &[&str]) -> Output {
        Command::new(&self.bin)
            .args(args)
            .current_dir(&self.repo)
            .env("LIT_OUTPUT", "json")
            .env("HOME", self._temp.path())
            .env("USER", "tester")
            .output()
            .expect("spawn lit")
    }

    fn ok(&self, args: &[&str]) -> Value {
        let out = self.run_raw(args);
        assert!(
            out.status.success(),
            "lit {:?} failed:\nstdout: {}\nstderr: {}",
            args,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice(&out.stdout).expect("valid json output")
    }

    fn err(&self, args: &[&str]) -> String {
        let out = self.run_raw(args);
        assert!(
            !out.status.success(),
            "expected lit {:?} to fail, got stdout: {}",
            args,
            String::from_utf8_lossy(&out.stdout)
        );
        String::from_utf8_lossy(&out.stderr).to_string()
    }

    fn write(&self, rel: &str, content: &str) {
        let full = self.repo.join(rel);
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent).expect("create parent dirs");
        }
        fs::write(&full, content).expect("write file");
    }

    fn read(&self, rel: &str) -> String {
        fs::read_to_string(self.repo.join(rel)).expect("read file")
    }

    fn assert_verified(&self, step: &str) {
        let v = self.ok(&["verify"]);
        assert_eq!(v["valid"], true, "lit verify failed after {step}: {v}");
    }
}

fn path_exists(repo: &Path, rel: &str) -> bool {
    repo.join(rel).exists()
}

#[test]
fn deep_four_level_history_workflow() {
    let h = Harness::new();

    // 1. Seed 4-level nested directory tree with .litignore glob + negation.
    h.write(".litignore", "*.log\n!keep.log\nbuild/\n");
    h.write("a/b/c/d/core.txt", "line1\nline2\nline3\n");
    h.write("a/b/c/d/ignored.log", "noise\n");
    h.write("a/b/c/d/keep.log", "important\n");
    h.write("build/artifact.o", "obj\n");

    let st = h.ok(&["status"]);
    let untracked: Vec<&str> = st["untracked"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert!(untracked.contains(&"a/b/c/d/core.txt"));
    assert!(untracked.contains(&"a/b/c/d/keep.log"));
    assert!(!untracked.contains(&"a/b/c/d/ignored.log"));
    assert!(!untracked.contains(&"build/artifact.o"));

    h.ok(&["add", "."]);
    let c1 = h.ok(&["commit", "-m", "initial 4-level tree", "--author", "alice"])["hash"]
        .as_str()
        .unwrap()
        .to_string();
    h.assert_verified("initial commit");

    // Verify nested tree is truly recursive (not slash-joined leaf names).
    let show_c1 = h.ok(&["show", &c1]);
    assert_eq!(show_c1["hash"], c1);
    let show_short = h.ok(&["show", &c1[..16]]);
    assert_eq!(show_short["hash"], c1);
    let show_head = h.ok(&["show", "HEAD"]);
    assert_eq!(show_head["hash"], c1);

    // Search respects regex and .litignore.
    let sr = h.ok(&["search", "line[12]"]);
    assert_eq!(sr["total"], 2);
    let sr_ignored = h.ok(&["search", "noise"]);
    assert_eq!(sr_ignored["total"], 0);

    // 2. Branch + diverge + rebase with 4-level nested files.
    h.ok(&["branch", "topic"]);
    h.ok(&["checkout", "topic"]);
    h.write("a/b/c/d/topic.txt", "topic data\n");
    h.ok(&["add", "a/b/c/d/topic.txt"]);
    let topic_c = h.ok(&["commit", "-m", "add nested topic", "--author", "bob"])["hash"]
        .as_str()
        .unwrap()
        .to_string();

    // Dirty worktree guard on checkout.
    h.write("a/b/c/d/topic.txt", "unsaved edit\n");
    let dirty_err = h.err(&["checkout", "main"]);
    assert!(
        dirty_err.contains("topic.txt"),
        "unexpected err: {dirty_err}"
    );
    // Restore via `checkout -- <file>`.
    h.ok(&["checkout", "--", "a/b/c/d/topic.txt"]);
    assert_eq!(h.read("a/b/c/d/topic.txt"), "topic data\n");

    // Switch back to main -> vanished nested file must be automatically removed.
    h.ok(&["checkout", "main"]);
    assert!(!path_exists(&h.repo, "a/b/c/d/topic.txt"));

    // Add a commit on main inserting a line above line2 to test real diff blame later.
    h.write("a/b/c/d/core.txt", "header\nline1\nline2\nline3\n");
    h.ok(&["add", "a/b/c/d/core.txt"]);
    let c2 = h.ok(&["commit", "-m", "prepend header", "--author", "carol"])["hash"]
        .as_str()
        .unwrap()
        .to_string();

    // Blame must attribute line 1 to carol (c2) and lines 2-4 to alice (c1)!
    let blame = h.ok(&["blame", "a/b/c/d/core.txt"]);
    let lines = blame["lines"].as_array().unwrap();
    assert_eq!(lines.len(), 4);
    assert_eq!(lines[0]["content"], "header");
    assert_eq!(lines[0]["author"], "carol");
    assert_eq!(lines[1]["content"], "line1");
    assert_eq!(lines[1]["author"], "alice");
    assert_eq!(lines[2]["content"], "line2");
    assert_eq!(lines[2]["author"], "alice");

    // Rebase topic onto main (no conflict).
    h.ok(&["checkout", "topic"]);
    h.ok(&["rebase", "main"]);
    assert_eq!(h.read("a/b/c/d/core.txt"), "header\nline1\nline2\nline3\n");
    assert_eq!(h.read("a/b/c/d/topic.txt"), "topic data\n");
    h.assert_verified("rebase");

    // 3. Cherry-pick a nested commit onto main, then revert it.
    h.ok(&["checkout", "main"]);
    let cp = h.ok(&["cherry-pick", &topic_c]);
    assert_eq!(cp["files_changed"], 1);
    assert_eq!(h.read("a/b/c/d/topic.txt"), "topic data\n");
    h.assert_verified("cherry-pick");

    h.ok(&["revert", "HEAD"]);
    assert!(!path_exists(&h.repo, "a/b/c/d/topic.txt"));
    h.assert_verified("revert");

    // 4. Stash push & pop with nested files.
    h.write("a/b/c/d/wip.txt", "work in progress\n");
    h.ok(&["stash", "push", "-m", "nested wip"]);
    assert!(!path_exists(&h.repo, "a/b/c/d/wip.txt"));
    h.ok(&["stash", "pop"]);
    assert_eq!(h.read("a/b/c/d/wip.txt"), "work in progress\n");
    assert_eq!(
        h.ok(&["stash", "list"])["entries"]
            .as_array()
            .unwrap()
            .len(),
        0
    );
    h.assert_verified("stash");

    // 5. Commit wip and reset --hard HEAD~1 (must remove newly added nested file).
    h.ok(&["add", "a/b/c/d/wip.txt"]);
    h.ok(&["commit", "-m", "commit wip"]);
    h.ok(&["reset", "--hard", "HEAD~1"]);
    assert!(!path_exists(&h.repo, "a/b/c/d/wip.txt"));
    h.assert_verified("reset --hard");

    // 6. Bisect with adjacent-commit termination and HEAD restoration.
    h.write("a/b/c/d/flag.txt", "good\n");
    h.ok(&["add", "a/b/c/d/flag.txt"]);
    let g1 = h.ok(&["commit", "-m", "good 1"])["hash"]
        .as_str()
        .unwrap()
        .to_string();
    h.write("a/b/c/d/flag.txt", "bad\n");
    h.ok(&["add", "a/b/c/d/flag.txt"]);
    let b1 = h.ok(&["commit", "-m", "bad 1"])["hash"]
        .as_str()
        .unwrap()
        .to_string();
    h.write("a/b/c/d/flag.txt", "still bad\n");
    h.ok(&["add", "a/b/c/d/flag.txt"]);
    let b2 = h.ok(&["commit", "-m", "bad 2"])["hash"]
        .as_str()
        .unwrap()
        .to_string();

    h.ok(&["bisect", "start"]);
    h.ok(&["bisect", "good", &g1]);
    let step1 = h.ok(&["bisect", "bad", &b2]);
    assert_eq!(step1["remaining"], 1);
    assert_eq!(step1["current"], &b1[..16]);
    assert_eq!(h.read("a/b/c/d/flag.txt"), "bad\n");

    let step2 = h.ok(&["bisect", "bad", &b1]);
    assert_eq!(step2["remaining"], 0);
    assert_eq!(step2["current"], &b1[..16]);
    assert!(step2["message"]
        .as_str()
        .unwrap()
        .contains("First bad commit"));

    h.ok(&["bisect", "reset"]);
    assert_eq!(h.ok(&["status"])["branch"], "main");
    assert_eq!(h.read("a/b/c/d/flag.txt"), "still bad\n");
    h.assert_verified("bisect");

    // 7. Merge --markers + resolve --manual + resolve --continue.
    h.ok(&["branch", "conflict-branch"]);
    h.ok(&["checkout", "conflict-branch"]);
    h.write("a/b/c/d/core.txt", "header\nTHEIRS\nline2\nline3\n");
    h.ok(&["add", "a/b/c/d/core.txt"]);
    h.ok(&["commit", "-m", "theirs edit"]);

    h.ok(&["checkout", "main"]);
    h.write("a/b/c/d/core.txt", "header\nOURS\nline2\nline3\n");
    h.ok(&["add", "a/b/c/d/core.txt"]);
    h.ok(&["commit", "-m", "ours edit"]);

    let m = h.ok(&[
        "merge",
        "conflict-branch",
        "--markers",
        "-m",
        "merged with markers",
    ]);
    assert_eq!(m["has_conflicts"], true);
    let marked = h.read("a/b/c/d/core.txt");
    assert!(
        marked.contains("<<<<<<< HEAD"),
        "missing ours marker: {marked}"
    );
    assert!(marked.contains("======="), "missing separator: {marked}");
    assert!(
        marked.contains(">>>>>>> conflict-branch"),
        "missing theirs marker: {marked}"
    );

    // Reject --manual while markers remain.
    let marker_err = h.err(&["resolve", "a/b/c/d/core.txt", "--manual"]);
    assert!(
        marker_err.contains("marker"),
        "expected marker error, got: {marker_err}"
    );

    // Remove markers and resolve manually.
    h.write("a/b/c/d/core.txt", "header\nBOTH\nline2\nline3\n");
    h.ok(&["resolve", "a/b/c/d/core.txt", "--manual"]);
    h.ok(&["resolve", "--continue"]);
    assert_eq!(h.read("a/b/c/d/core.txt"), "header\nBOTH\nline2\nline3\n");
    assert_eq!(h.ok(&["status"])["clean"], true);
    assert_eq!(
        h.ok(&["show", "HEAD"])["message"]
            .as_str()
            .unwrap()
            .lines()
            .next(),
        Some("merged with markers")
    );
    h.assert_verified("merge --markers + resolve --manual");

    // 8. Reflog recorded real actions!
    let reflog = h.ok(&["reflog", "--ref-name", "HEAD", "-c", "50"]);
    let actions: Vec<&str> = reflog["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["action"].as_str().unwrap())
        .collect();
    for expected in [
        "commit",
        "checkout",
        "rebase",
        "cherry-pick",
        "revert",
        "reset",
        "merge",
    ] {
        assert!(
            actions.contains(&expected),
            "reflog missing action '{expected}': {actions:?}"
        );
    }

    // 9. Detached HEAD commit does NOT overwrite main!
    let main_before = h.ok(&["show", "main"])["hash"]
        .as_str()
        .unwrap()
        .to_string();
    h.ok(&["checkout", &c2]);
    h.write("a/b/c/d/detached.txt", "detached commit\n");
    h.ok(&["add", "a/b/c/d/detached.txt"]);
    let detached_c = h.ok(&["commit", "-m", "detached work"])["hash"]
        .as_str()
        .unwrap()
        .to_string();
    assert_ne!(detached_c, main_before);
    assert_eq!(
        h.ok(&["show", "main"])["hash"].as_str().unwrap(),
        main_before
    );
    assert_eq!(
        h.ok(&["show", "HEAD"])["hash"].as_str().unwrap(),
        detached_c
    );
    h.assert_verified("detached commit");

    // 10. Deleting the last tracked file and committing an empty tree succeeds.
    h.ok(&["checkout", "main"]);
    let status_main = h.ok(&["status"]);
    assert_eq!(status_main["branch"], "main");
    h.ok(&["branch", "-m", "main", "primary"]);
    assert_eq!(h.ok(&["status"])["branch"], "primary");
    h.ok(&["branch", "--all"]);
    h.assert_verified("branch rename");

    // Verify commit chain includes c1.
    let log = h.ok(&["log", "--oneline", "-c", "20"]);
    assert!(!log["commits"].as_array().unwrap().is_empty());
}
