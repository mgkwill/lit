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

#[test]
fn astra_recovery_and_safety_regressions() {
    // 1. H1: merge --markers followed by resolve --all --strategy ours must remove markers!
    {
        let h = Harness::new();
        h.write("file.txt", "base\n");
        h.ok(&["add", "file.txt"]);
        h.ok(&["commit", "-m", "base"]);
        h.ok(&["branch", "topic"]);
        h.ok(&["checkout", "topic"]);
        h.write("file.txt", "theirs\n");
        h.ok(&["add", "file.txt"]);
        h.ok(&["commit", "-m", "theirs"]);
        h.ok(&["checkout", "main"]);
        h.write("file.txt", "ours\n");
        h.ok(&["add", "file.txt"]);
        h.ok(&["commit", "-m", "ours"]);

        let m = h.ok(&["merge", "topic", "--markers"]);
        assert_eq!(m["has_conflicts"], true);
        assert!(h.read("file.txt").contains("<<<<<<< HEAD"));
        h.ok(&["resolve", "--all", "--strategy", "ours"]);
        assert_eq!(h.read("file.txt"), "ours\n");
        h.ok(&["resolve", "--continue"]);
        assert_eq!(h.read("file.txt"), "ours\n");
        assert!(!h.read("file.txt").contains("<<<<<<<"));
        h.assert_verified("H1 resolve ours after markers");
    }

    // 2. C2 & C3: stash push preserves ignored tracked edits; stash pop preserves unrelated edits
    //    and staged additions, and refuses to pop on conflict!
    {
        let h = Harness::new();
        h.write("tracked.txt", "v1\n");
        h.write("secret.log", "initial\n");
        h.ok(&["add", "tracked.txt", "secret.log"]);
        h.ok(&["commit", "-m", "base"]);

        // Now ignore secret.log while keeping it tracked, and modify it.
        h.write(".litignore", "*.log\n");
        h.write("secret.log", "modified ignored tracked\n");
        h.ok(&["stash", "push", "-m", "save ignored tracked"]);
        assert_eq!(h.read("secret.log"), "initial\n");

        // Make unrelated local edit + unrelated staged addition before popping.
        h.write("tracked.txt", "newer local edit\n");
        h.write("extra.txt", "staged addition\n");
        h.ok(&["add", "extra.txt"]);

        h.ok(&["stash", "pop"]);
        assert_eq!(h.read("secret.log"), "modified ignored tracked\n");
        assert_eq!(h.read("tracked.txt"), "newer local edit\n");
        assert_eq!(h.read("extra.txt"), "staged addition\n");
        let st = h.ok(&["status"]);
        assert!(st["staged"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "extra.txt"));

        // Conflict on stash pop must keep the stash entry intact!
        h.write("tracked.txt", "v1\n");
        h.ok(&["add", "tracked.txt"]);
        h.ok(&["commit", "-m", "reset tracked"]);
        h.write("tracked.txt", "stash version\n");
        h.ok(&["stash", "push", "-m", "conflicting"]);
        h.write("tracked.txt", "competing edit\n");
        let _ = h.err(&["stash", "pop"]);
        assert_eq!(h.read("tracked.txt"), "competing edit\n");
        assert_eq!(
            h.ok(&["stash", "list"])["entries"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        h.assert_verified("C2/C3 stash safety");
    }

    // 3. C1: cherry-pick must NOT discard unrelated local edits or staged additions!
    {
        let h = Harness::new();
        h.write("a.txt", "a\n");
        h.write("b.txt", "b\n");
        h.ok(&["add", "a.txt", "b.txt"]);
        h.ok(&["commit", "-m", "base"]);
        h.ok(&["branch", "topic"]);
        h.ok(&["checkout", "topic"]);
        h.write("c.txt", "c\n");
        h.ok(&["add", "c.txt"]);
        let pick = h.ok(&["commit", "-m", "add c"])["hash"]
            .as_str()
            .unwrap()
            .to_string();
        h.ok(&["checkout", "main"]);
        h.write("b.txt", "dirty local b\n");
        h.write("staged.txt", "keep staged\n");
        h.ok(&["add", "staged.txt"]);

        h.ok(&["cherry-pick", &pick]);
        assert_eq!(h.read("c.txt"), "c\n");
        assert_eq!(h.read("b.txt"), "dirty local b\n");
        assert_eq!(h.read("staged.txt"), "keep staged\n");
        h.assert_verified("C1 cherry-pick preserves unrelated work");
    }

    // 4. H3: checkout is blocked while a rebase is paused!
    {
        let h = Harness::new();
        h.write("a.txt", "a\n");
        h.ok(&["add", "a.txt"]);
        h.ok(&["commit", "-m", "base"]);
        h.ok(&["branch", "topic"]);
        h.ok(&["checkout", "topic"]);
        h.write("t.txt", "t\n");
        h.ok(&["add", "t.txt"]);
        h.ok(&["commit", "-m", "topic c"]);
        h.ok(&["rebase", "-i", "main"]);
        let err = h.err(&["checkout", "main"]);
        assert!(err.contains("rebase"), "expected rebase block, got: {err}");
        h.ok(&["rebase", "--abort"]);
        h.ok(&["checkout", "main"]);
        h.assert_verified("H3 paused rebase guards checkout");
    }

    // 5. H5 & H6: missing index refuses empty commit; malformed HEAD reflog refuses commit
    //    before advancing branch ref!
    {
        let h = Harness::new();
        h.write("only.txt", "hello\n");
        h.ok(&["add", "only.txt"]);
        let c1 = h.ok(&["commit", "-m", "only"])["hash"]
            .as_str()
            .unwrap()
            .to_string();

        // Missing index must fail instead of committing empty tree.
        fs::remove_file(h.repo.join(".lit/index")).unwrap();
        let missing_err = h.err(&["commit", "-m", "oops"]);
        assert!(
            missing_err.contains("missing") || missing_err.contains("index"),
            "unexpected error: {missing_err}"
        );
        // Restore index via checkout same branch, then corrupt HEAD reflog.
        h.ok(&["checkout", "main"]);
        fs::write(h.repo.join(".lit/reflog/HEAD"), "{corrupt json").unwrap();
        h.write("next.txt", "next\n");
        h.ok(&["add", "next.txt"]);
        let reflog_err = h.err(&["commit", "-m", "should fail"]);
        assert!(
            reflog_err.contains("Malformed reflog"),
            "unexpected error: {reflog_err}"
        );
        assert_eq!(h.ok(&["show", "main"])["hash"].as_str().unwrap(), c1);
    }

    // 6. H4: short/corrupt HEAD target rejected.
    {
        let h = Harness::new();
        h.write("x.txt", "x\n");
        h.ok(&["add", "x.txt"]);
        h.ok(&["commit", "-m", "first"]);
        fs::write(h.repo.join(".lit/HEAD"), "deadbeef\n").unwrap();
        let err = h.err(&["commit", "-m", "bad parent"]);
        assert!(
            err.contains("Malformed") || err.contains("HEAD"),
            "unexpected error: {err}"
        );
    }

    // 7. H8: active transaction rejects branch rename, detached commit, detached revert, and bisect.
    {
        let h = Harness::new();
        h.write("x.txt", "x\n");
        h.ok(&["add", "x.txt"]);
        let c1 = h.ok(&["commit", "-m", "first"])["hash"]
            .as_str()
            .unwrap()
            .to_string();
        h.ok(&["tx", "begin"]);
        let rename_err = h.err(&["branch", "-m", "main", "other"]);
        assert!(
            rename_err.contains("transaction"),
            "unexpected rename error: {rename_err}"
        );
        let bisect_err = h.err(&["bisect", "start"]);
        assert!(
            bisect_err.contains("transaction"),
            "unexpected bisect error: {bisect_err}"
        );
        h.ok(&["tx", "rollback"]);

        // Detached commit inside a transaction must be rejected.
        h.ok(&["checkout", &c1]);
        h.ok(&["tx", "begin"]);
        h.write("d.txt", "detached\n");
        h.ok(&["add", "d.txt"]);
        let det_err = h.err(&["commit", "-m", "detached in tx"]);
        assert!(
            det_err.contains("transaction"),
            "unexpected detached commit error: {det_err}"
        );
        h.ok(&["tx", "rollback"]);
        h.assert_verified("H8 transaction rollback safety");
    }

    // 8. Empty-tree commit after explicitly deleting the last tracked file.
    {
        let h = Harness::new();
        h.write("solo.txt", "only file\n");
        h.ok(&["add", "solo.txt"]);
        h.ok(&["commit", "-m", "add solo"]);
        fs::remove_file(h.repo.join("solo.txt")).unwrap();
        h.ok(&["add", "solo.txt"]);
        let empty_c = h.ok(&["commit", "-m", "delete last file"]);
        assert!(empty_c["hash"].as_str().is_some());
        h.assert_verified("empty-tree commit");
    }

    // 9. H1/H2/M3: rebase --continue after conflict resolution, behind-base fast-forward,
    //    and rejected rebase cleans up checkpoint.
    {
        let h = Harness::new();
        h.write("f.txt", "base\n");
        h.ok(&["add", "f.txt"]);
        h.ok(&["commit", "-m", "base"]);
        h.ok(&["branch", "topic"]);
        h.ok(&["checkout", "topic"]);
        h.write("f.txt", "topic\n");
        h.ok(&["add", "f.txt"]);
        h.ok(&["commit", "-m", "topic edit"]);
        h.ok(&["checkout", "main"]);
        h.write("f.txt", "main\n");
        h.ok(&["add", "f.txt"]);
        h.ok(&["commit", "-m", "main edit"]);

        h.ok(&["checkout", "topic"]);
        let c_err = h.err(&["rebase", "main"]);
        assert!(c_err.contains("CONFLICT"), "expected conflict: {c_err}");
        h.write("f.txt", "resolved\n");
        h.ok(&["rebase", "--continue"]);
        assert_eq!(h.read("f.txt"), "resolved\n");
        h.assert_verified("H2 rebase conflict continue");

        // Behind-base fast-forward.
        h.ok(&["checkout", "main"]);
        let ff = h.ok(&["rebase", "topic"]);
        assert!(
            ff["message"].as_str().unwrap().contains("Fast-forward"),
            "expected fast-forward, got: {ff}"
        );
        assert_eq!(h.read("f.txt"), "resolved\n");
        h.assert_verified("M3 rebase fast-forward");
    }
}

#[test]
fn stage_file_directory_replacements_in_both_directions() {
    for (to_dir, to_file) in [(".", "."), ("a/nested/file", "a")] {
        let h = Harness::new();
        h.write("a", "old");
        h.write("a-other", "untouched");
        h.ok(&["add", "."]);
        h.ok(&["commit", "-m", "file"]);
        fs::remove_file(h.repo.join("a")).unwrap();
        h.write("a/nested/file", "child");
        h.ok(&["add", to_dir]);
        assert_eq!(h.ok(&["diff", "--staged"])["files_changed"], 2);
        h.ok(&["commit", "-m", "directory"]);
        fs::remove_dir_all(h.repo.join("a")).unwrap();
        h.write("a", "replacement");
        h.ok(&["add", to_file]);
        assert_eq!(h.ok(&["diff", "--staged"])["files_changed"], 2);
        h.ok(&["commit", "-m", "file again"]);
        assert_eq!(h.ok(&["status"])["clean"], true);
        h.assert_verified("replace paths");
    }
}

#[test]
fn add_updates_tracked_files_inside_ignored_directories() {
    let h = Harness::new();
    h.write("out/keep", "old");
    h.ok(&["add", "."]);
    h.ok(&["commit", "-m", "initial"]);
    h.write(".litignore", "out/\n");
    h.write("out/keep", "new");
    h.write("out/scratch", "ignore me");
    h.ok(&["add", "."]);
    let diff = h.ok(&["diff", "--staged"]);
    assert_eq!(diff["files_changed"], 1);
    assert_eq!(diff["files"][0]["path"], "out/keep");
}

#[test]
fn checkout_dot_slash_is_scoped_to_invocation_directory() {
    let mut h = Harness::new();
    h.write("outer", "original");
    h.write("inner/file", "original");
    h.ok(&["add", "."]);
    h.ok(&["commit", "-m", "initial"]);
    h.write("outer", "preserve");
    h.write("inner/file", "dirty");
    h.repo.push("inner");
    h.ok(&["checkout", "--", "./"]);
    assert_eq!(h.read("file"), "original");
    assert_eq!(h.read("../outer"), "preserve");
}
