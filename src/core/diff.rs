/// Diff Engine — Myers diff algorithm with structured output
///
/// Provides line-level diffing between blobs and tree-level diffing
/// between commits/branches. All output is structured for agent consumption.
use serde::{Deserialize, Serialize};

/// A single diff hunk representing a contiguous region of changes
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiffHunk {
    pub old_start: usize,
    pub old_count: usize,
    pub new_start: usize,
    pub new_count: usize,
    pub lines: Vec<DiffLine>,
}

/// A single line in a diff
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiffLine {
    pub kind: DiffLineKind,
    pub content: String,
}

/// The type of a diff line
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DiffLineKind {
    Context,
    Add,
    Remove,
}

/// A file-level diff result
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileDiff {
    pub path: String,
    pub status: FileStatus,
    pub hunks: Vec<DiffHunk>,
    pub old_hash: Option<String>,
    pub new_hash: Option<String>,
    pub is_binary: bool,
    pub additions: usize,
    pub deletions: usize,
}

/// File status in a diff
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FileStatus {
    Added,
    Modified,
    Deleted,
}

/// Stat summary for a file
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiffStat {
    pub path: String,
    pub additions: usize,
    pub deletions: usize,
    pub status: FileStatus,
}

/// Context lines around hunks (default: 3)
const CONTEXT_LINES: usize = 3;

/// Linear-space Myers diff algorithm (divide-and-conquer, O(N + M) space, O((N + M) · D) time).
///
/// Computes a shortest edit script transforming `old` into `new` without allocating an
/// O((N + M) · D) trace matrix.
pub fn myers_diff<'a>(old: &'a [&str], new: &'a [&str]) -> Vec<DiffOp<'a>> {
    // Trim common prefix and suffix first for fast O(N) handling of similar large files.
    let mut prefix = 0usize;
    let min_len = old.len().min(new.len());
    while prefix < min_len && old[prefix] == new[prefix] {
        prefix += 1;
    }

    let mut suffix = 0usize;
    let rem_old = old.len() - prefix;
    let rem_new = new.len() - prefix;
    let rem_min = rem_old.min(rem_new);
    while suffix < rem_min && old[old.len() - 1 - suffix] == new[new.len() - 1 - suffix] {
        suffix += 1;
    }

    let mid_old = &old[prefix..old.len() - suffix];
    let mid_new = &new[prefix..new.len() - suffix];

    let mut ops = Vec::with_capacity(prefix + suffix + mid_old.len().min(mid_new.len()) + 8);
    for &line in &old[..prefix] {
        ops.push(DiffOp::Equal(line));
    }

    if !mid_old.is_empty() || !mid_new.is_empty() {
        let max = (mid_old.len() + mid_new.len()).div_ceil(2);
        let buf_len = 2 * max + 3;
        let mut vf = vec![-1isize; buf_len];
        let mut vb = vec![-1isize; buf_len];
        myers_divide_and_conquer(mid_old, mid_new, &mut vf, &mut vb, &mut ops);
    }

    for &line in &old[old.len() - suffix..] {
        ops.push(DiffOp::Equal(line));
    }

    ops
}

/// Edit operation from Myers diff
#[derive(Debug, Clone)]
pub enum DiffOp<'a> {
    Equal(&'a str),
    Insert(&'a str),
    Delete(&'a str),
}

enum MiddleSplit {
    /// Forward pass (odd `delta`) hit backward pass:
    /// left subproblem is `a[..edit_x]` vs `b[..edit_y]`,
    /// single edit is Insert(`b[edit_y]`) if `insert` else Delete(`a[edit_x]`),
    /// followed by equal snake `a[snake_start_x..snake_end_x]`,
    /// then right subproblem `a[snake_end_x..]` vs `b[snake_end_y..]`.
    Forward {
        edit_x: usize,
        edit_y: usize,
        insert: bool,
        snake_start_x: usize,
        snake_end_x: usize,
        snake_end_y: usize,
    },
    /// Backward pass (even `delta`) hit forward pass:
    /// left subproblem is `a[..snake_start_x]` vs `b[..snake_start_y]`,
    /// followed by equal snake `a[snake_start_x..snake_end_x]`,
    /// single edit (if `has_edit`) is Insert(`b[snake_end_y]`) if `insert` else Delete(`a[snake_end_x]`),
    /// then right subproblem starting after the edit.
    Backward {
        snake_start_x: usize,
        snake_start_y: usize,
        snake_end_x: usize,
        snake_end_y: usize,
        has_edit: bool,
        insert: bool,
    },
}

fn myers_divide_and_conquer<'a>(
    a: &'a [&str],
    b: &'a [&str],
    vf: &mut [isize],
    vb: &mut [isize],
    ops: &mut Vec<DiffOp<'a>>,
) {
    let n = a.len();
    let m = b.len();

    if n == 0 {
        for &line in b {
            ops.push(DiffOp::Insert(line));
        }
        return;
    }
    if m == 0 {
        for &line in a {
            ops.push(DiffOp::Delete(line));
        }
        return;
    }

    // Trim local common prefix/suffix so subproblems shrink immediately.
    let mut prefix = 0usize;
    let min_len = n.min(m);
    while prefix < min_len && a[prefix] == b[prefix] {
        prefix += 1;
    }
    let mut suffix = 0usize;
    let rem_min = (n - prefix).min(m - prefix);
    while suffix < rem_min && a[n - 1 - suffix] == b[m - 1 - suffix] {
        suffix += 1;
    }

    for &line in &a[..prefix] {
        ops.push(DiffOp::Equal(line));
    }
    let ma = &a[prefix..n - suffix];
    let mb = &b[prefix..m - suffix];
    if !ma.is_empty() || !mb.is_empty() {
        if ma.is_empty() {
            for &line in mb {
                ops.push(DiffOp::Insert(line));
            }
        } else if mb.is_empty() {
            for &line in ma {
                ops.push(DiffOp::Delete(line));
            }
        } else {
            match find_middle_snake(ma, mb, vf, vb) {
                MiddleSplit::Forward {
                    edit_x,
                    edit_y,
                    insert,
                    snake_start_x,
                    snake_end_x,
                    snake_end_y,
                } => {
                    myers_divide_and_conquer(&ma[..edit_x], &mb[..edit_y], vf, vb, ops);
                    if insert {
                        ops.push(DiffOp::Insert(mb[edit_y]));
                    } else {
                        ops.push(DiffOp::Delete(ma[edit_x]));
                    }
                    for &line in &ma[snake_start_x..snake_end_x] {
                        ops.push(DiffOp::Equal(line));
                    }
                    myers_divide_and_conquer(&ma[snake_end_x..], &mb[snake_end_y..], vf, vb, ops);
                }
                MiddleSplit::Backward {
                    snake_start_x,
                    snake_start_y,
                    snake_end_x,
                    snake_end_y,
                    has_edit,
                    insert,
                } => {
                    myers_divide_and_conquer(
                        &ma[..snake_start_x],
                        &mb[..snake_start_y],
                        vf,
                        vb,
                        ops,
                    );
                    for &line in &ma[snake_start_x..snake_end_x] {
                        ops.push(DiffOp::Equal(line));
                    }
                    let (right_x, right_y) = if has_edit {
                        if insert {
                            ops.push(DiffOp::Insert(mb[snake_end_y]));
                            (snake_end_x, snake_end_y + 1)
                        } else {
                            ops.push(DiffOp::Delete(ma[snake_end_x]));
                            (snake_end_x + 1, snake_end_y)
                        }
                    } else {
                        (snake_end_x, snake_end_y)
                    };
                    myers_divide_and_conquer(&ma[right_x..], &mb[right_y..], vf, vb, ops);
                }
            }
        }
    }
    for &line in &a[n - suffix..] {
        ops.push(DiffOp::Equal(line));
    }
}

/// Find the middle snake of the shortest edit script between non-empty `a` and `b`
/// using O(N + M) space and O((N + M) · D) time.
fn find_middle_snake(a: &[&str], b: &[&str], vf: &mut [isize], vb: &mut [isize]) -> MiddleSplit {
    let n = a.len() as isize;
    let m = b.len() as isize;
    let delta = n - m;
    let odd = delta.rem_euclid(2) == 1;
    let max_d = (n + m + 1) / 2;
    let offset = max_d + 1;

    // Only reset the diagonal band touched by this subproblem so work stays O((N + M) * D).
    let lo = (offset - max_d - 1) as usize;
    let hi = (offset + max_d + 1) as usize;
    vf[lo..=hi].fill(-1);
    vb[lo..=hi].fill(-1);

    let idx = |k: isize| -> usize { (k + offset) as usize };

    vf[idx(1)] = 0;
    vb[idx(1)] = 0;

    for d in 0..=max_d {
        // Restrict diagonals to those that intersect the valid grid [0..=n] x [0..=m].
        let kf_min = (-d).max(-m);
        let kf_max = d.min(n);
        let mut k = kf_min;
        // Ensure parity matches `d`.
        if (k + d).rem_euclid(2) != 0 {
            k += 1;
        }
        while k <= kf_max {
            let down_ok = k > -m && k != d && vf[idx(k + 1)] >= 0;
            let right_ok = k < n && k != -d && vf[idx(k - 1)] >= 0 && vf[idx(k - 1)] < n;
            let choose_down = if k == -d {
                true
            } else if k == d {
                false
            } else {
                match (down_ok, right_ok) {
                    (true, true) => vf[idx(k - 1)] < vf[idx(k + 1)],
                    (true, false) => true,
                    (false, true) => false,
                    (false, false) => {
                        vf[idx(k)] = -1;
                        k += 2;
                        continue;
                    }
                }
            };

            let start_x = if choose_down {
                vf[idx(k + 1)]
            } else {
                vf[idx(k - 1)] + 1
            };
            let start_y = start_x - k;
            if start_x < 0 || start_y < 0 || start_x > n || start_y > m {
                vf[idx(k)] = -1;
                k += 2;
                continue;
            }

            let mut x = start_x;
            let mut y = start_y;
            while x < n && y < m && a[x as usize] == b[y as usize] {
                x += 1;
                y += 1;
            }
            vf[idx(k)] = x;

            if odd && d > 0 {
                let kr = delta - k;
                if kr >= -(d - 1) && kr <= (d - 1) {
                    let xr = vb[idx(kr)];
                    if xr >= 0 && x + xr >= n {
                        let (edit_x, edit_y) = if choose_down {
                            (start_x as usize, (start_y - 1) as usize)
                        } else {
                            ((start_x - 1) as usize, start_y as usize)
                        };
                        return MiddleSplit::Forward {
                            edit_x,
                            edit_y,
                            insert: choose_down,
                            snake_start_x: start_x as usize,
                            snake_end_x: x as usize,
                            snake_end_y: y as usize,
                        };
                    }
                }
            }

            k += 2;
        }

        let kb_min = (-d).max(-m);
        let kb_max = d.min(n);
        let mut kr = kb_min;
        if (kr + d).rem_euclid(2) != 0 {
            kr += 1;
        }
        while kr <= kb_max {
            let down_ok = kr > -m && kr != d && vb[idx(kr + 1)] >= 0;
            let right_ok = kr < n && kr != -d && vb[idx(kr - 1)] >= 0 && vb[idx(kr - 1)] < n;
            let choose_down = if kr == -d {
                true
            } else if kr == d {
                false
            } else {
                match (down_ok, right_ok) {
                    (true, true) => vb[idx(kr - 1)] < vb[idx(kr + 1)],
                    (true, false) => true,
                    (false, true) => false,
                    (false, false) => {
                        vb[idx(kr)] = -1;
                        kr += 2;
                        continue;
                    }
                }
            };

            let start_xr = if choose_down {
                vb[idx(kr + 1)]
            } else {
                vb[idx(kr - 1)] + 1
            };
            let start_yr = start_xr - kr;
            if start_xr < 0 || start_yr < 0 || start_xr > n || start_yr > m {
                vb[idx(kr)] = -1;
                kr += 2;
                continue;
            }

            let mut xr = start_xr;
            let mut yr = start_yr;
            while xr < n && yr < m && a[(n - 1 - xr) as usize] == b[(m - 1 - yr) as usize] {
                xr += 1;
                yr += 1;
            }
            vb[idx(kr)] = xr;

            if !odd {
                let k = delta - kr;
                if k >= -d && k <= d {
                    let xf = vf[idx(k)];
                    if xf >= 0 && xf + xr >= n {
                        return MiddleSplit::Backward {
                            snake_start_x: (n - xr) as usize,
                            snake_start_y: (m - yr) as usize,
                            snake_end_x: (n - start_xr) as usize,
                            snake_end_y: (m - start_yr) as usize,
                            has_edit: d > 0,
                            insert: choose_down,
                        };
                    }
                }
            }

            kr += 2;
        }
    }

    unreachable!("Myers middle snake always finds an overlap within max_d")
}

/// Convert diff operations into hunks with context lines
pub fn ops_to_hunks(ops: &[DiffOp], context: usize) -> Vec<DiffHunk> {
    if ops.is_empty() {
        return vec![];
    }

    // First, convert ops to annotated lines with positions
    let mut lines: Vec<(usize, usize, DiffLineKind, String)> = Vec::new();
    let mut old_line = 0usize;
    let mut new_line = 0usize;

    for op in ops {
        match op {
            DiffOp::Equal(s) => {
                lines.push((old_line, new_line, DiffLineKind::Context, s.to_string()));
                old_line += 1;
                new_line += 1;
            }
            DiffOp::Delete(s) => {
                lines.push((old_line, new_line, DiffLineKind::Remove, s.to_string()));
                old_line += 1;
            }
            DiffOp::Insert(s) => {
                lines.push((old_line, new_line, DiffLineKind::Add, s.to_string()));
                new_line += 1;
            }
        }
    }

    // Find change regions and group into hunks with context
    let change_indices: Vec<usize> = lines
        .iter()
        .enumerate()
        .filter(|(_, (_, _, kind, _))| *kind != DiffLineKind::Context)
        .map(|(i, _)| i)
        .collect();

    if change_indices.is_empty() {
        return vec![];
    }

    // Group changes that are within `context * 2` lines of each other
    let mut groups: Vec<(usize, usize)> = Vec::new();
    let mut group_start = change_indices[0];
    let mut group_end = change_indices[0];

    for &idx in &change_indices[1..] {
        if idx <= group_end + context * 2 + 1 {
            group_end = idx;
        } else {
            groups.push((group_start, group_end));
            group_start = idx;
            group_end = idx;
        }
    }
    groups.push((group_start, group_end));

    // Build hunks from groups
    let mut hunks = Vec::new();
    for (start, end) in groups {
        let hunk_start = start.saturating_sub(context);
        let hunk_end = (end + context + 1).min(lines.len());

        let mut hunk_lines = Vec::new();
        let mut old_start = 0;
        let mut new_start = 0;
        let mut old_count = 0;
        let mut new_count = 0;
        let mut first = true;

        for line in lines.iter().take(hunk_end).skip(hunk_start) {
            let (ol, nl, kind, content) = line;
            if first {
                old_start = *ol;
                new_start = *nl;
                first = false;
            }
            match kind {
                DiffLineKind::Context => {
                    old_count += 1;
                    new_count += 1;
                }
                DiffLineKind::Add => {
                    new_count += 1;
                }
                DiffLineKind::Remove => {
                    old_count += 1;
                }
            }
            hunk_lines.push(DiffLine {
                kind: *kind,
                content: content.clone(),
            });
        }

        hunks.push(DiffHunk {
            old_start: old_start + 1, // 1-indexed
            old_count,
            new_start: new_start + 1, // 1-indexed
            new_count,
            lines: hunk_lines,
        });
    }

    hunks
}

/// Diff two text strings, returning structured hunks
pub fn diff_text(old: &str, new: &str) -> Vec<DiffHunk> {
    let old_lines: Vec<&str> = old.lines().collect();
    let new_lines: Vec<&str> = new.lines().collect();
    let ops = myers_diff(&old_lines, &new_lines);
    ops_to_hunks(&ops, CONTEXT_LINES)
}

/// Diff two blobs, returning a FileDiff
pub fn diff_blobs(
    path: &str,
    old_content: Option<&[u8]>,
    new_content: Option<&[u8]>,
    old_hash: Option<String>,
    new_hash: Option<String>,
) -> FileDiff {
    let status = match (old_content, new_content) {
        (None, Some(_)) => FileStatus::Added,
        (Some(_), None) => FileStatus::Deleted,
        _ => FileStatus::Modified,
    };

    // Check if either side is binary (rejecting NUL bytes as well as invalid UTF-8)
    let old_text = old_content
        .filter(|c| crate::core::merge::is_valid_utf8_text(c))
        .and_then(|c| std::str::from_utf8(c).ok());
    let new_text = new_content
        .filter(|c| crate::core::merge::is_valid_utf8_text(c))
        .and_then(|c| std::str::from_utf8(c).ok());

    let is_binary = (old_content.is_some() && old_text.is_none())
        || (new_content.is_some() && new_text.is_none());

    if is_binary {
        return FileDiff {
            path: path.to_string(),
            status,
            hunks: vec![],
            old_hash,
            new_hash,
            is_binary: true,
            additions: 0,
            deletions: 0,
        };
    }

    let old_str = old_text.unwrap_or("");
    let new_str = new_text.unwrap_or("");

    let hunks = diff_text(old_str, new_str);

    let mut additions = 0;
    let mut deletions = 0;
    for hunk in &hunks {
        for line in &hunk.lines {
            match line.kind {
                DiffLineKind::Add => additions += 1,
                DiffLineKind::Remove => deletions += 1,
                DiffLineKind::Context => {}
            }
        }
    }

    FileDiff {
        path: path.to_string(),
        status,
        hunks,
        old_hash,
        new_hash,
        is_binary: false,
        additions,
        deletions,
    }
}

/// Collect all file paths from a tree recursively
pub fn collect_tree_files(
    tree: &crate::core::Tree,
    store: &crate::storage::ObjectStore,
    prefix: &str,
) -> Result<Vec<(String, crate::core::ObjectHash)>, String> {
    Ok(collect_tree_entries(tree, store, prefix)?
        .into_iter()
        .map(|(path, entry)| (path, entry.hash))
        .collect())
}

/// Collect file entries with their modes, including nested trees.
pub(crate) fn collect_tree_entries(
    tree: &crate::core::Tree,
    store: &crate::storage::ObjectStore,
    prefix: &str,
) -> Result<Vec<(String, crate::core::TreeEntry)>, String> {
    let mut files = Vec::new();

    for entry in &tree.entries {
        let path = if prefix.is_empty() {
            entry.name.clone()
        } else {
            format!("{}/{}", prefix, entry.name)
        };

        match entry.object_type.as_str() {
            "blob" => {
                files.push((path, entry.clone()));
            }
            "tree" => {
                let subtree = match store.read(&entry.hash)? {
                    crate::core::Object::Tree(t) => t,
                    _ => return Err(format!("Expected tree at {}", path)),
                };
                files.extend(collect_tree_entries(&subtree, store, &path)?);
            }
            _ => {}
        }
    }

    Ok(files)
}

/// Diff two trees by their commit hashes, returning per-file diffs (including mode-only and gitlink changes)
pub fn diff_trees(
    old_tree: &crate::core::Tree,
    new_tree: &crate::core::Tree,
    store: &crate::storage::ObjectStore,
) -> Result<Vec<FileDiff>, String> {
    let old_entries = crate::core::trees::collect_tree_entries_with_gitlinks(old_tree, store, "")?;
    let new_entries = crate::core::trees::collect_tree_entries_with_gitlinks(new_tree, store, "")?;

    let mut old_map: std::collections::HashMap<String, crate::core::TreeEntry> =
        old_entries.into_iter().collect();
    let new_map: std::collections::HashMap<String, crate::core::TreeEntry> =
        new_entries.into_iter().collect();

    let mut diffs = Vec::new();

    // Entries in new tree
    for (path, new_entry) in &new_map {
        if let Some(old_entry) = old_map.remove(path) {
            if old_entry.mode == "160000" || new_entry.mode == "160000" {
                if old_entry.hash != new_entry.hash || old_entry.mode != new_entry.mode {
                    diffs.push(FileDiff {
                        path: path.clone(),
                        status: FileStatus::Modified,
                        hunks: vec![],
                        old_hash: Some(old_entry.hash.to_string()),
                        new_hash: Some(new_entry.hash.to_string()),
                        is_binary: true,
                        additions: 0,
                        deletions: 0,
                    });
                }
            } else if old_entry.hash != new_entry.hash {
                let old_blob = read_blob(store, &old_entry.hash)?;
                let new_blob = read_blob(store, &new_entry.hash)?;
                diffs.push(diff_blobs(
                    path,
                    Some(&old_blob),
                    Some(&new_blob),
                    Some(old_entry.hash.to_string()),
                    Some(new_entry.hash.to_string()),
                ));
            } else if old_entry.mode != new_entry.mode {
                diffs.push(FileDiff {
                    path: path.clone(),
                    status: FileStatus::Modified,
                    hunks: vec![],
                    old_hash: Some(old_entry.hash.to_string()),
                    new_hash: Some(new_entry.hash.to_string()),
                    is_binary: false,
                    additions: 0,
                    deletions: 0,
                });
            }
        } else if new_entry.mode == "160000" {
            diffs.push(FileDiff {
                path: path.clone(),
                status: FileStatus::Added,
                hunks: vec![],
                old_hash: None,
                new_hash: Some(new_entry.hash.to_string()),
                is_binary: true,
                additions: 0,
                deletions: 0,
            });
        } else {
            let new_blob = read_blob(store, &new_entry.hash)?;
            diffs.push(diff_blobs(
                path,
                None,
                Some(&new_blob),
                None,
                Some(new_entry.hash.to_string()),
            ));
        }
    }

    // Entries only in old tree — deleted
    for (path, old_entry) in &old_map {
        if old_entry.mode == "160000" {
            diffs.push(FileDiff {
                path: path.clone(),
                status: FileStatus::Deleted,
                hunks: vec![],
                old_hash: Some(old_entry.hash.to_string()),
                new_hash: None,
                is_binary: true,
                additions: 0,
                deletions: 0,
            });
        } else {
            let old_blob = read_blob(store, &old_entry.hash)?;
            diffs.push(diff_blobs(
                path,
                Some(&old_blob),
                None,
                Some(old_entry.hash.to_string()),
                None,
            ));
        }
    }

    // Sort by path for deterministic output
    diffs.sort_by(|a, b| a.path.cmp(&b.path));

    Ok(diffs)
}

fn read_blob(
    store: &crate::storage::ObjectStore,
    hash: &crate::core::ObjectHash,
) -> Result<Vec<u8>, String> {
    match store.read(hash)? {
        crate::core::Object::Blob(b) => Ok(b.content),
        _ => Err(format!("Expected blob object for hash {}", hash)),
    }
}

/// A segment of a word-level diff within a single line
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WordDiffSegment {
    pub kind: DiffLineKind,
    pub text: String,
}

/// Tokenize a line into words and whitespace, preserving all characters
fn tokenize_words(line: &str) -> Vec<&str> {
    let mut tokens = Vec::new();
    let mut chars = line.char_indices().peekable();
    while let Some(&(start, ch)) = chars.peek() {
        if ch.is_alphanumeric() || ch == '_' {
            // Word token
            let mut end = start;
            while let Some(&(i, c)) = chars.peek() {
                if c.is_alphanumeric() || c == '_' {
                    end = i + c.len_utf8();
                    chars.next();
                } else {
                    break;
                }
            }
            tokens.push(&line[start..end]);
        } else {
            // Non-word token (punctuation, whitespace, etc.) — each char is its own token
            tokens.push(&line[start..start + ch.len_utf8()]);
            chars.next();
        }
    }
    tokens
}

/// Compute word-level diff between two lines that were changed
///
/// Returns a sequence of segments marking equal, added, and removed words.
pub fn word_diff_line(old_line: &str, new_line: &str) -> Vec<WordDiffSegment> {
    let old_tokens = tokenize_words(old_line);
    let new_tokens = tokenize_words(new_line);

    let ops = myers_diff(&old_tokens, &new_tokens);
    let mut segments: Vec<WordDiffSegment> = Vec::new();

    for op in &ops {
        let (kind, text) = match op {
            DiffOp::Equal(s) => (DiffLineKind::Context, *s),
            DiffOp::Delete(s) => (DiffLineKind::Remove, *s),
            DiffOp::Insert(s) => (DiffLineKind::Add, *s),
        };
        // Merge adjacent segments of the same kind
        if let Some(last) = segments.last_mut() {
            if last.kind == kind {
                last.text.push_str(text);
                continue;
            }
        }
        segments.push(WordDiffSegment {
            kind,
            text: text.to_string(),
        });
    }
    segments
}

/// Produce word-level diff segments for paired Remove/Add lines in a hunk
///
/// Returns a new list of DiffLines where consecutive Remove/Add pairs
/// are annotated with `word_segments`.
pub fn annotate_hunk_word_diff(hunk: &DiffHunk) -> Vec<(DiffLine, Option<Vec<WordDiffSegment>>)> {
    let mut result: Vec<(DiffLine, Option<Vec<WordDiffSegment>>)> = Vec::new();
    let lines = &hunk.lines;
    let mut i = 0;

    while i < lines.len() {
        if lines[i].kind == DiffLineKind::Remove {
            // Collect consecutive removes
            let remove_start = i;
            while i < lines.len() && lines[i].kind == DiffLineKind::Remove {
                i += 1;
            }
            let remove_end = i;
            // Collect consecutive adds
            let add_start = i;
            while i < lines.len() && lines[i].kind == DiffLineKind::Add {
                i += 1;
            }
            let add_end = i;

            let removes = &lines[remove_start..remove_end];
            let adds = &lines[add_start..add_end];
            let pairs = removes.len().min(adds.len());

            // Pair up removes and adds for word-level diff
            for j in 0..pairs {
                let segs = word_diff_line(&removes[j].content, &adds[j].content);
                result.push((removes[j].clone(), Some(segs.clone())));
                result.push((adds[j].clone(), Some(segs)));
            }
            // Remaining unpaired removes
            for remove in removes.iter().skip(pairs) {
                result.push((remove.clone(), None));
            }
            // Remaining unpaired adds
            for add in adds.iter().skip(pairs) {
                result.push((add.clone(), None));
            }
        } else {
            result.push((lines[i].clone(), None));
            i += 1;
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_empty_diff() {
        let hunks = diff_text("", "");
        assert!(hunks.is_empty());
    }

    #[test]
    fn test_add_lines() {
        let hunks = diff_text("", "hello\nworld\n");
        assert_eq!(hunks.len(), 1);
        assert_eq!(hunks[0].lines.len(), 2);
        assert!(hunks[0].lines.iter().all(|l| l.kind == DiffLineKind::Add));
    }

    #[test]
    fn test_delete_lines() {
        let hunks = diff_text("hello\nworld\n", "");
        assert_eq!(hunks.len(), 1);
        assert!(hunks[0]
            .lines
            .iter()
            .all(|l| l.kind == DiffLineKind::Remove));
    }

    #[test]
    fn test_modify_line() {
        let hunks = diff_text("hello\nworld\n", "hello\nearth\n");
        assert_eq!(hunks.len(), 1);
        let changes: Vec<_> = hunks[0]
            .lines
            .iter()
            .filter(|l| l.kind != DiffLineKind::Context)
            .collect();
        assert_eq!(changes.len(), 2); // one remove, one add
    }

    #[test]
    fn test_identical_text() {
        let hunks = diff_text("hello\nworld\n", "hello\nworld\n");
        assert!(hunks.is_empty());
    }

    #[test]
    fn test_additions_count() {
        let diff = diff_blobs("test.txt", Some(b"a\nb\n"), Some(b"a\nb\nc\n"), None, None);
        assert_eq!(diff.additions, 1);
        assert_eq!(diff.deletions, 0);
        assert_eq!(diff.status, FileStatus::Modified);
    }

    #[test]
    fn test_new_file_status() {
        let diff = diff_blobs("test.txt", None, Some(b"hello\n"), None, None);
        assert_eq!(diff.status, FileStatus::Added);
    }

    #[test]
    fn test_deleted_file_status() {
        let diff = diff_blobs("test.txt", Some(b"hello\n"), None, None, None);
        assert_eq!(diff.status, FileStatus::Deleted);
    }

    #[test]
    fn test_binary_detection() {
        let diff = diff_blobs("img.png", Some(b"\x89PNG\r\n\x1a\n\x00"), None, None, None);
        assert!(diff.is_binary);
    }

    #[test]
    fn test_multi_hunk() {
        let old = "1\n2\n3\n4\n5\n6\n7\n8\n9\n10\n11\n12\n13\n14\n15\n16\n17\n18\n19\n20\n";
        let new = "1\n2\n3\n4\n5\n6\n7\nEIGHT\n9\n10\n11\n12\n13\n14\n15\n16\n17\n18\n19\nTWENTY\n";
        let hunks = diff_text(old, new);
        // Should produce 2 separate hunks since changes are far apart
        assert!(hunks.len() >= 2);
    }

    #[test]
    fn test_tokenize_words() {
        let tokens = tokenize_words("hello world_foo + bar");
        assert_eq!(
            tokens,
            vec!["hello", " ", "world_foo", " ", "+", " ", "bar"]
        );
    }

    #[test]
    fn test_word_diff_simple() {
        let segs = word_diff_line("the quick brown fox", "the slow brown fox");
        // "the " = equal, "quick" = remove, "slow" = insert, " brown fox" = equal
        let kinds: Vec<_> = segs.iter().map(|s| s.kind).collect();
        assert!(kinds.contains(&DiffLineKind::Remove));
        assert!(kinds.contains(&DiffLineKind::Add));
        assert!(kinds.contains(&DiffLineKind::Context));
    }

    #[test]
    fn test_word_diff_identical() {
        let segs = word_diff_line("no change", "no change");
        assert!(segs.iter().all(|s| s.kind == DiffLineKind::Context));
    }

    fn apply_ops(old: &[&str], ops: &[DiffOp<'_>]) -> Vec<String> {
        let mut reconstructed = Vec::new();
        let mut old_idx = 0usize;
        for op in ops {
            match op {
                DiffOp::Equal(s) => {
                    assert_eq!(old[old_idx], *s, "Equal op mismatch at {old_idx}");
                    reconstructed.push((*s).to_string());
                    old_idx += 1;
                }
                DiffOp::Delete(s) => {
                    assert_eq!(old[old_idx], *s, "Delete op mismatch at {old_idx}");
                    old_idx += 1;
                }
                DiffOp::Insert(s) => {
                    reconstructed.push((*s).to_string());
                }
            }
        }
        assert_eq!(old_idx, old.len(), "Unconsumed old lines");
        reconstructed
    }

    fn lcs_len(a: &[&str], b: &[&str]) -> usize {
        let mut dp = vec![0usize; b.len() + 1];
        for &x in a {
            let mut prev = 0usize;
            for (j, &y) in b.iter().enumerate() {
                let tmp = dp[j + 1];
                if x == y {
                    dp[j + 1] = prev + 1;
                } else {
                    dp[j + 1] = dp[j + 1].max(dp[j]);
                }
                prev = tmp;
            }
        }
        dp[b.len()]
    }

    #[test]
    fn test_linear_myers_matches_optimal_lcs_and_reconstructs() {
        let alphabet = ["a", "b", "c", "d"];
        let mut seed: u64 = 0x5EED_CAFE_BABE_1234;
        let mut next = || {
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (seed >> 33) as usize
        };

        for _case in 0..400 {
            let n = next() % 28;
            let m = next() % 28;
            let a: Vec<&str> = (0..n).map(|_| alphabet[next() % alphabet.len()]).collect();
            let b: Vec<&str> = (0..m).map(|_| alphabet[next() % alphabet.len()]).collect();
            let ops = myers_diff(&a, &b);
            let out = apply_ops(&a, &ops);
            let expected: Vec<String> = b.iter().map(|s| (*s).to_string()).collect();
            assert_eq!(out, expected, "Reconstruction failed for {a:?} -> {b:?}");

            let edits = ops
                .iter()
                .filter(|op| !matches!(op, DiffOp::Equal(_)))
                .count();
            let optimal_edits = n + m - 2 * lcs_len(&a, &b);
            assert_eq!(
                edits, optimal_edits,
                "Non-optimal SES for {a:?} -> {b:?}: got {edits}, expected {optimal_edits}"
            );
        }
    }

    #[test]
    fn test_linear_myers_disjoint_and_repeated_lines() {
        let old_d: Vec<String> = (0..200).map(|i| format!("old-{i}")).collect();
        let new_d: Vec<String> = (0..200).map(|i| format!("new-{i}")).collect();
        let old_ref: Vec<&str> = old_d.iter().map(String::as_str).collect();
        let new_ref: Vec<&str> = new_d.iter().map(String::as_str).collect();
        let ops = myers_diff(&old_ref, &new_ref);
        assert_eq!(
            apply_ops(&old_ref, &ops),
            new_d,
            "Disjoint reconstruction mismatch"
        );
        assert_eq!(ops.len(), 400);

        let old_r: Vec<&str> = (0..300)
            .map(|i| match i % 3 {
                0 => "x",
                1 => "y",
                _ => "z",
            })
            .collect();
        let mut new_r = old_r.clone();
        new_r[10] = "CHANGED_A";
        new_r.insert(150, "INSERTED_B");
        new_r.remove(250);
        let ops = myers_diff(&old_r, &new_r);
        let expected: Vec<String> = new_r.iter().map(|s| (*s).to_string()).collect();
        assert_eq!(apply_ops(&old_r, &ops), expected);
    }
}
