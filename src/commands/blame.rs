use crate::core::diff::{myers_diff, DiffOp};
use crate::core::refs::HeadState;
use crate::core::{read_head_state, Object, ObjectHash};
use crate::errors::LitError;
use crate::response::{BlameLineInfo, BlameResponse};
use crate::storage::ObjectStore;

enum HistoricalFile {
    Text(String),
    MissingOrNonText,
}

pub fn execute(file: String) -> Result<BlameResponse, LitError> {
    let ctx = crate::context::RepoContext::discover()?;
    let repo_root = ctx.root;
    let store = ObjectStore::new(&repo_root);
    let mut normalized = file
        .replace('\\', "/")
        .trim_start_matches("./")
        .trim_matches('/')
        .to_string();
    let prefix_str = ctx.invocation_prefix.to_string_lossy().replace('\\', "/");
    if !prefix_str.is_empty() && !file.starts_with('/') {
        normalized = format!("{}/{}", prefix_str.trim_end_matches('/'), normalized);
    }
    if normalized.is_empty() {
        return Err("File path cannot be empty".into());
    }

    let head_hash = match read_head_state(&repo_root)? {
        HeadState::Attached { target, .. } | HeadState::Detached { target } => target,
        HeadState::Unborn { branch } => {
            return Err(format!("Branch '{branch}' does not have any commits yet").into());
        }
    };

    let head_obj = ObjectHash::from_hex(head_hash.clone());
    let head_commit = match store.read(&head_obj)? {
        Object::Commit(c) => c,
        _ => return Err("HEAD is not a commit".into()),
    };

    let head_text = get_file_at_commit(&store, &head_commit.tree, &normalized)?
        .ok_or_else(|| format!("File '{normalized}' not found in HEAD"))?;

    let head_lines: Vec<String> = head_text.lines().map(str::to_owned).collect();
    let mut blame: Vec<BlameLineInfo> = head_lines
        .iter()
        .enumerate()
        .map(|(i, line)| BlameLineInfo {
            line_number: i + 1,
            content: line.clone(),
            commit_hash: String::new(),
            author: String::new(),
            timestamp: 0,
        })
        .collect();

    if head_lines.is_empty() {
        return Ok(BlameResponse {
            file: normalized,
            lines: blame,
        });
    }

    let mut current_hash = head_hash;
    let mut current_text = head_text;
    let mut current_map: Vec<Option<usize>> = (0..head_lines.len()).map(Some).collect();

    loop {
        if current_map.iter().all(Option::is_none) {
            break;
        }

        let hash_obj = ObjectHash::from_hex(current_hash.clone());
        let commit = match store.read(&hash_obj)? {
            Object::Commit(c) => c,
            other => {
                return Err(format!(
                    "Expected commit object for {}, found {}",
                    hash_obj.short(),
                    other.type_name()
                )
                .into())
            }
        };
        let short_hash = current_hash[..16.min(current_hash.len())].to_string();

        let Some(parent_hash) = commit.parents.first().cloned() else {
            // Root commit: attribute all remaining lines here.
            for orig_idx in current_map.into_iter().flatten() {
                blame[orig_idx].commit_hash = short_hash.clone();
                blame[orig_idx].author = commit.author.clone();
                blame[orig_idx].timestamp = commit.timestamp;
            }
            break;
        };

        let parent_tree = match store.read(&parent_hash)? {
            Object::Commit(p) => p.tree,
            other => {
                return Err(format!(
                    "Expected parent commit object for {}, found {}",
                    parent_hash.short(),
                    other.type_name()
                )
                .into())
            }
        };

        let parent_text = match get_file_at_commit_or_non_text(&store, &parent_tree, &normalized)? {
            HistoricalFile::Text(text) => text,
            HistoricalFile::MissingOrNonText => {
                // File was introduced (or became UTF-8 text) in this commit.
                for orig_idx in current_map.into_iter().flatten() {
                    blame[orig_idx].commit_hash = short_hash.clone();
                    blame[orig_idx].author = commit.author.clone();
                    blame[orig_idx].timestamp = commit.timestamp;
                }
                break;
            }
        };

        if parent_text != current_text {
            let parent_lines: Vec<&str> = parent_text.lines().collect();
            let curr_lines: Vec<&str> = current_text.lines().collect();
            let mut next_map = Vec::with_capacity(parent_lines.len());
            let mut curr_idx = 0usize;

            for op in myers_diff(&parent_lines, &curr_lines) {
                match op {
                    DiffOp::Equal(_) => {
                        let mapped = current_map.get(curr_idx).copied().flatten();
                        next_map.push(mapped);
                        curr_idx += 1;
                    }
                    DiffOp::Insert(_) => {
                        if let Some(orig_idx) = current_map.get(curr_idx).copied().flatten() {
                            blame[orig_idx].commit_hash = short_hash.clone();
                            blame[orig_idx].author = commit.author.clone();
                            blame[orig_idx].timestamp = commit.timestamp;
                        }
                        curr_idx += 1;
                    }
                    DiffOp::Delete(_) => {
                        next_map.push(None);
                    }
                }
            }

            current_text = parent_text;
            current_map = next_map;
        }

        current_hash = parent_hash.to_string();
    }

    Ok(BlameResponse {
        file: normalized,
        lines: blame,
    })
}

fn get_file_at_commit_or_non_text(
    store: &ObjectStore,
    tree_hash: &ObjectHash,
    file_path: &str,
) -> Result<HistoricalFile, LitError> {
    match get_file_at_commit(store, tree_hash, file_path) {
        Ok(Some(text)) => Ok(HistoricalFile::Text(text)),
        Ok(None) => Ok(HistoricalFile::MissingOrNonText),
        Err(e)
            if e.internal_message().starts_with("Cannot blame binary")
                || e.internal_message().starts_with("Cannot blame non-UTF-8") =>
        {
            Ok(HistoricalFile::MissingOrNonText)
        }
        Err(e) => Err(e),
    }
}

/// Recursively resolve a slash-separated path inside `tree_hash` and return its UTF-8 text.
fn get_file_at_commit(
    store: &ObjectStore,
    tree_hash: &ObjectHash,
    file_path: &str,
) -> Result<Option<String>, LitError> {
    let mut current_tree = tree_hash.clone();
    let parts: Vec<&str> = file_path.split('/').filter(|s| !s.is_empty()).collect();
    if parts.is_empty() {
        return Ok(None);
    }

    for (idx, part) in parts.iter().enumerate() {
        let tree = match store.read(&current_tree)? {
            Object::Tree(t) => t,
            _ => return Ok(None),
        };
        let is_last = idx + 1 == parts.len();
        let entry = match tree.entries.iter().find(|e| e.name == *part) {
            Some(e) => e,
            None if !is_last => {
                // Fallback for pre-Wave legacy 2-level slash-joined subtree leaf names.
                let joined = parts[idx..].join("/");
                let Some(legacy) = tree
                    .entries
                    .iter()
                    .find(|e| e.name == joined && e.object_type == "blob")
                else {
                    return Ok(None);
                };
                let Object::Blob(blob) = store.read(&legacy.hash)? else {
                    return Ok(None);
                };
                if blob.content.contains(&0) {
                    return Err(format!("Cannot blame binary file '{file_path}'").into());
                }
                let text = String::from_utf8(blob.content)
                    .map_err(|_| format!("Cannot blame non-UTF-8 file '{file_path}'"))?;
                return Ok(Some(text));
            }
            None => return Ok(None),
        };
        if is_last {
            if entry.object_type != "blob" {
                return Ok(None);
            }
            let Object::Blob(blob) = store.read(&entry.hash)? else {
                return Ok(None);
            };
            if blob.content.contains(&0) {
                return Err(format!("Cannot blame binary file '{file_path}'").into());
            }
            let text = String::from_utf8(blob.content)
                .map_err(|_| format!("Cannot blame non-UTF-8 file '{file_path}'"))?;
            return Ok(Some(text));
        } else {
            if entry.object_type != "tree" {
                return Ok(None);
            }
            current_tree = entry.hash.clone();
        }
    }

    Ok(None)
}
