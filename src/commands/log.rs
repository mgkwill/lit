use crate::core::refs::HeadState;
use crate::core::{find_repo_root, read_head_state, Object, ObjectHash};
use crate::response::{CommitEntry, LogResponse};
use crate::storage::ObjectStore;

pub fn execute(count: usize, oneline: bool) -> Result<LogResponse, crate::errors::LitError> {
    let repo_root = find_repo_root()?;
    let store = ObjectStore::new(&repo_root);

    let (current_branch, head_hash) = match read_head_state(&repo_root)? {
        HeadState::Unborn { branch } => {
            return Ok(LogResponse {
                branch: Some(branch),
                commits: vec![],
                oneline,
            });
        }
        HeadState::Attached { branch, target } => (Some(branch), target),
        HeadState::Detached { target } => (None, target),
    };

    // Walk commit history
    let mut commits = Vec::new();
    let mut current = ObjectHash::from_hex(head_hash.clone());

    for _ in 0..count {
        match store.read(&current) {
            Ok(Object::Commit(commit)) => {
                let is_head = current.to_string() == head_hash;
                let message = if oneline {
                    commit.message.lines().next().unwrap_or("").to_string()
                } else {
                    commit.message.clone()
                };
                commits.push(CommitEntry {
                    hash: current.to_string(),
                    short_hash: current.short().to_string(),
                    author: commit.author.clone(),
                    timestamp: commit.timestamp,
                    message,
                    is_head,
                });

                if commit.parents.is_empty() {
                    break;
                }

                current = commit.parents[0].clone();
            }
            Ok(_) => return Err("Expected commit object".into()),
            Err(e) => return Err(format!("Failed to read commit {}: {e}", current.short()).into()),
        }
    }

    Ok(LogResponse {
        branch: current_branch,
        commits,
        oneline,
    })
}
