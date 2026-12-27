use crate::core::diff::{diff_trees, DiffLineKind, FileStatus};
use crate::core::revparse::resolve_rev;
use crate::core::{find_repo_root, Object, Tree};
use crate::response::{ShowResponse, TreeEntryInfo};
use crate::storage::ObjectStore;

pub fn execute(object: String) -> Result<ShowResponse, crate::errors::LitError> {
    let repo_root = find_repo_root()?;
    let store = ObjectStore::new(&repo_root);

    let hash = resolve_rev(&repo_root, &object)?;
    let obj = store.read(&hash)?;

    match obj {
        Object::Commit(commit) => {
            let mut details = commit.message.clone();
            if !commit.parents.is_empty() {
                let parents: Vec<String> = commit.parents.iter().map(|p| p.short()).collect();
                details.push_str(&format!("\n\nParents: {}", parents.join(" ")));
            }
            if let Some(meta) = &commit.metadata {
                details.push_str(&format!("\nMetadata: {meta}"));
            }

            let empty_tree = Tree::new();
            let parent_tree = match commit.parents.first() {
                Some(parent_hash) => match store.read(parent_hash) {
                    Ok(Object::Commit(pc)) => match store.read(&pc.tree) {
                        Ok(Object::Tree(t)) => t,
                        _ => empty_tree.clone(),
                    },
                    _ => empty_tree.clone(),
                },
                None => empty_tree.clone(),
            };
            if let Ok(Object::Tree(commit_tree)) = store.read(&commit.tree) {
                if let Ok(diffs) = diff_trees(&parent_tree, &commit_tree, &store) {
                    if !diffs.is_empty() {
                        details.push('\n');
                        for file in diffs {
                            match file.status {
                                FileStatus::Added => {
                                    details.push_str(&format!(
                                        "\n--- /dev/null\n+++ b/{}\n",
                                        file.path
                                    ));
                                }
                                FileStatus::Deleted => {
                                    details.push_str(&format!(
                                        "\n--- a/{}\n+++ /dev/null\n",
                                        file.path
                                    ));
                                }
                                FileStatus::Modified => {
                                    details.push_str(&format!(
                                        "\n--- a/{}\n+++ b/{}\n",
                                        file.path, file.path
                                    ));
                                }
                            }
                            if file.is_binary {
                                details.push_str("Binary files differ\n");
                                continue;
                            }
                            for hunk in file.hunks {
                                details.push_str(&format!(
                                    "@@ -{},{} +{},{} @@\n",
                                    hunk.old_start, hunk.old_count, hunk.new_start, hunk.new_count
                                ));
                                for line in hunk.lines {
                                    let prefix = match line.kind {
                                        DiffLineKind::Context => ' ',
                                        DiffLineKind::Add => '+',
                                        DiffLineKind::Remove => '-',
                                    };
                                    details.push_str(&format!("{prefix}{}\n", line.content));
                                }
                            }
                        }
                    }
                }
            }

            Ok(ShowResponse::Commit {
                hash: hash.to_string(),
                author: commit.author,
                timestamp: commit.timestamp,
                message: details,
            })
        }
        Object::Tree(tree) => {
            let entries = tree
                .entries
                .into_iter()
                .map(|e| TreeEntryInfo {
                    mode: e.mode,
                    object_type: e.object_type,
                    hash: e.hash.to_string(),
                    name: e.name,
                })
                .collect();
            Ok(ShowResponse::Tree {
                hash: hash.to_string(),
                entries,
            })
        }
        Object::Blob(blob) => {
            let content = std::str::from_utf8(&blob.content)
                .map(|s| s.to_string())
                .ok();
            let is_binary = content.is_none();
            Ok(ShowResponse::Blob {
                hash: hash.to_string(),
                size: blob.content.len(),
                content,
                is_binary,
            })
        }
        Object::Tag(tag) => Ok(ShowResponse::Commit {
            hash: hash.to_string(),
            author: tag.tagger.clone(),
            timestamp: tag.timestamp,
            message: format!(
                "tag {}\nTarget: {}\n\n{}",
                tag.tag_name,
                tag.target.as_str(),
                tag.message
            ),
        }),
    }
}
