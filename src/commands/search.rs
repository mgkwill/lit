use crate::core::ignore::IgnoreMatcher;
use crate::core::refs::HeadState;
use crate::core::{find_repo_root, read_head_state, Object, ObjectHash};
use crate::response::{SearchMatch, SearchResponse};
use crate::storage::ObjectStore;
use regex::RegexBuilder;
use std::fs::File;
use std::io::{BufRead, BufReader, Read};
use std::path::Path;
use walkdir::WalkDir;

pub fn execute(
    query: String,
    messages: bool,
    metadata_filter: Option<String>,
    max_results: usize,
) -> Result<SearchResponse, crate::errors::LitError> {
    let repo_root = find_repo_root()?;
    let store = ObjectStore::new(&repo_root);

    if messages {
        return search_commit_messages(
            &repo_root,
            &store,
            &query,
            metadata_filter.as_deref(),
            max_results,
        );
    }

    if let Some(filter) = metadata_filter {
        return search_metadata(&repo_root, &store, &query, &filter, max_results);
    }

    // Default: search file contents in working tree
    search_file_contents(&repo_root, &query, max_results)
}

fn compile_query(query: &str) -> Result<regex::Regex, crate::errors::LitError> {
    RegexBuilder::new(query)
        .case_insensitive(true)
        .build()
        .map_err(|e| format!("Invalid search regex '{query}': {e}").into())
}

fn search_file_contents(
    repo_root: &Path,
    query: &str,
    max_results: usize,
) -> Result<SearchResponse, crate::errors::LitError> {
    let re = compile_query(query)?;
    if max_results == 0 {
        return Ok(SearchResponse {
            query: query.to_string(),
            match_type: "content".to_string(),
            matches: Vec::new(),
            total: 0,
        });
    }
    let ignore = IgnoreMatcher::load(repo_root).with_default_content_dirs();
    let mut matches = Vec::new();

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
        let entry = entry.map_err(|e| format!("Walk error: {}", e))?;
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
        if ignore.is_ignored(&rel_path, false) {
            continue;
        }

        // Probe first 512 bytes for NUL bytes without loading huge binary files into RAM.
        let mut probe = [0u8; 512];
        let mut file = match File::open(path) {
            Ok(f) => f,
            Err(_) => continue,
        };
        let n = match file.read(&mut probe) {
            Ok(n) => n,
            Err(_) => continue,
        };
        if probe[..n].contains(&0) {
            continue;
        }
        let file = match File::open(path) {
            Ok(f) => f,
            Err(_) => continue,
        };
        let reader = BufReader::new(file);
        for (line_num, line) in reader.lines().enumerate() {
            let line = match line {
                Ok(l) => l,
                Err(_) => break,
            };
            if re.is_match(&line) {
                matches.push(SearchMatch {
                    file: rel_path.clone(),
                    line_number: line_num + 1,
                    content: line,
                    commit: None,
                    match_type: "content".to_string(),
                });
                if matches.len() >= max_results {
                    break;
                }
            }
        }
        if matches.len() >= max_results {
            break;
        }
    }

    let total = matches.len();
    Ok(SearchResponse {
        query: query.to_string(),
        match_type: "content".to_string(),
        matches,
        total,
    })
}

fn parse_metadata_filter(filter: &str) -> Result<(&str, &str), crate::errors::LitError> {
    filter
        .split_once('=')
        .ok_or_else(|| "Metadata filter must be in key=value format".into())
}

fn commit_matches_metadata(commit: &crate::core::Commit, key: &str, value: &str) -> bool {
    commit
        .metadata
        .as_ref()
        .and_then(|meta| meta.get(key))
        .is_some_and(|meta_value| {
            let meta_str = match meta_value {
                serde_json::Value::String(s) => s.clone(),
                other => other.to_string(),
            };
            meta_str.eq_ignore_ascii_case(value)
        })
}

fn search_commit_messages(
    repo_root: &Path,
    store: &ObjectStore,
    query: &str,
    metadata_filter: Option<&str>,
    max_results: usize,
) -> Result<SearchResponse, crate::errors::LitError> {
    let re = compile_query(query)?;
    let filter_kv = metadata_filter.map(parse_metadata_filter).transpose()?;
    let mut matches = Vec::new();

    let head = match read_head_state(repo_root)? {
        HeadState::Attached { target, .. } | HeadState::Detached { target } => target,
        HeadState::Unborn { .. } => {
            return Ok(SearchResponse {
                query: query.to_string(),
                match_type: "message".to_string(),
                matches: Vec::new(),
                total: 0,
            })
        }
    };

    let mut current = Some(head);
    while let Some(hash) = current {
        if matches.len() >= max_results {
            break;
        }
        let hash_obj = ObjectHash::from_hex(hash.clone());
        match store.read(&hash_obj)? {
            Object::Commit(commit) => {
                let meta_ok = filter_kv.is_none_or(|(k, v)| commit_matches_metadata(&commit, k, v));
                if meta_ok && re.is_match(&commit.message) {
                    for (i, line) in commit.message.lines().enumerate() {
                        if re.is_match(line) {
                            matches.push(SearchMatch {
                                file: String::new(),
                                line_number: i + 1,
                                content: line.to_string(),
                                commit: Some(hash.clone()),
                                match_type: "message".to_string(),
                            });
                            if matches.len() >= max_results {
                                break;
                            }
                        }
                    }
                }
                current = commit.parents.first().map(|p| p.to_string());
            }
            other => {
                return Err(format!(
                    "Expected commit object for {}, found {}",
                    hash_obj.short(),
                    other.type_name()
                )
                .into())
            }
        }
    }

    let total = matches.len();
    Ok(SearchResponse {
        query: query.to_string(),
        match_type: "message".to_string(),
        matches,
        total,
    })
}

fn search_metadata(
    repo_root: &Path,
    store: &ObjectStore,
    query: &str,
    filter: &str,
    max_results: usize,
) -> Result<SearchResponse, crate::errors::LitError> {
    let (key, value) = parse_metadata_filter(filter)?;
    let query_re = if query.is_empty() {
        None
    } else {
        Some(compile_query(query)?)
    };

    let mut matches = Vec::new();

    let head = match read_head_state(repo_root)? {
        HeadState::Attached { target, .. } | HeadState::Detached { target } => target,
        HeadState::Unborn { .. } => {
            return Ok(SearchResponse {
                query: filter.to_string(),
                match_type: "metadata".to_string(),
                matches: Vec::new(),
                total: 0,
            })
        }
    };

    let mut current = Some(head);
    while let Some(hash) = current {
        if matches.len() >= max_results {
            break;
        }
        let hash_obj = ObjectHash::from_hex(hash.clone());
        match store.read(&hash_obj)? {
            Object::Commit(commit) => {
                if commit_matches_metadata(&commit, key, value) {
                    let meta = commit.metadata.as_ref().expect("checked metadata");
                    let content = format!("{}: {}", commit.message, meta);
                    if query_re.as_ref().is_none_or(|re| re.is_match(&content)) {
                        matches.push(SearchMatch {
                            file: String::new(),
                            line_number: 0,
                            content,
                            commit: Some(hash.clone()),
                            match_type: "metadata".to_string(),
                        });
                    }
                }
                current = commit.parents.first().map(|p| p.to_string());
            }
            other => {
                return Err(format!(
                    "Expected commit object for {}, found {}",
                    hash_obj.short(),
                    other.type_name()
                )
                .into())
            }
        }
    }

    let total = matches.len();
    Ok(SearchResponse {
        query: filter.to_string(),
        match_type: "metadata".to_string(),
        matches,
        total,
    })
}
