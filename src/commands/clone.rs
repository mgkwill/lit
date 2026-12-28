use crate::core::{set_head_detached, update_head};
use crate::errors::LitError;
use crate::network::transport::{self, RemoteRepo};
use crate::network::{enforce_url_policy, EffectivePolicy};
use crate::response::CloneResponse;
use crate::storage::ObjectStore;
use std::fs;
use std::path::Path;

pub fn execute(url: String, directory: Option<String>) -> Result<CloneResponse, LitError> {
    let policy = EffectivePolicy::load(None)?;
    enforce_url_policy(&url, &policy)?;
    let dir_name = directory.unwrap_or_else(|| {
        let name = url.trim_end_matches('/').rsplit('/').next().unwrap_or("");
        let name = name
            .strip_suffix(".git")
            .or_else(|| name.strip_suffix(".lit"))
            .unwrap_or(name);
        if name.is_empty() {
            "repo".into()
        } else {
            name.into()
        }
    });
    let target = std::env::current_dir()
        .map_err(|e| e.to_string())?
        .join(&dir_name);
    if target.symlink_metadata().is_ok() {
        return Err(format!("Directory '{dir_name}' already exists").into());
    }
    let parent = target.parent().ok_or("Clone target has no parent")?;
    fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    let staging = tempfile::tempdir_in(parent).map_err(|e| e.to_string())?;
    let root = staging.path();
    super::init::execute(false, Some(root.to_string_lossy().into_owned()))?;
    super::remote::set_origin(root, &url)?;

    let (branches, transferred) = if let Some(endpoint) = super::git_remote::discover(&url)? {
        super::git_remote::clone_into(root, &endpoint)?
    } else {
        clone_native(root, &url)?
    };
    if target.symlink_metadata().is_ok() {
        return Err(format!("Directory '{dir_name}' already exists").into());
    }
    fs::rename(root, &target).map_err(|e| format!("Publish clone: {e}"))?;

    Ok(CloneResponse {
        url: crate::network::endpoint::sanitize_url_for_audit(&url),
        directory: dir_name.clone(),
        branches_cloned: branches.clone(),
        objects_transferred: transferred,
        message: format!(
            "Cloned into '{dir_name}'\n  {transferred} objects, {} branches",
            branches.len()
        ),
    })
}

fn clone_native(root: &Path, url: &str) -> Result<(Vec<String>, usize), LitError> {
    let remote = RemoteRepo::open(url)?;
    let branches = remote.list_branches()?;
    let tags = remote.list_refs("tags")?;
    let head = remote.read_head()?;
    let detached = super::transport_server::is_valid_hex_hash(&head);
    for (branch, hash) in &branches {
        super::remote::validate_ref(branch)?;
        if !super::transport_server::is_valid_hex_hash(hash) {
            return Err(format!("Invalid 192-hex hash for remote branch '{branch}'").into());
        }
    }
    for tag in &tags {
        super::remote::validate_ref(&tag.name)?;
        if !super::transport_server::is_valid_hex_hash(&tag.hash) {
            return Err(format!("Invalid 192-hex hash for remote tag '{}'", tag.name).into());
        }
    }
    let mut wants: Vec<_> = branches
        .iter()
        .map(|(_, hash)| hash.clone())
        .chain(tags.iter().map(|tag| tag.hash.clone()))
        .collect();
    if detached {
        wants.push(head.clone());
    }
    let store = ObjectStore::new(root);
    let needed = remote.negotiate_download_in(root, &store, &wants)?;
    let transferred = remote.download_objects(&store, &needed)?;

    // Verify full typed graph closure of every wanted ref before publishing refs or HEAD.
    let want_hashes: Vec<crate::core::ObjectHash> = wants
        .iter()
        .map(|h| crate::core::ObjectHash::from_hex(h.clone()))
        .collect();
    transport::verify_object_closure(&store, &want_hashes)
        .map_err(|e| format!("Clone verification failed: {e}"))?;
    for (branch, hash) in &branches {
        if !matches!(
            store.read(&crate::core::ObjectHash::from_hex(hash.clone()))?,
            crate::core::Object::Commit(_)
        ) {
            return Err(format!("Remote branch '{branch}' does not point to a commit").into());
        }
    }
    for tag in &tags {
        if !matches!(
            store.read(&crate::core::ObjectHash::from_hex(tag.hash.clone()))?,
            crate::core::Object::Commit(_) | crate::core::Object::Tag(_)
        ) {
            return Err(format!(
                "Remote tag '{}' does not point to a commit or tag",
                tag.name
            )
            .into());
        }
    }

    for (branch, hash) in &branches {
        transport::update_remote_tracking_ref(root, "origin", branch, hash)?;
    }
    for tag in tags {
        crate::core::write_ref(root, &format!("tags/{}", tag.name), &tag.hash)?;
    }
    if detached {
        super::worktree::install(root, None, &head, None)?;
        transport::sync_gitlinks_into_index(root, &head)?;
        set_head_detached(root, &head)?;
    } else {
        let branch = head
            .strip_prefix("ref: refs/heads/")
            .ok_or("Invalid remote HEAD")?;
        super::remote::validate_ref(branch)?;
        if let Some((_, tip)) = branches.iter().find(|(name, _)| name == branch) {
            super::worktree::install(root, None, tip, Some(branch))?;
            transport::sync_gitlinks_into_index(root, tip)?;
        }
        update_head(root, branch)?;
    }
    Ok((
        branches.into_iter().map(|(name, _)| name).collect(),
        transferred,
    ))
}
