use crate::core::find_repo_root;
use crate::errors::LitError;
use crate::network::transport::RemoteRepo;
use crate::network::{enforce_url_policy, EffectivePolicy};
use crate::response::FetchResponse;
use crate::storage::ObjectStore;
use std::path::Path;

pub fn execute(
    remote: String,
    branch: Option<String>,
) -> Result<FetchResponse, crate::errors::LitError> {
    let repo_root = find_repo_root()?;
    let _lock = super::transaction::lock_writes(&repo_root)?;
    fetch_from(&repo_root, remote, branch).map(|(response, _)| response)
}

pub(super) fn fetch_from(
    repo_root: &Path,
    remote: String,
    branch: Option<String>,
) -> Result<(FetchResponse, bool), LitError> {
    let remote_url = super::remote::url(repo_root, &remote)?;
    if let Some(branch) = &branch {
        super::remote::validate_ref(branch)?;
    }
    let policy = EffectivePolicy::load(Some(repo_root))?;
    enforce_url_policy(&remote_url, &policy)?;
    if let Some(endpoint) = super::git_remote::discover(&remote_url)? {
        return super::git_remote::fetch(repo_root, remote, &endpoint, branch)
            .map(|response| (response, true));
    }

    let remote_repo = RemoteRepo::open(&remote_url)?;
    let local_store = ObjectStore::new(repo_root);

    // Determine which branches to fetch
    let branches_to_fetch: Vec<(String, String)> = if let Some(ref b) = branch {
        let hash = remote_repo.read_branch_ref(b)?;
        vec![(b.clone(), hash)]
    } else {
        remote_repo.list_branches()?
    };
    let tags_to_fetch = if branch.is_none() {
        remote_repo.list_refs("tags")?
    } else {
        Vec::new()
    };

    if branches_to_fetch.is_empty() && tags_to_fetch.is_empty() {
        return Ok((
            FetchResponse {
                remote: remote.clone(),
                branches_updated: vec![],
                objects_transferred: 0,
                message: format!("No branches found on remote '{remote}'"),
            },
            false,
        ));
    }

    for (branch_name, hash) in &branches_to_fetch {
        super::remote::validate_ref(branch_name)?;
        if !super::transport_server::is_valid_hex_hash(hash) {
            return Err(format!("Invalid 192-hex hash for remote branch '{branch_name}'").into());
        }
    }
    for tag in &tags_to_fetch {
        super::remote::validate_ref(&tag.name)?;
        if !super::transport_server::is_valid_hex_hash(&tag.hash) {
            return Err(format!("Invalid 192-hex hash for remote tag '{}'", tag.name).into());
        }
    }

    // Preflight tag collisions BEFORE transferring or updating any refs (never silently overwrite).
    for tag in &tags_to_fetch {
        let ref_name = format!("tags/{}", tag.name);
        let tag_path = repo_root.join(".lit").join("refs").join(&ref_name);
        match std::fs::symlink_metadata(&tag_path) {
            Ok(_) => {
                let existing = crate::core::refs::read_ref(repo_root, &ref_name).map_err(|e| {
                    format!(
                        "Fetch refused: existing local tag '{}' is unreadable ({e})",
                        tag.name
                    )
                })?;
                if existing != tag.hash {
                    return Err(format!(
                        "Fetch refused: local tag '{}' already exists with a different target",
                        tag.name
                    )
                    .into());
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(format!(
                    "Fetch refused: cannot inspect local tag '{}': {e}",
                    tag.name
                )
                .into())
            }
        }
    }

    // Negotiate using compact commit frontier and download objects
    let mut wants: Vec<String> = branches_to_fetch.iter().map(|(_, h)| h.clone()).collect();
    for tag in &tags_to_fetch {
        if !wants.contains(&tag.hash) {
            wants.push(tag.hash.clone());
        }
    }
    let needed = remote_repo.negotiate_download_in(repo_root, &local_store, &wants)?;
    let total_transferred = remote_repo.download_objects(&local_store, &needed)?;

    // Verify full typed graph closure and ref root types before publishing any refs or tags.
    let want_hashes: Vec<crate::core::ObjectHash> = wants
        .iter()
        .map(|h| crate::core::ObjectHash::from_hex(h.clone()))
        .collect();
    crate::network::transport::verify_object_closure(&local_store, &want_hashes)
        .map_err(|e| format!("Fetch verification failed: {e}"))?;
    for (branch_name, hash) in &branches_to_fetch {
        if !matches!(
            local_store.read(&crate::core::ObjectHash::from_hex(hash.clone()))?,
            crate::core::Object::Commit(_)
        ) {
            return Err(format!("Remote branch '{branch_name}' does not point to a commit").into());
        }
    }
    for tag in &tags_to_fetch {
        if !matches!(
            local_store.read(&crate::core::ObjectHash::from_hex(tag.hash.clone()))?,
            crate::core::Object::Commit(_) | crate::core::Object::Tag(_)
        ) {
            return Err(format!(
                "Remote tag '{}' does not point to a commit or tag",
                tag.name
            )
            .into());
        }
    }

    // Update remote-tracking refs
    let mut updated_branches = Vec::new();
    for (branch_name, hash) in &branches_to_fetch {
        crate::network::transport::update_remote_tracking_ref(
            repo_root,
            &remote,
            branch_name,
            hash,
        )?;
        updated_branches.push(format!(
            "{} -> {remote}/{branch_name}",
            &hash[..16.min(hash.len())]
        ));
    }
    for tag in &tags_to_fetch {
        let ref_name = format!("tags/{}", tag.name);
        if std::fs::symlink_metadata(repo_root.join(".lit").join("refs").join(&ref_name)).is_err() {
            crate::core::refs::write_ref_cas_locked(
                repo_root,
                &ref_name,
                crate::core::refs::ExpectedRef::Absent,
                &tag.hash,
            )?;
        }
    }

    let message = if total_transferred > 0 {
        format!(
            "From {remote_url}\n  {total_transferred} objects transferred, {} branches updated",
            updated_branches.len()
        )
    } else {
        format!("From {remote_url}\n  Already up to date")
    };

    Ok((
        FetchResponse {
            remote,
            branches_updated: updated_branches,
            objects_transferred: total_transferred,
            message,
        },
        false,
    ))
}
