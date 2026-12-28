use crate::core::refs::ExpectedRef;
use crate::core::{find_repo_root, ObjectHash};
use crate::network::transport::RemoteRepo;
use crate::network::{enforce_url_policy, EffectivePolicy};
use crate::response::PushResponse;
use crate::storage::ObjectStore;
use std::collections::HashSet;

pub fn execute(
    remote: String,
    branch: String,
    force: bool,
) -> Result<PushResponse, crate::errors::LitError> {
    let repo_root = find_repo_root()?;
    let remote_url = super::remote::url(&repo_root, &remote)?;
    super::remote::validate_ref(&branch)?;

    let policy = EffectivePolicy::load(Some(&repo_root))?;
    enforce_url_policy(&remote_url, &policy)?;

    if let Some(endpoint) = super::git_remote::discover(&remote_url)? {
        return super::git_remote::push(&repo_root, remote, &endpoint, branch, force);
    }
    let remote_repo = RemoteRepo::open(&remote_url)?;

    // Get local branch tip
    let local_hash = crate::core::refs::read_ref(&repo_root, &format!("heads/{branch}"))
        .map_err(|_| format!("Branch '{branch}' not found locally"))?;
    if !super::transport_server::is_valid_hex_hash(&local_hash) {
        return Err(format!("Local branch '{branch}' has invalid object hash").into());
    }

    let local_store = ObjectStore::new(&repo_root);

    // Check if branch exists on remote (lease snapshot for CAS).
    // Distinguish genuine "not found" from transport/auth/corruption errors.
    let remote_has_branch = match remote_repo.read_branch_ref(&branch) {
        Ok(hash) => Some(hash),
        Err(err) => {
            let lower = err.to_ascii_lowercase();
            let is_missing = lower.contains("not found")
                || lower.contains("http 404")
                || lower.contains("does not exist");
            if is_missing {
                None
            } else {
                return Err(format!("Failed to query remote branch '{branch}': {err}").into());
            }
        }
    };

    // Fast-forward check
    if let Some(ref remote_hash) = remote_has_branch {
        if remote_hash == &local_hash {
            return Ok(PushResponse {
                remote: remote.clone(),
                branch: branch.clone(),
                objects_transferred: 0,
                updated: false,
                message: "Everything up-to-date".to_string(),
            });
        }

        if !force {
            let remote_obj = ObjectHash::from_hex(remote_hash.clone());
            let local_obj = ObjectHash::from_hex(local_hash.clone());
            if local_store.exists(&remote_obj) {
                let is_ff =
                    remote_repo.check_fast_forward(&local_store, &local_obj, &remote_obj)?;
                if !is_ff {
                    return Err(
                        "Push rejected: non-fast-forward update. Use --force to override.".into(),
                    );
                }
            }
        }
    }

    // Walk local commit graph excluding remote's known branch tip (and server filters missing in v2)
    let mut remote_known: HashSet<String> = HashSet::new();
    if let Some(ref rh) = remote_has_branch {
        if local_store.exists(&ObjectHash::from_hex(rh.clone())) {
            let mut to_expand = vec![ObjectHash::from_hex(rh.clone())];
            while let Some(h) = to_expand.pop() {
                if !remote_known.insert(h.as_str().to_string()) {
                    continue;
                }
                if let Ok(obj) = local_store.read(&h) {
                    match obj {
                        crate::core::Object::Commit(c) => {
                            to_expand.push(c.tree);
                            to_expand.extend(c.parents);
                        }
                        crate::core::Object::Tree(t) => {
                            for e in t.entries {
                                if e.mode != "160000" {
                                    to_expand.push(e.hash);
                                }
                            }
                        }
                        crate::core::Object::Tag(tag) => to_expand.push(tag.target),
                        crate::core::Object::Blob(_) => {}
                    }
                }
            }
        } else {
            remote_known.insert(rh.clone());
        }
    }

    let needed = remote_repo.negotiate_upload(
        &local_store,
        std::slice::from_ref(&local_hash),
        &remote_known,
    )?;

    // Transfer objects from local to remote
    let transferred = remote_repo.upload_objects(&local_store, &needed)?;

    // Update remote's branch ref with CAS (`--force-with-lease` semantics)
    let expected = match &remote_has_branch {
        Some(old) => ExpectedRef::Exact(old.clone()),
        None => ExpectedRef::Absent,
    };
    remote_repo.update_ref_cas("heads", &branch, &local_hash, Some(&expected), force)?;

    // Update local remote-tracking ref under repository write lock
    let _write_lock = super::transaction::lock_writes(&repo_root)?;
    crate::network::transport::update_remote_tracking_ref(
        &repo_root,
        &remote,
        &branch,
        &local_hash,
    )?;

    let range = if let Some(old) = remote_has_branch {
        format!(
            "{}..{}",
            &old[..16.min(old.len())],
            &local_hash[..16.min(local_hash.len())]
        )
    } else {
        format!("[new branch] -> {branch}")
    };

    let safe_url = crate::network::endpoint::sanitize_url_for_audit(&remote_url);
    Ok(PushResponse {
        remote: remote.clone(),
        branch: branch.clone(),
        objects_transferred: transferred,
        updated: true,
        message: format!("To {safe_url}\n  {range} {transferred} objects transferred"),
    })
}
