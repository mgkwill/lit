use crate::core::refs::{write_ref_cas_locked, ExpectedRef, HeadState};
use crate::core::{
    delete_ref, find_repo_root, get_current_branch, list_refs, read_head_state, read_ref,
    update_head,
};
use crate::response::{BranchEntry, BranchResponse};

pub fn execute(
    name: Option<String>,
    delete: bool,
    all: bool,
) -> Result<BranchResponse, crate::errors::LitError> {
    execute_with_options(name, None, delete, all, false)
}

pub fn execute_with_options(
    name: Option<String>,
    new_name: Option<String>,
    delete: bool,
    all: bool,
    rename: bool,
) -> Result<BranchResponse, crate::errors::LitError> {
    let repo_root = find_repo_root()?;
    let _guard = if delete || rename || name.is_some() {
        Some(super::transaction::lock_writes(&repo_root)?)
    } else {
        None
    };

    if rename {
        super::transaction::require_inactive(&repo_root, "renaming a branch")?;
        super::rebase::require_inactive(&repo_root)?;
        let (old_branch, target_branch) = match (name, new_name) {
            (Some(old_b), Some(new_b)) => (old_b, new_b),
            (Some(new_b), None) => (get_current_branch(&repo_root)?, new_b),
            (None, _) => return Err("New branch name required for rename (-m)".into()),
        };
        super::remote::validate_ref(&old_branch)?;
        super::remote::validate_ref(&target_branch)?;
        if old_branch == target_branch {
            return Err("Old and new branch names are identical".into());
        }
        let old_hash = read_ref(&repo_root, &format!("heads/{old_branch}"))?;
        let was_current = get_current_branch(&repo_root).ok().as_deref() == Some(&old_branch);
        super::reflog::validate_reflog(&repo_root, &target_branch)?;
        if was_current {
            super::reflog::validate_reflog(&repo_root, "HEAD")?;
        }
        // Refuse to overwrite an existing branch.
        write_ref_cas_locked(
            &repo_root,
            &format!("heads/{target_branch}"),
            ExpectedRef::Absent,
            &old_hash,
        )?;
        if was_current {
            update_head(&repo_root, &target_branch)?;
        }
        delete_ref(&repo_root, &format!("heads/{old_branch}"))?;
        let _ = super::reflog::rename_reflog(&repo_root, &old_branch, &target_branch);
        super::reflog::append_reflog(
            &repo_root,
            &target_branch,
            &old_hash,
            &old_hash,
            "branch",
            &format!("renamed from '{old_branch}' to '{target_branch}'"),
        )?;
        if was_current {
            super::reflog::append_reflog(
                &repo_root,
                "HEAD",
                &old_hash,
                &old_hash,
                "branch",
                &format!("renamed branch '{old_branch}' to '{target_branch}'"),
            )?;
        }
        return Ok(BranchResponse::Rename {
            old_name: old_branch,
            new_name: target_branch,
        });
    }

    if delete {
        if let Some(branch_name) = name {
            super::remote::validate_ref(&branch_name)?;
            if let Ok(current) = get_current_branch(&repo_root) {
                if current == branch_name {
                    return Err("Cannot delete the currently checked out branch".into());
                }
            }
            delete_ref(&repo_root, &format!("heads/{branch_name}"))?;
            Ok(BranchResponse::Delete { name: branch_name })
        } else {
            Err("Branch name required for deletion".into())
        }
    } else if let Some(branch_name) = name {
        super::remote::validate_ref(&branch_name)?;
        let head_hash = match read_head_state(&repo_root)? {
            HeadState::Attached { target, .. } | HeadState::Detached { target } => target,
            HeadState::Unborn { branch } => {
                return Err(format!(
                    "Cannot create branch: '{branch}' does not have any commits yet"
                )
                .into());
            }
        };
        super::reflog::validate_reflog(&repo_root, &branch_name)?;
        write_ref_cas_locked(
            &repo_root,
            &format!("heads/{branch_name}"),
            ExpectedRef::Absent,
            &head_hash,
        )?;
        super::reflog::append_reflog(
            &repo_root,
            &branch_name,
            super::reflog::ZERO_HASH,
            &head_hash,
            "branch",
            &format!("created branch '{branch_name}'"),
        )?;
        Ok(BranchResponse::Create { name: branch_name })
    } else {
        let mut refs = list_refs(&repo_root, "heads")?;
        refs.sort_by(|a, b| a.name.cmp(&b.name));
        let current = get_current_branch(&repo_root).ok();
        let mut branches: Vec<BranchEntry> = refs
            .into_iter()
            .map(|r| BranchEntry {
                is_current: Some(&r.name) == current.as_ref(),
                name: r.name,
            })
            .collect();
        if all {
            let mut remote_refs = list_refs(&repo_root, "remotes")?;
            remote_refs.sort_by(|a, b| a.name.cmp(&b.name));
            for r in remote_refs {
                branches.push(BranchEntry {
                    name: format!("remotes/{}", r.name),
                    is_current: false,
                });
            }
        }
        Ok(BranchResponse::List { branches })
    }
}
