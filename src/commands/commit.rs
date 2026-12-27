use crate::core::refs::{write_ref_cas_locked, ExpectedRef, HeadState};
use crate::core::trees::build_tree_from_index;
use crate::core::{read_head_state, set_head_detached, Commit, Object, ObjectHash};
use crate::response::CommitResponse;
use crate::storage::{Index, ObjectStore};

pub fn execute(
    message: String,
    author: Option<String>,
) -> Result<CommitResponse, crate::errors::LitError> {
    let ctx = crate::context::RepoContext::discover()?;
    execute_in(&ctx, message, author)
}

pub fn execute_in(
    ctx: &crate::context::RepoContext,
    message: String,
    author: Option<String>,
) -> Result<CommitResponse, crate::errors::LitError> {
    if ctx.principal.as_ref().is_some_and(|p| p.read_only) {
        return Err(crate::errors::LitError::with_code(
            crate::errors::ErrorCode::AuthFailed,
            "Read-only principal cannot modify repository state",
        ));
    }
    let _guard = super::transaction::lock_writes(&ctx.root)?;
    execute_locked(&ctx.root, message, author)
}

pub(super) fn execute_locked(
    repo_root: &std::path::Path,
    message: String,
    author: Option<String>,
) -> Result<CommitResponse, crate::errors::LitError> {
    super::merge::require_inactive(repo_root)?;
    super::rebase::require_inactive(repo_root)?;
    let store = ObjectStore::new(repo_root);
    let index = Index::load(repo_root)?;

    // Read HEAD as a typed state so I/O, corruption, and decryption errors never
    // masquerade as an initial commit or overwrite `main` when detached.
    let head_state = read_head_state(repo_root)?;

    // Detached commits mutate HEAD directly, which would break rollback of an active transaction.
    if matches!(head_state, HeadState::Detached { .. }) {
        super::transaction::require_inactive(repo_root, "committing on a detached HEAD")?;
    }

    // Reject empty staging on an unborn repository or when `.lit/index` is missing;
    // allow committing an empty tree only when the user explicitly staged deleting the last file.
    if index.entries.is_empty() {
        if matches!(head_state, HeadState::Unborn { .. }) {
            return Err("Nothing to commit (staging area is empty)".into());
        }
        if !repo_root.join(".lit").join("index").exists() {
            return Err(
                "Staging index (.lit/index) is missing; refusing to commit an empty tree".into(),
            );
        }
    }

    // Get author
    let author_name = if let Some(a) = author {
        a
    } else {
        std::env::var("USER")
            .or_else(|_| std::env::var("USERNAME"))
            .unwrap_or_else(|_| "Unknown".to_string())
    };

    // Build canonical recursive tree from index
    let tree_hash = build_tree_from_index(
        &store,
        index
            .sorted_entries()
            .into_iter()
            .map(|e| (e.path.clone(), e.hash.clone(), e.mode.clone())),
    )?;

    let (parents, old_hash, branch_opt) = match &head_state {
        HeadState::Unborn { branch } => (vec![], super::reflog::ZERO_HASH, Some(branch.as_str())),
        HeadState::Attached { branch, target } => (
            vec![ObjectHash::from_hex(target.clone())],
            target.as_str(),
            Some(branch.as_str()),
        ),
        HeadState::Detached { target } => (
            vec![ObjectHash::from_hex(target.clone())],
            target.as_str(),
            None,
        ),
    };

    // Verify parent commit exists, matches its content hash, and is a commit object.
    for parent in &parents {
        match store.read_verified(parent)? {
            Object::Commit(_) => {}
            _ => return Err(format!("HEAD parent '{}' is not a commit object", parent).into()),
        }
    }

    // Pre-validate reflog files BEFORE advancing any branch ref or HEAD.
    super::reflog::validate_head_reflog(repo_root, branch_opt)?;

    let parent_str = parents.first().map(|p| p.to_string());

    // Create commit object
    let commit = Commit::new(
        tree_hash.clone(),
        parents,
        author_name.clone(),
        message.clone(),
    );
    let timestamp = commit.timestamp;
    let commit_object = Object::Commit(commit);
    let commit_hash = store.write(&commit_object)?;

    // Atomically update the active branch ref (with CAS) or detached HEAD.
    match &head_state {
        HeadState::Unborn { branch } => {
            write_ref_cas_locked(
                repo_root,
                &format!("heads/{branch}"),
                ExpectedRef::Absent,
                commit_hash.as_str(),
            )?;
        }
        HeadState::Attached { branch, target } => {
            write_ref_cas_locked(
                repo_root,
                &format!("heads/{branch}"),
                ExpectedRef::Exact(target.clone()),
                commit_hash.as_str(),
            )?;
        }
        HeadState::Detached { .. } => {
            set_head_detached(repo_root, commit_hash.as_str())?;
        }
    }

    super::reflog::record_head_move(
        repo_root,
        branch_opt,
        old_hash,
        commit_hash.as_str(),
        "commit",
        &message,
    )?;

    Ok(CommitResponse {
        hash: commit_hash.to_string(),
        short_hash: commit_hash.short().to_string(),
        tree: tree_hash.to_string(),
        parent: parent_str,
        author: author_name,
        message,
        timestamp,
    })
}
