use crate::core::{find_repo_root, Object, ObjectHash, TreeEntry};
use crate::crypto::signatures::{AllowedSigners, SignatureStatus};
use crate::response::{SignatureSummary, VerifyResponse, VerifyResult};
use crate::storage::ObjectStore;

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;
use std::{fs, io};

pub fn execute() -> Result<VerifyResponse, crate::errors::LitError> {
    execute_with_options(false)
}

pub fn execute_with_options(
    include_audit: bool,
) -> Result<VerifyResponse, crate::errors::LitError> {
    execute_with_full_options(include_audit, None)
}

pub fn execute_with_full_options(
    include_audit: bool,
    allowed_signers: Option<&Path>,
) -> Result<VerifyResponse, crate::errors::LitError> {
    let mut response = at_with_signers(&find_repo_root()?, None, allowed_signers);
    if include_audit {
        match super::audit::verify(None) {
            Ok(audit_resp) => {
                let status = if audit_resp.valid { "ok" } else { "error" };
                response.checks.push(VerifyResult {
                    check: "audit_log".into(),
                    status: status.into(),
                    details: Some(audit_resp.message.clone()),
                });
                if !audit_resp.valid {
                    response.valid = false;
                }
                response.audit = Some(audit_resp);
            }
            Err(err) => {
                response.checks.push(VerifyResult {
                    check: "audit_log".into(),
                    status: "error".into(),
                    details: Some(err.user_message().to_string()),
                });
                response.valid = false;
            }
        }
        response.message = if response.valid {
            "Repository is valid".to_string()
        } else {
            "Repository has errors".to_string()
        };
    }
    Ok(response)
}

#[cfg_attr(not(unix), allow(dead_code))]
pub(super) fn at(
    repo_root: &Path,
    legacy_refs: Option<&BTreeMap<String, String>>,
) -> VerifyResponse {
    at_with_signers(repo_root, legacy_refs, None)
}

fn at_with_signers(
    repo_root: &Path,
    legacy_refs: Option<&BTreeMap<String, String>>,
    allowed_signers: Option<&Path>,
) -> VerifyResponse {
    let store = ObjectStore::new(repo_root);

    let mut checks = Vec::new();
    let mut sig_summary = SignatureSummary::default();
    let trust = AllowedSigners::load(allowed_signers, Some(repo_root));
    let mut signed_tag_names: HashMap<ObjectHash, String> = HashMap::new();
    let (objects_checked, graph) = verify_objects(
        &store,
        legacy_refs.is_some(),
        trust.as_ref().ok(),
        &mut sig_summary,
        &mut signed_tag_names,
        &mut checks,
    );
    let mut tag_ref_targets: Vec<(String, ObjectHash)> = Vec::new();
    let (refs_checked, roots) = verify_refs(
        repo_root,
        &graph,
        legacy_refs,
        &mut tag_ref_targets,
        &mut checks,
    );
    // Bind every signed tag object's embedded `tag_name` to the ref under `tags/`.
    for (ref_short, target_hash) in &tag_ref_targets {
        if let Some(signed_name) = signed_tag_names.get(target_hash) {
            if signed_name != ref_short {
                sig_summary.invalid += 1;
                checks.push(check(
                    format!("signature:tag_ref:{ref_short}"),
                    Err(format!(
                        "Signed tag name '{signed_name}' does not match ref 'tags/{ref_short}'"
                    )),
                ));
            }
        }
    }
    match &trust {
        Ok(_) => {
            let summary = format!(
                "{} trusted, {} untrusted, {} revoked, {} unsigned, {} invalid",
                sig_summary.valid_trusted,
                sig_summary.valid_untrusted,
                sig_summary.revoked,
                sig_summary.unsigned,
                sig_summary.invalid
            );
            if sig_summary.invalid > 0 || sig_summary.revoked > 0 {
                checks.push(check("signatures", Err(summary)));
            } else {
                checks.push(check("signatures", Ok(summary)));
            }
        }
        Err(err) => {
            checks.push(check("signatures", Err(err.clone())));
        }
    }
    verify_dag(&graph, &roots, &mut checks);

    let index =
        verify_index(repo_root, &graph).map_err(|error| error.internal_message().to_owned());
    checks.push(check("index", index));

    for (name, result) in [
        (
            "merge_state",
            super::resolve::verify_state(repo_root, &store),
        ),
        (
            "transaction_journal",
            super::transaction::verify_state(repo_root, &store),
        ),
    ] {
        checks.push(check(
            name,
            result
                .map(|details| details.unwrap_or_else(|| "No active operation".into()))
                .map_err(|error| error.internal_message().to_owned()),
        ));
    }

    let all_valid = checks.iter().all(|check| check.status == "ok");
    let message = if all_valid {
        "Repository is valid".to_string()
    } else {
        "Repository has errors".to_string()
    };

    VerifyResponse {
        valid: all_valid,
        checks,
        objects_checked,
        refs_checked,
        message,
        audit: None,
        signatures: Some(sig_summary),
    }
}

enum ObjectLinks {
    Blob,
    Tree(Vec<TreeEntry>),
    Commit {
        tree: ObjectHash,
        parents: Vec<ObjectHash>,
    },
    Tag {
        target: ObjectHash,
        target_type: String,
    },
}

impl ObjectLinks {
    fn kind(&self) -> &'static str {
        match self {
            Self::Blob => "blob",
            Self::Tree(_) => "tree",
            Self::Commit { .. } => "commit",
            Self::Tag { .. } => "tag",
        }
    }
}

fn record_object_signature(
    hash: &ObjectHash,
    kind: &str,
    sig_opt: Option<&crate::crypto::signatures::PQSignature>,
    verify_res: Result<&'static str, String>,
    trust: Option<&AllowedSigners>,
    summary: &mut SignatureSummary,
    checks: &mut Vec<VerifyResult>,
) {
    let Some(sig) = sig_opt else {
        summary.unsigned += 1;
        return;
    };
    let Some(trust) = trust else {
        return;
    };
    let status = match verify_res {
        Ok(scheme) => trust.classify_verified(sig, scheme),
        Err(reason) => SignatureStatus::Invalid { reason },
    };
    match status {
        SignatureStatus::ValidTrusted { .. } => summary.valid_trusted += 1,
        SignatureStatus::ValidUntrusted { .. } => summary.valid_untrusted += 1,
        SignatureStatus::Revoked {
            fingerprint,
            identity,
            reason,
            ..
        } => {
            summary.revoked += 1;
            checks.push(check(
                format!("signature:{}:{}", kind, hash.short()),
                Err(format!(
                    "revoked signer {}{}",
                    identity.as_deref().unwrap_or(&fingerprint[..16]),
                    reason
                        .as_deref()
                        .map(|r| format!(": {r}"))
                        .unwrap_or_default()
                )),
            ));
        }
        SignatureStatus::Unsigned => summary.unsigned += 1,
        SignatureStatus::Invalid { reason } => {
            summary.invalid += 1;
            checks.push(check(
                format!("signature:{}:{}", kind, hash.short()),
                Err(format!("invalid signature: {reason}")),
            ));
        }
    }
}

fn verify_objects(
    store: &ObjectStore,
    migration: bool,
    trust: Option<&AllowedSigners>,
    sig_summary: &mut SignatureSummary,
    signed_tag_names: &mut HashMap<ObjectHash, String>,
    checks: &mut Vec<VerifyResult>,
) -> (usize, HashMap<ObjectHash, ObjectLinks>) {
    let mut graph = HashMap::new();
    let mut seen = HashSet::new();
    let before = checks.len();
    let mut sig_seen = HashSet::new();
    let scan = store.visit_verified(migration, |hash, object| {
        seen.insert(hash.clone());
        let first_valid_copy = sig_seen.insert(hash.clone());
        let links = match object {
            Ok(Object::Blob(_)) => ObjectLinks::Blob,
            Ok(Object::Tree(tree)) => ObjectLinks::Tree(tree.entries),
            Ok(Object::Commit(commit)) => {
                if first_valid_copy {
                    let res = if commit.pq_signature.is_some() {
                        commit.verify_signature_with_scheme()
                    } else {
                        Ok("")
                    };
                    record_object_signature(
                        hash,
                        "commit",
                        commit.pq_signature.as_ref(),
                        res,
                        trust,
                        sig_summary,
                        checks,
                    );
                }
                ObjectLinks::Commit {
                    tree: commit.tree,
                    parents: commit.parents,
                }
            }
            Ok(Object::Tag(tag)) => {
                if first_valid_copy {
                    let res = if tag.pq_signature.is_some() {
                        signed_tag_names.insert(hash.clone(), tag.tag_name.clone());
                        tag.verify_signature_with_scheme()
                    } else {
                        Ok("")
                    };
                    record_object_signature(
                        hash,
                        "tag",
                        tag.pq_signature.as_ref(),
                        res,
                        trust,
                        sig_summary,
                        checks,
                    );
                }
                ObjectLinks::Tag {
                    target: tag.target,
                    target_type: tag.target_type,
                }
            }
            Err(error) => {
                sig_seen.remove(hash);
                checks.push(check(format!("object:{}", hash.short()), Err(error)));
                return;
            }
        };
        graph.insert(hash.clone(), links);
    });
    match scan {
        Ok(errors) => {
            for error in errors {
                checks.push(check("pack_index", Err(error)));
            }
        }
        Err(error) => checks.push(check("object_store", Err(error))),
    }
    let count = seen.len();
    if before == checks.len() {
        checks.push(check(
            "object_hashes",
            Ok(format!("All {count} objects verified")),
        ));
    }
    (count, graph)
}

fn verify_refs(
    repo_root: &Path,
    graph: &HashMap<ObjectHash, ObjectLinks>,
    legacy_refs: Option<&BTreeMap<String, String>>,
    tag_ref_targets: &mut Vec<(String, ObjectHash)>,
    checks: &mut Vec<VerifyResult>,
) -> (usize, Vec<ObjectHash>) {
    let before = checks.len();
    let metadata = repo_root.join(".lit");
    let refs_dir = metadata.join("refs");
    let mut roots = Vec::new();
    let mut count = 0;
    if let Some(refs) = legacy_refs {
        for (name, value) in refs {
            count += 1;
            match verify_ref_target(value, name, graph) {
                Ok(hash) => {
                    if let Some(tag_short) = name.strip_prefix("tags/") {
                        tag_ref_targets.push((tag_short.to_string(), hash.clone()));
                    }
                    roots.push(hash);
                }
                Err(error) => checks.push(check(format!("ref:{name}"), Err(error))),
            }
        }
    } else {
        let path = repo_root.join(crate::core::repository_format::LEGACY_REFS_FILE);
        match path.symlink_metadata() {
            Ok(_) => checks.push(check(
                "refs",
                Err("Packed encrypted refs require 'lit migrate-repo'".into()),
            )),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => checks.push(check("refs", Err(error.to_string()))),
        }
    }
    match refs_dir.symlink_metadata() {
        Ok(meta) if meta.is_dir() => {
            for entry in walkdir::WalkDir::new(&refs_dir)
                .min_depth(1)
                .sort_by_file_name()
            {
                let entry = match entry {
                    Ok(entry) if !entry.file_type().is_dir() => entry,
                    Ok(_) => continue,
                    Err(error) => {
                        checks.push(check(
                            "refs",
                            Err(format!("Cannot enumerate refs: {error}")),
                        ));
                        continue;
                    }
                };
                let name = entry
                    .path()
                    .strip_prefix(&refs_dir)
                    .expect("walked below refs directory")
                    .to_string_lossy();
                #[cfg(windows)]
                let name = name.replace('\\', "/");
                if let Some(packed) = legacy_refs.and_then(|refs| refs.get::<str>(&name)) {
                    match read_regular_ref(repo_root, entry.path()) {
                        Ok(loose) if loose.trim() == packed => {}
                        Ok(_) => checks.push(check(
                            format!("ref:{name}"),
                            Err("Conflicting loose and encrypted packed refs".into()),
                        )),
                        Err(error) => {
                            checks.push(check(format!("ref:{name}"), Err(error.to_string())))
                        }
                    }
                    continue;
                }
                count += 1;
                let result = read_ref_root(repo_root, entry.path(), &name, graph);
                match result {
                    Ok(hash) => {
                        if let Some(tag_short) = name.strip_prefix("tags/") {
                            tag_ref_targets.push((tag_short.to_string(), hash.clone()));
                        }
                        roots.push(hash);
                    }
                    Err(error) => checks.push(check(format!("ref:{name}"), Err(error))),
                }
            }
        }
        Ok(_) => checks.push(check(
            "refs",
            Err("Expected .lit/refs to be a directory".into()),
        )),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => checks.push(check("refs", Err(format!("Cannot inspect refs: {error}")))),
    }

    match read_regular_ref(repo_root, &metadata.join("HEAD")) {
        Ok(contents) => {
            let head = contents.trim();
            if let Some(branch) = head.strip_prefix("ref: refs/heads/") {
                // A symbolic HEAD can name an unborn branch, including in a repo with other refs.
                if let Err(error) = super::remote::validate_ref(branch) {
                    checks.push(check("ref:HEAD", Err(error.to_string())));
                }
            } else {
                count += 1;
                let hash = ObjectHash::from_hex(head.to_owned());
                match check_target(graph, &hash, Some("commit")) {
                    Ok(()) => roots.push(hash),
                    Err(error) => checks.push(check("ref:HEAD", Err(error))),
                }
            }
        }
        Err(error)
            if error.kind() == io::ErrorKind::NotFound
                && fs::read_to_string(metadata.join("config")).is_ok_and(|config| {
                    config.lines().any(|line| line.trim() == "bare = true")
                }) => {}
        Err(error) => checks.push(check("ref:HEAD", Err(format!("Cannot read HEAD: {error}")))),
    }
    if before == checks.len() {
        checks.push(check("refs", Ok(format!("All {count} refs valid"))));
    }
    (count, roots)
}

fn read_ref_root(
    repo: &Path,
    path: &Path,
    name: &str,
    graph: &HashMap<ObjectHash, ObjectLinks>,
) -> Result<ObjectHash, String> {
    let value =
        read_regular_ref(repo, path).map_err(|error| format!("Cannot read ref: {error}"))?;
    verify_ref_target(&value, name, graph)
}

fn verify_ref_target(
    value: &str,
    name: &str,
    graph: &HashMap<ObjectHash, ObjectLinks>,
) -> Result<ObjectHash, String> {
    let hash = ObjectHash::from_hex(value.trim().to_owned());
    let expected = (name.starts_with("heads/")
        || name.starts_with("remotes/")
        || name == super::worktree::WORKSPACE_BASE_REF)
        .then_some("commit");
    check_target(graph, &hash, expected)
        .map_err(|error| format!("Dangling or invalid reference: {error}"))?;
    Ok(hash)
}

fn read_regular_ref(repo: &Path, path: &Path) -> io::Result<String> {
    if !path.symlink_metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "expected a regular file",
        ));
    }
    crate::core::refs::read_ref_file(repo, path)
}

fn verify_dag(
    graph: &HashMap<ObjectHash, ObjectLinks>,
    roots: &[ObjectHash],
    checks: &mut Vec<VerifyResult>,
) {
    let mut queue: Vec<_> = roots.iter().collect();
    let mut seen = HashSet::new();
    let before = checks.len();
    while let Some(hash) = queue.pop() {
        if !seen.insert(hash) {
            continue;
        }
        let mut follow = |target, expected: Result<&str, &str>, relation: String| {
            let result = expected
                .map_err(str::to_owned)
                .and_then(|kind| check_target(graph, target, Some(kind)));
            match result {
                Ok(()) => queue.push(target),
                Err(error) => checks.push(check(
                    format!("link:{}", hash.short()),
                    Err(format!("{relation}: {error}")),
                )),
            }
        };

        match &graph[hash] {
            ObjectLinks::Blob => {}
            ObjectLinks::Commit { tree, parents } => {
                follow(tree, Ok("tree"), "Commit tree".into());
                for parent in parents {
                    follow(parent, Ok("commit"), "Commit parent".into());
                }
            }
            ObjectLinks::Tree(entries) => {
                let mut seen_names = HashSet::new();
                let mut seen_folded: HashMap<String, &str> = HashMap::new();
                let mut extra_checks = Vec::new();
                for entry in entries {
                    if !crate::core::trees::is_valid_tree_entry_name(&entry.name) {
                        extra_checks.push(check(
                            format!("tree_entry:{}", hash.short()),
                            Err(format!("Invalid tree entry name {:?}", entry.name)),
                        ));
                        continue;
                    }
                    if !seen_names.insert(entry.name.as_str()) {
                        extra_checks.push(check(
                            format!("tree_entry:{}", hash.short()),
                            Err(format!("Duplicate tree entry name {:?}", entry.name)),
                        ));
                        continue;
                    }
                    let folded = entry.name.to_lowercase();
                    if let Some(prev) = seen_folded.insert(folded, entry.name.as_str()) {
                        if prev != entry.name.as_str() {
                            extra_checks.push(VerifyResult {
                                check: format!("portability:{}", hash.short()),
                                status: "ok".into(),
                                details: Some(format!(
                                    "Case-colliding tree entries {:?} and {:?} may collide on case-insensitive filesystems",
                                    prev, entry.name
                                )),
                            });
                        }
                    }
                    let expected = match (entry.mode.as_str(), entry.object_type.as_str()) {
                        ("040000", "tree") => Ok("tree"),
                        ("100644" | "100755" | "120000", "blob") => Ok("blob"),
                        // Git links name objects in a different repository.
                        ("160000", "gitlink")
                            if entry.hash.len() == 40
                                && entry
                                    .hash
                                    .as_str()
                                    .bytes()
                                    .all(|byte| byte.is_ascii_hexdigit()) =>
                        {
                            continue
                        }
                        _ => Err("Invalid mode, kind or Git link ID"),
                    };
                    follow(
                        &entry.hash,
                        expected,
                        format!("Tree entry {:?}", entry.name),
                    );
                }
                checks.extend(extra_checks);
            }
            ObjectLinks::Tag {
                target,
                target_type,
            } => {
                follow(target, Ok(target_type), "Annotated tag target".into());
            }
        }
    }

    let errors = checks.len() - before;
    let details = if errors == 0 {
        Ok(format!(
            "All reachable links verified ({} objects)",
            seen.len()
        ))
    } else {
        Err(format!("{errors} broken reachable link(s)"))
    };
    checks.push(check("dag_connectivity", details));
}

fn check_target(
    graph: &HashMap<ObjectHash, ObjectLinks>,
    hash: &ObjectHash,
    expected: Option<&str>,
) -> Result<(), String> {
    if !ObjectHash::is_full_hex(hash.as_str()) {
        return Err(format!("Invalid object ID {:?}", hash.short()));
    }
    let kind = graph
        .get(hash)
        .ok_or_else(|| format!("Object {hash} is missing or corrupt"))?
        .kind();
    if let Some(expected) = expected.filter(|expected| *expected != kind) {
        return Err(format!("Object {hash} is a {kind}, expected {expected}"));
    }
    Ok(())
}

fn check(name: impl Into<String>, result: Result<String, String>) -> VerifyResult {
    let (status, details) = match result {
        Ok(details) => ("ok", details),
        Err(details) => ("error", details),
    };
    VerifyResult {
        check: name.into(),
        status: status.into(),
        details: Some(details),
    }
}

fn verify_index(
    repo_root: &Path,
    graph: &HashMap<ObjectHash, ObjectLinks>,
) -> Result<String, crate::errors::LitError> {
    let index = crate::storage::Index::load(repo_root)?;
    check_index_entries(&index, |hash| {
        matches!(graph.get(hash), Some(ObjectLinks::Blob))
    })?;
    Ok(format!(
        "All {} index entries reference valid blobs",
        index.entries.len()
    ))
}

pub(super) fn validate_index_entries(
    index: &crate::storage::Index,
    store: &ObjectStore,
) -> Result<(), String> {
    check_index_entries(index, |hash| {
        matches!(store.read_verified(hash), Ok(Object::Blob(_)))
    })
}

fn check_index_entries(
    index: &crate::storage::Index,
    valid_blob: impl Fn(&ObjectHash) -> bool,
) -> Result<(), String> {
    for (path, entry) in &index.entries {
        if path != &entry.path {
            return Err(format!("Malformed index entry for {}", entry.path));
        }
        // External 40-hex Git submodule IDs have no local blob object.
        if entry.mode == "160000"
            && entry.hash.len() == 40
            && entry.hash.bytes().all(|b| b.is_ascii_hexdigit())
        {
            continue;
        }
        if !ObjectHash::is_full_hex(&entry.hash) {
            return Err(format!("Malformed index entry for {}", entry.path));
        }
        let hash = ObjectHash::from_hex(entry.hash.clone());
        if !valid_blob(&hash) {
            return Err(format!(
                "Index entry for {} does not reference a valid blob {hash}",
                entry.path
            ));
        }
    }
    Ok(())
}
