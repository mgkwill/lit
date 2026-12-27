use crate::core::refs::{decode_ref_bytes, read_ref_file};
use crate::core::{find_repo_root, Object, ObjectHash};
use crate::errors::LitError;
use crate::response::{CommandResponse, GcResponse};
use crate::storage::{pack, Index, ObjectStore};
use byteorder::{BigEndian, WriteBytesExt};
use flate2::{write::ZlibEncoder, Compression};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fs::{self, File};
use std::io::{BufWriter, ErrorKind, Write};
use std::path::{Path, PathBuf};

// Preserve the existing library entry points for native packs.
#[allow(unused_imports)]
pub use crate::storage::pack::{
    load_pack_index, read_pack_object, write_pack, write_pack_index, PackEntry, PackIndexEntry,
};

const PACK_MAGIC: &[u8; 4] = b"LITP";
const HEADER_SIZE: u64 = 12;
const ENTRY_HEADER_SIZE: u64 = 17;

/// Detailed maintenance report returned when `--prune`, `--repack`, or `--dry-run` is specified.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GcMaintenanceResponse {
    pub objects_packed: u64,
    pub packs_created: u64,
    pub loose_removed: u64,
    pub bytes_saved: u64,
    pub reachable_objects: u64,
    pub unreachable_objects: u64,
    pub unreachable_bytes: u64,
    pub objects_pruned: u64,
    pub bytes_reclaimed: u64,
    pub packs_before: u64,
    pub packs_after: u64,
    pub dry_run: bool,
    pub pruned: bool,
    pub repacked: bool,
    pub message: String,
}

impl CommandResponse for GcMaintenanceResponse {
    fn command_name(&self) -> &'static str {
        "gc"
    }

    fn human_readable(&self) -> String {
        format!(
            "{}\n  Reachable: {}\n  Unreachable: {} ({} bytes)\n  Pruned: {} ({} bytes reclaimed)\n  Packs: {} -> {}\n  Objects packed: {}\n  Loose removed: {}",
            self.message,
            self.reachable_objects,
            self.unreachable_objects,
            self.unreachable_bytes,
            self.objects_pruned,
            self.bytes_reclaimed,
            self.packs_before,
            self.packs_after,
            self.objects_packed,
            self.loose_removed,
        )
    }
}

/// Execute the default `gc` command (100% compatible with legacy behavior):
/// packs loose objects into a new pack file, keeps unreferenced objects, allows multiple packs.
pub fn execute() -> Result<GcResponse, LitError> {
    let repo_root = find_repo_root()?;
    let _guard = super::transaction::lock_writes(&repo_root)?;
    if repo_root
        .join(".lit/transaction.json")
        .try_exists()
        .map_err(|e| e.to_string())?
    {
        return Err("Finish the active transaction before packing objects.".into());
    }
    super::merge::require_inactive(&repo_root)?;
    let store = ObjectStore::new(&repo_root);
    let format = if store.encryption_enabled()? {
        pack::Format::Encrypted
    } else {
        pack::Format::Plain
    };

    let all_hashes = store
        .list_loose()
        .map_err(|e| format!("Failed to list objects: {}", e))?;

    if all_hashes.is_empty() {
        return Ok(GcResponse {
            objects_packed: 0,
            packs_created: 0,
            loose_removed: 0,
            bytes_saved: 0,
            message: "No objects to pack".to_string(),
        });
    }

    let loose_bytes = all_hashes.iter().try_fold(0u64, |bytes, hash| {
        store
            .loose_size(hash)
            .map(|size| bytes.saturating_add(size))
    })?;
    let packs_dir = repo_root.join(".lit/packs");
    fs::create_dir_all(&packs_dir)?;
    let staging = tempfile::tempdir_in(&packs_dir)?;
    let staged_pack = staging.path().join("objects.pack");
    let staged_index = staging.path().join("objects.idx");
    let entries = pack::write_loose(&store, &all_hashes, &staged_pack, format)?;
    pack::write_index(&entries, &staged_index, format)?;

    for (hash, location) in pack::indexed_objects(&staged_index)? {
        store.with_cipher(false, |cipher| location.read(&hash, Some(cipher)))?;
    }

    let pack_bytes = fs::metadata(&staged_pack)?.len();
    let index_bytes = fs::metadata(&staged_index)?.len();
    let name = format!("pack-{}", uuid::Uuid::new_v4());
    let pack_path = packs_dir.join(format!("{name}.pack"));
    let index_path = packs_dir.join(format!("{name}.idx"));

    // Durably publish the pack before its index, then remove loose copies.
    sync_directory(&repo_root.join(".lit"))?;
    fs::rename(staged_pack, &pack_path)?;
    sync_directory(&packs_dir)?;
    fs::rename(staged_index, &index_path)?;
    sync_directory(&packs_dir)?;

    let mut loose_removed = 0;
    for hash in &all_hashes {
        if store.remove_loose(hash)? {
            loose_removed += 1;
        }
    }

    let bytes_saved = loose_bytes.saturating_sub(pack_bytes + index_bytes);

    Ok(GcResponse {
        objects_packed: all_hashes.len() as u64,
        packs_created: 1,
        loose_removed,
        bytes_saved,
        message: format!(
            "Packed {} objects into {} ({} bytes saved)",
            all_hashes.len(),
            pack_path.display(),
            bytes_saved
        ),
    })
}

/// Execute explicit maintenance GC (`--prune`, `--repack`, `--dry-run`).
pub fn execute_with_options(
    prune: bool,
    repack: bool,
    dry_run: bool,
) -> Result<GcMaintenanceResponse, LitError> {
    let repo_root = find_repo_root()?;
    execute_in_with_options(&repo_root, prune, repack, dry_run)
}

/// Execute explicit maintenance GC in a specific repository root.
pub fn execute_in_with_options(
    repo_root: &Path,
    prune: bool,
    repack: bool,
    dry_run: bool,
) -> Result<GcMaintenanceResponse, LitError> {
    // Hold the write lock for mutating maintenance operations; dry-run stays strictly read-only.
    let _guard = if dry_run {
        None
    } else {
        Some(super::transaction::lock_writes(repo_root)?)
    };

    let store = ObjectStore::new(repo_root);
    let format = if store.encryption_enabled()? {
        pack::Format::Encrypted
    } else {
        pack::Format::Plain
    };

    let packs_dir = repo_root.join(".lit/packs");
    let pack_indexes = list_pack_indexes(&packs_dir)?;
    let packs_before = pack_indexes.len() as u64;

    // Parse all pack indexes up front (fail-closed if any pack index is corrupt).
    let mut packed_sizes: HashMap<ObjectHash, u64> = HashMap::new();
    let mut pack_members: Vec<(PathBuf, PathBuf, Vec<ObjectHash>)> = Vec::new();
    let mut all_packed: HashSet<ObjectHash> = HashSet::new();
    for idx_path in &pack_indexes {
        let pack_path = idx_path.with_extension("pack");
        let entries = pack::load_pack_index(idx_path)?;
        let pack_len = fs::metadata(&pack_path)?.len();
        let mut by_offset: Vec<(u64, ObjectHash)> = entries
            .into_iter()
            .map(|(h, (_, offset))| (offset, ObjectHash::from_hex(h)))
            .collect();
        by_offset.sort_unstable_by_key(|(offset, _)| *offset);
        let mut members = Vec::with_capacity(by_offset.len());
        for (i, (offset, hash)) in by_offset.iter().enumerate() {
            let end = by_offset
                .get(i + 1)
                .map_or(pack_len, |(next_off, _)| *next_off);
            let size = end.saturating_sub(*offset);
            packed_sizes.entry(hash.clone()).or_insert(size);
            all_packed.insert(hash.clone());
            members.push(hash.clone());
        }
        pack_members.push((idx_path.clone(), pack_path, members));
    }

    let loose_hashes = store
        .list_loose()
        .map_err(|e| format!("Failed to list loose objects: {e}"))?;
    let mut loose_sizes: HashMap<ObjectHash, u64> = HashMap::new();
    for hash in &loose_hashes {
        loose_sizes.insert(hash.clone(), store.loose_size(hash)?);
    }

    let mut all_objects: HashSet<ObjectHash> = all_packed.clone();
    for hash in &loose_hashes {
        all_objects.insert(hash.clone());
    }

    // Collect full root set and mark reachable graph (fail-closed on any parse/read error).
    let roots = collect_gc_roots(repo_root)?;
    let reachable = mark_reachable(&store, &roots)?;

    let unreachable_objects: Vec<ObjectHash> = all_objects
        .iter()
        .filter(|h| !reachable.contains(*h))
        .cloned()
        .collect();
    let unreachable_set: HashSet<ObjectHash> = unreachable_objects.iter().cloned().collect();

    let mut unreachable_bytes = 0u64;
    for hash in &unreachable_objects {
        if let Some(sz) = loose_sizes.get(hash) {
            unreachable_bytes = unreachable_bytes.saturating_add(*sz);
        }
        if let Some(sz) = packed_sizes.get(hash) {
            unreachable_bytes = unreachable_bytes.saturating_add(*sz);
        }
    }

    if dry_run {
        let estimated_packs_after = if repack && !reachable.is_empty() {
            1
        } else if prune
            && pack_members
                .iter()
                .any(|(_, _, ms)| ms.iter().any(|h| unreachable_set.contains(h)))
        {
            u64::from(
                all_objects
                    .iter()
                    .any(|h| reachable.contains(h) && all_packed.contains(h)),
            )
        } else {
            packs_before
        };

        return Ok(GcMaintenanceResponse {
            objects_packed: 0,
            packs_created: 0,
            loose_removed: 0,
            bytes_saved: 0,
            reachable_objects: reachable.len() as u64,
            unreachable_objects: unreachable_objects.len() as u64,
            unreachable_bytes,
            objects_pruned: 0,
            bytes_reclaimed: 0,
            packs_before,
            packs_after: estimated_packs_after,
            dry_run: true,
            pruned: false,
            repacked: false,
            message: format!(
                "Dry run: {} reachable, {} unreachable ({} bytes) across {} pack(s)",
                reachable.len(),
                unreachable_objects.len(),
                unreachable_bytes,
                packs_before
            ),
        });
    }

    let packs_have_unreachable = pack_members
        .iter()
        .any(|(_, _, ms)| ms.iter().any(|h| unreachable_set.contains(h)));

    let need_repack = repack
        && (pack_members.len() > 1
            || (!loose_hashes.is_empty() && !pack_members.is_empty())
            || (pack_members.is_empty() && !loose_hashes.is_empty()));
    let need_rewrite_packs_for_prune = prune && packs_have_unreachable;

    let mut objects_packed = 0u64;
    let mut packs_created = 0u64;
    let mut loose_removed = 0u64;
    let mut objects_pruned = 0u64;
    let mut bytes_reclaimed = 0u64;
    let mut bytes_saved = 0u64;
    let mut did_repack = false;

    let old_pack_bytes: u64 =
        pack_members
            .iter()
            .try_fold(0u64, |acc, (idx, pack_p, _)| -> Result<u64, LitError> {
                let il = fs::metadata(idx)?.len();
                let pl = fs::metadata(pack_p)?.len();
                Ok(acc.saturating_add(il).saturating_add(pl))
            })?;

    if need_repack || need_rewrite_packs_for_prune {
        // Choose exact objects to include in the consolidated replacement pack.
        let mut target_objects: Vec<ObjectHash> = if repack {
            if prune {
                all_objects
                    .iter()
                    .filter(|h| reachable.contains(*h))
                    .cloned()
                    .collect()
            } else {
                all_objects.iter().cloned().collect()
            }
        } else {
            // Prune-only rewrite: keep reachable objects that were already packed.
            all_packed
                .iter()
                .filter(|h| reachable.contains(*h))
                .cloned()
                .collect()
        };
        target_objects.sort_unstable_by(|a, b| a.as_str().cmp(b.as_str()));

        let mut new_pack_bytes = 0u64;
        let mut new_index_bytes = 0u64;
        let mut published_new_pack = false;

        if !target_objects.is_empty() {
            fs::create_dir_all(&packs_dir)?;
            let staging = tempfile::tempdir_in(&packs_dir)?;
            let staged_pack = staging.path().join("objects.pack");
            let staged_index = staging.path().join("objects.idx");

            let entries = write_pack_from_store(&store, &target_objects, &staged_pack, format)?;
            pack::write_index(&entries, &staged_index, format)?;

            // Verify every single object in the staged pack before publication.
            for (hash, location) in pack::indexed_objects(&staged_index)? {
                store.with_cipher(false, |cipher| location.read(&hash, Some(cipher)))?;
            }

            new_pack_bytes = fs::metadata(&staged_pack)?.len();
            new_index_bytes = fs::metadata(&staged_index)?.len();

            let name = format!("pack-{}", uuid::Uuid::new_v4());
            let pack_path = packs_dir.join(format!("{name}.pack"));
            let index_path = packs_dir.join(format!("{name}.idx"));

            // Atomically publish new pack BEFORE new index; keep old packs intact until
            // the new pack+index are durably fsynced and visible!
            sync_directory(&repo_root.join(".lit"))?;
            fs::rename(&staged_pack, &pack_path)?;
            sync_directory(&packs_dir)?;
            fs::rename(&staged_index, &index_path)?;
            sync_directory(&packs_dir)?;

            published_new_pack = true;
            objects_packed = target_objects.len() as u64;
            packs_created = 1;
            did_repack = repack;
        }

        // Now safely retire old pack indexes first (so new readers stop picking old packs),
        // then unlink the old pack files.
        for (idx_path, _, _) in &pack_members {
            match fs::remove_file(idx_path) {
                Ok(()) => {}
                Err(e) if e.kind() == ErrorKind::NotFound => {}
                Err(e) => return Err(format!("Failed to remove old pack index: {e}").into()),
            }
        }
        if !pack_members.is_empty() {
            sync_directory(&packs_dir)?;
        }
        for (_, pack_path, _) in &pack_members {
            match fs::remove_file(pack_path) {
                Ok(()) => {}
                Err(e) if e.kind() == ErrorKind::NotFound => {}
                Err(e) => return Err(format!("Failed to remove old pack file: {e}").into()),
            }
        }
        if !pack_members.is_empty() {
            sync_directory(&packs_dir)?;
        }

        if repack {
            // Loose objects that were consolidated into the new pack can now be removed.
            let loose_input_bytes: u64 = loose_hashes
                .iter()
                .filter_map(|h| loose_sizes.get(h))
                .copied()
                .sum();
            for hash in &loose_hashes {
                if store.remove_loose(hash)? {
                    loose_removed += 1;
                }
            }
            let new_total = new_pack_bytes.saturating_add(new_index_bytes);
            let old_total = old_pack_bytes.saturating_add(loose_input_bytes);
            bytes_saved = old_total.saturating_sub(new_total);
        } else if published_new_pack || !pack_members.is_empty() {
            let new_total = new_pack_bytes.saturating_add(new_index_bytes);
            bytes_reclaimed =
                bytes_reclaimed.saturating_add(old_pack_bytes.saturating_sub(new_total));
        }
    }

    if prune {
        // Sweep unreachable loose objects (those not already deleted during repack).
        for hash in &loose_hashes {
            if unreachable_set.contains(hash) && store.remove_loose(hash)? {
                let sz = loose_sizes.get(hash).copied().unwrap_or(0);
                bytes_reclaimed = bytes_reclaimed.saturating_add(sz);
            }
        }
        objects_pruned = unreachable_objects.len() as u64;
        if bytes_reclaimed == 0 && unreachable_bytes > 0 && !need_rewrite_packs_for_prune {
            bytes_reclaimed = unreachable_bytes;
        }
    }

    let packs_after = list_pack_indexes(&packs_dir)?.len() as u64;

    let mut summary_parts = Vec::new();
    if prune {
        summary_parts.push(format!("pruned {objects_pruned} unreachable object(s)"));
    }
    if did_repack {
        summary_parts.push(format!(
            "repacked {packs_before} pack(s) into {packs_after} ({objects_packed} object(s))"
        ));
    }
    if summary_parts.is_empty() {
        summary_parts.push("repository already optimal".to_string());
    }

    Ok(GcMaintenanceResponse {
        objects_packed,
        packs_created,
        loose_removed,
        bytes_saved,
        reachable_objects: reachable.len() as u64,
        unreachable_objects: unreachable_objects.len() as u64,
        unreachable_bytes,
        objects_pruned,
        bytes_reclaimed,
        packs_before,
        packs_after,
        dry_run: false,
        pruned: prune,
        repacked: did_repack,
        message: format!("GC complete: {}", summary_parts.join(", ")),
    })
}

fn list_pack_indexes(packs_dir: &Path) -> Result<Vec<PathBuf>, LitError> {
    let mut indexes = Vec::new();
    match fs::read_dir(packs_dir) {
        Ok(entries) => {
            for entry in entries {
                let path = entry?.path();
                if path.extension().is_some_and(|ext| ext == "idx") {
                    indexes.push(path);
                }
            }
        }
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(format!("Failed to list packs: {e}").into()),
    }
    indexes.sort();
    Ok(indexes)
}

fn write_pack_from_store(
    store: &ObjectStore,
    hashes: &[ObjectHash],
    pack_path: &Path,
    format: pack::Format,
) -> Result<Vec<PackIndexEntry>, LitError> {
    let mut out = BufWriter::new(File::create(pack_path)?);
    out.write_all(PACK_MAGIC)?;
    out.write_u32::<BigEndian>(format as u32)?;
    let count = u32::try_from(hashes.len())
        .map_err(|_| LitError::repository("Too many objects for pack format"))?;
    out.write_u32::<BigEndian>(count)?;

    let mut index = Vec::with_capacity(hashes.len());
    let mut offset = HEADER_SIZE;
    for hash in hashes {
        let object = store.read_verified(hash)?;
        let kind = match &object {
            Object::Blob(_) => 1u8,
            Object::Tree(_) => 2u8,
            Object::Commit(_) => 3u8,
            Object::Tag(_) => 4u8,
        };
        let raw = object.to_bytes();
        let mut encoder = ZlibEncoder::new(Vec::new(), Compression::best());
        encoder.write_all(&raw)?;
        let compressed = encoder.finish()?;
        let data = match format {
            pack::Format::Plain => compressed,
            pack::Format::Encrypted => {
                store.with_cipher(false, |cipher| cipher.encrypt(&compressed))?
            }
        };
        index.push(PackIndexEntry {
            hash: hash.clone(),
            offset,
            crc32: crc32fast::hash(&data),
        });
        out.write_u8(kind)?;
        out.write_u64::<BigEndian>(raw.len() as u64)?;
        out.write_u64::<BigEndian>(data.len() as u64)?;
        out.write_all(&data)?;
        offset = offset
            .checked_add(ENTRY_HEADER_SIZE)
            .and_then(|v| v.checked_add(data.len() as u64))
            .ok_or_else(|| LitError::repository("Pack file offset overflow"))?;
    }
    out.flush()?;
    out.get_ref().sync_all()?;
    Ok(index)
}

/// Collect the complete, fail-closed GC root set:
/// - All refs under `.lit/refs/` (heads, tags, remotes, agents, workspace/base, etc.)
/// - Detached `HEAD`
/// - `.lit/index` (skipping `160000` gitlinks)
/// - `.lit/reflog/*`
/// - `.lit/stash`
/// - `.lit/merge/*`
/// - `.lit/rebase/*`
/// - `.lit/transaction.json`
fn collect_gc_roots(repo_root: &Path) -> Result<HashSet<ObjectHash>, LitError> {
    let lit_dir = repo_root.join(".lit");
    let mut roots = HashSet::new();

    // 1. All refs recursively (heads/*, tags/*, remotes/*, agents/*, workspace/base, etc.)
    collect_refs_recursive(repo_root, &lit_dir.join("refs"), &mut roots)?;

    // 2. Detached HEAD (and validate attached HEAD syntax)
    collect_head_root(repo_root, &lit_dir.join("HEAD"), &mut roots)?;

    // 3. Staging index (.lit/index), skipping 160000 gitlinks
    collect_index_roots(repo_root, &lit_dir.join("index"), &mut roots)?;

    // 4. Reflogs (.lit/reflog/*)
    collect_reflog_roots(&lit_dir.join("reflog"), &mut roots)?;

    // 5. Stash (.lit/stash)
    collect_stash_roots(&lit_dir.join("stash"), &mut roots)?;

    // 6. Active merge state (.lit/merge/*)
    collect_merge_roots(repo_root, &lit_dir.join("merge"), &mut roots)?;

    // 7. Active rebase state (.lit/rebase/*)
    collect_rebase_roots(&lit_dir.join("rebase"), &mut roots)?;

    // 8. Active transaction journal (.lit/transaction.json)
    collect_transaction_roots(repo_root, &lit_dir.join("transaction.json"), &mut roots)?;

    Ok(roots)
}

fn require_valid_oid(value: &str, source: &str) -> Result<ObjectHash, LitError> {
    let trimmed = value.trim();
    if !ObjectHash::is_full_hex(trimmed) {
        return Err(LitError::repository(format!(
            "Refusing to prune: invalid object ID in {source}: '{trimmed}'"
        )));
    }
    Ok(ObjectHash::from_hex(trimmed.to_owned()))
}

fn is_zero_oid(value: &str) -> bool {
    value == super::reflog::ZERO_HASH
}

fn collect_refs_recursive(
    repo_root: &Path,
    dir: &Path,
    roots: &mut HashSet<ObjectHash>,
) -> Result<(), LitError> {
    match fs::symlink_metadata(dir) {
        Ok(meta) if meta.file_type().is_dir() => {}
        Ok(_) => {
            return Err(LitError::repository(format!(
                "Refusing to prune: expected directory at {}",
                dir.display()
            )))
        }
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            return Err(LitError::repository(format!(
                "Refusing to prune: cannot inspect {}: {e}",
                dir.display()
            )))
        }
    }

    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)?;
        if meta.file_type().is_dir() {
            collect_refs_recursive(repo_root, &path, roots)?;
        } else if meta.file_type().is_file() {
            let content = read_ref_file(repo_root, &path).map_err(|e| {
                LitError::repository(format!(
                    "Refusing to prune: cannot read ref {}: {e}",
                    path.display()
                ))
            })?;
            let trimmed = content.trim();
            if trimmed.starts_with("ref:") {
                // Symbolic ref — verify target name is well-formed (actual target file walked separately).
                let target = trimmed.trim_start_matches("ref:").trim();
                if target.is_empty() || target.contains("..") {
                    return Err(LitError::repository(format!(
                        "Refusing to prune: invalid symbolic ref in {}",
                        path.display()
                    )));
                }
            } else {
                roots.insert(require_valid_oid(trimmed, &path.display().to_string())?);
            }
        } else {
            return Err(LitError::repository(format!(
                "Refusing to prune: non-regular ref entry at {}",
                path.display()
            )));
        }
    }
    Ok(())
}

fn collect_head_root(
    repo_root: &Path,
    head_path: &Path,
    roots: &mut HashSet<ObjectHash>,
) -> Result<(), LitError> {
    match fs::symlink_metadata(head_path) {
        Ok(meta) if meta.file_type().is_file() => {}
        Ok(_) => {
            return Err(LitError::repository(
                "Refusing to prune: .lit/HEAD is not a regular file",
            ))
        }
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(format!("Refusing to prune: cannot inspect HEAD: {e}").into()),
    }
    let content = read_ref_file(repo_root, head_path)
        .map_err(|e| format!("Refusing to prune: cannot read HEAD: {e}"))?;
    let trimmed = content.trim();
    if let Some(target) = trimmed.strip_prefix("ref:") {
        let target = target.trim();
        if target.is_empty() || target.contains("..") {
            return Err("Refusing to prune: invalid symbolic HEAD".into());
        }
        let target_path = repo_root.join(".lit").join(target);
        match fs::symlink_metadata(&target_path) {
            Ok(meta) if meta.file_type().is_file() => {
                let target_val = read_ref_file(repo_root, &target_path)
                    .map_err(|e| format!("Refusing to prune: cannot read HEAD target: {e}"))?;
                roots.insert(require_valid_oid(
                    &target_val,
                    &target_path.display().to_string(),
                )?);
            }
            Ok(_) => {
                return Err("Refusing to prune: HEAD target is not a regular file".into());
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {
                // Unborn branch — no commit root yet.
            }
            Err(e) => {
                return Err(format!("Refusing to prune: cannot inspect HEAD target: {e}").into());
            }
        }
    } else {
        roots.insert(require_valid_oid(trimmed, ".lit/HEAD")?);
    }
    Ok(())
}

fn collect_index_roots(
    repo_root: &Path,
    index_path: &Path,
    roots: &mut HashSet<ObjectHash>,
) -> Result<(), LitError> {
    match fs::symlink_metadata(index_path) {
        Ok(meta) if meta.file_type().is_file() => {}
        Ok(_) => {
            return Err(LitError::repository(
                "Refusing to prune: .lit/index is not a regular file",
            ))
        }
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(format!("Refusing to prune: cannot inspect index: {e}").into()),
    }
    let index = Index::load(repo_root)
        .map_err(|e| format!("Refusing to prune: cannot parse .lit/index: {e}"))?;
    for entry in index.entries.values() {
        if entry.mode == "160000" {
            // Skip gitlinks (external submodule commits).
            continue;
        }
        roots.insert(require_valid_oid(
            &entry.hash,
            &format!(".lit/index entry '{}'", entry.path),
        )?);
    }
    Ok(())
}

fn collect_reflog_roots(
    reflog_dir: &Path,
    roots: &mut HashSet<ObjectHash>,
) -> Result<(), LitError> {
    #[derive(Deserialize)]
    struct ReflogRecord {
        old_hash: String,
        new_hash: String,
    }
    #[derive(Deserialize)]
    struct ReflogFile {
        entries: Vec<ReflogRecord>,
    }

    match fs::symlink_metadata(reflog_dir) {
        Ok(meta) if meta.file_type().is_dir() => {}
        Ok(_) => {
            return Err(LitError::repository(
                "Refusing to prune: .lit/reflog is not a directory",
            ))
        }
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(format!("Refusing to prune: cannot inspect reflog dir: {e}").into()),
    }

    for entry in fs::read_dir(reflog_dir)? {
        let path = entry?.path();
        let meta = fs::symlink_metadata(&path)?;
        if !meta.file_type().is_file() {
            return Err(LitError::repository(format!(
                "Refusing to prune: non-regular entry in .lit/reflog: {}",
                path.display()
            )));
        }
        let data = fs::read_to_string(&path).map_err(|e| {
            format!(
                "Refusing to prune: cannot read reflog {}: {e}",
                path.display()
            )
        })?;
        let parsed: ReflogFile = serde_json::from_str(&data).map_err(|e| {
            format!(
                "Refusing to prune: malformed reflog {}: {e}",
                path.display()
            )
        })?;
        for rec in parsed.entries {
            let old_trimmed = rec.old_hash.trim();
            if !is_zero_oid(old_trimmed) {
                roots.insert(require_valid_oid(old_trimmed, &path.display().to_string())?);
            }
            let new_trimmed = rec.new_hash.trim();
            if !is_zero_oid(new_trimmed) {
                roots.insert(require_valid_oid(new_trimmed, &path.display().to_string())?);
            }
        }
    }
    Ok(())
}

fn collect_stash_roots(stash_path: &Path, roots: &mut HashSet<ObjectHash>) -> Result<(), LitError> {
    #[derive(Deserialize)]
    struct StashEntry {
        head_commit: String,
        index_tree: String,
        worktree_tree: String,
    }
    #[derive(Deserialize)]
    struct StashList {
        entries: Vec<StashEntry>,
    }

    match fs::symlink_metadata(stash_path) {
        Ok(meta) if meta.file_type().is_file() => {}
        Ok(_) => {
            return Err(LitError::repository(
                "Refusing to prune: .lit/stash is not a regular file",
            ))
        }
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(format!("Refusing to prune: cannot inspect .lit/stash: {e}").into()),
    }

    let data = fs::read_to_string(stash_path)
        .map_err(|e| format!("Refusing to prune: cannot read .lit/stash: {e}"))?;
    let list: StashList = serde_json::from_str(&data)
        .map_err(|e| format!("Refusing to prune: malformed .lit/stash: {e}"))?;
    for entry in list.entries {
        roots.insert(require_valid_oid(
            &entry.head_commit,
            ".lit/stash head_commit",
        )?);
        roots.insert(require_valid_oid(
            &entry.index_tree,
            ".lit/stash index_tree",
        )?);
        roots.insert(require_valid_oid(
            &entry.worktree_tree,
            ".lit/stash worktree_tree",
        )?);
    }
    Ok(())
}

fn collect_merge_roots(
    repo_root: &Path,
    merge_dir: &Path,
    roots: &mut HashSet<ObjectHash>,
) -> Result<(), LitError> {
    #[derive(Deserialize)]
    struct MergeEntry {
        hash: String,
        mode: String,
    }
    #[derive(Deserialize)]
    struct MergeFileChange {
        before: Option<MergeEntry>,
        after: Option<MergeEntry>,
        #[serde(default)]
        marked_entry: Option<MergeEntry>,
    }
    #[derive(Deserialize)]
    struct MergeWorktreeDoc {
        #[serde(default)]
        changes: BTreeMap<String, MergeFileChange>,
        #[serde(default)]
        original_index: Option<Vec<u8>>,
    }

    match fs::symlink_metadata(merge_dir) {
        Ok(meta) if meta.file_type().is_dir() => {}
        Ok(_) => {
            return Err(LitError::repository(
                "Refusing to prune: .lit/merge is not a directory",
            ))
        }
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(format!("Refusing to prune: cannot inspect .lit/merge: {e}").into()),
    }

    for marker in ["MERGE_HEAD", "ORIG_HEAD", "RESULT"] {
        let path = merge_dir.join(marker);
        match fs::symlink_metadata(&path) {
            Ok(meta) if meta.file_type().is_file() => {
                let text = read_ref_file(repo_root, &path).map_err(|e| {
                    format!("Refusing to prune: cannot read .lit/merge/{marker}: {e}")
                })?;
                roots.insert(require_valid_oid(&text, &format!(".lit/merge/{marker}"))?);
            }
            Ok(_) => {
                return Err(LitError::repository(format!(
                    "Refusing to prune: .lit/merge/{marker} is not a regular file"
                )))
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {
                if marker == "MERGE_HEAD" {
                    return Err("Refusing to prune: active .lit/merge is missing MERGE_HEAD".into());
                }
            }
            Err(e) => {
                return Err(
                    format!("Refusing to prune: cannot inspect .lit/merge/{marker}: {e}").into(),
                )
            }
        }
    }

    let conflicts_path = merge_dir.join("conflicts.json");
    match fs::symlink_metadata(&conflicts_path) {
        Ok(meta) if meta.file_type().is_file() => {
            let bytes = fs::read(&conflicts_path).map_err(|e| {
                format!("Refusing to prune: cannot read .lit/merge/conflicts.json: {e}")
            })?;
            let _: serde_json::Value = serde_json::from_slice(&bytes).map_err(|e| {
                format!("Refusing to prune: malformed .lit/merge/conflicts.json: {e}")
            })?;
        }
        Ok(_) => {
            return Err("Refusing to prune: .lit/merge/conflicts.json is not a regular file".into())
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => {
            return Err(format!("Refusing to prune: cannot inspect conflicts.json: {e}").into())
        }
    }

    let wt_path = merge_dir.join("worktree.json");
    match fs::symlink_metadata(&wt_path) {
        Ok(meta) if meta.file_type().is_file() => {
            let bytes = fs::read(&wt_path).map_err(|e| {
                format!("Refusing to prune: cannot read .lit/merge/worktree.json: {e}")
            })?;
            let wt: MergeWorktreeDoc = serde_json::from_slice(&bytes).map_err(|e| {
                format!("Refusing to prune: malformed .lit/merge/worktree.json: {e}")
            })?;
            for (path, change) in wt.changes {
                for entry in [change.before, change.after, change.marked_entry]
                    .into_iter()
                    .flatten()
                {
                    if entry.mode == "160000" {
                        continue;
                    }
                    roots.insert(require_valid_oid(
                        &entry.hash,
                        &format!(".lit/merge/worktree.json '{path}'"),
                    )?);
                }
            }
            if let Some(orig_index_bytes) = wt.original_index {
                let idx = Index::decode(repo_root, &orig_index_bytes, None).map_err(|e| {
                    format!("Refusing to prune: malformed original_index in worktree.json: {e}")
                })?;
                for entry in idx.entries.values() {
                    if entry.mode == "160000" {
                        continue;
                    }
                    roots.insert(require_valid_oid(
                        &entry.hash,
                        &format!(".lit/merge/worktree.json original_index '{}'", entry.path),
                    )?);
                }
            }
        }
        Ok(_) => {
            return Err("Refusing to prune: .lit/merge/worktree.json is not a regular file".into())
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => {
            return Err(format!("Refusing to prune: cannot inspect worktree.json: {e}").into())
        }
    }

    Ok(())
}

fn collect_rebase_roots(
    rebase_dir: &Path,
    roots: &mut HashSet<ObjectHash>,
) -> Result<(), LitError> {
    #[derive(Deserialize)]
    struct TodoEntry {
        hash: String,
    }
    #[derive(Deserialize)]
    struct RebaseProgressDoc {
        #[serde(default)]
        current_parent: Option<String>,
        #[serde(default)]
        previous_commit: Option<String>,
        #[serde(default)]
        paused_tree: Option<String>,
    }

    match fs::symlink_metadata(rebase_dir) {
        Ok(meta) if meta.file_type().is_dir() => {}
        Ok(_) => {
            return Err(LitError::repository(
                "Refusing to prune: .lit/rebase is not a directory",
            ))
        }
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(format!("Refusing to prune: cannot inspect .lit/rebase: {e}").into()),
    }

    for marker in ["orig_head", "onto"] {
        let path = rebase_dir.join(marker);
        match fs::symlink_metadata(&path) {
            Ok(meta) if meta.file_type().is_file() => {
                let text = fs::read_to_string(&path).map_err(|e| {
                    format!("Refusing to prune: cannot read .lit/rebase/{marker}: {e}")
                })?;
                roots.insert(require_valid_oid(&text, &format!(".lit/rebase/{marker}"))?);
            }
            Ok(_) => {
                return Err(LitError::repository(format!(
                    "Refusing to prune: .lit/rebase/{marker} is not a regular file"
                )))
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => {
                return Err(
                    format!("Refusing to prune: cannot inspect .lit/rebase/{marker}: {e}").into(),
                )
            }
        }
    }

    let todo_path = rebase_dir.join("todo.json");
    match fs::symlink_metadata(&todo_path) {
        Ok(meta) if meta.file_type().is_file() => {
            let text = fs::read_to_string(&todo_path).map_err(|e| {
                format!("Refusing to prune: cannot read .lit/rebase/todo.json: {e}")
            })?;
            let entries: Vec<TodoEntry> = serde_json::from_str(&text)
                .map_err(|e| format!("Refusing to prune: malformed .lit/rebase/todo.json: {e}"))?;
            for entry in entries {
                roots.insert(require_valid_oid(&entry.hash, ".lit/rebase/todo.json")?);
            }
        }
        Ok(_) => {
            return Err("Refusing to prune: .lit/rebase/todo.json is not a regular file".into())
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(format!("Refusing to prune: cannot inspect todo.json: {e}").into()),
    }

    let progress_path = rebase_dir.join("progress.json");
    match fs::symlink_metadata(&progress_path) {
        Ok(meta) if meta.file_type().is_file() => {
            let text = fs::read_to_string(&progress_path).map_err(|e| {
                format!("Refusing to prune: cannot read .lit/rebase/progress.json: {e}")
            })?;
            let prog: RebaseProgressDoc = serde_json::from_str(&text).map_err(|e| {
                format!("Refusing to prune: malformed .lit/rebase/progress.json: {e}")
            })?;
            for (field, val) in [
                ("current_parent", prog.current_parent),
                ("previous_commit", prog.previous_commit),
                ("paused_tree", prog.paused_tree),
            ] {
                if let Some(h) = val {
                    if !h.trim().is_empty() {
                        roots.insert(require_valid_oid(
                            &h,
                            &format!(".lit/rebase/progress.json {field}"),
                        )?);
                    }
                }
            }
        }
        Ok(_) => {
            return Err("Refusing to prune: .lit/rebase/progress.json is not a regular file".into())
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => {
            return Err(format!("Refusing to prune: cannot inspect progress.json: {e}").into())
        }
    }

    Ok(())
}

fn collect_transaction_roots(
    repo_root: &Path,
    tx_path: &Path,
    roots: &mut HashSet<ObjectHash>,
) -> Result<(), LitError> {
    #[derive(Deserialize)]
    struct WorkingFile {
        blob: ObjectHash,
    }
    #[derive(Deserialize)]
    struct Checkpoint {
        head: Option<Vec<u8>>,
        index: Option<Vec<u8>>,
        branch_ref: Option<Vec<u8>>,
        tracked: BTreeMap<String, Option<WorkingFile>>,
    }
    #[derive(Deserialize)]
    struct TxDoc {
        checkpoint: Option<Checkpoint>,
    }

    match fs::symlink_metadata(tx_path) {
        Ok(meta) if meta.file_type().is_file() => {}
        Ok(_) => {
            return Err(LitError::repository(
                "Refusing to prune: .lit/transaction.json is not a regular file",
            ))
        }
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            return Err(format!("Refusing to prune: cannot inspect transaction.json: {e}").into())
        }
    }

    let bytes = fs::read(tx_path)
        .map_err(|e| format!("Refusing to prune: cannot read .lit/transaction.json: {e}"))?;
    let tx: TxDoc = serde_json::from_slice(&bytes)
        .map_err(|e| format!("Refusing to prune: malformed .lit/transaction.json: {e}"))?;
    let checkpoint = tx.checkpoint.ok_or_else(|| {
        LitError::repository(
            "Refusing to prune: .lit/transaction.json is missing a recovery checkpoint",
        )
    })?;

    if let Some(head_bytes) = checkpoint.head {
        let text = decode_ref_bytes(repo_root, &head_bytes).map_err(|e| {
            format!("Refusing to prune: cannot decode HEAD in transaction checkpoint: {e}")
        })?;
        let trimmed = text.trim();
        if !trimmed.starts_with("ref:") && !trimmed.is_empty() {
            roots.insert(require_valid_oid(trimmed, ".lit/transaction.json head")?);
        }
    }
    if let Some(branch_bytes) = checkpoint.branch_ref {
        let text = decode_ref_bytes(repo_root, &branch_bytes).map_err(|e| {
            format!("Refusing to prune: cannot decode branch_ref in transaction checkpoint: {e}")
        })?;
        let trimmed = text.trim();
        if !trimmed.is_empty() {
            roots.insert(require_valid_oid(
                trimmed,
                ".lit/transaction.json branch_ref",
            )?);
        }
    }
    if let Some(index_bytes) = checkpoint.index {
        let idx = Index::decode(repo_root, &index_bytes, None).map_err(|e| {
            format!("Refusing to prune: malformed index in transaction checkpoint: {e}")
        })?;
        for entry in idx.entries.values() {
            if entry.mode == "160000" {
                continue;
            }
            roots.insert(require_valid_oid(
                &entry.hash,
                &format!(".lit/transaction.json index '{}'", entry.path),
            )?);
        }
    }
    for (path, wf) in checkpoint.tracked {
        if let Some(wf) = wf {
            roots.insert(require_valid_oid(
                wf.blob.as_str(),
                &format!(".lit/transaction.json tracked '{path}'"),
            )?);
        }
    }

    Ok(())
}

fn mark_reachable(
    store: &ObjectStore,
    roots: &HashSet<ObjectHash>,
) -> Result<HashSet<ObjectHash>, LitError> {
    let mut visited = HashSet::new();
    let mut queue: VecDeque<ObjectHash> = roots.iter().cloned().collect();

    while let Some(hash) = queue.pop_front() {
        if !visited.insert(hash.clone()) {
            continue;
        }
        let object = store.read_verified(&hash).map_err(|e| {
            LitError::repository(format!(
                "Refusing to prune: reachable object {} could not be verified: {e}",
                hash.short()
            ))
        })?;
        match object {
            Object::Blob(_) => {}
            Object::Tree(tree) => {
                for entry in tree.entries {
                    // Skip gitlinks (160000 / commit entries) cleanly.
                    if entry.mode == "160000" || entry.object_type == "commit" {
                        continue;
                    }
                    if !visited.contains(&entry.hash) {
                        queue.push_back(entry.hash);
                    }
                }
            }
            Object::Commit(commit) => {
                if !visited.contains(&commit.tree) {
                    queue.push_back(commit.tree);
                }
                for parent in commit.parents {
                    if !visited.contains(&parent) {
                        queue.push_back(parent);
                    }
                }
            }
            Object::Tag(tag) => {
                if !visited.contains(&tag.target) {
                    queue.push_back(tag.target);
                }
            }
        }
    }

    Ok(visited)
}

pub(super) fn sync_directory(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    fs::File::open(path)?.sync_all()?;
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}
