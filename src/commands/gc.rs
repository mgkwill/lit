use crate::core::merge::FileMergeResult;
use crate::core::refs::{decode_ref_bytes, read_ref_file};
use crate::core::{find_repo_root, Object, ObjectHash};
use crate::errors::LitError;
use crate::response::{CommandResponse, GcResponse};
use crate::storage::{pack, Index, ObjectStore};
use byteorder::{BigEndian, ReadBytesExt, WriteBytesExt};
use flate2::{bufread::ZlibDecoder, write::ZlibEncoder, Compression};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fs::{self, File};
use std::io::{BufReader, BufWriter, ErrorKind, Read, Seek, SeekFrom, Write};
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
    crate::core::repository_format::require_supported(&repo_root).map_err(LitError::repository)?;
    let _guard = super::transaction::lock_writes(&repo_root)?;
    if repo_root
        .join(".lit/transaction.json")
        .try_exists()
        .map_err(|e| e.to_string())?
    {
        return Err("Finish the active transaction before packing objects.".into());
    }
    super::merge::require_inactive(&repo_root)?;
    ensure_storage_dirs_confined(&repo_root)?;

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
    ensure_real_dir(&packs_dir, ".lit/packs")?;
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
///
/// NOTE: Full concurrent push/GC safety also requires transport-side staging or
/// durable temporary roots in `src/network/transport.rs` (outside Wave 2D scope).
pub fn execute_in_with_options(
    repo_root: &Path,
    prune: bool,
    repack: bool,
    dry_run: bool,
) -> Result<GcMaintenanceResponse, LitError> {
    // H8: Always reject unsupported repository formats (e.g. legacy refs.enc), including dry runs.
    crate::core::repository_format::require_supported(repo_root).map_err(LitError::repository)?;

    // Hold the write lock for mutating maintenance operations; dry-run stays strictly read-only.
    let _guard = if dry_run {
        None
    } else {
        Some(super::transaction::lock_writes(repo_root)?)
    };

    // C1: Reject symlinked `.lit`, `.lit/packs`, or `.lit/objects` before any enumeration/deletion.
    ensure_storage_dirs_confined(repo_root)?;

    let store = ObjectStore::new(repo_root);
    let format = if store.encryption_enabled()? {
        pack::Format::Encrypted
    } else {
        pack::Format::Plain
    };

    let packs_dir = repo_root.join(".lit/packs");
    let canonical_packs_dir = if packs_dir.symlink_metadata().is_ok() {
        Some(packs_dir.canonicalize()?)
    } else {
        None
    };
    let pack_indexes = list_pack_indexes(&packs_dir, canonical_packs_dir.as_deref())?;
    let packs_before = pack_indexes.len() as u64;

    // Parse all pack indexes up front (fail-closed if any pack index is corrupt or symlinked).
    let mut packed_sizes: HashMap<ObjectHash, u64> = HashMap::new();
    let mut packed_locations: HashMap<ObjectHash, (PathBuf, u64, u64)> = HashMap::new();
    let mut pack_members: Vec<(PathBuf, PathBuf, Vec<ObjectHash>)> = Vec::new();
    let mut all_packed: HashSet<ObjectHash> = HashSet::new();
    for idx_path in &pack_indexes {
        let pack_path = idx_path.with_extension("pack");
        ensure_confined_regular_file(&pack_path, canonical_packs_dir.as_deref(), ".lit/packs")?;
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
            packed_locations
                .entry(hash.clone())
                .or_insert_with(|| (pack_path.clone(), *offset, end));
            all_packed.insert(hash.clone());
            members.push(hash.clone());
        }
        pack_members.push((idx_path.clone(), pack_path, members));
    }

    let loose_hashes = store
        .list_loose()
        .map_err(|e| format!("Failed to list loose objects: {e}"))?;
    // C1: Reject non-canonical (e.g. uppercase on case-insensitive FS) loose object IDs
    // before marking or sweeping so an alias can never be deleted as unreachable.
    for hash in &loose_hashes {
        if !is_canonical_oid(hash.as_str()) {
            return Err(LitError::repository(format!(
                "Refusing maintenance: non-canonical loose object name '{}'",
                hash.as_str()
            )));
        }
    }
    let loose_set: HashSet<ObjectHash> = loose_hashes.iter().cloned().collect();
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
        let would_repack = repack
            && (pack_members.len() > 1
                || (!loose_hashes.is_empty() && !pack_members.is_empty())
                || (pack_members.is_empty() && !loose_hashes.is_empty()));
        let estimated_packs_after = if would_repack {
            if prune {
                u64::from(!reachable.is_empty())
            } else {
                u64::from(!all_objects.is_empty())
            }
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
            all_packed
                .iter()
                .filter(|h| reachable.contains(*h))
                .cloned()
                .collect()
        };
        target_objects.sort_unstable_by(|a, b| a.as_str().cmp(b.as_str()));

        let mut new_pack_bytes = 0u64;
        let mut new_index_bytes = 0u64;

        if !target_objects.is_empty() {
            fs::create_dir_all(&packs_dir)?;
            ensure_real_dir(&packs_dir, ".lit/packs")?;
            let staging = tempfile::tempdir_in(&packs_dir)?;
            let staged_pack = staging.path().join("objects.pack");
            let staged_index = staging.path().join("objects.idx");

            // M8: Preserve verified raw object bytes rather than re-serializing through serde.
            let entries = write_pack_preserving_raw_bytes(
                &store,
                &target_objects,
                &loose_set,
                &packed_locations,
                &staged_pack,
                format,
            )?;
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
            // the new pack+index are durably fsynced and visible.
            sync_directory(&repo_root.join(".lit"))?;
            fs::rename(&staged_pack, &pack_path)?;
            sync_directory(&packs_dir)?;
            fs::rename(&staged_index, &index_path)?;
            sync_directory(&packs_dir)?;

            objects_packed = target_objects.len() as u64;
            packs_created = 1;
            did_repack = repack;
        }

        // Re-verify confinement before unlinking any retired pack index or pack file.
        for (idx_path, _, _) in &pack_members {
            ensure_confined_regular_file(idx_path, canonical_packs_dir.as_deref(), ".lit/packs")?;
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
            ensure_confined_regular_file(pack_path, canonical_packs_dir.as_deref(), ".lit/packs")?;
            match fs::remove_file(pack_path) {
                Ok(()) => {}
                Err(e) if e.kind() == ErrorKind::NotFound => {}
                Err(e) => return Err(format!("Failed to remove old pack file: {e}").into()),
            }
        }
        if !pack_members.is_empty() {
            sync_directory(&packs_dir)?;
        }

        let new_total = new_pack_bytes.saturating_add(new_index_bytes);
        if repack {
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
            let old_total = old_pack_bytes.saturating_add(loose_input_bytes);
            bytes_saved = old_total.saturating_sub(new_total);
            if prune {
                bytes_reclaimed = unreachable_bytes.min(bytes_saved).max(
                    loose_hashes
                        .iter()
                        .filter(|h| unreachable_set.contains(*h))
                        .filter_map(|h| loose_sizes.get(h))
                        .copied()
                        .sum(),
                );
            }
        } else {
            bytes_reclaimed = old_pack_bytes.saturating_sub(new_total);
        }
    }

    if prune {
        // Sweep unreachable loose objects (those not already deleted during repack).
        let mut loose_pruned_bytes = 0u64;
        for hash in &loose_hashes {
            if unreachable_set.contains(hash) && store.remove_loose(hash)? {
                loose_pruned_bytes =
                    loose_pruned_bytes.saturating_add(loose_sizes.get(hash).copied().unwrap_or(0));
            }
        }
        bytes_reclaimed = bytes_reclaimed.saturating_add(loose_pruned_bytes);
        objects_pruned = unreachable_objects.len() as u64;
    }

    let packs_after = list_pack_indexes(&packs_dir, canonical_packs_dir.as_deref())?.len() as u64;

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

fn ensure_real_dir(path: &Path, label: &str) -> Result<(), LitError> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_dir() => Ok(()),
        Ok(_) => Err(LitError::repository(format!(
            "Refusing maintenance: {label} is not a real directory (symlink or non-directory)"
        ))),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) => Err(LitError::io(format!("Cannot inspect {label}: {e}"))),
    }
}

fn ensure_storage_dirs_confined(repo_root: &Path) -> Result<(), LitError> {
    ensure_real_dir(&repo_root.join(".lit"), ".lit")?;
    ensure_real_dir(&repo_root.join(".lit/packs"), ".lit/packs")?;
    ensure_real_dir(&repo_root.join(".lit/objects"), ".lit/objects")?;
    Ok(())
}

fn ensure_confined_regular_file(
    path: &Path,
    canonical_dir: Option<&Path>,
    label: &str,
) -> Result<(), LitError> {
    let meta = fs::symlink_metadata(path).map_err(|e| {
        LitError::repository(format!(
            "Refusing maintenance: cannot inspect {}: {e}",
            path.display()
        ))
    })?;
    if !meta.file_type().is_file() {
        return Err(LitError::repository(format!(
            "Refusing maintenance: non-regular entry in {label}: {}",
            path.display()
        )));
    }
    if let Some(dir) = canonical_dir {
        let resolved = path.canonicalize().map_err(|e| {
            LitError::repository(format!(
                "Refusing maintenance: cannot resolve {}: {e}",
                path.display()
            ))
        })?;
        if !resolved.starts_with(dir) {
            return Err(LitError::repository(format!(
                "Refusing maintenance: {} escapes {label}",
                path.display()
            )));
        }
    }
    Ok(())
}

fn list_pack_indexes(
    packs_dir: &Path,
    canonical_packs_dir: Option<&Path>,
) -> Result<Vec<PathBuf>, LitError> {
    ensure_real_dir(packs_dir, ".lit/packs")?;
    let mut indexes = Vec::new();
    match fs::read_dir(packs_dir) {
        Ok(entries) => {
            for entry in entries {
                let path = entry?.path();
                if path.extension().is_some_and(|ext| ext == "idx") {
                    ensure_confined_regular_file(&path, canonical_packs_dir, ".lit/packs")?;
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

/// Read the verified raw serialized bytes of an object from loose storage or its pack
/// without round-tripping through serde (preserves exact historical bytes and hashes).
fn read_verified_raw_object(
    store: &ObjectStore,
    hash: &ObjectHash,
    loose_set: &HashSet<ObjectHash>,
    packed_locations: &HashMap<ObjectHash, (PathBuf, u64, u64)>,
) -> Result<(u8, Vec<u8>), LitError> {
    let (expected_kind, raw) = if loose_set.contains(hash) {
        (None, store.verified_loose_bytes(hash)?)
    } else if let Some((pack_path, offset, end)) = packed_locations.get(hash) {
        let (k, bytes) = read_raw_pack_entry(store, hash, pack_path, *offset, *end)?;
        (Some(k), bytes)
    } else {
        return Err(LitError::repository(format!(
            "Object {} disappeared during repack",
            hash.short()
        )));
    };
    if ObjectHash::from_bytes(&raw) != *hash {
        return Err(LitError::repository(format!(
            "Object {} content hash mismatch during repack",
            hash.short()
        )));
    }
    let parsed = Object::from_bytes(&raw)?;
    let kind = match parsed {
        Object::Blob(_) => 1u8,
        Object::Tree(_) => 2u8,
        Object::Commit(_) => 3u8,
        Object::Tag(_) => 4u8,
    };
    if let Some(expected) = expected_kind {
        if expected != kind {
            return Err(LitError::repository(format!(
                "Pack entry {} type ({expected}) disagrees with content ({kind})",
                hash.short()
            )));
        }
    }
    Ok((kind, raw))
}

fn read_raw_pack_entry(
    store: &ObjectStore,
    hash: &ObjectHash,
    pack_path: &Path,
    offset: u64,
    entry_end: u64,
) -> Result<(u8, Vec<u8>), LitError> {
    if offset < HEADER_SIZE || entry_end.saturating_sub(offset) <= ENTRY_HEADER_SIZE {
        return Err(LitError::repository(format!(
            "Invalid pack entry bounds for {} during repack",
            hash.short()
        )));
    }
    let mut file = BufReader::new(File::open(pack_path)?);
    let file_len = file.get_ref().metadata()?.len();
    if entry_end > file_len {
        return Err(LitError::repository("Pack data truncated during repack"));
    }
    let mut magic = [0u8; 4];
    file.read_exact(&mut magic)?;
    if &magic != PACK_MAGIC {
        return Err(LitError::repository("Invalid pack magic during repack"));
    }
    let format = file.read_u32::<BigEndian>()?;
    let _count = file.read_u32::<BigEndian>()?;
    file.seek(SeekFrom::Start(offset))?;
    let kind = file.read_u8()?;
    if !(1..=4).contains(&kind) {
        return Err(LitError::repository(format!(
            "Invalid pack entry kind {kind} for {}",
            hash.short()
        )));
    }
    let raw_size = file.read_u64::<BigEndian>()?;
    let comp_size = file.read_u64::<BigEndian>()?;
    let available = entry_end - offset - ENTRY_HEADER_SIZE;
    if comp_size == 0 || comp_size != available {
        return Err(LitError::repository(format!(
            "Compressed size disagrees with pack entry bounds for {}",
            hash.short()
        )));
    }
    let mut data = Vec::with_capacity(comp_size.min(64 * 1024) as usize);
    file.take(comp_size).read_to_end(&mut data)?;
    if data.len() as u64 != comp_size {
        return Err(LitError::repository("Truncated pack entry during repack"));
    }
    let compressed = if format == 2 {
        store.with_cipher(false, |cipher| cipher.decrypt(&data))?
    } else if format == 1 {
        data
    } else {
        return Err(LitError::repository(format!(
            "Unsupported pack format {format} during repack"
        )));
    };
    let mut decoder = ZlibDecoder::new(compressed.as_slice());
    let mut raw = Vec::new();
    decoder
        .by_ref()
        .take(raw_size.saturating_add(1))
        .read_to_end(&mut raw)?;
    if raw.len() as u64 != raw_size || !decoder.into_inner().is_empty() {
        return Err(LitError::repository(format!(
            "Pack entry {} size or stream mismatch during repack",
            hash.short()
        )));
    }
    Ok((kind, raw))
}

fn write_pack_preserving_raw_bytes(
    store: &ObjectStore,
    hashes: &[ObjectHash],
    loose_set: &HashSet<ObjectHash>,
    packed_locations: &HashMap<ObjectHash, (PathBuf, u64, u64)>,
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
        let (kind, raw) = read_verified_raw_object(store, hash, loose_set, packed_locations)?;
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
/// - Detached `HEAD` (missing HEAD allowed ONLY in bare repositories)
/// - `.lit/index` (skipping valid `160000` gitlinks)
/// - `.lit/reflog/*`
/// - `.lit/stash`
/// - `.lit/bisect.json`
/// - `.lit/merge/*` (authoritative strict validation)
/// - `.lit/rebase/*` (authoritative strict validation)
/// - `.lit/transaction.json` (authoritative strict validation)
fn is_canonical_oid(value: &str) -> bool {
    value.len() == 192
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Typed GC root: object ID plus optional expected object type (`"commit"`, `"tree"`, `"blob"`).
type TypedRoot = (ObjectHash, Option<&'static str>);

fn collect_gc_roots(repo_root: &Path) -> Result<Vec<TypedRoot>, LitError> {
    let lit_dir = repo_root.join(".lit");
    let mut roots = Vec::new();

    collect_refs_recursive(repo_root, &lit_dir.join("refs"), &mut roots)?;
    collect_head_root(repo_root, &lit_dir.join("HEAD"), &mut roots)?;
    collect_index_roots(repo_root, &lit_dir.join("index"), &mut roots)?;
    collect_reflog_roots(repo_root, &lit_dir.join("reflog"), &mut roots)?;
    collect_stash_roots(repo_root, &lit_dir.join("stash"), &mut roots)?;
    collect_bisect_roots(&lit_dir.join("bisect.json"), &mut roots)?;
    collect_merge_roots(repo_root, &lit_dir.join("merge"), &mut roots)?;
    collect_rebase_roots(&lit_dir.join("rebase"), &mut roots)?;
    collect_transaction_roots(repo_root, &lit_dir.join("transaction.json"), &mut roots)?;

    Ok(roots)
}

fn require_valid_oid(value: &str, source: &str) -> Result<ObjectHash, LitError> {
    let trimmed = value.trim();
    if !is_canonical_oid(trimmed) {
        return Err(LitError::repository(format!(
            "Refusing to prune: invalid or non-canonical object ID in {source}: '{trimmed}'"
        )));
    }
    Ok(ObjectHash::from_hex(trimmed.to_owned()))
}

fn is_zero_oid(value: &str) -> bool {
    value == super::reflog::ZERO_HASH
}

fn is_bare_repo(repo_root: &Path) -> bool {
    fs::read_to_string(repo_root.join(".lit/config"))
        .is_ok_and(|config| config.lines().any(|line| line.trim() == "bare = true"))
}

fn validate_symbolic_ref_target(target: &str, source: &str) -> Result<(), LitError> {
    if !target.starts_with("refs/")
        || target.contains("..")
        || target.contains('\0')
        || target.contains('\\')
        || target.ends_with('/')
        || target.split('/').any(str::is_empty)
    {
        return Err(LitError::repository(format!(
            "Refusing to prune: invalid symbolic ref target '{target}' in {source}"
        )));
    }
    Ok(())
}

fn collect_refs_recursive(
    repo_root: &Path,
    dir: &Path,
    roots: &mut Vec<TypedRoot>,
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

    let refs_root = repo_root.join(".lit/refs");
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)?;
        if meta.file_type().is_dir() {
            collect_refs_recursive(repo_root, &path, roots)?;
        } else if meta.file_type().is_file() {
            let rel_ref = path
                .strip_prefix(&refs_root)
                .map(|p| p.to_string_lossy().replace('\\', "/"))
                .unwrap_or_default();
            // Classify by repo-relative ref namespace (not arbitrary path components).
            let expected = if rel_ref.starts_with("tags/") {
                None // Tags may point to a commit (lightweight) or tag object (annotated).
            } else {
                Some("commit")
            };
            let content = read_ref_file(repo_root, &path).map_err(|e| {
                LitError::repository(format!(
                    "Refusing to prune: cannot read ref {}: {e}",
                    path.display()
                ))
            })?;
            let trimmed = content.trim();
            if let Some(target) = trimmed.strip_prefix("ref:") {
                let resolved = resolve_symbolic_ref_chain(
                    repo_root,
                    target.trim(),
                    &path.display().to_string(),
                )?;
                roots.push((resolved, expected));
            } else {
                roots.push((
                    require_valid_oid(trimmed, &path.display().to_string())?,
                    expected,
                ));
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

fn resolve_symbolic_ref_chain(
    repo_root: &Path,
    initial_target: &str,
    source: &str,
) -> Result<ObjectHash, LitError> {
    const MAX_SYMREF_DEPTH: usize = 64;
    let mut visited = HashSet::new();
    let mut current = initial_target.to_owned();
    for _ in 0..MAX_SYMREF_DEPTH {
        validate_symbolic_ref_target(&current, source)?;
        let target_path = repo_root.join(".lit").join(&current);
        if !visited.insert(target_path.clone()) {
            return Err(LitError::repository(format!(
                "Refusing to prune: symbolic ref cycle involving '{current}' from {source}"
            )));
        }
        let meta = fs::symlink_metadata(&target_path).map_err(|e| {
            LitError::repository(format!(
                "Refusing to prune: symbolic ref target '{current}' from {source} missing or unreadable: {e}"
            ))
        })?;
        if !meta.file_type().is_file() {
            return Err(LitError::repository(format!(
                "Refusing to prune: symbolic ref target '{current}' from {source} is not a regular file"
            )));
        }
        let content = read_ref_file(repo_root, &target_path).map_err(|e| {
            LitError::repository(format!(
                "Refusing to prune: cannot read symbolic ref target '{current}' from {source}: {e}"
            ))
        })?;
        let trimmed = content.trim();
        if let Some(next) = trimmed.strip_prefix("ref:") {
            current = next.trim().to_owned();
        } else {
            return require_valid_oid(trimmed, &target_path.display().to_string());
        }
    }
    Err(LitError::repository(format!(
        "Refusing to prune: symbolic ref chain from {source} exceeded maximum depth ({MAX_SYMREF_DEPTH})"
    )))
}

fn collect_head_root(
    repo_root: &Path,
    head_path: &Path,
    roots: &mut Vec<TypedRoot>,
) -> Result<(), LitError> {
    match fs::symlink_metadata(head_path) {
        Ok(meta) if meta.file_type().is_file() => {}
        Ok(_) => {
            return Err(LitError::repository(
                "Refusing to prune: .lit/HEAD is not a regular file",
            ))
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {
            // H2: Match verify.rs — absent HEAD is only valid in bare repositories.
            if is_bare_repo(repo_root) {
                return Ok(());
            }
            return Err(LitError::repository(
                "Refusing to prune: missing .lit/HEAD in non-bare repository",
            ));
        }
        Err(e) => return Err(format!("Refusing to prune: cannot inspect HEAD: {e}").into()),
    }
    let content = read_ref_file(repo_root, head_path)
        .map_err(|e| format!("Refusing to prune: cannot read HEAD: {e}"))?;
    let trimmed = content.trim();
    if let Some(target) = trimmed.strip_prefix("ref:") {
        let target = target.trim();
        validate_symbolic_ref_target(target, ".lit/HEAD")?;
        let target_path = repo_root.join(".lit").join(target);
        match fs::symlink_metadata(&target_path) {
            Ok(meta) if meta.file_type().is_file() => {
                let target_val = read_ref_file(repo_root, &target_path)
                    .map_err(|e| format!("Refusing to prune: cannot read HEAD target: {e}"))?;
                roots.push((
                    require_valid_oid(&target_val, &target_path.display().to_string())?,
                    Some("commit"),
                ));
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
        roots.push((require_valid_oid(trimmed, ".lit/HEAD")?, Some("commit")));
    }
    Ok(())
}

fn collect_index_roots(
    repo_root: &Path,
    index_path: &Path,
    roots: &mut Vec<TypedRoot>,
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
            // Skip valid external gitlink commits cleanly (40-hex Git SHA-1 or 192-hex native ID).
            if (entry.hash.len() == 40 || entry.hash.len() == 192)
                && entry.hash.bytes().all(|b| b.is_ascii_hexdigit())
            {
                continue;
            }
            return Err(LitError::repository(format!(
                "Refusing to prune: malformed gitlink ID in index entry '{}'",
                entry.path
            )));
        }
        roots.push((
            require_valid_oid(&entry.hash, &format!(".lit/index entry '{}'", entry.path))?,
            Some("blob"),
        ));
    }
    Ok(())
}

fn collect_reflog_roots(
    repo_root: &Path,
    reflog_dir: &Path,
    roots: &mut Vec<TypedRoot>,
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
        let data = super::reflog::read_reflog_text(repo_root, &path).map_err(|e| {
            format!(
                "Refusing to prune: cannot read reflog {}: {}",
                path.display(),
                e.internal_message()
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
                roots.push((
                    require_valid_oid(old_trimmed, &path.display().to_string())?,
                    Some("commit"),
                ));
            }
            let new_trimmed = rec.new_hash.trim();
            if !is_zero_oid(new_trimmed) {
                roots.push((
                    require_valid_oid(new_trimmed, &path.display().to_string())?,
                    Some("commit"),
                ));
            }
        }
    }
    Ok(())
}

fn collect_stash_roots(
    repo_root: &Path,
    stash_path: &Path,
    roots: &mut Vec<TypedRoot>,
) -> Result<(), LitError> {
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

    let raw = fs::read(stash_path)
        .map_err(|e| format!("Refusing to prune: cannot read .lit/stash: {e}"))?;
    let data = super::stash::decode_stash_bytes(repo_root, &raw)
        .map_err(|e| format!("Refusing to prune: cannot decode .lit/stash: {e}"))?;
    let list: StashList = serde_json::from_slice(&data)
        .map_err(|e| format!("Refusing to prune: malformed .lit/stash: {e}"))?;
    for entry in list.entries {
        roots.push((
            require_valid_oid(&entry.head_commit, ".lit/stash head_commit")?,
            Some("commit"),
        ));
        roots.push((
            require_valid_oid(&entry.index_tree, ".lit/stash index_tree")?,
            Some("tree"),
        ));
        roots.push((
            require_valid_oid(&entry.worktree_tree, ".lit/stash worktree_tree")?,
            Some("tree"),
        ));
    }
    Ok(())
}

/// C2: Mark all commits referenced by an active bisect session in `.lit/bisect.json`.
fn collect_bisect_roots(bisect_path: &Path, roots: &mut Vec<TypedRoot>) -> Result<(), LitError> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct BisectState {
        good: Vec<String>,
        bad: Vec<String>,
        current: Option<String>,
        remaining: Vec<String>,
        #[allow(dead_code)]
        steps: usize,
        #[serde(default)]
        #[allow(dead_code)]
        orig_branch: Option<String>,
        #[serde(default)]
        orig_commit: Option<String>,
    }

    match fs::symlink_metadata(bisect_path) {
        Ok(meta) if meta.file_type().is_file() => {}
        Ok(_) => {
            return Err(LitError::repository(
                "Refusing to prune: .lit/bisect.json is not a regular file",
            ))
        }
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            return Err(format!("Refusing to prune: cannot inspect .lit/bisect.json: {e}").into())
        }
    }

    let data = fs::read_to_string(bisect_path)
        .map_err(|e| format!("Refusing to prune: cannot read .lit/bisect.json: {e}"))?;
    let state: BisectState = serde_json::from_str(&data)
        .map_err(|e| format!("Refusing to prune: malformed .lit/bisect.json: {e}"))?;

    for hash in state
        .good
        .iter()
        .chain(state.bad.iter())
        .chain(state.remaining.iter())
    {
        roots.push((require_valid_oid(hash, ".lit/bisect.json")?, Some("commit")));
    }
    if let Some(hash) = &state.current {
        roots.push((
            require_valid_oid(hash, ".lit/bisect.json current")?,
            Some("commit"),
        ));
    }
    if let Some(hash) = &state.orig_commit {
        roots.push((
            require_valid_oid(hash, ".lit/bisect.json orig_commit")?,
            Some("commit"),
        ));
    }
    Ok(())
}

/// H1: Strictly validate `.lit/merge/*` matching `src/commands/resolve.rs`.
fn collect_merge_roots(
    repo_root: &Path,
    merge_dir: &Path,
    roots: &mut Vec<TypedRoot>,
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
        #[allow(dead_code)]
        pending: bool,
        #[serde(default)]
        marked_entry: Option<MergeEntry>,
    }
    #[derive(Deserialize)]
    struct MergeWorktreeDoc {
        #[allow(dead_code)]
        abortable: bool,
        #[allow(dead_code)]
        aborting: bool,
        changes: BTreeMap<String, MergeFileChange>,
        #[allow(dead_code)]
        created_dirs: std::collections::BTreeSet<String>,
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

    let mut has_orig_head = false;
    for marker in ["MERGE_HEAD", "ORIG_HEAD", "RESULT"] {
        let path = merge_dir.join(marker);
        match fs::symlink_metadata(&path) {
            Ok(meta) if meta.file_type().is_file() => {
                let text = read_ref_file(repo_root, &path).map_err(|e| {
                    format!("Refusing to prune: cannot read .lit/merge/{marker}: {e}")
                })?;
                roots.push((
                    require_valid_oid(&text, &format!(".lit/merge/{marker}"))?,
                    Some("commit"),
                ));
                if marker == "ORIG_HEAD" {
                    has_orig_head = true;
                }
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

    let format_path = merge_dir.join("FORMAT");
    let has_format = match fs::symlink_metadata(&format_path) {
        Ok(meta) if meta.file_type().is_file() => {
            let bytes = fs::read(&format_path)
                .map_err(|e| format!("Refusing to prune: cannot read .lit/merge/FORMAT: {e}"))?;
            if bytes != b"2" {
                return Err("Refusing to prune: unsupported .lit/merge/FORMAT".into());
            }
            if !has_orig_head {
                return Err("Refusing to prune: versioned merge state is missing ORIG_HEAD".into());
            }
            true
        }
        Ok(_) => return Err("Refusing to prune: .lit/merge/FORMAT is not a regular file".into()),
        Err(e) if e.kind() == ErrorKind::NotFound => false,
        Err(e) => return Err(format!("Refusing to prune: cannot inspect FORMAT: {e}").into()),
    };

    let conflicts_path = merge_dir.join("conflicts.json");
    match fs::symlink_metadata(&conflicts_path) {
        Ok(meta) if meta.file_type().is_file() => {
            let bytes = fs::read(&conflicts_path).map_err(|e| {
                format!("Refusing to prune: cannot read .lit/merge/conflicts.json: {e}")
            })?;
            let _: Vec<FileMergeResult> = serde_json::from_slice(&bytes).map_err(|e| {
                format!("Refusing to prune: malformed .lit/merge/conflicts.json: {e}")
            })?;
        }
        Ok(_) => {
            return Err("Refusing to prune: .lit/merge/conflicts.json is not a regular file".into())
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {
            if has_orig_head {
                return Err(
                    "Refusing to prune: active .lit/merge is missing conflicts.json".into(),
                );
            }
        }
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
                    if entry.mode == "160000"
                        && entry.hash.len() == 40
                        && entry.hash.bytes().all(|b| b.is_ascii_hexdigit())
                    {
                        continue;
                    }
                    if !matches!(
                        entry.mode.as_str(),
                        "100644" | "100755" | "120000" | "160000"
                    ) {
                        return Err(LitError::repository(format!(
                            "Refusing to prune: invalid mode '{}' in .lit/merge/worktree.json '{path}'",
                            entry.mode
                        )));
                    }
                    roots.push((
                        require_valid_oid(
                            &entry.hash,
                            &format!(".lit/merge/worktree.json '{path}'"),
                        )?,
                        Some("blob"),
                    ));
                }
            }
            if let Some(orig_index_bytes) = wt.original_index {
                let idx = Index::decode(repo_root, &orig_index_bytes, None).map_err(|e| {
                    format!("Refusing to prune: malformed original_index in worktree.json: {e}")
                })?;
                for entry in idx.entries.values() {
                    // External 40-hex Git submodule IDs have no local blob; preserve all other
                    // saved merge index entries (including 192-hex native blobs) for recovery.
                    if entry.mode == "160000"
                        && entry.hash.len() == 40
                        && entry.hash.bytes().all(|b| b.is_ascii_hexdigit())
                    {
                        continue;
                    }
                    roots.push((
                        require_valid_oid(
                            &entry.hash,
                            &format!(".lit/merge/worktree.json original_index '{}'", entry.path),
                        )?,
                        Some("blob"),
                    ));
                }
            }
        }
        Ok(_) => {
            return Err("Refusing to prune: .lit/merge/worktree.json is not a regular file".into())
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {
            if has_format {
                return Err(
                    "Refusing to prune: versioned merge state is missing worktree.json".into(),
                );
            }
        }
        Err(e) => {
            return Err(format!("Refusing to prune: cannot inspect worktree.json: {e}").into())
        }
    }

    Ok(())
}

/// H1: Strictly validate `.lit/rebase/*` matching `src/commands/rebase.rs`.
fn collect_rebase_roots(rebase_dir: &Path, roots: &mut Vec<TypedRoot>) -> Result<(), LitError> {
    #[derive(Deserialize)]
    struct TodoEntry {
        #[allow(dead_code)]
        action: String,
        hash: String,
        #[allow(dead_code)]
        short_hash: String,
        #[allow(dead_code)]
        message: String,
    }
    #[derive(Deserialize)]
    struct RebaseProgressDoc {
        #[allow(dead_code)]
        detached: bool,
        current_parent: String,
        #[allow(dead_code)]
        next_index: usize,
        #[allow(dead_code)]
        replayed: usize,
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

    // `branch`, `orig_head`, `onto`, and `todo.json` are all mandatory for a valid rebase state.
    let branch_path = rebase_dir.join("branch");
    let branch_meta = fs::symlink_metadata(&branch_path)
        .map_err(|e| format!("Refusing to prune: missing .lit/rebase/branch: {e}"))?;
    if !branch_meta.file_type().is_file() {
        return Err("Refusing to prune: .lit/rebase/branch is not a regular file".into());
    }
    let branch_name = fs::read_to_string(&branch_path)
        .map_err(|e| format!("Refusing to prune: cannot read .lit/rebase/branch: {e}"))?;
    if branch_name.trim().is_empty() {
        return Err("Refusing to prune: empty .lit/rebase/branch".into());
    }

    for marker in ["orig_head", "onto"] {
        let path = rebase_dir.join(marker);
        let meta = fs::symlink_metadata(&path)
            .map_err(|e| format!("Refusing to prune: missing .lit/rebase/{marker}: {e}"))?;
        if !meta.file_type().is_file() {
            return Err(LitError::repository(format!(
                "Refusing to prune: .lit/rebase/{marker} is not a regular file"
            )));
        }
        let text = fs::read_to_string(&path)
            .map_err(|e| format!("Refusing to prune: cannot read .lit/rebase/{marker}: {e}"))?;
        roots.push((
            require_valid_oid(&text, &format!(".lit/rebase/{marker}"))?,
            Some("commit"),
        ));
    }

    let todo_path = rebase_dir.join("todo.json");
    let todo_meta = fs::symlink_metadata(&todo_path)
        .map_err(|e| format!("Refusing to prune: missing .lit/rebase/todo.json: {e}"))?;
    if !todo_meta.file_type().is_file() {
        return Err("Refusing to prune: .lit/rebase/todo.json is not a regular file".into());
    }
    let text = fs::read_to_string(&todo_path)
        .map_err(|e| format!("Refusing to prune: cannot read .lit/rebase/todo.json: {e}"))?;
    let entries: Vec<TodoEntry> = serde_json::from_str(&text)
        .map_err(|e| format!("Refusing to prune: malformed .lit/rebase/todo.json: {e}"))?;
    for entry in entries {
        roots.push((
            require_valid_oid(&entry.hash, ".lit/rebase/todo.json")?,
            Some("commit"),
        ));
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
            roots.push((
                require_valid_oid(
                    &prog.current_parent,
                    ".lit/rebase/progress.json current_parent",
                )?,
                Some("commit"),
            ));
            for (field, val, expected_kind) in [
                ("previous_commit", prog.previous_commit, "commit"),
                ("paused_tree", prog.paused_tree, "tree"),
            ] {
                if let Some(h) = val {
                    if !h.trim().is_empty() {
                        roots.push((
                            require_valid_oid(&h, &format!(".lit/rebase/progress.json {field}"))?,
                            Some(expected_kind),
                        ));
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

/// H1: Strictly validate `.lit/transaction.json` matching `src/commands/transaction.rs`.
fn collect_transaction_roots(
    repo_root: &Path,
    tx_path: &Path,
    roots: &mut Vec<TypedRoot>,
) -> Result<(), LitError> {
    fn nullable_bytes<'de, D>(deserializer: D) -> Result<Option<Vec<u8>>, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        Option::deserialize(deserializer)
    }

    #[derive(Deserialize)]
    struct WorkingFile {
        blob: ObjectHash,
        #[cfg(unix)]
        mode: u32,
        #[cfg(not(unix))]
        #[allow(dead_code)]
        readonly: bool,
    }
    #[derive(Deserialize)]
    struct Checkpoint {
        #[serde(deserialize_with = "nullable_bytes")]
        head: Option<Vec<u8>>,
        #[serde(deserialize_with = "nullable_bytes")]
        index: Option<Vec<u8>>,
        branch: Option<String>,
        #[serde(deserialize_with = "nullable_bytes")]
        branch_ref: Option<Vec<u8>>,
        tracked: BTreeMap<String, Option<WorkingFile>>,
    }
    #[derive(Deserialize)]
    struct TxDoc {
        tx_id: String,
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
    uuid::Uuid::parse_str(&tx.tx_id).map_err(|_| {
        LitError::repository("Refusing to prune: invalid transaction ID in .lit/transaction.json")
    })?;
    let checkpoint = tx.checkpoint.ok_or_else(|| {
        LitError::repository(
            "Refusing to prune: .lit/transaction.json is missing a recovery checkpoint",
        )
    })?;
    if let Some(ref br) = checkpoint.branch {
        if br.is_empty() || br.contains("..") || br.starts_with('/') || br.contains('\0') {
            return Err(LitError::repository(
                "Refusing to prune: invalid branch name in transaction checkpoint",
            ));
        }
    }

    if let Some(head_bytes) = checkpoint.head {
        let text = decode_ref_bytes(repo_root, &head_bytes).map_err(|e| {
            format!("Refusing to prune: cannot decode HEAD in transaction checkpoint: {e}")
        })?;
        let trimmed = text.trim();
        if let Some(branch) = trimmed.strip_prefix("ref: refs/heads/") {
            if checkpoint.branch.as_deref() != Some(branch) {
                return Err(LitError::repository(
                    "Refusing to prune: transaction checkpoint HEAD and branch disagree",
                ));
            }
        } else if !trimmed.starts_with("ref:") && !trimmed.is_empty() {
            roots.push((
                require_valid_oid(trimmed, ".lit/transaction.json head")?,
                Some("commit"),
            ));
        } else {
            return Err(LitError::repository(
                "Refusing to prune: invalid HEAD in transaction checkpoint",
            ));
        }
    }
    if let Some(branch_bytes) = checkpoint.branch_ref {
        let text = decode_ref_bytes(repo_root, &branch_bytes).map_err(|e| {
            format!("Refusing to prune: cannot decode branch_ref in transaction checkpoint: {e}")
        })?;
        let trimmed = text.trim();
        roots.push((
            require_valid_oid(trimmed, ".lit/transaction.json branch_ref")?,
            Some("commit"),
        ));
    }
    if let Some(index_bytes) = checkpoint.index {
        let idx = Index::decode(repo_root, &index_bytes, None).map_err(|e| {
            format!("Refusing to prune: malformed index in transaction checkpoint: {e}")
        })?;
        for entry in idx.entries.values() {
            if entry.mode == "160000"
                && entry.hash.len() == 40
                && entry.hash.bytes().all(|b| b.is_ascii_hexdigit())
            {
                continue;
            }
            // Transaction rollback validates every saved checkpoint index entry as a local blob
            // (see `src/commands/transaction.rs` and `src/commands/verify.rs`).
            roots.push((
                require_valid_oid(
                    &entry.hash,
                    &format!(".lit/transaction.json index '{}'", entry.path),
                )?,
                Some("blob"),
            ));
        }
    }
    for (path, wf) in checkpoint.tracked {
        if let Some(wf) = wf {
            // Match authoritative `src/commands/transaction.rs:230,431` (permission bits only).
            #[cfg(unix)]
            if wf.mode & !0o777 != 0 {
                return Err(LitError::repository(format!(
                    "Refusing to prune: invalid mode bits {:#o} for tracked '{path}' in transaction checkpoint",
                    wf.mode
                )));
            }
            roots.push((
                require_valid_oid(
                    wf.blob.as_str(),
                    &format!(".lit/transaction.json tracked '{path}'"),
                )?,
                Some("blob"),
            ));
        }
    }

    Ok(())
}

/// H2: Validate expected object types for every root AND every graph edge (including already-visited targets).
fn mark_reachable(
    store: &ObjectStore,
    roots: &[TypedRoot],
) -> Result<HashSet<ObjectHash>, LitError> {
    let mut visited_types: HashMap<ObjectHash, String> = HashMap::new();
    let mut queue: VecDeque<(ObjectHash, Option<String>)> = roots
        .iter()
        .map(|(h, t)| (h.clone(), t.map(str::to_owned)))
        .collect();

    while let Some((hash, expected_type)) = queue.pop_front() {
        if let Some(actual_type) = visited_types.get(&hash) {
            if let Some(expected) = expected_type.as_deref() {
                if actual_type != expected {
                    return Err(LitError::repository(format!(
                        "Refusing to prune: object {} has type '{actual_type}', expected '{expected}'",
                        hash.short()
                    )));
                }
            }
            continue;
        }
        let object = store.read_verified(&hash).map_err(|e| {
            LitError::repository(format!(
                "Refusing to prune: reachable object {} could not be verified: {e}",
                hash.short()
            ))
        })?;
        let actual_type = object.type_name().to_owned();
        if let Some(expected) = expected_type.as_deref() {
            if actual_type != expected {
                return Err(LitError::repository(format!(
                    "Refusing to prune: object {} has type '{actual_type}', expected '{expected}'",
                    hash.short()
                )));
            }
        }
        visited_types.insert(hash.clone(), actual_type);

        match object {
            Object::Blob(_) => {}
            Object::Tree(tree) => {
                for entry in tree.entries {
                    let expected = match (entry.mode.as_str(), entry.object_type.as_str()) {
                        ("040000", "tree") => "tree",
                        ("100644" | "100755" | "120000", "blob") => "blob",
                        // Exact gitlink check matching `src/commands/verify.rs:357-365`.
                        ("160000", "gitlink")
                            if entry.hash.len() == 40
                                && entry.hash.as_str().bytes().all(|b| b.is_ascii_hexdigit()) =>
                        {
                            continue;
                        }
                        _ => {
                            return Err(LitError::repository(format!(
                                "Refusing to prune: invalid tree entry '{}' ({} {}) in {}",
                                entry.name,
                                entry.mode,
                                entry.object_type,
                                hash.short()
                            )));
                        }
                    };
                    queue.push_back((entry.hash, Some(expected.to_owned())));
                }
            }
            Object::Commit(commit) => {
                queue.push_back((commit.tree, Some("tree".to_owned())));
                for parent in commit.parents {
                    queue.push_back((parent, Some("commit".to_owned())));
                }
            }
            Object::Tag(tag) => {
                queue.push_back((tag.target, Some(tag.target_type)));
            }
        }
    }

    Ok(visited_types.into_keys().collect())
}

pub(super) fn sync_directory(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    fs::File::open(path)?.sync_all()?;
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}
