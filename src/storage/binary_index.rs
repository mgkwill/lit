use crate::config::PerformanceConfig;
use crate::crypto::encryption::{EncryptionConfig, EncryptionManager};
use byteorder::{BigEndian, ReadBytesExt, WriteBytesExt};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs;
use std::io::{Cursor, Read, Write};
use std::path::Path;
use std::time::SystemTime;
use subtle::ConstantTimeEq;

/// Magic header for binary index / stat cache files
const BINARY_INDEX_MAGIC: &[u8; 4] = b"LITX";
/// Binary index format version (legacy v1 wire format)
const BINARY_INDEX_VERSION: u32 = 1;
/// Disposable stat-cache format version (v2, bound to `.lit/index` SHA-256)
const STAT_CACHE_VERSION: u32 = 2;

/// Hard ceiling on total binary index / stat cache file size (128 MiB) to prevent OOM.
const MAX_BINARY_INDEX_BYTES: u64 = 128 * 1024 * 1024;
/// Per-field length limits guarding against malformed lengths and excessive allocations.
const MAX_PATH_LEN: usize = 16 * 1024;
const MAX_HASH_LEN: usize = 512;
const MAX_MODE_LEN: usize = 16;
/// Minimum encoded byte size of a v1 entry: path_len(4)+hash_len(4)+mode_len(2)+size(8)+mtime(8).
const MIN_V1_ENTRY_BYTES: usize = 4 + 4 + 2 + 8 + 8;
/// Minimum encoded byte size of a v2 entry: v1 + mtime_nsec(4) + is_symlink(1).
const MIN_V2_ENTRY_BYTES: usize = MIN_V1_ENTRY_BYTES + 4 + 1;
/// Cap initial HashMap preallocation so corrupt headers cannot trigger giant allocations.
const MAX_INITIAL_CAPACITY: usize = 65_536;

/// Binary index entry — fixed-format, fast load/save format.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BinaryIndexEntry {
    pub path: String,
    pub hash: String,
    pub mode: String,
    /// File size in bytes
    pub size: u64,
    /// Modification timestamp (unix epoch seconds)
    pub mtime: i64,
}

/// Binary index — high-performance staging/cache structure.
#[derive(Debug, Clone)]
pub struct BinaryIndex {
    pub entries: HashMap<String, BinaryIndexEntry>,
}

/// Stat metadata captured from `symlink_metadata` for cache validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileStat {
    pub size: u64,
    pub mtime_sec: i64,
    pub mtime_nsec: u32,
    pub mode: String,
    pub is_symlink: bool,
}

/// Cached stat + content-hash record for a single tracked path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatCacheEntry {
    pub path: String,
    pub hash: String,
    pub mode: String,
    pub size: u64,
    pub mtime_sec: i64,
    pub mtime_nsec: u32,
    pub is_symlink: bool,
}

/// Disposable `.lit/index.cache` snapshot bound to the authoritative `.lit/index` SHA-256 digest.
#[derive(Debug, Clone)]
pub struct StatCache {
    /// SHA-256 digest of the raw `.lit/index` file bytes this cache was built against.
    pub index_sha256: [u8; 32],
    /// Unix epoch seconds when this cache snapshot was captured (for racy-mtime checks).
    pub written_sec: i64,
    /// Sub-second nanoseconds when this cache snapshot was captured.
    pub written_nsec: u32,
    pub entries: HashMap<String, StatCacheEntry>,
}

impl StatCache {
    pub fn new(index_sha256: [u8; 32]) -> Self {
        let (written_sec, written_nsec) = now_epoch();
        Self {
            index_sha256,
            written_sec,
            written_nsec,
            entries: HashMap::new(),
        }
    }

    /// Return the cached content hash if and only if the entry matches the current
    /// `FileStat` AND is not vulnerable to the racy-same-second mtime window.
    pub fn lookup_hash(&self, path: &str, current: &FileStat) -> Option<&str> {
        let cached = self.entries.get(path)?;
        if self.is_racy(current.mtime_sec) {
            return None;
        }
        if cached.size == current.size
            && cached.mtime_sec == current.mtime_sec
            && cached.mtime_nsec == current.mtime_nsec
            && cached.mode == current.mode
            && cached.is_symlink == current.is_symlink
        {
            Some(&cached.hash)
        } else {
            None
        }
    }

    /// Guard against racy edits in the current or previous second (or future clock skew).
    pub fn is_racy(&self, file_mtime_sec: i64) -> bool {
        self.written_sec <= 0 || file_mtime_sec >= self.written_sec.saturating_sub(1)
    }

    /// Compute the SHA-256 digest of raw `.lit/index` file bytes.
    pub fn digest_index_bytes(bytes: &[u8]) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(bytes);
        hasher.finalize().into()
    }

    /// Load and validate `.lit/index.cache` against `expected_index_sha256`.
    /// Returns `None` on missing, unreadable, oversized, corrupt, mismatched, or undecryptable cache.
    pub fn load(repo_root: &Path, expected_index_sha256: &[u8; 32]) -> Option<Self> {
        let cache_path = repo_root.join(".lit").join("index.cache");
        let meta = fs::symlink_metadata(&cache_path).ok()?;
        if !meta.file_type().is_file() || meta.len() > MAX_BINARY_INDEX_BYTES {
            return None;
        }
        let raw = fs::read(&cache_path).ok()?;
        if raw.len() as u64 > MAX_BINARY_INDEX_BYTES {
            return None;
        }
        let payload = if EncryptionConfig::load(repo_root).ok()?.enabled {
            let manager = EncryptionManager::for_repository(repo_root, None, false).ok()?;
            manager.decrypt(&raw).ok()?
        } else {
            raw
        };
        let cache = decode_stat_cache(&payload).ok()?;
        if cache.index_sha256.ct_eq(expected_index_sha256).unwrap_u8() != 1 {
            return None;
        }
        Some(cache)
    }

    /// Best-effort atomic write of `.lit/index.cache`. Never mutates `.lit/index` and
    /// ignores write/encryption failures because the cache is strictly disposable.
    pub fn save_best_effort(&self, repo_root: &Path) {
        let _ = self.try_save(repo_root);
    }

    fn try_save(&self, repo_root: &Path) -> Result<(), String> {
        let lit_dir = repo_root.join(".lit");
        let cache_path = lit_dir.join("index.cache");
        let plain = encode_stat_cache(self)?;
        let bytes = if EncryptionConfig::load(repo_root)?.enabled {
            // Do not create a new key just to write a disposable cache.
            let manager = EncryptionManager::for_repository(repo_root, None, false)?;
            manager.encrypt(&plain)?
        } else {
            plain
        };
        let mut tmp = tempfile::NamedTempFile::new_in(&lit_dir)
            .map_err(|e| format!("Create temp index cache: {e}"))?;
        tmp.write_all(&bytes)
            .map_err(|e| format!("Write temp index cache: {e}"))?;
        tmp.as_file()
            .sync_all()
            .map_err(|e| format!("Sync temp index cache: {e}"))?;
        tmp.persist(&cache_path)
            .map_err(|e| format!("Persist index cache: {}", e.error))?;
        Ok(())
    }
}

/// Inspect a path without following symlinks and capture stat fields needed for caching.
pub fn file_stat(path: &Path) -> std::io::Result<FileStat> {
    let meta = fs::symlink_metadata(path)?;
    let (mtime_sec, mtime_nsec) = system_time_to_epoch(meta.modified().ok());
    let is_symlink = meta.file_type().is_symlink();
    let mode = if is_symlink {
        "120000".to_string()
    } else {
        regular_file_mode(&meta).to_string()
    };
    Ok(FileStat {
        size: meta.len(),
        mtime_sec,
        mtime_nsec,
        mode,
        is_symlink,
    })
}

pub fn regular_file_mode(meta: &fs::Metadata) -> &'static str {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o100 != 0 {
            return "100755";
        }
    }
    let _ = meta;
    "100644"
}

/// Run a closure with rayon honoring `config.parallel_io` and `config.threads`.
pub fn with_configured_pool<T: Send>(
    config: &PerformanceConfig,
    f: impl FnOnce(bool) -> T + Send,
) -> T {
    if !config.parallel_io || config.threads == 1 {
        return f(false);
    }
    if config.threads > 1 {
        if let Ok(pool) = rayon::ThreadPoolBuilder::new()
            .num_threads(config.threads)
            .build()
        {
            return pool.install(|| f(true));
        }
    }
    f(true)
}

fn now_epoch() -> (i64, u32) {
    system_time_to_epoch(Some(SystemTime::now()))
}

fn system_time_to_epoch(time: Option<SystemTime>) -> (i64, u32) {
    match time {
        Some(t) => match t.duration_since(SystemTime::UNIX_EPOCH) {
            Ok(dur) => (
                i64::try_from(dur.as_secs()).unwrap_or(i64::MAX),
                dur.subsec_nanos(),
            ),
            Err(err) => {
                let dur = err.duration();
                let secs = i64::try_from(dur.as_secs()).unwrap_or(i64::MAX);
                if dur.subsec_nanos() == 0 {
                    (-secs, 0)
                } else {
                    (
                        (-secs).saturating_sub(1),
                        1_000_000_000 - dur.subsec_nanos(),
                    )
                }
            }
        },
        None => (0, 0),
    }
}

fn encode_stat_cache(cache: &StatCache) -> Result<Vec<u8>, String> {
    let mut buf = Vec::new();
    buf.extend_from_slice(BINARY_INDEX_MAGIC);
    buf.write_u32::<BigEndian>(STAT_CACHE_VERSION)
        .map_err(|e| format!("Write error: {e}"))?;
    buf.extend_from_slice(&cache.index_sha256);
    buf.write_i64::<BigEndian>(cache.written_sec)
        .map_err(|e| format!("Write error: {e}"))?;
    buf.write_u32::<BigEndian>(cache.written_nsec)
        .map_err(|e| format!("Write error: {e}"))?;
    let count =
        u32::try_from(cache.entries.len()).map_err(|_| "Stat cache has too many entries")?;
    buf.write_u32::<BigEndian>(count)
        .map_err(|e| format!("Write error: {e}"))?;

    let mut sorted: Vec<&StatCacheEntry> = cache.entries.values().collect();
    sorted.sort_by(|a, b| a.path.cmp(&b.path));
    for entry in sorted {
        write_len_str_u32(&mut buf, &entry.path, MAX_PATH_LEN, "path")?;
        write_len_str_u32(&mut buf, &entry.hash, MAX_HASH_LEN, "hash")?;
        write_len_str_u16(&mut buf, &entry.mode, MAX_MODE_LEN, "mode")?;
        buf.write_u64::<BigEndian>(entry.size)
            .map_err(|e| format!("Write error: {e}"))?;
        buf.write_i64::<BigEndian>(entry.mtime_sec)
            .map_err(|e| format!("Write error: {e}"))?;
        buf.write_u32::<BigEndian>(entry.mtime_nsec)
            .map_err(|e| format!("Write error: {e}"))?;
        buf.write_u8(u8::from(entry.is_symlink))
            .map_err(|e| format!("Write error: {e}"))?;
    }
    Ok(buf)
}

fn decode_stat_cache(data: &[u8]) -> Result<StatCache, String> {
    let mut cursor = Cursor::new(data);
    let mut magic = [0u8; 4];
    cursor
        .read_exact(&mut magic)
        .map_err(|e| format!("Read error: {e}"))?;
    if &magic != BINARY_INDEX_MAGIC {
        return Err("Invalid stat cache magic".to_string());
    }
    let version = cursor
        .read_u32::<BigEndian>()
        .map_err(|e| format!("Read error: {e}"))?;
    if version != STAT_CACHE_VERSION {
        return Err(format!("Unsupported stat cache version: {version}"));
    }
    let mut index_sha256 = [0u8; 32];
    cursor
        .read_exact(&mut index_sha256)
        .map_err(|e| format!("Read error: {e}"))?;
    let written_sec = cursor
        .read_i64::<BigEndian>()
        .map_err(|e| format!("Read error: {e}"))?;
    let written_nsec = cursor
        .read_u32::<BigEndian>()
        .map_err(|e| format!("Read error: {e}"))?;
    if written_nsec >= 1_000_000_000 {
        return Err("Invalid cache timestamp nanoseconds".to_string());
    }
    let count = cursor
        .read_u32::<BigEndian>()
        .map_err(|e| format!("Read error: {e}"))? as usize;

    let pos = cursor.position() as usize;
    let remaining = data
        .len()
        .checked_sub(pos)
        .ok_or("Invalid cursor position")?;
    let min_required = count
        .checked_mul(MIN_V2_ENTRY_BYTES)
        .ok_or("Stat cache entry count overflow")?;
    if min_required > remaining {
        return Err("Stat cache entry count exceeds file length".to_string());
    }

    let capacity = count
        .min(remaining / MIN_V2_ENTRY_BYTES)
        .min(MAX_INITIAL_CAPACITY);
    let mut entries = HashMap::with_capacity(capacity);
    let mut offset = pos;

    for _ in 0..count {
        let path = read_bounded_str_u32(data, &mut offset, MAX_PATH_LEN, "path")?;
        if path.is_empty() || path.as_bytes().contains(&0) {
            return Err("Invalid empty or NUL-containing path in stat cache".to_string());
        }
        if entries.contains_key(&path) {
            return Err(format!("Duplicate path in stat cache: {path}"));
        }
        let hash = read_bounded_str_u32(data, &mut offset, MAX_HASH_LEN, "hash")?;
        let mode = read_bounded_str_u16(data, &mut offset, MAX_MODE_LEN, "mode")?;
        let size = read_u64(data, &mut offset)?;
        let mtime_sec = read_i64(data, &mut offset)?;
        let mtime_nsec = read_u32(data, &mut offset)?;
        if mtime_nsec >= 1_000_000_000 {
            return Err("Invalid entry timestamp nanoseconds".to_string());
        }
        let symlink_flag = read_u8(data, &mut offset)?;
        let is_symlink = match symlink_flag {
            0 => false,
            1 => true,
            _ => return Err("Invalid symlink flag in stat cache".to_string()),
        };
        entries.insert(
            path.clone(),
            StatCacheEntry {
                path,
                hash,
                mode,
                size,
                mtime_sec,
                mtime_nsec,
                is_symlink,
            },
        );
    }

    if offset != data.len() {
        return Err(format!(
            "Unexpected trailing bytes in stat cache: {} byte(s)",
            data.len() - offset
        ));
    }

    Ok(StatCache {
        index_sha256,
        written_sec,
        written_nsec,
        entries,
    })
}

fn write_len_str_u32(buf: &mut Vec<u8>, s: &str, max: usize, label: &str) -> Result<(), String> {
    let bytes = s.as_bytes();
    if bytes.len() > max {
        return Err(format!("{label} exceeds maximum length of {max} bytes"));
    }
    let len = u32::try_from(bytes.len()).map_err(|_| format!("{label} length overflow"))?;
    buf.write_u32::<BigEndian>(len)
        .map_err(|e| format!("Write error: {e}"))?;
    buf.extend_from_slice(bytes);
    Ok(())
}

fn write_len_str_u16(buf: &mut Vec<u8>, s: &str, max: usize, label: &str) -> Result<(), String> {
    let bytes = s.as_bytes();
    if bytes.len() > max {
        return Err(format!("{label} exceeds maximum length of {max} bytes"));
    }
    let len = u16::try_from(bytes.len()).map_err(|_| format!("{label} length overflow"))?;
    buf.write_u16::<BigEndian>(len)
        .map_err(|e| format!("Write error: {e}"))?;
    buf.extend_from_slice(bytes);
    Ok(())
}

fn read_bytes<'a>(data: &'a [u8], offset: &mut usize, len: usize) -> Result<&'a [u8], String> {
    let end = offset
        .checked_add(len)
        .ok_or("Integer overflow while reading binary index")?;
    if end > data.len() {
        return Err("Unexpected EOF in binary index".to_string());
    }
    let slice = &data[*offset..end];
    *offset = end;
    Ok(slice)
}

fn read_u8(data: &[u8], offset: &mut usize) -> Result<u8, String> {
    Ok(read_bytes(data, offset, 1)?[0])
}

fn read_u16(data: &[u8], offset: &mut usize) -> Result<u16, String> {
    let b = read_bytes(data, offset, 2)?;
    Ok(u16::from_be_bytes([b[0], b[1]]))
}

fn read_u32(data: &[u8], offset: &mut usize) -> Result<u32, String> {
    let b = read_bytes(data, offset, 4)?;
    Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
}

fn read_u64(data: &[u8], offset: &mut usize) -> Result<u64, String> {
    let b = read_bytes(data, offset, 8)?;
    Ok(u64::from_be_bytes([
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
    ]))
}

fn read_i64(data: &[u8], offset: &mut usize) -> Result<i64, String> {
    let b = read_bytes(data, offset, 8)?;
    Ok(i64::from_be_bytes([
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
    ]))
}

fn read_bounded_str_u32(
    data: &[u8],
    offset: &mut usize,
    max: usize,
    label: &str,
) -> Result<String, String> {
    let len = read_u32(data, offset)? as usize;
    if len > max {
        return Err(format!("{label} length {len} exceeds maximum {max}"));
    }
    let slice = read_bytes(data, offset, len)?;
    std::str::from_utf8(slice)
        .map(str::to_owned)
        .map_err(|e| format!("Invalid {label} UTF-8: {e}"))
}

fn read_bounded_str_u16(
    data: &[u8],
    offset: &mut usize,
    max: usize,
    label: &str,
) -> Result<String, String> {
    let len = read_u16(data, offset)? as usize;
    if len > max {
        return Err(format!("{label} length {len} exceeds maximum {max}"));
    }
    let slice = read_bytes(data, offset, len)?;
    std::str::from_utf8(slice)
        .map(str::to_owned)
        .map_err(|e| format!("Invalid {label} UTF-8: {e}"))
}

impl Default for BinaryIndex {
    fn default() -> Self {
        Self::new()
    }
}

impl BinaryIndex {
    pub fn new() -> Self {
        BinaryIndex {
            entries: HashMap::new(),
        }
    }

    /// Add or update an entry
    pub fn add(&mut self, path: String, hash: String, mode: String, size: u64, mtime: i64) {
        self.entries.insert(
            path.clone(),
            BinaryIndexEntry {
                path,
                hash,
                mode,
                size,
                mtime,
            },
        );
    }

    /// Remove an entry
    pub fn remove(&mut self, path: &str) -> Option<BinaryIndexEntry> {
        self.entries.remove(path)
    }

    /// Get sorted entries
    pub fn sorted_entries(&self) -> Vec<&BinaryIndexEntry> {
        let mut entries: Vec<&BinaryIndexEntry> = self.entries.values().collect();
        entries.sort_by(|a, b| a.path.cmp(&b.path));
        entries
    }

    /// Save to binary format (v1)
    ///
    /// Format:
    ///   Header: LITX(4) + version(4) + entry_count(4)
    ///   Each entry:
    ///     path_len(4) + path_bytes + hash_len(4) + hash_bytes +
    ///     mode_len(2) + mode_bytes + size(8) + mtime(8)
    pub fn save(&self, path: &Path) -> Result<(), String> {
        let mut buf: Vec<u8> = Vec::new();

        buf.extend_from_slice(BINARY_INDEX_MAGIC);
        buf.write_u32::<BigEndian>(BINARY_INDEX_VERSION)
            .map_err(|e| format!("Write error: {}", e))?;
        let count =
            u32::try_from(self.entries.len()).map_err(|_| "Binary index has too many entries")?;
        buf.write_u32::<BigEndian>(count)
            .map_err(|e| format!("Write error: {}", e))?;

        let sorted = self.sorted_entries();
        for entry in &sorted {
            write_len_str_u32(&mut buf, &entry.path, MAX_PATH_LEN, "path")?;
            write_len_str_u32(&mut buf, &entry.hash, MAX_HASH_LEN, "hash")?;
            write_len_str_u16(&mut buf, &entry.mode, MAX_MODE_LEN, "mode")?;
            buf.write_u64::<BigEndian>(entry.size)
                .map_err(|e| format!("Write error: {}", e))?;
            buf.write_i64::<BigEndian>(entry.mtime)
                .map_err(|e| format!("Write error: {}", e))?;
        }

        fs::write(path, &buf).map_err(|e| format!("Failed to write binary index: {}", e))
    }

    /// Load from binary format (v1) with strict bounds, overflow, duplicate, and trailing-byte checks.
    pub fn load(path: &Path) -> Result<Self, String> {
        let meta = match fs::symlink_metadata(path) {
            Ok(meta) => meta,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(BinaryIndex::new()),
            Err(e) => return Err(format!("Failed to inspect binary index: {e}")),
        };
        if !meta.file_type().is_file() {
            return Err("Binary index path is not a regular file".to_string());
        }
        if meta.len() > MAX_BINARY_INDEX_BYTES {
            return Err(format!(
                "Binary index exceeds maximum allowed size ({} > {MAX_BINARY_INDEX_BYTES} bytes)",
                meta.len()
            ));
        }

        let data = fs::read(path).map_err(|e| format!("Failed to read binary index: {}", e))?;
        Self::decode_v1(&data)
    }

    /// Decode v1 binary index bytes with full validation.
    pub fn decode_v1(data: &[u8]) -> Result<Self, String> {
        if data.len() as u64 > MAX_BINARY_INDEX_BYTES {
            return Err("Binary index exceeds maximum allowed size".to_string());
        }
        let mut offset = 0usize;
        let magic = read_bytes(data, &mut offset, 4)?;
        if magic != BINARY_INDEX_MAGIC {
            return Err("Invalid binary index magic".to_string());
        }

        let version = read_u32(data, &mut offset)?;
        if version != BINARY_INDEX_VERSION {
            return Err(format!("Unsupported binary index version: {}", version));
        }

        let count = read_u32(data, &mut offset)? as usize;
        let remaining = data
            .len()
            .checked_sub(offset)
            .ok_or("Invalid offset in binary index")?;
        let min_required = count
            .checked_mul(MIN_V1_ENTRY_BYTES)
            .ok_or("Binary index entry count overflow")?;
        if min_required > remaining {
            return Err("Binary index entry count exceeds file length".to_string());
        }

        let capacity = count
            .min(remaining / MIN_V1_ENTRY_BYTES)
            .min(MAX_INITIAL_CAPACITY);
        let mut entries = HashMap::with_capacity(capacity);

        for _ in 0..count {
            let path_str = read_bounded_str_u32(data, &mut offset, MAX_PATH_LEN, "path")?;
            if path_str.is_empty() || path_str.as_bytes().contains(&0) {
                return Err("Invalid empty or NUL-containing path in binary index".to_string());
            }
            if entries.contains_key(&path_str) {
                return Err(format!("Duplicate path in binary index: {path_str}"));
            }

            let hash_str = read_bounded_str_u32(data, &mut offset, MAX_HASH_LEN, "hash")?;
            let mode_str = read_bounded_str_u16(data, &mut offset, MAX_MODE_LEN, "mode")?;
            let size = read_u64(data, &mut offset)?;
            let mtime = read_i64(data, &mut offset)?;

            entries.insert(
                path_str.clone(),
                BinaryIndexEntry {
                    path: path_str,
                    hash: hash_str,
                    mode: mode_str,
                    size,
                    mtime,
                },
            );
        }

        if offset != data.len() {
            return Err(format!(
                "Unexpected trailing bytes in binary index: {} byte(s)",
                data.len() - offset
            ));
        }

        Ok(BinaryIndex { entries })
    }

    /// Convert from the JSON-based Index
    pub fn from_json_index(index: &crate::storage::Index) -> Self {
        let mut binary = BinaryIndex::new();
        for entry in index.entries.values() {
            binary.add(
                entry.path.clone(),
                entry.hash.clone(),
                entry.mode.clone(),
                0,
                0,
            );
        }
        binary
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn test_binary_index_roundtrip() {
        let temp_dir = TempDir::new().unwrap();
        let index_path = temp_dir.path().join("index.bin");

        let mut index = BinaryIndex::new();
        index.add(
            "src/main.rs".to_string(),
            "abc123def456".to_string(),
            "100644".to_string(),
            1024,
            1700000000,
        );
        index.add(
            "README.md".to_string(),
            "789xyz".to_string(),
            "100644".to_string(),
            256,
            1700000100,
        );

        index.save(&index_path).unwrap();
        let loaded = BinaryIndex::load(&index_path).unwrap();

        assert_eq!(loaded.entries.len(), 2);
        assert!(loaded.entries.contains_key("src/main.rs"));
        assert!(loaded.entries.contains_key("README.md"));
        assert_eq!(loaded.entries["src/main.rs"].size, 1024);
        assert_eq!(loaded.entries["README.md"].mtime, 1700000100);
    }

    #[test]
    fn rejects_corrupt_overflow_duplicate_and_trailing_bytes() {
        // Huge entry count
        let mut buf = Vec::new();
        buf.extend_from_slice(b"LITX");
        buf.write_u32::<BigEndian>(1).unwrap();
        buf.write_u32::<BigEndian>(u32::MAX).unwrap();
        assert!(BinaryIndex::decode_v1(&buf).is_err());

        // Huge path length
        let mut buf = Vec::new();
        buf.extend_from_slice(b"LITX");
        buf.write_u32::<BigEndian>(1).unwrap();
        buf.write_u32::<BigEndian>(1).unwrap();
        buf.write_u32::<BigEndian>(u32::MAX).unwrap();
        buf.extend_from_slice(&[0u8; 32]);
        assert!(BinaryIndex::decode_v1(&buf).is_err());

        // Trailing bytes
        let temp_dir = TempDir::new().unwrap();
        let path = temp_dir.path().join("idx");
        let mut idx = BinaryIndex::new();
        idx.add("a.txt".into(), "abc".into(), "100644".into(), 1, 1);
        idx.save(&path).unwrap();
        let mut raw = fs::read(&path).unwrap();
        raw.push(0x42);
        fs::write(&path, &raw).unwrap();
        assert!(BinaryIndex::load(&path).is_err());

        // Duplicate path
        let mut dup = Vec::new();
        dup.extend_from_slice(b"LITX");
        dup.write_u32::<BigEndian>(1).unwrap();
        dup.write_u32::<BigEndian>(2).unwrap();
        for _ in 0..2 {
            write_len_str_u32(&mut dup, "dup.txt", MAX_PATH_LEN, "path").unwrap();
            write_len_str_u32(&mut dup, "abc", MAX_HASH_LEN, "hash").unwrap();
            write_len_str_u16(&mut dup, "100644", MAX_MODE_LEN, "mode").unwrap();
            dup.write_u64::<BigEndian>(1).unwrap();
            dup.write_i64::<BigEndian>(1).unwrap();
        }
        assert!(BinaryIndex::decode_v1(&dup).is_err());
    }

    #[test]
    fn stat_cache_guards_racy_mtime_and_rejects_mismatched_digest() {
        let digest = StatCache::digest_index_bytes(b"index-v1");
        let mut cache = StatCache::new(digest);
        let now = cache.written_sec;

        let racy_stat = FileStat {
            size: 5,
            mtime_sec: now,
            mtime_nsec: 100,
            mode: "100644".into(),
            is_symlink: false,
        };
        cache.entries.insert(
            "a.txt".into(),
            StatCacheEntry {
                path: "a.txt".into(),
                hash: "deadbeef".into(),
                mode: "100644".into(),
                size: 5,
                mtime_sec: now,
                mtime_nsec: 100,
                is_symlink: false,
            },
        );
        // Same second -> racy -> must miss and force rehash.
        assert_eq!(cache.lookup_hash("a.txt", &racy_stat), None);
        // Previous second -> racy -> must miss.
        let mut prev_sec = racy_stat.clone();
        prev_sec.mtime_sec = now.saturating_sub(1);
        cache.entries.get_mut("a.txt").unwrap().mtime_sec = prev_sec.mtime_sec;
        assert_eq!(cache.lookup_hash("a.txt", &prev_sec), None);

        // Older second -> cache hit!
        let mut settled = racy_stat.clone();
        settled.mtime_sec = now.saturating_sub(5);
        cache.entries.get_mut("a.txt").unwrap().mtime_sec = settled.mtime_sec;
        assert_eq!(cache.lookup_hash("a.txt", &settled), Some("deadbeef"));

        // Mode change -> miss.
        let mut exec = settled.clone();
        exec.mode = "100755".into();
        assert_eq!(cache.lookup_hash("a.txt", &exec), None);

        // Symlink swap -> miss.
        let mut sym = settled.clone();
        sym.is_symlink = true;
        assert_eq!(cache.lookup_hash("a.txt", &sym), None);

        // Size change -> miss.
        let mut bigger = settled;
        bigger.size = 6;
        assert_eq!(cache.lookup_hash("a.txt", &bigger), None);
    }
}
