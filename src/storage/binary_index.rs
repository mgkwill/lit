use crate::config::PerformanceConfig;
use crate::crypto::encryption::{
    lock_key_writes, require_rotation_complete, EncryptionConfig, EncryptionManager,
};
use byteorder::{BigEndian, WriteBytesExt};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::Path;
use std::time::SystemTime;
use subtle::ConstantTimeEq;

/// Magic header for binary index / stat cache files
const BINARY_INDEX_MAGIC: &[u8; 4] = b"LITX";
/// Binary index format version (legacy v1 wire format)
const BINARY_INDEX_VERSION: u32 = 1;
/// Disposable stat-cache format version (v3: index SHA-256 + identity/ctime + payload SHA-256)
const STAT_CACHE_VERSION: u32 = 3;

/// Hard ceiling on total binary index / stat cache file size (128 MiB) to prevent OOM.
const MAX_BINARY_INDEX_BYTES: u64 = 128 * 1024 * 1024;
/// Hard ceiling on entry count so many tiny entries cannot exhaust memory.
const MAX_ENTRIES: usize = 250_000;
/// Hard ceiling on cumulative decoded entry memory budget (64 MiB).
const MAX_DECODED_BYTES: usize = 64 * 1024 * 1024;
/// Per-entry fixed overhead charged against `MAX_DECODED_BYTES`.
const DECODED_ENTRY_OVERHEAD: usize = 192;
/// Per-field length limits guarding against malformed lengths and excessive allocations.
const MAX_PATH_LEN: usize = 16 * 1024;
const MAX_HASH_LEN: usize = 512;
const MAX_MODE_LEN: usize = 16;
/// Minimum encoded byte size of a v1 entry: path_len(4)+hash_len(4)+mode_len(2)+size(8)+mtime(8).
const MIN_V1_ENTRY_BYTES: usize = 4 + 4 + 2 + 8 + 8;
/// Minimum encoded byte size of a v3 entry:
/// path_len(4)+hash_len(4)+mode_len(2)+size(8)+dev(8)+ino(8)+mtime_sec(8)+mtime_nsec(4)+ctime_sec(8)+ctime_nsec(4)+observed_sec(8)+flags(1).
const MIN_V3_ENTRY_BYTES: usize = 4 + 4 + 2 + 8 + 8 + 8 + 8 + 4 + 8 + 4 + 8 + 1;
/// Cap initial HashMap preallocation so corrupt headers cannot trigger giant allocations.
const MAX_INITIAL_CAPACITY: usize = 65_536;
/// Minimum v3 header + trailing SHA-256 checksum length: magic(4)+ver(4)+index_sha(32)+count(4)+payload_sha(32).
const MIN_V3_FRAME_BYTES: usize = 4 + 4 + 32 + 4 + 32;

const FLAG_IS_SYMLINK: u8 = 0b0000_0001;
const FLAG_MTIME_PRESENT: u8 = 0b0000_0010;
const FLAG_HAS_IDENTITY: u8 = 0b0000_0100;
const KNOWN_FLAGS: u8 = FLAG_IS_SYMLINK | FLAG_MTIME_PRESENT | FLAG_HAS_IDENTITY;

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
    pub dev: u64,
    pub ino: u64,
    pub mtime_sec: i64,
    pub mtime_nsec: u32,
    pub ctime_sec: i64,
    pub ctime_nsec: u32,
    pub mode: String,
    pub is_symlink: bool,
    pub mtime_present: bool,
    pub has_identity: bool,
}

/// Cached stat + content-hash record for a single tracked path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatCacheEntry {
    pub path: String,
    pub hash: String,
    pub mode: String,
    pub size: u64,
    pub dev: u64,
    pub ino: u64,
    pub mtime_sec: i64,
    pub mtime_nsec: u32,
    pub ctime_sec: i64,
    pub ctime_nsec: u32,
    /// Wall-clock unix second captured BEFORE this entry's content was read from disk.
    pub observed_sec: i64,
    pub is_symlink: bool,
    pub mtime_present: bool,
    pub has_identity: bool,
}

impl StatCacheEntry {
    pub fn from_stat(path: String, hash: String, stat: &FileStat, observed_sec: i64) -> Self {
        Self {
            path,
            hash,
            mode: stat.mode.clone(),
            size: stat.size,
            dev: stat.dev,
            ino: stat.ino,
            mtime_sec: stat.mtime_sec,
            mtime_nsec: stat.mtime_nsec,
            ctime_sec: stat.ctime_sec,
            ctime_nsec: stat.ctime_nsec,
            observed_sec,
            is_symlink: stat.is_symlink,
            mtime_present: stat.mtime_present,
            has_identity: stat.has_identity,
        }
    }
}

/// Disposable `.lit/index.cache` snapshot bound to the authoritative `.lit/index` SHA-256 digest.
#[derive(Debug, Clone)]
pub struct StatCache {
    /// SHA-256 digest of the raw `.lit/index` file bytes this cache was built against.
    pub index_sha256: [u8; 32],
    pub entries: HashMap<String, StatCacheEntry>,
}

impl StatCache {
    pub fn new(index_sha256: [u8; 32]) -> Self {
        Self {
            index_sha256,
            entries: HashMap::new(),
        }
    }

    /// Return the cached content hash if and only if:
    /// - Reliable file identity (`dev`/`ino`/`ctime`) and modification time are available.
    /// - The entry is outside the racy-same/previous-second window for BOTH `mtime` and `ctime`
    ///   relative to when the entry's content was observed (captured BEFORE the read).
    /// - All stat fields match exactly.
    pub fn lookup_hash(&self, path: &str, current: &FileStat) -> Option<&str> {
        let cached = self.entries.get(path)?;
        if !current.mtime_present
            || !current.has_identity
            || !cached.mtime_present
            || !cached.has_identity
        {
            return None;
        }
        if is_racy_entry(cached.observed_sec, current.mtime_sec, current.ctime_sec) {
            return None;
        }
        if cached.size == current.size
            && cached.dev == current.dev
            && cached.ino == current.ino
            && cached.mtime_sec == current.mtime_sec
            && cached.mtime_nsec == current.mtime_nsec
            && cached.ctime_sec == current.ctime_sec
            && cached.ctime_nsec == current.ctime_nsec
            && cached.mode == current.mode
            && cached.is_symlink == current.is_symlink
        {
            Some(&cached.hash)
        } else {
            None
        }
    }

    /// Compute the SHA-256 digest of raw `.lit/index` file bytes.
    pub fn digest_index_bytes(bytes: &[u8]) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(bytes);
        hasher.finalize().into()
    }

    /// Capture the current epoch second (call BEFORE reading files so racy guard is sound).
    pub fn observe_now_sec() -> i64 {
        now_epoch().0
    }

    /// Load and validate `.lit/index.cache` against `expected_index_sha256`.
    /// Returns `None` on missing, unreadable, symlinked, oversized, corrupt, mismatched, or
    /// undecryptable cache.
    pub fn load(repo_root: &Path, expected_index_sha256: &[u8; 32]) -> Option<Self> {
        require_rotation_complete(repo_root).ok()?;
        let cache_path = repo_root.join(".lit").join("index.cache");
        let raw = read_regular_bounded(&cache_path, MAX_BINARY_INDEX_BYTES).ok()?;
        let payload = if EncryptionConfig::load(repo_root).ok()?.enabled {
            let manager = EncryptionManager::for_repository(repo_root, None, false).ok()?;
            manager.decrypt(&raw).ok()?
        } else {
            raw
        };
        decode_stat_cache(&payload, expected_index_sha256).ok()
    }

    /// Best-effort atomic write of `.lit/index.cache`. Never mutates `.lit/index` and
    /// ignores write/encryption failures because the cache is strictly disposable.
    pub fn save_best_effort(&self, repo_root: &Path) {
        let _ = self.try_save(repo_root);
    }

    fn try_save(&self, repo_root: &Path) -> Result<(), String> {
        let _key_guard =
            lock_key_writes(repo_root, false).map_err(|e| format!("Lock key writes: {e}"))?;
        require_rotation_complete(repo_root)?;
        let lit_dir = repo_root.join(".lit");
        let cache_path = lit_dir.join("index.cache");
        let plain = encode_stat_cache(self)?;
        let encryption_enabled = EncryptionConfig::load(repo_root)?.enabled;
        let bytes = if encryption_enabled {
            // Don't create a new key just for a disposable stat cache.
            let manager = EncryptionManager::for_repository(repo_root, None, false)?;
            manager.encrypt(&plain)?
        } else {
            plain
        };
        let mut tmp = tempfile::NamedTempFile::new_in(&lit_dir)
            .map_err(|e| format!("Create temp index cache: {e}"))?;
        #[cfg(unix)]
        if encryption_enabled {
            use std::os::unix::fs::PermissionsExt;
            tmp.as_file()
                .set_permissions(fs::Permissions::from_mode(0o600))
                .map_err(|e| format!("Protect temp index cache: {e}"))?;
        }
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

/// Guard against racy edits in the current or previous second (or future clock skew)
/// across both modification time and inode change time.
fn is_racy_entry(observed_sec: i64, file_mtime_sec: i64, file_ctime_sec: i64) -> bool {
    observed_sec <= 0
        || file_mtime_sec >= observed_sec.saturating_sub(1)
        || file_ctime_sec >= observed_sec.saturating_sub(1)
}

/// Open a regular file without following symlinks (on Unix) and read strictly bounded bytes
/// from that single opened descriptor (no metadata/read TOCTOU).
fn read_regular_bounded(path: &Path, max_bytes: u64) -> Result<Vec<u8>, String> {
    let file = open_regular_nofollow(path)?;
    let meta = file
        .metadata()
        .map_err(|e| format!("Failed to stat {}: {e}", path.display()))?;
    if !meta.file_type().is_file() {
        return Err("Path is not a regular file".to_string());
    }
    if meta.len() > max_bytes {
        return Err(format!(
            "File exceeds maximum allowed size ({} > {max_bytes} bytes)",
            meta.len()
        ));
    }
    let mut data = Vec::with_capacity(meta.len().min(MAX_INITIAL_CAPACITY as u64) as usize);
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut data)
        .map_err(|e| format!("Failed to read {}: {e}", path.display()))?;
    if data.len() as u64 > max_bytes {
        return Err(format!(
            "File grew beyond maximum allowed size ({max_bytes} bytes)"
        ));
    }
    Ok(data)
}

fn open_regular_nofollow(path: &Path) -> Result<File, String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)
            .map_err(|e| format!("Failed to open {}: {e}", path.display()))
    }
    #[cfg(not(unix))]
    {
        let meta = fs::symlink_metadata(path)
            .map_err(|e| format!("Failed to inspect {}: {e}", path.display()))?;
        if !meta.file_type().is_file() {
            return Err("Path is not a regular file".to_string());
        }
        File::open(path).map_err(|e| format!("Failed to open {}: {e}", path.display()))
    }
}

/// Inspect a path without following symlinks and capture stat fields needed for caching.
pub fn file_stat(path: &Path) -> std::io::Result<FileStat> {
    let meta = fs::symlink_metadata(path)?;
    let (mtime_present, mtime_sec, mtime_nsec) = match meta.modified() {
        Ok(time) => {
            let (s, ns) = system_time_to_epoch(time);
            (true, s, ns)
        }
        Err(_) => (false, 0, 0),
    };
    let is_symlink = meta.file_type().is_symlink();
    let mode = if is_symlink {
        "120000".to_string()
    } else {
        regular_file_mode(&meta).to_string()
    };
    #[cfg(unix)]
    let (has_identity, dev, ino, ctime_sec, ctime_nsec) = {
        use std::os::unix::fs::MetadataExt;
        let ctime_nsec = u32::try_from(meta.ctime_nsec()).unwrap_or(0);
        let valid_ctime = ctime_nsec < 1_000_000_000;
        (
            valid_ctime,
            meta.dev(),
            meta.ino(),
            meta.ctime(),
            ctime_nsec,
        )
    };
    #[cfg(not(unix))]
    let (has_identity, dev, ino, ctime_sec, ctime_nsec) = (false, 0, 0, 0, 0);

    Ok(FileStat {
        size: meta.len(),
        dev,
        ino,
        mtime_sec,
        mtime_nsec,
        ctime_sec,
        ctime_nsec,
        mode,
        is_symlink,
        mtime_present,
        has_identity,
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
    system_time_to_epoch(SystemTime::now())
}

fn system_time_to_epoch(time: SystemTime) -> (i64, u32) {
    match time.duration_since(SystemTime::UNIX_EPOCH) {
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
    }
}

fn encode_stat_cache(cache: &StatCache) -> Result<Vec<u8>, String> {
    let mut buf = Vec::new();
    buf.extend_from_slice(BINARY_INDEX_MAGIC);
    buf.write_u32::<BigEndian>(STAT_CACHE_VERSION)
        .map_err(|e| format!("Write error: {e}"))?;
    buf.extend_from_slice(&cache.index_sha256);
    if cache.entries.len() > MAX_ENTRIES {
        return Err("Stat cache exceeds maximum entry count".to_string());
    }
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
        buf.write_u64::<BigEndian>(entry.dev)
            .map_err(|e| format!("Write error: {e}"))?;
        buf.write_u64::<BigEndian>(entry.ino)
            .map_err(|e| format!("Write error: {e}"))?;
        buf.write_i64::<BigEndian>(entry.mtime_sec)
            .map_err(|e| format!("Write error: {e}"))?;
        buf.write_u32::<BigEndian>(entry.mtime_nsec)
            .map_err(|e| format!("Write error: {e}"))?;
        buf.write_i64::<BigEndian>(entry.ctime_sec)
            .map_err(|e| format!("Write error: {e}"))?;
        buf.write_u32::<BigEndian>(entry.ctime_nsec)
            .map_err(|e| format!("Write error: {e}"))?;
        buf.write_i64::<BigEndian>(entry.observed_sec)
            .map_err(|e| format!("Write error: {e}"))?;
        let mut flags = 0u8;
        if entry.is_symlink {
            flags |= FLAG_IS_SYMLINK;
        }
        if entry.mtime_present {
            flags |= FLAG_MTIME_PRESENT;
        }
        if entry.has_identity {
            flags |= FLAG_HAS_IDENTITY;
        }
        buf.write_u8(flags)
            .map_err(|e| format!("Write error: {e}"))?;
    }

    let mut hasher = Sha256::new();
    hasher.update(&buf);
    let checksum: [u8; 32] = hasher.finalize().into();
    buf.extend_from_slice(&checksum);
    Ok(buf)
}

fn decode_stat_cache(data: &[u8], expected_index_sha256: &[u8; 32]) -> Result<StatCache, String> {
    if data.len() as u64 > MAX_BINARY_INDEX_BYTES {
        return Err("Stat cache exceeds maximum allowed size".to_string());
    }
    if data.len() < MIN_V3_FRAME_BYTES {
        return Err("Stat cache truncated".to_string());
    }

    // Verify full-payload SHA-256 checksum BEFORE trusting header fields or allocating maps.
    let body_end = data.len() - 32;
    let (body, stored_checksum) = data.split_at(body_end);
    let mut hasher = Sha256::new();
    hasher.update(body);
    let computed: [u8; 32] = hasher.finalize().into();
    if computed.ct_eq(stored_checksum).unwrap_u8() != 1 {
        return Err("Stat cache payload checksum mismatch".to_string());
    }

    let mut offset = 0usize;
    let magic = read_bytes(body, &mut offset, 4)?;
    if magic != BINARY_INDEX_MAGIC {
        return Err("Invalid stat cache magic".to_string());
    }
    let version = read_u32(body, &mut offset)?;
    if version != STAT_CACHE_VERSION {
        return Err(format!("Unsupported stat cache version: {version}"));
    }
    let index_sha_slice = read_bytes(body, &mut offset, 32)?;
    // Reject mismatched index digest BEFORE allocating or parsing any entries.
    if index_sha_slice.ct_eq(expected_index_sha256).unwrap_u8() != 1 {
        return Err("Stat cache index digest mismatch".to_string());
    }
    let mut index_sha256 = [0u8; 32];
    index_sha256.copy_from_slice(index_sha_slice);

    let count = read_u32(body, &mut offset)? as usize;
    if count > MAX_ENTRIES {
        return Err(format!(
            "Stat cache entry count {count} exceeds maximum {MAX_ENTRIES}"
        ));
    }
    let remaining = body
        .len()
        .checked_sub(offset)
        .ok_or("Invalid offset in stat cache")?;
    let min_required = count
        .checked_mul(MIN_V3_ENTRY_BYTES)
        .ok_or("Stat cache entry count overflow")?;
    if min_required > remaining {
        return Err("Stat cache entry count exceeds file length".to_string());
    }

    let capacity = count
        .min(remaining / MIN_V3_ENTRY_BYTES)
        .min(MAX_INITIAL_CAPACITY);
    let mut entries = HashMap::with_capacity(capacity);
    let mut decoded_bytes = 0usize;

    for _ in 0..count {
        let path = read_bounded_str_u32(body, &mut offset, MAX_PATH_LEN, "path")?;
        if path.is_empty() || path.as_bytes().contains(&0) {
            return Err("Invalid empty or NUL-containing path in stat cache".to_string());
        }
        if entries.contains_key(&path) {
            return Err(format!("Duplicate path in stat cache: {path}"));
        }
        let hash = read_bounded_str_u32(body, &mut offset, MAX_HASH_LEN, "hash")?;
        let mode = read_bounded_str_u16(body, &mut offset, MAX_MODE_LEN, "mode")?;
        let size = read_u64(body, &mut offset)?;
        let dev = read_u64(body, &mut offset)?;
        let ino = read_u64(body, &mut offset)?;
        let mtime_sec = read_i64(body, &mut offset)?;
        let mtime_nsec = read_u32(body, &mut offset)?;
        let ctime_sec = read_i64(body, &mut offset)?;
        let ctime_nsec = read_u32(body, &mut offset)?;
        if mtime_nsec >= 1_000_000_000 || ctime_nsec >= 1_000_000_000 {
            return Err("Invalid entry timestamp nanoseconds".to_string());
        }
        let observed_sec = read_i64(body, &mut offset)?;
        let flags = read_u8(body, &mut offset)?;
        if flags & !KNOWN_FLAGS != 0 {
            return Err("Invalid flags in stat cache".to_string());
        }

        decoded_bytes = decoded_bytes
            .checked_add(path.len() * 2 + hash.len() + mode.len() + DECODED_ENTRY_OVERHEAD)
            .ok_or("Stat cache decoded size overflow")?;
        if decoded_bytes > MAX_DECODED_BYTES {
            return Err("Stat cache exceeds decoded memory budget".to_string());
        }

        entries.insert(
            path.clone(),
            StatCacheEntry {
                path,
                hash,
                mode,
                size,
                dev,
                ino,
                mtime_sec,
                mtime_nsec,
                ctime_sec,
                ctime_nsec,
                observed_sec,
                is_symlink: flags & FLAG_IS_SYMLINK != 0,
                mtime_present: flags & FLAG_MTIME_PRESENT != 0,
                has_identity: flags & FLAG_HAS_IDENTITY != 0,
            },
        );
    }

    if offset != body.len() {
        return Err(format!(
            "Unexpected trailing bytes in stat cache: {} byte(s)",
            body.len() - offset
        ));
    }

    Ok(StatCache {
        index_sha256,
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
    pub fn save(&self, path: &Path) -> Result<(), String> {
        let mut buf: Vec<u8> = Vec::new();

        buf.extend_from_slice(BINARY_INDEX_MAGIC);
        buf.write_u32::<BigEndian>(BINARY_INDEX_VERSION)
            .map_err(|e| format!("Write error: {}", e))?;
        if self.entries.len() > MAX_ENTRIES {
            return Err("Binary index exceeds maximum entry count".to_string());
        }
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

    /// Load from binary format (v1) with bounded FD read, overflow, budget, duplicate, and trailing-byte checks.
    pub fn load(path: &Path) -> Result<Self, String> {
        match fs::symlink_metadata(path) {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(BinaryIndex::new()),
            Err(e) => return Err(format!("Failed to inspect binary index: {e}")),
        }
        let data = read_regular_bounded(path, MAX_BINARY_INDEX_BYTES)?;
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
        if count > MAX_ENTRIES {
            return Err(format!(
                "Binary index entry count {count} exceeds maximum {MAX_ENTRIES}"
            ));
        }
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
        let mut decoded_bytes = 0usize;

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

            decoded_bytes = decoded_bytes
                .checked_add(
                    path_str.len() * 2 + hash_str.len() + mode_str.len() + DECODED_ENTRY_OVERHEAD,
                )
                .ok_or("Binary index decoded size overflow")?;
            if decoded_bytes > MAX_DECODED_BYTES {
                return Err("Binary index exceeds decoded memory budget".to_string());
            }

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
    fn stat_cache_guards_racy_identity_ctime_and_checksum() {
        let digest = StatCache::digest_index_bytes(b"index-v1");
        let mut cache = StatCache::new(digest);
        let now = StatCache::observe_now_sec();

        let settled = FileStat {
            size: 5,
            dev: 10,
            ino: 42,
            mtime_sec: now.saturating_sub(10),
            mtime_nsec: 100,
            ctime_sec: now.saturating_sub(10),
            ctime_nsec: 100,
            mode: "100644".into(),
            is_symlink: false,
            mtime_present: true,
            has_identity: true,
        };
        cache.entries.insert(
            "a.txt".into(),
            StatCacheEntry::from_stat("a.txt".into(), "deadbeef".into(), &settled, now),
        );

        assert_eq!(cache.lookup_hash("a.txt", &settled), Some("deadbeef"));

        // Same-second mtime -> miss
        let mut racy_mtime = settled.clone();
        racy_mtime.mtime_sec = now;
        assert_eq!(cache.lookup_hash("a.txt", &racy_mtime), None);

        // Same-second ctime (even with old mtime!) -> miss
        let mut racy_ctime = settled.clone();
        racy_ctime.ctime_sec = now;
        assert_eq!(cache.lookup_hash("a.txt", &racy_ctime), None);

        // Different inode (same size, preserved old mtime!) -> miss
        let mut replaced_ino = settled.clone();
        replaced_ino.ino = 43;
        assert_eq!(cache.lookup_hash("a.txt", &replaced_ino), None);

        // Unavailable mtime -> miss
        let mut no_mtime = settled.clone();
        no_mtime.mtime_present = false;
        assert_eq!(cache.lookup_hash("a.txt", &no_mtime), None);

        // Single bit flip in encoded payload -> checksum rejected
        let encoded = encode_stat_cache(&cache).unwrap();
        assert!(decode_stat_cache(&encoded, &digest).is_ok());
        let mut flipped = encoded;
        let last_body = flipped.len() - 40;
        flipped[last_body] ^= 0x01;
        assert!(decode_stat_cache(&flipped, &digest).is_err());
    }
}
