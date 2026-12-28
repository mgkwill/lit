use crate::crypto::encryption::{
    lock_key_writes, repository_is_pristine, require_rotation_complete, EncryptionConfig,
    EncryptionManager,
};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::Path;

/// Index entry - represents a staged file
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexEntry {
    pub path: String,
    pub hash: String,
    pub mode: String,
}

/// The staging area (index)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Index {
    pub entries: HashMap<String, IndexEntry>,
}

impl Default for Index {
    fn default() -> Self {
        Self::new()
    }
}

impl Index {
    /// Create a new empty index
    pub fn new() -> Self {
        Index {
            entries: HashMap::new(),
        }
    }

    /// Load index from disk
    pub fn load(repo_path: &Path) -> Result<Self, String> {
        Self::load_with_encryption(repo_path, None)
    }

    /// Load index from disk with encryption support
    pub fn load_with_encryption(
        repo_path: &Path,
        passphrase: Option<&str>,
    ) -> Result<Self, String> {
        require_rotation_complete(repo_path)?;
        let index_path = repo_path.join(".lit").join("index");

        if !index_path.exists() {
            return Ok(Index::new());
        }

        let encrypted_data =
            fs::read(&index_path).map_err(|e| format!("Failed to read index: {}", e))?;

        Self::decode(repo_path, &encrypted_data, passphrase)
    }

    pub(crate) fn decode(
        repo_path: &Path,
        bytes: &[u8],
        passphrase: Option<&str>,
    ) -> Result<Self, String> {
        require_rotation_complete(repo_path)?;
        if bytes == b"{\n  \"entries\": {}\n}"
            && EncryptionConfig::load(repo_path)?.enabled
            && repository_is_pristine(repo_path)?
        {
            // lit init writes a plain empty index before encryption is configured.
            return Ok(Self::new());
        }
        let manager = EncryptionManager::for_repository(repo_path, passphrase, false)?;
        let data = manager.decrypt(bytes)?;
        serde_json::from_slice(&data).map_err(|e| format!("Failed to parse index: {e}"))
    }

    /// Save index to disk
    pub fn save(&self, repo_path: &Path) -> Result<(), String> {
        self.save_with_encryption(repo_path, None)
    }

    /// Save index to disk with encryption support (atomic temp-file + fsync + persist)
    pub fn save_with_encryption(
        &self,
        repo_path: &Path,
        passphrase: Option<&str>,
    ) -> Result<(), String> {
        use std::io::Write;

        let _key_guard =
            lock_key_writes(repo_path, false).map_err(|e| format!("Lock encryption key: {e}"))?;
        require_rotation_complete(repo_path)?;
        let lit_dir = repo_path.join(".lit");
        let index_path = lit_dir.join("index");
        let data = self.encode_unlocked(repo_path, passphrase)?;

        let mut tmp = tempfile::NamedTempFile::new_in(&lit_dir)
            .map_err(|e| format!("Failed to create temp index: {e}"))?;
        tmp.write_all(&data)
            .map_err(|e| format!("Failed to write temp index: {e}"))?;
        tmp.as_file()
            .sync_all()
            .map_err(|e| format!("Failed to sync temp index: {e}"))?;
        #[cfg(not(windows))]
        tmp.persist(&index_path)
            .map_err(|e| format!("Failed to persist index: {}", e.error))?;
        #[cfg(windows)]
        {
            let mut pending = tmp;
            let mut attempt = 0u32;
            loop {
                match pending.persist(&index_path) {
                    Ok(_) => break,
                    Err(e)
                        if e.error.kind() == std::io::ErrorKind::PermissionDenied
                            && attempt < 20 =>
                    {
                        pending = e.file;
                        attempt += 1;
                        let delay_ms = (5u64 * attempt as u64).min(50);
                        std::thread::sleep(std::time::Duration::from_millis(delay_ms));
                    }
                    Err(e) => return Err(format!("Failed to persist index: {}", e.error)),
                }
            }
        }
        #[cfg(unix)]
        {
            fs::File::open(&lit_dir)
                .and_then(|dir| dir.sync_all())
                .map_err(|e| format!("Failed to sync metadata directory: {e}"))?;
        }
        Ok(())
    }

    pub(crate) fn encode(
        &self,
        repo_path: &Path,
        passphrase: Option<&str>,
    ) -> Result<Vec<u8>, String> {
        let _key_guard =
            lock_key_writes(repo_path, false).map_err(|e| format!("Lock encryption key: {e}"))?;
        require_rotation_complete(repo_path)?;
        self.encode_unlocked(repo_path, passphrase)
    }

    fn encode_unlocked(
        &self,
        repo_path: &Path,
        passphrase: Option<&str>,
    ) -> Result<Vec<u8>, String> {
        let data = serde_json::to_vec_pretty(self)
            .map_err(|e| format!("Failed to serialize index: {e}"))?;
        EncryptionManager::for_repository(repo_path, passphrase, true)?.encrypt(&data)
    }

    /// Add or update an entry in the index
    pub fn add(&mut self, path: String, hash: String, mode: String) {
        self.entries
            .insert(path.clone(), IndexEntry { path, hash, mode });
    }

    /// Remove an entry from the index
    pub fn remove(&mut self, path: &str) -> Option<IndexEntry> {
        self.entries.remove(path)
    }

    /// Get all entries sorted by path
    pub fn sorted_entries(&self) -> Vec<&IndexEntry> {
        let mut entries: Vec<&IndexEntry> = self.entries.values().collect();
        entries.sort_by(|a, b| a.path.cmp(&b.path));
        entries
    }

    /// Clear the index
    pub fn clear(&mut self) {
        self.entries.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn test_index() {
        let temp_dir = TempDir::new().unwrap();
        let repo_path = temp_dir.path();

        fs::create_dir_all(repo_path.join(".lit")).unwrap();

        let mut index = Index::new();
        index.add(
            "file.txt".to_string(),
            "abc123".to_string(),
            "100644".to_string(),
        );

        index.save(repo_path).unwrap();

        let loaded = Index::load(repo_path).unwrap();
        assert_eq!(loaded.entries.len(), 1);
        assert!(loaded.entries.contains_key("file.txt"));
    }
}
