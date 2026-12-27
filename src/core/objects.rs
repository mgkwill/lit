use crate::crypto::signatures::{PQSignature, SigningBackend};
use blake3;
use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_512};
use std::collections::BTreeMap;
use std::fmt;

/// Metadata key recording the canonical signing payload version.
/// Unsigned objects and legacy v1 signatures omit this key so `Object::to_bytes()`
/// remains byte-for-byte identical.
pub const SIGNATURE_VERSION_KEY: &str = "lit_signature_version";
/// Canonical domain-separated signing payload version 2.
pub const SIGNATURE_VERSION_V2: u64 = 2;

const SIG_DOMAIN_COMMIT_V2: &[u8] = b"lit-sig-v2\0commit\0";
const SIG_DOMAIN_TAG_V2: &[u8] = b"lit-sig-v2\0tag\0";

fn push_len_prefixed(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
    out.extend_from_slice(bytes);
}

fn push_opt_bytes(out: &mut Vec<u8>, opt: Option<&[u8]>) {
    match opt {
        Some(bytes) => {
            out.push(1);
            push_len_prefixed(out, bytes);
        }
        None => out.push(0),
    }
}

fn canonical_json_bytes(value: &serde_json::Value, out: &mut Vec<u8>) {
    match value {
        serde_json::Value::Object(map) => {
            let sorted: BTreeMap<&str, &serde_json::Value> =
                map.iter().map(|(k, v)| (k.as_str(), v)).collect();
            out.push(b'{');
            for (i, (k, v)) in sorted.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                let key_json =
                    serde_json::to_vec(k).expect("JSON string key serialization cannot fail");
                out.extend_from_slice(&key_json);
                out.push(b':');
                canonical_json_bytes(v, out);
            }
            out.push(b'}');
        }
        serde_json::Value::Array(items) => {
            out.push(b'[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                canonical_json_bytes(item, out);
            }
            out.push(b']');
        }
        scalar => {
            let encoded =
                serde_json::to_vec(scalar).expect("JSON scalar serialization cannot fail");
            out.extend_from_slice(&encoded);
        }
    }
}

fn mark_signature_version_v2(metadata: &mut Option<serde_json::Value>) {
    match metadata {
        None | Some(serde_json::Value::Null) => {
            let mut map = serde_json::Map::new();
            map.insert(
                SIGNATURE_VERSION_KEY.to_string(),
                serde_json::Value::from(SIGNATURE_VERSION_V2),
            );
            *metadata = Some(serde_json::Value::Object(map));
        }
        Some(serde_json::Value::Object(map)) => {
            map.insert(
                SIGNATURE_VERSION_KEY.to_string(),
                serde_json::Value::from(SIGNATURE_VERSION_V2),
            );
        }
        // Preserve non-object user metadata without clobbering it; v2 verification
        // still accepts canonical v2 payloads for unmarked objects.
        Some(_) => {}
    }
}

fn declared_signature_version(metadata: &Option<serde_json::Value>) -> Result<Option<u64>, String> {
    let Some(serde_json::Value::Object(map)) = metadata else {
        return Ok(None);
    };
    let Some(val) = map.get(SIGNATURE_VERSION_KEY) else {
        return Ok(None);
    };
    val.as_u64()
        .ok_or_else(|| format!("Malformed '{SIGNATURE_VERSION_KEY}' metadata field"))
        .map(Some)
}

/// Object hash type (SHA3-512 + BLAKE3 composite)
/// Uses NIST-approved SHA-3 as primary hash with BLAKE3 for quantum resistance
/// Format: sha3_512(data) || blake3(data) = 192 hex chars (128 + 64)
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ObjectHash(pub String);

impl ObjectHash {
    /// Create a quantum-resistant hash from bytes
    /// Combines SHA3-512 (NIST FIPS 202) and BLAKE3 for defense-in-depth
    pub fn from_bytes(data: &[u8]) -> Self {
        // SHA3-512 (NIST standard, quantum-resistant hash function)
        let mut sha3_hasher = Sha3_512::new();
        sha3_hasher.update(data);
        let sha3_result = sha3_hasher.finalize();

        // BLAKE3 (additional quantum-resistant security)
        let blake3_result = blake3::hash(data);

        // Combine both hashes for maximum security
        let combined = format!(
            "{}{}",
            hex::encode(sha3_result),
            hex::encode(blake3_result.as_bytes())
        );
        ObjectHash(combined)
    }

    /// Get the hash as a string
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Check whether a string can name a full object ID.
    pub(crate) fn is_full_hex(value: &str) -> bool {
        value.len() == 192 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
    }

    /// Create from a hex string
    pub fn from_hex(hex: String) -> Self {
        ObjectHash(hex)
    }

    /// Get short hash (first 16 characters for quantum-resistant display)
    pub fn short(&self) -> String {
        self.0.chars().take(16).collect()
    }

    /// Get hash length in characters
    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Display for ObjectHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Lit object types
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Object {
    /// File content
    Blob(Blob),
    /// Directory structure
    Tree(Tree),
    /// Commit snapshot
    Commit(Commit),
    /// Annotated tag
    Tag(Tag),
}

impl Object {
    /// Get the object type name
    pub fn type_name(&self) -> &str {
        match self {
            Object::Blob(_) => "blob",
            Object::Tree(_) => "tree",
            Object::Commit(_) => "commit",
            Object::Tag(_) => "tag",
        }
    }

    /// Serialize the object to bytes
    pub fn to_bytes(&self) -> Vec<u8> {
        serde_json::to_vec(self).expect("Failed to serialize object")
    }

    /// Deserialize from bytes
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, String> {
        serde_json::from_slice(bytes).map_err(|e| format!("Failed to deserialize object: {}", e))
    }

    /// Calculate the hash of this object
    pub fn hash(&self) -> ObjectHash {
        ObjectHash::from_bytes(&self.to_bytes())
    }
}

/// Blob - stores file content
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Blob {
    pub content: Vec<u8>,
}

impl Blob {
    pub fn new(content: Vec<u8>) -> Self {
        Blob { content }
    }
}

/// Tree entry - represents a file or subdirectory in a tree
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TreeEntry {
    pub mode: String,
    pub name: String,
    pub hash: ObjectHash,
    pub object_type: String,
}

/// Tree - represents a directory structure
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Tree {
    pub entries: Vec<TreeEntry>,
}

impl Default for Tree {
    fn default() -> Self {
        Self::new()
    }
}

impl Tree {
    pub fn new() -> Self {
        Tree {
            entries: Vec::new(),
        }
    }

    pub fn add_entry(&mut self, mode: String, name: String, hash: ObjectHash, object_type: String) {
        self.entries.push(TreeEntry {
            mode,
            name,
            hash,
            object_type,
        });
    }
}

/// Commit - represents a snapshot in history with quantum-resistant signatures
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Commit {
    pub tree: ObjectHash,
    pub parents: Vec<ObjectHash>,
    pub author: String,
    pub committer: String,
    pub timestamp: i64,
    pub message: String,
    /// Optional post-quantum signature (ML-DSA/Dilithium)
    /// Provides quantum-resistant verification of commit authenticity
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pq_signature: Option<PQSignature>,
    /// Optional metadata (agent annotations, tool context, etc.)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metadata: Option<serde_json::Value>,
    /// Original Git commit or tag payload, retained for lossless export.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git_source: Option<Vec<u8>>,
}

impl Commit {
    pub fn new(
        tree: ObjectHash,
        parents: Vec<ObjectHash>,
        author: String,
        message: String,
    ) -> Self {
        let timestamp = chrono::Utc::now().timestamp();
        Commit {
            tree,
            parents,
            author: author.clone(),
            committer: author,
            timestamp,
            message,
            pq_signature: None, // Can be added after creation
            metadata: None,
            git_source: None,
        }
    }

    /// Build the canonical domain-separated v2 signing payload for this commit.
    pub fn canonical_signing_payload_v2(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(SIG_DOMAIN_COMMIT_V2);
        push_len_prefixed(&mut out, self.tree.as_str().as_bytes());
        out.extend_from_slice(&(self.parents.len() as u64).to_be_bytes());
        for parent in &self.parents {
            push_len_prefixed(&mut out, parent.as_str().as_bytes());
        }
        push_len_prefixed(&mut out, self.author.as_bytes());
        push_len_prefixed(&mut out, self.committer.as_bytes());
        out.extend_from_slice(&self.timestamp.to_be_bytes());
        push_len_prefixed(&mut out, self.message.as_bytes());
        match &self.metadata {
            Some(meta) if !meta.is_null() => {
                let mut encoded = Vec::new();
                canonical_json_bytes(meta, &mut encoded);
                push_opt_bytes(&mut out, Some(&encoded));
            }
            _ => push_opt_bytes(&mut out, None),
        }
        push_opt_bytes(&mut out, self.git_source.as_deref());
        out
    }

    /// Sign this commit with a canonical v2 domain-separated post-quantum signature.
    pub fn sign(&mut self, keypair: &crate::crypto::signatures::PQKeyPair) {
        mark_signature_version_v2(&mut self.metadata);
        let payload = self.canonical_signing_payload_v2();
        self.pq_signature = Some(keypair.sign(&payload));
    }

    /// Sign this commit using any [`SigningBackend`] implementation.
    pub fn sign_with_backend(&mut self, backend: &dyn SigningBackend) -> Result<(), String> {
        mark_signature_version_v2(&mut self.metadata);
        let payload = self.canonical_signing_payload_v2();
        self.pq_signature = Some(backend.sign(&payload)?);
        Ok(())
    }

    /// Verify post-quantum signature (strict v2 when marked; legacy v1 fallback only if unmarked).
    pub fn verify_signature(&self) -> Result<(), String> {
        self.verify_signature_with_scheme().map(|_| ())
    }

    /// Verify post-quantum signature and report which payload scheme matched (`"v2"` or `"v1-legacy"`).
    pub fn verify_signature_with_scheme(&self) -> Result<&'static str, String> {
        let Some(sig) = &self.pq_signature else {
            return Err("Commit is not signed".to_string());
        };
        let declared = declared_signature_version(&self.metadata)?;
        match declared {
            Some(SIGNATURE_VERSION_V2) => {
                let payload = self.canonical_signing_payload_v2();
                sig.verify(&payload)?;
                Ok("v2")
            }
            Some(other) => Err(format!("Unsupported signature payload version: {other}")),
            None => {
                let v2_payload = self.canonical_signing_payload_v2();
                if sig.verify(&v2_payload).is_ok() {
                    return Ok("v2");
                }
                let mut commit_data = self.clone();
                commit_data.pq_signature = None;
                let legacy_data = serde_json::to_vec(&commit_data)
                    .map_err(|e| format!("Failed to serialize: {}", e))?;
                sig.verify(&legacy_data)?;
                Ok("v1-legacy")
            }
        }
    }
}

/// Tag - annotated tag object with metadata and optional signature
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Tag {
    /// Hash of the tagged object (usually a commit)
    pub target: ObjectHash,
    /// Type of the tagged object
    pub target_type: String,
    /// Tag name
    pub tag_name: String,
    /// Tagger identity
    pub tagger: String,
    /// Creation timestamp
    pub timestamp: i64,
    /// Tag message
    pub message: String,
    /// Optional post-quantum signature
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pq_signature: Option<PQSignature>,
    /// Optional metadata (agent annotations, tool context, etc.)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metadata: Option<serde_json::Value>,
    /// Original Git commit or tag payload, retained for lossless export.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git_source: Option<Vec<u8>>,
}

impl Tag {
    pub fn new(
        target: ObjectHash,
        target_type: String,
        tag_name: String,
        tagger: String,
        message: String,
    ) -> Self {
        Tag {
            target,
            target_type,
            tag_name,
            tagger,
            timestamp: chrono::Utc::now().timestamp(),
            message,
            pq_signature: None,
            metadata: None,
            git_source: None,
        }
    }

    /// Build the canonical domain-separated v2 signing payload for this tag.
    pub fn canonical_signing_payload_v2(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(SIG_DOMAIN_TAG_V2);
        push_len_prefixed(&mut out, self.target.as_str().as_bytes());
        push_len_prefixed(&mut out, self.target_type.as_bytes());
        push_len_prefixed(&mut out, self.tag_name.as_bytes());
        push_len_prefixed(&mut out, self.tagger.as_bytes());
        out.extend_from_slice(&self.timestamp.to_be_bytes());
        push_len_prefixed(&mut out, self.message.as_bytes());
        match &self.metadata {
            Some(meta) if !meta.is_null() => {
                let mut encoded = Vec::new();
                canonical_json_bytes(meta, &mut encoded);
                push_opt_bytes(&mut out, Some(&encoded));
            }
            _ => push_opt_bytes(&mut out, None),
        }
        push_opt_bytes(&mut out, self.git_source.as_deref());
        out
    }

    /// Sign this tag with a canonical v2 domain-separated post-quantum signature.
    pub fn sign(&mut self, keypair: &crate::crypto::signatures::PQKeyPair) {
        mark_signature_version_v2(&mut self.metadata);
        let payload = self.canonical_signing_payload_v2();
        self.pq_signature = Some(keypair.sign(&payload));
    }

    /// Sign this tag using any [`SigningBackend`] implementation.
    pub fn sign_with_backend(&mut self, backend: &dyn SigningBackend) -> Result<(), String> {
        mark_signature_version_v2(&mut self.metadata);
        let payload = self.canonical_signing_payload_v2();
        self.pq_signature = Some(backend.sign(&payload)?);
        Ok(())
    }

    /// Verify post-quantum signature (strict v2 when marked; legacy v1 fallback only if unmarked).
    pub fn verify_signature(&self) -> Result<(), String> {
        self.verify_signature_with_scheme().map(|_| ())
    }

    /// Verify post-quantum signature and report which payload scheme matched (`"v2"` or `"v1-legacy"`).
    pub fn verify_signature_with_scheme(&self) -> Result<&'static str, String> {
        let Some(sig) = &self.pq_signature else {
            return Err("Tag is not signed".to_string());
        };
        let declared = declared_signature_version(&self.metadata)?;
        match declared {
            Some(SIGNATURE_VERSION_V2) => {
                let payload = self.canonical_signing_payload_v2();
                sig.verify(&payload)?;
                Ok("v2")
            }
            Some(other) => Err(format!("Unsupported signature payload version: {other}")),
            None => {
                let v2_payload = self.canonical_signing_payload_v2();
                if sig.verify(&v2_payload).is_ok() {
                    return Ok("v2");
                }
                let mut tag_data = self.clone();
                tag_data.pq_signature = None;
                let legacy_data = serde_json::to_vec(&tag_data)
                    .map_err(|e| format!("Failed to serialize: {}", e))?;
                sig.verify(&legacy_data)?;
                Ok("v1-legacy")
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_object_hash() {
        let data = b"test content";
        let hash = ObjectHash::from_bytes(data);
        // SHA3-512 (128 hex) + BLAKE3 (64 hex) = 192 hex chars total
        // Note: BLAKE3 produces 32 bytes = 64 hex chars
        assert_eq!(hash.as_str().len(), 192); // Composite quantum-resistant hash
    }

    #[test]
    fn test_blob() {
        let content = b"Hello, world!".to_vec();
        let blob = Blob::new(content.clone());
        assert_eq!(blob.content, content);
    }

    #[test]
    fn test_tree() {
        let mut tree = Tree::new();
        let hash = ObjectHash::from_hex("abc123".to_string());
        tree.add_entry(
            "100644".to_string(),
            "file.txt".to_string(),
            hash,
            "blob".to_string(),
        );
        assert_eq!(tree.entries.len(), 1);
    }
}
