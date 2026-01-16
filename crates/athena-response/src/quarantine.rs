//! Quarantine management for suspicious files.

use athena_core::{Result, Error};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Sha256, Digest};
use std::path::{Path, PathBuf};

/// Quarantine entry metadata.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuarantineEntry {
    /// Unique ID
    pub id: String,
    
    /// Original file path
    pub original_path: PathBuf,
    
    /// Quarantine path
    pub quarantine_path: PathBuf,
    
    /// SHA256 hash
    pub sha256: String,
    
    /// Threat classification
    pub threat_class: String,
    
    /// Detection confidence
    pub confidence: f32,
    
    /// Capture timestamp
    pub captured_at: DateTime<Utc>,
    
    /// Status
    pub status: QuarantineStatus,
    
    /// File size in bytes
    pub size: u64,
}

/// Quarantine status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuarantineStatus {
    Pending,
    Confirmed,
    FalsePositive,
    Deleted,
}

/// Quarantine manager.
pub struct QuarantineManager {
    base_path: PathBuf,
    entries: Vec<QuarantineEntry>,
}

impl QuarantineManager {
    /// Create new quarantine manager.
    pub fn new(base_path: &Path) -> Result<Self> {
        // Create directories
        let pending = base_path.join("pending");
        let confirmed = base_path.join("confirmed");
        let false_positive = base_path.join("false_positive");
        
        for dir in [&pending, &confirmed, &false_positive] {
            std::fs::create_dir_all(dir)?;
        }
        
        Ok(Self {
            base_path: base_path.to_path_buf(),
            entries: Vec::new(),
        })
    }
    
    /// Quarantine a file with encryption.
    pub async fn quarantine(&mut self, source: &Path, threat_class: &str) -> Result<QuarantineEntry> {
        // Check source exists
        if !source.exists() {
            return Err(Error::Quarantine(format!(
                "Source file does not exist: {}",
                source.display()
            )));
        }
        
        // Read file and compute hash
        let content = std::fs::read(source)?;
        let hash = Self::compute_hash(&content);
        
        // Create entry
        let timestamp = Utc::now().timestamp();
        let id = format!("{}-{}", &hash[..16], timestamp);
        
        let container = self.base_path.join("pending").join(&id);
        std::fs::create_dir_all(&container)?;
        
        // XOR encrypt the file content with a key derived from the hash
        let key = Self::derive_key(&hash);
        let encrypted = Self::xor_encrypt(&content, &key);
        
        // Save with scrambled extension (.athena_quarantine)
        let original_name = source.file_name().unwrap_or_default().to_string_lossy();
        let scrambled_name = format!("{}.athena_quarantine", original_name);
        let dest = container.join(&scrambled_name);
        std::fs::write(&dest, &encrypted)?;
        
        // Save encryption key (in real implementation, use secure key storage)
        let key_path = container.join("encryption.key");
        std::fs::write(&key_path, hex::encode(&key))?;
        
        // Create metadata
        let entry = QuarantineEntry {
            id: id.clone(),
            original_path: source.to_path_buf(),
            quarantine_path: dest,
            sha256: hash,
            threat_class: threat_class.to_string(),
            confidence: 0.0,
            captured_at: Utc::now(),
            status: QuarantineStatus::Pending,
            size: content.len() as u64,
        };
        
        // Save metadata
        let meta_path = container.join("metadata.json");
        let meta_json = serde_json::to_string_pretty(&entry)
            .map_err(|e| Error::Quarantine(format!("Failed to serialize: {}", e)))?;
        std::fs::write(&meta_path, meta_json)?;
        
        // Remove original file (IMPORTANT: Only after successful quarantine)
        if let Err(e) = std::fs::remove_file(source) {
            tracing::warn!("Could not remove original file: {} - {}", source.display(), e);
            // Don't fail - file is safely quarantined
        } else {
            tracing::info!("Removed original threat: {}", source.display());
        }
        
        tracing::info!("Quarantined {} -> {} (encrypted)", source.display(), container.display());
        
        self.entries.push(entry.clone());
        
        Ok(entry)
    }
    
    /// XOR encrypt/decrypt data.
    fn xor_encrypt(data: &[u8], key: &[u8]) -> Vec<u8> {
        data.iter()
            .enumerate()
            .map(|(i, b)| b ^ key[i % key.len()])
            .collect()
    }
    
    /// Derive encryption key from hash.
    fn derive_key(hash: &str) -> Vec<u8> {
        // Use first 32 bytes of hash as key
        hex::decode(&hash[..32.min(hash.len())]).unwrap_or_else(|_| vec![0x42; 16])
    }
    
    /// List all quarantine entries.
    pub fn list(&self) -> &[QuarantineEntry] {
        &self.entries
    }
    
    /// Get entry by ID.
    pub fn get(&self, id: &str) -> Option<&QuarantineEntry> {
        self.entries.iter().find(|e| e.id == id)
    }
    
    /// Restore a quarantined file (decrypts and restores).
    pub async fn restore(&mut self, id: &str) -> Result<()> {
        let entry = self.entries.iter().find(|e| e.id == id)
            .ok_or_else(|| Error::Quarantine(format!("Entry not found: {}", id)))?;
        
        // Read encryption key
        let key_path = entry.quarantine_path.parent().unwrap().join("encryption.key");
        let key = if key_path.exists() {
            let key_hex = std::fs::read_to_string(&key_path)?;
            hex::decode(key_hex.trim()).unwrap_or_else(|_| Self::derive_key(&entry.sha256))
        } else {
            Self::derive_key(&entry.sha256)
        };
        
        // Read and decrypt quarantined file
        let encrypted = std::fs::read(&entry.quarantine_path)?;
        let decrypted = Self::xor_encrypt(&encrypted, &key); // XOR is symmetric
        
        // Restore to original location
        if let Some(parent) = entry.original_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&entry.original_path, decrypted)?;
        
        // Move to false_positive
        let fp_dir = self.base_path.join("false_positive").join(id);
        std::fs::rename(
            entry.quarantine_path.parent().unwrap(),
            &fp_dir,
        )?;
        
        tracing::info!("Restored and decrypted {} to {}", id, entry.original_path.display());
        
        Ok(())
    }
    
    /// Delete a quarantined file permanently.
    pub async fn delete(&mut self, id: &str) -> Result<()> {
        let entry = self.entries.iter().find(|e| e.id == id)
            .ok_or_else(|| Error::Quarantine(format!("Entry not found: {}", id)))?;
        
        // Remove directory
        let dir = entry.quarantine_path.parent().unwrap();
        std::fs::remove_dir_all(dir)?;
        
        // Remove from entries
        self.entries.retain(|e| e.id != id);
        
        tracing::info!("Deleted quarantine entry {}", id);
        
        Ok(())
    }
    
    /// Load entries from disk.
    pub fn load_entries(&mut self) -> Result<()> {
        self.entries.clear();
        
        for status_dir in ["pending", "confirmed", "false_positive"] {
            let dir = self.base_path.join(status_dir);
            if !dir.exists() {
                continue;
            }
            
            for entry in std::fs::read_dir(&dir)? {
                let entry = entry?;
                if entry.file_type()?.is_dir() {
                    let meta_path = entry.path().join("metadata.json");
                    if meta_path.exists() {
                        let content = std::fs::read_to_string(&meta_path)?;
                        if let Ok(qe) = serde_json::from_str::<QuarantineEntry>(&content) {
                            self.entries.push(qe);
                        }
                    }
                }
            }
        }
        
        tracing::info!("Loaded {} quarantine entries", self.entries.len());
        
        Ok(())
    }
    
    /// Compute SHA256 hash.
    fn compute_hash(data: &[u8]) -> String {
        let mut hasher = Sha256::new();
        hasher.update(data);
        hex::encode(hasher.finalize())
    }
    
    /// Get total size of quarantine.
    pub fn total_size(&self) -> u64 {
        self.entries.iter().map(|e| e.size).sum()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[tokio::test]
    async fn test_quarantine_file() {
        let dir = tempdir().unwrap();
        let quarantine_dir = dir.path().join("quarantine");
        
        let mut manager = QuarantineManager::new(&quarantine_dir).unwrap();
        
        // Create test file
        let test_file = dir.path().join("malware.exe");
        std::fs::write(&test_file, b"malicious content").unwrap();
        
        // Quarantine it
        let entry = manager.quarantine(&test_file, "ransomware").await.unwrap();
        
        assert_eq!(entry.threat_class, "ransomware");
        assert!(entry.quarantine_path.exists());
    }

    #[test]
    fn test_compute_hash() {
        let hash = QuarantineManager::compute_hash(b"test data");
        assert_eq!(hash.len(), 64); // SHA256 hex
    }

    #[tokio::test]
    async fn test_quarantine_nonexistent() {
        let dir = tempdir().unwrap();
        let mut manager = QuarantineManager::new(&dir.path().join("q")).unwrap();
        
        let result = manager.quarantine(Path::new("/nonexistent"), "test").await;
        assert!(result.is_err());
    }
}
