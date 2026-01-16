# Quarantine System Scenarios

## Overview

The ATHENA quarantine system provides secure isolation for suspicious files pending human analysis or automated deep inspection.

---

## Quarantine Architecture

### Directory Structure
```
/var/athena/quarantine/
├── pending/           # Awaiting analysis
│   └── {hash}-{timestamp}/
│       ├── sample.bin
│       ├── metadata.json
│       ├── strings.txt
│       └── memory.dmp
├── confirmed/         # Verified malware
│   └── {hash}-{timestamp}/
├── false_positive/    # User-marked safe
│   └── {hash}-{timestamp}/
└── index.db          # SQLite database
```

### Database Schema
```sql
CREATE TABLE quarantine_items (
    id INTEGER PRIMARY KEY,
    hash_sha256 TEXT UNIQUE NOT NULL,
    original_path TEXT NOT NULL,
    quarantine_path TEXT NOT NULL,
    detection_time DATETIME NOT NULL,
    threat_type TEXT NOT NULL,
    confidence REAL NOT NULL,
    status TEXT DEFAULT 'pending',
    reviewed_by TEXT,
    review_time DATETIME,
    notes TEXT
);

CREATE INDEX idx_status ON quarantine_items(status);
CREATE INDEX idx_threat_type ON quarantine_items(threat_type);
CREATE INDEX idx_detection_time ON quarantine_items(detection_time);
```

---

## Quarantine Process Flow

### 1. Capture Phase
```rust
pub async fn capture_for_quarantine(
    path: &Path,
    threat: &ThreatInfo,
) -> Result<QuarantineEntry> {
    // Compute hashes before any modification
    let hashes = compute_hashes(path)?;
    
    // Create isolated container
    let container = create_quarantine_container(&hashes.sha256)?;
    
    // Copy with original metadata preserved
    copy_with_metadata(path, &container.join("sample.bin"))?;
    
    // Extract strings for quick analysis
    extract_strings(path, &container.join("strings.txt"))?;
    
    // If process was running, capture memory
    if let Some(pid) = threat.source_pid {
        dump_process_memory(pid, &container.join("memory.dmp"))?;
    }
    
    // Save metadata
    let metadata = QuarantineMetadata {
        hashes,
        original_path: path.to_path_buf(),
        threat: threat.clone(),
        captured_at: Utc::now(),
    };
    save_metadata(&container, &metadata)?;
    
    // Register in database
    let entry = db::insert_quarantine_item(&metadata)?;
    
    Ok(entry)
}
```

### 2. Isolation Phase
```rust
fn create_quarantine_container(hash: &str) -> Result<PathBuf> {
    let timestamp = Utc::now().timestamp();
    let path = PathBuf::from(format!(
        "/var/athena/quarantine/pending/{}-{}",
        hash, timestamp
    ));
    
    // Create with restricted permissions
    fs::create_dir_all(&path)?;
    set_permissions(&path, Permissions::from_mode(0o700))?;
    
    // Set immutable attribute on Linux
    #[cfg(target_os = "linux")]
    set_immutable(&path)?;
    
    Ok(path)
}
```

### 3. Monitoring Phase
```rust
// Background task to monitor quarantine
pub async fn quarantine_monitor() {
    let mut interval = tokio::time::interval(Duration::from_secs(3600));
    
    loop {
        interval.tick().await;
        
        // Check retention policy
        cleanup_expired_items().await;
        
        // Recheck pending items with updated signatures
        reanalyze_pending_items().await;
        
        // Report statistics
        report_quarantine_stats().await;
    }
}
```

---

## API Interface

### REST API Endpoints
```
GET    /api/quarantine              List all items
GET    /api/quarantine/{id}         Get item details
POST   /api/quarantine/{id}/restore Restore to original location
POST   /api/quarantine/{id}/delete  Permanently delete
POST   /api/quarantine/{id}/submit  Submit to external analysis
PATCH  /api/quarantine/{id}/status  Update status
```

### CLI Commands
```bash
# List quarantined items
athena quarantine list

# Show item details
athena quarantine show <hash>

# Restore item (if false positive)
athena quarantine restore <hash> --confirm

# Delete permanently
athena quarantine delete <hash> --confirm

# Export for analysis
athena quarantine export <hash> --output ./analysis/
```

---

## Scenario Examples

### Scenario Q001: Ransomware Binary Quarantine
```
Trigger: Detection confidence 98%, class "ransomware"
Actions:
1. Process terminated (SIGKILL)
2. Binary copied to quarantine
3. Original deleted
4. Registry/persistence entries cleaned
5. Alert sent to admin

Result:
- Quarantine entry created
- Original path: C:\Users\victim\Downloads\invoice.exe
- Status: pending
- Auto-delete: 30 days
```

### Scenario Q002: False Positive Restoration
```
Trigger: User reports legitimate software quarantined
Actions:
1. Admin reviews quarantine entry
2. Confirms false positive
3. Binary restored to original location
4. Whitelist entry created
5. Detection feedback sent for model improvement

Result:
- Status changed to "false_positive"
- File restored
- ML model updated
```

### Scenario Q003: Expired Item Cleanup
```
Trigger: Retention period exceeded (90 days)
Actions:
1. Background job runs
2. Identifies expired pending items
3. Securely deletes files (overwrite)
4. Database record marked deleted
5. Disk space reclaimed

Result:
- Space freed
- Audit log maintained
```

---

## Retention Policies

| Category | Retention | Auto-Delete |
|----------|-----------|-------------|
| Critical (APT, ransomware) | 1 year | No |
| High (cryptominer, RAT) | 90 days | Yes |
| Medium (PUP, adware) | 30 days | Yes |
| False Positive | 7 days | Yes |

### Configuration
```toml
[quarantine]
path = "/var/athena/quarantine"
max_size_gb = 20
retention_days = 90

[quarantine.retention]
critical = 365
high = 90
medium = 30
false_positive = 7
```

---

## Security Measures

### Quarantine Integrity
- Files stored with execute permission removed
- Container directories immutable
- Periodic integrity verification
- Encryption at rest (optional)

### Access Control
```rust
fn verify_quarantine_access(user: &User) -> Result<()> {
    if !user.has_role(Role::SecurityAdmin) {
        return Err(AuthError::InsufficientPrivileges);
    }
    
    // Log access
    audit::log(AuditEvent::QuarantineAccess {
        user: user.id.clone(),
        timestamp: Utc::now(),
    });
    
    Ok(())
}
```

---

*ATHENA Quarantine System v1.0*
