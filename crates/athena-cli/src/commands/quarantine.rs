//! Quarantine management commands.

use anyhow::Result;
use athena_core::Config;
use athena_response::QuarantineManager;
use std::path::Path;

/// List quarantined items.
pub async fn list(config_path: &Path) -> Result<()> {
    let config = load_config(config_path)?;
    let mut manager = QuarantineManager::new(&config.quarantine.path)?;
    manager.load_entries()?;
    
    let entries = manager.list();
    
    if entries.is_empty() {
        println!("No items in quarantine.");
        return Ok(());
    }
    
    println!("Quarantined Items ({}):", entries.len());
    println!("═══════════════════════════════════════════════════════════════════");
    println!("{:<20} {:<15} {:<10} {:<30}", "ID", "THREAT", "SIZE", "ORIGINAL PATH");
    println!("───────────────────────────────────────────────────────────────────");
    
    for entry in entries {
        let id_short = if entry.id.len() > 18 {
            format!("{}...", &entry.id[..18])
        } else {
            entry.id.clone()
        };
        
        let size = format_size(entry.size);
        let path = entry.original_path.display().to_string();
        let path_short = if path.len() > 28 {
            format!("...{}", &path[path.len()-25..])
        } else {
            path
        };
        
        println!("{:<20} {:<15} {:<10} {:<30}", 
            id_short, 
            entry.threat_class, 
            size,
            path_short
        );
    }
    
    println!("───────────────────────────────────────────────────────────────────");
    println!("Total size: {}", format_size(manager.total_size()));
    
    Ok(())
}

/// Show quarantine item details.
pub async fn show(config_path: &Path, id: &str) -> Result<()> {
    let config = load_config(config_path)?;
    let mut manager = QuarantineManager::new(&config.quarantine.path)?;
    manager.load_entries()?;
    
    let entry = manager.get(id)
        .ok_or_else(|| anyhow::anyhow!("Entry not found: {}", id))?;
    
    println!("Quarantine Entry Details");
    println!("═════════════════════════════════════");
    println!("ID:            {}", entry.id);
    println!("Status:        {:?}", entry.status);
    println!("Threat Class:  {}", entry.threat_class);
    println!("Confidence:    {:.1}%", entry.confidence * 100.0);
    println!("Captured:      {}", entry.captured_at);
    println!();
    println!("Original Path: {}", entry.original_path.display());
    println!("Quarantine:    {}", entry.quarantine_path.display());
    println!("Size:          {}", format_size(entry.size));
    println!("SHA256:        {}", entry.sha256);
    
    Ok(())
}

/// Restore quarantined item.
pub async fn restore(config_path: &Path, id: &str) -> Result<()> {
    let config = load_config(config_path)?;
    let mut manager = QuarantineManager::new(&config.quarantine.path)?;
    manager.load_entries()?;
    
    println!("Restoring {}...", id);
    manager.restore(id).await?;
    println!("✓ Item restored successfully");
    
    Ok(())
}

/// Delete quarantined item.
pub async fn delete(config_path: &Path, id: &str) -> Result<()> {
    let config = load_config(config_path)?;
    let mut manager = QuarantineManager::new(&config.quarantine.path)?;
    manager.load_entries()?;
    
    println!("Deleting {}...", id);
    manager.delete(id).await?;
    println!("✓ Item deleted permanently");
    
    Ok(())
}

fn load_config(path: &Path) -> Result<Config> {
    if path.exists() {
        Ok(Config::load(path)?)
    } else {
        Ok(Config::default())
    }
}

fn format_size(bytes: u64) -> String {
    const KB: u64 = 1024;
    const MB: u64 = KB * 1024;
    const GB: u64 = MB * 1024;
    
    if bytes >= GB {
        format!("{:.1} GB", bytes as f64 / GB as f64)
    } else if bytes >= MB {
        format!("{:.1} MB", bytes as f64 / MB as f64)
    } else if bytes >= KB {
        format!("{:.1} KB", bytes as f64 / KB as f64)
    } else {
        format!("{} B", bytes)
    }
}
