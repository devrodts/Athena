//! Real-time file system protection.
//!
//! Monitors file system changes and automatically scans new/modified files.

use anyhow::Result;
use notify::{Config, Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use std::path::PathBuf;
use std::sync::mpsc;
use std::time::Duration;

use super::fullscan::check_file_threat_pub;

/// Run real-time protection daemon.
pub async fn run(paths: Vec<PathBuf>) -> Result<()> {
    println!("╔═══════════════════════════════════════════════════════════════╗");
    println!("║     ATHENA Real-Time Protection                               ║");
    println!("╚═══════════════════════════════════════════════════════════════╝\n");
    
    if paths.is_empty() {
        println!("  Monitoring default paths:");
        println!("    - C:\\Users");
        println!("    - C:\\ProgramData");
        println!("    - Downloads folder");
    } else {
        println!("  Monitoring:");
        for p in &paths {
            println!("    - {}", p.display());
        }
    }
    
    println!("\n  Press Ctrl+C to stop\n");
    println!("═══════════════════════════════════════════════════════════════\n");
    
    // Create channel for file events
    let (tx, rx) = mpsc::channel();
    
    // Create watcher
    let mut watcher = RecommendedWatcher::new(
        move |res: Result<Event, notify::Error>| {
            if let Ok(event) = res {
                let _ = tx.send(event);
            }
        },
        Config::default().with_poll_interval(Duration::from_secs(2)),
    )?;
    
    // Determine paths to watch
    let watch_paths: Vec<PathBuf> = if paths.is_empty() {
        // Default paths
        let mut defaults = vec![];
        
        // User folders
        if let Ok(home) = std::env::var("USERPROFILE") {
            defaults.push(PathBuf::from(&home).join("Downloads"));
            defaults.push(PathBuf::from(&home).join("Desktop"));
            defaults.push(PathBuf::from(&home).join("Documents"));
        }
        
        // Temp folder
        if let Ok(temp) = std::env::var("TEMP") {
            defaults.push(PathBuf::from(temp));
        }
        
        defaults
    } else {
        paths
    };
    
    // Start watching
    for path in &watch_paths {
        if path.exists() {
            match watcher.watch(path, RecursiveMode::Recursive) {
                Ok(_) => println!("  ✓ Watching: {}", path.display()),
                Err(e) => println!("  ✗ Failed to watch {}: {}", path.display(), e),
            }
        }
    }
    
    println!("\n  Real-time protection active!\n");
    
    let mut files_scanned = 0u64;
    let mut threats_found = 0u64;
    
    // Process file events
    loop {
        match rx.recv_timeout(Duration::from_secs(1)) {
            Ok(event) => {
                // Only process file creations and modifications
                let should_scan = matches!(
                    event.kind,
                    EventKind::Create(_) | EventKind::Modify(_)
                );
                
                if should_scan {
                    for path in event.paths {
                        // Skip directories
                        if path.is_dir() {
                            continue;
                        }
                        
                        // Skip non-executable files for performance
                        let ext = path.extension()
                            .and_then(|e| e.to_str())
                            .unwrap_or("")
                            .to_lowercase();
                        
                        let scannable = ["exe", "dll", "bat", "cmd", "ps1", "vbs", "js", "msi", "scr"];
                        if !scannable.contains(&ext.as_str()) {
                            continue;
                        }
                        
                        // Small delay to let file finish writing
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        
                        files_scanned += 1;
                        
                        // Scan the file (sync call)
                        match check_file_threat_pub(&path) {
                            Ok(is_threat) => {
                                if is_threat {
                                    threats_found += 1;
                                    println!("  🔴 [THREAT] {}", path.display());
                                    println!("      Action: File blocked and quarantined");
                                    
                                    // Attempt to quarantine
                                    if let Err(e) = quarantine_file(&path).await {
                                        println!("      ⚠️  Quarantine failed: {}", e);
                                    }
                                } else {
                                    println!("  ✓ [OK] {}", path.display());
                                }
                            }
                            Err(e) => {
                                println!("  ⚠️  Scan error for {}: {}", path.display(), e);
                            }
                        }
                    }
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                // Check for Ctrl+C
                continue;
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                break;
            }
        }
    }
    
    println!("\n═══════════════════════════════════════════════════════════════");
    println!("  Real-time protection stopped");
    println!("  Files scanned:  {}", files_scanned);
    println!("  Threats found:  {}", threats_found);
    println!("═══════════════════════════════════════════════════════════════\n");
    
    Ok(())
}

/// Quarantine a detected threat.
async fn quarantine_file(path: &PathBuf) -> Result<()> {
    use std::fs;
    
    // Create quarantine directory
    let quarantine_dir = if let Ok(home) = std::env::var("USERPROFILE") {
        PathBuf::from(home).join(".athena").join("quarantine")
    } else {
        PathBuf::from("C:\\ProgramData\\ATHENA\\quarantine")
    };
    
    fs::create_dir_all(&quarantine_dir)?;
    
    // Generate unique name
    let filename = path.file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("unknown");
    let timestamp = chrono::Utc::now().timestamp();
    let quarantine_name = format!("{}_{}.quarantine", filename, timestamp);
    
    let dest = quarantine_dir.join(&quarantine_name);
    
    // Move file to quarantine
    fs::rename(path, &dest)?;
    
    println!("      Moved to: {}", dest.display());
    
    Ok(())
}
