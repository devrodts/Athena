//! Alert viewing commands.

use anyhow::Result;

/// Show alerts.
pub async fn show(unread: bool, _limit: usize) -> Result<()> {
    println!("Recent Alerts:");
    println!("═════════════════════════════════════");
    
    // In production, would load from AlertManager persistence
    // For now, show placeholder
    
    if unread {
        println!("No unread alerts.");
    } else {
        println!("No alerts to display.");
        println!();
        println!("Alerts will appear here when ATHENA detects threats.");
    }
    
    Ok(())
}
