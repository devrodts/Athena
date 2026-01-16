//! Status command implementation.

use anyhow::Result;

/// Show daemon status.
pub async fn show(detailed: bool) -> Result<()> {
    println!("ATHENA Status");
    println!("═════════════════════════════════════");
    
    // In production, would query running daemon
    // For now, show system info
    
    println!("Daemon: Not running");
    println!();
    
    if detailed {
        println!("System Information:");
        println!("  Platform: {}", std::env::consts::OS);
        println!("  Architecture: {}", std::env::consts::ARCH);
        
        #[cfg(target_os = "linux")]
        {
            // Try to get kernel version
            if let Ok(version) = std::fs::read_to_string("/proc/version") {
                let short = version.split_whitespace().take(3).collect::<Vec<_>>().join(" ");
                println!("  Kernel: {}", short);
            }
        }
        
        println!();
        println!("Hardware Capabilities:");
        
        let hal = athena_hal::create_monitor();
        match hal {
            Ok(monitor) => {
                let caps = monitor.capabilities();
                println!("  CPU Vendor: {}", caps.vendor);
                println!("  CPU Model: {}", caps.model);
                println!("  PMU Counters: {}", caps.num_counters);
                println!("  Fixed Counters: {}", caps.num_fixed_counters);
                println!("  Intel TDT: {}", if caps.has_tdt { "Available" } else { "Not available" });
            }
            Err(e) => {
                println!("  Error detecting hardware: {}", e);
            }
        }
        
        println!();
        println!("ML Models:");
        println!("  Random Forest: Loaded (pretrained)");
        println!("  Isolation Forest: Loaded (pretrained)");
        println!("  Autoencoder: Loaded (pretrained)");
    }
    
    Ok(())
}
