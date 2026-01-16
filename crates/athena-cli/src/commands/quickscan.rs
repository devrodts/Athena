//! Quick scan command - Memory, CPU, and Network analysis only (no disk).
//! Used for fast threat detection and verification.

use anyhow::Result;

/// Run a quick scan - Memory, CPU behavior, and Network only (skips disk scan).
pub async fn run() -> Result<()> {
    println!("╔═══════════════════════════════════════════════════════════════╗");
    println!("║           ATHENA QUICK SCAN (Memory + Network)                ║");
    println!("║  Phases: Memory, CPU Behavior, Network Analysis               ║");
    println!("╚═══════════════════════════════════════════════════════════════╝\n");
    
    let start_time = std::time::Instant::now();
    
    // Phase 1: Memory and Process Scan
    println!("═══════════════════════════════════════════════════════════════");
    println!("PHASE 1: MEMORY & PROCESS SCAN");
    println!("═══════════════════════════════════════════════════════════════\n");
    
    let (mem_processes, mem_threats) = super::fullscan::scan_memory_and_processes_pub().await;
    
    // Phase 2: System Memory Regions
    println!("\n═══════════════════════════════════════════════════════════════");
    println!("PHASE 2: SYSTEM MEMORY ANALYSIS");
    println!("═══════════════════════════════════════════════════════════════\n");
    
    let sys_threats = super::fullscan::scan_system_memory_pub().await;
    
    // Phase 3: CPU & Cache Behavior Analysis
    println!("\n═══════════════════════════════════════════════════════════════");
    println!("PHASE 3: CPU & CACHE BEHAVIOR ANALYSIS");
    println!("        (Hardware Performance Counters)");
    println!("═══════════════════════════════════════════════════════════════\n");
    
    let (cpu_processes, cpu_anomalies) = super::fullscan::analyze_cpu_cache_behavior_pub().await;
    
    // Phase 4: Network Analysis
    println!("\n═══════════════════════════════════════════════════════════════");
    println!("PHASE 4: NETWORK ANALYSIS");
    println!("        (C2 Detection, DNS Monitoring, Traffic Analysis)");
    println!("═══════════════════════════════════════════════════════════════\n");
    
    let (net_connections, net_threats) = super::fullscan::analyze_network_activity_pub().await;
    
    let elapsed = start_time.elapsed();
    let total_threats = mem_threats + sys_threats + cpu_anomalies + net_threats;
    
    // Final Report
    println!("\n╔═══════════════════════════════════════════════════════════════╗");
    println!("║                   QUICK SCAN COMPLETE                         ║");
    println!("╚═══════════════════════════════════════════════════════════════╝");
    println!();
    println!("  Duration:              {:?}", elapsed);
    println!("  ─────────────────────────────────────────");
    println!("  MEMORY SCAN:");
    println!("    Processes scanned:   {}", mem_processes);
    println!("    Memory threats:      {}", mem_threats);
    println!("    System mem threats:  {}", sys_threats);
    println!("  ─────────────────────────────────────────");
    println!("  CPU & CACHE ANALYSIS:");
    println!("    Processes analyzed:  {}", cpu_processes);
    println!("    Behavior anomalies:  {}", cpu_anomalies);
    println!("  ─────────────────────────────────────────");
    println!("  NETWORK ANALYSIS:");
    println!("    Connections checked: {}", net_connections);
    println!("    Network threats:     {}", net_threats);
    println!("  ─────────────────────────────────────────");
    println!("  TOTAL THREATS:         {}", total_threats);
    
    if total_threats > 0 {
        println!("\n  ⚠️  THREATS DETECTED!");
        println!("  Run 'athena fullscan' for comprehensive disk analysis.");
    } else {
        println!("\n  ✓ QUICK SCAN CLEAN!");
        println!("  For full disk analysis run: athena fullscan");
    }
    
    Ok(())
}
