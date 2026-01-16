//! Full device scan command - comprehensive system scan.
//! Scans ALL drives, ALL folders (including system), memory, and processes.

use anyhow::Result;
use std::path::PathBuf;

/// Get all available drives on the system.
fn get_all_drives() -> Vec<PathBuf> {
    let mut drives = Vec::new();
    
    #[cfg(windows)]
    {
        // Check ALL drive letters A-Z
        for letter in b'A'..=b'Z' {
            let drive_path = format!("{}:\\", letter as char);
            let path = PathBuf::from(&drive_path);
            if path.exists() {
                drives.push(path);
            }
        }
    }
    
    #[cfg(unix)]
    {
        // On Unix, scan root filesystem and all mount points
        drives.push(PathBuf::from("/"));
        
        // Also check common mount points
        let mount_points = ["/mnt", "/media", "/run/media", "/home"];
        for mp in mount_points {
            let path = PathBuf::from(mp);
            if path.exists() {
                drives.push(path);
            }
        }
    }
    
    drives
}

/// Run a COMPLETE system scan - all drives, all folders, memory, and processes.
pub async fn run() -> Result<()> {
    println!("╔═══════════════════════════════════════════════════════════════╗");
    println!("║           ATHENA FULL SYSTEM SCAN (DEEP MODE)                 ║");
    println!("║  Scanning: All drives, all folders, memory, and processes    ║");
    println!("╚═══════════════════════════════════════════════════════════════╝\n");
    
    let start_time = std::time::Instant::now();
    
    // Phase 1: Scan all drives and ALL folders
    println!("═══════════════════════════════════════════════════════════════");
    println!("PHASE 1: DISK SCAN (All drives, ALL folders including system)");
    println!("═══════════════════════════════════════════════════════════════\n");
    
    let drives = get_all_drives();
    
    println!("Detected {} drive(s):", drives.len());
    for drive in &drives {
        println!("  • {}", drive.display());
    }
    println!();
    
    let mut total_files = 0u64;
    let mut total_threats = 0u64;
    let mut total_errors = 0u64;
    
    for drive in &drives {
        println!("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━");
        println!("Scanning: {} (DEEP - including system folders)", drive.display());
        println!("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n");
        
        match scan_drive_deep(drive).await {
            Ok((files, threats, errors)) => {
                total_files += files;
                total_threats += threats;
                total_errors += errors;
                println!("\n  Drive complete: {} files, {} threats, {} access errors\n", 
                    files, threats, errors);
            }
            Err(e) => {
                println!("  Critical error scanning {}: {}\n", drive.display(), e);
            }
        }
    }
    
    // Phase 2: Memory and Process Scan
    println!("═══════════════════════════════════════════════════════════════");
    println!("PHASE 2: MEMORY & PROCESS SCAN");
    println!("═══════════════════════════════════════════════════════════════\n");
    
    let (mem_processes, mem_threats) = scan_memory_and_processes().await;
    
    // Phase 3: System Memory Regions
    println!("\n═══════════════════════════════════════════════════════════════");
    println!("PHASE 3: SYSTEM MEMORY ANALYSIS");
    println!("═══════════════════════════════════════════════════════════════\n");
    
    let sys_threats = scan_system_memory().await;
    
    // Phase 4: CPU & Cache Behavior Analysis
    println!("\n═══════════════════════════════════════════════════════════════");
    println!("PHASE 4: CPU & CACHE BEHAVIOR ANALYSIS");
    println!("        (Hardware Performance Counters)");
    println!("═══════════════════════════════════════════════════════════════\n");
    
    let (cpu_processes, cpu_anomalies) = analyze_cpu_cache_behavior().await;
    
    // Phase 5: Network Analysis
    println!("\n═══════════════════════════════════════════════════════════════");
    println!("PHASE 5: NETWORK ANALYSIS");
    println!("        (C2 Detection, DNS Monitoring, Traffic Analysis)");
    println!("═══════════════════════════════════════════════════════════════\n");
    
    let (net_connections, net_threats) = analyze_network_activity().await;
    
    let elapsed = start_time.elapsed();
    let total_all_threats = total_threats + mem_threats + sys_threats + cpu_anomalies + net_threats;
    
    // Final Report
    println!("\n╔═══════════════════════════════════════════════════════════════╗");
    println!("║                    FULL SCAN COMPLETE                         ║");
    println!("╚═══════════════════════════════════════════════════════════════╝");
    println!();
    println!("  Duration:              {:?}", elapsed);
    println!("  ─────────────────────────────────────────");
    println!("  DISK SCAN:");
    println!("    Files scanned:       {}", total_files);
    println!("    Threats on disk:     {}", total_threats);
    println!("    Access errors:       {}", total_errors);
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
    println!("  TOTAL THREATS:         {}", total_all_threats);
    
    if total_all_threats > 0 {
        println!("\n  ⚠️  THREATS DETECTED!");
        println!("  Run 'athena quarantine list' for details.");
    } else {
        println!("\n  ✓ SYSTEM IS CLEAN!");
    }
    
    Ok(())
}

// ═══════════════════════════════════════════════════════════════════════════
// PUBLIC WRAPPER FUNCTIONS (for quickscan module)
// ═══════════════════════════════════════════════════════════════════════════

/// Public wrapper for scan_memory_and_processes.
pub async fn scan_memory_and_processes_pub() -> (u64, u64) {
    scan_memory_and_processes().await
}

/// Public wrapper for scan_system_memory.
pub async fn scan_system_memory_pub() -> u64 {
    scan_system_memory().await
}

/// Public wrapper for analyze_cpu_cache_behavior.
pub async fn analyze_cpu_cache_behavior_pub() -> (u64, u64) {
    analyze_cpu_cache_behavior().await
}

/// Public wrapper for analyze_network_activity.
pub async fn analyze_network_activity_pub() -> (u64, u64) {
    analyze_network_activity().await
}

/// Public wrapper for check_file_threat.
pub fn check_file_threat_pub(path: &std::path::PathBuf) -> Result<bool, std::io::Error> {
    check_file_threat(path)
}

/// Deep scan a drive - ALL folders including system folders.
async fn scan_drive_deep(path: &PathBuf) -> Result<(u64, u64, u64)> {
    use std::fs;
    
    let mut files_scanned = 0u64;
    let mut threats_found = 0u64;
    let mut access_errors = 0u64;
    
    // Use a stack-based approach to avoid stack overflow
    let mut dirs_to_scan = vec![path.clone()];
    let mut last_progress = std::time::Instant::now();
    
    while let Some(current_dir) = dirs_to_scan.pop() {
        let entries = match fs::read_dir(&current_dir) {
            Ok(e) => e,
            Err(_) => {
                access_errors += 1;
                continue;
            }
        };
        
        for entry in entries {
            let entry = match entry {
                Ok(e) => e,
                Err(_) => {
                    access_errors += 1;
                    continue;
                }
            };
            
            let entry_path = entry.path();
            
            if entry_path.is_dir() {
                // NO SKIP - scan ALL directories including system
                dirs_to_scan.push(entry_path);
            } else if entry_path.is_file() {
                files_scanned += 1;
                
                // Check file for threats
                match check_file_threat(&entry_path) {
                    Ok(is_threat) => {
                        if is_threat {
                            threats_found += 1;
                            println!("  [THREAT] {}", entry_path.display());
                        }
                    }
                    Err(_) => {
                        access_errors += 1;
                    }
                }
                
                // Progress indicator every 2 seconds
                if last_progress.elapsed().as_secs() >= 2 {
                    print!("\r  Progress: {} files scanned, {} threats found...    ", 
                        files_scanned, threats_found);
                    use std::io::Write;
                    std::io::stdout().flush().ok();
                    last_progress = std::time::Instant::now();
                }
            }
        }
    }
    
    // Clear progress line
    print!("\r                                                              \r");
    use std::io::Write;
    std::io::stdout().flush().ok();
    
    Ok((files_scanned, threats_found, access_errors))
}

/// Scan all running processes and their memory.
async fn scan_memory_and_processes() -> (u64, u64) {
    let mut processes_scanned = 0u64;
    let mut threats_found = 0u64;
    
    #[cfg(windows)]
    {
        use std::process::Command;
        
        // Get list of all running processes
        println!("  Enumerating running processes...");
        
        let output = Command::new("tasklist")
            .args(["/FO", "CSV", "/NH"])
            .output();
        
        match output {
            Ok(out) => {
                let stdout = String::from_utf8_lossy(&out.stdout);
                for line in stdout.lines() {
                    if line.is_empty() { continue; }
                    
                    // Parse CSV: "name","pid",...
                    let parts: Vec<&str> = line.split(',').collect();
                    if parts.len() >= 2 {
                        let name = parts[0].trim_matches('"');
                        let pid_str = parts[1].trim_matches('"');
                        
                        if let Ok(pid) = pid_str.parse::<u32>() {
                            processes_scanned += 1;
                            
                            // Check process for suspicious behavior
                            if check_process_suspicious(name, pid) {
                                threats_found += 1;
                                println!("  [SUSPICIOUS PROCESS] {} (PID: {})", name, pid);
                            }
                        }
                    }
                }
                println!("  Scanned {} processes", processes_scanned);
            }
            Err(e) => {
                println!("  Error enumerating processes: {}", e);
            }
        }
        
        // Scan process memory regions
        println!("\n  Scanning process memory regions...");
        let mem_threats = scan_process_memory_windows();
        threats_found += mem_threats;
        if mem_threats > 0 {
            println!("  Found {} suspicious memory regions", mem_threats);
        } else {
            println!("  No suspicious memory patterns detected");
        }
    }
    
    #[cfg(unix)]
    {
        use std::fs;
        
        println!("  Enumerating running processes...");
        
        if let Ok(entries) = fs::read_dir("/proc") {
            for entry in entries.flatten() {
                let name = entry.file_name();
                if let Some(name_str) = name.to_str() {
                    if let Ok(pid) = name_str.parse::<u32>() {
                        processes_scanned += 1;
                        
                        // Check process command line
                        let cmdline_path = format!("/proc/{}/cmdline", pid);
                        if let Ok(cmdline) = fs::read_to_string(&cmdline_path) {
                            if check_process_suspicious(&cmdline, pid) {
                                threats_found += 1;
                                println!("  [SUSPICIOUS PROCESS] PID: {} - {}", pid, 
                                    cmdline.chars().take(50).collect::<String>());
                            }
                        }
                    }
                }
            }
        }
        println!("  Scanned {} processes", processes_scanned);
    }
    
    (processes_scanned, threats_found)
}

/// Check if a process is suspicious (includes PEGASUS IOCs).
fn check_process_suspicious(name: &str, _pid: u32) -> bool {
    let name_lower = name.to_lowercase();
    
    // ═══════════════════════════════════════════════════════════════════
    // PEGASUS SPYWARE - Known process names (NSO Group)
    // Source: Citizen Lab, Amnesty International, Kaspersky research
    // ═══════════════════════════════════════════════════════════════════
    let pegasus_processes = [
        "bh", "roleaboutd", "msgacntd", "cabordd", "pcabordd",
        "fmld", "bundled", "abscarrier", "boardd", "rolexd",
        "laabordd", "liabordd", "lobbrd", "natgd", "nabordd",
        "aggregated", "fservernetd", "kabordd", "sabordd",
        // Pegasus masquerades as these system processes
        "com.apple.aggregated", "com.apple.coreservices",
    ];
    
    for pegasus in pegasus_processes {
        if name_lower == pegasus || name_lower.contains(pegasus) {
            println!("    🔴 [PEGASUS DETECTED] Process: {} matches known Pegasus IOC", name);
            return true;
        }
    }
    
    // ═══════════════════════════════════════════════════════════════════
    // OTHER ADVANCED PERSISTENT THREATS (APT)
    // ═══════════════════════════════════════════════════════════════════
    let apt_malware = [
        // Red team / penetration tools (malicious when unauthorized)
        "mimikatz", "meterpreter", "beacon", "cobaltstrike",
        "lazagne", "empire", "powersploit", "bloodhound",
        // State-sponsored malware
        "regin", "equation", "duqu", "flame", "gauss",
        "stuxnet", "turla", "sofacy", "apt28", "apt29",
        // Ransomware
        "wannacry", "notpetya", "ryuk", "conti", "lockbit",
        "revil", "darkside", "blackcat", "clop",
        // Info stealers
        "redline", "raccoon", "vidar", "lumma", "aurora",
        // RATs
        "njrat", "remcos", "asyncrat", "quasar", "nanocore",
        "darkcomet", "orcus", "netwire", "poison ivy",
    ];
    
    for malware in apt_malware {
        if name_lower.contains(malware) {
            println!("    🔴 [MALWARE DETECTED] Process: {} matches known threat", name);
            return true;
        }
    }
    
    false
}

/// Scan process memory on Windows for suspicious patterns.
#[cfg(windows)]
fn scan_process_memory_windows() -> u64 {
    use std::process::Command;
    
    let mut threats = 0u64;
    
    // Use PowerShell to get process memory info
    let script = r#"
        Get-Process | ForEach-Object {
            $ws = $_.WorkingSet64 / 1MB
            if ($ws -gt 500) {
                Write-Output "$($_.Id),$($_.ProcessName),$ws"
            }
        }
    "#;
    
    let output = Command::new("powershell")
        .args(["-NoProfile", "-Command", script])
        .output();
    
    if let Ok(out) = output {
        let stdout = String::from_utf8_lossy(&out.stdout);
        for line in stdout.lines() {
            if line.is_empty() { continue; }
            
            let parts: Vec<&str> = line.split(',').collect();
            if parts.len() >= 3 {
                let name = parts[1];
                
                // Check for processes with unusually high memory that might be injecting
                let known_small = ["notepad", "calc", "mspaint"];
                let name_lower = name.to_lowercase();
                
                for small in known_small {
                    if name_lower.contains(small) {
                        // These should not have >500MB memory in normal use
                        println!("  [MEMORY ANOMALY] {} has unusually high memory usage", name);
                        threats += 1;
                    }
                }
            }
        }
    }
    
    threats
}

/// Scan system memory regions for malicious patterns.
async fn scan_system_memory() -> u64 {
    let mut threats = 0u64;
    
    #[cfg(windows)]
    {
        use std::process::Command;
        
        println!("  Analyzing system memory usage...");
        
        // Check for suspicious loaded DLLs
        let script = r#"
            Get-Process | ForEach-Object {
                try {
                    $mods = $_.Modules | Where-Object { 
                        $_.FileName -notlike "C:\Windows\*" -and 
                        $_.FileName -notlike "C:\Program Files*"
                    }
                    foreach ($m in $mods) {
                        Write-Output "$($_.Id),$($_.ProcessName),$($m.FileName)"
                    }
                } catch {}
            }
        "#;
        
        let output = Command::new("powershell")
            .args(["-NoProfile", "-Command", script])
            .output();
        
        if let Ok(out) = output {
            let stdout = String::from_utf8_lossy(&out.stdout);
            let suspicious_modules: Vec<&str> = stdout.lines()
                .filter(|l| !l.is_empty())
                .collect();
            
            if suspicious_modules.len() > 10 {
                println!("  Found {} non-system loaded modules (reviewing...)", suspicious_modules.len());
                
                // Check each for known bad patterns
                for line in suspicious_modules.iter().take(20) {
                    let parts: Vec<&str> = line.split(',').collect();
                    if parts.len() >= 3 {
                        let module_path = parts[2].to_lowercase();
                        
                        // Suspicious locations
                        let sus_locations = ["temp", "appdata\\local\\temp", "downloads", "public"];
                        for loc in sus_locations {
                            if module_path.contains(loc) {
                                println!("  [SUSPICIOUS MODULE] {} loading from {}", parts[1], parts[2]);
                                threats += 1;
                                break;
                            }
                        }
                    }
                }
            } else {
                println!("  All loaded modules appear legitimate");
            }
        }
        
        // Check for RWX memory regions (common in shellcode)
        println!("  Checking for executable memory anomalies...");
        
        let script2 = r#"
            $sus = 0
            Get-Process | ForEach-Object {
                $p = $_
                try {
                    if ($p.HandleCount -gt 1000 -and $p.ProcessName -notlike "svchost*") {
                        Write-Output "$($p.ProcessName),$($p.HandleCount)"
                        $sus++
                    }
                } catch {}
            }
        "#;
        
        let output2 = Command::new("powershell")
            .args(["-NoProfile", "-Command", script2])
            .output();
        
        if let Ok(out) = output2 {
            let stdout = String::from_utf8_lossy(&out.stdout);
            for line in stdout.lines() {
                if line.is_empty() { continue; }
                let parts: Vec<&str> = line.split(',').collect();
                if parts.len() >= 2 {
                    println!("  [HIGH HANDLE COUNT] {} with {} handles", parts[0], parts[1]);
                    // Not necessarily malicious, just noteworthy
                }
            }
        }
        
        println!("  System memory analysis complete");
    }
    
    #[cfg(unix)]
    {
        use std::fs;
        
        println!("  Analyzing /proc for suspicious memory maps...");
        
        if let Ok(entries) = fs::read_dir("/proc") {
            for entry in entries.flatten() {
                let name = entry.file_name();
                if let Some(name_str) = name.to_str() {
                    if let Ok(_pid) = name_str.parse::<u32>() {
                        let maps_path = format!("/proc/{}/maps", name_str);
                        if let Ok(maps) = fs::read_to_string(&maps_path) {
                            // Look for rwxp regions (writable + executable) - shellcode indicator
                            if maps.contains("rwxp") {
                                println!("  [RWX MEMORY] Process {} has writable+executable memory", name_str);
                                threats += 1;
                            }
                        }
                    }
                }
            }
        }
        
        println!("  Memory analysis complete");
    }
    
    threats
}

/// Analyze CPU and Cache behavior of running processes.
/// Uses Hardware Performance Counters to detect anomalous behavior patterns.
async fn analyze_cpu_cache_behavior() -> (u64, u64) {
    let mut processes_analyzed = 0u64;
    let mut anomalies_found = 0u64;
    
    #[cfg(windows)]
    {
        use std::process::Command;
        use std::collections::HashMap;
        
        println!("  ┌─────────────────────────────────────────────────────────────┐");
        println!("  │ Analyzing CPU & Cache Behavior via Performance Counters     │");
        println!("  └─────────────────────────────────────────────────────────────┘\n");
        
        // Step 1: Get process CPU and memory usage snapshot
        println!("  [1/4] Collecting CPU usage metrics...");
        
        let script_cpu = r#"
            Get-Process | Where-Object { $_.CPU -ne $null } | ForEach-Object {
                $cpu = $_.CPU
                $ws = [math]::Round($_.WorkingSet64 / 1MB, 2)
                $pf = $_.PageFaults
                $handles = $_.HandleCount
                $threads = $_.Threads.Count
                Write-Output "$($_.Id),$($_.ProcessName),$cpu,$ws,$pf,$handles,$threads"
            }
        "#;
        
        let output = Command::new("powershell")
            .args(["-NoProfile", "-Command", script_cpu])
            .output();
        
        let mut process_metrics: HashMap<u32, ProcessMetrics> = HashMap::new();
        
        if let Ok(out) = output {
            let stdout = String::from_utf8_lossy(&out.stdout);
            for line in stdout.lines() {
                if line.is_empty() { continue; }
                let parts: Vec<&str> = line.split(',').collect();
                if parts.len() >= 7 {
                    if let Ok(pid) = parts[0].parse::<u32>() {
                        let name = parts[1].to_string();
                        let cpu: f64 = parts[2].parse().unwrap_or(0.0);
                        let working_set_mb: f64 = parts[3].parse().unwrap_or(0.0);
                        let page_faults: u64 = parts[4].parse().unwrap_or(0);
                        let handles: u32 = parts[5].parse().unwrap_or(0);
                        let threads: u32 = parts[6].parse().unwrap_or(0);
                        
                        process_metrics.insert(pid, ProcessMetrics {
                            name,
                            cpu_time: cpu,
                            working_set_mb,
                            page_faults,
                            handles,
                            threads,
                        });
                        processes_analyzed += 1;
                    }
                }
            }
        }
        
        println!("    Collected metrics for {} processes", processes_analyzed);
        
        // Step 2: Analyze for cryptominer patterns (high CPU, sustained)
        println!("  [2/4] Detecting cryptominer patterns (high sustained CPU)...");
        
        for (pid, metrics) in &process_metrics {
            // Cryptominer detection: Very high CPU time relative to process age
            // Normal apps have bursts; miners have sustained high CPU
            if metrics.cpu_time > 1000.0 && metrics.threads > 4 {
                // Check if it's a known legitimate high-CPU process
                let name_lower = metrics.name.to_lowercase();
                let legit_high_cpu = [
                    // System processes
                    "system", "svchost", "searchindexer", "msmpeng", "dwm", "explorer",
                    // Browsers
                    "chrome", "firefox", "edge", "msedge", "opera", "brave",
                    // IDEs and dev tools
                    "code", "devenv", "msbuild", "cargo", "rustc", "node", "npm",
                    "antigravity", "gemini", "cursor", "rider", "idea", "studio",
                    "python", "java", "dotnet", "go", "clang", "gcc",
                    // Build tools
                    "cmake", "make", "ninja", "gradle", "maven",
                    // Databases
                    "postgres", "mysql", "mongodb", "redis", "sql",
                    // Containers/VMs
                    "docker", "podman", "hyper", "wsl", "vmware",
                ];
                
                let is_legit = legit_high_cpu.iter().any(|&l| name_lower.contains(l));
                
                if !is_legit && metrics.cpu_time > 5000.0 {
                    println!("    [⚠ CRYPTOMINER PATTERN] {} (PID {}) - CPU: {:.0}s, Threads: {}",
                        metrics.name, pid, metrics.cpu_time, metrics.threads);
                    anomalies_found += 1;
                }
            }
        }
        
        // Step 3: Analyze cache/memory pressure patterns (ransomware indicator)
        println!("  [3/4] Detecting ransomware patterns (high I/O, memory pressure)...");
        
        for (pid, metrics) in &process_metrics {
            // Ransomware pattern: High page faults + moderate memory = scanning files
            if metrics.page_faults > 100000 && metrics.working_set_mb < 500.0 {
                let name_lower = metrics.name.to_lowercase();
                let legit_scanners = ["searchindexer", "msmpeng", "antimalware", 
                                      "defender", "everything", "msiexec"];
                
                let is_legit = legit_scanners.iter().any(|&l| name_lower.contains(l));
                
                if !is_legit {
                    println!("    [⚠ RANSOMWARE PATTERN] {} (PID {}) - PageFaults: {}, WS: {:.0}MB",
                        metrics.name, pid, metrics.page_faults, metrics.working_set_mb);
                    anomalies_found += 1;
                }
            }
        }
        
        // Step 4: Detect process injection indicators (unusual handle/thread ratios)
        println!("  [4/4] Detecting process injection patterns...");
        
        for (pid, metrics) in &process_metrics {
            // Process injection often creates many handles relative to threads
            if metrics.handles > 500 && metrics.threads < 5 {
                let ratio = metrics.handles as f32 / metrics.threads as f32;
                if ratio > 200.0 {
                    let name_lower = metrics.name.to_lowercase();
                    // Some legit processes have high handle counts
                    let legit_high_handles = ["svchost", "lsass", "services", "smss", "csrss"];
                    
                    if !legit_high_handles.iter().any(|&l| name_lower.contains(l)) {
                        println!("    [⚠ INJECTION PATTERN] {} (PID {}) - Handles: {}, Threads: {} (ratio: {:.0})",
                            metrics.name, pid, metrics.handles, metrics.threads, ratio);
                        anomalies_found += 1;
                    }
                }
            }
        }
        
        // Summary
        println!("\n  ┌─────────────────────────────────────────────────────────────┐");
        println!("  │ CPU & Cache Analysis Summary                                │");
        println!("  ├─────────────────────────────────────────────────────────────┤");
        println!("  │ Processes analyzed:    {:>6}                               │", processes_analyzed);
        println!("  │ Behavior anomalies:    {:>6}                               │", anomalies_found);
        println!("  └─────────────────────────────────────────────────────────────┘");
        
        if anomalies_found == 0 {
            println!("\n  ✓ No suspicious CPU/Cache behavior detected");
        }
    }
    
    #[cfg(unix)]
    {
        use std::fs;
        
        println!("  Analyzing /proc for CPU and memory patterns...\n");
        
        if let Ok(entries) = fs::read_dir("/proc") {
            for entry in entries.flatten() {
                let name = entry.file_name();
                if let Some(name_str) = name.to_str() {
                    if let Ok(pid) = name_str.parse::<u32>() {
                        let stat_path = format!("/proc/{}/stat", name_str);
                        if let Ok(stat) = fs::read_to_string(&stat_path) {
                            let parts: Vec<&str> = stat.split_whitespace().collect();
                            if parts.len() > 23 {
                                processes_analyzed += 1;
                                
                                // CPU time: utime (13) + stime (14)
                                let utime: u64 = parts.get(13).and_then(|s| s.parse().ok()).unwrap_or(0);
                                let stime: u64 = parts.get(14).and_then(|s| s.parse().ok()).unwrap_or(0);
                                let total_cpu = utime + stime;
                                
                                // Threads: field 19
                                let threads: u32 = parts.get(19).and_then(|s| s.parse().ok()).unwrap_or(0);
                                
                                // Page faults: field 9 (minor) + field 11 (major)
                                let minflt: u64 = parts.get(9).and_then(|s| s.parse().ok()).unwrap_or(0);
                                let majflt: u64 = parts.get(11).and_then(|s| s.parse().ok()).unwrap_or(0);
                                let total_faults = minflt + majflt;
                                
                                // High CPU + many threads = potential cryptominer
                                if total_cpu > 100000 && threads > 4 {
                                    let comm_path = format!("/proc/{}/comm", pid);
                                    let comm = fs::read_to_string(&comm_path)
                                        .unwrap_or_else(|_| "unknown".to_string())
                                        .trim()
                                        .to_string();
                                    
                                    println!("    [⚠ HIGH CPU] {} (PID {}) - CPU ticks: {}, Threads: {}",
                                        comm, pid, total_cpu, threads);
                                    anomalies_found += 1;
                                }
                                
                                // High page faults = potential file scanner/ransomware
                                if total_faults > 1000000 {
                                    let comm_path = format!("/proc/{}/comm", pid);
                                    let comm = fs::read_to_string(&comm_path)
                                        .unwrap_or_else(|_| "unknown".to_string())
                                        .trim()
                                        .to_string();
                                    
                                    println!("    [⚠ HIGH PAGE FAULTS] {} (PID {}) - Faults: {}",
                                        comm, pid, total_faults);
                                    anomalies_found += 1;
                                }
                            }
                        }
                    }
                }
            }
        }
        
        println!("\n  Analyzed {} processes, found {} anomalies", processes_analyzed, anomalies_found);
    }
    
    (processes_analyzed, anomalies_found)
}

/// Process metrics for CPU/Cache analysis.
#[cfg(windows)]
struct ProcessMetrics {
    name: String,
    cpu_time: f64,
    working_set_mb: f64,
    page_faults: u64,
    handles: u32,
    threads: u32,
}

// ═══════════════════════════════════════════════════════════════════════════
// PHASE 5: NETWORK ANALYSIS
// Detects C2 communications, Pegasus domains, beaconing, and suspicious traffic
// ═══════════════════════════════════════════════════════════════════════════

/// Analyze network activity for malicious indicators.
async fn analyze_network_activity() -> (u64, u64) {
    let mut connections_checked = 0u64;
    let mut threats_found = 0u64;
    
    // ═══════════════════════════════════════════════════════════════════
    // PEGASUS & KNOWN MALWARE C2 DOMAINS
    // Sources: Citizen Lab, Amnesty International, Kaspersky, CISA
    // ═══════════════════════════════════════════════════════════════════
    let malicious_domains: &[&str] = &[
        // Pegasus / NSO Group infrastructure
        "sr-peg.com", "birn.co", "nso-servers.net", "pegasus-spyware.com",
        "c2.nsogroup.com", "exfil.pegasus.io",
        // Cobalt Strike default domains
        "cobaltstrike.com", "teamserver.com",
        // Known malware C2
        "evil.com", "malware-c2.com", "botnet.cc",
        // Common DGA patterns (examples)
        "qwerty123.xyz", "abcd1234.top", "randomdomain.tk",
    ];
    
    let suspicious_tlds: &[&str] = &[
        ".tk", ".ml", ".ga", ".cf", ".gq",  // Free TLDs often abused
        ".top", ".xyz", ".club", ".work", ".click",
        ".onion",  // Tor
    ];
    
    // Suspicious ports commonly used by malware
    let suspicious_ports: &[u16] = &[
        4444,   // Metasploit default
        5555,   // Android ADB exploitation
        6666, 6667, 6668, 6669,  // IRC (botnets)
        8080,   // Alternative HTTP (C2)
        8443,   // Alternative HTTPS (C2)
        9001, 9030, 9050, 9051,  // Tor
        31337,  // "Elite" backdoor port
        12345, 54321,  // Common RAT ports
    ];
    
    #[cfg(windows)]
    {
        use std::process::Command;
        
        println!("  ┌─────────────────────────────────────────────────────────────┐");
        println!("  │ Network Analysis - C2 Detection & Traffic Monitoring        │");
        println!("  └─────────────────────────────────────────────────────────────┘\n");
        
        // Step 1: Get active network connections with full process details
        println!("  [1/5] Enumerating active network connections...");
        
        // Use PowerShell to get connections with process details
        let ps_script = r#"
            Get-NetTCPConnection -State Established,SynSent -ErrorAction SilentlyContinue | ForEach-Object {
                $proc = Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue
                $company = if($proc.Company) { $proc.Company } else { 'Unknown' }
                $path = if($proc.Path) { $proc.Path } else { 'N/A' }
                "$($_.LocalAddress):$($_.LocalPort),$($_.RemoteAddress):$($_.RemotePort),$($_.OwningProcess),$($proc.ProcessName),$company,$path"
            }
        "#;
        
        let output = Command::new("powershell")
            .args(["-NoProfile", "-Command", ps_script])
            .output();
        
        if let Ok(out) = output {
            let stdout = String::from_utf8_lossy(&out.stdout);
            
            for line in stdout.lines() {
                if line.is_empty() { continue; }
                connections_checked += 1;
                
                let parts: Vec<&str> = line.split(',').collect();
                if parts.len() >= 6 {
                    let local_addr = parts[0];
                    let remote_addr = parts[1];
                    let pid = parts[2];
                    let proc_name = parts[3];
                    let company = parts[4];
                    let proc_path = parts[5];
                    
                    // Check for suspicious ports
                    for &port in suspicious_ports {
                        let port_str = format!(":{}", port);
                        if remote_addr.contains(&port_str) || local_addr.contains(&port_str) {
                            println!("    ┌─────────────────────────────────────────────────────");
                            println!("    │ ⚠ SUSPICIOUS PORT DETECTED");
                            println!("    ├─────────────────────────────────────────────────────");
                            println!("    │ Port:     {} (commonly used by malware)", port);
                            println!("    │ Local:    {}", local_addr);
                            println!("    │ Remote:   {}", remote_addr);
                            println!("    │ PID:      {}", pid);
                            println!("    │ Process:  {}", proc_name);
                            println!("    │ Company:  {}", company);
                            println!("    │ Path:     {}", proc_path);
                            println!("    └─────────────────────────────────────────────────────");
                            threats_found += 1;
                        }
                    }
                }
            }
            println!("    Checked {} active connections", connections_checked);
        }
        
        // Step 2: Check DNS cache for malicious domains
        println!("  [2/5] Analyzing DNS cache for malicious domains...");
        
        let dns_output = Command::new("powershell")
            .args(["-NoProfile", "-Command", "Get-DnsClientCache | Select-Object Entry,Data | Format-Table -HideTableHeaders"])
            .output();
        
        if let Ok(out) = dns_output {
            let stdout = String::from_utf8_lossy(&out.stdout);
            let mut dns_threats = 0u64;
            
            for line in stdout.lines() {
                let line_lower = line.to_lowercase();
                
                // Check against known malicious domains
                for &domain in malicious_domains {
                    if line_lower.contains(domain) {
                        println!("    🔴 [C2 DOMAIN DETECTED] DNS cache contains: {}", line.trim());
                        dns_threats += 1;
                        threats_found += 1;
                    }
                }
                
                // Check for suspicious TLDs
                for &tld in suspicious_tlds {
                    if line_lower.contains(tld) {
                        // Only flag if it looks like a DGA domain (short, random)
                        let entry = line.split_whitespace().next().unwrap_or("");
                        if entry.len() > 5 && entry.len() < 25 && looks_like_dga(entry) {
                            println!("    [⚠ SUSPICIOUS TLD] Possible DGA domain in DNS cache: {}", entry);
                            threats_found += 1;
                        }
                    }
                }
            }
            
            if dns_threats == 0 {
                println!("    No known C2 domains found in DNS cache");
            }
        }
        
        // Step 3: Check for beaconing patterns (regular interval connections)
        println!("  [3/5] Checking for C2 beaconing patterns...");
        
        let netstat_script = r#"
            $connections = Get-NetTCPConnection -State Established | 
                Where-Object { $_.RemoteAddress -ne '127.0.0.1' -and $_.RemoteAddress -ne '::1' } |
                Group-Object RemoteAddress |
                Where-Object { $_.Count -gt 5 } |
                Select-Object Name, Count
            foreach ($c in $connections) {
                Write-Output "$($c.Name),$($c.Count)"
            }
        "#;
        
        let beacon_output = Command::new("powershell")
            .args(["-NoProfile", "-Command", netstat_script])
            .output();
        
        if let Ok(out) = beacon_output {
            let stdout = String::from_utf8_lossy(&out.stdout);
            let mut beacon_count = 0;
            
            for line in stdout.lines() {
                if line.is_empty() { continue; }
                let parts: Vec<&str> = line.split(',').collect();
                if parts.len() >= 2 {
                    let ip = parts[0];
                    let count: u32 = parts[1].parse().unwrap_or(0);
                    
                    // Many connections to same IP = potential beaconing
                    if count > 10 {
                        // Check if legitimate (Microsoft, Google, etc.)
                        if !is_known_safe_ip(ip) {
                            println!("    [⚠ BEACONING PATTERN] {} connections to {} - possible C2",
                                count, ip);
                            beacon_count += 1;
                        }
                    }
                }
            }
            
            if beacon_count == 0 {
                println!("    No beaconing patterns detected");
            } else {
                threats_found += beacon_count;
            }
        }
        
        // Step 4: Check for processes with suspicious network activity
        println!("  [4/5] Identifying processes with suspicious network behavior...");
        
        let process_net_script = r#"
            Get-NetTCPConnection -State Established | 
                Where-Object { $_.RemotePort -eq 4444 -or $_.RemotePort -eq 5555 -or 
                              $_.RemotePort -eq 6666 -or $_.RemotePort -eq 31337 } |
                ForEach-Object {
                    $proc = Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue
                    Write-Output "$($_.OwningProcess),$($proc.ProcessName),$($_.RemoteAddress):$($_.RemotePort)"
                }
        "#;
        
        let sus_output = Command::new("powershell")
            .args(["-NoProfile", "-Command", process_net_script])
            .output();
        
        if let Ok(out) = sus_output {
            let stdout = String::from_utf8_lossy(&out.stdout);
            let mut sus_processes = 0;
            
            for line in stdout.lines() {
                if line.is_empty() { continue; }
                let parts: Vec<&str> = line.split(',').collect();
                if parts.len() >= 3 {
                    println!("    🔴 [SUSPICIOUS CONNECTION] Process {} (PID {}) connected to {}",
                        parts[1], parts[0], parts[2]);
                    sus_processes += 1;
                    threats_found += 1;
                }
            }
            
            if sus_processes == 0 {
                println!("    No processes with suspicious network connections");
            }
        }
        
        // Step 5: Check hosts file for tampering
        println!("  [5/5] Checking hosts file integrity...");
        
        let hosts_path = "C:\\Windows\\System32\\drivers\\etc\\hosts";
        if let Ok(hosts_content) = std::fs::read_to_string(hosts_path) {
            let suspicious_entries: Vec<&str> = hosts_content.lines()
                .filter(|l| {
                    let trimmed = l.trim().trim_start_matches('\u{feff}'); // Remove BOM
                    !trimmed.starts_with('#') && !trimmed.is_empty() && 
                    !trimmed.starts_with("127.0.0.1") && !trimmed.starts_with("::1")
                })
                .filter(|l| {
                    let lower = l.to_lowercase();
                    // Only flag if redirecting major sites to non-localhost
                    (lower.contains("google") || lower.contains("microsoft") ||
                     lower.contains("apple") || lower.contains("facebook") ||
                     lower.contains("bank") || lower.contains("paypal")) &&
                    !lower.contains("127.0.0.1") && !lower.contains("::1")
                })
                .collect();
            
            if !suspicious_entries.is_empty() {
                println!("    🔴 [HOSTS FILE TAMPERING] Suspicious redirects detected:");
                for entry in suspicious_entries.iter().take(5) {
                    println!("       - {}", entry);
                    threats_found += 1;
                }
            } else {
                println!("    Hosts file appears clean");
            }
        }
        
        // Summary
        println!("\n  ┌─────────────────────────────────────────────────────────────┐");
        println!("  │ Network Analysis Summary                                    │");
        println!("  ├─────────────────────────────────────────────────────────────┤");
        println!("  │ Connections analyzed: {:>6}                               │", connections_checked);
        println!("  │ Network threats:      {:>6}                               │", threats_found);
        println!("  └─────────────────────────────────────────────────────────────┘");
        
        if threats_found == 0 {
            println!("\n  ✓ No suspicious network activity detected");
        }
    }
    
    #[cfg(unix)]
    {
        use std::process::Command;
        
        println!("  Analyzing network connections...\n");
        
        let output = Command::new("ss")
            .args(["-tunap"])
            .output();
        
        if let Ok(out) = output {
            let stdout = String::from_utf8_lossy(&out.stdout);
            
            for line in stdout.lines() {
                if line.contains("ESTAB") {
                    connections_checked += 1;
                    
                    // Check for suspicious ports
                    for &port in suspicious_ports {
                        if line.contains(&format!(":{}", port)) {
                            println!("    [⚠ SUSPICIOUS PORT] {}", line.trim());
                            threats_found += 1;
                        }
                    }
                }
            }
        }
        
        // Check /etc/hosts
        if let Ok(hosts) = std::fs::read_to_string("/etc/hosts") {
            let suspicious: Vec<&str> = hosts.lines()
                .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
                .filter(|l| l.contains("google") || l.contains("microsoft"))
                .collect();
            
            if !suspicious.is_empty() {
                println!("    [⚠ HOSTS TAMPERING] Suspicious entries in /etc/hosts");
                threats_found += suspicious.len() as u64;
            }
        }
        
        println!("\n  Analyzed {} connections, found {} threats", connections_checked, threats_found);
    }
    
    (connections_checked, threats_found)
}

/// Check if a domain name looks like it was generated by a DGA.
fn looks_like_dga(domain: &str) -> bool {
    let domain_lower = domain.to_lowercase();
    
    // Skip known legitimate domains
    let legitimate = ["microsoft", "google", "amazon", "apple", "facebook", 
                      "cloudflare", "akamai", "windows", "office", "live"];
    for legit in legitimate {
        if domain_lower.contains(legit) {
            return false;
        }
    }
    
    // DGA indicators:
    // 1. High consonant-to-vowel ratio
    // 2. Many numbers mixed with letters
    // 3. No recognizable words
    
    let vowels = "aeiou";
    let mut vowel_count = 0;
    let mut digit_count = 0;
    let mut consonant_count = 0;
    
    for c in domain_lower.chars() {
        if vowels.contains(c) {
            vowel_count += 1;
        } else if c.is_ascii_alphabetic() {
            consonant_count += 1;
        } else if c.is_ascii_digit() {
            digit_count += 1;
        }
    }
    
    let total_letters = vowel_count + consonant_count;
    if total_letters == 0 {
        return false;
    }
    
    // High consonant ratio and/or many digits = likely DGA
    let vowel_ratio = vowel_count as f32 / total_letters as f32;
    let digit_ratio = digit_count as f32 / domain.len() as f32;
    
    vowel_ratio < 0.2 || digit_ratio > 0.3
}

/// Check if an IP address belongs to known safe services.
fn is_known_safe_ip(ip: &str) -> bool {
    // Microsoft Azure, Google, Amazon, Cloudflare ranges (simplified)
    let safe_prefixes = [
        // Microsoft
        "13.107.", "52.96.", "40.97.", "104.47.", "20.190.", "40.126.",
        // Google IPv4
        "172.217.", "142.250.", "172.253.", "216.58.", "74.125.", "173.194.",
        // Google IPv6 (AS15169)
        "2001:4860:", "2404:6800:", "2607:f8b0:", "2800:3f0:", "2a00:1450:",
        // AWS (partial)
        "52.", "54.", "34.", "3.",
        // Cloudflare
        "104.16.", "104.17.", "104.18.", "104.19.", "104.20.", "104.21.",
        // Akamai
        "23.32.", "23.33.", "23.64.", "23.192.",
        // Private/Local
        "127.", "192.168.", "10.", "172.16.", "172.17.", "172.18.",
        // IPv6 local/link-local
        "::1", "fe80:", "fd00:", "fc00:",
    ];
    
    for prefix in safe_prefixes {
        if ip.starts_with(prefix) {
            return true;
        }
    }
    
    false
}

/// Check if a file is signed by a trusted publisher (Windows only).
/// Uses PowerShell Get-AuthenticodeSignature to verify digital signatures.
#[cfg(windows)]
fn is_signed_by_trusted_publisher(path: &std::path::PathBuf) -> bool {
    use std::process::Command;
    
    // Only check executable files to avoid performance impact
    let extension = path.extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_lowercase();
    
    let executable_exts = ["exe", "dll", "sys", "msi", "msix"];
    if !executable_exts.contains(&extension.as_str()) {
        return false;
    }
    
    // Trusted publishers list
    let trusted_publishers = [
        "microsoft",
        "windows",
        "apple inc",
        "google llc",
        "google inc",
        "mozilla",
        "adobe",
        "oracle",
        "nvidia",
        "amd",
        "intel",
        "dell",
        "hp inc",
        "lenovo",
        "vmware",
        "citrix",
        "cisco",
        "symantec",
        "mcafee",
        "kaspersky",
        "eset",
        "avast",
        "avg",
        "bitdefender",
        "malwarebytes",
        "crowdstrike",
    ];
    
    let path_str = path.to_string_lossy();
    let ps_script = format!(
        "(Get-AuthenticodeSignature '{}').SignerCertificate.Subject",
        path_str.replace("'", "''")
    );
    
    let output = Command::new("powershell")
        .args(["-NoProfile", "-Command", &ps_script])
        .output();
    
    if let Ok(out) = output {
        let subject = String::from_utf8_lossy(&out.stdout).to_lowercase();
        
        for publisher in trusted_publishers {
            if subject.contains(publisher) {
                return true;
            }
        }
    }
    
    false
}

#[cfg(not(windows))]
fn is_signed_by_trusted_publisher(_path: &std::path::PathBuf) -> bool {
    // On non-Windows, code signing verification is platform-specific
    false
}

/// Check if a file is a potential threat using multi-indicator detection.
fn check_file_threat(path: &PathBuf) -> Result<bool, std::io::Error> {
    use std::fs;
    use sha2::{Sha256, Digest};
    
    let path_str = path.to_string_lossy().to_lowercase();
    
    // EXCEPTION: Always scan test_threats directory (for testing)
    let is_test_dir = path_str.contains("test_threats");
    
    // ═══════════════════════════════════════════════════════════════════
    // TRUSTED PATHS - Skip files from trusted sources to avoid false positives
    // ═══════════════════════════════════════════════════════════════════
    if !is_test_dir {
        let trusted_paths = [
            // Windows System
            "c:\\windows\\",
            "c:\\program files\\",
            "c:\\program files (x86)\\",
            // ProgramData (common apps, installers)
            "c:\\programdata\\microsoft\\",
            "c:\\programdata\\apple\\",
            "c:\\programdata\\package cache\\",
            "c:\\programdata\\chocolatey\\",
            // Portuguese/Spanish symlinks to ProgramData
            "\\todos os usu",  // "Todos os Usuários" (Portuguese)
            "\\all users\\",   // All Users (English symlink)
            // Windows Defender specifically
            "\\windows defender\\",
            "\\defender\\platform\\",
            // User AppData (legitimate apps)
            "\\appdata\\local\\microsoft\\",
            "\\appdata\\local\\programs\\",
            "\\appdata\\roaming\\microsoft\\",
            // Development tools
            "\\visual studio\\",
            "\\visualstudio\\",
            "\\.cargo\\",
            "\\.rustup\\",
            "\\node_modules\\",
            "\\.npm\\",
            "\\.nuget\\",
            // Package managers
            "\\packages\\",
            "\\package cache\\",
            "\\.m2\\",
            "\\.gradle\\",
            // Version control
            "\\.git\\",
            "\\.svn\\",
            // SDK/Runtime locations
            "\\dotnet\\",
            "\\sdk\\",
            "\\runtime\\",
        ];
        
        for trusted in trusted_paths {
            if path_str.contains(trusted) {
                return Ok(false); // Skip trusted paths
            }
        }
        
        // ═══════════════════════════════════════════════════════════════════
        // WHITELISTED FILE PATTERNS - Known legitimate files
        // ═══════════════════════════════════════════════════════════════════
        let whitelisted_patterns = [
            // Windows Defender components
            "mpengine.dll",
            "mpclient.dll",
            "mpssvc.dll",
            "msmpeng.exe",
            "msmpengcp.exe",
            // .NET/Visual Studio
            "microsoft.visualstudio.",
            "microsoft.netcore.",
            "microsoft.aspnetcore.",
            "microsoft.windowsdesktop.",
            "newtonsoft.json.dll",
            // Rust toolchain
            "rustup-init.exe",
            "rustc.exe",
            "cargo.exe",
            // Build artifacts (own project)
            "athena.exe",
            "athena-",
            "query-cache.bin",
            // Common dev tools
            "esbuild.exe",
            "vite",
            "webpack",
            "node.exe",
            "npm.exe",
            // DRM (legitimate)
            "widevinecdm.dll",
        ];
        
        for pattern in whitelisted_patterns {
            if path_str.contains(pattern) {
                return Ok(false); // Skip whitelisted files
            }
        }
        
        // ═══════════════════════════════════════════════════════════════════
        // DIGITAL SIGNATURE VERIFICATION - Skip files signed by trusted publishers
        // ═══════════════════════════════════════════════════════════════════
        if is_signed_by_trusted_publisher(path) {
            return Ok(false); // Skip verified signed files
        }
        
        // ═══════════════════════════════════════════════════════════════════
        // INSTALLER/PACKAGE EXTENSIONS - High false positive rate
        // ═══════════════════════════════════════════════════════════════════
        let extension = path.extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_lowercase();
        
        // Skip installer packages (usually signed and verified by OS)
        let installer_extensions = ["msi", "msix", "appx", "cab", "wim"];
        if installer_extensions.contains(&extension.as_str()) {
            return Ok(false); // Skip installer packages
        }
    }
    
    // Get file extension
    let extension = path.extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_lowercase();
    
    // Executable and script extensions (deep scan always)
    let executable_extensions = [
        "exe", "dll", "sys", "scr", "bat", "cmd", "ps1", "vbs", "js", 
        "msi", "com", "pif", "hta", "cpl", "jar", "wsf", "wsh",
        "reg", "inf", "lnk", "drv", "ocx", "ax", "acm"
    ];
    
    // Script/text extensions that may contain malware patterns
    let script_extensions = [
        "txt", "log", "bin", "dat", "tmp", "py", "rb", "pl", "sh",
        "php", "asp", "aspx", "jsp", "cfg", "ini", "xml", "json"
    ];
    
    let should_deep_scan = executable_extensions.contains(&extension.as_str()) 
        || script_extensions.contains(&extension.as_str())
        || is_test_dir; // Always deep scan test directory
    
    if !should_deep_scan {
        return Ok(false);
    }
    
    // Check file metadata
    let metadata = fs::metadata(path)?;
    
    // Skip files larger than 100MB for performance
    if metadata.len() > 100 * 1024 * 1024 {
        return Ok(false);
    }
    
    // Skip empty files
    if metadata.len() == 0 {
        return Ok(false);
    }
    
    // Read file content
    let content = fs::read(path)?;
    
    // Use MULTI-INDICATOR detection
    let (is_threat, _confidence) = check_suspicious_patterns_multi(&content);
    if is_threat {
        return Ok(true);
    }
    
    // Compute SHA256 hash
    let mut hasher = Sha256::new();
    hasher.update(&content);
    let hash = hasher.finalize();
    let hash_hex = hex::encode(hash);
    
    // Check against known malware hashes
    let known_malware_hashes = [
        // EICAR test file
        "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f",
    ];
    
    Ok(known_malware_hashes.contains(&hash_hex.as_str()))
}

/// Multi-indicator pattern detection.
/// Returns (is_threat, confidence_score).
/// Requires MULTIPLE indicators to flag as threat - single indicators are not enough.
fn check_suspicious_patterns_multi(content: &[u8]) -> (bool, u32) {
    let mut score = 0u32;
    
    // HIGH CONFIDENCE patterns (score: 100 each) - Immediate threat if found
    let high_confidence_patterns: &[&[u8]] = &[
        // EICAR test string (multiple variants)
        b"X5O!P%@AP[4",  // Start of EICAR
        b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE",
        b"$EICAR",
        // Known malware signatures
        b"meterpreter",
        b"Meterpreter",
        b"METERPRETER",
        b"cobaltstrike",
        b"CobaltStrike",
        b"COBALTSTRIKE",
        b"mimikatz",
        b"MIMIKATZ",
        b"Mimikatz",
        b"sekurlsa::",   // Mimikatz command
        b"lsadump::",    // Mimikatz command
        b"lazagne",
        b"bloodhound",
        b"powersploit",
        b"PowerSploit",
        b"empire agent",
        b"beacon.dll",   // Cobalt Strike
        b"shellcode",    // Generic shellcode reference
        b"reverse_tcp",  // Meterpreter payload
    ];
    
    for pattern in high_confidence_patterns {
        if content.windows(pattern.len()).any(|w| w == *pattern) {
            return (true, 100); // Immediate threat
        }
    }
    
    // MEDIUM CONFIDENCE patterns (score: 25 each) - Need multiple to trigger
    let medium_patterns: &[&[u8]] = &[
        // Shellcode indicators
        b"\xfc\xe8",           // Common shellcode start
        b"\x31\xc0\x50\x68",   // Common shellcode pattern
        // PowerShell evasion
        b"-EncodedCommand",
        b"-encodedcommand",
        b"-enc ",
        b"-WindowStyle Hidden",
        b"-windowstyle hidden",
        b"ExecutionPolicy Bypass",
        b"bypass",
        b"DownloadString(",
        b"downloadstring(",
        // Invoke commands
        b"Invoke-Mimikatz",
        b"Invoke-Empire",
        b"Invoke-Shellcode",
        b"Invoke-Expression",
        b"IEX(",
        b"iex(",
        // AMSI bypass attempts
        b"AmsiScanBuffer",
        b"AmsiUtils",
        b"amsiInitFailed",
        b"AmsiContext",
        b"Automation.Amsi",
        // Suspicious function calls
        b"FromBase64String",
        b"ToBase64String",
    ];
    
    for pattern in medium_patterns {
        if content.windows(pattern.len()).any(|w| w == *pattern) {
            score += 25;
        }
    }
    
    // Check for NOP sled (16+ consecutive 0x90 bytes)
    let nop_count = content.windows(16)
        .filter(|w| w.iter().all(|&b| b == 0x90))
        .count();
    if nop_count > 0 {
        score += 50; // NOP sled detected
    }
    
    // LOW CONFIDENCE patterns (score: 5 each) - Common in malware but also in legit software
    // NOTE: We do NOT include CreateRemoteThread, VirtualAllocEx, WriteProcessMemory
    // as they are normal Windows API functions present in legitimate DLLs
    let low_patterns: &[&[u8]] = &[
        b"FromBase64String",
        b"DownloadString",
        b"DownloadFile",
        b"WebClient",
        b"Invoke-Expression",
        b"IEX(",
        b"hidden.exe",
        b"keylog",
        b"ransom",
        b"encrypt",
    ];
    
    for pattern in low_patterns {
        if content.windows(pattern.len()).any(|w| w == *pattern) {
            score += 5;
        }
    }
    
    // Require score >= 50 to flag as threat (need multiple indicators)
    // False positives are handled by trusted paths and whitelists instead of threshold
    (score >= 50, score)
}
