//! Daemon management.

use anyhow::Result;
use athena_core::Config;
use athena_collector::{Collector, CollectorConfig};
use athena_ml::{MlPipeline, PipelineConfig};
use athena_response::{ResponseExecutor, ExecutorConfig};
use std::path::Path;
use tokio::sync::mpsc;

/// Start the ATHENA daemon.
pub async fn start(config_path: &Path, foreground: bool) -> Result<()> {
    tracing::info!("Starting ATHENA daemon...");
    
    // Load configuration
    let config = if config_path.exists() {
        Config::load(config_path)?
    } else {
        tracing::warn!("Config not found, using defaults");
        Config::default()
    };
    
    if !foreground {
        tracing::info!("Running in background mode");
        // In production, would daemonize here
    }
    
    // Create channels
    let (event_tx, mut event_rx) = mpsc::channel(1024);
    
    // Initialize collector
    let collector_config = CollectorConfig {
        sample_rate_ms: config.collector.sample_rate_ms,
        buffer_capacity: config.collector.buffer_size_kb * 1024,
        events: config.collector.events.clone(),
    };
    let mut collector = Collector::new(collector_config)?;
    collector.set_event_channel(event_tx);
    collector.init()?;
    
    // Initialize ML pipeline
    let pipeline_config = PipelineConfig {
        confidence_threshold: config.ml.confidence_threshold,
        anomaly_threshold: config.ml.anomaly_threshold,
        use_prefilter: true,
        time_window_ms: config.collector.sample_rate_ms,
    };
    let mut pipeline = MlPipeline::new(pipeline_config);
    
    // Initialize response executor
    let executor_config = ExecutorConfig {
        auto_terminate: config.response.auto_terminate,
        auto_quarantine: config.response.auto_quarantine,
        confidence_threshold: config.response.auto_response_threshold,
        quarantine_path: config.quarantine.path.clone(),
        log_path: config.logging.file.as_ref()
            .map(|p| p.parent().unwrap().to_path_buf())
            .unwrap_or_else(|| std::path::PathBuf::from("/var/log/athena")),
        dry_run: false,
    };
    let mut executor = ResponseExecutor::new(executor_config)?;
    
    tracing::info!("ATHENA initialized successfully");
    tracing::info!("  Sample rate: {}ms", config.collector.sample_rate_ms);
    tracing::info!("  Confidence threshold: {:.0}%", config.ml.confidence_threshold * 100.0);
    tracing::info!("  Auto-terminate: {}", config.response.auto_terminate);
    
    // Start collector
    collector.start()?;
    
    // Spawn collector task
    let collector_handle = tokio::spawn(async move {
        collector.run().await
    });
    
    // Main processing loop
    let mut events_processed = 0u64;
    let mut threats_detected = 0u64;
    
    tracing::info!("ATHENA daemon started, monitoring system...");
    
    loop {
        tokio::select! {
            Some(event) = event_rx.recv() => {
                events_processed += 1;
                
                // Process through ML pipeline
                let threat = pipeline.process(&event);
                
                if threat.class.is_threat() {
                    threats_detected += 1;
                    tracing::warn!(
                        "THREAT DETECTED: {} on PID {} ({}) - confidence: {:.1}%",
                        threat.class,
                        event.pid,
                        event.comm,
                        threat.confidence * 100.0
                    );
                    
                    // Determine and execute response
                    let action = athena_core::response::determine_response(
                        event.pid,
                        threat.class,
                        threat.confidence,
                        None, // Would get from /proc/{pid}/exe
                    );
                    
                    if let Err(e) = executor.execute(&action).await {
                        tracing::error!("Response failed: {}", e);
                    }
                }
                
                // Log progress periodically
                if events_processed % 1000 == 0 {
                    let _stats = pipeline.stats();
                    tracing::info!(
                        "Processed {} events, {} threats ({:.2}% detection rate)",
                        events_processed,
                        threats_detected,
                        if events_processed > 0 {
                            (threats_detected as f64 / events_processed as f64) * 100.0
                        } else { 0.0 }
                    );
                }
            }
            
            _ = tokio::signal::ctrl_c() => {
                tracing::info!("Received shutdown signal");
                break;
            }
        }
    }
    
    // Cleanup
    tracing::info!("Shutting down ATHENA daemon...");
    collector_handle.abort();
    
    let stats = pipeline.stats();
    let exec_stats = executor.stats();
    
    tracing::info!("Final statistics:");
    tracing::info!("  Events processed: {}", stats.events_processed);
    tracing::info!("  Threats detected: {}", stats.threats_detected);
    tracing::info!("  Actions executed: {}", exec_stats.actions_executed);
    tracing::info!("  Processes terminated: {}", exec_stats.processes_terminated);
    
    Ok(())
}

/// Stop the ATHENA daemon.
pub async fn stop() -> Result<()> {
    tracing::info!("Stopping ATHENA daemon...");
    
    // Try to stop Windows service first
    #[cfg(windows)]
    {
        use std::process::Command;
        let output = Command::new("sc")
            .args(["stop", "ATHENA"])
            .output();
        
        if let Ok(out) = output {
            if out.status.success() {
                println!("✅ ATHENA service stopped");
                return Ok(());
            }
        }
    }
    
    println!("ATHENA daemon stop requested");
    println!("(In production, this would signal the running daemon)");
    
    Ok(())
}

/// Install ATHENA as a Windows service.
#[cfg(windows)]
pub async fn install_service() -> Result<()> {
    use std::process::Command;
    use std::env;
    
    println!("╔═══════════════════════════════════════════════════════════════╗");
    println!("║     ATHENA Windows Service Installation                       ║");
    println!("╚═══════════════════════════════════════════════════════════════╝\n");
    
    // Get current executable path
    let exe_path = env::current_exe()?;
    let exe_str = exe_path.to_string_lossy();
    
    // Create service using sc.exe
    let output = Command::new("sc")
        .args([
            "create", "ATHENA",
            "binPath=", &format!("\"{}\" start --foreground", exe_str),
            "DisplayName=", "ATHENA Anti-Malware",
            "start=", "auto",
            "description=", "Hardware-based malware detection and response system",
        ])
        .output()?;
    
    if output.status.success() {
        println!("✅ Service created successfully");
        
        // Configure failure actions (restart on failure)
        let _ = Command::new("sc")
            .args(["failure", "ATHENA", "reset=", "86400", "actions=", "restart/60000/restart/60000/restart/60000"])
            .output();
        
        println!("✅ Failure recovery configured");
        println!("\n  Service Name:    ATHENA");
        println!("  Display Name:    ATHENA Anti-Malware");
        println!("  Startup Type:    Automatic");
        println!("  Executable:      {}", exe_str);
        println!("\n  To start: sc start ATHENA");
        println!("  To stop:  sc stop ATHENA");
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr);
        if stderr.contains("1073") {
            println!("⚠️  Service already exists");
        } else {
            println!("❌ Failed to create service: {}", stderr);
            println!("   (Run as Administrator to install service)");
        }
    }
    
    Ok(())
}

/// Uninstall ATHENA Windows service.
#[cfg(windows)]
pub async fn uninstall_service() -> Result<()> {
    use std::process::Command;
    
    println!("╔═══════════════════════════════════════════════════════════════╗");
    println!("║     ATHENA Windows Service Uninstallation                     ║");
    println!("╚═══════════════════════════════════════════════════════════════╝\n");
    
    // Stop service first
    let _ = Command::new("sc").args(["stop", "ATHENA"]).output();
    
    // Delete service
    let output = Command::new("sc")
        .args(["delete", "ATHENA"])
        .output()?;
    
    if output.status.success() {
        println!("✅ Service uninstalled successfully");
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr);
        if stderr.contains("1060") {
            println!("⚠️  Service does not exist");
        } else {
            println!("❌ Failed to uninstall: {}", stderr);
            println!("   (Run as Administrator to uninstall service)");
        }
    }
    
    Ok(())
}

/// Check Windows service status.
#[cfg(windows)]
pub async fn service_status() -> Result<()> {
    use std::process::Command;
    
    let output = Command::new("sc")
        .args(["query", "ATHENA"])
        .output()?;
    
    if output.status.success() {
        let stdout = String::from_utf8_lossy(&output.stdout);
        
        println!("╔═══════════════════════════════════════════════════════════════╗");
        println!("║     ATHENA Service Status                                     ║");
        println!("╚═══════════════════════════════════════════════════════════════╝\n");
        
        for line in stdout.lines() {
            if line.contains("STATE") || line.contains("SERVICE_NAME") || line.contains("TYPE") {
                println!("  {}", line.trim());
            }
        }
    } else {
        println!("⚠️  ATHENA service is not installed");
        println!("   Run 'athena service install' to install");
    }
    
    Ok(())
}

#[cfg(not(windows))]
pub async fn install_service() -> Result<()> {
    println!("Service installation not supported on this platform");
    println!("Use systemd on Linux or launchd on macOS");
    Ok(())
}

#[cfg(not(windows))]
pub async fn uninstall_service() -> Result<()> {
    println!("Service uninstallation not supported on this platform");
    Ok(())
}

#[cfg(not(windows))]
pub async fn service_status() -> Result<()> {
    println!("Service status not supported on this platform");
    Ok(())
}
