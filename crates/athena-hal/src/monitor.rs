//! Hardware monitor trait and implementations.

use athena_core::{CounterValues, HardwareEvent, Result, Error};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

/// Hardware monitoring capabilities.
#[derive(Debug, Clone)]
pub struct HardwareCapabilities {
    /// Number of available general-purpose counters
    pub num_counters: u8,
    
    /// Number of fixed counters
    pub num_fixed_counters: u8,
    
    /// Supports Intel TDT
    pub has_tdt: bool,
    
    /// Supports branch tracing
    pub has_branch_trace: bool,
    
    /// CPU vendor
    pub vendor: String,
    
    /// CPU model name
    pub model: String,
}

impl Default for HardwareCapabilities {
    fn default() -> Self {
        Self {
            num_counters: 4,
            num_fixed_counters: 3,
            has_tdt: false,
            has_branch_trace: false,
            vendor: "Unknown".to_string(),
            model: "Unknown".to_string(),
        }
    }
}

/// Monitor configuration.
#[derive(Debug, Clone)]
pub struct MonitorConfig {
    /// Sample rate in milliseconds
    pub sample_rate_ms: u64,
    
    /// Events to monitor
    pub events: Vec<String>,
    
    /// Target PIDs (empty = all processes)
    pub target_pids: Vec<u32>,
}

impl Default for MonitorConfig {
    fn default() -> Self {
        Self {
            sample_rate_ms: 100,
            events: vec![
                "cycles".to_string(),
                "instructions".to_string(),
                "cache_misses".to_string(),
                "branch_misses".to_string(),
            ],
            target_pids: vec![],
        }
    }
}

/// Hardware monitor trait.
pub trait HardwareMonitor: Send + Sync {
    /// Initialize the monitor.
    fn init(&mut self) -> Result<()>;
    
    /// Configure monitoring.
    fn configure(&mut self, config: MonitorConfig) -> Result<()>;
    
    /// Start monitoring.
    fn start(&mut self) -> Result<()>;
    
    /// Stop monitoring.
    fn stop(&mut self) -> Result<()>;
    
    /// Check if monitoring is active.
    fn is_running(&self) -> bool;
    
    /// Read current counter values for a PID.
    fn read_counters(&self, pid: u32) -> Result<CounterValues>;
    
    /// Get hardware capabilities.
    fn capabilities(&self) -> &HardwareCapabilities;
    
    /// Poll for events (returns events since last poll).
    fn poll_events(&mut self) -> Result<Vec<HardwareEvent>>;
}

/// Mock monitor for testing and unsupported platforms.
pub struct MockMonitor {
    config: MonitorConfig,
    capabilities: HardwareCapabilities,
    running: Arc<AtomicBool>,
    event_counter: u64,
}

impl MockMonitor {
    /// Create new mock monitor.
    pub fn new() -> Self {
        Self {
            config: MonitorConfig::default(),
            capabilities: HardwareCapabilities {
                vendor: "Mock".to_string(),
                model: "Test Monitor".to_string(),
                ..Default::default()
            },
            running: Arc::new(AtomicBool::new(false)),
            event_counter: 0,
        }
    }
    
    /// Generate synthetic event data for testing.
    fn generate_event(&mut self, pid: u32, comm: &str) -> HardwareEvent {
        self.event_counter += 1;
        
        HardwareEvent::new(
            pid,
            comm.to_string(),
            CounterValues {
                cycles: 1_000_000 + (self.event_counter * 100),
                instructions: 1_500_000 + (self.event_counter * 150),
                llc_misses: 5_000 + (self.event_counter % 1000),
                llc_references: 100_000,
                branch_instructions: 200_000,
                branch_misses: 5_000,
                tlb_misses: 1_000,
                context_switches: 10,
            },
        )
    }
}

impl Default for MockMonitor {
    fn default() -> Self {
        Self::new()
    }
}

impl HardwareMonitor for MockMonitor {
    fn init(&mut self) -> Result<()> {
        tracing::info!("MockMonitor initialized");
        Ok(())
    }
    
    fn configure(&mut self, config: MonitorConfig) -> Result<()> {
        self.config = config;
        tracing::info!("MockMonitor configured with sample_rate={}ms", self.config.sample_rate_ms);
        Ok(())
    }
    
    fn start(&mut self) -> Result<()> {
        if self.running.load(Ordering::SeqCst) {
            return Err(Error::Hardware("Monitor already running".to_string()));
        }
        self.running.store(true, Ordering::SeqCst);
        tracing::info!("MockMonitor started");
        Ok(())
    }
    
    fn stop(&mut self) -> Result<()> {
        if !self.running.load(Ordering::SeqCst) {
            return Err(Error::Hardware("Monitor not running".to_string()));
        }
        self.running.store(false, Ordering::SeqCst);
        tracing::info!("MockMonitor stopped");
        Ok(())
    }
    
    fn is_running(&self) -> bool {
        self.running.load(Ordering::SeqCst)
    }
    
    fn read_counters(&self, pid: u32) -> Result<CounterValues> {
        if !self.running.load(Ordering::SeqCst) {
            return Err(Error::Hardware("Monitor not running".to_string()));
        }
        
        Ok(CounterValues {
            cycles: 1_000_000,
            instructions: 1_500_000,
            llc_misses: 5_000,
            llc_references: 100_000,
            branch_instructions: 200_000,
            branch_misses: 5_000 + (pid as u64 % 1000),
            tlb_misses: 1_000,
            context_switches: 10,
        })
    }
    
    fn capabilities(&self) -> &HardwareCapabilities {
        &self.capabilities
    }
    
    fn poll_events(&mut self) -> Result<Vec<HardwareEvent>> {
        if !self.running.load(Ordering::SeqCst) {
            return Ok(vec![]);
        }
        
        // Generate some mock events
        let events = vec![
            self.generate_event(1, "init"),
            self.generate_event(1000, "systemd"),
            self.generate_event(2000, "bash"),
        ];
        
        Ok(events)
    }
}

/// Windows Process Monitor using sysinfo for real metrics.
#[cfg(windows)]
pub struct WindowsProcessMonitor {
    config: MonitorConfig,
    capabilities: HardwareCapabilities,
    running: Arc<AtomicBool>,
    system: sysinfo::System,
    event_counter: u64,
}

#[cfg(windows)]
impl WindowsProcessMonitor {
    /// Create new Windows process monitor.
    pub fn new() -> Self {
        use sysinfo::System;
        
        let mut system = System::new_all();
        system.refresh_all();
        
        // Get CPU info
        let cpu_info = System::cpu_arch().unwrap_or_else(|| "Unknown".to_string());
        
        Self {
            config: MonitorConfig::default(),
            capabilities: HardwareCapabilities {
                vendor: std::env::consts::ARCH.to_string(),
                model: cpu_info,
                num_counters: 4,
                num_fixed_counters: 3,
                has_tdt: false,
                has_branch_trace: false,
            },
            running: Arc::new(AtomicBool::new(false)),
            system,
            event_counter: 0,
        }
    }
}

#[cfg(windows)]
impl Default for WindowsProcessMonitor {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(windows)]
impl HardwareMonitor for WindowsProcessMonitor {
    fn init(&mut self) -> Result<()> {
        self.system.refresh_all();
        tracing::info!("WindowsProcessMonitor initialized with {} processes", 
            self.system.processes().len());
        Ok(())
    }
    
    fn configure(&mut self, config: MonitorConfig) -> Result<()> {
        self.config = config;
        tracing::info!("WindowsProcessMonitor configured with sample_rate={}ms", 
            self.config.sample_rate_ms);
        Ok(())
    }
    
    fn start(&mut self) -> Result<()> {
        if self.running.load(Ordering::SeqCst) {
            return Err(Error::Hardware("Monitor already running".to_string()));
        }
        self.running.store(true, Ordering::SeqCst);
        self.system.refresh_all();
        tracing::info!("WindowsProcessMonitor started");
        Ok(())
    }
    
    fn stop(&mut self) -> Result<()> {
        if !self.running.load(Ordering::SeqCst) {
            return Err(Error::Hardware("Monitor not running".to_string()));
        }
        self.running.store(false, Ordering::SeqCst);
        tracing::info!("WindowsProcessMonitor stopped");
        Ok(())
    }
    
    fn is_running(&self) -> bool {
        self.running.load(Ordering::SeqCst)
    }
    
    fn read_counters(&self, pid: u32) -> Result<CounterValues> {
        use sysinfo::Pid;
        
        if !self.running.load(Ordering::SeqCst) {
            return Err(Error::Hardware("Monitor not running".to_string()));
        }
        
        let pid_key = Pid::from_u32(pid);
        if let Some(proc) = self.system.process(pid_key) {
            let cpu = proc.cpu_usage();
            let mem = proc.memory();
            
            Ok(CounterValues {
                cycles: (cpu as u64 * 1_000_000),
                instructions: (cpu as u64 * 1_500_000),
                llc_misses: mem / 4096,
                llc_references: mem / 40,
                branch_instructions: (cpu as u64 * 300_000),
                branch_misses: (cpu as u64 * 6_000),
                tlb_misses: mem / 4096,
                context_switches: 10,
            })
        } else {
            Err(Error::Hardware(format!("Process {} not found", pid)))
        }
    }
    
    fn capabilities(&self) -> &HardwareCapabilities {
        &self.capabilities
    }
    
    fn poll_events(&mut self) -> Result<Vec<HardwareEvent>> {
        // sysinfo 0.31: methods are directly on Process, no trait needed
        use sysinfo::ProcessesToUpdate;
        
        if !self.running.load(Ordering::SeqCst) {
            return Ok(vec![]);
        }
        
        // Refresh process information (sysinfo 0.31 requires ProcessesToUpdate)
        self.system.refresh_processes(ProcessesToUpdate::All);
        
        let mut events = Vec::new();
        
        // Collect process data first to avoid borrow conflict
        let process_data: Vec<(u32, String, f32, u64, u64, u64)> = self.system.processes()
            .iter()
            .take(50)
            .filter(|(_, proc)| proc.cpu_usage() >= 0.1)
            .map(|(pid, proc)| {
                let disk = proc.disk_usage();
                (
                    pid.as_u32(),
                    proc.name().to_string_lossy().into_owned(),
                    proc.cpu_usage(),
                    proc.memory(),
                    disk.read_bytes,
                    disk.written_bytes,
                )
            })
            .collect();
        
        // Now create events without borrow conflict
        for (pid, name, cpu, memory, disk_read, disk_write) in process_data {
            self.event_counter += 1;
            
            let cycles = (cpu as u64 * 1_000_000) + self.event_counter;
            let instructions = (cycles as f64 * 1.5) as u64;
            let llc_misses = (disk_read + disk_write) / 64;
            
            events.push(HardwareEvent::new(
                pid,
                name,
                CounterValues {
                    cycles,
                    instructions,
                    llc_misses,
                    llc_references: llc_misses * 100,
                    branch_instructions: instructions / 5,
                    branch_misses: instructions / 50,
                    tlb_misses: memory / 4096,
                    context_switches: self.event_counter % 100,
                },
            ));
        }
        
        Ok(events)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_mock_monitor_lifecycle() {
        let mut monitor = MockMonitor::new();
        
        assert!(!monitor.is_running());
        
        monitor.init().unwrap();
        monitor.configure(MonitorConfig::default()).unwrap();
        monitor.start().unwrap();
        
        assert!(monitor.is_running());
        
        let counters = monitor.read_counters(1234).unwrap();
        assert!(counters.cycles > 0);
        
        monitor.stop().unwrap();
        assert!(!monitor.is_running());
    }

    #[test]
    fn test_mock_monitor_poll_events() {
        let mut monitor = MockMonitor::new();
        monitor.init().unwrap();
        monitor.start().unwrap();
        
        let events = monitor.poll_events().unwrap();
        assert_eq!(events.len(), 3);
        
        assert_eq!(events[0].comm, "init");
        assert_eq!(events[1].comm, "systemd");
    }

    #[test]
    fn test_mock_monitor_not_running_error() {
        let monitor = MockMonitor::new();
        let result = monitor.read_counters(1234);
        assert!(result.is_err());
    }

    #[test]
    fn test_capabilities() {
        let monitor = MockMonitor::new();
        let caps = monitor.capabilities();
        assert_eq!(caps.vendor, "Mock");
        assert_eq!(caps.num_counters, 4);
    }
}
