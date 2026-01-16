//! # ATHENA Hardware Abstraction Layer
//!
//! Provides a unified interface to hardware performance counters
//! across different CPU architectures (Intel, AMD, ARM).

pub mod monitor;
pub mod platform;

pub use monitor::{HardwareMonitor, HardwareCapabilities, MonitorConfig};
pub use platform::Platform;

use athena_core::Result;

/// Create appropriate hardware monitor for current platform.
pub fn create_monitor() -> Result<Box<dyn HardwareMonitor>> {
    let platform = Platform::detect();
    tracing::info!("Detected platform: {:?}", platform);
    
    match platform {
        Platform::LinuxX86Intel | Platform::LinuxX86Amd => {
            // Linux: Use mock for now (perf_event_open requires root)
            Ok(Box::new(monitor::MockMonitor::new()))
        }
        #[cfg(windows)]
        Platform::WindowsX86Intel | Platform::WindowsX86Amd => {
            // Windows: Use real process monitor with sysinfo
            tracing::info!("Using real WindowsProcessMonitor");
            Ok(Box::new(monitor::WindowsProcessMonitor::new()))
        }
        #[cfg(not(windows))]
        Platform::WindowsX86Intel | Platform::WindowsX86Amd => {
            Ok(Box::new(monitor::MockMonitor::new()))
        }
        Platform::MacOSArm => {
            Ok(Box::new(monitor::MockMonitor::new()))
        }
        Platform::Unknown => {
            tracing::warn!("Unknown platform, using mock monitor");
            Ok(Box::new(monitor::MockMonitor::new()))
        }
    }
}
