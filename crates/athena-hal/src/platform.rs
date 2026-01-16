//! Platform detection for ATHENA.

/// Supported platforms.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Platform {
    LinuxX86Intel,
    LinuxX86Amd,
    WindowsX86Intel,
    WindowsX86Amd,
    MacOSArm,
    Unknown,
}

impl Platform {
    /// Detect the current platform.
    pub fn detect() -> Self {
        #[cfg(target_os = "linux")]
        {
            Self::detect_linux()
        }
        
        #[cfg(target_os = "windows")]
        {
            Self::detect_windows()
        }
        
        #[cfg(target_os = "macos")]
        {
            Self::detect_macos()
        }
        
        #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
        {
            Platform::Unknown
        }
    }
    
    #[cfg(target_os = "linux")]
    fn detect_linux() -> Self {
        // Try to detect CPU vendor
        if let Ok(cpuinfo) = std::fs::read_to_string("/proc/cpuinfo") {
            if cpuinfo.contains("GenuineIntel") {
                return Platform::LinuxX86Intel;
            } else if cpuinfo.contains("AuthenticAMD") {
                return Platform::LinuxX86Amd;
            }
        }
        Platform::Unknown
    }
    
    #[cfg(target_os = "windows")]
    fn detect_windows() -> Self {
        // Default to Intel on Windows for now
        // TODO: Use CPUID instruction to detect
        Platform::WindowsX86Intel
    }
    
    #[cfg(target_os = "macos")]
    fn detect_macos() -> Self {
        #[cfg(target_arch = "aarch64")]
        {
            Platform::MacOSArm
        }
        
        #[cfg(not(target_arch = "aarch64"))]
        {
            Platform::Unknown
        }
    }
    
    /// Check if this is a Linux platform.
    pub fn is_linux(&self) -> bool {
        matches!(self, Platform::LinuxX86Intel | Platform::LinuxX86Amd)
    }
    
    /// Check if this is a Windows platform.
    pub fn is_windows(&self) -> bool {
        matches!(self, Platform::WindowsX86Intel | Platform::WindowsX86Amd)
    }
    
    /// Check if this is a macOS platform.
    pub fn is_macos(&self) -> bool {
        matches!(self, Platform::MacOSArm)
    }
    
    /// Check if this platform supports eBPF.
    pub fn supports_ebpf(&self) -> bool {
        self.is_linux()
    }
    
    /// Check if this platform supports ETW.
    pub fn supports_etw(&self) -> bool {
        self.is_windows()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_platform_properties() {
        let linux = Platform::LinuxX86Intel;
        assert!(linux.is_linux());
        assert!(!linux.is_windows());
        assert!(linux.supports_ebpf());
        
        let windows = Platform::WindowsX86Intel;
        assert!(windows.is_windows());
        assert!(windows.supports_etw());
    }

    #[test]
    fn test_platform_detect() {
        let platform = Platform::detect();
        // Just make sure it doesn't panic
        let _ = format!("{:?}", platform);
    }
}
