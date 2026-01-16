//! Hardware event types for ATHENA.

use serde::{Deserialize, Serialize};

/// Raw hardware event data from PMU.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HardwareEvent {
    /// Timestamp in nanoseconds
    pub timestamp: u64,
    
    /// Process ID
    pub pid: u32,
    
    /// Thread group ID
    pub tgid: u32,
    
    /// CPU core ID
    pub cpu: u32,
    
    /// Process name (comm)
    pub comm: String,
    
    /// Counter values
    pub counters: CounterValues,
}

/// Hardware performance counter values.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
pub struct CounterValues {
    /// CPU cycles
    pub cycles: u64,
    
    /// Instructions retired
    pub instructions: u64,
    
    /// LLC (Last Level Cache) misses
    pub llc_misses: u64,
    
    /// LLC references
    pub llc_references: u64,
    
    /// Branch instructions
    pub branch_instructions: u64,
    
    /// Branch mispredictions
    pub branch_misses: u64,
    
    /// TLB misses
    pub tlb_misses: u64,
    
    /// Context switches
    pub context_switches: u64,
}

/// Derived features from counter values.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
pub struct DerivedFeatures {
    /// Instructions per cycle
    pub ipc: f32,
    
    /// Misses per kilo instructions
    pub mpki: f32,
    
    /// Branch miss rate (percentage)
    pub branch_miss_rate: f32,
    
    /// TLB miss rate (percentage)
    pub tlb_miss_rate: f32,
    
    /// LLC hit rate (percentage)
    pub llc_hit_rate: f32,
    
    /// Context switches per second
    pub context_switch_rate: f32,
}

impl CounterValues {
    /// Calculate derived features from raw counter values.
    pub fn derive_features(&self, time_window_ms: u64) -> DerivedFeatures {
        let instructions = self.instructions.max(1) as f32;
        let cycles = self.cycles.max(1) as f32;
        let branches = self.branch_instructions.max(1) as f32;
        let llc_refs = self.llc_references.max(1) as f32;
        let time_sec = (time_window_ms as f32) / 1000.0;
        
        DerivedFeatures {
            ipc: instructions / cycles,
            mpki: (self.llc_misses as f32 * 1000.0) / instructions,
            branch_miss_rate: (self.branch_misses as f32 / branches) * 100.0,
            tlb_miss_rate: (self.tlb_misses as f32 / instructions) * 100.0,
            llc_hit_rate: ((llc_refs - self.llc_misses as f32) / llc_refs) * 100.0,
            context_switch_rate: self.context_switches as f32 / time_sec.max(0.001),
        }
    }
    
    /// Convert to feature vector for ML.
    pub fn to_feature_vector(&self, time_window_ms: u64) -> [f32; 12] {
        let derived = self.derive_features(time_window_ms);
        
        [
            self.cycles as f32,
            self.instructions as f32,
            derived.ipc,
            self.llc_misses as f32,
            self.llc_references as f32,
            derived.mpki,
            self.branch_instructions as f32,
            self.branch_misses as f32,
            derived.branch_miss_rate,
            self.tlb_misses as f32,
            self.context_switches as f32,
            time_window_ms as f32,
        ]
    }
}

impl HardwareEvent {
    /// Create a new hardware event.
    pub fn new(pid: u32, comm: String, counters: CounterValues) -> Self {
        Self {
            timestamp: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos() as u64,
            pid,
            tgid: pid,
            cpu: 0,
            comm,
            counters,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_derive_features() {
        let counters = CounterValues {
            cycles: 1_000_000,
            instructions: 1_500_000,
            llc_misses: 15_000,
            llc_references: 100_000,
            branch_instructions: 200_000,
            branch_misses: 10_000,
            tlb_misses: 5_000,
            context_switches: 100,
        };
        
        let features = counters.derive_features(100);
        
        assert!((features.ipc - 1.5).abs() < 0.01);
        assert!((features.mpki - 10.0).abs() < 0.01);
        assert!((features.branch_miss_rate - 5.0).abs() < 0.01);
    }

    #[test]
    fn test_feature_vector() {
        let counters = CounterValues {
            cycles: 1_000_000,
            instructions: 1_500_000,
            ..Default::default()
        };
        
        let features = counters.to_feature_vector(100);
        
        assert_eq!(features[0], 1_000_000.0);
        assert_eq!(features[1], 1_500_000.0);
        assert_eq!(features.len(), 12);
    }

    #[test]
    fn test_hardware_event_new() {
        let counters = CounterValues::default();
        let event = HardwareEvent::new(1234, "test".to_string(), counters);
        
        assert_eq!(event.pid, 1234);
        assert_eq!(event.comm, "test");
    }
}
