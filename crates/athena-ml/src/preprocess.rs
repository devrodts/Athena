//! Feature preprocessing for ML pipeline.

use athena_core::{CounterValues, HardwareEvent, event::DerivedFeatures};
use serde::{Deserialize, Serialize};

/// Feature statistics for normalization.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FeatureStats {
    /// Mean values for each feature
    pub mean: [f32; 12],
    
    /// Standard deviation for each feature
    pub std: [f32; 12],
}

impl Default for FeatureStats {
    fn default() -> Self {
        // Default stats based on typical benign workloads
        Self {
            mean: [
                1_000_000.0,  // cycles
                1_500_000.0,  // instructions
                1.5,          // ipc
                5_000.0,      // llc_misses
                100_000.0,    // llc_references
                3.33,         // mpki
                200_000.0,    // branch_instructions
                5_000.0,      // branch_misses
                2.5,          // branch_miss_rate
                1_000.0,      // tlb_misses
                10.0,         // context_switches
                100.0,        // time_window
            ],
            std: [
                500_000.0,    // cycles
                750_000.0,    // instructions
                0.5,          // ipc
                10_000.0,     // llc_misses
                50_000.0,     // llc_references
                5.0,          // mpki
                100_000.0,    // branch_instructions
                3_000.0,      // branch_misses
                2.0,          // branch_miss_rate
                2_000.0,      // tlb_misses
                20.0,         // context_switches
                50.0,         // time_window
            ],
        }
    }
}

/// Feature preprocessor for ML input.
#[derive(Debug, Clone)]
pub struct Preprocessor {
    stats: FeatureStats,
    time_window_ms: u64,
}

impl Preprocessor {
    /// Create new preprocessor with given statistics.
    pub fn new(stats: FeatureStats, time_window_ms: u64) -> Self {
        Self { stats, time_window_ms }
    }
    
    /// Create preprocessor with default statistics.
    pub fn with_defaults() -> Self {
        Self::new(FeatureStats::default(), 100)
    }
    
    /// Extract raw features from hardware event.
    pub fn extract_features(&self, event: &HardwareEvent) -> [f32; 12] {
        event.counters.to_feature_vector(self.time_window_ms)
    }
    
    /// Extract raw features from counter values.
    pub fn extract_from_counters(&self, counters: &CounterValues) -> [f32; 12] {
        counters.to_feature_vector(self.time_window_ms)
    }
    
    /// Normalize features using z-score.
    pub fn normalize(&self, features: &[f32; 12]) -> [f32; 12] {
        let mut normalized = [0.0f32; 12];
        
        for i in 0..12 {
            let std = self.stats.std[i].max(1e-10); // Avoid division by zero
            normalized[i] = (features[i] - self.stats.mean[i]) / std;
        }
        
        normalized
    }
    
    /// Process hardware event to normalized feature vector.
    pub fn process(&self, event: &HardwareEvent) -> [f32; 12] {
        let raw = self.extract_features(event);
        self.normalize(&raw)
    }
    
    /// Process counter values to normalized feature vector.
    pub fn process_counters(&self, counters: &CounterValues) -> [f32; 12] {
        let raw = self.extract_from_counters(counters);
        self.normalize(&raw)
    }
    
    /// Get derived features from event.
    pub fn get_derived(&self, event: &HardwareEvent) -> DerivedFeatures {
        event.counters.derive_features(self.time_window_ms)
    }
    
    /// Update statistics from training data.
    pub fn fit(&mut self, samples: &[[f32; 12]]) {
        if samples.is_empty() {
            return;
        }
        
        let n = samples.len() as f32;
        
        // Calculate mean
        let mut sum = [0.0f32; 12];
        for sample in samples {
            for i in 0..12 {
                sum[i] += sample[i];
            }
        }
        for i in 0..12 {
            self.stats.mean[i] = sum[i] / n;
        }
        
        // Calculate std
        let mut var = [0.0f32; 12];
        for sample in samples {
            for i in 0..12 {
                let diff = sample[i] - self.stats.mean[i];
                var[i] += diff * diff;
            }
        }
        for i in 0..12 {
            self.stats.std[i] = (var[i] / n).sqrt().max(1e-10);
        }
    }
}

impl Default for Preprocessor {
    fn default() -> Self {
        Self::with_defaults()
    }
}

/// OneR fast classifier for pre-filtering.
#[derive(Debug, Clone)]
pub struct OneRClassifier {
    /// Feature index to use (default: MPKI at index 5)
    feature_index: usize,
    
    /// Threshold value
    threshold: f32,
}

impl OneRClassifier {
    /// Create with default settings (MPKI > 15).
    pub fn new() -> Self {
        Self {
            feature_index: 5, // MPKI
            threshold: 2.4,   // Normalized value for MPKI > 15
        }
    }
    
    /// Create with custom settings.
    pub fn with_settings(feature_index: usize, threshold: f32) -> Self {
        Self { feature_index, threshold }
    }
    
    /// Quick check if sample is suspicious.
    pub fn is_suspicious(&self, features: &[f32; 12]) -> bool {
        features[self.feature_index] > self.threshold
    }
}

impl Default for OneRClassifier {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_preprocessor_normalize() {
        let preprocessor = Preprocessor::with_defaults();
        
        let features = [
            1_500_000.0, // cycles (mean + 1 std)
            2_250_000.0, // instructions (mean + 1 std)
            2.0,         // ipc
            15_000.0,    // llc_misses
            150_000.0,   // llc_references
            8.33,        // mpki
            300_000.0,   // branch_instructions
            8_000.0,     // branch_misses
            4.5,         // branch_miss_rate
            3_000.0,     // tlb_misses
            30.0,        // context_switches
            150.0,       // time_window
        ];
        
        let normalized = preprocessor.normalize(&features);
        
        // Cycles should be ~1.0 (one std above mean)
        assert!((normalized[0] - 1.0).abs() < 0.01);
    }

    #[test]
    fn test_preprocessor_fit() {
        let mut preprocessor = Preprocessor::with_defaults();
        
        let samples = vec![
            [100.0; 12],
            [200.0; 12],
            [300.0; 12],
        ];
        
        preprocessor.fit(&samples);
        
        // Mean should be 200
        assert!((preprocessor.stats.mean[0] - 200.0).abs() < 0.01);
    }

    #[test]
    fn test_oner_classifier() {
        let classifier = OneRClassifier::new();
        
        let normal = [0.0; 12];
        assert!(!classifier.is_suspicious(&normal));
        
        let mut suspicious = [0.0; 12];
        suspicious[5] = 3.0; // High MPKI
        assert!(classifier.is_suspicious(&suspicious));
    }
}
