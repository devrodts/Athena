//! Unified ML pipeline for threat detection.

use athena_core::{HardwareEvent, ThreatClass, ThreatInfo};
use crate::{
    Preprocessor, FeatureStats,
    Classifier, RandomForestClassifier, ClassificationResult,
    AnomalyDetector, IsolationForest,
    preprocess::OneRClassifier,
};

/// Pipeline configuration.
#[derive(Debug, Clone)]
pub struct PipelineConfig {
    /// Confidence threshold for threat classification
    pub confidence_threshold: f32,
    
    /// Anomaly score threshold
    pub anomaly_threshold: f32,
    
    /// Use OneR pre-filter
    pub use_prefilter: bool,
    
    /// Time window in ms
    pub time_window_ms: u64,
}

impl Default for PipelineConfig {
    fn default() -> Self {
        Self {
            confidence_threshold: 0.8,
            anomaly_threshold: -0.5,
            use_prefilter: true,
            time_window_ms: 100,
        }
    }
}

/// Unified ML pipeline.
pub struct MlPipeline {
    preprocessor: Preprocessor,
    prefilter: OneRClassifier,
    classifier: Box<dyn Classifier>,
    anomaly_detector: Box<dyn AnomalyDetector>,
    config: PipelineConfig,
    
    // Statistics
    events_processed: u64,
    threats_detected: u64,
    prefilter_passed: u64,
}

impl MlPipeline {
    /// Create new pipeline with default models.
    pub fn new(config: PipelineConfig) -> Self {
        Self {
            preprocessor: Preprocessor::new(
                FeatureStats::default(),
                config.time_window_ms,
            ),
            prefilter: OneRClassifier::new(),
            classifier: Box::new(RandomForestClassifier::pretrained()),
            anomaly_detector: Box::new(IsolationForest::pretrained()),
            config,
            events_processed: 0,
            threats_detected: 0,
            prefilter_passed: 0,
        }
    }
    
    /// Create with custom models.
    pub fn with_models(
        config: PipelineConfig,
        classifier: Box<dyn Classifier>,
        anomaly_detector: Box<dyn AnomalyDetector>,
    ) -> Self {
        Self {
            preprocessor: Preprocessor::new(
                FeatureStats::default(),
                config.time_window_ms,
            ),
            prefilter: OneRClassifier::new(),
            classifier,
            anomaly_detector,
            config,
            events_processed: 0,
            threats_detected: 0,
            prefilter_passed: 0,
        }
    }
    
    /// Process a hardware event and return threat info.
    pub fn process(&mut self, event: &HardwareEvent) -> ThreatInfo {
        self.events_processed += 1;
        
        // Step 1: Extract and normalize features
        let raw_features = self.preprocessor.extract_features(event);
        let features = self.preprocessor.normalize(&raw_features);
        
        // Step 2: Pre-filter with OneR (fast path for benign)
        if self.config.use_prefilter && !self.prefilter.is_suspicious(&features) {
            return ThreatInfo::benign();
        }
        self.prefilter_passed += 1;
        
        // Step 3: Full classification
        let class_result = self.classifier.predict(&features);
        
        // Step 4: Anomaly detection
        let anomaly_result = self.anomaly_detector.score(&features);
        
        // Step 5: Combine results
        let threat = self.combine_results(&class_result, anomaly_result.score);
        
        if threat.class.is_threat() {
            self.threats_detected += 1;
        }
        
        threat
    }
    
    /// Process raw feature values.
    pub fn process_features(&mut self, features: &[f32; 12]) -> ThreatInfo {
        self.events_processed += 1;
        
        // Normalize
        let normalized = self.preprocessor.normalize(features);
        
        // Pre-filter
        if self.config.use_prefilter && !self.prefilter.is_suspicious(&normalized) {
            return ThreatInfo::benign();
        }
        self.prefilter_passed += 1;
        
        // Classify
        let class_result = self.classifier.predict(&normalized);
        let anomaly_result = self.anomaly_detector.score(&normalized);
        
        let threat = self.combine_results(&class_result, anomaly_result.score);
        
        if threat.class.is_threat() {
            self.threats_detected += 1;
        }
        
        threat
    }
    
    /// Combine classification and anomaly results.
    fn combine_results(&self, class_result: &ClassificationResult, anomaly_score: f32) -> ThreatInfo {
        let class = class_result.class;
        let confidence = class_result.confidence;
        
        // Check for zero-day: benign classification but high anomaly
        let is_zero_day = class == ThreatClass::Benign 
            && anomaly_score < self.config.anomaly_threshold;
        
        if is_zero_day {
            return ThreatInfo {
                class: ThreatClass::Unknown,
                confidence: 0.7,
                anomaly_score,
                is_zero_day: true,
                description: "Potential zero-day threat detected via anomaly analysis".to_string(),
            };
        }
        
        ThreatInfo::new(class, confidence, anomaly_score)
    }
    
    /// Get pipeline statistics.
    pub fn stats(&self) -> PipelineStats {
        PipelineStats {
            events_processed: self.events_processed,
            threats_detected: self.threats_detected,
            prefilter_passed: self.prefilter_passed,
            prefilter_ratio: if self.events_processed > 0 {
                self.prefilter_passed as f32 / self.events_processed as f32
            } else {
                0.0
            },
        }
    }
    
    /// Reset statistics.
    pub fn reset_stats(&mut self) {
        self.events_processed = 0;
        self.threats_detected = 0;
        self.prefilter_passed = 0;
    }
}

/// Pipeline statistics.
#[derive(Debug, Clone)]
pub struct PipelineStats {
    pub events_processed: u64,
    pub threats_detected: u64,
    pub prefilter_passed: u64,
    pub prefilter_ratio: f32,
}

impl Default for MlPipeline {
    fn default() -> Self {
        Self::new(PipelineConfig::default())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use athena_core::CounterValues;

    fn create_benign_event() -> HardwareEvent {
        HardwareEvent::new(
            1000,
            "firefox".to_string(),
            CounterValues {
                cycles: 1_000_000,
                instructions: 1_500_000,
                llc_misses: 5_000,
                llc_references: 100_000,
                branch_instructions: 200_000,
                branch_misses: 5_000,
                tlb_misses: 1_000,
                context_switches: 10,
            },
        )
    }

    fn create_suspicious_event() -> HardwareEvent {
        HardwareEvent::new(
            666,
            "cryptolocker".to_string(),
            CounterValues {
                cycles: 500_000,
                instructions: 1_000_000,
                llc_misses: 500_000, // Very high!
                llc_references: 600_000,
                branch_instructions: 100_000,
                branch_misses: 20_000,
                tlb_misses: 50_000,
                context_switches: 5,
            },
        )
    }

    #[test]
    fn test_pipeline_benign() {
        let mut pipeline = MlPipeline::default();
        let event = create_benign_event();
        
        let threat = pipeline.process(&event);
        
        // Should be benign or low confidence threat
        if threat.class.is_threat() {
            assert!(threat.confidence < 0.8);
        }
    }

    #[test]
    fn test_pipeline_suspicious() {
        let mut pipeline = MlPipeline::default();
        let event = create_suspicious_event();
        
        let threat = pipeline.process(&event);
        
        // High MPKI should trigger suspicion
        println!("Detected: {:?} with confidence {}", threat.class, threat.confidence);
    }

    #[test]
    fn test_pipeline_stats() {
        let mut pipeline = MlPipeline::default();
        
        for _ in 0..10 {
            pipeline.process(&create_benign_event());
        }
        
        let stats = pipeline.stats();
        assert_eq!(stats.events_processed, 10);
    }

    #[test]
    fn test_pipeline_prefilter_bypass() {
        let config = PipelineConfig {
            use_prefilter: false,
            ..Default::default()
        };
        let mut pipeline = MlPipeline::new(config);
        
        pipeline.process(&create_benign_event());
        
        // Without prefilter, all events go through
        let stats = pipeline.stats();
        assert_eq!(stats.prefilter_passed, 1);
    }
}
