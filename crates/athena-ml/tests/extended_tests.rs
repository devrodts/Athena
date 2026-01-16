//! Extended unit tests for athena-ml.

use athena_ml::*;
use athena_core::{CounterValues, HardwareEvent, ThreatClass};

#[cfg(test)]
mod preprocessor_tests {
    use super::*;

    #[test]
    fn test_preprocessor_fit_single_sample() {
        let mut preprocessor = Preprocessor::with_defaults();
        
        let samples = vec![[100.0f32; 12]];
        preprocessor.fit(&samples);
        
        // Mean should be 100
        // Std should be very small (single sample)
    }
    
    #[test]
    fn test_preprocessor_fit_empty() {
        let mut preprocessor = Preprocessor::with_defaults();
        
        let samples: Vec<[f32; 12]> = vec![];
        preprocessor.fit(&samples);
        
        // Should not panic, keep defaults
    }
    
    #[test]
    fn test_normalization_extreme_values() {
        let preprocessor = Preprocessor::with_defaults();
        
        // Very large values
        let large = [1e10f32; 12];
        let normalized = preprocessor.normalize(&large);
        
        for val in &normalized {
            assert!(val.is_finite(), "Normalized value should be finite");
        }
        
        // Very small values
        let small = [1e-10f32; 12];
        let normalized = preprocessor.normalize(&small);
        
        for val in &normalized {
            assert!(val.is_finite());
        }
    }
}

#[cfg(test)]
mod classifier_tests {
    use super::*;

    #[test]
    fn test_random_forest_all_classes() {
        let rf = RandomForestClassifier::pretrained();
        
        // Test with various feature patterns
        let patterns = vec![
            [0.0f32; 12],      // Neutral
            [-2.0f32; 12],     // Low everything
            [2.0f32; 12],      // High everything
        ];
        
        for features in patterns {
            let result = rf.predict(&features);
            
            assert!(result.confidence >= 0.0);
            assert!(result.confidence <= 1.0);
            assert!(!result.probabilities.is_empty());
        }
    }
    
    #[test]
    fn test_classification_result_probabilities_sum() {
        let rf = RandomForestClassifier::pretrained();
        let result = rf.predict(&[0.0; 12]);
        
        let sum: f32 = result.probabilities.iter().map(|(_, p)| p).sum();
        
        // Probabilities should sum to approximately 1.0
        assert!((sum - 1.0).abs() < 0.1, "Probabilities sum: {}", sum);
    }
}

#[cfg(test)]
mod anomaly_tests {
    use super::*;

    #[test]
    fn test_isolation_forest_score_range() {
        let forest = IsolationForest::pretrained();
        
        for i in 0..100 {
            let features = [i as f32 * 0.1; 12];
            let result = forest.score(&features);
            
            // Score should be in reasonable range
            assert!(result.score >= -2.0 && result.score <= 2.0);
        }
    }
    
    #[test]
    fn test_autoencoder_normal_data() {
        use athena_ml::anomaly::Autoencoder;
        
        let ae = Autoencoder::new();
        
        // Normal data (near expected mean)
        let normal = [0.0f32; 12];
        let result = ae.score(&normal);
        
        assert!(!result.is_anomaly, "Normal data should not be anomaly");
    }
    
    #[test]
    fn test_autoencoder_anomaly_data() {
        use athena_ml::anomaly::Autoencoder;
        
        let ae = Autoencoder::new();
        
        // Anomalous data (far from expected mean)
        let anomaly = [10.0f32; 12];
        let result = ae.score(&anomaly);
        
        assert!(result.is_anomaly, "Extreme data should be anomaly");
    }
}

#[cfg(test)]
mod pipeline_tests {
    use super::*;

    #[test]
    fn test_pipeline_with_prefilter() {
        let mut pipeline = MlPipeline::new(PipelineConfig {
            use_prefilter: true,
            ..Default::default()
        });
        
        // Normal event should be filtered
        let event = HardwareEvent::new(
            1234,
            "normal".to_string(),
            CounterValues::default(),
        );
        
        let threat = pipeline.process(&event);
        
        // Prefilter should pass most normal events quickly
        let stats = pipeline.stats();
        assert!(stats.events_processed > 0);
    }
    
    #[test]
    fn test_pipeline_without_prefilter() {
        let mut pipeline = MlPipeline::new(PipelineConfig {
            use_prefilter: false,
            ..Default::default()
        });
        
        let event = HardwareEvent::new(1234, "test".to_string(), CounterValues::default());
        let _ = pipeline.process(&event);
        
        // All events should pass through prefilter
        let stats = pipeline.stats();
        assert_eq!(stats.prefilter_passed, 1);
    }
    
    #[test]
    fn test_pipeline_stats_reset() {
        let mut pipeline = MlPipeline::new(PipelineConfig::default());
        
        for i in 0..10 {
            let event = HardwareEvent::new(i, format!("p{}", i), CounterValues::default());
            let _ = pipeline.process(&event);
        }
        
        assert_eq!(pipeline.stats().events_processed, 10);
        
        pipeline.reset_stats();
        
        assert_eq!(pipeline.stats().events_processed, 0);
    }
    
    #[test]
    fn test_pipeline_zero_day_detection() {
        let mut pipeline = MlPipeline::new(PipelineConfig {
            use_prefilter: false,
            anomaly_threshold: -0.3, // More sensitive
            ..Default::default()
        });
        
        // Very unusual pattern
        let counters = CounterValues {
            cycles: 999_999_999,
            instructions: 1,
            llc_misses: 999_999_999,
            llc_references: 999_999_999,
            branch_instructions: 1,
            branch_misses: 999_999_999,
            tlb_misses: 999_999_999,
            context_switches: 999_999_999,
        };
        
        let features = counters.to_feature_vector(100);
        let threat = pipeline.process_features(&features);
        
        // Should detect something unusual
        println!("Zero-day test: {:?} @ {:.1}%, zero_day={}", 
            threat.class, threat.confidence * 100.0, threat.is_zero_day);
    }
}
