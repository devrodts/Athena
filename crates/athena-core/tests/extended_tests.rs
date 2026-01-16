//! Extended unit tests for athena-core.

use athena_core::*;

#[cfg(test)]
mod extended_error_tests {
    use super::*;

    #[test]
    fn test_all_error_variants() {
        let errors = vec![
            Error::Config("test".into()),
            Error::Hardware("test".into()),
            Error::Inference("test".into()),
            Error::Collector("test".into()),
            Error::Response("test".into()),
            Error::ProcessNotFound(123),
            Error::PermissionDenied("test".into()),
            Error::Quarantine("test".into()),
            Error::Internal("test".into()),
        ];
        
        for err in errors {
            // All errors should have meaningful messages
            assert!(!err.to_string().is_empty());
        }
    }
    
    #[test]
    fn test_error_debug() {
        let err = Error::ProcessNotFound(99999);
        let debug = format!("{:?}", err);
        assert!(debug.contains("99999"));
    }
}

#[cfg(test)]
mod extended_config_tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn test_config_defaults() {
        let config = Config::default();
        
        // Default values
        assert_eq!(config.collector.sample_rate_ms, 100);
        assert_eq!(config.collector.buffer_size_kb, 256);
        assert_eq!(config.ml.confidence_threshold, 0.8);
        assert_eq!(config.ml.anomaly_threshold, -0.5);
        assert!(config.response.auto_terminate);
        assert!(config.response.auto_quarantine);
        assert_eq!(config.quarantine.retention_days, 90);
    }
    
    #[test]
    fn test_config_custom_values() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("custom.toml");
        
        let custom_config = r#"
[collector]
sample_rate_ms = 50
buffer_size_kb = 512

[ml]
model_path = "custom.onnx"
confidence_threshold = 0.9
anomaly_threshold = -0.7

[response]
auto_terminate = false
auto_quarantine = true
auto_response_threshold = 0.99

[quarantine]
path = "/custom/quarantine"
retention_days = 30
max_size_gb = 10

[logging]
level = "debug"
max_size_mb = 50
"#;
        
        std::fs::write(&path, custom_config).unwrap();
        
        let loaded = Config::load(&path).unwrap();
        
        assert_eq!(loaded.collector.sample_rate_ms, 50);
        assert_eq!(loaded.ml.confidence_threshold, 0.9);
        assert!(!loaded.response.auto_terminate);
        assert_eq!(loaded.quarantine.retention_days, 30);
    }
    
    #[test]
    fn test_config_invalid_toml() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("invalid.toml");
        
        std::fs::write(&path, "this is not valid toml [[[").unwrap();
        
        let result = Config::load(&path);
        assert!(result.is_err());
    }
}

#[cfg(test)]
mod extended_event_tests {
    use super::*;

    #[test]
    fn test_counter_values_default() {
        let counters = CounterValues::default();
        
        assert_eq!(counters.cycles, 0);
        assert_eq!(counters.instructions, 0);
        assert_eq!(counters.llc_misses, 0);
    }
    
    #[test]
    fn test_derived_features_edge_cases() {
        // Zero values
        let zero = CounterValues::default();
        let features = zero.derive_features(100);
        
        // Should not panic, and return sensible defaults
        assert!(features.ipc >= 0.0);
        assert!(features.mpki >= 0.0);
    }
    
    #[test]
    fn test_feature_vector_length() {
        let counters = CounterValues::default();
        let features = counters.to_feature_vector(100);
        
        assert_eq!(features.len(), 12);
    }
    
    #[test]
    fn test_hardware_event_creation() {
        let event = HardwareEvent::new(
            1234,
            "test_process".to_string(),
            CounterValues::default(),
        );
        
        assert_eq!(event.pid, 1234);
        assert_eq!(event.tgid, 1234);
        assert_eq!(event.comm, "test_process");
        assert!(event.timestamp > 0);
    }
}

#[cfg(test)]
mod extended_threat_tests {
    use super::*;

    #[test]
    fn test_threat_class_all_variants() {
        let classes = [
            ThreatClass::Benign,
            ThreatClass::Ransomware,
            ThreatClass::Cryptominer,
            ThreatClass::Spyware,
            ThreatClass::Rootkit,
            ThreatClass::Trojan,
            ThreatClass::Worm,
            ThreatClass::Unknown,
        ];
        
        for (i, class) in classes.iter().enumerate() {
            assert_eq!(ThreatClass::from_class_id(i), *class);
        }
    }
    
    #[test]
    fn test_threat_class_display() {
        assert_eq!(ThreatClass::Ransomware.to_string(), "ransomware");
        assert_eq!(ThreatClass::Benign.to_string(), "benign");
    }
    
    #[test]
    fn test_threat_info_zero_day() {
        let zero_day = ThreatInfo::new(ThreatClass::Unknown, 0.7, -0.8);
        assert!(zero_day.is_zero_day);
        
        let not_zero_day = ThreatInfo::new(ThreatClass::Unknown, 0.7, -0.3);
        assert!(!not_zero_day.is_zero_day);
    }
    
    #[test]
    fn test_verdict_creation() {
        let threat = ThreatInfo::new(ThreatClass::Ransomware, 0.95, -0.5);
        let verdict = Verdict::new(
            1234,
            "malware.exe".to_string(),
            threat,
            ResponseAction::terminate(1234),
        );
        
        assert_eq!(verdict.pid, 1234);
        assert!(verdict.is_threat());
        assert!(verdict.requires_action);
    }
}

#[cfg(test)]
mod extended_response_tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn test_response_level_comparison() {
        assert!(ResponseLevel::Quarantine > ResponseLevel::Terminate);
        assert!(ResponseLevel::Terminate > ResponseLevel::Alert);
        assert!(ResponseLevel::Alert > ResponseLevel::None);
    }
    
    #[test]
    fn test_response_action_builders() {
        let term = ResponseAction::terminate(1234);
        assert!(matches!(term, ResponseAction::Terminate { pid: 1234 }));
        
        let susp = ResponseAction::suspend(5678);
        assert!(matches!(susp, ResponseAction::Suspend { pid: 5678 }));
        
        let quar = ResponseAction::quarantine(
            PathBuf::from("/test"),
            "ransomware"
        );
        assert!(matches!(quar, ResponseAction::Quarantine { .. }));
    }
    
    #[test]
    fn test_combined_action() {
        let combined = ResponseAction::terminate_and_quarantine(
            1234,
            PathBuf::from("/test"),
            "ransomware"
        );
        
        if let ResponseAction::Combined(actions) = combined {
            assert_eq!(actions.len(), 2);
        } else {
            panic!("Expected Combined action");
        }
    }
    
    #[test]
    fn test_determine_response_all_classes() {
        use response::determine_response;
        
        let classes = [
            ThreatClass::Benign,
            ThreatClass::Ransomware,
            ThreatClass::Cryptominer,
            ThreatClass::Spyware,
            ThreatClass::Rootkit,
            ThreatClass::Trojan,
            ThreatClass::Worm,
            ThreatClass::Unknown,
        ];
        
        for class in &classes {
            // High confidence
            let _ = determine_response(1234, *class, 0.99, None);
            
            // Medium confidence
            let _ = determine_response(1234, *class, 0.75, None);
            
            // Low confidence
            let _ = determine_response(1234, *class, 0.5, None);
        }
    }
}
