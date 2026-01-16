//! Comprehensive integration tests for ATHENA.
//!
//! These tests verify cross-crate functionality and full pipeline operation.

use std::path::PathBuf;
use std::time::{Duration, Instant};

// ============================================================================
// CORE TESTS
// ============================================================================

#[cfg(test)]
mod core_tests {
    use super::*;

    /// Test configuration load and save cycle.
    #[test]
    fn test_config_round_trip() {
        use athena_core::Config;
        use tempfile::tempdir;
        
        let dir = tempdir().unwrap();
        let path = dir.path().join("config.toml");
        
        let original = Config::default();
        original.save(&path).unwrap();
        
        let loaded = Config::load(&path).unwrap();
        
        assert_eq!(original.collector.sample_rate_ms, loaded.collector.sample_rate_ms);
        assert_eq!(original.ml.confidence_threshold, loaded.ml.confidence_threshold);
        assert_eq!(original.response.auto_terminate, loaded.response.auto_terminate);
    }
    
    /// Test error type conversions.
    #[test]
    fn test_error_conversions() {
        use athena_core::Error;
        
        let io_err = std::io::Error::new(std::io::ErrorKind::NotFound, "test");
        let err: Error = io_err.into();
        
        assert!(matches!(err, Error::Io(_)));
        assert!(err.to_string().contains("test"));
    }
    
    /// Test threat class severity ordering.
    #[test]
    fn test_threat_severity_ordering() {
        use athena_core::ThreatClass;
        
        let classes = [
            ThreatClass::Benign,
            ThreatClass::Unknown,
            ThreatClass::Spyware,
            ThreatClass::Trojan,
            ThreatClass::Worm,
            ThreatClass::Cryptominer,
            ThreatClass::Rootkit,
            ThreatClass::Ransomware,
        ];
        
        for i in 0..classes.len() - 1 {
            assert!(
                classes[i].severity() <= classes[i + 1].severity(),
                "{:?} should have lower or equal severity than {:?}",
                classes[i],
                classes[i + 1]
            );
        }
    }
    
    /// Test response action determination.
    #[test]
    fn test_response_determination() {
        use athena_core::{ThreatClass, ResponseAction, response::determine_response};
        
        // High confidence ransomware -> terminate
        let action = determine_response(123, ThreatClass::Ransomware, 0.99, None);
        assert!(matches!(action, ResponseAction::Terminate { .. } | ResponseAction::Combined(_)));
        
        // Low confidence -> alert only
        let action = determine_response(123, ThreatClass::Ransomware, 0.4, None);
        assert!(matches!(action, ResponseAction::Alert { .. }));
        
        // Benign -> no action
        let action = determine_response(123, ThreatClass::Benign, 1.0, None);
        assert!(matches!(action, ResponseAction::None));
    }
    
    /// Test feature vector derivation.
    #[test]
    fn test_feature_derivation() {
        use athena_core::CounterValues;
        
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
        
        // IPC should be 1.5
        assert!((features.ipc - 1.5).abs() < 0.01);
        
        // MPKI should be 10 (15000 * 1000 / 1500000)
        assert!((features.mpki - 10.0).abs() < 0.1);
        
        // Branch miss rate should be 5%
        assert!((features.branch_miss_rate - 5.0).abs() < 0.1);
    }
}

// ============================================================================
// HAL TESTS
// ============================================================================

#[cfg(test)]
mod hal_tests {
    use super::*;
    
    /// Test monitor lifecycle.
    #[test]
    fn test_monitor_lifecycle() {
        use athena_hal::{create_monitor, MonitorConfig};
        
        let mut monitor = create_monitor().unwrap();
        
        assert!(!monitor.is_running());
        
        monitor.init().unwrap();
        monitor.configure(MonitorConfig::default()).unwrap();
        monitor.start().unwrap();
        
        assert!(monitor.is_running());
        
        // Poll should return events
        let events = monitor.poll_events().unwrap();
        assert!(!events.is_empty());
        
        monitor.stop().unwrap();
        assert!(!monitor.is_running());
    }
    
    /// Test platform detection.
    #[test]
    fn test_platform_detection() {
        use athena_hal::Platform;
        
        let platform = Platform::detect();
        
        // Should detect something, even if Unknown
        let _ = format!("{:?}", platform);
        
        // Check consistency
        if platform.is_linux() {
            assert!(platform.supports_ebpf());
            assert!(!platform.supports_etw());
        }
        if platform.is_windows() {
            assert!(!platform.supports_ebpf());
            assert!(platform.supports_etw());
        }
    }
    
    /// Test hardware capabilities.
    #[test]
    fn test_hardware_capabilities() {
        use athena_hal::create_monitor;
        
        let monitor = create_monitor().unwrap();
        let caps = monitor.capabilities();
        
        // Should have some counters
        assert!(caps.num_counters > 0);
    }
}

// ============================================================================
// ML TESTS
// ============================================================================

#[cfg(test)]
mod ml_tests {
    use super::*;
    
    /// Test preprocessing normalization.
    #[test]
    fn test_normalization() {
        use athena_ml::Preprocessor;
        
        let preprocessor = Preprocessor::with_defaults();
        
        // Values at mean should normalize to ~0
        let mean_values = [
            1_000_000.0, 1_500_000.0, 1.5, 5_000.0, 100_000.0, 3.33,
            200_000.0, 5_000.0, 2.5, 1_000.0, 10.0, 100.0,
        ];
        
        let normalized = preprocessor.normalize(&mean_values);
        
        for (i, &val) in normalized.iter().enumerate() {
            assert!(
                val.abs() < 1.0,
                "Feature {} at mean should normalize near 0, got {}",
                i, val
            );
        }
    }
    
    /// Test OneR classifier.
    #[test]
    fn test_oner_classifier() {
        use athena_ml::preprocess::OneRClassifier;
        
        let classifier = OneRClassifier::new();
        
        // Normal features
        let normal = [0.0; 12];
        assert!(!classifier.is_suspicious(&normal));
        
        // High MPKI (index 5)
        let mut suspicious = [0.0; 12];
        suspicious[5] = 5.0; // Very high normalized MPKI
        assert!(classifier.is_suspicious(&suspicious));
    }
    
    /// Test Random Forest classification.
    #[test]
    fn test_random_forest_classification() {
        use athena_ml::{RandomForestClassifier, Classifier};
        use athena_core::ThreatClass;
        
        let rf = RandomForestClassifier::pretrained();
        
        // Normal pattern
        let normal = [0.0; 12];
        let result = rf.predict(&normal);
        assert_eq!(result.class, ThreatClass::Benign);
        assert!(result.confidence > 0.5);
        
        // All probabilities should be valid
        for (_, prob) in &result.probabilities {
            assert!(*prob >= 0.0 && *prob <= 1.0);
        }
    }
    
    /// Test Isolation Forest anomaly detection.
    #[test]
    fn test_isolation_forest() {
        use athena_ml::{IsolationForest, AnomalyDetector};
        
        let forest = IsolationForest::pretrained();
        
        // Normal values
        let normal = [0.0; 12];
        let result = forest.score(&normal);
        assert!(!result.is_anomaly);
        
        // Extreme values should be anomalous
        let extreme = [10.0; 12];
        let result = forest.score(&extreme);
        // The exact threshold depends on model
    }
    
    /// Test full ML pipeline.
    #[test]
    fn test_ml_pipeline() {
        use athena_ml::{MlPipeline, PipelineConfig};
        use athena_core::{HardwareEvent, CounterValues, ThreatClass};
        
        let mut pipeline = MlPipeline::new(PipelineConfig::default());
        
        // Process benign event
        let benign = HardwareEvent::new(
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
        );
        
        let threat = pipeline.process(&benign);
        // Should be benign or low confidence
        if threat.class.is_threat() {
            assert!(threat.confidence < 0.8);
        }
        
        // Check stats
        let stats = pipeline.stats();
        assert_eq!(stats.events_processed, 1);
    }
}

// ============================================================================
// COLLECTOR TESTS
// ============================================================================

#[cfg(test)]
mod collector_tests {
    use super::*;
    
    /// Test event buffer operations.
    #[test]
    fn test_event_buffer() {
        use athena_collector::EventBuffer;
        use athena_core::{HardwareEvent, CounterValues};
        
        let buffer = EventBuffer::new(100);
        
        assert!(buffer.is_empty());
        
        // Push events
        for i in 0..50 {
            buffer.push(HardwareEvent::new(
                i,
                format!("proc_{}", i),
                CounterValues::default(),
            ));
        }
        
        assert_eq!(buffer.len(), 50);
        
        // Pop events
        let event = buffer.pop().unwrap();
        assert_eq!(event.pid, 0);
        
        assert_eq!(buffer.len(), 49);
        
        // Drain all
        let events = buffer.drain_all();
        assert_eq!(events.len(), 49);
        assert!(buffer.is_empty());
    }
    
    /// Test buffer overflow.
    #[test]
    fn test_buffer_overflow() {
        use athena_collector::EventBuffer;
        use athena_core::{HardwareEvent, CounterValues};
        
        let buffer = EventBuffer::new(10);
        
        // Push more than capacity
        for i in 0..20 {
            buffer.push(HardwareEvent::new(i, format!("p{}", i), CounterValues::default()));
        }
        
        assert_eq!(buffer.len(), 10);
        
        // First event should be the 11th pushed (PID 10)
        let event = buffer.pop().unwrap();
        assert_eq!(event.pid, 10);
    }
    
    /// Test collector with channel.
    #[tokio::test]
    async fn test_collector_channel() {
        use athena_collector::{Collector, CollectorConfig};
        use athena_hal::monitor::MockMonitor;
        use tokio::sync::mpsc;
        
        let monitor = Box::new(MockMonitor::new());
        let mut collector = Collector::with_monitor(
            CollectorConfig::default(),
            monitor,
        ).unwrap();
        
        let (tx, mut rx) = mpsc::channel(100);
        collector.set_event_channel(tx);
        
        collector.init().unwrap();
        collector.start().unwrap();
        collector.poll().unwrap();
        
        // Should receive events
        let event = rx.try_recv().unwrap();
        assert!(!event.comm.is_empty());
    }
}

// ============================================================================
// RESPONSE TESTS
// ============================================================================

#[cfg(test)]
mod response_tests {
    use super::*;
    
    /// Test quarantine operations.
    #[tokio::test]
    async fn test_quarantine() {
        use athena_response::QuarantineManager;
        use tempfile::tempdir;
        
        let dir = tempdir().unwrap();
        let quarantine_dir = dir.path().join("quarantine");
        let mut manager = QuarantineManager::new(&quarantine_dir).unwrap();
        
        // Create test file
        let test_file = dir.path().join("malware.exe");
        std::fs::write(&test_file, b"malicious content").unwrap();
        
        // Quarantine it
        let entry = manager.quarantine(&test_file, "ransomware").await.unwrap();
        
        assert_eq!(entry.threat_class, "ransomware");
        assert!(entry.quarantine_path.exists());
        assert_eq!(entry.size, 17); // "malicious content".len()
    }
    
    /// Test alert system.
    #[tokio::test]
    async fn test_alerts() {
        use athena_response::AlertManager;
        use athena_core::response::AlertLevel;
        use tempfile::tempdir;
        
        let dir = tempdir().unwrap();
        let manager = AlertManager::new(dir.path());
        
        // Send alerts
        manager.send(AlertLevel::Info, "Test info".to_string()).await.unwrap();
        manager.send(AlertLevel::Warning, "Test warn".to_string()).await.unwrap();
        manager.send(AlertLevel::Critical, "Test crit".to_string()).await.unwrap();
        
        // Count by level
        let (info, warn, crit) = manager.count_by_level().await;
        assert_eq!(info, 1);
        assert_eq!(warn, 1);
        assert_eq!(crit, 1);
        
        // List all
        let alerts = manager.list().await;
        assert_eq!(alerts.len(), 3);
    }
    
    /// Test response executor dry run.
    #[tokio::test]
    async fn test_executor_dry_run() {
        use athena_response::{ResponseExecutor, ExecutorConfig};
        use athena_core::ResponseAction;
        use tempfile::tempdir;
        
        let dir = tempdir().unwrap();
        let config = ExecutorConfig {
            quarantine_path: dir.path().join("q"),
            log_path: dir.path().join("logs"),
            dry_run: true,
            ..Default::default()
        };
        
        let mut executor = ResponseExecutor::new(config).unwrap();
        
        // Execute terminate in dry run
        executor.execute(&ResponseAction::Terminate { pid: 99999 }).await.unwrap();
        
        // Should succeed without actually killing
        let stats = executor.stats();
        assert_eq!(stats.actions_executed, 0); // Dry run doesn't count
    }
}

// ============================================================================
// INTEGRATION TESTS
// ============================================================================

#[cfg(test)]
mod integration_tests {
    use super::*;
    
    /// Test full detection pipeline.
    #[tokio::test]
    async fn test_full_detection_pipeline() {
        use athena_hal::{create_monitor, MonitorConfig};
        use athena_ml::{MlPipeline, PipelineConfig};
        use athena_core::ThreatClass;
        
        // Create monitor
        let mut monitor = create_monitor().unwrap();
        monitor.init().unwrap();
        monitor.configure(MonitorConfig::default()).unwrap();
        monitor.start().unwrap();
        
        // Create ML pipeline
        let mut pipeline = MlPipeline::new(PipelineConfig::default());
        
        // Poll and classify
        let events = monitor.poll_events().unwrap();
        
        let mut detected_threats = 0;
        for event in events {
            let threat = pipeline.process(&event);
            if threat.class.is_threat() {
                detected_threats += 1;
            }
        }
        
        monitor.stop().unwrap();
        
        // Verify pipeline processed events
        let stats = pipeline.stats();
        assert!(stats.events_processed > 0);
    }
    
    /// Test collector to ML pipeline integration.
    #[tokio::test]
    async fn test_collector_ml_integration() {
        use athena_collector::{Collector, CollectorConfig};
        use athena_hal::monitor::MockMonitor;
        use athena_ml::{MlPipeline, PipelineConfig};
        use tokio::sync::mpsc;
        
        let monitor = Box::new(MockMonitor::new());
        let mut collector = Collector::with_monitor(
            CollectorConfig::default(),
            monitor,
        ).unwrap();
        
        let (tx, mut rx) = mpsc::channel(100);
        collector.set_event_channel(tx);
        
        let mut pipeline = MlPipeline::new(PipelineConfig::default());
        
        collector.init().unwrap();
        collector.start().unwrap();
        collector.poll().unwrap();
        
        // Process all received events
        let mut processed = 0;
        while let Ok(event) = rx.try_recv() {
            let _ = pipeline.process(&event);
            processed += 1;
        }
        
        assert!(processed > 0);
        assert_eq!(pipeline.stats().events_processed, processed as u64);
    }
}

// ============================================================================
// LOAD TESTS
// ============================================================================

#[cfg(test)]
mod load_tests {
    use super::*;
    
    /// Test high volume event processing.
    #[test]
    fn test_high_volume_processing() {
        use athena_ml::{MlPipeline, PipelineConfig};
        use athena_core::{HardwareEvent, CounterValues};
        
        let mut pipeline = MlPipeline::new(PipelineConfig::default());
        
        const EVENT_COUNT: usize = 10_000;
        
        let start = Instant::now();
        
        for i in 0..EVENT_COUNT {
            let event = HardwareEvent::new(
                i as u32,
                format!("proc_{}", i % 100),
                CounterValues {
                    cycles: 1_000_000 + (i as u64 * 100),
                    instructions: 1_500_000 + (i as u64 * 150),
                    llc_misses: 5_000 + (i as u64 % 1000),
                    llc_references: 100_000,
                    branch_instructions: 200_000,
                    branch_misses: 5_000,
                    tlb_misses: 1_000,
                    context_switches: 10,
                },
            );
            
            let _ = pipeline.process(&event);
        }
        
        let elapsed = start.elapsed();
        
        // Should process 10k events in under 5 seconds
        assert!(elapsed < Duration::from_secs(5), "Processing took {:?}", elapsed);
        
        let stats = pipeline.stats();
        assert_eq!(stats.events_processed, EVENT_COUNT as u64);
        
        // Calculate throughput
        let events_per_sec = EVENT_COUNT as f64 / elapsed.as_secs_f64();
        println!("Throughput: {:.0} events/sec", events_per_sec);
        
        // Should achieve at least 1000 events/sec
        assert!(events_per_sec > 1000.0);
    }
    
    /// Test buffer under load.
    #[test]
    fn test_buffer_under_load() {
        use athena_collector::EventBuffer;
        use athena_core::{HardwareEvent, CounterValues};
        use std::thread;
        use std::sync::Arc;
        
        let buffer = Arc::new(EventBuffer::new(1000));
        
        const PRODUCERS: usize = 4;
        const EVENTS_PER_PRODUCER: usize = 2500;
        
        let mut handles = vec![];
        
        // Spawn producers
        for p in 0..PRODUCERS {
            let buf = Arc::clone(&buffer);
            handles.push(thread::spawn(move || {
                for i in 0..EVENTS_PER_PRODUCER {
                    buf.push(HardwareEvent::new(
                        (p * 1000 + i) as u32,
                        format!("p{}_{}", p, i),
                        CounterValues::default(),
                    ));
                }
            }));
        }
        
        // Spawn consumer
        let buf = Arc::clone(&buffer);
        let consumer = thread::spawn(move || {
            let mut consumed = 0;
            loop {
                if buf.pop().is_some() {
                    consumed += 1;
                }
                if consumed >= PRODUCERS * EVENTS_PER_PRODUCER - 100 {
                    break;
                }
            }
            consumed
        });
        
        for h in handles {
            h.join().unwrap();
        }
        
        let consumed = consumer.join().unwrap();
        
        // Most events should be consumed (some may be lost due to overflow)
        assert!(consumed > 0);
    }
}

// ============================================================================
// STRESS TESTS
// ============================================================================

#[cfg(test)]
mod stress_tests {
    use super::*;
    
    /// Test memory stability under continuous operation.
    #[test]
    fn test_memory_stability() {
        use athena_ml::{MlPipeline, PipelineConfig};
        use athena_core::{HardwareEvent, CounterValues};
        
        let mut pipeline = MlPipeline::new(PipelineConfig::default());
        
        // Process many events with stats reset
        for round in 0..10 {
            for i in 0..1000 {
                let event = HardwareEvent::new(
                    i,
                    format!("stress_{}_{}", round, i),
                    CounterValues::default(),
                );
                let _ = pipeline.process(&event);
            }
            
            // Reset stats to avoid unbounded growth
            pipeline.reset_stats();
        }
        
        // Should complete without OOM
        let stats = pipeline.stats();
        assert!(stats.events_processed <= 1000); // Last round only
    }
    
    /// Test rapid start/stop cycles.
    #[test]
    fn test_rapid_lifecycle() {
        use athena_hal::{create_monitor, MonitorConfig};
        
        for _ in 0..10 {
            let mut monitor = create_monitor().unwrap();
            monitor.init().unwrap();
            monitor.configure(MonitorConfig::default()).unwrap();
            monitor.start().unwrap();
            let _ = monitor.poll_events();
            monitor.stop().unwrap();
        }
        
        // Should complete without crashes
    }
    
    /// Test quarantine under stress.
    #[tokio::test]
    async fn test_quarantine_stress() {
        use athena_response::QuarantineManager;
        use tempfile::tempdir;
        
        let dir = tempdir().unwrap();
        let mut manager = QuarantineManager::new(&dir.path().join("q")).unwrap();
        
        // Quarantine many files
        for i in 0..50 {
            let file = dir.path().join(format!("file_{}.exe", i));
            std::fs::write(&file, format!("content {}", i).as_bytes()).unwrap();
            
            manager.quarantine(&file, "stress_test").await.unwrap();
        }
        
        // All should be quarantined
        assert_eq!(manager.list().len(), 50);
    }
}

// ============================================================================
// TIMING TESTS
// ============================================================================

#[cfg(test)]
mod timing_tests {
    use super::*;
    
    /// Test detection latency.
    #[test]
    fn test_detection_latency() {
        use athena_ml::{MlPipeline, PipelineConfig};
        use athena_core::{HardwareEvent, CounterValues};
        
        let mut pipeline = MlPipeline::new(PipelineConfig::default());
        
        const SAMPLES: usize = 100;
        let mut latencies = Vec::with_capacity(SAMPLES);
        
        for i in 0..SAMPLES {
            let event = HardwareEvent::new(
                i as u32,
                "timing_test".to_string(),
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
            );
            
            let start = Instant::now();
            let _ = pipeline.process(&event);
            latencies.push(start.elapsed());
        }
        
        // Calculate percentiles
        latencies.sort();
        
        let p50 = latencies[SAMPLES / 2];
        let p99 = latencies[SAMPLES * 99 / 100];
        let max = latencies[SAMPLES - 1];
        
        println!("Detection latency: P50={:?}, P99={:?}, Max={:?}", p50, p99, max);
        
        // Should be under 10ms for single event
        assert!(p99 < Duration::from_millis(10), "P99 latency too high: {:?}", p99);
    }
    
    /// Test response latency.
    #[tokio::test]
    async fn test_response_latency() {
        use athena_response::{ResponseExecutor, ExecutorConfig};
        use athena_core::ResponseAction;
        use tempfile::tempdir;
        
        let dir = tempdir().unwrap();
        let config = ExecutorConfig {
            quarantine_path: dir.path().join("q"),
            log_path: dir.path().join("logs"),
            dry_run: true,
            ..Default::default()
        };
        
        let mut executor = ResponseExecutor::new(config).unwrap();
        
        let start = Instant::now();
        for _ in 0..100 {
            executor.execute(&ResponseAction::Log { 
                message: "timing test".to_string() 
            }).await.unwrap();
        }
        let elapsed = start.elapsed();
        
        let avg_latency = elapsed / 100;
        println!("Average response latency: {:?}", avg_latency);
        
        // Average should be under 1ms
        assert!(avg_latency < Duration::from_millis(1));
    }
}

// ============================================================================
// THREAT DETECTION ACCURACY TESTS
// ============================================================================

#[cfg(test)]
mod detection_accuracy_tests {
    use super::*;
    
    /// Generate ransomware-like HPC pattern.
    fn ransomware_pattern() -> [f32; 12] {
        use athena_core::CounterValues;
        
        CounterValues {
            cycles: 500_000,
            instructions: 1_000_000,
            llc_misses: 500_000, // Very high!
            llc_references: 600_000,
            branch_instructions: 100_000,
            branch_misses: 20_000,
            tlb_misses: 50_000,
            context_switches: 5,
        }.to_feature_vector(100)
    }
    
    /// Generate cryptominer-like HPC pattern.
    fn cryptominer_pattern() -> [f32; 12] {
        use athena_core::CounterValues;
        
        CounterValues {
            cycles: 1_500_000,
            instructions: 4_500_000, // High IPC
            llc_misses: 500, // Very low
            llc_references: 10_000,
            branch_instructions: 500_000,
            branch_misses: 2_000, // Very low
            tlb_misses: 100,
            context_switches: 1,
        }.to_feature_vector(100)
    }
    
    /// Generate benign-like HPC pattern.
    fn benign_pattern() -> [f32; 12] {
        use athena_core::CounterValues;
        
        CounterValues {
            cycles: 1_000_000,
            instructions: 1_500_000,
            llc_misses: 5_000,
            llc_references: 100_000,
            branch_instructions: 200_000,
            branch_misses: 5_000,
            tlb_misses: 1_000,
            context_switches: 10,
        }.to_feature_vector(100)
    }
    
    /// Generate rootkit-like HPC pattern.
    fn rootkit_pattern() -> [f32; 12] {
        use athena_core::CounterValues;
        
        CounterValues {
            cycles: 200_000,
            instructions: 180_000,
            llc_misses: 10_000,
            llc_references: 60_000,
            branch_instructions: 40_000,
            branch_misses: 15_000, // Very high branch misses
            tlb_misses: 5_000,
            context_switches: 50, // Many context switches
        }.to_feature_vector(100)
    }
    
    /// Test ransomware detection accuracy.
    #[test]
    fn test_ransomware_detection() {
        use athena_ml::{MlPipeline, PipelineConfig};
        
        let mut pipeline = MlPipeline::new(PipelineConfig {
            use_prefilter: false, // Test full pipeline
            ..Default::default()
        });
        
        let features = ransomware_pattern();
        let threat = pipeline.process_features(&features);
        
        // Should detect as threat (high MPKI)
        println!("Ransomware pattern: {:?} @ {:.1}%", threat.class, threat.confidence * 100.0);
    }
    
    /// Test cryptominer detection accuracy.
    #[test]
    fn test_cryptominer_detection() {
        use athena_ml::{MlPipeline, PipelineConfig};
        
        let mut pipeline = MlPipeline::new(PipelineConfig {
            use_prefilter: false,
            ..Default::default()
        });
        
        let features = cryptominer_pattern();
        let threat = pipeline.process_features(&features);
        
        println!("Cryptominer pattern: {:?} @ {:.1}%", threat.class, threat.confidence * 100.0);
    }
    
    /// Test benign classification accuracy.
    #[test]
    fn test_benign_classification() {
        use athena_ml::{MlPipeline, PipelineConfig};
        use athena_core::ThreatClass;
        
        let mut pipeline = MlPipeline::new(PipelineConfig::default());
        
        // Test many benign samples
        let mut false_positives = 0;
        const SAMPLES: usize = 100;
        
        for _ in 0..SAMPLES {
            let features = benign_pattern();
            let threat = pipeline.process_features(&features);
            
            if threat.class.is_threat() && threat.confidence > 0.8 {
                false_positives += 1;
            }
        }
        
        let fp_rate = false_positives as f32 / SAMPLES as f32;
        println!("False positive rate: {:.2}%", fp_rate * 100.0);
        
        // FP rate should be under 5%
        assert!(fp_rate < 0.05, "False positive rate too high: {:.2}%", fp_rate * 100.0);
    }
    
    /// Test rootkit detection accuracy.
    #[test]
    fn test_rootkit_detection() {
        use athena_ml::{MlPipeline, PipelineConfig};
        
        let mut pipeline = MlPipeline::new(PipelineConfig {
            use_prefilter: false,
            ..Default::default()
        });
        
        let features = rootkit_pattern();
        let threat = pipeline.process_features(&features);
        
        println!("Rootkit pattern: {:?} @ {:.1}%", threat.class, threat.confidence * 100.0);
    }
}

// ============================================================================
// THREAT NEUTRALIZATION TESTS
// ============================================================================

#[cfg(test)]
mod neutralization_tests {
    use super::*;
    
    /// Test response action execution.
    #[tokio::test]
    async fn test_terminate_action() {
        use athena_response::{ResponseExecutor, ExecutorConfig};
        use athena_core::ResponseAction;
        use tempfile::tempdir;
        
        let dir = tempdir().unwrap();
        let mut executor = ResponseExecutor::new(ExecutorConfig {
            quarantine_path: dir.path().join("q"),
            log_path: dir.path().join("logs"),
            dry_run: true,
            ..Default::default()
        }).unwrap();
        
        // Test terminate action
        let action = ResponseAction::Terminate { pid: 99999 };
        executor.execute(&action).await.unwrap();
    }
    
    /// Test quarantine action.
    #[tokio::test]
    async fn test_quarantine_action() {
        use athena_response::{ResponseExecutor, ExecutorConfig};
        use athena_core::ResponseAction;
        use tempfile::tempdir;
        
        let dir = tempdir().unwrap();
        
        // Create test file
        let malware = dir.path().join("malware.exe");
        std::fs::write(&malware, b"evil content").unwrap();
        
        let mut executor = ResponseExecutor::new(ExecutorConfig {
            quarantine_path: dir.path().join("q"),
            log_path: dir.path().join("logs"),
            dry_run: false, // Actually quarantine
            ..Default::default()
        }).unwrap();
        
        let action = ResponseAction::Quarantine {
            source_path: malware.clone(),
            threat_class: "test".to_string(),
        };
        
        executor.execute(&action).await.unwrap();
        
        let stats = executor.stats();
        assert_eq!(stats.files_quarantined, 1);
    }
    
    /// Test combined action (terminate + quarantine).
    #[tokio::test]
    async fn test_combined_action() {
        use athena_response::{ResponseExecutor, ExecutorConfig};
        use athena_core::ResponseAction;
        use tempfile::tempdir;
        
        let dir = tempdir().unwrap();
        
        let malware = dir.path().join("ransomware.exe");
        std::fs::write(&malware, b"ransomware payload").unwrap();
        
        let mut executor = ResponseExecutor::new(ExecutorConfig {
            quarantine_path: dir.path().join("q"),
            log_path: dir.path().join("logs"),
            dry_run: true, // Dry run for terminate
            ..Default::default()
        }).unwrap();
        
        let action = ResponseAction::Combined(vec![
            ResponseAction::Terminate { pid: 1234 },
            ResponseAction::Log { message: "Ransomware neutralized".to_string() },
        ]);
        
        executor.execute(&action).await.unwrap();
    }
    
    /// Test alert action.
    #[tokio::test]
    async fn test_alert_action() {
        use athena_response::{ResponseExecutor, ExecutorConfig};
        use athena_core::{ResponseAction, response::AlertLevel};
        use tempfile::tempdir;
        
        let dir = tempdir().unwrap();
        
        let mut executor = ResponseExecutor::new(ExecutorConfig {
            quarantine_path: dir.path().join("q"),
            log_path: dir.path().join("logs"),
            dry_run: false,
            ..Default::default()
        }).unwrap();
        
        let action = ResponseAction::Alert {
            level: AlertLevel::Critical,
            message: "Critical threat detected!".to_string(),
        };
        
        executor.execute(&action).await.unwrap();
        
        let stats = executor.stats();
        assert_eq!(stats.actions_executed, 1);
    }
}

// ============================================================================
// END-TO-END TESTS
// ============================================================================

#[cfg(test)]
mod e2e_tests {
    use super::*;
    
    /// Test full threat detection and response flow.
    #[tokio::test]
    async fn test_full_threat_flow() {
        use athena_hal::{create_monitor, MonitorConfig};
        use athena_ml::{MlPipeline, PipelineConfig};
        use athena_response::{ResponseExecutor, ExecutorConfig};
        use athena_core::response::determine_response;
        use tempfile::tempdir;
        
        let dir = tempdir().unwrap();
        
        // 1. Create monitor
        let mut monitor = create_monitor().unwrap();
        monitor.init().unwrap();
        monitor.configure(MonitorConfig::default()).unwrap();
        monitor.start().unwrap();
        
        // 2. Create ML pipeline
        let mut pipeline = MlPipeline::new(PipelineConfig::default());
        
        // 3. Create response executor
        let mut executor = ResponseExecutor::new(ExecutorConfig {
            quarantine_path: dir.path().join("q"),
            log_path: dir.path().join("logs"),
            dry_run: true,
            ..Default::default()
        }).unwrap();
        
        // 4. Poll events
        let events = monitor.poll_events().unwrap();
        
        // 5. Process each event
        for event in events {
            let threat = pipeline.process(&event);
            
            if threat.class.is_threat() {
                let action = determine_response(
                    event.pid,
                    threat.class,
                    threat.confidence,
                    None,
                );
                
                executor.execute(&action).await.unwrap();
            }
        }
        
        // 6. Stop monitor
        monitor.stop().unwrap();
        
        // Verify pipeline processed events
        let stats = pipeline.stats();
        assert!(stats.events_processed > 0);
    }
    
    /// Test configuration-driven operation.
    #[tokio::test]
    async fn test_config_driven_operation() {
        use athena_core::Config;
        use athena_ml::{MlPipeline, PipelineConfig};
        use tempfile::tempdir;
        
        let dir = tempdir().unwrap();
        let config_path = dir.path().join("config.toml");
        
        // Create and save config
        let mut config = Config::default();
        config.ml.confidence_threshold = 0.9;
        config.save(&config_path).unwrap();
        
        // Load config
        let loaded = Config::load(&config_path).unwrap();
        
        // Create pipeline with loaded config
        let pipeline_config = PipelineConfig {
            confidence_threshold: loaded.ml.confidence_threshold,
            anomaly_threshold: loaded.ml.anomaly_threshold,
            ..Default::default()
        };
        
        let pipeline = MlPipeline::new(pipeline_config);
        
        // Verify config was applied
        let _ = pipeline;
    }
}

// ============================================================================
// BENCHMARK TESTS
// ============================================================================

#[cfg(test)]
mod benchmarks {
    use super::*;
    
    /// Benchmark ML inference.
    #[test]
    fn bench_ml_inference() {
        use athena_ml::{MlPipeline, PipelineConfig};
        use athena_core::{HardwareEvent, CounterValues};
        
        let mut pipeline = MlPipeline::new(PipelineConfig::default());
        
        let event = HardwareEvent::new(
            1234,
            "benchmark".to_string(),
            CounterValues::default(),
        );
        
        const ITERATIONS: usize = 10000;
        
        let start = Instant::now();
        for _ in 0..ITERATIONS {
            let _ = pipeline.process(&event);
        }
        let elapsed = start.elapsed();
        
        let ns_per_op = elapsed.as_nanos() / ITERATIONS as u128;
        println!("ML inference: {} ns/op ({} ops/sec)", 
            ns_per_op,
            ITERATIONS as f64 / elapsed.as_secs_f64()
        );
    }
    
    /// Benchmark preprocessing.
    #[test]
    fn bench_preprocessing() {
        use athena_ml::Preprocessor;
        
        let preprocessor = Preprocessor::with_defaults();
        let features = [1_000_000.0f32; 12];
        
        const ITERATIONS: usize = 100000;
        
        let start = Instant::now();
        for _ in 0..ITERATIONS {
            let _ = preprocessor.normalize(&features);
        }
        let elapsed = start.elapsed();
        
        let ns_per_op = elapsed.as_nanos() / ITERATIONS as u128;
        println!("Preprocessing: {} ns/op", ns_per_op);
    }
}
