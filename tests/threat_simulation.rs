//! Threat simulation tests for ATHENA.
//! 
//! These tests simulate real malware behavior patterns and verify detection.

use athena_core::{CounterValues, ThreatClass};
use athena_ml::{MlPipeline, PipelineConfig};

/// Threat simulation pattern.
#[derive(Debug, Clone)]
pub struct ThreatPattern {
    pub name: &'static str,
    pub expected_class: ThreatClass,
    pub counters: CounterValues,
}

/// Generate threat patterns for testing.
pub fn generate_threat_patterns() -> Vec<ThreatPattern> {
    vec![
        // Ransomware patterns
        ThreatPattern {
            name: "LockBit 3.0 - AES-256 encryption",
            expected_class: ThreatClass::Ransomware,
            counters: CounterValues {
                cycles: 300_000,
                instructions: 600_000,
                llc_misses: 450_000, // Very high - file I/O + crypto
                llc_references: 500_000,
                branch_instructions: 80_000,
                branch_misses: 12_000,
                tlb_misses: 40_000,
                context_switches: 8,
            },
        },
        ThreatPattern {
            name: "BlackCat - ChaCha20 encryption",
            expected_class: ThreatClass::Ransomware,
            counters: CounterValues {
                cycles: 250_000,
                instructions: 500_000,
                llc_misses: 380_000,
                llc_references: 420_000,
                branch_instructions: 70_000,
                branch_misses: 10_000,
                tlb_misses: 35_000,
                context_switches: 6,
            },
        },
        ThreatPattern {
            name: "Conti - Sequential file encryption",
            expected_class: ThreatClass::Ransomware,
            counters: CounterValues {
                cycles: 400_000,
                instructions: 800_000,
                llc_misses: 520_000,
                llc_references: 580_000,
                branch_instructions: 100_000,
                branch_misses: 15_000,
                tlb_misses: 50_000,
                context_switches: 10,
            },
        },
        
        // Cryptominer patterns
        ThreatPattern {
            name: "Monero XMRig - RandomX",
            expected_class: ThreatClass::Cryptominer,
            counters: CounterValues {
                cycles: 1_200_000,
                instructions: 3_600_000, // Very high IPC
                llc_misses: 800, // Very low - data in cache
                llc_references: 15_000,
                branch_instructions: 400_000,
                branch_misses: 3_000, // Very low - predictable
                tlb_misses: 200,
                context_switches: 2,
            },
        },
        ThreatPattern {
            name: "Monero - Throttled mining (50%)",
            expected_class: ThreatClass::Cryptominer,
            counters: CounterValues {
                cycles: 600_000,
                instructions: 1_800_000,
                llc_misses: 500,
                llc_references: 8_000,
                branch_instructions: 200_000,
                branch_misses: 1_500,
                tlb_misses: 100,
                context_switches: 3,
            },
        },
        
        // Rootkit patterns
        ThreatPattern {
            name: "SSDT Hook Rootkit",
            expected_class: ThreatClass::Rootkit,
            counters: CounterValues {
                cycles: 180_000,
                instructions: 160_000,
                llc_misses: 12_000,
                llc_references: 50_000,
                branch_instructions: 35_000,
                branch_misses: 18_000, // Very high - hook redirects
                tlb_misses: 8_000,
                context_switches: 60,
            },
        },
        ThreatPattern {
            name: "DKOM Rootkit - Process hiding",
            expected_class: ThreatClass::Rootkit,
            counters: CounterValues {
                cycles: 150_000,
                instructions: 130_000,
                llc_misses: 8_000,
                llc_references: 40_000,
                branch_instructions: 30_000,
                branch_misses: 15_000,
                tlb_misses: 6_000,
                context_switches: 45,
            },
        },
        
        // Spyware patterns
        ThreatPattern {
            name: "Keylogger - Raw Input API",
            expected_class: ThreatClass::Spyware,
            counters: CounterValues {
                cycles: 80_000,
                instructions: 120_000,
                llc_misses: 3_000,
                llc_references: 20_000,
                branch_instructions: 40_000,
                branch_misses: 4_000,
                tlb_misses: 800,
                context_switches: 85, // High - polling
            },
        },
        
        // Trojan patterns
        ThreatPattern {
            name: "RAT - Command & Control beacon",
            expected_class: ThreatClass::Trojan,
            counters: CounterValues {
                cycles: 250_000,
                instructions: 300_000,
                llc_misses: 6_000,
                llc_references: 45_000,
                branch_instructions: 75_000,
                branch_misses: 7_000,
                tlb_misses: 2_500,
                context_switches: 35,
            },
        },
        
        // Worm patterns
        ThreatPattern {
            name: "Network Worm - Port scanning",
            expected_class: ThreatClass::Worm,
            counters: CounterValues {
                cycles: 350_000,
                instructions: 400_000,
                llc_misses: 18_000,
                llc_references: 90_000,
                branch_instructions: 110_000,
                branch_misses: 12_000,
                tlb_misses: 4_000,
                context_switches: 55,
            },
        },
        
        // Benign patterns for comparison
        ThreatPattern {
            name: "Firefox web browsing",
            expected_class: ThreatClass::Benign,
            counters: CounterValues {
                cycles: 800_000,
                instructions: 1_200_000,
                llc_misses: 8_000,
                llc_references: 150_000,
                branch_instructions: 250_000,
                branch_misses: 8_000,
                tlb_misses: 2_000,
                context_switches: 25,
            },
        },
        ThreatPattern {
            name: "VS Code editing",
            expected_class: ThreatClass::Benign,
            counters: CounterValues {
                cycles: 500_000,
                instructions: 700_000,
                llc_misses: 4_000,
                llc_references: 80_000,
                branch_instructions: 150_000,
                branch_misses: 5_000,
                tlb_misses: 1_200,
                context_switches: 15,
            },
        },
        ThreatPattern {
            name: "Rust compilation",
            expected_class: ThreatClass::Benign,
            counters: CounterValues {
                cycles: 2_000_000,
                instructions: 2_800_000,
                llc_misses: 25_000,
                llc_references: 200_000,
                branch_instructions: 400_000,
                branch_misses: 15_000,
                tlb_misses: 5_000,
                context_switches: 40,
            },
        },
    ]
}

#[cfg(test)]
mod threat_simulation_tests {
    use super::*;
    
    /// Test all threat patterns.
    #[test]
    fn test_all_threat_patterns() {
        let mut pipeline = MlPipeline::new(PipelineConfig {
            use_prefilter: false,
            ..Default::default()
        });
        
        let patterns = generate_threat_patterns();
        
        println!("\n{:=<80}", "");
        println!("ATHENA Threat Detection Simulation");
        println!("{:=<80}\n", "");
        
        let mut correct = 0;
        let mut total = 0;
        
        for pattern in &patterns {
            let features = pattern.counters.to_feature_vector(100);
            let threat = pipeline.process_features(&features);
            
            let is_correct = if pattern.expected_class == ThreatClass::Benign {
                !threat.class.is_threat() || threat.confidence < 0.8
            } else {
                threat.class.is_threat()
            };
            
            let status = if is_correct { "✓" } else { "✗" };
            
            println!(
                "{} {:<40} Expected: {:<12} Got: {:<12} ({:.1}%)",
                status,
                pattern.name,
                format!("{:?}", pattern.expected_class),
                format!("{:?}", threat.class),
                threat.confidence * 100.0
            );
            
            if is_correct {
                correct += 1;
            }
            total += 1;
        }
        
        let accuracy = correct as f64 / total as f64;
        
        println!("\n{:-<80}", "");
        println!(
            "Detection Accuracy: {}/{} ({:.1}%)",
            correct, total, accuracy * 100.0
        );
        println!("{:=<80}\n", "");
        
        // Minimum 70% detection for simulation
        assert!(
            accuracy >= 0.70,
            "Detection accuracy too low: {:.1}%",
            accuracy * 100.0
        );
    }
    
    /// Test ransomware detection specifically.
    #[test]
    fn test_ransomware_patterns() {
        let mut pipeline = MlPipeline::new(PipelineConfig {
            use_prefilter: false,
            ..Default::default()
        });
        
        let patterns = generate_threat_patterns();
        let ransomware: Vec<_> = patterns.iter()
            .filter(|p| p.expected_class == ThreatClass::Ransomware)
            .collect();
        
        let mut detected = 0;
        
        for pattern in &ransomware {
            let features = pattern.counters.to_feature_vector(100);
            let threat = pipeline.process_features(&features);
            
            if threat.class.is_threat() {
                detected += 1;
            }
        }
        
        let rate = detected as f64 / ransomware.len() as f64;
        println!("Ransomware detection: {}/{} ({:.1}%)", detected, ransomware.len(), rate * 100.0);
    }
    
    /// Test cryptominer detection specifically.
    #[test]
    fn test_cryptominer_patterns() {
        let mut pipeline = MlPipeline::new(PipelineConfig {
            use_prefilter: false,
            ..Default::default()
        });
        
        let patterns = generate_threat_patterns();
        let cryptominer: Vec<_> = patterns.iter()
            .filter(|p| p.expected_class == ThreatClass::Cryptominer)
            .collect();
        
        let mut detected = 0;
        
        for pattern in &cryptominer {
            let features = pattern.counters.to_feature_vector(100);
            let threat = pipeline.process_features(&features);
            
            if threat.class.is_threat() {
                detected += 1;
            }
        }
        
        let rate = detected as f64 / cryptominer.len() as f64;
        println!("Cryptominer detection: {}/{} ({:.1}%)", detected, cryptominer.len(), rate * 100.0);
    }
    
    /// Test false positive rate.
    #[test]
    fn test_false_positive_rate() {
        let mut pipeline = MlPipeline::new(PipelineConfig::default());
        
        let patterns = generate_threat_patterns();
        let benign: Vec<_> = patterns.iter()
            .filter(|p| p.expected_class == ThreatClass::Benign)
            .collect();
        
        let mut false_positives = 0;
        
        for pattern in &benign {
            let features = pattern.counters.to_feature_vector(100);
            let threat = pipeline.process_features(&features);
            
            if threat.class.is_threat() && threat.confidence > 0.8 {
                false_positives += 1;
                println!("False positive: {} classified as {:?}", pattern.name, threat.class);
            }
        }
        
        let fp_rate = false_positives as f64 / benign.len() as f64;
        println!("False positive rate: {}/{} ({:.1}%)", false_positives, benign.len(), fp_rate * 100.0);
        
        assert!(fp_rate < 0.10, "False positive rate too high: {:.1}%", fp_rate * 100.0);
    }
}
