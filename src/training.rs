//! Synthetic training data generator for ATHENA ML models.

use athena_core::CounterValues;
use serde::{Deserialize, Serialize};
use std::path::Path;

/// Training sample with label.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrainingSample {
    /// Feature values
    pub features: [f32; 12],
    
    /// Class label (0-7)
    pub label: usize,
    
    /// Class name
    pub class_name: String,
}

/// Generate synthetic training data.
pub fn generate_training_data() -> Vec<TrainingSample> {
    let mut samples = Vec::new();
    
    // Generate benign samples (class 0)
    for _ in 0..5000 {
        samples.push(generate_benign_sample());
    }
    
    // Generate ransomware samples (class 1)
    for _ in 0..500 {
        samples.push(generate_ransomware_sample());
    }
    
    // Generate cryptominer samples (class 2)
    for _ in 0..500 {
        samples.push(generate_cryptominer_sample());
    }
    
    // Generate spyware samples (class 3)
    for _ in 0..300 {
        samples.push(generate_spyware_sample());
    }
    
    // Generate rootkit samples (class 4)
    for _ in 0..300 {
        samples.push(generate_rootkit_sample());
    }
    
    // Generate trojan samples (class 5)
    for _ in 0..200 {
        samples.push(generate_trojan_sample());
    }
    
    // Generate worm samples (class 6)
    for _ in 0..200 {
        samples.push(generate_worm_sample());
    }
    
    samples
}

fn random_f32(min: f32, max: f32) -> f32 {
    use std::time::{SystemTime, UNIX_EPOCH};
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .subsec_nanos();
    let t = (nanos % 1000) as f32 / 1000.0;
    min + t * (max - min)
}

fn generate_benign_sample() -> TrainingSample {
    let counters = CounterValues {
        cycles: (500_000.0 + random_f32(0.0, 2_000_000.0)) as u64,
        instructions: (750_000.0 + random_f32(0.0, 3_000_000.0)) as u64,
        llc_misses: (1_000.0 + random_f32(0.0, 20_000.0)) as u64,
        llc_references: (50_000.0 + random_f32(0.0, 200_000.0)) as u64,
        branch_instructions: (100_000.0 + random_f32(0.0, 400_000.0)) as u64,
        branch_misses: (1_000.0 + random_f32(0.0, 15_000.0)) as u64,
        tlb_misses: (500.0 + random_f32(0.0, 5_000.0)) as u64,
        context_switches: (1.0 + random_f32(0.0, 50.0)) as u64,
    };
    
    TrainingSample {
        features: counters.to_feature_vector(100),
        label: 0,
        class_name: "benign".to_string(),
    }
}

fn generate_ransomware_sample() -> TrainingSample {
    // Ransomware: Very high cache misses (crypto operations + file I/O)
    let counters = CounterValues {
        cycles: (300_000.0 + random_f32(0.0, 700_000.0)) as u64,
        instructions: (600_000.0 + random_f32(0.0, 1_400_000.0)) as u64,
        llc_misses: (200_000.0 + random_f32(0.0, 800_000.0)) as u64, // Very high!
        llc_references: (250_000.0 + random_f32(0.0, 850_000.0)) as u64,
        branch_instructions: (80_000.0 + random_f32(0.0, 200_000.0)) as u64,
        branch_misses: (8_000.0 + random_f32(0.0, 40_000.0)) as u64,
        tlb_misses: (20_000.0 + random_f32(0.0, 80_000.0)) as u64, // High TLB misses
        context_switches: (2.0 + random_f32(0.0, 20.0)) as u64,
    };
    
    TrainingSample {
        features: counters.to_feature_vector(100),
        label: 1,
        class_name: "ransomware".to_string(),
    }
}

fn generate_cryptominer_sample() -> TrainingSample {
    // Cryptominer: Very high IPC, low cache misses (compute bound)
    let instructions = (3_000_000.0 + random_f32(0.0, 5_000_000.0)) as u64;
    let counters = CounterValues {
        cycles: (instructions as f32 / (2.0 + random_f32(0.0, 1.5))) as u64, // High IPC!
        instructions,
        llc_misses: (500.0 + random_f32(0.0, 5_000.0)) as u64, // Low - cache friendly
        llc_references: (10_000.0 + random_f32(0.0, 50_000.0)) as u64,
        branch_instructions: (300_000.0 + random_f32(0.0, 700_000.0)) as u64,
        branch_misses: (1_000.0 + random_f32(0.0, 10_000.0)) as u64, // Low - predictable
        tlb_misses: (100.0 + random_f32(0.0, 1_000.0)) as u64,
        context_switches: (0.0 + random_f32(0.0, 5.0)) as u64, // Low
    };
    
    TrainingSample {
        features: counters.to_feature_vector(100),
        label: 2,
        class_name: "cryptominer".to_string(),
    }
}

fn generate_spyware_sample() -> TrainingSample {
    // Spyware: Periodic bursts, moderate activity
    let counters = CounterValues {
        cycles: (100_000.0 + random_f32(0.0, 500_000.0)) as u64,
        instructions: (150_000.0 + random_f32(0.0, 750_000.0)) as u64,
        llc_misses: (5_000.0 + random_f32(0.0, 30_000.0)) as u64,
        llc_references: (30_000.0 + random_f32(0.0, 100_000.0)) as u64,
        branch_instructions: (50_000.0 + random_f32(0.0, 200_000.0)) as u64,
        branch_misses: (5_000.0 + random_f32(0.0, 20_000.0)) as u64,
        tlb_misses: (1_000.0 + random_f32(0.0, 10_000.0)) as u64,
        context_switches: (20.0 + random_f32(0.0, 100.0)) as u64, // High - polling
    };
    
    TrainingSample {
        features: counters.to_feature_vector(100),
        label: 3,
        class_name: "spyware".to_string(),
    }
}

fn generate_rootkit_sample() -> TrainingSample {
    // Rootkit: High branch mispredictions (hooks), syscall overhead
    let counters = CounterValues {
        cycles: (200_000.0 + random_f32(0.0, 600_000.0)) as u64,
        instructions: (180_000.0 + random_f32(0.0, 540_000.0)) as u64,
        llc_misses: (10_000.0 + random_f32(0.0, 50_000.0)) as u64,
        llc_references: (60_000.0 + random_f32(0.0, 150_000.0)) as u64,
        branch_instructions: (40_000.0 + random_f32(0.0, 100_000.0)) as u64,
        branch_misses: (15_000.0 + random_f32(0.0, 35_000.0)) as u64, // Very high!
        tlb_misses: (5_000.0 + random_f32(0.0, 20_000.0)) as u64,
        context_switches: (30.0 + random_f32(0.0, 70.0)) as u64,
    };
    
    TrainingSample {
        features: counters.to_feature_vector(100),
        label: 4,
        class_name: "rootkit".to_string(),
    }
}

fn generate_trojan_sample() -> TrainingSample {
    // Trojan: Mixed behavior, network activity
    let counters = CounterValues {
        cycles: (300_000.0 + random_f32(0.0, 1_000_000.0)) as u64,
        instructions: (350_000.0 + random_f32(0.0, 1_200_000.0)) as u64,
        llc_misses: (8_000.0 + random_f32(0.0, 40_000.0)) as u64,
        llc_references: (50_000.0 + random_f32(0.0, 150_000.0)) as u64,
        branch_instructions: (80_000.0 + random_f32(0.0, 250_000.0)) as u64,
        branch_misses: (6_000.0 + random_f32(0.0, 25_000.0)) as u64,
        tlb_misses: (2_000.0 + random_f32(0.0, 12_000.0)) as u64,
        context_switches: (15.0 + random_f32(0.0, 60.0)) as u64,
    };
    
    TrainingSample {
        features: counters.to_feature_vector(100),
        label: 5,
        class_name: "trojan".to_string(),
    }
}

fn generate_worm_sample() -> TrainingSample {
    // Worm: Network scanning, self-propagation
    let counters = CounterValues {
        cycles: (400_000.0 + random_f32(0.0, 800_000.0)) as u64,
        instructions: (500_000.0 + random_f32(0.0, 1_000_000.0)) as u64,
        llc_misses: (15_000.0 + random_f32(0.0, 60_000.0)) as u64,
        llc_references: (80_000.0 + random_f32(0.0, 200_000.0)) as u64,
        branch_instructions: (120_000.0 + random_f32(0.0, 300_000.0)) as u64,
        branch_misses: (10_000.0 + random_f32(0.0, 30_000.0)) as u64,
        tlb_misses: (3_000.0 + random_f32(0.0, 15_000.0)) as u64,
        context_switches: (25.0 + random_f32(0.0, 80.0)) as u64,
    };
    
    TrainingSample {
        features: counters.to_feature_vector(100),
        label: 6,
        class_name: "worm".to_string(),
    }
}

/// Save training data to CSV.
pub fn save_to_csv(samples: &[TrainingSample], path: &Path) -> std::io::Result<()> {
    use std::io::Write;
    
    let mut file = std::fs::File::create(path)?;
    
    // Header
    writeln!(file, "cycles,instructions,ipc,llc_misses,llc_refs,mpki,branch_instr,branch_misses,branch_miss_rate,tlb_misses,ctx_switches,time_window,label,class")?;
    
    for sample in samples {
        writeln!(
            file,
            "{},{},{},{},{},{},{},{},{},{},{},{},{},{}",
            sample.features[0],
            sample.features[1],
            sample.features[2],
            sample.features[3],
            sample.features[4],
            sample.features[5],
            sample.features[6],
            sample.features[7],
            sample.features[8],
            sample.features[9],
            sample.features[10],
            sample.features[11],
            sample.label,
            sample.class_name
        )?;
    }
    
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_generate_training_data() {
        let samples = generate_training_data();
        assert!(!samples.is_empty());
        
        // Count by class
        let benign = samples.iter().filter(|s| s.label == 0).count();
        let ransomware = samples.iter().filter(|s| s.label == 1).count();
        
        assert!(benign > ransomware); // More benign than malware
    }

    #[test]
    fn test_feature_vector_length() {
        let sample = generate_benign_sample();
        assert_eq!(sample.features.len(), 12);
    }
}
