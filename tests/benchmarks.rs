//! Benchmarks for ATHENA performance measurement.

use std::time::{Duration, Instant};

/// Benchmark runner helper.
pub struct Benchmark {
    name: String,
    iterations: usize,
    warmup: usize,
}

impl Benchmark {
    pub fn new(name: &str, iterations: usize) -> Self {
        Self {
            name: name.to_string(),
            iterations,
            warmup: iterations / 10,
        }
    }
    
    pub fn run<F: FnMut()>(&self, mut f: F) -> BenchmarkResult {
        // Warmup
        for _ in 0..self.warmup {
            f();
        }
        
        // Timed run
        let start = Instant::now();
        for _ in 0..self.iterations {
            f();
        }
        let elapsed = start.elapsed();
        
        BenchmarkResult {
            name: self.name.clone(),
            iterations: self.iterations,
            total_time: elapsed,
            ns_per_op: elapsed.as_nanos() / self.iterations as u128,
            ops_per_sec: self.iterations as f64 / elapsed.as_secs_f64(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct BenchmarkResult {
    pub name: String,
    pub iterations: usize,
    pub total_time: Duration,
    pub ns_per_op: u128,
    pub ops_per_sec: f64,
}

impl std::fmt::Display for BenchmarkResult {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f, 
            "{}: {} ns/op ({:.2} ops/sec) [{} iterations in {:?}]",
            self.name,
            self.ns_per_op,
            self.ops_per_sec,
            self.iterations,
            self.total_time
        )
    }
}

#[cfg(test)]
mod bench_tests {
    use super::*;

    /// Benchmark feature normalization.
    #[test]
    fn bench_feature_normalization() {
        use athena_ml::Preprocessor;
        
        let preprocessor = Preprocessor::with_defaults();
        let features = [1_000_000.0f32; 12];
        
        let result = Benchmark::new("normalize", 100_000).run(|| {
            let _ = preprocessor.normalize(&features);
        });
        
        println!("{}", result);
        assert!(result.ns_per_op < 1000, "Normalization too slow");
    }
    
    /// Benchmark Random Forest prediction.
   #[test]
    fn bench_random_forest() {
        use athena_ml::{RandomForestClassifier, Classifier};
        
        let rf = RandomForestClassifier::pretrained();
        let features = [0.0f32; 12];
        
        let result = Benchmark::new("random_forest", 10_000).run(|| {
            let _ = rf.predict(&features);
        });
        
        println!("{}", result);
        assert!(result.ns_per_op < 100_000, "RF prediction too slow");
    }
    
    /// Benchmark Isolation Forest scoring.
    #[test]
    fn bench_isolation_forest() {
        use athena_ml::{IsolationForest, AnomalyDetector};
        
        let forest = IsolationForest::pretrained();
        let features = [0.0f32; 12];
        
        let result = Benchmark::new("isolation_forest", 10_000).run(|| {
            let _ = forest.score(&features);
        });
        
        println!("{}", result);
        assert!(result.ns_per_op < 50_000, "IF scoring too slow");
    }
    
    /// Benchmark full ML pipeline.
    #[test]
    fn bench_ml_pipeline() {
        use athena_ml::{MlPipeline, PipelineConfig};
        use athena_core::{HardwareEvent, CounterValues};
        
        let mut pipeline = MlPipeline::new(PipelineConfig::default());
        let event = HardwareEvent::new(
            1234,
            "bench".to_string(),
            CounterValues::default(),
        );
        
        let result = Benchmark::new("ml_pipeline", 10_000).run(|| {
            let _ = pipeline.process(&event);
        });
        
        println!("{}", result);
        // Should process at least 1000 events/sec
        assert!(result.ops_per_sec > 1000.0, "Pipeline too slow");
    }
    
    /// Benchmark event buffer operations.
    #[test]
    fn bench_event_buffer() {
        use athena_collector::EventBuffer;
        use athena_core::{HardwareEvent, CounterValues};
        
        let buffer = EventBuffer::new(10_000);
        
        let result = Benchmark::new("buffer_push", 100_000).run(|| {
            buffer.push(HardwareEvent::new(
                1234,
                "bench".to_string(),
                CounterValues::default(),
            ));
        });
        
        println!("{}", result);
        assert!(result.ns_per_op < 10_000, "Buffer push too slow");
    }
    
    /// Benchmark response action determination.
    #[test]
    fn bench_response_determination() {
        use athena_core::{ThreatClass, response::determine_response};
        
        let result = Benchmark::new("determine_response", 100_000).run(|| {
            let _ = determine_response(1234, ThreatClass::Ransomware, 0.95, None);
        });
        
        println!("{}", result);
        assert!(result.ns_per_op < 1000, "Response determination too slow");
    }
}
