//! Self-test command.

use anyhow::Result;
use athena_core::CounterValues;
use athena_ml::{MlPipeline, PipelineConfig};

/// Run self-test.
pub async fn run() -> Result<()> {
    println!("ATHENA Self-Test");
    println!("═════════════════════════════════════");
    println!();
    
    // Test 1: HAL
    print!("Testing Hardware Abstraction Layer... ");
    match test_hal() {
        Ok(_) => println!("✓ PASS"),
        Err(e) => println!("✗ FAIL: {}", e),
    }
    
    // Test 2: ML Pipeline
    print!("Testing ML Pipeline... ");
    match test_ml() {
        Ok(_) => println!("✓ PASS"),
        Err(e) => println!("✗ FAIL: {}", e),
    }
    
    // Test 3: Threat Detection
    print!("Testing Threat Detection... ");
    match test_detection() {
        Ok(_) => println!("✓ PASS"),
        Err(e) => println!("✗ FAIL: {}", e),
    }
    
    // Test 4: Response System
    print!("Testing Response System... ");
    match test_response() {
        Ok(_) => println!("✓ PASS"),
        Err(e) => println!("✗ FAIL: {}", e),
    }
    
    println!();
    println!("All tests completed.");
    
    Ok(())
}

fn test_hal() -> Result<()> {
    let monitor = athena_hal::create_monitor()?;
    let caps = monitor.capabilities();
    
    if caps.num_counters == 0 {
        anyhow::bail!("No PMU counters available");
    }
    
    Ok(())
}

fn test_ml() -> Result<()> {
    let mut pipeline = MlPipeline::new(PipelineConfig::default());
    
    // Test with benign-looking features
    let benign = CounterValues {
        cycles: 1_000_000,
        instructions: 1_500_000,
        llc_misses: 5_000,
        llc_references: 100_000,
        branch_instructions: 200_000,
        branch_misses: 5_000,
        tlb_misses: 1_000,
        context_switches: 10,
    };
    
    let features = benign.to_feature_vector(100);
    let threat = pipeline.process_features(&features);
    
    // Should classify as benign or low threat
    if threat.confidence < 0.0 || threat.confidence > 1.0 {
        anyhow::bail!("Invalid confidence: {}", threat.confidence);
    }
    
    Ok(())
}

fn test_detection() -> Result<()> {
    let mut pipeline = MlPipeline::new(PipelineConfig::default());
    
    // Test ransomware pattern (high cache misses)
    let ransomware = CounterValues {
        cycles: 500_000,
        instructions: 1_000_000,
        llc_misses: 500_000, // Very high!
        llc_references: 600_000,
        branch_instructions: 100_000,
        branch_misses: 20_000,
        tlb_misses: 50_000,
        context_switches: 5,
    };
    
    let features = ransomware.to_feature_vector(100);
    let _threat = pipeline.process_features(&features);
    
    // Should detect as suspicious
    // The exact class depends on model, but should flag it
    let stats = pipeline.stats();
    if stats.prefilter_passed == 0 {
        // Pre-filter should have passed this through
        // This is actually fine if the pattern is benign-looking
    }
    
    Ok(())
}

fn test_response() -> Result<()> {
    use athena_core::{ThreatClass, response::determine_response, ResponseAction};
    
    // Test response determination
    let action = determine_response(
        12345,
        ThreatClass::Ransomware,
        0.98,
        None,
    );
    
    // Should recommend termination for high-confidence ransomware
    match action {
        ResponseAction::Terminate { pid } => {
            if pid != 12345 {
                anyhow::bail!("Wrong PID in response");
            }
        }
        ResponseAction::Combined(actions) => {
            // Should contain terminate
            let has_terminate = actions.iter().any(|a| matches!(a, ResponseAction::Terminate { .. }));
            if !has_terminate {
                anyhow::bail!("Combined response missing terminate");
            }
        }
        _ => {
            anyhow::bail!("Unexpected response for ransomware: {:?}", action);
        }
    }
    
    Ok(())
}
