//! Scan command implementation.

use anyhow::Result;
use athena_core::CounterValues;
use athena_ml::{MlPipeline, PipelineConfig};
use std::path::Path;

/// Run file/directory scan.
pub async fn run(path: &Path, recursive: bool) -> Result<()> {
    println!("Scanning: {}", path.display());
    
    if !path.exists() {
        anyhow::bail!("Path does not exist: {}", path.display());
    }
    
    let mut pipeline = MlPipeline::new(PipelineConfig::default());
    let mut files_scanned = 0;
    let mut threats_found = 0;
    
    if path.is_file() {
        let result = scan_file(&mut pipeline, path)?;
        files_scanned = 1;
        if result { threats_found = 1; }
    } else if path.is_dir() {
        let (scanned, threats) = scan_directory(&mut pipeline, path, recursive)?;
        files_scanned = scanned;
        threats_found = threats;
    }
    
    println!();
    println!("Scan complete:");
    println!("  Files scanned: {}", files_scanned);
    println!("  Threats found: {}", threats_found);
    
    if threats_found > 0 {
        println!();
        println!("⚠️  Run 'athena quarantine list' to see quarantined items");
    }
    
    Ok(())
}

fn scan_file(pipeline: &mut MlPipeline, path: &Path) -> Result<bool> {
    // In production, would analyze file behavior
    // For now, simulate with mock HPC values
    let counters = simulate_file_analysis(path)?;
    let features = counters.to_feature_vector(100);
    
    let threat = pipeline.process_features(&features);
    
    if threat.class.is_threat() {
        println!("  [THREAT] {} - {} ({:.1}%)", 
            path.display(),
            threat.class,
            threat.confidence * 100.0
        );
        return Ok(true);
    }
    
    println!("  [OK] {}", path.display());
    Ok(false)
}

fn scan_directory(
    pipeline: &mut MlPipeline,
    dir: &Path,
    recursive: bool,
) -> Result<(usize, usize)> {
    let mut files_scanned = 0;
    let mut threats_found = 0;
    
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        
        if path.is_file() {
            files_scanned += 1;
            if scan_file(pipeline, &path)? {
                threats_found += 1;
            }
        } else if path.is_dir() && recursive {
            let (s, t) = scan_directory(pipeline, &path, recursive)?;
            files_scanned += s;
            threats_found += t;
        }
    }
    
    Ok((files_scanned, threats_found))
}

fn simulate_file_analysis(path: &Path) -> Result<CounterValues> {
    // Get file metadata for simulation
    let metadata = std::fs::metadata(path)?;
    let size = metadata.len();
    
    // Simulate HPC values based on file properties
    // In production, would actually execute/emulate the file
    Ok(CounterValues {
        cycles: 1_000_000 + (size % 1_000_000),
        instructions: 1_500_000 + (size % 500_000),
        llc_misses: 5_000 + (size % 10_000),
        llc_references: 100_000,
        branch_instructions: 200_000,
        branch_misses: 5_000,
        tlb_misses: 1_000,
        context_switches: 10,
    })
}
