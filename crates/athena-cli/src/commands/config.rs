//! Configuration management commands.

use anyhow::Result;
use athena_core::Config;
use std::path::Path;

/// Show current configuration.
pub async fn show(config_path: &Path) -> Result<()> {
    if !config_path.exists() {
        println!("Configuration file not found: {}", config_path.display());
        println!("Run 'athena config init' to create default configuration.");
        return Ok(());
    }
    
    let content = std::fs::read_to_string(config_path)?;
    println!("Configuration ({}):", config_path.display());
    println!("═════════════════════════════════════");
    println!("{}", content);
    
    Ok(())
}

/// Set a configuration value.
pub async fn set(config_path: &Path, key: &str, value: &str) -> Result<()> {
    let mut config = if config_path.exists() {
        Config::load(config_path)?
    } else {
        Config::default()
    };
    
    // Parse key path and set value
    match key {
        "collector.sample_rate_ms" => {
            config.collector.sample_rate_ms = value.parse()?;
        }
        "ml.confidence_threshold" => {
            config.ml.confidence_threshold = value.parse()?;
        }
        "ml.anomaly_threshold" => {
            config.ml.anomaly_threshold = value.parse()?;
        }
        "response.auto_terminate" => {
            config.response.auto_terminate = value.parse()?;
        }
        "response.auto_quarantine" => {
            config.response.auto_quarantine = value.parse()?;
        }
        "logging.level" => {
            config.logging.level = value.to_string();
        }
        _ => {
            anyhow::bail!("Unknown configuration key: {}", key);
        }
    }
    
    // Ensure parent directory exists
    if let Some(parent) = config_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    
    config.save(config_path)?;
    println!("✓ Set {} = {}", key, value);
    
    Ok(())
}

/// Initialize default configuration.
pub async fn init(config_path: &Path) -> Result<()> {
    if config_path.exists() {
        println!("Configuration already exists: {}", config_path.display());
        println!("Remove it first or use 'athena config set' to modify.");
        return Ok(());
    }
    
    // Ensure parent directory exists
    if let Some(parent) = config_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    
    let config = Config::default();
    config.save(config_path)?;
    
    println!("✓ Created default configuration: {}", config_path.display());
    println!();
    println!("Edit the file or use 'athena config set <key> <value>' to modify.");
    
    Ok(())
}
