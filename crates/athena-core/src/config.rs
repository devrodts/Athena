//! Configuration management for ATHENA.

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use crate::{Error, Result};

/// Main ATHENA configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    /// Collector configuration
    pub collector: CollectorConfig,
    
    /// ML engine configuration
    pub ml: MlConfig,
    
    /// Response engine configuration
    pub response: ResponseConfig,
    
    /// Quarantine configuration
    pub quarantine: QuarantineConfig,
    
    /// Logging configuration
    pub logging: LoggingConfig,
}

/// Collector configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CollectorConfig {
    /// Sample rate in milliseconds
    #[serde(default = "default_sample_rate")]
    pub sample_rate_ms: u64,
    
    /// Ring buffer size in KB
    #[serde(default = "default_buffer_size")]
    pub buffer_size_kb: usize,
    
    /// HPC events to collect
    #[serde(default = "default_events")]
    pub events: Vec<String>,
}

/// ML engine configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MlConfig {
    /// Path to ONNX model
    pub model_path: PathBuf,
    
    /// Confidence threshold for threat classification
    #[serde(default = "default_confidence")]
    pub confidence_threshold: f32,
    
    /// Anomaly score threshold
    #[serde(default = "default_anomaly")]
    pub anomaly_threshold: f32,
}

/// Response engine configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResponseConfig {
    /// Auto-terminate threats
    #[serde(default = "default_true")]
    pub auto_terminate: bool,
    
    /// Auto-quarantine binaries
    #[serde(default = "default_true")]
    pub auto_quarantine: bool,
    
    /// Minimum confidence for auto-response
    #[serde(default = "default_auto_confidence")]
    pub auto_response_threshold: f32,
}

/// Quarantine configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuarantineConfig {
    /// Quarantine directory path
    #[serde(default = "default_quarantine_path")]
    pub path: PathBuf,
    
    /// Retention period in days
    #[serde(default = "default_retention")]
    pub retention_days: u32,
    
    /// Maximum size in GB
    #[serde(default = "default_max_size")]
    pub max_size_gb: u32,
}

/// Logging configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoggingConfig {
    /// Log level
    #[serde(default = "default_log_level")]
    pub level: String,
    
    /// Log file path
    pub file: Option<PathBuf>,
    
    /// Maximum log file size in MB
    #[serde(default = "default_log_size")]
    pub max_size_mb: u32,
}

// Default value functions
fn default_sample_rate() -> u64 { 100 }
fn default_buffer_size() -> usize { 256 }
fn default_events() -> Vec<String> {
    vec![
        "cycles".to_string(),
        "instructions".to_string(),
        "cache_misses".to_string(),
        "branch_misses".to_string(),
    ]
}
fn default_confidence() -> f32 { 0.8 }
fn default_anomaly() -> f32 { -0.5 }
fn default_true() -> bool { true }
fn default_auto_confidence() -> f32 { 0.95 }
fn default_quarantine_path() -> PathBuf { PathBuf::from("/var/athena/quarantine") }
fn default_retention() -> u32 { 90 }
fn default_max_size() -> u32 { 20 }
fn default_log_level() -> String { "info".to_string() }
fn default_log_size() -> u32 { 100 }

impl Config {
    /// Load configuration from a TOML file.
    pub fn load<P: AsRef<Path>>(path: P) -> Result<Self> {
        let content = std::fs::read_to_string(path.as_ref())
            .map_err(|e| Error::Config(format!("Failed to read config: {}", e)))?;
        
        toml::from_str(&content)
            .map_err(|e| Error::Config(format!("Failed to parse config: {}", e)))
    }
    
    /// Save configuration to a TOML file.
    pub fn save<P: AsRef<Path>>(&self, path: P) -> Result<()> {
        let content = toml::to_string_pretty(self)
            .map_err(|e| Error::Config(format!("Failed to serialize config: {}", e)))?;
        
        std::fs::write(path.as_ref(), content)?;
        Ok(())
    }
    
    /// Create default configuration.
    pub fn default_config() -> Self {
        Self {
            collector: CollectorConfig {
                sample_rate_ms: default_sample_rate(),
                buffer_size_kb: default_buffer_size(),
                events: default_events(),
            },
            ml: MlConfig {
                model_path: PathBuf::from("models/random_forest.onnx"),
                confidence_threshold: default_confidence(),
                anomaly_threshold: default_anomaly(),
            },
            response: ResponseConfig {
                auto_terminate: true,
                auto_quarantine: true,
                auto_response_threshold: default_auto_confidence(),
            },
            quarantine: QuarantineConfig {
                path: default_quarantine_path(),
                retention_days: default_retention(),
                max_size_gb: default_max_size(),
            },
            logging: LoggingConfig {
                level: default_log_level(),
                file: Some(PathBuf::from("/var/log/athena/athena.log")),
                max_size_mb: default_log_size(),
            },
        }
    }
}

impl Default for Config {
    fn default() -> Self {
        Self::default_config()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn test_default_config() {
        let config = Config::default();
        assert_eq!(config.collector.sample_rate_ms, 100);
        assert_eq!(config.ml.confidence_threshold, 0.8);
        assert!(config.response.auto_terminate);
    }

    #[test]
    fn test_config_save_load() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("config.toml");
        
        let config = Config::default();
        config.save(&path).unwrap();
        
        let loaded = Config::load(&path).unwrap();
        assert_eq!(loaded.collector.sample_rate_ms, config.collector.sample_rate_ms);
    }

    #[test]
    fn test_config_load_nonexistent() {
        let result = Config::load("/nonexistent/config.toml");
        assert!(result.is_err());
    }
}
