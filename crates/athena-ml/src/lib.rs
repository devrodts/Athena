//! # ATHENA ML Engine
//!
//! Machine learning engine for threat classification and anomaly detection.
//!
//! This crate provides:
//! - Feature preprocessing and normalization
//! - Random Forest classifier
//! - Isolation Forest anomaly detector
//! - OneR fast pre-filter
//! - Unified classification pipeline

pub mod preprocess;
pub mod classifier;
pub mod anomaly;
pub mod pipeline;

pub use preprocess::{Preprocessor, FeatureStats};
pub use classifier::{Classifier, RandomForestClassifier, ClassificationResult};
pub use anomaly::{AnomalyDetector, IsolationForest};
pub use pipeline::{MlPipeline, PipelineConfig};
