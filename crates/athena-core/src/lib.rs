//! # ATHENA Core
//!
//! Core types, traits, and utilities for the ATHENA malware detection system.
//!
//! This crate provides:
//! - Common error types
//! - Configuration management
//! - Hardware event types
//! - Threat classification types
//! - Response action types

pub mod config;
pub mod error;
pub mod event;
pub mod threat;
pub mod response;

pub use config::Config;
pub use error::{Error, Result};
pub use event::{HardwareEvent, CounterValues};
pub use threat::{ThreatClass, ThreatInfo, Verdict};
pub use response::{ResponseAction, ResponseLevel};
