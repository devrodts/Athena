//! # ATHENA Collector
//!
//! Event collection from hardware monitors with buffering and async processing.

pub mod collector;
pub mod buffer;

pub use collector::{Collector, CollectorConfig};
pub use buffer::EventBuffer;
