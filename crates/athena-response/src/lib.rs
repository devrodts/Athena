//! # ATHENA Response Engine
//!
//! Execute response actions against detected threats.

pub mod executor;
pub mod quarantine;
pub mod alert;

pub use executor::{ResponseExecutor, ExecutorConfig};
pub use quarantine::{QuarantineManager, QuarantineEntry};
pub use alert::{AlertManager, Alert};
