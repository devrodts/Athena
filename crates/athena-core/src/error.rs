//! Error types for ATHENA.

use thiserror::Error;

/// Main error type for ATHENA operations.
#[derive(Error, Debug)]
pub enum Error {
    #[error("Configuration error: {0}")]
    Config(String),

    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),

    #[error("Serialization error: {0}")]
    Serialization(String),

    #[error("Hardware error: {0}")]
    Hardware(String),

    #[error("ML inference error: {0}")]
    Inference(String),

    #[error("Collector error: {0}")]
    Collector(String),

    #[error("Response error: {0}")]
    Response(String),

    #[error("Process not found: PID {0}")]
    ProcessNotFound(u32),

    #[error("Permission denied: {0}")]
    PermissionDenied(String),

    #[error("Quarantine error: {0}")]
    Quarantine(String),

    #[error("Internal error: {0}")]
    Internal(String),
}

/// Result type alias using ATHENA Error.
pub type Result<T> = std::result::Result<T, Error>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_error_display() {
        let err = Error::Config("invalid path".to_string());
        assert_eq!(err.to_string(), "Configuration error: invalid path");
    }

    #[test]
    fn test_error_from_io() {
        let io_err = std::io::Error::new(std::io::ErrorKind::NotFound, "file not found");
        let err: Error = io_err.into();
        assert!(matches!(err, Error::Io(_)));
    }

    #[test]
    fn test_process_not_found() {
        let err = Error::ProcessNotFound(12345);
        assert_eq!(err.to_string(), "Process not found: PID 12345");
    }
}
