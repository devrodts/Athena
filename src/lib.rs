//! ATHENA - Hardware-based Malware Detection and Removal System
//!
//! This is the main library entry point providing access to all ATHENA functionality.

pub use athena_core as core;
pub use athena_hal as hal;
pub use athena_ml as ml;
pub use athena_collector as collector;
pub use athena_response as response;

/// ATHENA version
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// ATHENA banner
pub fn banner() -> &'static str {
    r#"
    ╔═══════════════════════════════════════╗
    ║          ATHENA SECURITY              ║
    ║   Hardware-based Malware Detection    ║
    ║        Ἀθηνᾶ - Silicon Sovereignty   ║
    ╚═══════════════════════════════════════╝
    "#
}
