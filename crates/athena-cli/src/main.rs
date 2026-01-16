//! ATHENA CLI - Command-line interface for the ATHENA malware detection system.

use anyhow::Result;
use clap::{Parser, Subcommand};
use std::path::PathBuf;
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt};

mod daemon;
mod commands;

use commands::{scan, status, quarantine, config as config_cmd};

/// ATHENA - Hardware-based Malware Detection System
#[derive(Parser, Debug)]
#[command(name = "athena")]
#[command(author, version, about, long_about = None)]
struct Cli {
    /// Configuration file path
    #[arg(short, long, default_value = "/etc/athena/config.toml")]
    config: PathBuf,
    
    /// Verbose output
    #[arg(short, long, action = clap::ArgAction::Count)]
    verbose: u8,
    
    /// Log file path
    #[arg(long)]
    log_file: Option<PathBuf>,
    
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Start ATHENA daemon
    Start {
        /// Run in foreground
        #[arg(short, long)]
        foreground: bool,
    },
    
    /// Stop ATHENA daemon
    Stop,
    
    /// Show daemon status
    Status {
        /// Show detailed statistics
        #[arg(short, long)]
        detailed: bool,
    },
    
    /// Scan a file or directory
    Scan {
        /// Path to scan
        path: PathBuf,
        
        /// Recursive scan
        #[arg(short, long)]
        recursive: bool,
    },
    
    /// Manage quarantine
    Quarantine {
        #[command(subcommand)]
        action: QuarantineAction,
    },
    
    /// Manage configuration
    Config {
        #[command(subcommand)]
        action: ConfigAction,
    },
    
    /// View alerts
    Alerts {
        /// Show only unacknowledged
        #[arg(short, long)]
        unread: bool,
        
        /// Maximum number to show
        #[arg(short, long, default_value = "10")]
        limit: usize,
    },
    
    /// Run self-test
    Test,
    
    /// Scan entire system (all drives)
    Fullscan,
    
    /// Quick scan - Memory, CPU, and Network only
    Quickscan,
    
    /// Run threat detection tests
    ThreatTest,
    
    /// Manage Windows service
    Service {
        #[command(subcommand)]
        action: ServiceAction,
    },
    
    /// Real-time protection (file system monitoring)
    Protect {
        /// Paths to monitor (defaults to Downloads, Desktop, Temp)
        #[arg(short, long)]
        paths: Vec<PathBuf>,
    },
}

#[derive(Subcommand, Debug)]
enum ServiceAction {
    /// Install ATHENA as a Windows service
    Install,
    
    /// Uninstall ATHENA Windows service
    Uninstall,
    
    /// Check service status
    Status,
}

#[derive(Subcommand, Debug)]
enum QuarantineAction {
    /// List quarantined items
    List,
    
    /// Show item details
    Show { id: String },
    
    /// Restore item to original location
    Restore { id: String },
    
    /// Delete item permanently
    Delete { id: String },
}

#[derive(Subcommand, Debug)]
enum ConfigAction {
    /// Show current configuration
    Show,
    
    /// Set a configuration value
    Set { key: String, value: String },
    
    /// Generate default configuration
    Init,
}

fn setup_logging(verbose: u8, _log_file: Option<&PathBuf>) {
    let filter = match verbose {
        0 => "athena=info",
        1 => "athena=debug",
        _ => "athena=trace,debug",
    };
    
    let subscriber = tracing_subscriber::registry()
        .with(
            tracing_subscriber::fmt::layer()
                .with_target(false)
                .with_level(true)
        )
        .with(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new(filter))
        );
    
    subscriber.init();
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    
    setup_logging(cli.verbose, cli.log_file.as_ref());
    
    match cli.command {
        Commands::Start { foreground } => {
            daemon::start(&cli.config, foreground).await
        }
        
        Commands::Stop => {
            daemon::stop().await
        }
        
        Commands::Status { detailed } => {
            status::show(detailed).await
        }
        
        Commands::Scan { path, recursive } => {
            scan::run(&path, recursive).await
        }
        
        Commands::Quarantine { action } => {
            match action {
                QuarantineAction::List => quarantine::list(&cli.config).await,
                QuarantineAction::Show { id } => quarantine::show(&cli.config, &id).await,
                QuarantineAction::Restore { id } => quarantine::restore(&cli.config, &id).await,
                QuarantineAction::Delete { id } => quarantine::delete(&cli.config, &id).await,
            }
        }
        
        Commands::Config { action } => {
            match action {
                ConfigAction::Show => config_cmd::show(&cli.config).await,
                ConfigAction::Set { key, value } => config_cmd::set(&cli.config, &key, &value).await,
                ConfigAction::Init => config_cmd::init(&cli.config).await,
            }
        }
        
        Commands::Alerts { unread, limit } => {
            commands::alerts::show(unread, limit).await
        }
        
        Commands::Test => {
            commands::test::run().await
        }
        
        Commands::Fullscan => {
            commands::fullscan::run().await
        }
        
        Commands::Quickscan => {
            commands::quickscan::run().await
        }
        
        Commands::ThreatTest => {
            commands::threat_tests::run_all_tests().await
        }
        
        Commands::Service { action } => {
            match action {
                ServiceAction::Install => daemon::install_service().await,
                ServiceAction::Uninstall => daemon::uninstall_service().await,
                ServiceAction::Status => daemon::service_status().await,
            }
        }
        
        Commands::Protect { paths } => {
            commands::realtime::run(paths).await
        }
    }
}
