// Athena Core - Main Entry Point
// athena-core/src/main.rs

use std::sync::Arc;
use tokio::sync::mpsc;

mod collector;
mod ml;
mod response;
mod config;

use collector::Collector;
use ml::MlEngine;
use response::ResponseEngine;
use config::Config;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // Initialize logging
    tracing_subscriber::init();
    
    // Load configuration
    let config = Config::load("athena.toml")?;
    
    // Create channels for inter-component communication
    let (event_tx, event_rx) = mpsc::channel(1024);
    let (verdict_tx, verdict_rx) = mpsc::channel(256);
    
    // Initialize components
    let collector = Collector::new(&config, event_tx)?;
    let ml_engine = MlEngine::new(&config)?;
    let response_engine = ResponseEngine::new(&config)?;
    
    // Spawn collector task
    let collector_handle = tokio::spawn(async move {
        collector.run().await
    });
    
    // Spawn ML processing task
    let ml_handle = tokio::spawn(async move {
        process_events(event_rx, ml_engine, verdict_tx).await
    });
    
    // Spawn response task
    let response_handle = tokio::spawn(async move {
        process_verdicts(verdict_rx, response_engine).await
    });
    
    // Wait for all tasks
    tokio::try_join!(collector_handle, ml_handle, response_handle)?;
    
    Ok(())
}

async fn process_events(
    mut rx: mpsc::Receiver<HardwareEvent>,
    engine: MlEngine,
    tx: mpsc::Sender<Verdict>,
) {
    while let Some(event) = rx.recv().await {
        let features = engine.preprocess(&event);
        let verdict = engine.classify(&features);
        
        if verdict.is_threat {
            let _ = tx.send(verdict).await;
        }
    }
}

async fn process_verdicts(
    mut rx: mpsc::Receiver<Verdict>,
    engine: ResponseEngine,
) {
    while let Some(verdict) = rx.recv().await {
        if let Err(e) = engine.execute(&verdict).await {
            tracing::error!("Response failed: {:?}", e);
        }
    }
}

// Hardware event structure
#[derive(Debug, Clone)]
pub struct HardwareEvent {
    pub timestamp: u64,
    pub pid: u32,
    pub comm: [u8; 16],
    pub cycles: u64,
    pub instructions: u64,
    pub cache_misses: u64,
    pub branch_misses: u64,
}

// Classification verdict
#[derive(Debug, Clone)]
pub struct Verdict {
    pub pid: u32,
    pub class: ThreatClass,
    pub confidence: f32,
    pub anomaly_score: f32,
    pub is_threat: bool,
    pub recommended_action: Action,
}

#[derive(Debug, Clone, Copy)]
pub enum ThreatClass {
    Benign,
    Ransomware,
    Cryptominer,
    Spyware,
    Rootkit,
    Unknown,
}

#[derive(Debug, Clone, Copy)]
pub enum Action {
    Monitor,
    Alert,
    Suspend,
    Terminate,
    Quarantine,
}
