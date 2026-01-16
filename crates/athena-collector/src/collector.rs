//! Main collector implementation.

use athena_core::{HardwareEvent, Result, Error};
use athena_hal::{HardwareMonitor, MonitorConfig, create_monitor};
use crate::EventBuffer;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc;

/// Collector configuration.
#[derive(Debug, Clone)]
pub struct CollectorConfig {
    /// Sample rate in milliseconds
    pub sample_rate_ms: u64,
    
    /// Buffer capacity
    pub buffer_capacity: usize,
    
    /// Events to collect
    pub events: Vec<String>,
}

impl Default for CollectorConfig {
    fn default() -> Self {
        Self {
            sample_rate_ms: 100,
            buffer_capacity: 10000,
            events: vec![
                "cycles".to_string(),
                "instructions".to_string(),
                "cache_misses".to_string(),
                "branch_misses".to_string(),
            ],
        }
    }
}

/// Event collector.
pub struct Collector {
    monitor: Box<dyn HardwareMonitor>,
    buffer: EventBuffer,
    config: CollectorConfig,
    running: Arc<AtomicBool>,
    event_tx: Option<mpsc::Sender<HardwareEvent>>,
}

impl Collector {
    /// Create new collector with default monitor.
    pub fn new(config: CollectorConfig) -> Result<Self> {
        let monitor = create_monitor()?;
        Self::with_monitor(config, monitor)
    }
    
    /// Create collector with custom monitor.
    pub fn with_monitor(
        config: CollectorConfig,
        monitor: Box<dyn HardwareMonitor>,
    ) -> Result<Self> {
        Ok(Self {
            monitor,
            buffer: EventBuffer::new(config.buffer_capacity),
            config,
            running: Arc::new(AtomicBool::new(false)),
            event_tx: None,
        })
    }
    
    /// Set event channel for async processing.
    pub fn set_event_channel(&mut self, tx: mpsc::Sender<HardwareEvent>) {
        self.event_tx = Some(tx);
    }
    
    /// Initialize collector.
    pub fn init(&mut self) -> Result<()> {
        self.monitor.init()?;
        
        let monitor_config = MonitorConfig {
            sample_rate_ms: self.config.sample_rate_ms,
            events: self.config.events.clone(),
            target_pids: vec![],
        };
        
        self.monitor.configure(monitor_config)?;
        
        tracing::info!("Collector initialized with sample_rate={}ms", self.config.sample_rate_ms);
        Ok(())
    }
    
    /// Start collecting.
    pub fn start(&mut self) -> Result<()> {
        if self.running.load(Ordering::SeqCst) {
            return Err(Error::Collector("Already running".to_string()));
        }
        
        self.monitor.start()?;
        self.running.store(true, Ordering::SeqCst);
        
        tracing::info!("Collector started");
        Ok(())
    }
    
    /// Stop collecting.
    pub fn stop(&mut self) -> Result<()> {
        if !self.running.load(Ordering::SeqCst) {
            return Err(Error::Collector("Not running".to_string()));
        }
        
        self.running.store(false, Ordering::SeqCst);
        self.monitor.stop()?;
        
        tracing::info!("Collector stopped");
        Ok(())
    }
    
    /// Check if running.
    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::SeqCst)
    }
    
    /// Poll for events.
    pub fn poll(&mut self) -> Result<Vec<HardwareEvent>> {
        if !self.running.load(Ordering::SeqCst) {
            return Ok(vec![]);
        }
        
        let events = self.monitor.poll_events()?;
        
        // Store in buffer
        for event in &events {
            self.buffer.push(event.clone());
        }
        
        // Send to channel if set
        if let Some(tx) = &self.event_tx {
            for event in &events {
                let _ = tx.try_send(event.clone());
            }
        }
        
        Ok(events)
    }
    
    /// Run collection loop (blocking).
    pub async fn run(&mut self) -> Result<()> {
        let interval = Duration::from_millis(self.config.sample_rate_ms);
        let mut ticker = tokio::time::interval(interval);
        
        while self.running.load(Ordering::SeqCst) {
            ticker.tick().await;
            
            if let Err(e) = self.poll() {
                tracing::error!("Poll error: {}", e);
            }
        }
        
        Ok(())
    }
    
    /// Get buffered events.
    pub fn drain_buffer(&self) -> Vec<HardwareEvent> {
        self.buffer.drain_all()
    }
    
    /// Get buffer statistics.
    pub fn buffer_len(&self) -> usize {
        self.buffer.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use athena_hal::monitor::MockMonitor;

    #[test]
    fn test_collector_lifecycle() {
        let monitor = Box::new(MockMonitor::new());
        let mut collector = Collector::with_monitor(
            CollectorConfig::default(),
            monitor,
        ).unwrap();
        
        assert!(!collector.is_running());
        
        collector.init().unwrap();
        collector.start().unwrap();
        
        assert!(collector.is_running());
        
        let events = collector.poll().unwrap();
        assert!(!events.is_empty());
        
        collector.stop().unwrap();
        assert!(!collector.is_running());
    }

    #[test]
    fn test_collector_buffer() {
        let monitor = Box::new(MockMonitor::new());
        let mut collector = Collector::with_monitor(
            CollectorConfig::default(),
            monitor,
        ).unwrap();
        
        collector.init().unwrap();
        collector.start().unwrap();
        
        collector.poll().unwrap();
        collector.poll().unwrap();
        
        assert!(collector.buffer_len() > 0);
        
        let events = collector.drain_buffer();
        assert!(!events.is_empty());
        assert_eq!(collector.buffer_len(), 0);
    }

    #[tokio::test]
    async fn test_collector_with_channel() {
        let monitor = Box::new(MockMonitor::new());
        let mut collector = Collector::with_monitor(
            CollectorConfig::default(),
            monitor,
        ).unwrap();
        
        let (tx, mut rx) = mpsc::channel(100);
        collector.set_event_channel(tx);
        
        collector.init().unwrap();
        collector.start().unwrap();
        
        collector.poll().unwrap();
        
        // Should have received events
        let event = rx.try_recv();
        assert!(event.is_ok());
    }
}
