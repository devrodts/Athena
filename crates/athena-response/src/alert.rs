//! Alert system for threat notifications.

use athena_core::{Result, Error, response::AlertLevel};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::sync::Mutex;

/// Alert entry.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Alert {
    /// Unique ID
    pub id: u64,
    
    /// Alert level
    pub level: AlertLevel,
    
    /// Message
    pub message: String,
    
    /// Timestamp
    pub timestamp: DateTime<Utc>,
    
    /// Acknowledged
    pub acknowledged: bool,
}

/// Alert manager.
pub struct AlertManager {
    log_path: PathBuf,
    alerts: Arc<Mutex<Vec<Alert>>>,
    next_id: Arc<Mutex<u64>>,
}

impl AlertManager {
    /// Create new alert manager.
    pub fn new(log_path: &Path) -> Self {
        std::fs::create_dir_all(log_path).ok();
        
        Self {
            log_path: log_path.to_path_buf(),
            alerts: Arc::new(Mutex::new(Vec::new())),
            next_id: Arc::new(Mutex::new(1)),
        }
    }
    
    /// Send an alert.
    pub async fn send(&self, level: AlertLevel, message: String) -> Result<Alert> {
        let mut next_id = self.next_id.lock().await;
        let id = *next_id;
        *next_id += 1;
        
        let alert = Alert {
            id,
            level,
            message: message.clone(),
            timestamp: Utc::now(),
            acknowledged: false,
        };
        
        // Log to file
        self.log_alert(&alert).await?;
        
        // Store in memory
        let mut alerts = self.alerts.lock().await;
        alerts.push(alert.clone());
        
        // Keep only last 1000 alerts
        if alerts.len() > 1000 {
            alerts.remove(0);
        }
        
        // Log based on level
        match level {
            AlertLevel::Info => tracing::info!("[ALERT] {}", message),
            AlertLevel::Warning => tracing::warn!("[ALERT] {}", message),
            AlertLevel::Critical => tracing::error!("[ALERT] {}", message),
        }
        
        Ok(alert)
    }
    
    /// Log alert to file.
    async fn log_alert(&self, alert: &Alert) -> Result<()> {
        let log_file = self.log_path.join("alerts.log");
        
        let line = format!(
            "[{}] [{}] {}\n",
            alert.timestamp.format("%Y-%m-%d %H:%M:%S"),
            match alert.level {
                AlertLevel::Info => "INFO",
                AlertLevel::Warning => "WARN",
                AlertLevel::Critical => "CRIT",
            },
            alert.message
        );
        
        use std::io::Write;
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&log_file)?;
        
        file.write_all(line.as_bytes())?;
        
        Ok(())
    }
    
    /// Get all alerts.
    pub async fn list(&self) -> Vec<Alert> {
        let alerts = self.alerts.lock().await;
        alerts.clone()
    }
    
    /// Get unacknowledged alerts.
    pub async fn unacknowledged(&self) -> Vec<Alert> {
        let alerts = self.alerts.lock().await;
        alerts.iter()
            .filter(|a| !a.acknowledged)
            .cloned()
            .collect()
    }
    
    /// Acknowledge an alert.
    pub async fn acknowledge(&self, id: u64) -> Result<()> {
        let mut alerts = self.alerts.lock().await;
        
        let alert = alerts.iter_mut()
            .find(|a| a.id == id)
            .ok_or_else(|| Error::Internal(format!("Alert {} not found", id)))?;
        
        alert.acknowledged = true;
        
        Ok(())
    }
    
    /// Get alert count by level.
    pub async fn count_by_level(&self) -> (u64, u64, u64) {
        let alerts = self.alerts.lock().await;
        
        let info = alerts.iter().filter(|a| a.level == AlertLevel::Info).count() as u64;
        let warn = alerts.iter().filter(|a| a.level == AlertLevel::Warning).count() as u64;
        let crit = alerts.iter().filter(|a| a.level == AlertLevel::Critical).count() as u64;
        
        (info, warn, crit)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[tokio::test]
    async fn test_alert_send() {
        let dir = tempdir().unwrap();
        let manager = AlertManager::new(dir.path());
        
        let alert = manager.send(AlertLevel::Warning, "Test alert".to_string())
            .await
            .unwrap();
        
        assert_eq!(alert.level, AlertLevel::Warning);
        assert_eq!(alert.message, "Test alert");
        assert!(!alert.acknowledged);
    }

    #[tokio::test]
    async fn test_alert_acknowledge() {
        let dir = tempdir().unwrap();
        let manager = AlertManager::new(dir.path());
        
        let alert = manager.send(AlertLevel::Info, "Test".to_string())
            .await
            .unwrap();
        
        manager.acknowledge(alert.id).await.unwrap();
        
        let alerts = manager.list().await;
        assert!(alerts[0].acknowledged);
    }

    #[tokio::test]
    async fn test_alert_count() {
        let dir = tempdir().unwrap();
        let manager = AlertManager::new(dir.path());
        
        manager.send(AlertLevel::Info, "Info 1".to_string()).await.unwrap();
        manager.send(AlertLevel::Info, "Info 2".to_string()).await.unwrap();
        manager.send(AlertLevel::Warning, "Warn 1".to_string()).await.unwrap();
        manager.send(AlertLevel::Critical, "Crit 1".to_string()).await.unwrap();
        
        let (info, warn, crit) = manager.count_by_level().await;
        assert_eq!(info, 2);
        assert_eq!(warn, 1);
        assert_eq!(crit, 1);
    }
}
