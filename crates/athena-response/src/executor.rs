//! Response action executor.

use athena_core::{ResponseAction, Result, Error, Verdict};
use crate::{QuarantineManager, AlertManager};
use std::path::PathBuf;

/// Executor configuration.
#[derive(Debug, Clone)]
pub struct ExecutorConfig {
    /// Allow auto-terminate
    pub auto_terminate: bool,
    
    /// Allow auto-quarantine
    pub auto_quarantine: bool,
    
    /// Confidence threshold for auto-response
    pub confidence_threshold: f32,
    
    /// Quarantine directory
    pub quarantine_path: PathBuf,
    
    /// Log directory
    pub log_path: PathBuf,
    
    /// Dry run mode (log only, no actions)
    pub dry_run: bool,
}

impl Default for ExecutorConfig {
    fn default() -> Self {
        Self {
            auto_terminate: true,
            auto_quarantine: true,
            confidence_threshold: 0.95,
            quarantine_path: PathBuf::from("/var/athena/quarantine"),
            log_path: PathBuf::from("/var/log/athena"),
            dry_run: false,
        }
    }
}

/// Response action executor.
pub struct ResponseExecutor {
    config: ExecutorConfig,
    quarantine: QuarantineManager,
    alerts: AlertManager,
    actions_executed: u64,
    processes_terminated: u64,
    files_quarantined: u64,
}

impl ResponseExecutor {
    /// Create new executor.
    pub fn new(config: ExecutorConfig) -> Result<Self> {
        let quarantine = QuarantineManager::new(&config.quarantine_path)?;
        let alerts = AlertManager::new(&config.log_path);
        
        Ok(Self {
            config,
            quarantine,
            alerts,
            actions_executed: 0,
            processes_terminated: 0,
            files_quarantined: 0,
        })
    }
    
    /// Execute a response action.
    pub async fn execute(&mut self, action: &ResponseAction) -> Result<()> {
        tracing::info!("Executing action: {:?}", action);
        
        if self.config.dry_run {
            tracing::info!("[DRY RUN] Would execute: {:?}", action);
            return Ok(());
        }
        
        match action {
            ResponseAction::None => Ok(()),
            
            ResponseAction::Log { message } => {
                tracing::info!("{}", message);
                Ok(())
            }
            
            ResponseAction::Alert { level, message } => {
                self.alerts.send(*level, message.clone()).await?;
                self.actions_executed += 1;
                Ok(())
            }
            
            ResponseAction::Monitor { pid, duration_secs } => {
                tracing::info!("Monitoring PID {} for {} seconds", pid, duration_secs);
                self.actions_executed += 1;
                Ok(())
            }
            
            ResponseAction::Suspend { pid } => {
                self.suspend_process(*pid).await?;
                self.actions_executed += 1;
                Ok(())
            }
            
            ResponseAction::Terminate { pid } => {
                self.terminate_process(*pid).await?;
                self.actions_executed += 1;
                self.processes_terminated += 1;
                Ok(())
            }
            
            ResponseAction::Quarantine { source_path, threat_class } => {
                self.quarantine.quarantine(source_path, threat_class).await?;
                self.actions_executed += 1;
                self.files_quarantined += 1;
                Ok(())
            }
            
            ResponseAction::BlockNetwork { ip, port } => {
                self.block_network(ip, *port).await?;
                self.actions_executed += 1;
                Ok(())
            }
            
            ResponseAction::Combined(actions) => {
                for action in actions {
                    Box::pin(self.execute(action)).await?;
                }
                Ok(())
            }
        }
    }
    
    /// Execute response based on verdict.
    pub async fn respond_to_verdict(&mut self, verdict: &Verdict) -> Result<()> {
        if !verdict.requires_action {
            return Ok(());
        }
        
        // Check confidence threshold
        if verdict.threat.confidence < self.config.confidence_threshold {
            tracing::info!(
                "Confidence {} below threshold {}, alerting only",
                verdict.threat.confidence,
                self.config.confidence_threshold
            );
            
            return self.execute(&ResponseAction::Alert {
                level: athena_core::response::AlertLevel::Warning,
                message: format!(
                    "Potential {} on PID {} ({}) - confidence: {:.1}%",
                    verdict.threat.class,
                    verdict.pid,
                    verdict.comm,
                    verdict.threat.confidence * 100.0
                ),
            }).await;
        }
        
        // Execute recommended action
        self.execute(&verdict.recommended_action).await
    }
    
    /// Suspend a process.
    async fn suspend_process(&self, pid: u32) -> Result<()> {
        tracing::info!("Suspending process PID {}", pid);
        
        #[cfg(unix)]
        {
            use std::process::Command;
            
            let output = Command::new("kill")
                .args(["-STOP", &pid.to_string()])
                .output()
                .map_err(|e| Error::Response(format!("Failed to suspend: {}", e)))?;
            
            if !output.status.success() {
                return Err(Error::Response(format!(
                    "Failed to suspend PID {}: {:?}",
                    pid,
                    String::from_utf8_lossy(&output.stderr)
                )));
            }
        }
        
        #[cfg(windows)]
        {
            tracing::warn!("Process suspension not implemented on Windows");
        }
        
        Ok(())
    }
    
    /// Terminate a process.
    async fn terminate_process(&self, pid: u32) -> Result<()> {
        tracing::warn!("Terminating process PID {}", pid);
        
        #[cfg(unix)]
        {
            use std::process::Command;
            
            let output = Command::new("kill")
                .args(["-9", &pid.to_string()])
                .output()
                .map_err(|e| Error::Response(format!("Failed to kill: {}", e)))?;
            
            if !output.status.success() {
                let stderr = String::from_utf8_lossy(&output.stderr);
                if !stderr.contains("No such process") {
                    return Err(Error::Response(format!(
                        "Failed to kill PID {}: {}",
                        pid, stderr
                    )));
                }
            }
        }
        
        #[cfg(windows)]
        {
            use std::process::Command;
            
            let output = Command::new("taskkill")
                .args(["/F", "/PID", &pid.to_string()])
                .output()
                .map_err(|e| Error::Response(format!("Failed to kill: {}", e)))?;
            
            if !output.status.success() {
                tracing::warn!(
                    "taskkill failed: {}",
                    String::from_utf8_lossy(&output.stderr)
                );
            }
        }
        
        Ok(())
    }
    
    /// Block network communication.
    async fn block_network(&self, ip: &str, port: Option<u16>) -> Result<()> {
        tracing::warn!("Blocking network: {} port {:?}", ip, port);
        
        // In production, this would use XDP or firewall rules
        // For now, just log
        tracing::info!("Would block IP {} port {:?}", ip, port);
        
        Ok(())
    }
    
    /// Get execution statistics.
    pub fn stats(&self) -> ExecutorStats {
        ExecutorStats {
            actions_executed: self.actions_executed,
            processes_terminated: self.processes_terminated,
            files_quarantined: self.files_quarantined,
        }
    }
}

/// Executor statistics.
#[derive(Debug, Clone)]
pub struct ExecutorStats {
    pub actions_executed: u64,
    pub processes_terminated: u64,
    pub files_quarantined: u64,
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn test_config() -> ExecutorConfig {
        let dir = tempdir().unwrap();
        ExecutorConfig {
            quarantine_path: dir.path().join("quarantine"),
            log_path: dir.path().join("logs"),
            dry_run: true, // Always dry run in tests
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn test_executor_log() {
        let mut executor = ResponseExecutor::new(test_config()).unwrap();
        
        let action = ResponseAction::Log {
            message: "Test message".to_string(),
        };
        
        executor.execute(&action).await.unwrap();
    }

    #[tokio::test]
    async fn test_executor_dry_run_terminate() {
        let mut executor = ResponseExecutor::new(test_config()).unwrap();
        
        let action = ResponseAction::Terminate { pid: 99999 };
        
        // Should succeed in dry run mode
        executor.execute(&action).await.unwrap();
    }

    #[tokio::test]
    async fn test_executor_stats() {
        let mut executor = ResponseExecutor::new(test_config()).unwrap();
        
        executor.execute(&ResponseAction::Terminate { pid: 1 }).await.unwrap();
        executor.execute(&ResponseAction::Terminate { pid: 2 }).await.unwrap();
        
        // Dry run doesn't increment real stats
        let stats = executor.stats();
        assert_eq!(stats.actions_executed, 0);
    }
}
