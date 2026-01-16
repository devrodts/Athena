//! Response action types for ATHENA.

use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// Response severity levels.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ResponseLevel {
    /// No action, just log
    None = 0,
    
    /// Send alert only
    Alert = 1,
    
    /// Monitor closely
    Monitor = 2,
    
    /// Suspend process
    Suspend = 3,
    
    /// Terminate process
    Terminate = 4,
    
    /// Terminate and quarantine
    Quarantine = 5,
}

/// Response actions that can be taken.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum ResponseAction {
    /// No action required
    None,
    
    /// Log the event only
    Log { message: String },
    
    /// Send an alert
    Alert { 
        level: AlertLevel,
        message: String,
    },
    
    /// Monitor the process more closely
    Monitor { 
        pid: u32,
        duration_secs: u64,
    },
    
    /// Suspend the process (SIGSTOP)
    Suspend { pid: u32 },
    
    /// Terminate the process (SIGKILL)
    Terminate { pid: u32 },
    
    /// Quarantine a file
    Quarantine { 
        source_path: PathBuf,
        threat_class: String,
    },
    
    /// Block network communication
    BlockNetwork { 
        ip: String,
        port: Option<u16>,
    },
    
    /// Combined actions
    Combined(Vec<ResponseAction>),
}

/// Alert severity levels.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AlertLevel {
    Info,
    Warning,
    Critical,
}

impl ResponseAction {
    /// Create a terminate action.
    pub fn terminate(pid: u32) -> Self {
        ResponseAction::Terminate { pid }
    }
    
    /// Create a suspend action.
    pub fn suspend(pid: u32) -> Self {
        ResponseAction::Suspend { pid }
    }
    
    /// Create a quarantine action.
    pub fn quarantine(path: PathBuf, threat: &str) -> Self {
        ResponseAction::Quarantine {
            source_path: path,
            threat_class: threat.to_string(),
        }
    }
    
    /// Create a terminate and quarantine combined action.
    pub fn terminate_and_quarantine(pid: u32, path: PathBuf, threat: &str) -> Self {
        ResponseAction::Combined(vec![
            ResponseAction::terminate(pid),
            ResponseAction::quarantine(path, threat),
        ])
    }
    
    /// Create an alert action.
    pub fn alert(level: AlertLevel, message: impl Into<String>) -> Self {
        ResponseAction::Alert {
            level,
            message: message.into(),
        }
    }
    
    /// Get the response level for this action.
    pub fn level(&self) -> ResponseLevel {
        match self {
            ResponseAction::None => ResponseLevel::None,
            ResponseAction::Log { .. } => ResponseLevel::None,
            ResponseAction::Alert { .. } => ResponseLevel::Alert,
            ResponseAction::Monitor { .. } => ResponseLevel::Monitor,
            ResponseAction::Suspend { .. } => ResponseLevel::Suspend,
            ResponseAction::Terminate { .. } => ResponseLevel::Terminate,
            ResponseAction::Quarantine { .. } => ResponseLevel::Quarantine,
            ResponseAction::BlockNetwork { .. } => ResponseLevel::Terminate,
            ResponseAction::Combined(actions) => {
                actions.iter()
                    .map(|a| a.level())
                    .max()
                    .unwrap_or(ResponseLevel::None)
            }
        }
    }
    
    /// Check if this action requires elevated privileges.
    pub fn requires_root(&self) -> bool {
        matches!(
            self,
            ResponseAction::Terminate { .. }
                | ResponseAction::Suspend { .. }
                | ResponseAction::BlockNetwork { .. }
        )
    }
}

impl Default for ResponseAction {
    fn default() -> Self {
        ResponseAction::None
    }
}

/// Determine appropriate response based on threat.
pub fn determine_response(
    pid: u32,
    threat_class: crate::ThreatClass,
    confidence: f32,
    binary_path: Option<PathBuf>,
) -> ResponseAction {
    use crate::ThreatClass;
    
    // Low confidence - just alert
    if confidence < 0.6 {
        return ResponseAction::alert(
            AlertLevel::Info,
            format!("Low confidence {} detection on PID {}", threat_class, pid),
        );
    }
    
    // Medium confidence - monitor or suspend
    if confidence < 0.8 {
        return match threat_class {
            ThreatClass::Ransomware | ThreatClass::Rootkit => {
                ResponseAction::suspend(pid)
            }
            _ => ResponseAction::Monitor {
                pid,
                duration_secs: 60,
            },
        };
    }
    
    // High confidence - take action
    match threat_class {
        ThreatClass::Benign => ResponseAction::None,
        
        ThreatClass::Ransomware => {
            if let Some(path) = binary_path {
                ResponseAction::terminate_and_quarantine(pid, path, "ransomware")
            } else {
                ResponseAction::terminate(pid)
            }
        }
        
        ThreatClass::Cryptominer => ResponseAction::terminate(pid),
        
        ThreatClass::Rootkit => {
            if let Some(path) = binary_path {
                ResponseAction::terminate_and_quarantine(pid, path, "rootkit")
            } else {
                ResponseAction::terminate(pid)
            }
        }
        
        ThreatClass::Spyware | ThreatClass::Trojan => {
            ResponseAction::suspend(pid)
        }
        
        ThreatClass::Worm => ResponseAction::terminate(pid),
        
        ThreatClass::Unknown => {
            ResponseAction::alert(AlertLevel::Warning, format!(
                "Unknown threat pattern detected on PID {}", pid
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ThreatClass;

    #[test]
    fn test_response_level_ordering() {
        assert!(ResponseLevel::Terminate > ResponseLevel::Suspend);
        assert!(ResponseLevel::Quarantine > ResponseLevel::Terminate);
    }

    #[test]
    fn test_response_action_level() {
        assert_eq!(ResponseAction::None.level(), ResponseLevel::None);
        assert_eq!(ResponseAction::terminate(123).level(), ResponseLevel::Terminate);
    }

    #[test]
    fn test_combined_action_level() {
        let combined = ResponseAction::Combined(vec![
            ResponseAction::alert(AlertLevel::Info, "test"),
            ResponseAction::terminate(123),
        ]);
        assert_eq!(combined.level(), ResponseLevel::Terminate);
    }

    #[test]
    fn test_determine_response_low_confidence() {
        let action = determine_response(123, ThreatClass::Ransomware, 0.5, None);
        assert!(matches!(action, ResponseAction::Alert { .. }));
    }

    #[test]
    fn test_determine_response_high_confidence_ransomware() {
        let action = determine_response(123, ThreatClass::Ransomware, 0.95, None);
        assert!(matches!(action, ResponseAction::Terminate { .. }));
    }

    #[test]
    fn test_requires_root() {
        assert!(ResponseAction::terminate(123).requires_root());
        assert!(ResponseAction::suspend(123).requires_root());
        assert!(!ResponseAction::alert(AlertLevel::Info, "test").requires_root());
    }
}
