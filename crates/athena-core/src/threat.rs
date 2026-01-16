//! Threat classification types for ATHENA.

use serde::{Deserialize, Serialize};

/// Threat classification categories.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThreatClass {
    /// Benign/legitimate software
    Benign,
    
    /// Ransomware - encrypts files for extortion
    Ransomware,
    
    /// Cryptominer - unauthorized cryptocurrency mining
    Cryptominer,
    
    /// Spyware - surveillance and data collection
    Spyware,
    
    /// Rootkit - kernel-level hiding
    Rootkit,
    
    /// Trojan - remote access tool
    Trojan,
    
    /// Worm - self-propagating malware
    Worm,
    
    /// Unknown/novel threat (anomaly detected)
    Unknown,
}

impl ThreatClass {
    /// Check if this class represents a threat.
    pub fn is_threat(&self) -> bool {
        !matches!(self, ThreatClass::Benign)
    }
    
    /// Get the severity level (0-10).
    pub fn severity(&self) -> u8 {
        match self {
            ThreatClass::Benign => 0,
            ThreatClass::Unknown => 5,
            ThreatClass::Spyware => 6,
            ThreatClass::Trojan => 7,
            ThreatClass::Worm => 7,
            ThreatClass::Cryptominer => 8,
            ThreatClass::Rootkit => 9,
            ThreatClass::Ransomware => 10,
        }
    }
    
    /// Get string representation.
    pub fn as_str(&self) -> &'static str {
        match self {
            ThreatClass::Benign => "benign",
            ThreatClass::Ransomware => "ransomware",
            ThreatClass::Cryptominer => "cryptominer",
            ThreatClass::Spyware => "spyware",
            ThreatClass::Rootkit => "rootkit",
            ThreatClass::Trojan => "trojan",
            ThreatClass::Worm => "worm",
            ThreatClass::Unknown => "unknown",
        }
    }
    
    /// Parse from class ID (from ML model).
    pub fn from_class_id(id: usize) -> Self {
        match id {
            0 => ThreatClass::Benign,
            1 => ThreatClass::Ransomware,
            2 => ThreatClass::Cryptominer,
            3 => ThreatClass::Spyware,
            4 => ThreatClass::Rootkit,
            5 => ThreatClass::Trojan,
            6 => ThreatClass::Worm,
            _ => ThreatClass::Unknown,
        }
    }
}

impl std::fmt::Display for ThreatClass {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.as_str())
    }
}

/// Detailed threat information.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThreatInfo {
    /// Classified threat type
    pub class: ThreatClass,
    
    /// Classification confidence (0.0 - 1.0)
    pub confidence: f32,
    
    /// Anomaly score from isolation forest
    pub anomaly_score: f32,
    
    /// Whether this is a potential zero-day
    pub is_zero_day: bool,
    
    /// Additional context/description
    pub description: String,
}

impl ThreatInfo {
    /// Create new threat info.
    pub fn new(class: ThreatClass, confidence: f32, anomaly_score: f32) -> Self {
        let is_zero_day = class == ThreatClass::Unknown && anomaly_score < -0.5;
        
        Self {
            class,
            confidence,
            anomaly_score,
            is_zero_day,
            description: format!("{} detected with {:.1}% confidence", class, confidence * 100.0),
        }
    }
    
    /// Create benign result.
    pub fn benign() -> Self {
        Self::new(ThreatClass::Benign, 1.0, 0.0)
    }
}

/// ML classification verdict.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Verdict {
    /// Process ID
    pub pid: u32,
    
    /// Process name
    pub comm: String,
    
    /// Threat information
    pub threat: ThreatInfo,
    
    /// Whether response action is needed
    pub requires_action: bool,
    
    /// Recommended response action
    pub recommended_action: crate::ResponseAction,
    
    /// Timestamp of verdict
    pub timestamp: u64,
}

impl Verdict {
    /// Create new verdict.
    pub fn new(
        pid: u32,
        comm: String,
        threat: ThreatInfo,
        action: crate::ResponseAction,
    ) -> Self {
        Self {
            pid,
            comm,
            requires_action: threat.class.is_threat() && threat.confidence > 0.6,
            threat,
            recommended_action: action,
            timestamp: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs(),
        }
    }
    
    /// Check if this verdict indicates a threat.
    pub fn is_threat(&self) -> bool {
        self.threat.class.is_threat()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_threat_class_is_threat() {
        assert!(!ThreatClass::Benign.is_threat());
        assert!(ThreatClass::Ransomware.is_threat());
        assert!(ThreatClass::Cryptominer.is_threat());
        assert!(ThreatClass::Unknown.is_threat());
    }

    #[test]
    fn test_threat_class_severity() {
        assert_eq!(ThreatClass::Benign.severity(), 0);
        assert_eq!(ThreatClass::Ransomware.severity(), 10);
        assert!(ThreatClass::Rootkit.severity() > ThreatClass::Spyware.severity());
    }

    #[test]
    fn test_threat_class_from_id() {
        assert_eq!(ThreatClass::from_class_id(0), ThreatClass::Benign);
        assert_eq!(ThreatClass::from_class_id(1), ThreatClass::Ransomware);
        assert_eq!(ThreatClass::from_class_id(99), ThreatClass::Unknown);
    }

    #[test]
    fn test_threat_info_new() {
        let info = ThreatInfo::new(ThreatClass::Ransomware, 0.95, -0.7);
        assert_eq!(info.class, ThreatClass::Ransomware);
        assert_eq!(info.confidence, 0.95);
        assert!(!info.is_zero_day);
    }

    #[test]
    fn test_threat_info_zero_day() {
        let info = ThreatInfo::new(ThreatClass::Unknown, 0.7, -0.8);
        assert!(info.is_zero_day);
    }
}
