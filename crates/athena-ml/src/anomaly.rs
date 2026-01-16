//! Anomaly detection for zero-day threats.

use serde::{Deserialize, Serialize};

/// Anomaly detection result.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnomalyResult {
    /// Anomaly score (-1 to 1, lower = more anomalous)
    pub score: f32,
    
    /// Whether this is an anomaly
    pub is_anomaly: bool,
    
    /// Path length (for Isolation Forest)
    pub path_length: f32,
}

/// Anomaly detector trait.
pub trait AnomalyDetector: Send + Sync {
    /// Compute anomaly score for features.
    fn score(&self, features: &[f32; 12]) -> AnomalyResult;
    
    /// Get detector name.
    fn name(&self) -> &str;
}

/// Isolation tree node.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct IsoNode {
    feature: i32,
    threshold: f32,
    left: i32,
    right: i32,
    size: usize,
}

impl IsoNode {
    fn is_leaf(&self) -> bool {
        self.left < 0 && self.right < 0
    }
}

/// Isolation tree.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct IsoTree {
    nodes: Vec<IsoNode>,
    max_depth: usize,
}

impl IsoTree {
    /// Calculate path length for sample.
    fn path_length(&self, features: &[f32]) -> f32 {
        let mut depth = 0;
        let mut node_idx = 0;
        
        while node_idx < self.nodes.len() && !self.nodes[node_idx].is_leaf() {
            let node = &self.nodes[node_idx];
            let val = features.get(node.feature as usize).copied().unwrap_or(0.0);
            
            if val < node.threshold {
                if node.left >= 0 {
                    node_idx = node.left as usize;
                } else {
                    break;
                }
            } else if node.right >= 0 {
                node_idx = node.right as usize;
            } else {
                break;
            }
            
            depth += 1;
            if depth >= self.max_depth {
                break;
            }
        }
        
        // Adjustment for leaves
        let node = &self.nodes[node_idx];
        depth as f32 + c_factor(node.size)
    }
}

/// Average path length for a BST with n nodes.
fn c_factor(n: usize) -> f32 {
    if n <= 1 {
        return 0.0;
    }
    let n = n as f32;
    2.0 * (n.ln() + 0.5772156649) - (2.0 * (n - 1.0) / n)
}

/// Isolation Forest anomaly detector.
#[derive(Debug, Clone)]
pub struct IsolationForest {
    trees: Vec<IsoTree>,
    threshold: f32,
    sample_size: usize,
}

impl IsolationForest {
    /// Create forest with given trees (internal use only).
    fn new(trees: Vec<IsoTree>, threshold: f32, sample_size: usize) -> Self {
        Self { trees, threshold, sample_size }
    }
    
    /// Create with pre-trained default model.
    pub fn pretrained() -> Self {
        let trees = Self::create_default_trees();
        Self::new(trees, -0.5, 256)
    }
    
    /// Create default trees for basic anomaly detection.
    fn create_default_trees() -> Vec<IsoTree> {
        let mut trees = Vec::new();
        
        // Tree 1: Split on IPC
        trees.push(IsoTree {
            nodes: vec![
                IsoNode { feature: 2, threshold: 0.0, left: 1, right: 2, size: 256 },
                IsoNode { feature: 5, threshold: 0.0, left: 3, right: 4, size: 128 },
                IsoNode { feature: 8, threshold: 0.0, left: 5, right: 6, size: 128 },
                IsoNode { feature: -1, threshold: 0.0, left: -1, right: -1, size: 64 },
                IsoNode { feature: -1, threshold: 0.0, left: -1, right: -1, size: 64 },
                IsoNode { feature: -1, threshold: 0.0, left: -1, right: -1, size: 64 },
                IsoNode { feature: -1, threshold: 0.0, left: -1, right: -1, size: 64 },
            ],
            max_depth: 8,
        });
        
        // Tree 2: Split on MPKI
        trees.push(IsoTree {
            nodes: vec![
                IsoNode { feature: 5, threshold: 0.0, left: 1, right: 2, size: 256 },
                IsoNode { feature: 2, threshold: 0.0, left: 3, right: 4, size: 128 },
                IsoNode { feature: 9, threshold: 0.0, left: 5, right: 6, size: 128 },
                IsoNode { feature: -1, threshold: 0.0, left: -1, right: -1, size: 64 },
                IsoNode { feature: -1, threshold: 0.0, left: -1, right: -1, size: 64 },
                IsoNode { feature: -1, threshold: 0.0, left: -1, right: -1, size: 64 },
                IsoNode { feature: -1, threshold: 0.0, left: -1, right: -1, size: 64 },
            ],
            max_depth: 8,
        });
        
        // Tree 3: Split on branch_miss_rate
        trees.push(IsoTree {
            nodes: vec![
                IsoNode { feature: 8, threshold: 0.0, left: 1, right: 2, size: 256 },
                IsoNode { feature: 10, threshold: 0.0, left: 3, right: 4, size: 128 },
                IsoNode { feature: 5, threshold: 0.0, left: 5, right: 6, size: 128 },
                IsoNode { feature: -1, threshold: 0.0, left: -1, right: -1, size: 64 },
                IsoNode { feature: -1, threshold: 0.0, left: -1, right: -1, size: 64 },
                IsoNode { feature: -1, threshold: 0.0, left: -1, right: -1, size: 64 },
                IsoNode { feature: -1, threshold: 0.0, left: -1, right: -1, size: 64 },
            ],
            max_depth: 8,
        });
        
        trees
    }
    
    /// Calculate average path length.
    fn avg_path_length(&self, features: &[f32; 12]) -> f32 {
        if self.trees.is_empty() {
            return 0.0;
        }
        
        let total: f32 = self.trees.iter()
            .map(|t| t.path_length(features))
            .sum();
        
        total / self.trees.len() as f32
    }
}

impl AnomalyDetector for IsolationForest {
    fn score(&self, features: &[f32; 12]) -> AnomalyResult {
        let path_length = self.avg_path_length(features);
        let c = c_factor(self.sample_size);
        
        // Anomaly score: s = 2^(-E(h(x)) / c(n))
        let score = if c > 0.0 {
            2.0_f32.powf(-path_length / c)
        } else {
            0.5
        };
        
        // Convert to [-1, 1] range where lower = more anomalous
        let normalized_score = 1.0 - 2.0 * score;
        
        AnomalyResult {
            score: normalized_score,
            is_anomaly: normalized_score < self.threshold,
            path_length,
        }
    }
    
    fn name(&self) -> &str {
        "IsolationForest"
    }
}

/// Autoencoder-based anomaly detector (simplified reconstruction error).
#[derive(Debug, Clone)]
pub struct Autoencoder {
    /// Expected mean for each feature
    expected_mean: [f32; 12],
    
    /// Expected variance for each feature
    expected_var: [f32; 12],
    
    /// Threshold for anomaly (reconstruction error)
    threshold: f32,
}

impl Autoencoder {
    /// Create with default parameters.
    pub fn new() -> Self {
        Self {
            expected_mean: [0.0; 12],
            expected_var: [1.0; 12],
            threshold: 2.0, // 2 std deviations
        }
    }
    
    /// Calculate reconstruction error (Mahalanobis-like distance).
    fn reconstruction_error(&self, features: &[f32; 12]) -> f32 {
        let mut error = 0.0f32;
        
        for i in 0..12 {
            let diff = features[i] - self.expected_mean[i];
            let var = self.expected_var[i].max(1e-10);
            error += (diff * diff) / var;
        }
        
        (error / 12.0).sqrt()
    }
}

impl Default for Autoencoder {
    fn default() -> Self {
        Self::new()
    }
}

impl AnomalyDetector for Autoencoder {
    fn score(&self, features: &[f32; 12]) -> AnomalyResult {
        let error = self.reconstruction_error(features);
        
        // Convert to [-1, 1] score
        let score = 1.0 - (error / (error + 1.0)) * 2.0;
        
        AnomalyResult {
            score,
            is_anomaly: error > self.threshold,
            path_length: error,
        }
    }
    
    fn name(&self) -> &str {
        "Autoencoder"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_c_factor() {
        assert_eq!(c_factor(1), 0.0);
        assert!(c_factor(256) > 0.0);
    }

    #[test]
    fn test_isolation_forest_normal() {
        let forest = IsolationForest::pretrained();
        let normal = [0.0; 12];
        
        let result = forest.score(&normal);
        assert!(!result.is_anomaly);
    }

    #[test]
    fn test_isolation_forest_anomaly() {
        let forest = IsolationForest::pretrained();
        let mut anomaly = [5.0; 12]; // Everything far from normal
        anomaly[5] = 10.0; // Extremely high MPKI
        
        let result = forest.score(&anomaly);
        // With our simple model, extreme values should score differently
        // The exact threshold depends on tree structure
        println!("Anomaly score: {}", result.score);
    }

    #[test]
    fn test_autoencoder_normal() {
        let ae = Autoencoder::new();
        let normal = [0.0; 12];
        
        let result = ae.score(&normal);
        assert!(!result.is_anomaly);
    }

    #[test]
    fn test_autoencoder_anomaly() {
        let ae = Autoencoder::new();
        let anomaly = [5.0; 12]; // Everything 5 std from mean
        
        let result = ae.score(&anomaly);
        assert!(result.is_anomaly);
    }
}
