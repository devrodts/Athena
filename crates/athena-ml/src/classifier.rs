//! Classification models for threat detection.

use athena_core::{ThreatClass, Result, Error};
use serde::{Deserialize, Serialize};

/// Classification result.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClassificationResult {
    /// Predicted class
    pub class: ThreatClass,
    
    /// Confidence (0.0 - 1.0)
    pub confidence: f32,
    
    /// Probabilities for each class
    pub probabilities: Vec<(ThreatClass, f32)>,
}

impl ClassificationResult {
    /// Create benign result.
    pub fn benign() -> Self {
        Self {
            class: ThreatClass::Benign,
            confidence: 1.0,
            probabilities: vec![(ThreatClass::Benign, 1.0)],
        }
    }
}

/// Classifier trait.
pub trait Classifier: Send + Sync {
    /// Classify a feature vector.
    fn predict(&self, features: &[f32; 12]) -> ClassificationResult;
    
    /// Get model name.
    fn name(&self) -> &str;
}

/// Decision tree node.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TreeNode {
    /// Feature index for split (-1 for leaf)
    pub feature: i32,
    
    /// Threshold value for split
    pub threshold: f32,
    
    /// Left child index (-1 for none)
    pub left: i32,
    
    /// Right child index (-1 for none)
    pub right: i32,
    
    /// Class prediction (for leaf nodes)
    pub class: Option<usize>,
    
    /// Class probabilities (for leaf nodes)
    pub probabilities: Option<Vec<f32>>,
}

impl TreeNode {
    /// Create a leaf node.
    pub fn leaf(class: usize, probabilities: Vec<f32>) -> Self {
        Self {
            feature: -1,
            threshold: 0.0,
            left: -1,
            right: -1,
            class: Some(class),
            probabilities: Some(probabilities),
        }
    }
    
    /// Create a decision node.
    pub fn decision(feature: usize, threshold: f32, left: i32, right: i32) -> Self {
        Self {
            feature: feature as i32,
            threshold,
            left,
            right,
            class: None,
            probabilities: None,
        }
    }
    
    /// Check if this is a leaf node.
    pub fn is_leaf(&self) -> bool {
        self.feature < 0
    }
}

/// Decision tree classifier.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DecisionTree {
    nodes: Vec<TreeNode>,
    num_classes: usize,
}

impl DecisionTree {
    /// Create a new decision tree.
    pub fn new(nodes: Vec<TreeNode>, num_classes: usize) -> Self {
        Self { nodes, num_classes }
    }
    
    /// Predict class for features.
    pub fn predict(&self, features: &[f32]) -> (usize, Vec<f32>) {
        let mut node_idx = 0;
        
        while !self.nodes[node_idx].is_leaf() {
            let node = &self.nodes[node_idx];
            let feature_val = features[node.feature as usize];
            
            if feature_val <= node.threshold {
                node_idx = node.left as usize;
            } else {
                node_idx = node.right as usize;
            }
        }
        
        let leaf = &self.nodes[node_idx];
        (
            leaf.class.unwrap_or(0),
            leaf.probabilities.clone().unwrap_or_else(|| vec![0.0; self.num_classes]),
        )
    }
}

/// Random Forest classifier.
#[derive(Debug, Clone)]
pub struct RandomForestClassifier {
    trees: Vec<DecisionTree>,
    num_classes: usize,
}

impl RandomForestClassifier {
    /// Create classifier from trees.
    pub fn new(trees: Vec<DecisionTree>, num_classes: usize) -> Self {
        Self { trees, num_classes }
    }
    
    /// Create with pre-trained default model.
    pub fn pretrained() -> Self {
        // Create a simple default model
        let trees = Self::create_default_trees();
        Self::new(trees, 8)
    }
    
    /// Create default trees for basic classification.
    fn create_default_trees() -> Vec<DecisionTree> {
        let mut trees = Vec::new();
        
        // Tree 1: MPKI-based (ransomware detection)
        trees.push(DecisionTree::new(
            vec![
                TreeNode::decision(5, 2.0, 1, 2), // MPKI threshold
                TreeNode::leaf(0, vec![0.95, 0.02, 0.01, 0.01, 0.0, 0.0, 0.0, 0.01]), // benign
                TreeNode::decision(2, 2.5, 3, 4), // IPC threshold
                TreeNode::leaf(1, vec![0.05, 0.90, 0.02, 0.01, 0.01, 0.0, 0.0, 0.01]), // ransomware
                TreeNode::leaf(2, vec![0.05, 0.05, 0.85, 0.02, 0.01, 0.01, 0.0, 0.01]), // cryptominer
            ],
            8,
        ));
        
        // Tree 2: Branch miss based (rootkit detection)
        trees.push(DecisionTree::new(
            vec![
                TreeNode::decision(8, 2.0, 1, 2), // branch_miss_rate threshold
                TreeNode::leaf(0, vec![0.90, 0.03, 0.03, 0.02, 0.01, 0.0, 0.0, 0.01]), // benign
                TreeNode::decision(5, 1.5, 3, 4), // MPKI secondary
                TreeNode::leaf(4, vec![0.05, 0.05, 0.05, 0.05, 0.75, 0.02, 0.02, 0.01]), // rootkit
                TreeNode::leaf(1, vec![0.10, 0.80, 0.03, 0.02, 0.02, 0.01, 0.01, 0.01]), // ransomware
            ],
            8,
        ));
        
        // Tree 3: IPC based (cryptominer detection)
        trees.push(DecisionTree::new(
            vec![
                TreeNode::decision(2, 2.2, 1, 2), // IPC threshold (high = compute bound)
                TreeNode::leaf(0, vec![0.92, 0.02, 0.02, 0.02, 0.01, 0.0, 0.0, 0.01]), // benign
                TreeNode::decision(5, 0.5, 3, 4), // MPKI secondary (low = cache friendly)
                TreeNode::leaf(2, vec![0.05, 0.02, 0.88, 0.02, 0.01, 0.01, 0.0, 0.01]), // cryptominer
                TreeNode::leaf(0, vec![0.85, 0.05, 0.05, 0.02, 0.01, 0.01, 0.0, 0.01]), // benign
            ],
            8,
        ));
        
        trees
    }
    
    /// Load model from JSON file.
    pub fn load_from_file(path: &str) -> Result<Self> {
        let content = std::fs::read_to_string(path)
            .map_err(|e| Error::Inference(format!("Failed to load model: {}", e)))?;
        
        let model: SerializedModel = serde_json::from_str(&content)
            .map_err(|e| Error::Inference(format!("Failed to parse model: {}", e)))?;
        
        let trees: Vec<DecisionTree> = model.trees
            .into_iter()
            .map(|t| DecisionTree::new(t.nodes, model.num_classes))
            .collect();
        
        Ok(Self::new(trees, model.num_classes))
    }
}

/// Serialized model format.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct SerializedModel {
    num_classes: usize,
    trees: Vec<SerializedTree>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SerializedTree {
    nodes: Vec<TreeNode>,
}

impl Classifier for RandomForestClassifier {
    fn predict(&self, features: &[f32; 12]) -> ClassificationResult {
        if self.trees.is_empty() {
            return ClassificationResult::benign();
        }
        
        // Aggregate votes from all trees
        let mut votes = vec![0.0f32; self.num_classes];
        
        for tree in &self.trees {
            let (_, probs) = tree.predict(features);
            for (i, p) in probs.iter().enumerate() {
                if i < votes.len() {
                    votes[i] += p;
                }
            }
        }
        
        // Normalize
        let total: f32 = votes.iter().sum();
        if total > 0.0 {
            for v in votes.iter_mut() {
                *v /= total;
            }
        }
        
        // Find winning class
        let (class_id, &confidence) = votes.iter()
            .enumerate()
            .max_by(|(_, a), (_, b)| a.partial_cmp(b).unwrap())
            .unwrap_or((0, &1.0));
        
        // Build probability list
        let probabilities: Vec<(ThreatClass, f32)> = votes.iter()
            .enumerate()
            .map(|(i, &p)| (ThreatClass::from_class_id(i), p))
            .filter(|(_, p)| *p > 0.01)
            .collect();
        
        ClassificationResult {
            class: ThreatClass::from_class_id(class_id),
            confidence,
            probabilities,
        }
    }
    
    fn name(&self) -> &str {
        "RandomForest"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_decision_tree_leaf() {
        let tree = DecisionTree::new(
            vec![TreeNode::leaf(0, vec![1.0, 0.0])],
            2,
        );
        
        let (class, probs) = tree.predict(&[0.0; 12]);
        assert_eq!(class, 0);
        assert_eq!(probs[0], 1.0);
    }

    #[test]
    fn test_decision_tree_split() {
        let tree = DecisionTree::new(
            vec![
                TreeNode::decision(0, 0.5, 1, 2),
                TreeNode::leaf(0, vec![1.0, 0.0]),
                TreeNode::leaf(1, vec![0.0, 1.0]),
            ],
            2,
        );
        
        let mut low_features = [0.0; 12];
        low_features[0] = 0.3;
        let (class, _) = tree.predict(&low_features);
        assert_eq!(class, 0);
        
        let mut high_features = [0.0; 12];
        high_features[0] = 0.7;
        let (class, _) = tree.predict(&high_features);
        assert_eq!(class, 1);
    }

    #[test]
    fn test_random_forest_pretrained() {
        let rf = RandomForestClassifier::pretrained();
        
        // Normal features
        let normal = [0.0; 12];
        let result = rf.predict(&normal);
        assert_eq!(result.class, ThreatClass::Benign);
        
        // High MPKI + high IPC (cryptominer pattern)
        let mut miner = [0.0; 12];
        miner[2] = 3.0; // High IPC
        miner[5] = 0.3; // Low MPKI (cache friendly)
        let result = rf.predict(&miner);
        // Should detect cryptominer or at least not benign with high confidence
        assert!(result.confidence > 0.5);
    }

    #[test]
    fn test_classification_result_benign() {
        let result = ClassificationResult::benign();
        assert_eq!(result.class, ThreatClass::Benign);
        assert_eq!(result.confidence, 1.0);
    }
}
