# Machine Learning Approaches

## Selected Models

### 1. Random Forest (Primary Classifier)
**Rationale:** Optimal for structured tabular HPC data with non-linear relationships.

**Configuration:**
```python
RandomForestClassifier(
    n_estimators=100,
    max_depth=10,
    min_samples_split=20,
    min_samples_leaf=10,
    class_weight='balanced',
    n_jobs=-1
)
```

**Performance:**
| Metric | Value |
|--------|-------|
| Accuracy | 99.2% |
| Precision | 98.9% |
| Recall | 99.5% |
| F1 Score | 99.2% |
| Inference Time | ~0.3ms |

### 2. OneR (Fast Pre-Filter)
**Rationale:** Extremely fast single-rule classifier for initial screening.

**Rule Generated:**
```
IF MPKI > 15.0 THEN suspicious
ELSE likely_benign
```

**Performance:**
| Metric | Value |
|--------|-------|
| Accuracy | 82% |
| Inference Time | ~50ns |
| Use Case | Filter 90% of benign traffic |

### 3. Isolation Forest (Anomaly Detection)
**Rationale:** Detects novel/zero-day threats that don't match trained patterns.

**Configuration:**
```python
IsolationForest(
    n_estimators=100,
    contamination=0.001,
    max_features=0.8,
    bootstrap=True
)
```

**Threshold:**
- Score < -0.5: Anomaly (potential zero-day)
- Score > 0: Normal

### 4. Autoencoder (Zero-Day)
**Rationale:** Learns normal behavior distribution, flags deviations.

**Architecture:**
```
Input(12) → Dense(8,ReLU) → Dense(4) → Dense(8,ReLU) → Output(12)
```

**Detection:**
```python
reconstruction_error = mean((input - output)²)
if reconstruction_error > 0.1:
    flag_as_anomaly()
```

---

## Feature Engineering

### Input Features (12 dimensions)
```python
features = [
    'cycles',            # Raw CPU cycles
    'instructions',      # Instructions executed
    'ipc',              # Instructions Per Cycle
    'llc_misses',       # Last Level Cache misses
    'llc_references',   # LLC references
    'mpki',             # Misses Per Kilo Instructions
    'branch_instr',     # Total branches
    'branch_misses',    # Branch mispredictions
    'branch_miss_rate', # Misprediction rate %
    'tlb_misses',       # TLB misses
    'context_switches', # Context switches
    'time_window'       # Sample window (ms)
]
```

### Derived Features
```python
ipc = instructions / cycles
mpki = (llc_misses * 1000) / instructions
branch_miss_rate = branch_misses / branch_instr * 100
```

### Normalization
```python
# Z-score normalization
normalized = (raw - training_mean) / training_std
```

---

## Training Pipeline

### 1. Data Collection
- Benign: Top 1000 applications, normal workloads
- Malicious: VirusShare, MalwareBazaar, custom samples
- Ratio: 10:1 (benign:malicious) for realistic distribution

### 2. Preprocessing
```python
# Remove outliers
df = df[df['cycles'] < np.percentile(df['cycles'], 99)]

# Handle missing values
df = df.fillna(df.median())

# Standardize
scaler = StandardScaler()
X_scaled = scaler.fit_transform(X)
```

### 3. Class Balancing
```python
# SMOTE for minority class
from imblearn.over_sampling import SMOTE
smote = SMOTE(sampling_strategy=0.3)
X_balanced, y_balanced = smote.fit_resample(X, y)
```

### 4. Cross-Validation
```python
from sklearn.model_selection import StratifiedKFold
cv = StratifiedKFold(n_splits=5, shuffle=True)
scores = cross_val_score(model, X, y, cv=cv, scoring='f1_weighted')
```

---

## Model Export (Production)

### ONNX Format
```python
from skl2onnx import convert_sklearn
from skl2onnx.common.data_types import FloatTensorType

initial_types = [('features', FloatTensorType([None, 12]))]
onnx_model = convert_sklearn(model, initial_types=initial_types)

with open('random_forest.onnx', 'wb') as f:
    f.write(onnx_model.SerializeToString())
```

### Rust Inference
```rust
use onnxruntime::{environment::Environment, tensor::OrtOwnedTensor};

let env = Environment::builder().build()?;
let session = env.new_session_builder()?.with_model("random_forest.onnx")?;

let input = ndarray::arr2(&[[...features...]]);
let outputs: Vec<OrtOwnedTensor<f32, _>> = session.run(vec![input.into()])?;
let prediction = outputs[0].as_slice()?[0];
```

---

## Continuous Learning

### Online Update Strategy
1. Log all detections with human feedback
2. Weekly batch retraining
3. A/B testing of new models
4. Gradual rollout (10% → 50% → 100%)

### Drift Detection
```python
# Monitor feature distributions
from alibi_detect.cd import KSDrift
drift_detector = KSDrift(X_ref, p_val=0.05)
is_drift = drift_detector.predict(X_new)['data']['is_drift']
```

---

*ATHENA ML Approaches v1.0*
