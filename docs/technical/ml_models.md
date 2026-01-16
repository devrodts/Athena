# Machine Learning Models

## 1. Random Forest - Specification

### Architecture
- **Type**: Decision tree ensemble
- **Trees**: 100
- **Max depth**: 10
- **Min samples split**: 20
- **Min samples leaf**: 10
- **Criterion**: Gini impurity

### Input Features (12)
```
[0] cycles                  - CPU cycles
[1] instructions            - Executed instructions
[2] ipc                     - Instructions Per Cycle
[3] llc_misses              - Last Level Cache misses
[4] llc_references          - LLC references
[5] mpki                    - Misses Per Kilo Instructions
[6] branch_instructions     - Total branches
[7] branch_misses           - Branch mispredictions
[8] branch_miss_rate        - Miss rate
[9] tlb_misses              - TLB misses
[10] context_switches       - Context switches
[11] time_window            - Time window (ms)
```

### Output Classes
| ID | Class | Description |
|----|-------|-------------|
| 0 | benign | Legitimate software |
| 1 | ransomware | Malicious encryption |
| 2 | cryptominer | Crypto mining |
| 3 | spyware | Surveillance |
| 4 | rootkit | Kernel hiding |
| 5 | trojan | Remote access |
| 6 | unknown | Unclassified anomaly |

### ONNX Export
```python
from skl2onnx import convert_sklearn
from skl2onnx.common.data_types import FloatTensorType

model = load_trained_model()
initial_types = [('features', FloatTensorType([None, 12]))]
onnx_model = convert_sklearn(model, initial_types=initial_types)
```

---

## 2. Isolation Forest - Specification

### Architecture
- **Type**: Isolation tree ensemble
- **Trees**: 100
- **Contamination**: 0.001 (0.1%)
- **Max features**: 80%
- **Max samples**: auto

### Usage
- Score < -0.5: **Anomaly** (potential zero-day)
- Score between -0.5 and 0: Suspicious
- Score > 0: Normal

### Classifier Integration
```python
class HybridDetector:
    def __init__(self):
        self.classifier = load_onnx("random_forest.onnx")
        self.anomaly = load_onnx("isolation_forest.onnx")
    
    def detect(self, features):
        class_result = self.classifier.run(features)
        anomaly_score = self.anomaly.run(features)
        
        # If classification is benign but anomaly is high
        if class_result.class == "benign" and anomaly_score < -0.5:
            return Result(class="unknown_threat", 
                         confidence=0.7,
                         is_zero_day=True)
        
        return class_result
```

---

## 3. Autoencoder - Specification

### Architecture
```
Input Layer:  12 neurons (features)
    ↓
Encoder 1:    8 neurons, ReLU
    ↓
Latent:       4 neurons
    ↓
Decoder 1:    8 neurons, ReLU
    ↓
Output:       12 neurons (reconstruction)
```

### Training
- **Data**: Benign software only
- **Loss**: MSE (Mean Squared Error)
- **Epochs**: 100
- **Batch size**: 256
- **Optimizer**: Adam (lr=0.001)

### Detection
```python
reconstruction_error = np.mean((input - output) ** 2)
if reconstruction_error > THRESHOLD:
    # Anomaly - software doesn't resemble training
    return "potential_threat"
```

---

## 4. OneR - Specification

### Generated Rule
```
Best feature: mpki (cache_misses_per_kilo_inst)
Threshold: 15.0

IF mpki > 15.0:
    RETURN suspicious (require full analysis)
ELSE:
    RETURN likely_benign (pass)
```

### Performance
- Latency: **50 nanoseconds**
- Accuracy: **82%**
- False Positive Rate: **3%**
- Use: Initial filtering

---

## Benchmark Metrics

### Test Dataset
- 50,000 benign samples
- 10,000 malicious samples
- Realistic distribution

### Results
| Model | Accuracy | Precision | Recall | F1 | Latency |
|-------|----------|-----------|--------|-----|---------|
| Random Forest | 99.2% | 98.9% | 99.5% | 99.2% | 0.3ms |
| Isolation Forest | 95.0% | 92.0% | 98.0% | 94.9% | 0.2ms |
| Autoencoder | 91.0% | 88.0% | 95.0% | 91.4% | 0.5ms |
| OneR | 82.0% | 79.0% | 88.0% | 83.3% | 50ns |

---

## Retraining and Updates

### ML Ops Pipeline
```
┌─────────────┐    ┌─────────────┐    ┌─────────────┐
│ New Samples │ -> │   Retrain   │ -> │   Validate  │
│ (daily)     │    │   (weekly)  │    │   (auto)    │
└─────────────┘    └─────────────┘    └─────────────┘
                           │
                           ▼
                   ┌─────────────┐
                   │   Deploy    │
                   │   (ONNX)    │
                   └─────────────┘
```

### Retraining Criteria
- Performance drop > 2%
- New malware type identified
- False positive rate > 0.5%
- Every 30 days (minimum)

---

*ATHENA ML Models Specification v1.0*
