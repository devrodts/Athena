# Calculations and Formulas - ATHENA Project

## 1. HPC Derived Metrics

### IPC (Instructions Per Cycle)
```
IPC = INSTRUCTIONS_RETIRED / CPU_CYCLES

Interpretation:
  IPC > 2.0  → Compute-bound (suspicious: cryptominer)
  IPC ≈ 1.0  → Balanced
  IPC < 0.5  → Memory/IO-bound
```

### MPKI (Misses Per Kilo Instructions)
```
MPKI = (LLC_MISSES × 1000) / INSTRUCTIONS_RETIRED

Thresholds:
  MPKI > 15.0 → High (suspicious: ransomware)
  MPKI 5-15   → Medium
  MPKI < 5.0  → Normal
```

### Branch Miss Rate
```
BranchMissRate = BRANCH_MISSES / BRANCH_INSTRUCTIONS × 100%

Thresholds:
  > 15% → High (suspicious: obfuscated code)
  5-15% → Normal
  < 5%  → Low (predictable loops)
```

### TLB Miss Rate
```
TLBMissRate = TLB_MISSES / MEMORY_ACCESSES × 100%

Thresholds:
  > 5% → Suspicious (memory scanning)
  < 1% → Normal
```

---

## 2. ML Normalization

### Z-Score Normalization
```
z = (x - μ) / σ

Where:
  x = observed value
  μ = training dataset mean
  σ = training dataset std dev
```

### Final Feature Vector
```python
features = [
    (cycles - μ_cycles) / σ_cycles,
    (instructions - μ_inst) / σ_inst,
    ipc,
    mpki,
    branch_miss_rate,
    tlb_miss_rate,
    context_switches_per_second,
    ...
]
```

---

## 3. Random Forest Model

### Gini Impurity
```
Gini(D) = 1 - Σ(p_i)²

Where p_i is the proportion of class i in node D
```

### Information Gain
```
IG(D, A) = Gini(D) - Σ(|D_v|/|D|) × Gini(D_v)

Choose split with highest IG
```

### Voting (Ensemble)
```
P(class=c) = (1/N_trees) × Σ vote_tree_i(class=c)

Final class = argmax P(class=c)
```

---

## 4. Isolation Forest (Anomaly)

### Anomaly Score
```
s(x, n) = 2^(-E(h(x)) / c(n))

Where:
  h(x) = path length to isolate x
  E(h(x)) = average over all trees
  c(n) = 2H(n-1) - 2(n-1)/n  (normalization)
  
Interpretation:
  s ≈ 1    → Anomaly
  s ≈ 0.5  → Undefined
  s ≈ 0    → Normal
```

---

## 5. Autoencoder (Reconstruction Error)

### Mean Squared Error
```
MSE = (1/n) × Σ(x_i - x̂_i)²

Where:
  x_i = original input
  x̂_i = reconstructed output
  
Threshold:
  MSE > 0.1 → Anomaly (not seen in training)
```

---

## 6. Pipeline Latency

### Total Time
```
T_total = T_pmu + T_ebpf + T_transfer + T_ml + T_response

Components:
  T_pmu      ≈ 100-500 μs  (PMU read)
  T_ebpf     ≈ 1-5 μs      (eBPF processing)
  T_transfer ≈ 10-50 μs    (ring buffer)
  T_ml       ≈ 300-500 μs  (inference)
  T_response ≈ 1-2 ms      (signal delivery)
  
Typical total: 2-5 ms
```

---

## 7. CPU Overhead

### Overhead Calculation
```
Overhead% = (CPU_athena / CPU_total) × 100

Target: < 1%

CPU_athena = CPU_collector + CPU_ml + CPU_response
```

---

## 8. Classification Metrics

### Precision
```
Precision = TP / (TP + FP)

Measures: Of all classified as malware, how many were?
```

### Recall (Sensitivity)
```
Recall = TP / (TP + FN)

Measures: Of all real malware, how many did we detect?
```

### F1-Score
```
F1 = 2 × (Precision × Recall) / (Precision + Recall)

Harmonic mean of precision and recall
```

### Accuracy
```
Accuracy = (TP + TN) / (TP + TN + FP + FN)
```

---

## 9. Decision Thresholds

### Confidence Threshold
```
IF confidence > 0.95:
    action = TERMINATE (auto)
ELIF confidence > 0.80:
    action = SUSPEND + ANALYZE
ELIF confidence > 0.60:
    action = ALERT
ELSE:
    action = LOG
```

### RF + Anomaly Combination
```
threat_score = α × RF_confidence + β × (1 - anomaly_score)

Where:
  α = 0.7 (classifier weight)
  β = 0.3 (anomaly weight)
```

---

*ATHENA Calculations Reference v1.0*
