# Hardware Telemetry for Security

## Hardware Performance Counters (HPCs)

### Intel Architecture

**Available Counters:**
- Fixed counters (3): CPU_CLK_UNHALTED, INST_RETIRED, REF_CLK
- Programmable counters (4-8): Varies by model

**Security-Relevant Events:**
| Event | Code | Security Use |
|-------|------|--------------|
| LLC_MISSES | 0x2E.41 | Ransomware crypto detection |
| BRANCH_MISSES | 0xC5 | Code injection |
| DTLB_LOAD_MISSES | 0x08 | Memory scanning |
| INST_RETIRED | 0xC0 | Overall activity |
| BR_INST_RETIRED | 0xC4 | Control flow |

### AMD Architecture

**PMU Characteristics:**
- 6 programmable counters
- Similar events, different encoding
- Zen architecture improvements

**Key Events:**
| Event | AMD Code | Equivalent |
|-------|----------|------------|
| LsL3MissLat | 0x25 | LLC latency |
| BpMisp | 0xC3 | Branch mispredicts |
| DcL1TlbMiss | 0x45 | TLB misses |

### ARM Architecture

**PMU Features:**
- 6 configurable counters
- CoreSight debug extension
- ETM for instruction trace

**Events:**
| Event | ID | Description |
|-------|-----|-------------|
| L1D_CACHE_REFILL | 0x03 | L1 data refill |
| BR_MIS_PRED | 0x10 | Branch mispredict |
| CPU_CYCLES | 0x11 | Clock cycles |
| L2D_CACHE_REFILL | 0x17 | L2 refill |

---

## HPC Profiles for Malware Types

### Ransomware Profile
```
Pattern: Sequential file encryption

LLC_MISSES:      +++++ (very high, 10-100x normal)
DTLB_MISSES:     ++++ (high, file traversal)
INST_RETIRED:    ++++ (high, crypto operations)
BRANCH_MISSES:   ++ (moderate, predictable loops)
IPC:             ~1.5 (I/O limited)
```

### Cryptominer Profile
```
Pattern: Continuous hash computation

LLC_MISSES:      + (low, cache-friendly)
BRANCH_MISSES:   + (low, predictable)
INST_RETIRED:    +++++ (maximum)
CPU_CYCLES:      +++++ (maximum)
IPC:             ~2.5+ (compute bound)
```

### Rootkit Profile
```
Pattern: Kernel hooks and interception

BRANCH_MISSES:   +++++ (hooks cause mispredictions)
INST_RETIRED:    ++ (syscall overhead)
RET_MISSES:      ++++ (return redirects)
TLB_MISSES:      +++ (page table manipulation)
```

---

## Intel Threat Detection Technology (TDT)

### Features
- Hardware-accelerated ML inference
- Dedicated detection silicon
- iGPU offloading capability
- Real-time memory scanning

### Integration
```cpp
// TDT SDK example
TDT_CONTEXT ctx;
TdtInitialize(&ctx, TDT_MODE_REALTIME);
TdtRegisterCallback(&ctx, OnThreatDetected);
TdtStartMonitoring(&ctx);
```

### Supported Processors
- 10th gen Core (Ice Lake)
- 11th gen Core (Tiger Lake)
- 12th gen Core (Alder Lake)
- 13th gen Core (Raptor Lake)
- vPro variants

---

## ARM CoreSight

### Components
- ETM (Embedded Trace Macrocell)
- PMU (Performance Monitor Unit)
- CTI (Cross Trigger Interface)

### Security Applications
- Instruction trace for forensics
- Performance monitoring for anomaly
- Debug authentication for integrity

### Android Access
```c
// Android perf_event access
struct perf_event_attr attr = {
    .type = PERF_TYPE_RAW,
    .config = 0x03, // L1D_CACHE_REFILL
    .sample_period = 10000,
};
int fd = perf_event_open(&attr, -1, cpu, -1, 0);
```

---

## Research Foundation

### Seminal Papers
1. Demme et al. (2013) - First HPC-based detection
2. Ozsoy et al. (2015) - Malware-aware processors
3. Sayadi et al. (2018) - Ensemble learning for HPCs

### Detection Accuracy
| Study | Technique | Accuracy |
|-------|-----------|----------|
| Demme 2013 | SVM + HPCs | 93% |
| Ozsoy 2015 | Neural + HPCs | 96% |
| Sayadi 2018 | RF + HPCs | 99.2% |

---

*ATHENA Hardware Telemetry v1.0*
