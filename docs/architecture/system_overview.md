# ATHENA System Architecture

## Architecture Overview

The ATHENA system follows a layered architecture that separates responsibilities from hardware to user interface.

```
┌────────────────────────────────────────────────────────────────────┐
│                         LAYER 5: INTERFACE                          │
│  ┌─────────────┐  ┌─────────────┐  ┌─────────────┐                 │
│  │  Dashboard  │  │  CLI Tool   │  │  REST API   │                 │
│  │   (Web UI)  │  │  (athena)   │  │  (gRPC)     │                 │
│  └─────────────┘  └─────────────┘  └─────────────┘                 │
├────────────────────────────────────────────────────────────────────┤
│                         LAYER 4: ORCHESTRATION                      │
│  ┌─────────────┐  ┌─────────────┐  ┌─────────────┐                 │
│  │  Scheduler  │  │  Config Mgr │  │  Alert Mgr  │                 │
│  └─────────────┘  └─────────────┘  └─────────────┘                 │
├────────────────────────────────────────────────────────────────────┤
│                         LAYER 3: ANALYSIS (ML)                      │
│  ┌─────────────┐  ┌─────────────┐  ┌─────────────┐                 │
│  │  Classifier │  │  Anomaly    │  │  Correlation│                 │
│  │ (RF/OneR)   │  │  Detector   │  │  Engine     │                 │
│  └─────────────┘  └─────────────┘  └─────────────┘                 │
├────────────────────────────────────────────────────────────────────┤
│                         LAYER 2: COLLECTION                         │
│  ┌─────────────┐  ┌─────────────┐  ┌─────────────┐                 │
│  │  eBPF Core  │  │  ETW Agent  │  │  ARM Agent  │                 │
│  │  (Linux)    │  │  (Windows)  │  │  (Mobile)   │                 │
│  └─────────────┘  └─────────────┘  └─────────────┘                 │
├────────────────────────────────────────────────────────────────────┤
│                         LAYER 1: HARDWARE                           │
│  ┌─────────────┐  ┌─────────────┐  ┌─────────────┐                 │
│  │  Intel PMU  │  │  AMD PMU    │  │  ARM PMU    │                 │
│  │  + TDT      │  │             │  │  + CoreSight│                 │
│  └─────────────┘  └─────────────┘  └─────────────┘                 │
└────────────────────────────────────────────────────────────────────┘
```

---

## Main Components

### 1. Hardware Abstraction Layer (HAL)

Normalizes events from different CPU architectures:

```rust
pub trait HardwareMonitor {
    fn read_counters(&self) -> Result<CounterSet>;
    fn configure_events(&self, events: &[EventType]) -> Result<()>;
    fn get_capabilities(&self) -> HardwareCapabilities;
}

pub struct CounterSet {
    pub cycles: u64,
    pub instructions: u64,
    pub cache_misses: u64,
    pub branch_misses: u64,
    pub tlb_misses: u64,
    pub timestamp: u64,
}
```

### 2. Collector

**Linux (eBPF):**
- perf_event_open for HPCs
- kprobes for syscalls
- tracepoints for kernel events

**Windows (ETW):**
- Microsoft-Windows-Kernel-Processor-Power
- Microsoft-Windows-Kernel-Process
- Intel TDT provider (if available)

### 3. ML Engine

**Models:**
- Random Forest (primary classification)
- OneR (fast screening)
- Isolation Forest (anomaly)
- Autoencoder (zero-day)

**Pipeline:**
```
Raw Counters → Normalize → Feature Extract → Classify → Decision
     ↓              ↓            ↓              ↓          ↓
  [u64;6]      [f32;6]      [f32;12]      {class,p}   Action
```

### 4. Response Engine

**Available Actions:**
- SIGKILL/TerminateProcess
- SIGSTOP/SuspendThread
- XDP_DROP (network blocking)
- Quarantine
- Alert only

---

## Data Flow

```
┌─────────┐     ┌──────────┐     ┌─────────┐     ┌──────────┐
│   CPU   │────>│ Collector│────>│   ML    │────>│ Response │
│   PMU   │     │  (eBPF)  │     │ Engine  │     │  Engine  │
└─────────┘     └──────────┘     └─────────┘     └──────────┘
     │               │                │               │
     │ Hardware      │ Kernel         │ User          │ Kernel
     │ Events        │ Space          │ Space         │ (signal)
```

**Typical Latency:**
- PMU → Collector: 0.5ms
- Collector → ML: 1ms (ring buffer)
- ML → Decision: 0.5ms
- Decision → Action: 2ms
- **Total: < 5ms**

---

## Code Directory Structure

```
athena/
├── Cargo.toml                 # Rust workspace
├── crates/
│   ├── athena-core/          # Core logic
│   │   ├── src/
│   │   │   ├── lib.rs
│   │   │   ├── config.rs
│   │   │   ├── types.rs
│   │   │   └── error.rs
│   │   └── Cargo.toml
│   ├── athena-hal/           # Hardware Abstraction
│   │   ├── src/
│   │   │   ├── lib.rs
│   │   │   ├── intel.rs
│   │   │   ├── amd.rs
│   │   │   └── arm.rs
│   │   └── Cargo.toml
│   ├── athena-collector/     # Collectors
│   │   ├── src/
│   │   │   ├── lib.rs
│   │   │   ├── ebpf/
│   │   │   ├── etw/
│   │   │   └── kperf/
│   │   └── Cargo.toml
│   ├── athena-ml/            # Machine Learning
│   │   ├── src/
│   │   │   ├── lib.rs
│   │   │   ├── classifier.rs
│   │   │   ├── anomaly.rs
│   │   │   └── models/
│   │   └── Cargo.toml
│   ├── athena-response/      # Response actions
│   │   ├── src/
│   │   │   ├── lib.rs
│   │   │   ├── terminate.rs
│   │   │   ├── quarantine.rs
│   │   │   └── network.rs
│   │   └── Cargo.toml
│   └── athena-cli/           # CLI Interface
│       ├── src/
│       │   └── main.rs
│       └── Cargo.toml
├── ebpf/                     # eBPF Programs
│   ├── src/
│   │   ├── detector.bpf.c
│   │   ├── xdp_filter.bpf.c
│   │   └── helpers.h
│   └── Makefile
├── models/                   # Trained ML models
│   ├── random_forest.onnx
│   ├── oneR.json
│   └── isolation_forest.onnx
├── config/                   # Configuration
│   ├── default.toml
│   └── thresholds.json
└── tests/                    # Tests
    ├── integration/
    └── samples/
```

---

## System Requirements

### Minimum
- CPU: x86_64 with PMU (Intel Core 2+, AMD Zen+)
- RAM: 2GB
- OS: Linux 5.4+, Windows 10 1909+

### Recommended
- CPU: Intel 6th gen+ (for TDT)
- RAM: 8GB
- OS: Linux 6.0+, Windows 11

### Resource Consumption
- CPU: < 1% average
- RAM: < 50MB resident
- Disk: < 100MB (including models)
- Network: 0 (offline operation)

---

*ATHENA Architecture v1.0*
