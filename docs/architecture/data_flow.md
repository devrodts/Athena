# ATHENA Data Flow

## Pipeline Overview

```
┌─────────────────────────────────────────────────────────────────────────┐
│                           ATHENA DATA FLOW                               │
└─────────────────────────────────────────────────────────────────────────┘

   [HARDWARE]          [KERNEL]            [USER SPACE]         [ACTION]
       │                   │                    │                  │
       ▼                   ▼                    ▼                  ▼
   ┌───────┐          ┌─────────┐          ┌────────┐         ┌────────┐
   │  PMU  │──events──│  eBPF   │──buffer──│   ML   │──action──│Response│
   │       │          │ Program │          │ Engine │         │ Engine │
   └───────┘          └─────────┘          └────────┘         └────────┘
                           │                    │
                           │                    │
                      ┌────┴────┐          ┌────┴────┐
                      │Ring Buf │          │  ONNX   │
                      │ (256KB) │          │ Runtime │
                      └─────────┘          └─────────┘
```

---

## Stage 1: Hardware Collection

### Collected PMU Events
```
┌────────────────────────────────────────────────────────┐
│               PERFORMANCE MONITORING UNIT               │
├────────────────────────────────────────────────────────┤
│  Counter 0: CPU_CYCLES          (clock cycles)         │
│  Counter 1: INSTRUCTIONS_RETIRED (executed instr.)     │
│  Counter 2: LLC_MISSES          (L3 cache misses)      │
│  Counter 3: BRANCH_MISSES       (mispredictions)       │
│  Counter 4: DTLB_LOAD_MISSES    (TLB misses)          │
│  Counter 5: CONTEXT_SWITCHES    (context switches)     │
└────────────────────────────────────────────────────────┘
         │
         │ perf_event_open() / rdpmc
         ▼
┌────────────────────────────────────────────────────────┐
│                  RAW EVENT DATA                         │
│  {cycles: 1500000, instructions: 2100000, ...}         │
│  Sample Rate: 100ms (configurable)                      │
└────────────────────────────────────────────────────────┘
```

---

## Stage 2: Kernel Processing (eBPF)

### eBPF Program Structure
```
                    ┌─────────────────────┐
                    │    eBPF Program     │
                    │   SEC("perf_event") │
                    └──────────┬──────────┘
                               │
         ┌─────────────────────┼─────────────────────┐
         ▼                     ▼                     ▼
   ┌──────────┐          ┌──────────┐          ┌──────────┐
   │  Filter  │          │ Aggregate│          │  Output  │
   │(whitelist)│          │  (MPKI)  │          │(ringbuf) │
   └──────────┘          └──────────┘          └──────────┘
         │                     │                     │
         │ PID check           │ Calculate           │ Submit
         │ Comm check          │ derived             │ event
         ▼                     ▼                     ▼
   [Pass/Drop]    [cache_miss_per_kilo_inst]    [User space]
```

### Kernel Pre-Filtering
```c
// Kernel whitelist to reduce noise
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, u32);    // PID
    __type(value, u8);   // flags
} whitelist SEC(".maps");

static __always_inline bool is_whitelisted(u32 pid) {
    return bpf_map_lookup_elem(&whitelist, &pid) != NULL;
}
```

---

## Stage 3: User Space Transfer

### Efficient Ring Buffer
```
┌─────────────────────────────────────────────────────────────┐
│                    BPF RING BUFFER (256KB)                   │
├─────────────────────────────────────────────────────────────┤
│ ┌─────┐┌─────┐┌─────┐┌─────┐┌─────┐┌─────┐         ┌─────┐ │
│ │evt 1││evt 2││evt 3││evt 4││evt 5││evt 6│  ...    │evt N│ │
│ └─────┘└─────┘└─────┘└─────┘└─────┘└─────┘         └─────┘ │
│    ▲                                                   ▲    │
│    │ producer (kernel)                    consumer ────┘    │
│    │                                    (user-space)        │
└─────────────────────────────────────────────────────────────┘

Characteristics:
- Lock-free (MPSC - Multi-Producer Single-Consumer)
- Zero-copy (mmap shared)
- Backpressure handling
- ~1μs latency
```

---

## Stage 4: ML Preprocessing

### Feature Normalization
```
Raw Event:
{cycles: 1500000, instructions: 2100000, llc_misses: 50000, ...}
                    │
                    ▼ Normalize
┌─────────────────────────────────────────────────────────────┐
│  IPC = instructions / cycles = 1.4                          │
│  MPKI = (llc_misses * 1000) / instructions = 23.8          │
│  Branch_miss_rate = branch_misses / branches * 100 = 5.2%  │
│  Context_switch_rate = ctx_switches / time_window = 150/s  │
└─────────────────────────────────────────────────────────────┘
                    │
                    ▼ Standardize (z-score)
┌─────────────────────────────────────────────────────────────┐
│  features = (raw - mean) / std_dev                          │
│  [-0.5, 2.3, -1.1, 0.8, 1.5, -0.2, ...]                    │
└─────────────────────────────────────────────────────────────┘
```

---

## Stage 5: ML Inference

### Classification Pipeline
```
Feature Vector [f32; 12]
         │
         ├───────────────────────┐
         │                       │
         ▼                       ▼
   ┌───────────┐           ┌───────────┐
   │  Random   │           │ Isolation │
   │  Forest   │           │  Forest   │
   │ (100 trees)│           │(anomaly)  │
   └─────┬─────┘           └─────┬─────┘
         │                       │
         ▼                       ▼
   Class + Prob             Anomaly Score
   {ransomware: 0.95}       {score: -0.7}
         │                       │
         └───────────┬───────────┘
                     │
                     ▼
              ┌─────────────┐
              │  Decision   │
              │   Logic     │
              └─────────────┘
                     │
                     ▼
             {threat: true,
              class: "ransomware",
              confidence: 0.95,
              action: TERMINATE}
```

---

## Stage 6: Response

### Action Decision Tree
```
                    [Is Threat?]
                         │
           ┌─────────────┴─────────────┐
           │ YES                       │ NO
           ▼                           ▼
    [Confidence > 90%?]           [Log Only]
           │
    ┌──────┴──────┐
    │ YES         │ NO
    ▼             ▼
[CRITICAL]  [Confidence > 70%?]
    │             │
    ▼       ┌─────┴─────┐
[SIGKILL]   │ YES       │ NO
    +       ▼           ▼
[Quarantine][SIGSTOP]   [Monitor]
             +           +
           [Analyze]   [Alert]
```

---

## Pipeline Performance Metrics

| Stage | Latency P50 | Latency P99 | Throughput |
|-------|-------------|-------------|------------|
| PMU Read | 0.1ms | 0.5ms | 10K/s |
| eBPF Process | 0.2ms | 1ms | 100K/s |
| Ring Buffer | 0.01ms | 0.1ms | 1M/s |
| ML Inference | 0.3ms | 1.5ms | 50K/s |
| Response | 1ms | 5ms | 10K/s |
| **Total** | **2ms** | **8ms** | **10K/s** |

---

*ATHENA Data Flow v1.0*
