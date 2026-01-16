# ATHENA Component Design

## 1. Hardware Abstraction Layer (HAL)

### Unified Interface
```rust
pub trait HardwareMonitor: Send + Sync {
    fn init(&mut self) -> Result<()>;
    fn configure(&mut self, config: &MonitorConfig) -> Result<()>;
    fn start(&mut self) -> Result<()>;
    fn stop(&mut self) -> Result<()>;
    fn read(&self) -> Result<HardwareEvents>;
    fn capabilities(&self) -> &HardwareCapabilities;
}

pub struct HardwareEvents {
    pub timestamp: u64,
    pub cpu: u32,
    pub pid: u32,
    pub counters: CounterValues,
}

pub struct CounterValues {
    pub cycles: u64,
    pub instructions: u64,
    pub llc_misses: u64,
    pub branch_misses: u64,
    pub tlb_misses: u64,
    pub context_switches: u64,
}
```

### Implementations by Architecture

| Architecture | Implementation | Supported Events |
|--------------|----------------|------------------|
| Intel x86_64 | `IntelMonitor` | PMU + TDT |
| AMD x86_64 | `AmdMonitor` | PMU |
| ARM64 | `ArmMonitor` | PMU + CoreSight |
| Apple Silicon | `AppleMonitor` | kperf |

---

## 2. Collector (Data Collector)

### Linux eBPF Collector
```c
// Shared kernel-userspace structure
struct event_data {
    u64 timestamp;
    u32 pid;
    u32 cpu;
    u64 cycles;
    u64 instructions;
    u64 cache_misses;
    u64 branch_misses;
} __attribute__((packed));

// Ring buffer for communication
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} events SEC(".maps");

SEC("perf_event")
int collect_hpc(struct bpf_perf_event_data *ctx) {
    struct event_data *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) return 0;
    
    e->timestamp = bpf_ktime_get_ns();
    e->pid = bpf_get_current_pid_tgid() >> 32;
    e->cpu = bpf_get_smp_processor_id();
    // ... fill counters
    
    bpf_ringbuf_submit(e, 0);
    return 0;
}
```

### Windows ETW Collector
```cpp
class EtwCollector {
public:
    HRESULT Start();
    HRESULT Stop();
    void SetCallback(EventCallback cb);
    
private:
    TRACEHANDLE m_session;
    TRACEHANDLE m_consumer;
    EventCallback m_callback;
    
    static void WINAPI ProcessEvent(PEVENT_RECORD record);
};
```

---

## 3. ML Engine

### Classification Pipeline
```rust
pub struct MlPipeline {
    preprocessor: Preprocessor,
    classifier: Box<dyn Classifier>,
    anomaly_detector: Box<dyn AnomalyDetector>,
}

impl MlPipeline {
    pub fn classify(&self, events: &HardwareEvents) -> ClassificationResult {
        let features = self.preprocessor.process(events);
        let class_result = self.classifier.predict(&features);
        let anomaly_score = self.anomaly_detector.score(&features);
        
        ClassificationResult {
            class: class_result.class,
            probability: class_result.probability,
            anomaly_score,
            is_threat: class_result.probability > 0.8 || anomaly_score < -0.5,
        }
    }
}
```

### Supported Models
| Model | Use | Latency | Accuracy |
|-------|-----|---------|----------|
| OneR | Fast screening | <0.1ms | 82% |
| Random Forest | Classification | <0.5ms | 99.2% |
| Isolation Forest | Anomaly | <0.3ms | 95% |
| Autoencoder | Zero-day | <1ms | 91% |

---

## 4. Response Engine

### Action Interface
```rust
pub enum ThreatAction {
    Monitor,           // Just observe
    Alert { level: AlertLevel },
    Suspend,           // SIGSTOP
    Terminate,         // SIGKILL  
    Quarantine { path: PathBuf },
    BlockNetwork { ip: IpAddr, port: u16 },
}

pub trait ResponseHandler: Send + Sync {
    fn execute(&self, action: ThreatAction, target: &ThreatTarget) -> Result<()>;
    fn rollback(&self, action_id: ActionId) -> Result<()>;
}
```

### Severity → Action Mapping
| Severity | Class | Default Action |
|----------|-------|----------------|
| Critical | Active ransomware | Terminate + Quarantine |
| High | Cryptominer | Terminate |
| Medium | Spyware | Suspend + Alert |
| Low | PUP | Alert |

---

## 5. System Configuration

### Config Format (TOML)
```toml
[collector]
sample_rate_ms = 100
buffer_size_kb = 256
events = ["cycles", "instructions", "llc_misses", "branch_misses"]

[ml]
model_path = "/var/athena/models/random_forest.onnx"
confidence_threshold = 0.8
anomaly_threshold = -0.5

[response]
auto_terminate = true
auto_quarantine = true
alert_level = "high"

[quarantine]
path = "/var/athena/quarantine"
retention_days = 30
max_size_gb = 10

[logging]
level = "info"
file = "/var/log/athena/athena.log"
max_size_mb = 100
```

---

*ATHENA Component Design v1.0*
