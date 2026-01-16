# ATHENA API Reference

## Core Module (`athena-core`)

### Types

#### `HardwareEvent`
Represents a hardware performance counter event from the CPU.

```rust
pub struct HardwareEvent {
    pub timestamp: u64,      // Nanoseconds since epoch
    pub pid: u32,            // Process ID
    pub tgid: u32,           // Thread group ID
    pub cpu: u32,            // CPU core ID
    pub comm: String,        // Process name
    pub counters: CounterValues,
}
```

#### `CounterValues`
Raw PMU counter values.

```rust
pub struct CounterValues {
    pub cycles: u64,              // CPU cycles
    pub instructions: u64,        // Instructions retired
    pub llc_misses: u64,          // Last Level Cache misses
    pub llc_references: u64,      // LLC references
    pub branch_instructions: u64, // Branch instructions
    pub branch_misses: u64,       // Branch mispredictions
    pub tlb_misses: u64,          // TLB misses
    pub context_switches: u64,    // Context switches
}
```

#### `ThreatClass`
Classification of detected threats.

```rust
pub enum ThreatClass {
    Benign,      // Legitimate software
    Ransomware,  // Encrypts files
    Cryptominer, // Unauthorized mining
    Spyware,     // Surveillance
    Rootkit,     // Kernel hiding
    Trojan,      // Remote access
    Worm,        // Self-propagating
    Unknown,     // Novel threat
}
```

#### `ResponseAction`
Actions to take in response to threats.

```rust
pub enum ResponseAction {
    None,
    Log { message: String },
    Alert { level: AlertLevel, message: String },
    Monitor { pid: u32, duration_secs: u64 },
    Suspend { pid: u32 },
    Terminate { pid: u32 },
    Quarantine { source_path: PathBuf, threat_class: String },
    BlockNetwork { ip: String, port: Option<u16> },
    Combined(Vec<ResponseAction>),
}
```

### Functions

#### `determine_response`
Automatically determine appropriate response based on threat.

```rust
pub fn determine_response(
    pid: u32,
    threat_class: ThreatClass,
    confidence: f32,
    binary_path: Option<PathBuf>,
) -> ResponseAction
```

---

## HAL Module (`athena-hal`)

### Traits

#### `HardwareMonitor`
Interface for hardware performance monitoring.

```rust
pub trait HardwareMonitor: Send + Sync {
    fn init(&mut self) -> Result<()>;
    fn configure(&mut self, config: MonitorConfig) -> Result<()>;
    fn start(&mut self) -> Result<()>;
    fn stop(&mut self) -> Result<()>;
    fn is_running(&self) -> bool;
    fn read_counters(&self, pid: u32) -> Result<CounterValues>;
    fn capabilities(&self) -> &HardwareCapabilities;
    fn poll_events(&mut self) -> Result<Vec<HardwareEvent>>;
}
```

### Functions

#### `create_monitor`
Create appropriate monitor for current platform.

```rust
pub fn create_monitor() -> Result<Box<dyn HardwareMonitor>>
```

---

## ML Module (`athena-ml`)

### Types

#### `ClassificationResult`
Result from ML classification.

```rust
pub struct ClassificationResult {
    pub class: ThreatClass,
    pub confidence: f32,
    pub probabilities: Vec<(ThreatClass, f32)>,
}
```

#### `AnomalyResult`
Result from anomaly detection.

```rust
pub struct AnomalyResult {
    pub score: f32,        // -1 to 1 (lower = more anomalous)
    pub is_anomaly: bool,
    pub path_length: f32,
}
```

### Traits

#### `Classifier`
Interface for ML classifiers.

```rust
pub trait Classifier: Send + Sync {
    fn predict(&self, features: &[f32; 12]) -> ClassificationResult;
    fn name(&self) -> &str;
}
```

#### `AnomalyDetector`
Interface for anomaly detection.

```rust
pub trait AnomalyDetector: Send + Sync {
    fn score(&self, features: &[f32; 12]) -> AnomalyResult;
    fn name(&self) -> &str;
}
```

### Classes

#### `MlPipeline`
Unified ML processing pipeline.

```rust
impl MlPipeline {
    pub fn new(config: PipelineConfig) -> Self;
    pub fn process(&mut self, event: &HardwareEvent) -> ThreatInfo;
    pub fn process_features(&mut self, features: &[f32; 12]) -> ThreatInfo;
    pub fn stats(&self) -> PipelineStats;
}
```

---

## Collector Module (`athena-collector`)

### Classes

#### `Collector`
Event collection from hardware monitors.

```rust
impl Collector {
    pub fn new(config: CollectorConfig) -> Result<Self>;
    pub fn set_event_channel(&mut self, tx: mpsc::Sender<HardwareEvent>);
    pub fn init(&mut self) -> Result<()>;
    pub fn start(&mut self) -> Result<()>;
    pub fn stop(&mut self) -> Result<()>;
    pub fn poll(&mut self) -> Result<Vec<HardwareEvent>>;
    pub async fn run(&mut self) -> Result<()>;
}
```

#### `EventBuffer`
Thread-safe event buffer.

```rust
impl EventBuffer {
    pub fn new(capacity: usize) -> Self;
    pub fn push(&self, event: HardwareEvent);
    pub fn pop(&self) -> Option<HardwareEvent>;
    pub fn drain_all(&self) -> Vec<HardwareEvent>;
}
```

---

## Response Module (`athena-response`)

### Classes

#### `ResponseExecutor`
Execute response actions.

```rust
impl ResponseExecutor {
    pub fn new(config: ExecutorConfig) -> Result<Self>;
    pub async fn execute(&mut self, action: &ResponseAction) -> Result<()>;
    pub async fn respond_to_verdict(&mut self, verdict: &Verdict) -> Result<()>;
}
```

#### `QuarantineManager`
Manage quarantined files.

```rust
impl QuarantineManager {
    pub fn new(base_path: &Path) -> Result<Self>;
    pub async fn quarantine(&mut self, source: &Path, threat: &str) -> Result<QuarantineEntry>;
    pub async fn restore(&mut self, id: &str) -> Result<()>;
    pub async fn delete(&mut self, id: &str) -> Result<()>;
}
```

#### `AlertManager`
Alert notification system.

```rust
impl AlertManager {
    pub fn new(log_path: &Path) -> Self;
    pub async fn send(&self, level: AlertLevel, message: String) -> Result<Alert>;
    pub async fn acknowledge(&self, id: u64) -> Result<()>;
}
```

---

## Feature Vector Format

The ML models expect a 12-dimensional feature vector:

| Index | Feature | Description |
|-------|---------|-------------|
| 0 | cycles | CPU cycles |
| 1 | instructions | Instructions retired |
| 2 | ipc | Instructions per cycle |
| 3 | llc_misses | LLC misses |
| 4 | llc_references | LLC references |
| 5 | mpki | Misses per kilo instructions |
| 6 | branch_instructions | Branch instructions |
| 7 | branch_misses | Branch mispredictions |
| 8 | branch_miss_rate | Miss rate (%) |
| 9 | tlb_misses | TLB misses |
| 10 | context_switches | Context switches |
| 11 | time_window | Sample window (ms) |

---

*ATHENA API Reference v1.0*
