# ATHENA System Diagrams

## 1. High-Level Architecture

```mermaid
graph TB
    subgraph "Hardware Layer"
        PMU[PMU<br/>Performance Counters]
        TDT[Intel TDT]
        CS[ARM CoreSight]
    end
    
    subgraph "Kernel Layer"
        EBPF[eBPF Programs]
        ETW[ETW Providers]
        KPERF[kperf]
    end
    
    subgraph "Analysis Layer"
        RF[Random Forest]
        IF[Isolation Forest]
        AE[Autoencoder]
    end
    
    subgraph "Response Layer"
        TERM[Termination]
        QUAR[Quarantine]
        ALERT[Alerts]
    end
    
    PMU --> EBPF
    TDT --> ETW
    CS --> KPERF
    
    EBPF --> RF
    ETW --> RF
    KPERF --> RF
    
    RF --> IF
    IF --> AE
    
    AE --> TERM
    AE --> QUAR
    AE --> ALERT
```

---

## 2. Detection Flow

```
┌────────────────────────────────────────────────────────────────┐
│                    DETECTION PIPELINE                           │
└────────────────────────────────────────────────────────────────┘

  [CPU PMU]           [Collector]         [ML Engine]    [Response]
      │                   │                    │              │
      │ HW Events         │                    │              │
      ├──────────────────>│                    │              │
      │                   │ Normalized         │              │
      │                   │ Features           │              │
      │                   ├───────────────────>│              │
      │                   │                    │ OneR         │
      │                   │                    │ Filter       │
      │                   │                    ├─────┐        │
      │                   │                    │     v        │
      │                   │                    │ [Suspicious?]│
      │                   │                    │     │        │
      │                   │                    │     v        │
      │                   │                    │ Random       │
      │                   │                    │ Forest       │
      │                   │                    ├─────────────>│
      │                   │                    │              │ SIGKILL
      │                   │                    │              ├──────>
      │                   │                    │              │
      │<───────────────────────────────────────────────────────┤
      │                       FEEDBACK LOOP                    │
```

---

## 3. Multi-Platform Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                          ATHENA CORE                             │
│  ┌─────────────────────────────────────────────────────────┐   │
│  │               Hardware Abstraction Layer                 │   │
│  │  ┌─────────────┐ ┌─────────────┐ ┌─────────────┐        │   │
│  │  │ Intel HAL   │ │  AMD HAL    │ │  ARM HAL    │        │   │
│  │  └─────────────┘ └─────────────┘ └─────────────┘        │   │
│  └─────────────────────────────────────────────────────────┘   │
│                                                                  │
│  ┌─────────────────────────────────────────────────────────┐   │
│  │               Platform Specific Collectors               │   │
│  │  ┌─────────────┐ ┌─────────────┐ ┌─────────────┐        │   │
│  │  │ Linux eBPF  │ │ Windows ETW │ │ macOS kperf │        │   │
│  │  └─────────────┘ └─────────────┘ └─────────────┘        │   │
│  └─────────────────────────────────────────────────────────┘   │
│                                                                  │
│  ┌─────────────────────────────────────────────────────────┐   │
│  │               Unified ML Engine (ONNX)                   │   │
│  └─────────────────────────────────────────────────────────┘   │
│                                                                  │
│  ┌─────────────────────────────────────────────────────────┐   │
│  │               Response Engine                            │   │
│  │  ┌─────────────┐ ┌─────────────┐ ┌─────────────┐        │   │
│  │  │ Linux Sig   │ │ Win API     │ │ macOS kill  │        │   │
│  │  └─────────────┘ └─────────────┘ └─────────────┘        │   │
│  └─────────────────────────────────────────────────────────┘   │
└─────────────────────────────────────────────────────────────────┘
```

---

## 4. Sequence Diagram - Ransomware Detection

```
    User Process      eBPF Collector    ML Engine    Response Engine
          │                 │                │              │
          │ Execute crypto  │                │              │
          │ operations      │                │              │
          ├────────────────>│                │              │
          │                 │ Read HPCs      │              │
          │                 ├───────────────>│              │
          │                 │                │ LLC_MISS high│
          │                 │                │ Classify     │
          │                 │                ├──────┐       │
          │                 │                │      V       │
          │                 │                │ [RANSOMWARE] │
          │                 │                │ conf: 98%    │
          │                 │                ├─────────────>│
          │                 │                │              │ bpf_send_signal
          │<───────────────────────────────────────────────│ (SIGKILL)
          X Process Terminated               │              │
                            │                │              │
                            │                │ Log event    │
                            │                │<────────────│
```

---

## 5. State Machine

```
                    ┌─────────────┐
                    │   IDLE      │
                    └──────┬──────┘
                           │ Start
                           v
                    ┌─────────────┐
              ┌────>│ MONITORING  │<────┐
              │     └──────┬──────┘     │
              │            │            │
              │     Suspicious Event    │ Clear
              │            v            │
              │     ┌─────────────┐     │
              │     │ ANALYZING   │─────┘
              │     └──────┬──────┘
              │            │
              │     Threat Confirmed
              │            v
              │     ┌─────────────┐
              │     │ RESPONDING  │
              │     └──────┬──────┘
              │            │
              │     Response Complete
              │            │
              └────────────┘
```

---

## 6. Deployment Diagram

```
┌─────────────────────────────────────────────────────────────────┐
│                         END-USER DEVICE                          │
│                                                                   │
│  ┌─────────────────────────────────────────────────────────┐    │
│  │  athena-agent (single binary, ~5MB)                     │    │
│  │                                                          │    │
│  │  ┌──────────────┐  ┌──────────────┐  ┌──────────────┐   │    │
│  │  │   Collector  │  │  ML Runtime  │  │  Response    │   │    │
│  │  │   Module     │  │  (ONNX)      │  │  Module      │   │    │
│  │  └──────────────┘  └──────────────┘  └──────────────┘   │    │
│  │                                                          │    │
│  │  ┌──────────────────────────────────────────────────┐   │    │
│  │  │  Embedded Models (random_forest.onnx, ~5MB)      │   │    │
│  │  └──────────────────────────────────────────────────┘   │    │
│  └─────────────────────────────────────────────────────────┘    │
│                                                                   │
│  Data Stores:                                                     │
│  ├── /var/athena/quarantine/  (quarantined files)               │
│  ├── /var/athena/logs/        (detection logs)                  │
│  └── /var/athena/config/      (configuration)                   │
│                                                                   │
└─────────────────────────────────────────────────────────────────┘
                              │
                              │ (Optional - Cloud Sync)
                              v
┌─────────────────────────────────────────────────────────────────┐
│                      ATHENA CLOUD (Optional)                     │
│  ┌──────────────────┐  ┌──────────────────┐                     │
│  │ Model Updates    │  │ Threat Intel     │                     │
│  └──────────────────┘  └──────────────────┘                     │
└─────────────────────────────────────────────────────────────────┘
```

---

*ATHENA System Diagrams v1.0*
