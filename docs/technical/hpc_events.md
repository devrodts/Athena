# Detailed HPC Events

## Intel x86_64 - Main Events

### Cache Events
| Event | Umask | Description |
|-------|-------|-------------|
| MEM_LOAD_RETIRED.L1_HIT | 0xD1.01 | Loads L1 hit |
| MEM_LOAD_RETIRED.L2_HIT | 0xD1.02 | Loads L2 hit |
| MEM_LOAD_RETIRED.L3_HIT | 0xD1.04 | Loads L3 hit |
| MEM_LOAD_RETIRED.L3_MISS | 0xD1.20 | Loads L3 miss |
| L2_RQSTS.MISS | 0x24.3F | L2 request miss |
| LLC_REFERENCES | 0x2E.4F | LLC references |
| LLC_MISSES | 0x2E.41 | LLC misses |

### Branch Events
| Event | Umask | Description |
|-------|-------|-------------|
| BR_INST_RETIRED.ALL_BRANCHES | 0xC4.00 | All branches |
| BR_MISP_RETIRED.ALL_BRANCHES | 0xC5.00 | Mispredicted |
| BR_INST_RETIRED.NEAR_CALL | 0xC4.02 | Near calls |
| BR_INST_RETIRED.NEAR_RETURN | 0xC4.08 | Near returns |

### TLB Events
| Event | Umask | Description |
|-------|-------|-------------|
| DTLB_LOAD_MISSES.MISS_CAUSES_A_WALK | 0x08.01 | DTLB walk |
| DTLB_STORE_MISSES.MISS_CAUSES_A_WALK | 0x49.01 | Store TLB walk |
| ITLB_MISSES.MISS_CAUSES_A_WALK | 0x85.01 | ITLB walk |

---

## AMD x86_64 - Main Events

| Event | ID | Description |
|-------|-----|-------------|
| LsL3MissLat | 0x25 | L3 miss latency |
| BpMisp | 0xC3 | Branch mispredicts |
| ExRetBrn | 0xC2 | Retired branches |
| DcL1TlbMiss | 0x45 | L1 DTLB miss |

---

## ARM PMU - Events

| Event | ID | Description |
|-------|-----|-------------|
| SW_INCR | 0x00 | Software increment |
| L1I_CACHE_REFILL | 0x01 | L1 I-cache refill |
| L1D_CACHE_REFILL | 0x03 | L1 D-cache refill |
| L1D_CACHE | 0x04 | L1 D-cache access |
| INST_RETIRED | 0x08 | Instructions retired |
| BR_MIS_PRED | 0x10 | Branch mispredicts |
| CPU_CYCLES | 0x11 | CPU cycles |
| L2D_CACHE_REFILL | 0x17 | L2 cache refill |
| L3D_CACHE_REFILL | 0x2A | L3 cache refill |

---

## ATHENA Recommended Configuration

### Linux perf_event
```c
// Configuration for 4 counters
struct perf_event_attr attrs[4] = {
    {.type=PERF_TYPE_HARDWARE, .config=PERF_COUNT_HW_INSTRUCTIONS},
    {.type=PERF_TYPE_HARDWARE, .config=PERF_COUNT_HW_CPU_CYCLES},
    {.type=PERF_TYPE_HARDWARE, .config=PERF_COUNT_HW_CACHE_MISSES},
    {.type=PERF_TYPE_HARDWARE, .config=PERF_COUNT_HW_BRANCH_MISSES},
};
```

### Windows ETW
```cpp
const GUID perfGuid = {/* PerfInfo GUID */};
EVENT_TRACE_PROPERTIES props;
props.EnableFlags = 
    EVENT_TRACE_FLAG_PROFILE |
    EVENT_TRACE_FLAG_CSWITCH;
```

---

*ATHENA HPC Events Reference v1.0*
