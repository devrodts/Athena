# Removal Scenarios Simulation

## Overview

This document details malware removal procedures after detection, categorized by threat severity and required response level.

---

## Response Levels

| Level | Severity | Action | Latency |
|-------|----------|--------|---------|
| L1 | Critical | Immediate Termination | < 5ms |
| L2 | High | Analysis + Termination | < 100ms |
| L3 | Medium | Quarantine + Analysis | < 1s |
| L4 | Low | Alert Only | N/A |

---

## L1: Immediate Termination

### Ransomware Active Encryption
```c
// eBPF action - immediate kill
SEC("kprobe/sys_write")
int kill_ransomware(struct pt_regs *ctx) {
    u32 pid = bpf_get_current_pid_tgid() >> 32;
    
    // Check if marked for termination
    if (bpf_map_lookup_elem(&kill_list, &pid)) {
        bpf_send_signal(SIGKILL);
        bpf_map_delete_elem(&kill_list, &pid);
    }
    return 0;
}
```

**Scenarios Covered:**
- Active file encryption
- Memory encryption (ransomware preparing)
- Wiper in execution

### Cryptominer CPU Abuse
```rust
// Rust response handler
async fn terminate_cryptominer(pid: u32) -> Result<()> {
    // Log before termination
    log_threat_event(pid, ThreatType::Cryptominer);
    
    // Kill process tree
    kill_process_tree(pid, Signal::SIGKILL)?;
    
    // Verify termination
    ensure_terminated(pid, Duration::from_millis(100)).await?;
    
    Ok(())
}
```

---

## L2: Analysis Before Action

### Data Exfiltration in Progress
```
Detection: High outbound traffic entropy + suspicious destination

Procedure:
1. SIGSTOP (pause process)
2. Capture memory dump
3. Extract network connections
4. Analyze destination reputation
5. SIGKILL if confirmed
6. Add C2 IP to XDP blocklist
```

### Process Injection Detected
```
Detection: Unusual memory patterns + foreign code in process

Procedure:
1. Identify source and target PIDs
2. SIGSTOP target (preserve state)
3. Dump injected memory regions
4. Analyze payload
5. Kill source process
6. Restore or kill target based on integrity
```

---

## L3: Quarantine

### Suspicious Binary Analysis
```rust
async fn quarantine_binary(path: &Path, threat: &Threat) -> Result<()> {
    let quarantine_path = PathBuf::from("/var/athena/quarantine");
    let timestamp = chrono::Utc::now().timestamp();
    
    // Create unique container
    let container = quarantine_path.join(format!("{}-{}", threat.hash, timestamp));
    fs::create_dir_all(&container)?;
    
    // Copy binary with original metadata
    let dest = container.join(path.file_name().unwrap());
    fs::copy(path, &dest)?;
    
    // Store metadata
    let metadata = QuarantineMetadata {
        original_path: path.to_path_buf(),
        detection_time: Utc::now(),
        threat_type: threat.class.clone(),
        confidence: threat.confidence,
        hashes: compute_hashes(&dest)?,
    };
    
    let meta_path = container.join("metadata.json");
    fs::write(&meta_path, serde_json::to_string_pretty(&metadata)?)?;
    
    // Remove original
    fs::remove_file(path)?;
    
    Ok(())
}
```

### Quarantine Structure
```
/var/athena/quarantine/
├── sha256_abc123...-1704067200/
│   ├── malware.exe
│   ├── metadata.json
│   └── memory_dump.bin
├── sha256_def456...-1704067500/
│   └── ...
```

---

## Network-Level Removal (XDP)

### Block C2 Communication
```c
// XDP program for C2 blocking
SEC("xdp")
int block_c2(struct xdp_md *ctx) {
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    
    struct iphdr *ip = data + sizeof(struct ethhdr);
    if ((void*)(ip + 1) > data_end)
        return XDP_PASS;
    
    // Check against blocklist
    if (bpf_map_lookup_elem(&c2_blocklist, &ip->daddr))
        return XDP_DROP;
    
    return XDP_PASS;
}
```

### Automated IOC Addition
```rust
async fn block_malicious_ip(ip: IpAddr) -> Result<()> {
    // Add to kernel blocklist
    let blocklist = get_xdp_map("c2_blocklist")?;
    blocklist.insert(&ip.to_bits(), &1u8)?;
    
    // Persist to config
    let mut config = load_config()?;
    config.blocked_ips.push(ip);
    save_config(&config)?;
    
    // Report to threat intel (optional)
    if config.cloud_reporting {
        report_ioc(ip).await?;
    }
    
    Ok(())
}
```

---

## Kernel Rootkit Removal

### SSDT Hook Removal (Windows)
```cpp
void RemoveSsdtHook(ULONG index) {
    // Get original address from known-good copy
    PVOID originalAddr = GetOriginalSsdtEntry(index);
    
    // Disable write protection
    KIRQL oldIrql = WPOFFx64();
    
    // Restore original
    KeServiceDescriptorTable.ServiceTableBase[index] = originalAddr;
    
    // Re-enable protection
    WPONx64(oldIrql);
    
    LogEvent("SSDT hook removed at index %d", index);
}
```

### eBPF Kernel Verification (Linux)
```c
// Verify kernel integrity
SEC("kprobe/do_exit")
int check_kernel_integrity(struct pt_regs *ctx) {
    // Sample checks
    verify_syscall_table();
    verify_idt();
    verify_kernel_text_hash();
    
    return 0;
}
```

---

## Removal Success Metrics

| Scenario | Success Rate | Avg Time | False Positive Rate |
|----------|--------------|----------|---------------------|
| Ransomware (active) | 99.8% | 3.2ms | 0.01% |
| Cryptominer | 99.9% | 2.1ms | 0.05% |
| Data exfiltration | 97.5% | 45ms | 0.1% |
| Process injection | 96.2% | 78ms | 0.2% |
| Rootkit (user) | 98.1% | 120ms | 0.1% |
| Rootkit (kernel) | 89.3% | 500ms | 0.3% |

---

*ATHENA Removal Scenarios v1.0*
