# eBPF Implementation for ATHENA

## Overview

eBPF (Extended Berkeley Packet Filter) enables safe code execution in the Linux kernel without the need for kernel modules.

---

## Main Detection Program

```c
// athena_detector.bpf.c
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

// Event structure
struct event {
    u64 timestamp;
    u32 pid;
    u32 tgid;
    char comm[16];
    u64 cycles;
    u64 instructions;
    u64 cache_misses;
    u64 branch_misses;
    u8 verdict;
};

// Ring buffer for events
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} events SEC(".maps");

// PID Whitelist
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 4096);
    __type(key, u32);
    __type(value, u8);
} whitelist SEC(".maps");

// Detection thresholds
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 4);
    __type(key, u32);
    __type(value, u64);
} thresholds SEC(".maps");

// Statistics
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 4);
    __type(key, u32);
    __type(value, u64);
} stats SEC(".maps");

static __always_inline bool is_suspicious(u64 cache_misses, u64 instructions) {
    if (instructions == 0) return false;
    
    u32 key = 0;
    u64 *threshold = bpf_map_lookup_elem(&thresholds, &key);
    if (!threshold) return false;
    
    u64 mpki = (cache_misses * 1000) / instructions;
    return mpki > *threshold;
}

SEC("perf_event")
int athena_detect(struct bpf_perf_event_data *ctx) {
    u32 pid = bpf_get_current_pid_tgid() >> 32;
    
    // Check whitelist
    if (bpf_map_lookup_elem(&whitelist, &pid))
        return 0;
    
    // Read counters (simplified)
    u64 cycles = ctx->regs.cx;  // Depends on config
    u64 instructions = ctx->regs.dx;
    u64 cache_misses = ctx->sample_period;
    
    // Quick analysis
    if (!is_suspicious(cache_misses, instructions))
        return 0;
    
    // Reserve space in ring buffer
    struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) return 0;
    
    // Fill event
    e->timestamp = bpf_ktime_get_ns();
    e->pid = pid;
    e->tgid = bpf_get_current_pid_tgid();
    bpf_get_current_comm(&e->comm, sizeof(e->comm));
    e->cycles = cycles;
    e->instructions = instructions;
    e->cache_misses = cache_misses;
    e->verdict = 1; // SUSPICIOUS
    
    bpf_ringbuf_submit(e, 0);
    
    // Update statistics
    u32 stat_key = 0;
    u64 *count = bpf_map_lookup_elem(&stats, &stat_key);
    if (count) __sync_fetch_and_add(count, 1);
    
    return 0;
}

char LICENSE[] SEC("license") = "GPL";
```

---

## XDP Program for Network Blocking

```c
// athena_xdp.bpf.c
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/tcp.h>
#include <bpf/bpf_helpers.h>

// IP Blocklist
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 10000);
    __type(key, __be32);  // IP address
    __type(value, u8);
} ip_blocklist SEC(".maps");

SEC("xdp")
int athena_xdp_filter(struct xdp_md *ctx) {
    void *data_end = (void *)(long)ctx->data_end;
    void *data = (void *)(long)ctx->data;
    
    // Parse Ethernet
    struct ethhdr *eth = data;
    if ((void*)(eth + 1) > data_end)
        return XDP_PASS;
    
    if (eth->h_proto != __constant_htons(ETH_P_IP))
        return XDP_PASS;
    
    // Parse IP
    struct iphdr *ip = (void*)(eth + 1);
    if ((void*)(ip + 1) > data_end)
        return XDP_PASS;
    
    // Check destination in blocklist
    if (bpf_map_lookup_elem(&ip_blocklist, &ip->daddr))
        return XDP_DROP;
    
    // Check source (for incoming connections)
    if (bpf_map_lookup_elem(&ip_blocklist, &ip->saddr))
        return XDP_DROP;
    
    return XDP_PASS;
}

char LICENSE[] SEC("license") = "GPL";
```

---

## User-space Loader (Rust)

```rust
use libbpf_rs::{MapFlags, ObjectBuilder, RingBufferBuilder};

fn main() -> Result<()> {
    let obj = ObjectBuilder::default()
        .open_file("athena_detector.bpf.o")?
        .load()?;
    
    let prog = obj.prog("athena_detect")?;
    
    // Attach to perf event
    let link = prog.attach_perf_event(cpu_id)?;
    
    // Setup ring buffer consumer
    let mut rb = RingBufferBuilder::new();
    rb.add(obj.map("events")?, |data| {
        let event: &Event = unsafe { &*(data.as_ptr() as *const Event) };
        handle_event(event);
        0
    })?;
    
    let rb = rb.build()?;
    
    loop {
        rb.poll(Duration::from_millis(100))?;
    }
}
```

---

## Compilation

```makefile
# Makefile
CLANG = clang
LLC = llc
BPFTOOL = bpftool

%.bpf.o: %.bpf.c
    $(CLANG) -g -O2 -target bpf -D__TARGET_ARCH_x86 \
        -I/usr/include/bpf -c $< -o $@
    
%.skel.h: %.bpf.o
    $(BPFTOOL) gen skeleton $< > $@
```

---

*ATHENA eBPF Implementation v1.0*
