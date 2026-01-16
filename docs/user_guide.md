# ATHENA User Guide

## Introduction

ATHENA is a hardware-based malware detection system that analyzes CPU performance counters to identify malicious behavior in real-time. Unlike traditional antivirus software that relies on signatures, ATHENA detects threats based on their execution patterns at the hardware level.

## Installation

### Prerequisites

- **Operating System**: Linux (5.4+), Windows 10/11, or macOS
- **CPU**: Intel Core 2+ or AMD Zen+ with PMU support
- **RAM**: Minimum 2GB, recommended 8GB
- **Disk**: 100MB free space

### Installing from Binary

```bash
# Download latest release
curl -LO https://github.com/athena-security/athena/releases/latest/athena-linux-x64.tar.gz

# Extract
tar xzf athena-linux-x64.tar.gz

# Install
sudo mv athena /usr/local/bin/
sudo chmod +x /usr/local/bin/athena
```

### Building from Source

```bash
# Clone repository
git clone https://github.com/athena-security/athena.git
cd athena

# Build release
cargo build --release

# Install
sudo cp target/release/athena /usr/local/bin/
```

## Quick Start

### 1. Initialize Configuration

```bash
sudo athena config init
```

This creates `/etc/athena/config.toml` with default settings.

### 2. Run Self-Test

```bash
athena test
```

Verify all components are working:
- Hardware Abstraction Layer
- ML Pipeline
- Threat Detection
- Response System

### 3. Start Daemon

```bash
# Start in background
sudo athena start

# Or run in foreground for debugging
sudo athena start --foreground
```

### 4. Check Status

```bash
athena status --detailed
```

## Commands

### `athena start`

Start the ATHENA daemon.

```bash
athena start [OPTIONS]

Options:
    -f, --foreground  Run in foreground (don't daemonize)
```

### `athena stop`

Stop the running daemon.

```bash
athena stop
```

### `athena status`

Show daemon status and statistics.

```bash
athena status [OPTIONS]

Options:
    -d, --detailed  Show detailed statistics
```

### `athena scan`

Scan a file or directory.

```bash
athena scan [OPTIONS] <PATH>

Options:
    -r, --recursive  Scan directories recursively
```

### `athena quarantine`

Manage quarantined files.

```bash
# List all quarantined items
athena quarantine list

# Show details of an item
athena quarantine show <ID>

# Restore a false positive
athena quarantine restore <ID>

# Permanently delete
athena quarantine delete <ID>
```

### `athena config`

Manage configuration.

```bash
# Show current configuration
athena config show

# Set a value
athena config set ml.confidence_threshold 0.9

# Initialize default configuration
athena config init
```

### `athena alerts`

View security alerts.

```bash
athena alerts [OPTIONS]

Options:
    -u, --unread     Show only unacknowledged alerts
    -l, --limit <N>  Maximum number to show (default: 10)
```

## Configuration

### Configuration File

The main configuration file is located at `/etc/athena/config.toml`.

```toml
[collector]
# Sample rate in milliseconds (lower = more CPU, better detection)
sample_rate_ms = 100

# Ring buffer size in KB
buffer_size_kb = 256

# HPC events to collect
events = ["cycles", "instructions", "cache_misses", "branch_misses"]

[ml]
# Path to ML model (ONNX format)
model_path = "/var/athena/models/random_forest.onnx"

# Confidence threshold for threat classification (0.0 - 1.0)
confidence_threshold = 0.8

# Anomaly score threshold for zero-day detection
anomaly_threshold = -0.5

[response]
# Automatically terminate high-confidence threats
auto_terminate = true

# Automatically quarantine malicious binaries
auto_quarantine = true

# Minimum confidence for automatic response
auto_response_threshold = 0.95

[quarantine]
# Quarantine directory
path = "/var/athena/quarantine"

# Retention period in days
retention_days = 90

# Maximum quarantine size in GB
max_size_gb = 20

[logging]
# Log level: trace, debug, info, warn, error
level = "info"

# Log file path
file = "/var/log/athena/athena.log"

# Maximum log file size in MB
max_size_mb = 100
```

### Key Settings

| Setting | Default | Description |
|---------|---------|-------------|
| `collector.sample_rate_ms` | 100 | How often to sample HPCs |
| `ml.confidence_threshold` | 0.8 | Minimum confidence for threat |
| `response.auto_terminate` | true | Auto-kill threats |
| `quarantine.retention_days` | 90 | How long to keep quarantined files |

## Understanding Alerts

ATHENA generates alerts with three severity levels:

### Info
Informational alerts about system activity. No action required.

### Warning
Potential threats or suspicious activity requiring attention.

### Critical
High-confidence threats that require immediate investigation.

## Threat Classes

| Class | Description | Typical Response |
|-------|-------------|------------------|
| Ransomware | File encryption malware | Immediate termination |
| Cryptominer | Unauthorized CPU mining | Termination |
| Rootkit | Kernel-level hiding | Terminate + quarantine |
| Spyware | Surveillance software | Suspend for analysis |
| Trojan | Remote access tool | Suspend for analysis |
| Worm | Self-propagating malware | Termination |
| Unknown | Novel threat pattern | Alert for investigation |

## Troubleshooting

### Daemon Won't Start

1. Check if PMU access is available:
   ```bash
   athena status --detailed
   ```

2. Verify permissions (needs root for PMU access):
   ```bash
   sudo athena start
   ```

3. Check log file:
   ```bash
   tail -f /var/log/athena/athena.log
   ```

### High CPU Usage

Increase sample rate in configuration:
```bash
athena config set collector.sample_rate_ms 200
```

### False Positives

1. Add to whitelist (future feature)
2. Restore from quarantine:
   ```bash
   athena quarantine restore <ID>
   ```
3. Adjust confidence threshold:
   ```bash
   athena config set ml.confidence_threshold 0.9
   ```

## Best Practices

1. **Start with Monitoring Mode**: Set `auto_terminate = false` initially to observe without taking action.

2. **Review Alerts Daily**: Check `athena alerts` regularly.

3. **Keep Models Updated**: Update ML models when new versions are released.

4. **Backup Quarantine**: Periodically back up quarantine for forensic analysis.

5. **Tune Thresholds**: Adjust confidence thresholds based on your environment.

---

*ATHENA User Guide v1.0*
