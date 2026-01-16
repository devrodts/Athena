# Modern Threat Landscape

## Malware Taxonomy

### Classification by Objective
| Category | Objective | Examples |
|----------|-----------|----------|
| Ransomware | Financial extortion | LockBit, BlackCat, Conti |
| Cryptojacking | Illicit mining | XMRig, Coinhive |
| RAT | Remote control | Emotet, AsyncRAT |
| Spyware | Surveillance | Pegasus, FinFisher |
| Rootkit | Hidden persistence | TDL-4, ZeroAccess |
| Worm | Self-propagation | WannaCry, NotPetya |
| Botnet | Coordinated attacks | Mirai, Emotet |

### Classification by Technique
| Technique | Description | Detectability |
|-----------|-------------|---------------|
| Polymorphic | Changes code on each execution | Low (signature) |
| Metamorphic | Completely rewrites itself | Very low |
| Fileless | No files on disk | Very low |
| LOLBins | Uses legitimate tools | Medium |
| Process Injection | Injects into processes | Medium |
| Rootkit | Operates in kernel | Very low |

---

## Advanced Threats (APT)

### APT Characteristics
- Long-term persistence (months/years)
- Multiple combined techniques
- Sophisticated evasion
- Specific objectives (espionage, sabotage)
- Significant resources (nation-state)

### APT Attack Phases
```
1. Reconnaissance → 2. Weaponization → 3. Delivery
         ↓
4. Exploitation → 5. Installation → 6. C2 → 7. Actions
```

### Known APT Groups
| Group | Origin | Target | TTPs |
|-------|--------|--------|------|
| APT29 (Cozy Bear) | RU | Gov/Defense | Supply chain |
| APT41 | CN | Telecom/Games | Dual mission |
| Lazarus | KP | Finance | Custom malware |
| APT28 (Fancy Bear) | RU | Gov/Media | Spear-phishing |

---

## Evasion Techniques

### Software Level
1. **Code obfuscation**
   - Packers (UPX, Themida)
   - String encryption
   - Control flow flattening

2. **Anti-analysis**
   - VM/sandbox detection
   - Timing attacks
   - Anti-debugging

3. **Persistence**
   - Registry (Windows)
   - Scheduled tasks
   - Services/daemons
   - Bootkit/UEFI

### Kernel Level
1. **SSDT/IDT Hooking**
2. **DKOM (Direct Kernel Object Manipulation)**
3. **Driver-level rootkits**
4. **Hypervisor-based hiding**

### Why Hardware Detection is Superior
| Evasion Technique | Effective vs Software | Effective vs Hardware |
|-------------------|----------------------|----------------------|
| Polymorphism | ✓ High | ✗ Low |
| Fileless | ✓ High | ✗ Low |
| Kernel Rootkit | ✓ High | ✓/✗ Medium |
| SMM Rootkit | ✓ Total | ✓/✗ Medium |

---

## Trends 2024-2026

### Emerging
- **Adversarial AI**: Malware using ML for evasion
- **Deepfakes**: Advanced social engineering
- **Quantum-ready**: Post-quantum cryptography
- **Supply Chain**: Dependency attacks
- **IoT Botnets**: Massive scale

### ATHENA Mitigations
- Behavioral detection (not signatures)
- Real-time analysis (not periodic scanning)
- Hardware as source of truth
- Adaptive ML with retraining

---

*ATHENA Threat Research v1.0*
