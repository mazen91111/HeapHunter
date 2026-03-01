# 🔍 HeapHunter — In-Memory Threat Hunter

```
  ╔════════════════════════════════════════════════════════════════╗
  ║        HeapHunter — In-Memory Threat Hunter                  ║
  ║   Shellcode · Phantom DLLs · Hollowed Regions · RWX Pages    ║
  ║      Author: mazen91111 (parasite911)  ·  DFIR / Red Team   ║
  ╚════════════════════════════════════════════════════════════════╝
```

> **Hunt what hides in memory.**  
> Scans live process virtual address spaces for injected shellcode, reflectively loaded DLLs,  
> hollowed regions, and RWX pages — scoring threats and mapping memory with MITRE ATT&CK context.

---

## 🎯 Detection Capabilities

| Threat | MITRE ID | Severity | Detection Method |
|---|---|---|---|
| Injected Shellcode | T1055 | 🔴 CRITICAL | RWX + PRIVATE + entropy ≥ 7.0, no PE header |
| Phantom DLL | T1055.001 | 🔴 CRITICAL | PE header in PRIVATE memory, no backing file |
| Hollowed Region | T1055.012 | 🔴 CRITICAL | IMAGE + RWX + high entropy (content replaced) |
| RWX Page | T1055 | 🟡 MEDIUM | Executable+Writable page (staging area) |

---

## 🧠 How It Works

1. **Enumerate** all memory regions via `VirtualQueryEx`
2. **Classify** each region by type, protection, and backing file
3. **Compute entropy** to detect encrypted/compressed payloads
4. **Check PE headers** to find reflectively loaded modules
5. **Score** cumulative threat indicators per process
6. **Visualize** memory layout as ASCII map with threat markers

---

## 🚀 Installation

```bash
git clone https://github.com/mazen91111/HeapHunter.git
cd HeapHunter
pip install -r requirements.txt
```

> ⚠️ Requires **Windows** and **Administrator** for process memory access.

---

## 🧪 Usage

```bash
# Demo mode — scan simulated process
python heaphunter.py --demo

# Scan a specific PID
python heaphunter.py -p 4812

# Scan all demo targets
python heaphunter.py --scan-all

# Memory map only (no threat analysis)
python heaphunter.py --demo --map-only
```

---

## 📸 Example Output

```
══════════════════════════════════════════════════════════════════════════
  HeapHunter — Process Forensics Report
══════════════════════════════════════════════════════════════════════════
  Target Process : svchost.exe (PID: 892)
  Regions Scanned: 10
  RWX Pages      : 3
  Findings       : 4
  Threat Score   : [████████████████████░░░░░░░░░░░░░] 80/100  CRITICAL

  [ THREAT FINDINGS ]
  ──────────────────────────────────────────────────────────────────────

  ▌ Finding #1  [CRITICAL]
  ▌ ⚠ Injected Shellcode
  ▌ MITRE: T1055  │  Region: 0x02A00000  │  Size: 16 KB
  ▌ Protection: PAGE_EXECUTE_READWRITE  │  Entropy: 7.82
  ▌ RWX private region with entropy 7.82 — no backing file

  [ MEMORY MAP ]
  ──────────────────────────────────────────────────────────────────────
  Address          Size  Type     Prot                   Ent    Status
  0x00400000       4 KB  IMAGE    PAGE_EXECUTE_READ      5.2    ○ Clean
  0x02A00000      16 KB  PRIVATE  PAGE_EXECUTE_READWRITE 7.8    ■ THREAT
  0x03500000      64 KB  PRIVATE  PAGE_EXECUTE_READ      6.9    ■ THREAT
  0x04200000      20 KB  IMAGE    PAGE_EXECUTE_READWRITE 7.9    ■ THREAT
  0x05000000     128 KB  PRIVATE  PAGE_READWRITE         3.8    ○ Clean

  [ DETECTION SUMMARY ]
  ──────────────────────────────────────────────────────────────────────
    💉 Injected Shellcode             2 findings
    👻 Phantom DLL                    1 finding
    🕳️ Hollowed Region                1 finding
```

---

## 🔬 Research Applications

- **DFIR** — Live memory triage during incident response
- **Malware Analysis** — Identify injected payloads in sandboxed processes
- **Red Team Validation** — Verify injection techniques leave expected memory artifacts
- **EDR Testing** — Benchmark in-memory detection capabilities

---

## 👤 Author

**Mazen Obed** — [@mazen91111](https://github.com/mazen91111)  
*Malware Development | DFIR | Memory Forensics | Red Team*

---

## ⚠️ Disclaimer

> **For authorized security research and incident response ONLY.**  
> Use only on systems you own or have explicit authorization to analyze.

---

## 📄 License

MIT License

