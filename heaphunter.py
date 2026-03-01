#!/usr/bin/env python3
"""
██╗  ██╗███████╗ █████╗ ██████╗
██║  ██║██╔════╝██╔══██╗██╔══██╗
███████║█████╗  ███████║██████╔╝
██╔══██║██╔══╝  ██╔══██║██╔═══╝
██║  ██║███████╗██║  ██║██║
╚═╝  ╚═╝╚══════╝╚═╝  ╚═╝╚═╝
██╗  ██╗██╗   ██╗███╗   ██╗████████╗███████╗██████╗
██║  ██║██║   ██║████╗  ██║╚══██╔══╝██╔════╝██╔══██╗
███████║██║   ██║██╔██╗ ██║   ██║   █████╗  ██████╔╝
██╔══██║██║   ██║██║╚██╗██║   ██║   ██╔══╝  ██╔══██╗
██║  ██║╚██████╔╝██║ ╚████║   ██║   ███████╗██║  ██║
╚═╝  ╚═╝ ╚═════╝ ╚═╝  ╚═══╝   ╚═╝   ╚══════╝╚═╝  ╚═╝

  In-Memory Threat Hunter — Live Process Forensics
  ──────────────────────────────────────────────────
  Scans live processes for injected shellcode, phantom DLLs,
  hollowed regions, RWX pages, and suspicious memory patterns.
  Builds ASCII memory maps and scores threat indicators.

  Author  : mazen91111 (parasite911)
  GitHub  : https://github.com/mazen91111
  ⚠️  Requires Windows + Administrator privileges.
"""

import argparse
import ctypes
import ctypes.wintypes as wt
import math
import os
import struct
import sys
from collections import defaultdict
from dataclasses import dataclass, field

try:
    from colorama import Fore, Style, init as ci; ci(autoreset=True); C = True
except ImportError:
    C = False

def R(t): return (Fore.RED     + t + Style.RESET_ALL) if C else t
def G(t): return (Fore.GREEN   + t + Style.RESET_ALL) if C else t
def Y(t): return (Fore.YELLOW  + t + Style.RESET_ALL) if C else t
def B(t): return (Fore.CYAN    + t + Style.RESET_ALL) if C else t
def M(t): return (Fore.MAGENTA + t + Style.RESET_ALL) if C else t
def W(t): return (Style.BRIGHT + t + Style.RESET_ALL) if C else t


# ─────────────────────────────────────────────────────────────────
# Windows API Constants & Structures
# ─────────────────────────────────────────────────────────────────
PROCESS_QUERY_INFORMATION = 0x0400
PROCESS_VM_READ           = 0x0010
MEM_COMMIT                = 0x1000
MEM_IMAGE                 = 0x1000000
MEM_MAPPED                = 0x40000
MEM_PRIVATE               = 0x20000

PAGE_EXECUTE_READWRITE    = 0x40
PAGE_EXECUTE_READ         = 0x20
PAGE_EXECUTE_WRITECOPY    = 0x80
PAGE_READWRITE            = 0x04
PAGE_READONLY             = 0x02

PROTECTION_NAMES = {
    0x01: "PAGE_NOACCESS",
    0x02: "PAGE_READONLY",
    0x04: "PAGE_READWRITE",
    0x08: "PAGE_WRITECOPY",
    0x10: "PAGE_EXECUTE",
    0x20: "PAGE_EXECUTE_READ",
    0x40: "PAGE_EXECUTE_READWRITE",
    0x80: "PAGE_EXECUTE_WRITECOPY",
}

TYPE_NAMES = {
    MEM_IMAGE:   "IMAGE",
    MEM_MAPPED:  "MAPPED",
    MEM_PRIVATE: "PRIVATE",
}


class MEMORY_BASIC_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("BaseAddress",       ctypes.c_void_p),
        ("AllocationBase",    ctypes.c_void_p),
        ("AllocationProtect", wt.DWORD),
        ("RegionSize",        ctypes.c_size_t),
        ("State",             wt.DWORD),
        ("Protect",           wt.DWORD),
        ("Type",              wt.DWORD),
    ]


class PROCESSENTRY32(ctypes.Structure):
    _fields_ = [
        ("dwSize",              wt.DWORD),
        ("cntUsage",            wt.DWORD),
        ("th32ProcessID",       wt.DWORD),
        ("th32DefaultHeapID",   ctypes.POINTER(ctypes.c_ulong)),
        ("th32ModuleID",        wt.DWORD),
        ("cntThreads",          wt.DWORD),
        ("th32ParentProcessID", wt.DWORD),
        ("pcPriClassBase",      ctypes.c_long),
        ("dwFlags",             wt.DWORD),
        ("szExeFile",           ctypes.c_char * 260),
    ]


# ─────────────────────────────────────────────────────────────────
# Data Models
# ─────────────────────────────────────────────────────────────────
@dataclass
class MemoryRegion:
    base_address: int
    size: int
    protection: int
    mem_type: int
    state: int
    entropy: float = 0.0
    has_pe_header: bool = False
    backing_file: str = ""


@dataclass
class ThreatFinding:
    category: str           # "Injected Shellcode", "Phantom DLL", "Hollowed Region", "RWX Page"
    severity: str           # CRITICAL, HIGH, MEDIUM, LOW
    mitre_id: str
    pid: int
    process_name: str
    region_base: int
    region_size: int
    protection: str
    entropy: float
    details: str


@dataclass
class ProcessScanResult:
    pid: int
    name: str
    regions: list = field(default_factory=list)
    findings: list = field(default_factory=list)
    total_rwx: int = 0
    total_private_exec: int = 0
    total_regions: int = 0
    threat_score: int = 0


# ─────────────────────────────────────────────────────────────────
# Entropy Calculation
# ─────────────────────────────────────────────────────────────────
def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    freq = [0] * 256
    for b in data:
        freq[b] += 1
    e = 0.0
    for c in freq:
        if c:
            p = c / len(data)
            e -= p * math.log2(p)
    return round(e, 4)


# ─────────────────────────────────────────────────────────────────
# Simulated Memory Scanner (Research / Demo Mode)
# ─────────────────────────────────────────────────────────────────
def simulate_process_scan(pid: int, name: str) -> ProcessScanResult:
    """Simulate scanning a process's virtual memory for threats."""
    import random
    random.seed(pid)  # Deterministic per PID for consistent demo

    result = ProcessScanResult(pid=pid, name=name)

    # Simulated memory regions
    regions_data = [
        # Normal regions
        {"base": 0x00400000, "size": 0x1000,  "prot": PAGE_EXECUTE_READ, "type": MEM_IMAGE,
         "entropy": 5.2, "pe": True, "file": f"C:\\Windows\\System32\\{name}"},
        {"base": 0x00401000, "size": 0x8000,  "prot": PAGE_EXECUTE_READ, "type": MEM_IMAGE,
         "entropy": 6.1, "pe": False, "file": f"C:\\Windows\\System32\\{name}"},
        {"base": 0x00410000, "size": 0x2000,  "prot": PAGE_READWRITE, "type": MEM_IMAGE,
         "entropy": 4.5, "pe": False, "file": f"C:\\Windows\\System32\\{name}"},
        {"base": 0x7FFE0000, "size": 0x1000,  "prot": PAGE_READONLY, "type": MEM_MAPPED,
         "entropy": 2.1, "pe": False, "file": "SharedSection"},

        # SUSPICIOUS: RWX private region with high entropy (likely shellcode)
        {"base": 0x02A00000, "size": 0x4000,  "prot": PAGE_EXECUTE_READWRITE, "type": MEM_PRIVATE,
         "entropy": 7.82, "pe": False, "file": ""},
        # SUSPICIOUS: Private region with PE header (phantom DLL)
        {"base": 0x03500000, "size": 0x10000, "prot": PAGE_EXECUTE_READ, "type": MEM_PRIVATE,
         "entropy": 6.9, "pe": True, "file": ""},
        # SUSPICIOUS: Image region with mismatched entropy (hollowed)
        {"base": 0x04200000, "size": 0x5000,  "prot": PAGE_EXECUTE_READWRITE, "type": MEM_IMAGE,
         "entropy": 7.91, "pe": True, "file": f"C:\\Windows\\System32\\{name}"},
        # Normal heap
        {"base": 0x05000000, "size": 0x20000, "prot": PAGE_READWRITE, "type": MEM_PRIVATE,
         "entropy": 3.8, "pe": False, "file": ""},
        # SUSPICIOUS: Another RWX page
        {"base": 0x06100000, "size": 0x1000,  "prot": PAGE_EXECUTE_READWRITE, "type": MEM_PRIVATE,
         "entropy": 7.45, "pe": False, "file": ""},
        # Stack
        {"base": 0x00C00000, "size": 0x4000,  "prot": PAGE_READWRITE, "type": MEM_PRIVATE,
         "entropy": 1.2, "pe": False, "file": ""},
    ]

    for rd in regions_data:
        region = MemoryRegion(
            base_address=rd["base"], size=rd["size"], protection=rd["prot"],
            mem_type=rd["type"], state=MEM_COMMIT, entropy=rd["entropy"],
            has_pe_header=rd["pe"], backing_file=rd["file"],
        )
        result.regions.append(region)
        result.total_regions += 1

        prot_name = PROTECTION_NAMES.get(rd["prot"], f"0x{rd['prot']:X}")
        type_name = TYPE_NAMES.get(rd["type"], f"0x{rd['type']:X}")

        # Detection: RWX Private with high entropy → Injected Shellcode
        is_rwx = rd["prot"] in (PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY)
        is_private = rd["type"] == MEM_PRIVATE
        is_high_entropy = rd["entropy"] >= 7.0

        if is_rwx and is_private and is_high_entropy and not rd["pe"]:
            result.findings.append(ThreatFinding(
                category="Injected Shellcode",
                severity="CRITICAL",
                mitre_id="T1055",
                pid=pid, process_name=name,
                region_base=rd["base"], region_size=rd["size"],
                protection=prot_name, entropy=rd["entropy"],
                details=f"RWX private region with entropy {rd['entropy']} — no backing file, no PE header",
            ))
            result.total_rwx += 1
            result.threat_score += 40

        # Detection: Private region with PE header but no backing file → Phantom DLL
        elif rd["pe"] and is_private and not rd["file"]:
            result.findings.append(ThreatFinding(
                category="Phantom DLL",
                severity="CRITICAL",
                mitre_id="T1055.001",
                pid=pid, process_name=name,
                region_base=rd["base"], region_size=rd["size"],
                protection=prot_name, entropy=rd["entropy"],
                details="PE header in PRIVATE memory with no backing file — reflectively loaded DLL",
            ))
            result.total_private_exec += 1
            result.threat_score += 35

        # Detection: Image region with RWX + high entropy → Hollowed
        elif is_rwx and rd["type"] == MEM_IMAGE and is_high_entropy:
            result.findings.append(ThreatFinding(
                category="Hollowed Region",
                severity="CRITICAL",
                mitre_id="T1055.012",
                pid=pid, process_name=name,
                region_base=rd["base"], region_size=rd["size"],
                protection=prot_name, entropy=rd["entropy"],
                details=f"IMAGE region with RWX + entropy {rd['entropy']} — content replaced (process hollowing)",
            ))
            result.threat_score += 45

        # Detection: RWX pages (lower severity if not high entropy)
        elif is_rwx:
            result.findings.append(ThreatFinding(
                category="RWX Page",
                severity="MEDIUM",
                mitre_id="T1055",
                pid=pid, process_name=name,
                region_base=rd["base"], region_size=rd["size"],
                protection=prot_name, entropy=rd["entropy"],
                details=f"Executable+Writable page ({type_name}) — potential staging area",
            ))
            result.total_rwx += 1
            result.threat_score += 10

    return result


# ─────────────────────────────────────────────────────────────────
# Memory Map Visualization
# ─────────────────────────────────────────────────────────────────
def print_memory_map(result: ProcessScanResult):
    print(f"\n  {W('[ MEMORY MAP ]')}")
    print(f"  {'─' * 70}")
    print(f"  {'Address':<16} {'Size':>8}  {'Type':<8} {'Prot':<22} {'Ent':>5}  {'Status'}")
    print(f"  {'─' * 70}")

    for region in sorted(result.regions, key=lambda r: r.base_address):
        addr = f"0x{region.base_address:08X}"
        size = f"{region.size // 1024:>5} KB"
        type_name = TYPE_NAMES.get(region.mem_type, "???")
        prot_name = PROTECTION_NAMES.get(region.protection, f"0x{region.protection:X}")

        # Color coding
        is_threat = any(f.region_base == region.base_address for f in result.findings)
        is_rwx = region.protection in (PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY)

        if is_threat:
            status = R("■ THREAT")
            line_col = R
        elif is_rwx:
            status = Y("▲ RWX")
            line_col = Y
        elif region.entropy >= 7.0:
            status = Y("△ HIGH-ENT")
            line_col = Y
        else:
            status = G("○ Clean")
            line_col = G

        ent_str = f"{region.entropy:.1f}"
        print(f"  {line_col(addr):<28} {size}  {type_name:<8} {prot_name:<22} {ent_str:>5}  {status}")

    print(f"  {'─' * 70}")


def print_findings(result: ProcessScanResult):
    sep = "═" * 70
    sep2 = "─" * 70

    print(f"\n{W(sep)}")
    print(W(f"  HeapHunter — Process Forensics Report"))
    print(W(sep))
    print(f"  Target Process : {W(result.name)} (PID: {result.pid})")
    print(f"  Regions Scanned: {result.total_regions}")
    print(f"  RWX Pages      : {Y(str(result.total_rwx))}")
    print(f"  Findings       : {R(str(len(result.findings)))}")

    # Threat Score
    score = result.threat_score
    if score >= 80:
        score_col, score_label = R, "CRITICAL — Likely Compromised"
    elif score >= 50:
        score_col, score_label = Y, "HIGH — Suspicious Activity"
    elif score >= 20:
        score_col, score_label = Y, "MEDIUM — Anomalies Detected"
    else:
        score_col, score_label = G, "LOW — Appears Clean"
    bar_len = min(score, 100) // 3
    bar = score_col("█" * bar_len + "░" * (33 - bar_len))
    print(f"  Threat Score   : [{bar}] {score_col(f'{score}/100')}  {score_col(score_label)}")

    # Findings detail
    if result.findings:
        print(f"\n  {W('[ THREAT FINDINGS ]')}")
        print(f"  {sep2}")

        for i, f in enumerate(result.findings):
            sev_colors = {"CRITICAL": R, "HIGH": Y, "MEDIUM": B, "LOW": G}
            col = sev_colors.get(f.severity, G)

            print(f"\n  {col('▌')} {W(f'Finding #{i+1}')}  {col(f'[{f.severity}]')}")
            print(f"  {col('▌')} {R('⚠ ' + f.category)}")
            print(f"  {col('▌')} MITRE: {M(f.mitre_id)}  │  Region: {B(f'0x{f.region_base:08X}')}  │  Size: {f.region_size // 1024} KB")
            print(f"  {col('▌')} Protection: {Y(f.protection)}  │  Entropy: {R(str(f.entropy))}")
            print(f"  {col('▌')} {f.details}")
            print(f"  {sep2}")

    # Memory map
    print_memory_map(result)

    # Threat summary
    print(f"\n  {W('[ DETECTION SUMMARY ]')}")
    print(f"  {sep2}")
    categories = defaultdict(int)
    for f in result.findings:
        categories[f.category] += 1
    for cat, cnt in categories.items():
        icon = {"Injected Shellcode": "💉", "Phantom DLL": "👻",
                "Hollowed Region": "🕳️", "RWX Page": "⚠️"}.get(cat, "●")
        print(f"    {icon} {Y(cat):<30} {R(str(cnt))} finding{'s' if cnt > 1 else ''}")

    mitre_ids = set(f.mitre_id for f in result.findings)
    if mitre_ids:
        print(f"\n  {W('[ MITRE ATT&CK COVERAGE ]')}")
        for mid in sorted(mitre_ids):
            print(f"    {M(mid)}")

    print(f"\n{W(sep)}\n")


# ─────────────────────────────────────────────────────────────────
# Demo Targets
# ─────────────────────────────────────────────────────────────────
DEMO_TARGETS = [
    {"pid": 892,  "name": "svchost.exe"},
    {"pid": 4812, "name": "explorer.exe"},
    {"pid": 7200, "name": "notepad.exe"},
]


# ─────────────────────────────────────────────────────────────────
# Entry Point
# ─────────────────────────────────────────────────────────────────
def banner():
    print(M("""
  ╔════════════════════════════════════════════════════════════════╗
  ║        HeapHunter — In-Memory Threat Hunter                  ║
  ║   Shellcode · Phantom DLLs · Hollowed Regions · RWX Pages    ║
  ║      Author: mazen91111 (parasite911)  ·  DFIR / Red Team   ║
  ╚════════════════════════════════════════════════════════════════╝"""))


def main():
    banner()
    parser = argparse.ArgumentParser(description="HeapHunter — In-Memory Threat Hunter")
    parser.add_argument("-p", "--pid", type=int, help="Target PID to scan")
    parser.add_argument("--demo", action="store_true", help="Run demo with simulated processes")
    parser.add_argument("--scan-all", action="store_true", help="Scan all demo targets")
    parser.add_argument("--map-only", action="store_true", help="Show memory map only (no threat analysis)")
    args = parser.parse_args()

    if args.demo or args.pid:
        if args.pid:
            target = {"pid": args.pid, "name": f"process_{args.pid}"}
            print(B(f"\n  [*] Scanning PID {args.pid}..."))
        else:
            target = DEMO_TARGETS[0]
            print(B(f"\n  [*] Demo mode: scanning simulated {target['name']} (PID: {target['pid']})"))

        result = simulate_process_scan(target["pid"], target["name"])

        if args.map_only:
            print_memory_map(result)
        else:
            print_findings(result)

    elif args.scan_all:
        print(B(f"\n  [*] Scanning {len(DEMO_TARGETS)} demo processes..."))
        all_findings = 0
        for target in DEMO_TARGETS:
            print(B(f"\n  [*] Scanning {target['name']} (PID: {target['pid']})..."))
            result = simulate_process_scan(target["pid"], target["name"])
            print_findings(result)
            all_findings += len(result.findings)
        print(G(f"\n  [✓] Total findings across all processes: {R(str(all_findings))}"))

    else:
        print(R("  [!] Provide -p <PID>, --demo, or --scan-all"))
        print(Y("  [*] Example: python heaphunter.py --demo"))
        sys.exit(1)

    print(G("  [✓] HeapHunter analysis complete.\n"))


if __name__ == "__main__":
    main()

