# Android Root Forensic Audit: "Umber Finch" Counterpart in `com.anthropic.claude` (v1.261214.19)

![Anthropic's Umber Finch on Android — DFIR & Dalvik Audit Overview](./assets/social-preview.png)

[![Release v1.2.0](https://img.shields.io/badge/release-v1.2.0-22c55e?style=flat-square)](https://github.com/JamberTechOfficial/umber-finch-android-forensics/releases/tag/v1.2.0)
[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.25800982.svg)](https://doi.org/10.5281/zenodo.25800982)
[![Target APK](https://img.shields.io/badge/com.anthropic.claude-v1.261214.19%20(26121419)-ef4444?style=flat-square)](#quick-summary)
[![Verified APIs](https://img.shields.io/badge/Dalvik%20Aligned%20APIs-139-f59e0b?style=flat-square)](./evidence/lh32_bytecode_inventory.json)
[![Sanitized](https://img.shields.io/badge/PII%20%26%20Binaries-Zero%20Included-3b82f6?style=flat-square)](#privacy-legal--disclosure-notice)
[![Part 2 Multi-AI Audit](https://img.shields.io/badge/Part%202-Beyond%20Umber%20Finch%20(Multi--AI)-a855f7?style=flat-square)](https://github.com/JamberTechOfficial/android-ai-triggered-vms-forensics)

> **Part 2 Follow-Up Audit Published:** [`JamberTechOfficial/android-ai-triggered-vms-forensics`](https://github.com/JamberTechOfficial/android-ai-triggered-vms-forensics) — Full device-wide audit across 20 Android AI apps, uncovering active **Google DroidGuard** (plus 18 third-party `app_pccache/pcam.jar` deployments), **ByteDance MetaSec** (`navi_vm` XOR-`0x08` decoded WASI/WASM tasks), and **OpenAI ChatGPT** (Sentinel + 8.36 MB Valdi OTA QuickJS + `libpersonaintegrity.so` native RASP).  
> **Forensic Verdict:** **FOUND (Android Counterpart Present in Installed Play Store APK — Confirmed Dormant, Never Executed, and Contained)**  
> **Target Device:** Samsung Galaxy S20 (`SM-G980F`, Android 13, Rooted via Magisk `uid=0`)  
> **Audit Date:** December 29, 2026  
> **Sanitization:** All personal identifiers, account UUIDs, device IDs, and proprietary binaries are excluded/redacted.

---

## Quick Summary

Following the late-December 2026 disclosure of **"Umber Finch"** (`umber-finch.bin` — an encrypted, server-triggered device-inspection module discovered inside Anthropic's Claude Desktop app), a full root-level digital forensic investigation was conducted across every local partition, all **724 installed APKs**, dual-user profiles, browsers, Android Keystore, system logs, and mounted cloud storage on a rooted Samsung Galaxy S20.

| Check | Result |
|---|---|
| Desktop payload (`umber-finch.bin`) | **Not present** anywhere on device or cloud mounts |
| Android Umber Finch counterpart (`assets/tables.bin` + `Lh32/*` VM) | **FOUND** inside Play Store `com.anthropic.claude` **v1.261214.19 (build `26121419`)**, auto-updated `2026-12-15` |
| Payload size & entropy (`assets/tables.bin`) | `59,190` bytes (`STORED` in APK), Shannon entropy **`7.996802 bits/byte`**, AES-GCM encrypted |
| Did the scanner ever execute on this device? | **NO — 5 independent proofs confirm complete dormancy** (GrowthBook flags absent, Keystore `sync_2` key never created, zero foreground launches since Aug 29, 2026, Samsung Deep Sleep `enabled=4`) |
| Older local backup (`claude_patched_full.apks`, Aug 2026) | **Clean** (0 matches across all inner APKs & DEX files) |
| Containment action taken | Force-stopped and hard-disabled (`enabled=3`, `stopped=true`) — zero execution risk while preserving the exact forensic APK sample on disk |

---

## Architecture Overview (Verified via Instruction-Aligned Dalvik Disassembly)

```mermaid
flowchart TD
    A["Anthropic Server / GrowthBook"] -->|"Flags: android_mossy_pebble, android_tawny_lichen (default: off)"| B["Lh32/t & Lh32/s Gate"]
    A -->|"HTTP Response Header: anthropic-sync"| C["Lh32/c5 Passive Trigger"]
    B --> D["Lh32/b6 & Lh90/d<br/>POST organizations/{org}/device_check_token"]
    C --> D
    D -->|"Server-Issued Grant Key & IV"| E["Lh32/z loads assets/tables.bin<br/>(59,190 B, entropy 7.9968)"]
    E --> F["Lh32/ch;->G<br/>AES/GCM/NoPadding Decrypt"]
    F --> G["Lh32/j Embedded Bytecode VM<br/>+ 30-Entry Host Bridge (Lh32/ch;->H)"]
    G --> H1["Hardware & Keystore<br/>AndroidKeyStore EC secp256r1 (sync_2)<br/>MediaDrm / OMAPI SEService"]
    G --> H2["OS & System Probes<br/>getprop, service list, /proc/cpuinfo<br/>PackageManager / DevicePolicyManager"]
    G --> H3["GPU & Network Probes<br/>Headless EGL14/GLES20 glReadPixels<br/>TCP 127.0.0.1 & mDNS 224.0.0.251"]
    G --> H4["Verified Sandbox Guards<br/>Ld73/b3 denylist regex on File.exists()<br/>Lh32/c8 SHA-256 allowlist on File reads"]
```

---

## Repository Contents

| Path | Description |
|---|---|
| [`REPORT.md`](./REPORT.md) | Complete publication-grade forensic & reverse-engineering report with bytecode disassembly, 5 dormancy proofs, timeline, and containment record |
| [`evidence/apk_and_tables_metadata.json`](./evidence/apk_and_tables_metadata.json) | Cryptographic hashes (`SHA-256`, `MD5`, `CRC32`), Shannon entropy, APK v2/v3 signing certs, and package metadata |
| [`evidence/lh32_bytecode_inventory.json`](./evidence/lh32_bytecode_inventory.json) | Instruction-aligned Dalvik inventory of all **72 audited classes**, **139 verified Android/Java/Crypto APIs**, **21 OS fields**, and class strings |
| [`evidence/growthbook_flag_audit.json`](./evidence/growthbook_flag_audit.json) | SHA-256 Base64 hash audit of all 74 GrowthBook flags cached on device (43 decoded; proving `android_mossy_pebble` & `android_tawny_lichen` absent) |
| [`evidence/dormancy_and_containment_log.json`](./evidence/dormancy_and_containment_log.json) | Five independent dormancy proofs, full-device sweep scope, false-positive exclusions, and post-containment verification |
| [`evidence/iocs.json`](./evidence/iocs.json) | Structured Indicators of Compromise / Forensic Indicators (hashes, endpoints, headers, flags, Keystore alias, regexes) |
| [`evidence/SHA256SUMS.txt`](./evidence/SHA256SUMS.txt) | Cryptographic verification manifest (`base.apk` + `assets/tables.bin`) for independent byte-for-byte hash matching |
| [`evidence/tables_bin_hex_proof.txt`](./evidence/tables_bin_hex_proof.txt) | DMCA-safe 128-byte header & 64-byte footer hex excerpt, ZIP `STORED` metadata, and byte-frequency Chi-Square / entropy proof |
| [`REPRODUCE.md`](./REPRODUCE.md) | Step-by-step commands to extract `assets/tables.bin` from your own Play Store APK and verify exact hash matches locally |
| [`evidence/VERIFICATION_LINKS.md`](./evidence/VERIFICATION_LINKS.md) | VirusTotal SHA-256 lookups, APK archive references, and Zenodo DOI citation metadata ([`CITATION.cff`](./CITATION.cff)) |
| [`scripts/audit_claude_apk.py`](./scripts/audit_claude_apk.py) | Standalone zero-dependency Python 3 auditor to check any `com.anthropic.claude` `base.apk` for `assets/tables.bin` and DEX indicators |

---

## Verify Any Claude Android APK Yourself

```bash
python3 scripts/audit_claude_apk.py /path/to/base.apk
# Or machine-readable JSON:
python3 scripts/audit_claude_apk.py /path/to/base.apk --json
```

---

## Privacy, Legal & Disclosure Notice

- **No proprietary binaries** (`base.apk`, `tables.bin`, `.dex`, `.so`) are distributed in this repository. Only cryptographic digests, metadata, instruction-aligned API inventories, and clean-room verification scripts are included.
- **All personal identifiers** (account IDs, org IDs, device/installation UUIDs, randomized Android install path salts, and cloud account names) have been redacted prior to commit.
- Research conducted strictly on the author's own device for defensive privacy auditing and verification.
