#!/usr/bin/env python3
"""
Standalone, zero-dependency forensic auditor for Anthropic's Claude Android APK (com.anthropic.claude).
Verifies whether the Android Umber Finch counterpart (assets/tables.bin + encrypted VM device-check engine)
is present in a given base.apk, computes cryptographic hashes & Shannon entropy, and locates DEX indicators.

Usage:
    python3 scripts/audit_claude_apk.py /path/to/base.apk [--json]
"""
import collections
import hashlib
import json
import math
import os
import sys
import zipfile

INDICATORS = [
    b"tables.bin",
    b"organizations/{organization}/device_check_token",
    b"android_mossy_pebble",
    b"android_tawny_lichen",
    b"anthropic-sync",
    b"sync_2",
    b"AES/GCM/NoPadding",
    b"a423062dbe0007bc0252e61f93750e09e95fbaf874ca3b3bc0a88039f36c05b6",
    b"^/(proc|sdcard|storage|mnt|data_mirror|data/(data|user|user_de|media|app|misc|system))",
    b"224.0.0.251",
]


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = collections.Counter(data)
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def audit_apk(apk_path: str) -> dict:
    if not os.path.isfile(apk_path):
        raise FileNotFoundError(f"APK not found: {apk_path}")

    raw_apk = open(apk_path, "rb").read()
    report = {
        "apk_path": os.path.basename(apk_path),
        "apk_size_bytes": len(raw_apk),
        "apk_sha256": hashlib.sha256(raw_apk).hexdigest(),
        "tables_bin_present": False,
        "tables_bin": None,
        "dex_indicators": {},
        "verdict": "CLEAN",
    }

    with zipfile.ZipFile(apk_path, "r") as zf:
        names = set(zf.namelist())
        if "assets/tables.bin" in names:
            tb = zf.read("assets/tables.bin")
            ti = zf.getinfo("assets/tables.bin")
            report["tables_bin_present"] = True
            report["tables_bin"] = {
                "size_bytes": len(tb),
                "zip_compress_type": "STORED" if ti.compress_type == 0 else f"DEFLATED({ti.compress_type})",
                "crc32": f"0x{ti.CRC:08x}",
                "sha256": hashlib.sha256(tb).hexdigest(),
                "md5": hashlib.md5(tb).hexdigest(),
                "shannon_entropy": round(shannon_entropy(tb), 6),
            }

        for ind in INDICATORS:
            key = ind.decode("utf-8")
            hits = []
            for name in sorted(names):
                if not name.endswith(".dex"):
                    continue
                dex = zf.read(name)
                pos = dex.find(ind)
                if pos != -1:
                    hits.append({"dex": name, "offset_hex": hex(pos)})
            report["dex_indicators"][key] = hits

    core_hits = sum(
        1
        for k in (
            "tables.bin",
            "organizations/{organization}/device_check_token",
            "android_mossy_pebble",
            "android_tawny_lichen",
            "anthropic-sync",
        )
        if report["dex_indicators"].get(k)
    )

    if report["tables_bin_present"] and core_hits >= 4:
        report["verdict"] = "AFFECTED (Android Umber Finch counterpart present)"
    elif report["tables_bin_present"] or core_hits >= 2:
        report["verdict"] = "PARTIAL_MATCH (Review DEX indicators)"
    else:
        report["verdict"] = "CLEAN (No Android Umber Finch payload/indicators found)"

    return report


def main():
    if len(sys.argv) < 2:
        print("Usage: python3 audit_claude_apk.py /path/to/base.apk [--json]", file=sys.stderr)
        sys.exit(2)

    apk_path = sys.argv[1]
    as_json = "--json" in sys.argv[2:]
    result = audit_apk(apk_path)

    if as_json:
        print(json.dumps(result, indent=2))
        return

    print(f"APK:      {result['apk_path']} ({result['apk_size_bytes']:,} bytes)")
    print(f"SHA-256:  {result['apk_sha256']}")
    print(f"Verdict:  {result['verdict']}")
    if result["tables_bin"]:
        tb = result["tables_bin"]
        print(
            f"\n[assets/tables.bin] size={tb['size_bytes']} B | "
            f"entropy={tb['shannon_entropy']} bits/B | "
            f"zip={tb['zip_compress_type']} | sha256={tb['sha256']}"
        )
    print("\nDEX Indicators:")
    for k, hits in result["dex_indicators"].items():
        status = ", ".join(f"{h['dex']}@{h['offset_hex']}" for h in hits) if hits else "NOT FOUND"
        print(f"  - {k}: {status}")


if __name__ == "__main__":
    main()
