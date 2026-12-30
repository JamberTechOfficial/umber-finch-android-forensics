# Independent Third-Party Verification Links (VirusTotal, APK Archives & Zenodo)

To preserve copyright compliance (zero raw proprietary binaries redistributed on GitHub), every public binary referenced in this audit is independently live-verified on **VirusTotal** via its exact SHA-256 digest:

## 1. Live-Verified VirusTotal Permalinks (Checked via VT v3 API on 2026-12-30)

| Artifact (Public Play Store APK Origin) | Size | VT Type | AV Detections | First Seen on VT (UTC) | SHA-256 & Permalink |
|---|---:|---|---|---|---|
| `com.anthropic.claude` v1.261214.19 `base.apk` | `70,694,896 B` | `Android` | `0 / 65` | `2026-12-15 19:44 UTC` | [`d6a34c8b...2c726c6`](https://www.virustotal.com/gui/file/d6a34c8b136a8eb372024f5dde3a9b2a1e54c319446e2b3a3ba3759ec2c726c6) |
| `com.anthropic.claude` v1.261214.19 `assets/tables.bin` | `59,190 B` | `unknown` (AES-GCM) | `0 / 60` | `2026-12-15 19:34 UTC` | [`00212526...203407f`](https://www.virustotal.com/gui/file/002125268202d3d78b7336ad40b2a99dcca2b5818bdbe6eb54cb157f2203407f) |

> **Forensic Observation:** Both `base.apk` and `assets/tables.bin` show **`0` AV detections** (`0/65` and `0/60`) and `tables.bin` is classified as `unknown` by VirusTotal due to uniform AES-GCM ciphertext (`7.996802 bits/byte`). Vetted security researchers can inspect full sample metadata directly on VirusTotal using the SHA-256 permalinks above.

## 2. Official APK Package Reference (APKMirror / AndroZoo / Google Play)
- **Package ID:** `com.anthropic.claude`
- **Version Name:** `1.261214.19` (`versionCode: 26121419`)
- **APK Signing Scheme:** APK Signature Scheme v2/v3 (Play App Signing)
- **Verification Steps:** See [`REPRODUCE.md`](../REPRODUCE.md) and [`evidence/SHA256SUMS.txt`](./SHA256SUMS.txt).

## 3. Permanent Academic Archive (CERN / Zenodo DOI)
- **Version DOI (`v1.2.0`):** [`10.5281/zenodo.25800982`](https://doi.org/10.5281/zenodo.25800982) ([Zenodo Record](https://zenodo.org/records/25800982))
- **Concept DOI (All Versions):** [`10.5281/zenodo.25800981`](https://doi.org/10.5281/zenodo.25800981)
- **Citation Metadata:** [`CITATION.cff`](../CITATION.cff) & [`.zenodo.json`](../.zenodo.json) (reports, JSON datasets, and verification scripts — zero proprietary binaries).
