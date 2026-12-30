# Independent Third-Party Verification Links (VirusTotal, APK Archives & Zenodo)

To preserve copyright compliance (zero raw proprietary binaries redistributed on GitHub), researchers should verify binary authenticity through vetted public security indexes and official APK archives:

## 1. Cryptographic Permalinks (VirusTotal SHA-256 Lookups)

| Artifact (Public Play Store APK Origin) | Size | SHA-256 | VirusTotal Lookup |
|---|---:|---|---|
| `com.anthropic.claude` v1.261214.19 `base.apk` | `70,694,896 B` | `d6a34c8b136a8eb372024f5dde3a9b2a1e54c319446e2b3a3ba3759ec2c726c6` | [VirusTotal SHA-256](https://www.virustotal.com/gui/file/d6a34c8b136a8eb372024f5dde3a9b2a1e54c319446e2b3a3ba3759ec2c726c6) |
| `com.anthropic.claude` v1.261214.19 `assets/tables.bin` | `59,190 B` | `002125268202d3d78b7336ad40b2a99dcca2b5818bdbe6eb54cb157f2203407f` | [VirusTotal SHA-256](https://www.virustotal.com/gui/file/002125268202d3d78b7336ad40b2a99dcca2b5818bdbe6eb54cb157f2203407f) |

> *Note: If a lookup returns "not found" yet, any researcher who pulls the official Play Store APK (`v1.261214.19` / `versionCode 26121419`) may optionally submit these public, non-PII APK components to VirusTotal so the exact SHA-256 report becomes publicly verifiable.*

## 2. Official APK Package Reference (APKMirror / AndroZoo / Google Play)
- **Package ID:** `com.anthropic.claude`
- **Version Name:** `1.261214.19` (`versionCode: 26121419`)
- **APK Signing Scheme:** APK Signature Scheme v2/v3 (Play App Signing)
- **Verification Steps:** See [`REPRODUCE.md`](../REPRODUCE.md) and [`evidence/SHA256SUMS.txt`](./SHA256SUMS.txt).

## 3. Permanent Academic Archive (CERN / Zenodo DOI)
- **Version DOI (`v1.2.0`):** [`10.5281/zenodo.25800982`](https://doi.org/10.5281/zenodo.25800982) ([Zenodo Record](https://zenodo.org/records/25800982))
- **Concept DOI (All Versions):** [`10.5281/zenodo.25800981`](https://doi.org/10.5281/zenodo.25800981)
- **Citation Metadata:** [`CITATION.cff`](../CITATION.cff) & [`.zenodo.json`](../.zenodo.json) (reports, JSON datasets, and verification scripts — zero proprietary binaries).
