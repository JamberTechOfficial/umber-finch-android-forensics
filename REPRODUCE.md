# Independent Verification & Reproduction Guide (`com.anthropic.claude`)

> **Why is `assets/tables.bin` not committed directly in this repository?**  
> `assets/tables.bin` is a proprietary copyrighted binary distributed by Anthropic inside the `com.anthropic.claude` Android APK. Publishing copyrighted binaries verbatim on a public GitHub repository violates copyright and risks DMCA takedown. Instead, this repository publishes **cryptographic digests (`SHA-256`, `MD5`, `CRC32`)**, **statistical/hex header proofs**, **instruction-aligned API inventories**, and **clean-room verification scripts** so any researcher can independently extract the exact file from their own Play Store copy and verify a 100% byte-for-byte hash match.

---

## 1. Extract `base.apk` From Your Own Android Device (No Root Required)

```bash
# Find the installed APK path via ADB
adb shell pm path com.anthropic.claude

# Pull base.apk from the device
adb pull "$(adb shell pm path com.anthropic.claude | grep base.apk | cut -d: -f2 | tr -d '\r')" ./claude_base.apk
```

---

## 2. Extract `assets/tables.bin` & Verify Exact SHA-256 Match

```bash
# Inspect ZIP storage method (should show 'Stored' / 0% compression, 59,190 bytes)
unzip -v ./claude_base.apk assets/tables.bin

# Extract assets/tables.bin locally
unzip -p ./claude_base.apk assets/tables.bin > ./tables.bin

# Verify cryptographic digest against evidence/SHA256SUMS.txt
sha256sum ./tables.bin
# Expected (v1.261214.19 / build 26121419):
# 002125268202d3d78b7336ad40b2a99dcca2b5818bdbe6eb54cb157f2203407f  ./tables.bin
```

---

## 3. Verify Header/Footer Excerpt & Entropy

```bash
# Compare first 128 bytes against evidence/tables_bin_hex_proof.txt
hexdump -C -n 128 ./tables.bin

# Run the included clean-room auditor against base.apk
python3 scripts/audit_claude_apk.py ./claude_base.apk
```

---

## 4. Check Dormancy on a Rooted Device (Optional)

```bash
# Check whether AndroidKeyStore alias 'sync_2' was ever generated for Claude's UID
su -c 'sqlite3 /data/misc/keystore/persistent.sqlite "SELECT alias, state FROM keyentry WHERE alias LIKE \"%sync_2%\";"'
```

If `sync_2` is absent and GrowthBook flags `android_mossy_pebble` / `android_tawny_lichen` are absent from the app's cache, the Android Umber Finch module has not executed on the device.
