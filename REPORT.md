# Forensic & Reverse-Engineering Investigation Report: Android Counterpart of Anthropic's "Umber Finch" Module (`com.anthropic.claude` v1.261214.19)

| Field | Value |
|---|---|
| **Report ID** | `DFIR-2026-12-29-UMBER-FINCH-ANDROID` |
| **Investigation Date** | December 29, 2026 (`14:32–15:20 UTC` / `19:32–20:20 PKT`) |
| **Subject Artifact** | `com.anthropic.claude` v`1.261214.19` (build `26121419`) — `assets/tables.bin` + `Lh32/*` |
| **Device Audited** | Samsung Galaxy S20 (`SM-G980F`), Android 13 (`TP1A.220624.014.G980FXXSMHXJ2`, patch `2024-10-01`) |
| **Privilege Level** | Root (`uid=0(root) gid=0(root)`, Magisk `u:r:magisk:s0`) |
| **Overall Verdict** | **PRESENT IN INSTALLED APK (`base.apk`) — PROVEN DORMANT / NEVER EXECUTED — CONTAINED (`disabled-user`)** |

---

## 1. Executive Summary

In late December 2026, reverse-engineering communities disclosed **"Umber Finch"** (`umber-finch.bin`), an encrypted, remotely unlocked device-inspection module shipped inside Anthropic's Claude Desktop application during an undisclosed anti-fraud test window (`December 15–27, 2026`). Subsequent disclosures noted that parallel device-check modules were also shipped in Anthropic's mobile applications.

A full-device root forensic sweep was performed across all local filesystems, all **724 installed Android APK packages**, multi-user storage (`/data/media/0` and dual-messenger `/data/media/95`), web browsers, Android Keystore (`persistent.sqlite`), WorkManager databases, `logcat`/`dmesg`, and mounted Google Drive cloud storage.

### Key Conclusions

1. **Desktop `umber-finch.bin` Not Present:** No desktop Electron bundle, `.asar`, or `umber-finch.bin` artifact exists anywhere on the device or mounted cloud remotes.
2. **Android Counterpart Found Live in Play Store Build:** The exact Android counterpart to Umber Finch—an encrypted `59,190`-byte payload at **`assets/tables.bin`** (`Shannon entropy = 7.996802 bits/byte`, `AES/GCM/NoPadding`) paired with a 70-class obfuscated bytecode VM & telemetry engine (`Lh32/*` + `Lh90/d`)—was discovered inside the actively installed Google Play release of **`com.anthropic.claude` v`1.261214.19` (build `26121419`)**, which auto-updated on **December 15, 2026** (the opening day of Anthropic's test window).
3. **Confirmed Dormant (Zero Execution on This Device):** Five independent root-level artifacts prove the module **never decrypted, never ran, and never generated hardware attestation keys or telemetry** on this phone—primarily because Samsung Device Care's Deep Sleep (`enabled=4`, `auto_disabler`) kept the app frozen and the user had not opened Claude in the foreground since **August 29, 2026**.
4. **Verified Privacy Guardrails Observed in Bytecode:** Instruction-aligned Dalvik disassembly confirmed that while the `Lh32/*` engine includes extensive hardware, DRM, Keystore, GPU, mDNS/localhost port, and OS probes (`139` verified Android/Java/Crypto APIs), it also enforces an explicit **path denylist regex** (`Ld73/b3` + `Lh32/ch;.C`) that blocks `File.exists()` probes against `/proc`, `/sdcard`, `/storage`, `/mnt`, `/data_mirror`, and `/data/(data|user|user_de|media|app|misc|system)`, plus a **SHA-256-verified allowlist** (`Lh32/c8` + `Lh32/cd`) governing `FileInputStream` reads and `File.list()` calls.
5. **Non-Destructive Containment Applied:** `com.anthropic.claude` was force-stopped (`stopped=true`) and hard-disabled (`pm disable-user --user 0`, changing `enabled=4` → `enabled=3`). This eliminates any possibility of accidental launch via deep links, broadcasts, or launcher taps while preserving the authentic Google Play APK on disk for independent hash verification.

---

## 2. Scope, Environment & Forensic Methodology

### 2.1 Device & Privilege Profile

| Property | Observed Value |
|---|---|
| Hardware Model | Samsung Galaxy S20 (`SM-G980F`) |
| OS / Build | Android 13 (`TP1A.220624.014.G980FXXSMHXJ2`, Security Patch `2024-10-01`) |
| Kernel | `Linux 4.19.87-27102101 #1 SMP PREEMPT aarch64` |
| Root Context | `uid=0(root) gid=0(root) context=u:r:magisk:s0` |
| Active Android Users | User `0` (Primary) and User `95` (Samsung Dual Messenger) |

### 2.2 Areas Audited

- **Full Local Filename & Path Traversal:** Root `find /` across `/system`, `/vendor`, `/product`, `/odm`, `/prism`, `/optics`, `/omr`, `/data/user/{0,95}`, `/data/user_de/{0,95}`, `/data/media/{0,95,obb}`, `/data/system`, `/data/misc`, `/data/adb`, `/data/local`, `/cache`, `/metadata`, and `/efs`.
- **Binary & Database Content Sweep:** Multi-threaded `ripgrep` (`rg -a -i --hidden --no-ignore`) across app private directories, SQLite WAL files, SharedPreferences, Protobuf DataStores, browser caches, and Termux home for `umber.*finch`, `glistening.*summit`, `device_check_token`, `russet_dunlin`, `umber-finch.bin`, and related tokens.
- **Exhaustive APK Archive Scan:** Python `zipfile` inspection of all **724 installed APK zip archives** under `/data/app/`.
- **Instruction-Aligned Dalvik Disassembly:** Custom zero-false-positive Android DEX bytecode decoder honoring exact Dalvik opcode widths (`1`–`5` code units) and `packed-switch` / `sparse-switch` / `fill-array-data` payloads (`0x0100`, `0x0200`, `0x0300`) across all 7 DEX files (`classes.dex`–`classes7.dex`) and native libraries (`split_config.arm64_v8a.apk`) of `com.anthropic.claude`.
- **Cryptographic GrowthBook Flag Verification:** SHA-256 Base64 preimage matching of all 74 hashed feature flags inside `global_bootstrap/cache.json` against 366,039 identifier strings extracted from the APK's DEX tables.
- **Android Keystore Audit:** Direct read-only SQLite inspection of `/data/misc/keystore/persistent.sqlite` (`keyentry` table) for UID `10426` and alias `sync_2`.
- **Browser & Cloud Audit:** SQLite history/cache checks across Chrome, Chrome Canary, Chrome Dev, Vivaldi, Mises, and Markhor Browser, plus `rclone` recursive scans of mounted Google Drive remotes and Google Drive Trash.

---

## 3. Desktop "Umber Finch" vs. Android Counterpart

| Dimension | Desktop ("Umber Finch") | Android Counterpart (`com.anthropic.claude` v1.261214.19) |
|---|---|---|
| **Encrypted Asset Path** | `resources/umber-finch.bin` (~255 KB) | `assets/tables.bin` (`59,190` bytes, zip `STORED`) |
| **Encryption Scheme** | Server-keyed `AES-GCM` (key absent on disk) | Server-keyed `AES/GCM/NoPadding` (`Lh32/ch;->G`, key absent on disk) |
| **Runtime Engine** | Decrypted WebAssembly (`wasm`) module | Custom embedded JS-like bytecode interpreter VM (`Lh32/j;`) |
| **API Handshake Route** | `organizations/{organization}/device_check_token` | `organizations/{organization}/device_check_token` (`Lh32/b6`, `Lh90/d`) |
| **Passive HTTP Trigger** | Post-login server grant handshake | Also inspects HTTP response header **`anthropic-sync`** (`Lh32/c5`) |
| **Feature Flags** | Server-side rollout flag (`<10%` Dec 15–27) | GrowthBook **`android_mossy_pebble`** (modes: `off`, `no_token`, `everyone`) & **`android_tawny_lichen`** (`Lh32/t`, `Lh32/s`) |
| **Hardware Attestation** | TPM endorsement / storage root keys | `AndroidKeyStore` EC `secp256r1` (`SHA256withECDSA`) under alias **`sync_2`** (`Lh32/b`) |
| **Local Network Probing** | Local TCP ports & proxy detection (e.g., Clash) | Local TCP `127.0.0.1` (`Socket.connect`) & UDP mDNS `224.0.0.251` (`_tcp`/`local`) (`Lh32/bw`, `Lh32/c4`) |
| **GPU / Display Fingerprinting** | Canvas / WebGL / GPU driver queries | Headless `EGL14` pbuffer + `GLES20.glGetString` + `glReadPixels` (`Lh32/q`, `Lh32/bw`) |

---

## 4. Artifact Identification & Cryptographic Fingerprints

### 4.1 Installed Package & Play Store Provenance

- **Package:** `com.anthropic.claude` (UID `10426`)
- **Installed Version:** `1.261214.19` (`versionCode=26121419`, `minSdk=32`, `targetSdk=37`, AGP `9.4.1`)
- **Previous Version:** `1.261209.19` (`versionCode=26120919`)
- **Installer:** `com.android.vending` (Official Google Play Store; APK Signature Scheme v3)
- **First Install:** `2026-12-11 19:25:38+05:00` (`2026-12-11T14:25:38Z`)
- **Play Store Auto-Update:** `2026-12-15 12:12:37–12:16:31+05:00` (`2026-12-15T07:12:37–07:16:31Z`)

### 4.2 Cryptographic Hashes

| Artifact | Size (Bytes) | Modified (UTC) | SHA-256 |
|---|---:|---|---|
| `base.apk` | `70,694,896` | `2026-12-15T07:13:13.803Z` | `d6a34c8b136a8eb372024f5dde3a9b2a1e54c319446e2b3a3ba3759ec2c726c6` |
| `split_config.arm64_v8a.apk` | `7,623,677` | `2026-12-15T07:12:37.523Z` | `3957334e77c2430530d20cc72f1c31d803eb5697cf9830742c7c8dc1ac088749` |
| **`assets/tables.bin`** (inside `base.apk`) | **`59,190`** | `STORED` (`CRC32: 0x82574494`) | **`002125268202d3d78b7336ad40b2a99dcca2b5818bdbe6eb54cb157f2203407f`** |

### 4.3 `assets/tables.bin` Statistical & Structural Analysis

- **MD5:** `7f17960fcd0f6fb0d19fc019c796e6f3`
- **ZIP Compression:** `STORED` (`compress_type = 0`, compressed size equals raw size `59,190` bytes—consistent with incompressible ciphertext).
- **Shannon Entropy:** **`7.996802 bits/byte`** (theoretical maximum for uniform random/encrypted bytes is `8.000000`), confirming high-entropy ciphertext with no plaintext headers.
- **First 32 bytes (hex):** `d190a8b1e507b9a8a7931fd01957aad9cab9df88aeeb24f39d059b127d0bacfe`
- **Last 32 bytes (hex):** `8cd5e213e11d0234966d62beef77b5fcd27b6b439d32f774c0fbf2dba25e3c21`
- **APK Signing Block (v2/v3, 12,288 bytes):** Verified authentic Google Play App Signing lineage certificates (`305a1e8a...b64a0`, `3ee0b843...5ae3f`, `3257d599...bbd6d`), proving the binary was **not** tampered with or sideloaded by a third party.

*(Note: All other `.bin` files in `base.apk` were audited and ruled out—`assets/pegasus/*.bin` are syntax-highlighting language grammars, and `res/raw/login_overview_frames.bin` is a UI onboarding animation asset.)*

---

## 5. Static Reverse Engineering & Architecture of `Lh32/*`

Using our instruction-aligned Dalvik bytecode decoder (`72` classes analyzed across `classes.dex`–`classes7.dex`), the complete control flow of the Android Umber Finch subsystem was reconstructed.

### 5.1 Execution Lifecycle & Triggers

1. **Remote Feature-Flag Gate (`classes2.dex` → `Lh32/t;`, `Lh32/s;`):**
   - `Lh32/t;-><clinit>` registers two GrowthBook feature keys:
     - **`android_mossy_pebble`** (configuration object)
     - **`android_tawny_lichen`** (boolean kill-switch/gate)
   - `Lh32/s;->a` returns the default mode **`"off"`**. `Lh32/s;->B` evaluates modes **`"everyone"`** and **`"no_token"`** before permitting execution.
2. **Dual Invocation Triggers (`classes2.dex` → `Lh32/b6;`, `Lh90/d;`, `Lh32/c5;`):**
   - **Active Handshake (`Lh32/b6;->F` & `Lh90/d;->B`):** Requests a server-issued grant from **`organizations/{organization}/device_check_token`**.
   - **Passive HTTP Response-Header Trigger (`Lh32/c5;->B`):** Inspects Anthropic API HTTP responses for header **`anthropic-sync`** (explicitly skipping responses carrying **`x-mcp-upstream-content-type`**) and dispatches an async task via `Lh32/c6;`.
3. **Payload Load & `AES/GCM/NoPadding` Decryption (`classes5.dex` → `Lh32/z;->run`, `Lh32/ch;->G`):**
   - `Lh32/z;->run` reads `assets/tables.bin` via `Context.getAssets().open("tables.bin")`.
   - It passes the ciphertext and server-delivered key material (`Ld09/p;`) to `Lh32/ch;->G`, which initializes `Cipher.getInstance("AES/GCM/NoPadding")` with `SecretKeySpec(..., "AES")` and `GCMParameterSpec`, decrypts the payload in memory, parses a length-prefixed bytecode/AST structure (`ByteBuffer.wrap().getInt()`), and launches **`Lh32/j;`**.
4. **Embedded Bytecode VM & 30-Entry Host Bridge (`classes5.dex` → `Lh32/j;`, `Lh32/ch;->F`, `Lh32/ch;->H`):**
   - `Lh32/j;` implements a compact JavaScript-like interpreter (`Math`, `acos`, `sqrt`, `String`, `prototype`, `toLowerCase`, `trim`, `NaN`, `Infinity`, `undefined`, `length`).
   - `Lh32/ch;->F` exposes four cryptographic helper primitives to the VM: **`agree`**, **`wrap`**, **`pad`**, and **`random`**.
   - `Lh32/ch;->H` registers **30 single-character host bridge functions** (`g`, `k`, `u`, `d`, `t`, `r`, `e`, `l`, `p`, `q`, `h`, `a`, `w`, `i`, `j`, `z`, `f`, `b`, `n`, `H`, `C`, `U`, `P`, `v`, `o`, `x`, `y`, `T`, `s`, plus `c`) backed by `Lh32/c8`, `Lh32/c9`, `Lh32/cb`, and companion native probe classes.

### 5.2 Complete Verified Telemetry Capability Map (`139` Aligned APIs & `21` OS Fields)

Every API below was verified via instruction-aligned Dalvik decoding inside `Lh32/*` (complete list in [`evidence/lh32_bytecode_inventory.json`](./evidence/lh32_bytecode_inventory.json)):

| Capability Category | Classes | Verified Android / Java / OS APIs & Signals |
|---|---|---|
| **Hardware Keystore Attestation** | `Lh32/b`, `Lh32/bk`, `Lh32/bj` | `AndroidKeyStore`, `KeyPairGenerator` (`EC` / `secp256r1` / `SHA256withECDSA`), alias **`sync_2`**, `setAttestationChallenge`, `KeyInfo.isInsideSecureHardware()`, `getCertificateChain()`, `Signature.sign()`, `KeyStore.deleteEntry()` |
| **DRM & Secure Element Hardware IDs** | `Lh32/bw`, `Lh32/bv` | `MediaDrm.isCryptoSchemeSupported`, `MediaDrm.getPropertyByteArray` (Widevine/DRM unique IDs); `android.se.omapi.SEService.getReaders()` / `Reader.getName()` (eSE / SIM secure elements) |
| **Local Network & mDNS Probing** | `Lh32/bw`, `Lh32/c4` | TCP `Socket.connect` against **`127.0.0.1`** (local proxy/debugger port probing); UDP `DatagramSocket.send/receive` to **`224.0.0.251`** (`_tcp`, `local` mDNS); `Proxy.NO_PROXY` |
| **OS Shell & System Properties** | `Lh32/ch;->J`, `Lh32/n`, `Lh32/l`, `Lh32/m` | `ProcessBuilder` with `TimerTask` timeout killer (`Lh32/cg`) running **`getprop`** and **`service list`**; reads **`/proc/cpuinfo`** (`CPU implementer`, `CPU part`, `Features`, `flags`); parses partition build tags (`release-keys`, `test-keys`, `dev-keys`, `eng`, `userdebug`, `bootimage`, `system`, `vendor`, `product`, `odm`); reads `Build.{BRAND,DEVICE,HARDWARE,MANUFACTURER,MODEL,TAGS,TYPE}` & `SDK_INT` |
| **GPU & Offscreen Render Fingerprinting** | `Lh32/q`, `Lh32/bw`, `Lh32/bc_` | Headless `EGL14` context & pbuffer surface; `GLES20.glGetString`, `glGenBuffers`/`glBindBuffer`/`glBufferData`, **`glReadPixels`**; `ImageReader`, `Surface.lockCanvas`, `Canvas.drawPicture` (`app.launchWindow/paint`) |
| **Packages, Admin, User & Storage** | `Lh32/bw`, `Lh32/cl` | `PackageManager.{getPackageInfo, getInstallerPackageName, getChangedPackages, resolveActivity}`; `DevicePolicyManager.getActiveAdmins()`; `UserManager.{getSerialNumberForUser, getUserCreationTime}`; `StorageManager.{getCacheQuotaBytes, getUuidForPath}`; `WebView.getCurrentWebViewPackage()` |
| **Telephony, Settings, IME & Sensors** | `Lh32/bw`, `Lh32/bv`, `Lh32/p` | `TelephonyManager.{getSimOperator, getSimCountryIso, getNetworkOperator, getNetworkCountryIso}`, `SubscriptionManager.getDefaultSubscriptionId`; `Settings$Global.getString`, `Settings$Secure.getString`; `InputMethodManager.getEnabledInputMethodList`; `AccessibilityManager.isTouchExplorationEnabled`; `ClipboardManager.getPrimaryClipDescription` (metadata/MIME only, not clipboard text); `BluetoothAdapter.isOffloadedScanBatchingSupported`; `MediaCodecList`; `CameraManager` availability/torch callbacks; `Display.getSupportedModes` & `HdrCapabilities`; `SensorEvent.values`; `ActivityManager.getMemoryInfo` |

### 5.3 Verified Sandbox & Privacy Guardrails Found in Bytecode

To maintain objective accuracy, disassembly of `Ld73/b3`, `Lh32/c8`, and `Lh32/cd` confirmed **two client-side filesystem guardrails** compiled directly into the APK:

1. **Hardcoded Privacy Denylist on `File.exists()` (`Ld73/b3;->invoke` @ `0x0095–0x00b1`):**
   - `Lh32/ch;-><clinit>` compiles regex `Lh32/ch;.C`:
     ```regex
     ^/(proc|sdcard|storage|mnt|data_mirror|data/(data|user|user_de|media|app|misc|system))
     ```
   - `Ld73/b3;->invoke` canonicalizes the candidate path via `Lh32/ch;->K` (also resolving `/proc/self`) and tests `Lh32/ch;.C`. If the path matches (`if-nez v0 -> 00ad`), it **skips `File.exists()` and returns `false`**. This prevents the VM's existence-check primitive from probing user storage (`/sdcard`, `/storage`) or other apps' private directories (`/data/data`, `/data/user`), restricting it to system paths (e.g., `/system`, `/sbin`, `/vendor`, `/dev`, `/sys`).
2. **SHA-256-Pinned Policy Allowlist on `FileInputStream` & `File.list()` (`Lh32/c8;->invoke` & `Lh32/cd;->invoke`):**
   - `Lh32/c8` hashes a newline-joined policy table delivered by the script and verifies equality against hardcoded SHA-256 **`a423062dbe0007bc0252e61f93750e09e95fbaf874ca3b3bc0a88039f36c05b6`** before compiling the `#r` path regex into `Lh32/bd;.K`.
   - `Lh32/cd;->invoke` refuses both `FileInputStream` reads and `File.list()` directory listings unless the canonical path passes `Lh32/bd;.K`.

### 5.4 Distinction from Separate Pre-Existing Anti-Fraud SDK (`Lj86/l`, `Lj86/m`)

Independent of `Lh32/*`, `classes2.dex` also contains a standard pre-existing mobile anti-fraud/root-detection module:
- **`Lj86/l;`**: Tracks `device_fingerprint`, `device_event_time_ms`, and `app_state_last_upload_ms` (Sift-style beacon IDs).
- **`Lj86/m;`**: Checks classic root/hooking paths and packages (`/sbin/su`, `/system/bin/su`, `/su/bin/su`, `Superuser.apk`, `eu.chainfire.supersu`, `de.robv.android.xposed.installer`, `com.dimonvideo.luckypatcher`, `ro.debuggable`, `ro.secure`).

---

## 6. Proof of Complete Non-Execution (Dormancy Verification)

Five independent forensic artifacts confirm the `Lh32/*` module **never unlocked or executed** on this Samsung Galaxy S20:

| Proof | Artifact Audited | Observed Evidence | Conclusion |
|---|---|---|---|
| **PROOF-1** | `files/global/global_bootstrap/cache.json` (`mtime: 2026-12-12T17:48:19Z`) | Decoded **43 of 74** SHA-256-Base64-hashed GrowthBook keys. Both `android_mossy_pebble` (`XLp/STxe...`) and `android_tawny_lichen` (`6oEx3Rek...`) are **absent** (`False`). Cache predates the Dec 15 update. | Feature gates remained default **`"off"`**. |
| **PROOF-2** | `/data/misc/keystore/persistent.sqlite` (`keyentry` table) | SQL query `WHERE namespace=10426 OR alias LIKE '%sync_2%'` returned **0 rows**. | Hardware attestation (`Lh32/b;`) **never ran**. |
| **PROOF-3** | `shared_prefs/app_stats.xml`, `event_outbox/events.jsonl`, Sentry `breadcrumbs.json`, Datadog `rum-pending-v2` | `app_stats.last_resumed_at = 2026-08-29T10:45:46.685Z`. After the `2026-12-15T07:16:58.995Z` Play Store update, only a brief `background_launch` logged `Application Updated` + `claudeai.app.process_started`, followed 5 ms later (`07:16:59.134Z`) by `LOW_MEMORY` and termination. | App was **never opened in foreground** during Dec 15–27, 2026. |
| **PROOF-4** | `no_backup/androidx.work.workdb-wal` & full `/data/user/0/com.anthropic.claude/` tree | Zero decrypted artifacts or `device_check` files; WorkManager WAL contains only `com.anthropic.claude.observability.EventFlushWorker`. | No background scanner job ever queued or executed. |
| **PROOF-5** | `dumpsys package com.anthropic.claude` (pre-containment) | `User 0: enabled=4` (`COMPONENT_ENABLED_STATE_DISABLED_UNTIL_USED`), `lastDisabledCaller: auto_disabler`, `0` running processes, all runtime permissions `granted=false`. | Samsung Deep Sleep kept the package completely frozen. |

---

## 7. Full-Device Sweep Results & False-Positive Elimination

### 7.1 Clean Locations Verified
- **All 724 Installed APKs (`/data/app/`):** Only `com.anthropic.claude` (`base.apk` v`1.261214.19`) contained `assets/tables.bin` / `Lh32/*`. Zero other APKs matched `umber-finch`, `tables.bin` scanner signatures, or `device_check_token`.
- **Older Local Backup (`/data/media/0/Ringtones/claude_patched_full.apks`, Aug 2026):** Unpacked and scanned every inner APK (`base.apk`, `split_config.*`) and DEX file → **0 matches** (predates the module entirely).
- **Browsers:** Audited Chrome, Chrome Canary, Chrome Dev, Vivaldi, Mises, and Markhor Browser. Chrome `History` showed 1 historical visit to `https://claude.ai/login`; zero cached `glistening_summit`, `umber-finch`, or `device_check_token` scripts exist in any browser cache or offline MHTML archive.
- **System Partitions & Dual User (`95`):** Zero traces in `/system`, `/vendor`, `/product`, `/odm`, `/prism`, `/optics`, `/omr`, `/data/media/95`, `/data/adb`, `logcat`, or `dmesg`.
- **Cloud Storage:** Recursive `rclone` scans of mounted Google Drive remotes and Google Drive Trash returned **0 matches**.

### 7.2 Secondary Non-Executable Traces & Ruled-Out False Positives

| Location / Artifact | Classification | Explanation |
|---|---|---|
| `com.facebook.katana/.../newsfeed/.../be90397c-...` | **Benign News Cache** | Cached Facebook feed text of a post (`utkarshhh.ai`) discussing the Dec 2026 Umber Finch news story. |
| `com.google.android.gms/app_module_webview/goldfinch` | **False Positive** | Standard Google Play Services WebView internal component (`goldfinch`). |
| `Termux .../user_scanner/email_scan/fitness/finch.py` | **False Positive** | Open-source Python OSINT module for checking the Finch fitness app. |
| `Termux .../bin/rclone` (`gopkg.in/natefinch/lumberjack.v2`) | **False Positive** | Standard Go log-rotation library compiled into `rclone`. |
| `Termux ~/llmfit/.../hf_models.json` (`minnesotanlp/Finch-8B`) | **False Positive** | Public HuggingFace LLM model catalog entry. |
| `com.jazz.jazzworld` (`mini_sdk_phone_nuumber_back_icon.png`) | **False Positive** | Typo (`nuumber`) in a Pakistani carrier app's PNG drawable. |

---

## 8. Forensic Timeline

| Timestamp (UTC) | Timestamp (PKT, UTC+5) | Event | Source Artifact |
|---|---|---|---|
| `2026-08-29T10:45:46.685Z` | `2026-08-29 15:45:46` | Last foreground resume of `com.anthropic.claude` by user | `shared_prefs/app_stats.xml` |
| `2026-12-11T14:25:38Z` | `2026-12-11 19:25:38` | `com.anthropic.claude` installed via Play Store (`v1.261209.19`) | `dumpsys package` |
| `2026-12-12T17:48:19.680Z` | `2026-12-12 22:48:19` | Last refresh of GrowthBook `cache.json` (74 flags; no Umber Finch gates) | `global_bootstrap/cache.json` |
| `2026-12-15T07:12:37–07:16:31Z` | `2026-12-15 12:12:37–12:16:31` | Play Store auto-updates Claude to `v1.261214.19` (`26121419`), introducing `assets/tables.bin` & `Lh32/*` | `base.apk` mtime, `dumpsys package` |
| `2026-12-15T07:16:58.995Z` | `2026-12-15 12:16:58` | Silent `background_launch`: logs `Application Updated` & `process_started`; exits on `LOW_MEMORY` at `07:16:59.134Z` | `events.jsonl`, Sentry `breadcrumbs.json`, Datadog `rum-pending-v2` |
| `2026-12-15` – `2026-12-27` | — | Anthropic's publicly disclosed Umber Finch test window; device remains in Samsung Deep Sleep (`enabled=4`), never opened | `dumpsys package`, Keystore `persistent.sqlite` |
| `2026-12-29T14:32–15:15Z` | `2026-12-29 19:32–20:15` | Full root forensic audit conducted; Android payload identified, reverse-engineered, and proven dormant | This investigation |
| `2026-12-29T15:14Z` | `2026-12-29 20:14` | Containment applied: `am force-stop` + `pm disable-user --user 0 com.anthropic.claude` (`enabled=3`, `stopped=true`) | `dumpsys package` verification |

---

## 9. Containment & Remediation Actions Taken

### 9.1 Non-Destructive Containment Applied (Recommended DFIR Best Practice)

Rather than destroying the authentic forensic sample via immediate uninstall (or leaving the package in Samsung's `enabled=4` `DISABLED_UNTIL_USED` state where any accidental tap or `claude.ai` link would wake it), the package was **force-stopped and explicitly hard-disabled**:

```bash
am force-stop com.anthropic.claude
pm disable-user --user 0 com.anthropic.claude
```

**Verified Post-Containment State (`dumpsys package com.anthropic.claude`):**
```text
Package com.anthropic.claude new state: disabled-user
User 0: installed=true hidden=false suspended=false stopped=true notLaunched=false enabled=3
  lastDisabledCaller: shell:1000
```

- **Execution Risk:** Zero (`enabled=3` + `stopped=true` blocks launcher taps, `claude.ai` deep links, WorkManager, FCM pushes, and `BOOT_COMPLETED` receivers).
- **Evidence Integrity:** `base.apk` (`v1.261214.19`) remains intact on disk if independent hash re-verification is ever required.

### 9.2 Reversible User Options Going Forward

- **Option 1 — Re-enable & Update to Clean Post-Dec 27 Build:**
  ```bash
  su -c 'pm enable com.anthropic.claude </dev/null >/data/local/tmp/e.txt 2>&1; cat /data/local/tmp/e.txt'
  ```
  Then immediately update `Claude` via Google Play Store and verify removal using `python3 scripts/audit_claude_apk.py <new_base.apk>`.
- **Option 2 — Complete Removal (APK + App Data):**
  ```bash
  su -c 'pm uninstall --user 0 com.anthropic.claude </dev/null >/data/local/tmp/u.txt 2>&1; cat /data/local/tmp/u.txt'
  ```

---

## 10. Forensic Indicators (IOCs)

See [`evidence/iocs.json`](./evidence/iocs.json) for machine-readable indicators:

- **Affected Package / Version:** `com.anthropic.claude` `1.261214.19` (`versionCode 26121419`)
- **`base.apk` SHA-256:** `d6a34c8b136a8eb372024f5dde3a9b2a1e54c319446e2b3a3ba3759ec2c726c6`
- **`assets/tables.bin` SHA-256:** `002125268202d3d78b7336ad40b2a99dcca2b5818bdbe6eb54cb157f2203407f` (`59,190` B, entropy `7.996802`)
- **API Route:** `organizations/{organization}/device_check_token`
- **HTTP Trigger Header:** `anthropic-sync` (excluded when `x-mcp-upstream-content-type` is present)
- **GrowthBook Feature Gates:** `android_mossy_pebble` (`XLp/STxe3dPhAhyGPfP2Uyyme/f1ZxSCUPeu5QQjnRU=`), `android_tawny_lichen` (`6oEx3RekRV98or0tyHDZTgKX2+7h+8DOQQr+nkzbr+U=`)
- **Android Keystore Alias:** `sync_2` (`AndroidKeyStore`, EC `secp256r1` / `SHA256withECDSA`)
- **Hardcoded Policy Allowlist SHA-256 (`Lh32/c8`):** `a423062dbe0007bc0252e61f93750e09e95fbaf874ca3b3bc0a88039f36c05b6`
- **Privacy Denylist Regex (`Lh32/ch;.C` / `Ld73/b3`):** `^/(proc|sdcard|storage|mnt|data_mirror|data/(data|user|user_de|media|app|misc|system))`
