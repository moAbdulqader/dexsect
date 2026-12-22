# DexSect Official Extraction Catalog (v1.1.0)

> **Total Specifications:** `153` items (`148` local static specs implemented + `5` future optional enrichment specs `EXT-001..005`) across `18` domains.  
> **Rule:** Every local item requires direct evidence or deterministic local correlation from unpacked artifacts (`unit_id`, `layer`, `file`, `line`/`offset`, `scope`, `confidence`, `raw_value`).

## Quick CLI Usage

```bash
# Explain any Catalog ID (domain, reliability, sources, provenance)
dexsect explain ACT-005

# Summarize what was extracted in workspace 01
dexsect query 01 --summary

# Filter by ID, scope, confidence & export
dexsect query 01 --id ACT-005,SRV-002 --scope app --confidence high --format table
dexsect query 01 --id NET-001 --scope app --unique --format values -o domains.txt
```

### Confidence & SARIF CWE Mapping
* **`high`:** Deterministic structural facts (Manifest, Certificates, DEX/ELF headers, SQLite schemas).
* **`medium`:** Code/API/URL correlation matches (e.g., `PER-010/011`, `REF-*`, `SEC-003..007`, `URL-*`).
* **`low`:** Heuristic candidates (e.g., Base64, secrets regexes, deep string index `STR-001`).
* **SARIF 2.1.0 (`--format sarif`):** Actionable alerts include `partialFingerprints` and CWE tags (`SEC-001` -> `CWE-489/319`, `SEC-002/003` -> `CWE-295`, `SEC-004/REF-003` -> `CWE-749`, `SEC-005` -> `CWE-327`, `SEC-007` -> `CWE-502/926`, `SEC-008/ACT-005/SRV-002/REC-002/PRO-003` -> `CWE-926`, `CFG-004/005` -> `CWE-798`, `SIG-006` -> `CWE-347`, `NAT-003` -> `CWE-693`, `PER-011` -> `CWE-276`, `REF-001` -> `CWE-470`).

## Summary by Domain

| Domain | Items | Fast | Standard | Deep | Future |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Application Identity** | 22 | 22 | 0 | 0 | 0 |
| **Signing & Integrity** | 7 | 7 | 0 | 0 | 0 |
| **Permissions** | 12 | 8 | 4 | 0 | 0 |
| **Components** | 30 | 30 | 0 | 0 | 0 |
| **Intents & Deep Links** | 7 | 4 | 2 | 1 | 0 |
| **Network & URLs** | 11 | 0 | 9 | 2 | 0 |
| **Code Intelligence** | 12 | 1 | 9 | 2 | 0 |
| **DEX & Smali** | 4 | 3 | 0 | 1 | 0 |
| **Strings & Constants** | 4 | 0 | 2 | 2 | 0 |
| **Resources** | 5 | 3 | 2 | 0 | 0 |
| **Assets & Files** | 5 | 3 | 2 | 0 | 0 |
| **Configuration & IDs** | 5 | 3 | 2 | 0 | 0 |
| **Native Libraries** | 6 | 2 | 4 | 0 | 0 |
| **Frameworks** | 5 | 5 | 0 | 0 | 0 |
| **Databases** | 3 | 1 | 1 | 1 | 0 |
| **Security Indicators** | 8 | 3 | 5 | 0 | 0 |
| **Bundles & Embedded** | 2 | 2 | 0 | 0 | 0 |
| **External Enrichment** | 5 | 0 | 0 | 0 | 5 |

## Application Identity

| ID | Name | Reliability | Profile | Storage | Type | Sources | Description |
| :--- | :--- | :---: | :---: | :---: | :---: | :--- | :--- |
| `APP-001` | Package Name | `high` | `fast` | `summary` | `direct` | `AndroidManifest.xml` | Application package identifier from manifest root. |
| `APP-002` | Application Label | `high` | `fast` | `summary` | `direct` | `AndroidManifest.xml`, `res/values/strings.xml` | Resolved application display label or resource reference. |
| `APP-003` | Version Name | `high` | `fast` | `summary` | `direct` | `AndroidManifest.xml`, `apktool.yml` | Human-readable versionName string. |
| `APP-004` | Version Code | `high` | `fast` | `summary` | `direct` | `AndroidManifest.xml`, `apktool.yml` | Integer versionCode build identifier. |
| `APP-005` | Min SDK Version | `high` | `fast` | `summary` | `direct` | `AndroidManifest.xml`, `apktool.yml` | Minimum Android API level declared. |
| `APP-006` | Target SDK Version | `high` | `fast` | `summary` | `direct` | `AndroidManifest.xml`, `apktool.yml` | Target Android API level declared. |
| `APP-007` | Compile SDK Version | `high` | `fast` | `summary` | `direct` | `AndroidManifest.xml` | Compile SDK version / platformBuildVersionCode if present. |
| `APP-008` | Application Class | `high` | `fast` | `summary` | `direct` | `AndroidManifest.xml` | Custom android.app.Application subclass name. |
| `APP-009` | Process Name | `high` | `fast` | `summary` | `direct` | `AndroidManifest.xml` | Application-level android:process attribute. |
| `APP-010` | Shared User ID | `high` | `fast` | `summary` | `direct` | `AndroidManifest.xml` | Manifest sharedUserId attribute. |
| `APP-011` | Shared User Label | `high` | `fast` | `summary` | `direct` | `AndroidManifest.xml` | Manifest sharedUserLabel attribute. |
| `APP-012` | Install Location | `high` | `fast` | `summary` | `direct` | `AndroidManifest.xml` | Manifest android:installLocation attribute. |
| `APP-013` | Debuggable Flag | `high` | `fast` | `summary` | `direct` | `AndroidManifest.xml` | Application android:debuggable attribute. |
| `APP-014` | Allow Backup Flag | `high` | `fast` | `summary` | `direct` | `AndroidManifest.xml` | Application android:allowBackup attribute. |
| `APP-015` | Full Backup Content | `high` | `fast` | `summary` | `direct` | `AndroidManifest.xml` | Reference to fullBackupContent XML rule file. |
| `APP-016` | Data Extraction Rules | `high` | `fast` | `summary` | `direct` | `AndroidManifest.xml` | Reference to Android 12+ dataExtractionRules XML. |
| `APP-017` | Uses Cleartext Traffic | `high` | `fast` | `summary` | `direct` | `AndroidManifest.xml` | Application android:usesCleartextTraffic attribute. |
| `APP-018` | Supports RTL & Large Heap | `high` | `fast` | `summary` | `direct` | `AndroidManifest.xml` | Application supportsRtl and largeHeap attributes. |
| `APP-019` | MultiDex Indicators | `high` | `fast` | `summary` | `direct` | `APK ZIP`, `AndroidManifest.xml` | Multiple classes*.dex files or MultiDexApplication usage. |
| `APP-020` | Application Meta-Data | `high` | `fast` | `summary+db` | `direct` | `AndroidManifest.xml` | All <meta-data> name/value/resource entries under <application>. |
| `APP-021` | Theme & Icon References | `high` | `fast` | `summary` | `direct` | `AndroidManifest.xml` | Application android:theme, icon, and roundIcon references. |
| `APP-022` | Network Security Config Ref | `high` | `fast` | `summary` | `direct` | `AndroidManifest.xml` | Application android:networkSecurityConfig reference. |

## Signing & Integrity

| ID | Name | Reliability | Profile | Storage | Type | Sources | Description |
| :--- | :--- | :---: | :---: | :---: | :---: | :--- | :--- |
| `SIG-001` | Signature Certificate Files | `high` | `fast` | `summary` | `direct` | `APK ZIP` | Certificate files under META-INF/ (.RSA, .DSA, .EC). |
| `SIG-002` | Certificate Subject & Issuer | `high` | `fast` | `summary` | `direct` | `META-INF/*.RSA` | X.509 Subject DN and Issuer DN parsed from signing cert. |
| `SIG-003` | Certificate Serial & Validity | `high` | `fast` | `summary` | `direct` | `META-INF/*.RSA` | Serial number, NotBefore, and NotAfter timestamps. |
| `SIG-004` | Certificate Fingerprints | `high` | `fast` | `summary` | `direct` | `META-INF/*.RSA` | SHA-256 and SHA-1 fingerprints of the signing certificate. |
| `SIG-005` | Signature Algorithm & Key Size | `high` | `fast` | `summary` | `direct` | `META-INF/*.RSA` | Signing algorithm (e.g., SHA256withRSA) and public key size. |
| `SIG-006` | Debug / Known TestKey Indicator | `high` | `fast` | `summary` | `correlated` | `META-INF/*.RSA` | Factual match for CN=Android Debug or AOSP testkey subject. |
| `SIG-007` | APK Signature Scheme Markers | `high` | `fast` | `summary` | `direct` | `APK ZIP` | APK Signing Block v2/v3 magic presence and v1 JAR files. |

## Permissions

| ID | Name | Reliability | Profile | Storage | Type | Sources | Description |
| :--- | :--- | :---: | :---: | :---: | :---: | :--- | :--- |
| `PER-001` | Requested Permissions | `high` | `fast` | `summary+db` | `direct` | `AndroidManifest.xml` | All <uses-permission> declarations. |
| `PER-002` | Duplicate Permissions Across Units | `high` | `standard` | `summary` | `correlated` | `AndroidManifest.xml` | Permissions repeated within a manifest or across splits/embedded APKs. |
| `PER-003` | Custom Defined Permissions | `high` | `fast` | `summary+db` | `direct` | `AndroidManifest.xml` | All <permission> tags defined by the app. |
| `PER-004` | Custom Permission Protection Levels | `high` | `fast` | `summary` | `direct` | `AndroidManifest.xml` | android:protectionLevel for each custom permission. |
| `PER-005` | Permission Groups & Trees | `high` | `fast` | `summary` | `direct` | `AndroidManifest.xml` | <permission-group> and <permission-tree> declarations. |
| `PER-006` | SDK 23 Permissions | `high` | `fast` | `summary` | `direct` | `AndroidManifest.xml` | All <uses-permission-sdk-23> declarations. |
| `PER-007` | Permission Flags & MaxSdkVersion | `high` | `fast` | `summary` | `direct` | `AndroidManifest.xml` | usesPermissionFlags (e.g. neverForLocation) and maxSdkVersion attributes. |
| `PER-008` | Component Enforced Permissions | `high` | `fast` | `summary+db` | `direct` | `AndroidManifest.xml` | android:permission attributes restricting Activities/Services/Receivers/Providers. |
| `PER-009` | Provider Read/Write/Grant Permissions | `high` | `fast` | `summary+db` | `direct` | `AndroidManifest.xml` | readPermission, writePermission, and grantUriPermissions attributes. |
| `PER-010` | Permission Strings in Code | `medium` | `standard` | `summary+db` | `correlated` | `04_Java_Src`, `smali*` | android.permission.* or custom permission strings referenced in Java/Smali. |
| `PER-011` | Undeclared Code Permissions | `medium` | `standard` | `summary` | `correlated` | `04_Java_Src`, `AndroidManifest.xml` | Permission strings found in code/resources not declared in Manifest. |
| `PER-012` | Permission References in Resources | `high` | `standard` | `db_only` | `direct` | `res/` | Permission string references inside XML resources. |

## Components

| ID | Name | Reliability | Profile | Storage | Type | Sources | Description |
| :--- | :--- | :---: | :---: | :---: | :---: | :--- | :--- |
| `ACT-001` | All Activities | `high` | `fast` | `summary+db` | `direct` | `AndroidManifest.xml` | All <activity> and <activity-alias> declarations. |
| `ACT-002` | Activity Target & Alias Mapping | `high` | `fast` | `summary+db` | `direct` | `AndroidManifest.xml` | Class names and targetActivity mappings for aliases. |
| `ACT-003` | Main Launcher Activities | `high` | `fast` | `summary` | `direct` | `AndroidManifest.xml` | Activities matching ACTION_MAIN + CATEGORY_LAUNCHER. |
| `ACT-004` | Exported Activities | `high` | `fast` | `summary+db` | `direct` | `AndroidManifest.xml` | Explicitly or implicitly exported activities. |
| `ACT-005` | Unprotected Exported Activities | `high` | `fast` | `summary+db` | `correlated` | `AndroidManifest.xml` | Exported activities without an android:permission guard. |
| `ACT-006` | Enabled / Disabled Activities | `high` | `fast` | `summary` | `direct` | `AndroidManifest.xml` | Activities filtered by android:enabled true/false. |
| `ACT-007` | Activity Intent Filters | `high` | `fast` | `summary+db` | `direct` | `AndroidManifest.xml` | Actions, categories, and data specs per activity. |
| `ACT-008` | Activity LaunchMode & TaskAffinity | `high` | `fast` | `summary+db` | `direct` | `AndroidManifest.xml` | launchMode, taskAffinity, allowTaskReparenting, and documentLaunchMode. |
| `ACT-009` | Activity UI & Config Attributes | `high` | `fast` | `db_only` | `direct` | `AndroidManifest.xml` | theme, configChanges, parentActivityName, and screenOrientation. |
| `ACT-010` | Activity Required Permissions | `high` | `fast` | `summary` | `direct` | `AndroidManifest.xml` | android:permission guarding each activity. |
| `SRV-001` | All Services | `high` | `fast` | `summary+db` | `direct` | `AndroidManifest.xml` | All <service> declarations and class names. |
| `SRV-002` | Exported & Unprotected Services | `high` | `fast` | `summary+db` | `correlated` | `AndroidManifest.xml` | Exported services and whether permission-guarded. |
| `SRV-003` | Enabled / Disabled Services | `high` | `fast` | `summary` | `direct` | `AndroidManifest.xml` | Services android:enabled state. |
| `SRV-004` | Service Intent Filters & Actions | `high` | `fast` | `summary+db` | `direct` | `AndroidManifest.xml` | Intent-filters and actions declared on services. |
| `SRV-005` | Service Permissions | `high` | `fast` | `summary` | `direct` | `AndroidManifest.xml` | android:permission attributes on services. |
| `SRV-006` | Foreground Service Types | `high` | `fast` | `summary` | `direct` | `AndroidManifest.xml` | android:foregroundServiceType declarations. |
| `SRV-007` | Isolated & Process Attributes | `high` | `fast` | `summary` | `direct` | `AndroidManifest.xml` | isolatedProcess, useAppZygote, and process names. |
| `SRV-008` | Service Meta-Data | `high` | `fast` | `db_only` | `direct` | `AndroidManifest.xml` | <meta-data> entries under each service. |
| `REC-001` | All Broadcast Receivers | `high` | `fast` | `summary+db` | `direct` | `AndroidManifest.xml` | All <receiver> declarations and class names. |
| `REC-002` | Exported & Unprotected Receivers | `high` | `fast` | `summary+db` | `correlated` | `AndroidManifest.xml` | Exported receivers and permission guard status. |
| `REC-003` | Enabled / Disabled Receivers | `high` | `fast` | `summary` | `direct` | `AndroidManifest.xml` | Receivers android:enabled state. |
| `REC-004` | Receiver Intent Filters & Actions | `high` | `fast` | `summary+db` | `direct` | `AndroidManifest.xml` | Intent-filters, actions, categories, and schemes. |
| `REC-005` | Receiver Permissions & Meta-Data | `high` | `fast` | `db_only` | `direct` | `AndroidManifest.xml` | android:permission and <meta-data> entries. |
| `PRO-001` | All Content Providers | `high` | `fast` | `summary+db` | `direct` | `AndroidManifest.xml` | All <provider> declarations and class names. |
| `PRO-002` | Provider Authorities | `high` | `fast` | `summary+db` | `direct` | `AndroidManifest.xml` | android:authorities strings. |
| `PRO-003` | Exported & Unprotected Providers | `high` | `fast` | `summary+db` | `correlated` | `AndroidManifest.xml` | Exported providers and permission status. |
| `PRO-004` | Enabled / Disabled Providers | `high` | `fast` | `summary` | `direct` | `AndroidManifest.xml` | Providers android:enabled and initOrder attributes. |
| `PRO-005` | Provider Permission Matrix | `high` | `fast` | `summary+db` | `direct` | `AndroidManifest.xml` | permission, readPermission, writePermission, grantUriPermissions. |
| `PRO-006` | Provider URI Path Permissions | `high` | `fast` | `summary+db` | `direct` | `AndroidManifest.xml` | <path-permission> and <grant-uri-permission> patterns. |
| `PRO-007` | Provider Meta-Data & FileProvider Paths | `high` | `fast` | `summary+db` | `correlated` | `AndroidManifest.xml`, `res/xml/*.xml` | Provider <meta-data> and linked res/xml FileProvider paths. |

## Intents & Deep Links

| ID | Name | Reliability | Profile | Storage | Type | Sources | Description |
| :--- | :--- | :---: | :---: | :---: | :---: | :--- | :--- |
| `INT-001` | Manifest Intent Actions & Categories | `high` | `fast` | `summary+db` | `direct` | `AndroidManifest.xml` | Unique actions and categories across all manifest components. |
| `INT-002` | Custom URL Schemes | `high` | `fast` | `summary+db` | `direct` | `AndroidManifest.xml` | Non-http/https schemes declared in <data android:scheme>. |
| `INT-003` | Deep Link Hosts, Ports & Paths | `high` | `fast` | `summary+db` | `direct` | `AndroidManifest.xml` | scheme/host/port/path/pathPrefix/pathPattern/mimeType tuples. |
| `INT-004` | App Links & AutoVerify Domains | `high` | `fast` | `summary` | `direct` | `AndroidManifest.xml` | HTTP/HTTPS intent-filters with android:autoVerify=true. |
| `INT-005` | Intent Calls in Java/Smali | `medium` | `standard` | `db_only` | `correlated` | `04_Java_Src`, `smali*` | Explicit/implicit Intent constructions and setAction/setComponent calls. |
| `INT-006` | Intent Extra Keys | `medium` | `deep` | `db_only` | `correlated` | `04_Java_Src` | Keys passed to putExtra/get*Extra calls. |
| `INT-007` | PendingIntent Usages | `medium` | `standard` | `summary+db` | `correlated` | `04_Java_Src`, `smali*` | PendingIntent.getActivity/getService/getBroadcast/getForegroundService calls. |

## Network & URLs

| ID | Name | Reliability | Profile | Storage | Type | Sources | Description |
| :--- | :--- | :---: | :---: | :---: | :---: | :--- | :--- |
| `URL-001` | HTTP / HTTPS URLs | `medium` | `standard` | `summary+db` | `direct` | `04_Java_Src`, `smali*`, `assets` | All http:// and https:// URLs tagged by source layer (java/smali/native/assets/res/framework). |
| `URL-002` | WebSocket URLs (ws/wss) | `medium` | `standard` | `summary+db` | `direct` | `all_text_and_strings` | All ws:// and wss:// URLs across all layers. |
| `URL-003` | FTP & Other Standard URLs | `medium` | `standard` | `summary+db` | `direct` | `all_text_and_strings` | ftp://, rtsp://, rtmp://, file://, content:// URIs. |
| `URL-004` | Custom Scheme URIs in Code/Assets | `medium` | `standard` | `db_only` | `direct` | `all_text_and_strings` | Non-standard scheme:// URIs discovered in code or configs. |
| `NET-001` | Domains & Subdomains | `medium` | `standard` | `summary+db` | `correlated` | `URLs`, `all_text_and_strings` | Unique hostnames and domains extracted from URLs and host strings. |
| `NET-002` | IPv4 Addresses & IP:Port | `medium` | `standard` | `summary+db` | `direct` | `all_text_and_strings` | IPv4 addresses and IP:Port endpoints found across layers. |
| `NET-003` | IPv6 Addresses | `medium` | `deep` | `db_only` | `direct` | `all_text_and_strings` | IPv6 literal addresses found in configs/code. |
| `NET-004` | Email Addresses | `medium` | `standard` | `summary+db` | `direct` | `all_text_and_strings` | Email strings extracted from code, manifest, configs, and native libs. |
| `NAPI-001` | HTTP Client Libraries & Usage | `medium` | `standard` | `summary+db` | `correlated` | `04_Java_Src`, `smali*` | References to OkHttp, Retrofit, Volley, HttpURLConnection, Ktor, Cronet. |
| `NAPI-002` | WebSocket & Raw Socket APIs | `medium` | `standard` | `db_only` | `correlated` | `04_Java_Src` | References to java.net.Socket, ServerSocket, DatagramSocket, WebSocket. |
| `NAPI-003` | Proxy & DNS API References | `medium` | `deep` | `db_only` | `correlated` | `04_Java_Src` | ProxySelector, java.net.Proxy, InetAddress/Dns references. |

## Code Intelligence

| ID | Name | Reliability | Profile | Storage | Type | Sources | Description |
| :--- | :--- | :---: | :---: | :---: | :---: | :--- | :--- |
| `COD-001` | Package & Class Inventory | `high` | `standard` | `db_only` | `direct` | `04_Java_Src` | Package hierarchy, classes, interfaces, enums, and file mapping. |
| `COD-002` | Code Scale Statistics | `high` | `fast` | `summary` | `direct` | `04_Java_Src` | Counts of packages, classes, interfaces, enums, and source lines. |
| `COD-003` | Native Method Declarations | `high` | `standard` | `summary+db` | `correlated` | `04_Java_Src`, `smali*` | All Java/Kotlin 'native' method signatures and declaring classes. |
| `COD-GAP-001` | Smali vs JADX Recovery Gap | `high` | `standard` | `summary+db` | `correlated` | `smali*`, `04_Java_Src` | Classes present in smali*/ missing or stubbed in 04_Java_Src. |
| `COD-GAP-002` | JADX Method Errors & Partial Recovery | `high` | `standard` | `summary+db` | `correlated` | `04_Java_Src`, `07_Logs/tasks/decompile_*.log` | Methods with JADX decompilation errors/warnings, backed up by automatic Smali fallback scan. |
| `KOT-001` | Kotlin Metadata & Modules | `high` | `standard` | `summary+db` | `direct` | `kotlin/`, `04_Java_Src` | kotlin_module descriptors and @Metadata class annotations. |
| `REF-001` | Reflection & Dynamic Loading | `medium` | `standard` | `summary+db` | `correlated` | `04_Java_Src`, `smali*` | Class.forName, Method.invoke, DexClassLoader, PathClassLoader, InMemoryDexClassLoader. |
| `REF-002` | JNI Library Loading Calls | `medium` | `standard` | `summary+db` | `correlated` | `04_Java_Src`, `smali*` | System.loadLibrary and System.load call sites and library names. |
| `REF-003` | WebView Usage & JS Interfaces | `medium` | `standard` | `summary+db` | `correlated` | `04_Java_Src` | WebView instances and addJavascriptInterface call sites. |
| `REF-004` | Storage & Database APIs | `medium` | `deep` | `db_only` | `correlated` | `04_Java_Src` | SharedPreferences, SQLiteDatabase, Room, FileOutputStream, ContentResolver. |
| `REF-005` | Hardware & Sensor APIs | `medium` | `standard` | `summary+db` | `correlated` | `04_Java_Src` | LocationManager, Camera, AudioRecord, Bluetooth, Clipboard, AccessibilityService. |
| `REF-006` | PackageManager & IPC APIs | `medium` | `deep` | `db_only` | `correlated` | `04_Java_Src` | getInstalledPackages, queryIntentActivities, startActivity, sendBroadcast. |

## DEX & Smali

| ID | Name | Reliability | Profile | Storage | Type | Sources | Description |
| :--- | :--- | :---: | :---: | :---: | :---: | :--- | :--- |
| `DEX-001` | DEX File Inventory & Versions | `high` | `fast` | `summary` | `direct` | `APK ZIP` | Names, sizes, and DEX header magic version (035/037/039) from APK ZIP. |
| `DEX-002` | DEX Structural Header Counts | `high` | `fast` | `summary` | `direct` | `APK ZIP` | string_ids_size, type_ids_size, method_ids_size, class_defs_size from DEX headers. |
| `DEX-003` | Smali Directory & File Stats | `high` | `fast` | `summary` | `direct` | `smali*` | Smali dex roots (smali, smali_classes2...) and .smali class counts. |
| `DEX-004` | Smali Sensitive API Invocations | `medium` | `deep` | `db_only` | `correlated` | `smali*` | Direct invoke-* calls in Smali for classes missing from JADX. |

## Strings & Constants

| ID | Name | Reliability | Profile | Storage | Type | Sources | Description |
| :--- | :--- | :---: | :---: | :---: | :---: | :--- | :--- |
| `STR-001` | Indexed Static Strings (FTS5) | `low` | `deep` | `db_only` | `direct` | `04_Java_Src`, `assets`, `res` | Searchable static strings indexed with source layer & file path in findings.db. |
| `STR-002` | Base64-Encoded Candidates | `low` | `standard` | `db_only` | `direct` | `all_text_and_strings` | High-entropy/valid Base64 candidate strings across layers. |
| `STR-003` | Hex & UUID Identifiers | `low` | `deep` | `db_only` | `direct` | `all_text_and_strings` | Long hex strings (32+ chars) and UUID literals. |
| `STR-004` | Embedded File Path Strings | `medium` | `standard` | `summary+db` | `direct` | `all_text_and_strings` | Unix/Android path literals (/data/data/, /sdcard/, /proc/, /system/). |

## Resources

| ID | Name | Reliability | Profile | Storage | Type | Sources | Description |
| :--- | :--- | :---: | :---: | :---: | :---: | :--- | :--- |
| `RES-001` | Public Resource ID Map | `high` | `standard` | `db_only` | `direct` | `res/values/public.xml` | Resource types, names, and hex IDs from res/values/public.xml. |
| `RES-002` | String & Array Resources | `high` | `standard` | `summary+db` | `direct` | `res/values*/strings.xml` | Key/value pairs from res/values*/strings.xml and arrays.xml. |
| `RES-003` | Localization Languages | `high` | `fast` | `summary` | `direct` | `res/` | Detected locale qualifiers (values-ar, values-fr, etc.). |
| `RES-004` | XML Config & Raw Resources | `high` | `fast` | `summary+db` | `direct` | `res/xml`, `res/raw` | Inventory of res/xml/*.xml and res/raw/* files. |
| `RES-005` | Layouts, Menus & Navigation Graphs | `high` | `fast` | `summary` | `direct` | `res/` | Counts and paths of layout, menu, navigation, drawable, and font files. |

## Assets & Files

| ID | Name | Reliability | Profile | Storage | Type | Sources | Description |
| :--- | :--- | :---: | :---: | :---: | :---: | :--- | :--- |
| `AST-001` | Complete File Tree Index | `high` | `fast` | `summary+db` | `direct` | `08_Inventory/files.tsv` | Paths, sizes, extensions, and directory breakdown across workspace. |
| `AST-002` | Binary & Asset Hashes & Magic | `high` | `standard` | `summary+db` | `direct` | `assets/`, `res/raw/`, `unknown/` | SHA-256 and magic-byte signature verification for assets/raw/unknown/libs. |
| `AST-003` | Duplicate Files by SHA-256 | `high` | `standard` | `summary` | `correlated` | `assets/`, `res/raw/`, `unknown/` | Identical binary/asset files appearing multiple times. |
| `AST-004` | Structured Config/Web Assets | `high` | `fast` | `summary+db` | `direct` | `assets/`, `res/raw/` | Categorized lists of JSON, XML, HTML, JS, CSS, PEM/CRT/BKS/P12, and media assets. |
| `AST-005` | ML Models & Archives in Assets | `high` | `fast` | `summary+db` | `direct` | `assets/`, `res/raw/`, `unknown/` | Embedded .tflite/.onnx/.pb models and nested .zip/.jar/.dex/.apk files. |

## Configuration & IDs

| ID | Name | Reliability | Profile | Storage | Type | Sources | Description |
| :--- | :--- | :---: | :---: | :---: | :---: | :--- | :--- |
| `CFG-001` | Firebase & Google Services Config | `medium` | `fast` | `summary+db` | `correlated` | `res/values/strings.xml`, `assets/google-services.json` | Firebase project_id, app_id, database_url, api_key from strings.xml and google-services.json. |
| `CFG-002` | OAuth & Social SDK IDs | `medium` | `fast` | `summary+db` | `direct` | `res/values/strings.xml`, `AndroidManifest.xml`, `assets/` | default_web_client_id, facebook_app_id, google/apple/oauth client IDs. |
| `CFG-003` | Environment & Property Configs | `medium` | `fast` | `summary+db` | `direct` | `assets/`, `unknown/`, `res/raw/` | Key/values from .env, .properties, awsconfiguration.json, amplifyconfiguration.json. |
| `CFG-004` | Hardcoded Secret & Key Candidates | `low` | `standard` | `summary+db` | `direct` | `all_text_and_strings` | Pattern matches for AWS/GCP/Firebase/Stripe/JWT/PrivateKey headers & suspicious key variables. |
| `CFG-005` | Database Connection Strings | `medium` | `standard` | `summary+db` | `direct` | `all_text_and_strings` | JDBC, MongoDB, PostgreSQL, Redis, or MySQL URI strings. |

## Native Libraries

| ID | Name | Reliability | Profile | Storage | Type | Sources | Description |
| :--- | :--- | :---: | :---: | :---: | :---: | :--- | :--- |
| `NAT-001` | Native Library Inventory | `high` | `fast` | `summary+db` | `direct` | `lib/`, `06_Native_Libs` | All .so files across ABIs with sizes, SHA-256, and custom vs framework classification. |
| `NAT-002` | ELF Headers & Dependencies | `high` | `fast` | `summary+db` | `direct` | `06_Native_Libs`, `lib/` | ELF class, arch, endianness, SONAME, DT_NEEDED, RPATH/RUNPATH, Build-ID. |
| `NAT-003` | ELF Hardening Indicators | `high` | `standard` | `summary+db` | `direct` | `lib/` | NX stack (PT_GNU_STACK), RELRO (PT_GNU_RELRO), PIE (ET_DYN), Stripped status. |
| `NAT-004` | Exported & Imported ELF Symbols | `high` | `standard` | `db_only` | `direct` | `06_Native_Libs` | Dynamic and static symbol tables per .so library. |
| `NAT-005` | JNI Exports & Java Cross-Ref | `high` | `standard` | `summary+db` | `correlated` | `06_Native_Libs`, `04_Java_Src` | Demangled Java_* functions and JNI_OnLoad linked against Java native declarations. |
| `NAT-006` | Native Strings, URLs & IPs | `medium` | `standard` | `summary+db` | `direct` | `06_Native_Libs`, `lib/` | URLs, domains, IPs, and paths extracted from .so binaries. |

## Frameworks

| ID | Name | Reliability | Profile | Storage | Type | Sources | Description |
| :--- | :--- | :---: | :---: | :---: | :---: | :--- | :--- |
| `FLT-001` | Flutter Assets & Dart Packages | `high` | `fast` | `summary+db` | `direct` | `05_Frameworks` | flutter_assets inventory, package:*.dart list, and Dart SDK hints. |
| `RN-001` | React Native Bundles & Hermes Info | `high` | `fast` | `summary+db` | `direct` | `05_Frameworks`, `assets/` | JS bundle paths, Hermes HBC version, and decompiled JS/HASM summary. |
| `UNT-001` | Unity IL2CPP / Mono Artifacts | `high` | `fast` | `summary+db` | `direct` | `05_Frameworks`, `assets/` | global-metadata.dat encryption/version, C# namespaces, and Mono DLL inventory. |
| `WEB-001` | Cordova / Capacitor Web Config & Assets | `high` | `fast` | `summary+db` | `direct` | `05_Frameworks`, `res/xml/config.xml`, `assets/` | config.xml, capacitor.config.json, JS/HTML files, and .js.map presence. |
| `XAM-001` | Xamarin / .NET Assemblies | `high` | `fast` | `summary+db` | `direct` | `05_Frameworks`, `assemblies/` | DLL assembly inventory and assemblies.manifest/blob metadata. |

## Databases

| ID | Name | Reliability | Profile | Storage | Type | Sources | Description |
| :--- | :--- | :---: | :---: | :---: | :---: | :--- | :--- |
| `DB-001` | Embedded Database Discovery | `high` | `fast` | `summary+db` | `direct` | `assets/`, `res/raw/`, `unknown/` | All SQLite/Realm DB files by magic header ('SQLite format 3') and extension. |
| `DB-002` | SQLite Schema & Row Counts | `high` | `standard` | `summary+db` | `direct` | `embedded_dbs` | Tables, columns, types, primary/foreign keys, indexes, views, triggers, and row counts. |
| `DB-003` | SQLite Capped Sample Records | `high` | `deep` | `db_only` | `direct` | `embedded_dbs` | First N (e.g. 10) sample rows per table for quick inspection without memory bloat. |

## Security Indicators

| ID | Name | Reliability | Profile | Storage | Type | Sources | Description |
| :--- | :--- | :---: | :---: | :---: | :---: | :--- | :--- |
| `SEC-001` | Manifest Security Flags Summary | `high` | `fast` | `summary` | `direct` | `AndroidManifest.xml` | Consolidated view of debuggable, allowBackup, cleartextTraffic, testOnly. |
| `SEC-002` | Network Security Config Details | `high` | `fast` | `summary+db` | `direct` | `res/xml/network_security_config.xml` | Parsed trust-anchors, certificates, pin-set digests, and domain-config cleartext rules. |
| `SEC-003` | Custom TrustManager & HostnameVerifier | `medium` | `standard` | `summary+db` | `correlated` | `04_Java_Src`, `smali*` | Implementations of X509TrustManager and HostnameVerifier in Java/Smali. |
| `SEC-004` | WebView Security Settings | `medium` | `standard` | `summary+db` | `correlated` | `04_Java_Src` | Calls to setJavaScriptEnabled, setAllowFileAccess, setWebContentsDebuggingEnabled. |
| `SEC-005` | Cryptographic APIs & Algorithms | `medium` | `standard` | `summary+db` | `correlated` | `04_Java_Src`, `smali*` | Cipher.getInstance, MessageDigest, SecretKeySpec, IvParameterSpec, KeyStore calls. |
| `SEC-006` | Anti-Analysis / Tamper / Root Refs | `medium` | `standard` | `summary+db` | `correlated` | `04_Java_Src`, `smali*`, `06_Native_Libs` | Code references to root checks, emulator checks, debugger detection, Frida/Xposed checks. |
| `SEC-007` | Serialization & FileProvider Exposure | `medium` | `standard` | `summary+db` | `correlated` | `04_Java_Src`, `res/xml/*.xml` | ObjectInputStream/Serializable usage and FileProvider root-path/external-path configs. |
| `SEC-008` | Unprotected Exported Attack Surface | `high` | `fast` | `summary` | `correlated` | `AndroidManifest.xml` | Summary of all exported components lacking permission protection. |

## Bundles & Embedded

| ID | Name | Reliability | Profile | Storage | Type | Sources | Description |
| :--- | :--- | :---: | :---: | :---: | :---: | :--- | :--- |
| `BND-001` | Bundle & APK Hierarchy | `high` | `fast` | `summary` | `direct` | `workspace.json` | Main APK, split APKs, and nested embedded APKs with recursion depth & parent links. |
| `BND-002` | Per-APK Hashes, Sizes & Package Match | `high` | `fast` | `summary` | `correlated` | `workspace.json`, `AndroidManifest.xml` | SHA-256, sizes, and whether embedded APKs share or differ in packageName/signing cert. |

## External Enrichment

| ID | Name | Reliability | Profile | Storage | Type | Sources | Description |
| :--- | :--- | :---: | :---: | :---: | :---: | :--- | :--- |
| `EXT-001` | Permission Risk & Description Enrichment | `external` | `future` | `enrichment` | `external` | `PER-001` | Map permissions to official Android descriptions and risk levels. |
| `EXT-002` | SDK & Third-Party Library Vendor ID | `external` | `future` | `enrichment` | `external` | `COD-001` | Identify ad, analytics, and payment SDK vendors from package prefixes. |
| `EXT-003` | Tracker & Ad Domain Classification | `external` | `future` | `enrichment` | `external` | `NET-001` | Match extracted domains against curated tracker/ad domain lists. |
| `EXT-004` | API Key Provider Verification | `external` | `future` | `enrichment` | `external` | `CFG-004` | Classify provider type of extracted API keys via signature databases. |
| `EXT-005` | Known Vulnerable Library / CVE Lookup | `external` | `future` | `enrichment` | `external` | `NAT-001`, `COD-001` | Match native/Java library versions against offline CVE feeds. |
