# Policy Engine Source Research — iOS & Android Authoritative Rules & Guidelines

> [!NOTE]
> This document is **independent research only** — no workspace files were opened or modified. All data is sourced from official Apple and Google documentation and developer policy pages.

---

## Table of Contents

1. [Apple / iOS — Authoritative Sources](#1-apple--ios--authoritative-sources)
   - [1.1 App Store Review Guidelines](#11-app-store-review-guidelines)
   - [1.2 Privacy Manifest Specification](#12-privacy-manifest-specification)
   - [1.3 Required Reason API Categories](#13-required-reason-api-categories--complete-registry)
   - [1.4 Tracking and ATT](#14-tracking--att-app-tracking-transparency)
   - [1.5 Third-Party SDK Requirements](#15-third-party-sdk-privacy-manifest--signature-requirements)
   - [1.6 Privacy Nutrition Labels](#16-privacy-nutrition-labels-collected-data-types)
2. [Google / Android — Authoritative Sources](#2-google--android--authoritative-sources)
   - [2.1 Google Play Developer Policies](#21-google-play-developer-program-policies)
   - [2.2 Target API Level Requirements](#22-target-api-level-targetsdkversion-requirements)
   - [2.3 Dangerous Permissions Registry](#23-android-dangerous-permissions--complete-registry)
   - [2.4 Exported Component Security](#24-exported-component-security)
   - [2.5 Data Safety Form Categories](#25-data-safety-form--complete-data-type-categories)
   - [2.6 Store Listing and Malware Policies](#26-store-listing-deceptive-behavior--malware-policies)
3. [Rule Candidates for ReviewGuard](#3-rule-candidates-for-reviewguard-policy-engine)

---

## 1. Apple / iOS — Authoritative Sources

### 1.1 App Store Review Guidelines

**Canonical URL:** https://developer.apple.com/app-store/review/guidelines/

The guidelines are organized into 5 major sections. The sections most relevant to ReviewGuard's static binary/manifest analysis are:

| Section | Title | Relevance to ReviewGuard |
|:--------|:------|:-------------------------|
| **1** | Safety | Content moderation, objectionable content — low relevance for static analysis |
| **2** | Performance | App completeness, accurate metadata, hardware compatibility, **non-public API usage**, background execution — **HIGH** |
| **3** | Business | In-app purchases, subscriptions — low relevance |
| **4** | Design | Minimum functionality, extensions, spam — medium relevance |
| **5** | Legal | **Privacy (5.1)**, data collection, COPPA, GDPR, account deletion — **CRITICAL** |

#### Section 5.1 — Privacy (Most Important for ReviewGuard)

| Sub-Guideline | Requirement | Detectable via Static Analysis? |
|:--------------|:------------|:-------------------------------|
| **5.1.1(i)** | Apps must have an accessible privacy policy | Yes — Check Info.plist for NSPrivacyPolicyURL key |
| **5.1.1(ii)** | Purpose strings required for sensitive data access | Yes — Check Info.plist for NS*UsageDescription keys |
| **5.1.1(v)** | In-app account deletion if account creation exists | Partial — can detect account creation APIs |
| **5.1.2** | Data use and sharing transparency | Yes — Privacy manifest analysis |
| **5.1.2(i)** | No selling user data | No — not detectable statically |
| **5.1.2(ii)** | Tracking requires ATT framework | Yes — Check for NSPrivacyTracking in manifest |

#### Section 2.5 — Software Requirements

| Sub-Guideline | Requirement | Detectable? |
|:--------------|:------------|:------------|
| **2.5.1** | No private/non-public APIs | Yes — Symbol analysis for known private API selectors |
| **2.5.2** | No downloading executable code | Partial — detect known code-loading frameworks |
| **2.5.6** | Apps that browse the web must use WebKit | Yes — Detect non-WebKit browser engines |

---

### 1.2 Privacy Manifest Specification

**Canonical URL:** https://developer.apple.com/documentation/bundleresources/privacy_manifest_files

The privacy manifest is a PropertyList file (`PrivacyInfo.xcprivacy`) with exactly **4 top-level keys**:

| Key | Type | Required | Purpose |
|:----|:-----|:---------|:--------|
| `NSPrivacyTracking` | Boolean | Yes | Declares whether the app/SDK performs user tracking under ATT |
| `NSPrivacyTrackingDomains` | Array of Strings | If tracking = true | Lists all internet domains used for tracking |
| `NSPrivacyCollectedDataTypes` | Array of Dicts | Yes | Declares all collected data types and their purposes (privacy nutrition labels) |
| `NSPrivacyAccessedAPITypes` | Array of Dicts | If applicable | Declares all Required Reason API categories and approved reason codes |

#### Complete XML Template

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN"
  "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <!-- 1. Tracking Flag -->
    <key>NSPrivacyTracking</key>
    <false/>

    <!-- 2. Tracking Domains (required if NSPrivacyTracking = true) -->
    <key>NSPrivacyTrackingDomains</key>
    <array/>

    <!-- 3. Collected Data Types (Privacy Nutrition Labels) -->
    <key>NSPrivacyCollectedDataTypes</key>
    <array>
        <dict>
            <key>NSPrivacyCollectedDataType</key>
            <string>NSPrivacyCollectedDataTypeUserID</string>
            <key>NSPrivacyCollectedDataTypeLinked</key>
            <true/>
            <key>NSPrivacyCollectedDataTypeTracking</key>
            <false/>
            <key>NSPrivacyCollectedDataTypePurposes</key>
            <array>
                <string>NSPrivacyCollectedDataTypePurposeAppFunctionality</string>
            </array>
        </dict>
    </array>

    <!-- 4. Required Reason APIs -->
    <key>NSPrivacyAccessedAPITypes</key>
    <array>
        <dict>
            <key>NSPrivacyAccessedAPIType</key>
            <string>NSPrivacyAccessedAPICategoryUserDefaults</string>
            <key>NSPrivacyAccessedAPITypeReasons</key>
            <array>
                <string>CA92.1</string>
            </array>
        </dict>
    </array>
</dict>
</plist>
```

---

### 1.3 Required Reason API Categories — Complete Registry

**Canonical URL:** https://developer.apple.com/documentation/bundleresources/privacy_manifest_files/describing_use_of_required_reason_api

These are APIs Apple identified as having fingerprinting potential. Apps using these must declare the specific category and an approved reason code in `NSPrivacyAccessedAPITypes`.

#### Category 1: File Timestamp APIs (`NSPrivacyAccessedAPICategoryFileTimestamp`)

**Covered APIs:** `creationDate`, `modificationDate`, `fileModificationDate`, `contentModificationDateKey`, `creationDateKey`, `getattrlist(...)`, `stat(...)`, `fstat(...)`, `lstat(...)`, `fgetattrlist(...)`, `getattrlistbulk(...)`, `NSURLContentModificationDateKey`, `NSURLCreationDateKey`, `NSFileModificationDate`, `NSFileCreationDate`

| Code | Description |
|:-----|:------------|
| **C617.1** | Display file timestamps to the user in the app UI |
| **35F9.1** | Access timestamps for file management within the app container or shared group containers |
| **8B4E.1** | Access file timestamps exclusively for on-device troubleshooting/diagnostics |
| **0A2A.1** | Access file timestamps within app container for third-party SDK file management |
| **3B52.1** | Access timestamps from files inside app container and present inside the app |
| **DDA9.1** | Third-party SDK wrapper that accesses timestamps and provides them to host app (SDK-only) |

#### Category 2: System Boot Time (`NSPrivacyAccessedAPICategorySystemBootTime`)

**Covered APIs:** `systemUptime` (via `ProcessInfo.processInfo.systemUptime`), `mach_absolute_time()`

| Code | Description |
|:-----|:------------|
| **35F9.1** | Measure time elapsed between events within the app (e.g., task duration) |
| **8FFB.1** | Calculate absolute timestamps for events (combining uptime with wall clock) |

#### Category 3: Disk Space (`NSPrivacyAccessedAPICategoryDiskSpace`)

**Covered APIs:** `volumeAvailableCapacityKey`, `volumeAvailableCapacityForImportantUsageKey`, `volumeAvailableCapacityForOpportunisticUsageKey`, `volumeTotalCapacityKey`, `systemFreeSize`, `systemSize`, `statfs(...)`, `statvfs(...)`, `fstatfs(...)`, `fstatvfs(...)`, `getattrlist(...)` with `ATTR_VOL_SPACEFREE` / `ATTR_VOL_SPACEUSED`

| Code | Description |
|:-----|:------------|
| **E174.1** | Check for sufficient disk space before writing files to prevent errors |
| **85F4.1** | Display disk space information directly to the user |
| **AB6B.1** | Health-related app presenting health data needing storage checks |
| **7D9E.1** | Access disk space exclusively for on-device troubleshooting/diagnostics |
| **B728.1** | App must download and store data the user requested, needs to check space first |

#### Category 4: Active Keyboards (`NSPrivacyAccessedAPICategoryActiveKeyboards`)

**Covered APIs:** `UITextInputMode.activeInputModes`

| Code | Description |
|:-----|:------------|
| **3EC4.1** | Customize UI based on active keyboards (e.g., localized input fields) |
| **54BD.1** | Third-party SDK providing custom text input |

#### Category 5: User Defaults (`NSPrivacyAccessedAPICategoryUserDefaults`)

**Covered APIs:** `UserDefaults` (all access patterns including `standardUserDefaults`, `init(suiteName:)`)

| Code | Description |
|:-----|:------------|
| **CA92.1** | Read/write preferences accessible only to the app itself or shared via App Groups |
| **1C8F.1** | Read/write preferences accessible only to the app using UserDefaults APIs from within the app sandbox |
| **C56D.1** | Third-party SDK accessing user defaults to store SDK configuration |
| **AC6B.1** | Access user defaults to read the com.apple.configuration.managed key set by MDM |

---

### 1.4 Tracking and ATT (App Tracking Transparency)

**Canonical URL:** https://developer.apple.com/documentation/apptrackingtransparency

#### What Constitutes "Tracking" per Apple

Tracking is defined as linking data collected from your app with user/device data from other companies' apps, websites, offline properties, or data brokers.

**Key Rules:**
- If `NSPrivacyTracking = true`, the app MUST use the ATT framework (`requestTrackingAuthorization`)
- If user denies tracking, iOS **blocks all network requests** to domains listed in `NSPrivacyTrackingDomains`
- No incentives (discounts, premium features) may be offered for granting tracking permission
- Fingerprinting (using device signals to uniquely identify) is explicitly prohibited regardless of ATT consent

#### Detectable Violations for ReviewGuard

| Violation | Detection Method |
|:----------|:----------------|
| Missing NSPrivacyTracking key | Parse PrivacyInfo.xcprivacy |
| NSPrivacyTracking = true but empty NSPrivacyTrackingDomains | Parse and cross-check keys |
| Known tracking SDK present but NSPrivacyTracking = false | Match SDK bundle IDs/frameworks against known tracker list |
| Tracking domains present but no ATT framework import | Check Mach-O imports for AppTrackingTransparency.framework |

---

### 1.5 Third-Party SDK Privacy Manifest and Signature Requirements

**Canonical URL:** https://developer.apple.com/support/third-party-SDK-requirements/

Apple maintains an official list of approximately 80+ commonly used SDKs that **must** include:
1. A `PrivacyInfo.xcprivacy` privacy manifest
2. A valid code signature (for binary/XCFramework distributions)

#### Notable SDKs on Apple's Required List

| Category | SDKs |
|:---------|:-----|
| **Networking** | Alamofire, AFNetworking, Abseil, BoringSSL/openssl_grpc, AppAuth |
| **Cross-Platform** | Capacitor, Cordova, Flutter (iOS engine), React Native |
| **Analytics/Ads** | Firebase (various sub-pods), GoogleSignIn, GoogleUtilities, FBAudienceNetwork |
| **Attribution** | AppsFlyer, Adjust, Branch, OneSignal, MoEngage |
| **UI/Utility** | Charts, RxSwift, SwiftyJSON, SVProgressHUD, Kingfisher, SDWebImage |

#### Detectable Violations for ReviewGuard

| Violation | Detection Method |
|:----------|:----------------|
| SDK from Apple's required list present without PrivacyInfo.xcprivacy | Scan embedded frameworks, match against Apple's list |
| SDK without code signature | Verify _CodeSignature directories in .framework bundles |

---

### 1.6 Privacy Nutrition Labels (Collected Data Types)

**Canonical URL:** https://developer.apple.com/app-store/app-privacy-details/

Apps must declare collected data types in `NSPrivacyCollectedDataTypes`. Each entry has:

| Field | Type | Description |
|:------|:-----|:------------|
| NSPrivacyCollectedDataType | String | Data type identifier |
| NSPrivacyCollectedDataTypeLinked | Boolean | Whether data is linked to user identity |
| NSPrivacyCollectedDataTypeTracking | Boolean | Whether data is used for tracking |
| NSPrivacyCollectedDataTypePurposes | Array of Strings | Declared purposes |

#### Complete Data Type Identifiers

| Category | Identifiers |
|:---------|:-----------|
| **Contact Info** | NSPrivacyCollectedDataTypeName, NSPrivacyCollectedDataTypeEmailAddress, NSPrivacyCollectedDataTypePhoneNumber, NSPrivacyCollectedDataTypePhysicalAddress, NSPrivacyCollectedDataTypeOtherContactInfo |
| **Health and Fitness** | NSPrivacyCollectedDataTypeHealth, NSPrivacyCollectedDataTypeFitness |
| **Financial** | NSPrivacyCollectedDataTypePaymentInfo, NSPrivacyCollectedDataTypeCreditInfo, NSPrivacyCollectedDataTypeOtherFinancialInfo |
| **Location** | NSPrivacyCollectedDataTypePreciseLocation, NSPrivacyCollectedDataTypeCoarseLocation |
| **Sensitive** | NSPrivacyCollectedDataTypeSensitiveInfo |
| **Contacts** | NSPrivacyCollectedDataTypeContacts |
| **User Content** | NSPrivacyCollectedDataTypeEmails, NSPrivacyCollectedDataTypeTextMessages, NSPrivacyCollectedDataTypePhotos, NSPrivacyCollectedDataTypeVideos, NSPrivacyCollectedDataTypeGameplayContent, NSPrivacyCollectedDataTypeCustomerSupport, NSPrivacyCollectedDataTypeOtherUserContent |
| **Browsing** | NSPrivacyCollectedDataTypeBrowsingHistory |
| **Search** | NSPrivacyCollectedDataTypeSearchHistory |
| **Identifiers** | NSPrivacyCollectedDataTypeUserID, NSPrivacyCollectedDataTypeDeviceID |
| **Purchases** | NSPrivacyCollectedDataTypePurchaseHistory |
| **Usage** | NSPrivacyCollectedDataTypeProductInteraction, NSPrivacyCollectedDataTypeAdvertisingData, NSPrivacyCollectedDataTypeOtherUsageData |
| **Diagnostics** | NSPrivacyCollectedDataTypeCrashData, NSPrivacyCollectedDataTypePerformanceData, NSPrivacyCollectedDataTypeOtherDiagnosticData |
| **Other** | NSPrivacyCollectedDataTypeAudioData, NSPrivacyCollectedDataTypeEnvironmentScanning |

#### Valid Purpose Identifiers

- NSPrivacyCollectedDataTypePurposeAppFunctionality
- NSPrivacyCollectedDataTypePurposeAnalytics
- NSPrivacyCollectedDataTypePurposeProductPersonalization
- NSPrivacyCollectedDataTypePurposeDeveloperAdvertisingOrMarketing
- NSPrivacyCollectedDataTypePurposeThirdPartyAdvertising
- NSPrivacyCollectedDataTypePurposeOther

---

## 2. Google / Android — Authoritative Sources

### 2.1 Google Play Developer Program Policies

**Canonical URL:** https://play.google.com/about/developer-content-policy/

The Google Play policies are organized into these major areas relevant to ReviewGuard:

| Policy Area | URL Path | Relevance |
|:------------|:---------|:----------|
| **User Data** | /privacy-security-deception/user-data/ | **CRITICAL** — Data safety, permissions, privacy policy |
| **Permissions** | /privacy-security-deception/permissions/ | **CRITICAL** — Dangerous permissions, least privilege |
| **Deceptive Behavior** | /privacy-security-deception/deceptive-behavior/ | HIGH — Misleading claims, impersonation |
| **Malware** | /privacy-security-deception/malware/ | HIGH — Riskware, hostile downloaders |
| **Store Listing** | /spam-minimum-functionality/store-listing/ | MEDIUM — Metadata accuracy |
| **Minimum Functionality** | /spam-minimum-functionality/functionality/ | MEDIUM — WebView wrappers |
| **Families** | /families/ | HIGH (if Kids) — COPPA compliance |

---

### 2.2 Target API Level (`targetSdkVersion`) Requirements

**Canonical URL:** https://developer.android.com/google/play/requirements/target-sdk

Google enforces a rolling `targetSdkVersion` requirement:

| Deadline | New Apps and Updates | Existing Apps (Discovery) |
|:---------|:---------------------|:--------------------------|
| **Aug 31, 2024** | API 34 (Android 14) | API 33 |
| **Aug 31, 2025** | API 35 (Android 15) | API 34 |
| **Aug 31, 2026** | API 36 (Android 16) | API 35 |

#### Detectable Violations for ReviewGuard

| Violation | Detection Method |
|:----------|:----------------|
| targetSdkVersion below current year minimum | Parse AndroidManifest.xml uses-sdk element |
| minSdkVersion too low for security features | Parse AndroidManifest.xml |

---

### 2.3 Android Dangerous Permissions — Complete Registry

**Canonical URL:** https://developer.android.com/reference/android/Manifest.permission

All permissions with `protectionLevel="dangerous"` require runtime user approval. Organized by permission group:

#### Location Group

| Permission | Description |
|:-----------|:------------|
| ACCESS_FINE_LOCATION | Precise GPS location |
| ACCESS_COARSE_LOCATION | Approximate network-based location |
| ACCESS_BACKGROUND_LOCATION | Location while app is backgrounded (requires extra step) |

#### Contacts Group

| Permission | Description |
|:-----------|:------------|
| READ_CONTACTS | Read user contacts |
| WRITE_CONTACTS | Modify/add contact data |
| GET_ACCOUNTS | List of accounts on device |

#### Camera Group

| Permission | Description |
|:-----------|:------------|
| CAMERA | Take photos / record video |

#### Microphone Group

| Permission | Description |
|:-----------|:------------|
| RECORD_AUDIO | Record audio through microphone |

#### Phone Group

| Permission | Description |
|:-----------|:------------|
| READ_PHONE_STATE | Phone number, network info, active call status |
| READ_PHONE_NUMBERS | Device phone numbers |
| CALL_PHONE | Initiate call without Dialer UI |
| ANSWER_PHONE_CALLS | Answer incoming calls programmatically |
| READ_CALL_LOG | Read call history |
| WRITE_CALL_LOG | Modify call history |
| ADD_VOICEMAIL | Add voicemails |
| USE_SIP | SIP internet calls |

#### SMS Group

| Permission | Description |
|:-----------|:------------|
| SEND_SMS | Send SMS messages |
| RECEIVE_SMS | Receive SMS messages |
| READ_SMS | Read stored SMS messages |
| RECEIVE_WAP_PUSH | Monitor WAP push messages |
| RECEIVE_MMS | Monitor MMS messages |

#### Calendar Group

| Permission | Description |
|:-----------|:------------|
| READ_CALENDAR | Read calendar events |
| WRITE_CALENDAR | Modify calendar events |

#### Storage / Media Group (Android 13+)

| Permission | Description |
|:-----------|:------------|
| READ_MEDIA_IMAGES | Access image files from shared storage |
| READ_MEDIA_VIDEO | Access video files from shared storage |
| READ_MEDIA_AUDIO | Access audio files from shared storage |
| READ_MEDIA_VISUAL_USER_SELECTED | Partial photo/video access (API 34+) |
| READ_EXTERNAL_STORAGE | Legacy broad storage access (deprecated) |
| WRITE_EXTERNAL_STORAGE | Legacy broad storage write (deprecated) |

#### Sensors Group

| Permission | Description |
|:-----------|:------------|
| BODY_SENSORS | Body sensor data (heart rate, etc.) |
| BODY_SENSORS_BACKGROUND | Body sensor data while backgrounded |

#### Nearby Devices Group (Android 12+)

| Permission | Description |
|:-----------|:------------|
| BLUETOOTH_SCAN | Discover nearby Bluetooth devices |
| BLUETOOTH_ADVERTISE | Advertise to nearby Bluetooth devices |
| BLUETOOTH_CONNECT | Connect to paired Bluetooth devices |
| NEARBY_WIFI_DEVICES | Discover/connect nearby Wi-Fi devices |

#### Notifications Group (Android 13+)

| Permission | Description |
|:-----------|:------------|
| POST_NOTIFICATIONS | Display notifications to user |

#### Special Permissions (Require Play Console Declaration)

| Permission | Restriction |
|:-----------|:------------|
| USE_FULL_SCREEN_INTENT | Must declare in Play Console; restricted to alarm/call apps (API 34+) |
| QUERY_ALL_PACKAGES | Restricted; requires policy justification |
| REQUEST_INSTALL_PACKAGES | Restricted; sideloading capability |
| SYSTEM_ALERT_WINDOW | Draw over other apps; heavily scrutinized |
| BIND_ACCESSIBILITY_SERVICE | Restricted to core accessibility apps only |
| ACCESS_USAGE_STATS | Requires special user grant |

---

### 2.4 Exported Component Security

**Canonical URL:** https://developer.android.com/topic/security/best-practices

#### Key Rules

1. **Explicit `android:exported` Declaration (API 31+):** Every activity, service, receiver, and provider with an intent-filter MUST explicitly declare `android:exported="true"` or `"false"`. Omitting it causes build/installation failures on Android 12+.

2. **Implicit Export via Intent Filters:** A component with any intent-filter is effectively exported (accessible to other apps).

3. **Permission Protection for Exported Components:** Exported components should be protected with `android:permission` (ideally `protectionLevel="signature"`) to restrict access to same-key apps.

#### Detectable Violations for ReviewGuard

| Violation | Detection Method | Severity |
|:----------|:----------------|:---------|
| Exported component with no permission protection | Parse AndroidManifest.xml: exported=true + no android:permission attribute | HIGH |
| Component with intent-filter but missing exported attribute | Parse manifest, check API level | MEDIUM |
| Exported provider with grantUriPermissions=true and no path restrictions | Parse provider element attributes | HIGH |
| Exported receiver without RECEIVER_NOT_EXPORTED flag (dynamic) | Static analysis of registerReceiver() calls | MEDIUM |
| Main launcher activity exported without restriction (expected, not a violation) | N/A — this is normal | INFO |

---

### 2.5 Data Safety Form — Complete Data Type Categories

**Canonical URL:** https://support.google.com/googleplay/android-developer/answer/10787469

Every app on Google Play must complete the Data Safety form declaring collection and sharing.

#### All 14 Data Categories and Their Types

| # | Category | Data Types |
|:--|:---------|:-----------|
| 1 | **Location** | Approximate location, Precise location |
| 2 | **Personal Info** | Name, Email address, User IDs, Address, Phone number, Race/ethnicity, Political/religious beliefs, Sexual orientation, Other personal info |
| 3 | **Financial Info** | User payment info, Purchase history, Credit score, Other financial info |
| 4 | **Health and Fitness** | Health info, Fitness info |
| 5 | **Messages** | Emails, SMS/MMS, Other in-app messages |
| 6 | **Photos and Videos** | Photos, Videos |
| 7 | **Audio** | Voice/sound recordings, Music files, Other audio files |
| 8 | **Files and Docs** | Files and documents |
| 9 | **Calendar** | Calendar events |
| 10 | **Contacts** | Contacts |
| 11 | **App Activity** | App interactions, In-app search history, Installed apps, Other user-generated content |
| 12 | **Web Browsing** | Web browsing history |
| 13 | **App Info and Performance** | Crash logs, Diagnostics, Other app performance data |
| 14 | **Device/Other IDs** | Device or other identifiers (IMEI, MAC, Android ID, Advertising ID) |

#### Declared Purposes (must specify for each collected/shared type)

1. App functionality
2. Analytics
3. Developer communications
4. Advertising or marketing
5. Fraud prevention, security, and compliance
6. Personalization
7. Account management

---

### 2.6 Store Listing, Deceptive Behavior and Malware Policies

**Canonical URL:** https://play.google.com/about/developer-content-policy/

#### Store Listing Policy

| Violation | Detection Method |
|:----------|:----------------|
| App title exceeds 30 character limit | Parse APK metadata |
| Package name impersonates another brand | Pattern matching against known packages |
| App claims impossible features | Not detectable statically |

#### Deceptive Behavior

| Violation | Detection Method |
|:----------|:----------------|
| Impersonating system UI/notifications | Detect system-style layout patterns (limited) |
| Hidden device settings changes | Detect Settings.System write calls |
| Stealth background execution | Detect undeclared foreground services, BOOT_COMPLETED receivers |

#### Malware / Riskware Flags

| Signal | Detection Method |
|:-------|:----------------|
| Request for RECEIVE_SMS + READ_SMS without core messaging purpose | Manifest permission analysis |
| BIND_DEVICE_ADMIN without enterprise justification | Manifest analysis |
| REQUEST_INSTALL_PACKAGES in non-store apps | Manifest analysis |
| Dynamic code loading (DexClassLoader, PathClassLoader) | Binary analysis of DEX files |

---

## 3. Rule Candidates for ReviewGuard Policy Engine

Based on this research, here are the concrete, implementable rule categories organized by priority and platform.

### iOS Rules (Highest Priority)

| Rule ID Pattern | Title | Source Guideline | Severity |
|:----------------|:------|:-----------------|:---------|
| PRIV-IOS-001 | Missing Privacy Manifest | Apple Privacy Manifest Requirement | CRITICAL |
| PRIV-IOS-002 | Undeclared Required Reason API | Apple Required Reason API | CRITICAL |
| PRIV-IOS-003 | Missing NSPrivacyTracking declaration | Apple ATT / Privacy Manifest | HIGH |
| PRIV-IOS-004 | Tracking enabled without tracking domains | Apple Privacy Manifest spec | HIGH |
| PRIV-IOS-005 | Known tracking SDK without ATT integration | Apple ATT Framework | HIGH |
| PRIV-IOS-006 | Missing purpose strings (NS*UsageDescription) | App Store Review 5.1.1(ii) | CRITICAL |
| PRIV-IOS-007 | Third-party SDK from Apple list without own privacy manifest | Apple SDK Requirements | HIGH |
| PRIV-IOS-008 | Empty NSPrivacyCollectedDataTypes with known data-collecting SDK | Apple Privacy Manifest | MEDIUM |
| PRIV-IOS-009 | Missing NSPrivacyPolicyURL in Info.plist | App Store Review 5.1.1(i) | HIGH |
| PRIV-IOS-010 | Invalid reason code for declared API category | Apple Required Reason API registry | CRITICAL |
| PRIV-IOS-011 | Privacy manifest malformed or unparseable | Apple Privacy Manifest spec | CRITICAL |
| PERF-IOS-001 | Use of known non-public/private API selectors | App Store Review 2.5.1 | CRITICAL |
| PERF-IOS-002 | Non-WebKit browser engine detected | App Store Review 2.5.6 | HIGH |

### Android Rules (Highest Priority)

| Rule ID Pattern | Title | Source Policy | Severity |
|:----------------|:------|:-------------|:---------|
| PRIV-AND-001 | Exported component without permission protection | Android Security Best Practices | HIGH |
| PRIV-AND-002 | targetSdkVersion below current Play requirement | Play Target API Policy | CRITICAL |
| PRIV-AND-003 | Dangerous permissions declared without prominent disclosure requirement | Play Permissions Policy | HIGH |
| PRIV-AND-004 | Legacy broad storage permissions on modern API target | Android Scoped Storage | MEDIUM |
| PRIV-AND-005 | Missing privacy policy URL in manifest/metadata | Play User Data Policy | HIGH |
| PRIV-AND-006 | QUERY_ALL_PACKAGES without policy justification | Play Restricted API Policy | HIGH |
| PRIV-AND-007 | REQUEST_INSTALL_PACKAGES in non-store context | Play Malware Policy | HIGH |
| PRIV-AND-008 | Exported ContentProvider with unrestricted grantUriPermissions | Android Security Best Practices | HIGH |
| PRIV-AND-009 | Sensitive permissions (SMS, CALL_LOG) in non-core-purpose app | Play Restricted Permissions | CRITICAL |
| PRIV-AND-010 | BIND_ACCESSIBILITY_SERVICE without accessibility-core purpose | Play Restricted API Policy | CRITICAL |
| PRIV-AND-011 | Debuggable flag enabled (android:debuggable=true) | Android Security Best Practices | HIGH |
| PRIV-AND-012 | allowBackup=true without encryption (data exfiltration risk) | Android Security Best Practices | MEDIUM |
| PRIV-AND-013 | Clear-text network traffic enabled (usesCleartextTraffic=true) | Android Network Security | MEDIUM |
| META-AND-001 | Missing uses-sdk element | Play Store Requirements | CRITICAL |
| META-AND-002 | minSdkVersion below platform security baseline | Android Security Best Practices | MEDIUM |

---

## Authoritative Source URLs (Quick Reference)

### Apple

| Document | URL |
|:---------|:----|
| App Store Review Guidelines | https://developer.apple.com/app-store/review/guidelines/ |
| Privacy Manifest Files | https://developer.apple.com/documentation/bundleresources/privacy_manifest_files |
| Describing Use of Required Reason API | https://developer.apple.com/documentation/bundleresources/privacy_manifest_files/describing_use_of_required_reason_api |
| App Tracking Transparency | https://developer.apple.com/documentation/apptrackingtransparency |
| Third-Party SDK Requirements | https://developer.apple.com/support/third-party-SDK-requirements/ |
| App Privacy Details | https://developer.apple.com/app-store/app-privacy-details/ |
| Human Interface Guidelines | https://developer.apple.com/design/human-interface-guidelines/ |

### Google / Android

| Document | URL |
|:---------|:----|
| Developer Program Policies | https://play.google.com/about/developer-content-policy/ |
| Target API Level Requirements | https://developer.android.com/google/play/requirements/target-sdk |
| Permissions Reference | https://developer.android.com/reference/android/Manifest.permission |
| Data Safety Form Guide | https://support.google.com/googleplay/android-developer/answer/10787469 |
| Security Best Practices | https://developer.android.com/topic/security/best-practices |
| Play SDK Index | https://play.google.com/sdks |
| Network Security Config | https://developer.android.com/privacy-and-security/security-config |
