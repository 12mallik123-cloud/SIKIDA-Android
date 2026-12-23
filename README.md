# SIKIDA Android

SIKIDA is a local-first Android security review utility. It inspects selected device protections, optionally reviews visible installed-app permission signals, and statically inspects APK files without installing or executing them.

## Current version 0.6.0

- versionCode: 8
- Minimum Android: API 26
- Target Android: API 36
- Compile SDK: API 37
- Java: 17
- Debug package: `com.sikida.security.debug`
- Release package: `com.sikida.security`

## Product features

- Local device security checks for screen lock and Android security patch date.
- Core device checks remain available without app-inventory consent.
- Optional installed-app library with real Android app icons, package names, search, and filters for all / user / review-priority apps.
- App detail actions: launch an app or open its Android app settings where available.
- Selected granted permission review with transparent, explainable priority scoring.
- SIKIDA offline expert advisor: deterministic, rule-based recommendations derived from local scan signals. It runs without internet and is not a generative AI or trained machine-learning model.
- APK static analysis for metadata, permissions, signing certificates, APK signature verification, manifest attack surface, DEX structure, and selected API-reference indicators.
- Optional CIRCL known-file hash lookup after separate confirmation; only the SHA-256 of the last reviewed APK or shared file is sent, never file bytes.
- Local scan history with bounded retention.
- Optional Android WorkManager daily review; Android may delay the run.
- User-enabled Ultra Defense event watch: records Android-reported app install, update and removal events; Bluetooth radio state, profile connection, pairing-request and completed-pairing events; local review history and optional notifications.
- Network telemetry for transport type, Android-validated connectivity, captive portal, metered state and VPN transport while the SIKIDA screen is active.
- Share-to-SIKIDA intake for a single shared file or link. APK files use the APK analyzer; other files receive bounded SHA-256 and file-signature checks (up to 128 MB); links receive an offline URL-shape review.

## Online and offline behavior

The dashboard shows the current transport and whether Android reports a validated internet connection while SIKIDA is open. Device checks, app permission review, APK analysis, shared-file checks, shared-link URL-shape checks, history, and the offline expert advisor work without internet. Only the optional CIRCL hash lookup requires internet.

The scheduled feature is periodic background work, not continuous real-time monitoring. Android battery management, Doze, force-stop behavior, manufacturer policies, reboot state, and system scheduling can delay or stop background work. SIKIDA does not claim guaranteed 24/7 execution or real-time antivirus protection.

## Limitations

SIKIDA is not a full antivirus engine and does not provide a malware verdict. Ultra Defense is a selected event watch, not a guaranteed always-running protection service. It does not block app installations, read Bluetooth file-transfer payloads, automatically enable Bluetooth, or inspect other apps' private data. Network telemetry is connection metadata, not packet inspection; SIKIDA does not read HTTPS page content. Shared-file checks are bounded signature and marker checks, not recursive archive extraction or full antivirus scanning. Link review checks URL shape only and does not open URLs, resolve domains, or query live reputation. It does not execute APKs, perform dynamic behavior analysis, intercept traffic, or repair system vulnerabilities. Android may limit which installed apps are visible. A valid APK signature proves integrity under a signing key, not publisher identity or benign behavior. Permission and DEX indicators are review signals, not proof of malware.

## Build

Install JDK 17, Android SDK Platform 37 / Build Tools 37.0.0, and Gradle 9.6.0.

```bash
gradle --no-daemon clean testDebugUnitTest assembleDebug assembleRelease
```

Debug APK: `app/build/outputs/apk/debug/app-debug.apk`. Local Release builds are unsigned unless signing environment variables are configured.

## Release signing

Create a dedicated production release keystore and keep secure offline backups. Never commit the key or passwords. Set `SIKIDA_RELEASE_STORE_FILE`, `SIKIDA_RELEASE_STORE_PASSWORD`, `SIKIDA_RELEASE_KEY_ALIAS`, and `SIKIDA_RELEASE_KEY_PASSWORD`, then run `gradle verifyReleaseSigning assembleRelease`.

For tagged GitHub releases configure Actions secrets: `SIKIDA_RELEASE_KEYSTORE_BASE64`, `SIKIDA_RELEASE_STORE_PASSWORD`, `SIKIDA_RELEASE_KEY_ALIAS`, and `SIKIDA_RELEASE_KEY_PASSWORD`. Restrict tag creation and protect secrets.

## Google Play

`QUERY_ALL_PACKAGES` supports the optional installed-app library/review feature. Google Play restricts broad package visibility and may require a declaration and policy review; approval is not guaranteed. Publish the privacy notice at a stable public URL and complete accurate Data safety declarations before distribution. See [PRIVACY.md](PRIVACY.md) and [RELEASE_CHECKLIST.md](RELEASE_CHECKLIST.md).
