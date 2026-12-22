# SIKIDA Android

Local-first Android security review utility. It reviews selected device settings, optional visible app permission grants, and APK static metadata without installing or executing selected APKs.

## Version 0.4.0

- versionCode 6; minSdk 26; targetSdk 36; compileSdk 37; Java 17.
- Debug package: `com.sikida.security.debug`; release package: `com.sikida.security`.

## Features

- Local screen-lock and security-patch checks.
- Optional installed-app inventory after explicit consent.
- Permission review prioritization (not malware probability).
- APK metadata, manifest, signer, signature, DEX structure and selected API-reference review.
- Optional CIRCL hashlookup after separate confirmation; sends only SHA-256, never APK bytes.
- Local bounded scan history and optional WorkManager review.

## Limitations

SIKIDA is not an antivirus and does not provide a malware verdict. It does not execute APKs, inspect other apps' private data, perform dynamic analysis, or repair vulnerabilities. Android may limit app visibility. A valid signature proves integrity under a key, not publisher identity or benign behavior. CIRCL is known-file context, not a malware verdict.

## Build

Install JDK 17, Android SDK Platform 37 / Build Tools 37.0.0 and Gradle 9.6.0.

```bash
gradle --no-daemon clean testDebugUnitTest assembleDebug assembleRelease
```

Debug APK: `app/build/outputs/apk/debug/app-debug.apk`. Local release builds are unsigned unless signing environment variables are configured.

## Release signing

Create a dedicated release keystore and keep secure offline backups. Never commit it or its passwords. Set `SIKIDA_RELEASE_STORE_FILE`, `SIKIDA_RELEASE_STORE_PASSWORD`, `SIKIDA_RELEASE_KEY_ALIAS`, and `SIKIDA_RELEASE_KEY_PASSWORD`, then run `gradle verifyReleaseSigning assembleRelease`.

For tagged GitHub releases configure Actions secrets: `SIKIDA_RELEASE_KEYSTORE_BASE64`, `SIKIDA_RELEASE_STORE_PASSWORD`, `SIKIDA_RELEASE_KEY_ALIAS`, and `SIKIDA_RELEASE_KEY_PASSWORD`. Restrict tag creation and protect secrets.

## Google Play

`QUERY_ALL_PACKAGES` supports optional installed-app inventory. Google Play restricts broad package visibility and may require a declaration and review; approval is not guaranteed. Publish a privacy policy and complete accurate Data safety declarations before distribution. See [PRIVACY.md](PRIVACY.md) and [RELEASE_CHECKLIST.md](RELEASE_CHECKLIST.md).
