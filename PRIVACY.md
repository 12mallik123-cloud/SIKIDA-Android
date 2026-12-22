# SIKIDA Privacy Notice

Last updated: 2026-12-22

SIKIDA is designed to process security review data locally. It requires no account and has no SIKIDA cloud backend.

## Local processing

After explicit consent, SIKIDA reads package names and selected granted permissions for apps Android makes visible. This inventory is processed on-device and is not uploaded. Device checks may read Android version, security patch date, device model/manufacturer, and secure-screen-lock state.

When a user selects an APK through Android's document picker, SIKIDA temporarily copies it to private cache to calculate SHA-256 and inspect package metadata, manifest declarations, signer information, DEX structure, and selected API-reference strings. It does not install or execute the file. The temporary copy is deleted after analysis. A hash and summary may be stored in local scan history.

Local history stores bounded scan summaries and APK hashes (up to 100 records). Users can clear history in-app. Normal Android app-data removal on uninstall removes this private history.

## Optional online lookup

Only after separate confirmation, SIKIDA sends the APK SHA-256 digest over HTTPS to CIRCL hashlookup at hashlookup.circl.lu. APK bytes and installed-app inventory are not sent. CIRCL and network infrastructure may receive the query and ordinary connection metadata such as IP address. CIRCL records are known-file context, not malware verdicts.

## Background scans

If enabled, Android WorkManager periodically performs the same local permission review. Android may delay execution. No app inventory is uploaded. Revoking consent disables scheduled scans.

## Permissions

- `QUERY_ALL_PACKAGES`: supports optional installed-app inventory; platform and store visibility restrictions apply.
- `POST_NOTIFICATIONS`: optional local scan alerts.
- `INTERNET`: optional user-confirmed CIRCL lookup.

## User choices and limitations

Installed-app review is optional and can be declined or revoked. APK analysis remains available without inventory consent. Every online lookup requires separate confirmation. Local history can be cleared. SIKIDA does not inspect other apps' private data, execute APKs, detect all malware, or guarantee device security. Permission and static-code indicators are heuristics.

## Contact

A monitored support/privacy contact has not yet been configured. Add one before public distribution.
