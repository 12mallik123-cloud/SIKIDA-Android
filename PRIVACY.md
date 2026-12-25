# SIKIDA Privacy Notice

Last updated: 2026-12-23

SIKIDA is designed to process security review information locally. It requires no account and has no SIKIDA cloud backend.

## Local processing

After explicit consent, SIKIDA reads package names, display labels, app icons, and selected granted permissions for apps Android makes visible. The catalogue is displayed locally and is not uploaded. App icons are loaded from Android's package manager for display and are not sent to a remote service.

Device checks may read Android version, security patch date, device model/manufacturer, and secure-screen-lock state.

When a user selects or shares an APK through Android, SIKIDA temporarily copies it to private cache to calculate SHA-256 and inspect package metadata, manifest declarations, signer information, DEX structure, and selected API-reference strings. It does not install or execute the file. The temporary copy is deleted after analysis.

For other files shared with SIKIDA, it streams the file locally (maximum 128 MB), calculates SHA-256, identifies common file signatures, and checks a bounded prefix for selected markers in formats such as PDF and SVG. It does not render, execute, or extract archives. It does not upload file bytes. A summary, filename, and SHA-256 may be stored in local scan history.

For shared links, SIKIDA parses the URL structure locally and may flag characteristics such as HTTP, URL shorteners, IP-literal hosts, user-info, or punycode. It does not open the URL, resolve DNS, follow redirects, or query live domain reputation. Link history stores the host and review signals, not the complete URL path or query.

When Ultra Defense is enabled, SIKIDA may record app install, update, and removal events while its screen is active and only while app-inventory consent is active. It may also record Bluetooth radio state changes, Bluetooth profile connection changes, incoming pairing requests, and completed Bluetooth pairings when Android delivers those broadcasts. Event summaries and review signals stay in local history. SIKIDA does not read Bluetooth file-transfer content, and does not accept or reject pairing requests for the user.

While the SIKIDA screen is open, network metadata may include transport type, Android-validated connectivity, captive portal status, metered state, and whether Android reports a VPN transport. SIKIDA does not inspect packets or read HTTPS page content.

Local history stores bounded scan summaries and relevant file hashes (up to 100 records). Users can clear history in-app. Normal Android app-data removal on uninstall removes this private history.

## Offline expert advisor

The SIKIDA advisor uses explainable, deterministic rules against locally collected permission and device signals. It works offline. It is not a hosted generative AI service or a trained ML model. No app list or scan data is sent to an AI service.

## Optional online lookup

Only after separate user confirmation, SIKIDA sends the SHA-256 digest of the last reviewed APK or shared file over HTTPS to CIRCL hashlookup at hashlookup.circl.lu. APK bytes, app icons, and installed-app inventory are not sent. CIRCL and network infrastructure may receive the query and ordinary connection metadata such as IP address. CIRCL records are known-file context, not malware verdicts.

## Background scans

If enabled, Android WorkManager periodically performs the same local permission review. Android may delay or defer execution, including because of battery management, Doze, force-stop or manufacturer behavior. This is not continuous real-time monitoring. No app inventory is uploaded. Revoking consent disables scheduled scans.

## Permissions

- `QUERY_ALL_PACKAGES`: supports the optional installed-app library and permission review; platform and store visibility restrictions apply.
- `POST_NOTIFICATIONS`: optional local scan alerts.
- `INTERNET`: optional user-confirmed CIRCL lookup.
- `ACCESS_NETWORK_STATE`: displays connection metadata locally; it does not read network traffic.
- `BLUETOOTH_CONNECT`: required by Android for selected Bluetooth connection and pairing broadcasts on Android 12 and later. SIKIDA does not scan nearby devices or read transfer contents.

## User choices and limitations

Device-level checks for screen lock and Android patch date remain available without installed-app consent. Installed-app review is optional and can be declined or revoked. APK analysis remains available without inventory consent. Every online lookup requires separate confirmation. Local history can be cleared. SIKIDA does not inspect other apps' private data, execute APKs or shared files, block app installation, inspect Bluetooth transfer payloads, read HTTPS content, detect all malware, or guarantee device security. Ultra Defense is a selected event watch and not guaranteed 24/7 monitoring. Package install/remove observation is active only while SIKIDA is open; periodic WorkManager review is best-effort. Shared-file and URL checks are static heuristics, not malware verdicts.

## Contact

A monitored support/privacy contact has not yet been configured. Add one before public distribution.
