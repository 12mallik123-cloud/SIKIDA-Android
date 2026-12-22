# Security Policy

Security fixes target the latest maintained version. Debug and preview builds are not production releases.

Do not post exploitable details publicly. Use GitHub private vulnerability reporting if enabled. Do not include personal data or private APKs in reports.

Relevant issues include unsafe APK parsing, temporary-file handling, unintended network transmission, consent bypass, local data exposure, signing/release workflow compromise, and dependency vulnerabilities.

Release APKs must be built by the tagged workflow, signed using protected secrets, verified with Android apksigner, and distributed with a SHA-256 checksum. Never commit signing keys or passwords.
