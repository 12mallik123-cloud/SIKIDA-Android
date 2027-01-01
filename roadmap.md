# SIKIDA V3 Roadmap

## Delivered on the feature branch
- [x] Create a dedicated feature branch; preserve `main`.
- [x] Document the evidence-first security architecture and engine boundaries.
- [x] Add native Android APK selection through the Storage Access Framework.
- [x] Calculate SHA-256 locally with a 50 MiB ceiling; do not upload the selected file.
- [x] Add an isolated Androguard 4.1.4 static APK metadata API with bearer-token auth, upload limits, temporary-file cleanup, non-root Docker configuration, and loopback-only Compose binding.
- [x] Add backend validation/authentication tests and CI workflow definitions.
- [x] Add a five-screen SIKIDA V3 design file in Figma and a separate Lovable UI draft.

## Next engineering gates
- [ ] Confirm Android Gradle build succeeds on the feature branch.
- [ ] Confirm Androguard dependency installation and the backend test suite succeed in GitHub Actions.
- [ ] Run the service against a benign APK fixture and inspect the normalized API result.
- [ ] Provision a trusted HTTPS endpoint before any native upload integration.
- [ ] Design a secure client-authentication flow; never embed the backend bearer token in the Android APK.
- [ ] Add a clear consent screen that states upload destination, purpose, retention, and deletion.
- [ ] Connect the native APK selection flow to the authenticated API and render returned evidence.
- [ ] Add curated YARA-X rules after the Androguard path is validated.
- [ ] Add MobSF behind a separate, private adapter after resource and licensing review.
- [ ] Evaluate APKiD only after reviewing the intended distribution license.
- [ ] Add NVIDIA retrieval-backed explanations only after deterministic findings exist; keep AI out of the verdict path.
- [ ] Validate UI on a physical Android device and close accessibility / error-state gaps.
- [ ] Perform independent security testing before public release.

## Release rule
No claim of malware detection, device protection, or “clean” status is allowed until the relevant engine has actually run and evidence has been validated.