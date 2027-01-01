# SIKIDA V3 Roadmap

## Product direction
SIKIDA is a single-user Android security utility. The release architecture is local-first and offline-capable:
- APK selection, hashing, metadata extraction, and report generation should happen on the device.
- APK files, hashes, scan results, and device inventory must not be uploaded to a cloud service by default.
- No Supabase project, cloud authentication, account system, or remote analysis gateway is required.
- Any optional development service must run locally under the user's control and must not be required by the shipped APK.

## Delivered on the feature branch
- [x] Create a dedicated feature branch; preserve `main`.
- [x] Document the evidence-first security architecture and engine boundaries.
- [x] Add native Android APK selection through the Storage Access Framework.
- [x] Calculate SHA-256 locally with a 50 MiB ceiling; do not upload the selected file.
- [x] Add an isolated Androguard 4.1.4 static APK metadata API for development/testing, with bearer-token auth, upload limits, temporary-file cleanup, non-root Docker configuration, and loopback-only Compose binding. This API is not part of the release app's cloud architecture.
- [x] Add backend validation/authentication tests and CI workflow definitions.
- [x] Add a five-screen SIKIDA V3 design file in Figma and a separate Lovable UI draft.
- [x] Remove the unused Supabase Edge Function, Supabase configuration, deployment guide, and related CI workflow.

## Next engineering gates
- [ ] Implement on-device APK metadata extraction so the release app does not need a server.
- [ ] Display extracted package details, SDK levels, permissions, components, and SHA-256 in the Android UI.
- [ ] Add local scan history and locally stored reports with clear delete controls.
- [ ] Add curated offline detection rules only after validating their provenance, license, and false-positive behavior.
- [ ] Evaluate an on-device YARA-compatible approach or a strictly optional local analysis helper; do not introduce cloud dependencies.
- [ ] Add MobSF only as an optional local development tool after resource and licensing review; it must not be required by the APK.
- [ ] Evaluate APKiD only after reviewing the intended distribution license.
- [ ] Add explanations for deterministic findings; any AI explanation must be optional and must never determine the security verdict.
- [ ] Validate UI on a physical Android device and close accessibility / error-state gaps.
- [ ] Perform independent security testing before public release.

## Privacy and release rules
- No network permission or network request should be added unless a documented feature strictly requires it.
- No APK, scan result, or inventory data leaves the device without a clear, per-action user choice.
- Never embed API keys, bearer tokens, or other service secrets in the APK.
- No claim of malware detection, device protection, or “clean” status is allowed until the relevant detection engine has actually run and its evidence and error cases have been validated.
