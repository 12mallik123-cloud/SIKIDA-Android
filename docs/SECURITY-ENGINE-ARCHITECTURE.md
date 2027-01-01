# SIKIDA V3 — Security Engine Architecture

**Status:** Phase 1 implementation is in progress. The Androguard service MVP and native local APK hashing flow have been committed; the Android-to-service upload connection is deliberately not enabled yet.
**Scope:** Native Android client + isolated analysis services + evidence-first UI.
**Non-goal:** Do not present the current prototype as a real malware scanner or claim protection that has not been implemented and tested.

## 1. Current baseline

The native repository is a Java Android application (com.sikida.security, minSdk 26, targetSdk 35). The current activity builds a programmatic UI and performs a limited set of on-device checks, such as screen-lock state, Android patch information, and visible installed-app / permission metadata.

These checks are useful device-posture signals, but they are not a complete malware-detection engine. Android sandboxing prevents an ordinary app from inspecting other apps' private data. A permission or heuristic signal must never be treated as proof of malware.

The separate Lovable project is a web-based design prototype. Its inventory, scores, and scan events are sample data; it is not the native Android app and it does not run the Android analysis engines. The Lovable UI refresh is in a separate draft and has not yet been accepted.

## 2. Current implementation status

- Native Android can select an APK through Android's Storage Access Framework and calculate SHA-256 locally. It enforces a 50 MiB limit and checks for a ZIP/APK signature. It does not upload the file.
- `backend/androscan` contains a pinned Androguard 4.1.4 service, an authenticated `POST /v1/analyze/apk` endpoint, ZIP metadata limits, a temporary per-request file, a non-root Docker image, and loopback-only Compose defaults.
- Androguard currently returns static manifest / DEX metadata and informational permission observations. The response is explicitly `metadata_only` / `not_assessed`; it is not a malware verdict.
- The service has not yet been deployed to a trusted HTTPS host, and the native app does not contain a backend URL or a long-lived API secret. Do not put the service bearer token in the APK. The upload path remains disabled pending a secure client-authentication design and explicit user-consent UI.
- CI workflows have been added for the backend test suite and Android APK build on the feature branch; their run results must be checked before claiming a passing build.

## 3. Recommended engine stack

| Layer | Project | Responsibility | Initial deployment |
|---|---|---|---|
| APK / DEX parsing | Androguard | Parse package metadata, permissions, DEX, strings, classes, methods, and cross-references | Python worker / backend |
| Signature matching | YARA-X | Match trusted, versioned rules against extracted APK artifacts and selected byte content | Analysis worker |
| Full mobile analysis | MobSF | Orchestrate deeper Android static analysis and expose structured reports/API | Isolated private service |
| Packer / obfuscation signals | APKiD (optional) | Identify packers, protectors, obfuscation and unusual build characteristics | Optional worker after license review |
| AI explanation | NVIDIA NeMo / Nemotron through supported inference stack | Explain findings with citations to trusted security documentation | Optional server-side service; never the verdict engine |

### Why this division matters

- Androguard is the structured parser and evidence collector, not a verdict on its own.
- YARA-X is a rules engine. Only curated, reviewed rules should be shipped; a match is a signal whose context and false-positive rate must be assessed.
- MobSF provides a broader mobile-analysis workflow. Keep it isolated from the public Android app and expose only a narrow authenticated API.
- APKiD should remain optional until its dual licensing terms have been checked for the intended distribution model.
- NVIDIA models may summarize and explain evidence or retrieve relevant Android/CVE documentation. They must not invent findings, change severity, or declare a file malicious without deterministic engine evidence.

## 4. Target architecture

```text
Native Android app
  ├─ Device posture checks (local, permission-bounded)
  ├─ Installed-app metadata (Android package visibility rules)
  ├─ SHA-256 for a user-selected APK
  ├─ Consent screen before any upload
  └─ Evidence report viewer
          |
          | authenticated HTTPS; explicit user action for upload
          v
Analysis API / job queue
  ├─ file size/type validation; SHA-256; rate limits
  ├─ isolated per-job workspace
  ├─ Androguard extraction
  ├─ YARA-X curated rule scan
  ├─ MobSF static analysis adapter
  ├─ optional APKiD adapter
  └─ normalized evidence report
          |
          +--> report storage with short retention / deletion controls
          |
          +--> optional NVIDIA retrieval-backed explanation
               (explain evidence; no malware verdict authority)
```

Dynamic analysis should be a separate later phase using disposable, resettable Android emulators in a sandbox. Do not execute untrusted APKs on the user's phone as part of the default flow.

## 5. Normalized finding contract

All engines should map their outputs into one stable schema. Preserve raw engine references where safe; never reduce a report to a single unexplained score.

Example:

```json
{
  "schema_version": "1.0",
  "artifact": {
    "sha256": "<64-hex-digest>",
    "file_name": "sample.apk",
    "size_bytes": 123456
  },
  "analysis": {
    "job_id": "<opaque-id>",
    "status": "completed",
    "started_at": "<ISO-8601>",
    "completed_at": "<ISO-8601>"
  },
  "engines": [
    { "name": "androguard", "version": "<pinned-version>", "status": "completed" }
  ],
  "findings": [
    {
      "id": "<stable-finding-id>",
      "engine": "yara-x",
      "rule_id": "<rule-name>",
      "severity": "review",
      "confidence": "medium",
      "title": "<plain-language-title>",
      "evidence": ["<specific-observation>"],
      "limitations": ["A rule match is not proof of malicious behavior."]
    }
  ],
  "overall_assessment": "needs_review"
}
```

Allowed top-level assessment states should include at least: not_scanned, analysis_incomplete, no_known_indicators, needs_review, and confirmed_malicious. Reserve confirmed_malicious for a carefully defined, evidence-backed policy with human-review/validated intelligence requirements. Never translate “no known indicators” into “safe”.

## 6. API and privacy requirements

- The Android app works locally by default. Hash calculation and supported metadata checks do not require upload. The current native implementation calculates a local SHA-256 only.
- Uploading an APK requires a clear, separate consent step that names the destination service, purpose, retention period, and deletion path. This consent UI and native upload path are not implemented yet.
- Reject unsupported file types, oversized files, malformed ZIP/APK containers, archive bombs, and suspicious path traversal entries.
- Store submissions in private, non-executable storage. Never serve uploaded APKs back as active content.
- Run analyzers as non-root workers with CPU, memory, disk, and wall-clock limits, no unnecessary outbound network access, and a disposable workspace per job.
- Do not expose MobSF's administrative interface or raw engine endpoints to the public internet. Put a narrow authenticated API in front of them.
- Use opaque job IDs, authorization checks on every report read, rate limiting, request-size limits, and audit logs without recording secrets.
- Set a short default retention period and support deletion of both the sample and its derived report.
- Never silently upload installed apps, contacts, files, identifiers, or device inventories.
- Do not add background surveillance, accessibility-service monitoring, or automatic removal/quarantine without a separate permission and product review.
- Pin dependency and rule versions; record engine versions and rule-set hashes in every report.

## 7. UI / UX contract

Keep the existing SIKIDA graphite + lime identity and build the native app around these screens:

1. **Overview:** actual local-device check status; no fabricated protection score. Show “Not scanned” until checks genuinely run.
2. **Scan:** clearly separate local checks, APK static analysis, and optional URL checks. Show whether each engine is available, not configured, unreachable, or running.
3. **Apps:** use real Android package metadata only when the native permission/access path is active. Label limitations and explain that a permission is a review signal, not malware proof.
4. **Reports:** display SHA-256, engine + version, rule IDs, evidence, severity, confidence, timestamps, and limitations. An empty state is preferable to sample detections.
5. **Engines & privacy:** list integration state and version for Androguard, YARA-X, MobSF, optional APKiD, and optional NVIDIA explanation service. Include data-upload consent and deletion controls.

Use consistent visible states: **Available**, **Not configured**, **Unreachable**, **Running**, **Completed**, and **Demo**. The UI must never display **Protected**, **Clean**, or a percentage score unless the underlying methodology truly supports that statement.

## 8. NVIDIA AI role

The AI layer is optional and should be added only after deterministic scanning is operational.

Recommended use cases:
- Retrieve relevant Android platform guidance, CVE advisories, engine documentation, and the exact rule explanation behind a finding.
- Convert technical evidence into concise user-facing explanations, while citing the source and preserving the original evidence.
- Summarize a report and list safe next steps without changing the engine output.

Explicitly prohibit:
- LLM-only malware classification.
- Invented package behavior, permissions, CVEs, or rule matches.
- Automatic deletion, quarantine, network blocking, or configuration changes.
- Sending private APKs or user data to an AI provider without explicit consent.

Use NVIDIA NeMo Retriever / Nemotron retrieval recipes for the retrieval and explanation workflow where appropriate, and NVIDIA NIM only if a supported inference endpoint is actually deployed. Confirm GPU/server capacity, model licensing, data processing terms, and per-request cost before enabling the service.

## 9. License and distribution review

Before bundling or redistributing any engine, pin a release and review the exact license files and dependency licenses for that release.

- **Androguard:** Apache-2.0.
- **YARA-X:** BSD-3-Clause.
- **MobSF:** GPL-3.0-only in the reviewed project metadata. Running it as a separate service is an architectural option, not a substitute for legal review; assess any code linking, modifications, distribution, and network-use obligations.
- **APKiD:** dual GPL/commercial licensing; obtain the appropriate commercial terms before using it in a closed-source distributed product.

This document is engineering guidance, not legal advice.

## 10. Delivery phases

### Phase 0 — Guardrails and UI
- Keep the native Java app buildable.
- Establish the evidence schema, truthful status model, and privacy contract.
- Implement the five-screen native UI and empty/loading/error states.
- Preserve the current branch and signed release path.

### Phase 1 — Local APK metadata
- Add user-selected APK input through Android's Storage Access Framework.
- Calculate SHA-256 locally.
- Extract only safe local metadata where feasible.
- Show a clear “metadata only / not malware verdict” result.

### Phase 2 — Backend proof of concept
- Deploy an isolated analysis API and worker.
- Integrate Androguard, then YARA-X with a small reviewed ruleset.
- Add MobSF behind the private adapter.
- Validate with benign test APKs and curated safe test fixtures; do not use live malware samples on production systems.

### Phase 3 — Trust and hardening
- Implement upload consent, retention/deletion, auth, rate limits, sandbox resource limits, and dependency scanning.
- Add regression tests for malformed archives, oversized input, parser failure, timeout, unavailable engine, and false-positive handling.

### Phase 4 — Optional intelligence and dynamic analysis
- Add isolated emulator-based dynamic analysis only after sandbox controls are tested.
- Add NVIDIA retrieval-backed explanations with source citations; keep the model outside the verdict path.
- Run an independent security review before public release.

## 11. Acceptance criteria

- Every result is traceable to artifact hash, engine, engine version, rule/version, evidence, and timestamp.
- Missing or unreachable engines are shown as missing/unreachable, never silently treated as passing.
- A permission or heuristic alone never produces a confirmed-malicious verdict.
- Upload requires explicit, informed consent and can be canceled.
- Uploaded samples and reports can be deleted and expire according to a documented retention policy.
- All five UI screens work at narrow Android widths, support system font scaling, accessible contrast, TalkBack labels, and reduced motion.
- Existing build workflow remains intact and a release APK is produced and tested on a physical Android device before claiming completion.