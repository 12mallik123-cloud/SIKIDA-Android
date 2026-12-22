# SIKIDA release checklist

- [ ] Review exact commit and diff.
- [ ] Run unit tests and debug/release builds.
- [ ] Physically test install/upgrade, valid/invalid/corrupt APKs, history, consent grant/revoke, scheduled worker, offline mode, and CIRCL opt-in on Android devices.
- [ ] Confirm installed-app inventory disclosure and package visibility declarations.
- [ ] Create and securely back up production signing keystore. Never commit it.
- [ ] Configure the four signing secrets and base64 keystore secret in GitHub Actions.
- [ ] Verify signed APK and checksum for exact tag.
- [ ] Publish privacy policy at a stable public URL and configure monitored support contact.
- [ ] Complete Google Play Data safety, app access, target API, package visibility and content declarations.
- [ ] Review final APK on a clean device and retain secure key backups.

CI success is not a substitute for physical-device QA, policy approval, or independent security review.
