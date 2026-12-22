# SIKIDA 0.5.0 release checklist

- [ ] Review exact commit and diff.
- [ ] Run unit tests and debug/release builds.
- [ ] Physically test consent grant and revoke, including revocation while a scan or app catalogue is loading.
- [ ] Check app names, launcher icons, search, ALL / USER / REVIEW filters, app launch and app-settings actions.
- [ ] Test local scans, APK analysis, history and offline expert insights with internet disabled.
- [ ] Test online/offline badge transitions and CIRCL lookup opt-in.
- [ ] Test scheduled work after reboot and during idle/battery saver; confirm the exact schedule is best-effort, not continuous.
- [ ] Test valid, invalid and corrupt APK files and memory behaviour on lower-RAM devices.
- [ ] Confirm installed-app inventory disclosure and package visibility declaration.
- [ ] Create and securely back up production signing keystore. Never commit it.
- [ ] Configure the four signing secrets and base64 keystore secret in GitHub Actions.
- [ ] Verify signed APK and checksum for the exact tag.
- [ ] Publish privacy notice at a stable public URL and configure monitored support contact.
- [ ] Complete Google Play Data safety, app access, target API, package visibility and content declarations.
- [ ] Review final APK on a clean device and retain secure key backups.

CI success is not a substitute for physical-device QA, policy approval, or independent security review.
