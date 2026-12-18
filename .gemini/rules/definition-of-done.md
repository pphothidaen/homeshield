---
trigger: always_on
---

# Definition of Done (DoD) Rule

Never declare a task, feature, or release as "Done" or "Completed" until **all** of the following criteria are verified:

1. **CI/CD Passes Completely:** All CI/CD pipelines (build, test, lint) succeed, and GitHub Code Scanning has `0` open alerts (verified via `.agents/scripts/check_code_scanning.sh`).
2. **All Related Files & Docs Updated (Source of Truth):** Version files, `CHANGELOG.md`, configs, and related documentation are updated to match the actual implementation (**source of truth**) and committed (clean working tree).
3. **Version Tagged:** The release version tag (`vX.Y.Z`) is created and pushed.
4. **Production Deployed & Verified:** Deployment to production succeeds and is verified to be operating normally.

This DoD checklist is the **mandatory standard workflow** for every task and release. If any criterion is pending or failed, explicitly report the current status and remaining blockers instead of declaring completion.
