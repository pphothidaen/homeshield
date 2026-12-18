---
trigger: always_on
---

# Definition of Done (DoD) Rule

Never declare a task, feature, or release as "Done" or "Completed" until **all** of the following criteria are verified:

1. **CI/CD Passes Completely:** All CI/CD pipelines (build, test, lint) succeed.
2. **All Related Files Updated:** Version files, `CHANGELOG.md`, configs, and related documentation are up to date and committed.
3. **Version Tagged:** The release version tag (`vX.Y.Z`) is created and pushed.
4. **Production Deployed & Verified:** Deployment to production succeeds and is verified to be operating normally.

If any criterion is pending or failed, explicitly report the current status and remaining blockers instead of declaring completion.
