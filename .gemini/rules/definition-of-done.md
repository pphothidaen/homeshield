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

## Required execution for every task

DoD is an execution requirement, not a report-only checklist. At the start of each task, identify the applicable checks and carry out all relevant build, test, lint, security, documentation, commit, tag, and deployment steps through a verified result. Do not stop after describing what remains when the authorized work can be performed safely within scope.

- Update and commit related files, preserving unrelated user changes.
- For a release, create and push the matching version tag. For a non-release task, record the existing release tag; do not invent a release just to satisfy the tag criterion.
- Deploy and verify production when the change affects production behavior. For documentation-only or otherwise non-production changes, record why deployment is not applicable; do not deploy unrelated changes.
- If an applicable step needs unavailable credentials, runner/environment configuration, external service recovery, or explicit approval, complete independent work first and report the precise blocked step with evidence. Do not claim DoD completion while any applicable criterion remains unverified.
- At handoff, mark each criterion **PASS**, **N/A with reason**, or **BLOCKED with evidence**, including links or artifacts for CI, tags, and deployment confirmation.
