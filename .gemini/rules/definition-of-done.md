---
trigger: always_on
---

# Definition of Done (DoD) Rule

Never declare a task, feature, or release as "Done" or "Completed" until **all** of the following criteria are verified:

1. **AI-SDLC / SDLC / CI-CD Passes Completely:** All local checks (`cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, `pytest`, `shellcheck`), GitHub Actions CI/CD pipelines, and GitHub Code Scanning (`0` open alerts via `.agents/scripts/check_code_scanning.sh`) succeed.
2. **All Related Files, 16-Language READMEs & Docs Updated (Source of Truth):** Every committed change MUST update `CHANGELOG.md`, `pyproject.toml`, `rust/Cargo.toml` (+ `rust/Cargo.lock`), all 16 `README*.md` files with native-language selling-point highlights, and all affected documentation (`docs/APPENDIX.md`, `docs/HANDOFF.md`, `docs/PLAYBOOK.md`, and related architecture/evidence/runbook docs) to match the actual implementation (**source of truth**), verified via `.agents/scripts/check_docs_sync.sh`.
3. **Version Tagged & Pushed:** Bump the semantic version (`vX.Y.Z`), commit cleanly (preserving unrelated untracked user files), create an annotated tag `vX.Y.Z`, and push both `refs/heads/main:refs/heads/main` and `vX.Y.Z`.
4. **Production Deployed & Verified:** Deployment to production (`192.168.1.1` via `scripts/deploy-to-router.sh`) succeeds and is verified to be operating normally whenever runtime/router code or config changes (for pure governance/docs changes, confirm `192.168.1.1` health and record N/A for binary redeploy with reason).

This DoD checklist is the **mandatory standard workflow** for every task and release. If any criterion is pending or failed, explicitly report the current status and remaining blockers instead of declaring completion.

## Required execution for every task

DoD is an execution requirement, not a report-only checklist. At the start of each task, identify the applicable checks and carry out all relevant build, test, lint, security, documentation, commit, tag, and deployment steps through a verified result. Do not stop after describing what remains when the authorized work can be performed safely within scope.

- Update and commit related files, preserving unrelated user changes.
- Always bump the semantic version, update all 16 `README*.md` with localized selling-point highlights, sync related docs, and create + push the matching `vX.Y.Z` tag.
- Deploy and verify production when the change affects production behavior. For documentation-only or otherwise non-production changes, confirm router health and record why binary redeployment is not applicable.
- If an applicable step needs unavailable credentials, runner/environment configuration, external service recovery, or explicit approval, complete independent work first and report the precise blocked step with evidence. Do not claim DoD completion while any applicable criterion remains unverified.
- At handoff, mark each criterion **PASS**, **N/A with reason**, or **BLOCKED with evidence**, including links or artifacts for CI, tags, and deployment confirmation.

## Mandatory Post-Task Closeout & Branch Cleanup (Always Required)

At the closeout of **every** task, the following actions are mandatory without exception:

1. **Consolidate & Clean Working Tree:** Commit all completed work onto `main` (leave `git status --short` completely empty; ignore local machine symlinks/secrets in `.gitignore`).
2. **Full AI-SDLC / SDLC / CI-CD & 16-Language Docs Sync:** Bump the semantic version (`CHANGELOG.md`, `pyproject.toml`, `rust/Cargo.toml`, `rust/Cargo.lock`), update all 16 `README*.md` with localized selling-point highlights, sync related docs (`docs/APPENDIX.md`, `docs/HANDOFF.md`, `docs/PLAYBOOK.md`, etc.), pass `.agents/scripts/check_docs_sync.sh` and `.agents/scripts/check_code_scanning.sh` (`0` open alerts), create & push annotated tag `vX.Y.Z`, and watch CI/CD green.
3. **Single-Branch Cleanup (`origin/main` Only):** Delete all non-`main` branches (local & remote) and ambiguous tags (`git branch -d`, `git push origin --delete <branch>`, `git fetch --prune origin`) so ONLY `main` / `origin/main` remains (`git ls-remote --heads origin` shows only `refs/heads/main`).
4. **Production Health Confirmation:** Confirm production router health on `192.168.1.1` (`STATUS: ACTIVE` and `ROUTER_AUTONOMY: FULLY_AUTONOMOUS`; deploy new binary via `scripts/deploy-to-router.sh` whenever runtime code/config changed).
