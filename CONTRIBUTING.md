# Contributing to HomeShield

Thanks for contributing! HomeShield runs on resource-constrained gateways and routers, so correctness, compatibility, memory use, and safe deployment come first. By contributing, you agree that your work is licensed under the [MIT License](LICENSE). Report security vulnerabilities privately via [SECURITY.md](SECURITY.md).

## Development setup

You need Python 3.9+, a stable Rust toolchain, and POSIX shell utilities. ShellCheck is recommended for shell changes. A router is not required for unit tests; live deployment must use the canary and rollback procedure in [the operations playbook](docs/PLAYBOOK.md).

```bash
git clone https://github.com/pphothidaen/homeshield.git
cd homeshield
python3 -m venv .venv
. .venv/bin/activate
python3 -m pip install --upgrade pip
python3 -m pip install -e . pytest
```

## Local verification

Run the checks relevant to your changes before opening a pull request:

| Command | Coverage |
| :--- | :--- |
| `python3 -m pytest tests/ -v` | Full local Python suite. `test_rust_daemon.py` also runs Cargo tests, builds the native release binary, and exercises its CLI when Cargo is installed. |
| `python3 -m pytest tests/ --ignore=tests/test_rust_daemon.py -v` | Python suite used by the current `rust-daemon.yml` workflow; Rust tests run in a separate job. |
| `cargo fmt --manifest-path rust/Cargo.toml --all -- --check` | Rust formatting. |
| `cargo clippy --manifest-path rust/Cargo.toml --workspace --all-targets -- -D warnings` | Rust lint with warnings treated as errors. |
| `cargo test --manifest-path rust/Cargo.toml --workspace` | Rust workspace unit and integration tests. |
| `sh -n scripts/adblock.sh && sh -n scripts/watchdog.sh && shellcheck -s sh scripts/adblock.sh scripts/watchdog.sh` | POSIX shell syntax and lint. |
| `bash rust/build-armv7.sh` | ARMv7 soft-float release build using a running Docker daemon, or `zig` plus `cargo-zigbuild`. |

The target ABI for ZTE F6107A is `armv7-unknown-linux-musleabi` (soft-float). Do not use `armv7-unknown-linux-musleabihf`; the router's Cortex-A9 firmware is not compatible with that ABI. The ARMv7 build script does not use an already-installed Rust target by itself: it requires its Docker or Zig build path. For a hosted cross-build, use the artifact from [`rust-daemon.yml`](.github/workflows/rust-daemon.yml).

## GitHub Actions workflows

| Workflow | Trigger and purpose | Output / boundary |
| :--- | :--- | :--- |
| [`rust-daemon.yml`](.github/workflows/rust-daemon.yml) | Manual run, matching pushes, and pull requests; runs Rust format/Clippy/tests, cross-compiles ARMv7, and runs Python/shell checks. | Uploads a daemon and SHA-256 artifact; it does not sign a release or deploy to a router. |
| [`compile-blocklist.yml`](.github/workflows/compile-blocklist.yml) | Daily schedule, manual run, and selected source/config pushes; compiles profiles, validates metadata, and publishes GitHub Pages. | Publishes blocklist/CDN outputs only; it does not deploy router firmware. |
| [`armv7-musl-ci-cd.yml`](.github/workflows/armv7-musl-ci-cd.yml) | Version-tag push or manual dispatch; builds, attempts QEMU tests, signs/attests, releases, then requests a private-LAN deploy. | The deploy job requires a dedicated self-hosted runner labeled `self-hosted`, `linux`, `arm`, router secrets, and configured GitHub environments. |

### CI/CD readiness warning

The ARMv7 workflow is hardened for safe build/test/sign validation, but unattended router deployment still requires repository-level runner and environment setup:

- `test` (QEMU) now propagates the real `cargo test` exit status and fails if `test result: ok.` is missing.
- `workflow_dispatch` defaults `deploy_to_router` to `false`, so a default manual run completes `build`, `test`, and `sign` without creating a release or deploying.
- `release` is restricted to version tag pushes (`refs/tags/v*`) only.
- `deploy` requires either a version tag push or `workflow_dispatch` with `deploy_to_router: true` on a trusted ref (`refs/heads/main` or `refs/tags/v*`), gated by the `canary` environment for manual dispatch.
- The self-hosted deploy runner (`self-hosted`, `linux`, `arm`), its environment approvals, and required router secrets must be independently provisioned and verified. Never run pull-request code on a runner that can reach the router.

Until the self-hosted LAN runner and environment protections are provisioned and verified, use `rust-daemon.yml` or a default `armv7-musl-ci-cd.yml` dispatch (`deploy_to_router: false`) for build/test/sign artifacts only. Do not describe the router deployment workflow as production-ready. Before any live canary, review [the current handoff](docs/HANDOFF.md), protect the `canary` environment, verify artifact integrity, back up the router's current daemon/scripts, and keep `AUTO_REBOOT=0`.

## Embedded and safety rules

1. **Soft-float ABI only:** Always target `armv7-unknown-linux-musleabi`.
2. **BusyBox compatibility:** Keep router scripts POSIX-compatible and test their `awk` parsing. The ZTE F6107A firmware has a reduced command set; do not assume common applets such as `tail`, `wc`, or `head` exist. Prefer bounded `cat` output and tested `awk`/`grep` commands.
3. **Zero-wear Flash discipline:** Do not write temporary or unchanged files to `/userconfig/`. Stage temporary artifacts in `/var/tmp/` and promote only after validation.
4. **Fail-closed validation:** Never overwrite an active blocklist if feeds return fewer unique valid domains than `min_valid_lines`.
5. **Zero-touch clients:** Network rules must preserve carrier set-top boxes and all entries in [`config/whitelist.txt`](config/whitelist.txt).
6. **Commit hygiene:** Never commit `.env`, router credentials, or local `config/*.json` overrides.

## Proposing whitelist or feed changes

- Verify new feed URLs work with the router's BusyBox `curl -skfL` and match the supported parser formats (`0.0.0.0`, `||domain^`, or plain domains).
- Test memory and `/var` tmpfs use on the target profile before adding large feeds to [`config/adblock.conf`](config/adblock.conf) or [`scripts/compile_blocklist.py`](scripts/compile_blocklist.py).

## Definition of Done (DoD)

A task or release **MUST NOT** be declared complete until all four criteria below are satisfied and verified:

1. **AI-SDLC / SDLC / CI-CD Passes Completely:** All local checks (`cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, `pytest`, `shellcheck`), GitHub Actions CI/CD pipelines, and GitHub Code Scanning (`0` open alerts via `.agents/scripts/check_code_scanning.sh`) succeed.
2. **All Related Files, 16-Language READMEs & Docs Updated (Source of Truth):** Every committed change MUST update `CHANGELOG.md`, `pyproject.toml`, `rust/Cargo.toml` (+ `rust/Cargo.lock`), all 16 `README*.md` files with native-language selling-point highlights, and all affected documentation (`docs/APPENDIX.md`, `docs/HANDOFF.md`, `docs/PLAYBOOK.md`, and related architecture/evidence/runbook docs) to match the actual implementation (**source of truth**), verified via `.agents/scripts/check_docs_sync.sh`.
3. **Version Tagged & Pushed:** Bump the semantic version (`vX.Y.Z`) on every change, commit cleanly (preserving unrelated untracked user files), create an annotated tag `vX.Y.Z`, and push both `refs/heads/main:refs/heads/main` and `vX.Y.Z`.
4. **Production Deployed & Verified:** Deployment to production (`192.168.1.1` via `scripts/deploy-to-router.sh`) succeeds and is verified to be operating normally whenever runtime/router code or config changes (for pure governance/docs changes, confirm `192.168.1.1` health and record N/A for binary redeploy with reason).

### Required execution for every task

DoD is an execution requirement, not a reporting-only checklist. For every task, the assignee must:

1. Identify the applicable DoD checks at the start and carry out each relevant build, test, lint, security, documentation, and deployment check through its verified result.
2. Always bump the semantic version, update all 16 `README*.md` with localized selling-point highlights, sync related docs via `.agents/scripts/check_docs_sync.sh`, and commit all related implementation, version, changelog, configuration, and documentation files while preserving unrelated user changes.
3. Create and push the matching annotated `vX.Y.Z` tag along with `refs/heads/main:refs/heads/main`.
4. Deploy and verify production (`192.168.1.1`) when the change affects production behavior. For documentation-only or other non-production changes, confirm router health and record why binary redeployment is not applicable.
5. If an applicable action is blocked by missing credentials, runner/environment setup, unavailable CI, or a required approval, finish all independent work first, then state the exact remaining action and its blocker. Never report the task as DoD-complete while an applicable criterion remains unverified.

Before handoff, report each criterion as **PASS**, **N/A with reason**, or **BLOCKED with evidence**, and link the relevant CI run, tag, deployment confirmation, or local validation output. A clean worktree and completed record are required before claiming a release is complete.

### Mandatory Post-Task Closeout & Branch Cleanup

At the closeout of **every** task, the assignee must:

1. Commit all completed work onto `main` (`git status --short` must be empty; local symlinks/secrets ignored in `.gitignore`).
2. Complete the full AI-SDLC / SDLC / CI-CD workflow: bump semantic version (`CHANGELOG.md`, `pyproject.toml`, `rust/Cargo.toml`, `rust/Cargo.lock`), update all 16 `README*.md` with localized selling-point highlights, sync related docs, pass `check_docs_sync.sh` and `check_code_scanning.sh` (`0` open alerts), push `vX.Y.Z` tag, and watch CI/CD green.
3. Delete all non-`main` branches (local & remote) and ambiguous tags (`git branch -d`, `git push origin --delete <branch>`, `git fetch --prune origin`) so ONLY `main` / `origin/main` remains.
4. Confirm production router health on `192.168.1.1` (`STATUS: ACTIVE` and `ROUTER_AUTONOMY: FULLY_AUTONOMOUS`).

## Appendix: Secrets & API Key Resolution

When scripts, CI/CD checks, or operational tasks require API keys or secrets (e.g., `GITHUB_API_KEY`, `GH_TOKEN`, router credentials), resolve them in the following order of precedence:

1. **Primary — Doppler:** Use `doppler run -- <command>` or `doppler secrets get <KEY> --plain` when Doppler CLI is configured.
2. **Fallback — `.env`:** If Doppler is unavailable or unconfigured in the current environment, load from the project's local `.env` file (`set -a && . ./.env && set +a`). Never commit `.env` to version control.
