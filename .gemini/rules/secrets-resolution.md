---
trigger: always_on
---

# Secrets & API Key Resolution Rule

When any command, script, or tool requires API keys or secrets (such as `GITHUB_API_KEY`, `GH_TOKEN`, or router credentials), always resolve them in this order without asking the user to repeat the source:

1. **Primary — Doppler:** Use `doppler run -- <command>` (or `doppler secrets get <KEY> --plain`) if `doppler` is available and configured.
2. **Fallback — `.env`:** If Doppler is unavailable or not configured, source the local `.env` file (`set -a && . ./.env && set +a`). For `gh` CLI, map `GITHUB_API_KEY` to `GH_TOKEN` if `GH_TOKEN` is unset.

Never print or commit secret values.
