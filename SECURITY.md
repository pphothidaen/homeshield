# Security Policy

## Reporting a Vulnerability

If you discover a security issue in **HomeShield** (such as unsafe shell command interpolation, privilege issues in `homeshield-daemon`, or credential leakage in deployment scripts), please report it privately through [GitHub Security Advisories](https://github.com/pphothidaen/homeshield/security/advisories/new) instead of opening a public issue.

We aim to acknowledge reports within 48 hours and ship verified fixes promptly.

## Scope

In scope:
- The embedded Rust daemon ([`rust/crates/`](rust/crates/)) and cross-compilation build pipeline
- Router deployment & fallback scripts ([`homeshield.py`](homeshield.py), [`scripts/`](scripts/), [`core/`](core/))
- Tier 0 Cloud Edge pre-compiler ([`scripts/compile_blocklist.py`](scripts/compile_blocklist.py)) and GitHub Actions workflows
- Smart TV companion ADB management ([`core/tv_manager.py`](core/tv_manager.py))

Out of scope:
- Third-party upstream blocklist contents (`HaGeZi`, `StevenBlack`, `NoYouTubeAdsDNS`)
- Router vendor Telnet/Factory Mode firmware interfaces on your own LAN hardware

## Supported Versions

Only the latest release on the `main` branch receives security updates and Tier 0 daily blocklist builds.

## Integrity & Verification

- Every CI build ([`rust-daemon.yml`](.github/workflows/rust-daemon.yml)) verifies source formatting, static analysis, and cross-language test coverage:
  - Rust: `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, and `cargo test --workspace`
  - Shell & Python: `sh -n` and `shellcheck -s sh` on `scripts/adblock.sh` and `scripts/watchdog.sh`, plus `python3 -m pytest tests/ -v`
  - Release Artifact: cross-compiles the static ARMv7 binary and publishes `homeshield-daemon.sha256` alongside `homeshield-daemon` in the `homeshield-daemon-armv7` artifact
- During `deploy` (`homeshield.py` and `homeshield-cli`), the workstation starts a single-use, peer-IP-restricted, random-token ephemeral HTTP server bound to `local_ip`, stages the binary to `/var/tmp/homeshield-daemon.canary`, and verifies exact byte size plus router-side `sha256sum` (with `md5sum` fallback in Python and a `DIGEST_UNAVAILABLE` warning fallback when neither checksum applet is built into minimal BusyBox firmware) followed by a live RAM Canary execution test (`--version` and `status`). Flash promotion (`/userconfig/homeshield-daemon`) aborts automatically on any size/digest mismatch or ABI failure.
- **Privilege Boundary:** On the gateway, `homeshield-daemon` (and fallback shell scripts) run with router root privileges to manage `iptables`/`ip6tables`, `/var/tmp/hosts`, and `dnsmasq`. LAN client devices (Smart TVs, phones, PCs, streaming sticks, and carrier set-top boxes) require zero root, zero client apps, and zero root CA certificate modifications.

## Hardened Security Defaults (Phases 1–4)

- **Transport & Feed Hardening (`TLS_VERIFY="auto"`):** Downloads validate TLS certificates when a system CA bundle is present (falling back to `-k` only on minimal routers lacking CA certs) and enforce `--proto =https,http`, `--proto-redir =https,http`, and `--max-filesize 33554432` (32 MiB cap, with legacy `curl` flag fallback when needed).
- **Anti-Bypass Firewall Enforcement:** `BLOCK_DOT=1` blocks both DNS-over-TLS (`TCP/853` via `REJECT --reject-with tcp-reset`) and DNS-over-QUIC (`UDP/853` via `REJECT`) across IPv4 and IPv6, alongside IPv6 `FORWARD` `REJECT` on `UDP/TCP 53` and IPv4 `NAT REDIRECT` on `LAN_BRIDGE_IFACE` (default `br0`).
- **Least-Privilege Local Artifacts:** `unlock-config` writes unlocked `config.bin` payloads with `0600` permissions; ADB device cleaning writes JSON snapshots with `0600` permissions and standalone rollback shell scripts with `0700` permissions.
- **LAN-Only `unlock-config` Default:** ZTE `unlock-config` keeps `RemoteAccess="0"` with an RFC1918 LAN-only `RemoteAccessWhitelist` (`192.168.0.0/16,10.0.0.0/8,172.16.0.0/12`) by default; WAN admin access requires the explicit `--allow-remote-admin` opt-in flag.
- **System Hosts Preservation (`/var/tmp/hosts.base`):** The router's pre-sinkhole `/var/tmp/hosts` entries are preserved in `/var/tmp/hosts.base` and atomically restored on `stop`/`pause`, `toggle` (to `PAUSED`), and `uninstall`.

## Release Supply-Chain Security (v1.5.5+)

- **Cosign Keyless Signatures & SLSA Level 3 Provenance:** Every ARMv7 (`statically linked musl`) release binary built by [`.github/workflows/armv7-musl-ci-cd.yml`](.github/workflows/armv7-musl-ci-cd.yml) is signed with **Cosign keyless OIDC** (Sigstore transparency log) and ships with **SLSA Level 3 build provenance**.
  ```bash
  cosign verify-blob \
    --certificate <binary>.pem \
    --signature <binary>.sig \
    --certificate-identity-regexp "^https://github.com/.*" \
    --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
    <binary>
  ```
- **Least-Privilege CI & Canary Deploy Gates:** GitHub Actions workflows enforce least-privilege permissions, remove hard-coded router `admin` credential fallbacks, and gate opt-in router deployment behind trusted refs and manual Canary approval (unattended CI auto-deploy is not recommended).
