# HomeShield — Engineering Handoff Document

**Date:** 2026-12-01 (`12:25 ICT / +07:00`)  
**Repository:** `/Users/kimlenglim/Project/homeshield`  
**Branch / Git State:** `main` at commit `27c77c3` (+ 3 local unpushed commits ahead of `origin/main` `aba7872`), with **36 modified tracked files** uncommitted in the working tree plus this `docs/HANDOFF.md`.

---

## 1. Executive Summary (Current State)

HomeShield has undergone full security hardening, Python/Rust/Shell parity alignment, multi-firmware support (`PON_2.0`, `PON_6.0`, `PON_7.0+`), Red Team + Blue Team audits, residual bug remediation, and live testing on a **ZTE F6107A (`PON_2.0`)** router at `192.168.1.1`.

### What Is Completed & Verified
- **Python CLI & Core (`homeshield.py`, `core/*.py`, `scripts/compile_blocklist.py`):**
  - Multi-tier Telnet/Factory Mode auth (`PON_2.0` Factory Mode first -> Direct Telnet fallback -> `--no-factory`, `--telnet-user/--telnet-pass`, `--factory-user/--factory-pass`).
  - `unlock-config` (`PON_6.0` / `PON_7.0+`): Payload Type 4/5 decryption, serial/MAC key derivation, dynamic IV recovery, row-scoped `<Row>` XML patching, **LAN-only `SuperAdminACL` default (`RemoteAccess="0"`, RFC1918 whitelist, `PortWANEnable="0"`, `Wan_Enable="0"`)** with opt-in `--allow-remote-admin`, `0600` atomic `mkstemp` output, and OOM/CRC/single-open hardening.
  - Ephemeral HTTP deploy server bound strictly to `(local_ip, 0)` with peer-IP enforcement (including IPv4-mapped IPv6 unwrapping), `GET`-only / single-use random token, and line-anchored router checks (`SIZE=`, `SHA256=`/`MD5=`/`DIGEST_UNAVAILABLE`, `PROMOTE_RC=0`).
  - RFC 854 byte-state-machine IAC stripping, horizontal-whitespace shell prompt matching, IPv6 socket support (`create_connection` / `getaddrinfo`), and strict `TVManager` ADB validation + pre-execution snapshots (`0600`) / IPv6-safe rollback scripts (`0700`).
- **Rust CLI (`rust/crates/cli`):**
  - Feature parity subcommands (`start`/`resume`, `stop`/`pause`, `check`, `whitelist list|add|remove`, `deploy`, `uninstall`, `status`, `toggle`, `compile`, `device`/`tv`).
  - Echo-safe probes (`printf`), randomized heredoc delimiters, single-use peer-checked `EphemeralFileServer`, raw Factory Mode credential transmission (preserving `fibre@dm!n`), Level 2 `--engine shell` daemon removal, Level 3 `LAN_BRIDGE_IFACE`-aware `uninstall`, and atomic `create_new(true)` ADB snapshots.
- **Rust Core & Daemon (`rust/crates/core`, `rust/crates/daemon`):**
  - Hardened blocklist parser (sorted deterministic output, punycode TLDs, per-label DNS bounds, rejection of cosmetic `##`, URL paths `/`, `?query`, `$badfilter`, `$denyallow`, `$dnsrewrite`, `$app`, and lossy non-UTF-8 reads).
  - **24h Zero-Wear Check Loop Fix:** RAM-only `adblock.last_check_epoch` avoids 30-minute re-download loops after 24h on unchanged feeds without extra Flash writes.
  - **Cross-Engine Mutex (`homeshield.lock`):** Aligned path (`<parent(paused_file)>/homeshield.lock`) with `adblock.sh`, PID-verified `Drop`, 30s wait budget.
  - **`dnsmasq` Fail-Open Guard:** `Supervisor` removes IPv4 NAT `PREROUTING :53 REDIRECT` and IPv6 `FORWARD :53 REJECT` if `dnsmasq` is not running, preventing LAN DNS blackholes.
  - **Low-Tmpfs RAM Reclaim:** Reclaims redundant `>= 1 MiB` `/var/tmp/adblock.hosts` pre-download and post-apply/start whenever Flash `backup_file` is intact.
  - Opt-in gates for hardware hooks (`ENABLE_TTY_DISPLAY_HOOK=0`, `ENABLE_LEGACY_SUBNET_BRIDGE=0`), configurable `LAN_BRIDGE_IFACE="br0"`, `UDP/853` DoQ blocking, `TLS_VERIFY="auto"` (`--proto =https,http`, `--proto-redir =https,http`, `--cacert`, BusyBox rc=2 fallback, 32 MiB stdout cap), monotonic `Supervisor` tick interval, and `do_restart` reload.
- **Shell Scripts & CI (`scripts/*.sh`, `.github/workflows/*.yml`, `docs/*`, `README*.md`, `SECURITY.md`):**
  - Safe allowlisted `load_conf()` key-value parser replacing `. "$CONF"` shell sourcing (strips quoted/unquoted inline `#` comments), `adblock.sh` exit-code gating + atomic Flash staging, `watchdog.sh` `trap '' HUP` + `dnsmasq` fail-open guard.
  - GitHub Actions CI updated with `python-and-shell-tests` (`sh -n`, `shellcheck -s sh`, `pytest`), `homeshield-daemon.sha256` artifact, and resilient `dist/metadata.json` verification.

---

## 2. Verified Test & Build Results (Latest Run on `2026-12-01`)

All local automated checks ran **after the final code edit** and passed with zero errors/warnings:

| Suite / Command | Result | Scope / Notes |
| :--- | :--- | :--- |
| `python3 -m pytest tests/ -v` | **65 / 65 PASSED** (`14.64s`) | Includes `test_rust_daemon.py` real release binary E2E, `test_firmware_compat.py`, `test_tv_manager.py`, `test_tier0_and_canary.py`, `test_scripts.py` |
| `cargo test --manifest-path rust/Cargo.toml --workspace` | **67 / 67 PASSED** | `homeshield-cli` (35) + `homeshield-core` (11) + `homeshield-daemon` (21) |
| `cargo clippy --manifest-path rust/Cargo.toml --workspace --all-targets -- -D warnings` | **PASSED (0 warnings)** | Full workspace including tests |
| `cargo fmt --manifest-path rust/Cargo.toml --all -- --check` | **PASSED** | Clean formatting |
| `sh -n scripts/adblock.sh` & `sh -n scripts/watchdog.sh` | **PASSED** | POSIX shell syntax check |
| `shellcheck -s sh scripts/adblock.sh scripts/watchdog.sh` | **PASSED (0 warnings)** | Strict POSIX compliance |
| `./rust/build-armv7.sh` (via Docker Desktop) | **PASSED (`5.53s`)** | Output: `rust/target/armv7-unknown-linux-musleabi/release/homeshield-daemon` (**497 KB / 509,252 bytes**) |

---

## 3. Live Router Verification (`192.168.1.1` — ZTE F6107A `PON_2.0`)

Deployed the newly compiled 497 KB ARMv7 binary (`cargo run --manifest-path rust/Cargo.toml -p homeshield-cli -- deploy --ip 192.168.1.1 --engine auto`):
- **Deploy Result:** `RAM Canary PASSED`, `PROMOTE_RC=0`, `VERIFY_RC=0`, initial daemon started (`PID 1775`), `BLOCKED_DOMAINS: 549786`. *(Note: router BusyBox lacks `sha256sum`, so deploy logged `DIGEST_UNAVAILABLE` warning and enforced byte-size verification.)*
- **Low-Tmpfs Improvement Verified:**
  - Before: `/var` tmpfs `83%` used (`8,880 KB` free); RAM `25,292 KB` free (`15.3 MB` duplicate `/var/tmp/adblock.hosts` present).
  - After: `/var` tmpfs **`53%` used (`23,812 KB` / `23.8 MB` free)**; RAM **`37,628 KB` free** (`/var/tmp/adblock.hosts` reclaimed cleanly while `/var/tmp/hosts` `27.8 MB` remains active).
  - `/userconfig` Flash: `71%` used (`2,336 KB` free).
- **DNS Sinkhole & Internet Reachability (`ACTIVE`):**
  - Blocked (`0.0.0.0` + `::`): `doubleclick.net`, `pagead2.googlesyndication.com`, `adservice.google.com`.
  - Allowed (real IP via `192.168.1.1`): `google.com`, `kasikornbank.com`, `apple.com`, `github.com`, `cloudflare.com`, `line.me`, `youtube.com`, `scb.co.th`.
  - Real WAN/HTTPS: `https://www.google.com` -> `HTTP 200 (0.42s)`, `ping 1.1.1.1` -> `0.0% packet loss (3.7–8.8 ms)`.
- **Level 1 Toggle (`PAUSED` <-> `ACTIVE`):** Verified clean unblocking (`doubleclick.net -> 142.250.66.110`) and re-blocking (`0.0.0.0`) with live internet unaffected.

---

## 4. Open Issues & Next Immediate Investigation Tasks (Priority Order)

### 🔴 Priority 1: Background `homeshield-daemon` (`PID 1775`) Exiting Mid-`do_check` (`ROUTER_AUTONOMY: UNMANAGED`)
- **Observed Evidence on `192.168.1.1` (`2026-12-01 05:24 UTC`):**
  - During `deploy`, `PID 1775` was running (`FULLY_AUTONOMOUS`).
  - Minutes later, `status` reported `ROUTER_AUTONOMY: UNMANAGED (No background supervisor running)` and `/var/tmp/homeshield.lock/pid` existed with `5` bytes (`"1775\n"`, `Dec 1 05:15`).
  - Meanwhile, `dnsmasq` (`PID 1333`, `70 MB` VSZ / `69 MB` RSS) and `/var/tmp/hosts` (`27.8 MB`) remained alive and filtering normally.
- **Root Cause Hypotheses to Verify Immediately:**
  1. **Foreground `do_check` / `do_update` trace on router:** Run `python3 -c '...'` or Telnet directly into `192.168.1.1` and execute `/userconfig/homeshield-daemon check` in foreground to capture exact stdout/stderr/OOM behavior (note `LAST_UPDATE` is `2026-11-26 06:18:35`, so `NEXT_UPDATE: DUE_NOW` triggers an immediate CDN/fallback update right on first daemon tick!).
  2. **OOM or Peak `/var/tmp` Spike During Tier 0 CDN Download:** Even with 23.8 MB `/var` free and 37.6 MB RAM free, downloading compressed/uncompressed 15 MB CDN `hosts.txt` + `dnsmasq` (`70 MB`) may spike near the 223 MB RAM ceiling without swap, OR `curl` on ZTE firmware may behave unexpectedly when streaming.
  3. **BusyBox `nohup` / Telnet PTY `SIGHUP` Detach:** On some BusyBox builds, `nohup cmd </dev/null >/dev/null 2>&1 &` does not detach process groups cleanly when `telnetd` closes the PTY. If foreground `/userconfig/homeshield-daemon check` succeeds, test launching via `(trap '' HUP; /userconfig/homeshield-daemon daemon </dev/null >/dev/null 2>&1 &)` or `setsid` in `deploy.rs` / `homeshield.py`.
- **Why This Matters for "Internet Breaks Until Router Reboot":**
  - The two protections added (`dnsmasq` fail-open guard + `/var/tmp` reclaim) protect the router whenever `homeshield-daemon` (or `watchdog.sh`) stays running. Once Priority 1 is resolved so the supervisor stays resident 24/7, `dnsmasq` crash recovery + fail-open port-53 removal become continuously active.
  - Also test fallback resilience via `--engine shell` (`watchdog.sh` + `adblock.sh`) on `192.168.1.1` if RAM pressure from `dnsmasq` + Rust `do_update` proves tight.

### 🟡 Priority 2: Hardware & Transport Polish
1. **BusyBox `md5sum` Fallback in Rust `deploy.rs`:** ZTE F6107A BusyBox has no `sha256sum` (`DIGEST_UNAVAILABLE` warning during `deploy`). `homeshield.py` already falls back to `md5sum`; consider checking if `/bin/md5sum` or `busybox md5sum` exists on `192.168.1.1` and adding an MD5 fallback to Rust `deploy.rs` (note: would require a lightweight MD5 helper or `md-5` crate).
2. **ZTE `PON_2.0` Telnet Cooldown:** Running two CLI commands within `< 1–2s` can cause ZTE `telnetd` to reset/refuse the second connection briefly while cleaning up the previous PTY. Keep >= 2s spacing in scripts/tests targeting live ZTE `PON_2.0` hardware.
3. **Live `PON_6.0` / `PON_7.0+` Validation:** All `PON_6.0`/`PON_7.0+` paths (`unlock-config`, Payload Type 5, dynamic IV, `--no-factory`, explicit `--telnet-user/--telnet-pass`) are covered by unit tests, but only `PON_2.0` physical hardware was tested live in this environment.

### 🟢 Priority 3: Commit & Push Uncommitted Work
All 36 modified files (+ `docs/HANDOFF.md`) are currently uncommitted in the working tree. Review `git status` / `git diff` and commit when ready (do not forget to re-run `./rust/build-armv7.sh` if Rust code changes further, though `target/` is gitignored).

---

## 5. Modified Files Inventory (Working Tree Since `27c77c3`)

| Layer | Files Modified |
| :--- | :--- |
| **Python CLI & Core** | `homeshield.py`, `core/factory_mode.py`, `core/telnet_client.py`, `core/tv_manager.py`, `core/zte_crypto.py`, `scripts/compile_blocklist.py` |
| **Rust CLI (`crates/cli`)** | `src/main.rs`, `src/server.rs`, `src/commands/{compile.rs,deploy.rs,router.rs,tv.rs}`, `src/telnet/{client.rs,factory_mode.rs}` |
| **Rust Core (`crates/core`)** | `src/blocklist.rs`, `src/config.rs` |
| **Rust Daemon (`crates/daemon`)** | `src/engine.rs`, `src/main.rs`, `src/supervisor.rs`, `src/system.rs`, `src/tests.rs` |
| **Router Shell & Config** | `config/adblock.conf`, `scripts/adblock.sh`, `scripts/watchdog.sh` |
| **CI Workflows** | `.github/workflows/compile-blocklist.yml`, `.github/workflows/rust-daemon.yml` |
| **Tests** | `tests/test_firmware_compat.py`, `tests/test_scripts.py`, `tests/test_tier0_and_canary.py`, `tests/test_tv_manager.py` |
| **Documentation** | `README.md`, `README.th.md`, `README.zh-CN.md`, `SECURITY.md`, `docs/APPENDIX.md`, `docs/PLAYBOOK.md`, `docs/HANDOFF.md` *(new)* |

---

## 6. Quick Command Reference for Next Session

```bash
# 1. Verify full local test & lint suite
sh -n scripts/adblock.sh && sh -n scripts/watchdog.sh
shellcheck -s sh scripts/adblock.sh scripts/watchdog.sh
python3 -m pytest tests/ -v
cargo fmt --manifest-path rust/Cargo.toml --all -- --check
cargo test --manifest-path rust/Cargo.toml --workspace
(cd rust && cargo clippy --workspace --all-targets -- -D warnings)

# 2. Rebuild ARMv7 static binary (requires Docker Desktop running)
./rust/build-armv7.sh

# 3. Deploy & verify live router (allow >= 2s between router CLI calls on ZTE PON_2.0)
cargo run --manifest-path rust/Cargo.toml -p homeshield-cli -- deploy --ip 192.168.1.1 --engine auto
sleep 3 && python3 homeshield.py status --ip 192.168.1.1
python3 homeshield.py test --ip 192.168.1.1

# 4. Emergency Internet Recovery if router DNS ever hangs
python3 homeshield.py toggle --ip 192.168.1.1        # Level 1 (< 1s): Pause/Resume
python3 homeshield.py deploy --engine shell          # Level 2 (< 5s): Fallback to Shell engine
python3 homeshield.py uninstall --ip 192.168.1.1     # Level 3 (< 30s): Full clean revert

# 5. Stage & commit when ready
git status --short
git add -A && git commit -m "Apply Red/Blue residual hardening, dnsmasq fail-open guard, and tmpfs reclaim"
```
