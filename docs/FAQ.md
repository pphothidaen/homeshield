# HomeShield — Frequently Asked Questions (FAQ)

> Quick answers to the most common questions about running HomeShield on ISP stock routers, memory usage, firmware compatibility, and release security.

---

## 1. Do I need to flash custom ROM / firmware (e.g., OpenWrt)? Will this brick my router or void my warranty?

**No.** HomeShield runs directly on your ISP's **Stock Firmware** (tested on ZTE F6107A and standard BusyBox/dnsmasq broadband gateways).

* **RAM-First Execution:** Downloads, decompression, blocklist merging, and testing happen in volatile RAM (`/var/tmp`), not on system Flash partitions.
* **Isolated Storage:** Persistent files live strictly inside `/userconfig/` — the core OS/firmware partitions are never modified.
* **< 30-Second Factory Uninstall:** Removing HomeShield deletes its `/userconfig/` files and reloads stock `dnsmasq`, restoring your router to its exact factory state in under 30 seconds.
* **Locked Firmware (e.g., ZTE `PON_6.0`):** No ROM flashing is needed. You simply export `config.bin`, patch it locally with `homeshield.py unlock-config`, and restore it through the router's standard Web UI. See [docs/pon6-router-install-runbook.md](pon6-router-install-runbook.md) for the step-by-step runbook.

---

## 2. How does v1.5.5 perform on low-RAM stock routers over the long term?

Field-verified on a stock **ZTE F6107A** (`v1.2.0` vs `v1.5.5` Standalone Router Performance Pack):

| Metric (ZTE F6107A) | v1.2.0 | v1.5.5 | Improvement |
| :--- | :---: | :---: | :---: |
| **`dnsmasq` RAM (RSS)** | 77.7 MB | **22.9 MB** | **-71%** |
| **`/var` tmpfs Usage** | 59% | **13%** | **-79%** |
| **`/userconfig` Flash Usage** | 77% | **33%** | **-57%** |
| **`MemAvailable` (Free RAM)** | 24.7 MB | **97.1 MB** | **+3.9×** |

Key optimizations behind these numbers:
* **Dual-Stack Packed Hosts** (`HOSTS_DUAL_STACK=1`, `HOSTS_PACK_SIZE=9`, Zero IPv6 `AAAA` leak)
* **Balanced Threat Quota** (`hosts-balanced.txt`, 175k domains prioritized 60/25/5/5/5: P0 Thai/SEA Scam & Gambling 60%, P1 Malware/Phishing 25%, P2 Smart TV/IoT Telemetry 5%, P3 Anti-Bypass DoH/VPN 5%, P4 High-Consensus Ads 5%)
* **`dnsmasq` Heap Auto-Reclaim** (`48 MB` threshold) + **Kernel VM Tuning** (`min_free_kbytes=4096`, `vfs_cache_pressure=150`)
* **Self-Healing Forwarding:** Automatically recovers `ip_forward=0 -> 1` independently of WAN status (Chaos-tested recovery in **53.36s**) and clears stuck ZTE Deceive DNAT without rebooting.

---

## 3. Why do some badges say `408 kB` / `552,000+` while v1.5.5 highlights mention `560 KB` / `175k+`?

Both sets of numbers are accurate for different scopes:
* **`408 kB` vs `560 KB` (Rust Daemon RSS):** `408 kB` is the core Rust daemon baseline; `560 KB` is the live RSS with standalone Router → Axiom Cloud direct incident shipping enabled (`0 B` Flash wear). The optional 24/7 native Rust LAN Monitor (`homeshield monitor`) uses `8.6 MB` RSS on a LAN host.
* **`552,000+` vs `175k+` (Blocked Domains):** `552,000+` is the total deduplicated domain count across all 29 live feeds (`hosts.txt`); `175k+` (`hosts-balanced.txt`) is the default memory-balanced profile deployed to low-RAM routers using the 60/25/5/5/5 severity-first quota.

---

## 4. How is `PON 7.0` supported right now, and is CI auto-deploy unattended?

* **PON 7.0 Status:** Factory Mode Protocol V3 (`re_rand=`) detection, Payload Type 4/5 scaffolding, and an offline HTTP simulator are implemented and tested. **Live physical PON 7.0 hardware validation is still pending.**
* **CI Router Auto-Deploy:** Router deployment in CI is **opt-in** behind trusted-ref and Canary approval gates. Running unattended auto-deploy in CI is **not recommended**.

---

## 5. How do I verify release binary authenticity (Cosign & SLSA Level 3)?

Every ARMv7 (`statically linked musl`) release binary built by `.github/workflows/armv7-musl-ci-cd.yml` includes:
* **Cosign keyless signature** (Sigstore OIDC transparency log)
* **SLSA Level 3 build provenance**
* **Hardened release governance:** Hard-coded router `admin` fallback removed, least-privilege workflow permissions, and mandatory Canary deployment gates.

To verify a downloaded release binary with `cosign`:
```bash
cosign verify-blob \
  --certificate <binary>.pem \
  --signature <binary>.sig \
  --certificate-identity-regexp "^https://github.com/.*" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  <binary>
```

---

## Related Documentation
* [README.md](../README.md) — Main project overview
* [docs/PLAYBOOK.md](PLAYBOOK.md) — Day-to-day operations, toggle, and 4-Tier rollback
* [docs/pon6-router-install-runbook.md](pon6-router-install-runbook.md) — ZTE `PON_6.0` `config.bin` unlock & restore runbook
* [docs/APPENDIX.md](APPENDIX.md) — Complete documentation index
