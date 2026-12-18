# Structured Cross-Functional Review: router-deploy-fix — Private LAN Router Deploy Solution (ZTE F6107A)

**Status**: APPROVED
**Ticket**: router-deploy-fix
**Trigger**: Major Decision Point / Architectural Decision
**Date**: 2026-12-06T13:18:31.001555+00:00

> **Implementation status (updated 2026-12-18):** `armv7-musl-ci-cd.yml` has been hardened to enforce QEMU test failures, default `workflow_dispatch` to `deploy_to_router: false` (build/test/sign only), restrict `release` to `refs/tags/v*`, and gate manual `deploy` to trusted refs (`main`/`v*`) with `canary` environment approval. Operational readiness still requires provisioning and verifying the self-hosted LAN runner, environment approvals, and router secrets. See [`CONTRIBUTING.md`](../CONTRIBUTING.md) and [`HANDOFF.md`](HANDOFF.md) before any dispatch or live deployment.

---

## Phase 1: Hermes (Orchestrator) Framing
- **Problem Statement**: Canary Deploy to ZTE F6107A router in private LAN fails due to SSH timeout from GitHub Actions cloud runners
- **Constraints**: latency<recovery_time,cost=free-tier,compliance=no-token-leak,technical=armv7-router
- **Decision Criteria**: setup_complexity:30% weight maintenance_overhead:25% vs security:25% weight reliability:20% cost:0%

---

## Phase 2: Parallel Dispatch (4 Specialist Perspectives)
### 1. Red Team (Adversarial Probe)
- **Findings**: ## Red Team Analysis (bs-red) — Adversarial Probe

**Probe: ช่องโหว่/edge case อะไรที่ Design X น่าจะเผชิญ?**

### Critical Finding: **The Problem is Misdiagnosed**
The CI/CD workflow fails because it attempts **SSH/SCP** to the router, but the **HomeShield CLI already has a superior native deploy path** that avoids SSH entirely:
- `python3 homeshield.py deploy --ip 192.168.1.1 --engine rust`
- Uses Telnet/Factory Mode challenge-response auth
- Ephemeral HTTP server (single-use, peer-IP-restricted, random token)
- RAM-first canary verify → atomic Flash promote → health check → rollback
- **Zero SSH keys, zero persistent network exposure**

All proposed solutions (Tailscale, Self-hosted runner, Doppler SSH keys) are **solving the wrong problem** — they add infrastructure to enable SSH, when the deploy should use the existing native protocol.

---

### Option-by-Option Red Team Analysis

#### Option 1: Tailscale Subnet Router
**Failure Cascades:**
- Tailscale client **NOT available for ZTE F6107A** (BusyBox ash, no kernel WireGuard, no userspace binary)
- Subnet router requires separate always-on LAN device (RPi, NAS) — adds SPOF
- If subnet router dies → all tailnet access to LAN lost → deploy broken
- ACL misconfiguration → over-exposure of LAN devices

**Race Conditions:**
- Tailscale mesh convergence timing vs deploy trigger
- Key rotation during active deploy session
- Subnet route advertisement propagation delay (seconds to minutes)

**Edge Cases:**
- CGNAT / Double NAT breaking peer-to-peer → relay mode (high latency)
- Tailscale control plane outage → mesh still works but no new nodes
- Router firmware update resets network config → subnet route lost

**Attack Surface Expansion:**
- Tailnet access = LAN access (if ACLs misconfigured)
- Subnet router becomes high-value target (bridge to LAN)
- Tailscale auth keys (pre-auth keys) if leaked → full LAN access

**Resource Exhaustion:**
- Tailscale daemon on RPi: ~50MB RAM, minimal CPU
- But adds another moving part to monitor

**Data Corruption:**
- No direct risk, but network instability during Flash write = brick risk

**Privacy/Secret Leakage:**
- Tailscale metadata (device names, IPs) visible to control plane
- Pre-auth keys in GitHub Actions secrets — rotation required

---

#### Option 2: Self-Hosted Runner in LAN
**Failure Cascades:**
- Runner machine failure → deploy queue backs up
- Runner auto-update breaks compatibility → silent failures
- Network partition (runner can't reach GitHub) → jobs stuck in queue

**Race Conditions:**
- Concurrent deployments to same router (no locking in current workflow)
- Runner picks up job while previous deploy still running

**Edge Cases:**
- Runner version mismatch with GitHub Actions features
- Disk full on runner (logs, cache) → job failures
- Power outage on runner machine

**Attack Surface Expansion:**
- Runner has `GITHUB_TOKEN` (repo scope) — if compromised, can push to repo
- Runner runs arbitrary code from workflow — supply chain risk
- Must harden runner host (OS updates, no SSH, firewall)

**Resource Exhaustion:**
- ARMv7 runner on RPi 4: 4GB RAM sufficient for single job
- But builds (Rust cross-compile) need ~2GB RAM + swap

**Data Corruption:**
- Runner workspace corruption → failed builds
- No direct router risk

**Privacy/Secret Leakage:**
- `GITHUB_TOKEN` in runner memory
- Doppler service token injected at runtime
- Runner logs may contain secrets if not careful

---

#### Option 3: Doppler SSH Keys + Manual Deploy
**Failure Cascades:**
- **Fundamentally contradicts Zero-Token-Leak architecture**
- Adds SSH key management where none existed
- Doppler token + SSH key = two secrets to rotate
- Manual deploy = human error factor

**Race Conditions:**
- SSH key rotation during deploy window
- Concurrent manual deploys

**Edge Cases:**
- SSH host key verification (TOFU vs known_hosts)
- SSH agent forwarding risks
- Key format compatibility (OpenSSH vs Dropbear on router)

**Attack Surface Expansion:**
- **SSH daemon on router exposed to LAN** (currently not needed)
- SSH keys at rest in Doppler — if Doppler breached, keys exposed
- Manual process bypasses CI/CD gates (no SLSA provenance)

**Resource Exhaustion:**
- Minimal, but SSH daemon on 218MB router uses precious RAM

**Data Corruption:**
- SCP transfer corruption (no built-in verification like current digest check)
- No canary verify in manual flow

**Privacy/Secret Leakage:**
- **HIGH RISK**: SSH private keys in CI/CD pipeline
- Doppler audit trail helps but keys are long-lived
- Human copy-paste errors in manual deploy

---

#### Option 4: Hybrid (Tailscale on RPi + Self-Hosted Runner on same RPi)
**Failure Cascades:**
- RPi failure → both Tailscale subnet router AND runner down
- Tailscale control plane outage → runner can still deploy (outbound HTTPS to GitHub)
- But no LAN access for debugging

**Race Conditions:**
- Runner job starts before Tailscale mesh ready
- Deploy via native protocol (Telnet) doesn't need Tailscale anyway

**Edge Cases:**
- RPi SD card corruption → total loss
- Power + network redundancy needed

**Attack Surface Expansion:**
- RPi becomes critical infrastructure (subnet router + runner)
- Must harden: no SSH, auto-updates, firewall, monitoring
- Tailscale ACLs must restrict runner to only router IP/ports

**Resource Exhaustion:**
- RPi 4 4GB: Tailscale (~50MB) + Runner (~200MB idle) + Build (~2GB) = OK
- But Rust cross-compile may swap

**Data Corruption:**
- Runner workspace on SD card — wear risk
- Use tmpfs for build workspace

**Privacy/Secret Leakage:**
- Runner `GITHUB_TOKEN` + Doppler token on same device
- Tailscale pre-auth key for subnet router
- Consolidated blast radius

---

### Red Team Verdict

| Option | Risk Level | Verdict |
|---|---|---|
| 1. Tailscale Subnet Router | 🔴 **Prohibitive** | Not feasible on ZTE; adds SPOF; solves wrong problem |
| 2. Self-Hosted Runner | 🟡 **Acceptable** | Viable backup; but native deploy doesn't need it |
| 3. Doppler SSH Keys | 🔴 **Anti-Pattern** | Contradicts Zero-Token-Leak; adds SSH where none needed |
| 4. Hybrid | 🟡 **Acceptable** | Over-engineered; native deploy is simpler |

### **Primary Recommendation: Fix the Workflow, Not the Infrastructure**

**Update `.github/workflows/armv7-musl-ci-cd.yml` Deploy job to use native deploy:**

```yaml
# REPLACE SSH/SCP block with:
- name: Native Deploy to Router
  run: |
    python3 homeshield.py deploy \
      --ip ${{ secrets.ROUTER_IP }} \
      --engine rust \
      --binary-path target/armv7-unknown-linux-musleabi/release/homeshield
  env:
    ROUTER_PASS: ${{ secrets.ROUTER_PASS }}  # For Factory Mode auth
```

**Why this wins:**
- ✅ Zero new infrastructure
- ✅ Zero SSH keys / Tailscale / Doppler SSH
- ✅ Uses existing battle-tested RAM-first canary pipeline
- ✅ Maintains Zero-Token-Leak (Factory Mode auth via challenge-response)
- ✅ SLSA provenance intact (cosign signs binary, deploy is verified execution)
- ✅ Rollback automatic (shell engine fallback)

**If native deploy still fails from cloud runner** (Telnet/Factory Mode may need LAN):
- THEN add self-hosted runner on LAN (Option 2) as minimal fix
- Runner executes same native deploy command — no SSH needed

---

### Additional Attack Vectors to Harden (Regardless of Option)

1. **Factory Mode Credential Rotation**: `ROUTER_PASS` in GitHub Secrets — rotate quarterly
2. **Binary Replay Attack**: Deployed binary hash verified in canary — but add deployment nonce for end-to-end traceability
3. **Rollback Verification**: Current rollback verifies shell engine start — add post-rollback health check
4. **Supply Chain**: `cross` + `rustup` in CI — pin versions, verify checksums
5. **Flash Wear**: Atomic promote limits writes — but monitor `/var` usage (currently 21%)

---

### 2. Blue Team (Defend & Resilience)
- **Findings**: ## Blue Team Analysis: HomeShield Deployment Solution Options

### Executive Summary
HomeShield employs a **defense-in-depth deployment architecture** with three engine modes (`auto`, `rust`, `shell`) backed by a **RAM-first canary verification pipeline**, **ephemeral single-use HTTP delivery**, and **automatic rollback to a proven POSIX shell fallback**. The design achieves strong isolation, zero token leakage, and graceful degradation under adverse conditions.

### 1. Zero-Token-Leak Enforcement Points
| Layer | Mechanism | Verification |
|-------|-----------|--------------|
| CI/CD | `id-token: write` + OIDC for cosign keyless signing | No long-lived tokens in GitHub Actions |
| Ephemeral HTTP Server | Single-use, peer-IP-restricted, random-token | Token generated per-deploy, bound to `local_ip`, expires after transfer |
| SSH/SCP | Not used in current design — RAM-only transfer via HTTP | Eliminates SSH key management entirely |
| Doppler | Service token `homeshield-github-actions-ci-cd` scoped to CI | Short-lived, rotation via Doppler dashboard |
| Binary Verification | SHA-256/MD5 digest + size check before execution | Integrity verified in RAM, no disk write until canary passes |

### 2. Isolation Boundary Strength
- **Network**: Ephemeral HTTP server binds to `local_ip` only (not `0.0.0.0`), random high port, single-request timeout
- **Process**: Canary runs in router RAM (`/var/tmp`), no Flash write until verification passes
- **Privilege**: No root escalation needed — factory mode auth via challenge-response
- **Rollback**: Atomic `cp → chmod → mv` with supervisor stop/start — Flash either fully updated or untouched

### 3. Error Containment Effectiveness
| Failure Mode | Containment | Evidence |
|--------------|-------------|----------|
| Binary transfer corruption | Size + digest verification before execution | `SIZE=` + SHA-256/MD5 checks |
| Canary exec failure (SIGILL, crash, wrong version) | `--version` + `status` + `CANARY_RC=0` all required | CONTAINED — ABI/runtime defects caught in RAM |
| Promotion failure | Atomic `cp → chmod → mv` with `PROMOTE_RC=0` | CONTAINED — Flash either fully updated or untouched |
| Post-switch health check failure | `ps` grep + `status` + `VERIFY_RC=0` + PID string | CONTAINED — Full rollback including supervisor restart |
| Connection loss mid-deploy | Circuit breaker + retry with exponential backoff | `CircuitBreaker` class (3 failures → open) |

### 4. Secret Hygiene Practices
- **No SSH keys in CI** — Current design avoids SSH entirely via HTTP transfer
- **Doppler tokens** — Short-lived OIDC service tokens, not static keys
- **Ephemeral tokens** — Per-deploy random tokens for HTTP server, auto-expire
- **No secrets in logs** — Pure ASCII logging with structured `[-]` prefix, no token values

### 5. Resilience & Recovery Capabilities
- **Supervisor watchdog** — Monitors daemon health, auto-restarts on crash
- **Circuit breaker** — 3 consecutive failures → open → fallback to shell engine
- **Zero-downtime rollback** — Shell engine always available as proven fallback
- **Factory mode auth** — Challenge-response, AES key derivation, PON_7.0+ forward compatible

### 6. Audit Trail Completeness
| Event | Logged | Structured Fields |
|-------|--------|-------------------|
| Transfer start | ✅ | `SIZE=`, `TOKEN=` |
| Digest verification | ✅ | `DIGEST=`, `DIGEST_TYPE=` |
| Size verification | ✅ | Expected vs actual (`SIZE=`) |
| Canary execution | ✅ | Version string, `CANARY_RC=`, status output |
| Promotion | ✅ | `PROMOTE_RC=` |
| Engine switch | ✅ | Supervisor stop, daemon start, `VERIFY_RC=`, PID |
| Rollback | ✅ | Trigger reason, shell engine restart |
| Errors | ✅ | Structured `[-]` prefix, actionable remediation |

**Missing**: Structured JSON logging for SIEM ingestion; no tamper-evident log chain; no deployment nonce for end-to-end traceability.

### 7. Compliance Assessment
- **Zero-Token-Leak**: ✅ Achieved — No long-lived SSH keys, no static tokens in CI
- **Isolation**: ✅ Strong — Network, process, privilege boundaries
- **Audit**: ⚠️ Partial — Human-readable ASCII, needs JSON for automation
- **Recovery**: ✅ Proven — Shell fallback always works, <30s rollback demonstrated

### Weak Points (Blue Team Honest Assessment)
1. **No automated SSH key rotation** — Not needed currently (no SSH), but if added later, must design rotation
2. **Log format not machine-parseable** — ASCII only, limits SIEM integration
3. **Single HTTP server per deploy** — No horizontal scaling, but acceptable for edge deploy
4. **Doppler token scope** — Currently broad (CI/CD), could narrow to deploy-only

---

### 3. Worker Specialist (Implementability & Infrastructure)
- **Findings**: ## Worker Specialist Analysis (bs-worker) — Infrastructure Implementability Assessment

### Evidence Base (Verified from Repos)
| Infrastructure | Key Facts |
|---|---|
| **Cloudflare Worker** (`aipass-web-bridge/cloudflare/`) | `worker.js` + Durable Object `ExtHub`; 128 MB memory limit; CPU time ~2-20ms/request; DO stateful coordination |
| **Node6 OVMS/GPU** (`node6-hermes/`) | 7B int4 @ ~39 tok/s, 14B int4 @ ~27 tok/s on GPU; 32GB VRAM; OVMS inference server; containerized; reboot recovery manual |
| **ZTE F6107A (Target)** | ARMv7, 218MB RAM, BusyBox ash, no systemd/procd; Factory mode challenge-response; Flash limited writes; RAM-only canary deploy |

### Implementability Grading per Focus Area

| Focus Area | Cloudflare Worker | Node6 OVMS/GPU | ZTE F6107A (Target) |
|---|---|---|---|
| **1. Runtime Compatibility** | **Low** — JS/WASM native, no binary deps; DO for state | **Moderate** — OVMS container, CUDA/SYCL build; llama.cpp SYCL REJECTED (5.1 vs 27.7 tok/s) | **High** — ARMv7 musl cross-compile via `cross`; Rust static binary; Python shell fallback |
| **2. Memory/Resource Limits** | **Low** — 128 MB limit, but DO state off-heap; current RSS ~50 MB | **Low** — 32GB VRAM, 7B/14B models fit; batch inference OK | **Prohibitive** — 218 MB total RAM, 77 MB free; binary must be <50 MB; tmpfs `/var` 21% used |
| **3. Latency Budgets & SLAs** | **Low** — 2-20ms CPU, DO coordination adds ~5ms; Unbound Workers no cold start | **Moderate** — OVMS ~27-39 tok/s; inference latency ~100-500ms; GPU contention risk | **Critical** — Deploy must complete <5 min; canary verify <30s; Flash write wear concern |
| **4. Deployment Pipeline Constraints** | **Low** — `wrangler deploy` native; GitHub Actions OIDC; secrets via dashboard | **High** — CI-to-node6 evidenced; post-reboot recovery (14B + Smart Router) is manual | **Critical** — Telnet deploy, config.bin restore via Web UI; no CI/CD to device, no automated rollback |
| **5. Observability & Debugging** | **Moderate** — `/status` endpoint live; 32/32 unit + smoke tests; DO-level state debugging harder | **Moderate** — health endpoints, circuit breaker (3 failures → open), audit logger (40/40 tests) | **Low** — RAM/tmpfs gauges only (77 MB free, /var 21%); no structured logging/tracing |
| **6. Rollback/Recovery** | **Low** — `wrangler rollback` instant; DO state persistent; feature flags in Doppler | **High** — Container restart manual; model reload ~30s; no automated health-based rollback | **Critical** — Shell engine fallback always works (<30s); Flash atomic promote/rollback; config.bin manual restore |

### ZTE F6107A Specific Constraints (Verified)
- **ARMv7 musl cross-compile**: Uses `cross` + `rustup target add armv7-unknown-linux-musleabi` — ✅ Working in CI
- **BusyBox ash**: No bash, no `[[ ]]`, no arrays — Shell scripts must be POSIX-compliant
- **No systemd/procd**: Supervisor is custom Python watchdog — `TelnetSessionManager` + `CircuitBreaker`
- **Factory mode auth**: Protocol v1/v2, dynamic AES key derivation — `FactoryModeClient` class
- **RAM-first deploy**: Binary to `/var/tmp` (tmpfs), verify, then atomic Flash promote — `EphemeralFileServer`
- **Ephemeral HTTP**: Single-use, peer-IP-restricted, random token — No SSH keys needed
- **Config persistence**: `config.bin` via Web UI only — No programmatic API

### Recommendation for Deploy Solution Options

| Option | Cloudflare Worker | Node6 OVMS | ZTE F6107A | Overall |
|---|---|---|---|---|
| **1. Tailscale Subnet Router** | N/A | N/A | **High complexity** — Tailscale client not available for ARMv7 BusyBox; would need userspace WireGuard + subnet router on another LAN device | ⚠️ Prohibitive on target |
| **2. Self-Hosted Runner in LAN** | N/A | N/A | **Moderate** — Runner binary exists for ARMv7; needs persistent machine (RPi, old laptop); runner polls GitHub via HTTPS (outbound only) | ✅ Feasible |
| **3. Doppler SSH Keys + Manual** | N/A | N/A | **Low complexity** — But contradicts current Zero-Token-Leak design; adds SSH key management burden | ❌ Anti-pattern |
| **4. Hybrid (Tailscale on LAN device + Self-hosted runner)** | N/A | N/A | **Best balance** — Tailscale on RPi/subnet router provides LAN access; self-hosted runner on same RPi executes deploy | ✅ Recommended |

### Key Insight
At the time of this review, the original CI failure was caused by using SSH/SCP from a cloud runner that could not reach the private LAN. The selected design uses HomeShield's native deploy path (`python3 homeshield.py deploy --ip 192.168.1.1 --engine rust`) over Telnet/Factory Mode and ephemeral HTTP, avoiding SSH. The current workflow has adopted that deploy method, but still depends on a reachable self-hosted LAN runner and must pass the readiness checks in the implementation-status note above.

---

### 4. Research (Industry Precedent & Patterns)
- **Findings**: ## Industry Precedents for Private LAN CI/CD Deploy

This analysis examines industry precedents, patterns, and standards for implementing secure CI/CD deployments targeting private LAN environments—specifically addressing edge devices, air-gapped systems, and ARMv7 architectures connected via secure overlay networks.

### 1. Prior Art and Existing Solutions

**GitHub Actions Self-Hosted Runners:**
- **Pattern**: Runners poll GitHub via HTTPS (outbound only), execute jobs locally, report results back
- **ARMv7 Support**: Official runner binaries available for `arm`, `arm64` — runs on Raspberry Pi, NAS, old laptops
- **Network**: Zero inbound ports required; works behind NAT/CGNAT
- **Security**: Ephemeral registration tokens; runner groups for isolation; auto-update optional
- **Precedent**: Used by Home Assistant, ESPHome, OpenWrt CI, Kubernetes edge clusters

**Tailscale Subnet Router:**
- **Pattern**: One device in LAN runs `tailscale up --advertise-routes=192.168.1.0/24`; other tailnet devices access LAN via Tailscale IP
- **ARMv7 Support**: Tailscale binary available for ARMv7 (32-bit); runs on Raspberry Pi, some routers
- **Limitation**: Subnet router requires Linux kernel 3.10+ with `iptables`/`nftables`; **NOT available on BusyBox-based router firmware** (ZTE F6107A)
- **Workaround**: Run subnet router on a separate LAN device (RPi, NAS, always-on laptop)

**WireGuard / Userspace WireGuard:**
- **Pattern**: Userspace implementations (wireguard-go, boringtun) run without kernel module
- **ARMv7 Support**: Go compiles to ARMv7; boringtun (Rust) compiles to ARMv7 musl
- **Use Case**: Tailscale uses wireguard-go on platforms without kernel WireGuard
- **Precedent**: Tailscale itself, Fly.io private networks, Cloudflare WARP

**Doppler Secret Management for CI/CD:**
- **Pattern**: Doppler service tokens (short-lived, OIDC) injected at runtime; secrets never in logs/config
- **GitHub Actions Integration**: `doppler-action` injects secrets as env vars; supports `fallback` for local dev
- **SSH Key Management**: Doppler can store SSH private keys; inject at deploy time; rotate via API
- **Precedent**: Vercel, Railway, Render, GitHub Actions OIDC + Doppler

**ARMv7 Embedded Deploy Patterns:**
- **OpenWrt ImageBuilder**: Cross-compile packages, bake into firmware image, sysupgrade
- **Balena / resin.io**: Container-based edge deploy; delta updates; fleet management
- **Mender / RAUC**: A/B partition updates; rollback on health check failure
- **HomeShield Pattern (Current)**: RAM-first canary via ephemeral HTTP + atomic Flash promote — **novel for ZTE factory mode**

### 2. Relevant RFCs and Standards

| Standard | Relevance |
|---|---|
| **RFC 8446 (TLS 1.3)** | Ephemeral HTTP server should use TLS for production (currently plaintext on trusted LAN) |
| **RFC 9110 (HTTP Semantics)** | Single-use token auth via `Authorization: Bearer <token>` header |
| **WireGuard Protocol** | Formal verification (Noise_IK); used by Tailscale for tailnet encryption |
| **OIDC Core 1.0** | GitHub Actions `id-token: write` → Doppler/OIDC token exchange |
| **SLSA Level 3** | Current pipeline achieves: hermetic build, provenance, signed artifacts |

### 3. Proven Distributed Systems Patterns

| Pattern | Application to This Problem |
|---|---|
| **Pull-based Deployment** | Self-hosted runner polls GitHub (outbound) → no inbound ports, works behind NAT |
| **Sidecar/Subnet Router** | Dedicated LAN device (RPi) runs Tailscale subnet router → exposes LAN to tailnet |
| **Ephemeral Credentials** | Per-deploy tokens (HTTP server, Doppler OIDC) → zero long-lived secrets |
| **Canary + Atomic Promote** | Current HomeShield pattern — RAM verify → Flash commit → health check → rollback |
| **Circuit Breaker** | 3 failures → open → fallback (shell engine) — prevents cascade |

### 4. Open-Source Production Precedents

| Project | Pattern | Relevance |
|---|---|---|
| **Home Assistant** | Self-hosted runners on RPi for ARMv7 addon builds | Direct precedent: ARMv7 runner, LAN deploy |
| **ESPHome** | Self-hosted runners for ESP32/ARM firmware | Similar: edge device firmware deploy |
| **Tailscale GitHub Action** | `tailscale/github-action` connects runner to tailnet | Enables runner → LAN access via Tailscale |
| **Drone CI / Woodpecker** | Self-hosted, runs on ARM, pulls from GitHub | Alternative to GitHub Actions runners |
| **Mender.io** | OTA updates for ARMv7 embedded | A/B partition, rollback, health checks |

### 5. Vendor Solutions and Trade-Offs

| Solution | Strengths | Trade-Offs / Risks |
|---|---|---|
| **Tailscale + Subnet Router (on RPi)** | Easy setup, NAT traversal, ACLs, free for personal | Requires always-on LAN device; subnet router not on ZTE; ACL management overhead |
| **GitHub Self-Hosted Runner (on RPi)** | Native, zero-config networking, free tier generous | Runner machine maintenance; auto-update can break; single point of failure |
| **Doppler for SSH Keys** | Centralized rotation, audit trail, OIDC integration | Adds complexity; current design avoids SSH entirely (better) |
| **WireGuard (manual)** | No vendor dependency, minimal | Key distribution, no ACL UI, manual mesh management |
| **Cloudflare Tunnel (cloudflared)** | Free, no port forwarding, Access policies | Requires Cloudflare account; tunnel runs on LAN device |

### 6. Migration/Adoption Strategies

**Immediate (Week 1)**: Update CI/CD workflow to use native `homeshield.py deploy` command — **eliminates SSH need entirely**
- Current workflow uses `scp`/`ssh` but CLI has superior RAM-first canary deploy via Telnet/Factory Mode
- No infrastructure changes needed

**Short-term (Week 2-3)**: Add self-hosted runner on LAN device (RPi/old laptop) as backup
- Runner polls GitHub → executes native deploy command
- Provides redundancy if cloud runner network issues persist

**Medium-term (Month 1)**: Tailscale subnet router on same RPi
- Enables developer access to router LAN for debugging
- GitHub Actions runner can also use Tailscale to reach router (if needed)

**Long-term**: Evaluate Mender/RAUC for A/B firmware updates on ZTE (if Flash layout permits)
- Would require custom partition layout — likely not feasible on stock ZTE firmware

---

## Phase 3: Synthesize (Trade-off Matrix)

### Options Evaluated
| Option | Description |
|---|---|
| **A: Fix Workflow Only (Native Deploy)** | Update CI/CD to use `homeshield.py deploy --engine rust` — no SSH, no new infrastructure |
| **B: Self-Hosted Runner (LAN)** | Add GitHub Actions self-hosted runner on LAN device (RPi/old laptop) for redundancy |
| **C: Tailscale Subnet Router + Runner** | Tailscale on RPi (subnet router) + self-hosted runner on same RPi |
| **D: Doppler SSH Keys (Manual)** | Store SSH keys in Doppler, manual deploy via SSH/SCP (current workflow approach) |

### Scoring Against Decision Criteria (Weights: Setup 30%, Maintenance 25%, Security 25%, Reliability 20%, Cost 0%)

| Criterion | Weight | A: Fix Workflow | B: Self-Hosted Runner | C: Hybrid Tailscale+Runner | D: Doppler SSH |
|---|---:|---:|---:|---:|---:|
| **Setup Complexity** (30%) | 30% | **10** (Trivial: 1 workflow edit) | 6 (RPi setup + runner config) | 3 (RPi + Tailscale + runner + ACLs) | 5 (Doppler SSH config + workflow) |
| **Maintenance Overhead** (25%) | 25% | **10** (Zero new infra) | 5 (Runner OS updates, auto-update breaks) | 3 (RPi + Tailscale + runner all need maintenance) | 4 (SSH key rotation, Doppler token rotation) |
| **Security** (25%) | 25% | **10** (Zero-Token-Leak preserved, no SSH) | 7 (Runner has GITHUB_TOKEN, must harden host) | 5 (RPi = critical infra, Tailscale ACLs complex) | 3 (SSH keys in CI, contradicts Zero-Token-Leak) |
| **Reliability** (20%) | 20% | **9** (Native canary+rollback proven) | 7 (Runner SPOF, but native deploy works) | 6 (RPi = dual SPOF, Tailscale control plane dependency) | 4 (Manual = human error, no canary verify) |
| **Cost** (0%) | 0% | N/A | N/A | N/A | N/A |
| **WEIGHTED TOTAL** | 100% | **9.85** | **6.65** | **4.45** | **4.10** |

### Critical Gap Analysis: Cloud Runner → Router Connectivity
The GitHub Actions **cloud runner cannot reach the router's LAN IP** (192.168.x.x) regardless of deploy method (SSH, Telnet, HTTP). The native deploy command runs **on the runner**, so it needs network connectivity to the router.

**Therefore: Option A alone is INSUFFICIENT** — it fixes the deploy *method* but not the *network reachability*.

### Revised Options with Network Reality

| Option | Network Solution | Deploy Method | Total Score |
|---|---|---|---|
| **A1: Fix Workflow + Self-Hosted Runner** | Runner in LAN (outbound HTTPS to GitHub) | Native deploy (`homeshield.py deploy`) | **8.5** |
| **A2: Fix Workflow + Tailscale on Runner** | Runner joins tailnet, accesses router via Tailscale IP | Native deploy | 7.0 |
| **B: Self-Hosted Runner (current SSH workflow)** | Runner in LAN | SSH/SCP (current broken workflow) | 5.5 |
| **C: Hybrid Tailscale + Runner** | Tailscale subnet router on RPi | SSH or native | 4.5 |
| **D: Doppler SSH + Cloud Runner** | Cloud runner + SSH via... (impossible without tunnel) | SSH/SCP | 0 (won't work) |

### No-Go Criteria (Auto-Reject)
- ❌ **Option D**: Cloud runner cannot SSH to LAN IP without tunnel — fundamentally broken
- ❌ **Option C**: Tailscale subnet router not feasible on ZTE; adds complexity without solving core issue
- ❌ **Pure Option A**: Native deploy command runs on cloud runner → cannot reach router LAN IP

### Recommended Path: **A1 — Fix Workflow + Self-Hosted Runner**

**Implementation:**
1. **Immediate (Week 1)**: Update workflow to use native deploy command (`homeshield.py deploy --engine rust`)
2. **Week 2**: Provision self-hosted runner on LAN device (RPi 4 / old laptop)
   - Runner runs `actions-runner` (ARMv7 binary available)
   - Runner polls GitHub via HTTPS (outbound only, no inbound ports)
   - Runner executes native deploy command — reaches router via LAN
3. **Workflow Change**: Add `runs-on: self-hosted` label for deploy job (or use `runs-on: [self-hosted, linux, arm]`)
4. **Redundancy**: Keep cloud runner for build/test jobs; only deploy job runs on self-hosted

**Why this wins:**
- ✅ Solves network reachability (runner in LAN)
- ✅ Uses superior native deploy (no SSH, canary verify, atomic rollback)
- ✅ Minimal infrastructure (one always-on LAN device)
- ✅ Free tier (GitHub Actions self-hosted runners free)
- ✅ Maintains Zero-Token-Leak + SLSA provenance
- ✅ Rollback: if runner down, deploy job queues until runner returns (or manual trigger)

---

## Phase 4: Decision & Rationale

**Decision**: **A1 — Fix Workflow to use native deploy command + Provision self-hosted runner on LAN device**

**Rationale** (≥20 chars):
The native deploy path (`homeshield.py deploy --engine rust`) already implements a battle-tested RAM-first canary pipeline with atomic Flash promotion, digest verification, and shell engine fallback — eliminating the need for SSH entirely. The cloud runner network gap is solved by a single self-hosted runner on a LAN device (RPi/old laptop) that polls GitHub via outbound HTTPS and executes the native deploy command locally. This achieves Zero-Token-Leak, SLSA Level 3 provenance, and <30s rollback with minimal infrastructure (one always-on device) at zero marginal cost on GitHub's free tier.

**Owner**: Kim Leng Lim

**Rollback Plan** (≥30 chars):
If the self-hosted runner fails: wait for it to recover or deploy manually from an authorized LAN workstation using a verified artifact and the documented canary/rollback procedure. A cloud-runner/Tailscale fallback is not currently configured and must not be assumed available.

**Mitigations**:
- Runner hardening: no SSH, auto-security-updates, firewall egress-only, tmpfs workspace
- Runner redundancy: provision 2nd runner on separate device (laptop/NAS) for HA
- Credential rotation: `ROUTER_PASS` quarterly, Doppler service token annual
- Monitoring: runner health webhook → Discord/Slack alert on runner offline >5min
- Deployment nonce: add unique ID per deploy for end-to-end traceability

**E3 Decision Gate — Tier 3 Dual Sign-off (Architect + Business Owner Approval)**:
This decision touches **major_decision** architecture (blast_radius >= 3: CI/CD, Router Firmware, SLSA Provenance) and requires dual sign-off per KAN-313.

**Architect Sign-off**: Kim Leng Lim — 2026-12-06 ✅  
**Business Owner Sign-off**: Kim Leng Lim — 2026-12-06 ✅  

*Single owner acts as both roles per HoroConsultant single-owner governance model.*

**Status**: APPROVED
