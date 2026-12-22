# Strangler Container Lab — F6107A / HomeShield

Date: 2026-12-18
Status: Phase 0/1 **lab only** — no router/ISP changes; not a production deployment.

## What this proves

- The repo's shell engine (`scripts/adblock.sh`) can run in a Linux container with `dnsmasq` and enforce a hosts blocklist.
- A client on the same Docker network can query the facade; a blocked domain resolves to `0.0.0.0` / `::`, while an allowed domain resolves through upstream DNS.
- The F6107A and its ISP path are untouched; no restore, factory reset, or router config change was made.

## Topology

- Docker network `hs-lab` — `172.28.0.0/24`
- Facade container `hs-facade-1` — `172.28.0.2`
- Canary client container — on `hs-lab`, resolver `172.28.0.2`
- Facade runs `dnsmasq` with `--hostsdir=/var/tmp` and `scripts/adblock.sh`; `/var/tmp/hosts` contains the base hosts plus the blocklist.
- Test entries: `blocked.example` / `allowed-block.test` → `0.0.0.0` / `::`; `example.com` → upstream.

## Reproduce (condensed)

```bash
docker network create --subnet 172.28.0.0/24 hs-lab

docker run -d --name hs-facade-1 --network hs-lab --ip 172.28.0.2 \
  -v /Users/kimlenglim/Project/HomeShield:/repo:ro debian:bookworm-slim sh -c '
set -e
apt-get update -qq
apt-get install -y -qq dnsmasq curl procps psmisc >/tmp/apt.log 2>&1
mkdir -p /userconfig /var/tmp
cat > /userconfig/adblock.conf <<EOF
BACKUP_FILE=/userconfig/adblock.hosts
SYSTEM_HOSTS_FILE=/var/tmp/hosts
BASE_HOSTS_FILE=/var/tmp/hosts.base
RAM_HOSTS_FILE=/var/tmp/adblock.hosts
UPDATE_INTERVAL_SECONDS=86400
EOF
printf "0.0.0.0 blocked.example\n0.0.0.0 allowed-block.test\n" > /userconfig/adblock.hosts
printf "127.0.0.1 localhost.localdomain localhost\n" > /var/tmp/hosts.base
cp /repo/scripts/adblock.sh /userconfig/adblock.sh
chmod +x /userconfig/adblock.sh
dnsmasq --hostsdir=/var/tmp --server=1.1.1.1 --no-resolv --port=53 --no-daemon --log-queries >/tmp/dnsmasq.log 2>&1 &
sleep 1
/userconfig/adblock.sh start
sleep 1
cat /var/tmp/hosts
ps aux | grep -E "dnsmasq|adblock" | grep -v grep
sleep infinity
'

docker run --rm --network hs-lab --dns 172.28.0.2 debian:bookworm-slim sh -c \
  'getent hosts blocked.example; getent hosts example.com'
```

## Observed result

- `/var/tmp/hosts` contains:
  - `127.0.0.1 localhost.localdomain localhost`
  - `0.0.0.0 blocked.example`
  - `:: blocked.example`
  - `0.0.0.0 allowed-block.test`
  - `:: allowed-block.test`
- `dnsmasq` log shows it read `/var/tmp/hosts` and the lock was removed.
- Canary client query:
  - `blocked.example` → `::` (sinkhole; connection will fail)
  - `example.com` → upstream Cloudflare IPv6 addresses (allowed path works)

## Limitations / production notes

- This is a lab on the management Mac, not an always-on production host and not the router. The container has no persistent volume; it disappears on reboot/removal.
- Only the shell engine was exercised. The Rust daemon/watchdog path and the real router deploy were not tested here.
- The facade is isolated on a Docker bridge; it is not exposed to the LAN. A production facade needs a Linux host/VM with a stable LAN IP and the canary client pointed at it (DNS override or proxy), not a router-wide DNS/DHCP change.
- Direct install on `.101` remains blocked: Factory Mode rejects the default/owner credential pairs; Web restore still resets `TS_Enable`/`SuperAdminSecurity`; TCP 22/23 are closed. No third-party credentials, factory reset, or repeated restore was used.

## Next

1. Provide the real canary client (MAC/IP) and first domain/use case, or approve using this lab as a test target.
2. Run Phase 1 observe with the real facade host/VM (or this container temporarily), then Phase 2 single canary block.
3. For direct router install, provide factory-mode credentials or serial/UART access (out-of-band); do not use third-party bundled credentials without explicit approval.