# HomeLab OS — OpenWrt ARM64 (openwrt-arm64 branch)

Customized build for **aarch64 OpenWrt** routers running in a **split topology**:
a gateway router (routing/DHCP/firewall) plus a separate **app host** that runs the
`homelab-agent` + `homelab-guardian` and serves the dashboard on the LAN.

Highlights over upstream: ARM64/aarch64 support, English-only UI + API, remote SSH
telemetry & Docker monitoring of the gateway, evidence-based client classification
(Wi‑Fi station dump → fresh neighbor → last‑known → `unknown`; never a guessed
"wired"), infrastructure‑MAC filtering, per‑node AP channels, **6 GHz client counting**,
LAN dashboard binding (`0.0.0.0:4180`), resource limits, and deploy/rollback scripts.

## 1. Install on a freshly reset ARM64 OpenWrt router (no Mac compilation)

Prereqs on the router: `openssh-server`, a working `/overlay`, and (for split mode)
an SSH key on the app host that can reach the gateway.

**A. Grab the prebuilt artifacts** from the release `v1.0.0-openwrt-arm64`:
`homelab-agent-linux-arm64`, `homelab-dist.tar.gz`, `homelab-agent.init`,
`homelab-guardian.init`, `site.example.json`.

**B. Push them to the app host** (example for app host `192.168.1.2`):
```sh
ssh root@192.168.1.2 'mkdir -p /overlay/apps/hl-home /usr/local/bin'
scp homelab-agent-linux-arm64  root@192.168.1.2:/usr/local/bin/homelab-agent
scp homelab-guardian.init      root@192.168.1.2:/etc/init.d/homelab-guardian
scp homelab-agent.init         root@192.168.1.2:/etc/init.d/homelab-agent
ssh root@192.168.1.2 'tar xzf - -C /overlay/apps/hl-home' < homelab-dist.tar.gz
```

**C. Configure + first run:**
```sh
ssh root@192.168.1.2
cp /overlay/apps/hl-home/site.example.json /overlay/apps/hl-home/site.json   # then edit it
chmod +x /etc/init.d/homelab-agent /etc/init.d/homelab-guardian
# set the console password (reads from stdin, writes auth.json 0600):
echo -n 'YourPassword' | /usr/local/bin/homelab-agent --init-auth
/etc/init.d/homelab-guardian enable && /etc/init.d/homelab-agent enable
/etc/init.d/homelab-guardian start  && /etc/init.d/homelab-agent start
```
Dashboard: `http://<app-host-ip>:4180` (password-only login). Rescue: `https://<app-host-ip>:4443`.

> **Build from source instead** (optional): `pnpm install && pnpm build` for `dist/`,
> and `cd agent && CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o homelab-agent-linux-arm64 .`

## 2. Restore private configuration

Your real `site.json` (MACs, IPs, SSIDs, radios), `auth.json` (password hash) and the
R2→gateway SSH key are kept in the private backup, **not** in git. Restore with:
```sh
scp site.json                       root@<app-host>:/overlay/apps/hl-home/site.json
scp credentials/auth.json           root@<app-host>:/overlay/apps/hl-home/auth.json
scp credentials/id_ed25519{,.pub}   root@<app-host>:/root/.ssh/
ssh root@<app-host> 'chmod 600 /overlay/apps/hl-home/auth.json /root/.ssh/id_ed25519 && chown root:root /root/.ssh/id_ed25519*'
/etc/init.d/homelab-agent restart
```
If you only have a plaintext password, re-run `--init-auth` instead of restoring `auth.json`.

## 3. Update from GitHub
```sh
git fetch origin && git checkout openwrt-arm64 && git pull
# rebuild + push (skips recompiling if you pass prebuilt artifacts):
HL_APP_DIR=/overlay/apps/hl-home HL_DATA_MOUNT=/overlay ./deploy/deploy-from-mac.sh <app-host-ip>
```
The script verifies sha/health/budgets and **auto-rolls back** on any failure.

## 4. Roll back
Every deploy leaves a stage at `/overlay/apps/hl-home/.release.<id>` with the previous
known-good binary + init. Restore manually:
```sh
ssh root@<app-host> 'cp /overlay/apps/hl-home/.release.<id>/deploy/bin/homelab-agent-linux-arm64 /usr/local/bin/homelab-agent && /etc/init.d/homelab-agent restart'
```

## 5. Uninstall
```sh
ssh root@<app-host> '
  /etc/init.d/homelab-agent stop;    /etc/init.d/homelab-guardian stop
  rm -f /etc/rc.d/S95homelab-agent /etc/rc.d/S94homelab-guardian /etc/rc.d/K10homelab-agent /etc/rc.d/K11homelab-guardian
  rm -f /etc/init.d/homelab-agent /etc/init.d/homelab-guardian
  rm -f /usr/local/bin/homelab-agent /usr/local/bin/homelab-guardian
  rm -rf /overlay/apps/hl-home /etc/homelab-safeops
  sed -i "/homelab-guardian/d" /lib/upgrade/keep.d/* 2>/dev/null || true'
```

## 6. Known limitations
- **Bridge FDB is not readable** on these platforms (no `bridge` tool / sysfs `fdb`), so
  wired presence is proven by fresh neighbor state (REACHABLE/DELAY/PROBE), not port FDB.
- Devices with only a lingering conntrack entry behind a STALE neighbor are shown
  **offline** with their last-known type (or `unknown` if never observed).
- Randomized-MAC clients appear under their private address until a lease/name maps them.
- The 6 GHz counter is per AP node (`clients6g`); the RF-quality history ring stays 5/2.4 GHz.