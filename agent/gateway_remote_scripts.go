package main

import (
	"homelab-agent/internal/config"
	"strconv"
	"strings"
)

func gatewayFastScript(site *config.SiteConfig) string {
	wanIf := site.WANInterfaceName()
	br := site.GatewayLANBridge()
	var b strings.Builder
	b.WriteString(". /etc/openwrt_release 2>/dev/null\n")
	b.WriteString("echo \"===SYS===\"\n")
	b.WriteString("echo \"OS|$DISTRIB_DESCRIPTION\"\n")
	b.WriteString("echo \"KERNEL|$(uname -r)\"\n")
	b.WriteString("awk '{print \"UPTIME|\" $1}' /proc/uptime\n")
	b.WriteString("awk '{print \"LOAD|\" $1, $2, $3}' /proc/loadavg\n")
	b.WriteString("grep -E '^MemTotal:' /proc/meminfo\n")
	b.WriteString("grep -E '^MemAvailable:' /proc/meminfo\n")
	b.WriteString("grep -E '^cpu[0-9]* ' /proc/stat\n")
	b.WriteString("echo \"===TEMP===\"\n")
	b.WriteString("for h in /sys/class/hwmon/hwmon*; do\n")
	b.WriteString("  [ -r \"$h/temp1_input\" ] || continue\n")
	b.WriteString("  echo \"$(cat \"$h/name\" 2>/dev/null)|$(cat \"$h/temp1_input\" 2>/dev/null)\"\n")
	b.WriteString("done\n")
	b.WriteString("for z in /sys/class/thermal/thermal_zone*; do\n")
	b.WriteString("  [ -r \"$z/temp\" ] || continue\n")
	b.WriteString("  echo \"$(cat \"$z/type\" 2>/dev/null)|$(cat \"$z/temp\" 2>/dev/null)\"\n")
	b.WriteString("done\n")
	b.WriteString("echo \"===WANIP===\"\n")
	b.WriteString("ip -4 -o addr show dev " + shellQuote(wanIf) + " 2>/dev/null\n")
	b.WriteString("echo \"PROTO|$(uci -q get network.wan.proto 2>/dev/null)\"\n")
	b.WriteString("echo \"===PORTS===\"\n")
	b.WriteString("for i in " + strings.Join(site.GatewayPortInterfaces(), " ") + "; do\n")
	b.WriteString("  b=/sys/class/net/$i\n")
	b.WriteString("  [ -d \"$b\" ] || continue\n")
	b.WriteString("  echo \"$i|$(cat $b/operstate 2>/dev/null)|$(cat $b/speed 2>/dev/null)|$(cat $b/statistics/rx_bytes 2>/dev/null)|$(cat $b/statistics/tx_bytes 2>/dev/null)|$(cat $b/statistics/rx_crc_errors 2>/dev/null)\"\n")
	b.WriteString("done\n")
	b.WriteString("echo \"===LEASES===\"\n")
	b.WriteString("cat /tmp/dhcp.leases 2>/dev/null\n")
	b.WriteString("echo \"===NEIGH===\"\n")
	b.WriteString("ip -4 neigh show dev " + shellQuote(br) + " 2>/dev/null\n")
	b.WriteString("echo \"===CT===\"\n")
	b.WriteString("wc -l < /proc/net/nf_conntrack 2>/dev/null\n")
	b.WriteString("grep -o 'src=[0-9.]*' /proc/net/nf_conntrack 2>/dev/null | sort | uniq -c\n")
	b.WriteString("echo \"===TS===\"\n")
	// 64 KiB covers large tailnets; a truncated JSON degrades to "unknown"
	// rather than a wrong status. The trailing echo restores the line break
	// tr -d '\n' removed, so the next section marker stays on its own line.
	b.WriteString("tailscale status --json 2>/dev/null | tr -d '\\n' | head -c 65536; echo\n")
	b.WriteString("echo \"===UBUS===\"\n")
	b.WriteString("ubus call network.interface dump 2>/dev/null\n")
	b.WriteString("echo \"===WLAN===\"\n")
	for _, ifn := range remoteAPRadioIfnames(site) {
		b.WriteString("echo \"===IF:" + ifn + "===\"\n")
		b.WriteString("iwinfo " + ifn + " info 2>/dev/null\n")
		b.WriteString("echo \"===STA:" + ifn + "===\"\n")
		b.WriteString("iw dev " + ifn + " station dump 2>/dev/null\n")
	}
	return b.String()
}

func gatewayDockerScript() string {
	return `echo "===DOCKER==="
if command -v docker >/dev/null 2>&1; then
  docker ps -a --no-trunc --format '{{json .}}' 2>/dev/null
fi
echo "===DSTAT==="
if command -v docker >/dev/null 2>&1; then
  docker stats --no-stream --format '{{json .}}' 2>/dev/null
fi`
}

func gatewayMiscScript(site *config.SiteConfig) string {
	if24, if5 := gatewayScanIfaces(site)
	var b strings.Builder
	b.WriteString("echo \"===SVC===\"\n")
	b.WriteString("for id in dnsmasq nikki tailscale sqm dockerd uhttpd dropbear adguardhome cloudflared; do\n")
	b.WriteString("  p=/etc/init.d/$id\n")
	b.WriteString("  [ -e \"$p\" ] || continue\n")
	b.WriteString("  run=0\n")
	b.WriteString("  st=$(\"$p\" status 2>&1)\n")
	b.WriteString("  case $(printf '%s' \"$st\" | tr 'A-Z' 'a-z') in *running*) run=1;; esac\n")
	b.WriteString("  en=0\n")
	b.WriteString("  \"$p\" enabled >/dev/null 2>&1 && en=1\n")
	b.WriteString("  echo \"$id|$run|$en\"\n")
	b.WriteString("done\n")
	scanAWK := "awk '/^BSS / {b=$2; f=0; s=-100} /freq:/ {f=$2} /signal:/ {s=$2; print b, f, s}'"
	if if24 != "" {
		b.WriteString("echo \"===SCAN:24===\"\n")
		b.WriteString("iw dev " + if24 + " scan dump 2>/dev/null | " + scanAWK + "\n")
	}
	if if5 != "" {
		b.WriteString("echo \"===SCAN:5===\"\n")
		b.WriteString("iw dev " + if5 + " scan dump 2>/dev/null | " + scanAWK + "\n")
	}
	return b.String()
}

// gatewayScanIfaces picks one 2.4 GHz and one 5/6 GHz radio for neighbour scans.
func gatewayScanIfaces(site *config.SiteConfig) (if24, if5 string) {
	for _, node := range site.APNodes {
		if !isRemoteAPNode(node) {
			continue
		}
		for _, r := range node.Radios {
			switch strings.ToLower(strings.TrimSpace(r.Band)) {
			case "2.4g":
				if if24 == "" {
					if24 = strings.TrimSpace(r.Ifname)
				}
			case "5g", "6g":
				if if5 == "" {
					if5 = strings.TrimSpace(r.Ifname)
				}
			}
		}
	}
	return if24, if5
}

func parseScanLine(trim string) (radioScanEntry, bool) {
	f := strings.Fields(trim)
	if len(f) < 3 || isOwnMeshBSSID(f[0]) {
		return radioScanEntry{}, false
	}
	freq, _ := strconv.Atoi(f[1])
	sigF, _ := strconv.ParseFloat(f[2], 64)
	sig := int(sigF)
	if sig == 0 {
		sig = -100
	}
	return radioScanEntry{freq: freq, sig: sig}, true
}
