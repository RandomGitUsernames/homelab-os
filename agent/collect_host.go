package main

import (
	"bufio"
	"context"
	"fmt"
	"homelab-agent/internal/config"
	"homelab-agent/internal/sysx"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

func readConntrackStats() (int, map[string]int) {
	if splitGateway() {
		if d := remoteFreshFast(15 * time.Second); d != nil && d.ctOK {
			return d.ctTotal, d.ctPerIP
		}
		return -1, map[string]int{}
	}
	perIP := make(map[string]int)
	f, err := os.Open("/proc/net/nf_conntrack")
	if err != nil {
		return -1, perIP
	}
	defer f.Close()
	total := 0
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		total++
		for _, tok := range strings.Fields(line) {
			if ip, ok := strings.CutPrefix(tok, "src="); ok && isLANClientIP(ip, activeSite()) {
				perIP[ip]++
				break
			}
		}
	}
	return total, perIP
}

func readLanIPv4(site *config.SiteConfig) string {
	if site != nil {
		if gw := strings.TrimSpace(site.GatewayIP); gw != "" {
			if ip := net.ParseIP(gw); ip != nil && ip.To4() != nil {
				return ip.To4().String()
			}
		}
	}
	iface, err := net.InterfaceByName("br-lan")
	if err != nil || iface.Flags&net.FlagUp == 0 {
		return ""
	}
	addrs, err := iface.Addrs()
	if err != nil {
		return ""
	}
	for _, addr := range addrs {
		if ipnet, ok := addr.(*net.IPNet); ok {
			if ip4 := ipnet.IP.To4(); ip4 != nil && !ip4.IsLoopback() {
				return ip4.String()
			}
		}
	}
	return ""
}

func readWanIPv4() (string, bool) {
	if splitGateway() {
		if d := remoteFreshFast(15 * time.Second); d != nil && d.wanOK {
			return d.wanIPv4, true
		}
		return "", false
	}
	modemIP := activeSite().ModemIP
	for _, ifName := range []string{"pppoe-wan", "eth0"} {
		iface, err := net.InterfaceByName(ifName)
		if err != nil || iface.Flags&net.FlagUp == 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			if ipnet, ok := addr.(*net.IPNet); ok {
				ip4 := ipnet.IP.To4()
				if ip4 != nil && !ip4.IsLoopback() {
					if ifName == "eth0" && modemIP != "" && ip4.String() == modemIP {
						continue
					}
					return ip4.String(), true
				}
			}
		}
	}
	return "", false
}

func (a *Agent) readSystem(conntrackTotal int) SystemTelemetry {
	out := SystemTelemetry{
		Host:          a.siteConfig().HostDisplayName(),
		OSVersion:     a.life.osVersion,
		KernelVersion: a.life.kernelVersion,
	}
	if conntrackTotal >= 0 {
		v := conntrackTotal
		out.ConntrackCount = &v
	}
	out.LanIP = readLanIPv4(a.siteConfig())
	out.WanIP, out.WanOnline = readWanIPv4()
	out.WanAddress = a.rates.wanAddress.Load().Current(out.WanIP, time.Now())
	if ip, at, ok := a.publicIPSnapshot(); ok {
		out.PublicIP = ip
		out.PublicIPAt = at.Unix()
	}
	a.publicIPOnce.Do(func() { go a.publicIPProbeLoop() })

	a.rates.mu.Lock()
	out.WanLatencyMs, out.WanHopMs = a.rates.wanLatencies(time.Now())
	// Dialled in is not enough: the line can hold an address and carry nothing.
	out.WanOnline = out.WanOnline && !a.rates.lineDown(time.Now())
	// The ISP/ASN lookup keys on the internet-facing public IP when known; the
	// WAN interface address is often modem-private and resolves to nothing.
	ispKey := out.WanIP
	if out.PublicIP != "" {
		ispKey = out.PublicIP
	}
	if ispKey != "" && a.rates.wanISPCache.IP == ispKey && time.Since(time.Unix(a.rates.wanISPCache.UpdatedAt, 0)) < wanISPCacheTTL {
		out.WanISP = a.rates.wanISPCache.ISP
		out.WanASN = a.rates.wanISPCache.ASN
		out.WanCarrierID = a.rates.wanISPCache.CarrierID
	}
	a.rates.mu.Unlock()

	// Split deployment: system stats describe the remote gateway, not the app host.
	if d := remoteFreshFast(10 * time.Second); d != nil {
		applyRemoteSystem(a, &out, d)
		a.rememberRemoteSystem(&out)
		return out
	}
	if splitGateway() {
		sys, stale := a.staleGatewaySystem(&out)
		sys.GatewayStale = stale
		return sys
	}

	if b, err := os.ReadFile("/proc/uptime"); err == nil {
		fields := strings.Fields(string(b))
		if len(fields) > 0 {
			if f, err := strconv.ParseFloat(fields[0], 64); err == nil {
				out.UptimeSec = int64(f)
			}
		}
	}
	if b, err := os.ReadFile("/proc/loadavg"); err == nil {
		fields := strings.Fields(string(b))
		if len(fields) > 0 {
			if v, err := strconv.ParseFloat(fields[0], 64); err == nil {
				out.Load1 = &v
			}
		}
	}
	if b, err := os.ReadFile("/proc/meminfo"); err == nil {
		var totalKB, availKB uint64
		for _, line := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(line, "MemTotal:") {
				fields := strings.Fields(line)
				if len(fields) >= 2 {
					totalKB, _ = strconv.ParseUint(fields[1], 10, 64)
				}
			} else if strings.HasPrefix(line, "MemAvailable:") {
				fields := strings.Fields(line)
				if len(fields) >= 2 {
					availKB, _ = strconv.ParseUint(fields[1], 10, 64)
				}
			}
		}
		if totalKB > 0 {
			totalGB := round1(float64(totalKB) / (1024 * 1024))
			usedGB := round1(float64(totalKB-availKB) / (1024 * 1024))
			out.MemTotalGB = &totalGB
			out.MemUsedGB = &usedGB
		}
	}
	if b, err := os.ReadFile("/proc/stat"); err == nil {
		a.rates.mu.Lock()
		hostSwitch := a.rates.prevCPUHost != "" && a.rates.prevCPUHost != "local"
		for _, line := range strings.Split(string(b), "\n") {
			fields := strings.Fields(line)
			if len(fields) < 5 {
				continue
			}
			var total, idle uint64
			for i := 1; i < len(fields); i++ {
				v, _ := strconv.ParseUint(fields[i], 10, 64)
				total += v
				if i == 4 || i == 5 {
					idle += v
				}
			}
			if fields[0] == "cpu" {
				if a.rates.prevCPUTotal > 0 && total > a.rates.prevCPUTotal && !hostSwitch {
					dt := float64(total - a.rates.prevCPUTotal)
					di := float64(idle - a.rates.prevCPUIdle)
					v := round1(maxFloat(0, (1.0-di/dt)*100.0))
					out.CPUPct = &v
				}
				a.rates.prevCPUTotal = total
				a.rates.prevCPUIdle = idle
				a.rates.prevCPUHost = "local"
			} else if strings.HasPrefix(fields[0], "cpu") {
				idx, err := strconv.Atoi(strings.TrimPrefix(fields[0], "cpu"))
				if err == nil && idx >= 0 && idx < 4 {
					if a.rates.prevCoreTotal[idx] > 0 && total > a.rates.prevCoreTotal[idx] && !hostSwitch {
						dt := float64(total - a.rates.prevCoreTotal[idx])
						di := float64(idle - a.rates.prevCoreIdle[idx])
						v := round1(maxFloat(0, (1.0-di/dt)*100.0))
						out.CPUCores[idx] = &v
					}
					a.rates.prevCoreTotal[idx] = total
					a.rates.prevCoreIdle[idx] = idle
				}
			}
		}
		a.rates.mu.Unlock()
	}
	out.TempC = readCPUTempCPtr("/sys/class/thermal/thermal_zone*")
	out.Temps = readNamedTemps()
	if b, err := os.ReadFile("/sys/class/powercap/intel-rapl:0/energy_uj"); err == nil {
		if uj, err := strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64); err == nil {
			now := time.Now()
			a.rates.mu.Lock()
			if !a.rates.prevRaplTime.IsZero() && uj >= a.rates.prevRaplUJ {
				dt := now.Sub(a.rates.prevRaplTime).Seconds()
				if dt > 0.2 {
					w := round1(float64(uj-a.rates.prevRaplUJ) / 1e6 / dt)
					out.CPUPowerW = &w
				}
			}
			a.rates.prevRaplUJ = uj
			a.rates.prevRaplTime = now
			a.rates.mu.Unlock()
		}
	}
	return out
}

// readCPUTempCPtr reads a CPU thermal zone: the x86 package sensor when present,
// otherwise the ARM/SoC CPU zone (cpu-thermal and friends, die sensors excluded
// from the preferred list). If absent or unreadable it returns nil rather than
// fabricating 0 or substituting an unrelated board/PCI/Wi-Fi sensor.
func readCPUTempCPtr(zoneGlob string) *float64 {
	zones, err := filepath.Glob(zoneGlob)
	if err != nil {
		return nil
	}
	for _, want := range []string{"x86_pkg_temp", "cpu-thermal", "cpu0-thermal"} {
		for _, z := range zones {
			if readTrim(filepath.Join(z, "type")) != want {
				continue
			}
			if v, ok := readZoneTempC(z); ok {
				return &v
			}
		}
	}
	for _, z := range zones {
		typ := readTrim(filepath.Join(z, "type"))
		if !strings.HasPrefix(typ, "cpu") || strings.Contains(typ, "die") {
			continue
		}
		if v, ok := readZoneTempC(z); ok {
			return &v
		}
	}
	return nil
}

func readZoneTempC(zone string) (float64, bool) {
	tBytes, err := os.ReadFile(filepath.Join(zone, "temp"))
	if err != nil {
		return 0, false
	}
	milli, err := strconv.ParseFloat(strings.TrimSpace(string(tBytes)), 64)
	if err != nil || milli <= 0 {
		return 0, false
	}
	return round1(milli / 1000.0), true
}

// readNamedTemps lists every plausible temperature sensor with its real name:
// thermal zones and hwmon temp1 inputs. Missing sensors are omitted, never
// fabricated.
func readNamedTemps() []NamedTemp {
	out := make([]NamedTemp, 0, 8)
	seen := map[string]bool{}
	add := func(name string, milli float64) {
		name = strings.TrimSpace(name)
		if name == "" || seen[name] {
			return
		}
		c := round1(milli / 1000.0)
		if c <= 0 || c > 120 {
			return
		}
		seen[name] = true
		out = append(out, NamedTemp{Name: name, TempC: c})
	}
	if zones, err := filepath.Glob("/sys/class/thermal/thermal_zone*"); err == nil {
		for _, z := range zones {
			typ := readTrim(filepath.Join(z, "type"))
			if typ == "" {
				continue
			}
			if b, err := os.ReadFile(filepath.Join(z, "temp")); err == nil {
				if milli, err := strconv.ParseFloat(strings.TrimSpace(string(b)), 64); err == nil {
					add(typ, milli)
				}
			}
		}
	}
	if hwmons, err := filepath.Glob("/sys/class/hwmon/hwmon*"); err == nil {
		for _, h := range hwmons {
			b, err := os.ReadFile(filepath.Join(h, "temp1_input"))
			if err != nil {
				continue
			}
			milli, err := strconv.ParseFloat(strings.TrimSpace(string(b)), 64)
			if err != nil {
				continue
			}
			name := readTrim(filepath.Join(h, "name"))
			if name == "" {
				name = filepath.Base(h)
			}
			add(name, milli)
		}
	}
	if len(out) > 12 {
		out = out[:12]
	}
	return out
}

const publicIPProbeURL = "https://api.ipify.org"

// publicIPProbeLoop discovers the internet-facing public IP by asking the
// gateway (split mode) or the local host to fetch it from an external service.
// The WAN interface address alone is often modem-private (CGNAT) and must not
// be presented as the public IP.
func (a *Agent) publicIPProbeLoop() {
	defer recoverTask("public_ip_probe")
	for {
		a.probePublicIP()
		select {
		case <-a.life.ctx.Done():
			return
		case <-time.After(10 * time.Minute):
		}
	}
}

func (a *Agent) probePublicIP() {
	ctx, cancel := context.WithTimeout(a.life.ctx, 15*time.Second)
	defer cancel()
	raw, err := a.fetchPublicIPRaw(ctx)
	if err != nil {
		return
	}
	ip := strings.TrimSpace(string(raw))
	if parsed := net.ParseIP(ip); parsed == nil || parsed.To4() == nil {
		return
	}
	a.publicIPMu.Lock()
	a.publicIP, a.publicIPAt = ip, time.Now()
	a.publicIPMu.Unlock()
}

func (a *Agent) fetchPublicIPRaw(ctx context.Context) ([]byte, error) {
	if splitGateway() {
		if site := activeSite(); site != nil && site.RemoteGatewayEnabled() {
			script := "curl -sS -m 8 " + publicIPProbeURL + " 2>/dev/null || wget -qO- -T 8 " + publicIPProbeURL + " 2>/dev/null\n"
			return runGatewayScript(ctx, site, script, 12*time.Second)
		}
	}
	for _, c := range []struct {
		name string
		args []string
	}{
		{"curl", []string{"-sS", "-m", "8", publicIPProbeURL}},
		{"wget", []string{"-qO-", "-T", "8", publicIPProbeURL}},
	} {
		if out, err := sysx.Command(ctx, c.name, c.args...).Output(); err == nil && len(out) > 0 {
			return out, nil
		}
	}
	return nil, fmt.Errorf("no public IP probe available")
}

func (a *Agent) publicIPSnapshot() (string, time.Time, bool) {
	a.publicIPMu.Lock()
	defer a.publicIPMu.Unlock()
	if a.publicIP == "" || a.publicIPAt.IsZero() {
		return "", time.Time{}, false
	}
	return a.publicIP, a.publicIPAt, true
}

// rememberRemoteSystem caches the last good gateway system block so a stale
// remote snapshot degrades to briefly-stale gateway data instead of silently
// switching hosts.
func (a *Agent) rememberRemoteSystem(sys *SystemTelemetry) {
	cp := *sys
	a.remoteSysMu.Lock()
	a.lastRemoteSys, a.lastRemoteSysAt = &cp, time.Now()
	a.remoteSysMu.Unlock()
}

func (a *Agent) cachedRemoteSystem(maxAge time.Duration) *SystemTelemetry {
	a.remoteSysMu.Lock()
	defer a.remoteSysMu.Unlock()
	if a.lastRemoteSys == nil || time.Since(a.lastRemoteSysAt) > maxAge {
		return nil
	}
	cp := *a.lastRemoteSys
	return &cp
}

// staleGatewaySystem serves the last good gateway block after the remote
// snapshot went stale, so split deployments degrade to briefly-stale gateway
// data instead of silently switching to app-host stats under the gateway's
// name. Beyond the cache age it reports absence rather than the wrong host.
func (a *Agent) staleGatewaySystem(out *SystemTelemetry) (SystemTelemetry, bool) {
	if cached := a.cachedRemoteSystem(2 * time.Minute); cached != nil {
		return *cached, true
	}
	out.CPUPct, out.TempC, out.Load1 = nil, nil, nil
	out.MemUsedGB, out.MemTotalGB, out.UptimeSec = nil, nil, 0
	out.CPUCores = [4]*float64{}
	out.Temps = nil
	return *out, true
}

// parseRemoteTempSection picks the primary CPU temperature from the gateway's
// sensor lines ("name|milli-degrees"): a CPU sensor first (die sensors
// excluded), then soc, then any thermal zone. It also collects every named
// sensor for the hardware page. Sensors are never fabricated.
func parseRemoteTempSection(tempLines []string) (temps []NamedTemp, tempC float64, tempOK bool) {
	fallbackTemp := 0.0
	secondary := 0.0
	for _, line := range tempLines {
		name, val, ok := strings.Cut(strings.TrimSpace(line), "|")
		if !ok {
			continue
		}
		milli, err := strconv.ParseFloat(strings.TrimSpace(val), 64)
		if err != nil {
			continue
		}
		c := milli / 1000.0
		if c < -40 || c > 120 {
			continue
		}
		tn := strings.TrimSpace(name)
		if tn != "" && len(temps) < 12 {
			temps = append(temps, NamedTemp{Name: tn, TempC: round1(c)})
		}
		if !tempOK {
			lower := strings.ToLower(tn)
			switch {
			case strings.Contains(lower, "cpu") && !strings.Contains(lower, "die"):
				tempC, tempOK = round1(c), true
			case strings.Contains(lower, "cpu") || strings.Contains(lower, "soc"):
				if secondary == 0 {
					secondary = c
				}
			case strings.Contains(lower, "thermal"):
				if fallbackTemp == 0 {
					fallbackTemp = c
				}
			}
		}
	}
	if !tempOK && secondary > 0 {
		tempC, tempOK = round1(secondary), true
	}
	if !tempOK && fallbackTemp > 0 {
		tempC, tempOK = round1(fallbackTemp), true
	}
	return temps, tempC, tempOK
}

func readTrim(p string) string {
	b, err := os.ReadFile(p)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func round1(v float64) float64 { return sysx.Round1(v) }
func round2(v float64) float64 { return sysx.Round2(v) }
func round3(v float64) float64 { return float64(int(v*1000+0.5)) / 1000 }
func round4(v float64) float64 { return float64(int(v*10000+0.5)) / 10000 }
func maxFloat(a, b float64) float64 {
	if a > b {
		return a
	}
	return b
}
